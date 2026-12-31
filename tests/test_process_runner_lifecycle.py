"""Lifecycle and branch-coverage tests for process runner & detach holder (#229, #278)."""

from __future__ import annotations

import errno
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.core.net.port_forwarder import (
    _pid_alive,
    _read_pid_starttime as fwd_read_pid_starttime,
)
from bui.core.process_runner import (
    _close_stray_child_fds,
    _drain_pty,
    _format_exit_status,
    _open_bounded_log,
    _read_log_snippet,
    _run_detached,
    _run_with_pty,
    _run_without_pty,
    format_file_link,
    prepare_seccomp_fd,
    prepare_secrets_fd,
    redact_command_for_log,
)
from bui.core.runtime import detach_holder
from bui.core.runtime.detach_holder import (
    _BoundedLogRelay,
    _cleanup_path,
    _open_verified_terminate_pidfd,
    _reap_unready_holder,
    _relay_log_and_wait,
    _run_git_quarantine,
    _wait_for_pid_poll,
    _wait_for_pidfd,
    _wait_for_ready,
    append_bounded_log,
    format_terminate_target,
    main as detach_holder_main,
    parse_terminate_target,
    spawn_detach_holder,
    terminate_verified_pid,
)
from bui.core.runtime.launch_log import acquire_log_lock, open_safe_log_fd
from helpers.dns import fd_count as _fd_count, wait_for as _wait_for


class TestProcessRunnerAndDetachHolder:
    """Lifecycle, FD hygiene, log rotation, verified PID signals, and python3 -I holder tests."""

    def test_prepare_fds_redaction_and_log_helpers(self, tmp_path: Path) -> None:
        seccomp = tmp_path / "seccomp.bpf"
        seccomp.write_bytes(b"BPF")
        cmd_sc, fd_sc = prepare_seccomp_fd(["bwrap", "--", "/bin/true"], {"/seccomp.bpf": str(seccomp)})
        try:
            assert fd_sc is not None and os.get_inheritable(fd_sc) is True
            assert cmd_sc[:3] == ["bwrap", "--seccomp", str(fd_sc)]
        finally:
            if fd_sc is not None:
                os.close(fd_sc)
        assert prepare_seccomp_fd(["bwrap"], None) == (["bwrap"], None)

        secret = tmp_path / "secrets.env"
        secret.write_text("TOKEN=abc\n")
        cmd_sec, fd_sec = prepare_secrets_fd(
            ["bwrap", "--ro-bind", str(secret), "/run/bui-secrets.env", "--", "/bin/true"]
        )
        try:
            assert fd_sec is not None and "--perms" in cmd_sec and "0600" in cmd_sec
            assert "--file" in cmd_sec and "/run/bui-secrets.env" in cmd_sec
        finally:
            if fd_sec is not None:
                os.close(fd_sec)

        redacted = redact_command_for_log([
            "systemd-run", "--", "pasta", "--", "bwrap",
            "--setenv", "API_KEY", "s3cr3t",
            "--bind-env", "FOO=bar",
            "--bind-env=BAZ=qux",
            "--", "/bin/app", "--setenv", "keep", "literal",
        ])
        assert "s3cr3t" not in redacted and "bar" not in redacted and "qux" not in redacted
        assert redacted[-4:] == ["/bin/app", "--setenv", "keep", "literal"]

        # _close_stray_child_fds fallback closerange path (mocked safely)
        with (
            patch("bui.core.process_runner.os.listdir", side_effect=OSError("no /proc")),
            patch("bui.core.process_runner.os.closerange") as mock_cr,
            patch("bui.core.process_runner.os.sysconf", return_value=128),
        ):
            _close_stray_child_fds({0, 1, 2, 10})
            assert mock_cr.call_args_list[0].args == (3, 10)
            assert mock_cr.call_args_list[1].args == (11, 128)

        # Log helpers
        log_file = tmp_path / "app.log"
        opened = _open_bounded_log(log_file, header="start", details=["line1", ""])
        assert opened is not None
        os.close(opened[0])
        rfd = open_safe_log_fd(log_file, os.O_RDONLY, create_dir=False)
        try:
            assert os.read(rfd, 64)
        finally:
            os.close(rfd)
        with acquire_log_lock(log_file) as lock_fd:
            assert isinstance(lock_fd, int)
        sym_lock = tmp_path / ".sym.log.lock"
        sym_lock.symlink_to(tmp_path / "target")
        with pytest.raises(OSError):
            with acquire_log_lock(tmp_path / "sym.log"):
                pass
        assert "killed by signal 9" in _format_exit_status(-9)
        assert "killed by signal 999" in _format_exit_status(-999)
        assert "signal 9" in _format_exit_status(137)
        assert "exited with code 0" in _format_exit_status(0)
        assert _read_log_snippet(tmp_path / "missing.log", 0) == ""
        log_file.write_text("\x1b[31mred\x1b[0m\nline2\n")
        snip = _read_log_snippet(log_file, 0)
        assert "red" in snip and "\x1b" not in snip
        assert format_file_link(log_file, osc8=True).startswith("\x1b]8;;file://")
        assert format_file_link(log_file, osc8=False).startswith("file://")

    def test_run_with_pty_and_without_pty_lifecycle(self) -> None:
        # _run_with_pty normal exit + stray FD closed in child + extra_pass_fds closed in parent
        stray_r, stray_w = os.pipe()
        pass_r, pass_w = os.pipe()
        try:
            rc = _run_with_pty(
                [sys.executable, "-c", f"import os, sys; os.fstat({stray_r})"],
                extra_pass_fds=(pass_r,),
            )
            assert rc != 0  # stray_r was closed in child -> OSError EBADF
        finally:
            os.close(stray_r)
            os.close(stray_w)
            os.close(pass_w)
        with pytest.raises(OSError):
            os.fstat(pass_r)  # parent copy closed

        assert _run_with_pty(["/no/such/binary-xyz"]) == 127
        assert _run_with_pty([sys.executable, "-c", "raise SystemExit(7)"]) == 7

        # on_spawn exception reaps child cleanly
        spawned: list[int] = []
        with pytest.raises(RuntimeError, match="reg fail"):
            _run_with_pty(
                ["/bin/sleep", "30"],
                on_spawn=lambda pid: (spawned.append(pid), (_ for _ in ()).throw(RuntimeError("reg fail"))),
            )
        assert spawned and _wait_for(lambda: not _pid_alive(spawned[0]), timeout=2.0)

        # _run_without_pty paths
        assert _run_without_pty([sys.executable, "-c", "raise SystemExit(0)"]) == 0
        assert _run_without_pty(["/no/such/binary-xyz"]) == 127
        with patch("bui.core.process_runner.subprocess.Popen", side_effect=OSError("boom")):
            assert _run_without_pty(["/bin/true"]) == 1
        spawned2: list[int] = []
        with pytest.raises(RuntimeError, match="reg2"):
            _run_without_pty(
                ["/bin/sleep", "30"],
                on_spawn=lambda pid: (spawned2.append(pid), (_ for _ in ()).throw(RuntimeError("reg2"))),
            )
        assert spawned2 and _wait_for(lambda: not _pid_alive(spawned2[0]), timeout=2.0)

        # KeyboardInterrupt triggers SIGTERM cleanup -> 130
        with patch("bui.core.process_runner.subprocess.Popen.wait", side_effect=[KeyboardInterrupt(), 0]):
            assert _run_without_pty(["/bin/sleep", "5"]) == 130

        # _drain_pty on closed FD exits safely
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        os.close(w_fd)
        _drain_pty(r_fd)

    def test_run_detached_crash_snippet_and_cleanup_on_errors(self, tmp_path: Path, capsys) -> None:
        log_out = tmp_path / "out.log"
        temp_clean = tmp_path / "bui-scoped-secrets-test1.env"
        temp_clean.write_text("x")
        snap = tmp_path / "snap.json"
        snap.write_text("{}")

        # Fast crash WITH output prints snippet + log link
        rc = _run_detached(
            [sys.executable, "-c", "import sys; sys.stderr.write('boom-detail\\n'); raise SystemExit(3)"],
            log_path=log_out,
            log_header="test-crash",
            crash_check_seconds=0.5,
        )
        assert rc == 3
        err = capsys.readouterr().err
        assert "boom-detail" in err
        assert "file://" in err

        # Fast crash with NO output
        log_empty = tmp_path / "empty.log"
        rc_empty = _run_detached(
            [sys.executable, "-c", "raise SystemExit(2)"],
            log_path=log_empty,
            crash_check_seconds=0.5,
        )
        assert rc_empty == 2
        assert "no output" in capsys.readouterr().err

        # on_spawn failure reaps child and cleans paths + snapshot
        spawned: list[int] = []
        with pytest.raises(RuntimeError, match="on_spawn fail"):
            _run_detached(
                ["/bin/sleep", "30"],
                cleanup_paths=(str(temp_clean),),
                git_snapshot_path=str(snap),
                on_spawn=lambda pid: (spawned.append(pid), (_ for _ in ()).throw(RuntimeError("on_spawn fail"))),
            )
        assert not temp_clean.exists()
        assert not snap.exists()
        assert spawned and _wait_for(lambda: not _pid_alive(spawned[0]), timeout=2.0)

        # FileNotFoundError & OSError cleanup
        temp_clean2 = tmp_path / "bui-scoped-secrets-test2.env"
        temp_clean2.write_text("x")
        assert _run_detached(["/no/such/binary-xyz"], cleanup_paths=(str(temp_clean2),), log_path=tmp_path / "fnf.log") == 127
        assert not temp_clean2.exists()
        temp_clean3 = tmp_path / "bui-scoped-secrets-test3.env"
        temp_clean3.write_text("x")
        with patch("bui.core.process_runner.subprocess.Popen", side_effect=OSError("bad")):
            assert _run_detached(["/bin/true"], cleanup_paths=(str(temp_clean3),), log_path=tmp_path / "ose.log") == 1
        assert not temp_clean3.exists()

        # spawn_detach_holder returning None with git_snapshot_path fails closed, reaps child & removes snapshot (#314 / M-19)
        snap2 = tmp_path / "snap2.json"
        snap2.write_text("{}")
        with patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None):
            assert _run_detached(["/bin/true"], git_snapshot_path=str(snap2), log_path=tmp_path / "warn.log") == 1
        assert not snap2.exists()
        assert "terminated detached sandbox child" in capsys.readouterr().err

    def test_detach_holder_log_relay_signals_quarantine_and_main(self, tmp_path: Path) -> None:
        # _BoundedLogRelay: normal, oversize trim, incoming > max_bytes with trailing \n, symlink rejection, inode swap
        log_path = tmp_path / "relay.log"
        relay = _BoundedLogRelay(log_path, max_bytes=100)
        try:
            assert relay.write(b"line1\nline2\n") == 12
            # Force external inode replacement
            new_tmp = tmp_path / "swap.log"
            new_tmp.write_bytes(b"replaced\n")
            os.replace(new_tmp, log_path)
            assert relay.write(b"after\n") == 15
            # Incoming > max_bytes retains newest record ending with \n
            big = b"x" * 120 + b"\nnewest\n"
            res = relay.write(big)
            assert res is not None and res <= 100
            assert log_path.read_bytes().endswith(b"newest\n")
            # Oversized existing file trimmed by empty write
            log_path.write_bytes(b"a\n" * 120)
            trimmed = relay.write(b"")
            assert trimmed is not None and trimmed <= 100
            # Normal rotation keeping partial tail + incoming
            log_path.write_bytes(b"old1\nold2\n" * 8)
            assert relay.write(b"tail\n") is not None
            assert log_path.read_bytes().endswith(b"tail\n")
        finally:
            relay.close()

        sym_log = tmp_path / "sym.log"
        sym_log.symlink_to(tmp_path / "nowhere")
        assert append_bounded_log(sym_log, b"nope") is None

        # _cleanup_path across file, symlink, dir, missing
        f = tmp_path / "f"
        f.write_text("x")
        s = tmp_path / "s"
        s.symlink_to(f)
        d = tmp_path / "d"
        (d / "sub").mkdir(parents=True)
        (d / "sub" / "a").write_text("x")
        for p in (s, f, d, tmp_path / "missing"):
            _cleanup_path(str(p))
        assert not f.exists() and not s.is_symlink() and not d.exists()

        # parse_terminate_target / format / terminate_verified_pid / _open_verified_terminate_pidfd
        assert parse_terminate_target(42) == (42, None)
        assert parse_terminate_target("42:99") == (42, 99)
        assert format_terminate_target(42, 99) == "42:99"
        assert format_terminate_target(42, None) == "42"
        for bad in (True, 0, [], "abc", "1:x", "0:1"):
            with pytest.raises(ValueError):
                parse_terminate_target(bad)  # type: ignore[arg-type]
        assert terminate_verified_pid(os.getpid(), None) is False
        assert terminate_verified_pid(os.getpid(), 999999999) is False
        assert _open_verified_terminate_pidfd(99999999, 1) == -1
        assert _open_verified_terminate_pidfd(os.getpid(), 999999999) == -1

        victim = subprocess.Popen(["/bin/sleep", "30"])
        try:
            start = fwd_read_pid_starttime(victim.pid)
            assert start is not None
            pfd = _open_verified_terminate_pidfd(victim.pid, start)
            if pfd is not None and pfd >= 0:
                os.close(pfd)
            assert terminate_verified_pid(victim.pid, start) is True
            victim.wait(timeout=2.0)
        finally:
            if victim.poll() is None:
                victim.kill()
                victim.wait(timeout=2.0)

        # _wait_for_ready & _reap_unready_holder
        rr, rw = os.pipe()
        os.write(rw, b"OK\n")
        os.close(rw)
        alive_p = subprocess.Popen(["/bin/sleep", "30"])
        try:
            assert _wait_for_ready(rr, alive_p, 0.5) is True
            _reap_unready_holder(alive_p)
            assert alive_p.poll() is not None
        finally:
            os.close(rr)
            if alive_p.poll() is None:
                alive_p.kill()
                alive_p.wait(timeout=2.0)
        rr2, rw2 = os.pipe()
        os.close(rw2)
        assert _wait_for_ready(rr2, MagicMock(poll=lambda: None), 0.2) is False
        os.close(rr2)

        # _run_git_quarantine: missing snapshot, corrupt snapshot, real snapshot with new .git
        qlog = tmp_path / "q.log"
        _run_git_quarantine(str(tmp_path / "no-snap.json"), str(qlog))
        assert "snapshot missing" in qlog.read_text()
        bad_snap = tmp_path / "bad.json"
        bad_snap.write_text("{corrupt")
        _run_git_quarantine(str(bad_snap), str(qlog))
        assert not bad_snap.exists()
        assert "quarantine failed" in qlog.read_text()

        # Real snapshot detecting new .git entry
        from bui.core.git_protect import GitProtectionSnapshot, write_git_snapshot_file

        work = tmp_path / "work"
        work.mkdir()
        snap_data = GitProtectionSnapshot(rw_roots=(work,), known_git_entries=frozenset())
        (work / ".git").mkdir()
        real_snap = write_git_snapshot_file(snap_data)
        _run_git_quarantine(str(real_snap), str(qlog))
        assert not real_snap.exists()
        assert "Quarantined new .git" in qlog.read_text()

        # _wait_for_pidfd and _wait_for_pid_poll
        short = subprocess.Popen(["/bin/sleep", "0.05"])
        if hasattr(os, "pidfd_open"):
            _wait_for_pidfd(os.pidfd_open(short.pid, 0))
        short.wait(timeout=2.0)
        short2 = subprocess.Popen(["/bin/sleep", "0.05"])
        r2 = threading.Thread(target=short2.wait, daemon=True)
        r2.start()
        _wait_for_pid_poll(short2.pid)
        r2.join(timeout=2.0)

        # _relay_log_and_wait (poll fallback)
        p_r, p_w = os.pipe()
        os.write(p_w, b"hello-relay\n")
        os.close(p_w)
        rlog = tmp_path / "rlog.log"
        short3 = subprocess.Popen(["/bin/sleep", "0.05"])
        r3 = threading.Thread(target=short3.wait, daemon=True)
        r3.start()
        _relay_log_and_wait(
            pid=short3.pid, watch_pidfd=None, log_pipe_fd=p_r, log_path=str(rlog), max_log_bytes=4096
        )
        r3.join(timeout=2.0)
        assert b"hello-relay\n" in rlog.read_bytes()

        # In-process detach_holder.main()
        m_r, m_w = os.pipe()
        os.write(m_w, b"from-main\n")
        os.close(m_w)
        m_log = tmp_path / "main.log"
        m_clean = tmp_path / "mclean"
        m_clean.write_text("bye")
        m_child = subprocess.Popen(["/bin/sleep", "0.05"])
        m_reap = threading.Thread(target=m_child.wait, daemon=True)
        m_reap.start()
        m_helper = subprocess.Popen(["/bin/sleep", "30"])
        try:
            hstart = fwd_read_pid_starttime(m_helper.pid)
            assert detach_holder_main([
                "--pid", str(m_child.pid),
                "--log-pipe-fd", str(m_r),
                "--log-path", str(m_log),
                "--cleanup", str(m_clean),
                "--terminate-pid", format_terminate_target(m_helper.pid, hstart),
                "--min-exit-log-seconds", "0",
            ]) == 0
            m_reap.join(timeout=2.0)
            m_helper.wait(timeout=2.0)
            assert not m_clean.exists()
            text = m_log.read_text()
            assert "from-main" in text and "Detached sandbox" in text
        finally:
            if m_helper.poll() is None:
                m_helper.kill()
                m_helper.wait(timeout=2.0)

        # Real python3 -I spawn_detach_holder end-to-end
        e_child = subprocess.Popen(["/bin/sleep", "0.15"])
        e_helper = subprocess.Popen(["/bin/sleep", "30"])
        e_r, e_w = os.pipe()
        e_clean = tmp_path / "eclean"
        e_clean.write_text("x")
        e_log = tmp_path / "e.log"
        try:
            from bui.core.runtime.registry import read_pid_starttime

            e_helper_start = read_pid_starttime(e_helper.pid)
            assert e_helper_start is not None
            holder = spawn_detach_holder(
                e_child.pid,
                hold_fds=(e_w,),
                cleanup_paths=(str(e_clean),),
                terminate_pids=(format_terminate_target(e_helper.pid, e_helper_start),),
                log_path=e_log,
            )
            os.close(e_w)
            assert holder is not None
            assert holder.wait(timeout=3.0) == 0
            e_child.wait(timeout=2.0)
            e_helper.wait(timeout=2.0)
            # Holder closed its copy of e_w -> EOF on e_r
            assert os.read(e_r, 1) == b""
            assert not e_clean.exists()
            assert "Detached sandbox" in e_log.read_text()
        finally:
            os.close(e_r)
            if e_helper.poll() is None:
                e_helper.kill()
                e_helper.wait(timeout=2.0)

    def test_extra_process_runner_and_detach_holder_branches(self, tmp_path: Path) -> None:
        # _BoundedLogRelay lock failure (symlinked lock file)
        sym_lock_log = tmp_path / "sym-lock.log"
        (tmp_path / ".sym-lock.log.lock").symlink_to(tmp_path / "nope")
        assert append_bounded_log(sym_lock_log, b"blocked\n") is None

        # _relay_log_and_wait with real watch_pidfd
        if hasattr(os, "pidfd_open"):
            pr, pw = os.pipe()
            os.write(pw, b"pidfd-relay\n")
            os.close(pw)
            plog = tmp_path / "pidfd.log"
            pchild = subprocess.Popen(["/bin/sleep", "0.05"])
            pfd = os.pidfd_open(pchild.pid, 0)
            try:
                _relay_log_and_wait(
                    pid=pchild.pid,
                    watch_pidfd=pfd,
                    log_pipe_fd=pr,
                    log_path=str(plog),
                    max_log_bytes=4096,
                )
            finally:
                pchild.wait(timeout=2.0)
            assert b"pidfd-relay\n" in plog.read_bytes()

        # spawn_detach_holder early-return and error paths
        assert spawn_detach_holder(os.getpid()) is None
        assert spawn_detach_holder(os.getpid(), terminate_pids=("invalid", "99999999:1")) is None
        with patch("bui.core.runtime.detach_holder.os.pipe", side_effect=OSError("no fds")):
            assert spawn_detach_holder(os.getpid(), cleanup_paths=(str(tmp_path / "x"),)) is None
        with patch("bui.core.runtime.detach_holder.subprocess.Popen", side_effect=OSError("no exec")):
            assert spawn_detach_holder(os.getpid(), cleanup_paths=(str(tmp_path / "x"),)) is None

        # detach_holder_main with --watch-pidfd, --hold-fd, --terminate-pidfd, --ready-fd
        if hasattr(os, "pidfd_open"):
            hr, hw = os.pipe()
            rr, rw = os.pipe()
            wc = subprocess.Popen(["/bin/sleep", "0.05"])
            tc = subprocess.Popen(["/bin/sleep", "30"])
            try:
                assert detach_holder_main([
                    "--pid", str(wc.pid),
                    "--watch-pidfd", str(os.pidfd_open(wc.pid, 0)),
                    "--hold-fd", str(hw),
                    "--terminate-pidfd", str(os.pidfd_open(tc.pid, 0)),
                    "--ready-fd", str(rw),
                ]) == 0
                assert os.read(rr, 16).startswith(b"OK")
                assert os.read(hr, 1) == b""
                wc.wait(timeout=2.0)
                tc.wait(timeout=2.0)
            finally:
                os.close(hr)
                os.close(rr)
                if tc.poll() is None:
                    tc.kill()
                    tc.wait(timeout=2.0)

        # _run_with_pty KeyboardInterrupt cleanup (SIGTERM path) + _run_without_pty SIGKILL path
        import select as _real_select_mod

        real_select = _real_select_mod.select
        fired = [False]

        def _one_shot_ki(*args, **kwargs):
            if not fired[0]:
                fired[0] = True
                raise KeyboardInterrupt()
            return real_select(*args, **kwargs)

        with patch("bui.core.process_runner.select.select", side_effect=_one_shot_ki):
            rc = _run_with_pty(["/bin/sleep", "30"])
            assert rc != 0

        stubborn_py = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"
        real_wait = subprocess.Popen.wait

        def _fake_wait(self_proc, timeout=None):
            if not getattr(self_proc, "_ki_raised", False):
                self_proc._ki_raised = True
                raise KeyboardInterrupt()
            return real_wait(self_proc, timeout=0.05 if timeout else timeout)

        with patch.object(subprocess.Popen, "wait", _fake_wait):
            assert _run_without_pty([sys.executable, "-c", stubborn_py]) == 130

        # _run_detached terminate_pids helper paths + on_cleanup_handoff
        h1 = subprocess.Popen(["/bin/sleep", "30"])
        handed: list[bool] = []
        try:
            start1 = fwd_read_pid_starttime(h1.pid)
            with patch("bui.core.process_runner.subprocess.Popen", side_effect=OSError("fail")):
                assert _run_detached(
                    ["/bin/true"],
                    terminate_pids=("bad", f"{h1.pid}:{start1}"),
                    log_path=tmp_path / "term.log",
                ) == 1
            h1.wait(timeout=2.0)
        finally:
            if h1.poll() is None:
                h1.kill()
                h1.wait(timeout=2.0)
        c1 = tmp_path / "handoff-clean"
        c1.write_text("x")
        assert _run_detached(
            ["/bin/true"],
            cleanup_paths=(str(c1),),
            on_cleanup_handoff=lambda: handed.append(True),
        ) == 0
        assert handed == [True]
