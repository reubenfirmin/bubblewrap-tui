#!/usr/bin/env python3
"""Packaged rootless pasta bootstrap executed inside pasta's user+net namespace (#344).

Replaces generated per-launch ``wrapper.sh`` and ``audit-wrapper.sh`` shell
scripts with one installed Python module driven by a private ``0600`` JSON
launch plan (``--config launch.json``) that is validated and unlinked
immediately after reading.

Pure Python stdlib only so it runs reliably under ``<abs-python> -I`` from any
installed wheel or virtual environment without mutating ``sys.path``.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

KILLSWITCH_CHAIN = "BUI_KILLSWITCH"
DNS_ALLOW_CHAIN = "BUI_DNS_ALLOW"
DNS_DENY_CHAIN = "BUI_DNS_DENY"
MAX_PLAN_BYTES = 2 * 1024 * 1024  # 2 MiB defensive cap
SECCOMP_FD = 8
SECRETS_FD = 9


class BootstrapError(RuntimeError):
    """Raised when bootstrap validation or namespace setup must fail closed."""


def _validate_nonempty_str(val: Any, label: str, *, forbid_newlines: bool = False) -> str:
    if not isinstance(val, str) or not val:
        raise BootstrapError(f"Invalid launch plan field {label!r}: expected non-empty string")
    if "\x00" in val:
        raise BootstrapError(f"Invalid launch plan field {label!r}: contains NUL byte")
    if forbid_newlines and ("\n" in val or "\r" in val):
        raise BootstrapError(f"Invalid launch plan field {label!r}: contains newline")
    return val


def _validate_optional_str(val: Any, label: str) -> str | None:
    if val is None:
        return None
    return _validate_nonempty_str(val, label)


def _validate_str_list(val: Any, label: str, *, allow_empty: bool = False, forbid_newlines: bool = False) -> list[str]:
    if not isinstance(val, list):
        raise BootstrapError(f"Invalid launch plan field {label!r}: expected list")
    if not allow_empty and not val:
        raise BootstrapError(f"Invalid launch plan field {label!r}: must not be empty")
    out: list[str] = []
    for idx, item in enumerate(val):
        if not isinstance(item, str) or "\x00" in item:
            raise BootstrapError(f"Invalid launch plan element {label}[{idx}]")
        if forbid_newlines and ("\n" in item or "\r" in item):
            raise BootstrapError(f"Invalid launch plan element {label}[{idx}]: contains newline")
        out.append(item)
    return out


def validate_launch_plan(data: Any) -> dict[str, Any]:
    """Strictly validate a parsed ``launch.json`` object before acting on any field."""
    if not isinstance(data, dict):
        raise BootstrapError("Launch plan must be a JSON object")
    if data.get("schema_version") != 1:
        raise BootstrapError(f"Unsupported launch plan schema_version: {data.get('schema_version')!r}")
    mode = data.get("mode")
    if mode not in ("filter", "audit"):
        raise BootstrapError(f"Invalid launch plan mode: {mode!r}")

    exec_argv = _validate_str_list(data.get("exec_argv"), "exec_argv", allow_empty=False)
    if not exec_argv[0]:
        raise BootstrapError("Invalid launch plan exec_argv[0]: empty executable")

    fw_raw = data.get("firewall")
    firewall: dict[str, Any] | None = None
    if fw_raw is not None:
        if not isinstance(fw_raw, dict):
            raise BootstrapError("Invalid launch plan field 'firewall': expected object")
        ipt = _validate_nonempty_str(fw_raw.get("iptables_path"), "firewall.iptables_path", forbid_newlines=True)
        ip6t = _validate_optional_str(fw_raw.get("ip6tables_path"), "firewall.ip6tables_path")
        if ip6t is not None and ("\n" in ip6t or "\r" in ip6t):
            raise BootstrapError("Invalid launch plan field 'firewall.ip6tables_path': contains newline")
        is_mc = bool(fw_raw.get("is_multicall", False))
        v4_mc = (
            bool(fw_raw["v4_is_multicall"])
            if "v4_is_multicall" in fw_raw
            else (True if "multi" in os.path.basename(ipt) else (False if (ip6t and "multi" in os.path.basename(ip6t)) else is_mc))
        )
        v6_mc = (
            bool(fw_raw["v6_is_multicall"])
            if "v6_is_multicall" in fw_raw
            else (
                False
                if not ip6t
                else (True if "multi" in os.path.basename(ip6t) else (False if "multi" in os.path.basename(ipt) else is_mc))
            )
        )
        v4_raw = fw_raw.get("v4_rules", [])
        v6_raw = fw_raw.get("v6_rules", [])
        if not isinstance(v4_raw, list) or not isinstance(v6_raw, list):
            raise BootstrapError("Invalid launch plan firewall rule lists")
        v4_rules = [
            _validate_str_list(r, f"firewall.v4_rules[{i}]", allow_empty=False, forbid_newlines=True)
            for i, r in enumerate(v4_raw)
        ]
        v6_rules = [
            _validate_str_list(r, f"firewall.v6_rules[{i}]", allow_empty=False, forbid_newlines=True)
            for i, r in enumerate(v6_raw)
        ]
        firewall = {
            "iptables_path": ipt,
            "ip6tables_path": ip6t,
            "is_multicall": is_mc,
            "v4_is_multicall": v4_mc,
            "v6_is_multicall": v6_mc,
            "v4_rules": v4_rules,
            "v6_rules": v6_rules,
            "create_dns_allow_chain": bool(fw_raw.get("create_dns_allow_chain", False)),
            "create_dns_deny_chain": bool(fw_raw.get("create_dns_deny_chain", False)),
        }

    dns_raw = data.get("dns_proxy")
    dns_proxy: dict[str, Any] | None = None
    if dns_raw is not None:
        if not isinstance(dns_raw, dict):
            raise BootstrapError("Invalid launch plan field 'dns_proxy': expected object")
        timeout = dns_raw.get("ready_timeout_seconds", 5.0)
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise BootstrapError("Invalid dns_proxy.ready_timeout_seconds")
        dns_proxy = {
            "python_executable": _validate_nonempty_str(dns_raw.get("python_executable"), "dns_proxy.python_executable"),
            "script_path": _validate_nonempty_str(dns_raw.get("script_path"), "dns_proxy.script_path"),
            "config_path": _validate_nonempty_str(dns_raw.get("config_path"), "dns_proxy.config_path"),
            "ready_path": _validate_nonempty_str(dns_raw.get("ready_path"), "dns_proxy.ready_path"),
            "pid_path": _validate_optional_str(dns_raw.get("pid_path"), "dns_proxy.pid_path"),
            "ready_timeout_seconds": float(timeout),
        }

    ctrl_raw = data.get("control_server")
    control_server: dict[str, Any] | None = None
    if ctrl_raw is not None:
        if not isinstance(ctrl_raw, dict):
            raise BootstrapError("Invalid launch plan field 'control_server': expected object")
        ctrl_timeout = ctrl_raw.get("ready_timeout_seconds", 5.0)
        if not isinstance(ctrl_timeout, (int, float)) or isinstance(ctrl_timeout, bool) or ctrl_timeout <= 0:
            raise BootstrapError("Invalid control_server.ready_timeout_seconds")
        control_server = {
            "python_executable": _validate_nonempty_str(
                ctrl_raw.get("python_executable"), "control_server.python_executable"
            ),
            "script_path": _validate_nonempty_str(
                ctrl_raw.get("script_path"), "control_server.script_path"
            ),
            "args": _validate_str_list(ctrl_raw.get("args", []), "control_server.args", allow_empty=True),
            "ready_path": _validate_optional_str(ctrl_raw.get("ready_path"), "control_server.ready_path"),
            "ready_timeout_seconds": float(ctrl_timeout),
        }

    restore_umask = data.get("restore_umask")
    if restore_umask is not None:
        if not isinstance(restore_umask, int) or isinstance(restore_umask, bool) or not (0 <= restore_umask <= 0o777):
            raise BootstrapError(f"Invalid restore_umask: {restore_umask!r}")

    restore_fsize_soft = data.get("restore_fsize_soft")
    if restore_fsize_soft is not None:
        if (
            not isinstance(restore_fsize_soft, int)
            or isinstance(restore_fsize_soft, bool)
            or restore_fsize_soft < -1
        ):
            raise BootstrapError(f"Invalid restore_fsize_soft: {restore_fsize_soft!r}")

    return {
        "schema_version": 1,
        "mode": mode,
        "firewall": firewall,
        "dns_proxy": dns_proxy,
        "control_server": control_server,
        "seccomp_filter_path": _validate_optional_str(data.get("seccomp_filter_path"), "seccomp_filter_path"),
        "secrets_file_path": _validate_optional_str(data.get("secrets_file_path"), "secrets_file_path"),
        "cgroup_payload": bool(data.get("cgroup_payload", False)),
        "restore_sigint": bool(data.get("restore_sigint", False)),
        "restore_umask": restore_umask,
        "restore_fsize_soft": restore_fsize_soft,
        "exec_argv": exec_argv,
    }


def load_launch_plan(config_path: Path, *, unlink: bool = True) -> dict[str, Any]:
    """Verify private ownership/mode on ``config_path``, read JSON, unlink it, and validate."""
    my_uid = os.getuid()
    parent = config_path.parent
    try:
        pst = os.lstat(parent)
    except OSError as e:
        raise BootstrapError(f"Cannot inspect launch plan directory {parent}: {e}") from e
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise BootstrapError(f"Refusing non-directory or symlinked launch plan directory: {parent}")
    if pst.st_uid != my_uid:
        raise BootstrapError(f"Refusing launch plan directory owned by uid {pst.st_uid} (expected {my_uid})")
    if (stat.S_IMODE(pst.st_mode) & 0o077) != 0:
        raise BootstrapError(
            f"Refusing launch plan directory with permissive mode {oct(stat.S_IMODE(pst.st_mode))}: {parent}"
        )

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(str(config_path), flags)
    except OSError as e:
        raise BootstrapError(f"Cannot open launch plan {config_path}: {e}") from e

    raw: bytes
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BootstrapError(f"Refusing non-regular launch plan: {config_path}")
        if st.st_uid != my_uid:
            raise BootstrapError(f"Refusing launch plan owned by uid {st.st_uid} (expected {my_uid})")
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise BootstrapError(
                f"Refusing launch plan with permissive mode {oct(stat.S_IMODE(st.st_mode))}: {config_path}"
            )
        if st.st_size > MAX_PLAN_BYTES:
            raise BootstrapError(f"Launch plan exceeds {MAX_PLAN_BYTES} bytes: {config_path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > MAX_PLAN_BYTES:
                raise BootstrapError(f"Launch plan exceeds {MAX_PLAN_BYTES} bytes: {config_path}")
            chunks.append(buf)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    if unlink:
        try:
            os.unlink(config_path)
        except FileNotFoundError:
            pass
        except OSError as e:
            raise BootstrapError(f"Failed to unlink launch plan {config_path}: {e}") from e

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise BootstrapError(f"Malformed launch plan JSON: {e}") from e

    return validate_launch_plan(parsed)


def _ipt_restore_cmd(tool_path: str, *, ipv6: bool, is_multicall: bool) -> list[str] | None:
    restore_name = "ip6tables-restore" if ipv6 else "iptables-restore"
    if is_multicall:
        return [tool_path, restore_name, "-w", "5"]
    sibling = Path(tool_path).with_name(restore_name)
    if sibling.exists():
        return [str(sibling), "-w", "5"]
    found = shutil.which(restore_name)
    return [found, "-w", "5"] if found else None


def _ipt_base_cmd(tool_path: str, *, ipv6: bool, is_multicall: bool) -> list[str]:
    tool_name = "ip6tables" if ipv6 else "iptables"
    base = [tool_path, tool_name] if is_multicall else [tool_path]
    return [*base, "-w", "5"]


def build_restore_ruleset(
    rules: list[list[str]],
    *,
    include_dns_allow_chain: bool = False,
    include_dns_deny_chain: bool = False,
) -> str | None:
    """Build an atomic ``iptables-restore`` / ``ip6tables-restore`` payload.

    Returns ``None`` if any token contains whitespace (triggering safe argv fallback).
    """
    need_dns_chain = include_dns_allow_chain or any(DNS_ALLOW_CHAIN in r for r in rules)
    need_deny_chain = include_dns_deny_chain or any(DNS_DENY_CHAIN in r for r in rules)
    lines = [
        "*filter",
        ":INPUT ACCEPT [0:0]",
        ":FORWARD ACCEPT [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        f":{KILLSWITCH_CHAIN} - [0:0]",
    ]
    if need_dns_chain:
        lines.append(f":{DNS_ALLOW_CHAIN} - [0:0]")
    if need_deny_chain:
        lines.append(f":{DNS_DENY_CHAIN} - [0:0]")
    for rule in rules:
        if any(any(ch.isspace() for ch in tok) for tok in rule):
            return None
        lines.append(" ".join(rule))
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def _apply_family_firewall(
    tool_path: str,
    rules: list[list[str]],
    *,
    ipv6: bool,
    is_multicall: bool,
    create_dns_allow_chain: bool,
    create_dns_deny_chain: bool = False,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> None:
    if not rules:
        return

    ruleset = build_restore_ruleset(
        rules,
        include_dns_allow_chain=create_dns_allow_chain,
        include_dns_deny_chain=create_dns_deny_chain,
    )
    restore_cmd = _ipt_restore_cmd(tool_path, ipv6=ipv6, is_multicall=is_multicall)
    if ruleset is not None and restore_cmd is not None:
        try:
            res = run_fn(
                restore_cmd,
                input=ruleset.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=False,
            )
        except FileNotFoundError:
            res = None
        if res is not None:
            if res.returncode == 0:
                return
            err = (res.stderr or b"").decode("utf-8", errors="replace").strip()
            raise BootstrapError(
                f"{restore_cmd[0]} failed (exit {res.returncode}): {err}"
            )

    # Fail-closed per-rule fallback when *-restore is unavailable
    base = _ipt_base_cmd(tool_path, ipv6=ipv6, is_multicall=is_multicall)

    def _run_ipt(args: list[str], *, check: bool = True) -> None:
        res = run_fn(
            [*base, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
        )
        if check and res.returncode != 0:
            err = (res.stderr or b"").decode("utf-8", errors="replace").strip()
            raise BootstrapError(f"{' '.join(base)} {' '.join(args)} failed (exit {res.returncode}): {err}")

    _run_ipt(["-P", "OUTPUT", "DROP"])
    _run_ipt(["-N", KILLSWITCH_CHAIN], check=False)
    _run_ipt(["-F", KILLSWITCH_CHAIN])
    need_dns_chain = create_dns_allow_chain or any(DNS_ALLOW_CHAIN in r for r in rules)
    if need_dns_chain:
        _run_ipt(["-N", DNS_ALLOW_CHAIN], check=False)
        _run_ipt(["-F", DNS_ALLOW_CHAIN])
    need_deny_chain = create_dns_deny_chain or any(DNS_DENY_CHAIN in r for r in rules)
    if need_deny_chain:
        _run_ipt(["-N", DNS_DENY_CHAIN], check=False)
        _run_ipt(["-F", DNS_DENY_CHAIN])
    for rule in rules:
        _run_ipt(rule)
    _run_ipt(["-P", "OUTPUT", "ACCEPT"])


def apply_firewall_plan(
    fw_plan: dict[str, Any],
    *,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> None:
    """Apply structured IPv4 and IPv6 firewall rules atomically (fail-closed, per-family multicall, #385)."""
    ipt = fw_plan["iptables_path"]
    ip6t = fw_plan.get("ip6tables_path")
    legacy_mc = bool(fw_plan.get("is_multicall", False))
    v4_hint = bool(ipt and "multi" in os.path.basename(ipt))
    v6_hint = bool(ip6t and "multi" in os.path.basename(ip6t))
    if "v4_is_multicall" in fw_plan:
        v4_mc = bool(fw_plan["v4_is_multicall"])
    else:
        v4_mc = v4_hint if (v4_hint or v6_hint) else legacy_mc
    if "v6_is_multicall" in fw_plan:
        v6_mc = bool(fw_plan["v6_is_multicall"])
    else:
        v6_mc = v6_hint if (v4_hint or v6_hint) else legacy_mc
    create_dns = bool(fw_plan.get("create_dns_allow_chain", False))
    create_deny = bool(fw_plan.get("create_dns_deny_chain", False))
    v4_rules = fw_plan.get("v4_rules") or []
    v6_rules = fw_plan.get("v6_rules") or []
    if v4_rules:
        _apply_family_firewall(
            ipt,
            v4_rules,
            ipv6=False,
            is_multicall=v4_mc,
            create_dns_allow_chain=create_dns,
            create_dns_deny_chain=create_deny,
            run_fn=run_fn,
        )
    if ip6t and v6_rules:
        _apply_family_firewall(
            ip6t,
            v6_rules,
            ipv6=True,
            is_multicall=v6_mc,
            create_dns_allow_chain=create_dns,
            create_dns_deny_chain=create_deny,
            run_fn=run_fn,
        )


def _read_pid_starttime(pid: int) -> int | None:
    if pid <= 0:
        return None
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    fields = stat_text[rparen + 2 :].split()
    if len(fields) > 19 and fields[19].isdigit():
        return int(fields[19])
    return None


def _write_pid_file_atomic(pid_path: Path, pid: int) -> None:
    start = _read_pid_starttime(pid)
    content = f"{pid}:{start}\n" if start is not None else f"{pid}\n"
    tmp_path = pid_path.parent / f".{pid_path.name}.{os.getpid()}.tmp"
    flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.replace(tmp_path, pid_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _terminate_helpers(procs: list[subprocess.Popen[Any]]) -> None:
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    deadline = time.monotonic() + 0.5
    for proc in procs:
        if proc.poll() is None:
            rem = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=0.5)
                except (OSError, subprocess.SubprocessError):
                    pass


def start_dns_proxy(
    dns_plan: dict[str, Any],
    spawned_procs: list[subprocess.Popen[Any]],
    *,
    popen_fn: Callable[..., subprocess.Popen[Any]] = subprocess.Popen,
) -> subprocess.Popen[Any]:
    """Start ``dns_proxy_script.py`` in its own session and wait for its ready marker."""
    cmd = [
        dns_plan["python_executable"],
        "-I",
        dns_plan["script_path"],
        "--config",
        dns_plan["config_path"],
        "--ready-file",
        dns_plan["ready_path"],
        "--daemon",
    ]
    ready_path = Path(dns_plan["ready_path"])
    try:
        ready_path.unlink(missing_ok=True)
    except OSError:
        pass

    proc = popen_fn(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        start_new_session=True,
    )
    spawned_procs.append(proc)

    pid_path_str = dns_plan.get("pid_path")
    if pid_path_str:
        _write_pid_file_atomic(Path(pid_path_str), proc.pid)

    timeout = float(dns_plan.get("ready_timeout_seconds", 5.0))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready_path.is_file():
            return proc
        rc = proc.poll()
        if rc is not None:
            raise BootstrapError(f"DNS proxy exited before ready (exit {rc})")
        time.sleep(0.01)

    if ready_path.is_file():
        return proc
    raise BootstrapError(f"DNS proxy failed to become ready within {timeout:.1f}s")


def start_control_server(
    ctrl_plan: dict[str, Any],
    spawned_procs: list[subprocess.Popen[Any]],
    *,
    watch_pid: int | None = None,
    popen_fn: Callable[..., subprocess.Popen[Any]] = subprocess.Popen,
) -> subprocess.Popen[Any]:
    """Start ``control_server.py`` detached in its own session and verify readiness (#365)."""
    effective_watch = os.getpid() if watch_pid is None else int(watch_pid)
    ready_path_str = ctrl_plan.get("ready_path")
    ready_path = Path(ready_path_str) if isinstance(ready_path_str, str) and ready_path_str else None
    if ready_path is not None:
        try:
            ready_path.unlink(missing_ok=True)
        except OSError:
            pass

    cmd = [
        ctrl_plan["python_executable"],
        "-I",
        ctrl_plan["script_path"],
        "--watch-pid",
        str(effective_watch),
        *ctrl_plan["args"],
    ]
    proc = popen_fn(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    spawned_procs.append(proc)

    if ready_path is None:
        return proc

    timeout = float(ctrl_plan.get("ready_timeout_seconds", 5.0))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready_path.is_file():
            return proc
        rc = proc.poll()
        if rc is not None:
            raise BootstrapError(f"control_server exited before ready (exit {rc})")
        time.sleep(0.01)

    if ready_path.is_file():
        return proc
    raise BootstrapError(f"control_server failed to become ready within {timeout:.1f}s")


def attach_inherited_fd(file_path: str, target_fd: int) -> None:
    """Open regular non-symlink ``file_path`` read-only and dup it onto ``target_fd``."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError as e:
        raise BootstrapError(f"Cannot open FD {target_fd} input {file_path}: {e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BootstrapError(f"Refusing non-regular FD {target_fd} input: {file_path}")
        if fd != target_fd:
            os.dup2(fd, target_fd)
            os.close(fd)
            fd = -1
        os.set_inheritable(target_fd, True)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def move_to_payload_cgroup(*, cgroup_root: Path = Path("/sys/fs/cgroup")) -> None:
    """Place this process into a delegated ``payload`` child cgroup when writable (#192)."""
    try:
        cg_text = Path("/proc/self/cgroup").read_text(encoding="utf-8")
    except OSError:
        return
    cg_rel = ""
    for line in cg_text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0":
            cg_rel = parts[2].strip()
            break
    if not cg_rel or not cg_rel.startswith("/"):
        return
    parent_cg = cgroup_root / cg_rel.lstrip("/")
    if not os.access(parent_cg, os.W_OK):
        return
    payload_cg = parent_cg / "payload"
    try:
        payload_cg.mkdir(exist_ok=True)
    except OSError:
        return
    try:
        (payload_cg / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="utf-8")
    except OSError:
        try:
            payload_cg.rmdir()
        except OSError:
            pass
        print(
            "[bui-bootstrap] warning: failed to move payload into delegated child cgroup; "
            "pause will avoid freezing control_server",
            file=sys.stderr,
        )


def restore_audit_limits(
    restore_umask: int | None,
    restore_fsize_soft: int | None,
    *,
    restore_sigxfsz: bool = False,
) -> None:
    """Restore original umask, SIGXFSZ, and RLIMIT_FSIZE before exec'ing bwrap in Audit mode (#385)."""
    if restore_umask is not None:
        os.umask(restore_umask)
    if restore_sigxfsz or restore_fsize_soft is not None:
        try:
            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
    if restore_fsize_soft is not None:
        try:
            _cur_soft, cur_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
            if restore_fsize_soft < 0:
                target_soft = cur_hard if cur_hard != resource.RLIM_INFINITY else resource.RLIM_INFINITY
            elif cur_hard != resource.RLIM_INFINITY:
                target_soft = min(restore_fsize_soft, cur_hard)
            else:
                target_soft = restore_fsize_soft
            resource.setrlimit(resource.RLIMIT_FSIZE, (target_soft, cur_hard))
        except (OSError, ValueError):
            pass


def run_bootstrap(
    plan: dict[str, Any],
    *,
    exec_fn: Callable[[str, list[str]], None] = os.execvp,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
    popen_fn: Callable[..., subprocess.Popen[Any]] = subprocess.Popen,
) -> None:
    """Execute all configured bootstrap stages and ``exec`` the final command array."""
    spawned_procs: list[subprocess.Popen[Any]] = []
    opened_fds: list[int] = []
    stage = "init"
    try:
        fw_plan = plan.get("firewall")
        if fw_plan is not None:
            stage = "firewall"
            apply_firewall_plan(fw_plan, run_fn=run_fn)

        dns_plan = plan.get("dns_proxy")
        if dns_plan is not None:
            stage = "dns_proxy"
            start_dns_proxy(dns_plan, spawned_procs, popen_fn=popen_fn)

        ctrl_plan = plan.get("control_server")
        if ctrl_plan is not None:
            stage = "control_server"
            start_control_server(ctrl_plan, spawned_procs, popen_fn=popen_fn)

        seccomp_path = plan.get("seccomp_filter_path")
        if seccomp_path is not None:
            stage = "seccomp"
            attach_inherited_fd(seccomp_path, SECCOMP_FD)
            opened_fds.append(SECCOMP_FD)

        secrets_path = plan.get("secrets_file_path")
        if secrets_path is not None:
            stage = "secrets"
            attach_inherited_fd(secrets_path, SECRETS_FD)
            opened_fds.append(SECRETS_FD)

        if plan.get("cgroup_payload"):
            stage = "cgroup_payload"
            move_to_payload_cgroup()

        restore_umask = plan.get("restore_umask")
        restore_fsize = plan.get("restore_fsize_soft")
        is_audit_mode = plan.get("mode") == "audit"
        if is_audit_mode or restore_umask is not None or restore_fsize is not None:
            stage = "audit_limits"
            restore_audit_limits(restore_umask, restore_fsize, restore_sigxfsz=is_audit_mode)

        if plan.get("restore_sigint"):
            stage = "sigint"
            signal.signal(signal.SIGINT, signal.SIG_DFL)

        stage = "exec"
        exec_argv: list[str] = list(plan["exec_argv"])
        exec_fn(exec_argv[0], exec_argv)
    except BaseException as e:
        _terminate_helpers(spawned_procs)
        for fd in opened_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        if isinstance(e, BootstrapError):
            raise BootstrapError(f"failed during {stage}: {e}") from e
        raise BootstrapError(f"failed during {stage}: {e}") from e


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="bui packaged pasta namespace bootstrap")
    parser.add_argument("--config", required=True, help="Private 0600 JSON launch plan path")
    args = parser.parse_args(argv)
    try:
        plan = load_launch_plan(Path(args.config), unlink=True)
        run_bootstrap(plan)
    except BootstrapError as e:
        print(f"[bui-bootstrap] {e}", file=sys.stderr)
        raise SystemExit(1) from e


if __name__ == "__main__":
    main()
