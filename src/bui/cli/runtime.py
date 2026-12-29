"""CLI handlers for ``bui ps``, ``bui top``, ``bui pause|resume|kill``, and ``bui shell``."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

from bui.core.fileutils import sanitize_terminal_text
from bui.core.runtime import (
    CpuRateTracker,
    RuntimeControlError,
    format_bytes,
    format_cpu_percent,
    format_cpu_usec,
    get_running_instances_for,
    inspect_all_running,
    kill_instance,
    kill_pid_in_instance,
    pause_instance,
    render_process_tree,
    resume_instance,
)


def _print_ps_table(snapshots, *, show_tree: bool = False) -> None:
    """Render running sandbox snapshots as a clean aligned table."""
    if not snapshots:
        print("No running compartments")
        return

    header = (
        f"{'ID':<10} {'COMPARTMENT':<16} {'STATUS':<8} {'PROCS':>5} "
        f"{'MEMORY':>10} {'CPU':>8} {'NET':<8} COMMAND"
    )
    print(header)
    print("-" * len(header))
    for snap in snapshots:
        inst = snap.instance
        comp = sanitize_terminal_text(inst.compartment or "-")[:16]
        cmd_str = sanitize_terminal_text(" ".join(inst.command))
        cpu_col = (
            format_cpu_percent(snap.cpu_percent)
            if snap.cpu_percent is not None
            else format_cpu_usec(snap.cpu_usage_usec)
        )
        print(
            f"{inst.instance_id:<10} {comp:<16} {snap.status:<8} {len(snap.processes):>5} "
            f"{format_bytes(snap.memory_bytes):>10} {cpu_col:>8} "
            f"{inst.network_mode:<8} {cmd_str}"
        )
        if show_tree and snap.process_tree:
            for line in render_process_tree(snap.process_tree, indent="  "):
                print(line)


def handle_ps_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> None:
    """Handle ``bui ps [--tree] [--json]``."""
    parser = argparse.ArgumentParser(prog="bui ps", description="List running compartments.")
    parser.add_argument("--tree", "-t", action="store_true", help="Show host+inner process tree")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")
    args = parser.parse_args(argv)

    snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root, cgroup_root=cgroup_root)
    if args.as_json:
        print(json.dumps([s.to_dict() for s in snapshots], indent=2))
        return
    _print_ps_table(snapshots, show_tree=args.tree)


def handle_top_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> None:
    """Handle ``bui top [--interval N] [--once] [--json]``."""
    parser = argparse.ArgumentParser(prog="bui top", description="Live resource monitor for running compartments.")
    parser.add_argument("--interval", "-n", type=float, default=1.0, help="Refresh interval in seconds")
    parser.add_argument("--once", action="store_true", help="Print a single snapshot and exit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON (implies --once)")
    args = parser.parse_args(argv)

    if args.as_json:
        snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root, cgroup_root=cgroup_root)
        print(json.dumps([s.to_dict() for s in snapshots], indent=2))
        return

    tracker = CpuRateTracker()
    try:
        while True:
            snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root, cgroup_root=cgroup_root)
            tracker.apply_to_snapshots(snapshots)
            if not args.once and sys.stdout.isatty():
                sys.stdout.write("\x1b[2J\x1b[H")
            _print_ps_table(snapshots, show_tree=True)
            sys.stdout.flush()
            if args.once:
                break
            time.sleep(max(0.1, args.interval))
    except KeyboardInterrupt:
        pass


def handle_lifecycle_command(
    action: str,
    argv: list[str],
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> None:
    """Handle ``bui pause|resume|kill <target>``."""
    parser = argparse.ArgumentParser(prog=f"bui {action}", description=f"{action.capitalize()} a running compartment.")
    parser.add_argument("target", help="Compartment name or running instance ID")
    if action == "kill":
        parser.add_argument("--pid", type=int, default=None, help="Kill a single host PID inside the compartment")
        parser.add_argument("--force", "-9", action="store_true", help="Send SIGKILL (with --pid)")
    args = parser.parse_args(argv)

    matches = get_running_instances_for(
        args.target,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=cgroup_root,
    )
    if not matches:
        print(f"Error: No running compartment found matching '{args.target}'", file=sys.stderr)
        sys.exit(1)

    try:
        if action == "pause":
            for inst in matches:
                method = pause_instance(
                    inst,
                    running_dir=running_dir,
                    proc_root=proc_root,
                    cgroup_root=cgroup_root,
                )
                print(f"Paused {inst.compartment or inst.instance_id} ({inst.instance_id}) via {method}")
        elif action == "resume":
            for inst in matches:
                method = resume_instance(
                    inst,
                    running_dir=running_dir,
                    proc_root=proc_root,
                    cgroup_root=cgroup_root,
                )
                print(f"Resumed {inst.compartment or inst.instance_id} ({inst.instance_id}) via {method}")
        elif action == "kill":
            if args.pid is not None:
                sig = signal.SIGKILL if args.force else signal.SIGTERM
                killed = False
                last_err: Exception | None = None
                for inst in matches:
                    try:
                        kill_pid_in_instance(
                            inst,
                            args.pid,
                            sig=sig,
                            proc_root=proc_root,
                            cgroup_root=cgroup_root,
                        )
                        print(f"Sent {sig.name} to PID {args.pid} in {inst.instance_id}")
                        killed = True
                        break
                    except RuntimeControlError as e:
                        last_err = e
                if not killed:
                    print(f"Error: {last_err}", file=sys.stderr)
                    sys.exit(1)
            else:
                for inst in matches:
                    kill_instance(
                        inst,
                        running_dir=running_dir,
                        proc_root=proc_root,
                        cgroup_root=cgroup_root,
                    )
                    print(f"Killed {inst.compartment or inst.instance_id} ({inst.instance_id})")
    except RuntimeControlError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def _create_shell_parser() -> argparse.ArgumentParser:
    """Build the argument parser for ``bui shell``."""
    parser = argparse.ArgumentParser(
        prog="bui shell",
        description="Open an interactive shell inside a compartment (opens picker if none given).",
    )
    parser.add_argument(
        "compartment",
        nargs="?",
        default=None,
        help="Compartment name (omit for interactive picker)",
    )
    parser.add_argument("--no-pty", action="store_true", help="Run shell in foreground without allocating a PTY")
    parser.add_argument(
        "--policy",
        "--profile",
        dest="profile",
        default=None,
        help="Optional policy override",
    )
    parser.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    parser.add_argument("--bind-rw", action="append", default=[], metavar="PATH", help="Extra read-write host path")
    parser.add_argument(
        "--bind-cwd",
        action="store_true",
        default=None,
        help="Bind current working directory read-write (default unless disabled by policy)",
    )
    parser.add_argument(
        "--no-bind-cwd",
        dest="bind_cwd",
        action="store_false",
        help="Do not bind current working directory into the compartment",
    )
    parser.add_argument("--bind-env", action="append", default=[], metavar="VAR=VALUE", help="Extra env var")
    parser.add_argument(
        "--no-secrets",
        action="store_true",
        help="Do not inject stored compartment secrets into this shell",
    )
    parser.add_argument(
        "--secret",
        action="append",
        default=[],
        metavar="KEY",
        help="Inject only the named compartment secret key (repeatable)",
    )
    parser.add_argument(
        "--compact-header",
        dest="compact_header",
        action="store_true",
        default=None,
        help="Print a concise compartment reminder instead of full bwrap/pasta commands",
    )
    parser.add_argument(
        "--verbose-header",
        dest="compact_header",
        action="store_false",
        help="Print the full bwrap/pasta command header (overrides compartment compact_header)",
    )
    return parser


def _resolve_shell_compartment(
    requested: str | None,
    *,
    base_dir: Path | None,
    running_dir: Path | None,
    proc_root: Path,
) -> str:
    """Return ``requested`` or prompt via interactive picker when omitted."""
    if requested is not None:
        return requested

    from bui.core.compartments import list_compartments

    available = list_compartments(base_dir=base_dir)
    if not available:
        print(
            "No compartments found. Create one with: bui compartment create <name>",
            file=sys.stderr,
        )
        sys.exit(1)

    if sys.stdin.isatty() and sys.stdout.isatty():
        from bui.manager.picker import pick_compartment

        chosen = pick_compartment(
            base_dir=base_dir,
            running_dir=running_dir,
            proc_root=proc_root,
            title="Select a compartment for shell",
        )
        if not chosen:
            sys.exit(0)
        return chosen

    print("Available compartments (pass one to `bui shell <name>`):", file=sys.stderr)
    for comp in available:
        print(f"  {comp.name}  [{comp.color}]  policy={comp.policy}", file=sys.stderr)
    sys.exit(1)


def _build_shell_launch_spec(
    compartment: str,
    command_args: list[str],
    *,
    base_dir: Path | None,
) -> tuple[list[str], list[str]]:
    """Build ``(shell_cmd, env_specs)`` for ``bui shell``."""
    if command_args:
        return list(command_args), []

    from bui.core.compartments import CompartmentError, load_compartment
    from bui.core.shell import build_interactive_shell_command

    try:
        color = load_compartment(compartment, base_dir=base_dir).color
    except CompartmentError:
        color = "blue"

    shell_cmd, shell_env = build_interactive_shell_command(compartment, color=color)
    return shell_cmd, [f"{k}={v}" for k, v in shell_env.items()]


def handle_shell_command(
    argv: list[str],
    command_args: list[str],
    *,
    base_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui shell [compartment] [options] [-- <shell-cmd>]``.

    If ``compartment`` is omitted on an interactive terminal, launches a
    searchable compartment picker menu with fuzzy autosuggest and overflow
    scrolling.
    """
    args = _create_shell_parser().parse_args(argv)
    compartment = _resolve_shell_compartment(
        args.compartment,
        base_dir=base_dir,
        running_dir=running_dir,
        proc_root=proc_root,
    )
    shell_cmd, shell_env_specs = _build_shell_launch_spec(
        compartment,
        command_args,
        base_dir=base_dir,
    )

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]

    import bui.cli as cli_pkg

    shell_kwargs: dict[str, Any] = {
        "compartment_name": compartment,
        "command": shell_cmd,
        "profile_override": args.profile,
        "bind_cwd": args.bind_cwd,
        "bind_paths": bind_paths,
        "bind_rw_paths": bind_rw_paths,
        "bind_env": [*shell_env_specs, *args.bind_env],
        "base_dir": base_dir,
        "use_pty": not args.no_pty,
        "no_secrets": args.no_secrets,
        "secret_names": args.secret,
    }
    if args.compact_header is not None:
        shell_kwargs["compact_header"] = args.compact_header
    cli_pkg.run_compartment_command(**shell_kwargs)


def handle_logs_command(
    argv: list[str],
    *,
    base_dir: Path | None = None,
) -> None:
    """Handle ``bui logs <compartment> [-n LINES] [-f] [--path] [--clear]``."""
    from bui.core.compartments import CompartmentError, load_compartment

    parser = argparse.ArgumentParser(
        prog="bui logs",
        description="View detached launch logs for a compartment.",
    )
    parser.add_argument("compartment", help="Compartment name")
    parser.add_argument("-n", "--lines", type=int, default=50, help="Lines to show (0 = all, default: 50)")
    parser.add_argument("-f", "--follow", action="store_true", help="Follow new log output")
    parser.add_argument("--path", action="store_true", help="Print the log file path and exit")
    parser.add_argument("--clear", action="store_true", help="Clear the compartment's launch log")
    args = parser.parse_args(argv)

    try:
        comp = load_compartment(args.compartment, base_dir=base_dir)
    except CompartmentError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    log_path = comp.get_log_path(base_dir)
    if args.path:
        print(log_path)
        return

    if args.clear:
        from bui.core.runtime.detach_holder import clear_safe_log

        try:
            clear_safe_log(log_path)
        except OSError as e:
            print(f"Error: Cannot clear launch log '{log_path}': {e}", file=sys.stderr)
            sys.exit(1)
        print(f"Cleared launch log for '{comp.name}'")
        return

    from bui.core.runtime.detach_holder import open_safe_log_fd

    try:
        rfd = open_safe_log_fd(log_path, os.O_RDONLY, create_dir=False)
    except FileNotFoundError:
        if not args.follow:
            print(f"No detached launch logs yet for '{comp.name}' ({log_path})")
            return
        try:
            cfd = open_safe_log_fd(log_path, os.O_RDWR | os.O_CREAT, create_dir=True, mode=0o600)
            os.close(cfd)
            rfd = open_safe_log_fd(log_path, os.O_RDONLY, create_dir=False)
        except OSError as e:
            print(f"Error: Cannot open launch log '{log_path}': {e}", file=sys.stderr)
            sys.exit(1)
    except OSError as e:
        print(f"Error: Cannot open launch log '{log_path}': {e}", file=sys.stderr)
        sys.exit(1)

    with os.fdopen(rfd, "rb") as f:
        st = os.fstat(f.fileno())
        if st.st_size == 0 and not args.follow:
            print(f"No detached launch logs yet for '{comp.name}' ({log_path})")
            return
        if args.lines > 0:
            # Read backwards in bounded chunks so large logs are never loaded whole into RAM (#204)
            max_scan = 4 * 1024 * 1024
            chunk_size = 65536
            buf = bytearray()
            f.seek(0, 2)
            pos = f.tell()
            scanned = 0
            while pos > 0 and scanned < max_scan and buf.count(b"\n") <= args.lines:
                step = min(chunk_size, pos, max_scan - scanned)
                pos -= step
                f.seek(pos)
                data = f.read(step)
                buf[0:0] = data
                scanned += len(data)
            text = sanitize_terminal_text(
                buf.decode("utf-8", errors="replace"),
                preserve_newlines=True,
            )
            shown = text.splitlines()[-args.lines :]
            if shown:
                print("\n".join(shown))
        else:
            # Stream line-by-line when showing all lines (--lines 0)
            for raw_bytes in f:
                raw_line = raw_bytes.decode("utf-8", errors="replace")
                sys.stdout.write(sanitize_terminal_text(raw_line, preserve_newlines=True))
            sys.stdout.flush()

    if args.follow:
        try:
            follow_log_stream(log_path, sys.stdout)
        except OSError as e:
            print(f"Error: Cannot follow launch log '{log_path}': {e}", file=sys.stderr)
            sys.exit(1)


def _unseen_suffix_after_overlap(recent_emitted: str, content: str) -> str:
    """Return the portion of ``content`` not already overlapping the tail of ``recent_emitted``."""
    if not recent_emitted or not content:
        return content
    max_overlap = min(len(recent_emitted), len(content))
    for overlap in range(max_overlap, 0, -1):
        if recent_emitted.endswith(content[:overlap]):
            return content[overlap:]
    return content


def follow_log_stream(
    log_path: Path,
    out,
    *,
    poll_interval: float = 0.2,
    max_idle_polls: int | None = None,
) -> None:
    """Follow ``log_path`` across atomic rotations/truncations without dropping new output (#204, #233)."""
    import stat

    from bui.core.runtime.detach_holder import open_safe_log_fd, open_verified_log_dir_fd

    max_recent = 65536
    recent_emitted = ""

    def _emit(raw_text: str) -> None:
        nonlocal recent_emitted
        if not raw_text:
            return
        safe = sanitize_terminal_text(raw_text, preserve_newlines=True)
        out.write(safe)
        out.flush()
        recent_emitted = (recent_emitted + raw_text)[-max_recent:]

    dir_fd = open_verified_log_dir_fd(log_path, create=False)
    try:
        f = os.fdopen(
            open_safe_log_fd(log_path, os.O_RDONLY, create_dir=False, dir_fd=dir_fd),
            "r",
            encoding="utf-8",
            errors="replace",
        )
    except BaseException:
        os.close(dir_fd)
        raise
    try:
        st = os.fstat(f.fileno())
        cur_dev, cur_ino = st.st_dev, st.st_ino
        f.seek(0, 2)
        idle_polls = 0
        while True:
            line = f.readline()
            if line:
                idle_polls = 0
                _emit(line)
                continue

            try:
                path_st = os.stat(log_path.name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                path_st = None
            except OSError:
                path_st = None

            if path_st is not None and not stat.S_ISREG(path_st.st_mode):
                raise OSError(f"Refusing non-regular or symlinked log file: {log_path}")

            if path_st is not None and (
                (path_st.st_dev, path_st.st_ino) != (cur_dev, cur_ino)
                or path_st.st_size < f.tell()
            ):
                # Drain any final lines from the replaced descriptor before reopening
                if (path_st.st_dev, path_st.st_ino) != (cur_dev, cur_ino):
                    rem = f.read()
                    if rem:
                        _emit(rem)
                f.close()
                f = os.fdopen(
                    open_safe_log_fd(log_path, os.O_RDONLY, create_dir=False, dir_fd=dir_fd),
                    "r",
                    encoding="utf-8",
                    errors="replace",
                )
                new_st = os.fstat(f.fileno())
                cur_dev, cur_ino = new_st.st_dev, new_st.st_ino
                content = f.read()
                if content:
                    _emit(_unseen_suffix_after_overlap(recent_emitted, content))
                idle_polls = 0
                continue

            idle_polls += 1
            if max_idle_polls is not None and idle_polls >= max_idle_polls:
                return
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            f.close()
        except OSError:
            pass
        try:
            os.close(dir_fd)
        except OSError:
            pass
