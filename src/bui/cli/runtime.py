"""CLI handlers for ``bui ps``, ``bui top``, ``bui pause|resume|kill``, and ``bui shell``."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path

from bui.core.runtime import (
    CpuRateTracker,
    NamespaceJoinError,
    RuntimeControlError,
    format_bytes,
    format_cpu_percent,
    format_cpu_usec,
    get_running_instances_for,
    inspect_all_running,
    join_running_instance,
    kill_instance,
    kill_pid_in_instance,
    pause_instance,
    render_process_tree,
    resume_instance,
)


def _print_ps_table(snapshots, *, show_tree: bool = False) -> None:
    """Render running sandbox snapshots as a clean aligned table."""
    if not snapshots:
        print("No running sandboxes")
        return

    header = (
        f"{'ID':<10} {'COMPARTMENT':<16} {'STATUS':<8} {'PROCS':>5} "
        f"{'MEMORY':>10} {'CPU':>8} {'NET':<8} COMMAND"
    )
    print(header)
    print("-" * len(header))
    for snap in snapshots:
        inst = snap.instance
        comp = (inst.compartment or "-")[:16]
        cmd_str = " ".join(inst.command)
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
) -> None:
    """Handle ``bui ps [--tree] [--json]``."""
    parser = argparse.ArgumentParser(prog="bui ps", description="List running sandboxes.")
    parser.add_argument("--tree", "-t", action="store_true", help="Show host+inner process tree")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")
    args = parser.parse_args(argv)

    snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root)
    if args.as_json:
        print(json.dumps([s.to_dict() for s in snapshots], indent=2))
        return
    _print_ps_table(snapshots, show_tree=args.tree)


def handle_top_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui top [--interval N] [--once] [--json]``."""
    parser = argparse.ArgumentParser(prog="bui top", description="Live resource monitor for running sandboxes.")
    parser.add_argument("--interval", "-n", type=float, default=1.0, help="Refresh interval in seconds")
    parser.add_argument("--once", action="store_true", help="Print a single snapshot and exit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON (implies --once)")
    args = parser.parse_args(argv)

    if args.as_json:
        snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root)
        print(json.dumps([s.to_dict() for s in snapshots], indent=2))
        return

    tracker = CpuRateTracker()
    try:
        while True:
            snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root)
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
) -> None:
    """Handle ``bui pause|resume|kill <target>``."""
    parser = argparse.ArgumentParser(prog=f"bui {action}", description=f"{action.capitalize()} a running sandbox.")
    parser.add_argument("target", help="Compartment name or running instance ID")
    if action == "kill":
        parser.add_argument("--pid", type=int, default=None, help="Kill a single host PID inside the sandbox")
        parser.add_argument("--force", "-9", action="store_true", help="Send SIGKILL (with --pid)")
    args = parser.parse_args(argv)

    matches = get_running_instances_for(args.target, running_dir=running_dir)
    if not matches:
        print(f"Error: No running sandbox found matching '{args.target}'", file=sys.stderr)
        sys.exit(1)

    try:
        if action == "pause":
            for inst in matches:
                method = pause_instance(inst, proc_root=proc_root)
                print(f"Paused {inst.compartment or inst.instance_id} ({inst.instance_id}) via {method}")
        elif action == "resume":
            for inst in matches:
                method = resume_instance(inst, proc_root=proc_root)
                print(f"Resumed {inst.compartment or inst.instance_id} ({inst.instance_id}) via {method}")
        elif action == "kill":
            if args.pid is not None:
                sig = signal.SIGKILL if args.force else signal.SIGTERM
                killed = False
                last_err: Exception | None = None
                for inst in matches:
                    try:
                        kill_pid_in_instance(inst, args.pid, sig=sig, proc_root=proc_root)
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
                    kill_instance(inst, running_dir=running_dir, proc_root=proc_root)
                    print(f"Killed {inst.compartment or inst.instance_id} ({inst.instance_id})")
    except RuntimeControlError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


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
    parser = argparse.ArgumentParser(
        prog="bui shell",
        description="Open an interactive shell inside a compartment (opens picker if none given).",
    )
    parser.add_argument(
        "compartment",
        nargs="?",
        default=None,
        help="Compartment name (omit for interactive picker; or instance ID with --join)",
    )
    parser.add_argument(
        "--join",
        action="store_true",
        help="Join an already-running compartment's live namespaces (helper socket or nsenter)",
    )
    parser.add_argument("--no-pty", action="store_true", help="Do not allocate a PTY when joining")
    parser.add_argument("--profile", default=None, help="Optional profile override")
    parser.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    parser.add_argument("--bind-rw", action="append", default=[], metavar="PATH", help="Extra read-write host path")
    parser.add_argument(
        "--bind-cwd",
        action="store_true",
        default=None,
        help="Bind current working directory read-write (default unless disabled by profile)",
    )
    parser.add_argument(
        "--no-bind-cwd",
        dest="bind_cwd",
        action="store_false",
        help="Do not bind current working directory into the compartment",
    )
    parser.add_argument("--bind-env", action="append", default=[], metavar="VAR=VALUE", help="Extra env var")
    args = parser.parse_args(argv)

    compartment = args.compartment
    if compartment is None:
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

            title = "Select a running compartment to join" if args.join else "Select a compartment for shell"
            chosen = pick_compartment(
                base_dir=base_dir,
                running_dir=running_dir,
                proc_root=proc_root,
                title=title,
            )
            if not chosen:
                sys.exit(0)
            compartment = chosen
        else:
            print("Available compartments (pass one to `bui shell <name>`):", file=sys.stderr)
            for c in available:
                print(f"  {c.name}  [{c.color}]  policy={c.policy}", file=sys.stderr)
            sys.exit(1)

    from bui.core.compartments import CompartmentError, load_compartment
    from bui.core.shell import build_interactive_shell_command

    def _lookup_color(name: str) -> str:
        try:
            return load_compartment(name, base_dir=base_dir).color
        except CompartmentError:
            return "blue"

    if args.join:
        from bui.core.runtime import join as join_mod

        matches = get_running_instances_for(compartment, running_dir=running_dir)
        if not matches:
            print(
                f"Error: No running compartment or instance found matching '{compartment}'",
                file=sys.stderr,
            )
            sys.exit(1)
        target = next((m for m in matches if m.join_socket), matches[-1])
        join_env: dict[str, str] | None = None
        if command_args:
            shell_cmd = command_args
        else:
            comp_label = target.compartment or compartment
            shell_cmd, join_env = build_interactive_shell_command(
                comp_label, color=_lookup_color(comp_label)
            )
        join_kwargs: dict[str, object] = {
            "use_pty": not args.no_pty,
            "proc_root": proc_root,
        }
        if join_env:
            join_kwargs["env"] = join_env
        try:
            code = join_mod.join_running_instance(
                target,
                shell_cmd,
                **join_kwargs,  # type: ignore[arg-type]
            )
        except NamespaceJoinError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        sys.exit(code)

    shell_env_specs: list[str] = []
    if command_args:
        shell_cmd = command_args
    else:
        shell_cmd, shell_env = build_interactive_shell_command(
            compartment, color=_lookup_color(compartment)
        )
        shell_env_specs = [f"{k}={v}" for k, v in shell_env.items()]

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]

    import bui.cli as cli_pkg

    cli_pkg.run_compartment_command(
        compartment_name=compartment,
        command=shell_cmd,
        profile_override=args.profile,
        bind_cwd=args.bind_cwd,
        bind_paths=bind_paths,
        bind_rw_paths=bind_rw_paths,
        bind_env=[*shell_env_specs, *args.bind_env],
        base_dir=base_dir,
    )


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
        if log_path.exists():
            log_path.write_text("", encoding="utf-8")
        print(f"Cleared launch log for '{comp.name}'")
        return

    if not log_path.exists() or log_path.stat().st_size == 0:
        if not args.follow:
            print(f"No detached launch logs yet for '{comp.name}' ({log_path})")
            return
        log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        log_path.touch(mode=0o600, exist_ok=True)

    text = log_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    shown = lines if args.lines <= 0 else lines[-args.lines :]
    if shown:
        print("\n".join(shown))

    if args.follow:
        try:
            with log_path.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(0, 2)
                while True:
                    line = f.readline()
                    if line:
                        sys.stdout.write(line)
                        sys.stdout.flush()
                    else:
                        time.sleep(0.2)
        except KeyboardInterrupt:
            pass
