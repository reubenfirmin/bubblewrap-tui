"""CLI handlers for ``bui ps``, ``bui top``, ``bui pause|resume|kill``, and ``bui shell``."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path

from bui.core.runtime import (
    NamespaceJoinError,
    RuntimeControlError,
    format_bytes,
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
        print(
            f"{inst.instance_id:<10} {comp:<16} {snap.status:<8} {len(snap.processes):>5} "
            f"{format_bytes(snap.memory_bytes):>10} {format_cpu_usec(snap.cpu_usage_usec):>8} "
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

    try:
        while True:
            snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root)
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
    """Handle ``bui shell <compartment> [options] [-- <shell-cmd>]``."""
    parser = argparse.ArgumentParser(prog="bui shell", description="Open an interactive shell inside a compartment.")
    parser.add_argument("compartment", help="Compartment name (or running instance ID with --join)")
    parser.add_argument(
        "--join",
        action="store_true",
        help="Join an already-running compartment's live namespaces (helper socket or nsenter)",
    )
    parser.add_argument("--no-pty", action="store_true", help="Do not allocate a PTY when joining")
    parser.add_argument("--profile", default=None, help="Optional profile override")
    parser.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    parser.add_argument("--bind-rw", action="append", default=[], metavar="PATH", help="Extra read-write host path")
    parser.add_argument("--bind-cwd", action="store_true", help="Bind current working directory read-write")
    parser.add_argument("--bind-env", action="append", default=[], metavar="VAR=VALUE", help="Extra env var")
    args = parser.parse_args(argv)

    shell_cmd = command_args if command_args else ["/bin/bash"]

    if args.join:
        from bui.core.runtime import join as join_mod

        matches = get_running_instances_for(args.compartment, running_dir=running_dir)
        if not matches:
            print(
                f"Error: No running compartment or instance found matching '{args.compartment}'",
                file=sys.stderr,
            )
            sys.exit(1)
        target = next((m for m in matches if m.join_socket), matches[-1])
        try:
            code = join_mod.join_running_instance(
                target,
                shell_cmd,
                use_pty=not args.no_pty,
                proc_root=proc_root,
            )
        except NamespaceJoinError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        sys.exit(code)

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]

    import bui.cli as cli_pkg

    cli_pkg.run_compartment_command(
        compartment_name=args.compartment,
        command=shell_cmd,
        profile_override=args.profile,
        bind_cwd=args.bind_cwd,
        bind_paths=bind_paths,
        bind_rw_paths=bind_rw_paths,
        bind_env=args.bind_env,
        base_dir=base_dir,
    )
