#!/usr/bin/env python3
"""Live network control daemon running inside pasta's user+net namespace.

Runs outside the inner ``bwrap --unshare-user --disable-userns`` sandbox so
it retains ``CAP_NET_ADMIN`` for live ``iptables``/``ip6tables`` updates and
can signal ``SIGHUP`` to the sandbox DNS proxy, while its Unix control socket
(mode 0600 on the host) is never mounted inside ``bwrap``.

Pure Python stdlib only so it can be launched directly with ``python3`` inside
the pasta wrapper script.
"""

from __future__ import annotations

import argparse
import array
import ipaddress
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from collections import deque
from pathlib import Path
from typing import Any

SO_MARK = 36  # Linux SOL_SOCKET SO_MARK (requires CAP_NET_ADMIN in netns)
PORT_FORWARD_MARK = 0x54  # Kernel-enforced mark for trusted host port-forwarder dials


def _validate_cidr(cidr: str) -> str:
    """Validate an IPv4 or IPv6 address/CIDR before passing to iptables."""
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    return str(net)


_LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
_LOOPBACK_V6 = ipaddress.ip_network("::1/128")


def _is_ipv6(cidr: str) -> bool:
    return ":" in cidr


def _overlaps_loopback(cidr: str, ipv6: bool) -> bool:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        return net.overlaps(_LOOPBACK_V6 if ipv6 else _LOOPBACK_V4)
    except ValueError:
        return False


def _validate_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned or any(c.isspace() for c in cleaned) or "/" in cleaned:
        raise ValueError(f"Invalid hostname: {host!r}")
    return cleaned


def _is_local_netns_address(addr: str) -> bool:
    """Kernel-verified check that ``addr`` belongs to this network namespace.

    Binding a temporary UDP socket without ``IP_FREEBIND`` succeeds only for
    loopback or addresses configured on a local interface inside this netns,
    preventing ``port.dial`` (which carries ``SO_MARK 0x54``) from ever being
    used to reach external IPs.
    """
    ip = ipaddress.ip_address(addr)
    if ip.is_loopback:
        return True
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_DGRAM)
    try:
        probe.bind((str(ip), 0))
        return True
    except OSError:
        return False
    finally:
        probe.close()


class LiveNetController:
    """Handles JSON-line control commands for a single pasta network namespace."""

    def __init__(
        self,
        *,
        iptables_path: str | None = None,
        ip6tables_path: str | None = None,
        is_multicall: bool = False,
        dns_rules_file: Path | None = None,
        dns_pid_file: Path | None = None,
        dns_log_file: Path | None = None,
        dns_aliases: list[str] | None = None,
        initial_state: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> None:
        self.iptables_path = iptables_path
        self.ip6tables_path = ip6tables_path
        self.is_multicall = is_multicall
        self.dns_rules_file = dns_rules_file
        self.dns_pid_file = dns_pid_file
        self.dns_log_file = dns_log_file
        self.dns_aliases = dns_aliases or []
        self.dry_run = dry_run
        self.applied_commands: list[list[str]] = []
        self._log_count_cache: tuple[int, int, int] | None = None  # (mtime_ns, size, count)

        state = initial_state or {}
        self.cut: bool = bool(state.get("cut", False))
        self.ip_mode: str = str(state.get("ip_mode", "off"))
        self.ip_cidrs: list[str] = [str(c) for c in state.get("ip_cidrs", [])]
        self.dns_mode: str = str(state.get("dns_mode", "off"))
        self.dns_hosts: list[str] = [str(h) for h in state.get("dns_hosts", [])]
        self.host_ports: list[int] = [int(p) for p in state.get("host_ports", []) if 1 <= int(p) <= 65535]
        self.static_expose_ports: list[int | str] = list(state.get("expose_ports", []))

    def _ipt_cmd(self, ipv6: bool, args: list[str]) -> list[str] | None:
        if ipv6:
            if not self.ip6tables_path:
                return None
            base = [self.ip6tables_path, "ip6tables"] if self.is_multicall else [self.ip6tables_path]
        else:
            if not self.iptables_path:
                return None
            base = [self.iptables_path, "iptables"] if self.is_multicall else [self.iptables_path]
        return [*base, *args]

    def _run_ipt(self, ipv6: bool, args: list[str], *, check: bool = True) -> None:
        cmd = self._ipt_cmd(ipv6, args)
        if cmd is None:
            return
        self.applied_commands.append(cmd)
        if self.dry_run:
            return
        subprocess.run(cmd, check=check, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def _write_dns_rules_and_reload(self) -> None:
        if self.dns_rules_file is not None:
            self.dns_rules_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.dns_rules_file.parent), prefix=".dns-rules-")
            try:
                os.fchmod(fd, 0o600)
                payload = json.dumps({"mode": self.dns_mode, "hosts": self.dns_hosts}).encode()
                os.write(fd, payload)
                os.close(fd)
                os.replace(tmp, self.dns_rules_file)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                Path(tmp).unlink(missing_ok=True)
                raise

        if self.dns_pid_file is not None and self.dns_pid_file.exists():
            try:
                pid = int(self.dns_pid_file.read_text().strip())
                if pid > 0:
                    os.kill(pid, signal.SIGHUP)
            except (OSError, ValueError):
                pass

    def _apply_firewall(self) -> None:
        """Flush OUTPUT and re-apply base + IP/CIDR rules (+ kill switch if cut).

        Matches ``iptables.py`` rule ordering:
        1. DNS forwarding aliases (port 53 ACCEPT, other ports DROP)
        2. Local DNS proxy on loopback (port 53 ACCEPT before any loopback blacklist)
        3. Blacklist DROP rules (including loopback if blacklisted)
        4. Remaining loopback OUTPUT ACCEPT (only when loopback is not blacklisted)
        5. Whitelist ACCEPT rules + final DROP
        6. Kill switch (-I OUTPUT 1 -j DROP) if network is cut
        """
        for ipv6 in (False, True):
            if ipv6 and not self.ip6tables_path:
                continue
            self._run_ipt(ipv6, ["-F", "OUTPUT"])
            self._run_ipt(ipv6, ["-A", "OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])

            mark_args = ["-m", "mark", "--mark", "0x53"] if self.dns_rules_file is not None else []
            for addr in self.dns_aliases:
                if _is_ipv6(addr) != ipv6:
                    continue
                for proto in ("udp", "tcp"):
                    self._run_ipt(
                        ipv6,
                        ["-A", "OUTPUT", "-d", addr, "-p", proto, "--dport", "53", *mark_args, "-j", "ACCEPT"],
                    )
                self._run_ipt(ipv6, ["-A", "OUTPUT", "-d", addr, "-j", "DROP"])

            self._run_ipt(ipv6, ["-A", "OUTPUT", "-m", "mark", "--mark", "0x54", "-j", "ACCEPT"])

            if self.dns_rules_file is not None:
                for proto in ("udp", "tcp"):
                    self._run_ipt(ipv6, ["-A", "OUTPUT", "-o", "lo", "-p", proto, "--dport", "53", "-j", "ACCEPT"])
                    self._run_ipt(
                        ipv6,
                        [
                            "-A", "OUTPUT", "-o", "lo", "-p", proto, "--sport", "53",
                            "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT",
                        ],
                    )

            for hport in self.host_ports:
                self._run_ipt(ipv6, ["-A", "OUTPUT", "-o", "lo", "-p", "tcp", "--dport", str(hport), "-j", "ACCEPT"])

            family_cidrs = [c for c in self.ip_cidrs if _is_ipv6(c) == ipv6]
            blocks_loopback = self.ip_mode == "blacklist" and any(
                _overlaps_loopback(c, ipv6) for c in family_cidrs
            )

            if self.ip_mode == "blacklist":
                for cidr in family_cidrs:
                    self._run_ipt(ipv6, ["-A", "OUTPUT", "-d", cidr, "-j", "DROP"])

            if not blocks_loopback:
                self._run_ipt(ipv6, ["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])

            if self.ip_mode == "whitelist":
                for cidr in family_cidrs:
                    self._run_ipt(ipv6, ["-A", "OUTPUT", "-d", cidr, "-j", "ACCEPT"])
                self._run_ipt(ipv6, ["-A", "OUTPUT", "-j", "DROP"])

            if self.cut:
                self._run_ipt(ipv6, ["-I", "OUTPUT", "1", "-j", "DROP"])

    def _read_dns_log(self, *, limit: int = 100, since_ts: float = 0.0) -> list[dict[str, Any]]:
        if self.dns_log_file is None or not self.dns_log_file.exists():
            return []
        buf: deque[dict[str, Any]] = deque(maxlen=max(1, min(limit, 2000)))
        try:
            with self.dns_log_file.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(item, dict) and float(item.get("ts", 0.0)) >= since_ts:
                        buf.append(item)
        except OSError:
            return []
        return list(buf)

    def _count_dns_log_lines(self) -> int:
        """Fast cached line count of ``dns_log_file`` without JSON-parsing every entry."""
        if self.dns_log_file is None:
            return 0
        try:
            st = self.dns_log_file.stat()
        except OSError:
            self._log_count_cache = None
            return 0
        if self._log_count_cache is not None:
            cached_mtime, cached_size, cached_count = self._log_count_cache
            if cached_mtime == st.st_mtime_ns and cached_size == st.st_size:
                return cached_count
        try:
            count = 0
            with self.dns_log_file.open("rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    count += chunk.count(b"\n")
            self._log_count_cache = (st.st_mtime_ns, st.st_size, count)
            return count
        except OSError:
            return 0

    def status_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "cut": self.cut,
            "firewall": {
                "ip_mode": self.ip_mode,
                "ip_cidrs": list(self.ip_cidrs),
            },
            "dns": {
                "mode": self.dns_mode,
                "hosts": list(self.dns_hosts),
                "has_proxy": self.dns_rules_file is not None,
            },
            "ports": {
                "static_expose_ports": list(self.static_expose_ports),
                "host_ports": list(self.host_ports),
            },
            "log_count": self._count_dns_log_lines(),
        }

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        cmd = req.get("cmd")
        try:
            if cmd == "status":
                resp = self.status_dict()
                if req.get("include_log"):
                    limit = int(req.get("limit", 100))
                    since_ts = float(req.get("since_ts", 0.0))
                    resp["entries"] = self._read_dns_log(limit=limit, since_ts=since_ts)
                return resp

            if cmd == "network.cut":
                if not self.cut:
                    self._run_ipt(False, ["-I", "OUTPUT", "1", "-j", "DROP"])
                    if self.ip6tables_path:
                        self._run_ipt(True, ["-I", "OUTPUT", "1", "-j", "DROP"])
                    self.cut = True
                return self.status_dict()

            if cmd == "network.restore":
                if self.cut:
                    self._run_ipt(False, ["-D", "OUTPUT", "-j", "DROP"], check=False)
                    if self.ip6tables_path:
                        self._run_ipt(True, ["-D", "OUTPUT", "-j", "DROP"], check=False)
                    self.cut = False
                return self.status_dict()

            if cmd == "firewall.reload":
                mode = str(req.get("ip_mode", "off"))
                if mode not in ("off", "whitelist", "blacklist"):
                    return {"ok": False, "error": f"Invalid ip_mode: {mode!r}"}
                raw_cidrs = req.get("ip_cidrs", [])
                if not isinstance(raw_cidrs, list):
                    return {"ok": False, "error": "ip_cidrs must be a list"}
                validated = [_validate_cidr(str(c)) for c in raw_cidrs]
                self.ip_mode = mode
                self.ip_cidrs = validated
                self._apply_firewall()
                return self.status_dict()

            if cmd == "dns.reload":
                mode = str(req.get("mode", "off"))
                if mode not in ("off", "whitelist", "blacklist"):
                    return {"ok": False, "error": f"Invalid dns mode: {mode!r}"}
                raw_hosts = req.get("hosts", [])
                if not isinstance(raw_hosts, list):
                    return {"ok": False, "error": "hosts must be a list"}
                self.dns_mode = mode
                self.dns_hosts = [_validate_host(str(h)) for h in raw_hosts]
                self._write_dns_rules_and_reload()
                return self.status_dict()

            if cmd == "dns.allow":
                host = _validate_host(str(req.get("host", "")))
                if self.dns_mode == "whitelist":
                    if host not in self.dns_hosts:
                        self.dns_hosts.append(host)
                elif self.dns_mode == "blacklist":
                    self.dns_hosts = [h for h in self.dns_hosts if h != host]
                self._write_dns_rules_and_reload()
                return self.status_dict()

            if cmd == "dns.block":
                host = _validate_host(str(req.get("host", "")))
                if self.dns_mode == "off":
                    self.dns_mode = "blacklist"
                    self.dns_hosts = [host]
                elif self.dns_mode == "blacklist":
                    if host not in self.dns_hosts:
                        self.dns_hosts.append(host)
                elif self.dns_mode == "whitelist":
                    self.dns_hosts = [h for h in self.dns_hosts if h != host]
                self._write_dns_rules_and_reload()
                return self.status_dict()

            if cmd == "dns.log":
                limit = int(req.get("limit", 100))
                since_ts = float(req.get("since_ts", 0.0))
                entries = self._read_dns_log(limit=limit, since_ts=since_ts)
                return {"ok": True, "entries": entries}

            return {"ok": False, "error": f"Unknown command: {cmd!r}"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def dial_local_port(self, req: dict[str, Any]) -> socket.socket:
        """Open a TCP connection to a local sandbox listener inside this netns.

        Tags the socket with ``SO_MARK 0x54`` (allowed by iptables before any
        loopback/LAN blacklist, unforgeable by sandboxed processes) so live
        host port forwarding works even when loopback egress is blacklisted.
        """
        proto = str(req.get("proto", "tcp")).lower()
        if proto != "tcp":
            raise ValueError(f"Unsupported dial protocol: {proto!r}")

        raw_port = req.get("port")
        if isinstance(raw_port, bool):
            raise ValueError(f"Invalid port: {raw_port!r}")
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of range: {port}")

        raw_addr = str(req.get("addr", "auto")).strip()
        if raw_addr in ("", "auto", "0.0.0.0"):
            candidates = ["127.0.0.1", "::1"]
        elif raw_addr == "::":
            candidates = ["::1", "127.0.0.1"]
        else:
            normalized = str(ipaddress.ip_address(raw_addr))
            if not _is_local_netns_address(normalized):
                raise ValueError(f"Refusing to dial non-local address: {normalized}")
            candidates = [normalized]

        last_err: OSError | None = None
        for target_addr in candidates:
            family = socket.AF_INET6 if ":" in target_addr else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, PORT_FORWARD_MARK)
                except OSError:
                    pass
                sock.settimeout(1.5)
                sock.connect((target_addr, port))
                sock.settimeout(None)
                return sock
            except OSError as e:
                sock.close()
                last_err = e

        raise OSError(f"Failed to connect to sandbox port {port}: {last_err}")


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _handle_dial_connection(conn: socket.socket, controller: LiveNetController, req: dict[str, Any]) -> None:
    """Handle a ``port.dial`` request off the main accept loop and pass the FD via SCM_RIGHTS."""
    backend: socket.socket | None = None
    try:
        backend = controller.dial_local_port(req)
        payload = (json.dumps({"ok": True}) + "\n").encode("utf-8")
        ancdata = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [backend.fileno()]))]
        conn.sendmsg([payload], ancdata)
    except Exception as e:
        try:
            conn.sendall((json.dumps({"ok": False, "error": str(e)}) + "\n").encode("utf-8"))
        except OSError:
            pass
    finally:
        if backend is not None:
            try:
                backend.close()
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass


def serve_control_socket(
    socket_path: Path,
    controller: LiveNetController,
    *,
    watch_pid: int = 0,
    cleanup_dir: Path | None = None,
) -> None:
    """Bind ``socket_path`` (mode 0600) and serve JSON-line requests until ``watch_pid`` exits."""
    socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    socket_path.unlink(missing_ok=True)

    old_umask = os.umask(0o177)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        srv.listen(64)
    finally:
        os.umask(old_umask)

    running = True

    def _stop(*_args) -> None:
        nonlocal running
        running = False

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

    try:
        while running:
            if watch_pid > 0 and not _pid_alive(watch_pid):
                break
            try:
                readable, _, _ = select.select([srv], [], [], 0.25)
            except (InterruptedError, OSError):
                continue
            if not readable:
                continue
            try:
                conn, _ = srv.accept()
            except OSError:
                continue

            close_conn = True
            try:
                conn.settimeout(2.0)
                data = b""
                while b"\n" not in data and len(data) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    req = json.loads(line)
                except json.JSONDecodeError as e:
                    resp = {"ok": False, "error": f"Invalid JSON: {e}"}
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                    continue

                if isinstance(req, dict) and req.get("cmd") == "port.dial":
                    # Offload connect + SCM_RIGHTS handoff so slow dials never stall control ops
                    close_conn = False
                    threading.Thread(
                        target=_handle_dial_connection,
                        args=(conn, controller, req),
                        daemon=True,
                    ).start()
                    continue

                resp = controller.handle_request(req if isinstance(req, dict) else {})
                try:
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                except OSError:
                    pass
            except OSError:
                pass
            finally:
                if close_conn:
                    try:
                        conn.close()
                    except OSError:
                        pass
    finally:
        srv.close()
        socket_path.unlink(missing_ok=True)
        # Clean up DNS proxy child if we know its PID
        if controller.dns_pid_file and controller.dns_pid_file.exists():
            try:
                dpid = int(controller.dns_pid_file.read_text().strip())
                if dpid > 0:
                    os.kill(dpid, signal.SIGTERM)
            except (OSError, ValueError):
                pass
        if cleanup_dir is not None and cleanup_dir.exists():
            import shutil

            shutil.rmtree(cleanup_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="bui live pasta network control server")
    parser.add_argument("--socket", required=True, help="Host Unix socket path")
    parser.add_argument("--watch-pid", type=int, default=0, help="Exit when this PID terminates")
    parser.add_argument("--iptables", default=None)
    parser.add_argument("--ip6tables", default=None)
    parser.add_argument("--multicall", action="store_true")
    parser.add_argument("--rules-file", default=None)
    parser.add_argument("--dns-pid-file", default=None)
    parser.add_argument("--dns-log", default=None)
    parser.add_argument("--init-state", default=None)
    parser.add_argument("--cleanup-dir", default=None, help="Temp directory to remove on daemon exit")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    init_state: dict[str, Any] = {}
    dns_aliases: list[str] = []
    if args.init_state and Path(args.init_state).exists():
        init_state = json.loads(Path(args.init_state).read_text())
        for entry in init_state.get("dns_aliases", []):
            dns_aliases.append(str(entry))
        if not dns_aliases:
            for pair in init_state.get("dns_servers", []):
                if isinstance(pair, (list, tuple)) and pair:
                    dns_aliases.append(str(pair[0]))

    controller = LiveNetController(
        iptables_path=args.iptables,
        ip6tables_path=args.ip6tables,
        is_multicall=args.multicall,
        dns_rules_file=Path(args.rules_file) if args.rules_file else None,
        dns_pid_file=Path(args.dns_pid_file) if args.dns_pid_file else None,
        dns_log_file=Path(args.dns_log) if args.dns_log else None,
        dns_aliases=dns_aliases,
        initial_state=init_state,
        dry_run=args.dry_run,
    )
    serve_control_socket(
        Path(args.socket),
        controller,
        watch_pid=args.watch_pid,
        cleanup_dir=Path(args.cleanup_dir) if args.cleanup_dir else None,
    )


if __name__ == "__main__":
    main()
