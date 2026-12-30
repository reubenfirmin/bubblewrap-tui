"""Shared test helpers for bubblewrap-tui tests."""

from helpers.config import make_config
from helpers.dns import (
    ControlledDnsUpstream,
    PrefixEchoServer,
    build_dns_query,
    build_dns_response,
    encode_qname,
    fd_count,
    free_dual_port,
    free_port,
    make_cname_rr,
    recv_exact_sock,
    send_dns_tcp,
    send_dns_udp,
    wait_for,
)
from helpers.procfs import (
    can_run_live_bwrap,
    encode_v4,
    encode_v6,
    make_proc_net,
    proc_net_line,
    write_fake_proc,
)
from helpers.secrets import FakeSecretTool, install_fake_keyring

__all__ = [
    "ControlledDnsUpstream",
    "FakeSecretTool",
    "PrefixEchoServer",
    "build_dns_query",
    "build_dns_response",
    "can_run_live_bwrap",
    "encode_qname",
    "encode_v4",
    "encode_v6",
    "fd_count",
    "free_dual_port",
    "free_port",
    "install_fake_keyring",
    "make_cname_rr",
    "make_config",
    "make_proc_net",
    "proc_net_line",
    "recv_exact_sock",
    "send_dns_tcp",
    "send_dns_udp",
    "wait_for",
    "write_fake_proc",
]
