#!/usr/bin/env python3
"""Authoritative live sandbox, network, and proxy test runner shared by CI workflows (#229).

Used identically by `.github/workflows/test.yml` and `.github/workflows/release.yml`
so opt-in live checks cannot drift or be silently omitted between test and release CI.

All traffic stays strictly local (IPv4/IPv6 loopback, private Unix sockets, and
disposable rootless namespaces; ``BUI_TEST_HOST_DNS`` defaults to ``0``).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Single source of truth for CI live-sandbox execution.
LIVE_TEST_TARGETS: tuple[str, ...] = (
    "tests/test_security_invariants.py",
    "tests/test_git_protect_and_limits.py",
    "tests/test_batch6_security.py",
    "tests/test_final_audit_cleanup.py",
    "tests/test_live_network.py",
    "tests/test_live_dns.py",
    "tests/test_pasta_bootstrap.py",
    "tests/test_executable_binding.py",
    "tests/test_seccomp_filter.py",
    "tests/test_audit.py",
    "tests/test_desktop.py",
    "tests/test_port_forwarder.py",
    "tests/test_ssl_certs.py",
    "tests/test_secrets_keyring.py",
    "tests/test_mount_precedence.py",
    "tests/test_dns_proxy.py",
    "tests/test_net_control.py",
    "tests/test_runtime.py",
    "tests/test_compartments.py::TestConcurrentCompartmentUsage::test_concurrent_live_bwrap_in_same_compartment",
    "tests/test_launch_suggest.py::TestPerLauncherScopePreservation348::test_live_manager_managed_entries_run_real_child_foreground_detached_and_restart_348",
    "tests/test_dns_proxy_lifecycle.py",
    "tests/test_dbus_proxy_lifecycle.py",
    "tests/test_port_forwarder_lifecycle.py",
    "tests/test_process_runner_lifecycle.py",
)

# Required test-file prefixes that must yield at least one collected test case.
REQUIRED_LIVE_FILE_PREFIXES: tuple[str, ...] = (
    "tests/test_security_invariants.py::",
    "tests/test_git_protect_and_limits.py::",
    "tests/test_batch6_security.py::",
    "tests/test_final_audit_cleanup.py::",
)

# Exact parameterized node IDs that must all be collected whenever the live suite runs.
REQUIRED_LIVE_NODEIDS: tuple[str, ...] = (
    # All 16 executable binding live variants (4 invocation forms x 4 grant modes)
    *(
        f"tests/test_executable_binding.py::test_executable_runs_without_implicit_sibling_access[{how}-{grant}]"
        for how in ("absolute", "relative", "path", "symlink")
        for grant in ("none", "profile", "bind", "cwd")
    ),
    # All 4 controlled host DNS resolver variants
    *(
        f"tests/test_live_dns.py::test_untrusted_with_controlled_host_resolver[{flag}-{addr}]"
        for flag in ("False", "True")
        for addr in ("127.0.0.53", "::1")
    ),
    # Live network isolation & port-release tests
    "tests/test_live_network.py::test_offline_profile_blocks_host_listeners[ipv4-off]",
    "tests/test_live_network.py::test_offline_profile_blocks_host_listeners[ipv6-off]",
    "tests/test_live_network.py::test_offline_profile_blocks_host_listeners[abstract-off]",
    "tests/test_live_network.py::test_pasta_scoped_auto_binds_after_host_port_released",
    "tests/test_live_network.py::test_live_a14_filter_and_audit_controlled_endpoints",
    "tests/test_live_network.py::test_live_pasta_enforces_unshare_pid_when_profile_disables_it_359",
    "tests/test_live_network.py::test_live_pasta_block_host_severs_active_tcp_connection_via_dns_deny_370",
    # Live packaged pasta_bootstrap.py tests (#344)
    "tests/test_pasta_bootstrap.py::TestLivePastaBootstrap344::test_live_filter_unusual_argv_unlink_and_cut_restore_zero_shell_scripts",
    "tests/test_pasta_bootstrap.py::TestLivePastaBootstrap344::test_live_failed_startup_writes_zero_shell_scripts",
    # Live seccomp netlink, pasta/audit hardening, GPU sysfs, and static port forwarding tests
    "tests/test_seccomp_filter.py::TestNetlinkExpansionAndSummary::test_live_bwrap_blocks_expanded_netlink_protocols",
    "tests/test_seccomp_filter.py::TestSeccompHardening353::test_live_bwrap_blocks_sock_packet_exotic_ip_proto_getsockopt_and_userns_353",
    "tests/test_audit.py::TestAuditHardening::test_live_pasta_audit_enforces_recording_byte_cap_and_private_modes",
    "tests/test_audit.py::TestAuditHardening::test_live_shell_launch_carries_profile_max_pcap_bytes[False]",
    "tests/test_audit.py::TestAuditHardening::test_live_shell_launch_carries_profile_max_pcap_bytes[True]",
    "tests/test_desktop.py::TestScopedGpuMounts::test_live_bwrap_gpu_sysfs_symlinks_resolve",
    "tests/test_port_forwarder.py::TestStaticPastaUnexpose::test_live_pasta_static_forward_stays_open_until_restart",
    "tests/test_audit.py::TestAuditLoopbackRegressions::test_live_audit_with_no_allow_loopback_still_records_and_summarizes",
    # Live OpenSSL config & trust store tests (#238)
    "tests/test_ssl_certs.py::TestOpenSslLiveSandbox::test_live_disposable_ai_cli_generates_and_verifies_openssl_cert_and_https_trust",
    "tests/test_ssl_certs.py::TestOpenSslLiveSandbox::test_live_bind_ssl_certs_opt_out_hides_openssl_config",
    "tests/test_ssl_certs.py::TestTrustDirPerEntryFiltering::test_live_bwrap_dirty_trust_dir_hides_key_and_private_while_preserving_hash_link",
    "tests/test_ssl_certs.py::TestStrictTrustMaterialAndPemKeyScanning::test_live_bwrap_excludes_pem_private_key_and_unrelated_files[False]",
    "tests/test_ssl_certs.py::TestStrictTrustMaterialAndPemKeyScanning::test_live_bwrap_excludes_pem_private_key_and_unrelated_files[True]",
    "tests/test_ssl_certs.py::TestOpensslIncludeAndBinaryDerKeyRejection::test_live_bwrap_blocks_include_bypass_and_der_private_key",
    "tests/test_ssl_certs.py::TestBinaryCacertsStoreOmission::test_live_bwrap_omits_binary_cacerts_private_key_store[cacerts]",
    "tests/test_ssl_certs.py::TestBinaryCacertsStoreOmission::test_live_bwrap_omits_binary_cacerts_private_key_store[cacerts.bin]",
    # Live zero-disk memfd & SCM_RIGHTS secret delivery tests (#236)
    "tests/test_secrets_keyring.py::TestZeroDiskMemfdLiveSandbox::test_live_bwrap_direct_memfd_delivery_and_unlink",
    "tests/test_secrets_keyring.py::TestZeroDiskMemfdLiveSandbox::test_live_bwrap_scm_rights_handoff_delivery_and_unlink",
    # Live mount-precedence & seccomp allowlist tests (#245, #248)
    "tests/test_mount_precedence.py::TestLiveMountPrecedenceAndSeccompAllowlist::test_live_bwrap_ro_and_empty_tmpfs_survive_overlay_and_mediated_sockets_win",
    "tests/test_mount_precedence.py::TestLiveMountPrecedenceAndSeccompAllowlist::test_live_bwrap_seccomp_allowlist_blocks_unlisted_socket_and_netlink_families",
    "tests/test_mount_precedence.py::TestCanonicalBindDestMountOrder::test_live_bwrap_double_slash_ro_and_empty_tmpfs_survive_overlay",
    "tests/test_mount_precedence.py::TestProtectedBuiTreeAutoMasking346::test_live_bwrap_home_bind_masks_bui_secrets_policies_and_local_bin_346[True]",
    "tests/test_mount_precedence.py::TestProtectedBuiTreeAutoMasking346::test_live_bwrap_home_bind_masks_bui_secrets_policies_and_local_bin_346[False]",
    "tests/test_mount_precedence.py::TestProtectedBuiTreeAutoMasking346::test_live_bwrap_home_auto_masks_preserve_nested_overlays_order_and_symlinks_346",
    # Live git worktree/symlink/external-include & nested submodule protection tests (#247)
    "tests/test_git_protect_and_limits.py::TestLiveGitProtectionBypasses::test_live_bwrap_blocks_tampering_in_worktree_hook_symlink_and_subdir",
    "tests/test_git_protect_and_limits.py::TestGitProtectionSymlinkedAncestor::test_live_bwrap_blocks_hook_tampering_through_symlinked_ancestor",
    "tests/test_git_protect_and_limits.py::TestGitProtectionSymlinkedAncestor::test_live_bwrap_outbound_symlinked_repo_subdir_blocks_hook_tampering_414[False]",
    "tests/test_git_protect_and_limits.py::TestGitProtectionSymlinkedAncestor::test_live_bwrap_outbound_symlinked_repo_subdir_blocks_hook_tampering_414[True]",
    "tests/test_git_protect_and_limits.py::TestNestedRepoOuterHookProtection::test_live_bwrap_nested_submodule_preserves_outer_repo_hook_guard",
    "tests/test_git_protect_and_limits.py::TestAlpha5Batch1GitProtection347_349_350_354_380::test_live_bwrap_protects_bare_repo_and_quarantines_planted_bare_repo_347",
    "tests/test_git_protect_and_limits.py::TestAlpha5Batch1GitProtection347_349_350_354_380::test_live_bwrap_single_file_rw_bind_inside_git_keeps_hooks_and_file_readonly_380[False]",
    "tests/test_git_protect_and_limits.py::TestAlpha5Batch1GitProtection347_349_350_354_380::test_live_bwrap_single_file_rw_bind_inside_git_keeps_hooks_and_file_readonly_380[True]",
    # Live DNS tunneling block tests (#244, #357)
    *(
        f"tests/test_dns_proxy.py::TestLiveWhitelistDnsTunnelingBlocked::test_live_pasta_blocks_dns_tunneling_in_empty_and_ip_only_whitelists[{ctrl}-{case}]"
        for ctrl in ("False", "True")
        for case in ("ip_whitelist_empty", "hostname_whitelist_empty")
    ),
    *(
        f"tests/test_dns_proxy.py::TestLiveWhitelistDnsTunnelingBlocked::test_live_pasta_blocks_dns_tunneling_for_default_route_and_ip_wl_host_bl_357[{case}]"
        for case in ("default_route_blacklist_off", "default_route_blacklist_host_bl", "ip_whitelist_host_blacklist")
    ),
    # Live control-server block-host whitelist test (#257)
    "tests/test_net_control.py::TestLiveControlServerBlockHostWhitelist::test_live_pasta_block_host_removes_wildcard_and_subdomains_with_proxy_ack",
    # Live pasta PID-namespace pause & port-53 hiding test (#246)
    "tests/test_runtime.py::TestPastaPidnsClassificationAndPause::test_live_pasta_pause_keeps_control_server_alive_and_hides_port53",
    # Live bwrap security tests from the other live target files
    "tests/test_security_invariants.py::test_live_bwrap_overlapping_ro_binds_preserve_readonly",
    "tests/test_security_invariants.py::test_live_nested_ro_mount_preserved_with_protect_git_enabled",
    "tests/test_security_invariants.py::test_live_bwrap_display_isolation_blocks_host_abstract_x11_socket_358",
    "tests/test_git_protect_and_limits.py::TestGitProtectionLiveBwrap::test_live_bwrap_blocks_git_tampering_renames_includes_and_symlink_roots",
    "tests/test_batch6_security.py::TestNetlinkSeccompAndUsernsSummary::test_live_bwrap_blocks_netlink_netfilter_even_with_nested_userns_enabled",
    "tests/test_final_audit_cleanup.py::TestShimMaskingInHostPath::test_live_bwrap_cannot_read_masked_bui_shim",
    "tests/test_final_audit_cleanup.py::TestFailClosedSecretsAndCliScoping::test_live_bwrap_sources_and_unlinks_secrets_file",
    # Concurrent live compartment test & real-child Manager scope/restart e2e (#348)
    "tests/test_compartments.py::TestConcurrentCompartmentUsage::test_concurrent_live_bwrap_in_same_compartment",
    "tests/test_launch_suggest.py::TestPerLauncherScopePreservation348::test_live_manager_managed_entries_run_real_child_foreground_detached_and_restart_348",
    # All 23 proxy, D-Bus, forwarder, process runner, and detach holder lifecycle tests
    "tests/test_dns_proxy_lifecycle.py::TestDnsProxyLifecycle::test_inprocess_dns_proxy_udp_tcp_reload_timeout_recovery_and_shutdown[127.0.0.1]",
    "tests/test_dns_proxy_lifecycle.py::TestDnsProxyLifecycle::test_inprocess_dns_proxy_udp_tcp_reload_timeout_recovery_and_shutdown[::1]",
    "tests/test_dns_proxy_lifecycle.py::TestDnsProxyLifecycle::test_isolated_subprocess_dns_proxy_sighup_and_sigterm_during_request[127.0.0.1]",
    "tests/test_dns_proxy_lifecycle.py::TestDnsProxyLifecycle::test_isolated_subprocess_dns_proxy_sighup_and_sigterm_during_request[::1]",
    "tests/test_dns_proxy_lifecycle.py::TestDnsProxyLifecycle::test_dns_proxy_protocol_and_allowlist_edge_branches",
    "tests/test_dbus_proxy_lifecycle.py::TestDBusProxyBranchesAndLive::test_dbus_proxy_validation_and_error_branches",
    "tests/test_dbus_proxy_lifecycle.py::TestDBusProxyBranchesAndLive::test_session_popen_failure_timeout_detach_and_force_kill",
    "tests/test_dbus_proxy_lifecycle.py::TestDBusProxyBranchesAndLive::test_real_dbus_daemon_and_xdg_dbus_proxy_lifecycle",
    "tests/test_dbus_proxy_lifecycle.py::TestDBusProxyBranchesAndLive::test_live_notifications_policy_blocks_activation_token_and_close_notification_351",
    "tests/test_port_forwarder_lifecycle.py::TestPortForwarderAndControlServerLifecycle::test_inprocess_forwarder_expose_remap_cut_resume_and_unexpose",
    "tests/test_port_forwarder_lifecycle.py::TestPortForwarderAndControlServerLifecycle::test_daemon_crash_restart_failed_launches_and_static_port_not_found",
    *(
        f"tests/test_port_forwarder_lifecycle.py::TestPortForwarderAndControlServerLifecycle::test_recv_scm_rights_socket_closes_all_fds_on_every_error[{case}]"
        for case in ("missing", "empty", "bad_json", "not_dict", "ok_false", "zero_fds", "two_fds")
    ),
    "tests/test_port_forwarder_lifecycle.py::TestPortForwarderAndControlServerLifecycle::test_control_server_policy_rollback_dial_and_main_branches",
    "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder::test_prepare_fds_redaction_and_log_helpers",
    "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder::test_run_with_pty_and_without_pty_lifecycle",
    "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder::test_run_detached_crash_snippet_and_cleanup_on_errors",
    "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder::test_detach_holder_log_relay_signals_quarantine_and_main",
    "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder::test_extra_process_runner_and_detach_holder_branches",
)

_OPT_IN_RE = re.compile(r"\bBUI_TEST_NETWORK\b")
_IGNORE_OPT_IN_FILES = frozenset({
    # Referenced only in assertions checking workflow/test configuration
    "test_final_audit_cleanup.py",
})


def _covered_test_files() -> set[str]:
    return {target.split("::", 1)[0] for target in LIVE_TEST_TARGETS}


def validate_manifest(repo_root: Path = REPO_ROOT) -> list[str]:
    """Validate that all targets exist and every BUI_TEST_NETWORK test file is included."""
    errors: list[str] = []
    covered = _covered_test_files()

    for target in LIVE_TEST_TARGETS:
        rel_path = target.split("::", 1)[0]
        if not (repo_root / rel_path).is_file():
            errors.append(f"Missing required live test file: {rel_path}")

    tests_dir = repo_root / "tests"
    for path in sorted(tests_dir.glob("test_*.py")):
        if path.name in _IGNORE_OPT_IN_FILES:
            continue
        rel = f"tests/{path.name}"
        text = path.read_text(encoding="utf-8", errors="replace")
        if _OPT_IN_RE.search(text) and rel not in covered:
            errors.append(f"Opt-in live test file references BUI_TEST_NETWORK but is omitted: {rel}")

    return errors


def _live_env() -> dict[str, str]:
    env = dict(os.environ)
    env["BUI_TEST_NETWORK"] = "1"
    env["BUI_FAIL_ON_UNEXPECTED_SKIP"] = "1"
    env.setdefault("BUI_TEST_HOST_DNS", "0")
    return env


def verify_collection(
    env: dict[str, str],
    repo_root: Path = REPO_ROOT,
    extra_args: tuple[str, ...] | list[str] = (),
) -> list[str]:
    """Run ``pytest --collect-only -q`` and verify every required live node ID is collected."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-o",
            "addopts=",
            "--collect-only",
            "-q",
            *LIVE_TEST_TARGETS,
            *extra_args,
        ],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return [
            f"pytest --collect-only failed (code {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        ]
    collected = {line.strip() for line in proc.stdout.splitlines() if "::" in line}
    errors: list[str] = []
    for prefix in REQUIRED_LIVE_FILE_PREFIXES:
        if not any(nid.startswith(prefix) for nid in collected):
            errors.append(f"Missing required live test file collection matching: {prefix}")
    for nodeid in REQUIRED_LIVE_NODEIDS:
        if nodeid not in collected:
            errors.append(f"Missing required live test node ID: {nodeid}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run authoritative live sandbox/proxy tests")
    parser.add_argument("--list", action="store_true", help="Print configured live test targets")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate manifest and pytest collection without executing tests",
    )
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER, help="Extra arguments for pytest")
    args = parser.parse_args(argv)

    if args.list:
        for target in LIVE_TEST_TARGETS:
            print(target)
        return 0

    extra = list(args.pytest_args)
    if extra and extra[0] == "--":
        extra = extra[1:]

    errors = validate_manifest()
    env = _live_env()
    if not errors:
        errors.extend(verify_collection(env, extra_args=extra))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.check_only:
        print(
            f"Validated {len(LIVE_TEST_TARGETS)} live targets, "
            f"{len(REQUIRED_LIVE_FILE_PREFIXES)} file prefixes, and "
            f"{len(REQUIRED_LIVE_NODEIDS)} required live test node IDs."
        )
        return 0

    cmd = [sys.executable, "-m", "pytest", *LIVE_TEST_TARGETS, "-v", *extra]
    return subprocess.run(cmd, cwd=str(REPO_ROOT), env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
