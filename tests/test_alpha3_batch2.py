"""Tests for 2.0.0-alpha3 #238: scoped OpenSSL config & crypto-policy support."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.detection import find_ssl_cert_paths, inspect_ssl_cert_paths
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.model.serializers import network_to_args, network_to_summary
from bui.core.profiles import Profile


class TestOpenSslPathDiscovery:
    """Verify Fedora/Debian layouts, symlink safety, bounded .include parsing, and exclusions (#238)."""

    def test_fedora_layout_includes_config_dropins_and_crypto_policy_excluding_private(self, tmp_path):
        # Set up synthetic Fedora-style tree
        (tmp_path / "etc/pki/tls/certs").mkdir(parents=True)
        (tmp_path / "etc/pki/tls/openssl.d").mkdir(parents=True)
        (tmp_path / "etc/pki/tls/private").mkdir(parents=True)
        (tmp_path / "etc/pki/ca-trust/extracted/pem").mkdir(parents=True)
        (tmp_path / "etc/crypto-policies/back-ends").mkdir(parents=True)
        (tmp_path / "etc/ssl").mkdir(parents=True)
        (tmp_path / "usr/share/crypto-policies/DEFAULT").mkdir(parents=True)

        cp_target = tmp_path / "usr/share/crypto-policies/DEFAULT/opensslcnf.txt"
        cp_target.write_text("CipherString = @SECLEVEL=2\n", encoding="utf-8")
        cp_link = tmp_path / "etc/crypto-policies/back-ends/opensslcnf.config"
        cp_link.symlink_to("/usr/share/crypto-policies/DEFAULT/opensslcnf.txt")

        (tmp_path / "etc/pki/tls/openssl.d/pkcs11-provider.conf").write_text("# drop-in\n", encoding="utf-8")
        # Private key & private subdir inside openssl.d must NOT be exposed (#238)
        (tmp_path / "etc/pki/tls/openssl.d/leaked.key").write_text("SECRET_KEY", encoding="utf-8")
        (tmp_path / "etc/pki/tls/openssl.d/private").mkdir()
        (tmp_path / "etc/pki/tls/openssl.d/private/hidden.cnf").write_text("SECRET", encoding="utf-8")
        # Approved symlinked drop-in & malicious symlinked drop-in inside openssl.d (#238)
        (tmp_path / "usr/share/crypto-policies/DEFAULT/extra.cnf").write_text("# extra\n", encoding="utf-8")
        (tmp_path / "etc/pki/tls/openssl.d/approved-link.cnf").symlink_to(
            "/usr/share/crypto-policies/DEFAULT/extra.cnf"
        )
        (tmp_path / "etc/pki/tls/openssl.d/evil-link.cnf").symlink_to("/etc/shadow")
        # /usr/lib/ssl/private must NOT be exposed even if present
        (tmp_path / "usr/lib/ssl/private").mkdir(parents=True)
        (tmp_path / "usr/lib/ssl/private/secret.key").write_text("SECRET", encoding="utf-8")

        (tmp_path / "etc/pki/tls/ct_log_list.cnf").write_text("# ct\n", encoding="utf-8")
        (tmp_path / "etc/pki/tls/openssl.cnf").write_text(
            ".include /etc/pki/tls/openssl.d # inline comment per config(5)\n"
            ".include = /etc/crypto-policies/back-ends/opensslcnf.config # distro policy\n"
            ".include /etc/crypto-policies/back-ends/openssl_fips.config\n"
            ".include /etc/shadow\n"
            ".include /etc/pki/tls/private/server.key\n",
            encoding="utf-8",
        )
        (tmp_path / "etc/ssl/openssl.cnf").symlink_to("/etc/pki/tls/openssl.cnf")
        (tmp_path / "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem").write_text("CA", encoding="utf-8")
        (tmp_path / "etc/ssl/cert.pem").symlink_to("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")
        (tmp_path / "etc/pki/tls/private/server.key").write_text("SECRET", encoding="utf-8")
        (tmp_path / "etc/shadow").write_text("root:x", encoding="utf-8")

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)

        assert "/etc/pki/tls/openssl.cnf" in paths
        assert "/etc/ssl/openssl.cnf" in paths
        # Individual approved drop-in files bound (including approved symlink target);
        # wholesale /etc/pki/tls/openssl.d directory is NOT bound (#238).
        assert "/etc/pki/tls/openssl.d" not in paths
        assert "/etc/pki/tls/openssl.d/pkcs11-provider.conf" in paths
        assert "/etc/pki/tls/openssl.d/approved-link.cnf" in paths
        assert "/usr/share/crypto-policies/DEFAULT/extra.cnf" in paths
        assert "/etc/pki/tls/ct_log_list.cnf" in paths
        assert "/etc/crypto-policies/back-ends/opensslcnf.config" in paths
        assert "/usr/share/crypto-policies/DEFAULT/opensslcnf.txt" in paths
        assert "/etc/pki/ca-trust/extracted" in paths
        assert "/etc/ssl/cert.pem" in paths
        # Parent directory bind must precede child file bind (#238)
        assert paths.index("/etc/pki/ca-trust/extracted") < paths.index(
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
        )
        # Strictly exclude private dirs, keys, /etc, wholesale /usr/lib/ssl, and unapproved include targets
        for forbidden in (
            "/etc",
            "/etc/ssl",
            "/etc/pki/tls",
            "/etc/pki/tls/private",
            "/etc/pki/tls/openssl.d",
            "/etc/pki/tls/openssl.d/leaked.key",
            "/etc/pki/tls/openssl.d/private",
            "/etc/pki/tls/openssl.d/evil-link.cnf",
            "/usr/lib/ssl",
            "/usr/lib/ssl/private",
            "/etc/shadow",
        ):
            assert forbidden not in paths
        assert not any("private" in p or p.endswith(".key") or "shadow" in p for p in paths)
        assert any("unapproved" in d.lower() or "private" in d.lower() for d in diags)
        assert any("crypto-policy" in d.lower() and "unavailable" in d.lower() for d in diags)

    def test_debian_layout_and_missing_optional_fedora_paths(self, tmp_path):
        (tmp_path / "etc/ssl/certs").mkdir(parents=True)
        (tmp_path / "etc/ssl/private").mkdir(parents=True)
        (tmp_path / "usr/share/ca-certificates").mkdir(parents=True)
        (tmp_path / "etc/ssl/openssl.cnf").write_text("[ req ]\ndefault_bits = 2048\n", encoding="utf-8")
        (tmp_path / "etc/ssl/private/host.key").write_text("SECRET", encoding="utf-8")

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)
        assert "/etc/ssl/openssl.cnf" in paths
        assert "/etc/ssl/certs" in paths
        assert "/usr/share/ca-certificates" in paths
        assert not any("private" in p or p.endswith(".key") for p in paths)
        assert diags == []

    def test_rejects_malicious_symlink_and_relative_private_include(self, tmp_path):
        (tmp_path / "etc/ssl/private").mkdir(parents=True)
        (tmp_path / "etc/pki/tls/private").mkdir(parents=True)
        (tmp_path / "etc/ssl/private/secret.cnf").write_text("SECRET", encoding="utf-8")
        (tmp_path / "etc/pki/tls/private/host.key").write_text("SECRET", encoding="utf-8")
        (tmp_path / "etc/hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")

        # Symlink escaping approved prefix into private key
        (tmp_path / "etc/ssl/openssl.cnf").symlink_to("/etc/pki/tls/private/host.key")
        # Valid config with malicious relative/absolute includes
        (tmp_path / "etc/pki/tls/openssl.cnf").write_text(
            ".include ../private/secret.cnf\n"
            ".include ../../etc/hosts\n"
            ".include /etc/ssl/private/secret.cnf\n",
            encoding="utf-8",
        )

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)
        assert "/etc/ssl/openssl.cnf" not in paths
        assert "/etc/pki/tls/openssl.cnf" in paths
        assert not any("private" in p or "hosts" in p or "secret" in p for p in paths)
        # Non-leaking diagnostic must not reveal unapproved target names
        joined = " ".join(diags)
        assert "secret.cnf" not in joined
        assert "hosts" not in joined

    def test_serializer_opt_out_and_policy_preview_diagnostics(self, tmp_path):
        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.bind_ssl_certs = False

        args_off = network_to_args(cfg.network, cfg.network_filter)
        assert not any("openssl" in a or "/etc/pki" in a or "/etc/ssl" in a for a in args_off)
        assert "SSL/OpenSSL" not in (network_to_summary(cfg.network, cfg.network_filter) or "")

        cfg.network.bind_ssl_certs = True
        sample_paths = ["/etc/ssl/certs", "/etc/pki/tls/openssl.cnf"]
        with patch("bui.core.detection.inspect_ssl_cert_paths", return_value=(sample_paths, [])):
            summary = network_to_summary(cfg.network, cfg.network_filter)
            assert summary is not None
            assert "SSL/OpenSSL (read-only): /etc/ssl/certs, /etc/pki/tls/openssl.cnf" in summary
            # Plain get_explanation() also surfaces effective read-only SSL/OpenSSL paths
            explanation = cfg.get_explanation()
            assert "SSL/OpenSSL (read-only):" in explanation

        # Missing openssl.cnf produces a clear diagnostic in preview
        with patch(
            "bui.core.detection.inspect_ssl_cert_paths",
            return_value=(["/etc/ssl/certs"], ["No approved host openssl.cnf detected"]),
        ):
            summary_missing = network_to_summary(cfg.network, cfg.network_filter)
            assert summary_missing is not None
            assert "SSL/OpenSSL note: No approved host openssl.cnf detected" in summary_missing


def _build_minimal_bwrap_config(tmp_path: Path, script: str, *, bind_ssl_certs: bool) -> SandboxConfig:
    from bui.core.compartments import Compartment

    profiles_dir = tmp_path / "profiles"
    ensure_profiles_initialized(profiles_dir)
    # Build via a disposable Compartment(policy="ai-cli") rather than raw profile JSON (#238)
    comp = Compartment(name="disp-openssl-test", policy="ai-cli", disposable=True)
    cfg, _ = Profile(profiles_dir / f"{comp.policy}.json").load(["/usr/bin/python3", "-c", script])
    cfg.network.share_net = False
    cfg.network.bind_resolv_conf = False
    cfg.network.bind_ssl_certs = bind_ssl_certs
    cfg.environment.clear_env = True
    cfg.namespace.unshare_net = True
    cfg.namespace.unshare_user = True
    cfg.process.bind_cwd = False
    for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
        if Path(sys_dir).exists() and not any(b.path == Path(sys_dir) for b in cfg.bound_dirs):
            cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
    return cfg


@pytest.mark.skipif(
    os.environ.get("BUI_TEST_NETWORK") != "1"
    or not shutil.which("bwrap")
    or not shutil.which("openssl"),
    reason="requires BUI_TEST_NETWORK=1, bwrap, and openssl",
)
class TestOpenSslLiveSandbox:
    """Live disposable-compartment verification for OpenSSL cert generation and TLS trust (#238)."""

    def test_live_disposable_ai_cli_generates_and_verifies_openssl_cert_and_https_trust(self, tmp_path, monkeypatch):
        from bui.core.compartments import NetworkOverrides, create_compartment
        from bui.core.launch import run_compartment_command

        base_dir = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        state_dir = tmp_path / "state"
        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        ensure_profiles_initialized(profiles_dir)
        monkeypatch.setattr("bui.core.launch.BUI_PROFILES_DIR", profiles_dir)
        monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        create_compartment(
            "disp-openssl",
            policy="ai-cli",
            disposable=True,
            network=NetworkOverrides(share_net=False),
            base_dir=base_dir,
        )

        host_has_cp = Path("/etc/crypto-policies/back-ends/opensslcnf.config").exists()
        script = f"HOST_HAS_CRYPTO_POLICY = {host_has_cp!r}\n" + r"""
import os, socket, ssl, subprocess, threading
from pathlib import Path

key = Path("/tmp/bui-test.key")
crt = Path("/tmp/bui-test.crt")
try:
    r = subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(crt),
            "-days", "1", "-nodes", "-subj", "/CN=localhost",
        ],
        capture_output=True, text=True, check=False,
    )
    assert r.returncode == 0, r.stderr
    assert key.is_file() and crt.is_file()

    # Verify cert and key match and verify self-signed chain
    km = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"], text=True)
    cm = subprocess.check_output(["openssl", "x509", "-in", str(crt), "-pubkey", "-noout"], text=True)
    assert km == cm
    vr = subprocess.run(["openssl", "verify", "-CAfile", str(crt), str(crt)], capture_output=True, text=True)
    assert vr.returncode == 0, vr.stdout + vr.stderr

    # System trust store must be accessible via default verify paths (and cafile loads >0 CAs)
    vp = ssl.get_default_verify_paths()
    assert (vp.cafile and os.path.isfile(vp.cafile)) or (vp.capath and os.path.isdir(vp.capath)), vp
    cafile = vp.cafile or ("/etc/ssl/cert.pem" if os.path.isfile("/etc/ssl/cert.pem") else None)
    if cafile:
        assert len(ssl.create_default_context(cafile=cafile).get_ca_certs()) > 0
    default_ctx = ssl.create_default_context()

    # Local TLS handshake over socketpair verifies cert validation + untrusted rejection
    srv_raw, cli_raw = socket.socketpair()
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    ok_ctx = ssl.create_default_context(cafile=str(crt))
    errs = []
    def _srv():
        try:
            with srv_ctx.wrap_socket(srv_raw, server_side=True) as s:
                s.sendall(b"ok")
        except Exception as e:
            errs.append(e)
    t = threading.Thread(target=_srv)
    t.start()
    with ok_ctx.wrap_socket(cli_raw, server_hostname="localhost") as c:
        assert c.recv(8) == b"ok"
    t.join(timeout=5)
    assert not errs, errs

    # Untrusted client context must reject self-signed cert
    srv_raw2, cli_raw2 = socket.socketpair()
    def _serve_ignore(ctx, sock):
        try:
            with ctx.wrap_socket(sock, server_side=True):
                pass
        except Exception:
            pass
    t2 = threading.Thread(target=lambda: _serve_ignore(srv_ctx, srv_raw2))
    t2.start()
    try:
        default_ctx.wrap_socket(cli_raw2, server_hostname="localhost")
    except ssl.SSLCertVerificationError:
        pass
    else:
        raise AssertionError("Expected SSLCertVerificationError for untrusted cert")
    t2.join(timeout=5)

    # Verify host distro crypto-policy file is present inside the sandbox when present on host (#238)
    if HOST_HAS_CRYPTO_POLICY:
        assert os.path.isfile("/etc/crypto-policies/back-ends/opensslcnf.config")
        assert len(Path("/etc/crypto-policies/back-ends/opensslcnf.config").read_text()) > 0

    # Private dirs and /etc/shadow must remain inaccessible
    for forbidden in ("/etc/shadow", "/etc/pki/tls/private", "/etc/ssl/private"):
        assert not os.path.exists(forbidden), f"unexpectedly exposed: {forbidden}"
finally:
    key.unlink(missing_ok=True)
    crt.unlink(missing_ok=True)
"""
        with pytest.raises(SystemExit) as exc_info:
            run_compartment_command(
                "disp-openssl",
                ["/usr/bin/python3", "-c", script],
                bind_cwd=False,
                base_dir=base_dir,
                use_pty=False,
                quiet=True,
            )
        assert exc_info.value.code == 0
        # Disposable compartment must not retain a persistent home dir on disk after exit
        assert not (base_dir / "disp-openssl" / "home").exists()

    def test_live_bind_ssl_certs_opt_out_hides_openssl_config(self, tmp_path):
        script = (
            "import os\n"
            "for p in ('/etc/pki/tls/openssl.cnf', '/etc/ssl/openssl.cnf', '/etc/crypto-policies/back-ends/opensslcnf.config'):\n"
            "    assert not os.path.exists(p), f'opt-out leaked {p}'\n"
        )
        cfg = _build_minimal_bwrap_config(tmp_path, script, bind_ssl_certs=False)
        res = subprocess.run(cfg.build_command(), capture_output=True, text=True, timeout=30)
        assert res.returncode == 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
