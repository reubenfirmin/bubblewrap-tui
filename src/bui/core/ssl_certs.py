"""OpenSSL configuration and public TLS trust-store discovery (#238, #283).

Inspects host CA bundles, certificate directories, OpenSSL configs, and
crypto-policy drop-ins while strictly rejecting private keys (PEM and DER),
``private/`` directories, and symlinks or ``.include`` targets escaping the
approved public allowlist.
"""

from __future__ import annotations

import os
import posixpath
import re
import ssl
from pathlib import Path

_SSL_TRUST_CANDIDATES: tuple[str, ...] = (
    "/etc/ssl/certs",
    "/etc/ssl/cert.pem",
    "/etc/pki/tls/certs",
    "/etc/pki/ca-trust/extracted",
    "/etc/ca-certificates",
    "/usr/share/ca-certificates",
    "/usr/local/share/ca-certificates",
)

_SSL_CONFIG_CANDIDATES: tuple[str, ...] = (
    "/etc/ssl/openssl.cnf",
    "/etc/ssl/ct_log_list.cnf",
    "/etc/pki/tls/openssl.cnf",
    "/etc/pki/tls/ct_log_list.cnf",
    "/etc/pki/tls/fips_local.cnf",
    "/etc/crypto-policies/back-ends/openssl.config",
    "/etc/crypto-policies/back-ends/opensslcnf.config",
    "/etc/crypto-policies/back-ends/openssl_fips.config",
)

# Drop-in config directories are NEVER mounted wholesale (avoiding .key/private/ exposure, #238);
# instead their approved .cnf/.conf/.config files are enumerated and bound individually.
_SSL_DROPIN_DIR_CANDIDATES: tuple[str, ...] = (
    "/etc/pki/tls/openssl.d",
)

# Strict public-only allowlist for SSL trust stores, OpenSSL config, and crypto policies (#238).
# Never includes /etc, /etc/ssl, /etc/pki/tls, wholesale /usr/lib/ssl, or any private/ directory.
_APPROVED_SSL_PUBLIC_PREFIXES: tuple[str, ...] = (
    *_SSL_TRUST_CANDIDATES,
    *_SSL_CONFIG_CANDIDATES,
    *_SSL_DROPIN_DIR_CANDIDATES,
    "/etc/crypto-policies/local.d",
    "/usr/share/crypto-policies",
    "/usr/lib/ssl/openssl.cnf",
    "/usr/lib/ssl/certs",
    "/usr/lib/ssl/ct_log_list.cnf",
)

_PRIVATE_KEY_SUFFIXES = (".key", ".p12", ".pfx", ".jks")
_TRUST_PUBLIC_SUFFIXES = (
    ".crt",
    ".cer",
    ".pem",
    ".der",
    ".ca-bundle",
    ".bundle",
    ".p11-kit",
    ".trust",
)
_TRUST_PUBLIC_EXACT_NAMES = frozenset({
    "ca-certificates.conf",
    "ca-certificates.crt",
    "ca-bundle.crt",
    "ca-bundle.trust.crt",
    "cert.pem",
})
_TRUST_HASH_LINK_RE = re.compile(r"^[0-9a-fA-F]{8}\.(?:r?[0-9]+)$")
_PEM_PRIVATE_KEY_RE = re.compile(rb"-----BEGIN [A-Z0-9 _-]*PRIVATE KEY-----")
_OPENSSL_CONFIG_SUFFIXES = (".cnf", ".conf", ".config")
_OPENSSL_INCLUDE_RE = re.compile(r"^\s*\.include(?:\s*=\s*|\s+)(.+?)\s*$")
_MAX_OPENSSL_INCLUDE_DEPTH = 2
_MAX_OPENSSL_INCLUDES = 16
_MAX_DER_CERT_BYTES = 1024 * 1024  # 1 MiB cap for DER X.509 certificate validation (#238)


def _strip_openssl_inline_comment(raw_value: str) -> str:
    """Strip unquoted inline ``# ...`` comments and surrounding quotes per OpenSSL ``config(5)`` (#238)."""
    in_quote: str | None = None
    out: list[str] = []
    i = 0
    while i < len(raw_value):
        ch = raw_value[i]
        if in_quote:
            if ch == "\\" and i + 1 < len(raw_value):
                out.append(raw_value[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            else:
                out.append(ch)
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "#":
                break
            else:
                out.append(ch)
        i += 1
    return "".join(out).strip()


def _is_approved_trust_filename(name: str) -> bool:
    """Return True iff ``name`` matches an approved public CA trust file or hash link (#238)."""
    if not name or "\x00" in name:
        return False
    low = name.lower()
    if low.endswith(_PRIVATE_KEY_SUFFIXES):
        return False
    return (
        low in _TRUST_PUBLIC_EXACT_NAMES
        or low.endswith(_TRUST_PUBLIC_SUFFIXES)
        or bool(_TRUST_HASH_LINK_RE.match(name))
    )


def _is_valid_der_public_cert(host_path: Path) -> bool:
    """Return True iff ``host_path`` parses strictly as a public DER X.509 certificate (#238)."""
    try:
        size = host_path.stat().st_size
        if size <= 0 or size > _MAX_DER_CERT_BYTES:
            return False
        data = host_path.read_bytes()
    except OSError:
        return False
    if not data or data[0] != 0x30:
        return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=data)
        return True
    except (ssl.SSLError, ValueError, TypeError, OSError):
        return False


def _file_contains_private_key(host_path: Path) -> bool:
    """Scan ``host_path`` for PEM private-key blocks; fail closed on unreadable files (#238)."""
    try:
        with open(host_path, "rb") as fh:
            tail = b""
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                window = tail + chunk
                if _PEM_PRIVATE_KEY_RE.search(window):
                    return True
                tail = window[-128:]
        return False
    except OSError:
        return True


def _file_has_binary_or_der_prefix(host_path: Path) -> bool:
    """Return True if ``host_path`` starts with ASN.1 DER SEQUENCE (0x30) or contains NUL bytes."""
    try:
        with open(host_path, "rb") as fh:
            head = fh.read(4096)
        if not head:
            return False
        return head[0] == 0x30 or b"\x00" in head
    except OSError:
        return True


def _is_approved_trust_file(
    guest_path: str,
    host_path: Path,
    *,
    link_name: str | None = None,
) -> bool:
    """Return True iff ``guest_path``/``host_path`` is approved public trust material without private keys (#238)."""
    if not _is_approved_ssl_guest_path(guest_path):
        return False
    base = posixpath.basename(guest_path)
    if not _is_approved_trust_filename(base):
        return False
    if link_name is not None and not _is_approved_trust_filename(link_name):
        return False
    if not host_path.is_file():
        return False
    low = base.lower()
    if low.endswith(".der"):
        return _is_valid_der_public_cert(host_path)
    if _file_contains_private_key(host_path):
        return False
    # Ambiguous binary files (e.g. DER private key disguised as .crt/.cer/.pem) must
    # validate strictly as public DER X.509 certificates (#238).
    if _file_has_binary_or_der_prefix(host_path):
        return _is_valid_der_public_cert(host_path)
    return True


def _is_crypto_policy_txt(guest_path: str) -> bool:
    """Allow Fedora/RHEL distro crypto-policy ``.txt`` targets strictly under crypto-policies dirs (#238)."""
    return guest_path.lower().endswith(".txt") and (
        guest_path.startswith("/usr/share/crypto-policies/")
        or guest_path.startswith("/etc/crypto-policies/")
    )


def _is_approved_openssl_config_file(
    guest_path: str,
    host_path: Path,
    *,
    link_name: str | None = None,
) -> bool:
    """Return True iff ``guest_path``/``host_path`` is an approved OpenSSL config file without private keys (#238)."""
    if not _is_approved_ssl_guest_path(guest_path):
        return False
    base = posixpath.basename(guest_path)
    target_ok = base.lower().endswith(_OPENSSL_CONFIG_SUFFIXES) or _is_crypto_policy_txt(guest_path)
    if not target_ok:
        return False
    if link_name is not None and not link_name.lower().endswith(_OPENSSL_CONFIG_SUFFIXES):
        return False
    if not host_path.is_file():
        return False
    if _file_contains_private_key(host_path):
        return False
    if _file_has_binary_or_der_prefix(host_path):
        return False
    return True


def _is_approved_ssl_guest_path(guest_path: str) -> bool:
    """Return True iff ``guest_path`` is a normalized, approved public SSL/OpenSSL path."""
    if not guest_path or "\x00" in guest_path or not guest_path.startswith("/"):
        return False
    norm = posixpath.normpath(guest_path)
    if norm != guest_path or ".." in norm.split("/"):
        return False
    lower_parts = [part.lower() for part in norm.split("/") if part]
    if "private" in lower_parts:
        return False
    if norm.lower().endswith(_PRIVATE_KEY_SUFFIXES):
        return False
    return any(
        norm == prefix or norm.startswith(prefix + "/")
        for prefix in _APPROVED_SSL_PUBLIC_PREFIXES
    )


def _guest_to_host_path(guest_path: str, root: Path | None) -> Path:
    if root is None:
        return Path(guest_path)
    return root / guest_path.lstrip("/")


def _resolve_guest_path(guest_path: str, root: Path | None) -> str | None:
    """Resolve symlinks for ``guest_path`` safely inside ``root`` (returning guest absolute path)."""
    host_p = _guest_to_host_path(guest_path, root)
    if root is None:
        try:
            return str(host_p.resolve())
        except OSError:
            return None

    root_resolved = root.resolve()
    cur_guest = posixpath.normpath(guest_path)
    for _ in range(16):
        if not cur_guest.startswith("/"):
            return None
        cur_host = _guest_to_host_path(cur_guest, root)
        try:
            if not cur_host.is_symlink():
                # Ensure no symlinked ancestor escapes root_resolved
                resolved_host = cur_host.resolve()
                if resolved_host == root_resolved:
                    return "/"
                if not resolved_host.is_relative_to(root_resolved):
                    return None
                return "/" + resolved_host.relative_to(root_resolved).as_posix()
            target = os.readlink(cur_host)
        except OSError:
            return None
        if target.startswith("/"):
            cur_guest = posixpath.normpath(target)
        else:
            cur_guest = posixpath.normpath(posixpath.join(posixpath.dirname(cur_guest), target))
    return None


def _parse_openssl_includes(host_file: Path, parent_guest_dir: str) -> list[str]:
    """Extract normalized guest paths referenced by ``.include`` directives in ``host_file``."""
    try:
        text = host_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    targets: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _OPENSSL_INCLUDE_RE.match(raw_line)
        if not match:
            continue
        val = _strip_openssl_inline_comment(match.group(1))
        if not val or "\x00" in val:
            continue
        if val.startswith("/"):
            guest_target = posixpath.normpath(val)
        else:
            guest_target = posixpath.normpath(posixpath.join(parent_guest_dir, val))
        targets.append(guest_target)
    return targets


def inspect_ssl_cert_paths(*, root: Path | None = None) -> tuple[list[str], list[str]]:
    """Return ``(ro_paths, diagnostics)`` for public SSL trust stores and OpenSSL config (#238).

    Preserves intended guest paths (including symlinks such as
    ``/etc/ssl/openssl.cnf`` -> ``/etc/pki/tls/openssl.cnf`` and
    ``/etc/crypto-policies/back-ends/opensslcnf.config``) while strictly
    excluding ``private/`` directories, private keys, and unapproved targets.
    """
    paths: list[str] = []
    seen: set[str] = set()
    diagnostics: list[str] = []
    include_count = 0
    saw_rejected_include = False
    saw_missing_approved_include = False

    def _record(guest_path: str) -> bool:
        nonlocal saw_rejected_include
        if not _is_approved_ssl_guest_path(guest_path):
            return False
        host_p = _guest_to_host_path(guest_path, root)
        if not (host_p.is_symlink() or host_p.exists()):
            return False
        resolved_guest = _resolve_guest_path(guest_path, root)
        if resolved_guest is None or not _is_approved_ssl_guest_path(resolved_guest):
            saw_rejected_include = True
            return False
        if not _guest_to_host_path(resolved_guest, root).exists():
            return False
        if resolved_guest not in seen:
            seen.add(resolved_guest)
            paths.append(resolved_guest)
        if host_p.is_symlink() and guest_path not in seen:
            seen.add(guest_path)
            paths.append(guest_path)
        return True

    config_queue: list[tuple[str, int]] = []
    queued_configs: set[str] = set()

    def _enqueue_config(guest_path: str, depth: int) -> None:
        if depth > _MAX_OPENSSL_INCLUDE_DEPTH or guest_path in queued_configs:
            return
        queued_configs.add(guest_path)
        config_queue.append((guest_path, depth))

    def _dir_tree_is_strictly_public(guest_dir: str, *, max_entries: int = 2048) -> bool:
        """Return True iff every descendant under ``guest_dir`` is approved public trust material (#238)."""
        nonlocal saw_rejected_include
        dir_resolved = _resolve_guest_path(guest_dir, root)
        if dir_resolved is None or not _is_approved_ssl_guest_path(dir_resolved):
            saw_rejected_include = True
            return False
        work: list[tuple[str, Path]] = [(guest_dir, _guest_to_host_path(dir_resolved, root))]
        visited_dirs: set[str] = {dir_resolved}
        checked = 0
        while work:
            cur_guest, cur_host = work.pop()
            try:
                children = sorted(cur_host.iterdir())
            except OSError:
                saw_rejected_include = True
                return False
            for entry in children:
                checked += 1
                if checked > max_entries:
                    return False
                child_guest = posixpath.join(cur_guest, entry.name)
                if not _is_approved_ssl_guest_path(child_guest):
                    saw_rejected_include = True
                    return False
                if entry.is_symlink():
                    child_resolved = _resolve_guest_path(child_guest, root)
                    if child_resolved is None or not _is_approved_ssl_guest_path(child_resolved):
                        saw_rejected_include = True
                        return False
                    child_target = _guest_to_host_path(child_resolved, root)
                    if child_target.is_dir():
                        if child_resolved not in visited_dirs:
                            visited_dirs.add(child_resolved)
                            work.append((child_guest, child_target))
                    elif not _is_approved_trust_file(
                        child_resolved, child_target, link_name=entry.name
                    ):
                        saw_rejected_include = True
                        return False
                    continue
                if entry.is_dir():
                    child_resolved = _resolve_guest_path(child_guest, root)
                    if child_resolved is None or not _is_approved_ssl_guest_path(child_resolved):
                        saw_rejected_include = True
                        return False
                    if child_resolved not in visited_dirs:
                        visited_dirs.add(child_resolved)
                        work.append((child_guest, _guest_to_host_path(child_resolved, root)))
                    continue
                if not _is_approved_trust_file(child_guest, entry):
                    saw_rejected_include = True
                    return False
        return True

    def _record_trust_candidate(guest_path: str) -> None:
        """Bind clean trust dirs directly, or per-entry public trust files/links if any unapproved file exists (#238)."""
        nonlocal saw_rejected_include
        if not _is_approved_ssl_guest_path(guest_path):
            return
        host_p = _guest_to_host_path(guest_path, root)
        if not (host_p.is_symlink() or host_p.exists()):
            return
        resolved_guest = _resolve_guest_path(guest_path, root)
        if resolved_guest is None or not _is_approved_ssl_guest_path(resolved_guest):
            saw_rejected_include = True
            return
        resolved_host = _guest_to_host_path(resolved_guest, root)
        if not resolved_host.exists():
            return
        if not resolved_host.is_dir():
            if _is_approved_trust_file(
                resolved_guest,
                resolved_host,
                link_name=posixpath.basename(guest_path) if host_p.is_symlink() else None,
            ):
                _record(guest_path)
            else:
                saw_rejected_include = True
            return
        if _dir_tree_is_strictly_public(guest_path):
            _record(guest_path)
            return
        # Directory contains private keys, private/ subdirs, unrelated files, or escaping symlinks:
        # bind ONLY individual approved public trust files, CA hash links, and clean subdirs (#238).
        work: list[tuple[str, Path]] = [(guest_path, resolved_host)]
        visited: set[str] = {resolved_guest}
        while work:
            cur_guest, cur_host = work.pop(0)
            try:
                children = sorted(cur_host.iterdir())
            except OSError:
                continue
            for entry in children:
                child_guest = posixpath.join(cur_guest, entry.name)
                if not _is_approved_ssl_guest_path(child_guest):
                    saw_rejected_include = True
                    continue
                child_resolved = _resolve_guest_path(child_guest, root)
                if child_resolved is None or not _is_approved_ssl_guest_path(child_resolved):
                    saw_rejected_include = True
                    continue
                child_target_host = _guest_to_host_path(child_resolved, root)
                if not child_target_host.exists():
                    continue
                if entry.is_symlink():
                    if child_target_host.is_dir():
                        if _dir_tree_is_strictly_public(child_guest):
                            _record(child_guest)
                        elif child_resolved not in visited:
                            visited.add(child_resolved)
                            work.append((child_guest, child_target_host))
                    elif _is_approved_trust_file(
                        child_resolved, child_target_host, link_name=entry.name
                    ):
                        _record(child_guest)
                    else:
                        saw_rejected_include = True
                elif child_target_host.is_dir():
                    if _dir_tree_is_strictly_public(child_guest):
                        _record(child_guest)
                    elif child_resolved not in visited:
                        visited.add(child_resolved)
                        work.append((child_guest, child_target_host))
                elif _is_approved_trust_file(child_resolved, child_target_host):
                    _record(child_guest)
                else:
                    saw_rejected_include = True

    for candidate in _SSL_TRUST_CANDIDATES:
        _record_trust_candidate(candidate)

    for candidate in _SSL_CONFIG_CANDIDATES:
        cand_host = _guest_to_host_path(candidate, root)
        if not (cand_host.is_symlink() or cand_host.exists()):
            continue
        cand_resolved = _resolve_guest_path(candidate, root)
        if cand_resolved is None:
            saw_rejected_include = True
            continue
        cand_target = _guest_to_host_path(cand_resolved, root)
        if not cand_target.exists():
            continue
        if not _is_approved_openssl_config_file(
            cand_resolved,
            cand_target,
            link_name=posixpath.basename(candidate) if cand_host.is_symlink() else None,
        ):
            saw_rejected_include = True
            continue
        if _record(candidate):
            _enqueue_config(candidate, 0)

    for dropin_dir in _SSL_DROPIN_DIR_CANDIDATES:
        dir_host = _guest_to_host_path(dropin_dir, root)
        if dir_host.exists():
            dir_resolved = _resolve_guest_path(dropin_dir, root)
            if dir_resolved is None or not _is_approved_ssl_guest_path(dir_resolved):
                saw_rejected_include = True
            else:
                _enqueue_config(dropin_dir, 0)

    while config_queue and include_count < _MAX_OPENSSL_INCLUDES:
        cfg_guest, depth = config_queue.pop(0)
        resolved_guest = _resolve_guest_path(cfg_guest, root)
        if resolved_guest is None or not _is_approved_ssl_guest_path(resolved_guest):
            saw_rejected_include = True
            continue
        cfg_host = _guest_to_host_path(resolved_guest, root)
        files_to_scan: list[tuple[str, Path]] = []
        if cfg_host.is_file():
            files_to_scan.append((resolved_guest, cfg_host))
        elif cfg_host.is_dir():
            # Enumerate and individually bind ONLY approved public config files;
            # never wholesale-mount drop-in directories (#238).
            try:
                for entry in sorted(cfg_host.iterdir()):
                    entry_guest = posixpath.join(cfg_guest, entry.name)
                    if not _is_approved_ssl_guest_path(entry_guest):
                        saw_rejected_include = True
                        continue
                    entry_resolved = _resolve_guest_path(entry_guest, root)
                    if entry_resolved is None or not _is_approved_ssl_guest_path(entry_resolved):
                        saw_rejected_include = True
                        continue
                    entry_target_host = _guest_to_host_path(entry_resolved, root)
                    if _is_approved_openssl_config_file(
                        entry_resolved,
                        entry_target_host,
                        link_name=entry.name if entry.is_symlink() else None,
                    ):
                        if _record(entry_guest):
                            files_to_scan.append((entry_resolved, entry_target_host))
                    else:
                        saw_rejected_include = True
            except OSError:
                continue

        for file_guest, file_host in files_to_scan:
            parent_dir = posixpath.dirname(file_guest)
            for inc_guest in _parse_openssl_includes(file_host, parent_dir):
                if include_count >= _MAX_OPENSSL_INCLUDES:
                    break
                if not _is_approved_ssl_guest_path(inc_guest):
                    saw_rejected_include = True
                    continue
                inc_host = _guest_to_host_path(inc_guest, root)
                if not (inc_host.is_symlink() or inc_host.exists()):
                    if "/crypto-policies/" in inc_guest:
                        saw_missing_approved_include = True
                    continue
                inc_resolved = _resolve_guest_path(inc_guest, root)
                if inc_resolved is None or not _is_approved_ssl_guest_path(inc_resolved):
                    saw_rejected_include = True
                    continue
                inc_resolved_host = _guest_to_host_path(inc_resolved, root)
                if not inc_resolved_host.exists():
                    if "/crypto-policies/" in inc_guest:
                        saw_missing_approved_include = True
                    continue
                if inc_resolved_host.is_dir():
                    # Do not wholesale-bind included directories; enqueue for per-file enumeration (#238)
                    include_count += 1
                    _enqueue_config(inc_guest, depth + 1)
                elif _is_approved_openssl_config_file(
                    inc_resolved,
                    inc_resolved_host,
                    link_name=posixpath.basename(inc_guest) if inc_host.is_symlink() else None,
                ):
                    if _record(inc_guest):
                        include_count += 1
                        _enqueue_config(inc_guest, depth + 1)
                else:
                    saw_rejected_include = True

    # Order parent directories before any child paths beneath them so bwrap binds
    # never shadow a child file bind with a later parent directory bind (#238).
    paths = [p for _depth, _idx, p in sorted((p.count("/"), i, p) for i, p in enumerate(paths))]

    if not paths:
        diagnostics.append(
            "No host SSL trust store or OpenSSL config paths detected "
            "(HTTPS verification and OpenSSL cert generation may fail)"
        )
    elif not any(p in paths for p in ("/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf")):
        diagnostics.append(
            "No approved host openssl.cnf detected "
            "(checked /etc/ssl/openssl.cnf and /etc/pki/tls/openssl.cnf); "
            "OpenSSL certificate generation may fail"
        )
    if saw_missing_approved_include:
        diagnostics.append(
            "One or more referenced crypto-policy include files were unavailable on the host"
        )
    if saw_rejected_include:
        diagnostics.append(
            "Skipped one or more unapproved or private OpenSSL symlink/include targets"
        )

    return paths, diagnostics


def find_ssl_cert_paths(*, root: Path | None = None) -> list[str]:
    """Dynamically find public SSL trust store and OpenSSL config paths on this system (#238)."""
    paths, _ = inspect_ssl_cert_paths(root=root)
    return paths
