"""Shared in-memory Secret Service stand-in for keyring tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


class FakeSecretTool:
    """In-memory stand-in for host D-Bus Secret Service probe + ``secret-tool``."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], bytes] = {}
        self.locked_store: dict[tuple[str, str], bytes] = {}
        self.calls: list[list[str]] = []
        self.locked = False
        self.service_unavailable = False
        self.fail_lookup_key: str | None = None
        self.corrupt_readback_key: str | None = None

    def _search_items_json(self, argv: list[str]) -> str:
        attrs: dict[str, str] = {}
        if "a{ss}" in argv:
            pos = argv.index("a{ss}")
            count = int(argv[pos + 1])
            pair_tokens = argv[pos + 2 : pos + 2 + 2 * count]
            for i in range(0, len(pair_tokens), 2):
                attrs[pair_tokens[i]] = pair_tokens[i + 1]
        mid = attrs.get("bui.media_id", "")
        key = attrs.get("bui.key")

        def _matches(mapping: dict[tuple[str, str], bytes], col: str) -> list[str]:
            out: list[str] = []
            for idx, (m, k) in enumerate(sorted(mapping)):
                if m == mid and (key is None or k == key):
                    out.append(f"/org/freedesktop/secrets/collection/{col}/{idx}")
            return out

        if self.locked:
            unlocked_paths: list[str] = []
            locked_paths = _matches(self.store, "login") + _matches(self.locked_store, "secondary")
        else:
            unlocked_paths = _matches(self.store, "login")
            locked_paths = _matches(self.locked_store, "secondary")
        return json.dumps({"type": "aoao", "data": [unlocked_paths, locked_paths]})

    def run(self, argv, *, input=None, text=False, **_kwargs):
        self.calls.append(list(argv))
        exe = Path(argv[0]).name

        # D-Bus lock-state and SearchItems probes (busctl / gdbus / dbus-send) — never decrypts secrets
        if exe in ("busctl", "gdbus", "dbus-send"):
            if self.service_unavailable:
                return subprocess.CompletedProcess(
                    argv, 1, stdout="", stderr="org.freedesktop.DBus.Error.ServiceUnknown"
                )
            if "SearchItems" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=self._search_items_json(argv), stderr=""
                )
            val = "b true\n" if self.locked else "b false\n"
            return subprocess.CompletedProcess(argv, 0, stdout=val, stderr="")

        assert argv[1] != "search", "detect_keyring_status must NEVER run secret-tool search"

        if self.locked:
            err = "Cannot access locked keyring" if text else b"Cannot access locked keyring"
            empty = "" if text else b""
            return subprocess.CompletedProcess(argv, 1, stdout=empty, stderr=err)

        cmd = argv[1]
        attrs: dict[str, str] = {}
        idx = 2
        while idx < len(argv):
            if argv[idx].startswith("--"):
                idx += 1
                continue
            if idx + 1 < len(argv):
                attrs[argv[idx]] = argv[idx + 1]
                idx += 2
            else:
                break
        media_id = attrs.get("bui.media_id", "")
        key = attrs.get("bui.key", "")
        if cmd == "store":
            raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
            self.store[(media_id, key)] = raw
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if cmd == "lookup":
            if self.fail_lookup_key == key:
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated lookup failure")
            if (media_id, key) not in self.store:
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            val = self.store[(media_id, key)]
            if self.corrupt_readback_key == key:
                val = val + b"_CORRUPTED"
            return subprocess.CompletedProcess(argv, 0, stdout=val, stderr=b"")
        if cmd == "clear":
            if key:
                self.store.pop((media_id, key), None)
            else:
                for mk in [k for k in self.store if k[0] == media_id]:
                    del self.store[mk]
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        return subprocess.CompletedProcess(argv, 2, stdout=b"", stderr=f"unexpected cmd {cmd}".encode())


def install_fake_keyring(monkeypatch) -> FakeSecretTool:
    """Wire a ``FakeSecretTool`` into ``bui.core.compartments.secrets``."""
    ft = FakeSecretTool()

    def _which(name: str) -> str | None:
        if name == "secret-tool":
            return "/usr/bin/secret-tool"
        if name == "busctl":
            return "/usr/bin/busctl"
        return None

    monkeypatch.setattr("bui.core.compartments.secrets.shutil.which", _which)
    monkeypatch.setattr("bui.core.compartments.secrets._has_session_bus", lambda: True)
    monkeypatch.setattr("bui.core.compartments.secrets.subprocess.run", ft.run)
    return ft
