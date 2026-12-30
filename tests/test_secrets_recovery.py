"""Recovery, rollback, and locked-collection tests for keyring secrets (#236)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.compartments import (
    CompartmentError,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    load_compartment,
    migrate_compartment_secrets,
    set_compartment_secret,
)
from bui.core.compartments.secrets import KeyringStatus
from helpers.secrets import FakeSecretTool as _FakeSecretTool


class TestKeyringOutageAndInterruptedMigration:
    """#236: Preserve compartment & pending purge during provider outages and reverse-migration failures."""

    def test_destroy_blocked_during_provider_outage_and_purges_after_recovery(self, tmp_path):
        base = tmp_path / "comps"
        comp = create_compartment("vault", policy="untrusted", base_dir=base)
        store: dict[tuple[str, str], str] = {}

        def _fake_store(mid, _cname, key, val):
            store[(mid, key)] = val

        def _fake_lookup(mid, key):
            return store.get((mid, key))

        def _fake_purge(mid, keys):
            for k in list(store):
                if k[0] == mid:
                    store.pop(k, None)

        ready_kr = KeyringStatus(available=True, locked=False, ready=True, tool_path="/usr/bin/secret-tool", reason="ready")
        outage_kr = KeyringStatus(available=False, locked=False, ready=False, tool_path="/usr/bin/secret-tool", reason="service unavailable")

        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets.journal._keyring_store", side_effect=_fake_store),
            patch("bui.core.compartments.secrets.journal._keyring_lookup", side_effect=_fake_lookup),
            patch("bui.core.compartments.secrets.keyring_backend._keyring_lookup", side_effect=_fake_lookup),
        ):
            migrate_compartment_secrets("vault", "keyring", base_dir=base)
            set_compartment_secret("vault", "API_KEY", "secret-123", base_dir=base)
        assert (comp.media_id, "API_KEY") in store

        # Outage (ready=False, locked=False) must BLOCK destroy and keep comp_dir & media_id intact
        with patch("bui.core.compartments.secrets.detect_keyring_status", return_value=outage_kr):
            with pytest.raises(CompartmentError, match="Cannot purge keyring secrets"):
                destroy_compartment("vault", base_dir=base)
        assert (base / "vault").exists()
        assert load_compartment("vault", base_dir=base).media_id == comp.media_id
        assert (comp.media_id, "API_KEY") in store

        # After recovery, destroy purges keyring records and deletes comp_dir
        with (
            patch("bui.core.compartments.secrets.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets.purge_compartment_keyring_secrets", side_effect=_fake_purge),
        ):
            destroy_compartment("vault", base_dir=base)
        assert not (base / "vault").exists()
        assert store == {}

    def test_interrupted_reverse_migration_completes_purge_on_retry_and_blocks_outage_destroy(self, tmp_path):
        base = tmp_path / "comps"
        comp = create_compartment("rev", policy="untrusted", base_dir=base)
        store: dict[tuple[str, str], str] = {}

        def _fake_store(mid, _cname, key, val):
            store[(mid, key)] = val

        def _fake_lookup(mid, key):
            return store.get((mid, key))

        def _fake_purge(mid, keys):
            for k in keys:
                store.pop((mid, k), None)

        ready_kr = KeyringStatus(available=True, locked=False, ready=True, tool_path="/usr/bin/secret-tool", reason="ready")
        outage_kr = KeyringStatus(available=False, locked=False, ready=False, tool_path="/usr/bin/secret-tool", reason="daemon down")

        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets.journal._keyring_store", side_effect=_fake_store),
            patch("bui.core.compartments.secrets.journal._keyring_lookup", side_effect=_fake_lookup),
            patch("bui.core.compartments.secrets.keyring_backend._keyring_lookup", side_effect=_fake_lookup),
        ):
            migrate_compartment_secrets("rev", "keyring", base_dir=base)
            set_compartment_secret("rev", "TOKEN", "tok-999", base_dir=base)

        # Force purge failure after plaintext commit
        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets.journal._keyring_lookup", side_effect=_fake_lookup),
            patch("bui.core.compartments.secrets.keyring_backend._keyring_lookup", side_effect=_fake_lookup),
            patch(
                "bui.core.compartments.secrets.journal.purge_compartment_keyring_secrets",
                side_effect=CompartmentError("transient purge failure"),
            ),
        ):
            with pytest.raises(CompartmentError, match="transient purge failure"):
                migrate_compartment_secrets("rev", "plaintext", base_dir=base)

        reloaded = load_compartment("rev", base_dir=base)
        assert reloaded.secrets_backend == "plaintext"
        assert reloaded.pending_keyring_purge is True
        assert "TOKEN" in reloaded.pending_keyring_purge_keys
        assert (comp.media_id, "TOKEN") in store

        # Destroy during outage must STILL be blocked while pending_keyring_purge is True
        with patch("bui.core.compartments.secrets.detect_keyring_status", return_value=outage_kr):
            with pytest.raises(CompartmentError, match="Cannot purge keyring secrets"):
                destroy_compartment("rev", base_dir=base)

        # Retrying migrate_compartment_secrets(..., "plaintext") completes the pending purge!
        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets.journal.purge_compartment_keyring_secrets", side_effect=_fake_purge),
        ):
            migrate_compartment_secrets("rev", "plaintext", base_dir=base)

        cleaned = load_compartment("rev", base_dir=base)
        assert cleaned.pending_keyring_purge is False
        assert cleaned.pending_keyring_purge_keys == []
        assert store == {}


class TestInterruptedMigrationReversalPreservesRetainedKey:
    """#236: Reversing an interrupted keyring->plaintext migration preserves KEEP and drops DROP."""

    def test_reverse_migration_with_retained_and_removed_key_preserves_keep(self, tmp_path, monkeypatch):
        from bui.core.compartments import (
            get_secrets_path,
            load_compartment_secrets,
            remove_compartment_secret,
        )

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        # Provider-level fake matching real secret-tool semantics:
        # `clear` without bui.key deletes ALL entries for media_id;
        # `clear` with bui.key deletes ONLY (media_id, key).
        store: dict[tuple[str, str], bytes] = {}
        fail_next_bulk_clear = {"active": False}
        fail_clear_key: dict[str, str | None] = {"key": None}

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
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
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if key:
                    if fail_clear_key["key"] == key:
                        return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated clear error")
                    store.pop((mid, key), None)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                if fail_next_bulk_clear["active"]:
                    fail_next_bulk_clear["active"] = False
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated bulk purge error")
                for k_pair in [kp for kp in store if kp[0] == mid]:
                    store.pop(k_pair, None)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("reversal", policy="untrusted", base_dir=base)
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("subprocess.run", side_effect=_fake_run),
        ):
            migrate_compartment_secrets("reversal", "keyring", base_dir=base)
            set_compartment_secret("reversal", "KEEP", "keep-val-123", base_dir=base)
            set_compartment_secret("reversal", "DROP", "drop-val-456", base_dir=base)
            assert (comp.media_id, "KEEP") in store
            assert (comp.media_id, "DROP") in store

            # 1. Interrupt keyring -> plaintext at purge (bulk clear fails AND fallback per-key clear fails)
            fail_next_bulk_clear["active"] = True
            fail_clear_key["key"] = "DROP"
            with pytest.raises(CompartmentError):
                migrate_compartment_secrets("reversal", "plaintext", base_dir=base)
            fail_clear_key["key"] = None

            mid_comp = load_compartment("reversal", base_dir=base)
            assert mid_comp.secrets_backend == "plaintext"
            assert mid_comp.pending_keyring_purge is True
            assert get_secrets_path("reversal", base_dir=base).exists()

            # 2. Remove DROP from plaintext; KEEP remains readable
            remove_compartment_secret("reversal", "DROP", base_dir=base)
            assert load_compartment_secrets("reversal", base_dir=base) == {"KEEP": "keep-val-123"}

            # 3. If clearing stale DROP fails during reversal, plaintext & pending state stay intact
            fail_clear_key["key"] = "DROP"
            with pytest.raises(CompartmentError):
                migrate_compartment_secrets("reversal", "keyring", base_dir=base)
            fail_clear_key["key"] = None
            assert get_secrets_path("reversal", base_dir=base).exists()
            assert load_compartment("reversal", base_dir=base).pending_keyring_purge is True
            assert load_compartment_secrets("reversal", base_dir=base) == {"KEEP": "keep-val-123"}

            # 4. Retry reversal to keyring -> KEEP preserved, DROP deleted, plaintext removed!
            keys = migrate_compartment_secrets("reversal", "keyring", base_dir=base)
            assert keys == ["KEEP"]
            final_comp = load_compartment("reversal", base_dir=base)
            assert final_comp.secrets_backend == "keyring"
            assert final_comp.pending_keyring_purge is False
            assert final_comp.pending_keyring_purge_keys == []
            assert not get_secrets_path("reversal", base_dir=base).exists()
            assert store == {(comp.media_id, "KEEP"): b"keep-val-123"}
            assert load_compartment_secrets("reversal", base_dir=base) == {"KEEP": "keep-val-123"}


class TestKeyringCommitFailureRecovery:
    """#236: Failed metadata commit during plaintext->keyring migration leaves no orphan provider records."""

    @pytest.mark.parametrize("recovery_path", ["destroy", "drop_and_retry"])
    def test_failed_metadata_commit_reconciles_provider_on_destroy_and_retry(
        self, tmp_path, monkeypatch, recovery_path
    ):
        from bui.core.compartments import (
            get_secrets_path,
            load_compartment_secrets,
            remove_compartment_secret,
        )
        from bui.core.compartments import secrets as secrets_mod

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        fail_clear = {"active": False}

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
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
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if fail_clear["active"]:
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated rollback clear outage")
                if key:
                    store.pop((mid, key), None)
                else:
                    for kp in [p for p in store if p[0] == mid]:
                        store.pop(kp, None)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("commitfail", policy="untrusted", base_dir=base)
        set_compartment_secret("commitfail", "KEEP", "keep-v1", base_dir=base)
        set_compartment_secret("commitfail", "DROP", "drop-v1", base_dir=base)

        real_persist = secrets_mod._persist_compartment_meta

        def _fail_on_keyring_commit(c, *, base_dir=None):
            if c.secrets_backend == "keyring":
                # Also simulate inability to clear during rollback (e.g. crash/outage right after store)
                # so both provider records remain present and must be reconciled from durable metadata!
                fail_clear["active"] = True
                raise CompartmentError("simulated metadata commit failure")
            return real_persist(c, base_dir=base_dir)

        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("subprocess.run", side_effect=_fake_run),
        ):
            with patch("bui.core.compartments.secrets.journal._persist_compartment_meta", side_effect=_fail_on_keyring_commit):
                with pytest.raises(CompartmentError, match="simulated metadata commit failure"):
                    migrate_compartment_secrets("commitfail", "keyring", base_dir=base)

            fail_clear["active"] = False
            reloaded = load_compartment("commitfail", base_dir=base)
            assert reloaded.secrets_backend == "plaintext"
            assert reloaded.pending_keyring_purge is True
            assert sorted(reloaded.pending_keyring_purge_keys) == ["DROP", "KEEP"]
            assert get_secrets_path("commitfail", base_dir=base).exists()
            assert store == {
                (comp.media_id, "KEEP"): b"keep-v1",
                (comp.media_id, "DROP"): b"drop-v1",
            }

            if recovery_path == "destroy":
                destroy_compartment("commitfail", base_dir=base)
                assert not (base / "commitfail").exists()
                assert store == {}, f"Destroy leaked provider records: {store}"
            else:
                remove_compartment_secret("commitfail", "DROP", base_dir=base)
                keys = migrate_compartment_secrets("commitfail", "keyring", base_dir=base)
                assert keys == ["KEEP"]
                assert store == {(comp.media_id, "KEEP"): b"keep-v1"}
                assert load_compartment_secrets("commitfail", base_dir=base) == {"KEEP": "keep-v1"}
                assert not get_secrets_path("commitfail", base_dir=base).exists()
                final = load_compartment("commitfail", base_dir=base)
                assert final.pending_keyring_purge is False
                assert final.pending_keyring_purge_keys == []


class TestKeyringStoreTimeoutRollbackAndRecovery:
    """#236: Uncertain store (saved before TimeoutExpired) is rolled back or kept pending for destroy & retry."""

    @pytest.mark.parametrize("rollback_clear_fails", [False, True])
    @pytest.mark.parametrize("recovery_path", ["destroy", "drop_and_retry"])
    def test_store_saves_then_times_out_never_leaks_drop_on_destroy_or_edited_retry(
        self, tmp_path, monkeypatch, rollback_clear_fails, recovery_path
    ):
        from bui.core.compartments import (
            get_secrets_path,
            load_compartment_secrets,
            remove_compartment_secret,
        )

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        timeout_once = {"active": True}
        block_clear = {"active": False}

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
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
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                if key == "DROP" and timeout_once["active"]:
                    timeout_once["active"] = False
                    if rollback_clear_fails:
                        block_clear["active"] = True
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if block_clear["active"]:
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated rollback outage")
                if key:
                    store.pop((mid, key), None)
                else:
                    for kp in [p for p in store if p[0] == mid]:
                        store.pop(kp, None)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("timeout236", policy="untrusted", base_dir=base)
        set_compartment_secret("timeout236", "DROP", "drop-val", base_dir=base)
        set_compartment_secret("timeout236", "KEEP", "keep-val", base_dir=base)

        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("subprocess.run", side_effect=_fake_run),
        ):
            with pytest.raises(CompartmentError):
                migrate_compartment_secrets("timeout236", "keyring", base_dir=base)

            block_clear["active"] = False
            reloaded = load_compartment("timeout236", base_dir=base)
            assert reloaded.secrets_backend == "plaintext"
            assert get_secrets_path("timeout236", base_dir=base).exists()
            if rollback_clear_fails:
                # Rollback couldn't clear DROP -> DROP MUST remain tracked as pending!
                assert reloaded.pending_keyring_purge is True
                assert "DROP" in reloaded.pending_keyring_purge_keys
                assert (comp.media_id, "DROP") in store
            else:
                # Rollback cleared DROP and verified absence -> provider is already clean!
                assert store == {}
                assert reloaded.pending_keyring_purge is False

            if recovery_path == "destroy":
                destroy_compartment("timeout236", base_dir=base)
                assert not (base / "timeout236").exists()
                assert store == {}, f"Destroy leaked provider records: {store}"
            else:
                remove_compartment_secret("timeout236", "DROP", base_dir=base)
                keys = migrate_compartment_secrets("timeout236", "keyring", base_dir=base)
                assert keys == ["KEEP"]
                assert store == {(comp.media_id, "KEEP"): b"keep-val"}
                assert load_compartment_secrets("timeout236", base_dir=base) == {"KEEP": "keep-val"}
                assert not get_secrets_path("timeout236", base_dir=base).exists()
                final = load_compartment("timeout236", base_dir=base)
                assert final.pending_keyring_purge is False
                assert final.pending_keyring_purge_keys == []


class TestKeyringClearNoMatchAndEmptyLifecycle:
    """#236: Real libsecret `clear` exit 1 + empty stderr on 0 matches must not break empty keyring lifecycles."""

    def test_empty_keyring_create_clone_destroy_roundtrip_and_orphan_purge(self, tmp_path, monkeypatch):
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        state = {"locked": False, "unavailable": False}

        def _libsecret_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if state["unavailable"]:
                    return subprocess.CompletedProcess(
                        argv, 1, stdout="", stderr="org.freedesktop.DBus.Error.ServiceUnknown"
                    )
                if "SearchItems" in argv:
                    attrs_q: dict[str, str] = {}
                    if "a{ss}" in argv:
                        pos = argv.index("a{ss}")
                        cnt = int(argv[pos + 1])
                        toks = argv[pos + 2 : pos + 2 + 2 * cnt]
                        for i in range(0, len(toks), 2):
                            attrs_q[toks[i]] = toks[i + 1]
                    mid_q = attrs_q.get("bui.media_id", "")
                    key_q = attrs_q.get("bui.key")
                    matched = [
                        f"/org/freedesktop/secrets/collection/login/{i}"
                        for i, (m, k) in enumerate(sorted(store))
                        if m == mid_q and (key_q is None or k == key_q)
                    ]
                    out_arr = [[], matched] if state["locked"] else [matched, []]
                    return subprocess.CompletedProcess(
                        argv, 0, stdout=json.dumps({"type": "aoao", "data": out_arr}), stderr=""
                    )
                return subprocess.CompletedProcess(
                    argv, 0, stdout="b true\n" if state["locked"] else "b false\n", stderr=""
                )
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
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                # Match real libsecret 0.21.8.2: exit 0 when >=1 item removed, exit 1 + empty stderr when 0 match!
                if key:
                    if (mid, key) in store:
                        store.pop((mid, key))
                        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
                matching = [kp for kp in store if kp[0] == mid]
                if matching:
                    for kp in matching:
                        store.pop(kp)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("subprocess.run", side_effect=_libsecret_run),
        ):
            # 1. Create empty keyring compartment, clone it, destroy both
            create_compartment("empty-kr", policy="untrusted", secrets_backend="keyring", base_dir=base)
            clone_compartment("empty-kr", "empty-kr-clone", copy_home=False, base_dir=base)
            destroy_compartment("empty-kr-clone", base_dir=base)
            destroy_compartment("empty-kr", base_dir=base)
            assert not (base / "empty-kr").exists()
            assert not (base / "empty-kr-clone").exists()

            # 2. Empty plaintext -> keyring -> plaintext round-trip leaves pending_keyring_purge=False
            create_compartment("empty-rt", policy="untrusted", base_dir=base)
            assert migrate_compartment_secrets("empty-rt", "keyring", base_dir=base) == []
            assert migrate_compartment_secrets("empty-rt", "plaintext", base_dir=base) == []
            reloaded = load_compartment("empty-rt", base_dir=base)
            assert reloaded.secrets_backend == "plaintext"
            assert reloaded.pending_keyring_purge is False

            # 3. Orphan record in provider for empty keyring compartment is STILL purged on destroy
            orphan_comp = create_compartment("orphan-kr", policy="untrusted", secrets_backend="keyring", base_dir=base)
            store[(orphan_comp.media_id, "STALE_ORPHAN")] = b"secret"
            destroy_compartment("orphan-kr", base_dir=base)
            assert not (base / "orphan-kr").exists()
            assert store == {}

            # 4. Locked or unavailable provider STILL fails closed (never mistaken for no-match)
            create_compartment("locked-kr", policy="untrusted", secrets_backend="keyring", base_dir=base)
            state["locked"] = True
            with pytest.raises(CompartmentError):
                destroy_compartment("locked-kr", base_dir=base)
            assert (base / "locked-kr").exists()
            state["locked"] = False
            state["unavailable"] = True
            with pytest.raises(CompartmentError):
                destroy_compartment("locked-kr", base_dir=base)
            assert (base / "locked-kr").exists()


class TestKeyringOrdinaryEditFailureRecovery:
    """#236: Ordinary keyring add/rotate/remove edits recover cleanly from timeouts & metadata failures."""

    def test_add_rotate_and_remove_keyring_failure_recovery(self, tmp_path, monkeypatch):
        from bui.core.compartments import (
            list_compartment_secret_keys,
            load_compartment_secrets,
            remove_compartment_secret,
        )
        from bui.core.compartments import secrets as secrets_mod

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        inject: dict[str, object] = {
            "store_timeout_key": None,
            "clear_timeout_key": None,
            "fail_clear_key": None,
        }

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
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
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                if inject["store_timeout_key"] == key:
                    inject["store_timeout_key"] = None
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if inject["clear_timeout_key"] == key:
                    inject["clear_timeout_key"] = None
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                if inject["fail_clear_key"] == key:
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated clear error")
                if key:
                    if (mid, key) in store:
                        store.pop((mid, key))
                        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
                matching = [kp for kp in store if kp[0] == mid]
                if matching:
                    for kp in matching:
                        store.pop(kp)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("edit236", policy="untrusted", secrets_backend="keyring", base_dir=base)
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("subprocess.run", side_effect=_fake_run),
        ):
            set_compartment_secret("edit236", "KEEP", "keep-v1", base_dir=base)

            # 1a. Add OTHER: provider saves OTHER then raises TimeoutExpired -> rollback clears OTHER!
            inject["store_timeout_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                set_compartment_secret("edit236", "OTHER", "other-v1", base_dir=base)
            assert list_compartment_secret_keys("edit236", base_dir=base) == ["KEEP"]
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}

            # 1b. Add OTHER: save-then-timeout AND rollback clear also fails -> OTHER stays pending,
            #     hidden from launch, and remove_compartment_secret reconciles it returning True!
            inject["store_timeout_key"] = "OTHER"
            inject["fail_clear_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                set_compartment_secret("edit236", "OTHER", "other-v1", base_dir=base)
            inject["fail_clear_key"] = None
            assert load_compartment_secrets("edit236", base_dir=base) == {"KEEP": "keep-v1"}
            assert "OTHER" in load_compartment("edit236", base_dir=base).pending_keyring_purge_keys
            assert remove_compartment_secret("edit236", "OTHER", base_dir=base) is True
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}
            assert load_compartment("edit236", base_dir=base).pending_keyring_purge is False

            # 1c. Add OTHER: metadata write fails after readback -> rollback clears OTHER!
            real_persist = secrets_mod._persist_compartment_meta

            def _fail_commit_with_other(c, *, base_dir=None):
                if "OTHER" in c.secret_keys:
                    raise CompartmentError("simulated meta commit failure")
                return real_persist(c, base_dir=base_dir)

            with patch("bui.core.compartments.secrets.journal._persist_compartment_meta", side_effect=_fail_commit_with_other):
                with pytest.raises(CompartmentError, match="simulated meta commit failure"):
                    set_compartment_secret("edit236", "OTHER", "other-v1", base_dir=base)
            assert list_compartment_secret_keys("edit236", base_dir=base) == ["KEEP"]
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}

            # 2. Rotate existing OTHER: save-then-timeout -> rollback restores old value!
            set_compartment_secret("edit236", "OTHER", "old-val", base_dir=base)
            inject["store_timeout_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                set_compartment_secret("edit236", "OTHER", "new-val", base_dir=base)
            assert load_compartment_secrets("edit236", base_dir=base) == {
                "KEEP": "keep-v1",
                "OTHER": "old-val",
            }
            assert store[(comp.media_id, "OTHER")] == b"old-val"

            # 3. Remove existing OTHER: clear times out -> hidden from launch, tracked pending,
            #    and retry remove_compartment_secret deletes it and returns True!
            inject["clear_timeout_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                remove_compartment_secret("edit236", "OTHER", base_dir=base)
            assert load_compartment_secrets("edit236", base_dir=base) == {"KEEP": "keep-v1"}
            assert (comp.media_id, "OTHER") in store
            reloaded = load_compartment("edit236", base_dir=base)
            assert reloaded.pending_keyring_purge is True
            assert "OTHER" in reloaded.pending_keyring_purge_keys

            assert remove_compartment_secret("edit236", "OTHER", base_dir=base) is True
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}
            final = load_compartment("edit236", base_dir=base)
            assert final.pending_keyring_purge is False
            assert final.pending_keyring_purge_keys == []


class TestDbusSearchItemsAndLockedCollectionPurge:
    """#236: Verify both unlocked & locked Secret Service collections before/after destroy & purge."""

    def test_search_items_parsers_for_busctl_gdbus_and_dbus_send(self):
        from bui.core.compartments.secrets import (
            _parse_busctl_search_items,
            _parse_dbus_send_search_items,
            _parse_gdbus_search_items,
        )

        # busctl JSON & text
        assert _parse_busctl_search_items('{"type":"aoao","data":[["/a"],["/b"]]}') == (["/a"], ["/b"])
        assert _parse_busctl_search_items('ao 1 "/a" ao 0') == (["/a"], [])
        assert _parse_busctl_search_items("ao 0 ao 0") == ([], [])
        assert _parse_busctl_search_items("b false\n") is None

        # gdbus GVariant
        assert _parse_gdbus_search_items("(['/a'], ['/b'])") == (["/a"], ["/b"])
        assert _parse_gdbus_search_items("(@ao [], [objectpath '/b'])") == ([], ["/b"])
        assert _parse_gdbus_search_items("(@ao [], @ao [])") == ([], [])
        assert _parse_gdbus_search_items("garbage") is None

        # dbus-send --print-reply
        ds_out = (
            'method return time=1\n'
            '   array [\n'
            '      object path "/org/freedesktop/secrets/collection/login/1"\n'
            '   ]\n'
            '   array [\n'
            '      object path "/org/freedesktop/secrets/collection/other/2"\n'
            '   ]\n'
        )
        assert _parse_dbus_send_search_items(ds_out) == (
            ["/org/freedesktop/secrets/collection/login/1"],
            ["/org/freedesktop/secrets/collection/other/2"],
        )
        assert _parse_dbus_send_search_items("   array []\n   array []\n") == ([], [])
        assert _parse_dbus_send_search_items("   array []\n") is None

    @pytest.mark.parametrize("scenario", ["one_unlocked_one_locked", "only_locked_orphan", "search_error"])
    def test_destroy_preserves_compartment_when_locked_item_or_search_error_and_succeeds_after_unlock(
        self, tmp_path, monkeypatch, scenario
    ):
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        unlocked_store: dict[tuple[str, str], bytes] = {}
        locked_store: dict[tuple[str, str], bytes] = {}
        fail_search = {"active": scenario == "search_error"}

        def _fake_dbus_and_secret_tool(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    if fail_search["active"]:
                        return subprocess.CompletedProcess(
                            argv, 1, stdout="", stderr="org.freedesktop.DBus.Error.Failed"
                        )
                    attrs_q: dict[str, str] = {}
                    pos = argv.index("a{ss}")
                    cnt = int(argv[pos + 1])
                    toks = argv[pos + 2 : pos + 2 + 2 * cnt]
                    for i in range(0, len(toks), 2):
                        attrs_q[toks[i]] = toks[i + 1]
                    mid_q = attrs_q.get("bui.media_id", "")
                    key_q = attrs_q.get("bui.key")
                    u_paths = [
                        f"/org/freedesktop/secrets/collection/login/{i}"
                        for i, (m, k) in enumerate(sorted(unlocked_store))
                        if m == mid_q and (key_q is None or k == key_q)
                    ]
                    l_paths = [
                        f"/org/freedesktop/secrets/collection/other/{i}"
                        for i, (m, k) in enumerate(sorted(locked_store))
                        if m == mid_q and (key_q is None or k == key_q)
                    ]
                    return subprocess.CompletedProcess(
                        argv, 0, stdout=json.dumps({"type": "aoao", "data": [u_paths, l_paths]}), stderr=""
                    )
                # Default collection is ALWAYS unlocked in this test!
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")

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
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                unlocked_store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in unlocked_store:
                    return subprocess.CompletedProcess(argv, 0, stdout=unlocked_store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                # Real libsecret clear deletes only unlocked items (exit 0 if >=1 deleted, exit 1 + empty stderr if 0)
                if key:
                    if (mid, key) in unlocked_store:
                        unlocked_store.pop((mid, key))
                        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
                matching = [kp for kp in unlocked_store if kp[0] == mid]
                if matching:
                    for kp in matching:
                        unlocked_store.pop(kp)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("subprocess.run", side_effect=_fake_dbus_and_secret_tool),
        ):
            comp = create_compartment("locked236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            if scenario == "one_unlocked_one_locked":
                set_compartment_secret("locked236", "UNLOCKED_K", "v1", base_dir=base)
                set_compartment_secret("locked236", "LOCKED_K", "v2", base_dir=base)
                # Move LOCKED_K into the secondary locked collection
                locked_store[(comp.media_id, "LOCKED_K")] = unlocked_store.pop((comp.media_id, "LOCKED_K"))
            elif scenario == "only_locked_orphan":
                # Empty secret_keys, but a locked orphan record exists in another collection
                locked_store[(comp.media_id, "ORPHAN")] = b"secret"
            else:
                unlocked_store[(comp.media_id, "ORPHAN")] = b"secret"

            # Destroy MUST fail closed and preserve BOTH comp_dir and all records!
            with pytest.raises(CompartmentError):
                destroy_compartment("locked236", base_dir=base)
            assert (base / "locked236").exists()
            if scenario == "one_unlocked_one_locked":
                assert (comp.media_id, "UNLOCKED_K") in unlocked_store
                assert (comp.media_id, "LOCKED_K") in locked_store
            elif scenario == "only_locked_orphan":
                assert (comp.media_id, "ORPHAN") in locked_store

            # Unlock secondary collection (or restore SearchItems) -> retry destroy succeeds & empties both stores!
            fail_search["active"] = False
            unlocked_store.update(locked_store)
            locked_store.clear()
            destroy_compartment("locked236", base_dir=base)
            assert not (base / "locked236").exists()
            assert unlocked_store == {}
            assert locked_store == {}


class TestUnresolvedRotationAndPendingDropEditSafety:
    """#236: Unconfirmed rotation rollback fails closed at launch; prior pending DROP blocks unrelated edits."""

    def test_failed_rotation_with_locked_rollback_blocks_launch_until_explicitly_resolved(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload
        from helpers.secrets import FakeSecretTool as _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        orig_run = ft.run
        arm_timeout_and_lock = {"active": False}

        def _wrapped_run(argv, *, input=None, text=False, **kwargs):
            if Path(argv[0]).name == "secret-tool" and len(argv) > 1 and argv[1] == "store":
                res = orig_run(argv, input=input, text=text, **kwargs)
                if arm_timeout_and_lock["active"]:
                    arm_timeout_and_lock["active"] = False
                    # Save succeeded in backend, then timed out AND provider locked during rollback!
                    ft.locked = True
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return res
            return orig_run(argv, input=input, text=text, **kwargs)

        base = tmp_path / "comps"
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.dbus_probe._has_session_bus", return_value=True),
            patch("subprocess.run", side_effect=_wrapped_run),
        ):
            create_compartment("rot236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("rot236", "KEEP", "old-val", base_dir=base)

            # Rotate KEEP -> new-val via CLI (--stdin), save succeeds then times out and locks during rollback
            arm_timeout_and_lock["active"] = True
            import io
            with patch("sys.stdin", io.StringIO("new-val\n")):
                with pytest.raises(SystemExit) as exc_info:
                    handle_secret_command(["set", "rot236", "KEEP", "--stdin"], base_dir=base)
            assert exc_info.value.code == 1

            # Unlock provider and reload: launch MUST fail closed (never silently deliver new-val!)
            ft.locked = False
            reloaded = load_compartment("rot236", base_dir=base)
            assert "KEEP" in reloaded.pending_keyring_unresolved_keys
            with pytest.raises(CompartmentError, match="unresolved failed rotation"):
                prepare_launch_secrets_payload("rot236", base_dir=base)

            # Explicitly re-setting KEEP resolves it and allows launch with the confirmed value
            set_compartment_secret("rot236", "KEEP", "old-val", base_dir=base)
            assert load_compartment("rot236", base_dir=base).pending_keyring_unresolved_keys == []
            payload, keys = prepare_launch_secrets_payload("rot236", base_dir=base)
            assert keys == ["KEEP"]
            assert payload is not None and "KEEP=old-val" in payload

    def test_readonly_compartment_dir_aborts_rotation_before_provider_write(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload
        from helpers.secrets import FakeSecretTool as _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        base = tmp_path / "comps"
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.dbus_probe._has_session_bus", return_value=True),
            patch("subprocess.run", side_effect=ft.run),
        ):
            comp = create_compartment("rodir236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("rodir236", "KEEP", "old-val", base_dir=base)
            comp_dir = comp.get_dir(base)

            # Make compartment directory 0500 (read-only) while .locks stays writable
            os.chmod(comp_dir, 0o500)
            try:
                import io
                with patch("sys.stdin", io.StringIO("new-val\n")):
                    with pytest.raises(SystemExit) as exc_info:
                        handle_secret_command(["set", "rodir236", "KEEP", "--stdin"], base_dir=base)
                assert exc_info.value.code == 1
            finally:
                os.chmod(comp_dir, 0o700)

            # Provider MUST be completely untouched (still old-val!) and launch delivers old-val
            assert ft.store[(comp.media_id, "KEEP")] == b"old-val"
            for req_keys in (None, ["KEEP"]):
                payload, keys = prepare_launch_secrets_payload("rodir236", keys=req_keys, base_dir=base)
                assert keys == ["KEEP"]
                assert payload is not None and "KEEP=old-val" in payload

    def test_failed_final_metadata_persist_after_uncertain_rotation_keeps_launch_blocked(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload
        from bui.core.compartments import secrets as secrets_mod
        from helpers.secrets import FakeSecretTool as _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        orig_run = ft.run
        arm_timeout_and_lock = {"active": False}

        def _wrapped_run(argv, *, input=None, text=False, **kwargs):
            if Path(argv[0]).name == "secret-tool" and len(argv) > 1 and argv[1] == "store":
                res = orig_run(argv, input=input, text=text, **kwargs)
                if arm_timeout_and_lock["active"]:
                    arm_timeout_and_lock["active"] = False
                    ft.locked = True
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return res
            return orig_run(argv, input=input, text=text, **kwargs)

        base = tmp_path / "comps"
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.dbus_probe._has_session_bus", return_value=True),
            patch("subprocess.run", side_effect=_wrapped_run),
        ):
            comp = create_compartment("finalfail236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("finalfail236", "KEEP", "old-val", base_dir=base)

            # Allow pre-write persist (call #1), then fail EVERY subsequent persist (final commit/rollback)!
            real_persist = secrets_mod._persist_compartment_meta
            persist_calls = {"n": 0}

            def _fail_after_prewrite(c, *, base_dir=None):
                persist_calls["n"] += 1
                if persist_calls["n"] > 1:
                    raise PermissionError("simulated read-only compartment dir on final persist")
                return real_persist(c, base_dir=base_dir)

            arm_timeout_and_lock["active"] = True
            import io
            with patch("bui.core.compartments.secrets.journal._persist_compartment_meta", side_effect=_fail_after_prewrite):
                with patch("sys.stdin", io.StringIO("new-val\n")):
                    with pytest.raises(SystemExit) as exc_info:
                        handle_secret_command(["set", "finalfail236", "KEEP", "--stdin"], base_dir=base)
            assert exc_info.value.code == 1

            # Unlock provider and reload: durable pre-write marker MUST keep both launch selections blocked!
            ft.locked = False
            reloaded = load_compartment("finalfail236", base_dir=base)
            assert "KEEP" in reloaded.pending_keyring_unresolved_keys
            for req_keys in (None, ["KEEP"]):
                with pytest.raises(CompartmentError, match="unresolved failed rotation"):
                    prepare_launch_secrets_payload("finalfail236", keys=req_keys, base_dir=base)

            # Explicit reset clears unresolved marker and restores verified launch
            set_compartment_secret("finalfail236", "KEEP", "old-val", base_dir=base)
            assert load_compartment("finalfail236", base_dir=base).pending_keyring_unresolved_keys == []
            payload, keys = prepare_launch_secrets_payload("finalfail236", base_dir=base)
            assert keys == ["KEEP"]
            assert payload is not None and "KEEP=old-val" in payload

    def test_pending_drop_blocks_unrelated_edit_until_cleared_and_recovers_on_retry(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload, remove_compartment_secret
        from helpers.secrets import FakeSecretTool as _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        orig_run = ft.run
        timeout_clear_drop = {"active": False}

        def _wrapped_run(argv, *, input=None, text=False, **kwargs):
            if (
                timeout_clear_drop["active"]
                and Path(argv[0]).name == "secret-tool"
                and len(argv) > 1
                and argv[1] == "clear"
                and "DROP" in argv
            ):
                raise subprocess.TimeoutExpired(argv, timeout=10.0)
            return orig_run(argv, input=input, text=text, **kwargs)

        base = tmp_path / "comps"
        with (
            patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.dbus_probe._has_session_bus", return_value=True),
            patch("subprocess.run", side_effect=_wrapped_run),
        ):
            comp = create_compartment("pend236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("pend236", "KEEP", "v1", base_dir=base)
            set_compartment_secret("pend236", "DROP", "drop-val", base_dir=base)

            # 1. Fail removal of DROP via timeout -> DROP hidden from launch, tracked pending
            timeout_clear_drop["active"] = True
            with pytest.raises(CompartmentError):
                remove_compartment_secret("pend236", "DROP", base_dir=base)
            payload, keys = prepare_launch_secrets_payload("pend236", base_dir=base)
            assert keys == ["KEEP"]
            assert payload is not None and "KEEP=v1" in payload and "DROP" not in payload

            # 2. While clear DROP still times out, rotating KEEP MUST fail BEFORE mutating/committing KEEP!
            import io
            with patch("sys.stdin", io.StringIO("v2\n")):
                with pytest.raises(SystemExit) as exc_info:
                    handle_secret_command(["set", "pend236", "KEEP", "--stdin"], base_dir=base)
            assert exc_info.value.code == 1
            payload_after_fail, keys_after_fail = prepare_launch_secrets_payload("pend236", base_dir=base)
            assert keys_after_fail == ["KEEP"]
            assert payload_after_fail is not None and "KEEP=v1" in payload_after_fail
            assert (comp.media_id, "DROP") in ft.store

            # 3. After clear DROP recovers, repeating the edit reconciles DROP AND commits KEEP=v2 cleanly!
            timeout_clear_drop["active"] = False
            with patch("sys.stdin", io.StringIO("v2\n")):
                handle_secret_command(["set", "pend236", "KEEP", "--stdin"], base_dir=base)
            assert (comp.media_id, "DROP") not in ft.store
            assert load_compartment("pend236", base_dir=base).pending_keyring_purge is False
            payload_final, keys_final = prepare_launch_secrets_payload("pend236", base_dir=base)
            assert keys_final == ["KEEP"]
            assert payload_final is not None and "KEEP=v2" in payload_final


class TestDirectSecretsCollaboratorsNoFacadeAttr:
    """Regressions (#303): split secrets modules call direct collaborators with zero `_facade_attr` reverse lookups."""

    def test_patching_journal_atomic_write_json_after_package_import_exercises_recovery(
        self, tmp_path, fake_keyring
    ):
        """Replacing `journal.atomic_write_json` after importing `bui.core.compartments.secrets`
        reliably triggers the write-failure and rollback/recovery path."""
        import bui.core.compartments.secrets as secrets_pkg
        from bui.core.compartments.secrets import journal

        base = tmp_path / "comps"
        comp = create_compartment("direct303", policy="untrusted", secrets_backend="keyring", base_dir=base)
        set_compartment_secret("direct303", "EXISTING", "v1", base_dir=base)

        orig_write_json = journal.atomic_write_json
        calls = {"n": 0}

        def _fail_on_commit(path, payload, *, mode=0o600):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("simulated metadata write failure on commit")
            return orig_write_json(path, payload, mode=mode)

        with (
            patch.object(journal, "atomic_write_json", side_effect=_fail_on_commit),
            pytest.raises(CompartmentError, match="simulated metadata write failure on commit"),
        ):
            set_compartment_secret("direct303", "NEW_KEY", "v2", base_dir=base)

        # Call #1 wrote pre-write recovery metadata, call #2 failed final commit, rollback cleared NEW_KEY
        assert calls["n"] >= 2
        reloaded = load_compartment("direct303", base_dir=base)
        assert reloaded.secret_keys == ["EXISTING"]
        assert reloaded.pending_keyring_purge is False
        assert (comp.media_id, "NEW_KEY") not in fake_keyring.store
        assert (comp.media_id, "EXISTING") in fake_keyring.store

        # Public re-exports remain intact and zero `_facade_attr` lookups remain in secrets package
        for name in secrets_pkg.__all__:
            assert hasattr(secrets_pkg, name), f"Missing public export: {name}"
        secrets_dir = Path(secrets_pkg.__file__).parent
        for py_file in sorted(secrets_dir.glob("*.py")):
            assert "_facade_attr" not in py_file.read_text(encoding="utf-8"), (
                f"Reverse facade lookup still present in {py_file.name}"
            )
