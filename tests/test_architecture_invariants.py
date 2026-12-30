"""Architecture, import-boundary, and error-hierarchy invariants."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from bui.core import detection, executable_bind, ssl_certs
from bui.core.compartments import (
    Compartment,
    SecretsRecoveryState,
    destroy_compartment,
)
from bui.core.compartments.lifecycle import destroy_compartment as lifecycle_destroy_compartment
from bui.core.git_protect import (
    GitProtectionError,
    GitProtectionSnapshot,
    apply_git_protection,
    load_git_snapshot_file,
    quarantine_new_git_entries,
    write_git_snapshot_file,
)
from bui.core.model import (
    BuiError,
    OverlayConfig,
    ProfileError,
    ProfileNotFoundError,
    ProfileValidationError,
    SandboxConfig,
)
from bui.core.primitives.distro import detect_distro
from bui.core.primitives.formatting import format_byte_rate, format_bytes
from bui.core.primitives.fs_tree import select_eviction_index
from bui.core.primitives.path_policy import canonical_posix_path, is_within_path
from bui.core.profiles import Profile, resolve_policy
from bui.manager.app import COMPACT_TABLE_WIDTH
from bui.manager.base_modal import BaseFormModal
from bui.manager.inspector_modals import (
    AddMountModal,
    AddShimModal,
    ExposePortModal,
    PolicyEditorModal,
    SandboxAppPickerModal,
    SetSecretModal,
)
from bui.manager.modals import ConfirmActionModal, LaunchCommandModal, NewCompartmentModal
from bui.tui.app import COMPACT_UI_WIDTH
from bui.tui.profile_manager import ProfileManager
from bui.tui.ui.editor import NARROW_EDITOR_WIDTH
from bui.tui.ui.responsive import COMPACT_UI_WIDTH as CANONICAL_COMPACT_WIDTH
from bui.tui.ui.widgets.network import EditableList, FilterList, PortList

SRC_ROOT = Path(__file__).resolve().parent.parent / "src" / "bui"


def _imported_bui_modules(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "bui" or alias.name.startswith("bui."):
                    found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "bui" or mod.startswith("bui."):
                found.add(mod)
    return found


def _imported_modules(py_file: Path, *, include_type_checking: bool = True) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: set[str] = set()

    def _visit(nodes: list[ast.stmt]) -> None:
        for node in nodes:
            if (
                not include_type_checking
                and isinstance(node, ast.If)
                and isinstance(node.test, ast.Name)
                and node.test.id == "TYPE_CHECKING"
            ):
                continue
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module)
            else:
                for child_field in ("body", "orelse", "finalbody"):
                    child = getattr(node, child_field, None)
                    if isinstance(child, list):
                        _visit(child)

    _visit(tree.body)
    return found




class TestPrimitivesLayerAndCycles:
    """#280: primitives layer has zero upward imports; fileutils <-> runtime cycle is broken."""

    def test_primitives_modules_have_zero_upward_bui_imports(self):
        prim_dir = SRC_ROOT / "core" / "primitives"
        py_files = sorted(prim_dir.glob("*.py"))
        assert len(py_files) >= 6
        for path in py_files:
            imports = _imported_bui_modules(path)
            upward = {m for m in imports if not m.startswith("bui.core.primitives")}
            assert not upward, f"{path.name} has forbidden upward imports: {upward}"

    def test_fileutils_has_no_runtime_imports(self):
        imports = _imported_bui_modules(SRC_ROOT / "core" / "fileutils.py")
        runtime_imports = {m for m in imports if m.startswith("bui.core.runtime")}
        assert not runtime_imports, f"fileutils.py must not import runtime: {runtime_imports}"

    def test_model_package_has_no_profiles_imports(self):
        model_dir = SRC_ROOT / "core" / "model"
        for path in sorted(model_dir.glob("*.py")):
            imports = _imported_bui_modules(path)
            bad = {m for m in imports if m == "bui.core.profiles" or m.startswith("bui.core.profiles.")}
            assert not bad, f"{path.name} re-introduced model <-> profiles cycle: {bad}"

    def test_canonical_posix_path_collapses_leading_double_slash(self):
        assert canonical_posix_path("//home/sandbox/ro") == Path("/home/sandbox/ro")
        assert canonical_posix_path("///a//b/../c/") == Path("/a/c")
        assert is_within_path(Path("/a/b/c"), Path("/a/b"))
        assert not is_within_path(Path("/a/bc"), Path("/a/b"))

    def test_formatting_and_distro_and_eviction_primitives(self, tmp_path):
        assert format_bytes(2048) == "2.0 KiB"
        assert format_bytes(2048, iec=False) == "2.0 KB"
        assert format_byte_rate(None) == "-"
        assert format_byte_rate(1536.0) == "1.5 KiB/s"

        fake_release = tmp_path / "os-release"
        fake_release.write_text('NAME="Fedora Linux"\nID=fedora\n', encoding="utf-8")
        assert detect_distro(fake_release) == "fedora"
        assert detect_distro(tmp_path / "missing") is None

        assert select_eviction_index([0, 1, 2, 5, 6], 7, protect_from=5) == 1
        assert select_eviction_index([0], 1, protect_from=1) is None


class TestBuiErrorAndResolvePolicy:
    """#275: unified BuiError hierarchy, single resolve_policy(), and TUI save validation."""

    def test_domain_errors_inherit_from_bui_error(self):
        from bui.core.command_execution import SandboxExecutionError
        from bui.core.compartments.model import CompartmentError, CompartmentNotFoundError
        from bui.core.desktop.dbus_proxy import DBusProxyError
        from bui.core.desktop.media_policy import MediaReadError, PipeWireMediaError
        from bui.core.desktop.parser import DesktopEntryError
        from bui.core.desktop.shims import ShimError
        from bui.core.desktop.wayland_security import WaylandSecurityContextError
        from bui.core.detection import RuntimeDirError
        from bui.core.git_protect import GitProtectionError
        from bui.core.net.control import NetControlError
        from bui.core.net.dns_forward import DNSConfigurationError
        from bui.core.net.utils import HostnameResolutionError
        from bui.core.profiles import LegacyPolicyMigrationError
        from bui.core.runtime.lifecycle import RuntimeControlError
        from bui.core.runtime.registry import RegistryStateError, RuntimeRegistrationError
        from bui.core.seccomp_filter import SeccompError

        for exc_cls in (
            ProfileError,
            ProfileValidationError,
            ProfileNotFoundError,
            LegacyPolicyMigrationError,
            CompartmentError,
            CompartmentNotFoundError,
            DesktopEntryError,
            DBusProxyError,
            PipeWireMediaError,
            MediaReadError,
            WaylandSecurityContextError,
            ShimError,
            SeccompError,
            RuntimeDirError,
            GitProtectionError,
            SandboxExecutionError,
            RuntimeControlError,
            RegistryStateError,
            RuntimeRegistrationError,
            DNSConfigurationError,
            HostnameResolutionError,
            NetControlError,
        ):
            assert issubclass(exc_cls, BuiError), f"{exc_cls.__name__} must subclass BuiError"

        assert issubclass(ProfileValidationError, ProfileError)
        assert issubclass(ProfileNotFoundError, ProfileError)
        assert issubclass(RegistryStateError, OSError)
        assert issubclass(RuntimeRegistrationError, OSError)
        assert issubclass(DNSConfigurationError, ValueError)

    def test_resolve_policy_handles_saved_legacy_builtin_and_missing(self, tmp_path):
        policies_dir = tmp_path / "policies"
        policies_dir.mkdir(mode=0o700)

        # Built-in starter resolves without disk file when not deleted
        res_builtin = resolve_policy(
            "untrusted",
            command=["/bin/true"],
            profiles_dir=policies_dir,
            initialize=False,
        )
        assert res_builtin.is_builtin is True
        assert res_builtin.path is None
        assert res_builtin.stem == "untrusted"

        # Sibling legacy profiles/ dir resolves when missing from policies/
        legacy_dir = tmp_path / "profiles"
        legacy_dir.mkdir(mode=0o700)
        legacy_cfg = SandboxConfig(command=["/bin/true"])
        legacy_cfg.hostname.custom_hostname = "legacy-box"
        Profile(legacy_dir / "custom-legacy.json").save(legacy_cfg)

        res_legacy = resolve_policy(
            "custom-legacy",
            command=["/bin/true"],
            profiles_dir=policies_dir,
            initialize=False,
        )
        assert res_legacy.is_builtin is False
        assert res_legacy.path == legacy_dir / "custom-legacy.json"
        assert res_legacy.config.hostname.custom_hostname == "legacy-box"

        # Missing policy raises ProfileNotFoundError with expected path
        with pytest.raises(ProfileNotFoundError) as exc_info:
            resolve_policy(
                "does-not-exist",
                command=["/bin/true"],
                profiles_dir=policies_dir,
                initialize=False,
            )
        assert exc_info.value.path == policies_dir / "does-not-exist.json"

    def test_profile_manager_save_validates_config_before_writing(self, tmp_path):
        cfg = SandboxConfig(command=["/bin/bash"])
        cfg.network.dns_server = "127.0.0.1"  # forbidden loopback DNS server
        statuses: list[str] = []
        pm = ProfileManager(
            app=None,  # type: ignore[arg-type]
            get_config=lambda: cfg,
            set_config=lambda _c: None,
            on_status=statuses.append,
            on_config_loaded=lambda: None,
            profiles_dir=tmp_path / "policies",
        )
        saved = pm.save_profile("bad-dns", lambda: None)
        assert saved is False
        assert not (tmp_path / "policies" / "bad-dns.json").exists()
        assert any("Cannot save invalid policy:" in s for s in statuses)

    @pytest.mark.asyncio
    async def test_policy_editor_modal_blocks_invalid_config_on_save(self, tmp_path):
        from textual.app import App
        from textual.widgets import Static

        from bui.manager.inspector_modals import PolicyEditorModal

        policies_dir = tmp_path / "policies"
        policies_dir.mkdir(mode=0o700)
        policy_path = policies_dir / "demo.json"
        base_cfg = SandboxConfig(command=["/bin/bash"])
        Profile(policy_path).save(base_cfg)
        before_text = policy_path.read_text(encoding="utf-8")

        class _HostApp(App):
            pass

        app = _HostApp()
        dismissed: list[bool] = []
        async with app.run_test(size=(120, 36)) as pilot:
            modal = PolicyEditorModal(policy_path)
            app.push_screen(modal, dismissed.append)
            await pilot.pause()

            # Inject an invalid overlay destination directly into config and attempt save
            modal._config.overlays.append(OverlayConfig(source="", dest="//bad//dest", mode="tmpfs"))
            modal.on_save()
            await pilot.pause()

            assert dismissed == []
            err_widget = modal.query_one("#policy-editor-error", Static)
            assert not err_widget.has_class("hidden")
            assert "non-canonical dest" in str(err_widget.render())
            assert policy_path.read_text(encoding="utf-8") == before_text


class TestDeadCodeRemoved:
    """#279: confirm dead functions, obsolete log-lock helpers, and orphaned modal are gone."""

    def test_dead_symbols_removed(self):
        from bui.core import git_protect, process_runner
        from bui.core.net import control_server, utils as net_utils
        from bui.core.runtime import registry
        from bui.manager import modals

        assert not hasattr(git_protect, "_collect_git_protected_paths")
        assert not hasattr(control_server, "_host_matches_pattern")
        assert not hasattr(net_utils, "discover_host_and_lan_cidrs")
        assert not hasattr(registry, "_find_existing_running_dir")
        assert not hasattr(process_runner, "_read_bounded_tail_bytes")
        assert not hasattr(process_runner, "_open_log_lock")
        assert not hasattr(process_runner, "_close_log_lock")
        assert not hasattr(modals, "CloneCompartmentModal")


class TestCompartmentsSecretsAndLifecycleSplit:
    """#282: secrets subpackage split, SecretsRecoveryState, and storage <-> secrets cycle break."""

    def test_storage_has_no_secrets_lifecycle_or_desktop_imports(self):
        storage_imports = _imported_modules(SRC_ROOT / "core" / "compartments" / "storage.py")
        forbidden = {
            m
            for m in storage_imports
            if m.startswith("bui.core.compartments.secrets")
            or m.startswith("bui.core.compartments.lifecycle")
            or m.startswith("bui.core.desktop")
        }
        assert not forbidden, f"storage.py must not depend on secrets/lifecycle/desktop: {forbidden}"

    def test_secrets_subpackage_structure_and_lifecycle_export(self):
        secrets_dir = SRC_ROOT / "core" / "compartments" / "secrets"
        assert secrets_dir.is_dir()
        for mod in ("__init__.py", "dbus_probe.py", "keyring_backend.py", "plaintext_backend.py", "journal.py", "delivery.py"):
            assert (secrets_dir / mod).is_file(), f"Missing {mod}"
        assert (SRC_ROOT / "core" / "compartments" / "lifecycle.py").is_file()
        assert destroy_compartment is lifecycle_destroy_compartment

    def test_secrets_recovery_state_unifies_all_three_fields(self):
        comp = Compartment(
            name="vault",
            secrets_backend="plaintext",
            secret_keys=["A"],
            pending_keyring_purge=True,
            pending_keyring_purge_keys=["B", "A"],
            pending_keyring_unresolved_keys=["C"],
        )
        assert SecretsRecoveryState.needs_destroy_purge(comp) is True
        assert SecretsRecoveryState.all_keys_to_purge(comp) == ["A", "B", "C"]

        state = SecretsRecoveryState.from_compartment(comp)
        assert state.pending_purge is True
        assert state.pending_purge_keys == ["A", "B"]
        assert state.unresolved_keys == ["C"]
        assert state.stale_pending_keys(["A"]) == ["B"]

        state.pending_purge = False
        state.pending_purge_keys = []
        state.unresolved_keys = []
        state.apply_to(comp)
        assert comp.pending_keyring_purge is False
        assert comp.pending_keyring_purge_keys == []
        assert comp.pending_keyring_unresolved_keys == []

        empty_plain = Compartment(name="plain-empty", secrets_backend="plaintext")
        assert SecretsRecoveryState.needs_destroy_purge(empty_plain) is False


class TestGitProtectSubpackageSplit:
    """#277: git_protect/ subpackage has strict internal DAG and intact public API."""

    def test_git_protect_subpackage_layout_and_acyclic_internal_imports(self):
        gp_dir = SRC_ROOT / "core" / "git_protect"
        assert gp_dir.is_dir()
        for mod in ("__init__.py", "config_parser.py", "protector.py", "quarantine.py"):
            assert (gp_dir / mod).is_file(), f"Missing {mod}"

        parser_imports = _imported_modules(gp_dir / "config_parser.py")
        assert not any(
            m.startswith("bui.core.git_protect.protector") or m.startswith("bui.core.git_protect.quarantine")
            for m in parser_imports
        )

        quarantine_imports = _imported_modules(gp_dir / "quarantine.py")
        assert not any(m.startswith("bui.core.git_protect.protector") for m in quarantine_imports)

        for sym in (
            GitProtectionError,
            GitProtectionSnapshot,
            apply_git_protection,
            load_git_snapshot_file,
            quarantine_new_git_entries,
            write_git_snapshot_file,
        ):
            assert sym is not None


class TestDetectionSplit:
    """#283: detection.py delegates SSL cert inspection and executable binding cleanly."""

    def test_detection_is_slim_and_reexports_match_canonical_modules(self):
        det_imports = _imported_modules(SRC_ROOT / "core" / "detection.py")
        assert "ssl" not in det_imports

        assert detection.inspect_ssl_cert_paths is ssl_certs.inspect_ssl_cert_paths
        assert detection.find_ssl_cert_paths is ssl_certs.find_ssl_cert_paths
        assert detection.resolve_command_executable is executable_bind.resolve_command_executable
        assert detection.is_path_covered is executable_bind.is_path_covered
        assert detection.resolve_opt_app_bundle is executable_bind.resolve_opt_app_bundle
        assert detection.bind_command_executable is executable_bind.bind_command_executable


class TestHeadlessManagerServices:
    """#281: headless manager/services.py, no ProcessesTab -> inspector cycle, background sampler."""

    def test_services_is_textual_free_and_processes_tab_has_no_inspector_import(self):
        svc_imports = _imported_modules(
            SRC_ROOT / "manager" / "services.py", include_type_checking=False
        )
        assert not any(m == "textual" or m.startswith("textual.") for m in svc_imports)
        assert not any(m.startswith("bui.manager.tabs") for m in svc_imports)

        proc_imports = _imported_modules(SRC_ROOT / "manager" / "tabs" / "processes.py")
        assert "bui.manager.inspector" not in proc_imports





class TestSharedResponsiveEditableListAndBaseFormModal:
    """#276: unified breakpoint constant, EditableList hierarchy, and BaseFormModal."""

    def test_breakpoints_and_hierarchies_are_unified(self):
        assert COMPACT_UI_WIDTH == CANONICAL_COMPACT_WIDTH
        assert COMPACT_TABLE_WIDTH == CANONICAL_COMPACT_WIDTH
        assert NARROW_EDITOR_WIDTH == CANONICAL_COMPACT_WIDTH

        assert issubclass(FilterList, EditableList)
        assert issubclass(PortList, EditableList)

        for modal_cls in (
            ConfirmActionModal,
            NewCompartmentModal,
            LaunchCommandModal,
            SandboxAppPickerModal,
            AddMountModal,
            AddShimModal,
            SetSecretModal,
            PolicyEditorModal,
            ExposePortModal,
        ):
            assert issubclass(modal_cls, BaseFormModal), f"{modal_cls.__name__} must subclass BaseFormModal"
