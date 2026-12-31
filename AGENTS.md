# Agent & Contributor Guidelines (`bui`)

Keep this codebase terse, modular, and browsable by humans. Fight AI bloat, test sprawl, and legacy shims.

## Tests
- **Feature-named test files only.** Never create sprint-, batch-, audit-, or ticket-named test files (e.g. `test_*batch*`, `test_*alpha*`, `test_*stretch*`, `test_final_audit*`). Always add new regression tests to the owning feature test module (`tests/test_cli.py`, `tests/test_git_protect_and_limits.py`, `tests/test_net_control.py`, `tests/test_pipewire_media.py`, `tests/test_manager.py`, etc.). Put issue references in docstrings or comments, not filenames.
- **Reuse shared test helpers.** Use `tests/conftest.py` and `tests/helpers/` (`can_run_live_bwrap`, `wait_for`, `FakeSecretTool`, DNS wire builders, `PrefixEchoServer`) instead of copy-pasting local helpers, fake doubles, or manual `while ... time.sleep(...)` poll loops.
- **Assert real behavior.** Never leave `assert True`, `or True`, or mock-only tests that stay green if production handlers are disconnected. Parametrize repetitive test variants instead of copy-pasting methods.
- **Keep live & coverage manifests in sync.** When adding, moving, or renaming live tests or proxy tests, update `scripts/run_live_tests.py` and `scripts/check_proxy_coverage.py` and verify with `--check-only`.

## No Legacy Shims or Test-Mock Workarounds
- **Migrate callers and tests in the same change.** When splitting, renaming, or retiring an internal function, class, or module, update all in-tree callers and tests immediately. Do not leave behind `__getattr__` shims, pure re-export facades, fake `import os`/`import subprocess` bindings, `sys.modules` lookups, or `inspect.signature` probes to appease old `unittest.mock.patch` paths.
- **Preserve user-upgrade compatibility only when documented.** Keep legacy on-disk migrations (e.g. `profiles/` → `policies/`) only for explicit user-upgrade boundaries — never for internal code or tests.
- **Keep barrels minimal.** Do not add unowned entries to `_LAZY_EXPORTS` barrels; prefer direct submodule imports.
- **Use typed attributes directly.** Do not wrap real dataclass fields in defensive `getattr(obj, "field", default)` calls (especially fail-open defaults); fix sloppy test stubs instead.

## Architecture & Readability
- **Respect package boundaries:**
  - `bui.core` must never import `textual`, `bui.tui`, `bui.manager`, or `bui.cli`.
  - `bui.core.primitives` must have zero upward `bui.*` imports.
  - `bui.manager.services` must stay Textual-free.
  - Standalone `python3 -I` helper scripts (`dns_proxy_script.py`, `control_server.py`, `pasta_bootstrap.py`, `port_forwarder.py`, `secrets_handoff.py`, `detach_holder.py`) must import zero `bui.*` modules (load pure-stdlib sibling modules via `importlib.util.spec_from_file_location` if sharing helpers).
- **Avoid god modules and comment noise.** Extract cohesive helpers/dataclasses instead of growing 1,000+ line files or threading 8+ arguments through functions. Keep comments focused on *why* a security or platform invariant exists rather than sprinkling `#NNN` ticket numbers everywhere.

## Verification
```bash
uv run pytest -q
uv run python scripts/run_live_tests.py --check-only
uv run python scripts/check_proxy_coverage.py  # when touching proxies/helpers
```
