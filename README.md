# bui — Linux Compartment Manager on Bubblewrap

**bui** organizes coding agents, browsers, and untrusted tools into named, color-coded **compartments** on your Linux desktop—built on [bubblewrap](https://github.com/containers/bubblewrap), [pasta](https://passt.top/), `systemd` user scopes, filtered `xdg-dbus-proxy`, and Wayland `wp_security_context_v1`. Each compartment gets its own persistent or disposable home directory, scoped secrets, live DNS/IP filtering with a network kill switch, `.desktop` launchers and CLI shims, and mediated PipeWire speaker/camera/mic controls—sharing the Linux host kernel with no VM or privileged daemon.

**[Website & Interactive Overview →](https://bui-promo.rf-fcc.workers.dev/)** · [Watch Demos](https://bui-promo.rf-fcc.workers.dev/#demo-codex) · [Architecture](https://bui-promo.rf-fcc.workers.dev/#architecture) · [Follow a Launch](#architecture-trace) · [Compare vs. VMs & Containers](https://bui-promo.rf-fcc.workers.dev/#compare) · [Release Install](https://bui-promo.rf-fcc.workers.dev/#install) · [Security Policy](SECURITY.md)

> [!WARNING]
> **Alpha status (`v2.0.0` pre-release).** `HEAD` is under active security hardening ahead of the `v2.0.0` release (the CLI currently reports `2.0.0`). The latest published GitHub release (`v0.6.x`) uses an older single-script architecture without compartments or `uv` packaging.
>
> **Where we're going:** We are stabilizing the compartment manager, rootless `pasta` live network/DNS controls, and Wayland/PipeWire desktop mediation for a signed `v2.0.0` PyPI and GitHub release—tested on **Fedora 44** and **Ubuntu 26.04 LTS**. Do your own diligence before trusting critical data to it, and help audit or break it via the [beta audit guide](https://bui-promo.rf-fcc.workers.dev/#beta) and [GitHub Issues](https://github.com/reubenfirmin/bubblewrap-tui/issues).

## Demos

Click any recording to open the interactive, chapter-synced [asciinema](https://asciinema.org/) player on the [bui website](https://bui-promo.rf-fcc.workers.dev/#demos):

<details open>
<summary><strong>1. Monitor &amp; control compartments</strong> — live CPU/RAM/disk/network dashboard, pause/resume, network kill switch, DNS log, ports, and PipeWire media (<a href="https://bui-promo.rf-fcc.workers.dev/#demo-dashboard">interactive version →</a>)</summary>

<p>
  <a href="https://bui-promo.rf-fcc.workers.dev/#demo-dashboard">
    <img src="assets/dashboard.gif" alt="bui Compartment Manager dashboard demo showing live resource usage, pause/resume, network kill switch, DNS log, and PipeWire media switches" width="773">
  </a>
</p>
</details>

<details>
<summary><strong>2. Create &amp; use a compartment</strong> — host vs. sandbox isolation (<code>~/.ssh</code> hidden, host <code>localhost:5200</code> blocked), creating an <code>ai-cli</code> compartment, <code>bui shell</code>, and running Codex (<a href="https://bui-promo.rf-fcc.workers.dev/#demo-codex">interactive version →</a>)</summary>

<p>
  <a href="https://bui-promo.rf-fcc.workers.dev/#demo-codex">
    <img src="assets/create-compartment.gif" alt="Creating an ai-cli compartment in bui, opening bui shell, verifying ~/.ssh and host localhost isolation, and running Codex" width="773">
  </a>
</p>
</details>

<details>
<summary><strong>3. Explore the Policy Editor</strong> — directories, environment variables, sandbox/desktop/resource limits, hostname/IP rules, overlays, and <code>bwrap</code>/<code>pasta</code> command preview (<a href="https://bui-promo.rf-fcc.workers.dev/#demo-policy">interactive version →</a>)</summary>

<p>
  <a href="https://bui-promo.rf-fcc.workers.dev/#demo-policy">
    <img src="assets/policy.gif" alt="Exploring bui policy ai-cli across Directories, Environment, Sandbox, Network, Overlays, and Command Preview tabs" width="773">
  </a>
</p>
</details>

---

## Installation (from HEAD)

> [!IMPORTANT]
> **Just want to use `bui`?** Follow the [release installation instructions](https://bui-promo.rf-fcc.workers.dev/#install) (or [GitHub Releases](https://github.com/reubenfirmin/bubblewrap-tui/releases)) instead of installing from `HEAD`. Until `v2.0.0` is published, the latest tagged release (`v0.6.x`) is the legacy pre-compartment version; use the `HEAD` instructions below if you want to test `v2.0.0` alpha.

Install directly from `HEAD` with [uv](https://docs.astral.sh/uv/):

```bash
# Install `bui` and headless `bui-launch` from HEAD
uv tool install git+https://github.com/reubenfirmin/bubblewrap-tui.git

# Update an existing HEAD install (or replace an older version)
uv tool install --force --reinstall git+https://github.com/reubenfirmin/bubblewrap-tui.git
```

To test a specific pre-release branch before it merges to `main`, append `@<branch>` (for example, `git+https://github.com/reubenfirmin/bubblewrap-tui.git@2.0.0-alpha4`).

This installs two commands into `uv`'s tool bin directory (`uv tool dir --bin`):

- `bui` — Unified CLI, Compartment Manager dashboard, and Policy Editor TUI.
- `bui-launch` — Headless launcher used by `.desktop` entries and `~/.local/bin` CLI shims.

### Quick check & everyday commands

Inspect the starter `untrusted` policy, create the `intro` compartment used in the [Architecture trace](#architecture-trace), and verify sandbox identity:

```bash
bui policy show untrusted
bui compartment create intro --policy untrusted
bui --compartment intro --no-pty -- /usr/bin/id
```

With the shipped `untrusted` policy, expect `uid=1000(sandbox) gid=1000(sandbox)`. This checks only the process identity and does not establish file or network isolation; review defaults below before running untrusted code. To explore visually, open `bui` (press `i` to inspect `intro`, `Esc` to return, `q` to quit).

Core commands once installed:

```bash
bui                                                            # Open the Compartment Manager dashboard
bui shell                                                      # Open a shell in a compartment (picker if omitted)
bui policy                                                     # Open the standalone Policy Editor TUI
bui -- /bin/bash                                               # Edit mounts/network visually, then run one-off command
bui compartment create work-ai --policy ai-cli --color purple  # Create a persistent compartment
bui shim add work-ai claude                                    # Create a ~/.local/bin wrapper running inside work-ai
bui desktop add chrome google-chrome.desktop                   # Create a color-badged .desktop app menu launcher
```

Run `bui --help`, `bui-launch --help`, or `bui <subcommand> --help` for full syntax, aliases, live network/media controls, and shell completion (`bui completion bash|zsh|fish`).

### Host requirements

Intended for modern Linux distributions (tested on **Fedora 44** and **Ubuntu 26.04 LTS**; macOS is unsupported).

| Feature | Requirements and behavior when unavailable |
| --- | --- |
| Starter launch | Linux with unprivileged user namespaces permitted, Python 3.12+, Bubblewrap (`bwrap`), and host `libseccomp` (`uv` installs the `pyseccomp` Python wrapper). Missing namespace or syscall-filter support prevents launch. |
| Starter networking | `pasta` (from `passt`), `iptables`, and `ip6tables`. All four starters include IPv6 rules, so missing `ip6tables` prevents launch even for IPv4 workloads. |
| Resource limits | `systemd --user` session and cgroup v2. Without a user session, `bui` warns and runs without configured task, CPU, or memory limits; pause and stop fall back to process signals. |
| GUI starters | A Wayland compositor supporting `wp_security_context_v1`, session D-Bus, and `xdg-dbus-proxy`. Failure to establish either the Wayland security context or filtered bus prevents launch. |
| Mediated media | PipeWire, `pw-container`, `pw-metadata`, and WirePlumber `>= 0.5.15` with the `bui` policy active (`bui media setup`). **PulseAudio is unsupported.** Apps can start muted when mediation is unavailable. |
| Keyring secrets *(optional)* | An unlocked Secret Service provider and `secret-tool` (used by default for new compartments when available; falls back to owner-only `0600` plaintext otherwise). |

### First-run host writes & update checks

- **First-run setup:** On a fresh account, interactive `bui` prints the exact host paths it will create (starter policies and `.defaults/` baselines under `~/.config/bui/policies/`, a setup marker, and `bui.desktop` if `~/Desktop` exists) and asks `Proceed? [Y/n]` before writing. Non-interactive commands can initialize policies without prompting.
- **Read-only invocations:** `--help`, `--version`, `--uninstall`, `--dry-run`, and shell tab completion (`bui completion` / `__complete`) skip both first-run setup and update checks without modifying host files.
- **Update checks:** Other host CLI invocations check the [GitHub Releases API](https://api.github.com/repos/reubenfirmin/bubblewrap-tui/releases/latest) at most once every 24 hours (cached in `$XDG_CACHE_HOME/bui/update_check.json`), independent of sandbox networking. Set `BUI_NO_UPDATE_CHECK=1` to disable checks entirely (`bui-launch`, `--json`, and `--quiet` skip them automatically).

## How isolation works

A **policy** is a reusable JSON file describing mounts, process restrictions, networking, and desktop access. A **compartment** pairs a base policy with a name, color tag, home directory, optional secrets, and overrides. Each launch creates a separate **instance** sharing the Linux host kernel.

`bui` resolves settings in order: **base policy → compartment home and overrides → launch options**.

- Editing a shared base policy affects future launches of every compartment referencing it.
- Passing `--policy <other>` for a single launch swaps only the base policy while keeping the compartment's home, mounts, and overrides. A per-launch `--policy` override never silently widens an explicit-secret compartment to auto-deliver all stored keys (pass `--secret KEY` explicitly if intended).
- `bui shell` starts a new instance. Two shells in the same persistent compartment share `/home/sandbox` but get separate network namespaces (so a loopback server in one shell is local to that instance). Use an instance ID when a compartment name matches multiple running launches.

### Starter policies

These defaults apply to **persistent compartments** before overrides. All four starters mount system paths (`/usr`, `/bin`, `/lib`, etc.) read-only, enable strict seccomp and Git protection, and allow public Internet access through Filter mode while blocking private LAN ranges.

| Policy | Auto-mount working directory | Sandbox loopback | Stored secrets delivered | Nested user namespaces |
| --- | --- | --- | --- | --- |
| `untrusted` | No | Blocked | Explicit keys only (`--secret`) | Blocked |
| `ai-cli` | Read-write | Allowed | All (persistent) / Explicit (disposable) | Blocked |
| `ai-gui-electron` | Read-write | Allowed | All (persistent) / Explicit (disposable) | Allowed |
| `browser` | No | Blocked | All (persistent) / Explicit (disposable) | Allowed |

- `ai-cli` also mounts selected host `PATH` binary directories read-only and preserves `TERM`, `COLORTERM`, and `LANG`.
- `ai-gui-electron` and `browser` enable Wayland security context, filtered D-Bus, selective `/dev/dri/renderD*` GPU access, fonts, and eligible read-only `/opt` bundles (`TasksMax=1024`). They allow nested user namespaces so Chromium/Electron internal sandboxes work (with `nf_tables` still blocked by seccomp).
- A **disposable compartment** (`--disposable`) gets a fresh in-memory `tmpfs` home per launch, skips automatic working-directory sharing, and defaults to **explicit secret delivery** (`--secret KEY` required so stored compartment secrets are never auto-injected into disposable runs); its config, overrides, and stored secrets persist until `bui compartment destroy`.
- A **policy-only launch** (`bui --policy <name> -- <cmd>`) uses an in-memory home, has no compartment secret store, and does not auto-bind the working directory. Both disposable and policy-only launches can still write to explicitly granted paths (`--bind-rw`).

### Writable host files & Git protection

> [!WARNING]
> **A write to a shared host folder modifies your host copy immediately.** Automatic working-directory sharing skips sensitive locations (`/`, `$HOME`, and hidden directories directly under `$HOME`), and existing mounts can suppress it. Pass `--no-bind-cwd` to disable automatic sharing; review explicit mounts separately.

- With Git protection enabled, `bui` scans writable directory mounts before launch and mounts existing `.git` directories, `.git` pointer files, and workspace `[include]` targets read-only. An unsafe layout or incomplete scan refuses launch.
- On exit, `bui` scans for newly created `.git` entries and moves them to `.git.bui-quarantined` (detached runs do this in a background holder and record it in `bui logs <compartment>`). Inspect quarantined entries and check for warnings before trusting or restoring them.
- **Race window & host-executed files:** While a sandbox is running, a host shell prompt, IDE, or file watcher that invokes `git` in the same writable directory can pick up a newly planted `.git` before exit quarantine runs—avoid running host `git` there until exit. Other workspace files executed later by your host (`.envrc`, `Makefile`, `package.json` scripts, `.venv/bin/activate`, `.vscode/tasks.json`, pre-commit hooks) are **not** protected; review changes before running them on the host.
- **Never mount Docker or Podman management sockets** into a compartment: granting access to a container runtime socket gives the process host authority well beyond the shared project.

### Per-compartment secrets

- **Storage:** New compartments default to your host Secret Service keyring when `secret-tool` and an unlocked keyring are available, falling back to owner-only plaintext in `<compartment>/secrets.env` (mode `0600`) on headless or non-keyring hosts (override with `--secrets-backend` or switch later via `bui secret migrate <compartment> <keyring|plaintext>`). Keyring launches fail closed if the keyring is locked. Note that a login-unlocked keyring protects compartment directories and backups on disk, not against other unsandboxed software running as your host user; rotate credentials if older backups may hold plaintext copies.
- **Delivery & inheritance:** Selected secrets are passed via a file descriptor, loaded into the process environment by a wrapper, and unlinked before `exec` (never placed in `bwrap` CLI arguments). Child processes—including package install scripts or build tools—can inherit those environment variables.
- **Starter defaults & rationale:** Persistent `ai-cli`, `ai-gui-electron`, and `browser` compartments default to delivering all compartment-scoped keys automatically because those workflows store dedicated API keys/tokens intended for the compartment's apps; `untrusted` and all **disposable** compartments default to **explicit** delivery so credentials are never auto-injected into untrusted or throwaway runs. To preserve explicit-only delivery on any policy—including across upgrades, where 3-way starter sync keeps your edited `"secrets_delivery": "explicit"` intact—set `"secrets_delivery": "explicit"` in `bui policy`, or scope individual runs with `--no-secrets` / `--secret KEY`. Permanent policy switches that widen `explicit` → `all` prompt for confirmation in the Manager, and one-time `--policy` overrides never silently widen an explicit-secret compartment.
- **Per-launch scoping:** Use `--secret KEY` (repeatable) to inject only specific stored keys, or `--no-secrets` to withhold all managed secrets. `--no-secrets` does not hide credentials already stored inside `/home/sandbox`, mounted checkouts, or configured environment variables.

## Network and desktop access

### Network modes

> [!IMPORTANT]
> **Allow network + Mode `Off` shares the host network namespace (including host `localhost`).** Disable **Allow network** for an offline launch.

| Allow network | Mode | Effective access |
| --- | --- | --- |
| Disabled | Any | Offline: separate network namespace without external connectivity |
| Enabled | Off | Full host network namespace, including host loopback |
| Enabled | Filter | Separate `pasta` network namespace with firewall rules and live controls |
| Enabled | Audit | Separate `pasta` network namespace with a baseline firewall and packet capture |

- **Enforcement boundary:** In Filter mode, `bui` applies `iptables`/`ip6tables` rules and runs the DNS proxy and live control daemon inside `pasta`'s network namespace, outside `bwrap`'s mount namespace, before `exec`ing unprivileged `bwrap`.
- **IP & loopback defaults:** Starters block RFC1918 LANs, CGNAT, link-local/cloud metadata, and IPv6 ULA ranges, and isolate host loopback separately (`pasta --map-host-loopback none`). Intra-sandbox loopback is blocked in `untrusted` and `browser`, and allowed in `ai-cli` and `ai-gui-electron`.
- **Live DNS & egress controls:** Hostname filtering starts off on fresh starters. `bui net block-host` starts a live denylist; `bui net allow-host` removes a denial without creating an allowlist. DNS blocks do not prevent direct IP connections where IP rules allow them, and hostname allowlists permit resolved IPs that may be shared across services. Live DNS edits and egress cuts (`bui net cut` / `restore`) apply only to targeted running Filter instances—verify per instance with `bui net status <target>`.
- **Port forwarding direction:** `host_ports` makes selected **host** TCP ports reachable from the sandbox. `bui net expose` makes a **sandbox** TCP port reachable on host loopback (`127.0.0.1`) by default; binding a wider address exposes it beyond the host. `--persist` saves forwards for future launches; existing connections can drain after stopping a listener, and launch-time forwards can require a restart to remove.
- **Audit mode:** Uses its own baseline firewall blocking host, LAN, and cloud metadata addresses, with the local DNS proxy blocking `.local`, `.in-addr.arpa`, `.ip6.arpa`, and `.home.arpa`. Captures cap at 100 MiB by default (reported as partial if reached). Foreground exits summarize traffic with DNS-inferred hostnames; detached runs skip the summary. Both retain private capture files on disk (which may contain sensitive payloads); delete them manually.
- **TLS trust:** When enabled, `bui` mounts selected host CA trust stores and OpenSSL configuration read-only. Disabling automatic certificate mounts stops those binds, but `/usr` and application-bundled trust stores remain available.

### Desktop & PipeWire media

- **Wayland & D-Bus:** GUI starters require a Wayland security context (`wp_security_context_v1`) and fail closed on X11-only sessions or when context creation fails; the compositor enforces what tagged clients may do. `xdg-dbus-proxy` filters the session bus (blocking direct host `systemd1` and restricting portal methods). Note that a portal file chooser can return real host paths even when the sandbox cannot access them through its mounts.
- **Mediated media (PipeWire-only):** PulseAudio is unsupported. Speaker, microphone, and camera access start **OFF**. Each device requires both the **Global** and **Compartment** switches (`bui` dashboard `m`, or `bui media set`). Live changes reset on reboot, while saved policy defaults can re-apply on launch. Raw PipeWire access is off by default and bypasses mediation if explicitly enabled.
- **`bui media setup`:** Installs user WirePlumber `0.5.15+` configuration and Lua policy script, and restarts the user WirePlumber service by default (which can briefly interrupt other audio/video apps).

## Host state, upgrades, and removal

Default paths below follow `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_RUNTIME_DIR`, and `TMPDIR`:

- `~/.config/bui/policies/` — Policy JSON files and `.defaults/` snapshots used for upgrade merges.
- `~/.local/state/bui/compartments/` — Compartment metadata, persistent homes, plaintext `secrets.env` (if used), and detached `launch.log`.
- `~/.local/share/applications/` and `~/.local/share/icons/bui/` — Managed `.desktop` launchers and badged icons. Optional `bui media setup` writes WirePlumber files under config/data roots.
- `~/.local/bin/` — Managed CLI shims (`uv` places `bui` / `bui-launch` in `uv tool dir --bin`).
- `~/.cache/bui/update_check.json` — Update check cache. Runtime records, private per-launch `pasta` helper data (`launch.json`, DNS/control state), and default Audit captures live under `$XDG_RUNTIME_DIR/bui/` (with a private fallback under `$XDG_STATE_HOME/bui/runtime/`); read-only virtual files (`/etc/passwd`, `/etc/group`, `seccomp.bpf`) stage briefly in `/tmp/bui-vfiles-*` (`$TMPDIR`, mode `0700`).

| Data | After exit | Clone | Reset | Successful destroy |
| --- | --- | --- | --- | --- |
| Persistent home (including app cookies/tokens) | Kept | Copied by default | Cleared | Removed |
| Disposable home (`tmpfs`) | Discarded | Fresh per launch | No saved home | No saved home |
| Shared host mounts | Changes remain | Same host paths | Unchanged | Unchanged |
| Compartment overrides & `env_vars` | Kept | Copied | Kept | Removed |
| Base policy (`custom_env_vars`) | Kept | Shared by reference | Kept | Kept |
| Managed secrets (`bui secret`) | Kept | Excluded | Kept | Purged |
| Detached `launch.log` | Kept | Excluded | Kept | Removed |
| Default audit capture (`audit.pcap`) | Kept | Excluded | Kept | Kept separately |

Policy `custom_env_vars` and compartment `env_vars` are ordinary config; CLI shims can record `--bind-env` values literally; command arguments appear in runtime records and detached log headers; child stdout/stderr can print anything. Never pass credentials as CLI arguments.

### Upgrades from `v0.6.x` & policy sync

Back up existing policies and state before replacing a `v0.6.x` installation, and recreate legacy sandboxes and wrappers as compartments and shims. When `~/.config/bui/policies/` is absent, `bui` atomically renames a trusted user-owned legacy `profiles/` directory. On upgrades, untouched starter policy fields 3-way merge using `.defaults/` baselines while preserving user edits and deleted starters; review policies after upgrading if no baseline existed.

### Removal

Always preview what `bui` would remove before confirming:

```bash
bui --uninstall --dry-run
```

Normal `bui --uninstall` can remove **all policies (including custom ones)**, compartment homes, managed secrets, logs, shims, launchers, and WirePlumber policy files. Adding `--keep-data` preserves compartment data and secrets, but still removes configuration/policies and can remove setup markers and `bui.log`—back up custom policies separately. Running instances, unverifiable paths, or a locked keyring prevent removal; retained audit captures are preserved and must be deleted manually. Automatic package removal requires a detected `uv tool` install and `uv` on `PATH`.

## Development and verification

```bash
git clone https://github.com/reubenfirmin/bubblewrap-tui.git
cd bubblewrap-tui
uv sync --locked          # runtime dependencies only (use `uv sync --dev --locked` to run tests)

# Run from checkout or install editable into uv's tool bin
uv run bui --help
uv tool install -e .

# Ordinary test suite (includes core/UI import-boundary checks; requires `uv sync --dev --locked`)
uv run pytest -q

# Verify live sandbox test collection (omit --check-only to run on a rootless-sandbox host)
uv run python scripts/run_live_tests.py --check-only
```

### Architecture trace

The runtime core (`bui.core`) never imports `textual`, `bui.tui`, or `bui.manager` (enforced by tests). Three core concepts appear throughout the code: a **policy** (named `profile` in older modules/fields) is a reusable JSON rule set; a **compartment** pairs a base policy with a persistent or disposable home directory, overrides, and secrets; and each launch creates a separate **running instance** with its own `instance_id`, namespaces, and systemd user scope (so two concurrent launches in the same compartment share one home directory while remaining independently tracked and stoppable).

Tracing a single compartment launch — after `uv run bui compartment create intro --policy untrusted`, running `uv run bui --compartment intro --no-pty -- /usr/bin/id` from CLI through cleanup:

1. **CLI dispatch** ([`src/bui/cli/__init__.py`](src/bui/cli/__init__.py), [`src/bui/cli/launch_cli.py`](src/bui/cli/launch_cli.py)): Preflight validates flags before host writes, builds a normalized `LaunchRequest`, and dispatches to the core launcher (or headless `bui-launch` for `.desktop` launchers and shims).
2. **Policy & compartment preparation** ([`src/bui/core/launch.py`](src/bui/core/launch.py), [`src/bui/core/profiles.py`](src/bui/core/profiles.py), [`src/bui/core/compartments/apply.py`](src/bui/core/compartments/apply.py)): Acquires the compartment lock, loads the base policy (`profile`), binds the compartment home and merges compartment/CLI overrides, applies `.git` read-only protection, and stages `0700` virtual files (`/etc/passwd`, `/etc/group`, `seccomp.bpf`).
3. **Command & mount plan** ([`src/bui/core/bwrap.py`](src/bui/core/bwrap.py)): Emits Bubblewrap flags in deterministic order — virtual filesystems, overlays, regular binds sorted by destination depth, then post-overlay `.git` read-only layers and seccomp/secrets file descriptors.
4. **Execution mode selection** ([`src/bui/core/command_execution.py`](src/bui/core/command_execution.py), [`src/bui/core/net/pasta_exec.py`](src/bui/core/net/pasta_exec.py), [`src/bui/core/net/pasta_bootstrap.py`](src/bui/core/net/pasta_bootstrap.py)): Routes **Filter** launches (the default shown in the website Startup diagram) through `execute_with_pasta` and **Audit** launches through `execute_with_audit` (packet capture). Both invoke the packaged `pasta_bootstrap.py` (`python -I … --config launch.json`) with a private `0600` JSON plan under `$XDG_RUNTIME_DIR/bui/helpers/` (generating zero host-side shell scripts); the bootstrap validates and unlinks `launch.json`, applies `iptables`/`ip6tables` rules, starts the DNS proxy (and live network controller in Filter mode), attaches FD 8/9, moves into the payload cgroup (Filter) or restores Audit limits, and `exec`s `bwrap` directly from an argv array. **Offline / Direct** launches route through `_execute_direct`, skipping `pasta`, `pasta_bootstrap.py`, and helper dirs entirely. (When managed secrets are delivered, a separate short in-sandbox `/bin/sh` preamble inside `bwrap` still sources and unlinks `/run/bui-secrets.env` before `exec`ing your app.) Starts Wayland/D-Bus/PipeWire proxies when enabled.
5. **Instance registration & cleanup** ([`src/bui/core/runtime/registry.py`](src/bui/core/runtime/registry.py), [`src/bui/core/runtime/detach_holder.py`](src/bui/core/runtime/detach_holder.py)): Registers the launch under its unique `instance_id` for `bui` / `bui ps` / live control, then unregisters it, stops helper proxies, and deletes staging directories on exit (inline for foreground launches, or via a zero-CPU `pidfd` `detach_holder` for detached GUI launches).

| Feature | Primary source | Focused tests |
| --- | --- | --- |
| Starter policies & 3-way sync | [`src/bui/core/default_profiles.py`](src/bui/core/default_profiles.py) | [`tests/test_default_profiles.py`](tests/test_default_profiles.py) |
| Mount & overlay precedence | [`src/bui/core/bwrap.py`](src/bui/core/bwrap.py) | [`tests/test_mount_precedence.py`](tests/test_mount_precedence.py) |
| Live DNS & firewall rules | [`src/bui/core/net/dns_proxy.py`](src/bui/core/net/dns_proxy.py) | [`tests/test_dns_proxy.py`](tests/test_dns_proxy.py) |
| Host port forwarding | [`src/bui/core/net/port_forwarder.py`](src/bui/core/net/port_forwarder.py) | [`tests/test_port_forwarder.py`](tests/test_port_forwarder.py) |
| Detached launch & cleanup | [`src/bui/core/runtime/detach_holder.py`](src/bui/core/runtime/detach_holder.py) | [`tests/test_process_runner_lifecycle.py`](tests/test_process_runner_lifecycle.py) |
| Mediated PipeWire media | [`src/bui/core/desktop/media_discovery.py`](src/bui/core/desktop/media_discovery.py), [`media_policy.py`](src/bui/core/desktop/media_policy.py) | [`tests/test_pipewire_media.py`](tests/test_pipewire_media.py) |

### Verify the PyPI wheel

Once `v2.0.0` (and subsequent `v2.x` releases) are published to PyPI and GitHub Releases, the release workflow publishes the exact same wheel to both. To verify byte-for-byte parity and signed build provenance before installing, download the wheel from PyPI into an empty directory, sign in to the [GitHub CLI](https://cli.github.com/), and run (substituting the release version):

```bash
repo=reubenfirmin/bubblewrap-tui
version=2.0.0
wheel="bubblewrap_tui-${version}-py3-none-any.whl"
gh release download "v${version}" -R "$repo" -p "$wheel" -D github &&
  cmp "$wheel" "github/$wheel" &&
  gh attestation verify "$wheel" -R "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/v${version}" &&
  uv tool install "./$wheel"
```

`cmp` verifies the PyPI wheel matches GitHub's release asset byte-for-byte, and [`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify) checks the signed build provenance against the release workflow and tag. Third-party dependencies are outside the scope of these checks.

## Security

See [SECURITY.md](SECURITY.md) for supported builds, shared-kernel boundaries, and how to [report a vulnerability privately on GitHub](https://github.com/reubenfirmin/bubblewrap-tui/security/advisories/new).

## License

[MIT](https://github.com/reubenfirmin/bubblewrap-tui/blob/main/LICENSE)
