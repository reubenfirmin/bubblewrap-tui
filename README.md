# bui — Qubes-Style Compartment Manager on Bubblewrap

A Linux compartment manager built on [bubblewrap](https://github.com/containers/bubblewrap), [pasta](https://passt.top/), `systemd` user scopes, filtered `xdg-dbus-proxy`, and Wayland `wp_security_context_v1`.

Organize CLI tools, AI coding agents, browsers, and untrusted apps into color-coded **compartments** with isolated persistent (or disposable) home directories, per-compartment secrets, `.desktop` launchers, `~/.local/bin` shims, live process/memory/CPU/network monitoring, live DNS allow/block rules, a live network kill switch, and on-demand host port forwarding.

## Contents

- [Status](#status)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Compartments](#compartments)
  - [Sandboxing CLI Tools & AI Agents](#sandboxing-cli-tools--ai-agents)
  - [Sandboxing Desktop Apps & Browsers](#sandboxing-desktop-apps--browsers)
  - [Per-Compartment Secrets](#per-compartment-secrets)
- [Policies](#policies)
- [Runtime Monitoring & Control](#runtime-monitoring--control)
- [Network Filtering & Live Controls](#network-filtering--live-controls)
  - [Why pasta?](#why-pasta)
  - [Live Firewall, DNS Rules & Port Forwarding](#live-firewall-dns-rules--port-forwarding)
  - [Audit Mode](#audit-mode)
- [Shell Completion](#shell-completion)
- [Development](#development)
- [License](#license)

## Status

- Active development / beta quality. `bui` does not require root privileges and manages its own state under `~/.config/bui`, `~/.local/state/bui`, `~/.local/bin` (shims), and `~/.local/share/applications` (sandboxed `.desktop` launchers), plus temporary runtime directories in `/tmp` and `$XDG_RUNTIME_DIR/bui`.
- Do your own diligence before trusting critical data to it, and review Bubblewrap / kernel user-namespace security advisories.
- Intended for modern Linux distributions (does not support macOS).

## Requirements

- [uv](https://github.com/astral-sh/uv) (for installation and upgrades)
- [bubblewrap](https://github.com/containers/bubblewrap) (`bwrap`)
- For network filtering (enabled by default in starter policies):
  - `pasta` (from the `passt` package)
  - `iptables` (and `ip6tables` for IPv6 filtering)
- For filtered D-Bus in GUI compartments (`browser`, `ai-gui-electron`):
  - `xdg-dbus-proxy`
- For mediated Speaker, Camera, and Microphone controls in GUI compartments (**PipeWire-only**; PulseAudio is intentionally unsupported):
  - `pipewire`, `wireplumber` (`>= 0.5.15`), and `pipewire-utils` (`pw-container`, `pw-metadata`)
- Optional: `systemd --user` (transient scope cgroup v2 resource limits & freeze/kill control; falls back cleanly when unavailable).

## Installation

Install bui v2.0.0 from [PyPI](https://pypi.org/project/bubblewrap-tui/2.0.0/) or [verify the wheel before installing](#verify-the-pypi-wheel).

```bash
uv tool install bubblewrap-tui==2.0.0
```

This installs two commands into `~/.local/bin`:

- `bui` — Unified CLI and Qubes-style Compartment Manager TUI (default when invoked with no arguments; automatically registers `bui.desktop` on first launch when `~/Desktop` exists)
- `bui-launch` — Fast headless launcher used by `.desktop` entries and CLI shims (zero Textual import overhead)

Use `--force` to upgrade to v2.0.0, including from the standalone v0.6.x releases.

```bash
uv tool install --force bubblewrap-tui==2.0.0
```

`bui` checks GitHub Releases at most once every 24 hours (cached in `$XDG_CACHE_HOME/bui/update_check.json`) and prints an upgrade banner on `stderr` when a newer release is available. Set `BUI_NO_UPDATE_CHECK=1` to disable update checks (headless `bui-launch`, `--json`, and `--quiet` skip it automatically).

Starter policies are seeded automatically on first run into `~/.config/bui/policies/` (existing `~/.config/bui/profiles/` directories are migrated automatically). On your first interactive launch, `bui` lists the exact host directories and desktop launcher it will create and asks `Proceed? [Y/n]` before writing anything. On upgrades, `bui` silently 3-way merges updated defaults into untouched fields of starter policies while preserving all user edits and respecting deleted starter policies.

### Uninstall

Run `bui --uninstall` to preview and cleanly remove all `bui`-managed host files (starter policies, desktop launchers, `~/.local/bin` shims, WirePlumber policy files, cache/runtime files, compartment state/secrets, and the `uv tool` package if installed via `uv`):

```bash
# Preview what will be removed without deleting anything
bui --uninstall --dry-run

# Remove everything managed by bui (prompts for confirmation)
bui --uninstall

# Remove bui config, desktop entries, shims, and package while preserving ~/.local/state/bui/
bui --uninstall --keep-data
```

### Verify the PyPI wheel

The release workflow publishes the same wheel to PyPI and GitHub Releases. Compare the wheel’s SHA-256 on [PyPI](https://pypi.org/project/bubblewrap-tui/2.0.0/#files) with its entry in [GitHub’s SHA256SUMS](https://github.com/reubenfirmin/bubblewrap-tui/releases/download/v2.0.0/SHA256SUMS).

For a byte-for-byte comparison, download `bubblewrap_tui-2.0.0-py3-none-any.whl` from PyPI into an empty directory. Sign in to the [GitHub CLI](https://cli.github.com/) and run these commands there.

`cmp` compares the two downloads. [`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify) checks the signed build record for the PyPI wheel against bui’s release workflow and the `v2.0.0` tag. If both checks pass, `uv` installs the local wheel. Dependencies are outside the scope of these checks.

```bash
repo=reubenfirmin/bubblewrap-tui
wheel=bubblewrap_tui-2.0.0-py3-none-any.whl
gh release download v2.0.0 -R "$repo" -p "$wheel" -D github &&
  cmp "$wheel" "github/$wheel" &&
  gh attestation verify "$wheel" -R "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/tags/v2.0.0 &&
  uv tool install "./$wheel"
```

## Quick Start

Core daily commands:

```bash
# Open the Qubes-style Compartment Manager dashboard
bui

# Open an interactive shell inside a compartment (shows a picker if omitted)
bui shell [compartment]

# Open the standalone Policy Editor TUI to view or customize policies (no command needed)
bui policy [name]

# Configure mounts/network visually and run a one-off ephemeral command
bui -- /bin/bash
```

From the dashboard (`bui`) you can create compartments (`n`), inspect processes/network/apps/storage/secrets/policy (`i` or `Enter`), launch apps with fuzzy `.desktop` & binary autosuggest (`l`), pause/resume (`p`), toggle the live network kill switch (`w`), stop (`s`), or destroy (`d`), while watching live process count, memory, CPU, and per-compartment `Net ↓` / `Net ↑` throughput.

## Compartments

A **compartment** pairs a base security policy with:
- Its own persistent home directory at `~/.local/state/bui/compartments/<name>/home` (or an in-memory `tmpfs` home if created with `--disposable`; note that `--disposable` wipes `/home/sandbox` on exit while host-side metadata — `compartment.json`, stored secrets, and detached `launch.log` — remains until `bui compartment destroy <name>`)
- A Qubes-style color tag (`blue`, `green`, `yellow`, `orange`, `red`, `purple`, `gray`, `black`)
- Per-compartment bind mounts, environment variables, network overrides, and D-Bus overrides
- Masked `0600` per-compartment secrets
- Tracked `~/.local/bin` CLI shims and `~/.local/share/applications` `.desktop` launchers
- Detached launch logs (`~/.local/state/bui/compartments/<name>/launch.log`, viewable via `bui logs <name>`)

```bash
bui compartment create <name> [--policy ai-cli|browser|ai-gui-electron|untrusted] [--color blue] [--disposable]
bui compartment list [--json]
bui compartment show <name> [--json]
bui compartment clone <src> <dst> [--no-copy-home]
bui compartment reset <name>
bui compartment destroy <name>
```

### Sandboxing CLI Tools & AI Agents

Run AI coding assistants (Claude Code, Codex, `pi`, etc.) or untrusted CLI tools without exposing `~/.ssh`, `~/.aws`, `~/.gnupg`, or browser profiles:

```bash
# 1. Create a persistent compartment with an isolated home dir under ~/.local/state/bui/compartments/work-ai
bui compartment create work-ai --policy ai-cli --color purple

# 2. Open an interactive shell inside work-ai (e.g., to install a CLI tool into /home/sandbox)
bui shell work-ai

# 3. Create a ~/.local/bin/claude wrapper script (resolving host PATH or work-ai's home) so typing `claude` runs inside work-ai
bui shim add work-ai claude

# Or expose a specific binary installed inside work-ai's persistent home under a custom command name
bui shim add work-ai /home/sandbox/.deno/bin/deno --as deno

# 4. Run the shimmed command from any host project dir — bui transparently launches it inside work-ai with CWD bound RW
cd ~/projects/myapp
claude
```

When running in a compartment, `bui` automatically refuses to auto-mount `$HOME` or `/` as CWD unless `--bind-cwd` is passed explicitly.

#### Writable workspaces are a shared trust zone

A directory mounted read-write (the auto-bound CWD, `--bind-rw`, or a compartment mount) is shared between the sandbox and your host. `bui` adds these protections:

- Every existing `.git` directory or `.git` pointer file inside a writable mount is mounted **read-only**, so its `config`, `hooks`, `commondir`, and `worktrees` can't be changed. `[include]` targets inside the workspace are mounted read-only too.
- When the sandbox exits, any **new** `.git` it created (for example `git init`, or a planted `sub/.git` with `core.fsmonitor`) is renamed to `.git.bui-quarantined` before control returns to you. Detached launches do the same from a background holder process and record it in `bui logs <compartment>`. Inspect a quarantined repo before restoring it with `mv .git.bui-quarantined .git`.

Limits to keep in mind:

- **While a sandbox is running**, a host shell prompt, IDE, or file watcher that runs `git` inside the same writable directory can still pick up a freshly planted `.git` before the exit scan. Avoid running host `git` in directories the sandbox is writing to until it exits.
- Other files in the workspace that your host later executes are **not** protected: `.envrc`, `.venv/bin/activate`, `Makefile`, `package.json` scripts, `.vscode/tasks.json`, pre-commit config, and similar. Review changes to them before running them on the host.

### Sandboxing Desktop Apps & Browsers

```bash
# Create a browser compartment (Wayland security context, GPU, filtered D-Bus; PipeWire audio opt-in)
bui compartment create chrome --policy browser --color orange

# Search installed host .desktop entries (e.g. under /usr/share/applications) to find the app ID
bui desktop list-host --search chrome

# Clone host google-chrome.desktop into ~/.local/share/applications/bui-chrome-google-chrome.desktop
# -> Appears in your app menu as "Google Chrome [chrome]" with an orange-badged icon and Exec=bui-launch chrome --detach -- ...
bui desktop add chrome google-chrome.desktop

# Or launch directly in the background without a PTY (output logged to chrome's launch.log)
bui-launch chrome --detach -- /usr/bin/google-chrome-stable

# View the compartment's detached launch log (use -f to follow live)
bui logs chrome
```

What `bui desktop add chrome google-chrome.desktop` creates:
- **File**: `~/.local/share/applications/bui-chrome-google-chrome.desktop` (copied from your existing host `/usr/share/applications/google-chrome.desktop`)
- **Menu label & icon**: `Name=Google Chrome [chrome]` (customizable with `--name`) and a compartment-color-badged icon under `~/.local/share/icons/bui/`
- **Command**: rewrites `Exec=` (including right-click desktop actions like New Incognito Window) to `bui-launch chrome --detach -- /usr/bin/google-chrome-stable %U` and sets `DBusActivatable=false` so launches always go through `bui-launch`
- **Tracked cleanup**: recorded in `chrome`'s `compartment.json`, so `bui desktop remove` or `bui compartment destroy chrome` deletes both the `.desktop` file and its badged icon.

GUI policies (`browser`, `ai-gui-electron`) enable:
- Compositor-enforced `wp_security_context_v1` Wayland isolation when supported (e.g., Sway/wlroots)
- Filtered D-Bus via `xdg-dbus-proxy` (blocking host `systemd1` escape paths; default portal calls exclude `DBus.Properties.Set`, and `FileChooser` returns real host paths without Flatpak `/.flatpak-info` though bubblewrap still enforces mount boundaries)
- Selective `/dev/dri/renderD*` GPU access (no `card*` nodes, no full `/dev/dri` or `/sys/bus/pci` exposure; only per-GPU `/sys` paths), mediated **PipeWire-only** media controls (no PulseAudio; Speaker, Camera, and Mic start **OFF** by default and reset on reboot), and read-only system fonts
- Opt-in read-only `/opt/<app>` bundle auto-binding (`bind_opt_apps`, toggleable per policy in the Sandbox policy tab)

#### Mediated Media Controls (PipeWire-Only)

`bui` never binds PulseAudio (`pulse/native`). Instead, GUI compartments use a per-instance PipeWire `SecurityContext` (`pw-container`) paired with a WirePlumber `0.5.15+` policy that enforces independent **Speaker** (`Audio/Sink`, blocking `.monitor` eavesdropping), **Camera** (`Video/Source`), and **Microphone** (`Audio/Source`) permissions — failing closed if enforcement is not active.

- **Sound/Camera** opens the selected compartment’s device permissions. Press `m` or click a row’s **Media** icons to open the same tab. Choose **Setup** once to install the WirePlumber policy. Setup leaves all devices off.
- **Device access** requires both **Global** and **Compartment** to be on. Gray icons mean off or awaiting setup, amber means the global switch is off, and green means access is enabled. Changes take effect live and reset on reboot.
- **Policy defaults:** Customize per-policy media defaults under **Media (PipeWire)** in `bui policy`.
- **CLI:**
  ```bash
  bui media setup                              # install WirePlumber 0.5.15+ policy & reload wireplumber
  bui media status                             # verify active enforcement and live mixer state
  bui media set global speaker on              # enable global speaker master
  bui media set chrome speaker on              # enable speaker for chrome live
  ```

### Per-Compartment Secrets

Store API keys or tokens scoped strictly to a single compartment (mode `0600`, masked in UI, never written into `bwrap` CLI args or `/proc/<pid>/cmdline`):

```bash
# Prompt securely (hidden input) and store ANTHROPIC_API_KEY in work-ai's 0600 secrets file
bui secret set work-ai ANTHROPIC_API_KEY

# List stored secret key names for work-ai (values are never printed)
bui secret list work-ai

# Delete a stored secret from work-ai
bui secret remove work-ai ANTHROPIC_API_KEY
```

**Environment propagation & per-launch scoping:** `bui` delivers secrets via a one-shot file descriptor unlinked before `exec` (failing closed if removal fails), then exports them into the sandbox process environment. Any process inside that launch — including package installs, build scripts, or child processes inspecting `/proc/<pid>/environ` — can read the exported variables. Use `--no-secrets` or repeatable `--secret KEY` to restrict which secrets a single launch receives:

```bash
# Run an untrusted build or package install without exposing any compartment secrets
bui --compartment work-ai --no-secrets -- npm install

# Expose only a single stored secret for a targeted command (works with bui, bui-launch, and bui shell)
bui --compartment work-ai --secret GH_TOKEN -- gh pr status
bui shell work-ai --no-secrets

# Check active backend / keyring status and migrate between plaintext and encrypted keyring
bui secret status work-ai [--json]
bui secret migrate work-ai keyring
```

**Storage backends & delivery:**
- **Encrypted keyring (Secret Service / `libsecret`):** Stores secrets outside compartment directories via host `secret-tool`, indexed by immutable compartment `media_id` (so delete/recreate cannot collide). Keyring lookup fails explicitly if locked or unavailable (never silently falls back to plaintext or empty values). For headless/unattended runs, unlock the Secret Service provider beforehand or use `--no-secrets`. Note that a login-unlocked keyring protects against copying the compartment directory/backups, not against software running unsandboxed as the same logged-in host user.
- **Plaintext fallback (`secrets.env`, `0600`):** Existing compartments default to `secrets.env` until migrated via `bui secret migrate` (readback-verified before removing the old store). Rotate high-value credentials if older backups or snapshots may contain plaintext copies.
- **Zero-disk launch delivery:** Selected secrets are delivered to the sandbox through an anonymous in-memory descriptor (`memfd`, or one-shot `SCM_RIGHTS` handoff across `pasta`) into `/run/bui-secrets.env` and unlinked before `exec`. New `untrusted` policies default to explicit-only delivery (`secrets_delivery: "explicit"` — pass `--secret KEY` to inject); `--no-secrets` never touches or unlocks the keyring.

**Storage & retention boundaries:**

| Data | Where stored | Permissions | Retention / redaction |
| --- | --- | --- | --- |
| Compartment secrets (`bui secret`) | Encrypted host keyring (by `media_id`) or `<compartment>/secrets.env` | Keyring / `0600` (`0700` dir) | Excluded from clone/logs; delivered via `memfd` and unlinked before `exec`; retained on `reset`; purged/removed on `destroy` |
| Policy `env_vars` | `~/.config/bui/policies/<name>.json` | `0600` (`0700` dir) | Shared by reference across clones; values redacted in logged `--setenv` args; retained when compartments referencing the policy are destroyed |
| Compartment `env_vars` | `<compartment>/compartment.json` | `0600` (`0700` dir) | Copied on clone; values redacted in logged `--setenv` args; retained on `reset`; removed on `destroy` |
| Command arguments | Detached launch header & `running/*.json` | `0600` | Recorded verbatim (except redacted `--setenv`/`--bind-env`) — never pass secrets as CLI args |
| Process output (`launch.log`) | `<compartment>/launch.log` | `0600` | Continuously capped (1 MiB, locked rotation); retained on `reset`; removed on `destroy` |

## Policies

Policies are reusable JSON security configurations stored in `~/.config/bui/policies/` (legacy `~/.config/bui/profiles/` is migrated automatically). Compartments reference a policy as their base policy, and you can also launch one-off ephemeral commands directly against a policy. Four starter policies ship out of the box:

| Policy | Intended Use | Key Defaults |
| --- | --- | --- |
| `untrusted` | General untrusted CLI tools | Isolated home, loopback/LAN blocked, `disable_userns`, strict seccomp, `.git` protection |
| `ai-cli` | CLI/TUI coding agents | `untrusted` + host PATH binary dirs RO, `TERM`/`COLORTERM`/`LANG` preserved |
| `ai-gui-electron` | Electron / Chromium apps | Wayland, GPU, PipeWire audio (off by default), fonts, filtered D-Bus, `/dev/shm`, `/opt` app bundles, `TasksMax=1024` |
| `browser` | Chrome / Firefox / Brave | Same desktop stack as `ai-gui-electron`, no auto-CWD bind, `MOZ_ENABLE_WAYLAND=1` |

Manage policies from the CLI or visual Policy Editor (deprecated `bui profile`, `--profile`, and `--list-profiles` aliases still work):

```bash
# Open the standalone Policy Editor TUI (or pre-load a specific policy)
bui policy
bui policy browser

# List available policies (built-ins + saved)
bui policy list

# Print the JSON definition of a policy
bui policy show ai-cli

# Delete a saved policy from ~/.config/bui/policies/
bui policy delete my-policy
```

Run an ephemeral one-off command using any policy (unbacked persistent overlays automatically run in memory without leaving directories on disk):

```bash
# Run an ephemeral bash shell using the untrusted policy (in-memory /home/sandbox)
bui --policy untrusted -- bash

# Run a script with an extra host directory mounted read-only
bui --policy untrusted --bind /path/to/data -- python analyze.py
```

You can also edit a compartment's base policy directly from **Inspector → Policy** in `bui`. Note that passing `--policy <other>` alongside `--compartment <name>` (or `bui shell <name> --policy <other>`) swaps only the base policy for that launch while still inheriting the compartment's home directory, bind mounts, network overrides, and secrets (combine with `--no-secrets` if you do not want the compartment's secrets exposed under the alternate policy).

## Runtime Monitoring & Control

```bash
# List running compartments (or process trees / JSON)
bui ps [--tree] [--json]

# Live top-style resource monitor for running compartments
bui top [--interval 1] [--once]

# Freeze, resume, or terminate a running compartment or instance ID
bui pause <compartment|id>
bui resume <compartment|id>
bui kill <compartment|id> [--pid PID]

# Open a shell inside a compartment (interactive picker if omitted)
bui shell [compartment]

# View or follow detached launch logs
bui logs <compartment> [-n 50] [-f] [--path] [--clear]

# Clean stale temporary runtime directories in /tmp
bui --clean
```

## Network Filtering & Live Controls

### Why pasta?

Creating an isolated network namespace normally requires root privileges. `pasta` provides rootless user-space networking:

1. `pasta` creates an isolated user + network namespace with explicit `-t/-u/-T/-U none` defaults (nothing auto-forwarded).
2. A setup wrapper applies `iptables`/`ip6tables` rules with `CAP_NET_ADMIN`, starts the local DNS proxy and live control daemon outside `bwrap`'s mount namespace, then `exec`s `bwrap --unshare-user`.
3. Sandboxed processes run unprivileged and cannot modify firewall rules, bypass the DNS proxy (`SO_MARK 0x53`), or access the host control socket.

By default, starter policies block RFC1918 private LANs, link-local, and IPv6 ULA ranges inside the isolated network namespace (`untrusted` and `browser` also block isolated sandbox loopback `127.0.0.0/8` / `::1/128`, whereas `ai-cli` and `ai-gui-electron` allow isolated sandbox loopback for local dev servers). Host loopback is always isolated separately by `pasta --map-host-loopback none`. Hostname filtering operates at the DNS proxy layer (blacklist/whitelist); blocking a hostname via DNS does not stop direct IP connections unless L3 IP allow/block rules are also configured.

### Live Firewall, DNS Rules & Port Forwarding

Control running `pasta` **Filter**-mode compartments (instances with an active network control socket; not `off`, `full`, or `audit` mode) in real time from **Inspector → Network** in `bui` or from the CLI:

```bash
# Inspect live firewall, DNS status, and recent DNS queries
bui net status <target> [--json]
bui net log <target> [-n 50] [--json]

# Instant network kill switch
bui net cut <target>
bui net restore <target>

# Update DNS allow/block rules without restarting the compartment
bui net allow-host <target> api.github.com
bui net block-host <target> telemetry.example.com

# Discover open ports inside a compartment and expose/unexpose them on host loopback
bui net ports <target> [--json]
bui net expose <target> 3000 [--host-port 8080] [--bind 127.0.0.1] [--persist]
bui net unexpose <target> 3000 [--persist]
```

### Audit Mode

Audit mode captures compartment network traffic to a private (`0600`) pcap file inside a `0700` directory with a kernel-enforced recording byte cap (default `100 MiB`, reported as partial if hit; configurable per policy via `_network_group._values.max_pcap_bytes` or flat `network.max_pcap_bytes` as a positive integer byte count) while keeping baseline host, LAN, and cloud-metadata IP blocking active (plus `.local`/`.arpa` LAN DNS blocking and any configured `network.dns_server` via the local DNS proxy). Retained default captures are skipped by `bui --clean` until deleted manually. Foreground and interrupted exits run bounded pcap analysis with resolver-verified DNS attribution and print a summary; detached runs retain the capture and record its path without an automatic exit summary.

### SSL Trust & OpenSSL Configuration

When **SSL certificates** (`bind_ssl_certs=true`) is enabled, `bui` mounts only approved public CA trust stores, OpenSSL configuration files, and distribution crypto-policy includes read-only (never all of `/etc`, `/etc/ssl`, or `/etc/pki/tls`):

- **Fedora / RHEL-style:** `/etc/pki/tls/{certs,openssl.cnf,ct_log_list.cnf,fips_local.cnf,openssl.d}`, `/etc/pki/ca-trust/extracted`, and `/etc/crypto-policies/back-ends/openssl*.config` (plus resolved targets under `/usr/share/crypto-policies`).
- **Debian / Ubuntu-style:** `/etc/ssl/{certs,cert.pem,openssl.cnf}`, `/etc/ca-certificates`, and `/usr/share/ca-certificates`.

Private directories (`/etc/ssl/private`, `/etc/pki/tls/private`), private keys, unrelated `/etc` files, and unapproved `.include` or symlink targets are strictly excluded. Effective read-only paths and diagnostics (for example, when no approved host `openssl.cnf` is detected) are shown in the policy preview. Disable **SSL certificates** (`bind_ssl_certs=false`) to opt out completely.

### Running Containers / Tests from a Sandbox (Host API Pattern)

`bui`'s default Bubblewrap policies block nested user namespaces, map a single UID/GID, filter mount syscalls, and do not delegate cgroups—so rootless Podman or Docker cannot run directly inside a compartment without relaxing the outer sandbox or adding VM overhead.

If a workflow (such as an AI coding agent) needs to run containerized tests or builds from inside a compartment, run a small, single-purpose HTTP/RPC service on the host and forward only that port into the compartment using **`host_ports`** (under **Network → Port Forwarding**):

1. Start a narrow host service bound to `127.0.0.1:<port>` that owns Podman (pinned image, fixed mounts, resource limits, and cleanup).
2. Add `<port>` to the compartment's **`host_ports`** so the sandbox can reach `127.0.0.1:<port>` (and nothing else on the host).
3. Have the in-compartment tool call narrow task endpoints (for example, `POST /tests/run` with an allowlisted test selector, then poll `GET /tests/<id>`).

Security guardrails—do not skip these:

- **Never forward the raw Podman/Docker API:** Proxying `podman system service`, `/var/run/docker.sock`, or a container TCP endpoint is equivalent to full host takeover (a caller can mount `/` and escape immediately). Expose only narrow, task-specific endpoints with allowlisted parameters.
- **Never execute repository scripts on the host:** Do not run a `Makefile`, wrapper, or test script from an agent-writable checkout directly on the host. Mount the worktree read-only into the container and run tests inside the container with `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, memory/PID limits, and a timeout.
- **Bind loopback-only + require a bearer token:** Bind the host service strictly to `127.0.0.1` (never `0.0.0.0`) and authenticate requests with a per-compartment bearer token (stored via `bui secret`).
- **Validate all parameters and output paths:** Reject shell metacharacters, `..` traversal, arbitrary container flags, environment overrides, or arbitrary host paths in request payloads.

## Shell Completion

Enable tab completion for `bui` and `bui-launch` (compartments, running targets, subcommands, secrets, and flags):

```bash
# Bash
eval "$(bui completion bash)"

# Zsh
eval "$(bui completion zsh)"

# Fish
bui completion fish | source
```

## Development

```bash
# Install dev dependencies into .venv
uv sync --dev

# Run directly from source
uv run bui
uv run bui-launch --help

# Editable install into ~/.local/bin (changes take effect immediately)
uv tool install -e .

# Run full test suite
uv run pytest tests/ -q

# Optional live isolation/DNS/firewall tests (rootless; use controlled listeners)
BUI_TEST_NETWORK=1 uv run pytest tests/test_live_dns.py tests/test_live_network.py tests/test_executable_binding.py -v
```

### Code Layout

```
src/bui/
├── cli/                        # Unified `bui` CLI & subcommands
│   ├── __init__.py             # Main argument parser, help formatter, dispatch
│   ├── compartments.py         # `bui compartment`
│   ├── completion.py           # `bui completion` & fast `__complete` helper
│   ├── desktop.py              # `bui desktop` & `bui shim`
│   ├── net.py                  # `bui net` (kill switch, DNS rules, port exposure)
│   ├── profiles.py             # `bui policy` (standalone Policy Editor TUI, list/show/delete)
│   ├── runtime.py              # `bui ps`, `top`, `pause|resume|kill`, `shell`, `logs`
│   └── secrets.py              # `bui secret`
├── core/                       # Pure sandboxing engine (no Textual/UI imports)
│   ├── bwrap.py                # bwrap command builder
│   ├── command_execution.py    # Sandbox orchestration, helper daemons, cleanup
│   ├── commandoutput.py        # Syntax-highlighted execution headers & notices
│   ├── default_profiles.py     # Built-in starter policies & 3-way default sync
│   ├── launch.py               # Headless launcher entry point (`bui-launch`)
│   ├── paths.py                # Centralized XDG Base Directory path resolution
│   ├── process_runner.py       # PTY, non-PTY, detached runners & launch logging
│   ├── profiles.py             # Policy load/save/validation
│   ├── compartments/           # Compartment model, storage, config projection, secrets
│   ├── desktop/                # .desktop entries, CLI shims, xdg-dbus-proxy, Wayland sec ctx
│   ├── model/                  # SandboxConfig, typed section dataclasses, UIFields, serializers
│   ├── net/                    # pasta args/exec, iptables, DNS proxy, live control, port forwarder
│   └── runtime/                # systemd scopes, /proc & net/dev inspection, lifecycle, metrics, ports
├── manager/                    # Qubes-style Compartment Manager TUI (`bui`)
│   ├── app.py                  # Dashboard app (responsive Procs/Mem/CPU/Net ↓/Net ↑ table)
│   ├── inspector.py            # Compartment Inspector screen
│   ├── launch_suggest.py       # Fuzzy .desktop / compartment / PATH autosuggest
│   ├── modals.py               # New, Launch, Confirm modals
│   └── tabs/                   # Processes, Network, Apps, Storage, Secrets, Policy tabs
└── tui/                        # Interactive Policy Editor TUI (`bui policy`, `bui -- <cmd>`)
    ├── app.py                  # Main editor app (also embeds into Inspector -> Policy)
    └── ui/                     # ProfileEditorTabs, self-contained tabs, field_sync, widgets, styles
```

**Key invariants:**
- `bui.core` never imports `textual`, `bui.tui`, or `bui.manager` (enforced by tests).
- `bui-launch` and `bui __complete` stay strictly in `bui.core` for millisecond startup.

## License

MIT
