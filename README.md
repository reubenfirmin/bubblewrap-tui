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
- [Profiles](#profiles)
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
- For network filtering (enabled by default in starter profiles):
  - `pasta` (from the `passt` package)
  - `iptables` (and `ip6tables` for IPv6 filtering)
- For filtered D-Bus in GUI compartments (`browser`, `ai-gui-electron`):
  - `xdg-dbus-proxy`
- For mediated Speaker, Camera, and Microphone controls in GUI compartments (**PipeWire-only**; PulseAudio is intentionally unsupported):
  - `pipewire`, `wireplumber` (`>= 0.5.15`), and `pipewire-utils` (`pw-container`, `pw-metadata`)
- Optional: `systemd --user` (transient scope cgroup v2 resource limits & freeze/kill control; falls back cleanly when unavailable).

## Installation

Install a pinned, CI-tested release tag from GitHub (always pin an explicit release tag rather than a moving branch):

```bash
uv tool install git+https://github.com/reubenfirmin/bubblewrap-tui@v2.0.0
```

This installs two commands into `~/.local/bin`:

- `bui` — Unified CLI and Qubes-style Compartment Manager TUI (default when invoked with no arguments; automatically registers `bui.desktop` on first launch when `~/Desktop` exists)
- `bui-launch` — Fast headless launcher used by `.desktop` entries and CLI shims (zero Textual import overhead)

Upgrade to a newer pinned release tag:

```bash
uv tool install --force git+https://github.com/reubenfirmin/bubblewrap-tui@v<version>
```

`bui` checks GitHub Releases at most once every 24 hours (cached in `$XDG_CACHE_HOME/bui/update_check.json`) and prints an upgrade banner on `stderr` when a newer release is available. Set `BUI_NO_UPDATE_CHECK=1` to disable update checks (headless `bui-launch`, `--json`, and `--quiet` skip it automatically).

You can also download prebuilt wheels from [GitHub Releases](https://github.com/reubenfirmin/bubblewrap-tui/releases) and verify their integrity via `SHA256SUMS` or GitHub SLSA build provenance (`gh attestation verify <wheel> -R reubenfirmin/bubblewrap-tui`).

Starter profiles are seeded automatically on first run into `~/.config/bui/profiles/`. On upgrades, `bui` silently 3-way merges updated defaults into untouched fields of starter profiles while preserving all user edits and respecting deleted starter profiles.

## Quick Start

Core daily commands:

```bash
# Open the Qubes-style Compartment Manager dashboard
bui

# Open an interactive shell inside a compartment (shows a picker if omitted)
bui shell [compartment]

# Open the standalone Profile Editor TUI to view or customize policies (no command needed)
bui profile [name]

# Configure mounts/network visually and run a one-off ephemeral command
bui -- /bin/bash
```

From the dashboard (`bui`) you can create compartments (`n`), inspect processes/network/apps/storage/secrets/policy (`i` or `Enter`), launch apps with fuzzy `.desktop` & binary autosuggest (`l`), pause/resume (`p`), toggle the live network kill switch (`w`), stop (`s`), or destroy (`d`), while watching live process count, memory, CPU, and per-compartment `Net ↓` / `Net ↑` throughput.

## Compartments

A **compartment** pairs a base security policy (profile) with:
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
- Filtered D-Bus via `xdg-dbus-proxy` (blocking host `systemd1` escape paths)
- Selective `/dev/dri` GPU access, mediated **PipeWire-only** media controls (no PulseAudio; Speaker, Camera, and Mic start **OFF** by default and reset on reboot), and read-only system fonts
- Opt-in read-only `/opt/<app>` bundle auto-binding (`bind_opt_apps`, toggleable per profile in the Sandbox policy tab)

#### Mediated Media Controls (PipeWire-Only)

`bui` never binds PulseAudio (`pulse/native`). Instead, GUI compartments use a per-instance PipeWire `SecurityContext` (`pw-container`) paired with a WirePlumber `0.5.15+` policy that enforces independent **Speaker** (`Audio/Sink`, blocking `.monitor` eavesdropping), **Camera** (`Video/Source`), and **Microphone** (`Audio/Source`) permissions — failing closed if enforcement is not active.

- **Mixer toggles in `bui`:** Global master (`🔊 📷 🎤`) and per-compartment (`🔊 📷 🎤`) toggles all start **OFF** by default and take effect live without restarting running apps (effective access requires both Global ON and Compartment ON; all runtime toggles reset to OFF on reboot).
- **Profile defaults:** Customize per-profile media defaults under **Media (PipeWire)** in `bui profile`.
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
```

## Profiles

Profiles are reusable JSON security policies stored in `~/.config/bui/profiles/`. Compartments reference a profile as their base policy, and you can also launch one-off ephemeral commands directly against a profile. Four starter profiles ship out of the box:

| Profile | Intended Use | Key Defaults |
| --- | --- | --- |
| `untrusted` | General untrusted CLI tools | Isolated home, loopback/LAN blocked, `disable_userns`, strict seccomp, `.git` protection |
| `ai-cli` | CLI/TUI coding agents | `untrusted` + host PATH binary dirs RO, `TERM`/`COLORTERM`/`LANG` preserved |
| `ai-gui-electron` | Electron / Chromium apps | Wayland, GPU, PipeWire audio (off by default), fonts, filtered D-Bus, `/dev/shm`, `/opt` app bundles, `TasksMax=1024` |
| `browser` | Chrome / Firefox / Brave | Same desktop stack as `ai-gui-electron`, no auto-CWD bind, `MOZ_ENABLE_WAYLAND=1` |

Manage profiles from the CLI or visual Profile Editor:

```bash
# Open the standalone Profile Editor TUI (or pre-load a specific profile)
bui profile
bui profile browser

# List available profiles (built-ins + saved)
bui profile list

# Print the JSON definition of a profile
bui profile show ai-cli

# Delete a saved profile from ~/.config/bui/profiles/
bui profile delete my-profile
```

Run an ephemeral one-off command using any profile (unbacked persistent overlays automatically run in memory without leaving directories on disk):

```bash
# Run an ephemeral bash shell using the untrusted profile (in-memory /home/sandbox)
bui --profile untrusted -- bash

# Run a script with an extra host directory mounted read-only
bui --profile untrusted --bind /path/to/data -- python analyze.py
```

You can also edit a compartment's base profile directly from **Inspector → Policy** in `bui`. Note that passing `--profile <other>` alongside `--compartment <name>` (or `bui shell <name> --profile <other>`) swaps only the base policy for that launch while still inheriting the compartment's home directory, bind mounts, network overrides, and secrets (combine with `--no-secrets` if you do not want the compartment's secrets exposed under the alternate policy).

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

By default, starter profiles block loopback (`127.0.0.0/8`, `::1/128`), RFC1918 private LANs, link-local, and IPv6 ULA ranges while forwarding DNS strictly to the host's configured resolver(s).

### Live Firewall, DNS Rules & Port Forwarding

Control running `pasta`-filtered compartments in real time from **Inspector → Network** in `bui` or from the CLI:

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

Audit mode captures compartment network traffic to a pcap file while keeping baseline host, LAN, and cloud-metadata IP blocking active (plus `.local`/`.arpa` LAN DNS blocking and any configured `network.dns_server` via the local DNS proxy), then prints a summary of contacted hosts, IPs, and byte counts on exit.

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
│   ├── profiles.py             # `bui profile` (standalone Profile Editor TUI, list/show/delete)
│   ├── runtime.py              # `bui ps`, `top`, `pause|resume|kill`, `shell`, `logs`
│   └── secrets.py              # `bui secret`
├── core/                       # Pure sandboxing engine (no Textual/UI imports)
│   ├── bwrap.py                # bwrap command builder
│   ├── command_execution.py    # Sandbox orchestration, helper daemons, cleanup
│   ├── commandoutput.py        # Syntax-highlighted execution headers & notices
│   ├── default_profiles.py     # Built-in starter profiles & 3-way default sync
│   ├── launch.py               # Headless launcher entry point (`bui-launch`)
│   ├── paths.py                # Centralized XDG Base Directory path resolution
│   ├── process_runner.py       # PTY, non-PTY, detached runners & launch logging
│   ├── profiles.py             # Profile load/save/validation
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
└── tui/                        # Interactive Profile Editor TUI (`bui profile`, `bui -- <cmd>`)
    ├── app.py                  # Main editor app (also embeds into Inspector -> Policy)
    └── ui/                     # ProfileEditorTabs, self-contained tabs, field_sync, widgets, styles
```

**Key invariants:**
- `bui.core` never imports `textual`, `bui.tui`, or `bui.manager` (enforced by tests).
- `bui-launch` and `bui __complete` stay strictly in `bui.core` for millisecond startup.

## License

MIT
