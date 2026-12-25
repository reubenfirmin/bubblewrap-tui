# bui - Bubblewrap TUI

A terminal user interface for configuring and launching [bubblewrap](https://github.com/containers/bubblewrap) sandboxes, with optional network filtering via [pasta](https://passt.top/) and a lightweight DNS proxy.

Instead of memorizing dozens of `bwrap` flags, visually configure your sandbox and see the generated command before execution. For untrusted code, add network controls: whitelist specific IPs or hostnames, block access to localhost and private networks, or audit all network traffic.

## Contents

- [Status](#status)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Profiles](#profiles)
- [Managed Sandboxes](#managed-sandboxes)
  - [Safe curl | bash - Installing Deno](#safe-curl--bash---installing-deno)
  - [Constraining Agents - Sandboxing Claude Code](#constraining-agents---sandboxing-claude-code)
- [Network Filtering](#network-filtering)
  - [Why pasta?](#why-pasta)
  - [How filtering works](#how-filtering-works)
  - [Hostname filtering](#hostname-filtering)
  - [Audit mode](#audit-mode)
  - [Requirements](#requirements-1)
- [Development](#development)
- [License](#license)

## Status

- Beta quality, moderately tested. That said it does not modify your system (with the exception of ~/.local install and state management of its own files, and creation of files in /tmp when needed to support various combinations of filtering). Do your own diligence before trusting the security of critical data to it, and also review bubblewrap CVEs / known issues.
- PRs and bug reports welcome. Feature requests will be considered.

## Requirements

- [uv](https://github.com/astral-sh/uv) - see [installation docs](https://docs.astral.sh/uv/getting-started/installation/)
- [bubblewrap](https://github.com/containers/bubblewrap)

## Installation

```bash
uv tool install git+https://github.com/reubenfirmin/bubblewrap-tui
bui --install
```

This installs `bui`, `bui-launch`, and `bui-manager` into `~/.local/bin`, and `bui --install` creates or refreshes the built-in default profiles.

Update to latest: `bui --update` (or `uv tool upgrade bubblewrap-tui && bui --install`)

When upgrading from v0.6.6, use the download and `./bui --install` commands above
once to preserve profile edits. That release's updater overwrites the profile
using its old installer before the new code runs.

Updates apply new defaults and bug fixes to unchanged settings in the built-in
`untrusted` profile. Your edits take precedence, including edited lists of rules
or directory grants. When customizations remain, the new defaults are also saved
to `~/.config/bui/profiles/untrusted.json.new` for review.

For older profiles without saved default history, updates preserve the entire
profile and save the new defaults to that `.new` file. Review and merge the
changes you want, or replace the profile with the new defaults to adopt them.

### Compatibility
- Intended to work on all modern Linux distros. Please file tickets with any issues
- Will not work on OSX, which doesn't have Bubblewrap or equivalents (your best options would be something like Sandbox.app or Docker Desktop)

## Quick Start

Launch the TUI to configure a sandbox interactively:

```bash
bui -- /bin/bash
```

The TUI lets you:
- Toggle filesystem access (read-only system paths, /tmp, /etc, etc.)
- Add bound directories (read-only or read-write)
- Configure overlays for persistent changes
- Set environment variables
- Enable/disable network access
- Save configurations as reusable profiles

Press `Enter` to execute or `Esc` to quit.

The TUI does not grant access to your current directory automatically. Select
the directories your program needs before executing it.

## Profiles

Profiles are saved sandbox configurations. Once you have a profile, you can skip the TUI and run commands directly:

```bash
bui --profile <name> -- <command>
```

This is useful for:
- Scripting and automation
- Running the same sandbox configuration repeatedly
- Sharing configurations with others

Launching a host executable automatically grants read-only access to the resolved
executable file. Its parent directory and neighboring files are not added.
Programs that need adjacent resources require an explicit directory grant, for example:

```bash
bui --profile untrusted --bind /path/to/app -- /path/to/app/program
```

Existing profile grants still apply, including the default system directories.
With a profile, `--bind-cwd` explicitly grants read-write access to your current
directory. Previously saved directory grants remain in effect until you remove them.

### The `untrusted` Profile

Running `bui --install` creates a built-in `untrusted` profile designed for running untrusted code safely:

- Isolated home directory (your real home is not accessible unless explicitly bound)
- Read-only system paths (`/usr`, `/bin`, `/lib`, etc.)
- Internet access enabled (for downloads), with loopback, private, and link-local destinations blocked
- DNS forwarded through pasta to the host's configured resolver, including local DNS stubs
- Strong isolation (new session, PID namespace, dropped capabilities)

This profile requires `pasta`, `iptables`, and `ip6tables`. Running
`bui --update` or `bui --install` updates it while preserving your edits as
described above; existing sandboxes using `untrusted` pick up the updated rules
on their next launch. DNS uses the first configured host resolver of each
address family, without substituting a public DNS provider. Only UDP/TCP
port 53 on the sandbox's dedicated DNS addresses is exempted from the IP rules.

### Custom Profiles

Create your own profiles:

1. Run `bui -- /bin/bash`
2. Configure settings in the TUI
3. Click "Save" to save with a name (e.g., `my-profile`)

Profiles are stored in `~/.config/bui/profiles/`.

## Managed Sandboxes

For applications you want to install and run repeatedly in isolation, bui provides managed sandboxes. This is useful for:

- Running `curl | bash` install scripts safely
- Isolating development tools from your system
- Running AI coding assistants with restricted access

### Safe curl | bash - Installing Deno

Install Deno in an isolated sandbox:

```bash
# Run the install script in a sandbox named "deno"
bui --profile untrusted --sandbox deno -- 'curl -fsSL https://deno.land/install.sh | sh'
```

This runs the install script with:
- Isolated home directory (`~/.local/state/bui/overlays/deno/`) - your real home is not accessible
- Read-only access to system paths
- Network access for downloads

After installation, create a wrapper script so you can use `deno` normally:

```bash
bui --sandbox deno --install
```

```
Executables in sandbox 'deno':
  1. .deno/bin/deno

Select binary (number): 1
Installed: /home/user/.local/bin/deno
```

Now use Deno from any directory - `--bind-cwd` is automatic:

```bash
cd ~/projects/myapp
deno run server.ts
deno compile main.ts
```

### Constraining Agents - Sandboxing Claude Code

AI coding assistants like Claude Code can execute arbitrary shell commands and modify files. Running them in a sandbox provides defense in depth - even if the AI makes a mistake or is manipulated, it can only affect files you explicitly allow.

**What the sandbox provides:**
- Claude cannot read `~/.ssh`, `~/.aws`, `~/.gnupg`, browser data, or other sensitive dotfiles
- Claude cannot modify system files or install packages globally on your system
- Each project directory is explicitly granted access via `--bind-cwd`
- All of Claude's installed files and config live in an isolated overlay

#### Installation

Claude Code now uses a native installer (no npm required). Install it in a sandbox with:

```bash
# Install Claude Code in a sandbox
bui --profile untrusted --sandbox claude -- 'curl -fsSL https://claude.ai/install.sh | bash'
```

Create a wrapper script so you can run `claude` from anywhere:

```bash
bui --sandbox claude --install
# Select: claude
```

#### Usage

```bash
cd ~/projects/myapp
claude
```

The wrapper script automatically:
- Runs Claude in the sandbox with your saved profile
- Binds your current directory read-write (`--bind-cwd`)
- Passes through the bind paths and environment from installation

Because the wrapper uses `--bind-cwd`, Claude can read and write files in your current directory, including its dotfiles and subdirectories. Running the wrapper from your home directory therefore exposes your home; otherwise, additional host directories require explicit grants.

### Managing Sandboxes

List installed sandboxes:

```bash
bui --list-sandboxes
```

```
Sandboxes:
  deno
    profile: untrusted
    scripts: deno
  claude
    profile: untrusted
    scripts: claude
```

List overlay directories (including orphaned ones):

```bash
bui --list-overlays
```

```
Overlays:
  /home/user/.local/state/bui/overlays/deno/
    files: 127
    To remove: bui --sandbox deno --uninstall
  /home/user/.local/state/bui/overlays/abc123/
    files: 8
    No sandbox installed (safe to delete)
```

Uninstall a sandbox:

```bash
bui --sandbox deno --uninstall
```

```
Removed: /home/user/.local/bin/deno
Removed: /home/user/.local/state/bui/overlays/deno/
```

### Tips

**Terminal colors**: If the terminal looks basic (no colors), pass through TERM:

```bash
bui --sandbox myapp --bind-env "TERM=$TERM" -- myapp
```

## Network Filtering

Network filtering uses [pasta](https://passt.top/) (part of passt) to create an isolated network namespace, then applies iptables rules inside that namespace.

### Why pasta?

Creating a network namespace normally requires root privileges. Pasta provides user-space networking without requiring `CAP_SYS_ADMIN` or root access. In spawn mode, pasta creates the namespace and runs your command inside it with full network connectivity.

### How filtering works

1. Pasta creates an isolated user+network namespace
2. A wrapper script applies iptables rules with `CAP_NET_ADMIN`
3. The wrapper execs bwrap with `--unshare-user --disable-userns` for full namespace isolation
4. Your command runs unprivileged and cannot modify the firewall rules or create nested sandboxes

This ensures filtering decisions made at launch cannot be bypassed by the sandboxed application.

### Hostname filtering

Hostname filtering uses a lightweight DNS proxy inside the sandbox to intercept DNS queries:

- **Blacklisted hostnames** return NXDOMAIN (name not found)
- **Whitelisted hostnames** are forwarded to the host's configured DNS servers
- **Wildcards** are supported: `*.example.com` matches subdomains only; `example.com` matches the domain and all subdomains

**How it works:**

1. A ~180 line Python DNS proxy is generated and written to the sandbox temp directory
2. The proxy starts inside the sandbox on `127.0.0.1:53`
3. The sandbox's `/etc/resolv.conf` points to the local proxy
4. DNS queries are intercepted and filtered before forwarding to the host's upstream DNS
5. The proxy runs with no external dependencies (pure Python stdlib)

**Inspecting the proxy:**

When hostname filtering is active, the execution output shows the temp directory path (e.g., `/tmp/bui-net-abc123/`). You can inspect the generated proxy:

```bash
# View the generated DNS proxy script
cat /tmp/bui-net-*/dns_proxy.py

# The script contains your configured hosts list and mode (whitelist/blacklist)
# It's plain Python - read it to understand exactly what filtering is applied
```

**Security:**

The proxy is protected against tampering by sandboxed processes:

- `/etc/resolv.conf` is ro-bind mounted from outside the sandbox, making it completely immutable
- The DNS proxy script is ro-bind mounted, preventing modification or replacement
- The proxy binds to port 53 before `CAP_NET_ADMIN` is dropped, so sandboxed processes cannot bind their own DNS server

A malicious process could kill the proxy, but this would break its own DNS resolution (self-defeating).

**Limitations:**

- DNS-over-HTTPS (DoH) bypasses the proxy - block known DoH IPs via IP filtering if needed
- Only UDP DNS is intercepted (covers 99% of queries; TCP DNS fallback is rare)
- Applications that hardcode DNS servers bypass the proxy (rare, but possible)

### Audit mode

Audit mode captures all network traffic to a pcap file without filtering. After the sandbox exits, a summary shows:

- Unique destinations contacted
- Bytes sent/received per destination
- Hostname mappings (from observed DNS responses)

The pcap file can be opened in Wireshark for detailed analysis.

### Requirements

Network filtering requires:
- `pasta` (install the `passt` package)
- `iptables` (for rule application)
- `ip6tables` (only if filtering IPv6 traffic)
- `setpriv` or `capsh` (for dropping capabilities)

The TUI shows installation commands if dependencies are missing.

## Development

```bash
# Install dev dependencies into .venv
uv sync --dev

# Run directly from source
uv run bui -- bash
uv run bui-launch --help
uv run bui-manager --help

# Editable install into ~/.local/bin (changes take effect immediately)
uv tool install -e .

# Run tests
uv run pytest tests/ -v

# With coverage
uv run pytest tests/ --cov=bui --cov-report=term-missing

# Optional live isolation/DNS/firewall tests (rootless; use controlled listeners)
BUI_TEST_NETWORK=1 uv run pytest tests/test_live_dns.py tests/test_live_network.py tests/test_executable_binding.py -v

# Also exercise the real host resolver and a public HTTPS connection
BUI_TEST_NETWORK=1 BUI_TEST_HOST_DNS=1 uv run pytest tests/test_live_dns.py -v
```

### Code Layout

```
src/bui/
├── cli.py                  # Unified CLI entry point (`bui`)
├── core/                   # Pure sandboxing engine (no Textual/UI deps)
│   ├── bwrap.py            # bwrap command generation
│   ├── command_execution.py# Sandbox execution & cleanup
│   ├── installer.py        # Built-in profiles & updates
│   ├── launch.py           # Headless launcher entry point (`bui-launch`)
│   ├── profiles.py         # Profile save/load/validation
│   ├── sandbox.py          # Sandbox/overlay management
│   ├── validators.py       # Input validation helpers
│   ├── net/                # Network filtering (pasta, iptables, DNS proxy, audit)
│   └── model/              # Data models, fields, serializers
├── tui/                    # Single-sandbox policy editor TUI (Textual)
│   ├── app.py              # Main TUI app (composes UI, orchestrates mixins)
│   ├── profile_manager.py  # TUI profile list/load/save glue
│   ├── controller/         # Event handlers & UI ↔ config sync
│   └── ui/                 # Tabs, widgets, modals, IDs, CSS
└── manager/                # Compartment Manager TUI (`bui-manager`)
    └── app.py              # Entry point (dashboard implemented in bui 2.0)
```

**Key patterns:**
- `bui.core` never imports `textual`, `bui.tui`, or `bui.manager` (enforced by tests)
- `core/model/` defines data structures, `tui/controller/` handles events, `tui/ui/` renders
- Each tab has a composition function in `tui/ui/tabs/` and event handlers in `tui/controller/`
- `tui/app.py` inherits from controller mixins and composes the full UI

## License

MIT
