# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately using GitHub's private vulnerability reporting form:

- **Private advisory:** <https://github.com/reubenfirmin/bubblewrap-tui/security/advisories/new>

Filing a private advisory requires a GitHub account (free). Please do **not** open a public GitHub issue, discussion, or pull request for an undisclosed vulnerability.

### What to include (and redact)

To help reproduce and fix the issue quickly, include:

- `bui` version or git commit SHA (`bui --version` / `git rev-parse HEAD`)
- Linux distribution, kernel version (`uname -r`), and desktop compositor (if GUI/media related)
- Tool versions (`bwrap --version`, `pasta --version`, `wireplumber --version`, `xdg-dbus-proxy --version`)
- Policy / compartment settings and exact launch flags or minimal reproduction steps

**Redact before sending:** real API keys/tokens, private hostnames/IPs, personal file contents, and raw packet captures. Use synthetic placeholder secrets and domains in reproducers.

### Response expectations

`bui` is a solo-maintained project handled on a best-effort basis. Expect an initial acknowledgement within roughly 7 days and coordinated disclosure once a fix is ready.

## Supported Builds & Hosts

| Version | Status |
| --- | --- |
| `v2.0.0` pre-release / `v2.x` | Supported (active development & hardening) |
| `v0.6.x` | Legacy single-script architecture — not supported for security fixes |

Tested on **Fedora 44** and **Ubuntu 26.04 LTS** with stock Linux user namespaces, `bubblewrap`, `passt` (`pasta`), `xdg-dbus-proxy`, and PipeWire / WirePlumber 0.5.15+ (PulseAudio is unsupported). Other recent Linux distributions should work, but distro-specific backports and custom kernel/AppArmor configurations are best-effort.

## Scope & Shared-Kernel Boundaries

`bui` isolates workloads using Linux namespaces, `seccomp-BPF`, dropped capabilities, read-only `.git` mounts, filtered D-Bus / Wayland security contexts, and rootless `pasta` network namespaces on a **shared host kernel**.

Out of scope for `bui`'s isolation boundary:

- **Host Linux kernel vulnerabilities** — a kernel exploit inside a compartment can compromise the host and other compartments. Use a VM with its own kernel for malware analysis or workloads where a kernel exploit is likely or host impact is severe.
- **Unsandboxed host-user software** — `bui` does not protect against malicious code already running unsandboxed as your host user (including access to an unlocked login keyring).
- **Explicitly shared data and credentials** — software inside a compartment can read and act on files, sockets, ports, and secrets explicitly mounted or injected into it.
