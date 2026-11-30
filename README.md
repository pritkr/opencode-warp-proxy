<p align="center">
  <img src="assets/banner.svg" alt="OpenCode WARP Proxy &amp; Privacy Shield Banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/pritkr/opencode-warp-proxy/releases"><img src="https://img.shields.io/badge/version-1.0.0-blue.svg?style=flat-square" alt="Version" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg?style=flat-square" alt="License" /></a>
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-informational.svg?style=flat-square" alt="Platform" />
  <img src="https://img.shields.io/badge/warp--cli-MASQUE%20%2840000%29-orange.svg?style=flat-square" alt="WARP MASQUE" />
  <img src="https://img.shields.io/badge/privoxy-SOCKS5%20Bridge%20%288118%29-purple.svg?style=flat-square" alt="Privoxy Bridge" />
  <img src="https://img.shields.io/badge/tested%20on-Arch%20%7C%20CachyOS%20%7C%20macOS-brightgreen.svg?style=flat-square" alt="Tested Environments" />
</p>

<h3 align="center">
  A resilient, cross-platform proxy bridge and zero-correlation privacy shield for <a href="https://opencode.ai">OpenCode</a>.
</h3>

<p align="center">
  Eliminates shared campus Wi-Fi rate limits (<code>Free usage limit reached / Resets at 5:30 AM</code>) using <b>Cloudflare WARP</b> via a local <b>Privoxy</b> translation bridge, while dynamically randomizing project tracking identifiers on demand.
</p>

---

## ⚡ Quick Start (One-Liner)

Install and activate on **Linux** (CachyOS, Arch, Ubuntu, Debian, Fedora) or **macOS**:

```bash
curl -fsSL https://raw.githubusercontent.com/pritkr/opencode-warp-proxy/main/install.sh | bash
```

> [!TIP]
> This command auto-detects your OS, installs/configures Privoxy, deploys the `opencode-proxy` CLI to `~/.local/bin`, installs the privacy shield plugin, and performs an initial IP rotation & reset.

---

## 📋 Table of Contents

- [The Problem](#-the-problem)
- [How It Works](#-how-it-works)
- [Command Reference](#-command-reference)
- [The `reset` Command Explained](#-the-reset-command-explained)
- [Automatic Retry Runner](#-automatic-retry-runner-run)
- [Model Selection Gotcha](#-model-selection-gotcha)
- [Architecture & File Structure](#-architecture--file-structure)
- [Documentation](#-documentation)
- [Compatibility](#-compatibility)
- [License](#-license)

---

## 🚨 The Problem

1. **Shared IP Depletion:** On campus, dorm, or office Wi-Fi, hundreds of students share a single public NAT IPv4 address. OpenCode rate-limits free-tier models (such as `opencode/deepseek-v4.1-flash-free`) by public IP in Upstash Redis. When the shared IP runs out of hourly quota, everyone on that Wi-Fi gets blocked.
2. **Bun's SOCKS5 Incompatibility:** OpenCode runs on the Bun runtime. Bun's native `fetch()` does not support `socks5://` proxy schemes and throws `UnsupportedProxyProtocol`.
3. **Session Correlation:** OpenCode attaches persistent project identifiers (`x-opencode-project`) and directory paths across requests, preventing users from separating conversations or refreshing their rate-limit bucket.
4. **Anti-Bot Throttling:** Deleting headers entirely or setting `DO_NOT_TRACK: 1` triggers anti-bot scrutiny on the Cloudflare inference gateway, causing stricter rate limits.

---

## 🛠️ How It Works

```mermaid
flowchart TD
    subgraph Client["OpenCode Client (Bun Runtime)"]
        CLI["OpenCode CLI / TUI / Daemon"]
        Plugin["Privacy Shield Plugin\n(randomizes x-opencode-project)"]
    end

    subgraph Bridge["Local Proxy Translation Layer"]
        Privoxy["Privoxy HTTP Bridge\n(127.0.0.1:8118)"]
        WARP["Cloudflare WARP Client\n(Port 40000, MASQUE SOCKS5)"]
    end

    subgraph Cloudflare["Cloudflare Edge & Gateway"]
        Anycast["Rotatable Public Anycast IP\n(warp-cli tunnel rotate-keys)"]
        Worker["OpenCode Inference Worker\n(Fresh Quota Bucket)"]
    end

    CLI -->|model.request| Plugin
    Plugin -->|HTTP Proxy| Privoxy
    Privoxy -->|forward-socks5| WARP
    WARP -->|WireGuard / MASQUE| Anycast
    Anycast --> Worker
```

1. **WARP in Proxy Mode:** Runs Cloudflare WARP locally on port `40000` via MASQUE protocol without hijacking your entire system's default network routing.
2. **Privoxy SOCKS5 Bridge:** Privoxy listens on port `8118` and transparently translates OpenCode's HTTP requests to WARP's SOCKS5 interface.
3. **On-Demand Key Rotation (`reset`):** Generates new WireGuard/MASQUE cryptographic keys (`warp-cli tunnel rotate-keys`), immediately acquiring a fresh public egress IP and clearing the rate-limit budget.
4. **Privacy Shield Plugin:** Injects standard-format, valid, but strictly randomized 40-character project IDs into outgoing requests. The server sees a 100% normal, valid client with **0% correlation** to past sessions.

---

## 💻 Command Reference

The `opencode-proxy` CLI provides simple verbs to manage your connection:

```bash
opencode-proxy <command>
```

| Command | Action |
| :--- | :--- |
| **`reset`** | **Full Privacy & Quota Reset:** Generates a new rotation salt, rotates the Cloudflare IP, restarts Privoxy, **actively tests up to 8 IPs** until an unexhausted quota is confirmed, then restarts the daemon. |
| **`rotate`** | Rotates Cloudflare WARP egress IP and verifies the new IP has fresh quota (retrying automatically if exhausted). |
| **`test`** | **Quota Diagnostic:** Probes the current egress IP against OpenCode with the configured model and free-model fallbacks, reporting which model passed. |
| **`model [name]`** | **Show or switch model:** With no argument, print the configured model and probe order. With a `provider/model` argument, update the top-level, build, and title agent models and restart the service. |
| **`titles`** | **Fix Thread Titles:** Ensures the `title` agent uses the configured model and automatically backfills descriptive titles for all untitled sessions. |
| **`status`** | Displays WARP connection status, Privoxy state, direct & proxy egress IPs, and current active identity profile. |
| **`on`** | Configures WARP proxy mode, starts Privoxy, sets OpenCode daemon proxy environment variables, and restarts the service. |
| **`off`** | Disables proxy environment variables in OpenCode and routes traffic directly. |
| **`run <args>`** | Runs an OpenCode prompt with automatic 3x retry and IP rotation if a rate limit is hit. |

---

## 🔄 The `reset` Command Explained

Whenever you hit a limit or want to start a completely fresh, uncorrelatable session, run:

```bash
opencode-proxy reset
```

Here is exactly what happens under the hood:

```
[opencode-proxy reset]
        │
        ├── 1. Acquire Reset Lock
        │      └── Refuses concurrent manual and plugin-triggered resets
        │
        ├── 2. Repair the Tunnel
        │      └── Ensure WARP proxy mode, Privoxy listener, and live WARP traffic
        │
        ├── 3. Generate Fresh Cryptographic Rotation Salt
        │      ├── Telemetry Salt: Fresh 32-character hex salt in identity.json
        │      └── Local Database Preserved: Project records, worktrees & sessions
        │          in opencode.db remain 100% UNTOUCHED (useful identifiers intact!)
        │
        ├── 4. Clean Environment & Telemetry Flags
        │      ├── Unset DO_NOT_TRACK & OTEL_SDK_DISABLED
        │      └── Truncate opencode.log (save evidence before resetting!)
        │
        ├── 5. Write Service Proxy Environment
        │      └── HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, NO_PROXY
        │
        ├── 6. Rotate Cloudflare WARP Egress IP (warp-cli tunnel rotate-keys)
        │      └── Restart Privoxy so it drops connections to the old tunnel
        │
        ├── 7. Multi-Attempt Quota Verification (Self-Healing Loop)
        │      └── Run a real `opencode run --standalone` probe against the
        │          configured model, then free-model fallbacks. Rotate again
        │          (up to 8 attempts) only if every probed model is exhausted
        │          on that IP. The output names the model that passed.
        │
        ├── 8. Restart Background Daemon (opencode service restart)
        │      └── Loads the new salt and service environment
        │
        └── 9. Report
               └── Non-zero exit if no clean IP was verified, leaving the tunnel
                   healthy with the fresh salt.
```

> [!NOTE]
> **Per-Project Isolation & Quota Preservation:**
> The `privacy-shield` plugin derives outgoing telemetry IDs per project using `HMAC-SHA256(realProjectId, salt)`.
> - Project A and Project B get **different** virtual project IDs on the server and do not share a quota bucket. Working in Project A will **never** quickly exhaust Project B's quota!
> - When `opencode-proxy reset` is run, the salt rotates outgoing project IDs for the server while keeping your local workspace and database identifiers completely intact.
> - The plugin also subscribes to `session.error` events to trigger background self-healing rotation automatically if a limit is reached.

> [!WARNING]
> **Duplicate service process on OpenCode `v2.4.2`:** `opencode service restart` can return success while leaving a second `opencode serve` process behind. The service stays reachable, but the next restart may fail with `port 49374 already in use`. See [Field Notes §7](docs/FIELD-NOTES.md#7-opencode-service-restart-leaves-a-duplicate-serve-process) for the workaround.

---

## 🤖 Automatic Retry Runner (`run`)

You can wrap any OpenCode command to automatically detect rate limits, rotate the IP, and retry:

```bash
opencode-proxy run run -m opencode/deepseek-v4.1-flash-free "Your prompt here"
```

If OpenCode exits with `Free usage limit reached`, the script intercepts the error, calls `rotate_ip` to grab a fresh Cloudflare egress IP, and retries up to 3 times automatically.

---

## ⚠️ Model Selection Gotcha

For free-tier usage without an OpenCode Go subscription, use a standard base
model. Quota is enforced **per model as well as per IP**, so one exhausted
model does not mean the tunnel is exhausted:

```bash
opencode-proxy model                             # show configured model and probe order
opencode-proxy model opencode/flint-40b-free     # switch model (also updates build/title agents)
opencode run "Your message"
```

`reset` probes the configured model first, then
`deepseek-v4.1-flash-free`, `flint-40b-free`, `beam-free`,
`hy4-flash-free`, and `nemotron-3.5-lightning-free`. Set
`OPENCODE_PROBE_MODEL=opencode/<model>` to probe only one model. If the reset
verifies a different model than the one configured, it prints the exact
`opencode-proxy model <name>` command to switch.

See [Field Notes §9](docs/FIELD-NOTES.md#9-one-exhausted-model-made-every-ip-look-exhausted)
for the incident that motivated this.

> [!WARNING]
> Avoid compute-heavy model variants like `#high` or `#max` (e.g. `deepseek-v4.1-flash-free#max`) on the free tier. These variants trigger OpenCode Go subscription requirements (`FreeUsageLimitError`) regardless of IP.

---

## 🏷️ Why OpenCode Thread Titles Were Generic (And How It's Fixed)

If your OpenCode sessions were remaining as `"Untitled session"` or generic timestamps like `"New session - 2026-..."`, here is the exact root cause:

### Root Cause
OpenCode generates session titles via an internal background agent named `title`. Under the hood, OpenCode resolves which model to use via `SessionContext.selectTitle`:
1. If `agents.title.model` is not explicitly declared in `opencode.jsonc`, OpenCode attempts fallback discovery via `Model.small(providerID)`.
2. `Model.small` hardcodes lookup for families: `["gpt-luna", "gemini-flash-lite", "gemini-flash", "claude-haiku"]`.
3. For the `opencode` provider (e.g. `deepseek-v4.1-flash-free`), none of these model families exist!
4. The fallback chain fails to resolve any model, causing the title generation task to abort silently and leave threads as generic or untitled.

### The Fix
Explicitly bind the `title` agent in your `~/.config/opencode/opencode.jsonc`:

```jsonc
{
  "model": "opencode/deepseek-v4.1-flash-free",
  "agents": {
    "build": {
      "model": "opencode/deepseek-v4.1-flash-free"
    },
    "title": {
      "model": "opencode/deepseek-v4.1-flash-free"
    }
  }
}
```

You can automate this configuration and backfill all past untitled sessions with one command:

```bash
opencode-proxy titles
```

---

## 📁 Architecture & File Structure

| Path | Purpose |
| :--- | :--- |
| `~/.local/bin/opencode-proxy` | Main control script (symlinked to `~/.opencode/bin/opencode-proxy`). |
| `~/.config/opencode/plugins/privacy-shield.js` | The only plugin copy: sanitizes `model.request` headers, supervises auto-resume, and spawns resets. |
| `~/.config/opencode/plugins/reset-in-background.sh` | Lock-protected wrapper used by the plugin to run `opencode-proxy reset`. |
| `~/.config/opencode/identity.json` | Rotation salt (32-char hex) and client ID used to derive virtual project IDs. |
| `~/.config/opencode/privoxy.conf` | User-space Privoxy configuration with `forward-socks5 / 127.0.0.1:40000 .`. |
| `~/.local/share/opencode/log/privacy-shield.log` | Plugin decisions, sanitized headers, and reset/resume events. |

---

## 📚 Documentation

- [Operations & Verification](docs/OPERATIONS.md) — reset lifecycle, health checks, safe service restart, log reference, and two-machine sync.
- [Field Notes](docs/FIELD-NOTES.md) — symptoms, root causes, and fixes from a real two-machine deployment, plus the open duplicate-process issue.
- [macOS Notes](docs/MACOS.md) — Homebrew Privoxy, WARP, service environment, remote access, and verification commands.

---

## 🐧 Compatibility

- **Linux:**
  - Arch Linux / CachyOS / Manjaro (`pacman -S privoxy`)
  - Ubuntu / Debian / Pop!_OS (`apt-get install privoxy`)
  - Fedora / RHEL (`dnf install privoxy`)
- **macOS:**
  - macOS Sequoia, Sonoma, Ventura (`brew install privoxy`)
  - Native Apple Silicon (M1/M2/M3/M4) and Intel (x86_64)

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
