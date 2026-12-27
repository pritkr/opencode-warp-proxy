# opencode-warp-proxy

A rootless, zero-dependency static Go (`CGO_ENABLED=0`) Cloudflare WARP HTTP `CONNECT` proxy and OpenCode plugin for **invisible, zero-delay free-tier quota rotation** across **OpenCode Desktop, OpenCode TUI, and Rune** on **macOS, Linux, and Windows**.

> **Point an AI agent at this repo to set it up:**
> *"Follow https://github.com/pritkr/opencode-warp-proxy README setup instructions for my OS with the recommended defaults, install autostart on reboot, ensure no duplicate daemons/plugins/proxy env vars exist, and verify with `opencode-warp doctor` and `opencode-warp status`."*

---

## Key Features

- **Single static binary (`CGO_ENABLED=0`):** No root/admin needed, no native `warp-cli`, no Privoxy, no Python/Node runtime required to run.
- **Scoped LLM-only routing (`OPENCODE_WARP_PROXY`):** Routes only OpenCode LLM requests through `127.0.0.1:8118` via the embedded `opencode-warp-trigger.js` plugin — does **not** hijack system `HTTP_PROXY`/`HTTPS_PROXY` or disturb corporate proxies/`NO_PROXY`.
- **Zero-delay invisible IP rotation:** Keeps warm standby WARP tunnels ready for ~1–5ms swaps on `429` / quota exhaustion, rekeys `x-opencode-project` HMAC, retries in-place (`3` attempts + `35s` TTFB guard), and escapes IPv6 `/32` prefixes automatically.
- **Works standalone OR with multi-colo upstream chaining:** Uses direct Cloudflare WARP MASQUE L4 (`162.159.198.2` / `162.159.198.1` / IPv6) by default, and optionally chains through curated `socks5://` / `http://` proxies in `upstreams.txt` to escape local colo limits.
- **Literal loopback/private/CGNAT bypass:** `localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, RFC1918, link-local, ULA, and `100.64.0.0/10` (Tailscale) always dial direct.
- **Cross-app consistency:** OpenCode Desktop, OpenCode TUI, and Rune all share the single `opencode serve --service` backend configured by `~/.config/opencode/service.json` and `~/.config/opencode/plugins/opencode-warp-trigger.js`.

---

## Recommended Default Profile

Lightweight defaults tuned for **1–20 parallel agents** (~15–25 MB RAM idle, scales up dynamically under load and back down to 1 active tunnel after 5 minutes idle):

| Variable | Recommended Default | Heavy Load (50–100+ agents) | Purpose |
| --- | --- | --- | --- |
| `OPENCODE_WARP_POOL_MIN` | `1` | `2` | Minimum active WARP tunnels kept open when idle |
| `OPENCODE_WARP_POOL_SIZE` | `4` | `6` | Maximum active WARP tunnels under parallel load |
| `OPENCODE_WARP_STANDBY_SIZE` | `2` | `3` | Warm standby tunnels pre-dialed for <5ms rotation |
| `OPENCODE_WARP_PREFER_UPSTREAMS` | `0` | `0` | Keep fast local WARP primary; promote multi-colo chained standbys on quota/load |
| `OPENCODE_WARP_RECURATE_INTERVAL` | `2h` | `30m` | Background upstream re-verification interval |
| `GOMEMLIMIT` | `256MiB` | `512MiB` | Soft Go GC memory target |

*(Set `OPENCODE_WARP_NO_UPSTREAMS=1` if you want local direct WARP endpoints only without upstream proxy chaining.)*

---

## Quick Setup (Prebuilt Release Binary + Autostart on Reboot)

Prebuilt static binaries are published on [GitHub Releases](https://github.com/pritkr/opencode-warp-proxy/releases/latest):

| OS / Arch | Release Asset |
| --- | --- |
| macOS Apple Silicon (`arm64`) | `opencode-warp-darwin-arm64` |
| macOS Intel (`amd64`) | `opencode-warp-darwin-amd64` |
| Linux `x86_64` (`amd64`) | `opencode-warp-linux-amd64` |
| Linux `arm64` (`aarch64`) | `opencode-warp-linux-arm64` |
| Windows `x86_64` (`amd64`) | `opencode-warp-windows-amd64.exe` |

### macOS (LaunchAgent — autostart at login)

```sh
set -euo pipefail

ARCH="$(uname -m)"
case "$ARCH" in
  arm64) ASSET="opencode-warp-darwin-arm64" ;;
  x86_64) ASSET="opencode-warp-darwin-amd64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$HOME/.local/bin" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
curl -fsSL "https://github.com/pritkr/opencode-warp-proxy/releases/latest/download/${ASSET}" \
  -o "$HOME/.local/bin/opencode-warp.new"
chmod 755 "$HOME/.local/bin/opencode-warp.new"
mv -f "$HOME/.local/bin/opencode-warp.new" "$HOME/.local/bin/opencode-warp"

"$HOME/.local/bin/opencode-warp" plugin install

cat > "$HOME/Library/LaunchAgents/com.opencode.warp.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.opencode.warp</string>
  <key>ProgramArguments</key>
  <array>
    <string>${HOME}/.local/bin/opencode-warp</string>
    <string>start</string>
    <string>--service</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>OPENCODE_WARP_POOL_MIN</key><string>1</string>
    <key>OPENCODE_WARP_POOL_SIZE</key><string>4</string>
    <key>OPENCODE_WARP_STANDBY_SIZE</key><string>2</string>
    <key>OPENCODE_WARP_PREFER_UPSTREAMS</key><string>0</string>
    <key>OPENCODE_WARP_RECURATE_INTERVAL</key><string>2h</string>
    <key>GOMEMLIMIT</key><string>256MiB</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${HOME}/Library/Logs/opencode-warp.log</string>
  <key>StandardErrorPath</key><string>${HOME}/Library/Logs/opencode-warp.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)/com.opencode.warp" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.opencode.warp.plist"
sleep 5
"$HOME/.local/bin/opencode-warp" doctor
"$HOME/.local/bin/opencode-warp" status
```

### Linux (systemd `--user` + linger — autostart on reboot even before login)

```sh
set -euo pipefail

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ASSET="opencode-warp-linux-amd64" ;;
  aarch64|arm64) ASSET="opencode-warp-linux-arm64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user"
curl -fsSL "https://github.com/pritkr/opencode-warp-proxy/releases/latest/download/${ASSET}" \
  -o "$HOME/.local/bin/opencode-warp.new"
chmod 755 "$HOME/.local/bin/opencode-warp.new"
mv -f "$HOME/.local/bin/opencode-warp.new" "$HOME/.local/bin/opencode-warp"

"$HOME/.local/bin/opencode-warp" plugin install

cat > "$HOME/.config/systemd/user/opencode-warp.service" <<EOF
[Unit]
Description=opencode-warp WARP MASQUE proxy daemon
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=OPENCODE_WARP_POOL_MIN=1
Environment=OPENCODE_WARP_POOL_SIZE=4
Environment=OPENCODE_WARP_STANDBY_SIZE=2
Environment=OPENCODE_WARP_PREFER_UPSTREAMS=0
Environment=OPENCODE_WARP_RECURATE_INTERVAL=2h
Environment=GOMEMLIMIT=256MiB
ExecStart=${HOME}/.local/bin/opencode-warp start --service
Restart=always
RestartSec=5
TimeoutStopSec=10

[Install]
WantedBy=default.target
EOF

loginctl enable-linger "$USER" 2>/dev/null || true
systemctl --user daemon-reload
systemctl --user enable --now opencode-warp.service
systemctl --user restart opencode-warp.service
sleep 5
"$HOME/.local/bin/opencode-warp" doctor
"$HOME/.local/bin/opencode-warp" status
```

### Windows (PowerShell — Scheduled Task autostart at logon)

```powershell
$ErrorActionPreference = "Stop"

$BinDir  = "$env:USERPROFILE\.local\bin"
$BinPath = "$BinDir\opencode-warp.exe"
$AppDir  = "$env:APPDATA\opencode-warp"
New-Item -ItemType Directory -Force -Path $BinDir, $AppDir | Out-Null

Invoke-WebRequest -UseBasicParsing `
  -Uri "https://github.com/pritkr/opencode-warp-proxy/releases/latest/download/opencode-warp-windows-amd64.exe" `
  -OutFile "$BinPath.new"
Move-Item -Force "$BinPath.new" $BinPath

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$BinDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$BinDir;$userPath", "User")
  $env:Path = "$BinDir;$env:Path"
}

& $BinPath plugin install

$Launcher = "$AppDir\run-daemon.ps1"
@"
`$env:OPENCODE_WARP_POOL_MIN = '1'
`$env:OPENCODE_WARP_POOL_SIZE = '4'
`$env:OPENCODE_WARP_STANDBY_SIZE = '2'
`$env:OPENCODE_WARP_PREFER_UPSTREAMS = '0'
`$env:OPENCODE_WARP_RECURATE_INTERVAL = '2h'
`$env:GOMEMLIMIT = '256MiB'
& '$BinPath' start --service *>> '$AppDir\opencode-warp.log'
"@ | Set-Content -Path $Launcher -Encoding UTF8

$Action   = New-ScheduledTaskAction -Execute "powershell.exe" `
  -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Launcher`""
$Trigger  = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
  -ExecutionTimeLimit (New-TimeSpan -Days 0) `
  -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
  -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName "OpenCodeWarp" -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName "OpenCodeWarp"
Start-Sleep -Seconds 6
& $BinPath doctor
& $BinPath status
```

> **Restart OpenCode once** (Desktop, TUI, or Rune) if it was already running before setup so `opencode serve --service` picks up the scoped `OPENCODE_WARP_PROXY` env and loads `opencode-warp-trigger.js`.

---

## Verification Checklist (Humans & AI Agents)

Run these checks after installation — every check should pass with zero errors:

1. **Daemon, config, plugin, and identity health:**
   ```sh
   opencode-warp doctor
   ```
   Expected: `[ok]` for `daemon`, `service.json`, `plugin`, and `warp.json`.
2. **Warm pool & zero errors:**
   ```sh
   opencode-warp status
   ```
   Expected: `ready active>=1 standby>=1 draining=0 unhealthy=0 timeouts=0`.
3. **Real WARP egress & zero-delay rotation:**
   ```sh
   curl -sS --proxy http://127.0.0.1:8118 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|colo|warp)='
   opencode-warp rotate
   curl -sS --proxy http://127.0.0.1:8118 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|colo|warp)='
   ```
   Expected: `warp=on` on both calls and a new IPv6 egress address after `rotate`.
4. **No duplicate/conflicting setup:**
   - Only **one** `opencode-warp` daemon running.
   - Only **one** trigger plugin (`~/.config/opencode/plugins/opencode-warp-trigger.js`).
   - `~/.config/opencode/service.json` sets `OPENCODE_WARP_PROXY` (no stale global loopback `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`).
   - No stale `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` pointing at `127.0.0.1:8118` in shell rc files.

---

## Usage & CLI Reference

```sh
opencode-warp start [--addr 127.0.0.1:8118] [--service]   # persistent daemon (--service manages service.json)
opencode-warp stop [--service]                            # stop daemon (--service clears OPENCODE_WARP_PROXY)
opencode-warp status [--json] [--watch]                   # active/standby slots, egress IPs, colos, rotations
opencode-warp rotate                                      # force-rotate WARP slot immediately
opencode-warp run [--addr 127.0.0.1:0] [-- <args...>]     # ephemeral wrapper mode (zero config mutation)
opencode-warp service <on|off> [--addr 127.0.0.1:8118]    # toggle service.json proxy config
opencode-warp plugin <install|uninstall>                  # install/remove embedded OpenCode trigger plugin
opencode-warp check-upstreams [--prune] [--file <path>]   # probe & curate multi-colo upstream proxies
opencode-warp doctor [--fix] [--json]                     # diagnose & auto-repair installation
opencode-warp repair [--json] [--no-prune] [--no-probe]   # one-command post-sleep / clean-slate healer
```

### Waking Up After a Long Time / 502 Recovery (`opencode-warp repair`)

If your machine was asleep/off for hours or upstream colos went stale, run one command:

```sh
opencode-warp repair
```

It automatically:
1. Starts the installed OS service (`LaunchAgent` / `systemd --user` / Windows Scheduled Task) if stopped.
2. Prunes dead proxies from `upstreams.txt` (falling back cleanly to local WARP if none survive).
3. Flushes all stale pre-sleep WARP tunnels, bindings, and cooldowns (`POST /reset`) and dials a fresh verified WARP session immediately.
4. Ensures scoped `OPENCODE_WARP_PROXY` in `service.json`, up-to-date `opencode-warp-trigger.js` plugin, `0600` perms on `warp.json`, and cleans stale `opencode-warp-resume-*.lock` files.
5. Verifies real end-to-end WARP traffic (`https://www.cloudflare.com/cdn-cgi/trace` → `warp=on`) before exiting `0`.

### Runtime Paths

- **App data (`warp.json`, `upstreams.txt`, `control.json` on Windows):**
  - macOS: `~/Library/Application Support/opencode-warp`
  - Linux: `~/.config/opencode-warp`
  - Windows: `%AppData%\opencode-warp`
- **Control IPC:** `/tmp/opencode-warp-<uid>.sock` (macOS/Linux), `%AppData%\opencode-warp\control.json` (Windows), overridable via `OPENCODE_WARP_CONTROL`.
- **OpenCode config:** `~/.config/opencode/service.json` and `~/.config/opencode/plugins/opencode-warp-trigger.js`.

### Optional: Multi-Colo Upstream Chaining

To escape local Cloudflare colo rate limits, add `socks5://host:port` or `http://host:port` entries to `upstreams.txt` in your App data directory and validate/prune them with:

```sh
opencode-warp check-upstreams --prune
```

The daemon automatically reloads `upstreams.txt`, pre-warms multi-colo standbys, quarantines MITM/broken proxies, and falls back seamlessly to local direct WARP if all upstreams go offline.

---

## Build From Source & Test

Requires **Go 1.27+** (and **Bun** for plugin tests). Always set `GOFLAGS=-mod=mod` (uses vendored `./third_party/usque`).

```sh
git clone https://github.com/pritkr/opencode-warp-proxy.git
cd opencode-warp-proxy
make check     # go vet + go test -race ./cmd/... ./internal/... + usque -race + bun test plugin/
make install   # installs ~/.local/bin/opencode-warp
```

Cross-compile:
```sh
GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o opencode-warp-darwin-arm64      ./cmd/opencode-warp
GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -o opencode-warp-darwin-amd64      ./cmd/opencode-warp
GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o opencode-warp-linux-amd64       ./cmd/opencode-warp
GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -o opencode-warp-linux-arm64       ./cmd/opencode-warp
GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o opencode-warp-windows-amd64.exe ./cmd/opencode-warp
```

> **Note:** The original v1 shell/PowerShell/Privoxy implementation is archived on git branch & tag `legacy-v1`.
