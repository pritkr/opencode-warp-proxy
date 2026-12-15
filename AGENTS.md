# AGENTS.md

`opencode-warp-proxy` is a static (`CGO_ENABLED=0`) Go 1.27+ Cloudflare WARP HTTP `CONNECT` proxy (`127.0.0.1:8118`) with zero-restart per-session IP rotation, chained upstream proxy curation, and an embedded OpenCode quota-trigger plugin (`plugin/trigger.js`).

## Quick Commands

Always set `GOFLAGS=-mod=mod` (uses vendored `./third_party/usque` via `go.mod` `replace`).

```sh
make check          # go vet + go test -count=1 -race ./cmd/... ./internal/...
make build          # builds ./opencode-warp
make install        # builds ~/.local/bin/opencode-warp
make cross          # cross-compiles windows/amd64 and linux/amd64
```

Direct equivalents:
```sh
GOFLAGS=-mod=mod go test -count=1 -race ./cmd/... ./internal/...
GOFLAGS=-mod=mod go vet ./cmd/... ./internal/...
GOFLAGS=-mod=mod go build -o opencode-warp ./cmd/opencode-warp
```

Runtime checks:
```sh
opencode-warp doctor            # verify binary, identity, service.json, plugin, upstreams
opencode-warp status            # active/standby slots, egress IPs, colos, rotations
opencode-warp check-upstreams   # probe configured/cached upstream proxies
```

## Repo Map & Fast Pointers

| Path | Role & Key Symbols |
| --- | --- |
| `cmd/opencode-warp/main.go` | CLI entry (`start`, `stop`, `status`, `rotate`, `run`, `service`, `plugin`, `check-upstreams`, `doctor`, `repair`). |
| `internal/warp/warp.go` | WARP session pool, rotation, cooldowns, sleep/wake, maintenance (`NewPool`, `Acquire`, `AcquireFor`, `RotateKey`, `rotateSlot`, `maintainOnce`, `handleWake`, `reCurateOnce`, `Status`, `Close`). |
| `internal/warp/upstreams.go` | Upstream proxy parsing/filtering (`FilterUpstreams`, `LoadUpstreamList`) & chained MASQUE dialer (`newChainedWarpDialer`, `Healthy`). |
| `internal/warp/profile.go` | WARP device registration & `warp.json` persistence (`loadOrRegisterIdentity`, `saveProfile`). |
| `internal/proxy/proxy.go` | HTTP `CONNECT` listener, loopback/private/CGNAT bypass, sticky session keying, failover (`Shutdown`, `handleConnect`, `dialTargetFor`). |
| `internal/control/` | Local IPC server/client (`control.go`, `control_unix.go`, `control_windows.go`) over Unix socket or loopback HTTP + `control.json`. |
| `internal/config/` | Paths (`paths.go`: `AppDir`, `OpenCodeConfigDir`, `ServiceJSONPath`, `ControlAddr`) & `service.json` proxy injection (`service.go`). |
| `internal/runner/` | Wrapper-mode child env & process-group / Windows Job Object lifecycle (`runner.go`, `runner_unix.go`, `runner_windows.go`). |
| `internal/atomicfile/` | Cross-platform atomic write with Windows rename retry. |
| `plugin/trigger.js` | OpenCode v2 plugin: rekeys `x-opencode-project` HMAC, calls `/rotate` on `429`/quota errors, auto-resumes sessions. Embedded via `plugin/embed.go`. |
| `third_party/usque/` | Vendored `usque` MASQUE L4/tunnel engine (`api/l4proxy.go`, `api/tunnel.go`). |
| `docs/` | `V2-ARCHITECTURE-PLANS.md` (design), `STRESS-TEST-FINDINGS.md` (known bottlenecks/tuning). |

## Runtime Paths

- **AppDir (`config.AppDir`)**: `~/Library/Application Support/opencode-warp` (macOS), `~/.config/opencode-warp` (Linux), `%AppData%\opencode-warp` (Windows) — holds `warp.json`, `upstreams.txt`, `control.json` (Windows).
- **Control IPC (`config.ControlAddr`)**: `/tmp/opencode-warp-<uid>.sock` (Unix), `<AppDir>\control.json` (Windows), overridable via `OPENCODE_WARP_CONTROL`.
- **OpenCode config (`config.OpenCodeConfigDir`)**: `~/.config/opencode` (or `$XDG_CONFIG_HOME/opencode`) — `service.json` and `plugins/opencode-warp-trigger.js`.

## Key Environment Variables

- `OPENCODE_WARP_CONTROL`: Override control socket / `control.json` path (injected automatically by `opencode-warp run`).
- `OPENCODE_WARP_NO_UPSTREAMS=1`: Disable upstream proxy chaining and background re-curation (local/direct endpoints only).
- `OPENCODE_WARP_PREFER_UPSTREAMS=1`: Prefer curated chained upstreams over local WARP endpoints.
- `OPENCODE_WARP_UPSTREAMS`: Comma/newline-separated upstream proxy URLs (`socks5h://`, `http://`).
- `OPENCODE_WARP_POOL_SIZE` / `OPENCODE_WARP_POOL_MIN`: Override active/min WARP slot counts.
- `OPENCODE_WARP_ALLOW_DIRECT=1`: Allow direct fallback without WARP.
- `OPENCODE_WARP_AUTO_PRUNE=1`: Prune dead entries from `upstreams.txt` after full `reCurateOnce` scans.
- `OPENCODE_WARP_RECURATE_INTERVAL`: Override upstream re-curation interval.

## Critical Invariants & Gotchas

- **Embedded plugin:** `plugin/trigger.js` is compiled into the binary via `//go:embed trigger.js`. After editing it, rebuild `opencode-warp`, run `opencode-warp plugin install`, and restart `opencode serve` so the updated plugin loads.
- **Per-session isolation:** `rotateSlot` closes only the rotating key's connections (`prev.closeConnsForKey(key)`) to avoid `ECONNRESET` storms on sibling sessions, and distributes rebindings via `pickLeastBoundActiveLocked`.
- **Cross-platform safety:** Use `internal/atomicfile` for state files (Windows rename retries), keep `control.go` loopback-only with `Proxy: nil`, and preserve `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` in `runner_windows.go`.
- **Do not touch `third_party/usque`** unless fixing a verified MASQUE/L4 bug; keep changes minimal and tested with `-race`.
