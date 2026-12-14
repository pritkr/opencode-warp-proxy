# opencode-warp-proxy

A minimal, rootless, cross-platform (Windows, macOS, Linux) Cloudflare WARP HTTP `CONNECT` proxy for [OpenCode](https://opencode.ai).

> **Note:** The original v1 shell/PowerShell/Privoxy/fleet implementation is archived on git branch & tag `legacy-v1`.

## Why v2

- **Single static Go binary (`CGO_ENABLED=0`):** Zero root/admin privileges, no native `warp-cli`, no Privoxy, no Git Bash, no Python/jq.
- **Embedded `usque` MASQUE L4 engine:** Rootless userspace HTTP `CONNECT` listener (`127.0.0.1:8118`) preserving OpenCode/Bun's native TLS fingerprint.
- **Zero-restart session rotation:** Swaps WARP sessions atomically behind the persistent listener while in-flight SSE streams drain.
- **Literal loopback/private/CGNAT bypass:** `localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, `0.0.0.0/8`, RFC1918, link-local, ULA, and `100.64.0.0/10` dial direct from the authority string (no DNS rebinding).

## Build

Requires Go 1.26+.

```sh
GOFLAGS=-mod=mod go build -o opencode-warp ./cmd/opencode-warp
```

Cross-compile:
```sh
GOFLAGS=-mod=mod GOOS=windows GOARCH=amd64 go build -o opencode-warp.exe ./cmd/opencode-warp
GOFLAGS=-mod=mod GOOS=linux   GOARCH=amd64 go build -o opencode-warp ./cmd/opencode-warp
```

## Usage

### 1. Wrapper Mode (Recommended — zero config mutation)
```sh
opencode-warp run -- run -m opencode/deepseek-v4.1-flash-free "hello"
```
Starts an ephemeral proxy on `127.0.0.1:0`, injects `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` (and strips `ALL_PROXY`), and shuts down cleanly when `opencode` exits.

### 2. Persistent Daemon Mode
```sh
opencode-warp start                 # listens on 127.0.0.1:8118
opencode-warp start --service       # also updates OpenCode service.json while running
opencode-warp status                # shows active session, egress IPv4/IPv6, colo, rotations
opencode-warp rotate                # cycles WARP session/endpoint behind 127.0.0.1:8118
opencode-warp stop --service        # clears service.json then stops daemon
opencode-warp repair                # clears stranded service.json proxy env after a crash
```

Set `OPENCODE_WARP_NO_UPSTREAMS=1` to ignore `OPENCODE_WARP_UPSTREAMS` and the curated `upstreams.txt` entirely (local/direct endpoints only, no background re-curation).

### 3. Optional recovery plugin

Run `opencode-warp plugin install` and restart OpenCode. The plugin preserves session identity and schedules bounded continuations for transient network failures. Transport failures request per-session failover before continuation. OpenCode handles native retries. After a failed request the plugin retries temporary rate limits up to three times, respecting Retry-After. Free usage exhaustion without a provider retry window stops continuation. Manual rotation remains available.

## Verify

```sh
make check
GOFLAGS=-mod=mod go test -count=1 -race ./cmd/... ./internal/...
GOFLAGS=-mod=mod go vet ./cmd/... ./internal/...
```
