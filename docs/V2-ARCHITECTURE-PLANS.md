# OpenCode WARP Proxy v2 — Detailed Architecture Plans

Status: DRAFT from completed multi-agent research (8+ verified subagent reports).
Versions measured locally: Bun 1.4.5, OpenCode v2.5.1, Go 1.27.5 (toolchain pinning required, see §2.4).
Labels: VERIFIED = fetched/measured source. PENDING = subagent verification outstanding. UNKNOWN = needs Gate measurement.
No production code changes until Gates 0-3 pass (Section 1). Current tree ~8,350 lines; target ~1,800-2,200 added lines.

---

## 0. Decision summary

| Question | Decision | Basis |
|---|---|---|
| Transport to OpenCode | HTTP CONNECT proxy on 127.0.0.1:8118 (env HTTPS_PROXY) | VERIFIED: Bun fetch rejects socks5://; stock Go/Node TLS origination fails gateway TLS gate, custom uTLS Bun-clone passes but is brittle; CONNECT preserves genuine Bun ClientHello + HTTP/1.1 wire by construction. Bun CONNECT SSE bug #30381 fixed in 1.4.0 (narrow split-envelope trigger). Residual #48008 tail-loss affects all Bun paths equally. |
| Reverse proxy 8787 | Fallback only (Plan C2) | Needs custom uTLS Bun hello + custom h1 writer + egress-family pinning; per-provider baseURL only; v2 path-joining PENDING. Adopt only if Gate B experiment reverses or header-keying proves decisive. |
| WARP engine | USQUE fork (Plan A) / USQUE sidecar (Plan B) | VERIFIED: MIT, MASQUE H3 + H2 fallback (L3), l4-http-proxy userspace no-admin. LightWarp runner-up (Plan C1). yawaflua KILLED (GPL-3.0 verified). |
| Rotation primitive | New tunnel SESSION on one registration | VERIFIED measured: 50/50 distinct IPv6 egress per new session, ~0.7s. rotate-keys measured NO egress change. Fresh registration != fresh IPv4. |
| Registration | Once per install, pinned fingerprint | Rate-limited per IP; burst numbers are folklore. Re-register only on explicit CF rejection with backoff. |
| Plugin | Tiny trigger plugin; HMAC header plugin conditional | CONNECT cannot see encrypted 429s. session.error hook exists locally (privacy-shield.js:732, matcher :491). HMAC keep/delete depends on Gate 3 project-axis. |
| Supervision | Per-user daemon, no admin by default | systemd-user / LaunchAgent / Windows logon task; system service opt-in only. |
| Distribution | One signed (or honestly unsigned) Go binary | Signing ~$219-228/yr proper; unsigned first-run scripts documented verbatim. No runtime sidecar download in Plan A. |

Rejected outright: native warp-cli + Privoxy, MITM (NODE_EXTRA_CA_CERTS unreliable on Windows/compiled Bun), wgcf re-register rotation, sing-box warp endpoint (GPL/upstream registration absent), public-proxy `lists` mode, OpenCode service restarts as a rotation mechanism.

---

## 1. Shared foundation: Gates 0-3 (run before building either plan)

### Gate 0 — Preserve legacy
- Branch + tag `legacy-v1` from current main. Verify `windows/` fleet bundle, Rex scripts, and shell CLI run from that tag untouched.
- Pass: tag pushed; current tree unmodified.

### Gate 1 — Stock engine smoke (30-60 min)
- Run stock USQUE `l4-http-proxy -b 127.0.0.1 -p 8118` (no admin) on Windows/macOS/Linux.
- `curl -x http://127.0.0.1:8118 https://www.cloudflare.com/cdn-cgi/trace` (IPv4) AND a v6-echo service (trace `ip=` reports IPv4 even on v6 flows — VERIFIED trap).
- Pass: `warp=on`, CF egress IP obtained, no admin/TUN/wintun prompt on all 3 OSes. Record: startup time, idle behaviour, memory.
- Fail on any OS: engine is not cross-platform as claimed -> Plans A/B both stall; evaluate LightWarp binary (Plan C1) same gate.

### Gate 2 — Session egress measurement
- One registration. 30 sequential new sessions (process restart or L4Proxy recreation), log per trial: mechanism, transport, endpoint, setup ms, egress v4, egress v6(/128 and /64), colo.
- Repeat: 10 concurrent sessions on one registration (PodNet measured 30 distinct /128 — VERIFIED for v6 only).
- Pass criteria recorded, not assumed: distinct-v4 rate, distinct-v6 rates. This decides: pool size, spare registrations Y/N, egress-family forcing (Section 2.3).
- UDP-blocked sub-test: repeat 5 sessions with QUIC/UDP443 blocked -> HTTP/2 fallback path (PENDING: exact L4 vs L3 wiring, see Section 2.2).

### Gate 3 — OpenCode 429 attribution (THE decision gate)
All trials through Bun native fetch() with a genuine captured CLI v2.5.1 request (body incl <env> block, tools, headers, Bearer public). Hand-built curl is INVALID (fails shape/TLS gates, same 429). Transport column mandatory per row: genuine Bun end-to-end (CONNECT passthrough) or uTLS-Bun-clone reverse proxy; stock Go/Node/curl probes measure the TLS gate, not quota. Egress family pinned and logged per row (Bun happy-eyeballs silently flips v4/v6). VERIFIED: quota errors arrive as complete pre-SSE HTTP responses classified by body substring (provider.free-limit).
Axes, one at a time, interleaved ABBA >=5 rounds, same-minute adjacent control (genuine CLI direct must return 200 in same round or block is quota-contaminated and void):
  1. egress IPv4 changed only (family pinned v4-only all arms)
  2. egress IPv6 changed only (family pinned v6-only block)
  3. fresh session ID only (same egress)
  4. x-opencode-project only (real vs rotated vs "global" negative control)
  5. nothing-changed control
Log every response: status, error type, Retry-After header, egress ip/family, colo.
Known confounds (VERIFIED): session x prompt-prefix warmth bucket; V1 shape gates = 403 vs V2 TLS gate = 429; daily reset ~00:00 UTC per egress block (/32 v4, /64 v6).
Outcomes -> Section 5 decision tree. If no axis reliably converts 429->200: STOP. No engine fixes an account/workspace hard lock.

---

## 2. Plan A (RECOMMENDED): Single Go binary, embedded USQUE fork, CONNECT daemon

### 2.1 Repo layout
```
cmd/opencode-warp/main.go        CLI + daemon entry (one binary, --daemon hidden)
internal/proxy/                  CONNECT listener, loopback bypass, session pinning
internal/engine/                 Engine interface + usque adapter(s)
internal/pool/                   session pool, refill, registration state machine
internal/control/                named pipe / unix socket CLI<->daemon (~40 lines)
internal/config/                 state dir, profile, service.json env writer (atomic)
internal/probe/                  discriminated quota probe (Section 2.7)
third_party/usque/               vendored fork (module replace) — see 2.2
plugin/trigger.js                ~20-50 line OpenCode plugin (Section 2.6)
.goreleaser.yaml
docs/                            this file, gate results
```
Delete on migration: bin/opencode-proxy (2,459), windows/** (~4,284; Rex scripts extracted first), plugins/auto-resume.js, plugins/privacy-shield.js (replaced), tests/*.sh|ps1 (replaced by Go tests + gate scripts), install.sh (rewritten as downloader), Privoxy configs. Net ~7,900 deleted / ~2,000 added.

### 2.2 Engine integration (fork specification)
Branch point PENDING subagent code-verification (api.NewL4Proxy export shape, L4 vs L3 --http2 split, global singleton scope, connect-ip-go replace directives). Design holds under either outcome:
VERIFIED (code-level, HEAD 6aa03fc9): `api.NewL4Proxy(L4ProxyConfig)` + `DialContext(ctx,target)` exported, lazy QUIC dial, one cached conn reused, concurrency-safe dials — but NO `Close()` (discarding leaks UDP conn). Tags >=v2 unusable as modules (path lacks /v4); pseudo-version pin works mechanically, but maintainer disavows library use. DECISION: vendored fork, nested module `local/opencode-warp/usque-fork` via `replace`, subset only (api/, models/, patched config/, internal renamed to shared/). Patch list (~60-100 lines):
  1. `api/l4proxy.go`: add `(*L4Proxy).Close()` + post-close guard (~15 lines). MANDATORY for rotation without fd leak.
  2. `config/config.go`: receiver fixes (GetEcPrivateKey etc. ignore receiver today) + LoadConfigFile (~25 lines). NOTE: `api/`+"internal/"` have ZERO AppConfig refs (59 refs all in config/+cmd/) — multi-session/one-identity NOT blocked; multi-identity via stock config pkg blocked. Bypass option: own JSON struct + api.PrepareTlsConfig, zero patch.
  3. `config/endpoints.go`: method-ize SelectEndpoint (~8 lines). Internal->shared rename for GenerateCert/SNI/DefaultQuicConfig legality.
  4. H2 fallback is NOT an L4 flag: --http2 on l4-* is REJECTED (cobra unknown flag, exit 1); -s/-m exist only on L3. H2 lives in L3 MaintainTunnel (DialH2 capsule, gVisor netstack) — implement as distinct adapter session kind behind Engine interface, not a patch to L4Proxy.dial().
  5. Registration hardening adapter-side: upstream Register/EnrollKey use http.DefaultClient, NO timeout/retry/429 classification, acceptTos=false prompts stdin — pass true, wrap with timeout+backoff consumer-side. Egress info needs no patch: probe-over-tunnel via DialContext->trace.
- Engine interface:
```go
type Engine interface {
  Dial(ctx, sess SessionID, network, addr string) (net.Conn, error) // fast-fail <3s
  NewSession(ctx) (SessionID, EgressInfo, error)   // THE rotation primitive
  EgressInfo(sess) EgressInfo                       // cached, trace-verified
  CloseSession(SessionID) error
  Close() error
}
```
- Pinning (VERIFIED): wgcf suffered probabilistic registration failures (~90%->~10% success) from Go toolchain ClientHello drift, fixed by pinning Android uTLS + v0a5641. USQUE by contrast has ZERO uTLS (stdlib Go TLS for both registration and MASQUE endpoint; mTLS client cert is authenticator) and operates in the wild — uTLS is CONTINGENT on Gate 1 evidence, not a precondition; QUIC-side uTLS is not drop-in with quic-go. Pin exact Go toolchain in go.mod (`GOTOOLCHAIN=local`; upstream go 1.26.3 vs local 1.27.5 — never silently rebuild with newer toolchain), fixed UA/API-version strings (`v0a4471`, `WARP for Android` upstream). UNKNOWN: byte-stability across rebuilds — verify at Gate 1 rebuild.

### 2.3 Session pool & rotation
- State: ONE registration profile on disk (`warp-profile.json`, 0600, in config dir §2.8). Warm pool `min=2, target=3` concurrent sessions, refcounted.
- Rotate: `NewSession()` (~0.7s VERIFIED v6) -> warm trace check -> atomic current-pointer swap in listener -> in-flight conns drain on old session to EOF -> CloseSession(old). Listener never restarts; OpenCode service never restarts (endpoint address constant — kills the restart-prompt feedback loop that forced ~700 lines of auto-resume).
- Refill lazily on demand, not background churn. Idle-session teardown window UNKNOWN (measure Gate 6 soak; old code's 3.5s heartbeat hints MASQUE idles die fast — L4 dials on demand, so demand-dial dead sessions transparently).
- Egress-family forcing (design lever from VERIFIED confound): CONNECT handler dials inside tunnel via netstack/L4; make family policy config: `egress_family: auto|ipv4|ipv6`. If Gate 3 shows v6-/64 quota exhausted while v4 fresh (or vice versa), pinning family is a rotation-equivalent with zero new sessions. Default auto until Gate 3 decides.
- Registration replenishment: ONLY on explicit CF register rejection (distinct state `register_failed`, not conflated with quota/network), exponential backoff 1m->6h cap, max 1 re-register per boot. Spare pre-registered identities ONLY if Gate 2 shows IPv4 pinned per session AND Gate 3 shows v4 matters.
- Retry ethics: daemon-initiated rotation capped (e.g. max 1 session-rotation per 10s per trigger; plugin debounce §2.6). Manual `rotate` unlimited but logged.

### 2.4 Listener (8118 CONNECT)
- Bind 127.0.0.1:8118 only. HTTP CONNECT + absolute-URI plain HTTP. Bounded headers, keep-alive, no compression games.
- Hard loopback bypass, decided from CONNECT authority string ONLY — NO DNS resolution ever (resolve-then-decide = rebinding/TOCTOU surface): ALWAYS direct: `localhost`, `*.localhost` (normalized), literal `127.0.0.0/8`, `::1`. DIRECT BY DEFAULT (`bypass_private:true`): literal RFC1918 10/8, 172.16/12, 192.168/16; link-local 169.254/16, fe80::/10; ULA fc00::/7; CGNAT 100.64/10 (Tailscale-range — owner-confirm flagged). Hostnames: tunnel everything except localhost suffix even if they would resolve private (LAN hostname via WARP fails fast 502<3s — accepted tradeoff); escape hatch explicit `bypass_hosts`/`bypass_suffixes` config (suffix match only). Proxy-side bypass is the guarantee (OpenCode NO_PROXY loopback bugs closed not-planned); mirror same literals into written NO_PROXY as first defence. Leak tradeoff benign: bypassed = LAN-only traffic, never opencode.ai quota traffic.
- Never set: ALL_PROXY socks (silent direct leak in Bun — VERIFIED). Daemon writes only HTTP_PROXY/HTTPS_PROXY (upper+lower) + NO_PROXY literal list.
- Failure contract: dial failure -> 502 within 3s, never hang. Idle-dead session -> demand-dial new session on next CONNECT. In-flight streams pinned (§2.3); rotation mid-stream fails only new conns if pool empty.
- SSE: proxy is byte-relay after CONNECT; no buffering, no idle timeouts on established conns (configurable conn idle 0 = none). Bun #48008 tail-loss is a Bun client residual outside proxy control (document).

### 2.5 Control plane & verbs (<=6)
CLI talks to daemon over Windows named pipe `\\.\pipe\opencode-warp` / Unix socket `$XDG_RUNTIME_DIR|configdir/opencode-warp.sock` (OS ACLs, no listening port, no token file). Loopback-HTTP+token rejected (confused-deputy surface).
| Verb | Behaviour |
|---|---|
| `start` | ensure registration, warm pool, listener, write service env (below) |
| `stop` | drain listener+sessions; `--purge` also clears env + profile |
| `status [--json]` | registration state, sessions (egress v4/v6/colo, age), listener health, last probe class, fingerprint version |
| `rotate` | NewSession + swap (§2.3); bumps plugin salt only if HMAC enabled |
| `reset` | rotate + salt bump (if enabled) + probe until OK or N tries (logged) |
| `test` | through-proxy probe (§2.7), prints discriminated class |
MODE DECISION (VERIFIED analysis): Plan A ships MODE M3 HYBRID as default — daemon owns pool+listener; `run --` wrapper injects env into foreground child only; `start --service` opt-in writes service env with ONE restart. M1 always-on (systemd-user/LaunchAgent/logon task) is an opt-in profile `start --service --always-on`, NOT day-1 default (blast radius: daemon down + persistent env = all OpenCode traffic fails fast; needs KeepAlive + stranded-env diagnostics). M2 pure-wrapper rejected as sole mode: cannot reach already-running serve/Desktop (VERIFIED v2.5.1: env read by service process at startup).
Default UX: (1) install: `opencode-warp start` (register once, warm pool, listener 8118, NO service-env write, NO autostart) + `status`/`test`; (2) daily: `opencode-warp run -- opencode` / `run -- opencode run "..."` (env into child only, dies with child); (3) serve/Desktop users once: `opencode-warp start --service` (atomic env write + one service restart); (4) stop order INVARIANT: `stop --service` clears env + restarts service FIRST, then daemon stops — otherwise running service points at dead listener; `stop --purge` also deletes profile/state; only then delete binary/plugin/unit. `status` must explicitly diagnose stranded-env (env points at dead listener). `on/off` fold into start/stop.

### 2.6 Plugin (trigger, conditional HMAC)
plugin/trigger.js, v2 hook shape `ctx.session.hook("model.request", ...)` + `session.error` listener (VERIFIED present locally).
- Always: on FreeUsageLimitError-class error (matcher regex evolved from privacy-shield.js:491), debounce 10s, call daemon control socket `rotate(reason=quota)`. VERIFIED v2.5.1: hook receives mapped error `type:"provider.free-limit"` (classification by body substring; reason carries upstream body/http fields); detection by name/body reliable. Numeric status / Retry-After extraction from payload UNVERIFIED — Gate 3 plugin must dump one raw event and learn shape before scheduling on headers. Local DB: 2,419 FreeUsageLimitError rows / 460 sessions (counts only).
- Conditional (Gate 3 project-axis): HMAC-SHA256 `x-opencode-project` from salt file (~30 lines, daemon writes atomically on rotate/reset; mtime-cached read). If axis flat: ship trigger-only and delete HMAC.
- Never: sqlite, bash spawns, watchdogs, heartbeats, session resumption. Auto-resume is deleted; mid-stream drops surface as errors (OpenCode/native retry), not plugin surgery.

### 2.7 Probe & env writing
- Probe: one genuine-shaped request THROUGH live tunnel using captured template (method/path/headers/body schema stored redacted at install; auth injected at call time), max_tokens-equivalent minimal. NEVER `opencode run` spawn (slow, pollutes, holds locks), NEVER hand-crafted curl (fingerprint-invalid).
- Classes: OK | QUOTA (429 known shape -> rotate allowed) | AUTH 401/403 (surface re-login, no rotate) | NETWORK (no rotate, retry once, status=degraded) | UNKNOWN 5xx (surface, no rotate). Only QUOTA + register-rejection may rotate.
- env writer: single writer, atomic rename, writes service.json proxy env + NO_PROXY literals, deletes DO_NOT_TRACK/OTEL_SDK_DISABLED (VERIFIED gateway workaround). One-time service restart needed at `on` only; rotation never restarts service.

### 2.8 Config/state & supervision
- Dir: os.UserConfigDir()/opencode-warp (Win %APPDATA%, mac ~/Library/Application Support, linux ~/.config). Files: warp-profile.json (0600), pool-state.json, identity.json (only if HMAC on), probe-template.json. Versioned schema; corrupt state -> fail loud in status, never silently regenerate registration.
- Single-instance: flock/LockFileEx held by daemon + pid/port in state; startup reaps stale pid before bind (orphan holding 8118 must never silently serve stale config).
- Supervision defaults (no admin, M3 hybrid): NO autostart on day 1 — daemon started on demand by `start`/`run`. Always-on M1 profile (opt-in `--always-on`) installs: systemd user unit (linger optional prompt), LaunchAgent (RunAtLoad+KeepAlive), Windows per-user logon task; mitigations required: KeepAlive + `status` stranded-env detector + reboot-race handling (service may start before listener — daemon must bind fast, service env fail-fast is correct-but-total). Opt-in system service (admin) documented, not default. Foreground debug mode always available. kardianos/service usable but patchy — hand-written templates + thin Windows shim comparable (prior research).
- Sleep/wake: QUIC sessions die under all designs; demand-dial on wake, do not persist session assumptions.

### 2.9 Distribution & updates
- GoReleaser: linux/win/darwin x amd64/arm64, CGO_ENABLED=0, checksums.txt. ~12-15MB binaries.
- Signing decision (VERIFIED costs Dec 2026): proper = Apple $99/yr + Azure Artifact $119.88/yr (US/CA individuals) or IV cert ~$129/yr (non-eligible geographies) ≈ $219-228/yr, still SmartScreen-warns for weeks (reputation portable across versions only with consistent identity). EV gives NO SmartScreen advantage (removed 2024) — do not buy.
- Budget-zero path: ship unsigned with verbatim first-run scripts in README/installer (macOS: Settings->Open Anyway or curl installer bypass note; Windows: More info->Run anyway EVERY version; Linux: chmod+x). Honest docs, no "zero setup" marketing.
- Updates: explicit `opencode-warp update` (go-selfupdate pattern, checksum-verified, atomic replace, no silent daemon update mid-session). Fingerprint-rot fixes ship as urgent whole-binary releases. Homebrew tap / Scoop bucket / winget: own-tap/bucket low effort; winget multi-engine AV scan may flag WARP behaviour — attempt after reputation exists, not day one.

### 2.10 Testing
- Unit: engine fake (scripted egress/session outcomes), pool swap/drain, bypass rules, probe classifier, config atomicity. (Upstream usque has 0 tests — our fork carries its own.)
- Integration: Gates 1-6 scripts (Section 4). 24h soak: fd/goroutine flat, session leak check, status truthfulness, sleep/wake cycle.
- Bun client test: Bun fetch via CONNECT to local SSE server incl split-envelope fragmenting relay (regression for #30381) + terminator-less close (#48008 documented residual).

### 2.11 Risks / kill criteria (Plan A)
- Fork patches infeasible (singleton/swap) -> fallback Plan B sidecar or C1 LightWarp fork.
- Gate 2: IPv4 pinned AND Gate 3: v4-only matters -> spare-registration pool required; re-evaluate rate-limit math (~10-40 rotations/hr best case) before proceeding.
- Gate 3: session-ID-only or account hard-lock (Retry-After 14-17h) -> Plan C3 pivot, WARP pool alone insufficient.
- Fingerprint rot cadence faster than ~yearly -> maintenance burden unacceptable; revisit engine choice with data.

---

### 2.12 Why sqlite / watchdog / bash machinery is deleted (not missed)

Functions replaced, not lost:
| Old need | Old machinery | v2 replacement |
|---|---|---|
| Detect quota 429 | 20s bun:sqlite DB polling + regex over session rows | `session.error` event hook (provider.free-limit) -> daemon rotate. No DB reads. |
| Keep proxy alive | watchdog.ps1 SYSTEM loop + JS watchdog + bash guard + start-privoxy/start-opencode loops (3 implementations, lock heuristics) | ONE self-healing Go daemon (demand-dial dead sessions, fast-fail <3s) + optional OS KeepAlive (--always-on). No custom heal loops fighting resets. |
| Proxy/WARP lifecycle | bash privoxy start/stop + warp-cli service restart (sudo) | In-process Go listener + engine. Nothing external to babysit. |
| Config/env writes | bash x3 mechanisms (service CLI/jq/Bun) + PowerShell copy | Single Go atomic writer for proxy env only. |
| Install | install.sh OS branching (brew/pacman/apt/dnf) | GoReleaser binary + ~20-line downloader script (shell remains only as the user's terminal, not as logic). |

Functions whose CAUSE is deleted:
- Auto-resume sqlite watchdog existed mainly because v1 rotation restarted the OpenCode service and tore down Privoxy, injecting 'continue' prompts it then had to dedupe. v2 rotation swaps sessions behind a constant listener with NO service restart and in-flight pinning — sessions are not interrupted by rotation, so the dedupe/resume state machine has nothing to do. Genuine unrelated drops rely on OpenCode native retry/manual continue. ACCEPTED LOSS: hands-free auto-resume of unrelated failures; revisit ONLY if Gate 6 soak shows real interruption rates, and then as a minimal event-hook plugin — never sqlite polling (schema-coupled to session_v2 internals in 3 places, silently breaks on OpenCode upgrades).

Explicitly dropped conveniences (not core, separable later if demanded): `titles` backfill (one documented config snippet instead), `model` config editing (regex/JSONC corruption risk), `lists` public-proxy probing (credential-leak hazard), `upstream` custom-proxy mode (one config field if ever needed), `run` output-buffering retry wrapper (v2 `run --` env wrapper + trigger plugin cover the need without buffering streams).

Nothing is deleted from main until Gate 0 `legacy-v1` tag + Gates 1-3 pass; deletion is reversible from the tag.

## 3. Plan B: Thin Bun/TS CLI + USQUE sidecar (fastest to build; GATE HARNESS)

Role: (a) fastest prototype vehicle for Gates 1-3, (b) viable product if daemon-mode needs are foreground-only.

- One TS file (~300 lines), run by Bun (already required by OpenCode) or `bun build --compile`. No Go fork maintenance.
- Sidecar: pinned USQUE release binary bundled in release zip (preferred) or downloaded first-run with SHA-256 pinned IN the CLI binary (never fetch hash from same unsigned manifest). Two artifacts to sign/distribute — signing cost doubles in reputation terms (prior research verdict: embedded preferred for product).
- Supervision: spawn N=2-3 `usque l4-http-proxy -b 127.0.0.1 -p <port>` children. VERIFIED traps: default bind is 0.0.0.0:8000 (must pass -b 127.0.0.1 explicitly); port 0 binds ephemeral but prints REQUESTED addr — actual port undiscoverable, so allocate fixed free ports; readiness log line precedes ListenAndServe and L4Proxy dials lazily (first CONNECT triggers QUIC) — supervise by real trace-over-CONNECT probe, not logs; NO signal handling upstream (default kill only); in-Run failures exit 0 (only parse errors exit 1) — health-check by probe, never exit code. Fallback child: `http-proxy --http2` (L3, heavier) when QUIC fails. Windows: Job Object via FFI/syscalls from Bun is the hard part (suspended-create->assign->resume; stdlib gives none) — orphan risk HIGH vs Plan A. Unix: process groups + kill(-pgid); macOS no PDEATHSIG -> pidfile+port-probe reap.
- UX: `opencode-warp [opencode args]` wrapper: start sidecars, set HTTP_PROXY/HTTPS_PROXY/NO_PROXY literals, spawn opencode child, teardown on exit. Foreground TUI/`run` only. Background `serve --service` daemon mode: TS detached spawn possible but fragile (logout/session teardown semantics differ per OS) — document as unsupported or best-effort; users needing daemon use Plan A.
- Trigger plugin: identical to §2.6 (calls CLI control endpoint; in wrapper mode plugin talks to wrapper via localhost HTTP+token file or inherited env socket path).
- Rotation: restart sidecar process = new session (Gate 2 semantics); pool = process pool; listener (sidecar) restarts per slot but wrapper repoints env? NO — env port fixed per slot breaks swap-without-restart benefit: rotation drops in-flight conns to that slot. Mitigation: tiny TS CONNECT frontend (same §2.4 code in TS) in front of sidecar SOCKS/HTTP ports, swap behind frontend. That frontend is ~150 lines TS and preserves stream-pinning.
- When B wins: iteration speed, no fork, prototype/Gate harness, users who only run foreground CLI.
- When B loses: daemon persistence, Windows orphan safety, distribution/signing duplication, long-term maintenance of process supervision in TS.
- Migration B->A: gate scripts and TS frontend logic port mechanically; sidecar configs become Plan A profiles. VERDICT (mode analysis): Plan B as product = FOREGROUND-ONLY (M2) at best; daemon modes M3/M1 in TS are not credible (writing OS service supervision in TS = the hard work B exists to avoid, + Windows Job Objects need FFI suspended-create->assign->resume with NO Bun stdlib support — must be proven by kill-9/Ctrl-C orphan tests, + sidecar traps: exit-0 failures, port-0 undiscoverable, probe-only health). Ship B as product ONLY if: Gates 1-2 pass all OSes, Gate 3 = egress axis, Job-Object teardown demonstrated, sidecar bundled pinned (no runtime download), serve/Desktop documented unsupported. Otherwise B = Gate harness, discarded; ship A-M3.

---

## 4. Plan C: Fallbacks & pivots (contingent, detailed triggers)

### C1. LightWarp fork (if USQUE fork blocks)
- Fork iprodev/LightWarp (MIT): built-in pool, HTTP CONNECT+SOCKS5, WG+MASQUE, health checks, doctor. Accept: 1-star/days-old, H3-only MASQUE (no UDP-blocked fallback), internal/-only (fork whole repo incl Flutter app — strip app), endpoint-rotate != session-rotate (verify new-session semantics in fork; may need same Close/swap patches). Gate 1-2 same protocol. Choose only on USQUE-fork failure evidence.

### C2. Reverse proxy 8787 with Bun-clone TLS (if CONNECT fails Gate B experiment or header-keying decisive)
- Go httputil.ReverseProxy with Rewrite (NO X-Forwarded-For via SetXForwarded), Out.Host=opencode.ai, NEVER overwrite User-Agent (UA gate PENDING #42029), body buffered <=32MB for pre-stream retry, ResponseHeaderTimeout 30-60s only (no Server/Client total timeouts — kill long SSE), FlushInterval -1.
- Path-aware routing (PENDING final table from config subagent; AI3 correction: Anthropic = /inference/anthropic/v1/messages): /chat/completions|/responses|/embeddings -> /inference/openai/v1/*; /messages -> anthropic v1; /models/* -> /inference/google/v1beta/models/*; /inference/*,/zen/* passthrough.
- Origination: custom uTLS HelloCustom BoringSSL clone (JA3 1523504b38f0fae0d881d4b6554aac1b capture) + hand-written HTTP/1.1 wire + egress-family pinning. Recapture per Bun bump. This is the brittle path — only with Gate B data justifying it.
- Config: VERIFIED v2.5.1 — OPENCODE_CONFIG_CONTENT exists (binary-present, docs-silent), merges after file config (near-highest; "highest overall" UNVERIFIED vs managed system config). Correct v2 shape: `{"providers":{"opencode":{"settings":{"baseURL":"http://127.0.0.1:8787"}}}}` — AI3's v1 `{"provider":…,"options":…}` shape is FALSE for v2. Per-model settings are NOT stripped by provider override (docs). Limitation: env read by service process at startup; wrapper injection fails for already-running service/Desktop. Use persistent `providers.opencode.settings.baseURL` for daemon mode, env-content for spawned-child mode.

### C3. No-WARP pivot (if Gate 3 shows session/account lock, not egress)
- Ship trigger plugin only: fresh-session minting if session-axis wins (validity/format constraints from gateway VERIFIED-ish: canonical ses_ IDs required by shape gates), Retry-After-aware backoff UX, honest quota-window messaging. WARP pool deleted from scope. Revisit egress when quota keying changes.

---

## 5. Decision tree (Gate 3 outcomes -> plan)

| Gate 3 result | Action |
|---|---|
| v4-change converts 429->200 reliably | Plan A-M3 pool, egress_family=ipv4; if Gate2 v4 distinct-rate <90%: spare-identity pool + re-check rotation economics (~10-40/hr). Plan B loses simplicity claim (sidecar restart same registration may not mint new v4) |
| v6-change only converts | Plan A-M3 as-is (cheapest case: 50/50 distinct v6 measured); Plan B M2 rotation-sufficient but foreground-only — serve gap keeps A the product |
| session-ID-only converts | C3 pivot: plugin mints canonical ses_ IDs (acceptance UNVERIFIED until Gate 3 tests plugin-minted vs genuine); WARP pool demoted optional |
| project-header-only converts | HMAC plugin ON (§2.6, daemon owns atomic salt writes on rotate); C2 header-rewrite only if plugin mutation impossible |
| Hard lock all axes (long Retry-After) | STOP/C3: no mode fixes account/workspace lock; plugin surfaces Retry-After, never rotate-loops |
| Bun-via-CONNECT fails same-round A/B (Gate B reversal) | C2 reverse proxy with uTLS Bun-clone; CONNECT abandoned |
| Interaction (e.g. v6 + session) | Keep both levers; plugin+daemon coordinate to avoid double-fire per 429 |

## 6. Phased roadmap

Phase 0 (hours): Gate 0 legacy tag + Gates 1-2 measurement (stock binaries, temp dirs, no repo changes).
Phase 1 (1 day?): Gate 3 attribution harness (Plan B TS harness doubles as vehicle). STOP/PIVOT decision here.
Phase 2: Build chosen plan (A preferred). Fork patches §2.2 -> pool/listener -> control -> plugin -> probe. Gates 4-5 (swap-under-stream 50 rotations; UDP-blocked H2 fallback).
Phase 3: Packaging/signing decision + GoReleaser + first-run docs; delete legacy tree from main (tag preserves it).
Phase 4: Gate 6 soak (24h) + campus-network field test (real shared Wi-Fi UDP behaviour decides default transport).

## 7. Open verification items (subagents outstanding at draft time)
1. USQUE code-level: RESOLVED (HEAD 6aa03fc9 fetched) — NewL4Proxy/DialContext exported, lazy dial, conn reuse, NO Close() (patch mandatory); --http2 REJECTED on l4-* (L3-only, distinct session kind); singleton confined to config/+cmd/ (api/internal clean), multi-session OK, multi-identity needs receiver fixes or bypass; tags>=v2 unusable as modules, pseudo-pin works; NO uTLS upstream (Gate-1-contingent); sidecar traps verified (0.0.0.0 default bind, port-0 undiscoverable, readiness!=tunnel-ready, no signal handling, exit-0 on Run failures). Fork: vendored nested module + ~60-100 line patch list in §2.2.
2. OpenCode v2: RESOLVED (verification report) — OPENCODE_CONFIG_CONTENT exists, v2 shape `providers.<id>.settings.baseURL`, merges after files; hook receives mapped `provider.free-limit` error (retry-after extraction UNVERIFIED); UA/free-tier gate TRUE in substance (#42500, sole-UA UNVERIFIED); DB 2,419 quota rows; corrected path table in C2 (anthropic /v1 TRUE, google suffix+query verbatim); Director XFF footgun TRUE. Gate 3 final matrix: axes fresh-v4 / fresh-v6 / fresh-session-id (plugin-minted ses_ acceptance UNVERIFIED) / project-only, family pinned+logged per row, retry-after captured via reverse-proxy or raw plugin event.
3. Wrapper-vs-daemon: RESOLVED — Plan A M3 hybrid default (daemon+pool, wrapper env for foreground, opt-in --service/--always-on), Plan B foreground-only-or-harness (Windows Job Object FFI unproven), loopback ruleset authority-only no-DNS (§2.4), stop-order invariant + stranded-env diagnostics (§2.5). All §7 items now resolved except Gate-measured unknowns (Gate 2 v4 rate, Gate 3 attribution, GPU idle lifetime, plugin Retry-After shape, ses_ mint acceptance).
Update this doc when they land; do not build Phase 2 until Gate 3 + item 1 resolve.

## 8. Sources (key)
PodNet#183 session egress; wgcf #64/#613/#626 fingerprint+429; luqman-v1 PR#2178 (CLI 2.5.1 measurements); 9Router PR#5235/#5218; loongphy V2 gates; ebouther unlimited-proxy gate docs; opencode2api fingerprint labs; bun#30381/PR#30385 + Bun 1.4/1.4.3/1.4.5 changelogs; bun#48008; opencode#37043/#17798/#42029(PENDING); USQUE/LightWarp/wgcf/sing-box/yawaflua repos+LICENSEs (fetched); local repo audit (bin/opencode-proxy, plugins/, windows/ line counts).