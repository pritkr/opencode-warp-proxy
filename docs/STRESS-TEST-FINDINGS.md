# Stress Test Findings, Bugs Fixed & Roadmap for ~100 Parallel Agents

Date: 2026-12-13

## 1. Current Robustness Assessment

| Workload | Current Robustness | Notes |
| --- | --- | --- |
| **1–2 normal OpenCode TUIs** | **High** | HTTP/2 keep-alive pinning, cross-realm resume races, `ECONNRESET` recovery, `resume_skip` lockouts, and `/32` ping-pong are all fixed. |
| **8–12 concurrent TUIs (~40–60 parallel agents)** | **Medium (upstream-constrained)** | The proxy/plugin mechanics hold up without duplicate prompt spam or deadlocks, but 2–3 real-world bottlenecks appear under heavy concurrency: (1) shared `old.closeConns()` induces `ECONNRESET` across innocent sessions, (2) Cloudflare WARP `DEL` only has two IPv6 `/32` blocks (`2a09:bac1` and `2a09:bac5`) + one pinned IPv4 (`104.28.231.142`), and (3) failed subagent `task` calls surface to the parent LLM before subagent auto-resume can help. |
| **~100 parallel agents** | **Not yet robust without multi-region egress + per-client tunnel isolation** | A single `DEL` MASQUE pool sharing one active egress cannot sustain ~100 parallel agents once OpenCode rate-limits `2a09:bac1::/32` and `2a09:bac5::/32`. |

---

## 2. Empirical Findings Observed Live

1. **Bun HTTP/2 Keep-Alive Connection Pinning:**
   - Bun `fetch()` keeps persistent HTTP/2 `CONNECT opencode.ai:443` tunnels open across requests.
   - Without closing `old`'s dialed `net.Conn`s on `Rotate`, `opencode-warp rotate` left existing OpenCode processes pinned to the old rate-limited IP (`2a09:bac5:4122:1aaa::2a8:25` before and after rotate).
2. **WARP `DEL` Egress Granularity:**
   - **IPv6:** Every new MASQUE session in `DEL` gets a distinct `/64` inside one of two `/32` blocks (`2a09:bac1::/32` or `2a09:bac5::/32`). Under sustained load, OpenCode rate-limits at `/32` (or `/40`) granularity — e.g. `2a09:bac1:3680`, `36a0`, `36c0`, `36e0` all returned `429` simultaneously while `2a09:bac5` returned `200 OK`, and eventually both `/32`s rate-limited while `direct` (`117.252.23.194`) still returned `200 OK`.
   - **IPv4:** `PreferIPv6: false` in `DEL` is pinned to a single IPv4 (`104.28.231.142`) across every session, so alternating IPv4 into the rotation pool caused 50% of rotations to land on an already-exhausted IPv4.
3. **OpenCode v2 Runtime Behavior:**
   - `opencode-native` attaches all normal TUI windows to a single shared background server (`ServerProcess`). Hot-reloading `opencode-warp-trigger.js` without restarting that server leaves zombie `for await (const ev of ctx.event.subscribe())` loops running in memory (observed 21x duplicate `resume_send` bursts on `run=7a641831`).
   - `opencode-native --standalone` runs a private server per window and does **not** inherit `service.json` proxy env vars; it requires `opencode-warp run -- opencode-native --standalone` or explicit `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`.
   - When a subagent hits `429` (`FreeUsageLimitError` / `AI.Error.QuotaExceeded`), OpenCode treats it as non-retryable, closes/fails the subagent's `task` tool call, and hands the error to the parent LLM—which then stops and asks the user instead of continuing.

---

## 3. Bugs Fixed & Verified (`31f3acc` .. `7bdc881`)

- **`31f3acc` (`internal/warp/warp.go`, `internal/warp/warp_test.go`):** Added `trackedConn` per `sessionState` and called `old.closeConns()` on `Rotate` so Bun's HTTP/2 pool immediately drops the retired tunnel and re-dials on the new egress.
- **`ef5d075` (`plugin/trigger.js`):** Serialized `claimResumeSlot` with an exclusive `.mtx` lock file (`O_CREAT|O_EXCL`) to eliminate cross-realm TOCTOU duplicate resumes; added `session.status` `{ type: "idle" }` handling for `recovery_ok`.
- **`fa68c5d` (`plugin/trigger.js`):** Added `TRANSIENT_RE` (`ECONNRESET` / `socket connection was closed unexpectedly`) auto-resume without triggering redundant rotations; gated `recovery_ok` on `sentAt > 500ms`.
- **`461da8c` & `df74702` (`internal/warp/warp.go`, `plugin/trigger.js`):** Fixed `egressDiffers` so IPv4 <-> IPv6 transitions count as distinct egress; shortened `directCooldownUntil` to `2m`; reset `st.count = 0` after `60s` inactivity to prevent permanent `count=4` blacklisting; removed pinned WARP IPv4 slots.
- **`e4b1eb0`, `bdf76d2`, `7bdc881` (`plugin/trigger.js`, `internal/control/control.go`, `internal/warp/warp.go`):** Lowered `RESUME_COOLDOWN_MS` to `500ms` with `pendingSend` gating so fast `~550ms` `429`s aren't swallowed by `resume_skip`; raised `DefaultCooldown` to `4s` and `DEBOUNCE_MS` to `4000ms`; removed redundant `retry-after-debounce` rotations and forced `/32` ping-pong; added a `60s` `/32` IPv6 prefix cooldown (`v6Cooldown`) on `Rotate`.

---

## 4. High-Impact Future Improvements for ~100 Parallel Agents

1. **Per-Client / Sticky Session Pool Instead of Global Single `p.current` Rotation (Highest Impact)**
   - *Problem today:* All 100 agents share one global `p.current`. When Agent #1 hits `429` and rotates, `old.closeConns()` severs `CONNECT` tunnels for all 99 other agents (`ECONNRESET`), and one agent's stale failure can rotate everyone off a clean IP.
   - *Solution:* Keep a warm pool of **N=4–8 active WARP sessions** simultaneously (e.g. round-robin or least-connections per `CONNECT` / per `Proxy-Authorization` username or client PID/port), and when a session gets `429`, **only drain/retire that specific session** (or rotate only the caller's bucket) instead of blowing away all 99 other agents' active SSE streams.
2. **Escape Single-Colo (`DEL`) Egress Ceiling via Multi-Upstream / Multi-Region Pool**
   - *Problem today:* All Cloudflare WARP MASQUE sessions on this machine exit via the nearest Anycast PoP (`DEL`), which only exposes two IPv6 `/32`s (`2a09:bac1`, `2a09:bac5`) and one pinned IPv4 (`104.28.231.142`). ~100 parallel agents exhaust `DEL` quickly.
   - *Solution:* Populate `OPENCODE_WARP_UPSTREAMS` with diverse non-`DEL` egresses (e.g., Tailscale exit nodes, WireGuard/SOCKS/HTTP endpoints in other regions, or secondary residential/VPS proxies) and weight/prefer healthy non-rate-limited slots with per-slot health/cooldown scoring.
3. **Graceful Subagent `429` Handling at the Parent Level**
   - *Problem today:* Resuming a failed child session (`ses_child`) does not re-attach its result to the parent's already-failed `task` tool call, so the parent LLM halts or asks the user.
   - *Solution:* Investigate OpenCode v2's `tool.execute.after` (or `session.hook` / system-prompt injection) to either retry failed `task` tool calls transparently after rotation, or only auto-resume root sessions (`!payload.parentID`) while letting the parent re-dispatch failed child tasks cleanly.
4. **Adaptive Cooldown & Dirty-Prefix Tracking**
   - Track `(prefix, model)` rate-limit timestamps in `warp.Pool` (or pass `model` / `reason` on `POST /rotate`) so strict models (`big-pickle`, `deepseek`) avoid prefixes that recently returned `429`, while less-strict models can still use them.
5. **Zero-Downtime Plugin Reload Guard**
   - Avoid hot-reload zombie `event.subscribe()` loops in long-running `opencode-native` servers by checking a monotonic generation token or PID-scoped lock/marker file so an older in-memory loop exits cleanly as soon as a newer version of `opencode-warp-trigger.js` loads.
