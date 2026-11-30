# Field Notes: Fixes, Regressions, and Known Issues

Practical record from a two-machine deployment on the same shared Wi-Fi:
a CachyOS laptop and a macOS desktop, both running the same proxy script and
plugin.

**Observed with:**

| Component | Version |
| :--- | :--- |
| OpenCode | `v2.4.2` |
| `warp-cli` | `2026.8.2115.0` |
| Privoxy | `4.2.0` |
| Linux | CachyOS, kernel `7.3.6` |
| macOS | `27.2.1` |

These notes describe behavior seen in the field, not guarantees. Each entry
lists the symptom, the actual root cause, the fix that was applied, and how to
verify it.

---

## Quick Index

| # | Symptom | Root cause | Status |
| :-- | :--- | :--- | :--- |
| 1 | Service traffic bypassed WARP after setup | Proxy env was set in the shell, not in the OpenCode service | Fixed |
| 2 | Fresh IP still rejected requests | Plugin generated invalid `ses_<64-hex>` session IDs | Fixed |
| 3 | `reset` reported exhausted quota while real runs worked | Curl-based quota probe did not match a real OpenCode request | Fixed |
| 4 | First probe after key rotation used the old IP | Privoxy kept persistent upstream connections to the old WARP tunnel | Fixed |
| 5 | Hand-patched plugin reverted after `rotate`/`reset` | `ensure_privacy_plugin` regenerated the plugin from an embedded copy | Fixed |
| 6 | Duplicate hooks and resume storms | Two plugin copies were auto-loaded, plus a legacy second supervisor | Fixed |
| 7 | `opencode service restart` leaves two `serve` processes | Upstream restart race in OpenCode `v2.4.2` | **Open** (workaround below) |
| 8 | Remote shell times out during `reset` | WARP/Privoxy renegotiation briefly interrupts the remote path | Operational note |
| 9 | `reset` reported all 8 IPs `EXHAUSTED` while other free models worked | Free-tier quota is per model **and** per IP; the probe hard-coded one exhausted model | Fixed |

---

## 1. Service Traffic Bypassed the Proxy

### Symptom

`opencode-proxy status` showed WARP and Privoxy healthy, but the OpenCode
background service still used the direct connection. Requests hit the shared
Wi-Fi IP and immediately returned the free-tier limit error.

### Root cause

The proxy variables had been exported in an interactive shell. The OpenCode
service is a separate long-running process and does not inherit those exports.
Its own configuration had no proxy environment at all.

### Fix

Write the proxy environment into the service configuration, then restart it:

```bash
opencode service set env HTTPS_PROXY "http://127.0.0.1:8118"
opencode service set env HTTP_PROXY  "http://127.0.0.1:8118"
opencode service set env ALL_PROXY   "http://127.0.0.1:8118"
opencode service set env NO_PROXY    "localhost,127.0.0.1,100.64.0.0/10,.ts.net"
opencode service unset env DO_NOT_TRACK
opencode service unset env OTEL_SDK_DISABLED
opencode service restart
```

`NO_PROXY` matters on machines reached over Tailscale/Rex: `100.64.0.0/10`
covers the Tailscale CGNAT range and `.ts.net` covers MagicDNS names. Without
it, management traffic can be sent through Privoxy and WARP.

### Verify

```bash
opencode service get
```

All three proxy variables must be present. Then confirm the service's egress is
the WARP address, not the direct one:

```bash
opencode-proxy status
```

`Direct IP` and `Proxy IP` must differ, and `WARP egress` must say `Confirmed`.

---

## 2. Invalid Session IDs Broke Otherwise-Healthy Requests

### Symptom

A freshly rotated WARP IP still failed. The proxy and quota probe looked
healthy from the outside, but model requests were rejected. Plugin logs showed
session headers shaped like `ses_` followed by a 64-character HMAC digest.

### Root cause

`deriveAnonymizedSessionId()` hashed the real session ID and prefixed the
result with `ses_`:

```js
// Old behavior (illustrative)
return `ses_${crypto.createHmac("sha256", salt).update(realSessionId).digest("hex")}`;
```

That is not a valid OpenCode session identifier. The free-tier gateway
validates the format of session headers, so anonymizing them this way made
every request look malformed.

### Fix

Keep the real session ID. The project ID is still anonymized, which is what
isolates quota buckets:

```js
function deriveAnonymizedSessionId(realSessionId /*, salt */) {
  // Keep the real session id: the free-tier gateway validates its format.
  return realSessionId;
}
```

The plugin still rewrites `x-opencode-project` with
`HMAC-SHA256(realProjectId, salt)` truncated to 40 hex characters. Only the
project identifier needs to rotate to get a new quota bucket; session IDs must
stay valid so the client and gateway can route the request.

### Verify

```bash
opencode-proxy test
```

Expected: `✓ ACTIVE (fresh quota verified)`.

In `~/.local/share/opencode/log/privacy-shield.log`, the sanitized headers
should contain a normal `ses_...` value, not a 64-hex digest.

---

## 3. The Quota Probe Lied

### Symptom

`opencode-proxy reset` sometimes declared the IP exhausted even though a real
`opencode run` succeeded moments later. The probe's answer did not reliably
match a real model call.

### Root cause

The earlier probe used `curl` against an OpenCode endpoint. A hand-built curl
request does not reproduce the real client's headers, body, streaming, or
retry behavior, so its answer was not a reliable signal for free-tier quota.

### Fix

`test_ip_quota` now performs an isolated, real OpenCode request:

```bash
XDG_CONFIG_HOME="$tmpdir/config" \
XDG_DATA_HOME="$tmpdir/data" \
HTTPS_PROXY="http://127.0.0.1:8118" \
HTTP_PROXY="http://127.0.0.1:8118" \
ALL_PROXY="http://127.0.0.1:8118" \
NO_PROXY="localhost,127.0.0.1" \
timeout 20 opencode run --standalone \
  -m opencode/deepseek-v4.1-flash-free "1+1"
```

Key properties:

- `--standalone` avoids attaching to the user's running service.
- Temporary `XDG_CONFIG_HOME` and `XDG_DATA_HOME` avoid touching the real
  session database or configuration.
- The temporary directory is removed afterwards.
- Exit code `0` means active, `1` means quota exhausted, `2` means a
  proxy/network failure (not a quota problem).

`reset` uses up to **8** probes. `rotate` uses up to **6**. `test` probes the
current IP once and does not rotate.

### Verify

```bash
opencode-proxy test
```

A network failure is reported separately from an exhausted quota, which makes
the next debugging step obvious.

---

## 4. Stale Privoxy Upstream After Key Rotation

### Symptom

Immediately after `warp-cli tunnel rotate-keys`, the first quota probe still
saw the old, exhausted egress IP. The new key was fine; the proxy was still
using the old path.

### Root cause

Privoxy keeps persistent upstream connections. Rotating WARP keys changes the
tunnel underneath it, but existing connections can continue to use the old
path until they are closed.

### Fix

Stop and restart Privoxy after every WARP key rotation, before probing:

```bash
trigger_key_rotation || true
sleep 0.5
stop_privoxy || true
start_privoxy >/dev/null 2>&1 || true
```

This is now done in:

- `rotate_ip`
- `ensure_unexhausted_ip` (before each retry)
- `reset_identity`

`ensure_unexhausted_ip` also waits for WARP traffic to flow before probing.

### Verify

```bash
opencode-proxy rotate
opencode-proxy status
```

The `Proxy IP` should change and `WARP egress` should remain `Confirmed`.
A retry should not be needed for the first probe.

---

## 5. The Plugin Silently Reverted on Every Rotation

### Symptom

A hand-maintained fix to `privacy-shield.js` disappeared after running
`opencode-proxy rotate` or `reset`. Previously fixed behavior could return
without warning.

### Root cause

`ensure_privacy_plugin` regenerated the plugin from an embedded copy on every
rotation. Any local fix was overwritten without warning.

### Fix

The function no longer writes the plugin. It only:

1. Ensures the plugin directory exists.
2. Removes duplicate copies from the other auto-loaded plugin directory.
3. Warns if the plugin is missing.

The plugin is deployed once by `install.sh` and is treated as
hand-maintained after that.

### Verify

```bash
shasum -a 256 ~/.config/opencode/plugins/privacy-shield.js   # macOS
sha256sum ~/.config/opencode/plugins/privacy-shield.js       # Linux
```

Run `opencode-proxy rotate` and confirm the hash does not change.

---

## 6. Duplicate Plugin Copies Caused Double Hooks

### Symptom

Duplicate hooks could sanitize the same request twice and send resume prompts
more often than the configured budget allowed. Logs showed repeated hook
activity for one session.

### Root cause

OpenCode auto-loads plugins from both locations:

- `~/.config/opencode/plugins/`
- `~/.opencode/plugins/`

A copy in each directory registers the same hooks twice. Separately,
`plugins/auto-resume.js` is a standalone supervisor that duplicates the
auto-resume logic already built into `privacy-shield.js`. Loading both creates
two supervisors competing over the same sessions.

### Fix

- Keep exactly one `privacy-shield.js`, in
  `~/.config/opencode/plugins/`.
- `install.sh` and `ensure_privacy_plugin` remove the stale copy from
  `~/.opencode/plugins/`.
- Do **not** install `plugins/auto-resume.js` alongside `privacy-shield.js`.
  The installer intentionally deploys only:
  - `privacy-shield.js`
  - `reset-in-background.sh`

The built-in supervisor is throttled to:

- `MAX_RESUMES_PER_WINDOW = 10`
- `RESUME_WINDOW_MS = 5 minutes`
- `MIN_MESSAGES_TO_RESUME = 6`
- `RESET_COOLDOWN_MS = 30 seconds`

### Verify

```bash
ls -la ~/.config/opencode/plugins/privacy-shield.js
ls -la ~/.opencode/plugins/privacy-shield.js 2>/dev/null   # should not exist
```

Only one copy should be present. The plugin log should show one sanitization
line per request and resume decisions within the 10-per-5-minute budget.

### Additional hardening from macOS field testing

Duplicate continuations were still observed after a service restart: OpenCode's
own restart recovery and the plugin watchdog both resumed the same thread, and
several loaded plugin contexts could each decide that no resume had been sent.
The current plugin and wrapper add:

- A 90-second per-session resume cooldown and a 10-minute quota-failure window.
- A per-session file lock so several plugin contexts cannot dispatch the same
  resume.
- Cleanup of previous interval timers on plugin reload.
- The watchdog only handles recent quota failures; ordinary restart/network
  recovery is left to OpenCode.
- The detached wrapper resumes the thread after a reset, but only after the
  service is healthy and after checking that OpenCode did not already resume it.
- Stale reset/probe locks and flags are recovered by age/PID instead of
  blocking recovery forever.

Verify with:

```bash
shasum -a 256 ~/.config/opencode/plugins/privacy-shield.js \
              ~/.config/opencode/plugins/reset-in-background.sh
```

Both machines should show the same hashes as `plugins/` in this repository.

---

## 7. `opencode service restart` Leaves a Duplicate `serve` Process

> **Status: open upstream behavior in OpenCode `v2.4.2`.** The proxy script
> works around it only when `service restart` returns a non-zero exit code.

### Symptom

`opencode service restart` returns success, but two `opencode serve --service`
processes are running. Only one owns the listening port. The next restart can
then fail with:

```text
Managed service port 49374 on 0.0.0.0 is already in use by another process.
```

TUI clients may also log:

```text
event stream disconnected ... ECONNRESET
```

### Evidence

On macOS, immediately after a successful restart:

```text
BEFORE: 89832  opencode serve --service
AFTER:  90104  opencode serve --service
        90105  opencode serve --service
PORT:   90104 is listening on *:49374
```

On Linux, the service log recorded the failure at
`2026-11-29T17:06:14.664Z`:

```text
level=ERROR message="cli process failed"
cause="... Managed service port 49374 on 0.0.0.0 is already in use ..."
args="[\"serve\",\"--service\"]"
```

The service stayed reachable in both cases, but the duplicate process makes
the next restart unreliable.

### Why the script does not catch it

The current fallback is:

```bash
opencode service restart >/dev/null 2>&1 || pkill -f "opencode serve"
```

Because the duplicate restart still exits `0`, the `pkill` fallback never runs.

### Workaround

Stop the service, wait for the port to be released, remove any leftover
`serve` process, then start it again. Do this when no TUI work is running,
because restarting disconnects clients.

```bash
opencode service stop

# Wait for the port to be released (up to ~5 seconds).
for i in $(seq 1 20); do
  if ! lsof -nP -iTCP:49374 -sTCP:LISTEN >/dev/null 2>&1; then break; fi
  sleep 0.25
done

# Only if a stale process still holds the port:
lsof -nP -iTCP:49374 -sTCP:LISTEN
pkill -f "opencode serve --service"

opencode service start

# Expect exactly one listener and one service process.
lsof -nP -iTCP:49374 -sTCP:LISTEN
ps -eo pid,command | grep "opencode serve --service" | grep -v grep
```

On Linux, replace `lsof` with:

```bash
ss -tlnp | grep 49374
```

### Proposed hardening (not yet in the script)

Replace the single `service restart` call with a verified restart:

1. `opencode service stop`
2. Wait until the service port is free.
3. Kill a leftover `serve` process only if the port is still held.
4. `opencode service start`
5. Assert exactly one listener.

Until that lands, `reset` can leave a duplicate process even though the reset
itself succeeds. Run the workaround above after a reset if the next restart
reports a port conflict.

---

## 8. Remote Shell Times Out During Reset

### Symptom

A remote command driving `opencode-proxy reset` timed out while WARP keys and
Privoxy were being renegotiated. The remote agent itself stayed alive, and the
LAN fallback remained reachable.

### Root cause

Key rotation and the Privoxy restart briefly interrupt the network path. A
remote shell that is sensitive to a few seconds of packet loss can drop even
though the reset is still running correctly.

### Operational guidance

- Run long resets in the background and reconnect to check the result:

  ```bash
  nohup opencode-proxy reset > /tmp/opencode-reset.log 2>&1 &
  ```

- Prefer a LAN path for remote administration when possible.
- Do not kill the remote agent because the command timed out. Reconnect and
  run `opencode-proxy status`; the reset may have completed.
- `reset` truncates `opencode.log`, so copy any evidence you need **before**
  reproducing a failure.

---

## 9. One Exhausted Model Made Every IP Look Exhausted

### Symptom

On the macOS machine, `opencode-proxy reset` rotated through 8 distinct WARP
IPs and reported each one `EXHAUSTED`. At the same time, real requests through
the same WARP tunnel worked with other free models. Both machines were on the
same Wi-Fi and used the same script and plugin.

### Root cause

The free tier enforces quota **per model as well as per egress IP**. The quota
probe was hard-coded to `opencode/deepseek-v4.1-flash-free`:

```bash
timeout 20 opencode run --standalone -m opencode/deepseek-v4.1-flash-free "1+1"
```

When that model's daily bucket was empty, the probe returned `Free usage limit
reached` on every IP — including IPs where `flint-40b-free`, `beam-free`,
`hy4-flash-free`, and `nemotron-3.5-lightning-free` still had quota. The reset
loop interpreted that as regional IP exhaustion and burned all 8 rotations.

The same error also appeared on a **direct** (non-WARP) connection, proving the
tunnel was healthy and the failure was model-specific.

### Fix

`test_ip_quota` now walks a probe list instead of a single model:

1. `$OPENCODE_PROBE_MODEL`, if set.
2. The model from the active `opencode.json`/`opencode.jsonc`.
3. Known free models: `deepseek-v4.1-flash-free`, `flint-40b-free`,
   `beam-free`, `hy4-flash-free`, `nemotron-3.5-lightning-free`.

An IP is considered exhausted only when **all** probed models return a quota
error. If any model succeeds, `reset` reports the model it verified with and
prints a hint to switch the configured model. The new `opencode-proxy model`
command updates `model`, `agents.build.model`, and `agents.title.model` and
restarts the service so the switch takes effect.

### Verify

```bash
opencode-proxy model                       # show configured model and probe order
opencode-proxy test                        # prints the model that passed
opencode-proxy model opencode/flint-40b-free
opencode run "Reply with exactly: OK"
```

Expected probe output:

```text
[1/1] Probing IP 2a09:... ... ✓ ACTIVE (fresh quota verified with opencode/flint-40b-free)
```

If `test` reports all probed models exhausted on every rotated IP, it is a
genuine IP-level exhaustion (or every selected model's bucket is empty). Wait
for the free daily reset or use a different upstream.

---

## Regression Guards

Before shipping a change, confirm:

- [ ] Only one `privacy-shield.js` exists, in `~/.config/opencode/plugins/`.
- [ ] `opencode-proxy rotate` does not modify the plugin file.
- [ ] `opencode-proxy test` performs a real `opencode run --standalone`, not
      a curl request.
- [ ] A quota error from one free model does not mark the IP exhausted while
      another free model still works.
- [ ] `opencode-proxy model <name>` updates top-level, build, and title models.
- [ ] Privoxy is restarted after every WARP key rotation.
- [ ] `opencode service get` still contains all three proxy variables.
- [ ] `NO_PROXY` still includes `100.64.0.0/10` and `.ts.net` if Tailscale is
      used.
- [ ] Exactly one `opencode serve --service` process is listening after a
      restart.
- [ ] Session headers remain valid `ses_...` IDs; only project IDs are hashed.
