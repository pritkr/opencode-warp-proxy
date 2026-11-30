# Operations & Verification

How to run, verify, and update the proxy on a machine that is already
installed. For the history behind these checks, see
[FIELD-NOTES.md](FIELD-NOTES.md). For macOS-specific notes, see
[MACOS.md](MACOS.md).

---

## At a Glance

| Item | Value |
| :--- | :--- |
| WARP proxy mode | `WarpProxy` on `127.0.0.1:40000` (MASQUE/SOCKS5) |
| Privoxy HTTP bridge | `127.0.0.1:8118` |
| OpenCode service port | `49374` in the observed deployment; confirm with `opencode service get` |
| Proxy variables | `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` = `http://127.0.0.1:8118` |
| Bypass list | `NO_PROXY=localhost,127.0.0.1,100.64.0.0/10,.ts.net` |
| Quota probe | Real `opencode run --standalone`, 20-second timeout, configured model plus free-model fallbacks |
| `reset` probes | Up to 8 IPs |
| `rotate` probes | Up to 6 IPs |

### Important Paths

| Path | Purpose |
| :--- | :--- |
| `~/.local/bin/opencode-proxy` | Main CLI (symlinked from `~/.opencode/bin/`) |
| `~/.config/opencode/plugins/privacy-shield.js` | Header sanitizer and auto-resume supervisor |
| `~/.config/opencode/plugins/reset-in-background.sh` | Lock-protected wrapper used to spawn `reset` |
| `~/.config/opencode/identity.json` | Rotation salt and client ID |
| `~/.config/opencode/privoxy.conf` | Privoxy config that forwards to WARP |
| `~/.local/share/opencode/log/opencode.log` | OpenCode service and client log |
| `~/.local/share/opencode/log/privacy-shield.log` | Plugin decisions and sanitized headers |
| `~/.local/share/opencode/log/auto-resume.log` | Only if the standalone `auto-resume.js` is used (not recommended) |

---

## What `reset` Does Now

`opencode-proxy reset` runs these steps in order:

1. **Acquire the reset lock.** Concurrent resets are refused, so a plugin-
   triggered reset and a manual reset do not fight over WARP.
2. **Repair the tunnel.** Ensure WARP is connected in proxy mode, Privoxy is
   listening, and traffic actually flows through WARP.
3. **Rotate the salt.** Write a fresh 16-byte random salt (32 hex characters)
   to `identity.json`. Local projects, worktrees, and session history are
   untouched.
4. **Clear stale state.** Remove old identity copies and truncate
   `opencode.log`. Remove `DO_NOT_TRACK` and `OTEL_SDK_DISABLED` from the
   service environment.
5. **Write the service proxy environment.** Set `HTTPS_PROXY`, `HTTP_PROXY`,
   `ALL_PROXY`, and `NO_PROXY` in the OpenCode service configuration.
6. **Rotate the WARP key.** Call `warp-cli tunnel rotate-keys`, then stop and
   restart Privoxy so it drops connections to the old tunnel.
7. **Probe until a clean IP is found.** Run the real quota probe against the
   configured model, then known free models as fallbacks. An IP is considered
   exhausted only when *all* probed models return a quota error. If so, rotate
   again and repeat, up to 8 attempts. Network failures are retried separately
   from quota failures.
8. **Restart the service.** Load the new environment and salt into the
   background service.
9. **Report the result.** If no clean IP could be verified, exit non-zero but
   leave WARP, Privoxy, and the service running with the fresh salt.

> [!NOTE]
> The probe happens **before** the service restart. This is intentional: the
> script verifies the tunnel independently, then hands the verified tunnel to
> the service.

> [!WARNING]
> `reset` truncates `opencode.log`. Save any log evidence before running it if
> you are debugging a failure.

---

## Verification After a Reset

Run all five checks. Do not rely on the reset output alone.

### 1. Tunnel and identity

```bash
opencode-proxy status
```

Expected:

- WARP: `Status update: Connected`, `Network: healthy`
- `Proxy mode: WarpProxy on port 40000`
- `Proxy listener: Running`
- Privoxy: `Running`, `WARP egress: Confirmed`
- `identity.json` contains a new `salt`
- `Direct IP` and `Proxy IP` are different

### 2. Live quota

```bash
opencode-proxy test
```

Expected:

```text
==> Testing current IP quota against OpenCode...
  [1/1] Probing IP 2a09:... ... ✓ ACTIVE (fresh quota verified with opencode/flint-40b-free)
```

Exit code `0` means active. Exit code `1` means the IP is exhausted. Exit code
`2` means the probe could not reach OpenCode through the proxy — that is a
network problem, not a quota problem.

### 3. Service environment

```bash
opencode service get
```

All three proxy variables must be present:

```json
"env": {
  "HTTPS_PROXY": "http://127.0.0.1:8118",
  "HTTP_PROXY": "http://127.0.0.1:8118",
  "ALL_PROXY": "http://127.0.0.1:8118",
  "NO_PROXY": "localhost,127.0.0.1,100.64.0.0/10,.ts.net"
}
```

### 4. Exactly one service listener

Linux:

```bash
ss -tlnp | grep 49374
ps -eo pid,command | grep "opencode serve --service" | grep -v grep
```

macOS:

```bash
lsof -nP -iTCP:49374 -sTCP:LISTEN
ps -eo pid,command | grep "opencode serve --service" | grep -v grep
```

Expected: one listening process. If two `serve` processes exist, see
[FIELD-NOTES.md section 7](FIELD-NOTES.md#7-opencode-service-restart-leaves-a-duplicate-serve-process)
and use the safe restart procedure below.

### 5. Plugin behavior

```bash
tail -20 ~/.local/share/opencode/log/privacy-shield.log
```

Expected:

- One `model.request sanitized headers` line per request.
- A normal `ses_...` session ID, not a 64-hex digest.
- `[reset] ...` lines only when a reset was actually requested.
- No repeated `[auto-resume]` dispatches beyond 10 per session per 5 minutes.
- No second resume inside 90 seconds for the same session.
- Only recent quota failures are resumed; restart/network recovery is left to OpenCode.

---

## Switching Models

Free-tier quota is enforced per model as well as per egress IP. A model can be
exhausted while other free models still work through the same tunnel. The
probe tries the configured model first and then these fallbacks:

```text
$OPENCODE_PROBE_MODEL (if set)
configured model from opencode.json / opencode.jsonc
opencode/deepseek-v4.1-flash-free
opencode/flint-40b-free
opencode/beam-free
opencode/hy4-flash-free
opencode/nemotron-3.5-lightning-free
```

Inspect and switch models:

```bash
opencode-proxy model                                 # show configured model and probe order
opencode-proxy model opencode/flint-40b-free         # switch model
opencode-proxy test                                  # verify the new model
```

`model <name>` updates `model`, `agents.build.model`, and `agents.title.model`
in the active config, saves a timestamped backup, and restarts the service.
This matters because `opencode run` uses the **build agent** model; changing
only the top-level `model` can still leave runs pinned to the old model.

To probe only one model without changing the client config:

```bash
OPENCODE_PROBE_MODEL=opencode/beam-free opencode-proxy test
```

> [!NOTE]
> The `reset` output names the model it verified with. If that differs from
> the configured model, it prints the exact `opencode-proxy model <name>`
> command to switch.

---

## Safe Service Restart

OpenCode `v2.4.2` can leave a duplicate `serve` process after
`opencode service restart`, which makes the next restart fail with a
port-in-use error. Use this procedure when the service must be restarted and
the duplicate-process bug matters:

```bash
opencode service stop

for i in $(seq 1 20); do
  lsof -nP -iTCP:49374 -sTCP:LISTEN >/dev/null 2>&1 || break
  sleep 0.25
done

# Only if a stale process still holds the port:
pkill -f "opencode serve --service"

opencode service start

lsof -nP -iTCP:49374 -sTCP:LISTEN
ps -eo pid,command | grep "opencode serve --service" | grep -v grep
```

On Linux, replace the `lsof` check with `ss -tlnp | grep 49374`.

> [!WARNING]
> Restarting the service disconnects TUI clients. Do it when no interactive
> work is in progress. `opencode-proxy reset` performs a restart itself, so a
> reset may also leave a duplicate process; check the listener count
> afterwards.

---

## Updating Both Machines

### Full installer

From a clone of this repository:

```bash
git pull
./install.sh
```

The installer deploys the CLI and plugin, enables the proxy, runs an initial
reset, and configures the title agent. Because it runs `reset`, it rotates the
egress IP and salt — do not run it in the middle of an active session.

### Script and plugin only

If you want to sync code without an immediate reset:

```bash
cp bin/opencode-proxy ~/.local/bin/opencode-proxy
chmod +x ~/.local/bin/opencode-proxy
ln -sf ~/.local/bin/opencode-proxy ~/.opencode/bin/opencode-proxy

cp plugins/privacy-shield.js ~/.config/opencode/plugins/privacy-shield.js
cp plugins/reset-in-background.sh ~/.config/opencode/plugins/reset-in-background.sh
chmod +x ~/.config/opencode/plugins/reset-in-background.sh
```

Then restart the service with the safe procedure above so the new plugin
loads.

### Verify that two machines match

```bash
sha256sum ~/.local/bin/opencode-proxy
sha256sum ~/.config/opencode/plugins/privacy-shield.js
```

Compare the hashes, not the file sizes. A whitespace-only change alters the
hash without changing behavior, but a size match alone does not prove the
files are identical.

### Do not copy these between machines

| File | Why |
| :--- | :--- |
| `identity.json` | Each machine should have its own salt and egress identity. Copying it correlates the two machines. |
| `service.json` | Contains machine-local port, hostname, and remote settings. |
| `opencode.db` | Local sessions, projects, and worktrees are not portable state for this purpose. |
| Logs | Machine-specific and truncated by `reset`. |

Sync the **script** and **plugin**; let each machine generate its own identity.

---

## Logs and What to Look For

### `~/.local/share/opencode/log/opencode.log`

| Pattern | Meaning |
| :--- | :--- |
| `Managed service port 49374 ... already in use` | Duplicate/stale `serve` process; see safe restart. |
| `event stream disconnected ... ECONNRESET` | Client lost the service during a restart; usually recovers. |
| `cli process failed` with `ServeError` | Service failed to bind; check the port holder. |
| `Free usage limit reached` | Quota exhausted for the model on the current egress IP; try `opencode-proxy model <name>` or `opencode-proxy reset`. |
| `ECONNREFUSED` for an MCP server | That MCP server is down; unrelated to the proxy. |

### `~/.local/share/opencode/log/privacy-shield.log`

| Pattern | Meaning |
| :--- | :--- |
| `model.request sanitized headers` | The plugin rewrote project/session headers. |
| `[reset] ... spawned ...` | A quota error triggered a background reset. |
| `[reset] ... already in progress` | The lock prevented a duplicate reset. |
| `[auto-resume] ... spent its 10-resume budget` | The supervisor is refusing to loop; a human should step in. |
| `[auto-resume] ... below 6 messages` | Short sessions are intentionally left alone. |

### WARP and Privoxy

```bash
warp-cli status
warp-cli settings | grep -i proxy
lsof -nP -iTCP:40000 -sTCP:LISTEN   # macOS
ss -tlnp | grep 40000               # Linux
lsof -nP -iTCP:8118 -sTCP:LISTEN    # macOS
ss -tlnp | grep 8118                # Linux
```

If WARP is connected but not in proxy mode, or port `40000` is not listening,
run:

```bash
opencode-proxy on
```

This reconfigures WARP, restarts Privoxy with the WARP forwarder, writes the
service environment, and restarts the service.

---

## Troubleshooting Decision Tree

1. **`status` says WARP is not connected.**
   - Run `warp-cli connect`, then `opencode-proxy on`.
   - If it still fails, check `warp-cli status` and the Cloudflare WARP app.

2. **Privoxy is running but `WARP egress` is not confirmed.**
   - Privoxy is probably running with its package default config, not
     `~/.config/opencode/privoxy.conf`.
   - Run `opencode-proxy on`. It validates whether port `8118` actually
     forwards to WARP and restarts Privoxy with the correct config if not.

3. **`test` exits `2` (network failure).**
   - Check WARP and Privoxy first. This is not a quota problem.
   - Confirm `Proxy IP` is reachable and differs from `Direct IP`.

4. **`test` exits `1` (quota exhausted).**
   - Check which models were probed. One exhausted model does not mean the IP
     is exhausted; switch with `opencode-proxy model <name>` if another free
     model passed.
   - Run `opencode-proxy reset` to rotate the key and probe up to 8 IPs.
   - If every probed model fails on all 8 IPs, the regional WARP pool is
     saturated (or all selected models' daily buckets are empty). Wait for the
     daily reset or use a different upstream.

5. **Requests fail even though `test` passes.**
   - Check the plugin log for malformed session IDs or duplicate hooks.
   - Confirm only one `privacy-shield.js` is installed.
   - Confirm the service environment is present with `opencode service get`.

6. **Service restart reports the port is in use.**
   - Follow [Safe Service Restart](#safe-service-restart).
   - Confirm exactly one `serve` process remains.

---

## Model Selection

Use the base free-tier model:

```bash
opencode run -m opencode/deepseek-v4.1-flash-free "Your prompt"
```

Do not use compute-heavy variants such as `#high` or `#max` on the free tier.
Those variants trigger a subscription requirement regardless of the egress IP,
which looks like a quota failure but is not one.
