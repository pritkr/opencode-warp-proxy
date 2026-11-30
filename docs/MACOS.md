# macOS Notes

macOS-specific setup and verification for the proxy. For the shared
operating model, see [OPERATIONS.md](OPERATIONS.md); for the history of fixes,
see [FIELD-NOTES.md](FIELD-NOTES.md).

**Observed with:**

| Component | Version |
| :--- | :--- |
| macOS | `27.2.1` |
| OpenCode | `v2.4.2` |
| `warp-cli` | `2026.8.2115.0` |
| Privoxy | `4.2.0` (Homebrew) |

The same script and plugin are used on Linux and macOS. Paths under the home
directory are identical; the differences are the package manager, the service
manager, and the port-inspection tools.

---

## Prerequisites

1. **Cloudflare WARP** installed and registered. Confirm the CLI is available:

   ```bash
   warp-cli --version
   warp-cli status
   ```

2. **Privoxy** installed with Homebrew:

   ```bash
   brew install privoxy
   privoxy --version
   ```

3. **OpenCode** installed and working:

   ```bash
   opencode --version
   opencode service status
   ```

The installer uses `brew install privoxy` automatically when Privoxy is
missing. It does not install the Cloudflare WARP application; install that
first and complete its registration.

---

## Install or Update

From a clone of this repository:

```bash
git pull
./install.sh
```

The installer:

- Copies `bin/opencode-proxy` to `~/.local/bin/opencode-proxy`.
- Symlinks it into `~/.opencode/bin/`.
- Deploys `privacy-shield.js` and `reset-in-background.sh` into
  `~/.config/opencode/plugins/`.
- Removes a duplicate `privacy-shield.js` from `~/.opencode/plugins/`.
- Runs `opencode-proxy on`, `reset`, and `titles`.

Because it runs `reset`, the installer rotates the WARP egress IP and the
telemetry salt. Do not run it in the middle of an interactive session.

To sync only the script and plugin without rotating, use the commands in
[OPERATIONS.md](OPERATIONS.md#script-and-plugin-only), then restart the
service with the safe procedure.

---

## The Service Does Not Inherit Your Shell

This is the most common macOS setup mistake. Exporting proxy variables in
Terminal affects only that shell. The OpenCode background service is a separate
process and keeps its own environment.

Set the variables in the service configuration:

```bash
opencode service set env HTTPS_PROXY "http://127.0.0.1:8118"
opencode service set env HTTP_PROXY  "http://127.0.0.1:8118"
opencode service set env ALL_PROXY   "http://127.0.0.1:8118"
opencode service set env NO_PROXY    "localhost,127.0.0.1,100.64.0.0/10,.ts.net"
opencode service unset env DO_NOT_TRACK
opencode service unset env OTEL_SDK_DISABLED
```

Then restart the service. On macOS, `opencode service` manages the background
server; you do not need to create a separate `launchd` job.

Verify:

```bash
opencode service get
```

All three proxy variables must appear. If they are missing, the service is
still using the direct connection even though `opencode-proxy status` may look
healthy.

---

## Privoxy on macOS

Homebrew can run Privoxy as a service with its package configuration. That
configuration does not forward to WARP. The proxy script handles this:

- It prefers its own config at `~/.config/opencode/privoxy.conf`.
- If port `8118` is already listening, it checks whether traffic actually
  reaches WARP.
- If the listener is using the package config, it stops that process and starts
  Privoxy with the WARP forwarder.

Check which process owns the port:

```bash
lsof -nP -iTCP:8118 -sTCP:LISTEN
ps -p <PID> -o pid,command
```

The command line should include `~/.config/opencode/privoxy.conf`. If it does
not, run:

```bash
opencode-proxy on
```

If Homebrew immediately restarts its own Privoxy and takes the port back:

```bash
brew services stop privoxy
opencode-proxy on
```

The script can run the Privoxy binary directly with the correct config, so the
Homebrew service is not required.

---

## WARP on macOS

WARP must be connected and in proxy mode:

```bash
warp-cli status
warp-cli settings | grep -i proxy
```

Expected:

```text
Status update: Connected
Network: healthy
Proxy mode: WarpProxy on port 40000
```

The script uses `warp-cli` in proxy mode rather than system-wide routing. This
keeps normal Mac traffic on the direct connection while OpenCode uses the
tunnel.

macOS can clean `/tmp`, including the WARP service socket. The script's
`guard` command touches the socket when it exists:

```bash
opencode-proxy guard
```

If the WARP proxy stops listening after sleep, logout, or a reboot, run:

```bash
opencode-proxy on
```

Check the listener:

```bash
lsof -nP -iTCP:40000 -sTCP:LISTEN
```

---

## Remote Access (Rex, Tailscale, SSH)

If you reach the Mac over Tailscale or Rex, keep management traffic out of the
proxy:

```text
NO_PROXY=localhost,127.0.0.1,100.64.0.0/10,.ts.net
```

- `100.64.0.0/10` covers the Tailscale CGNAT range.
- `.ts.net` covers MagicDNS names.

Without these entries, the service or TUI may try to send Tailscale traffic
through Privoxy and WARP, which breaks the remote path.

A `reset` briefly interrupts the network while WARP keys and Privoxy are
renegotiated. A remote command can time out even though the reset is still
running. Prefer a LAN path for long operations, or run the reset in the
background:

```bash
nohup opencode-proxy reset > /tmp/opencode-reset.log 2>&1 &
```

Reconnect and check `opencode-proxy status` before assuming the reset failed.

---

## Model Selection on the Mac

The Mac and laptop can share the Wi-Fi and the WARP setup while having
different free-model quota buckets. If `reset` reports every IP exhausted but
another free model works through the same tunnel, the problem is the model,
not the egress IP. See [Field Notes §9](FIELD-NOTES.md#9-one-exhausted-model-made-every-ip-look-exhausted).

```bash
opencode-proxy model                               # show configured model and probe order
opencode-proxy model opencode/flint-40b-free       # switch model, build agent, and title agent
opencode-proxy test
opencode run "Reply with exactly: OK"
```

The `model` command updates the top-level model, the build agent, and the
title agent, then restarts the service. Changing only the top-level model is
not enough: `opencode run` uses the build agent's model.

During field verification the CLI header sometimes still showed the previous
model name while the request succeeded. Treat the response and exit code as
the verification signal, not that label.

---

## Verification Checklist

```bash
# 1. Tunnel and identity
opencode-proxy status

# 2. Live quota probe
opencode-proxy test

# 3. Service environment
opencode service get

# 4. One listener on the service port
lsof -nP -iTCP:49374 -sTCP:LISTEN
ps -eo pid,command | grep "opencode serve --service" | grep -v grep

# 5. Plugin state
ls -la ~/.config/opencode/plugins/privacy-shield.js
ls -la ~/.opencode/plugins/privacy-shield.js 2>/dev/null   # should not exist
tail -20 ~/.local/share/opencode/log/privacy-shield.log
```

Expected:

- `WARP egress: Confirmed`
- `Proxy IP` different from `Direct IP`
- `✓ ACTIVE (fresh quota verified with opencode/<model>)`
- All three proxy variables in `opencode service get`
- Exactly one `opencode serve --service` process
- Only one `privacy-shield.js`, in `~/.config/opencode/plugins/`
- Normal `ses_...` session IDs in the plugin log

If the service port is held by a duplicate process, follow
[Safe Service Restart](OPERATIONS.md#safe-service-restart).

---

## File Locations

| Path | Purpose |
| :--- | :--- |
| `~/.local/bin/opencode-proxy` | Main CLI |
| `~/.opencode/bin/opencode-proxy` | Symlink to the CLI |
| `~/.config/opencode/plugins/privacy-shield.js` | Header sanitizer and supervisor |
| `~/.config/opencode/plugins/reset-in-background.sh` | Background reset wrapper |
| `~/.config/opencode/identity.json` | Rotation salt and client ID |
| `~/.config/opencode/privoxy.conf` | Privoxy WARP forwarder config |
| `~/.local/share/opencode/log/opencode.log` | Service log |
| `~/.local/share/opencode/log/privacy-shield.log` | Plugin log |

---

## Rollback to a Direct Connection

To stop using the proxy without uninstalling anything:

```bash
opencode-proxy off
```

This removes the proxy variables from the service configuration and restarts
the service. WARP and Privoxy may keep running; stop them separately if
desired:

```bash
brew services stop privoxy
warp-cli disconnect
```

To remove the plugin, delete
`~/.config/opencode/plugins/privacy-shield.js` and
`~/.config/opencode/plugins/reset-in-background.sh`, then restart the service.
Keep a backup if you may want to re-enable it later.
