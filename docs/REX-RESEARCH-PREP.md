# Rex Remote Access — Deep Research & Prep

> Researched 2026-12-11 against the installed Rex CLI/docs
> (superlogical.com/rex), the live Cloudflare account, and Samsung itself.
> Goal: Rex everywhere, anywhere, very fast, with **no personal identifiers**
> (no account email, no personal zone/tailnet/device names in Rex host
> labels, configs, logs presented to users, or docs).
> Companion: `FUTURE-SETUP.md` (direction), `architecture.html` (overview).

## TL;DR recommendation

Make **SSH-transported Rex** the primary anywhere path, and retire
Tailscale-Rex to break-glass:

- LAN: `rex -S ssh://<asset>@<lan-ip>` — direct, fastest, caller identified
  by SSH key/OS user (no email anywhere).
- Anywhere: `cloudflared access tcp` (Access **service token**) opens a
  local listener on the Mac → SSH through the tunnel → Rex. Same identified
  path, no email principal, works from any network.
- Fallback if SSH-Rex stalls: Rex plain-HTTP extra listener bound to
  loopback (`--allow-anonymous`) reachable *only* through the tunnel +
  service-token-only Access app. Faster to stand up, weaker identity story.
- Tailscale built-in Rex stays only until the above pass their gates.

Blocking prerequisite for both: Windows OpenSSH Server must finish
installing (currently `InstallPending`, CBS + Windows Update both flagged
reboot-required on Samsung). That needs one reboot with a human present to
sign in afterwards.

## How Rex remote access actually works (vendor docs, verified)

Every Rex server is a single-account server on Windows (no shared/login
server modes — those are Linux/FreeBSD only). Caller identification depends
on the listener/transport:

| Listener / transport | Identifies callers? | Identity shown | Fit for us |
|---|---|---|---|
| SSH (`ssh://…` endpoint; Rex launched over SSH) | **Yes** | SSH/OS account (lab key) | **Primary** — LAN + tunnel both work, no email |
| Built-in Tailscale (`--tailscale`) | Yes | Tailnet login (email) | Current Samsung mode; break-glass only |
| Tailscale Serve / tailnet address | Yes | Tailnet login (email) | Same problem as above |
| Plain HTTP (`--extra-listen http://…:7297`) | No (`--allow-anonymous` required; full access) | `anonymous` | Fallback behind Access only |
| Another VPN / tunnelled TCP | No (anonymous) | `anonymous` | Same fallback story |

Verified locally: the Rex CLI binary contains **no** `CF-Access-*` header /
service-token support, so `rex -S https://rex-<asset>.<lab-zone>` can never
authenticate to an Access-protected hostname by itself. The Access token
must be presented by `cloudflared access tcp` in front of a local listener
(env/flags: `--service-token-id/--service-token-secret`,
`TUNNEL_SERVICE_TOKEN_ID`/`TUNNEL_SERVICE_TOKEN_SECRET`, or repeatable
`--header`). There is a known upstream quirk where service-token auth via
`access tcp` differs from browser login (token vs client-id/secret headers)
— pin a recent cloudflared and prove it in the gate below before trusting it.

Server install facts (Windows): `rex server install` creates a boot service
running as your account (admin + your Windows password stored with the
service); `--user` needs no admin and starts at sign-in via a user registry
key. The Samsung machine instead runs Rex from a scheduled task
(`server run --tailscale --tailscale-hostname rex`, principal S4U +
HighestAvailable, triggers Boot + Logon + Time, restart-on-failure ×999) —
empirically excellent for unattended boot *without* interactive logon.
Replicating that task shape is the lab-image pattern (see below); do not
switch Samsung to service/user mode mid-flight.

## Samsung today (empirical, this week)

- Rex Server v1.0.1, `rex.exe server run --tailscale --tailscale-hostname rex`
  — named-pipe listener only; **no TCP listener**. Cloudflare ingress to a
  Rex port therefore cannot work until an extra listener exists.
- Built-in Tailscale node (embedded tsnet state under `%LOCALAPPDATA%\rex`),
  not the system Tailscale CLI (not on PATH in panes; Rex dir also not in
  PATH — relevant for SSH transport, below).
- Per-machine state that must **never** be cloned: `%LOCALAPPDATA%\rex\`
  contains `host-id`, `tsnet/`, `servers/`, logs. Clone those into a golden
  image and 100 PCs would share one Rex host identity + one tailnet node.
  Image rule: Rex may be *installed* on the reference machine but must never
  be *run* there; or delete that whole state dir before capture and let
  first boot mint fresh identity.
- Fleet state: OpenCode/WARP/Privoxy/cloudflared all installed and verified
  (23/23 checks); tunnel healthy. Only OpenSSH is pending.

## Cloudflare today (verified via API)

- Tunnels: `oc-<asset>` healthy (Samsung fleet: OpenCode + SSH ingress);
  `rex` healthy but its connector runs on the **Mac** (→ Mac Rex :7297) —
  it does not reach Samsung; one further unrelated tunnel is also healthy.
- Access: exactly one app (`OpenCode Fleet`, Samsung web hostname).
  **Zero service tokens exist.** Tier-2 anywhere Rex needs: one service
  token for the Mac CLI + a service-token-only policy on a new Rex app
  (or the SSH hostname app). Browser/email policies must not be the only
  gate for machine access, and no personal email belongs in policy names
  shown to anyone.

## OpenSSH `InstallPending` — the reboot gate

`Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0` returned
success-shaped output but the capability sits in `InstallPending` with
CBS `RebootPending` and WU `RebootRequired` both true; `sshd.exe` absent.
This is a servicing-staged install: it completes across the reboot, not by
retrying DISM harder. Sequence (human present):

1. Reboot Samsung, sign in as the fleet user.
2. Confirm `Get-WindowsCapability …OpenSSH.Server…` = `Installed` and
   `C:\Windows\System32\OpenSSH\sshd.exe` exists.
3. Re-run `bootstrap.ps1` (idempotent, ~20s warm) *without* `-NoSsh`:
   `Enable-FleetSsh` registers/starts `sshd`, host keys, firewall,
   authorized_keys (lab admin key), loopback listen.
4. Verify: local `ssh` to Samsung + SSH-over-tunnel (`cloudflared access
   ssh` pattern in `windows/README.md`), then `verify.ps1` shows SSH PASS.

Do not reboot unattended until step 1's human is planned: pre-logon, the
logon-triggered OpenCode/Privoxy tasks wait for sign-in (watchdog, WARP,
cloudflared, and the S4U Rex task do start at boot).

## Prepared proof sequence (run in this order, each is a gate)

### Gate 0 — prerequisites (Mac, already true)
- `rex hosts check` — Samsung reachable via current Tailscale path (control
  channel for everything below; keep it until Gate 3 passes).

### Gate 1 — SSH transport on the LAN (fastest, do first)
On Samsung (Rex pane, elevated):
```powershell
# Rex must be launchable over SSH: add its dir to the *system* PATH
[Environment]::SetEnvironmentVariable('Path',
  [Environment]::GetEnvironmentVariable('Path','Machine') + ';C:\Program Files\Rex Server','Machine')
```
After the OpenSSH gate above, from the Mac:
```bash
rex hosts add lab-001 ssh://<fleet-user>@<samsung-lan-ip>
rex -S lab-001 whoami --json   # GATE: principal has no '@'; reachable < ~1s on LAN
time (for i in 1 2 3 4 5; do rex -S lab-001 whoami >/dev/null; done)  # latency baseline
```

### Gate 2 — anywhere SSH Rex via Cloudflare (the money gate)
Cloudflare side (API/dashboard): create service token `rex-cli-mac`;
new Access app for `rex-<asset>.<lab-zone>` (or tunnel TCP routing to the
SSH port) with **service-token-only** allow policy; add wildcard/TCP route
on the Samsung tunnel to `ssh://127.0.0.1:22` (SSH ingress already exists
for the `oc-ssh-…` hostname — reuse that hostname for the `access tcp`
listener instead of inventing a new one where possible).
Mac side:
```bash
TUNNEL_SERVICE_TOKEN_ID=… TUNNEL_SERVICE_TOKEN_SECRET=… \
  cloudflared access tcp --hostname oc-ssh-<asset>.<lab-zone> --url localhost:7298
rex hosts add lab-001-anywhere ssh://<fleet-user>@localhost:7298   # (extra endpoint on same label)
rex -S lab-001-anywhere whoami --json  # GATE: works off-LAN/VPN-off, no '@' principal, wrong/absent token fails
```
Keep both endpoints on one label — Rex tries endpoints in turn, so LAN
failure falls through to the tunnel endpoint automatically.

### Gate 3 — retire Tailscale-Rex (only after Gates 1–2)
- Remove the Tailscale endpoint from the host label; keep the built-in
  node powered only as break-glass or turn it off
  (`rex -S <host> server tailscale off`) once SSH-Rex is proven.
- Audit `whoami` output on every path: no `@` anywhere.

### Fallback (only if Gate 1/2 SSH-Rex fails)
Add loopback HTTP listener: restart the Samsung server with
`--extra-listen http://127.0.0.1:7297 --allow-anonymous` (via the existing
task's action arguments, so it survives reboot), tunnel ingress
`rex-<asset>.<lab-zone> → http://127.0.0.1:7297`, service-token-only Access
app, Mac: `cloudflared access tcp … --url localhost:7297` +
`rex hosts add <asset>-cf localhost:7297`. Never expose listener 0.0.0.0.

## Lab image rules learned (for 100+)

1. Install Rex Server bits on the reference; **never run it there**, or wipe
   `%LOCALAPPDATA%\rex` (host-id/tsnet/servers) before sysprep capture.
2. First boot creates the `Rex Server` task in the observed shape
   (Boot+Logon triggers, S4U, Highest, restart-on-failure) under the
   `fleetops` account — no password prompt, starts pre-logon at boot.
3. Add Rex dir to system PATH (SSH transport) and stage `rex.exe`
   machine-wide alongside `tools\` (survives sysprep, unlike profile PATH).
4. `fleetops` auto-logon (unattend `AutoLogon` for the lab account only)
   exists solely to start the *logon* tasks (OpenCode/Privoxy) unattended;
   Rex/watchdog/WARP/cloudflared start at boot regardless. Minimal profile,
   no personal data (see FUTURE-SETUP.md).
5. Central Mac keeps one Rex host label per asset with ordered endpoints
   `[ssh://lan, ssh://tunnel-via-local-listener]`; daily ops stay central.

## Open risks to prove, not assume

- `cloudflared access tcp` + service-token quirk (above) — Gate 2 is the proof.
- SSH session PATH on Windows sshd (system PATH applies; verify `rex` resolves in a fresh ssh session, Gate 1).
- Rex task S4U under a brand-new `fleetops` account in a cloned image —
  include in the two-clone identity/latency test before fleetwide bake.
- Latency claim: measure, don't vibe. Record whoami wall-times per tier in
  the image test notes; LAN-direct must beat tunnel, tunnel must beat the
  old relay path, or the tier order is wrong.

## Execution log — prep done 2026-12-11 (this research round)

Done and verified:

- **Samsung machine PATH:** `C:\Program Files\Rex Server` added idempotently;
  fresh pane `where.exe rex` resolves. Reproduced by
  `windows/prepare-rex-remote.ps1` (report-only unless `-Apply`).
- **Access service token:** `rex-cli-mac` created (1-year expiry); secret
  lives only in `~/.cloudflared/rex-cli.env` on the admin Mac (mode 600).
- **Strict-auth lesson:** allow + service-token is rejected (error 12130) —
  service tokens require a `non_identity` (Service Auth) policy. Created
  `Rex CLI service token` (non_identity) and attached it at precedence 2 to
  the existing Fleet app (a separate SSH app creation 409s: both hostnames
  are already destinations of the one app; the Owner policy is preserved).
- **Token rotation:** the first secret was inadvertently printed by
  `cloudflared --help` (it displays env values as flag defaults) and was
  therefore treated as compromised: deleted, recreated, policy repointed,
  list verified to contain exactly one token. Rule: **never run any
  `cloudflared --help/-h` with token env vars sourced.**

Bearer test results (Mac → Samsung tunnel):

| Path | Result |
|---|---|
| Direct HTTPS with `CF-Access-Client-Id/Secret` headers | **200** (OpenCode UI) — token + policy + edge valid |
| `cloudflared access tcp` with token flags or `-H` headers (2026.12.0) | `websocket: bad handshake` |
| `cloudflared access ssh` with token env (2026.12.0) | `websocket: bad handshake` |
| `cloudflared access tcp` with isolated 2026.5.1 binary | `websocket: bad handshake` (downgrade is **not** a fix) |
| `scripts/cf-access-proxy.py` (loopback, header-injecting, raw relay) | **200** via plain HTTP to localhost — proven bearer for the Rex HTTP fallback |

Remaining gates, in order: (1) reboot-with-human → OpenSSH capability
completes → bootstrap SSH step → Gate 1 SSH-LAN Rex; (2) Gate 2 anywhere
via `access ssh` ProxyCommand or browser-login-cached `access tcp`, whichever
the rebooted machine proves; (3) optional Rex loopback HTTP listener
(`prepare-rex-remote.ps1 -Apply -ExtraHttpListen`) + proxy end-to-end Rex
test; (4) retire Tailscale-Rex endpoint.