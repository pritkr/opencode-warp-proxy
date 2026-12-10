# OpenCode Fleet for Windows

Unattended, self-healing Windows install of the OpenCode WARP proxy stack:

- Cloudflare WARP in MASQUE proxy mode on `127.0.0.1:40000`
- Privoxy HTTP bridge on `127.0.0.1:8118`
- OpenCode service on `127.0.0.1:4096` with the proxy env applied
- `privacy-shield.js` plugin with automatic quota-failure recovery
- Scheduled-task supervisors plus a SYSTEM watchdog
- Optional OpenSSH Server, restricted to localhost, reached through Cloudflare Tunnel

Everything runs in the background. After the first elevated setup there are no UAC prompts and no windows to keep open.

## Requirements

- Windows 10/11, or Windows Server with **winget** (App Installer) available.
- An administrator account. The first run needs one UAC prompt.
- The target user must be logged in for the initial setup, because the OpenCode config and plugin live in that user's profile.
- Outbound internet access. No inbound ports are opened; the tunnel is outbound-only.

## Quick start

1. Copy the repository to the Windows machine.
2. Copy `windows\fleet.example.json` to `windows\fleet.json` and edit it:

```json
{
  "MachineName": "desktop-1",
  "OpenCodePort": 4096,
  "OpenCodeUser": "DESKTOP-EXAMPLE\\labuser",
  "EnableSsh": true,
  "EnableTunnel": false,
  "TunnelHostname": "",
  "SshHostname": "",
  "TunnelTokenFile": "",
  "WatchdogIntervalSeconds": 60
}
```

`OpenCodeUser` must be the account OpenCode runs as. `OpenCodeHome` is optional; it defaults to that user's profile.

3. Run an elevated PowerShell from the `windows` directory:

```powershell
powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1 -ConfigPath .\fleet.json
```

For a headless server that must start before anyone logs in:

```powershell
powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1 -ConfigPath .\fleet.json -RunAtStartup
```

`-RunAtStartup` prompts once for the Windows password so Task Scheduler can create the user's logon session. The script does not save the password; Windows stores it as a Task Scheduler credential.

The bootstrap is idempotent. Re-run it to repair packages, rewrite config, re-copy the payload, and refresh tasks that changed. Existing OpenCode auth and sessions are preserved. A re-run does not query winget for software that is already present, keeps an already-healthy WARP connection, does not reinstall cloudflared when its token is unchanged, does not restart OpenCode when its config and plugin are unchanged, and leaves an unchanged scheduled task (and its running supervisor) alone.

## How long it takes

Typical times on a working internet connection:

| Run | Typical | Slow case |
|---|---|---|
| First install, packages missing | 2-5 min | 6-15 min (slow downloads or OpenSSH servicing) |
| Re-run, nothing changed | 8-15 s | 25-40 s |
| Re-run after a plugin/config update | 20-35 s | 50-80 s |
| Reboot to a healthy stack | 20-40 s | 60-90 s |

The first run is still bounded by the winget downloads (roughly 300-400 MB), but the missing packages now download concurrently, the OpenSSH component installs in a hidden child during that same window, and the tunnel connector installs while WARP reconnects. Everything after that is process health checks, unchanged-file skips, and one end-to-end proxy probe.

### Concurrency and idempotence

- Up to four missing winget packages install at once (two on a 1-2 vCPU machine). Any package that does not land (MSI contention, source refresh) is retried sequentially, so the worst case is the old serial behavior.
- `Add-WindowsCapability` for OpenSSH runs in a hidden child process alongside winget; the SSH config step runs after the winget phase and retries inline if the background install failed.
- The cloudflared service install runs in a hidden child while WARP reconnects. A healthy, already-installed tunnel stays on the fast path.
- Scheduled tasks carry a definition hash in their description, and the hash includes the script content. An unchanged re-run neither stops nor re-registers them, so Privoxy, OpenCode, and the watchdog keep running through a repair run; a changed supervisor or watchdog script re-registers only that task so the new code actually takes over.
- Unchanged `service.json`, `privoxy.conf`, `sshd_config`, and `authorized_keys` are not rewritten, and their ACL work is skipped.
- Parallel winget output is written to `winget-<package>.out.log` / `.err.log`; the background SSH and tunnel logs are `ssh-install.*.log` and `bootstrap-tunnel.*.log`.
- Background waits are bounded: 15 minutes per winget package, 10 minutes for the OpenSSH component, and 5 minutes for the tunnel install. A stalled child is stopped and retried (winget retries sequentially), so bootstrap cannot hang forever unattended.
- The Privoxy and OpenCode supervisors back off on repeated crashes (5s doubling to 60s) and reset the delay after a run that stayed up, so a persistent startup failure cannot spin.

## What bootstrap does

1. Installs any missing package with winget: Git for Windows, Bun, Cloudflare WARP, Privoxy, OpenCode, and cloudflared when the tunnel is enabled. Missing packages are downloaded concurrently, with a sequential retry for any failure.
2. Writes `C:\ProgramData\OpenCodeFleet` with the payload, config, state, and logs.
3. Locks the fleet directory down with ACLs. The watchdog can restore `privacy-shield.js` and `opencode-proxy` if they are changed.
4. Configures WARP for proxy mode, port 40000, MASQUE with H2 fallback.
5. Writes `~\.config\opencode\privoxy.conf` and the OpenCode service proxy env.
6. Installs the plugin at `~\.config\opencode\plugins\privacy-shield.js`.
7. Registers three scheduled tasks:
   - `OpenCodeFleet Privoxy` - supervises Privoxy
   - `OpenCodeFleet OpenCode` - supervises `opencode serve --service`
   - `OpenCodeFleet Watchdog` - runs as SYSTEM, repairs WARP, Privoxy, OpenCode, the tunnel, SSH, and the protected files
8. Optionally installs OpenSSH Server, key-only, listening on `127.0.0.1` by default.
9. Runs `verify.ps1` and prints a pass/fail report.

## Rollout at 100 PCs: image once, personalize at first boot

For a lab, do not run the installer against 100 machines over the WAN. Build one
reference machine and multicast the image; first boot runs the offline
bootstrap and writes its result to a status share. The full decision matrix,
timings and alternatives are in [ROLLOUT-100.md](ROLLOUT-100.md).

### Reference machine

1. Install Windows, Git, Cloudflare WARP, Privoxy, cloudflared, OpenSSH Server,
   Bun and OpenCode, and create the lab user.
2. Copy the repository to `C:\ProgramData\OpenCodeFleet\seed\repo`.
3. Stage machine-wide `opencode.exe` and `bun.exe` in
   `C:\ProgramData\OpenCodeFleet\tools` and add that directory to the **system**
   `PATH`. The resolvers fall back to `Get-Command`, so the tools survive
   sysprep even though a per-user `~\.opencode\bin` and `~\.bun` do not.
4. Do **not** register WARP or create a tunnel token on the reference machine.
5. From an elevated PowerShell, register the first-boot task:

```powershell
powershell -ExecutionPolicy Bypass -File C:\ProgramData\OpenCodeFleet\seed\repo\windows\install-first-boot.ps1 `
  -User LAB\labuser `
  -ConfigShare \\fleet-seed\config `
  -StatusShare \\fleet-seed\status
```

The task runs as the lab user with highest privileges at logon. That user must
be a local administrator, or the task cannot run without UAC. The account must
exist after deployment: sysprep discards local accounts and profiles, so use a
domain account or create the local user from `unattend.xml` and register the
task from `FirstLogonCommands` (see [ROLLOUT-100.md](ROLLOUT-100.md)).

6. Edit `C:\ProgramData\OpenCodeFleet\first-boot\template.json` for lab
   defaults. Lowercase placeholders `{machine}`, `{sam}`, `{user}` and
   `{userhome}` are expanded on the target. Machine name, user and profile are
   always taken from the running PC, never from the reference machine.
   Relative `SshAuthorizedKeysFile` and `TunnelTokenFile` paths resolve from
   the template directory.
7. Run `sysprep /generalize /oobe /shutdown`, capture the image, and multicast
   it. FOG can assign each host name during deployment, so first boot does not
   need a rename-and-reboot cycle.

### First boot

`OpenCodeFleet First Boot` runs `first-boot.ps1`, which:

1. reads the deployed computer name;
2. applies an optional per-machine override from
   `\\fleet-seed\config\<PC>.json`, then writes
   `C:\ProgramData\OpenCodeFleet\config\fleet.json`;
3. runs `bootstrap.ps1 -ConfigPath ... -SkipWinget -SkipOpenCodeInstall`;
4. runs `verify.ps1 -Json`, writes `first-boot\ready.json`, and publishes
   `<PC>.json`, `<PC>.bootstrap.log` and `<PC>.verify.json` to the status share;
5. removes its task only after the status is written. A failed attempt stays
   registered and retries at the next logon, up to `-MaxAttempts` (default 3).
   `-ForceRetry` runs it now and resets the counter.

If sysprep or the deployment tool drops the task, register it from
`unattend.xml` at first logon instead (the repository is already in the image):

```xml
<FirstLogonCommands>
  <SynchronousCommand wcm:action="add">
    <Order>1</Order>
    <CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\OpenCodeFleet\seed\repo\windows\install-first-boot.ps1 -SkipCopy -User LAB\labuser -StatusShare \\fleet-seed\status -RunNow</CommandLine>
  </SynchronousCommand>
</FirstLogonCommands>
```

OpenCode authentication is not cloned. Use a dedicated lab account/API key from
the protected config share, or sign in once per user, then rotate it after the
rollout.

### Collect and repair

From the admin PC:

```powershell
powershell -ExecutionPolicy Bypass -File windows\collect-fleet-status.ps1 `
  -StatusShare \\fleet-seed\status `
  -ExpectedMachinesFile .\lab-pcs.txt `
  -OutFile .\fleet-status.csv
```

The collector prints a table and writes CSV. It exits 1 when any machine is
`failed`, `degraded`, `exhausted`, `stale`, `invalid` or missing, so it can run
as a scheduled check. `success` means bootstrap and verify both passed;
`degraded` means bootstrap passed but verification failed. Re-run
`first-boot.ps1 -ForceRetry` or `bootstrap.ps1` on those machines; both are
idempotent.

## Verify and operate

```powershell
# Health report
powershell -ExecutionPolicy Bypass -File C:\ProgramData\OpenCodeFleet\bin\verify.ps1

# Or use the proxy CLI from Git Bash
opencode-proxy status
opencode-proxy test
opencode-proxy reset
opencode-proxy off
opencode-proxy on
opencode-proxy model opencode/deepseek-v4.1-flash-free
```

`opencode-proxy test` probes the current WARP egress IP against the free models. `reset` rotates the WARP key, verifies quota, restarts OpenCode once, and writes `reset-result.json` for the plugin and watchdog.

To use a fixed upstream instead of WARP, run `opencode-proxy upstream socks5://host:port` (or `http://host:port`). The watchdog and `verify.ps1` then check reachability rather than `warp=on`, and a reset skips WARP key rotation because a fixed egress cannot rotate. Return to WARP with `opencode-proxy upstream warp`.

Logs are in `C:\ProgramData\OpenCodeFleet\logs`:

- `bootstrap.log`
- `watchdog.log`
- `opencode-supervisor.log`
- `privoxy-supervisor.log`

Task Scheduler history and `Get-ScheduledTaskInfo` show restart counters.

## Autostart model

- **Desktop / logged-in user (default):** tasks trigger at logon of the configured user. No password is stored.
- **Headless server (`-RunAtStartup`):** tasks trigger at system startup and run as the configured user with a stored Task Scheduler credential. This is the only supported way to start OpenCode before logon; OpenCode is not run as SYSTEM or as a service account.

The watchdog is always SYSTEM and always starts at boot, so it can repair the stack even when the user task cannot start.

## Remote access: Cloudflare Tunnel + Access

This is the recommended replacement for Tailscale on these machines. It uses
your own Cloudflare account and zone, needs no VPS, and opens no inbound
firewall ports. Keep personal account details (email address, zone name,
Zero Trust auth domain, tunnel IDs) out of this repository and out of any
documentation shown to fleet users; they are not needed to run the fleet.

### One-time account enablement

Enable Access once in your Cloudflare account, with:

- Zero Trust auth domain: `<your-team>.cloudflareaccess.com`
- Access application `OpenCode Fleet`, covering `oc-<machine>.<your-zone>`
  and `oc-ssh-<machine>.<your-zone>`
- Allow policy for your lab/admin identity (for example a lab admin group
  or Cloudflare's one-time PIN). Do not record a personal email address in
  shared docs or on fleet machines.

Add each new machine's web and SSH hostnames to that application (or create
a per-machine application). Keep hostnames one level below the zone, for
example `oc-<machine>.<your-zone>` and `oc-ssh-<machine>.<your-zone>`.
Cloudflare's Universal SSL certificate covers `<your-zone>` and
`*.<your-zone>`, not two-level names such as `machine.oc.<your-zone>`; those
fail the TLS handshake at the edge unless the zone has Advanced Certificate
Manager or Total TLS.

For a different Cloudflare account, Access must be enabled once. The API
returns `access.api.error.not_enabled` until then; either click **Enable
Access** in Zero Trust -> Settings, or create the organization via
`POST /accounts/{id}/access/organizations`. Then add an identity provider
(one-time PIN works without external setup) and create the application and
allow policy.

### Example deployment

| Machine | Tunnel | Web | SSH |
|---|---|---|---|
| desktop-1 | `oc-desktop-1` | `https://oc-desktop-1.<your-zone>` | `oc-ssh-desktop-1.<your-zone>` |

The tunnel, remote ingress, DNS records, and Access policy are provisioned
per deployment. The connector is installed by bootstrap. Keep each tunnel
token outside the repository on the admin machine (for example
`~/.config/opencode-fleet/<machine>.token`); copy it to the Windows machine
and pass `-TunnelTokenFile`.

### Per-machine tunnel

The tunnel helper writes to `C:\ProgramData\OpenCodeFleet` by default, so run it from an elevated PowerShell on a machine where `cloudflared tunnel login` has been completed (or with `CLOUDFLARE_API_TOKEN` set). It creates the tunnel, DNS routes, and token file:

```powershell
.\provision-tunnel.ps1 -Name oc-desktop-1 -Hostname oc-desktop-1.<your-zone> -SshHostname oc-ssh-desktop-1.<your-zone>
```

Or run the commands manually:

```bash
cloudflared tunnel create oc-desktop-1
cloudflared tunnel route dns oc-desktop-1 oc-desktop-1.<your-zone>
cloudflared tunnel route dns oc-desktop-1 oc-ssh-desktop-1.<your-zone>
cloudflared tunnel token oc-desktop-1
```

In Zero Trust -> Networks -> Tunnels -> `oc-desktop-1` -> Public Hostnames, add:

| Hostname | Service |
|---|---|
| `oc-desktop-1.<your-zone>` | `http://127.0.0.1:4096` |
| `oc-ssh-desktop-1.<your-zone>` | `ssh://127.0.0.1:22` |

Save the token to a protected file, then run bootstrap with it:

```powershell
.\bootstrap.ps1 -ConfigPath .\fleet.json -TunnelTokenFile C:\path\to\oc-desktop-1.token
```

or pass `-TunnelToken` directly. The token is copied to `C:\ProgramData\OpenCodeFleet\config\tunnel.token` with a private ACL. The watchdog reinstalls the cloudflared service from that token if the service disappears.

If you use Access for SSH, install `cloudflared` on the client and use a short-lived Access token:

```bash
cloudflared access ssh --hostname oc-ssh-desktop-1.<your-zone>
```

For browser access to OpenCode, the Access application protects `oc-desktop-1.<your-zone>` before the request reaches the tunnel.

If no token is supplied, bootstrap leaves the tunnel disabled and the local proxy stack still works. `EnableTunnel` stays in `fleet.json`, so a later run with a token can enable it without redoing the local setup.
## SSH details

`EnableSsh` installs the OpenSSH Server capability, sets `ListenAddress 127.0.0.1`, disables password authentication, and enables public-key authentication.

Put the public keys in a file and point `SshAuthorizedKeysFile` at it before bootstrap. Relative paths resolve next to `fleet.json`. The keys are installed in both:

- `~\.ssh\authorized_keys` for the user
- `C:\ProgramData\SSH\administrators_authorized_keys` when the user is an administrator

The firewall rule `OpenCodeFleet SSH` is created only when `SshListenAddress` is not `127.0.0.1`; it allows `LocalSubnet` only. The default localhost listener is reached through the tunnel.

## Security notes

- OpenCode, Privoxy, and the WARP SOCKS listener bind to loopback only.
- `C:\ProgramData\OpenCodeFleet` is owned by Administrators/SYSTEM and readable by Users; the tunnel token and runtime state are private.
- The plugin and `opencode-proxy` are restored from the protected payload by the watchdog. The payload is not writable by the user.
- No permanent inbound firewall rule is created for the tunnel.
- SSH is key-only. Remove `EnableSsh` or set it to `false` if the machine does not need it.
- The Windows password used for `-RunAtStartup` is never written to disk by these scripts. Task Scheduler stores it in the LSA credential store.

## Updating

Re-run bootstrap after changing `fleet.json` or pulling a new repository version. It re-copies the payload and only refreshes a scheduled task when its definition changed, so an unchanged run leaves the supervisors running. `-SkipWinget` remains available when winget must not be invoked at all:

```powershell
.\bootstrap.ps1 -ConfigPath .\fleet.json -SkipWinget
```

`-SkipOpenCodeInstall`, `-SkipRemoteAccess`, and `-NoSsh` are available for constrained machines.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

Useful switches:

- `-RemoveUserFiles` - removes the plugin, `opencode-proxy`, its `.cmd` wrapper, and `privoxy.conf`
- `-RemoveTunnel` - uninstalls the cloudflared service (otherwise it is left alone)
- `-RemoveSsh` - stops/disables `sshd` and restores the pre-fleet `sshd_config` backup
- `-KeepLogs` - copies logs to `C:\ProgramData\OpenCodeFleet-logs-<timestamp>` before removal

Packages installed by winget are left in place. The script prints the uninstall commands.

## Troubleshooting

**winget is missing.** Install App Installer from the Microsoft Store, or install the packages manually and re-run with `-SkipWinget`.

**WARP port 40000 is closed.** Run `warp-cli --accept-tos status` and `warp-cli --accept-tos settings`. The watchdog restarts the WARP service when it is stuck in "Connected" without a listener. A machine policy or VPN filter can block MASQUE; check `C:\ProgramData\OpenCodeFleet\logs\watchdog.log`.

**Privoxy task is running but 8118 is closed.** Check `privoxy-supervisor.log`. Another process may own 8118. The bootstrap disables an existing Privoxy Windows service to avoid the conflict; the fleet task owns the listener.

**OpenCode is unhealthy but the task is running.** The watchdog kills `opencode serve --service` and restarts the supervisor. If this repeats, run `opencode serve --service` manually from the user's Git Bash to see the startup error.

**Task Scheduler says the user task did not run.** The default tasks require the user to be logged in. Use `-RunAtStartup` on headless machines, and confirm the stored credential is still valid after a password change.

**Git Bash cannot be found, or reset never starts.** This bundle deliberately ignores a bare `bash.exe` on PATH when it is WSL; it needs Git for Windows. Install it with `winget install --id Git.Git -e`, then re-run bootstrap. The plugin reads the verified path from `state.json`.

**OpenCode has no auth on a new machine.** Run `opencode auth login` as the same user, then restart the `OpenCodeFleet OpenCode` task.

**`opencode-proxy` commands.** `status`, `test`, `on`, `off`, `reset`, `model`, and `guard` are supported on Windows without Python. The legacy `lists`, `resume`, and `titles` commands still embed Python and print a clear error unless `PYTHON_BIN` points at a native Python 3; they are not part of the Windows bundle, and the plugin performs auto-resume itself. Mutating commands (`on`, `off`, `upstream`, `model`, `test`, and `guard`) take the same lease as a reset, so a manual command cannot restart OpenCode in the middle of a rotation.

**Custom upstream reports a failed `warp=on` probe.** That is expected: `upstream.conf` selects a fixed egress, so WARP is not on the path. The watchdog and `verify.ps1` treat this as healthy when the proxy trace returns an IP. A reset cannot change a fixed upstream's IP; it reports incomplete when every free model is exhausted on that egress. Run `opencode-proxy upstream warp` to return to WARP.

**Validation before deployment.** From the repository root, `bash tests/state-machines.test.sh` exercises lock takeover, lease freshness, owner-only release, and WARP status parsing against the real functions, and `bun test tests/privacy-reset.test.js` covers reset-result freshness and cooldowns. `pwsh tests/first-boot.test.ps1` covers config merging, identity override, placeholders, retry policy, and atomic status writes, and `pwsh tests/collector.test.ps1` covers the status-share collector against fixtures. PowerShell files are parse-checked without executing them: `pwsh tests/parse-powershell.ps1` (pass `-Path <dir>` to check another tree).

## File layout

```
C:\ProgramData\OpenCodeFleet\
  bin\                 watchdog, supervisors, verify, uninstall, lib\common.ps1
  payload\             protected copies of opencode-proxy and privacy-shield.js
  config\fleet.json    resolved config
  config\tunnel.token  optional, private
  state.json           resolved executable paths and settings
  logs\
  first-boot\          template.json, settings.json, state.json, ready.json
  seed\repo\           staged repository used by install-first-boot.ps1
  tools\               optional machine-wide opencode.exe and bun.exe
```

User files:

```
%USERPROFILE%\.config\opencode\service.json
%USERPROFILE%\.config\opencode\privoxy.conf
%USERPROFILE%\.config\opencode\plugins\privacy-shield.js
%USERPROFILE%\.local\bin\opencode-proxy
%USERPROFILE%\.local\bin\opencode-proxy.cmd
```
