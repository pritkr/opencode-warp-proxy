# Rolling out OpenCode Fleet to 100 lab PCs

The goal is the same stack on at least 100 machines, fast and unattended, with
per-machine identity and a way to recover a failed machine without redoing the
whole lab.

## Verdict

For 100 machines the installer is not the bottleneck. Windows and 100 separate
internet downloads are.

1. **Fastest and most robust: multicast a golden image, then personalize on
   first boot.** One image is sent once to all 100 machines; first boot runs the
   existing idempotent `bootstrap.ps1` with `-SkipWinget -SkipOpenCodeInstall`
   and a per-machine `fleet.json`.
2. **If reimaging is not allowed: use Action1 (free for 200 endpoints in 2026)
   or PDQ Deploy to push the same bootstrap**, with the installers pre-staged on
   a LAN share. Do not let 100 machines download the same 0.5 GB from the
   internet at once.
3. **Air-gapped / no agent: a small seed-and-pull rollout** (4-8 seed PCs, one
   LAN share, 16-24 concurrent targets). Do not build a PC-to-PC mesh.

The important principle is **pull, don't push**. Every machine pulls the same
versioned payload and runs the same idempotent bootstrap. No PC runs a bespoke
installer on another PC. That keeps one code path, one version and one set of
logs.

## Why not 100 per-PC installs

Approximate app payload per machine:

| Item | Size |
|---|---|
| Cloudflare WARP | 100-150 MB |
| Git for Windows | 60-70 MB |
| Bun | 90-110 MB |
| cloudflared | 40-60 MB |
| OpenCode CLI | 100-200 MB |
| Privoxy | 2 MB |
| **Total** | **~0.4-0.6 GB** |

100 machines = **40-60 GB of WAN traffic**, before Windows updates. At a
saturated 100 Mbps that is 55-80 minutes of pure download, and winget/GitHub
rate limits and retries make it worse. A single 1 Gbps LAN seed can serve the
same 50 GB in about 7 minutes, and multicast sends a 20 GB image to all 100
clients in one pass.

## Path A (recommended): image once, multicast to 100

### What you need

- A small always-on server on the lab VLAN. FOG Project 1.5.10 (2026 releases
  explicitly support Windows 11) or Clonezilla SE. Windows Server 2025 WDS still
  works, but Microsoft has deprecated WDS (including multicast) in the next
  Server release, so do not build a new workflow on it.
- PXE/DHCP on the lab VLAN, and IGMP snooping enabled on the switch for
  multicast.
- **Reimaging rights**: a Windows volume license, VL media and a KMS/MAK or ADBA
  key. OEM licences do not grant the right to deploy a custom image. If that is
  not available, use Path B.
- One hardware model per image. Mixed hardware needs driver injection or a
  post-deploy driver step.

### Build the reference machine

1. Install Windows 11, updates and the lab user.
2. Install Git, Cloudflare WARP, Privoxy, cloudflared, OpenSSH Server, Bun and
   OpenCode.
3. Copy the repository to `C:\ProgramData\OpenCodeFleet\seed\repo`.
4. Stage machine-wide copies of the two per-user tools:
   `C:\ProgramData\OpenCodeFleet\tools\opencode.exe` and `bun.exe`, and add that
   directory to the **system** `PATH`. `Resolve-FleetExecutable` falls back to
   `Get-Command`, so this makes both tools survive sysprep. A per-user
   `~\.opencode\bin` or `~\.bun` install is removed with the profile and is the
   usual reason a golden image "loses" OpenCode.
5. Do **not** register WARP or create tunnel tokens on the reference machine.
   Registration is per-device; first boot does it.
6. Register the first-boot task and write the lab template. From an elevated
   PowerShell:

   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\ProgramData\OpenCodeFleet\seed\repo\windows\install-first-boot.ps1 `
     -User LAB\labuser `
     -ConfigShare \\fleet-seed\config `
     -StatusShare \\fleet-seed\status
   ```

   The task runs as the lab user with **highest privileges** at logon. The user
   must be a local administrator, or the task cannot run without UAC. The account
   must exist **after** deployment: sysprep discards local accounts and profiles,
   so use a domain account such as `LAB\labuser`, or create the local user from
   `unattend.xml` and register the task with the `FirstLogonCommands` fallback
   below.
7. Edit `C:\ProgramData\OpenCodeFleet\first-boot\template.json` for lab
   defaults. Lowercase placeholders `{machine}`, `{sam}`, `{user}` and
   `{userhome}` are expanded on the target. Machine name, user and profile are
   always taken from the running PC, never from the reference machine.
   Relative `SshAuthorizedKeysFile` and `TunnelTokenFile` paths resolve from
   the template directory.
8. Run `sysprep /generalize /oobe /shutdown`, capture the image with FOG or
   Clonezilla, and multicast it to the lab. FOG can assign each host's name (and
   optionally join AD) during deployment, which avoids a rename-and-reboot step
   on first boot.

Expected: 20 GB image at 1 Gbps is about 3 minutes of wire time, 10-20 minutes
with disk and PXE overhead, for all 100 machines in one session. At 2.5-10 Gbps
it is minutes.

### First boot: personalize, do not reinstall

`install-first-boot.ps1` registers `OpenCodeFleet First Boot`. It runs as the
lab user at logon, with highest privileges, and calls `first-boot.ps1`, which:

1. reads the name FOG assigned at deploy time (or the current name);
2. optionally reads `\\fleet-seed\config\<PC>.json` as a per-machine
   override, then writes `C:\ProgramData\OpenCodeFleet\config\fleet.json`;
3. runs
   `bootstrap.ps1 -ConfigPath ... -SkipWinget -SkipOpenCodeInstall`;
4. runs `verify.ps1 -Json`, writes `first-boot\ready.json`, and publishes
   `<PC>.json`, `<PC>.bootstrap.log` and `<PC>.verify.json` to
   `\\fleet-seed\status`;
5. removes its task **after** the status is safely written. A failed attempt
   stays registered and retries at the next logon, up to `-MaxAttempts`
   (default 3). `-ForceRetry` runs it immediately and resets the counter.

If sysprep or the deployment tool drops the task, register it from
`unattend.xml` at first logon instead:

```xml
<FirstLogonCommands>
  <SynchronousCommand wcm:action="add">
    <Order>1</Order>
    <CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\OpenCodeFleet\seed\repo\windows\install-first-boot.ps1 -SkipCopy -User LAB\labuser -StatusShare \\fleet-seed\status -RunNow</CommandLine>
  </SynchronousCommand>
</FirstLogonCommands>
```

First boot needs no WAN downloads. WARP registration, the tunnel (if used),
service config and scheduled tasks all happen locally; the whole step is under
a couple of minutes per machine and runs on all 100 in parallel.

OpenCode authentication is separate. Do not clone a personal token. Use a
dedicated lab account/API key injected from the protected config share, or sign
in once per user, then rotate the credential after rollout.

### Verify and repair

- Collect the status share from the admin PC:

  ```powershell
  powershell -ExecutionPolicy Bypass -File windows\collect-fleet-status.ps1 `
    -StatusShare \\fleet-seed\status `
    -ExpectedMachinesFile .\lab-pcs.txt `
    -OutFile .\fleet-status.csv
  ```

  It exits 1 when any machine is `failed`, `degraded`, `exhausted`, `stale`,
  `invalid` or missing, so it can run as a scheduled check.
- `success` means bootstrap and verify both passed. `degraded` means bootstrap
  passed but verification failed; inspect `<PC>.verify.json`.
- Re-run `bootstrap.ps1` or `first-boot.ps1 -ForceRetry` on failures. Both are
  idempotent: unchanged files, tasks and config are skipped.
- Keep the image's tool versions pinned. Update the image quarterly, or push
  `opencode-proxy`/`privacy-shield.js` updates as a small pulled payload.

## Path B: no reimaging

Use an endpoint-management tool to run the same bootstrap. In 2026, **Action1
is free for the first 200 endpoints** with all features, which covers 100 lab
PCs at zero cost. PDQ Deploy is the polished LAN-push alternative (paid);
Intune/Autopilot is only worth it if the lab already has Entra ID and Intune
licences. Configuration Manager is overkill unless it is already deployed.

Package for the tool:

1. Package the repository with `install-first-boot.ps1`. Run it elevated on
   each endpoint; it stages the repo under `C:\ProgramData\OpenCodeFleet`,
   writes the template/settings, and registers the same first-boot task:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\windows\install-first-boot.ps1 `
     -User LAB\labuser -StatusShare \\fleet-seed\status -RunNow
   ```

2. Pre-stage the vendor installers and the OpenCode/Bun binaries on a LAN share
   (or in the tool's package store). Install them **before** bootstrap runs, or
   let the package install them with `-SkipWinget` off but with a local source.
3. Deploy as the lab user with highest privileges, in waves: canary 3, then 10,
   then the remaining 87.
4. Have each machine write its result to the same status share. The management
   tool should show failures; re-run the package on those.

Expected: 30-90 minutes for 100 machines once the payload is local, depending
on switch uplink and disk. The WAN is used only for WARP/OpenCode traffic, not
for 50 GB of installers.

## Path C: air-gapped seed-and-pull (no agent, no server)

Only choose this if Path A and Path B are impossible. It is the custom build.

- Pick 4-8 always-on lab PCs as seeds. Copy the 0.5 GB payload to each seed's
  read-only share (`\\seedN\FleetPayload`).
- The admin PC runs one WinRM command per target (16-24 concurrent), which:
  1. copies the payload from its assigned seed with `robocopy` or BITS;
  2. runs `install-first-boot.ps1 -SkipCopy -RunNow` (or registers the task and
     lets the next logon start it);
  3. writes the result to `\\seed1\status` through `first-boot.ps1`.
- Use one temporary local admin account (same password on the lab VLAN) or a
  domain service account. Remove or rotate it after rollout. Never expose WinRM
  outside the lab VLAN.
- If the admin PC's uplink saturates, add seeds; do not build a recursive mesh.
  A tree has more failure and credential states than the speed win is worth at
  100 machines.

Build effort: 1-2 days. Runtime: 30-60 minutes for 100 machines.

## The one thing imaging does not solve: OpenCode authentication

If OpenCode needs a login or API key per user, decide this before rollout. A
golden image cannot safely clone a personal refresh token onto 100 machines.
Use a dedicated lab account/API key injected from the protected config share, or
pre-seed the auth file only when every machine uses the same shared lab account.
Rotate that credential after the rollout, and keep it out of the image and out
of the status share.

## Remote access at 100: one gateway, not 100 tunnels

Per-PC Cloudflare tunnels are fine for a handful of machines. For the lab, put
**one tunnel on a gateway** that is on the lab VLAN:

```powershell
cloudflared tunnel create oc-lab
cloudflared tunnel route dns oc-lab oc-lab-gateway.<your-zone>
cloudflared tunnel route ip add 10.20.0.0/16 <tunnel-id>
```

The connector proxies TCP to the target LAN IP, so the gateway needs ordinary
L3 reachability to the lab subnet, not NAT or IP forwarding. Run a second
connector on a second gateway with the same tunnel token for HA; Cloudflare
balances connectors. Admin devices enroll in the same Zero Trust organization
and use the WARP client, then reach any PC at its LAN address through Access.
This removes per-PC token distribution and 100 DNS/app objects. Keep per-PC
tunnels only for machines that leave the lab.

Cloudflare allows up to 1,000 tunnels per account, so 100 is technically
possible, but one gateway is easier to audit, rotate and keep alive.

## Robustness rules

- One idempotent install path. The same `bootstrap.ps1` runs on every machine,
  imaged or pushed.
- Version the payload. A `version.json` plus a SHA-256 manifest lets a machine
  decide whether it is current.
- Canary first: 3 machines, then 10, then the rest.
- Every machine writes a result file to one share; the admin repairs only the
  failures.
- Per-machine identity is generated on the machine (name, WARP registration,
  tunnel token). Never clone a registered WARP client or a tunnel token.
- Temporary deployment credentials, least privilege, lab VLAN, no inbound WAN.
- Keep the image's Windows and tool versions current; re-image quarterly or push
  small updates through the pull path.

## Decision checklist

- Can the PCs be wiped and reimaged, and do you have volume licensing?
  -> Path A.
- Must the existing Windows installs stay?
  -> Path B (Action1/PDQ) with a local payload.
- Is the lab air-gapped or agent-free?
  -> Path C seed-and-pull.
- Do all 100 need remote access?
  -> one gateway tunnel; otherwise LAN only.

## References

- FOG Project 1.5.10 release notes (Windows 11 support):
  https://github.com/FOGProject/fogproject/blob/stable/Release%20Notes.MD
- Microsoft WDS deprecation notice (September 2026):
  https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/09/windows-deployment-services-deprecation-in-the-next-windows-server-release
- Action1 free edition (first 200 endpoints):
  https://www.action1.com/free-edition/
- Cloudflare Tunnel private network CIDR routes:
  https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/private-net/cloudflared/connect-cidr
- WinGet download (offline package acquisition):
  https://github.com/microsoft/winget-cli/blob/master/doc/specs/%23658%20-%20WinGet%20Download.md