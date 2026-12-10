# Future Setup: Direction, Vision, and Polish Plan

> Decisions locked from a grill-me session (2026-12-11). Deep-dive evidence and proof gates for Rex remote access: [`REX-RESEARCH-PREP.md`](REX-RESEARCH-PREP.md). This is the target
> every future change is measured against. If a change fights this document,
> either change the change or update this document — silently drifting is how
> the current accidental setup happened.

## Vision in one sentence

**One admin, one desk: a single central command center (the admin Mac) that
can reach, repair, update, and reboot every fleet PC in seconds — with no
per-PC bookmarks, no personal identifiers anywhere, and no human touching
the lab PCs after imaging.**

The 100+ PCs are cattle. The admin never "goes to" a PC to fix it by hand;
the fleet reports to the center, the center pushes fixes down, health gates
decide rollout, and Rex gives instant hands on any single machine when a
human brain is actually needed.

## Decisions locked (grill-me answers)

| Decision | Choice | Consequence |
|---|---|---|
| Audience | Just the admin (sole operator) | Private runbooks OK; still zero personal identifiers in anything a PC/user displays |
| Remote access | Rex + anywhere access, very fast, **no identifiers** | Rex is the primary remote-control plane; transport tiered by speed (below); personal email/zone/tailnet names never appear in configs, docs, UI, or host labels |
| Scope | Samsung first, then 100+ PCs (design for several hundred) | Polish on one real Windows PC first; nothing Samsung-specific may leak into the scalable design |
| Autonomy | Fully unattended | Watchdog/supervisors repair automatically; reboots and updates happen without a person in the lab, gated by health checks |
| Reboot / logon | Separate service user **only if needed**; auto-start after restart; minimal; no disturbance to the interactive user | See "Service user" below — fleet auto-logon account for lab images, current Samsung user undisturbed |
| OpenCode auth | Dedicated lab key per user | No personal token cloned into images; keys injected from the protected share at first boot, rotatable per user |
| Updates | Always latest | Fleet payload self-updates centrally — but health-gated (canary ring → auto-promote → auto-rollback), so "latest" never means "untested everywhere at once" |
| 90-day success | 100 PCs deployed + anywhere access + private + **centrally used** | Admin operates all 100 from the center; per-PC access is a diagnostic fallback, not the daily path |

## Target architecture

```
                        ┌── Central command center (admin Mac) ──┐
                        │  Rex app/CLI (all hosts, on demand)    │
                        │  Status collector + dashboard (CSV/API)│
                        │  Release watch (always-latest feed)    │
                        └───────┬───────────────┬────────────────┘
                   Rex on demand│               │ status + updates
              ┌─────────────────┘               └──────────────────┐
              ▼                                                    ▼
   ┌────────────────────┐                            ┌────────────────────┐
   │ Lab fleet (100+)   │  reports via status share  │  Lab fleet (100+)  │
   │  PC-001 … PC-100+  │◄────────────────────────── │  (same image)      │
   │  Rex Server (fast) │                            └────────────────────┘
   │  OpenCode+Privoxy  │
   │  +WARP, Watchdog   │   Each PC connects OUT to the center/tunnel.
   │  cloudflared       │   No inbound ports anywhere.
   └────────────────────┘
```

### Rex transport tiers (speed first, anywhere second, private always)

| Tier | Path | When | Notes |
|---|---|---|---|
| 1 — LAN direct | Admin Mac → PC's LAN IP `:7297` | Admin on lab network | Fastest possible; zero cloud. Default in the lab. |
| 2 — Cloudflare tunnel | Admin Mac → `rex-<asset>.<lab-zone>` → PC `127.0.0.1:7297` | Anywhere access | Access service token for CLI, browser login for app. Lab identity only — no email principal. This replaces the Tailscale-HTTPS Rex path as primary. |
| 3 — Tailscale (break-glass, retiring) | Existing Rex-over-Tailscale-HTTPS host entries | Only while migrating / if tiers 1–2 fail | Works today; being phased down because the peer principal exposes the account email in logs/UI and relay paths were flaky/slow. |

Rex host labels everywhere become asset tags (`rex-lab-001`, …), never
personal device names or personal tailnet names.

### Central operations (the daily path — not per-PC access)

1. **See everything:** status share collector evolved into one dashboard
   (table + CSV today; small local web/API view next) — healthy count,
   failures needing attention, last-report age. Exit-code contract stays.
2. **Touch one PC fast:** Rex spawn-to-any-host from the Mac in seconds
   (tiers above). This is diagnostics/repair, not daily use.
3. **Push to all:** always-latest payload pulled by each PC's watchdog from
   the release feed, hash-checked, ring-gated:
   `canary (3 PCs) → health check → fleetwide → auto-rollback on verify fail`.
4. **Reboot/repair all:** central command fans out via Rex host list or the
   pull agent; PCs report back to the dashboard. No walking the lab.

### Per-PC stack (unchanged core, polished)

```
User/session → OpenCode :4096 → Privoxy :8118 → WARP SOCKS5 :40000 → internet
                    ▲                    ▲
             privacy-shield      watchdog (SYSTEM, boot)
             plugin              supervisors (logon tasks)
             opencode-proxy CLI  cloudflared (service, boot)  SSH key-only :22*
   * SSH only where the pending capability install completes (reboot-gated).
```

## Service user: only if needed — yes, for lab images only

- **Samsung (now):** no new user. The current interactive user owns the
  per-user tools/config; adding accounts now would disturb a working setup.
  Auto-start after restart = SYSTEM services (watchdog, WARP, cloudflared)
  plus the existing user's logon tasks.
- **Lab image (later):** a dedicated, minimal `fleetops` auto-logon account
  baked into the image. It makes unattended reboot→logon→tasks deterministic
  on shared PCs and keeps student/ad-hoc sessions separate from the fleet
  session. Trade-off accepted consciously: auto-logon credentials live on
  the machine (mitigated by lab VLAN + ACLs + no personal data in that
  profile; OpenCode plugin/config are the only contents).

## Polish backlog (ordered, Samsung first)

1. **Finish Samsung SSH** — reboot (with a human present to sign in), let the
   pending OpenSSH capability complete, re-run bootstrap to enable/register
   `sshd`, verify SSH-over-tunnel. Proves the reboot story end-to-end.
2. **Rex-over-Cloudflare proof** — add `rex-<asset>` ingress on the Samsung
   tunnel to the local Rex port; measure latency/`whoami` from the Mac with
   an Access service token; compare vs Tailscale path. Gate: must be faster
   *and* show no email principal, or tier 2 stays browser-only.
3. **No-identifiers sweep** — Rex host labels, tunnel/token file names,
   Access app/policy display names, docs, and fleet UI all use lab asset
   tags + `<lab-zone>` placeholders. Audit: grep for `@`, personal zone,
   personal tailnet, personal machine/user names in repo *and* on-PC configs.
4. **Central dashboard v1** — collector output → one local page/API on the
   Mac (no new server on lab PCs). Include update-ring state and
   last-report age; keep the CLI/CSV contract.
5. **Always-latest pull agent** — watchdog-side release check (manifest +
   SHA-256), canary ring by asset tag, auto-rollback to previous payload on
   verify failure. This replaces "re-image to update".
6. **Lab image v2 (>100-ready)** — `fleetops` auto-logon user, Rex Server
   preinstalled (verify per-machine identity is generated, never cloned —
   test two clones), machine-wide tool staging, lab-key injection at first
   boot, first-boot task as today. Then canary 3 → 10 → rest.

## 90-day success checklist

- [ ] Samsung: reboot-proven (SSH + all tasks come back unattended), Rex fast via tier 1/2
- [ ] Central dashboard shows the whole fleet; admin repairs from the Mac only
- [ ] Always-latest payload flowing through canary rings with zero manual PC visits
- [ ] Lab image v2 deployed to 100 PCs (design headroom to several hundred)
- [ ] Identifiers audit clean: no personal email/zone/tailnet/user presented anywhere
- [ ] Failure drill passed: kill a service / corrupt a payload on a canary PC → watchdog + rollback recover it, dashboard reflects it

## Risks to watch (named, not hidden)

- **Rex identity cloning in images** — must prove each clone mints its own
  Rex host identity at first boot before baking Rex into the golden image.
- **Auto-logon security** — accepted for the lab VLAN/`fleetops` profile
  only; never on a machine carrying personal accounts/data.
- **Always-latest breakage** — health gates + rollback are not optional
  garnish; without them "always latest" at 100+ PCs is a fleet-wide outage
  waiting for a bad upstream release.
- **Access service-token rotation** — tier-2 Rex depends on token hygiene;
  rotating tokens centrally is part of the dashboard's job list.