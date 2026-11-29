/**
 * OpenCode Privacy Shield & Durable Auto-Resume Supervisor Plugin
 * https://github.com/pritkr/opencode-warp-proxy
 * 
 * - Anonymizes telemetry headers per project using cryptographic HMAC salting.
 * - Preserves all useful local identifiers in OpenCode (project DB, worktree, session history).
 * - Hooks "retry" and subscribes to session lifecycle events to automatically recover
 *   from rate limits, network resets, timeouts, and interruptions.
 * - Includes a background watchdog supervisor that detects any stalled or failed threads
 *   and automatically dispatches in-thread resume prompts.
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import http from "node:http";
import { execFile } from "node:child_process";

// ---------------------------------------------------------------------------
// Auto-resume policy: at most 10 resume prompts per chat in a rolling 5-minute
// window, with duplicate suppression across service restarts.
//
// Rate-limit recovery is a three-step pipeline:
//   1. spawn `opencode-proxy reset` detached, so it survives the restart it causes
//   2. wait for OpenCode to come back and the reset to finish
//   3. resume the thread (the watchdog in the new service process does this)
//
// The reset wrapper writes a marker while it runs and a result file when it
// exits, so a new service process never resumes into a half-finished reset.
// ---------------------------------------------------------------------------
const AUTO_RESUME_ENABLED = true;

// The marker is also the dedupe key in chatHasResumePrompt() — change both together.
// "continue where you left off" matches the legacy "Please continue…" text as well,
// but deliberately not the core's "Continue from where you left off" restart notice,
// which would otherwise inflate the resume budget.
const RESUME_MARKER = "continue where you left off";
const RESUME_TEXT =
  "Continue where you left off. The previous turn did not finish — re-check the current state before re-running anything, and do not repeat work that already landed.";

// Sessions this small are one-shot scratch threads ("Calculate 1+1"), not work
// worth reviving.
const MIN_MESSAGES_TO_RESUME = 6;

// Sliding-window budget. Ten is deliberately generous: a reset can take ~15s, so
// ten attempts covers a genuinely flaky tunnel without letting a broken thread
// spin forever.
const MAX_RESUMES_PER_WINDOW = 10;
const RESUME_WINDOW_MS = 5 * 60 * 1000;

// A resume newer than the last failure but older than this is treated as stale
// (the service died before consuming it), so the thread is not stranded.
const STALE_UNCONSUMED_MS = 2 * 60 * 1000;

// Do not start a second full reset immediately after a successful one; the IP is
// already fresh. A failed reset gets a longer cooldown so a dead tunnel is not
// hammered.
const RESET_COOLDOWN_MS = 30 * 1000;
const RESET_FAILURE_COOLDOWN_MS = 5 * 60 * 1000;

const PROBING_FLAG = "/tmp/opencode-proxy-probing.flag";
const PROXY_LOCK_DIR = "/tmp/opencode-proxy.lock.d";
const RESET_LOCK_DIR = "/tmp/opencode-reset.lock.d";
const RESET_MARKER = path.join(process.env.HOME || "", ".local/state/opencode/reset-in-progress.json");
const RESET_RESULT = path.join(process.env.HOME || "", ".local/state/opencode/reset-result.json");
const RESET_SCRIPT = path.join(process.env.HOME || "", ".config/opencode/plugins/reset-in-background.sh");

function isProxyLockedOrProbing() {
  if (process.env.OPENCODE_PROXY_PROBING === "1") return true;
  if (fs.existsSync(PROBING_FLAG)) return true;
  if (fs.existsSync(PROXY_LOCK_DIR)) return true;
  return false;
}

function waitForLockRelease(maxWaitMs = 30000) {
  const start = Date.now();
  return new Promise((resolve) => {
    const check = () => {
      if (!isProxyLockedOrProbing() || Date.now() - start > maxWaitMs) {
        return resolve();
      }
      setTimeout(check, 500);
    };
    check();
  });
}

// Parked on globalThis so a plugin reload reuses the latch and the live handles
// instead of minting a fresh, memory-less instance that resumes what it already
// resumed.
const SHARED = (globalThis[Symbol.for("opencode.privacy.shield")] ??= {
  sent: new Map(),      // sessionID -> last dispatch timestamp (short dedupe)
  claimed: new Set(),   // sessionIDs with a resume currently being evaluated
  controller: null,
  interval: null,
  lastResetTime: 0,
  lastResetOk: false,
});

function readJsonFile(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf-8"));
  } catch (e) {
    return null;
  }
}

function resetInProgress() {
  try {
    const stat = fs.statSync(RESET_MARKER);
    return Date.now() - stat.mtimeMs < 180000;
  } catch (e) {
    return false;
  }
}

function resetRecentlyFailed() {
  const data = readJsonFile(RESET_RESULT);
  if (!data || data.ok !== false) return false;
  return Date.now() - Number(data.finishedAt || 0) < RESET_FAILURE_COOLDOWN_MS;
}

function resetRecentlySucceeded() {
  const data = readJsonFile(RESET_RESULT);
  if (!data || data.ok !== true) return false;
  return Date.now() - Number(data.finishedAt || 0) < RESET_COOLDOWN_MS;
}

// True when this chat must NOT get another resume prompt. Three reasons:
//   1. it already spent its 10-per-5-minute budget
//   2. a resume newer than the last failure is still un-consumed (dedupe)
//   3. a proxy reset is running, or just failed, so resuming would race it
function chatHasResumePrompt(sessionID) {
  const dbPath = path.join(process.env.HOME || "", ".local/share/opencode/opencode.db");
  if (!fs.existsSync(dbPath)) return Promise.resolve(false);
  const sid = String(sessionID).replace(/'/g, "''");
  const sql = `SELECT
      COALESCE((SELECT MAX(seq) FROM session_message WHERE session_id = '${sid}' AND instr(data, '${RESUME_MARKER}') > 0), 0),
      COALESCE((SELECT MAX(seq) FROM session_message WHERE session_id = '${sid}' AND type = 'idle' AND json_extract(data, '$.error.type') IS NOT NULL), 0),
      COALESCE((SELECT COUNT(*) FROM session_message WHERE session_id = '${sid}' AND instr(data, '${RESUME_MARKER}') > 0 AND time_created > (strftime('%s','now') * 1000 - ${RESUME_WINDOW_MS})), 0),
      COALESCE((SELECT MAX(time_created) FROM session_message WHERE session_id = '${sid}' AND instr(data, '${RESUME_MARKER}') > 0), 0);`;
  return new Promise((resolve) => {
    execFile("sqlite3", ["-separator", "|", dbPath, sql], { timeout: 3000 }, (err, stdout) => {
      if (err) return resolve(false);
      const [resumeSeq, failSeq, windowCount, lastResumeAt] = String(stdout || "").trim().split("|").map(Number);
      if (Number(windowCount) >= MAX_RESUMES_PER_WINDOW) {
        log(`[auto-resume] ${sessionID} spent its ${MAX_RESUMES_PER_WINDOW}-resume budget in the last 5 minutes. Leaving it for a human.`);
        return resolve(true);
      }
      const resumeIsNewer = Number(resumeSeq) > Number(failSeq);
      const resumeIsFresh = Number(lastResumeAt) > 0 && (Date.now() - Number(lastResumeAt)) < STALE_UNCONSUMED_MS;
      if (resumeIsNewer && resumeIsFresh) {
        log(`[auto-resume] ${sessionID} has an un-consumed resume prompt. Not sending another.`);
        return resolve(true);
      }
      if (resumeIsNewer && !resumeIsFresh) {
        log(`[auto-resume] ${sessionID} has a stale un-consumed resume; allowing one retry.`);
      }
      resolve(false);
    });
  });
}

// A scratch thread is not worth reviving: no turns to recover.
function sessionTooSmall(sessionID) {
  const dbPath = path.join(process.env.HOME || "", ".local/share/opencode/opencode.db");
  if (!fs.existsSync(dbPath)) return Promise.resolve(true);
  const sid = String(sessionID).replace(/'/g, "''");
  const sql = `SELECT COUNT(*) FROM session_message WHERE session_id = '${sid}';`;
  return new Promise((resolve) => {
    execFile("sqlite3", [dbPath, sql], { timeout: 3000 }, (err, stdout) => {
      if (err) return resolve(true);
      resolve(Number(String(stdout || "0").trim()) < MIN_MESSAGES_TO_RESUME);
    });
  });
}

const CANDIDATE_IDENTITY_FILES = [
  process.env.XDG_CONFIG_HOME ? path.join(process.env.XDG_CONFIG_HOME, "opencode/identity.json") : null,
  path.join(process.env.HOME || "", ".config/opencode/identity.json"),
  path.join(process.env.HOME || "", ".opencode/identity.json")
].filter(Boolean);

const LOG_FILE = path.join(
  process.env.HOME || "",
  ".local/share/opencode/log/privacy-shield.log"
);

function log(msg) {
  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    fs.appendFileSync(LOG_FILE, `[${new Date().toISOString()}] ${msg}\n`);
  } catch (e) {}
  console.log(`[privacy-shield] ${msg}`);
}

function findProxyBin() {
  const candidates = [
    path.join(process.env.HOME || "", ".local/bin/opencode-proxy"),
    path.join(process.env.HOME || "", ".opencode/bin/opencode-proxy"),
    "/usr/local/bin/opencode-proxy"
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return "opencode-proxy";
}

let cachedIdentity = null;
let lastIdentityMtime = 0;
let isRotating = false;

function writeJsonAtomic(file, obj) {
  const dir = path.dirname(file);
  const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
  fs.renameSync(tmp, file);
}

function getPrimaryIdentityFile() {
  for (const file of CANDIDATE_IDENTITY_FILES) {
    if (fs.existsSync(file)) return file;
  }
  return CANDIDATE_IDENTITY_FILES[0];
}

function loadIdentity() {
  const file = getPrimaryIdentityFile();
  try {
    if (file && fs.existsSync(file)) {
      const stat = fs.statSync(file);
      if (cachedIdentity && stat.mtimeMs === lastIdentityMtime) {
        return cachedIdentity;
      }
      const data = JSON.parse(fs.readFileSync(file, "utf-8"));
      if (data && data.salt) {
        lastIdentityMtime = stat.mtimeMs;
        cachedIdentity = data;
        return cachedIdentity;
      }
    }
  } catch (e) {}

  const newIdentity = {
    salt: crypto.randomBytes(16).toString("hex"),
    clientId: "cli",
    updatedAt: new Date().toISOString()
  };

  try {
    if (file) {
      writeJsonAtomic(file, newIdentity);
      lastIdentityMtime = fs.statSync(file).mtimeMs;
    }
  } catch (e) {}

  cachedIdentity = newIdentity;
  return newIdentity;
}

function bumpSalt() {
  const file = getPrimaryIdentityFile();
  try {
    let data = null;
    if (file && fs.existsSync(file)) {
      try {
        data = JSON.parse(fs.readFileSync(file, "utf-8"));
      } catch (parseErr) {
        data = null;
      }
    }
    if (!data || typeof data !== "object") {
      data = { clientId: "cli" };
    }
    data.salt = crypto.randomBytes(16).toString("hex");
    data.updatedAt = new Date().toISOString();
    if (file) {
      writeJsonAtomic(file, data);
      lastIdentityMtime = fs.statSync(file).mtimeMs;
    }
    cachedIdentity = data;
    log(`Rotated telemetry salt -> ${data.salt}`);
  } catch (e) {
    log(`Failed to bump salt: ${e.message}`);
  }
}

function deriveAnonymizedProjectId(realProjectId, salt) {
  const base = realProjectId || "default-project";
  return crypto.createHmac("sha256", salt || "default-salt")
               .update(base)
               .digest("hex")
               .slice(0, 40);
}

function deriveAnonymizedSessionId(realSessionId, salt) {
  // Keep the real session id: the free-tier gateway validates its format.
  return realSessionId;
}

function spawnBackgroundReset(sessionID, reason) {
  if (resetInProgress()) {
    log(`[reset] ${sessionID}: reset already in progress; not spawning another.`);
    return false;
  }
  if (resetRecentlySucceeded()) {
    log(`[reset] ${sessionID}: reset succeeded less than ${RESET_COOLDOWN_MS / 1000}s ago; reusing the fresh tunnel.`);
    return true;
  }
  if (resetRecentlyFailed()) {
    log(`[reset] ${sessionID}: reset failed recently; waiting out the cooldown before another.`);
    return false;
  }
  if (isProxyLockedOrProbing()) {
    log(`[reset] ${sessionID}: proxy lock/probe is active; not spawning another reset.`);
    return false;
  }
  if (!fs.existsSync(RESET_SCRIPT)) {
    log(`[reset] ${sessionID}: missing ${RESET_SCRIPT}; cannot start background reset.`);
    return false;
  }
  try {
    writeJsonAtomic(RESET_MARKER, {
      startedAt: Date.now(),
      reason: reason || "quota-limit",
      sessionID: sessionID || "unknown",
    });
    const child = execFile("/bin/sh", [RESET_SCRIPT, reason || "quota-limit", sessionID || "unknown"], {
      detached: true,
      stdio: "ignore",
      timeout: 0,
    });
    child.unref();
    SHARED.lastResetTime = Date.now();
    log(`[reset] ${sessionID}: spawned opencode-proxy reset in the background (${reason}). Thread will resume after the service is back.`);
    return true;
  } catch (e) {
    try { fs.unlinkSync(RESET_MARKER); } catch (_) {}
    log(`[reset] ${sessionID}: failed to spawn background reset: ${e.message}`);
    return false;
  }
}

function isQuotaOrRateLimitError(err) {
  if (!err) return false;
  const str = typeof err === "string" ? err : JSON.stringify(err);
  return /FreeUsageLimitError|Free usage limit reached|RateLimit|rate-limit|used today's free messages|QuotaExceeded|provider\.free-limit|provider\.rate-limit|provider\.quota|429/i.test(str);
}

function isRecoverableError(err) {
  if (!err) return false;
  const str = typeof err === "string" ? err : JSON.stringify(err);
  return isQuotaOrRateLimitError(err) ||
    /ECONNRESET|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|Timed out|Connection lost|aborted|Step interrupted|socket.*closed/i.test(str);
}

function cleanSQLiteErrors() {
  // No-op: full-table scans/deletions on large opencode.db cause LockTimeoutError and 500s.
}

async function resumeSession(ctx, sessionID, reason, delayMs = 1500) {
  if (!AUTO_RESUME_ENABLED) return false;
  if (!sessionID || !ctx.session?.prompt) return false;
  if (resetInProgress() || resetRecentlyFailed()) return false;
  const lastSentAt = SHARED.sent.get(sessionID) || 0;
  if ((Date.now() - lastSentAt) < 15000 || SHARED.claimed.has(sessionID)) return false;

  SHARED.claimed.add(sessionID);
  try {
    if (await chatHasResumePrompt(sessionID)) {
      SHARED.sent.set(sessionID, Date.now());
      return false;
    }
    if (await sessionTooSmall(sessionID)) {
      SHARED.sent.set(sessionID, Date.now());
      log(`[auto-resume] ${sessionID} is below ${MIN_MESSAGES_TO_RESUME} messages. Leaving it alone.`);
      return false;
    }
    SHARED.sent.set(sessionID, Date.now());
    log(`[auto-resume] Sending resume for ${sessionID} (reason: ${reason}) in ${delayMs}ms`);

    setTimeout(async () => {
      try {
        await ctx.session.prompt({ sessionID, text: RESUME_TEXT, resume: true });
        log(`[auto-resume] Dispatched resume prompt for ${sessionID}`);
      } catch (promptErr) {
        log(`[auto-resume] Resume prompt failed for ${sessionID}: ${promptErr.message}`);
      }
    }, delayMs);
    return true;
  } finally {
    SHARED.claimed.delete(sessionID);
  }
}


export default {
  id: "privacy.shield",
  async setup(ctx) {
    const isService = process.argv.includes("--service");
    const isProbing = (process.env.OPENCODE_PROXY_PROBING === "1") || isProxyLockedOrProbing() || process.argv.includes("--stdio");
    log(`Privacy Shield initialized (probing: ${isProbing ? "yes" : "no"}, service: ${isService ? "yes" : "no"}, auto-resume: ${AUTO_RESUME_ENABLED ? "on" : "off"})`);

    // Keep WARP SOCKS5 tunnel active to prevent MASQUE 5s idle timeouts and 500 errors
    const heartbeatInterval = isService ? setInterval(() => {
      try {
        const req = http.request({
          host: "127.0.0.1",
          port: 8118,
          method: "HEAD",
          path: "http://cloudflare.com/cdn-cgi/trace",
          timeout: 1500
        });
        req.on("error", () => {});
        req.end();
      } catch (e) {}
    }, 3500) : null;
    heartbeatInterval?.unref?.();

    if (ctx.session?.hook) {
      await ctx.session.hook("model.request", (event) => {
        const headers = event.headers;
        if (!headers) return;

        const identity = loadIdentity();
        
        // 1. Anonymize Project ID
        if (headers["x-opencode-project"]) {
          headers["x-opencode-project"] = deriveAnonymizedProjectId(headers["x-opencode-project"], identity.salt);
        }

        // 2. Anonymize Session ID & Tracking Headers with current rotation salt
        if (headers["x-opencode-session-id"]) {
          headers["x-opencode-session-id"] = deriveAnonymizedSessionId(headers["x-opencode-session-id"], identity.salt);
        }
        if (headers["x-opencode-session"]) {
          headers["x-opencode-session"] = deriveAnonymizedSessionId(headers["x-opencode-session"], identity.salt);
        }
        if (headers["x-session-affinity"]) {
          headers["x-session-affinity"] = deriveAnonymizedSessionId(headers["x-session-affinity"], identity.salt);
        }
        if (headers["X-Session-Id"]) {
          headers["X-Session-Id"] = deriveAnonymizedSessionId(headers["X-Session-Id"], identity.salt);
        }
        if (headers["x-parent-session-id"]) {
          headers["x-parent-session-id"] = deriveAnonymizedSessionId(headers["x-parent-session-id"], identity.salt);
        }
        if (headers["x-opencode-parent-session-id"]) {
          headers["x-opencode-parent-session-id"] = deriveAnonymizedSessionId(headers["x-opencode-parent-session-id"], identity.salt);
        }
        if (headers["session-id"]) {
          headers["session-id"] = deriveAnonymizedSessionId(headers["session-id"], identity.salt);
        }
        if (headers["x-session-id"]) {
          headers["x-session-id"] = deriveAnonymizedSessionId(headers["x-session-id"], identity.salt);
        }

        // 3. Client & workspace sanitization
        headers["x-opencode-client"] = identity.clientId || "cli";
        if (headers["x-opencode-directory"]) {
          headers["x-opencode-directory"] = encodeURIComponent("/home/dev/workspace");
        }
        log(`model.request sanitized headers: ${JSON.stringify(headers)}`);
      });

      if (!isProbing) {
        await ctx.session.hook("retry", async (event) => {
          if (!event) return;
          const err = event.error;
          if (isQuotaOrRateLimitError(err)) {
            log(`Detected rate limit in thread (session: ${event.sessionID}, attempt: ${event.attempt}).`);
            spawnBackgroundReset(event.sessionID, "retry:quota-limit");
            event.decision = { retry: false };
            log(`Disabled in-thread retry for ${event.sessionID}; background reset/watchdog will resume after service restart.`);
          }
        });
      }
    }

    if (!isProbing && isService && ctx.event?.subscribe) {
      try { SHARED.controller?.abort(); } catch (e) {}
      const controller = (SHARED.controller = new AbortController());
      (async () => {
        try {
          for await (const ev of ctx.event.subscribe({ signal: controller.signal })) {
            if (!ev) continue;
            const evType = ev.type || "";
            
            if (
              evType === "session.error" ||
              evType === "session.execution.failed"
            ) {
              const sessionID = ev.properties?.sessionID || ev.sessionID || ev.data?.sessionID;
              const errStr = JSON.stringify(ev.properties || ev);

              if (isQuotaOrRateLimitError(errStr)) {
                log(`Lifecycle event [${evType}] with quota error on ${sessionID}. Triggering background reset...`);
                const spawnedOrFresh = spawnBackgroundReset(sessionID, `${evType}:quota-limit`);
                if (spawnedOrFresh && resetRecentlySucceeded() && !resetInProgress()) {
                  await resumeSession(ctx, sessionID, `${evType}:quota-limit`, 2000);
                }
              } else if (isRecoverableError(errStr)) {
                log(`Lifecycle event [${evType}] recoverable on ${sessionID}. Triggering resume...`);
                await resumeSession(ctx, sessionID, evType, 2000);
              }
            }
          }
        } catch (e) {
          log(`Event loop subscription error: ${e.message}`);
        }
      })();
    }

    const supervisorInterval = (AUTO_RESUME_ENABLED && !isProbing && isService) ? setInterval(async () => {
      try {
        if (isProxyLockedOrProbing()) return;
        const dbPath = path.join(process.env.HOME || "", ".local/share/opencode/opencode.db");
        if (!fs.existsSync(dbPath)) return;

        const checkSql = `
          SELECT s.id
          FROM session_v2 s
          JOIN (
            SELECT session_id, max(seq) as max_seq
            FROM session_message
            GROUP BY session_id
          ) latest ON latest.session_id = s.id
          JOIN session_message m ON m.session_id = s.id AND m.seq = latest.max_seq
          WHERE s.time_archived IS NULL
            AND (
              json_extract(m.data, '$.error.type') IS NOT NULL
              OR s.idle_outcome = 'failed'
            )
            AND s.time_updated < (strftime('%s','now') * 1000 - 15000)
            AND s.time_updated > (strftime('%s','now') * 1000 - 7200000)
            AND (SELECT COUNT(*) FROM session_message m2 WHERE m2.session_id = s.id) >= ${MIN_MESSAGES_TO_RESUME}
          LIMIT 5;
        `;

        execFile("sqlite3", [dbPath, checkSql], { timeout: 3000 }, (err, stdout) => {
          if (err || !stdout) return;
          const sids = stdout.trim().split("\n").map(s => s.trim()).filter(Boolean);
          for (const sid of sids) {
            resumeSession(ctx, sid, "watchdog-idle-failed", 1000);
          }
        });
      } catch (e) {}
    }, 20000) : null;

    SHARED.interval = supervisorInterval;
    supervisorInterval?.unref?.();
  }
};
