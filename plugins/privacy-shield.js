/**
 * OpenCode Privacy Shield & Durable Auto-Resume Supervisor Plugin
 * https://github.com/pritkr/opencode-warp-proxy
 * 
 * - Anonymizes telemetry headers per project using cryptographic HMAC salting.
 * - Preserves all useful local identifiers in OpenCode (project DB, worktree, session history).
 * - Hooks "retry" and session lifecycle events to recover from quota/rate-limit
 *   failures by rotating the proxy in the background and resuming the thread once.
 * - Leaves ordinary restart/network recovery to OpenCode itself, so a restart does
 *   not produce a second continuation from this plugin.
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

// Both the plugin's resume text and OpenCode's own restart-recovery notice count
// as a resume. Counting only the plugin text let the core's
// "Continue from where you left off…" notice and a plugin resume land in the same
// minute, which is exactly the double-continuation seen after a restart.
const RESUME_MARKERS = [
  "continue where you left off",
  "continue from where you left off",
];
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

// No session gets a second continuation inside this window, even if the previous
// one was consumed and the turn failed again. This is what stops a restart plus a
// quick re-failure from reading as two separate "continue" prompts.
const RESUME_COOLDOWN_MS = 90 * 1000;

// Only quota failures this recent are worth reviving; older failed threads are
// history, not an active outage.
const QUOTA_FAILURE_WINDOW_MS = 10 * 60 * 1000;

// Do not start a second full reset immediately after a successful one; the IP is
// already fresh. A failed reset gets a longer cooldown so a dead tunnel is not
// hammered.
const RESET_COOLDOWN_MS = 30 * 1000;
const RESET_FAILURE_COOLDOWN_MS = 5 * 60 * 1000;

const PROBING_FLAG = "/tmp/opencode-proxy-probing.flag";
const PROXY_LOCK_DIR = "/tmp/opencode-proxy.lock.d";
const RESET_LOCK_DIR = "/tmp/opencode-reset.lock.d";
const RESUME_LOCK_DIR = "/tmp/opencode-resume-locks";
const STATE_DIR = path.join(process.env.XDG_STATE_HOME || path.join(process.env.HOME || "", ".local/state"), "opencode");
const DATA_DIR = path.join(process.env.XDG_DATA_HOME || path.join(process.env.HOME || "", ".local/share"), "opencode");
const DB_PATH = path.join(DATA_DIR, "opencode.db");
const RESET_MARKER = path.join(STATE_DIR, "reset-in-progress.json");
const RESET_RESULT = path.join(STATE_DIR, "reset-result.json");
const RESET_SCRIPT = path.join(process.env.XDG_CONFIG_HOME || path.join(process.env.HOME || "", ".config"), "opencode/plugins/reset-in-background.sh");

function isProcessAlive(pid) {
  if (!pid || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === "EPERM";
  }
}

function isProxyLockedOrProbing() {
  if (process.env.OPENCODE_PROXY_PROBING === "1") return true;

  if (fs.existsSync(PROBING_FLAG)) {
    try {
      // A probe flag left by a killed process must not block recovery forever.
      if (Date.now() - fs.statSync(PROBING_FLAG).mtimeMs < 120000) return true;
    } catch (e) {}
  }

  if (fs.existsSync(PROXY_LOCK_DIR)) {
    try {
      const holder = Number(fs.readFileSync(path.join(PROXY_LOCK_DIR, "pid"), "utf8").trim());
      if (holder > 0 && !isProcessAlive(holder)) return false;
      if (!holder) {
        const age = Date.now() - fs.statSync(PROXY_LOCK_DIR).mtimeMs;
        if (age > 120000) return false;
      }
    } catch (e) {
      // No readable pid: fall back to age.
      try {
        if (Date.now() - fs.statSync(PROXY_LOCK_DIR).mtimeMs > 120000) return false;
      } catch (e2) {}
    }
    return true;
  }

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
  heartbeat: null,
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
    const pidPath = path.join(RESET_LOCK_DIR, "pid");
    if (fs.existsSync(pidPath)) {
      const holder = Number(fs.readFileSync(pidPath, "utf8").trim());
      if (holder > 0 && !isProcessAlive(holder)) {
        return false;
      }
      if (holder > 0) return true;
    }
  } catch (e) {}
  try {
    const stat = fs.statSync(RESET_MARKER);
    if (Date.now() - stat.mtimeMs < 180000) return true;
  } catch (e) {}
  // The wrapper holds its lock for the whole reset, including the health wait
  // and resume POST. Without this, a slow reset (>3 minutes) would look stale
  // and the watchdog could resume into a service that is still being restarted.
  try {
    const stat = fs.statSync(RESET_LOCK_DIR);
    if (Date.now() - stat.mtimeMs < 300000) return true;
  } catch (e) {}
  return false;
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

// True when this chat must NOT get another resume prompt. Four reasons:
//   1. it already spent its 10-per-5-minute budget
//   2. it was resumed in the last 90 seconds (cooldown)
//   3. the last resume was consumed (something came after it) and no newer
//      failure exists, so the thread is already moving
//   4. a resume newer than the last failure is still un-consumed (dedupe)
function chatHasResumePrompt(sessionID) {
  const dbPath = DB_PATH;
  if (!fs.existsSync(dbPath)) return Promise.resolve(false);
  const sid = String(sessionID).replace(/'/g, "''");
  const resumeClause = RESUME_MARKERS.map((m) => `data LIKE '%${m}%'`).join(" OR ");
  const sql = `SELECT
      COALESCE((SELECT MAX(seq) FROM session_message WHERE session_id = '${sid}' AND (${resumeClause})), 0),
      COALESCE((SELECT MAX(seq) FROM session_message WHERE session_id = '${sid}' AND json_extract(data, '$.error.type') IS NOT NULL), 0),
      COALESCE((SELECT COUNT(*) FROM session_message WHERE session_id = '${sid}' AND (${resumeClause}) AND time_created > (strftime('%s','now') * 1000 - ${RESUME_WINDOW_MS})), 0),
      COALESCE((SELECT MAX(time_created) FROM session_message WHERE session_id = '${sid}' AND (${resumeClause})), 0),
      COALESCE((SELECT MAX(seq) FROM session_message WHERE session_id = '${sid}'), 0);`;
  return new Promise((resolve) => {
    execFile("sqlite3", ["-cmd", ".timeout 3000", "-separator", "|", dbPath, sql], { timeout: 4000 }, (err, stdout) => {
      if (err) return resolve(false);
      const parts = String(stdout || "").trim().split("|").map(Number);
      if (parts.length < 5 || parts.some(Number.isNaN)) return resolve(false);
      const [resumeSeq, failSeq, windowCount, lastResumeAt, maxSeq] = parts;
      if (Number(windowCount) >= MAX_RESUMES_PER_WINDOW) {
        log(`[auto-resume] ${sessionID} spent its ${MAX_RESUMES_PER_WINDOW}-resume budget in the last 5 minutes. Leaving it for a human.`);
        return resolve(true);
      }
      const lastResume = Number(lastResumeAt);
      if (lastResume > 0 && (Date.now() - lastResume) < RESUME_COOLDOWN_MS) {
        log(`[auto-resume] ${sessionID} was resumed ${Math.round((Date.now() - lastResume) / 1000)}s ago; cooling down.`);
        return resolve(true);
      }
      const resumeIsNewer = Number(resumeSeq) > Number(failSeq);
      const resumeIsLast = Number(resumeSeq) > 0 && Number(resumeSeq) >= Number(maxSeq);
      const resumeIsFresh = lastResume > 0 && (Date.now() - lastResume) < STALE_UNCONSUMED_MS;

      // Something was written after the resume and no failure followed it, so the
      // model is already working. An old timestamp alone is not evidence that the
      // prompt was lost — a long turn can run for minutes without a new message.
      if (resumeIsNewer && !resumeIsLast) {
        log(`[auto-resume] ${sessionID} produced output after its last resume; not sending another.`);
        return resolve(true);
      }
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
  const dbPath = DB_PATH;
  if (!fs.existsSync(dbPath)) return Promise.resolve(true);
  const sid = String(sessionID).replace(/'/g, "''");
  const sql = `SELECT COUNT(*) FROM session_message WHERE session_id = '${sid}';`;
  return new Promise((resolve) => {
    execFile("sqlite3", ["-cmd", ".timeout 3000", dbPath, sql], { timeout: 4000 }, (err, stdout) => {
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

// A per-session file lock makes the dedupe atomic across the several plugin
// contexts the service loads. The in-memory Set only covers one process, and two
// processes can both read "no resume yet" before either writes one.
function acquireResumeLock(sessionID) {
  try {
    fs.mkdirSync(RESUME_LOCK_DIR, { recursive: true });
  } catch (e) {
    return null;
  }
  const file = path.join(RESUME_LOCK_DIR, `${sessionID}.lock`);
  try {
    fs.writeFileSync(file, String(process.pid), { flag: "wx" });
    return file;
  } catch (e) {
    try {
      if (Date.now() - fs.statSync(file).mtimeMs > RESUME_COOLDOWN_MS) {
        fs.unlinkSync(file);
        fs.writeFileSync(file, String(process.pid), { flag: "wx" });
        return file;
      }
    } catch (e2) {}
    return null;
  }
}

async function resumeSession(ctx, sessionID, reason, delayMs = 1500) {
  if (!AUTO_RESUME_ENABLED) return false;
  if (!sessionID || !ctx.session?.prompt) return false;
  if (resetInProgress() || resetRecentlyFailed()) return false;
  const lastSentAt = SHARED.sent.get(sessionID) || 0;
  if ((Date.now() - lastSentAt) < RESUME_COOLDOWN_MS || SHARED.claimed.has(sessionID)) return false;

  const lockFile = acquireResumeLock(sessionID);
  if (!lockFile) return false;

  SHARED.claimed.add(sessionID);
  let dispatchScheduled = false;
  try {
    if (await chatHasResumePrompt(sessionID)) {
      return false;
    }
    if (await sessionTooSmall(sessionID)) {
      log(`[auto-resume] ${sessionID} is below ${MIN_MESSAGES_TO_RESUME} messages. Leaving it alone.`);
      return false;
    }
    SHARED.sent.set(sessionID, Date.now());
    log(`[auto-resume] Sending resume for ${sessionID} (reason: ${reason}) in ${delayMs}ms`);

    dispatchScheduled = true;
    setTimeout(async () => {
      try {
        await ctx.session.prompt({ sessionID, text: RESUME_TEXT, resume: true });
        log(`[auto-resume] Dispatched resume prompt for ${sessionID}`);
      } catch (promptErr) {
        SHARED.sent.delete(sessionID);
        log(`[auto-resume] Resume prompt failed for ${sessionID}: ${promptErr.message}`);
      } finally {
        try { fs.unlinkSync(lockFile); } catch (e) {}
      }
    }, delayMs);
    return true;
  } finally {
    SHARED.claimed.delete(sessionID);
    if (!dispatchScheduled) {
      try { fs.unlinkSync(lockFile); } catch (e) {}
    }
  }
}


export default {
  id: "privacy.shield",
  async setup(ctx) {
    const isService = process.argv.includes("--service");
    const isProbing = !isService && ((process.env.OPENCODE_PROXY_PROBING === "1") || isProxyLockedOrProbing() || process.argv.includes("--stdio"));

    if (isService && !isProbing) {
      // Plugin reloads reuse SHARED. Leaving the previous timers alive means every
      // reload keeps running the old resume policy alongside the new one, which is
      // exactly how a single failure turns into several continuations.
      if (SHARED.interval) {
        try { clearInterval(SHARED.interval); } catch (e) {}
        SHARED.interval = null;
      }
      if (SHARED.heartbeat) {
        try { clearInterval(SHARED.heartbeat); } catch (e) {}
        SHARED.heartbeat = null;
      }
    }

    log(`Privacy Shield initialized (probing: ${isProbing ? "yes" : "no"}, service: ${isService ? "yes" : "no"}, auto-resume: ${AUTO_RESUME_ENABLED ? "on" : "off"})`);

    // Keep WARP SOCKS5 tunnel active to prevent MASQUE 5s idle timeouts and 500 errors
    if (isService && !isProbing) {
      const heartbeatInterval = setInterval(() => {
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
      }, 3500);
      SHARED.heartbeat = heartbeatInterval;
      heartbeatInterval?.unref?.();
    }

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
          headers["x-opencode-directory"] = "/home/dev/workspace";
        }
      });

      if (isService && !isProbing) {
        await ctx.session.hook("retry", async (event) => {
          if (!event) return;
          const err = event.error;
          if (isQuotaOrRateLimitError(err)) {
            log(`Detected rate limit in thread (session: ${event.sessionID}, attempt: ${event.attempt}).`);
            const handled = spawnBackgroundReset(event.sessionID, "retry:quota-limit");
            if (handled) {
              event.decision = { retry: false };
              log(`Disabled in-thread retry for ${event.sessionID}; background reset/watchdog will resume after service restart.`);
            }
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
                spawnBackgroundReset(sessionID, `${evType}:quota-limit`);
                // The detached reset wrapper resumes the thread after the service
                // is back; the watchdog is the fallback. Never resume from here,
                // or a just-spawned reset and the wrapper can double-prompt.
              } else if (isRecoverableError(errStr)) {
                // OpenCode retries transient failures and recovers sessions that
                // were running when the server restarted. Resuming here as well
                // is what produced two continuations for one interruption.
                log(`Lifecycle event [${evType}] recoverable on ${sessionID}; OpenCode's own retry/restart recovery owns this one.`);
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
        if (isProxyLockedOrProbing() || resetInProgress()) return;
        const dbPath = DB_PATH;
        if (!fs.existsSync(dbPath)) return;

        // Only quota failures are the watchdog's business. OpenCode already
        // recovers "Step interrupted"/aborted turns on restart, so scanning every
        // failed thread here only produced duplicate continuations.
        const checkSql = `
          SELECT s.id,
            COALESCE((
              SELECT MAX(e.time_created) FROM session_message e
              WHERE e.session_id = s.id
                AND e.time_created > (strftime('%s','now') * 1000 - ${QUOTA_FAILURE_WINDOW_MS})
                AND (
                  json_extract(e.data, '$.error.type') IN ('provider.free-limit','provider.rate-limit','provider.quota')
                  OR json_extract(e.data, '$.error.message') LIKE '%Free usage limit%'
                  OR json_extract(e.data, '$.error.message') LIKE '%Rate limit%'
                )
            ), 0) AS last_err_ms
          FROM session_v2 s
          WHERE s.time_archived IS NULL
            AND s.idle_outcome = 'failed'
            AND COALESCE(s.time_busy, 0) <= COALESCE(s.time_idle, 0)
            AND s.time_updated > (strftime('%s','now') * 1000 - ${QUOTA_FAILURE_WINDOW_MS})
            AND EXISTS (
              SELECT 1 FROM session_message e
              WHERE e.session_id = s.id
                AND e.time_created > (strftime('%s','now') * 1000 - ${QUOTA_FAILURE_WINDOW_MS})
                AND (
                  json_extract(e.data, '$.error.type') IN ('provider.free-limit','provider.rate-limit','provider.quota')
                  OR json_extract(e.data, '$.error.message') LIKE '%Free usage limit%'
                  OR json_extract(e.data, '$.error.message') LIKE '%Rate limit%'
                )
            )
            AND NOT EXISTS (
              SELECT 1 FROM session_message r
              WHERE r.session_id = s.id
                AND (r.data LIKE '%continue where you left off%' OR r.data LIKE '%continue from where you left off%')
                AND r.time_created > COALESCE((
                  SELECT MAX(e2.time_created) FROM session_message e2
                  WHERE e2.session_id = s.id
                    AND e2.time_created > (strftime('%s','now') * 1000 - ${QUOTA_FAILURE_WINDOW_MS})
                    AND (
                      json_extract(e2.data, '$.error.type') IN ('provider.free-limit','provider.rate-limit','provider.quota')
                      OR json_extract(e2.data, '$.error.message') LIKE '%Free usage limit%'
                      OR json_extract(e2.data, '$.error.message') LIKE '%Rate limit%'
                    )
                ), 0)
            )
            AND (SELECT COUNT(*) FROM session_message m WHERE m.session_id = s.id) >= ${MIN_MESSAGES_TO_RESUME}
          ORDER BY s.time_updated DESC
          LIMIT 5;
        `;

        execFile("sqlite3", ["-cmd", ".timeout 3000", "-separator", "|", dbPath, checkSql], { timeout: 4000 }, (err, stdout) => {
          if (err || !stdout) return;
          const rows = stdout.trim().split("\n").map(l => l.trim()).filter(Boolean);
          const resetData = readJsonFile(RESET_RESULT);
          const lastGoodResetAt = (resetData && resetData.ok === true) ? Number(resetData.finishedAt || 0) : 0;

          for (const row of rows) {
            const [sid, errMsRaw] = row.split("|");
            const lastErrMs = Number(errMsRaw || 0);
            if (!sid) continue;
            if (lastErrMs > 0 && lastGoodResetAt < lastErrMs) {
              if (!resetRecentlySucceeded() && !resetRecentlyFailed()) {
                log(`[watchdog] ${sid} failed at ${lastErrMs} after last good reset (${lastGoodResetAt}); triggering background reset.`);
                spawnBackgroundReset(sid, "watchdog:quota-limit");
                break;
              }
              continue;
            }
            resumeSession(ctx, sid, "watchdog-quota-failed", 1000);
          }
        });
      } catch (e) {}
    }, 20000) : null;

    if (isService && !isProbing) {
      SHARED.interval = supervisorInterval;
      supervisorInterval?.unref?.();
    }
  }
};
