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
// Auto-resume policy: at most ONE resume prompt per chat, ever.
// The proxy at ~/.local/bin/opencode-proxy used to overwrite this file with a
// copy that retried 12x per 10 minutes; that behaviour is retired below.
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

// Hard ceiling per chat. Each resume buys one more turn; past this the thread is
// looping rather than progressing, so it gets left for a human.
const MAX_RESUMES_PER_CHAT = 6;

const PROBING_FLAG = "/tmp/opencode-proxy-probing.flag";
const PROXY_LOCK_DIR = "/tmp/opencode-proxy.lock.d";
let lastRotateTime = 0;
const MIN_ROTATE_INTERVAL_MS = 15000;
let activeRotatePromise = null;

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
  sent: new Set(),
  claimed: new Set(),
  controller: null,
  interval: null,
});

// True when this chat must NOT get another resume prompt. Two reasons, and the
// distinction matters: an un-consumed resume (the last resume came after the last
// failure) is still pending, so a second one would double-prompt. But a failure
// that lands *after* a resume means that resume was consumed and died — that is a
// new outage and earns a new resume. One-per-chat-forever strands every thread a
// server restart interrupts, because its resume prompt is then the last word.
function chatHasResumePrompt(sessionID) {
  const dbPath = path.join(process.env.HOME || "", ".local/share/opencode/opencode.db");
  if (!fs.existsSync(dbPath)) return Promise.resolve(false);
  const sid = String(sessionID).replace(/'/g, "''");
  const sql = `SELECT
      COALESCE((SELECT MAX(seq) FROM session_message WHERE session_id = '${sid}' AND data LIKE '%${RESUME_MARKER}%'), 0),
      COALESCE((SELECT MAX(seq) FROM session_message WHERE session_id = '${sid}' AND type = 'idle' AND json_extract(data, '$.error.type') IS NOT NULL), 0),
      COALESCE((SELECT COUNT(*) FROM session_message WHERE session_id = '${sid}' AND data LIKE '%${RESUME_MARKER}%'), 0);`;
  return new Promise((resolve) => {
    execFile("sqlite3", ["-separator", "|", dbPath, sql], { timeout: 3000 }, (err, stdout) => {
      if (err) return resolve(false);
      const [resumeSeq, failSeq, total] = String(stdout || "").trim().split("|").map(Number);
      if (Number(total) >= MAX_RESUMES_PER_CHAT) {
        log(`[auto-resume] ${sessionID} spent its ${MAX_RESUMES_PER_CHAT}-resume budget. Leaving it for a human.`);
        return resolve(true);
      }
      // A resume newer than the last failure has not been consumed yet.
      resolve(Number(resumeSeq) > Number(failSeq));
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
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, JSON.stringify(newIdentity, null, 2));
      lastIdentityMtime = fs.statSync(file).mtimeMs;
    }
  } catch (e) {}

  cachedIdentity = newIdentity;
  return newIdentity;
}

function bumpSalt() {
  try {
    const file = getPrimaryIdentityFile();
    if (file && fs.existsSync(file)) {
      const data = JSON.parse(fs.readFileSync(file, "utf-8"));
      data.salt = crypto.randomBytes(16).toString("hex");
      data.updatedAt = new Date().toISOString();
      fs.writeFileSync(file, JSON.stringify(data, null, 2));
      lastIdentityMtime = fs.statSync(file).mtimeMs;
      cachedIdentity = data;
      log(`Rotated telemetry salt -> ${data.salt}`);
    }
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
  if (!realSessionId) return realSessionId;
  const hash = crypto.createHmac("sha256", salt || "default-salt")
                     .update(String(realSessionId))
                     .digest("hex");
  return `ses_${hash}`;
}

async function runProxyRotate(force = false) {
  if (process.env.OPENCODE_PROXY_PROBING === "1") {
    return;
  }
  if (activeRotatePromise) {
    log("Waiting for ongoing proxy rotation to complete...");
    await activeRotatePromise;
    return;
  }
  if (isProxyLockedOrProbing()) {
    log("Proxy lock or probe active; waiting for lock release...");
    await waitForLockRelease();
  }

  const now = Date.now();
  if (!force && (now - lastRotateTime < MIN_ROTATE_INTERVAL_MS)) {
    log(`Proxy was rotated recently (${Math.round((now - lastRotateTime)/1000)}s ago); reusing fresh IP.`);
    bumpSalt();
    return;
  }

  const proxyBin = findProxyBin();
  log(`Executing ${proxyBin} rotate...`);

  activeRotatePromise = new Promise((resolve) => {
    execFile(proxyBin, ["rotate"], { timeout: 50000 }, (error, stdout, stderr) => {
      activeRotatePromise = null;
      lastRotateTime = Date.now();
      if (error) {
        log(`opencode-proxy rotate failed: ${error.message}\n${stderr || ""}`);
      } else {
        log(`opencode-proxy rotate completed successfully.`);
      }
      bumpSalt();
      resolve();
    });
  });

  await activeRotatePromise;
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
  if (SHARED.sent.has(sessionID) || SHARED.claimed.has(sessionID)) return false;

  SHARED.claimed.add(sessionID);
  try {
    if (await chatHasResumePrompt(sessionID)) {
      SHARED.sent.add(sessionID);
      log(`[auto-resume] ${sessionID} has an un-consumed resume prompt. Not sending another.`);
      return false;
    }
    if (await sessionTooSmall(sessionID)) {
      SHARED.sent.add(sessionID);
      log(`[auto-resume] ${sessionID} is below ${MIN_MESSAGES_TO_RESUME} messages. Leaving it alone.`);
      return false;
    }
    SHARED.sent.add(sessionID);
    log(`[auto-resume] Sending the single resume for ${sessionID} (reason: ${reason}) in ${delayMs}ms`);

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

            if (isProxyLockedOrProbing()) {
              log("Proxy locked or rotation in progress; waiting for release...");
              await waitForLockRelease(35000);
            } else {
              log("Executing proxy rotate...");
              await runProxyRotate(true);
              cleanSQLiteErrors();
            }

            event.decision = {
              retry: true,
              delay: 4500
            };
            log(`Configured in-thread retry decision: { retry: true, delay: 4500 } on fresh IP for session ${event.sessionID}`);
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
                log(`Lifecycle event [${evType}] with quota error on ${sessionID}. Rotating proxy...`);
                await runProxyRotate();
                cleanSQLiteErrors();
                await resumeSession(ctx, sessionID, `${evType}:quota-limit`, 2000);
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
