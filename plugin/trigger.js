import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const QUOTA_RE = /FreeUsageLimitError|Free usage limit reached|used today's free messages|Upgrade to OpenCode Go|provider\.free-limit|not available in your country|Too Many Requests|QuotaExceeded|\b429\b/i;
const TRANSIENT_RE = /ECONNRESET|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|ENETUNREACH|EHOSTUNREACH|ERR_PROXY_TUNNEL|502 Bad Gateway|Endpoint is unavailable|socket connection was closed unexpectedly|Connection lost while reading|Invalid chunk body|Transport: error/i;
const RESUME_COOLDOWN_MS = 500;
const MAX_CONSECUTIVE_RESUMES = 3;
const RECONNECT_MS = 1000;
const MAX_SESSIONS = 1024;

const SHARED = (globalThis.__opencodeWarpTrigger ??= {
  resumeState: new Map(),
  fetchWrapped: false,
  gen: 0,
  hookedSessions: new WeakSet(),
});

function readHeaderValue(headers, name) {
  if (!headers) return "";
  const target = name.toLowerCase();
  if (typeof headers.get === "function") {
    return headers.get(name) || headers.get(target) || "";
  }
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && String(pair[0]).toLowerCase() === target && pair[1]) {
        return String(pair[1]);
      }
    }
    return "";
  }
  if (typeof headers === "object") {
    for (const k of Object.keys(headers)) {
      if (k.toLowerCase() === target && headers[k]) return String(headers[k]);
    }
  }
  return "";
}

function readSessionKey(headers) {
  return (
    readHeaderValue(headers, "x-opencode-session") ||
    readHeaderValue(headers, "x-opencode-session-id") ||
    readHeaderValue(headers, "x-session-affinity") ||
    readHeaderValue(headers, "x-session-id") ||
    ""
  );
}

function localProxyAuthority() {
  const raw =
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    "";
  if (!raw) return "";
  try {
    const u = new URL(raw);
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (h !== "127.0.0.1" && h !== "localhost" && h !== "::1") return "";
    return u.port ? `${u.hostname}:${u.port}` : u.host;
  } catch {
    return "";
  }
}

const ORIG_FETCH = (SHARED.origFetch ??= globalThis.fetch);

function installFetchWrapper() {
  if (SHARED.fetchWrapped || typeof ORIG_FETCH !== "function") return;
  SHARED.fetchWrapped = true;
  globalThis.fetch = function wrappedWarpFetch(input, init) {
    // Keep the provider's project header unchanged. Only confirmed session
    // identifiers are safe for per-session CONNECT routing.
    const authority = init?.proxy === undefined && localProxyAuthority();
    if (authority) {
      const rawUrl = input instanceof URL ? input.href : (typeof input === "string" ? input : input?.url || "");
      if (rawUrl.startsWith("https://") && URL.canParse(rawUrl)) {
        const host = new URL(rawUrl).hostname.toLowerCase();
        if (!["127.0.0.1", "localhost", "[::1]"].includes(host)) {
          const key = readSessionKey(init?.headers) || readSessionKey(input?.headers);
          if (key) init = { ...init, proxy: "http://" + encodeURIComponent(key) + ":x@" + authority };
        }
      }
    }
    return ORIG_FETCH.call(this, input, init);
  };
}

installFetchWrapper();

const AUDIT_LOG_FILE = path.join(
  process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share"),
  "opencode",
  "log",
  "opencode-warp-trigger.log"
);
const AUDIT_MAX_BYTES = 2 * 1024 * 1024;
let auditDirReady = false;
let auditWrites = 0;

function auditLog(msg) {
  try {
    if (!auditDirReady) {
      fs.mkdirSync(path.dirname(AUDIT_LOG_FILE), { recursive: true });
      auditDirReady = true;
    }
    if (++auditWrites % 100 === 0) {
      try {
        if (fs.statSync(AUDIT_LOG_FILE).size > AUDIT_MAX_BYTES) {
          fs.renameSync(AUDIT_LOG_FILE, `${AUDIT_LOG_FILE}.1`);
        }
      } catch {}
    }
    fs.appendFileSync(AUDIT_LOG_FILE, `${new Date().toISOString()} ${msg}\n`);
  } catch {}
}

function claimResumeSlot(sessionID, now) {
  const safeId = String(sessionID).replace(/[^a-zA-Z0-9_-]/g, "_");
  const lockPath = path.join(os.tmpdir(), `opencode-warp-resume-${safeId}.lock`);
  const mtxPath = `${lockPath}.mtx`;
  try {
    const mfd = fs.openSync(mtxPath, "wx", 0o600);
    fs.closeSync(mfd);
  } catch {
    try {
      const st = fs.statSync(mtxPath);
      if (Date.now() - st.mtimeMs <= 5000) return false;
      fs.unlinkSync(mtxPath);
      const mfd = fs.openSync(mtxPath, "wx", 0o600);
      fs.closeSync(mfd);
    } catch {
      return false;
    }
  }
  try {
    let ts = 0;
    try {
      ts = Number(fs.readFileSync(lockPath, "utf8")) || 0;
    } catch {}
    if (ts && now - ts < RESUME_COOLDOWN_MS) return false;
    fs.writeFileSync(lockPath, String(now));
    return true;
  } catch {
    return false;
  } finally {
    try { fs.unlinkSync(mtxPath); } catch {}
  }
}

function cancelPending(state) {
  if (state.timer != null) clearTimeout(state.timer);
  state.timer = null;
}

function remember(sid, executionID) {
  if (SHARED.resumeState.size >= MAX_SESSIONS && !SHARED.resumeState.has(sid)) {
    for (const [id, entry] of SHARED.resumeState) {
      if (entry.timer == null && !entry.sending) {
        SHARED.resumeState.delete(id);
        break;
      }
    }
    if (SHARED.resumeState.size >= MAX_SESSIONS) return;
  }
  const state = { executionID, count: 0, timer: null, sending: false, stopped: false };
  SHARED.resumeState.set(sid, state);
  return state;
}

function handleEvent(ev, ctx) {
  const type = ev?.type;
  const payload = ev?.data || ev?.properties || ev;
  const sid = payload?.sessionID || payload?.session?.id || ev?.durable?.aggregateID;
  if (!sid) return;
  const executionID = payload.executionID || payload.execution?.id;
  let state = SHARED.resumeState.get(sid);

  if (type === "session.execution.started") {
    if (executionID && executionID === state?.executionID) return;
    if (state) cancelPending(state);
    const next = remember(sid, executionID);
    // A continuation can itself start another execution. Carry its budget
    // forward until success, even when the execution ID changes.
    if (next && state?.count && !state.stopped) next.count = state.count;
    return;
  }
  if (executionID && state?.executionID && executionID !== state.executionID) return;
  if (type === "session.execution.interrupted" || type === "session.execution.succeeded" ||
      type === "session.execution.completed") {
    if (state) {
      cancelPending(state);
      if (type === "session.execution.succeeded" && state.count && !state.stopped) {
        auditLog(`recovery_ok sid=${sid} attempts=${state.count}`);
      }
      state.stopped = true;
    }
    return;
  }

  const retrying = type === "session.status" && payload?.status?.type === "retry";
  if (!retrying && type !== "session.execution.failed" && type !== "session.error") return;
  const error = payload.error ?? payload.status ?? payload;
  const message = [error?.name, error?.message, JSON.stringify(payload)].join(" ");
  if (QUOTA_RE.test(message) || /retry-after|retryAfterMs|rate.limit|insufficient_quota/i.test(message)) {
    // OpenCode owns provider retries and Retry-After. Never turn an entitlement
    // refusal into a network failover or a synthetic user prompt.
    state ??= remember(sid, executionID);
    if (state && !state.stopped) {
      cancelPending(state);
      state.stopped = true;
      auditLog(`resume_stop sid=${sid} reason=provider_limit`);
    }
    return;
  }
  if (retrying) {
    if (state) cancelPending(state);
    return;
  }
  if (!ctx.session?.prompt || !TRANSIENT_RE.test(message)) return;
  state ??= remember(sid, executionID);
  if (!state || state.stopped || state.sending || state.timer != null) return;
  if (state.count >= MAX_CONSECUTIVE_RESUMES) {
    state.stopped = true;
    auditLog(`resume_stop sid=${sid} reason=budget`);
    return;
  }

  const delay = 1000 * 2 ** state.count + Math.floor(Math.random() * 250);
  state.timer = setTimeout(async () => {
    state.timer = null;
    if (SHARED.resumeState.get(sid) !== state || state.stopped || !claimResumeSlot(sid, Date.now())) return;
    state.sending = true;
    state.count++;
    auditLog(`resume_send sid=${sid} attempt=${state.count} kind=transient`);
    try {
      await ctx.session.prompt({ sessionID: sid, text: "Continue where you left off.", resume: true });
    } catch (err) {
      auditLog(`resume_err sid=${sid} err=${err?.message || err}`);
    } finally {
      state.sending = false;
    }
  }, delay);
}

function dispatch(ev, ctx) {
  try {
    handleEvent(ev, ctx);
  } catch (err) {
    auditLog(`event_error type=${ev?.type} err=${err?.message || err}`);
  }
}

export default {
  id: "opencode.warp.trigger",
  async setup(ctx) {
    installFetchWrapper();
    if (ctx?.session?.hook && !SHARED.hookedSessions.has(ctx.session)) {
      SHARED.hookedSessions.add(ctx.session);
      try {
        await ctx.session.hook("retry", (event) => {
          dispatch({ type: "session.status", data: { ...event, status: { type: "retry" }, error: event?.error ?? event } }, ctx);
        });
      } catch (err) {
        SHARED.hookedSessions.delete(ctx.session);
        throw err;
      }
    }
    if (!ctx?.event?.subscribe) return;
    const gen = ++SHARED.gen;
    (async () => {
      let backoff = RECONNECT_MS;
      while (SHARED.gen === gen) {
        try {
          for await (const ev of ctx.event.subscribe()) {
            if (SHARED.gen !== gen) return;
            backoff = RECONNECT_MS;
            dispatch(ev, ctx);
          }
        } catch (err) {
          auditLog(`subscribe_error err=${err?.message || err}`);
        }
        if (SHARED.gen !== gen) return;
        await new Promise((resolve) => setTimeout(resolve, backoff));
        backoff = Math.min(backoff * 2, 30_000);
      }
    })();
  },
};
