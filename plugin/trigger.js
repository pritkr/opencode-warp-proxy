import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const QUOTA_RE = /FreeUsageLimitError|Free usage limit reached|used today's free messages|provider\.free-limit|not available in your country|Too Many Requests|QuotaExceeded|\b(?:status(?:Code)?["']?\s*[:=]\s*|HTTP[/\s\d.]*)429\b/i;
const TRANSIENT_RE = /ECONNRESET|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|ENETUNREACH|EHOSTUNREACH|ERR_PROXY_TUNNEL|502 Bad Gateway|Endpoint is unavailable|socket connection was closed unexpectedly|Connection lost while reading|Invalid chunk body|Transport: error/i;
const DEBOUNCE_MS = 250;
const RESUME_COOLDOWN_MS = 500;
const MAX_CONSECUTIVE_RESUMES = 8;
const RECONNECT_MS = 1000;
const MAX_SESSIONS = 1024;

const SHARED = (globalThis.__opencodeWarpTrigger ??= {
  saltByKey: new Map(),
  origProjectByKey: new Map(),
  lastRotateByKey: new Map(),
  rotatePromises: new Map(),
  resumeState: new Map(),
  rekeyedProjects: new Set(),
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

function setHeaderValue(headers, name, value) {
  if (!headers) return false;
  const target = name.toLowerCase();
  if (typeof headers.set === "function") {
    headers.set(name, value);
    return true;
  }
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && String(pair[0]).toLowerCase() === target) {
        pair[1] = value;
        return true;
      }
    }
    return false;
  }
  if (typeof headers === "object") {
    for (const k of Object.keys(headers)) {
      if (k.toLowerCase() === target) {
        headers[k] = value;
        return true;
      }
    }
  }
  return false;
}

function readSessionKey(headers) {
  return (
    readHeaderValue(headers, "x-opencode-session-id") ||
    readHeaderValue(headers, "x-opencode-session") ||
    readHeaderValue(headers, "x-session-affinity") ||
    readHeaderValue(headers, "x-session-id") ||
    readHeaderValue(headers, "x-opencode-project") ||
    ""
  );
}

function readExplicitSessionKey(headers) {
  return (
    readHeaderValue(headers, "x-opencode-session-id") ||
    readHeaderValue(headers, "x-opencode-session") ||
    readHeaderValue(headers, "x-session-affinity") ||
    readHeaderValue(headers, "x-session-id") ||
    ""
  );
}

function rotateSalt(key) {
  if (!key) return;
  if (SHARED.saltByKey.size >= MAX_SESSIONS && !SHARED.saltByKey.has(key)) {
    const oldest = SHARED.saltByKey.keys().next().value;
    if (oldest !== undefined) SHARED.saltByKey.delete(oldest);
  }
  SHARED.saltByKey.set(key, crypto.randomBytes(16).toString("hex"));
}

function rekeyProject(proj, key) {
  const salt = (key && SHARED.saltByKey.get(key)) || "";
  if (!salt) return proj;
  return crypto.createHmac("sha256", salt).update(proj).digest("hex");
}

let serviceProxyCache = { at: 0, val: "" };

function serviceProxyFromConfig() {
  const now = Date.now();
  if (now - serviceProxyCache.at < 5000) return serviceProxyCache.val;
  serviceProxyCache.at = now;
  try {
    const cfgDir = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
    const raw = fs.readFileSync(path.join(cfgDir, "opencode", "service.json"), "utf8");
    const env = JSON.parse(raw)?.env;
    const val = env?.HTTPS_PROXY || env?.https_proxy || env?.HTTP_PROXY || env?.http_proxy || "";
    serviceProxyCache.val = typeof val === "string" ? val : "";
  } catch {
    serviceProxyCache.val = "";
  }
  return serviceProxyCache.val;
}

function localProxyAuthority() {
  const raw =
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    serviceProxyFromConfig() ||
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

function buildProxyUrl(rawUrl, initHeaders, inputHeaders) {
  const authority = localProxyAuthority();
  if (!authority) return "";
  if (!rawUrl || !rawUrl.startsWith("https://") || !URL.canParse(rawUrl)) return "";
  const host = new URL(rawUrl).hostname.toLowerCase();
  if (["127.0.0.1", "localhost", "[::1]"].includes(host)) return "";
  const key = readSessionKey(initHeaders) || readSessionKey(inputHeaders);
  return key ? `http://${encodeURIComponent(key)}:x@${authority}` : "";
}

function installFetchWrapper() {
  if (SHARED.fetchWrapped || typeof ORIG_FETCH !== "function") return;
  SHARED.fetchWrapped = true;
  globalThis.fetch = function wrappedWarpFetch(input, init) {
    if (init?.proxy === undefined) {
      const rawUrl = input instanceof URL ? input.href : (typeof input === "string" ? input : input?.url || "");
      const proxy = buildProxyUrl(rawUrl, init?.headers, input?.headers);
      if (proxy) init = { ...init, proxy };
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
const ACTIVE_TURNS_FILE = path.join(
  process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state"),
  "opencode",
  "warp-active-turns.json"
);
const IS_SERVICE_SERVER = process.argv.includes("--service");
const ACTIVE_TURN_TTL_MS = 15 * 60 * 1000;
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

function resumeLockPath(sessionID) {
  const safeId = String(sessionID).replace(/[^a-zA-Z0-9_-]/g, "_");
  return path.join(os.tmpdir(), `opencode-warp-resume-${safeId}.lock`);
}

function claimResumeSlot(sessionID, now) {
  const lockPath = resumeLockPath(sessionID);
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
    fs.writeFileSync(lockPath, String(now), { mode: 0o600 });
    return true;
  } catch {
    return false;
  } finally {
    try { fs.unlinkSync(mtxPath); } catch {}
  }
}

function clearResumeSlot(sessionID) {
  const lockPath = resumeLockPath(sessionID);
  const mtxPath = `${lockPath}.mtx`;
  try {
    const mfd = fs.openSync(mtxPath, "wx", 0o600);
    fs.closeSync(mfd);
  } catch {
    return;
  }
  try {
    fs.unlinkSync(lockPath);
  } catch {} finally {
    try { fs.unlinkSync(mtxPath); } catch {}
  }
}

function writeActiveTurns(map) {
  try {
    fs.mkdirSync(path.dirname(ACTIVE_TURNS_FILE), { recursive: true });
    const tmp = `${ACTIVE_TURNS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(map)), { mode: 0o600 });
    fs.renameSync(tmp, ACTIVE_TURNS_FILE);
  } catch {}
}

function markTurnActive(sid) {
  if (!IS_SERVICE_SERVER || !sid) return;
  const turns = (SHARED.activeTurns ??= new Map());
  turns.set(sid, Date.now());
  if (turns.size > MAX_SESSIONS) {
    const oldest = turns.keys().next().value;
    if (oldest !== undefined) turns.delete(oldest);
  }
  writeActiveTurns(turns);
}

function clearTurnActive(sid) {
  if (!IS_SERVICE_SERVER || !sid) return;
  const turns = (SHARED.activeTurns ??= new Map());
  if (!turns.delete(sid)) return;
  writeActiveTurns(turns);
}

function defaultControlPath() {
  if (process.platform !== "win32") {
    const uid = typeof process.getuid === "function" ? process.getuid() : 0;
    return `/tmp/opencode-warp-${uid}.sock`;
  }
  const base = process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming");
  return path.join(base, "opencode-warp", "control.json");
}

async function controlPost(endpoint, key, signal) {
  const file = process.env.OPENCODE_WARP_CONTROL || defaultControlPath();
  const body = JSON.stringify({ key: key || "" });
  const headers = { "Content-Type": "application/json" };
  const opts = { method: "POST", signal, body, headers, proxy: null };
  let url = `http://localhost${endpoint}`;
  if (/^https?:\/\//i.test(file)) {
    url = new URL(endpoint, file).toString();
  } else if (fs.statSync(file).isSocket()) {
    opts.unix = file;
  } else {
    const { addr, token } = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!/^(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(addr) || !token) throw Error("invalid control address");
    url = `http://${addr}${endpoint}`;
    headers.Authorization = `Bearer ${token}`;
  }
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const res = await ORIG_FETCH(url, opts);
      const text = await res.text().catch(() => "");
      let reply = {};
      try { reply = JSON.parse(text); } catch {}
      return { res, text, reply };
    } catch (err) {
      const msg = String(err?.message || err);
      const transient = /ECONNRESET|ECONNREFUSED|ETIMEDOUT|socket connection was closed/i.test(msg);
      if (!transient || attempt === 3 || signal?.aborted) throw err;
      await new Promise((r) => setTimeout(r, 15 * (attempt + 1) + Math.floor(Math.random() * 25)));
    }
  }
}

function awaitWithAbort(promise, signal) {
  if (!signal) return promise;
  if (signal.aborted) return Promise.resolve("failed");
  let onAbort;
  const abortPromise = new Promise((resolve) => {
    onAbort = () => resolve("failed");
    signal.addEventListener("abort", onAbort, { once: true });
  });
  return Promise.race([promise, abortPromise]).finally(() => {
    if (onAbort) signal.removeEventListener("abort", onAbort);
  });
}

async function performControlAction(endpoint, reason, key = "", signal) {
  if (signal?.aborted) return "failed";
  const k = `${endpoint}:${key || "_global"}`;
  const inFlight = SHARED.rotatePromises.get(k);
  if (inFlight) return awaitWithAbort(inFlight, signal);
  const now = Date.now();
  const last = SHARED.lastRotateByKey.get(k) || 0;
  if (now - last < DEBOUNCE_MS) return "debounced";
  SHARED.lastRotateByKey.set(k, now);
  if (SHARED.lastRotateByKey.size > MAX_SESSIONS) {
    for (const [ek, ts] of SHARED.lastRotateByKey) {
      if (now - ts > DEBOUNCE_MS * 4) SHARED.lastRotateByKey.delete(ek);
    }
  }
  const p = (async () => {
    try {
      const { res, text, reply } = await controlPost(endpoint, key, AbortSignal.timeout(45_000));
      auditLog(`${endpoint.slice(1)} reason=${reason} key=${key || "_global"} status=${res?.status} body=${text.trim()}`);
      const rotated = Boolean(res?.ok && reply?.rotated);
      const debounced = Boolean(res?.ok && reply?.debounced);
      if ((rotated || debounced) && endpoint === "/rotate" && key) {
        rotateSalt(key);
        if (SHARED.rekeyedProjects.size >= MAX_SESSIONS) {
          const oldest = SHARED.rekeyedProjects.values().next().value;
          if (oldest !== undefined) SHARED.rekeyedProjects.delete(oldest);
        }
        SHARED.rekeyedProjects.add(key);
      }
      if (!rotated && !debounced) {
        SHARED.lastRotateByKey.delete(k);
        return "failed";
      }
      return rotated ? "rotated" : "debounced";
    } catch (err) {
      SHARED.lastRotateByKey.delete(k);
      auditLog(`${endpoint.slice(1)}_err reason=${reason} key=${key || "_global"} err=${err?.message || err}`);
      return "failed";
    } finally {
      SHARED.rotatePromises.delete(k);
    }
  })();
  SHARED.rotatePromises.set(k, p);
  return awaitWithAbort(p, signal);
}

function cancelPending(state) {
  state.controller?.abort();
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
    if (next && state && !state.stopped) {
      next.count = state.count;
    }
    markTurnActive(sid);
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
      if (type === "session.execution.succeeded" && !state.sending) {
        clearResumeSlot(sid);
      }
      state.stopped = true;
    }
    clearTurnActive(sid);
    return;
  }

  const retrying = type === "session.status" && payload?.status?.type === "retry";
  if (!retrying && type !== "session.execution.failed" && type !== "session.error") return;
  const error = payload.error ?? payload.status ?? payload;
  const message = [error?.name, error?.type, error?.message, JSON.stringify(payload)].join(" ");
  const isQuota = QUOTA_RE.test(message);
  const isTransient = TRANSIENT_RE.test(message);
  if (!isQuota && !isTransient) return;

  state ??= remember(sid, executionID);
  if (!state || state.stopped) return;

  const endpoint = isQuota ? "/rotate" : "/failover";

  // Native retries own the turn; rotate WARP immediately so OpenCode's retry uses a fresh IP.
  if (retrying) {
    cancelPending(state);
    void performControlAction(endpoint, "hook:retry", sid);
    return;
  }
  if (!ctx.session?.prompt || state.sending || state.timer != null) return;
  if (state.count >= MAX_CONSECUTIVE_RESUMES) {
    state.stopped = true;
    clearTurnActive(sid);
    auditLog(`resume_stop sid=${sid} reason=budget`);
    void performControlAction(endpoint, type || "event", sid);
    return;
  }

  const backoff = [0, 50, 150, 350][Math.min(state.count, 3)];
  const delay = state.count === 0 ? 0 : backoff + Math.floor(Math.random() * 25);
  auditLog(`retry_scheduled sid=${sid} delay_ms=${delay} reason=${isQuota ? "quota" : "transport"}`);
  const resume = async () => {
    if (state.stopped || SHARED.resumeState.get(sid) !== state) return;
    state.timer = null;
    if (SHARED.resumeState.get(sid) !== state || state.stopped || !claimResumeSlot(sid, Date.now())) return;
    state.sending = true;
    state.count++;
    const controller = state.controller = new AbortController();
    try {
      const outcome = await performControlAction(endpoint, type || "event", sid, controller.signal);
      auditLog(`${endpoint.slice(1)}_done sid=${sid} outcome=${outcome}`);
      if (controller.signal.aborted || state.stopped || SHARED.resumeState.get(sid) !== state) return;
      if (isQuota && outcome === "failed") {
        auditLog(`resume_skip sid=${sid} reason=rotate_failed`);
        return;
      }
      auditLog(`resume_send sid=${sid} attempt=${state.count} kind=${isQuota ? "quota" : "transient"}`);
      await ctx.session.prompt({ sessionID: sid, text: "Continue where you left off.", resume: true });
    } catch (err) {
      auditLog(`resume_err sid=${sid} err=${err?.message || err}`);
    } finally {
      state.sending = false;
    }
  };
  state.timer = setTimeout(resume, delay);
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
        await ctx.session.hook("model.request", async (input) => {
          const headers = input?.headers;
          const sessionKey = readExplicitSessionKey(headers);
          const proj = readHeaderValue(headers, "x-opencode-project");
          const key = sessionKey || proj;
          if (key) {
            const inFlight = SHARED.rotatePromises.get(`/rotate:${key}`) || SHARED.rotatePromises.get(`/failover:${key}`);
            if (inFlight) await inFlight.catch(() => {});
          }
          if (proj && key && SHARED.rekeyedProjects.has(key)) {
            if (!SHARED.origProjectByKey.has(key)) {
              if (SHARED.origProjectByKey.size >= MAX_SESSIONS) {
                const oldest = SHARED.origProjectByKey.keys().next().value;
                if (oldest !== undefined) SHARED.origProjectByKey.delete(oldest);
              }
              SHARED.origProjectByKey.set(key, proj);
            }
            const orig = SHARED.origProjectByKey.get(key) || proj;
            setHeaderValue(headers, "x-opencode-project", rekeyProject(orig, key));
          }
        });
        await ctx.session.hook("http.request", async (input) => {
          const req = input?.request;
          if (!req || input?.response !== undefined) return;
          const reqKey = readSessionKey(req.headers);
          if (reqKey) {
            const inFlight = SHARED.rotatePromises.get(`/rotate:${reqKey}`) || SHARED.rotatePromises.get(`/failover:${reqKey}`);
            if (inFlight) await inFlight.catch(() => {});
          }
          const proxy = buildProxyUrl(req.url, req.headers);
          if (!proxy) return;
          try {
            input.response = await ORIG_FETCH(req, { proxy, timeout: false });
          } catch (err) {
            if (req.signal?.aborted || err?.name === "AbortError" || err?.code === "ABORT_ERR") {
              throw err;
            }
            input.response = new Response(`502 Bad Gateway: ${err?.message || err}`, {
              status: 502,
              statusText: "Bad Gateway",
            });
          }
        });
      } catch (err) {
        SHARED.hookedSessions.delete(ctx.session);
        throw err;
      }
    }
    const hookedAisdk = (SHARED.hookedAisdk ??= new WeakSet());
    if (ctx?.aisdk?.hook && !hookedAisdk.has(ctx.aisdk)) {
      hookedAisdk.add(ctx.aisdk);
      try {
        await ctx.aisdk.hook("sdk", (input) => {
          const opts = input?.options;
          if (!opts) return;
          const baseFetch = opts.fetch || ORIG_FETCH;
          if (typeof baseFetch !== "function" || baseFetch.__opencodeWarpWrapped) return;
          const wrapped = function (reqInput, reqInit) {
            if (reqInit?.proxy === undefined) {
              const rawUrl = reqInput instanceof URL ? reqInput.href : (typeof reqInput === "string" ? reqInput : reqInput?.url || "");
              const proxy = buildProxyUrl(rawUrl, reqInit?.headers, reqInput?.headers);
              if (proxy) reqInit = { ...reqInit, proxy };
            }
            return baseFetch.call(this, reqInput, reqInit);
          };
          wrapped.__opencodeWarpWrapped = true;
          opts.fetch = wrapped;
        });
      } catch (err) {
        hookedAisdk.delete(ctx.aisdk);
        throw err;
      }
    }
    if (IS_SERVICE_SERVER && !SHARED.startupRecovered && ctx?.session?.prompt) {
      SHARED.startupRecovered = true;
      try {
        const raw = fs.readFileSync(ACTIVE_TURNS_FILE, "utf8");
        const prev = JSON.parse(raw);
        writeActiveTurns(new Map());
        const now = Date.now();
        const staleSids = Object.entries(prev || {})
          .filter(([, ts]) => typeof ts === "number" && now - ts >= 0 && now - ts < ACTIVE_TURN_TTL_MS)
          .map(([sid]) => sid);
        if (staleSids.length > 0) {
          const t = setTimeout(async () => {
            for (const sid of staleSids) {
              if (SHARED.resumeState.has(sid) || !claimResumeSlot(sid, Date.now())) continue;
              try {
                auditLog(`crash_resume_send sid=${sid}`);
                markTurnActive(sid);
                await ctx.session.prompt({ sessionID: sid, text: "Continue where you left off.", resume: true });
              } catch (err) {
                auditLog(`crash_resume_err sid=${sid} err=${err?.message || err}`);
              }
            }
          }, 3000);
          t.unref?.();
        }
      } catch {}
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
        await new Promise(resolve => setTimeout(resolve, backoff));
        backoff = Math.min(backoff * 2, 10000);
      }
    })();
  },
};
