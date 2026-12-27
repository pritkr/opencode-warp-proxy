import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const QUOTA_RE = /FreeUsageLimitError|Free usage limit reached|used today's free messages|provider\.free-limit|not available in your country|Too Many Requests|QuotaExceeded|rate_limit_exceeded|RateLimitError|RESOURCE_EXHAUSTED|\b(?:status(?:Code|_code)?|code)["']?\s*[:=]\s*429\b|HTTP[/\s\d.]*429\b/i;
const TRANSIENT_RE = /ECONNRESET|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|ENETUNREACH|EHOSTUNREACH|ERR_PROXY_TUNNEL|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|response header timeout|HeadersTimeoutError|TimeoutError|UND_ERR_HEADERS_TIMEOUT|EPIPE|timed out|overloaded_error|Endpoint is unavailable|socket connection was closed unexpectedly|Connection lost while reading|Invalid chunk body|Transport: error/i;
const DEBOUNCE_MS = 50;
const RESUME_COOLDOWN_MS = 100;
const MAX_CONSECUTIVE_RESUMES = 12;
const COUNT_RESET_IDLE_MS = 60_000;
const HTTP_INPLACE_RETRIES = 5;
const HTTP_QUOTA_INPLACE_RETRIES = 16;
const HTTP_TOTAL_INPLACE_CAP = 20;
const HTTP_HEADER_TIMEOUTS_MS = [45_000, 75_000, 120_000, 180_000];
const TRANSIENT_HTTP_STATUSES = new Set([408, 425, 502, 503, 504, 520, 521, 522, 523, 524, 525, 530]);

function headerTimeoutForAttempt(attempt) {
  const raw = process.env.OPENCODE_WARP_HEADER_TIMEOUT_MS;
  if (raw !== undefined && raw !== "") {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed >= 0) {
      if (parsed === 0) return 0;
      const scale = [1, 2, 3, 4][Math.min(Math.max(0, attempt), 3)];
      return Math.round(parsed * scale);
    }
  }
  return HTTP_HEADER_TIMEOUTS_MS[Math.min(Math.max(0, attempt), HTTP_HEADER_TIMEOUTS_MS.length - 1)];
}
const RECONNECT_MS = 1000;
const MAX_SESSIONS = 16384;
const MAX_REKEY_ENTRIES = 65536;
const LOCK_PRUNE_AGE_MS = 10 * 60 * 1000;

const SHARED = (globalThis.__opencodeWarpTrigger ??= {
  saltByKey: new Map(),
  origProjectByKey: new Map(),
  rekeyedToOrigProj: new Map(),
  rekeyedToOrigKey: new Map(),
  lastRotateByKey: new Map(),
  rotatePromises: new Map(),
  resumeState: new Map(),
  rekeyedProjects: new Set(),
  fetchWrapped: false,
  setupLogged: false,
  locksPruned: false,
  gen: 0,
  genByKey: new Map(),
  globalGen: 0,
  failRotSeq: 0,
  lastFailSeqByKey: new Map(),
  lastRotSeqByKey: new Map(),
  hookedSessions: new WeakSet(),
  handlers: {},
});
SHARED.genByKey ??= new Map();
SHARED.globalGen ??= 0;
SHARED.failRotSeq ??= 0;
SHARED.lastFailSeqByKey ??= new Map();
SHARED.lastRotSeqByKey ??= new Map();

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
    readHeaderValue(headers, "x-opencode-project") ||
    ""
  );
}

function readExplicitSessionKey(headers) {
  return (
    readHeaderValue(headers, "x-opencode-session-id") ||
    readHeaderValue(headers, "x-opencode-session") ||
    ""
  );
}

function boundedSet(map, k, v, limit = MAX_SESSIONS) {
  if (map.size >= limit && !map.has(k)) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(k, v);
}

function rotateSalt(key) {
  if (!key) return;
  boundedSet(SHARED.saltByKey, key, crypto.randomBytes(16).toString("hex"));
}

function rekeyProject(proj, key) {
  if (!key) return proj;
  let salt = SHARED.saltByKey.get(key) || "";
  if (!salt) {
    rotateSalt(key);
    salt = SHARED.saltByKey.get(key) || "";
  }
  if (!salt) return proj;
  const hashed = crypto.createHmac("sha256", salt).update(proj).digest("hex");
  boundedSet((SHARED.rekeyedToOrigProj ??= new Map()), hashed, proj, MAX_REKEY_ENTRIES);
  boundedSet((SHARED.rekeyedToOrigKey ??= new Map()), hashed, key, MAX_REKEY_ENTRIES);
  return hashed;
}

function resolveOrigProj(proj) {
  if (!proj) return "";
  return SHARED.rekeyedToOrigProj?.get(proj) || proj;
}

function resolveOrigKey(rawKey) {
  if (!rawKey) return "";
  return SHARED.rekeyedToOrigKey?.get(rawKey) || rawKey;
}

let serviceProxyCache = { at: 0, val: "" };

function invalidateProxyCache() {
  serviceProxyCache.at = 0;
}

function isProxyError(err) {
  const code = String(err?.code || "");
  const msg = String(err?.message || "");
  return /ECONNREFUSED|ERR_PROXY_TUNNEL|ERR_PROXY_CONNECTION_FAILED/i.test(code) ||
    /ECONNREFUSED|ERR_PROXY_TUNNEL|ERR_PROXY_CONNECTION_FAILED/i.test(msg);
}

const IPV4_LOOPBACK_RE = /^127\.(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$/;

function isLoopbackHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return h === "localhost" || h.endsWith(".localhost") || IPV4_LOOPBACK_RE.test(h) || h === "::1";
}

function serviceProxyFromConfig() {
  const now = Date.now();
  if (now - serviceProxyCache.at < 5000) return serviceProxyCache.val;
  serviceProxyCache.at = now;
  try {
    const cfgDir = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
    const raw = fs.readFileSync(path.join(cfgDir, "opencode", "service.json"), "utf8");
    const env = JSON.parse(raw)?.env;
    const val =
      env?.OPENCODE_WARP_PROXY ||
      env?.HTTPS_PROXY ||
      env?.https_proxy ||
      env?.HTTP_PROXY ||
      env?.http_proxy ||
      "";
    serviceProxyCache.val = typeof val === "string" ? val : "";
  } catch {
    serviceProxyCache.val = "";
  }
  return serviceProxyCache.val;
}

function localProxyAuthority() {
  const candidates = [
    process.env.OPENCODE_WARP_PROXY,
    serviceProxyFromConfig(),
    process.env.HTTPS_PROXY,
    process.env.https_proxy,
    process.env.HTTP_PROXY,
    process.env.http_proxy,
  ];
  for (const raw of candidates) {
    if (!raw) continue;
    try {
      const u = new URL(raw);
      if (!isLoopbackHost(u.hostname)) continue;
      const port = u.port || (u.protocol === "https:" ? "443" : "80");
      return `${u.hostname}:${port}`;
    } catch {}
  }
  return "";
}

const DEFAULT_BYPASS_HOSTS = [
  // Google / Gemini
  "generativelanguage.googleapis.com",
  "aiplatform.googleapis.com",
  "cloudcode-pa.googleapis.com",
  "daily-cloudcode-pa.googleapis.com",
  "gemini.google.com",
  "aistudio.google.com",
  "accounts.google.com",
  "oauth2.googleapis.com",
  // OpenAI / ChatGPT
  "openai.com",
  "chatgpt.com",
  "openai.azure.com",
  // Anthropic / Claude
  "anthropic.com",
  "claude.ai",
  // Other direct model providers
  "mistral.ai",
  "groq.com",
  "cohere.com",
  "cohere.ai",
  "x.ai",
  "perplexity.ai",
  "openrouter.ai",
  "together.ai",
  "together.xyz",
  "fireworks.ai",
  "cerebras.ai",
  "githubcopilot.com",
  "copilot-proxy.githubusercontent.com",
];

function normalizeHostPattern(raw) {
  let h = String(raw || "").trim();
  if (!h) return "";
  if (h.includes("://")) {
    try {
      const u = new URL(h);
      if (u.hostname) h = u.hostname;
    } catch {}
  } else {
    const m = h.match(/^\[([^\]]+)\](?::\d+)?$/);
    if (m) h = m[1];
    else if (h.indexOf(":") > 0 && h.indexOf(":") === h.lastIndexOf(":")) h = h.slice(0, h.indexOf(":"));
  }
  return h
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/%.*$/, "")
    .replace(/\.+$/, "")
    .replace(/^\*\./, "")
    .replace(/^\.+/, "");
}

function parseHostList(raw) {
  const out = [];
  for (const part of String(raw || "").split(",")) {
    const h = normalizeHostPattern(part);
    if (h && h !== "*") out.push(h);
  }
  return out;
}

function parseWarpHosts(raw) {
  const out = [];
  for (const part of String(raw || "").split(",")) {
    const h = normalizeHostPattern(part);
    if (!h) continue;
    if (h === "*") return null;
    out.push(h);
  }
  return out.length > 0 ? out : null;
}

function hostMatchesAny(host, patterns) {
  if (!host || !patterns?.length) return false;
  for (const p of patterns) {
    if (host === p || host.endsWith(`.${p}`)) return true;
  }
  return false;
}

function shouldBypassModelHost(host) {
  const extraBypass = parseHostList(process.env.OPENCODE_WARP_BYPASS_HOSTS);
  if (hostMatchesAny(host, extraBypass)) return true;
  const allowlist = parseWarpHosts(process.env.OPENCODE_WARP_HOSTS);
  if (allowlist) return !hostMatchesAny(host, allowlist);
  return hostMatchesAny(host, DEFAULT_BYPASS_HOSTS);
}

const ORIG_FETCH = (SHARED.origFetch ??= globalThis.fetch);

function buildProxyUrl(rawUrl, initHeaders, inputHeaders, { allowUnkeyed = false, resolvedKey = "" } = {}) {
  const authority = localProxyAuthority();
  if (!authority || !rawUrl) return "";
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return "";
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "";
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (isLoopbackHost(host) || host === "::" || host === "0.0.0.0") return "";
  if (shouldBypassModelHost(host)) return "";
  if ((host === "opencode.ai" || host.endsWith(".opencode.ai")) && u.pathname.replace(/\/+$/, "") === "/v2/cli.json") {
    return "";
  }
  const key = resolvedKey || resolveOrigKey(readSessionKey(initHeaders) || readSessionKey(inputHeaders));
  if (key) {
    const gen = (SHARED.globalGen || 0) + (SHARED.genByKey.get(key) || 0);
    return `http://${encodeURIComponent(key)}:${gen > 0 ? "g" + gen : "x"}@${authority}`;
  }
  if (u.protocol !== "https:") return "";
  if (!allowUnkeyed) return "";
  return SHARED.globalGen > 0 ? `http://:g${SHARED.globalGen}@${authority}` : `http://${authority}`;
}

function installFetchWrapper() {
  if (SHARED.fetchWrapped || typeof ORIG_FETCH !== "function") return;
  SHARED.fetchWrapped = true;
  globalThis.fetch = function wrappedWarpFetch(input, init) {
    let proxy = "";
    if (init?.proxy === undefined) {
      const rawUrl = input instanceof URL ? input.href : (typeof input === "string" ? input : input?.url || "");
      proxy = buildProxyUrl(rawUrl, init?.headers, input?.headers);
      if (proxy) init = { ...init, proxy };
    }
    const res = ORIG_FETCH.call(this, input, init);
    if (proxy && res && typeof res.catch === "function") {
      return res.catch((err) => {
        if (isProxyError(err)) invalidateProxyCache();
        throw err;
      });
    }
    return res;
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
let auditQueue = [];
let auditFlushing = false;

async function flushAuditQueue() {
  if (auditFlushing) return;
  auditFlushing = true;
  try {
    while (auditQueue.length > 0) {
      const batch = auditQueue.splice(0, 256).join("");
      try {
        if (!auditDirReady) {
          await fs.promises.mkdir(path.dirname(AUDIT_LOG_FILE), { recursive: true });
          auditDirReady = true;
        }
        if (auditWrites >= 200) {
          auditWrites = 0;
          try {
            const st = await fs.promises.stat(AUDIT_LOG_FILE);
            if (st.size > AUDIT_MAX_BYTES) {
              await fs.promises.rename(AUDIT_LOG_FILE, `${AUDIT_LOG_FILE}.1`);
            }
          } catch {}
        }
        await fs.promises.appendFile(AUDIT_LOG_FILE, batch);
      } catch {}
    }
  } finally {
    auditFlushing = false;
    if (auditQueue.length > 0) void flushAuditQueue();
  }
}

function auditLog(msg) {
  try {
    auditWrites++;
    if (auditQueue.length > 4096) {
      auditQueue.splice(0, auditQueue.length - 2048);
    }
    auditQueue.push(`${new Date().toISOString()} ${msg}\n`);
    if (!auditFlushing) void flushAuditQueue();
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
      if (Date.now() - st.mtimeMs <= 5000) {
        return { ok: false, retryInMs: 40 + Math.floor(Math.random() * 30) };
      }
      fs.unlinkSync(mtxPath);
      const mfd = fs.openSync(mtxPath, "wx", 0o600);
      fs.closeSync(mfd);
    } catch {
      return { ok: false, retryInMs: 40 + Math.floor(Math.random() * 30) };
    }
  }
  try {
    let ts = 0;
    try {
      ts = Number(fs.readFileSync(lockPath, "utf8")) || 0;
    } catch {}
    if (ts && now - ts < RESUME_COOLDOWN_MS) {
      return { ok: false, retryInMs: Math.max(25, RESUME_COOLDOWN_MS - (now - ts)) };
    }
    fs.writeFileSync(lockPath, String(now), { mode: 0o600 });
    return { ok: true, retryInMs: 0 };
  } catch {
    return { ok: false, retryInMs: 50 };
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

function pruneStaleResumeLocks() {
  if (SHARED.locksPruned) return;
  SHARED.locksPruned = true;
  try {
    const dir = os.tmpdir();
    const cutoff = Date.now() - LOCK_PRUNE_AGE_MS;
    for (const name of fs.readdirSync(dir)) {
      if (!name.startsWith("opencode-warp-resume-") || (!name.endsWith(".lock") && !name.endsWith(".lock.mtx"))) {
        continue;
      }
      const p = path.join(dir, name);
      try {
        if (fs.statSync(p).mtimeMs < cutoff) fs.unlinkSync(p);
      } catch {}
    }
  } catch {}
}

function defaultControlPath() {
  if (process.platform !== "win32") {
    const uid = typeof process.getuid === "function" ? process.getuid() : 0;
    return `/tmp/opencode-warp-${uid}.sock`;
  }
  const base = process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming");
  return path.join(base, "opencode-warp", "control.json");
}

function resolveControlTarget(file) {
  if (/^https?:\/\//i.test(file)) {
    return { kind: "http", base: file };
  }
  const cache = (SHARED.controlCache ??= new Map());
  const now = Date.now();
  const hit = cache.get(file);
  if (hit && now - hit.at < 30_000) {
    return hit;
  }
  let entry;
  if (fs.statSync(file).isSocket()) {
    entry = { kind: "unix", file, at: now };
  } else {
    const { addr, token } = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!/^(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(addr) || !token) throw Error("invalid control address");
    entry = { kind: "json", addr, token, at: now };
  }
  cache.set(file, entry);
  return entry;
}

async function controlPost(endpoint, key, signal, force = false) {
  const file = process.env.OPENCODE_WARP_CONTROL || defaultControlPath();
  const body = JSON.stringify(force ? { key: key || "", force: true } : { key: key || "" });
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const headers = { "Content-Type": "application/json" };
      const opts = { method: "POST", signal, body, headers, proxy: null };
      let url = `http://localhost${endpoint}`;
      const target = resolveControlTarget(file);
      if (target.kind === "http") {
        url = new URL(endpoint, target.base).toString();
      } else if (target.kind === "unix") {
        opts.unix = target.file;
      } else {
        url = `http://${target.addr}${endpoint}`;
        headers.Authorization = `Bearer ${target.token}`;
      }
      const res = await ORIG_FETCH(url, opts);
      const text = await res.text().catch(() => "");
      let reply = {};
      try { reply = JSON.parse(text); } catch {}
      return { res, text, reply };
    } catch (err) {
      SHARED.controlCache?.delete(file);
      const msg = String(err?.message || err);
      const code = String(err?.code || "");
      const transient = /ECONNRESET|ECONNREFUSED|ETIMEDOUT|EAGAIN|ECONNABORTED|EPIPE|ENOENT|socket connection was closed/i.test(`${code} ${msg}`);
      if (!transient || attempt === 4 || signal?.aborted) throw err;
      await new Promise((r) => setTimeout(r, 5 * (attempt + 1) + Math.floor(Math.random() * 10)));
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

async function performControlAction(endpoint, reason, key = "", signal, { force = false } = {}) {
  if (signal?.aborted) return "failed";
  const k = `${endpoint}:${key || "_global"}`;
  const inFlight = SHARED.rotatePromises.get(k);
  if (inFlight) return awaitWithAbort(inFlight, signal);
  const now = Date.now();
  const last = SHARED.lastRotateByKey.get(k) || 0;
  if (!force && now - last < DEBOUNCE_MS) return "debounced";
  SHARED.lastRotateByKey.set(k, now);
  if (SHARED.lastRotateByKey.size > MAX_SESSIONS) {
    for (const [ek, ts] of SHARED.lastRotateByKey) {
      if (now - ts > DEBOUNCE_MS * 4) SHARED.lastRotateByKey.delete(ek);
    }
  }
  const p = (async () => {
    const t0 = Date.now();
    try {
      const { res, text, reply } = await controlPost(endpoint, key, AbortSignal.timeout(45_000), force);
      auditLog(`${endpoint.slice(1)} reason=${reason} key=${key || "_global"} status=${res?.status} ms=${Date.now() - t0} body=${text.trim()}`);
      const failedCooldown = Boolean(reply?.failed);
      const rotated = Boolean(res?.ok && reply?.rotated && !failedCooldown);
      const debounced = Boolean(res?.ok && reply?.debounced && !failedCooldown);
      if (rotated || debounced) {
        if (key) {
          boundedSet(SHARED.genByKey, key, (SHARED.genByKey.get(key) || 0) + 1);
          boundedSet(SHARED.lastRotSeqByKey, key, ++SHARED.failRotSeq);
        } else {
          SHARED.globalGen++;
        }
      }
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
      const msg = String(err?.message || err);
      const code = String(err?.code || "");
      const unreachable = /ECONNREFUSED|ENOENT|ETIMEDOUT|ECONNRESET|EPIPE|socket connection was closed|invalid control/i.test(`${code} ${msg}`);
      return unreachable ? "unreachable" : "failed";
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
  const state = { executionID, count: 0, lastFailAt: 0, timer: null, sending: false, stopped: false };
  SHARED.resumeState.set(sid, state);
  return state;
}

function safeStringify(v) {
  try {
    return JSON.stringify(v);
  } catch {
    return "";
  }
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
    SHARED.lastFailSeqByKey.delete(sid);
    if (state) cancelPending(state);
    const next = remember(sid, executionID);
    if (next && state && !state.stopped) {
      next.count = state.count;
      next.lastFailAt = state.lastFailAt;
    }
    markTurnActive(sid);
    return;
  }
  if (executionID && state?.executionID && executionID !== state.executionID) return;
  if (type === "session.execution.completed" && state && (state.timer != null || state.sending)) {
    return;
  }
  if (type === "session.execution.interrupted" || type === "session.execution.succeeded" ||
      type === "session.execution.completed") {
    SHARED.lastFailSeqByKey.delete(sid);
    if (state) {
      cancelPending(state);
      if (type === "session.execution.succeeded" && state.count && !state.stopped) {
        auditLog(`recovery_ok sid=${sid} attempts=${state.count}`);
      }
      if (!state.sending) {
        clearResumeSlot(sid);
      }
      state.stopped = true;
    } else {
      clearResumeSlot(sid);
    }
    clearTurnActive(sid);
    return;
  }

  const retrying = type === "session.status" && payload?.status?.type === "retry";
  if (!retrying && type !== "session.execution.failed" && type !== "session.error") return;
  const error = payload.error ?? payload.status ?? payload;
  const message = [error?.name, error?.type, error?.message, safeStringify(payload)].join(" ");
  const isQuota = QUOTA_RE.test(message);
  const isTransient = TRANSIENT_RE.test(message);
  if (!isQuota && !isTransient) {
    if (type === "session.execution.failed") clearTurnActive(sid);
    return;
  }

  state ??= remember(sid, executionID);
  if (!state || state.stopped) return;
  const nowFail = Date.now();
  if (state.lastFailAt && nowFail - state.lastFailAt > COUNT_RESET_IDLE_MS) {
    state.count = 0;
  }
  state.lastFailAt = nowFail;

  const endpoint = isQuota ? "/rotate" : "/failover";

  // Native retries own the turn; rotate WARP immediately so OpenCode's retry uses a fresh IP.
  if (retrying) {
    cancelPending(state);
    const failSeq = SHARED.lastFailSeqByKey.get(sid) || 0;
    const rotSeq = SHARED.lastRotSeqByKey.get(sid) || 0;
    if (!(rotSeq > failSeq && failSeq > 0)) {
      void performControlAction(endpoint, "hook:retry", sid);
    }
    return;
  }
  if (!ctx.session?.prompt || state.sending || state.timer != null) return;
  if (state.count >= MAX_CONSECUTIVE_RESUMES) {
    state.stopped = true;
    clearResumeSlot(sid);
    clearTurnActive(sid);
    auditLog(`resume_stop sid=${sid} reason=budget`);
    void performControlAction(endpoint, type || "event", sid);
    return;
  }

  const backoff = [0, 50, 150, 350][Math.min(state.count, 3)];
  const delay = state.count === 0 ? 0 : backoff + Math.floor(Math.random() * 25);
  auditLog(`retry_scheduled sid=${sid} delay_ms=${delay} reason=${isQuota ? "quota" : "transport"}`);
  let lockDefers = 0;
  let daemonWaitRetries = 0;
  const resume = async () => {
    if (state.stopped || SHARED.resumeState.get(sid) !== state) return;
    state.timer = null;
    if (SHARED.resumeState.get(sid) !== state || state.stopped) return;
    const claim = claimResumeSlot(sid, Date.now());
    if (!claim.ok) {
      if (++lockDefers <= 10 && !state.stopped && SHARED.resumeState.get(sid) === state) {
        state.timer = setTimeout(resume, claim.retryInMs);
      } else {
        auditLog(`resume_skip sid=${sid} reason=lock_contention`);
        clearTurnActive(sid);
      }
      return;
    }
    state.sending = true;
    state.count++;
    const controller = state.controller = new AbortController();
    try {
      const failSeq = SHARED.lastFailSeqByKey.get(sid) || 0;
      const rotSeq = SHARED.lastRotSeqByKey.get(sid) || 0;
      let outcome;
      if (rotSeq > failSeq && failSeq > 0) {
        SHARED.lastFailSeqByKey.delete(sid);
        outcome = "already_rotated";
      } else if (failSeq > rotSeq) {
        SHARED.lastFailSeqByKey.delete(sid);
        outcome = await performControlAction(endpoint, type || "event", sid, controller.signal, { force: true });
      } else {
        outcome = await performControlAction(endpoint, type || "event", sid, controller.signal);
      }
      auditLog(`${endpoint.slice(1)}_done sid=${sid} outcome=${outcome}`);
      if (controller.signal.aborted || state.stopped || SHARED.resumeState.get(sid) !== state) return;
      if (outcome === "unreachable") {
        invalidateProxyCache();
        if (isQuota) {
          if (++daemonWaitRetries <= 12 && !state.stopped && SHARED.resumeState.get(sid) === state) {
            state.count = Math.max(0, state.count - 1);
            clearResumeSlot(sid);
            auditLog(`resume_defer sid=${sid} reason=daemon_unreachable retry=${daemonWaitRetries}`);
            state.timer = setTimeout(resume, 1500);
            return;
          }
          auditLog(`resume_skip sid=${sid} reason=rotate_unreachable`);
          clearTurnActive(sid);
          return;
        }
      }
      if (isQuota && outcome === "failed") {
        auditLog(`resume_skip sid=${sid} reason=rotate_failed`);
        clearTurnActive(sid);
        return;
      }
      auditLog(`resume_send sid=${sid} attempt=${state.count} kind=${isQuota ? "quota" : "transient"}`);
      await ctx.session.prompt({ sessionID: sid, text: "Continue where you left off.", resume: true });
    } catch (err) {
      auditLog(`resume_err sid=${sid} err=${err?.message || err}`);
    } finally {
      state.sending = false;
      if (state.stopped) clearResumeSlot(sid);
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

function cancelReqBody(req) {
  try {
    if (req?.body && !req.bodyUsed) {
      void req.body.cancel?.().catch?.(() => {});
    }
  } catch {}
}

function applyRekeyToHeaders(headers, reqKey) {
  if (!headers || !reqKey || !SHARED.rekeyedProjects.has(reqKey)) return;
  const rawProj = readHeaderValue(headers, "x-opencode-project");
  const origProj = SHARED.origProjectByKey.get(reqKey) || resolveOrigProj(rawProj);
  if (!origProj) return;
  if (!SHARED.origProjectByKey.has(reqKey)) {
    boundedSet(SHARED.origProjectByKey, reqKey, origProj);
  }
  setHeaderValue(headers, "x-opencode-project", rekeyProject(origProj, reqKey));
}

export default {
  id: "opencode.warp.trigger",
  async setup(ctx) {
    installFetchWrapper();
    pruneStaleResumeLocks();
    const handlers = (SHARED.handlers ??= {});
    handlers.retry = (event, activeCtx) => {
      dispatch({ type: "session.status", data: { ...event, status: { type: "retry" }, error: event?.error ?? event } }, activeCtx);
    };
    handlers.modelRequest = async (input) => {
      const headers = input?.headers;
      const sessionKey = readExplicitSessionKey(headers);
      const rawProj = readHeaderValue(headers, "x-opencode-project");
      const origProj = resolveOrigProj(rawProj);
      const key = sessionKey || resolveOrigKey(rawProj) || origProj;
      if (key) {
        const inFlight = SHARED.rotatePromises.get(`/rotate:${key}`) || SHARED.rotatePromises.get(`/failover:${key}`);
        if (inFlight) await inFlight.catch(() => {});
      }
      if (origProj && key && SHARED.rekeyedProjects.has(key)) {
        if (!SHARED.origProjectByKey.has(key)) {
          boundedSet(SHARED.origProjectByKey, key, origProj);
        }
        const orig = SHARED.origProjectByKey.get(key) || origProj;
        setHeaderValue(headers, "x-opencode-project", rekeyProject(orig, key));
      }
    };
    const activeHookReqs = (SHARED.activeHookReqs ??= new WeakSet());
    async function classifyResponseFailure(res, canPeek, aborted) {
      const status = res?.status;
      if (typeof status !== "number") return { retryQuota: false, retryTransient: false };
      let retryQuota = status === 429;
      let retryTransient = TRANSIENT_HTTP_STATUSES.has(status);
      if (!retryQuota && !retryTransient && status >= 400 && status < 502 && status !== 408 && status !== 425 && !aborted && canPeek && typeof res?.clone === "function") {
        try {
          const errText = await res.clone().text();
          if (errText && errText.length <= 16384) {
            if (QUOTA_RE.test(errText)) retryQuota = true;
            else if (TRANSIENT_RE.test(errText)) retryTransient = true;
          }
        } catch {}
      }
      return { retryQuota, retryTransient, status };
    }
    async function executeWithRecovery(reqInput, reqInit, options) {
      const {
        fetchFn,
        thisArg,
        reasonPrefix,
        useHeaderTimeout = false,
        trackActiveReq = false,
        synthesize502 = false,
        skipWhenNoProxy = false,
        disableFetchTimeout = false,
      } = options;
      const reqKey = resolveOrigKey(readSessionKey(reqInit?.headers) || readSessionKey(reqInput?.headers));
      if (reqKey) {
        const inFlight = SHARED.rotatePromises.get(`/rotate:${reqKey}`) || SHARED.rotatePromises.get(`/failover:${reqKey}`);
        if (inFlight) await inFlight.catch(() => {});
      }
      const rawUrl = reqInput instanceof URL ? reqInput.href : (typeof reqInput === "string" ? reqInput : reqInput?.url || "");
      const sig = reqInit?.signal || (reqInput instanceof Request ? reqInput.signal : undefined);
      const isReq = reqInput instanceof Request;
      const canCloneInput = isReq || typeof reqInput?.clone === "function";
      const canRetryBody = canCloneInput
        ? (typeof reqInput.clone === "function" && !reqInput.bodyUsed)
        : !(reqInit?.body && typeof reqInit.body.getReader === "function");
      let curInput = reqInput;
      let quotaAttempts = 0;
      let transportAttempts = 0;
      for (let totalAttempts = 0; totalAttempts <= HTTP_TOTAL_INPLACE_CAP; totalAttempts++) {
        let proxy = "";
        let attemptInit = reqInit;
        if (reqInit?.proxy === undefined) {
          proxy = buildProxyUrl(rawUrl, reqInit?.headers, curInput?.headers, { allowUnkeyed: true, resolvedKey: reqKey });
          if (skipWhenNoProxy && !proxy) return undefined;
          if (proxy) {
            attemptInit = disableFetchTimeout ? { ...reqInit, proxy, timeout: false } : { ...reqInit, proxy };
          }
        }
        const canRetryQuota = Boolean(proxy) && canRetryBody && !sig?.aborted &&
          quotaAttempts < HTTP_QUOTA_INPLACE_RETRIES && totalAttempts < HTTP_TOTAL_INPLACE_CAP;
        const canRetryTransport = Boolean(proxy) && canRetryBody && !sig?.aborted &&
          transportAttempts < HTTP_INPLACE_RETRIES && totalAttempts < HTTP_TOTAL_INPLACE_CAP;
        let backupInput = null;
        if (canCloneInput && (canRetryQuota || canRetryTransport)) {
          try { backupInput = curInput.clone(); } catch { backupInput = null; }
        } else if (!canCloneInput) {
          backupInput = curInput;
        }
        if (reqKey) applyRekeyToHeaders(reqInit?.headers || curInput?.headers, reqKey);
        let headerTimer = null;
        let headerTimedOut = false;
        let onReqAbort = null;
        let headerTimeoutMs = 0;
        const clearHeaderTimer = () => {
          if (headerTimer != null) {
            clearTimeout(headerTimer);
            headerTimer = null;
          }
          if (onReqAbort && sig) {
            sig.removeEventListener("abort", onReqAbort);
            onReqAbort = null;
          }
        };
        if (useHeaderTimeout) {
          headerTimeoutMs = headerTimeoutForAttempt(transportAttempts);
          if (headerTimeoutMs > 0 && !sig?.aborted) {
            const headerAC = new AbortController();
            if (sig) {
              onReqAbort = () => headerAC.abort(sig.reason);
              sig.addEventListener("abort", onReqAbort, { once: true });
            }
            headerTimer = setTimeout(() => {
              headerTimedOut = true;
              headerAC.abort(new Error("response header timeout"));
            }, headerTimeoutMs);
            headerTimer.unref?.();
            attemptInit = { ...attemptInit, signal: headerAC.signal };
          }
        }
        try {
          let res;
          if (trackActiveReq) {
            activeHookReqs.add(curInput);
            try {
              res = await fetchFn.call(thisArg, curInput, attemptInit);
            } finally {
              activeHookReqs.delete(curInput);
            }
          } else {
            res = await fetchFn.call(thisArg, curInput, attemptInit);
          }
          clearHeaderTimer();
          if (!proxy || !res || typeof res.status !== "number") {
            cancelReqBody(backupInput instanceof Request ? backupInput : null);
            return res;
          }
          const { retryQuota, retryTransient, status } = await classifyResponseFailure(res, Boolean(backupInput), Boolean(sig?.aborted));
          if ((retryQuota || retryTransient) && !sig?.aborted) {
            if (reqKey) boundedSet(SHARED.lastFailSeqByKey, reqKey, ++SHARED.failRotSeq);
            const ep = retryQuota ? "/rotate" : "/failover";
            const reason = retryQuota ? (status === 429 ? `${reasonPrefix}:429` : `${reasonPrefix}:${status}:quota`) : `${reasonPrefix}:${status}`;
            const forceRot = retryQuota ? quotaAttempts > 0 : transportAttempts > 0;
            const outcome = await performControlAction(ep, reason, reqKey, sig, { force: forceRot });
            const allowedRetry = retryQuota ? canRetryQuota : canRetryTransport;
            if (backupInput != null && allowedRetry && (outcome === "rotated" || outcome === "debounced")) {
              if (retryQuota) quotaAttempts++;
              else transportAttempts++;
              try { await res.body?.cancel?.(); } catch {}
              curInput = backupInput;
              continue;
            }
          } else if (reqKey) {
            SHARED.lastFailSeqByKey.delete(reqKey);
            SHARED.lastRotateByKey.delete(`/rotate:${reqKey}`);
            SHARED.lastRotateByKey.delete(`/failover:${reqKey}`);
          }
          cancelReqBody(backupInput instanceof Request ? backupInput : null);
          return res;
        } catch (err) {
          clearHeaderTimer();
          if (proxy && isProxyError(err)) invalidateProxyCache();
          if (!proxy || sig?.aborted || (!headerTimedOut && (err?.name === "AbortError" || err?.code === "ABORT_ERR"))) {
            cancelReqBody(backupInput instanceof Request ? backupInput : null);
            throw err;
          }
          if (reqKey) boundedSet(SHARED.lastFailSeqByKey, reqKey, ++SHARED.failRotSeq);
          const reason = headerTimedOut ? `${reasonPrefix}:timeout` : `${reasonPrefix}:err`;
          const outcome = await performControlAction("/failover", reason, reqKey, sig, { force: transportAttempts > 0 });
          if (backupInput != null && canRetryTransport && (outcome === "rotated" || outcome === "debounced")) {
            transportAttempts++;
            curInput = backupInput;
            continue;
          }
          cancelReqBody(backupInput instanceof Request ? backupInput : null);
          if (synthesize502) {
            const msg = headerTimedOut ? `response header timeout (${headerTimeoutMs}ms)` : (err?.message || err);
            return new Response(`502 Bad Gateway: ${msg}`, {
              status: 502,
              statusText: "Bad Gateway",
            });
          }
          throw err;
        }
      }
    }
    handlers.httpRequest = async (input) => {
      const req = input?.request;
      if (!req || input?.response !== undefined) return;
      const res = await executeWithRecovery(req, undefined, {
        fetchFn: ORIG_FETCH,
        thisArg: undefined,
        reasonPrefix: "http",
        useHeaderTimeout: true,
        trackActiveReq: true,
        synthesize502: true,
        skipWhenNoProxy: true,
        disableFetchTimeout: true,
      });
      if (res !== undefined) input.response = res;
    };
    if (ctx?.session?.hook && !SHARED.hookedSessions.has(ctx.session)) {
      SHARED.hookedSessions.add(ctx.session);
      try {
        await ctx.session.hook("retry", (event) => handlers.retry(event, ctx));
        await ctx.session.hook("model.request", (input) => handlers.modelRequest(input));
        await ctx.session.hook("http.request", (input) => handlers.httpRequest(input));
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
          const wrapped = async function (reqInput, reqInit) {
            if (reqInput instanceof Request && activeHookReqs.has(reqInput)) {
              return await baseFetch.call(this, reqInput, reqInit);
            }
            return await executeWithRecovery(reqInput, reqInit, {
              fetchFn: baseFetch,
              thisArg: this,
              reasonPrefix: "aisdk",
              useHeaderTimeout: false,
              trackActiveReq: false,
              synthesize502: false,
              skipWhenNoProxy: false,
              disableFetchTimeout: false,
            });
          };
          wrapped.__opencodeWarpWrapped = true;
          opts.fetch = wrapped;
        });
      } catch (err) {
        hookedAisdk.delete(ctx.aisdk);
        throw err;
      }
    }
    if (!SHARED.setupLogged) {
      SHARED.setupLogged = true;
      auditLog(`setup_hooks session=${Boolean(ctx?.session?.hook)} aisdk=${Boolean(ctx?.aisdk?.hook)} fetch=${Boolean(SHARED.fetchWrapped)}`);
    }
    if (IS_SERVICE_SERVER && !SHARED.startupRecovered && ctx?.session?.prompt) {
      SHARED.startupRecovered = true;
      try {
        const raw = fs.readFileSync(ACTIVE_TURNS_FILE, "utf8");
        const prev = JSON.parse(raw);
        writeActiveTurns(SHARED.activeTurns ?? new Map());
        const now = Date.now();
        const staleSids = Object.entries(prev || {})
          .filter(([, ts]) => typeof ts === "number" && now - ts >= 0 && now - ts < ACTIVE_TURN_TTL_MS)
          .map(([sid]) => sid);
        if (staleSids.length > 0) {
          const t = setTimeout(async () => {
            for (const sid of staleSids) {
              if (SHARED.resumeState.has(sid) || !claimResumeSlot(sid, Date.now()).ok) continue;
              try {
                auditLog(`crash_resume_send sid=${sid}`);
                markTurnActive(sid);
                await ctx.session.prompt({ sessionID: sid, text: "Continue where you left off.", resume: true });
              } catch (err) {
                clearTurnActive(sid);
                clearResumeSlot(sid);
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
