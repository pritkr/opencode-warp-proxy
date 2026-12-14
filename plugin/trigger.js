import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const QUOTA_RE = /FreeUsageLimitError|Free usage limit reached|used today's free messages|Upgrade to OpenCode Go|provider\.free-limit|not available in your country|Too Many Requests|QuotaExceeded|\b(?:status(?:Code)?["']?\s*[:=]\s*|HTTP[/\s\d.]*)429\b/i;
const TRANSIENT_RE = /ECONNRESET|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|ENETUNREACH|EHOSTUNREACH|ERR_PROXY_TUNNEL|502 Bad Gateway|Endpoint is unavailable|socket connection was closed unexpectedly|Connection lost while reading|Invalid chunk body|Transport: error/i;
const PROXY_502_RE = /ERR_PROXY_TUNNEL|502 Bad Gateway/i;
const DEBOUNCE_MS = 250;
const RESUME_COOLDOWN_MS = 500;
const MAX_CONSECUTIVE_RESUMES = 8;
const RECONNECT_MS = 1000;
const RECENT_ROTATE_MS = 3000;

const SHARED = (globalThis.__opencodeWarpTrigger ??= {
  salt: crypto.randomBytes(16).toString("hex"),
  saltByKey: new Map(),
  origProjectByKey: new Map(),
  lastRotateByKey: new Map(),
  rotatePromises: new Map(),
  resumeState: new Map(),
  retryRotated: new Map(),
  rekeyedProjects: new Set(),
  subscribed: false,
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
    if (!init || init.proxy === undefined) {
      const authority = localProxyAuthority();
      if (authority) {
        try {
          const rawUrl = input instanceof URL ? input.href : (typeof input === "string" ? input : input?.url || "");
          if (rawUrl.startsWith("https://")) {
            const u = new URL(rawUrl);
            const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
            if (h !== "127.0.0.1" && h !== "localhost" && h !== "::1") {
              const key =
                readHeaderValue(init?.headers, "x-opencode-session") ||
                readHeaderValue(input?.headers, "x-opencode-session") ||
                readHeaderValue(init?.headers, "x-opencode-project") ||
                readHeaderValue(input?.headers, "x-opencode-project");
              if (key) {
                const safeUser = encodeURIComponent(key);
                const nextInit = init ? { ...init, proxy: `http://${safeUser}:x@${authority}` } : { proxy: `http://${safeUser}:x@${authority}` };
                return ORIG_FETCH.call(this, input, nextInit);
              }
            }
          }
        } catch {}
      }
    }
    return ORIG_FETCH.call(this, input, init);
  };
}

installFetchWrapper();

function rotateSalt(key = "") {
  const fresh = crypto.randomBytes(16).toString("hex");
  const saltByKey = (SHARED.saltByKey ??= new Map());
  if (!key) {
    SHARED.salt = fresh;
    saltByKey.clear();
    return;
  }
  if (saltByKey.size >= 1024 && !saltByKey.has(key)) {
    let victim;
    for (const k of saltByKey.keys()) {
      if (!SHARED.rekeyedProjects.has(k)) {
        victim = k;
        break;
      }
      if (victim === undefined) victim = k;
    }
    if (victim !== undefined) saltByKey.delete(victim);
  }
  saltByKey.set(key, fresh);
}

function deriveProjectId(realProjectId, key = "") {
  const salt = (key && SHARED.saltByKey?.get(key)) || SHARED.salt;
  return crypto
    .createHmac("sha256", salt)
    .update(`${realProjectId || "default-project"}:${key}`)
    .digest("hex")
    .slice(0, 40);
}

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

function defaultControlPath() {
  if (process.platform !== "win32") {
    const uid = typeof process.getuid === "function" ? process.getuid() : 0;
    return `/tmp/opencode-warp-${uid}.sock`;
  }
  const home = os.homedir();
  const base = process.env.APPDATA || path.join(home, "AppData", "Roaming");
  return path.join(base, "opencode-warp", "control.json");
}

async function triggerRotate(key) {
  const target = process.env.OPENCODE_WARP_CONTROL || defaultControlPath();
  const body = JSON.stringify({ key: key || "" });
  const headers = { "Content-Type": "application/json" };
  const signal = AbortSignal.timeout(45_000);
  if (/^https?:\/\//i.test(target)) return ORIG_FETCH(new URL("/rotate", target), { method: "POST", headers, body, signal });
  if (fs.statSync(target).isSocket()) return ORIG_FETCH("http://localhost/rotate", { method: "POST", headers, body, unix: target, signal });
  const { addr, token } = JSON.parse(fs.readFileSync(target, "utf8"));
  if (token) headers.Authorization = `Bearer ${token}`;
  return ORIG_FETCH(`http://${addr}/rotate`, { method: "POST", headers, body, signal });
}

async function performRotation(reason, key = "") {
  const k = key || "_global";
  const inFlight = SHARED.rotatePromises.get(k);
  if (inFlight) return inFlight;
  const now = Date.now();
  const last = SHARED.lastRotateByKey.get(k) || 0;
  if (now - last < DEBOUNCE_MS) return { rotated: false, debounced: false, localDebounced: true };
  SHARED.lastRotateByKey.set(k, now);
  if (SHARED.lastRotateByKey.size > 1024) {
    for (const [ek, ts] of SHARED.lastRotateByKey) {
      if (now - ts > DEBOUNCE_MS * 4) SHARED.lastRotateByKey.delete(ek);
    }
  }
  const p = (async () => {
    try {
      const res = await triggerRotate(key);
      const body = await res.text().catch(() => "");
      auditLog(`rotate reason=${reason} key=${k} status=${res?.status} body=${body.trim()}`);
      let rotatedOk = res?.ok === true;
      let debounced = false;
      if (rotatedOk) {
        try {
          const parsed = JSON.parse(body);
          if (parsed?.debounced && !parsed?.rotated) {
            rotatedOk = false;
            debounced = true;
          }
        } catch {}
      }
      if (rotatedOk) {
        rotateSalt(key);
      } else if (debounced && key) {
        rotateSalt(key);
      }
      if ((rotatedOk || debounced) && key) {
        if (SHARED.rekeyedProjects.size >= 1024) {
          const oldest = SHARED.rekeyedProjects.values().next().value;
          if (oldest !== undefined) SHARED.rekeyedProjects.delete(oldest);
        }
        SHARED.rekeyedProjects.add(key);
      }
      if (!rotatedOk && !debounced) {
        SHARED.lastRotateByKey.delete(k);
      }
      return { rotated: rotatedOk, debounced };
    } catch (e) {
      SHARED.lastRotateByKey.delete(k);
      auditLog(`rotate_err reason=${reason} key=${k} err=${e?.message || e}`);
      return { rotated: false, debounced: false };
    } finally {
      SHARED.rotatePromises.delete(k);
    }
  })();
  SHARED.rotatePromises.set(k, p);
  return p;
}

async function handleEvent(ev, ctx) {
  const payload = ev?.data || ev?.properties || ev;
  if (ev?.type === "session.execution.interrupted") {
    const sid = payload?.sessionID || ev?.durable?.aggregateID;
    if (sid && SHARED.resumeState.has(sid)) {
      const prev = SHARED.resumeState.get(sid);
      if (prev.timerId) {
        clearTimeout(prev.timerId);
        prev.timerId = null;
      }
      prev.inFlightSince = 0;
      SHARED.resumeState.delete(sid);
    }
    return;
  }
  const isCompleted =
    ev?.type === "session.execution.succeeded" ||
    ev?.type === "session.execution.completed";
  const isIdle =
    ev?.type === "session.idle" ||
    (ev?.type === "session.status" && payload?.status?.type === "idle");
  if (isCompleted || isIdle) {
    const sid = payload?.sessionID || ev?.durable?.aggregateID;
    if (sid && SHARED.resumeState.has(sid)) {
      const prev = SHARED.resumeState.get(sid);
      if (isCompleted || (prev.sentAt && Date.now() - prev.sentAt > 500)) {
        if (prev.timerId) {
          clearTimeout(prev.timerId);
          prev.timerId = null;
        }
        prev.inFlightSince = 0;
        auditLog(`recovery_ok sid=${sid} attempts=${prev.count} kind=resume`);
        SHARED.resumeState.delete(sid);
        SHARED.retryRotated.delete(sid);
      }
    } else if (sid && SHARED.retryRotated.has(sid)) {
      const ts = SHARED.retryRotated.get(sid);
      if (isCompleted || Date.now() - ts > 500) {
        auditLog(`recovery_ok sid=${sid} attempts=1 kind=hook_retry`);
        SHARED.retryRotated.delete(sid);
      }
    }
    return;
  }
  const isError = ev?.type === "session.execution.failed" || ev?.type === "session.error";
  const isRetry = ev?.type === "session.status" && payload?.status?.type === "retry";
  if (!isError && !isRetry) return;
  const rawPayload = JSON.stringify(payload);
  const isQuota = QUOTA_RE.test(rawPayload);
  const isTransient = isError && TRANSIENT_RE.test(rawPayload);
  if (!isQuota && !isTransient) return;

  const sessionID = payload?.sessionID || payload?.session?.id || ev?.durable?.aggregateID;
  const now = Date.now();
  if (isError && ctx.session?.prompt && sessionID) {
    const st = SHARED.resumeState.get(sessionID) || { count: 0, lastAt: 0, sentAt: 1, inFlightSince: 0 };
    if (st.lastAt && now - st.lastAt > 60_000) {
      st.count = 0;
    }
    const pendingSend = Boolean(st.inFlightSince && now - st.inFlightSince < 60_000);
    if (st.count >= MAX_CONSECUTIVE_RESUMES || pendingSend || now - st.lastAt < RESUME_COOLDOWN_MS || !claimResumeSlot(sessionID, now)) {
      auditLog(`resume_skip sid=${sessionID} count=${st.count}`);
      if (isQuota) await performRotation(ev?.type || "event", sessionID);
      return;
    }
    // Claim synchronously before awaiting rotation so concurrent events cannot double-fire.
    const nextAttempt = st.count + 1;
    const entry = { count: nextAttempt, lastAt: now, sentAt: 0, inFlightSince: now, timerId: null };
    if (SHARED.resumeState.size >= 1024) {
      for (const [k, v] of SHARED.resumeState) {
        if (!v?.inFlightSince || now - v.inFlightSince >= 60_000) {
          SHARED.resumeState.delete(k);
          break;
        }
      }
    }
    SHARED.resumeState.set(sessionID, entry);
    const isProxy502 = !isQuota && PROXY_502_RE.test(rawPayload);
    if (isQuota || isProxy502) {
      const retryTs = SHARED.retryRotated.get(sessionID) || 0;
      const inFlightList = [
        SHARED.rotatePromises.get(sessionID),
        SHARED.rotatePromises.get("_global"),
      ].filter(Boolean);
      if (inFlightList.length > 0) {
        // A retry-hook or global rotation is already running: wait
        // for that tunnel instead of resuming onto the old egress.
        const results = await Promise.all(inFlightList);
        if (!results.some((r) => r?.rotated)) {
          await new Promise((r) => setTimeout(r, 1200 + Math.floor(Math.random() * 500)));
        }
      } else if (!retryTs || now - retryTs > RECENT_ROTATE_MS) {
        const res = await performRotation(isProxy502 ? "transient:proxy" : (ev?.type || "event"), sessionID);
        if (!res?.rotated) {
          // Another session just rotated; stagger briefly so 50 agents don't stampede the same slot.
          await new Promise((r) => setTimeout(r, 1200 + Math.floor(Math.random() * 500)));
        }
      }
    }
    if (SHARED.resumeState.get(sessionID) !== entry) {
      entry.inFlightSince = 0;
      return;
    }
    entry.lastAt = Date.now();
    const delayMs = isQuota ? 100 : Math.min(8000, 1000 * (2 ** Math.max(0, nextAttempt - 1)));
    auditLog(`resume_send sid=${sessionID} attempt=${nextAttempt} kind=${isQuota ? "quota" : (isProxy502 ? "proxy502" : "transient")}`);
    entry.timerId = setTimeout(() => {
      entry.timerId = null;
      if (SHARED.resumeState.get(sessionID) !== entry) {
        entry.inFlightSince = 0;
        return;
      }
      try {
        entry.sentAt = Date.now();
        Promise.resolve(
          ctx.session.prompt({
            sessionID,
            text: "Continue where you left off.",
            resume: true,
          })
        )
          .catch((e) => auditLog(`resume_err sid=${sessionID} err=${e?.message || e}`))
          .finally(() => {
            entry.inFlightSince = 0;
          });
      } catch (e) {
        entry.inFlightSince = 0;
        auditLog(`resume_err sid=${sessionID} err=${e?.message || e}`);
      }
    }, delayMs);
  } else if (isQuota) {
    await performRotation(ev?.type || "event", sessionID || "");
  }
}

export default {
  id: "opencode.warp.trigger",
  async setup(ctx) {
    installFetchWrapper();
    const hookedSessions = (SHARED.hookedSessions ??= new WeakSet());
    if (ctx?.session?.hook && !hookedSessions.has(ctx.session)) {
      hookedSessions.add(ctx.session);
      try {
        await ctx.session.hook("model.request", (event) => {
          const headers = event?.headers;
          if (!headers) {
            auditLog(`model_req no_headers keys=${Object.keys(event || {}).join(",")}`);
            return;
          }
          const sid =
            readHeaderValue(headers, "x-opencode-session") ||
            readHeaderValue(headers, "x-opencode-session-id") ||
            readHeaderValue(headers, "x-session-affinity") ||
            readHeaderValue(headers, "x-session-id");
          const proj = readHeaderValue(headers, "x-opencode-project");
          const rekeyKey = sid || proj;
          if (!rekeyKey || !SHARED.rekeyedProjects.has(rekeyKey) || !proj) return;
          const origMap = (SHARED.origProjectByKey ??= new Map());
          let origProj = origMap.get(rekeyKey);
          if (!origProj) {
            origProj = proj;
            if (origMap.size >= 1024) {
              const oldest = origMap.keys().next().value;
              if (oldest !== undefined) origMap.delete(oldest);
            }
            origMap.set(rekeyKey, origProj);
          }
          setHeaderValue(headers, "x-opencode-project", deriveProjectId(origProj, rekeyKey));
        });

        await ctx.session.hook("retry", async (event) => {
          if (!QUOTA_RE.test(JSON.stringify(event?.error || event))) return;
          const sid = event?.sessionID || event?.session?.id || "";
          const res = await performRotation("hook:retry", sid);
          if ((res?.rotated || res?.debounced) && sid) {
            if (SHARED.retryRotated.size >= 1024) {
              const oldest = SHARED.retryRotated.keys().next().value;
              if (oldest !== undefined) SHARED.retryRotated.delete(oldest);
            }
            SHARED.retryRotated.set(sid, Date.now());
          }
        });
      } catch (err) {
        hookedSessions.delete(ctx.session);
        throw err;
      }
    }

    if (!ctx?.event?.subscribe) return;
    const gen = (SHARED.gen = (SHARED.gen || 0) + 1);

    (async () => {
      while (SHARED.gen === gen) {
        try {
          for await (const ev of ctx.event.subscribe()) {
            if (SHARED.gen !== gen) break;
            void handleEvent(ev, ctx).catch(() => {});
          }
        } catch {}
        if (SHARED.gen !== gen) break;
        await new Promise((r) => setTimeout(r, RECONNECT_MS));
      }
    })();
  },
};
