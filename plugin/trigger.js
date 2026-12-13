import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const QUOTA_RE = /FreeUsageLimitError|Free usage limit reached|provider\.free-limit|not available in your country|429/i;
const TRANSIENT_RE = /ECONNRESET|socket connection was closed unexpectedly|Connection lost while reading|Invalid chunk body|Transport: error/i;
const DEBOUNCE_MS = 250;
const RESUME_COOLDOWN_MS = 500;
const MAX_CONSECUTIVE_RESUMES = 8;
const RECONNECT_MS = 1000;

const SHARED = (globalThis.__opencodeWarpTrigger ??= {
  salt: crypto.randomBytes(16).toString("hex"),
  lastRotateByKey: new Map(),
  rotatePromises: new Map(),
  resumeState: new Map(),
  retryRotated: new Map(),
  subscribed: false,
  fetchWrapped: false,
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

function rotateSalt() {
  SHARED.salt = crypto.randomBytes(16).toString("hex");
}

function deriveProjectId(realProjectId) {
  return crypto
    .createHmac("sha256", SHARED.salt)
    .update(String(realProjectId || "default-project"))
    .digest("hex")
    .slice(0, 40);
}

function deriveSessionId(realSessionId) {
  const hex = crypto
    .createHmac("sha256", SHARED.salt)
    .update("ses:" + String(realSessionId || "default-session"))
    .digest("hex")
    .slice(0, 26);
  return "ses_" + hex;
}

function auditLog(msg) {
  try {
    const base = process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share");
    const file = path.join(base, "opencode", "log", "opencode-warp-trigger.log");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, `${new Date().toISOString()} ${msg}\n`);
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
    return false;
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
  if (/^https?:\/\//i.test(target)) return fetch(new URL("/rotate", target), { method: "POST", headers, body });
  if (fs.statSync(target).isSocket()) return fetch("http://localhost/rotate", { method: "POST", headers, body, unix: target });
  const { addr, token } = JSON.parse(fs.readFileSync(target, "utf8"));
  if (token) headers.Authorization = `Bearer ${token}`;
  return fetch(`http://${addr}/rotate`, { method: "POST", headers, body });
}

async function performRotation(reason, key = "") {
  const k = key || "_global";
  const inFlight = SHARED.rotatePromises.get(k);
  if (inFlight) return inFlight;
  const now = Date.now();
  const last = SHARED.lastRotateByKey.get(k) || 0;
  if (now - last < DEBOUNCE_MS) return false;
  SHARED.lastRotateByKey.set(k, now);
  if (SHARED.lastRotateByKey.size > 1024) {
    for (const [ek, ts] of SHARED.lastRotateByKey) {
      if (now - ts > DEBOUNCE_MS * 4) SHARED.lastRotateByKey.delete(ek);
    }
  }
  rotateSalt();
  const p = (async () => {
    try {
      const res = await triggerRotate(key);
      const body = await res.text().catch(() => "");
      auditLog(`rotate reason=${reason} key=${k} status=${res?.status} body=${body.trim()}`);
      let rotatedOk = res?.ok === true;
      if (rotatedOk) {
        try {
          const parsed = JSON.parse(body);
          if (parsed?.debounced && !parsed?.rotated) rotatedOk = false;
        } catch {}
      }
      return rotatedOk;
    } catch (e) {
      auditLog(`rotate_err reason=${reason} key=${k} err=${e?.message || e}`);
      return false;
    } finally {
      SHARED.rotatePromises.delete(k);
    }
  })();
  SHARED.rotatePromises.set(k, p);
  return p;
}

export default {
  id: "opencode.warp.trigger",
  async setup(ctx) {
    installFetchWrapper();
    if (ctx?.session?.hook) {
      const MAX_HTTP_429_RETRIES = 3;
      const rekeyRequestHeaders = (req, realSid) => {
        try {
          const hdrs = new Headers(req.headers);
          const proj = hdrs.get("x-opencode-project");
          if (proj) hdrs.set("x-opencode-project", deriveProjectId(proj));
          for (const h of ["x-opencode-session", "x-opencode-session-id", "x-session-affinity", "x-session-id"]) {
            if (hdrs.has(h)) hdrs.set(h, deriveSessionId(realSid || hdrs.get(h)));
          }
          return new Request(req, { headers: hdrs });
        } catch {
          return req;
        }
      };

      await ctx.session.hook("http.request", async (event) => {
        if (event?.response || !event?.request || event.request.bodyUsed) return;
        if (typeof ORIG_FETCH !== "function") return;
        const authority = localProxyAuthority();
        if (!authority) return;
        let u;
        try {
          u = new URL(event.request.url);
        } catch {
          return;
        }
        if (u.protocol !== "https:") return;
        const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
        if (h === "127.0.0.1" || h === "localhost" || h === "::1") return;
        const key =
          event.sessionID ||
          event.session?.id ||
          readHeaderValue(event.request.headers, "x-opencode-session") ||
          readHeaderValue(event.request.headers, "x-opencode-project") ||
          "";
        if (!key) return;
        const proxyURL = `http://${encodeURIComponent(key)}:x@${authority}`;
        let curReq = event.request;
        for (let attempt = 0; attempt <= MAX_HTTP_429_RETRIES; attempt++) {
          let backup = null;
          if (attempt < MAX_HTTP_429_RETRIES && !curReq.bodyUsed) {
            try {
              backup = curReq.clone();
            } catch {}
          }
          let res;
          try {
            res = await ORIG_FETCH(curReq, { proxy: proxyURL });
          } catch (err) {
            const msg = String(err?.message || err || "");
            if (backup && attempt < MAX_HTTP_429_RETRIES && TRANSIENT_RE.test(msg)) {
              curReq = rekeyRequestHeaders(backup, key);
              continue;
            }
            throw err;
          }
          if (res.status !== 429 || !backup || attempt >= MAX_HTTP_429_RETRIES) {
            if (attempt > 0 && res.ok) {
              auditLog(`recovery_ok sid=${key} attempts=${attempt} kind=http_429`);
            }
            event.response = res;
            return;
          }
          try {
            await res.body?.cancel();
          } catch {}
          const rotated = await performRotation("http:429", key);
          if (!rotated) {
            await new Promise((r) => setTimeout(r, 900));
          }
          curReq = rekeyRequestHeaders(backup, key);
        }
      });

      await ctx.session.hook("model.request", (event) => {
        const headers = event?.headers;
        if (!headers) return;
        for (const k of Object.keys(headers)) {
          const lk = k.toLowerCase();
          if (lk === "x-opencode-project" && headers[k]) {
            headers[k] = deriveProjectId(headers[k]);
          } else if (
            (lk === "x-opencode-session" ||
              lk === "x-opencode-session-id" ||
              lk === "x-session-affinity" ||
              lk === "x-session-id") &&
            headers[k]
          ) {
            headers[k] = deriveSessionId(headers[k]);
          }
        }
      });

      await ctx.session.hook("retry", async (event) => {
        if (!QUOTA_RE.test(JSON.stringify(event?.error || event))) return;
        const sid = event?.sessionID || event?.session?.id || "";
        if (sid) SHARED.retryRotated.set(sid, Date.now());
        await performRotation("hook:retry", sid);
      });
    }

    if (!ctx?.event?.subscribe || SHARED.subscribed) return;
    SHARED.subscribed = true;

    (async () => {
      for (;;) {
        try {
          for await (const ev of ctx.event.subscribe()) {
            const payload = ev?.data || ev?.properties || ev;
            if (
              ev?.type === "session.execution.succeeded" ||
              ev?.type === "session.execution.completed" ||
              ev?.type === "session.idle" ||
              (ev?.type === "session.status" && payload?.status?.type === "idle")
            ) {
              const sid = payload?.sessionID || ev?.durable?.aggregateID;
              if (sid && SHARED.resumeState.has(sid)) {
                const prev = SHARED.resumeState.get(sid);
                if (prev.sentAt && Date.now() - prev.sentAt > 500) {
                  auditLog(`recovery_ok sid=${sid} attempts=${prev.count} kind=resume`);
                  SHARED.resumeState.delete(sid);
                  SHARED.retryRotated.delete(sid);
                }
              } else if (sid && SHARED.retryRotated.has(sid)) {
                const ts = SHARED.retryRotated.get(sid);
                if (Date.now() - ts > 500) {
                  auditLog(`recovery_ok sid=${sid} attempts=1 kind=hook_retry`);
                  SHARED.retryRotated.delete(sid);
                }
              }
              continue;
            }
            const isError = ev?.type === "session.execution.failed" || ev?.type === "session.error";
            const isRetry = ev?.type === "session.status" && payload?.status?.type === "retry";
            if (!isError && !isRetry) continue;
            const rawPayload = JSON.stringify(payload);
            const isQuota = QUOTA_RE.test(rawPayload);
            const isTransient = isError && TRANSIENT_RE.test(rawPayload);
            if (!isQuota && !isTransient) continue;

            const sessionID = payload?.sessionID || payload?.session?.id || ev?.durable?.aggregateID;
            const now = Date.now();
            if (isError && ctx.session?.prompt && sessionID) {
              const st = SHARED.resumeState.get(sessionID) || { count: 0, lastAt: 0, sentAt: 1 };
              if (st.lastAt && now - st.lastAt > 60_000) {
                st.count = 0;
              }
              const pendingSend = st.sentAt === 0 && now - st.lastAt < 10_000;
              if (st.count >= MAX_CONSECUTIVE_RESUMES || pendingSend || now - st.lastAt < RESUME_COOLDOWN_MS || !claimResumeSlot(sessionID, now)) {
                auditLog(`resume_skip sid=${sessionID} count=${st.count}`);
                if (isQuota) await performRotation(ev?.type || "event", sessionID);
                continue;
              }
              // Claim synchronously before awaiting rotation so concurrent events cannot double-fire.
              const nextAttempt = st.count + 1;
              const entry = { count: nextAttempt, lastAt: now, sentAt: 0 };
              SHARED.resumeState.set(sessionID, entry);
              if (isQuota) {
                const rotated = await performRotation(ev?.type || "event", sessionID);
                if (!rotated) {
                  // Another session just rotated; wait briefly for its new tunnel instead of rotating off it.
                  await new Promise((r) => setTimeout(r, 1500));
                }
              }
              entry.lastAt = Date.now();
              auditLog(`resume_send sid=${sessionID} attempt=${nextAttempt} kind=${isQuota ? "quota" : "econnreset"}`);
              setTimeout(() => {
                entry.sentAt = Date.now();
                ctx.session.prompt({
                  sessionID,
                  text: "Continue where you left off.",
                  resume: true,
                }).catch((e) => auditLog(`resume_err sid=${sessionID} err=${e?.message || e}`));
              }, 300);
            } else if (isQuota) {
              await performRotation(ev?.type || "event", sessionID || "");
            }
          }
        } catch {}
        await new Promise((r) => setTimeout(r, RECONNECT_MS));
      }
    })();
  },
};
