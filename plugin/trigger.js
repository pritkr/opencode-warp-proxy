import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const QUOTA_RE = /FreeUsageLimitError|Free usage limit reached|provider\.free-limit|429/i;
const DEBOUNCE_MS = 5000;
const RESUME_COOLDOWN_MS = 15000;
const MAX_CONSECUTIVE_RESUMES = 2;
const RECONNECT_MS = 1000;

function defaultControlPath() {
  if (process.platform !== "win32") {
    const uid = typeof process.getuid === "function" ? process.getuid() : 0;
    return `/tmp/opencode-warp-${uid}.sock`;
  }
  const home = os.homedir();
  const base = process.env.APPDATA || path.join(home, "AppData", "Roaming");
  return path.join(base, "opencode-warp", "control.json");
}

async function triggerRotate() {
  const target = process.env.OPENCODE_WARP_CONTROL || defaultControlPath();
  if (/^https?:\/\//i.test(target)) return fetch(new URL("/rotate", target), { method: "POST" });
  if (fs.statSync(target).isSocket()) return fetch("http://localhost/rotate", { method: "POST", unix: target });
  const { addr, token } = JSON.parse(fs.readFileSync(target, "utf8"));
  return fetch(`http://${addr}/rotate`, { method: "POST", headers: token ? { Authorization: `Bearer ${token}` } : {} });
}

export default {
  id: "opencode.warp.trigger",
  async setup(ctx) {
    if (!ctx?.event?.subscribe) return;
    let lastRotate = 0;
    const resumeState = new Map(); // sessionID -> { count, lastAt }

    (async () => {
      for (;;) {
        try {
          for await (const ev of ctx.event.subscribe()) {
            const payload = ev?.data || ev?.properties || ev;
            if (ev?.type === "session.idle" || ev?.type === "session.execution.completed") {
              const sid = payload?.sessionID || ev?.durable?.aggregateID;
              if (sid) resumeState.delete(sid);
              continue;
            }
            const isError = ev?.type === "session.execution.failed" || ev?.type === "session.error";
            const isRetry = ev?.type === "session.status" && payload?.status?.type === "retry";
            if (!isError && !isRetry) continue;
            if (!QUOTA_RE.test(JSON.stringify(payload))) continue;

            const now = Date.now();
            let rotated = false;
            if (now - lastRotate >= DEBOUNCE_MS) {
              lastRotate = now;
              try {
                const res = await triggerRotate();
                rotated = res?.ok === true;
              } catch {}
            }

            if (!isError || !ctx.session?.prompt) continue;
            const sessionID = payload?.sessionID || payload?.session?.id || ev?.durable?.aggregateID;
            if (!sessionID) continue;

            const st = resumeState.get(sessionID) || { count: 0, lastAt: 0 };
            if (st.count >= MAX_CONSECUTIVE_RESUMES || now - st.lastAt < RESUME_COOLDOWN_MS) continue;
            if (!rotated && now - lastRotate > DEBOUNCE_MS) continue;

            resumeState.set(sessionID, { count: st.count + 1, lastAt: now });
            setTimeout(() => {
              ctx.session.prompt({
                sessionID,
                text: "Continue where you left off.",
                resume: true,
              }).catch(() => {});
            }, 300);
          }
        } catch {}
        await new Promise((r) => setTimeout(r, RECONNECT_MS));
      }
    })();
  },
};
