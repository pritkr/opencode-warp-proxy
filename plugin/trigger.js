import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const QUOTA_RE = /FreeUsageLimitError|Free usage limit reached|provider\.free-limit|429/i;
const DEBOUNCE_MS = 5000;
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
    let lastTrigger = 0;
    (async () => {
      for (;;) {
        try {
          for await (const ev of ctx.event.subscribe()) {
            const isError = ev?.type === "session.error" || ev?.type === "session.execution.failed";
            const isRetry = ev?.type === "session.status" && ev?.properties?.status?.type === "retry";
            if (!isError && !isRetry) continue;
            if (!QUOTA_RE.test(JSON.stringify(ev.properties || ev)) || Date.now() - lastTrigger < DEBOUNCE_MS) continue;
            lastTrigger = Date.now();
            triggerRotate().catch(() => {});
          }
          break; // Clean end of stream: do not resubscribe.
        } catch {
          await new Promise((resolve) => setTimeout(resolve, RECONNECT_MS));
        }
      }
    })();
  },
};
