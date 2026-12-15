import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const dir = mkdtempSync(join(tmpdir(), "warp-plugin-"));
const original = { fetch, setTimeout, clearTimeout };
const env = { ...process.env };
process.env.HTTPS_PROXY = "http://127.0.0.1:8118";
process.env.XDG_DATA_HOME = process.env.TMPDIR = process.env.TMP = process.env.TEMP = dir;
const recoveries = [];
const rotations = [];
const rotatePayloads = [];
process.env.OPENCODE_WARP_CONTROL = join(dir,"control.json");
await Bun.write(process.env.OPENCODE_WARP_CONTROL, JSON.stringify({addr:"127.0.0.1:8118",token:"test"}));
globalThis.fetch = async (url, init) => {
 if (url instanceof Request && url.signal?.aborted) {
   const e = new Error("aborted");
   e.name = "AbortError";
   throw e;
 }
 if (String(url).endsWith("/rotate")) {
   if (rotateFail) return new Response("boom", { status: 500 });
   const parsed = JSON.parse(init.body);
   rotations.push(parsed.key);
   rotatePayloads.push(parsed);
   return Response.json({rotated:true});
 }
 if (url instanceof Request && url.url.includes("inplace-429.example")) {
   if (http429Count > 0) {
     http429Count--;
     return new Response("Free usage limit reached", { status: 429 });
   }
   return new Response("ok", { status: 200, headers: { "x-seen-proj": url.headers.get("x-opencode-project") || "" } });
 }
 if (url instanceof Request && url.url.includes("inplace-503.example")) {
   if (http503Count > 0) {
     http503Count--;
     return new Response("Service Unavailable", { status: 503 });
   }
   return new Response("recovered-503", { status: 200 });
 }
 if (!String(url).endsWith("/failover")) return init;
 recoveries.push(JSON.parse(init.body).key);
 return Response.json({rotated:true});
};
const { default: plugin } = await import("./trigger.js");
const timers = new Map();
const prompts = [];
let emit, retry, modelReq, httpReq, aisdkHook;
let rotateFail = false;
let http429Count = 0;
let http503Count = 0;
await plugin.setup({
  session: {
    prompt: ({ sessionID }) => prompts.push(sessionID),
    hook: (name, handler) => {
      if (name === "retry") retry = handler;
      if (name === "model.request") modelReq = handler;
      if (name === "http.request") httpReq = handler;
    },
  },
  aisdk: {
    hook: (name, handler) => {
      if (name === "sdk") aisdkHook = handler;
    },
  },
  event: {
    subscribe: () => ({
      [Symbol.asyncIterator]() { return this; },
      next: () => new Promise(resolve => { emit = ev => resolve({ value: ev, done: false }); }),
    }),
  },
});
globalThis.setTimeout = (fn, ms) => { timers.set(fn, ms); return fn; };
globalThis.clearTimeout = fn => timers.delete(fn);

afterAll(() => {
  Object.assign(globalThis, original);
  for (const key of ["OPENCODE_WARP_CONTROL","HTTPS_PROXY", "XDG_DATA_HOME", "TMPDIR", "TMP", "TEMP"]) {
    if (env[key] === undefined) delete process.env[key];
    else process.env[key] = env[key];
  }
  rmSync(dir, { force: true, recursive: true });
});

async function event(sessionID, type = "session.error", error = "ECONNRESET", executionID) {
  emit({ type, data: { sessionID, executionID, error } });
  await Promise.resolve();
}

async function flush() {
  for (const fn of [...timers.keys()]) {
    timers.delete(fn);
    await fn();
  }
}

test("proxy uses each session header while leaving project identity unchanged", async () => {
  const url = "https://example.com/api";
  for (const name of ["X-OpenCode-Session", "X-OpenCode-Session-ID"]) {
    const raw = { [name]: "ses_A", "x-opencode-project": "original" };
    for (const headers of [raw, new Headers(raw), Object.entries(raw)]) {
      const init = await fetch(url, { headers });
      expect(init.proxy).toBe("http://ses_A:x@127.0.0.1:8118");
      expect(new Headers(init.headers).get("x-opencode-project")).toBe("original");
    }
    const req = new Request(url, { headers: raw });
    expect((await fetch(req)).proxy).toContain("ses_A:");
    expect((await fetch(req, { proxy: "custom" })).proxy).toBe("custom");
  }
  for (const ignored of ["X-Session-Affinity", "X-Session-ID"]) {
    const init = await fetch(url, { headers: { [ignored]: "mcp_123" } });
    expect(init?.proxy).toBeUndefined();
  }
  expect((await fetch("https://opencode.ai/v2/cli.json", { headers: { "x-opencode-session": "ses_A" } }))?.proxy).toBeUndefined();
  expect((await fetch(url, { headers: { "x-opencode-project": "project" } })).proxy).toBe("http://project:x@127.0.0.1:8118");
});

test("quota and free-limit errors rotate via /rotate, rekey project, and resume immediately", async () => {
  for (const err of ["FreeUsageLimitError", "Free usage limit reached", "used today's free messages", "provider.free-limit"]) {
    const sid = "quota_" + err.replace(/\W+/g, "_");
    await event(sid, "session.execution.failed", {
      message: err,
      retryAfterMs: 4110010,
      responseHeaders: { "Retry-After": "4110" },
    });
    expect(Math.max(...timers.values())).toBeLessThan(50);
    await flush();
    expect(rotations).toContain(sid);
    expect(prompts).toContain(sid);
    const hdrs = new Headers({ "x-opencode-session": sid, "x-opencode-project": "orig-proj" });
    modelReq({ headers: hdrs });
    expect(hdrs.get("x-opencode-project")).not.toBe("orig-proj");
    expect(hdrs.get("x-opencode-project")).toMatch(/^[0-9a-f]{64}$/);
  }
  retry({ sessionID: "hook_quota", error: "429 Too Many Requests" });
  await Promise.resolve();
  expect(rotations).toContain("hook_quota");
  expect(prompts).not.toContain("hook_quota");
});

test("interrupt, successful completion and stale errors cancel or skip recovery", async () => {
  await event("interrupt");
  await event("interrupt", "session.execution.interrupted");
  await event("success");
  await event("success", "session.execution.succeeded");
  await event("stale", "session.execution.started", "", "new");
  await event("stale", "session.error", "ECONNRESET", "old");
  expect(timers.size).toBe(0);
});

test("100 parallel sessions schedule one prompt each across duplicate failures and idle", async () => {
  prompts.length = 0;
  for (let i = 0; i < 100; i++) {
    await event("parallel" + i);
    await event("parallel" + i, "session.execution.failed");
    await event("parallel" + i, "session.idle");
  }
  expect(timers.size).toBe(100);
  expect(Math.max(...timers.values())).toBeLessThan(50);
  await flush();
  expect(prompts.length).toBe(100);
  expect(new Set(prompts).size).toBe(100);
  expect(new Set(recoveries).size).toBe(100);
});

test("retry budget survives continuation starts and idle events", async () => {
  const now = Date.now;
  let clock = now();
  Date.now = () => clock;
  try {
    for (let i = 0; i < 8; i++) {
      clock += 10_000;
      if (i <= 3) await event("budget", "session.execution.started", "", "turn" + i);
      await event("budget");
      await event("budget", "session.idle");
      await flush();
    }
    expect(prompts.filter(s => s === "budget").length).toBe(8);
  } finally {
    Date.now = now;
  }
});

test("budget stops after MAX_CONSECUTIVE_RESUMES and never sleeps on Retry-After", async () => {
  const now = Date.now;
  let clock = now();
  Date.now = () => clock;
  try {
    for (let i = 0; i < 10; i++) {
      clock += 10_000;
      await event("budget_cap", "session.error", { message: "429 Too Many Requests", retryAfterMs: 60000 });
      if (timers.size > 0) {
        expect(Math.max(...timers.values())).toBeLessThan(2000);
        await flush();
      }
    }
    expect(prompts.filter(id => id === "budget_cap").length).toBe(8);
  } finally { Date.now = now; }
});

test("http.request rethrows AbortError and quota resume skips prompt when /rotate fails", async () => {
  const prevFetch = globalThis.fetch;
  try {
    const ac = new AbortController();
    ac.abort();
    const input = { request: new Request("https://api.example.com/v1/chat", { headers: { "x-opencode-session-id": "ses_abort" }, signal: ac.signal }) };
    await expect(httpReq(input)).rejects.toThrow("aborted");
    expect(input.response).toBeUndefined();

    rotateFail = true;
    const before = prompts.length;
    await event("rotate_fail_ses", "session.error", { message: "429 Too Many Requests" });
    await flush();
    expect(prompts.length).toBe(before);
  } finally {
    rotateFail = false;
    globalThis.fetch = prevFetch;
  }
});

test("http.request and aisdk.hook fall back to unkeyed proxy, and project-only rekey preserves original key", async () => {
  const unkeyedHttp = { request: new Request("https://api.example.com/v1/chat") };
  await httpReq(unkeyedHttp);
  expect(unkeyedHttp.response.proxy).toBe("http://127.0.0.1:8118");

  const opts = { fetch: async (u, init) => init };
  aisdkHook({ options: opts });
  const sdkInit = await opts.fetch("https://api.anthropic.com/v1/messages", {});
  expect(sdkInit.proxy).toBe("http://127.0.0.1:8118");
  const cliInit = await opts.fetch("https://opencode.ai/v2/cli.json/", {});
  expect(cliInit?.proxy).toBeUndefined();
  const nonOpencodeCli = await opts.fetch("https://api.example.com/v2/cli.json", {});
  expect(nonOpencodeCli.proxy).toBe("http://127.0.0.1:8118");
  const fakeLoopback = await fetch("https://127.attacker.example/v1/chat", { headers: { "x-opencode-session": "ses_loop" } });
  expect(fakeLoopback.proxy).toBe("http://ses_loop:x@127.0.0.1:8118");

  await event("proj_only", "session.error", { message: "429 Too Many Requests" });
  await flush();
  const hdrs = new Headers({ "x-opencode-project": "proj_only" });
  await modelReq({ headers: hdrs });
  const hashed = hdrs.get("x-opencode-project");
  expect(hashed).toMatch(/^[0-9a-f]{64}$/);
  const reqWithHashed = { request: new Request("https://api.example.com/v1/chat", { headers: hdrs }) };
  await httpReq(reqWithHashed);
  expect(reqWithHashed.response.proxy).toBe("http://proj_only:x@127.0.0.1:8118");
});

test("http.request transparently rotates, rekeys, and retries 429 in-place", async () => {
  const before = rotations.length;
  http429Count = 1;
  const input = {
    request: new Request("https://inplace-429.example/v1/messages", {
      method: "POST",
      headers: { "x-opencode-session": "ses_inplace", "x-opencode-project": "proj_inplace" },
      body: JSON.stringify({ hello: "world" }),
    }),
  };
  await httpReq(input);
  expect(input.response.status).toBe(200);
  expect(rotations.slice(before)).toEqual(["ses_inplace"]);
  const seenProj = input.response.headers.get("x-seen-proj");
  expect(seenProj).toMatch(/^[0-9a-f]{64}$/);
  expect(seenProj).not.toBe("proj_inplace");
});

test("http.request bypasses 250ms debounce on back-to-back 429s and retries 503 via /failover", async () => {
  const beforeRot = rotatePayloads.length;
  http429Count = 2;
  const input429 = {
    request: new Request("https://inplace-429.example/v1/messages", {
      method: "POST",
      headers: { "x-opencode-session": "ses_back2back", "x-opencode-project": "proj_b2b" },
      body: JSON.stringify({ turn: 1 }),
    }),
  };
  await httpReq(input429);
  expect(input429.response.status).toBe(200);
  const sent = rotatePayloads.slice(beforeRot);
  expect(sent.length).toBe(2);
  expect(sent[0]).toEqual({ key: "ses_back2back" });
  expect(sent[1]).toEqual({ key: "ses_back2back", force: true });

  const beforeFail = recoveries.length;
  http503Count = 1;
  const input503 = {
    request: new Request("https://inplace-503.example/v1/messages", {
      method: "POST",
      headers: { "x-opencode-session": "ses_503" },
      body: JSON.stringify({ turn: 2 }),
    }),
  };
  await httpReq(input503);
  expect(input503.response.status).toBe(200);
  expect(recoveries.slice(beforeFail)).toEqual(["ses_503"]);
});
