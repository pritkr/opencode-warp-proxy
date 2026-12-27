import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "fs";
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
let customFetchHandler = null;
const topMockFetch = async (url, init) => {
 if (customFetchHandler) {
   const out = await customFetchHandler(url, init);
   if (out !== undefined) return out;
 }
 if (url instanceof Request && url.signal?.aborted) {
   const e = new Error("aborted");
   e.name = "AbortError";
   throw e;
 }
 if (String(url).endsWith("/rotate")) {
   if (rotateFail) return new Response("boom", { status: 500 });
   if (rotateUnreachable) throw Object.assign(new Error("ECONNREFUSED"), { code: "ECONNREFUSED" });
   const parsed = JSON.parse(init.body);
   rotations.push(parsed.key);
   rotatePayloads.push(parsed);
   return Response.json({rotated:true});
 }
 if (url instanceof Request && url.url.includes("inplace-429.example")) {
   seen429Proxies.push(init?.proxy);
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
 if (url instanceof Request && url.url.includes("hang-header.example")) {
   return await new Promise((_, reject) => {
     const sig = init?.signal || url.signal;
     const fail = () => {
       const e = new Error(sig?.reason?.message || "aborted");
       e.name = "AbortError";
       reject(e);
     };
     if (sig?.aborted) return fail();
     sig?.addEventListener("abort", fail, { once: true });
   });
 }
 if (!String(url).endsWith("/failover")) return init;
 recoveries.push(JSON.parse(init.body).key);
 return Response.json({rotated:true});
};
globalThis.fetch = topMockFetch;
const { default: plugin } = await import("./trigger.js");
const timers = new Map();
const prompts = [];
let emit, retry, modelReq, httpReq, aisdkHook;
let rotateFail = false;
let rotateUnreachable = false;
let http429Count = 0;
let http503Count = 0;
const seen429Proxies = [];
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
    for (let i = 0; i < 14; i++) {
      clock += 10_000;
      await event("budget_cap", "session.error", { message: "429 Too Many Requests", retryAfterMs: 60000 });
      if (timers.size > 0) {
        expect(Math.max(...timers.values())).toBeLessThan(2000);
        await flush();
      }
    }
    expect(prompts.filter(id => id === "budget_cap").length).toBe(12);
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
  const sdkInit = await opts.fetch("https://opencode.ai/zen/v1/messages", {});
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
  expect(reqWithHashed.response.proxy).toBe("http://proj_only:g1@127.0.0.1:8118");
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

test("http.request escalates header timeouts, rotates on final failed attempt, and execution.completed preserves scheduled resume", async () => {
  const seenTimeouts = [];
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  const prevEnv = process.env.OPENCODE_WARP_HEADER_TIMEOUT_MS;
  process.env.OPENCODE_WARP_HEADER_TIMEOUT_MS = "15";
  globalThis.setTimeout = (fn, ms, ...rest) => {
    seenTimeouts.push(ms);
    return original.setTimeout(fn, ms, ...rest);
  };
  globalThis.clearTimeout = (id) => original.clearTimeout(id);
  const beforeRec = recoveries.length;
  try {
    const input = {
      request: new Request("https://hang-header.example/v1/messages", {
        method: "POST",
        headers: { "x-opencode-session-id": "ses_hang_sub" },
        body: JSON.stringify({ step: 1 }),
      }),
    };
    await httpReq(input);
    expect(seenTimeouts.slice(0, 4)).toEqual([15, 30, 45, 60]);
    expect(input.response.status).toBe(502);
    expect(await input.response.text()).toBe("502 Bad Gateway: response header timeout (60ms)");
    // All 6 attempts (0..5), including the exhausted final attempt, rotated via /failover.
    expect(recoveries.slice(beforeRec)).toEqual(["ses_hang_sub", "ses_hang_sub", "ses_hang_sub", "ses_hang_sub", "ses_hang_sub", "ses_hang_sub"]);
  } finally {
    globalThis.setTimeout = prevSetTimeout;
    globalThis.clearTimeout = prevClearTimeout;
    if (prevEnv === undefined) delete process.env.OPENCODE_WARP_HEADER_TIMEOUT_MS;
    else process.env.OPENCODE_WARP_HEADER_TIMEOUT_MS = prevEnv;
  }

  // execution.completed emitted right after execution.failed must not cancel pending auto-resume,
  // and response header timeout errors without "502 Bad Gateway" still trigger failover + resume.
  const beforePrompts = prompts.length;
  await event("ses_comp_sub", "session.execution.failed", "response header timeout (45000ms)", "exec1");
  await event("ses_comp_sub", "session.execution.completed", undefined, "exec1");
  expect(timers.size).toBeGreaterThan(0);
  await flush();
  expect(prompts.slice(beforePrompts)).toContain("ses_comp_sub");
});

test("http.request busts proxy keepalive generation across 5 in-place 429s and clears fail state cleanly", async () => {
  seen429Proxies.length = 0;
  http429Count = 5;
  const beforePrompts = prompts.length;
  const beforeRot = rotations.length;
  const input = {
    request: new Request("https://inplace-429.example/v1/messages", {
      method: "POST",
      headers: { "x-opencode-session": "ses_fast5", "x-opencode-project": "proj_fast5" },
      body: JSON.stringify({ step: 1 }),
    }),
  };
  await httpReq(input);
  expect(input.response.status).toBe(200);
  expect(prompts.length).toBe(beforePrompts);
  expect(rotations.slice(beforeRot).filter(k => k === "ses_fast5").length).toBe(5);
  expect(seen429Proxies).toEqual([
    "http://ses_fast5:x@127.0.0.1:8118",
    "http://ses_fast5:g1@127.0.0.1:8118",
    "http://ses_fast5:g2@127.0.0.1:8118",
    "http://ses_fast5:g3@127.0.0.1:8118",
    "http://ses_fast5:g4@127.0.0.1:8118",
    "http://ses_fast5:g5@127.0.0.1:8118",
  ]);

  // Mid-stream 429/disconnect after the prior HTTP 200 must still rotate (stale failSeq cleared on 200 OK).
  const rotAfter200 = rotations.length;
  await event("ses_fast5", "session.error", "FreeUsageLimitError mid-stream", "exec_mid");
  await flush();
  expect(rotations.slice(rotAfter200)).toContain("ses_fast5");

  // If HTTP retries exhaust all 16 quota retries, final 429 already rotated post-failure so resume must not double-rotate.
  http429Count = 25;
  const rotBeforeExh = rotations.length;
  const exhInput = {
    request: new Request("https://inplace-429.example/v1/messages", {
      method: "POST",
      headers: { "x-opencode-session": "ses_exh", "x-opencode-project": "proj_exh" },
      body: JSON.stringify({ step: 2 }),
    }),
  };
  await httpReq(exhInput);
  expect(exhInput.response.status).toBe(429);
  const rotsFromHttp = rotations.slice(rotBeforeExh).filter(k => k === "ses_exh").length;
  expect(rotsFromHttp).toBe(17);
  retry({ sessionID: "ses_exh", error: "429 Too Many Requests" });
  await event("ses_exh", "session.execution.failed", "429 Too Many Requests", "exec_exh");
  await flush();
  expect(rotations.slice(rotBeforeExh).filter(k => k === "ses_exh").length).toBe(17);
  expect(prompts).toContain("ses_exh");
});

test("quota resume defers and retries when daemon /rotate is temporarily unreachable (ECONNREFUSED)", async () => {
  rotateUnreachable = true;
  const beforePrompts = prompts.length;
  const beforeRots = rotations.length;
  const pump = async () => {
    const fns = [...timers.keys()];
    timers.clear();
    for (const fn of fns) void fn();
    for (let j = 0; j < 8; j++) await Promise.resolve();
  };
  try {
    await event("daemon_restart_ses", "session.error", { message: "429 Too Many Requests" });
    // Advance past controlPost internal transient retries so performControlAction returns "unreachable".
    for (let i = 0; i < 8; i++) await pump();
    expect(prompts.length).toBe(beforePrompts);
    expect(timers.size).toBeGreaterThan(0);
    // Simulate daemon coming back up before the deferred resume timer fires.
    rotateUnreachable = false;
    for (let i = 0; i < 6 && timers.size > 0; i++) await pump();
    expect(rotations.slice(beforeRots)).toContain("daemon_restart_ses");
    expect(prompts.slice(beforePrompts)).toContain("daemon_restart_ses");
  } finally {
    rotateUnreachable = false;
  }
});

test("http.request and aisdk.hook invisibly recover non-429 quota bodies, 524 timeouts, and >1024 session rekeys", async () => {
  let country403Left = 1;
  let bad400Left = 1;
  let cf524Left = 1;
  let sdk429Left = 1;
  const rotBefore = rotations.length;
  const failBefore = recoveries.length;
  customFetchHandler = async (url, init) => {
    if (url instanceof Request && url.url.includes("country-block.example")) {
      if (country403Left-- > 0) {
        return new Response(JSON.stringify({ error: { message: "not available in your country" } }), { status: 403 });
      }
      return new Response("ok-403", { status: 200, headers: { "x-seen-proj": url.headers.get("x-opencode-project") || "" } });
    }
    if (url instanceof Request && url.url.includes("body-quota.example")) {
      if (bad400Left-- > 0) {
        return new Response(JSON.stringify({ error: { type: "FreeUsageLimitError", message: "quota reached" } }), { status: 400 });
      }
      return new Response("ok-400", { status: 200 });
    }
    if (url instanceof Request && url.url.includes("cf-524.example")) {
      if (cf524Left-- > 0) {
        return new Response("A timeout occurred", { status: 524 });
      }
      return new Response("ok-524", { status: 200 });
    }
    if (String(url).includes("aisdk-429.example")) {
      if (sdk429Left-- > 0) {
        return new Response("Too Many Requests", { status: 429 });
      }
      return new Response("ok-sdk", { status: 200 });
    }
    return undefined;
  };
  try {
    const r403 = {
      request: new Request("https://country-block.example/v1/chat", {
        method: "POST",
        headers: { "x-opencode-session": "ses_403", "x-opencode-project": "proj_403" },
        body: JSON.stringify({ q: 1 }),
      }),
    };
    await httpReq(r403);
    expect(r403.response.status).toBe(200);
    expect(r403.response.headers.get("x-seen-proj")).toMatch(/^[0-9a-f]{64}$/);

    const r400 = {
      request: new Request("https://body-quota.example/v1/chat", {
        method: "POST",
        headers: { "x-opencode-session": "ses_400", "x-opencode-project": "proj_400" },
        body: JSON.stringify({ q: 2 }),
      }),
    };
    await httpReq(r400);
    expect(r400.response.status).toBe(200);

    const r524 = {
      request: new Request("https://cf-524.example/v1/chat", {
        method: "POST",
        headers: { "x-opencode-session": "ses_524" },
        body: JSON.stringify({ q: 3 }),
      }),
    };
    await httpReq(r524);
    expect(r524.response.status).toBe(200);
    expect(rotations.slice(rotBefore)).toEqual(["ses_403", "ses_400"]);
    expect(recoveries.slice(failBefore)).toEqual(["ses_524"]);

    const sdkOpts = { fetch: topMockFetch };
    aisdkHook({ options: sdkOpts });
    const sdkRes = await sdkOpts.fetch("https://aisdk-429.example/v1/chat", {
      method: "POST",
      headers: { "x-opencode-session": "ses_aisdk", "x-opencode-project": "proj_aisdk" },
      body: JSON.stringify({ q: 4 }),
    });
    expect(sdkRes.status).toBe(200);
    expect(rotations).toContain("ses_aisdk");

    // Verify >1024 sessions do not evict earlier active session hashes.
    const hdr0 = new Headers({ "x-opencode-session": "ses_keep_0", "x-opencode-project": "proj_keep_0" });
    await event("ses_keep_0", "session.error", { message: "429 Too Many Requests" });
    await flush();
    await modelReq({ headers: hdr0 });
    const hash0 = hdr0.get("x-opencode-project");
    for (let i = 1; i <= 1200; i++) {
      await modelReq({ headers: new Headers({ "x-opencode-session": `ses_bulk_${i}`, "x-opencode-project": `proj_bulk_${i}` }) });
    }
    const probeReq = { request: new Request("https://api.example.com/v1/chat", { headers: new Headers({ "x-opencode-project": hash0 }) }) };
    await httpReq(probeReq);
    expect(probeReq.response.proxy).toBe("http://ses_keep_0:g1@127.0.0.1:8118");
  } finally {
    customFetchHandler = null;
  }
});

test("direct model providers (Gemini, ChatGPT/OpenAI, Anthropic, etc.) bypass proxy and WARP", async () => {
  const prevHosts = process.env.OPENCODE_WARP_HOSTS;
  const prevBypass = process.env.OPENCODE_WARP_BYPASS_HOSTS;
  delete process.env.OPENCODE_WARP_HOSTS;
  process.env.OPENCODE_WARP_BYPASS_HOSTS = "custom-direct.example";
  try {
    const opts = { fetch: async (u, init) => init };
    aisdkHook({ options: opts });
    const directUrls = [
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent",
      "https://aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini:generateContent",
      "https://cloudcode-pa.googleapis.com/v1internal:generateContent",
      "https://api.openai.com/v1/responses",
      "https://chatgpt.com/backend-api/codex/responses",
      "https://api.anthropic.com/v1/messages",
      "https://claude.ai/api/messages",
      "https://api.mistral.ai/v1/chat/completions",
      "https://api.groq.com/openai/v1/chat/completions",
      "https://openrouter.ai/api/v1/chat/completions",
      "https://custom-direct.example/v1/chat",
      "https://sub.custom-direct.example/v1/chat",
    ];
    for (const url of directUrls) {
      const fetchInit = await fetch(url, { headers: { "x-opencode-session": "ses_direct" } });
      expect(fetchInit?.proxy).toBeUndefined();

      const sdkInit = await opts.fetch(url, { headers: { "x-opencode-session": "ses_direct" } });
      expect(sdkInit?.proxy).toBeUndefined();

      const httpInput = { request: new Request(url, { headers: { "x-opencode-session": "ses_direct" } }) };
      await httpReq(httpInput);
      expect(httpInput.response).toBeUndefined();
    }

    // opencode.ai and deepseek.com stay proxied through WARP.
    const ocInput = { request: new Request("https://opencode.ai/zen/v1/chat/completions", { headers: { "x-opencode-session": "ses_oc" } }) };
    await httpReq(ocInput);
    expect(ocInput.response.proxy).toBe("http://ses_oc:x@127.0.0.1:8118");
    const dsInput = { request: new Request("https://api.deepseek.com/v1/chat/completions", { headers: { "x-opencode-session": "ses_ds" } }) };
    await httpReq(dsInput);
    expect(dsInput.response.proxy).toBe("http://ses_ds:x@127.0.0.1:8118");

    // Explicit OPENCODE_WARP_HOSTS allowlist restricts proxying to matching hosts;
    // OPENCODE_WARP_BYPASS_HOSTS still overrides it.
    process.env.OPENCODE_WARP_HOSTS = "opencode.ai,api.openai.com,custom-direct.example";
    const allowedOpenAI = await opts.fetch("https://api.openai.com/v1/responses", {});
    expect(allowedOpenAI?.proxy).toBe("http://127.0.0.1:8118");
    const overridden = await opts.fetch("https://custom-direct.example/v1/chat", {});
    expect(overridden?.proxy).toBeUndefined();
    const otherBlocked = await opts.fetch("https://api.example.com/v1/chat", {});
    expect(otherBlocked?.proxy).toBeUndefined();
  } finally {
    if (prevHosts === undefined) delete process.env.OPENCODE_WARP_HOSTS;
    else process.env.OPENCODE_WARP_HOSTS = prevHosts;
    if (prevBypass === undefined) delete process.env.OPENCODE_WARP_BYPASS_HOSTS;
    else process.env.OPENCODE_WARP_BYPASS_HOSTS = prevBypass;
  }
});

test("aisdk.hook clears lastRotateByKey on success, respects caller proxy, and rethrows errors", async () => {
  const shared = globalThis.__opencodeWarpTrigger;
  const sid = "ses_aisdk_clear";
  const now = Date.now();
  shared.lastRotateByKey.set(`/rotate:${sid}`, now);
  shared.lastRotateByKey.set(`/failover:${sid}`, now);
  shared.lastFailSeqByKey.set(sid, 999);

  let failNet = false;
  customFetchHandler = async (url, init) => {
    if (String(url).includes("aisdk-ok.example")) {
      return new Response("ok", { status: 200 });
    }
    if (String(url).includes("aisdk-custom-proxy.example")) {
      return new Response(init?.proxy || "", { status: 200 });
    }
    if (String(url).includes("aisdk-throw.example")) {
      if (failNet) throw new Error("socket boom");
      return new Response("ok", { status: 200 });
    }
    return undefined;
  };
  try {
    const sdkOpts = { fetch: topMockFetch };
    aisdkHook({ options: sdkOpts });

    const okRes = await sdkOpts.fetch("https://aisdk-ok.example/v1/chat", {
      headers: { "x-opencode-session": sid },
    });
    expect(okRes.status).toBe(200);
    expect(shared.lastFailSeqByKey.has(sid)).toBe(false);
    expect(shared.lastRotateByKey.has(`/rotate:${sid}`)).toBe(false);
    expect(shared.lastRotateByKey.has(`/failover:${sid}`)).toBe(false);

    // Caller-supplied proxy is respected verbatim.
    const customRes = await sdkOpts.fetch("https://aisdk-custom-proxy.example/v1/chat", {
      headers: { "x-opencode-session": "ses_custom_proxy" },
      proxy: "http://custom:9999",
    });
    expect(await customRes.text()).toBe("http://custom:9999");

    // Non-abort errors rethrow (do not synthesize 502) when retries cannot run (streaming body).
    failNet = true;
    const stream = new ReadableStream({ start(c) { c.close(); } });
    await expect(
      sdkOpts.fetch("https://aisdk-throw.example/v1/chat", {
        method: "POST",
        headers: { "x-opencode-session": "ses_stream_err" },
        body: stream,
      }),
    ).rejects.toThrow("socket boom");
  } finally {
    customFetchHandler = null;
  }
});

test("plugin constants match shared netpolicy contract.json", () => {
  const contract = JSON.parse(
    readFileSync(join(import.meta.dir, "../internal/netpolicy/contract.json"), "utf8"),
  );
  const src = readFileSync(join(import.meta.dir, "trigger.js"), "utf8");

  const bypassMatch = src.match(/const DEFAULT_BYPASS_HOSTS = \[([\s\S]*?)\];/);
  expect(bypassMatch).not.toBeNull();
  const hosts = [...bypassMatch[1].matchAll(/"([^"]+)"/g)].map(m => m[1]);
  expect(hosts).toEqual(contract.default_bypass_hosts);

  const lockMatch = src.match(/function resumeLockPath\(sessionID\) \{[\s\S]*?`([^`]+)\$\{safeId\}([^`]+)`/);
  expect(lockMatch).not.toBeNull();
  expect(lockMatch[1]).toBe(contract.resume_lock_prefix);
  expect(lockMatch[2]).toBe(contract.resume_lock_suffixes[0]);

  const mtxMatch = src.match(/const mtxPath = `\$\{lockPath\}([^`]+)`;/);
  expect(mtxMatch).not.toBeNull();
  expect(`${lockMatch[2]}${mtxMatch[1]}`).toBe(contract.resume_lock_suffixes[1]);

  expect(src).toContain(`!name.startsWith("${contract.resume_lock_prefix}")`);
  for (const suffix of contract.resume_lock_suffixes) {
    expect(src).toContain(`!name.endsWith("${suffix}")`);
  }
});
