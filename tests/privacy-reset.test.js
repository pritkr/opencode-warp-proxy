/**
 * Reset-result freshness tests for plugins/privacy-shield.js.
 * Run from the repository root: bun test tests/privacy-reset.test.js
 *
 * Each case runs in a child process because the plugin resolves RESET_RESULT
 * from XDG_STATE_HOME at module load time.
 */
import { test, expect } from "bun:test";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const PLUGIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../plugins/privacy-shield.js");

const CHILD = `
const { pathToFileURL } = require("node:url");
const mod = await import(pathToFileURL(process.env.OCF_PLUGIN).href);
const now = Date.now();
console.log(JSON.stringify({
  successSinceOld: mod.resetRecentlySucceeded(now - 60000),
  successSinceFuture: mod.resetRecentlySucceeded(now + 60000),
  failedSinceOld: mod.resetRecentlyFailed(now - 60000),
  failedSinceFuture: mod.resetRecentlyFailed(now + 60000)
}));
`;

function evaluate(fixture) {
  const home = mkdtempSync(path.join(tmpdir(), "ocf-reset-"));
  const stateDir = path.join(home, "state");
  const dir = path.join(stateDir, "opencode");
  mkdirSync(dir, { recursive: true });
  if (fixture !== null) {
    writeFileSync(path.join(dir, "reset-result.json"), typeof fixture === "string" ? fixture : JSON.stringify(fixture));
  }
  const out = spawnSync(process.execPath, ["-e", CHILD], {
    env: { ...process.env, XDG_STATE_HOME: stateDir, OCF_PLUGIN: PLUGIN },
    encoding: "utf8",
  });
  rmSync(home, { recursive: true, force: true });
  if (out.status !== 0) throw new Error(out.stderr || out.stdout || `child exited ${out.status}`);
  return JSON.parse(out.stdout.trim().split("\n").pop());
}

test("a fresh successful reset counts only for failures it followed", () => {
  const r = evaluate({ ok: true, finishedAt: Date.now() - 1000 });
  expect(r.successSinceOld).toBe(true);
  expect(r.successSinceFuture).toBe(false);
  expect(r.failedSinceOld).toBe(false);
});

test("a fresh failed reset blocks resumes after the failure", () => {
  const r = evaluate({ ok: false, finishedAt: Date.now() - 1000 });
  expect(r.successSinceOld).toBe(false);
  expect(r.failedSinceOld).toBe(true);
  expect(r.failedSinceFuture).toBe(false);
});

test("a successful reset older than the cooldown no longer counts", () => {
  const r = evaluate({ ok: true, finishedAt: Date.now() - 40000 });
  expect(r.successSinceOld).toBe(false);
});

test("a failed reset older than the failure cooldown no longer counts", () => {
  const r = evaluate({ ok: false, finishedAt: Date.now() - 301000 });
  expect(r.failedSinceOld).toBe(false);
});

test("missing and corrupt result files are inert", () => {
  const missing = evaluate(null);
  expect(missing).toEqual({ successSinceOld: false, successSinceFuture: false, failedSinceOld: false, failedSinceFuture: false });
  const corrupt = evaluate("{not json");
  expect(corrupt.failedSinceOld).toBe(false);
  expect(corrupt.successSinceOld).toBe(false);
});