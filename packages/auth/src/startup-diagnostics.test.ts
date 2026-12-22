import assert from "node:assert/strict";
import test from "node:test";
import { createDiskSpaceMonitor, LOW_DISK_BYTES } from "./disk-space-monitor.js";
import { describeStartupFailure } from "./startup-diagnostics.js";
import { createThreadpoolWatchdog } from "./threadpool-watchdog.js";

test("startup failure report names the cause of an audit anchor mismatch", () => {
  const line = describeStartupFailure(new Error("Audit anchor does not match the persisted audit tail"));
  assert.match(line, /^Error "Audit anchor does not match the persisted audit tail"/u);
  assert.match(line, /Audit anchor one event behind/u);
});

test("startup failure report keeps errno fields and drops the path-bearing message", () => {
  const error = Object.assign(new Error("ENOSPC: no space left on device, write '/private/secret'"), { code: "ENOSPC", syscall: "write" });
  const line = describeStartupFailure(error);
  assert.match(line, /^Error ENOSPC syscall=write/u);
  assert.doesNotMatch(line, /secret/u);
});

test("startup failure report never prints parser, command or token-like text", () => {
  const secret = "c2VjcmV0a2V5bWF0ZXJpYWwwMTIzNDU2Nzg5YWJjZGVm";
  let parse: unknown;
  try { JSON.parse(`hunter2${secret}`); } catch (error) { parse = error; }
  for (const error of [parse, new Error(`bad value ${secret}`), new Error("password=\"hunter2\""),
    Object.assign(new Error("Command failed: tool hunter2"), { cmd: "tool hunter2" })]) {
    assert.doesNotMatch(describeStartupFailure(error), /hunter2|c2Vj/u);
  }
  assert.equal(describeStartupFailure("hunter2"), "unknown non-error failure");
});

test("disk monitor warns while low and rate limits the owner notification", async () => {
  let free = LOW_DISK_BYTES; let time = 0;
  const lines: string[] = []; const notices: string[] = [];
  const monitor = createDiskSpaceMonitor({ directory: "/", availableBytes: async () => free, now: () => time,
    warn: line => lines.push(line), notify: value => { notices.push(value); } });
  await monitor.check();
  assert.deepEqual([lines.length, notices.length], [0, 0]);
  free = 1024 ** 3;
  await monitor.check(); await monitor.check();
  assert.deepEqual([lines.length, notices], [2, ["1.0"]]);
  time = 6 * 60 * 60_000;
  await monitor.check();
  assert.equal(notices.length, 2);
  free = LOW_DISK_BYTES; await monitor.check();
  free = 0; await monitor.check();
  assert.equal(notices.length, 3, "recovering re-arms the notification");
});

test("disk monitor retries the notification at the next check when delivery fails", async () => {
  let attempts = 0;
  const monitor = createDiskSpaceMonitor({ directory: "/", availableBytes: async () => 0, warn: () => {},
    notify: async () => { if (++attempts === 1) throw new Error("refused"); } });
  await monitor.check(); await monitor.check(); await monitor.check();
  assert.equal(attempts, 2);
});

test("watchdog fires once when the file-system probe never answers", async () => {
  const lines: string[] = []; let fired = 0;
  const watchdog = createThreadpoolWatchdog({ probe: () => new Promise<never>(() => {}), intervalMs: 10, failuresBeforeStarved: 3,
    warn: line => lines.push(line), onStarved: () => { fired += 1; } });
  watchdog.start();
  await new Promise(resolve => setTimeout(resolve, 120));
  watchdog.stop();
  assert.equal(fired, 1);
  assert.match(lines[0] ?? "", /^THREADPOOL_STARVED:/u);
});

test("watchdog stays quiet while probes answer, including rejected ones, and when one slow probe recovers", async () => {
  let fired = 0; let mode: "ok" | "reject" | "slow" = "ok"; let release: () => void = () => {};
  const watchdog = createThreadpoolWatchdog({ intervalMs: 10, failuresBeforeStarved: 3, warn: () => {}, onStarved: () => { fired += 1; },
    probe: () => mode === "ok" ? Promise.resolve() : mode === "reject" ? Promise.reject(new Error("ENOENT"))
      : new Promise<void>(resolve => { release = resolve; }) });
  watchdog.start();
  await new Promise(resolve => setTimeout(resolve, 60));
  mode = "reject"; await new Promise(resolve => setTimeout(resolve, 60));
  mode = "slow"; await new Promise(resolve => setTimeout(resolve, 12));
  release(); mode = "ok"; await new Promise(resolve => setTimeout(resolve, 60));
  watchdog.stop();
  assert.equal(fired, 0);
});
