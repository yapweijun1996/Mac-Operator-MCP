import assert from "node:assert/strict";
import test from "node:test";
import type { HostSummary } from "@mac-operator/broker";
import { createHostAlertMonitor, hostProblems } from "./host-alert-monitor.js";

const GIB = 1024 ** 3;
function summary(usage: Partial<HostSummary["usage"]> = {}): HostSummary {
  return { osVersion: "macOS 27.0.1", architecture: "arm64", cpuCount: 10, memoryBytes: 16 * GIB, uptimeSeconds: 1,
    usage: { volumes: [], disks: [], ...usage } };
}
const FULL = { volumes: [{ mount: '/Volumes/x" with title "y', totalBytes: 100 * GIB, freeBytes: 5 * GIB }] };

test("healthy readings raise nothing and each limit raises one problem without host-supplied text", () => {
  assert.deepEqual(hostProblems("local", summary({ swapUsedBytes: GIB, disks: [{ device: "/dev/disk0", smartStatus: "unknown", temperatureC: 64 }] })), []);
  const problems = hostProblems("m4", summary({ ...FULL, swapUsedBytes: 5 * GIB, cpuTemperatureC: 101,
    disks: [{ device: "/dev/disk0", smartStatus: "failing", temperatureC: 80 }] }));
  assert.equal(problems.length, 5);
  for (const problem of problems) assert.match(problem.text, /^M4: [A-Za-z0-9 .:]+$/u);
});

test("a problem is reported once it repeats, then stays quiet until it clears or six hours pass", async () => {
  let clock = 0;
  let next: HostSummary | Error = summary(FULL);
  const sent: string[] = [];
  const monitor = createHostAlertMonitor({ hosts: ["m4"], now: () => clock, warn: () => {}, notify: text => { sent.push(text); },
    read: async () => { if (next instanceof Error) throw next; return next; } });
  await monitor.check();
  assert.equal(sent.length, 0);
  await monitor.check();
  await monitor.check();
  assert.deepEqual(sent, ["M4: a disk has only 5 GiB free"]);
  next = new Error("asleep");
  await monitor.check();
  await monitor.check();
  assert.equal(sent.at(-1), "M4: its status cannot be read");
  next = summary(FULL);
  await monitor.check();
  assert.equal(sent.length, 2);
  clock += 6 * 60 * 60_000;
  await monitor.check();
  assert.equal(sent.length, 3);
  next = summary();
  await monitor.check();
  next = summary(FULL);
  await monitor.check();
  await monitor.check();
  assert.equal(sent.length, 4);
});
