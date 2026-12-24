import assert from "node:assert/strict";
import test from "node:test";
import { createStuckReadRestart } from "./stuck-read-restart.js";

function fixture() {
  const state = { stuck: undefined as string | undefined, idle: true, uptime: 3_600_000 };
  const lines: string[] = [];
  let restarts = 0;
  const monitor = createStuckReadRestart({ stuck: () => state.stuck, idle: () => state.idle, uptimeMs: () => state.uptime,
    restart: () => { restarts += 1; }, warn: line => lines.push(line) });
  return { state, lines, monitor, restarts: () => restarts };
}

test("stuck reads restart the service once, only when it is idle", () => {
  const f = fixture();
  f.monitor.check();
  assert.deepEqual([f.lines, f.restarts()], [[], 0]);
  f.state.stuck = "requests that never finish block mac_git_status"; f.state.idle = false;
  f.monitor.check(); f.monitor.check();
  assert.equal(f.restarts(), 0);
  assert.deepEqual(f.lines, ["READS_STUCK: requests that never finish block mac_git_status; the service restarts itself when it is idle and has run for 10 minutes"]);
  f.state.idle = true;
  f.monitor.check(); f.monitor.check();
  assert.equal(f.restarts(), 1);
  assert.match(f.lines[1]!, /^READS_STUCK_RESTART: /u);
});

test("a cause that outlives the restart cannot cause a restart loop", () => {
  const f = fixture();
  f.state.stuck = "blocked"; f.state.uptime = 599_999;
  f.monitor.check();
  assert.equal(f.restarts(), 0);
  f.state.uptime = 600_000;
  f.monitor.check();
  assert.equal(f.restarts(), 1);
});

test("reads that finish by themselves cancel the restart and are reported again next time", () => {
  const f = fixture();
  f.state.idle = false; f.state.stuck = "blocked"; f.monitor.check();
  f.state.stuck = undefined; f.state.idle = true; f.monitor.check();
  assert.equal(f.restarts(), 0);
  f.state.idle = false; f.state.stuck = "blocked"; f.monitor.check();
  assert.equal(f.lines.length, 2);
});
