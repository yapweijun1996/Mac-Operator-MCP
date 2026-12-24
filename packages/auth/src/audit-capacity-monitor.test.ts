import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { BrokerStore } from "@mac-operator/broker";
import { createAuditCapacityMonitor, type AuditCapacity } from "./audit-capacity-monitor.js";

const HOUR = 60 * 60_000;

function fixture(capacity: Partial<AuditCapacity> = {}) {
  const state = { capacity: { eventCount: 0, byteCount: 0, maxEvents: 200_000, maxBytes: 128 * 1024 ** 2, ...capacity }, time: 0 };
  const lines: string[] = [], notices: string[] = [];
  const monitor = createAuditCapacityMonitor({ read: () => state.capacity, now: () => state.time,
    warn: line => lines.push(line), notify: usage => { notices.push(usage); } });
  return { state, lines, notices, monitor };
}

test("audit monitor stays quiet below 80% and reports the event limit from 80%", async () => {
  const f = fixture({ eventCount: 159_999 });
  await f.monitor.check();
  assert.deepEqual([f.lines, f.notices], [[], []]);
  f.state.capacity.eventCount = 160_000;
  await f.monitor.check();
  assert.deepEqual(f.notices, ["80% full (160,000 of 200,000 events)"]);
  assert.deepEqual(f.lines, ["AUDIT_LEDGER_NEARLY_FULL: 80% full (160,000 of 200,000 events); every request is refused when it is full"]);
});

test("audit monitor reports the byte limit when that one is closer", async () => {
  const f = fixture({ eventCount: 100_000, byteCount: 112 * 1024 ** 2 });
  await f.monitor.check();
  assert.deepEqual(f.notices, ["87% full (112.0 of 128.0 MiB)"]);
});

test("audit monitor logs each check, notifies daily, and every 6 hours from 95%", async () => {
  const f = fixture({ eventCount: 170_000 });
  const at = async (hours: number) => { f.state.time = hours * HOUR; await f.monitor.check(); return f.notices.length; };
  assert.equal(await at(0), 1);
  assert.equal(await at(23), 1);
  assert.equal(await at(24), 2);
  f.state.capacity.eventCount = 190_000;
  assert.equal(await at(29), 2);
  assert.equal(await at(30), 3);
  assert.equal(await at(36), 4);
  assert.equal(f.lines.length, 6);
  // A raised limit silences the warning and re-arms it.
  f.state.capacity.maxEvents = 400_000;
  assert.equal(await at(37), 4);
  f.state.capacity.maxEvents = 200_000;
  assert.equal(await at(38), 5);
});

test("audit monitor retries a failed notification and survives an unreadable ledger", async () => {
  const lines: string[] = []; let attempts = 0, readable = true;
  const monitor = createAuditCapacityMonitor({ warn: line => lines.push(line),
    read: () => { if (!readable) throw new Error("private detail"); return { eventCount: 9, byteCount: 0, maxEvents: 10, maxBytes: 10 }; },
    notify: async () => { if (++attempts === 1) throw new Error("refused"); } });
  await monitor.check(); await monitor.check(); await monitor.check();
  assert.equal(attempts, 2);
  assert.equal(lines[1], "AUDIT_LEDGER_NOTIFICATION_FAILED");
  readable = false;
  await monitor.check();
  assert.equal(lines.at(-1), "AUDIT_CAPACITY_CHECK_FAILED: audit ledger usage is unknown");
});

test("audit monitor warns on a real ledger before its first refused append", async () => {
  const directory = await mkdtemp(join(tmpdir(), "mac-audit-capacity-"));
  const store = new BrokerStore(join(directory, "broker.sqlite"), { auditRetention: { maxEvents: 10, maxBytes: 1024 * 1024 } });
  try {
    const notices: string[] = [];
    const monitor = createAuditCapacityMonitor({ read: () => store.auditCapacity(), warn: () => {}, notify: usage => { notices.push(usage); } });
    const append = (index: number) => store.appendAudit({ requestId: `request-${index}`, principalId: "principal-1", tool: "mac_health", eventType: "decision",
      decision: "allow", resultClass: "SUCCEEDED", targetRef: "host", policyVersion: "policy-0.1", evidence: {}, timestampMs: index + 1 });
    for (let index = 0; index < 7; index += 1) append(index);
    monitor.start(); monitor.stop();
    assert.deepEqual(notices, []);
    append(7);
    monitor.start(); monitor.stop();
    assert.deepEqual(notices, ["80% full (8 of 10 events)"]);
    append(8); append(9);
    assert.throws(() => append(10), /audit event could not be persisted/u);
    assert.deepEqual({ ...store.auditCapacity(), byteCount: 0 }, { eventCount: 10, byteCount: 0, maxEvents: 10, maxBytes: 1024 * 1024 });
  } finally { store.close(); await rm(directory, { recursive: true, force: true }); }
});

test("audit monitor prunes before it reads the use, and a failed pruning still warns", async () => {
  const lines: string[] = [], warnings: string[] = [], notices: string[] = [];
  let events = 100, broken = false;
  const monitor = createAuditCapacityMonitor({ log: line => lines.push(line), warn: line => warnings.push(line), notify: usage => { notices.push(usage); },
    prune: () => { if (broken) throw new Error("private detail"); if (events <= 50) return undefined; const deletedCount = events - 50; events = 50; return { deletedCount, keptCount: 2 }; },
    read: () => ({ eventCount: events, byteCount: 0, maxEvents: 100, maxBytes: 10 }) });
  await monitor.check(); await monitor.check();
  assert.deepEqual([lines, warnings], [["AUDIT_LEDGER_PRUNED: deleted 50 old events, kept 2 old events of unfinished work"], []]);
  events = 90; broken = true;
  await monitor.check();
  assert.equal(warnings[0], "AUDIT_LEDGER_PRUNE_FAILED: old audit events were not deleted");
  assert.deepEqual(notices, ["90% full (90 of 100 events)"]);
});
