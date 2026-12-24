import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test, { type TestContext } from "node:test";
import { BrokerStore, type BrokerStoreOptions } from "./persistence.js";

const keySource = { keyId: "audit-prune-test-1", loadKey: () => Buffer.alloc(32, 7) };
const TARGET = "task_profile:test";

async function fixture(t: TestContext, options: BrokerStoreOptions = {}) {
  const directory = await mkdtemp(join(tmpdir(), "mac-broker-audit-prune-"));
  const path = join(directory, "broker.sqlite");
  let store: BrokerStore | undefined;
  t.after(async () => { try { store?.close(); } catch { /* already closed */ } await rm(directory, { recursive: true, force: true }); });
  const open = (): BrokerStore => store = new BrokerStore(path, { auditAnchor: { path: join(directory, "audit.anchor"), keySource }, ...options });
  const edit = (sql: string): void => { const database = new DatabaseSync(path); try { database.exec(sql); } finally { database.close(); } };
  return { directory, open, edit };
}

function append(store: BrokerStore, from: number, to: number): void {
  for (let index = from; index <= to; index += 1) {
    store.appendAudit({ requestId: `event-${index}`, principalId: "principal-1", tool: "mac_health", eventType: "completion", decision: "allow",
      resultClass: "SUCCEEDED", targetRef: "host:broker", policyVersion: "policy-0.1", evidence: { index }, timestampMs: index });
  }
}

/** One approved task Request with a running Job; `finish` ends both with a known outcome. */
function admitTask(store: BrokerStore, name: string, finish: boolean): string {
  const jobId = `job:${name}`, requestId = `request-${name}`, now = Date.now();
  const common = { principalId: "principal-1", tool: "mac_task_run", policyVersion: "policy-0.1" };
  const event = { ...common, requestId, decision: "allow" as const, targetRef: TARGET, timestampMs: now };
  store.issueApproval({ approvalId: `approval:${name}`, approverPrincipalId: "operator-1", requestingPrincipalId: "principal-1", tool: "mac_task_run",
    contractVersion: "0.1", targetKind: "task_profile", targetRef: TARGET, payloadDigest: "b".repeat(64), policyVersion: "policy-0.1",
    approvalClass: "trusted_profile", unattended: false, issuedAtMs: now, expiresAtMs: now + 60_000 });
  store.admitApprovedJob({
    request: { ...common, requestId, edgeId: "edge-1", edgeKeyId: "edge-1:edge-key-1", nonce: `nonce-${name}`, nonceExpiresAtMs: now + 60_000,
      sessionId: "session-1", payloadDigest: "a".repeat(64), mutation: true, receivedAtMs: now },
    decision: { ...event, eventType: "decision", resultClass: "AUTHORIZED", evidence: {} },
    intent: { ...event, eventType: "intent", resultClass: "INTENT_RECORDED", evidence: { argumentDigest: "b".repeat(64), project: "/projects/example" } },
    approval: { contractVersion: "0.1", targetKind: "task_profile", targetRef: TARGET, payloadDigest: "b".repeat(64), approvalClass: "trusted_profile", unattended: false },
    job: { jobId, edgeId: "edge-1", edgeKeyId: "edge-1:edge-key-1", ownerPrincipalId: "principal-1", ownerSessionId: "session-1", tool: "mac_task_run",
      targetRef: TARGET, policyVersion: "policy-0.1", payloadDigest: "b".repeat(64), idempotencyKey: name, createdAtMs: now }
  });
  store.markRequestRunning(requestId, now);
  store.startJob(jobId, "principal-1", 0, now);
  if (finish) {
    store.finishJob(jobId, "principal-1", 1, { state: "completed", resultClass: "success", finishedAtMs: now, exitCode: 0 });
    store.completeRequest({ ...event, eventType: "completion", resultClass: "SUCCEEDED", evidence: { jobId } });
  }
  return requestId;
}

const sequences = (store: BrokerStore): unknown[] => store.auditRows().map((row) => row.sequence);

test("pruning keeps the newest events, and the ledger still verifies, restarts and prunes again", async (t) => {
  const { open } = await fixture(t);
  let store = open();
  append(store, 1, 20);
  assert.equal(store.pruneAudit({ retainEvents: 21 }), undefined, "nothing is due");
  assert.equal(store.pruneAudit({ retainEvents: 5, minEvents: 16 }), undefined, "fewer events are due than the minimum");
  assert.deepEqual(store.pruneAudit({ retainEvents: 5 }), { deletedCount: 16, keptCount: 0 });
  assert.deepEqual(sequences(store), [17, 18, 19, 20, 21]);
  assert.equal(store.auditRows().at(-1)?.result_class, "AUDIT_PRUNED");
  assert.equal(store.pruneAudit({ retainEvents: 5 }), undefined);
  store.close();
  store = open();
  assert.deepEqual([store.auditIntegrityReadback().eventCount, store.auditIntegrityReadback().keyedAnchor], [5, "verified"]);
  append(store, 21, 30);
  assert.equal(store.pruneAudit({ retainEvents: 5 })?.deletedCount, 11);
  store.close();
  store = open();
  assert.deepEqual(sequences(store), [28, 29, 30, 31, 32]);
});

test("pruning makes room in a full ledger", async (t) => {
  const { open } = await fixture(t, { auditRetention: { maxEvents: 10, maxBytes: 1024 * 1024 } });
  const store = open();
  append(store, 1, 10);
  assert.throws(() => append(store, 11, 11), /could not be persisted/u);
  store.pruneAudit({ retainEvents: 5 });
  append(store, 11, 15);
  assert.equal(store.auditCapacity().eventCount, 10);
});

test("events of unfinished work survive until it ends, and finished Requests may lack them after a restart", async (t) => {
  const { open } = await fixture(t);
  let store = open();
  const running = admitTask(store, "running", false);
  const finished = admitTask(store, "finished", true);
  append(store, 1, 10);
  const before = store.auditRows().filter((row) => row.request_id === running).length;
  store.pruneAudit({ retainEvents: 5 });
  const remaining = (requestId: string): number => store.auditRows().filter((row) => row.request_id === requestId).length;
  assert.deepEqual([remaining(running), remaining(finished)], [before, 0]);
  store.close();
  // The restart marks the interrupted Job unknown; it must still pin its project.
  store = open();
  assert.equal(store.requestRecord(finished)?.state, "SUCCEEDED");
  assert.equal(store.projectPinningJobs(["/projects/example"], "principal-1").own[0]?.state, "unknown");
  append(store, 11, 20);
  const second = store.pruneAudit({ retainEvents: 5 });
  assert.ok((second?.keptCount ?? 0) >= before && remaining(running) >= before);
  store.close();
  store = open();
  assert.equal(store.projectPinningJobs(["/projects/example"], "principal-1").own.length, 1);
});

test("a finished Request may lack its events only when a pruning covers its time", async (t) => {
  const { open, edit } = await fixture(t);
  const store = open();
  const requestId = admitTask(store, "finished", true);
  append(store, 1, 10);
  store.pruneAudit({ retainEvents: 5 });
  store.close();
  edit(`UPDATE requests SET received_at_ms = received_at_ms + 1000, updated_at_ms = updated_at_ms + 2000 WHERE request_id = '${requestId}'`);
  assert.throws(open, /Approval linkage is inconsistent/u);
});

test("a changed ledger is refused after pruning", async (t) => {
  for (const [name, sql] of [
    ["kept event deleted", "DELETE FROM audit_events WHERE sequence = (SELECT MIN(sequence) FROM audit_events)"],
    ["kept event changed", "UPDATE audit_events SET result_class = 'FORGED' WHERE sequence = (SELECT MIN(sequence) FROM audit_events)"],
    ["first retained event deleted", "DELETE FROM audit_events WHERE request_id = 'event-7'"],
    ["checkpoint changed", "UPDATE audit_events SET evidence_json = replace(evidence_json, '\"keptCount\":', '\"keptCount\":1') WHERE tool = 'internal_audit_prune'"],
    ["checkpoint malformed", "UPDATE audit_events SET evidence_json = '{}' WHERE tool = 'internal_audit_prune'"],
    ["checkpoint deleted", "DELETE FROM audit_events WHERE tool = 'internal_audit_prune'"]
  ] as const) {
    await t.test(name, async (inner) => {
      const { open, edit } = await fixture(inner);
      const store = open();
      admitTask(store, "running", false);
      append(store, 1, 10);
      assert.ok((store.pruneAudit({ retainEvents: 5 })?.keptCount ?? 0) > 0);
      assert.equal(store.auditRows().some((row) => row.request_id === "event-7"), true);
      store.close();
      open().close();
      edit(sql);
      assert.throws(open, /integrity verification|linkage is inconsistent/u);
    });
  }
});

test("pruning refuses to delete a changed event and leaves the ledger as it was", async (t) => {
  const { open, edit } = await fixture(t);
  const store = open();
  append(store, 1, 20);
  edit("UPDATE audit_events SET result_class = 'FORGED' WHERE sequence = 3");
  assert.throws(() => store.pruneAudit({ retainEvents: 5 }), /integrity verification/u);
  assert.equal(store.auditRows().length, 20);
  assert.throws(() => store.pruneAudit({ retainEvents: 1 }), /options are malformed/u);
});

test("a pruned ledger can be exported, inspected, backed up and restored", async (t) => {
  const { directory, open } = await fixture(t);
  const store = open();
  admitTask(store, "running", false);
  append(store, 1, 10);
  const kept = store.pruneAudit({ retainEvents: 5 })?.keptCount ?? 0;
  const archive = await store.exportAuditArchive(directory, { keySource, nowMs: 1_700_000_000_000 });
  assert.equal(archive.auditEventCount, kept + 5);
  assert.deepEqual(await BrokerStore.inspectAuditArchive(archive.path, keySource), archive);
  const backup = await store.backupTo(directory, { keySource });
  assert.deepEqual([backup.auditEventCount, backup.auditTailHash], [kept + 5, archive.auditTailHash]);
  assert.equal((await BrokerStore.restoreBackup(backup.path, join(directory, "restored.sqlite"), keySource)).auditEventCount, kept + 5);
});

test("appends keep the audit totals without counting the ledger again", async (t) => {
  let fail = false;
  const { open } = await fixture(t, { faultInjector: (point) => { if (fail && point === "admit_approved_job.after_job") throw new Error("injected"); } });
  const store = open();
  type Totals = { eventCount: number; byteCount: number };
  const internal = store as unknown as { auditRetentionUsage(): Totals; countAuditEvents(): Totals };
  const count = internal.countAuditEvents.bind(store);
  let counts = 0;
  internal.countAuditEvents = () => { counts += 1; return count(); };
  const check = (expectedCounts: number, message: string): void => {
    const { eventCount, byteCount } = internal.auditRetentionUsage();
    assert.deepEqual({ eventCount, byteCount }, { ...count() }, message);
    assert.equal(counts, expectedCounts, message);
  };
  append(store, 1, 20);
  store.appendAudit({ requestId: "text", principalId: "principal-1", tool: "mac_health", eventType: "completion", decision: "allow", resultClass: "SUCCEEDED",
    targetRef: "path:/审计/é", policyVersion: "policy-0.1", evidence: { text: "记录 \"é\" \n" }, timestampMs: 21 });
  check(0, "appends use the running totals");
  admitTask(store, "finished", true);
  check(0, "a Request with several events");
  fail = true;
  const before = store.auditRows().length;
  assert.throws(() => admitTask(store, "failed", false));
  // Issuing the approval is one committed event; the events of the failed admission are rolled back.
  assert.equal(store.auditRows().length, before + 1);
  check(0, "a rolled back transaction");
  fail = false;
  store.pruneAudit({ retainEvents: 5 });
  check(1, "a pruning counts once");
  append(store, 21, 25);
  check(1, "appends after a pruning");
  store.auditCapacity();
  check(2, "the hourly check counts again");
});

test("the audit limit includes events written by another connection", async (t) => {
  const { open } = await fixture(t, { auditRetention: { maxEvents: 10, maxBytes: 1024 * 1024 } });
  const store = open();
  try {
    append(store, 1, 4);
    append(open(), 5, 8);
    append(store, 9, 10);
    assert.throws(() => append(store, 11, 11), /could not be persisted/u);
    assert.equal(store.auditCapacity().eventCount, 10);
  } finally { store.close(); }
});
