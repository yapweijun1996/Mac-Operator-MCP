import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { BrokerServiceInstanceLock, BrokerStore } from "../packages/broker/dist/index.js";
import { applyUnderServiceLock, repairAuditAnchor, RepairRefused } from "./repair-audit-anchor.mjs";

/** A private state directory whose anchor was last published after `anchored` of `total` events. */
function fixture(t, total, anchored) {
  const data = realpathSync(mkdtempSync(join(tmpdir(), "mop-anchor-")));
  t.after(() => rmSync(data, { recursive: true, force: true }));
  chmodSync(data, 0o700);
  const key = randomBytes(32);
  writeFileSync(join(data, "audit.key"), key, { mode: 0o600 });
  const open = () => new BrokerStore(join(data, "broker.sqlite"), {
    auditAnchor: { path: join(data, "audit.anchor"), keySource: { keyId: "personal-audit-1", loadKey: () => key } }
  });
  const store = open();
  let saved;
  for (let index = 1; index <= total; index++) {
    store.appendAudit({ requestId: `request-${index}`, principalId: "principal-1", tool: "mac_health", eventType: "completion",
      decision: "allow", resultClass: "SUCCEEDED", targetRef: "host:broker", policyVersion: "policy-0.1", evidence: {}, timestampMs: index });
    if (index === anchored) saved = readFileSync(join(data, "audit.anchor"));
  }
  store.close();
  writeFileSync(join(data, "audit.anchor"), saved, { mode: 0o600 });
  return { data, open, anchor: () => readFileSync(join(data, "audit.anchor"), "utf8") };
}

const repair = (data, options) => repairAuditAnchor(data, options).join("\n");
const refused = (data, reason) => assert.throws(() => repair(data, { apply: true }),
  error => error instanceof RepairRefused && reason.test(error.message));

test("an anchor one event behind is reported without change, then repaired on request", t => {
  const { data, open, anchor } = fixture(t, 3, 2);
  const before = anchor();
  assert.throws(open, /does not match the persisted audit tail/u);
  assert.match(repair(data), /^REPAIRABLE: anchor 2, database 3 /u);
  assert.equal(anchor(), before);
  assert.match(repair(data, { apply: true }), /APPLIED: anchor now at 3/u);
  open().close();
  assert.match(repair(data), /^CONSISTENT/u);
});

test("an anchor two events behind is refused", t => {
  const { data, anchor } = fixture(t, 3, 1);
  const before = anchor();
  refused(data, /not exactly one event/u);
  assert.equal(anchor(), before);
});

test("a tampered unanchored event is refused", t => {
  const { data, anchor } = fixture(t, 3, 2);
  const database = new DatabaseSync(join(data, "broker.sqlite"));
  database.prepare("UPDATE audit_events SET result_class = 'FORGED' WHERE sequence = 3").run();
  database.close();
  const before = anchor();
  refused(data, /hash chain failed/u);
  assert.equal(anchor(), before);
});

test("a forged anchor signature is refused", t => {
  const { data, anchor } = fixture(t, 3, 2);
  writeFileSync(join(data, "audit.anchor"), anchor().replace(/"mac":"[a-f0-9]{64}"/u, `"mac":"${"0".repeat(64)}"`));
  const before = anchor();
  refused(data, /signature or key identity/u);
  assert.equal(anchor(), before);
});

test("apply is refused while a live service holds the instance lock", async t => {
  const { data, anchor } = fixture(t, 3, 2);
  mkdirSync(join(data, "run"), { mode: 0o700 });
  const lock = await BrokerServiceInstanceLock.acquire(join(data, "run", "service.lock"));
  const before = anchor();
  await assert.rejects(applyUnderServiceLock(data), error => error instanceof RepairRefused && /instance lock/u.test(error.message));
  assert.equal(anchor(), before);
  await lock.close();
  assert.match((await applyUnderServiceLock(data)).join("\n"), /APPLIED: anchor now at 3/u);
});

test("an anchor one event behind is repaired when that event is a pruning", t => {
  const { data, open } = fixture(t, 10, 10);
  const saved = readFileSync(join(data, "audit.anchor"));
  const store = open();
  assert.equal(store.pruneAudit({ retainEvents: 3 }).deletedCount, 8);
  store.close();
  writeFileSync(join(data, "audit.anchor"), saved, { mode: 0o600 });
  assert.match(repair(data, { apply: true }), /APPLIED: anchor now at 11/u);
  open().close();
});
