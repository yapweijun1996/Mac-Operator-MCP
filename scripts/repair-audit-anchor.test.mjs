import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { BrokerStore } from "../packages/broker/dist/index.js";

const script = fileURLToPath(new URL("./repair-audit-anchor.mjs", import.meta.url));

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

const repair = (data, ...args) => spawnSync(process.execPath, ["--no-warnings", script, data, ...args], { encoding: "utf8" });

test("an anchor one event behind is reported without change, then repaired on request", t => {
  const { data, open, anchor } = fixture(t, 3, 2);
  const before = anchor();
  assert.throws(open, /does not match the persisted audit tail/u);
  const checked = repair(data);
  assert.equal(checked.status, 0, checked.stderr);
  assert.match(checked.stdout, /^REPAIRABLE: anchor 2, database 3 /u);
  assert.equal(anchor(), before);
  const applied = repair(data, "--apply");
  assert.equal(applied.status, 0, applied.stderr);
  assert.match(applied.stdout, /APPLIED: anchor now at 3/u);
  open().close();
  assert.match(repair(data).stdout, /^CONSISTENT/u);
});

test("an anchor two events behind is refused", t => {
  const { data, anchor } = fixture(t, 3, 1);
  const before = anchor();
  const result = repair(data, "--apply");
  assert.equal(result.status, 3);
  assert.match(result.stderr, /not exactly one event/u);
  assert.equal(anchor(), before);
});

test("a tampered unanchored event is refused", t => {
  const { data, anchor } = fixture(t, 3, 2);
  const database = new DatabaseSync(join(data, "broker.sqlite"));
  database.prepare("UPDATE audit_events SET result_class = 'FORGED' WHERE sequence = 3").run();
  database.close();
  const before = anchor();
  const result = repair(data, "--apply");
  assert.equal(result.status, 3);
  assert.match(result.stderr, /hash chain failed/u);
  assert.equal(anchor(), before);
});

test("a forged anchor signature is refused", t => {
  const { data, anchor } = fixture(t, 3, 2);
  writeFileSync(join(data, "audit.anchor"), anchor().replace(/"mac":"[a-f0-9]{64}"/u, `"mac":"${"0".repeat(64)}"`));
  const before = anchor();
  const result = repair(data, "--apply");
  assert.equal(result.status, 3);
  assert.match(result.stderr, /signature or key identity/u);
  assert.equal(anchor(), before);
});
