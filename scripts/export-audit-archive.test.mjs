import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { BrokerStore } from "../packages/broker/dist/index.js";
import { createArchiveKey, exportPersonalAudit, ExportRefused, inspectPersonalArchive } from "./export-audit-archive.mjs";

/** A state directory whose ledger holds exactly as many events as its bound allows. */
function fixture(t, events = 3) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "mop-audit-export-test-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const data = join(root, "personal");
  for (const directory of [data, join(root, "keys")]) mkdirSync(directory, { mode: 0o700 });
  const key = randomBytes(32);
  writeFileSync(join(data, "audit.key"), key, { mode: 0o600 });
  const store = new BrokerStore(join(data, "broker.sqlite"), { auditRetention: { maxEvents: events, maxBytes: 1024 * 1024 },
    auditAnchor: { path: join(data, "audit.anchor"), keySource: { keyId: "personal-audit-1", loadKey: () => key } } });
  const append = index => store.appendAudit({ requestId: `request-${index}`, principalId: "principal-1", tool: "mac_health",
    eventType: "completion", decision: "allow", resultClass: "SUCCEEDED", targetRef: "host:broker", policyVersion: "policy-0.1",
    evidence: { marker: "must-stay-encrypted" }, timestampMs: index });
  for (let index = 1; index <= events; index++) append(index);
  assert.throws(() => append(events + 1), /could not be persisted/u, "the ledger is full");
  store.close();
  chmodSync(join(data, "broker.sqlite"), 0o600);
  const keyPath = join(root, "keys", "archive.key");
  createArchiveKey(keyPath);
  return { root, data, keyPath, archives: join(root, "archives") };
}

const digest = path => createHash("sha256").update(readFileSync(path)).digest("hex");
const refused = (promise, reason) => assert.rejects(promise, error => error instanceof ExportRefused && reason.test(error.message));

test("a full ledger is exported encrypted, verified and left unchanged", async t => {
  const { data, keyPath, archives } = fixture(t);
  const before = ["broker.sqlite", "audit.anchor"].map(name => digest(join(data, name)));
  const manifest = await exportPersonalAudit(data, archives, keyPath);
  assert.deepEqual([manifest.auditEventCount, manifest.firstSequence, manifest.tailSequence, manifest.encrypted], [3, 1, 3, true]);
  assert.deepEqual(["broker.sqlite", "audit.anchor"].map(name => digest(join(data, name))), before);
  assert.equal(existsSync(join(data, "audit.anchor.lock")), false);
  assert.deepEqual([statSync(archives).mode & 0o777, statSync(manifest.path).mode & 0o777, statSync(keyPath).mode & 0o777], [0o700, 0o600, 0o600]);
  assert.equal(readFileSync(manifest.path).includes("must-stay-encrypted"), false);
  assert.deepEqual(await inspectPersonalArchive(manifest.path, keyPath), manifest);
});

test("the export does not take the live anchor lock", async t => {
  const { data, keyPath, archives } = fixture(t);
  writeFileSync(join(data, "audit.anchor.lock"), "held by the service", { mode: 0o600 });
  assert.equal((await exportPersonalAudit(data, archives, keyPath)).auditEventCount, 3);
  assert.equal(readFileSync(join(data, "audit.anchor.lock"), "utf8"), "held by the service");
});

test("a ledger that does not match its anchor or its hash chain is refused without an archive", async t => {
  const { data, keyPath, archives } = fixture(t);
  const database = new DatabaseSync(join(data, "broker.sqlite"));
  database.exec("UPDATE audit_events SET result_class = 'FORGED' WHERE sequence = 2");
  await assert.rejects(exportPersonalAudit(data, archives, keyPath), /event hash is invalid/u);
  database.exec("DELETE FROM audit_events WHERE sequence = 3");
  database.close();
  await refused(exportPersonalAudit(data, archives, keyPath), /does not match the signed anchor/u);
  assert.deepEqual(readdirSync(archives), []);
});

test("unsafe keys are refused", async t => {
  const { root, data, keyPath, archives } = fixture(t);
  assert.throws(() => createArchiveKey(keyPath), ExportRefused, "an existing key is never replaced");
  await refused(exportPersonalAudit(data, archives, join(data, "audit.key")), /must not be the audit anchor key/u);
  await refused(exportPersonalAudit(data, join(root, "keys"), keyPath), /outside the archive directory/u);
  const manifest = await exportPersonalAudit(data, archives, keyPath);
  const other = join(root, "keys", "other.key");
  createArchiveKey(other);
  await assert.rejects(inspectPersonalArchive(manifest.path, other), /authentication failed/u);
});
