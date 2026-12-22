// Republishes the audit anchor only when SQLite is exactly one committed event ahead of it (a crash or a full disk
// between COMMIT and anchor publication). Usage: node scripts/repair-audit-anchor.mjs <STATE>/personal [--apply]
// Without --apply it changes no audit record and no anchor. Run through repair-audit-anchor.zsh.
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { AuditAnchorManager, BrokerServiceInstanceLock, BrokerStore } from "../packages/broker/dist/index.js";
import { readAuthFile } from "../packages/auth/dist/cli.js";

const KEY_ID = "personal-audit-1";

export class RepairRefused extends Error {}
const refuse = reason => { throw new RepairRefused(reason); };

/** Returns the report lines;throws RepairRefused for every mismatch other than one committed event of lag. */
export function repairAuditAnchor(data, { apply = false } = {}) {
  const anchorPath = join(data, "audit.anchor");
  const anchor = JSON.parse(readAuthFile(anchorPath).toString());
  const manager = new AuditAnchorManager({ path: anchorPath, keySource: { keyId: KEY_ID, loadKey: () => readAuthFile(join(data, "audit.key"), 32) } });
  const lines = [];
  const database = new DatabaseSync(join(data, "broker.sqlite"), { readOnly: true });
  try {
    // The anchor must be authentic on its own terms before it can vouch for anything.
    try { manager.verify({ sequence: anchor.sequence, eventHash: anchor.eventHash }); }
    catch { refuse("the anchor signature or key identity is not valid"); }

    // Reuse the Broker's own row validation and chain verification over a read-only connection.
    const reader = { database, auditRows: () => BrokerStore.prototype.auditRows.call({ database }) };
    const rows = reader.auditRows();
    try { BrokerStore.prototype.verifyAuditIntegrity.call(reader); }
    catch { refuse("the audit hash chain failed verification"); }

    const tail = rows.at(-1);
    if (tail === undefined) refuse("the audit database is empty");
    if (tail.sequence === anchor.sequence && tail.event_hash === anchor.eventHash) {
      lines.push(`CONSISTENT: anchor already matches sequence ${tail.sequence}; nothing to do`);
    } else {
      const anchored = rows.at(-2);
      if (tail.sequence !== anchor.sequence + 1) refuse(`database tail ${tail.sequence} is not exactly one event after anchor ${anchor.sequence}`);
      if (anchored?.sequence !== anchor.sequence || anchored.event_hash !== anchor.eventHash || tail.previous_hash !== anchor.eventHash) {
        refuse("the unanchored event does not extend the anchored event");
      }
      lines.push(`REPAIRABLE: anchor ${anchor.sequence}, database ${tail.sequence} ` +
        `(tool ${tail.tool}, ${tail.event_type}, ${tail.result_class}, ${new Date(tail.timestamp_ms).toISOString()})`);
      if (apply) {
        manager.publish(tail.sequence, tail.event_hash);
        manager.verify({ sequence: tail.sequence, eventHash: tail.event_hash });
        lines.push(`APPLIED: anchor now at ${tail.sequence}`);
      }
    }
  } finally {
    database.close();
    manager.close();
  }
  return lines;
}

/** Applies only while holding the service's own instance lock, so no running service can append during the repair. */
export async function applyUnderServiceLock(data) {
  let lock;
  try { lock = await BrokerServiceInstanceLock.acquire(join(data, "run", "service.lock")); }
  catch (error) { refuse(`could not take the service instance lock: ${error.message}`); }
  try { return repairAuditAnchor(data, { apply: true }); }
  finally { await lock.close(); }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [directory, flag] = process.argv.slice(2);
  try {
    if (directory === undefined || (flag !== undefined && flag !== "--apply")) refuse("usage: <STATE>/personal [--apply]");
    const data = resolve(directory);
    for (const line of flag === "--apply" ? await applyUnderServiceLock(data) : repairAuditAnchor(data)) console.log(line);
  } catch (error) {
    if (!(error instanceof RepairRefused)) throw error;
    console.error(`REFUSED: ${error.message}`);
    process.exitCode = 3;
  }
}
