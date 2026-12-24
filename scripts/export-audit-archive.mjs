// Owner-run encrypted export of the personal service's audit ledger. It works when the ledger is full, because it
// reads SQLite over a read-only connection instead of opening the Broker store, whose startup must append events.
//   node scripts/export-audit-archive.mjs create-key <KEY FILE>
//   node scripts/export-audit-archive.mjs export <STATE>/personal <ARCHIVE DIRECTORY> <KEY FILE>
//   node scripts/export-audit-archive.mjs inspect <ARCHIVE FILE> <KEY FILE>
// It never changes an audit record or the anchor, and prints only counts and digests. Without the key file an archive
// cannot be read again, so keep the key somewhere safe and not next to the archives.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { constants, closeSync, existsSync, fsyncSync, mkdirSync, mkdtempSync, openSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { AuditAnchorManager, BrokerStore, createAuditArchive, inspectAuditArchive } from "../packages/broker/dist/index.js";
import { readAuthFile } from "../packages/auth/dist/cli.js";

const ANCHOR_KEY_ID = "personal-audit-1";
const ARCHIVE_KEY_ID = "personal-audit-archive-1";

export class ExportRefused extends Error {}
const refuse = reason => { throw new ExportRefused(reason); };

/** Writes a new random archive key; an existing file is never replaced. */
export function createArchiveKey(path) {
  const key = randomBytes(32);
  let fd;
  try { fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600); }
  catch (error) { refuse(`could not create the key file: ${error.code}`); }
  try { writeFileSync(fd, key); fsyncSync(fd); }
  finally { closeSync(fd); key.fill(0); }
}

function archiveKeySource(path) {
  return { keyId: ARCHIVE_KEY_ID, loadKey: () => {
    const key = readAuthFile(path, 32);
    if (key.length !== 32) refuse("the archive key file must hold exactly 32 bytes");
    return key;
  } };
}

/**
 * Checks the tail against the signed anchor. The check runs on a private copy of the anchor, because the anchor manager
 * takes a lock file next to it, and colliding with a running service would freeze that service's audit writes.
 */
function verifyAnchor(anchorBytes, auditKeyPath, tail) {
  const scratch = realpathSync(mkdtempSync(join(tmpdir(), "mop-audit-export-")));
  try {
    writeFileSync(join(scratch, "audit.anchor"), anchorBytes, { mode: 0o600 });
    const manager = new AuditAnchorManager({ path: join(scratch, "audit.anchor"),
      keySource: { keyId: ANCHOR_KEY_ID, loadKey: () => readAuthFile(auditKeyPath, 32) } });
    try { manager.verify({ sequence: tail.sequence, eventHash: tail.event_hash }); }
    catch { refuse("the audit tail does not match the signed anchor; if the service is still writing, stop it and export again"); }
    finally { manager.close(); }
  } finally { rmSync(scratch, { recursive: true, force: true }); }
}

/** Exports every audit event and returns the manifest of the verified archive. */
export async function exportPersonalAudit(data, directory, keyPath) {
  const auditKeyPath = join(data, "audit.key");
  const keySource = archiveKeySource(keyPath);
  const [archiveKey, auditKey] = [keySource.loadKey(), readAuthFile(auditKeyPath, 32)];
  try { if (timingSafeEqual(archiveKey, auditKey)) refuse("the archive key must not be the audit anchor key"); }
  finally { archiveKey.fill(0); auditKey.fill(0); }
  if (dirname(keyPath) === directory) refuse("keep the key file outside the archive directory");

  const anchorBytes = readAuthFile(join(data, "audit.anchor"));
  const database = new DatabaseSync(join(data, "broker.sqlite"), { readOnly: true });
  let rows;
  try { rows = BrokerStore.prototype.auditRows.call({ database }); }
  finally { database.close(); }
  const tail = rows.at(-1);
  if (tail === undefined) refuse("the audit database is empty");
  verifyAnchor(anchorBytes, auditKeyPath, tail);

  if (!existsSync(directory)) mkdirSync(directory, { mode: 0o700 });
  // Recomputes every event hash and chain link, then reads the published file back and decrypts it.
  const manifest = await createAuditArchive(rows, directory, { keySource });
  if (manifest.auditEventCount !== rows.length || manifest.auditTailHash !== tail.event_hash) refuse("the archive does not match the database");
  return manifest;
}

export function inspectPersonalArchive(path, keyPath) {
  return inspectAuditArchive(path, archiveKeySource(keyPath));
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, ...paths] = process.argv.slice(2);
  const expected = { "create-key": 1, export: 3, inspect: 2 }[command];
  try {
    if (expected === undefined || paths.length !== expected) {
      refuse("usage: create-key <KEY FILE> | export <STATE>/personal <ARCHIVE DIRECTORY> <KEY FILE> | inspect <ARCHIVE FILE> <KEY FILE>");
    }
    const [first, second, third] = paths.map(path => resolve(path));
    if (command === "create-key") {
      createArchiveKey(first);
      console.log(`CREATED: ${first}`);
    } else {
      const manifest = command === "export" ? await exportPersonalAudit(first, second, third) : await inspectPersonalArchive(first, second);
      console.log(JSON.stringify({ operation: command, verified: true, ...manifest }, null, 2));
    }
  } catch (error) {
    // Broker errors are fixed text; anything else is reported by the runtime.
    if (!(error instanceof ExportRefused) && error?.name !== "BrokerError") throw error;
    console.error(`REFUSED: ${error.message}`);
    process.exitCode = 3;
  }
}
