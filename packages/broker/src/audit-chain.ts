import { canonicalJson, parseJsonStrict, sha256 } from "@mac-operator/contracts";
import { isPlainDataRecord } from "./plain-record.js";

/**
 * The audit ledger is a hash chain. Pruning deletes its oldest events, so the event that records a pruning also carries
 * a checkpoint: where the chain now starts, and a digest of the older events that were kept. The checkpoint is itself
 * part of the chain, so the keyed anchor of the tail also authenticates it.
 */
export const AUDIT_PRUNE_TOOL = "internal_audit_prune";
export const AUDIT_PRUNE_RESULT = "AUDIT_PRUNED";
export const AUDIT_CHAIN_START = "0".repeat(64);
const HASH_PATTERN = /^[a-f0-9]{64}$/u;

export interface AuditCheckpoint {
  /** Every event up to this sequence was deleted, except the kept ones. */
  throughSequence: number;
  /** Hash of the event at `throughSequence`: the start value of the remaining chain. */
  throughHash: string;
  /** Upper bound for the time of every deleted event and of the request it belonged to. */
  throughTimestampMs: number;
  keptCount: number;
  keptDigest: string;
}

export type AuditChainRow = Readonly<Record<string, unknown>>;
export type AuditChainFailure = "link" | "hash";

export function auditKeptDigest(rows: readonly AuditChainRow[]): string {
  return sha256(canonicalJson(rows.map((row) => [row.sequence, row.event_hash])));
}

/** Reads the checkpoint of one stored event; undefined for every other event and for malformed evidence. */
export function auditCheckpointOf(row: AuditChainRow | undefined): AuditCheckpoint | undefined {
  if (row?.tool !== AUDIT_PRUNE_TOOL || row.event_type !== "completion" || row.result_class !== AUDIT_PRUNE_RESULT) return undefined;
  let evidence: unknown;
  try { evidence = parseJsonStrict(String(row.evidence_json)); }
  catch { return undefined; }
  if (!isPlainDataRecord(evidence)) return undefined;
  const { throughSequence, throughHash, throughTimestampMs, keptCount, keptDigest } = evidence;
  const count = (value: unknown, minimum: number): value is number => Number.isSafeInteger(value) && (value as number) >= minimum;
  if (!count(throughSequence, 1) || throughSequence >= (row.sequence as number) || !count(throughTimestampMs, 0) || !count(keptCount, 0) ||
      typeof throughHash !== "string" || !HASH_PATTERN.test(throughHash) ||
      typeof keptDigest !== "string" || !HASH_PATTERN.test(keptDigest)) return undefined;
  return { throughSequence, throughHash, throughTimestampMs, keptCount, keptDigest };
}

function eventHash(row: AuditChainRow): string | undefined {
  try {
    return sha256(canonicalJson({
      requestId: row.request_id,
      principalId: row.principal_id,
      tool: row.tool,
      eventType: row.event_type,
      decision: row.decision,
      resultClass: row.result_class,
      targetRef: row.target_ref,
      policyVersion: row.policy_version,
      evidence: parseJsonStrict(row.evidence_json as string),
      timestampMs: row.timestamp_ms,
      previousHash: row.previous_hash
    }));
  } catch { return undefined; }
}

/** Verifies events in sequence order against a checkpoint, or against the start of the chain without one. */
export function verifyAuditRows(rows: readonly AuditChainRow[], checkpoint: AuditCheckpoint | undefined, fail: (reason: AuditChainFailure) => never): void {
  const kept: AuditChainRow[] = [];
  let previousHash: unknown = checkpoint?.throughHash ?? AUDIT_CHAIN_START;
  for (const row of rows) {
    const isKept = checkpoint !== undefined && (row.sequence as number) <= checkpoint.throughSequence;
    if (!isKept && row.previous_hash !== previousHash) fail("link");
    if (row.event_hash !== eventHash(row)) fail("hash");
    if (isKept) kept.push(row);
    else previousHash = row.event_hash;
  }
  if (checkpoint !== undefined && (kept.length !== checkpoint.keptCount || auditKeptDigest(kept) !== checkpoint.keptDigest)) fail("link");
}

/** Verifies a complete ledger, pruned or not, and returns its newest checkpoint. */
export function verifyAuditChain(rows: readonly AuditChainRow[], fail: (reason: AuditChainFailure) => never): AuditCheckpoint | undefined {
  const row = rows.findLast((candidate) => candidate.tool === AUDIT_PRUNE_TOOL);
  const checkpoint = auditCheckpointOf(row);
  if (row !== undefined && checkpoint === undefined) fail("link");
  verifyAuditRows(rows, checkpoint, fail);
  return checkpoint;
}
