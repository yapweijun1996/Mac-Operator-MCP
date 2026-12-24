const MIB = 1024 ** 2;
export const AUDIT_WARNING_RATIO = 0.8;
export const AUDIT_URGENT_RATIO = 0.95;
/** Each check scans the ledger once (about 50 ms near the limit). The busiest day so far added about 10% of the limit. */
const CHECK_INTERVAL_MS = 60 * 60_000;
const RENOTIFY_MS = 24 * 60 * 60_000;
const URGENT_RENOTIFY_MS = 6 * 60 * 60_000;

export interface AuditCapacity {
  eventCount: number;
  byteCount: number;
  maxEvents: number;
  maxBytes: number;
}

export interface AuditCapacityMonitorOptions {
  read(): AuditCapacity;
  /** Owner-visible alert, such as `80% full (160,000 of 200,000 events)`; the log line is written regardless. */
  notify(usage: string): void | Promise<void>;
  now?: () => number;
  warn?: (line: string) => void;
}

/** Warns before the audit ledger reaches the bound at which every request is refused. It never stops the service. */
export function createAuditCapacityMonitor(options: AuditCapacityMonitorOptions) {
  const now = options.now ?? Date.now;
  const warn = options.warn ?? console.warn;
  let notifiedAt: number | undefined;
  let timer: NodeJS.Timeout | undefined;
  const check = async (): Promise<void> => {
    try {
      const capacity = options.read();
      const events = capacity.eventCount / capacity.maxEvents, bytes = capacity.byteCount / capacity.maxBytes;
      const used = Math.max(events, bytes);
      if (used < AUDIT_WARNING_RATIO) { notifiedAt = undefined; return; }
      const amount = events >= bytes
        ? `${capacity.eventCount.toLocaleString("en-US")} of ${capacity.maxEvents.toLocaleString("en-US")} events`
        : `${(capacity.byteCount / MIB).toFixed(1)} of ${(capacity.maxBytes / MIB).toFixed(1)} MiB`;
      const usage = `${Math.floor(used * 100)}% full (${amount})`;
      warn(`AUDIT_LEDGER_NEARLY_FULL: ${usage}; every request is refused when it is full`);
      if (notifiedAt !== undefined && now() - notifiedAt < (used >= AUDIT_URGENT_RATIO ? URGENT_RENOTIFY_MS : RENOTIFY_MS)) return;
      notifiedAt = now();
      try { await options.notify(usage); }
      catch { notifiedAt = undefined; warn("AUDIT_LEDGER_NOTIFICATION_FAILED"); }
    } catch { warn("AUDIT_CAPACITY_CHECK_FAILED: audit ledger usage is unknown"); }
  };
  return {
    check,
    start(): void {
      void check();
      timer = setInterval(() => void check(), CHECK_INTERVAL_MS);
      timer.unref();
    },
    stop(): void { clearInterval(timer); }
  };
}
