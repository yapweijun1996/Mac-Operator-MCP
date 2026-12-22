import { statfs } from "node:fs/promises";

const GIB = 1024 ** 3;
export const LOW_DISK_BYTES = 5 * GIB;
const CHECK_INTERVAL_MS = 10 * 60_000;
const RENOTIFY_MS = 6 * 60 * 60_000;

export interface DiskSpaceMonitorOptions {
  /** Directory whose volume holds the Broker state. */
  directory: string;
  /** Owner-visible alert; the log line is written regardless. */
  notify(availableGiB: string): void | Promise<void>;
  availableBytes?: (directory: string) => Promise<number>;
  now?: () => number;
  warn?: (line: string) => void;
}

/** Warns before a full volume can interrupt audit publication. It never stops or degrades the service. */
export function createDiskSpaceMonitor(options: DiskSpaceMonitorOptions) {
  const read = options.availableBytes ?? (async directory => {
    const volume = await statfs(directory);
    return volume.bavail * volume.bsize;
  });
  const now = options.now ?? Date.now;
  const warn = options.warn ?? console.warn;
  let notifiedAt: number | undefined;
  let timer: NodeJS.Timeout | undefined;
  const check = async (): Promise<void> => {
    try {
      const bytes = await read(options.directory);
      if (bytes >= LOW_DISK_BYTES) { notifiedAt = undefined; return; }
      const availableGiB = (bytes / GIB).toFixed(1);
      warn(`LOW_DISK_SPACE: ${availableGiB} GiB free on the state volume; free space before audit writes fail`);
      if (notifiedAt !== undefined && now() - notifiedAt < RENOTIFY_MS) return;
      notifiedAt = now();
      try { await options.notify(availableGiB); }
      catch { notifiedAt = undefined; warn("LOW_DISK_SPACE_NOTIFICATION_FAILED"); }
    } catch { warn("DISK_SPACE_CHECK_FAILED: free space on the state volume is unknown"); }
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
