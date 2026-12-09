import { stat } from "node:fs/promises";

export interface ThreadpoolWatchdogOptions {
  /** Called once when the file-system worker threads have stopped answering. The service must restart itself. */
  onStarved(consecutiveFailures: number): void;
  /** A cheap call that needs a libuv worker thread; the default is `stat("/")`. */
  probe?: () => Promise<unknown>;
  intervalMs?: number;
  /** Consecutive checks that find the previous probe still unanswered. */
  failuresBeforeStarved?: number;
  warn?: (line: string) => void;
}

/**
 * All `fs.promises` calls share four libuv worker threads. If every one of them blocks inside the kernel, no later
 * file call ever settles and the Broker's requests wait forever with nothing pending, which no per-request timeout can
 * undo. This notices that state so the supervisor can kill itself and let launchd restart it; `process.exit` would hang
 * waiting for the blocked threads. A probe that rejects still proves a worker thread answered, so only silence counts.
 */
export function createThreadpoolWatchdog(options: ThreadpoolWatchdogOptions) {
  const probe = options.probe ?? (() => stat("/"));
  const intervalMs = options.intervalMs ?? 10_000;
  const limit = options.failuresBeforeStarved ?? 3;
  const warn = options.warn ?? console.error;
  let timer: NodeJS.Timeout | undefined;
  let pending = false;
  let failures = 0;
  let fired = false;
  const answered = (): void => { pending = false; failures = 0; };
  const tick = (): void => {
    if (fired) return;
    if (pending) {
      if (++failures < limit) return;
      fired = true;
      warn(`THREADPOOL_STARVED: file-system worker threads did not answer for ${failures} consecutive checks; killing the service so launchd restarts it`);
      options.onStarved(failures);
      return;
    }
    pending = true;
    probe().then(answered, answered);
  };
  return {
    start(): void { timer = setInterval(tick, intervalMs); timer.unref(); },
    stop(): void { clearInterval(timer); }
  };
}
