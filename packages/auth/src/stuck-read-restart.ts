export interface StuckReadRestartOptions {
  /** Why reads cannot recover without a restart, or undefined. */
  stuck(): string | undefined;
  /** Nothing is running that a restart would interrupt. */
  idle(): boolean;
  /** Must end the process at once; a normal exit waits for the blocked threads. */
  restart(): void;
  uptimeMs?: () => number;
  /** The cause (a dead mount, an unanswered macOS prompt) can outlive a restart, so do not restart in a tight loop. */
  minUptimeMs?: number;
  intervalMs?: number;
  warn?: (line: string) => void;
}

/**
 * Reads that never finish cannot be cancelled. Once they block a tool, only a new process brings it back. This restarts
 * the service then, but only while it is idle and has run for a while, so no command or terminal session is cut off.
 */
export function createStuckReadRestart(options: StuckReadRestartOptions) {
  const uptimeMs = options.uptimeMs ?? (() => process.uptime() * 1_000);
  const minUptimeMs = options.minUptimeMs ?? 10 * 60_000;
  const warn = options.warn ?? console.error;
  let timer: NodeJS.Timeout | undefined;
  let reported = false;
  let restarted = false;
  const check = (): void => {
    if (restarted) return;
    const reason = options.stuck();
    if (reason === undefined) { reported = false; return; }
    if (!reported) {
      reported = true;
      warn(`READS_STUCK: ${reason}; the service restarts itself when it is idle and has run for ${Math.round(minUptimeMs / 60_000)} minutes`);
    }
    if (uptimeMs() < minUptimeMs || !options.idle()) return;
    restarted = true;
    warn("READS_STUCK_RESTART: the service is idle; killing it so launchd restarts it");
    options.restart();
  };
  return {
    check,
    start(): void { timer = setInterval(check, options.intervalMs ?? 5_000); timer.unref(); },
    stop(): void { clearInterval(timer); }
  };
}
