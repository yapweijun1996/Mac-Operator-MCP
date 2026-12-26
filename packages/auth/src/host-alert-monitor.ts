import type { HostSummary, MonitoredHost } from "@mac-operator/broker";

const GIB = 1024 ** 3;
export const HOST_LIMITS = {
  minimumFreeFraction: 0.1,
  maximumSwapBytes: 4 * GIB,
  maximumDiskTemperatureC: 75,
  maximumCpuTemperatureC: 100
} as const;
const CHECK_INTERVAL_MS = 5 * 60_000;
const RENOTIFY_MS = 6 * 60 * 60_000;
/** A single bad reading is often a spike or a sleeping Mac, so a problem must be seen this many times in a row. */
const CONFIRMATIONS = 2;

export interface HostAlertMonitorOptions {
  hosts: readonly MonitoredHost[];
  read(host: MonitoredHost): Promise<HostSummary>;
  /** Text is built from fixed words, the host name and numbers only: it may become AppleScript source. */
  notify(text: string): void | Promise<void>;
  now?: () => number;
  warn?: (line: string) => void;
}

interface Problem { key: string; text: string; detail: string }

export function hostProblems(host: MonitoredHost, summary: HostSummary): Problem[] {
  const name = host === "local" ? "This Mac" : "M4";
  const { usage } = summary;
  const problems: Problem[] = [];
  for (const volume of usage.volumes) {
    const free = volume.totalBytes > 0 ? volume.freeBytes / volume.totalBytes : 1;
    if (free < HOST_LIMITS.minimumFreeFraction) {
      problems.push({ key: `space:${volume.mount}`, text: `${name}: a disk has only ${Math.round(volume.freeBytes / GIB)} GiB free`, detail: volume.mount });
    }
  }
  if ((usage.swapUsedBytes ?? 0) >= HOST_LIMITS.maximumSwapBytes) {
    problems.push({ key: "swap", text: `${name}: swap use is ${Math.round(usage.swapUsedBytes! / GIB)} GiB`, detail: "swap" });
  }
  if ((usage.cpuTemperatureC ?? 0) >= HOST_LIMITS.maximumCpuTemperatureC) {
    problems.push({ key: "cpu-temperature", text: `${name}: CPU temperature is ${Math.round(usage.cpuTemperatureC!)} C`, detail: "cpu" });
  }
  for (const disk of usage.disks) {
    if (disk.smartStatus === "failing" || (disk.mediaErrors ?? 0) > 0) {
      problems.push({ key: `smart:${disk.device}`, text: `${name}: an SSD reports a SMART problem. Back up now`, detail: disk.device });
    }
    if ((disk.temperatureC ?? 0) >= HOST_LIMITS.maximumDiskTemperatureC) {
      problems.push({ key: `disk-temperature:${disk.device}`, text: `${name}: an SSD is at ${Math.round(disk.temperatureC!)} C`, detail: disk.device });
    }
  }
  return problems;
}

/** Tells the owner when a Mac needs attention. It only reads; it never acts on a host or stops the service. */
export function createHostAlertMonitor(options: HostAlertMonitorOptions) {
  const now = options.now ?? Date.now;
  const warn = options.warn ?? console.warn;
  const seen = new Map<string, { count: number; notifiedAt?: number }>();
  let running = false;
  let timer: NodeJS.Timeout | undefined;

  const checkHost = async (host: MonitoredHost): Promise<void> => {
    let problems: Problem[];
    let unreachable = false;
    try {
      problems = hostProblems(host, await options.read(host));
    } catch {
      unreachable = true;
      problems = [{ key: "unreachable", text: `${host === "local" ? "This Mac" : "M4"}: its status cannot be read`, detail: "probe" }];
    }
    const current = new Set(problems.map(problem => `${host}:${problem.key}`));
    // An unreadable host says nothing about its other problems, so those are kept rather than reported anew later.
    for (const key of seen.keys()) {
      if (key.startsWith(`${host}:`) && !current.has(key) && (!unreachable || key === `${host}:unreachable`)) seen.delete(key);
    }
    for (const problem of problems) {
      const key = `${host}:${problem.key}`;
      const state = seen.get(key) ?? { count: 0 };
      seen.set(key, state);
      state.count += 1;
      if (state.count < CONFIRMATIONS || (state.notifiedAt !== undefined && now() - state.notifiedAt < RENOTIFY_MS)) continue;
      warn(`HOST_ALERT: ${problem.text} (${problem.detail.replace(/[\u0000-\u001f\u007f]/gu, " ")})`);
      state.notifiedAt = now();
      try { await options.notify(problem.text); }
      catch { delete state.notifiedAt; warn("HOST_ALERT_NOTIFICATION_FAILED"); }
    }
  };
  const check = async (): Promise<void> => {
    if (running) return;
    running = true;
    try { for (const host of options.hosts) await checkHost(host); }
    finally { running = false; }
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
