import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import { BrokerError } from "@mac-operator/contracts";
import type { SafeProcessInventory } from "./process-inspector.js";
import { ProcessSupervisor } from "./process-supervisor.js";
import type { SystemSummary } from "./system-inspector.js";

export const MONITORED_HOSTS = ["local", "m4"] as const;
export type MonitoredHost = typeof MONITORED_HOSTS[number];

/** Owner configuration for the second Mac. Nothing here comes from a tool argument. */
export interface RemoteHostConfig {
  schemaVersion: "0.1";
  address: string;
  user: string;
  identityFile: string;
  knownHostsFile: string;
}

export interface HostUsage {
  cpuUsedPercent?: number;
  memoryFreePercent?: number;
  swapUsedBytes?: number;
  swapTotalBytes?: number;
  gpuUsedPercent?: number;
  volumes: readonly { mount: string; totalBytes: number; freeBytes: number }[];
  cpuTemperatureC?: number;
  gpuTemperatureC?: number;
  disks: readonly DiskHealth[];
}

export interface DiskHealth {
  device: string;
  smartStatus: "verified" | "failing" | "unknown";
  temperatureC?: number;
  percentageUsed?: number;
  mediaErrors?: number;
}

export interface HostSummary extends SystemSummary {
  usage: HostUsage;
}

export interface HostProbeControl {
  timeoutMs: number;
  shouldCancel: () => boolean;
}

export interface HostMonitor {
  summary(host: MonitoredHost, control: HostProbeControl): Promise<HostSummary>;
  /** Process inventory of the second Mac; the local one stays with the native process adapter. */
  remoteProcesses(limit: number, sort: "cpu" | "memory" | "pid" | "name", control: HostProbeControl): Promise<SafeProcessInventory>;
}

const PROBE_SCRIPT = fileURLToPath(new URL("../scripts/host-probe.sh", import.meta.url));
const MAX_OUTPUT_BYTES = 512 * 1024;
const MAX_VOLUMES = 32;
const MAX_MEMORY_BYTES = 1_000_000_000_000;
const MAX_DISK_BYTES = 1_000_000_000_000_000;
const ADDRESS_PATTERN = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/u;
const USER_PATTERN = /^[a-z_][a-z0-9_-]{0,31}$/u;
const CONFIG_KEYS = ["schemaVersion", "address", "user", "identityFile", "knownHostsFile"];

export class ProbeHostMonitor implements HostMonitor {
  constructor(
    private readonly remote: RemoteHostConfig | undefined,
    private readonly supervisor: Pick<ProcessSupervisor, "run"> = new ProcessSupervisor({ maxConcurrent: 4, allowedEnvironmentKeys: [] })
  ) {}

  async summary(host: MonitoredHost, control: HostProbeControl): Promise<HostSummary> {
    return parseSummary(await this.probe(host, "summary", control));
  }

  async remoteProcesses(limit: number, sort: "cpu" | "memory" | "pid" | "name", control: HostProbeControl): Promise<SafeProcessInventory> {
    return parseProcesses(await this.probe("m4", "processes", control), limit, sort);
  }

  private async probe(host: MonitoredHost, mode: "summary" | "processes", control: HostProbeControl): Promise<string> {
    if (host !== "local" && this.remote === undefined) {
      throw new BrokerError("UNSUPPORTED_CAPABILITY", "No second host is configured; only host=local is available");
    }
    const result = await this.supervisor.run({
      ...(host === "local"
        ? { executable: "/bin/sh", args: [PROBE_SCRIPT, mode] }
        : { executable: "/usr/bin/ssh", args: sshArguments(this.remote!, mode) }),
      cwd: "/",
      environment: {},
      timeoutMs: control.timeoutMs,
      outputCapBytes: MAX_OUTPUT_BYTES,
      shouldCancel: control.shouldCancel
    });
    if (result.resultClass === "CANCELLED") throw new BrokerError("CANCELLED", "Host inspection was cancelled");
    if (result.resultClass === "TIMEOUT") throw new BrokerError("TIMEOUT", `Host inspection of ${host} timed out`, true);
    if (result.resultClass === "OUTPUT_LIMIT") throw new BrokerError("OUTPUT_LIMIT", `Host inspection of ${host} returned too much data`);
    if (result.resultClass !== "SUCCEEDED") {
      // ssh diagnostics name key and file paths, so they are deliberately not passed on.
      throw new BrokerError("EXECUTION_FAILED", host === "local"
        ? "Host inspection failed"
        : `Host ${host} is unreachable or refused the monitor key`, host !== "local");
    }
    return result.stdout;
  }
}

/** Every option is fixed here: no user or system ssh configuration, no agent, no forwarding, pinned host key. */
export function sshArguments(remote: RemoteHostConfig, mode: "summary" | "processes"): string[] {
  return [
    "-F", "/dev/null",
    "-T",
    "-i", remote.identityFile,
    "-o", "IdentitiesOnly=yes",
    "-o", "IdentityAgent=none",
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", `UserKnownHostsFile=${remote.knownHostsFile}`,
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "ClearAllForwardings=yes",
    "-o", "ConnectTimeout=3",
    `${remote.user}@${remote.address}`,
    mode
  ];
}

/** Reads the optional owner-only configuration; an absent file means no second host. */
export function loadRemoteHostConfig(path: string): RemoteHostConfig | undefined {
  let descriptor: number;
  try {
    descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw new Error("Remote host configuration cannot be opened");
  }
  try {
    const status = fstatSync(descriptor);
    if (!status.isFile() || status.uid !== process.getuid?.() || (status.mode & 0o077) !== 0 || status.size > 4096) {
      throw new Error("Remote host configuration must be a small owner-only file");
    }
    return parseRemoteHostConfig(JSON.parse(readFileSync(descriptor, "utf8")));
  } finally {
    closeSync(descriptor);
  }
}

export function parseRemoteHostConfig(value: unknown): RemoteHostConfig {
  const record = value as Record<string, unknown>;
  const safePath = (path: unknown): boolean =>
    typeof path === "string" && path.length <= 1024 && isAbsolute(path) && !/[\s\u0000-\u001f%"'\\]/u.test(path);
  if (typeof value !== "object" || value === null || Array.isArray(value) ||
      Object.keys(record).length !== CONFIG_KEYS.length || !CONFIG_KEYS.every((key) => Object.hasOwn(record, key)) ||
      record.schemaVersion !== "0.1" ||
      typeof record.address !== "string" || !ADDRESS_PATTERN.test(record.address) ||
      typeof record.user !== "string" || !USER_PATTERN.test(record.user) ||
      !safePath(record.identityFile) || !safePath(record.knownHostsFile)) {
    throw new Error("Remote host configuration is invalid");
  }
  return record as unknown as RemoteHostConfig;
}

export function parseSummary(output: string): HostSummary {
  const fields = new Map<string, string>();
  const volumes: { mount: string; totalBytes: number; freeBytes: number }[] = [];
  const disks: DiskHealth[] = [];
  for (const line of output.split("\n")) {
    const separator = line.indexOf("=");
    if (separator < 1) continue;
    const key = line.slice(0, separator);
    const value = line.slice(separator + 1);
    if (key === "disk") {
      const disk = parseDisk(value);
      if (disk !== undefined && disks.length < MAX_VOLUMES) disks.push(disk);
    } else if (key !== "volume") fields.set(key, value);
    else {
      const volume = parseVolume(value);
      if (volume !== undefined && volumes.length < MAX_VOLUMES) volumes.push(volume);
    }
  }
  const required = (name: string, maximum: number): number => {
    const number = Number(fields.get(name));
    if (!Number.isSafeInteger(number) || number < 1 || number > maximum) throw new BrokerError("VERIFICATION_FAILED", `Host probe returned no valid ${name}`);
    return number;
  };
  const version = fields.get("os_version") ?? "";
  if (!/^\d{1,3}(?:\.\d{1,3}){1,2}$/u.test(version)) throw new BrokerError("VERIFICATION_FAILED", "Host probe returned no valid os_version");
  const load = (fields.get("load") ?? "").trim().split(/\s+/u).map(Number);
  const cpu = /([\d.]+)% idle/u.exec(fields.get("cpu") ?? "")?.[1];
  const memoryFree = /free percentage:\s*(\d+)%/u.exec(fields.get("memory_free") ?? "")?.[1];
  const gpu = /=(\d+)$/u.exec(fields.get("gpu") ?? "")?.[1];
  const swap = /total = ([\d.]+)M\s+used = ([\d.]+)M/u.exec(fields.get("swap") ?? "");
  return {
    osVersion: `macOS ${version}; ${printable(fields.get("kernel") ?? "", 100)}`,
    architecture: printable(fields.get("arch") ?? "", 64),
    cpuCount: required("cpu_count", 256),
    memoryBytes: required("memory_bytes", MAX_MEMORY_BYTES),
    uptimeSeconds: Math.max(0, required("now", 100_000_000_000) - required("boot", 100_000_000_000)),
    ...(load.length >= 3 && load.every((value) => Number.isFinite(value) && value >= 0 && value <= 1_000_000)
      ? { load: { one: load[0]!, five: load[1]!, fifteen: load[2]! } } : {}),
    usage: {
      ...(cpu === undefined ? {} : { cpuUsedPercent: percent(100 - Number(cpu)) }),
      ...(memoryFree === undefined ? {} : { memoryFreePercent: percent(Number(memoryFree)) }),
      ...(swap === null ? {} : { swapTotalBytes: megabytes(swap[1]!), swapUsedBytes: megabytes(swap[2]!) }),
      ...(gpu === undefined ? {} : { gpuUsedPercent: percent(Number(gpu)) }),
      volumes,
      disks,
      ...temperature("cpuTemperatureC", /"cpu_temp_avg":([\d.]+)/u.exec(fields.get("sensors") ?? "")?.[1]),
      ...temperature("gpuTemperatureC", /"gpu_temp_avg":([\d.]+)/u.exec(fields.get("sensors") ?? "")?.[1])
    }
  };
}

function parseDisk(line: string): DiskHealth | undefined {
  const [device, status, details = ""] = line.split("|");
  if (device === undefined || !/^\/dev\/disk\d{1,3}$/u.test(device)) return undefined;
  const reading = (name: string): number | undefined => {
    const value = new RegExp(`(?:^| )${name}:(\\d{1,12})(?: |$)`, "u").exec(details)?.[1];
    return value === undefined ? undefined : Number(value);
  };
  const used = reading("used");
  const errors = reading("errors");
  return {
    device,
    smartStatus: status === "Verified" ? "verified" : status === "Failing" ? "failing" : "unknown",
    ...temperature("temperatureC", reading("temp")),
    ...(used === undefined ? {} : { percentageUsed: Math.min(255, used) }),
    ...(errors === undefined ? {} : { mediaErrors: errors })
  };
}

/** A reading outside 1..150 °C means the sensor did not answer, so it is omitted. */
function temperature<Name extends string>(name: Name, value: string | number | undefined): { [key in Name]?: number } {
  const degrees = Number(value);
  return (Number.isFinite(degrees) && degrees >= 1 && degrees <= 150 ? { [name]: Math.round(degrees * 10) / 10 } : {}) as { [key in Name]?: number };
}

/** `df -klP`: filesystem, 1024-blocks, used, available, capacity, mount point (which may contain spaces). */
function parseVolume(line: string): { mount: string; totalBytes: number; freeBytes: number } | undefined {
  const match = /^.+?\s+(\d+)\s+\d+\s+(\d+)\s+\d+%\s+(\/.*)$/u.exec(line);
  if (match === null) return undefined;
  const mount = match[3]!;
  // Only the data volume and attached disks; the system snapshot and recovery volumes are noise.
  if (mount !== "/System/Volumes/Data" && !(mount.startsWith("/Volumes/") && mount !== "/Volumes/Recovery")) return undefined;
  const totalBytes = Number(match[1]) * 1024;
  const freeBytes = Number(match[2]) * 1024;
  if (mount.length > 256 || !(totalBytes <= MAX_DISK_BYTES) || !(freeBytes <= totalBytes)) return undefined;
  return { mount: printable(mount, 256), totalBytes, freeBytes };
}

/** `ps -axo pid=,uid=,pcpu=,rss=,comm=`: comm is the executable path and may contain spaces; no arguments are read. */
export function parseProcesses(output: string, limit: number, sort: "cpu" | "memory" | "pid" | "name"): SafeProcessInventory {
  const all = [];
  for (const line of output.split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+([\d.]+)\s+(\d+)\s+(\S.*)$/u.exec(line);
    if (match === null) continue;
    const pid = Number(match[1]);
    const executable = printable(match[5]!, 4096);
    const memoryBytes = Number(match[4]) * 1024;
    if (pid < 1 || pid > 99_999_999 || !(memoryBytes <= MAX_MEMORY_BYTES)) continue;
    all.push({
      pid,
      name: printable(executable.slice(executable.lastIndexOf("/") + 1), 256),
      executable,
      cpuPercent: percent(Number(match[3])),
      memoryBytes,
      owner: `uid:${match[2]}`
    });
  }
  if (all.length === 0) throw new BrokerError("VERIFICATION_FAILED", "Host probe returned no processes");
  all.sort((a, b) => sort === "cpu" ? b.cpuPercent - a.cpuPercent || a.pid - b.pid
    : sort === "memory" ? b.memoryBytes - a.memoryBytes || a.pid - b.pid
      : sort === "name" ? a.name.localeCompare(b.name) || a.pid - b.pid
        : a.pid - b.pid);
  return { processes: all.slice(0, limit), truncated: all.length > limit };
}

/** Same 0..100 bound as the native process adapter. */
function percent(value: number): number {
  return Number.isFinite(value) ? Math.round(Math.max(0, Math.min(100, value)) * 100) / 100 : 0;
}

function megabytes(value: string): number {
  return Math.min(MAX_MEMORY_BYTES, Math.round(Number(value) * 1024 * 1024));
}

function printable(value: string, maximum: number): string {
  return value.replace(/[\u0000-\u001f\u007f]/gu, " ").trim().slice(0, maximum) || "unknown";
}
