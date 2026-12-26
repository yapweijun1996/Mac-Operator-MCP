import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmod, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { loadRemoteHostConfig, parseProcesses, parseRemoteHostConfig, parseSummary, ProbeHostMonitor, sshArguments, type RemoteHostConfig } from "./host-monitor.js";
import type { ProcessExecutionResult, ProcessExecutionRequest } from "./process-supervisor.js";

const SCRIPT = fileURLToPath(new URL("../scripts/host-probe.sh", import.meta.url));
const REMOTE: RemoteHostConfig = { schemaVersion: "0.1", address: "10.10.0.2", user: "owner", identityFile: "/private/keys/monitor", knownHostsFile: "/private/keys/known_hosts" };
const CONTROL = { timeoutMs: 5_000, shouldCancel: () => false };
const SUMMARY = [
  "os_version=27.0.1", "kernel=Darwin 27.0.0", "arch=arm64", "cpu_count=10", "memory_bytes=17179869184",
  "boot=1000", "now=1600", "load= 2.50 2.00 1.50 ", "swap=total = 2048.00M  used = 828.00M  free = 1220.00M  (encrypted)",
  "cpu=CPU usage: 23.70% user, 6.44% sys, 69.86% idle ", "memory_free=System-wide memory free percentage: 51%",
  'gpu="Device Utilization %"=7',
  "volume=/dev/disk3s1s1   239311296  13433804  104857600    12%    /",
  "volume=/dev/disk3s5     239311296  105906176  104857600    51%    /System/Volumes/Data",
  "volume=/dev/disk5s1    2000000000  700000000 1300000000    36%    /Volumes/My Disk",
  "volume=/dev/disk3s3     239311296    1938700  104857600     2%    /Volumes/Recovery", ""
].join("\n");

function runner(stdout: string, resultClass = "SUCCEEDED") {
  const requests: ProcessExecutionRequest[] = [];
  return { requests, run: async (request: ProcessExecutionRequest) => {
    requests.push(request);
    return { resultClass, stdout, stderr: "Load key /private/keys/monitor: bad", truncated: false, terminationObserved: true } as unknown as ProcessExecutionResult;
  } };
}

test("probe summary parses usage and keeps only real volumes", () => {
  const summary = parseSummary(SUMMARY);
  assert.equal(summary.osVersion, "macOS 27.0.1; Darwin 27.0.0");
  assert.equal(summary.uptimeSeconds, 600);
  assert.deepEqual(summary.load, { one: 2.5, five: 2, fifteen: 1.5 });
  assert.equal(summary.usage.cpuUsedPercent, 30.14);
  assert.equal(summary.usage.memoryFreePercent, 51);
  assert.equal(summary.usage.gpuUsedPercent, 7);
  assert.equal(summary.usage.swapUsedBytes, 828 * 1024 * 1024);
  assert.deepEqual(summary.usage.volumes.map((volume) => volume.mount), ["/System/Volumes/Data", "/Volumes/My Disk"]);
});

test("probe summary omits readings it could not take and rejects missing facts", () => {
  const summary = parseSummary(SUMMARY.replace('gpu="Device Utilization %"=7', "gpu="));
  assert.equal(summary.usage.gpuUsedPercent, undefined);
  assert.throws(() => parseSummary(SUMMARY.replace("cpu_count=10", "cpu_count=")), /no valid cpu_count/u);
});

test("probe summary parses temperatures and SSD health and ignores silent sensors", () => {
  const extra = 'disk=/dev/disk0|Verified|temp:64 used:2 errors:0 \ndisk=/dev/disk4|Not Supported|\ndisk=oops|Verified|\nsensors="temp":{"cpu_temp_avg":56.015,"gpu_temp_avg":0.0}\n';
  const { usage } = parseSummary(SUMMARY + extra);
  assert.deepEqual(usage.disks, [{ device: "/dev/disk0", smartStatus: "verified", temperatureC: 64, percentageUsed: 2, mediaErrors: 0 }, { device: "/dev/disk4", smartStatus: "unknown" }]);
  assert.equal(usage.cpuTemperatureC, 56);
  assert.equal(usage.gpuTemperatureC, undefined);
  assert.deepEqual(parseSummary(SUMMARY).usage.disks, []);
});

test("probe processes are sorted, bounded and carry no arguments", () => {
  const output = "    1     0   0.0  15152 /sbin/launchd\n  201   501 250.0 2048 /Applications/My App.app/Contents/MacOS/My App\n  300   501  3.0 9999999 /usr/bin/python3\n";
  const byCpu = parseProcesses(output, 2, "cpu");
  assert.equal(byCpu.truncated, true);
  assert.deepEqual(byCpu.processes[0], { pid: 201, name: "My App", executable: "/Applications/My App.app/Contents/MacOS/My App", cpuPercent: 100, memoryBytes: 2048 * 1024, owner: "uid:501" });
  assert.equal(parseProcesses(output, 10, "memory").processes[0]?.pid, 300);
  assert.throws(() => parseProcesses("", 10, "pid"), /no processes/u);
});

test("ssh is run with fixed options and only a mode word", async () => {
  const supervisor = runner(SUMMARY);
  await new ProbeHostMonitor(REMOTE, supervisor).summary("m4", CONTROL);
  const [request] = supervisor.requests;
  assert.equal(request?.executable, "/usr/bin/ssh");
  assert.deepEqual(request?.args, sshArguments(REMOTE, "summary"));
  assert.deepEqual(request?.args.slice(-2), ["owner@10.10.0.2", "summary"]);
  assert.ok(request?.args.includes("StrictHostKeyChecking=yes") && request.args.includes("IdentityAgent=none"));
});

test("an unconfigured or unreachable second host fails closed without leaking paths", async () => {
  const idle = runner("");
  await assert.rejects(new ProbeHostMonitor(undefined, idle).summary("m4", CONTROL), { errorClass: "UNSUPPORTED_CAPABILITY" });
  assert.equal(idle.requests.length, 0);
  await assert.rejects(new ProbeHostMonitor(REMOTE, runner("", "EXECUTION_FAILED")).remoteProcesses(5, "cpu", CONTROL),
    (error: Error & { errorClass?: string }) => error.errorClass === "EXECUTION_FAILED" && !error.message.includes("/private/keys"));
});

test("remote host configuration is strict and owner-only", async () => {
  for (const change of [{ address: "m4.local" }, { user: "-oProxyCommand=x" }, { identityFile: "relative" }, { knownHostsFile: "/a b" }, { extra: 1 }]) {
    assert.throws(() => parseRemoteHostConfig({ ...REMOTE, ...change }), /invalid/u);
  }
  const directory = await mkdtemp(join(tmpdir(), "mac-operator-remote-host-"));
  try {
    const path = join(directory, "remote-host.json");
    assert.equal(loadRemoteHostConfig(path), undefined);
    await writeFile(path, JSON.stringify(REMOTE), { mode: 0o600 });
    assert.deepEqual(loadRemoteHostConfig(path), REMOTE);
    await symlink(path, join(directory, "link.json"));
    assert.throws(() => loadRemoteHostConfig(join(directory, "link.json")));
    await chmod(path, 0o644);
    assert.throws(() => loadRemoteHostConfig(path), /owner-only/u);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("the probe script reports this Mac and refuses anything but a mode word", { skip: process.platform !== "darwin" }, async () => {
  const summary = await new ProbeHostMonitor(undefined).summary("local", CONTROL);
  assert.ok(summary.cpuCount >= 1 && summary.usage.volumes.length >= 1);
  assert.equal(typeof summary.usage.cpuUsedPercent, "number");
  for (const injected of ["summary; id", "processes -E", "id"]) {
    assert.throws(() => execFileSync("/bin/sh", [SCRIPT, "summary"], { env: { SSH_ORIGINAL_COMMAND: injected }, stdio: "pipe" }),
      (error: Error & { status?: number }) => error.status === 64);
  }
});
