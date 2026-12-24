import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { closeSync, constants, openSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import test from "node:test";
import type { BrokerError } from "@mac-operator/contracts";
import { BoundedWorkerExecutor } from "./worker-executor.js";

test("bounded worker executor returns a structured result", async () => {
  const executor = new BoundedWorkerExecutor<{ value: number }, number>(
    (command) => new Worker(
      `const { parentPort, workerData } = require("node:worker_threads"); parentPort.postMessage({ ok: true, value: workerData.value });`,
      { eval: true, workerData: command, env: {}, argv: [], execArgv: [] }
    ),
    1
  );
  assert.equal(await executor.run({ value: 42 }, 1_000, () => false), 42);
});

test("bounded worker executor rejects excess concurrency", async () => {
  const executor = slowExecutor(1);
  const first = executor.run({ delayMs: 100 }, 1_000, () => false);
  await assert.rejects(executor.run({ delayMs: 1 }, 1_000, () => false), (error: unknown) =>
    hasErrorClass(error, "CONFLICT"));
  assert.equal(await first, "done");
});

test("bounded worker executor maps synchronous worker startup failures", async () => {
  const executor = new BoundedWorkerExecutor<Record<string, never>, never>(() => {
    throw new Error("test-only worker factory failure");
  }, 1);
  await assert.rejects(
    executor.run({}, 1_000, () => false),
    (error: unknown) => hasErrorClass(error, "EXECUTION_FAILED")
  );
  assert.equal(executor.activeCount(), 0);
});

test("bounded worker executor rejects result fields outside the worker contract", async () => {
  const executor = new BoundedWorkerExecutor<Record<string, never>, string>(
    () => new Worker(
      `const { parentPort } = require("node:worker_threads"); parentPort.postMessage({ ok: true, value: "accepted", extra: "authority" });`,
      { eval: true, env: {}, argv: [], execArgv: [] }
    ),
    1
  );
  await assert.rejects(executor.run({}, 1_000, () => false), (error: unknown) => hasErrorClass(error, "EXECUTION_FAILED"));
  await executor.close();
});

test("bounded worker executor enforces deadline and active cancellation", async () => {
  const timeoutExecutor = slowExecutor(1);
  await assert.rejects(timeoutExecutor.run({ delayMs: 1_000 }, 20, () => false), (error: unknown) =>
    hasErrorClass(error, "TIMEOUT"));

  const cancellationExecutor = slowExecutor(1);
  let cancelled = false;
  const cancellation = cancellationExecutor.run({ delayMs: 1_000 }, 2_000, () => cancelled);
  setTimeout(() => { cancelled = true; }, 10);
  await assert.rejects(cancellation, (error: unknown) => hasErrorClass(error, "CANCELLED"));
});

test("bounded worker executor releases capacity after an abrupt worker exit", async () => {
  let crash = true;
  const executor = new BoundedWorkerExecutor<Record<string, never>, string>(
    () => new Worker(
      crash
        ? "throw new Error('test-only worker crash');"
        : "const { parentPort } = require('node:worker_threads'); parentPort.postMessage({ ok: true, value: 'recovered' });",
      { eval: true, env: {}, argv: [], execArgv: [] }
    ),
    1
  );
  await assert.rejects(executor.run({}, 1_000, () => false), (error: unknown) =>
    hasErrorClass(error, "EXECUTION_FAILED"));
  await waitFor(() => executor.activeCount() === 0, 2_000);
  crash = false;
  assert.equal(await executor.run({}, 1_000, () => false), "recovered");
});

test("bounded worker executor closes active workers and rejects new work", async () => {
  const executor = slowExecutor(1);
  const active = executor.run({ delayMs: 10_000 }, 20_000, () => false);
  const closing = executor.close();
  await assert.rejects(active, (error: unknown) => hasErrorClass(error, "EXECUTION_FAILED"));
  await closing;
  assert.equal(executor.activeCount(), 0);
  await assert.rejects(
    executor.run({ delayMs: 1 }, 1_000, () => false),
    (error: unknown) => hasErrorClass(error, "CANCELLED")
  );
  await executor.close();
});

test("bounded worker executor reports UNKNOWN_OUTCOME when a changing worker cannot undo its work", async () => {
  for (const ending of ["hangs", "crashes"] as const) {
    const gate = new SharedArrayBuffer(4);
    const executor = new BoundedWorkerExecutor<Record<string, never>, string>(() => new Worker(`
      const { parentPort, workerData } = require('node:worker_threads');
      const state = new Int32Array(workerData);
      parentPort.postMessage({ type: 'pre_mutation' });
      Atomics.wait(state, 0, 0);
      ${ending === "hangs" ? "setInterval(() => {}, 1000);" : "throw new Error('test-only worker crash');"}
    `, { eval: true, env: {}, argv: [], execArgv: [], workerData: gate }), 1, 50);
    let granted = false;
    await assert.rejects(executor.run({}, 5_000, () => granted && ending === "hangs", { gate, beforeMutation: () => { granted = true; }, undoesOnDenial: true }),
      (error: unknown) => hasErrorClass(error, "UNKNOWN_OUTCOME"), ending);
    await executor.close();
    assert.equal(executor.activeCount(), 0);
  }
});

test("bounded worker executor releases cancelled capacity before accepting new work", async () => {
  const executor = slowExecutor(1);
  let cancelled = false;
  const cancellation = executor.run({ delayMs: 1_000 }, 2_000, () => cancelled);
  cancelled = true;
  await assert.rejects(cancellation, (error: unknown) => hasErrorClass(error, "CANCELLED"));
  assert.equal(executor.activeCount(), 1);
  await waitFor(() => executor.activeCount() === 0, 2_000);
  assert.equal(await executor.run({ delayMs: 1 }, 1_000, () => false), "done");
});

test("read-only workers blocked in the kernel are replaced up to a limit and come back when they finish", async () => {
  const directory = await mkdtemp(join(tmpdir(), "worker-stuck-"));
  const fifo = join(directory, "fifo");
  execFileSync("/usr/bin/mkfifo", [fifo]);
  // Opening a FIFO without a writer blocks inside the system call, like a dead mount or an unanswered macOS prompt.
  const executor = new BoundedWorkerExecutor<{ block: boolean }, string>((command) => new Worker(command.block
    ? `require("node:fs").openSync(${JSON.stringify(fifo)}, "r")`
    : `require("node:worker_threads").parentPort.postMessage({ ok: true, value: "fine" })`, { eval: true }), 4, undefined, 50);
  let writer: number | undefined;
  try {
    const stick = () => assert.rejects(executor.run({ block: true }, 300, () => false), (error: BrokerError) => error.errorClass === "TIMEOUT");
    const free = async (active: number) => { for (let i = 0; i < 200 && executor.activeCount() !== active; i += 1) await new Promise((resolve) => setTimeout(resolve, 10)); assert.equal(executor.activeCount(), active); };
    for (let round = 0; round < 4; round += 1) {
      await Promise.all([stick(), stick(), stick(), stick()]);
      await free(0);
      assert.equal(await executor.run({ block: false }, 5_000, () => false), "fine");
      await free(0);
      assert.equal(executor.stuck(), round === 3);
    }
    await Promise.all([stick(), stick(), stick(), stick()]);
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(executor.activeCount(), 4, "no more than 16 stuck workers are replaced");
    await assert.rejects(executor.run({ block: false }, 5_000, () => false), (error: BrokerError) => error.errorClass === "CONFLICT" && !error.retryable);
    writer = openSync(fifo, constants.O_RDWR);
    await free(0);
    assert.equal(executor.stuck(), false);
    assert.equal(await executor.run({ block: false }, 5_000, () => false), "fine");
  } finally {
    writer ??= openSync(fifo, constants.O_RDWR);
    await executor.close();
    closeSync(writer);
    await rm(directory, { recursive: true, force: true });
  }
});

test("worker environment can be reduced independently from the Broker environment", async () => {
  process.env.MAC_OPERATOR_TEST_SECRET = "must-not-cross";
  try {
    const executor = new BoundedWorkerExecutor<Record<string, never>, boolean>(
      () => new Worker(
        `const { parentPort } = require("node:worker_threads"); parentPort.postMessage({ ok: true, value: process.env.MAC_OPERATOR_TEST_SECRET === undefined });`,
        { eval: true, env: {}, argv: [], execArgv: [] }
      ),
      1
    );
    assert.equal(await executor.run({}, 1_000, () => false), true);
  } finally {
    delete process.env.MAC_OPERATOR_TEST_SECRET;
  }
});

function slowExecutor(maxConcurrent: number) {
  return new BoundedWorkerExecutor<{ delayMs: number }, string>(
    (command) => new Worker(
      `const { parentPort, workerData } = require("node:worker_threads"); setTimeout(() => parentPort.postMessage({ ok: true, value: "done" }), workerData.delayMs);`,
      { eval: true, workerData: command, env: {}, argv: [], execArgv: [] }
    ),
    maxConcurrent
  );
}

function hasErrorClass(error: unknown, expected: string): boolean {
  return error !== null && typeof error === "object" && "errorClass" in error &&
    (error as { errorClass: unknown }).errorClass === expected;
}

async function waitFor(predicate: () => boolean, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error("condition was not met before the deadline");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}
