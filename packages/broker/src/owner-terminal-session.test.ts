import assert from "node:assert/strict";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { homedir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { dispatchOwnerTerminalSessionIo } from "./owner-terminal-session-dispatch.js";
import type { BrokerStore } from "./persistence.js";
import type { BrokerRequest } from "@mac-operator/contracts";
import { BrokerError } from "@mac-operator/contracts";
import { OwnerTerminalSessionManager } from "./owner-terminal-session.js";
import type { ProcessExecutionRequest, ProcessExecutionResult } from "./process-supervisor.js";

const supported = process.platform === "darwin" && process.getuid?.() !== 0;

async function waitFor(check: () => boolean, ms = 20_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!check()) {
    if (Date.now() > deadline) throw new Error("condition not reached");
    await delay(50);
  }
}

function collector(manager: OwnerTerminalSessionManager, owner: string, id: string) {
  let cursor = 0;
  let text = "";
  return { poll() { const r = manager.read(owner, id, cursor); cursor = r.nextCursor; text += r.data; return r; }, get text() { return text; } };
}

const base = { lifetimeMs: 60_000, idleTimeoutMs: 30_000, shouldCancel: () => false };

const completed: ProcessExecutionResult = { state: "completed", resultClass: "SUCCEEDED", exitCode: 0, signal: null,
  stdout: "", stderr: "", truncated: false, durationMs: 1, processId: 123, processGroupId: 123, terminationObserved: true };

function controlledSupervisor() {
  let request: ProcessExecutionRequest | undefined;
  let resolve!: (result: ProcessExecutionResult) => void;
  let reject!: (error: unknown) => void;
  return { supervisor: {
    run(value: ProcessExecutionRequest) { request = value; return new Promise<ProcessExecutionResult>((yes, no) => { resolve = yes; reject = no; }); },
    async close() { resolve({ ...completed, state: "cancelled", resultClass: "CANCELLED" }); }
  }, ready() { request!.onStdinReady!({ write: () => true, end: () => undefined }); }, finish(result = completed) { resolve(result); },
  output(value: Buffer) { request!.onOutputChunk!(value); },
  fail(error: unknown) { reject(error); }, get started() { return request !== undefined; } };
}

test("session finalization commits before finished becomes visible or retention starts", { skip: !supported }, async () => {
  const controlled = controlledSupervisor();
  const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor, finishedRetentionMs: 200 });
  let commit!: () => void;
  const pendingCommit = new Promise<void>(resolve => { commit = resolve; });
  let committing = false;
  try {
    const start = manager.start("owner", { ...base, cwd: "/tmp", onFinished: async () => { committing = true; await pendingCommit; } });
    await waitFor(() => controlled.started);
    controlled.ready();
    const { sessionId } = await start;
    controlled.finish();
    await waitFor(() => committing);
    await delay(300);
    assert.equal(manager.read("owner", sessionId, 0).finished, false);
    assert.throws(() => manager.write("owner", sessionId, "x"), /ended|stopping/u);
    manager.stop("owner", sessionId);
    commit();
    await waitFor(() => manager.read("owner", sessionId, 0).finished);
    await delay(300);
    assert.throws(() => manager.describe("owner", sessionId), (error: unknown) => error instanceof BrokerError && error.errorClass === "TARGET_NOT_FOUND");
  } finally { commit(); await manager.close(); }
});

test("session persistence failure is local, structured and prevents eviction", { skip: !supported }, async () => {
  const controlled = controlledSupervisor();
  const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor, finishedRetentionMs: 30 });
  try {
    const start = manager.start("owner", { ...base, cwd: "/tmp", onFinished: () => { throw new BrokerError("AUDIT_UNAVAILABLE", "Final Job commit failed", true); } });
    await waitFor(() => controlled.started);
    controlled.ready();
    const { sessionId } = await start;
    controlled.finish();
    await delay(100);
    for (const operation of [() => manager.read("owner", sessionId, 0), () => manager.write("owner", sessionId, "x"), () => manager.stop("owner", sessionId)]) {
      assert.throws(operation, (error: unknown) => error instanceof BrokerError && error.errorClass === "AUDIT_UNAVAILABLE" && error.retryable);
    }
    // Foreign ownership must remain indistinguishable from not-found.
    assert.throws(() => manager.describe("other", sessionId), /not found/u);
  } finally { await assert.rejects(manager.close(), /Final Job commit failed/u); }
});

test("a session whose final commit failed does not keep its slot", { skip: !supported }, async () => {
  const runs: ReturnType<typeof controlledSupervisor>[] = [];
  const manager = new OwnerTerminalSessionManager({ enabled: true, maxSessions: 1, supervisor: {
    run(value: ProcessExecutionRequest) { const controlled = controlledSupervisor(); runs.push(controlled);
      const running = controlled.supervisor.run(value); controlled.ready(); return running; },
    async close() { for (const run of runs) await run.supervisor.close(); }
  } });
  try {
    const { sessionId } = await manager.start("owner", { ...base, cwd: "/tmp", onFinished: () => { throw new BrokerError("AUDIT_UNAVAILABLE", "Final Job commit failed", true); } });
    await assert.rejects(manager.start("owner", { ...base, cwd: "/tmp" }), /capacity is exhausted/u);
    runs[0]!.finish();
    await delay(50);
    const next = await manager.start("owner", { ...base, cwd: "/tmp" });
    assert.equal(manager.describe("owner", next.sessionId).finished, false);
    assert.throws(() => manager.read("owner", sessionId, 0), /Final Job commit failed/u);
    await assert.rejects(manager.start("owner", { ...base, cwd: "/tmp" }), /capacity is exhausted/u);
  } finally { await assert.rejects(manager.close(), /Final Job commit failed/u); }
});

test("supervisor startup rejection and exit-before-ready settle without deleting an uncommitted session", { skip: !supported }, async () => {
  for (const kind of ["reject", "exit"] as const) {
    const controlled = controlledSupervisor();
    const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor });
    let recorded: ProcessExecutionResult | undefined;
    try {
      const start = manager.start("owner", { ...base, cwd: "/tmp", onFinished: result => { recorded = result; } });
      const rejected = assert.rejects(start, (error: unknown) => error instanceof BrokerError && error.errorClass === "EXECUTION_FAILED");
      await waitFor(() => controlled.started);
      if (kind === "reject") controlled.fail(new BrokerError("EXECUTION_FAILED", "Startup failed after verified cleanup"));
      else controlled.finish();
      await rejected;
      assert.ok(recorded);
      assert.equal(recorded.state, kind === "reject" ? "failed" : "completed");
    } finally { await manager.close(); }
  }
});

test("only proven-drained uncertain PTY results become explicit failures", { skip: !supported }, async () => {
  for (const terminationObserved of [true, false]) {
    const controlled = controlledSupervisor();
    const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor });
    try {
      const start = manager.start("owner", { ...base, cwd: "/tmp" });
      await waitFor(() => controlled.started);
      controlled.ready();
      const { sessionId } = await start;
      controlled.finish({ ...completed, state: "unknown", resultClass: "UNKNOWN_OUTCOME", exitCode: null, terminationObserved });
      await waitFor(() => manager.read("owner", sessionId, 0).finished);
      assert.equal(manager.read("owner", sessionId, 0).state, terminationObserved ? "failed" : "unknown");
    } finally { await manager.close(); }
  }
});

test("session readback uses the committed cancellation outcome", { skip: !supported }, async () => {
  const controlled = controlledSupervisor();
  const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor });
  try {
    const start = manager.start("owner", { ...base, cwd: "/tmp", onFinished: result => ({ ...result, state: "cancelled", resultClass: "CANCELLED" }) });
    await waitFor(() => controlled.started);
    controlled.ready();
    const { sessionId } = await start;
    controlled.finish();
    await waitFor(() => manager.read("owner", sessionId, 0).finished);
    assert.equal(manager.read("owner", sessionId, 0).state, "cancelled");
  } finally { await manager.close(); }
});

test("session manager stays disabled without opt-in", async () => {
  const manager = new OwnerTerminalSessionManager();
  try {
    assert.equal(manager.available, false);
    await assert.rejects(manager.start("owner", { ...base, cwd: "/tmp" }), /not enabled/u);
  } finally { await manager.close(); }
});

test("session output is sanitized before paging, including chunks split across reads", { skip: !supported }, async () => {
  const controlled = controlledSupervisor();
  const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor });
  try {
    const start = manager.start("owner", { ...base, cwd: "/tmp" });
    await waitFor(() => controlled.started);
    controlled.ready();
    const { sessionId } = await start;
    const secret = "ghp_" + "A".repeat(32);
    let cursor = 0;
    let output = "";
    const readPages = () => {
      for (;;) {
        const page = manager.read("owner", sessionId, cursor, 1);
        if (page.nextCursor === cursor) break;
        assert.equal(Buffer.byteLength(page.data), 1);
        cursor = page.nextCursor;
        output += page.data;
      }
    };
    for (const byte of Buffer.from(`ready % ${secret}\ndone % `)) {
      controlled.output(Buffer.from([byte]));
      readPages();
    }
    assert.equal(output, "ready % [REDACTED]\ndone % ");
    assert.equal(manager.read("owner", sessionId, 0).data, output);
    // Arbitrary cursor slices contain only the already-sanitized bytes.
    for (let offset = 0; offset < cursor; offset++) assert.equal(manager.read("owner", sessionId, offset, 1).data, output[offset]);
  } finally { await manager.close(); }
});

test("session small reads reject incomplete UTF-8 pages and invalid character cursors", { skip: !supported }, async () => {
  const controlled = controlledSupervisor();
  const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor });
  try {
    const start = manager.start("owner", { ...base, cwd: "/tmp" });
    await waitFor(() => controlled.started);
    controlled.ready();
    const { sessionId } = await start;
    for (const byte of Buffer.from("\u754c\n")) controlled.output(Buffer.from([byte]));
    for (const maxBytes of [1, 2]) assert.throws(() => manager.read("owner", sessionId, 0, maxBytes), /cannot fit/u);
    const page = manager.read("owner", sessionId, 0, 3);
    assert.equal(page.data, "\u754c");
    assert.equal(page.nextCursor, 3);
    assert.equal(manager.read("owner", sessionId, page.nextCursor, 1).data, "\n");
    for (const cursor of [1, 2]) assert.throws(() => manager.read("owner", sessionId, cursor), /character boundary/u);
  } finally { await manager.close(); }
});

test("interactive PTY session accepts stdin, reads by cursor and ends on exit", { skip: !supported }, async () => {
  const root = await realpath(await mkdtemp("/tmp/owner-session-test-"));
  const manager = new OwnerTerminalSessionManager({ enabled: true });
  try {
    let started = false;
    const { sessionId } = await manager.start("owner", { ...base, cwd: root, rows: 30, cols: 100, onProcessStarted: () => { started = true; } });
    assert.equal(started, true);
    const out = collector(manager, "owner", sessionId);
    manager.write("owner", sessionId, "tty >/dev/null && echo TTY_OK; stty size; read -r answer; echo got:$answer\n");
    await waitFor(() => { out.poll(); return out.text.includes("30 100"); });
    assert.match(out.text, /TTY_OK/u);
    manager.write("owner", sessionId, "hello\n");
    await waitFor(() => { out.poll(); return out.text.includes("got:hello"); });
    manager.write("owner", sessionId, "pwd; exit\n");
    await waitFor(() => out.poll().finished);
    assert.match(out.text, new RegExp(root));
    assert.equal(manager.read("owner", sessionId, 0).state, "completed");
    assert.throws(() => manager.write("owner", sessionId, "x\n"), /ended/u);
  } finally { await manager.close(); await rm(root, { recursive: true, force: true }); }
});

test("session input and ownership are screened and bound to the owner", { skip: !supported }, async () => {
  const manager = new OwnerTerminalSessionManager({ enabled: true });
  try {
    const { sessionId } = await manager.start("owner", { ...base, cwd: "/tmp" });
    assert.throws(() => manager.write("owner", sessionId, ""), /invalid|empty/iu);
    assert.throws(() => manager.write("owner", sessionId, "a\0b"), /NUL/u);
    assert.throws(() => manager.write("owner", sessionId, "x".repeat(4097)), /4096/u);
    assert.throws(() => manager.write("owner", sessionId, "echo -----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert.throws(() => manager.write("intruder", sessionId, "id\n"), /not found/u);
    assert.throws(() => manager.read("intruder", sessionId, 0), /not found/u);
    assert.throws(() => manager.read("owner", sessionId, 999999), /cursor/u);
    manager.stop("owner", sessionId);
    await waitFor(() => manager.read("owner", sessionId, 0).finished);
  } finally { await manager.close(); }
});

test("stop terminates the shell and its children", { skip: !supported }, async () => {
  const manager = new OwnerTerminalSessionManager({ enabled: true });
  try {
    const { sessionId } = await manager.start("owner", { ...base, cwd: "/tmp" });
    const out = collector(manager, "owner", sessionId);
    manager.write("owner", sessionId, "sleep 301 & echo CHILD:$!\n");
    await waitFor(() => { out.poll(); return /CHILD:\d+/u.test(out.text); });
    const pid = Number(/CHILD:(\d+)/u.exec(out.text)![1]);
    manager.stop("owner", sessionId);
    await waitFor(() => manager.read("owner", sessionId, 0).finished);
    await waitFor(() => { try { process.kill(pid, 0); return false; } catch { return true; } });
  } finally { await manager.close(); }
});

test("revocation, idle timeout and lifetime end a live session", { skip: !supported }, async () => {
  const manager = new OwnerTerminalSessionManager({ enabled: true, maxSessions: 3 });
  try {
    let revoked = false;
    const a = await manager.start("owner", { ...base, cwd: "/tmp", shouldCancel: () => revoked });
    revoked = true;
    await waitFor(() => manager.read("owner", a.sessionId, 0).finished, 15_000);
    assert.equal(manager.read("owner", a.sessionId, 0).state, "cancelled");

    const b = await manager.start("owner", { ...base, cwd: "/tmp", idleTimeoutMs: 1_000 });
    await delay(1_200);
    await waitFor(() => manager.read("owner", b.sessionId, 0).finished, 15_000);
    assert.equal(manager.read("owner", b.sessionId, 0).state, "cancelled");

    const c = await manager.start("owner", { ...base, cwd: "/tmp", lifetimeMs: 2_000, idleTimeoutMs: 2_000 });
    for (let i = 0; i < 3; i += 1) { await delay(500); manager.write("owner", c.sessionId, " \n"); }
    await waitFor(() => manager.read("owner", c.sessionId, 0).finished, 15_000);
    assert.equal(manager.read("owner", c.sessionId, 0).state, "timed_out");
  } finally { await manager.close(); }
});

test("output ring reports dropped bytes and capacity is enforced", { skip: !supported }, async () => {
  const manager = new OwnerTerminalSessionManager({ enabled: true, maxSessions: 1 });
  try {
    const { sessionId } = await manager.start("owner", { ...base, cwd: "/tmp" });
    await assert.rejects(manager.start("owner", { ...base, cwd: "/tmp" }), /capacity/u);
    manager.write("owner", sessionId, "head -c 600000 /dev/zero | tr '\\0' '\\n'; echo DONE_MARK\n");
    // Do not read until the output has overflowed the ring.
    await delay(3_000);
    const first = manager.read("owner", sessionId, 0);
    assert.ok(first.droppedBytes > 0, "oldest bytes must be reported as dropped");
    assert.ok(first.data.length <= 65_536);
    let cursor = first.nextCursor;
    let text = first.data;
    await waitFor(() => { const r = manager.read("owner", sessionId, cursor); cursor = r.nextCursor; text += r.data; return text.includes("DONE_MARK"); }, 20_000);
    manager.stop("owner", sessionId);
  } finally { await manager.close(); }
});

test("session shell PATH ends with the owner's user bin directory", { skip: !supported }, async () => {
  const manager = new OwnerTerminalSessionManager({ enabled: true });
  try {
    const { sessionId } = await manager.start("owner", { ...base, cwd: "/tmp" });
    const out = collector(manager, "owner", sessionId);
    // The split marker keeps the echoed command line from matching the pattern.
    manager.write("owner", sessionId, "print -r -- \"P\"\"ATH_IS:$PATH:END\"\n");
    await waitFor(() => { out.poll(); return /PATH_IS:\S+:END\r?\n/u.test(out.text); });
    const path = /PATH_IS:(\S+):END\r?\n/u.exec(out.text)![1]!;
    assert.ok(path.startsWith("/opt/homebrew/bin:"), path);
    assert.ok(path.endsWith(`${homedir()}/.local/bin`), path);
    manager.stop("owner", sessionId);
  } finally { await manager.close(); }
});

for (const output of ["", "ascii", "é", "你", "😀"]) {
  test(`stop reads committed state without consuming output ${JSON.stringify(output)}`, { skip: !supported }, async () => {
    const controlled = controlledSupervisor();
    const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor });
    try {
      const start = manager.start("owner", { ...base, cwd: "/tmp" });
      await waitFor(() => controlled.started);
      controlled.ready();
      const { sessionId } = await start;
      controlled.output(Buffer.from(output));
      controlled.finish();
      await waitFor(() => manager.describe("owner", sessionId).finished);
      for (let attempt = 0; attempt < 2; attempt++) {
        const result = await dispatchOwnerTerminalSessionIo({ manager, store: {} as BrokerStore, now: Date.now,
          request: { principal: { principalId: "owner" } } as BrokerRequest,
          session: { action: "stop", sessionId }, assertAuthority: () => undefined });
        assert.equal(result.data.finished, true);
        assert.equal(result.data.state, "completed");
        assert.equal(result.data.exit_code, 0);
      }
      assert.equal(manager.read("owner", sessionId, 0).data, output);
    } finally { await manager.close(); }
  });
}

test("stop waits for final state with unread multibyte output and also accepts drained output", { skip: !supported }, async () => {
  const controlled = controlledSupervisor();
  const manager = new OwnerTerminalSessionManager({ enabled: true, supervisor: controlled.supervisor });
  try {
    const start = manager.start("owner", { ...base, cwd: "/tmp" });
    await waitFor(() => controlled.started);
    controlled.ready();
    const { sessionId } = await start;
    controlled.output(Buffer.from("你😀"));
    const stop = () => dispatchOwnerTerminalSessionIo({ manager, store: {} as BrokerStore, now: Date.now,
      request: { principal: { principalId: "owner" } } as BrokerRequest,
      session: { action: "stop", sessionId }, assertAuthority: () => undefined });
    const pending = stop();
    assert.equal(manager.describe("owner", sessionId).finished, false);
    controlled.finish({ ...completed, state: "cancelled", resultClass: "CANCELLED", exitCode: null });
    assert.equal((await pending).data.state, "cancelled");
    const output = manager.read("owner", sessionId, 0);
    assert.equal(output.data, "你😀");
    assert.equal(manager.read("owner", sessionId, output.nextCursor).data, "");
    assert.equal((await stop()).data.finished, true);
  } finally { await manager.close(); }
});
