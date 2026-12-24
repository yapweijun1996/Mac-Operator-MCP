import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { BrokerError } from "@mac-operator/contracts";
import { FilesystemInspector, type FilesystemNativeAdapter } from "./filesystem-inspector.js";
import { applyFilesystemPatch } from "./filesystem-patch.js";
import { loadNativePeerAdapter } from "./peer-credentials.js";

for (const [source, hunks, expected] of [
  ["one\n", "@@\n-one", ""],
  ["one", "@@\n-one", ""],
  ["one\n\n", "@@\n-one\n ", "\n"],
  ["one\ntwo\n", "@@\n-one\n@@\n-two", ""]
] as const) {
  test(`patch deletion preserves exact remaining bytes for ${JSON.stringify(source)}`, async () => {
    const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-empty-"));
    try {
      await writeFile(join(project, "src.txt"), source, { mode: 0o600 });
      const inspector = new FilesystemInspector([writeRoot(project)]);
      const patch = `*** Begin Patch\n*** Update File: src.txt\n${hunks}\n*** End Patch\n`;
      const result = applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, undefined);
      assert.equal(result.result, "applied");
      assert.equal(await readFile(join(project, "src.txt"), "utf8"), expected);
      assert.equal(result.files[0]?.sizeBytes, Buffer.byteLength(expected));
    } finally { await rm(project, { recursive: true, force: true }); }
  });
}

test("bounded patch updates and adds files under one authorized project root", async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-"));
  const existing = join(project, "src.txt");
  try {
    await writeFile(existing, "hello\nworld\n", { mode: 0o600 });
    const inspector = new FilesystemInspector([writeRoot(project)]);
    const patch = [
      "*** Begin Patch",
      "*** Update File: src.txt",
      "@@",
      " hello",
      "-world",
      "+operator",
      "*** Add File: new.txt",
      "+created",
      "*** End Patch",
      ""
    ].join("\n");
    const result = applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, undefined);
    assert.equal(result.result, "applied");
    assert.deepEqual(result.changedPaths, ["src.txt", "new.txt"]);
    assert.equal(await readFile(existing, "utf8"), "hello\noperator\n");
    assert.equal(await readFile(join(project, "new.txt"), "utf8"), "created\n");
    assert.equal(result.files.length, 2);
    assert.equal(result.precondition.checked, false);
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test("patch base hash and target safety fail closed before mutation", async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-precondition-"));
  const existing = join(project, "src.txt");
  try {
    await writeFile(existing, "before\n", { mode: 0o600 });
    const inspector = new FilesystemInspector([writeRoot(project)]);
    const patch = ["*** Begin Patch", "*** Update File: src.txt", "@@", "-before", "+after", "*** End Patch", ""].join("\n");
    const first = applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, undefined);
    assert.throws(
      () => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, first.precondition.actualSha256),
      (error: unknown) => error instanceof BrokerError && error.errorClass === "PRECONDITION_FAILED"
    );
    assert.equal(await readFile(existing, "utf8"), "after\n");
    assert.throws(
      () => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch.replace("src.txt", "../escape.txt"), undefined),
      (error: unknown) => error instanceof BrokerError && error.errorClass === "PATH_DENIED"
    );
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test("patch rejects symlink targets and unsupported delete operations", async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-boundary-"));
  try {
    await writeFile(join(project, "outside.txt"), "outside\n", { mode: 0o600 });
    await symlink(join(project, "outside.txt"), join(project, "link.txt"));
    const inspector = new FilesystemInspector([writeRoot(project)]);
    const symlinkPatch = ["*** Begin Patch", "*** Update File: link.txt", "@@", "-outside", "+changed", "*** End Patch", ""].join("\n");
    assert.throws(
      () => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), symlinkPatch, undefined),
      (error: unknown) => error instanceof BrokerError && error.errorClass === "POLICY_DENIED"
    );
    const deletePatch = ["*** Begin Patch", "*** Delete File: outside.txt", "*** End Patch", ""].join("\n");
    assert.throws(
      () => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), deletePatch, undefined),
      (error: unknown) => error instanceof BrokerError && error.errorClass === "PRECONDITION_FAILED"
    );
    assert.equal(await readFile(join(project, "outside.txt"), "utf8"), "outside\n");
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test("patch rolls back files already written when a later target fails", async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-rollback-"));
  try {
    const first = join(project, "first.txt");
    const second = join(project, "second.txt");
    await writeFile(first, "one\n", { mode: 0o600 });
    await writeFile(second, "two\n", { mode: 0o600 });
    const native = loadNativePeerAdapter() as unknown as FilesystemNativeAdapter;
    let writes = 0;
    const failingNative: FilesystemNativeAdapter = {
      ...native,
      writeFileAtomicWithinRoot: (rootPath, targetPath, content, createOnly, expectedPresent, expectedDevice, expectedInode, temporaryName, authorizer) => {
        writes += 1;
        if (writes === 2) throw new Error("injected second-write failure");
        return native.writeFileAtomicWithinRoot(rootPath, targetPath, content, createOnly, expectedPresent, expectedDevice, expectedInode, temporaryName, authorizer);
      }
    };
    const inspector = new FilesystemInspector([writeRoot(project)], failingNative);
    const patch = [
      "*** Begin Patch",
      "*** Update File: first.txt",
      "@@",
      "-one",
      "+ONE",
      "*** Update File: second.txt",
      "@@",
      "-two",
      "+TWO",
      "*** End Patch",
      ""
    ].join("\n");
    assert.throws(
      () => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, undefined),
      (error: unknown) => error instanceof BrokerError && error.errorClass === "POLICY_DENIED"
    );
    assert.equal(await readFile(first, "utf8"), "one\n");
    assert.equal(await readFile(second, "utf8"), "two\n");
    assert.equal(writes, 3);
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test("patch reports UNKNOWN_OUTCOME when rollback itself cannot be verified", async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-rollback-unknown-"));
  try {
    const first = join(project, "first.txt");
    const second = join(project, "second.txt");
    await writeFile(first, "one\n", { mode: 0o600 });
    await writeFile(second, "two\n", { mode: 0o600 });
    const native = loadNativePeerAdapter() as unknown as FilesystemNativeAdapter;
    let writes = 0;
    const failingNative: FilesystemNativeAdapter = {
      ...native,
      writeFileAtomicWithinRoot: (rootPath, targetPath, content, createOnly, expectedPresent, expectedDevice, expectedInode, temporaryName, authorizer) => {
        writes += 1;
        if (writes >= 2) throw new Error("injected write and rollback failure");
        return native.writeFileAtomicWithinRoot(rootPath, targetPath, content, createOnly, expectedPresent, expectedDevice, expectedInode, temporaryName, authorizer);
      }
    };
    const inspector = new FilesystemInspector([writeRoot(project)], failingNative);
    const patch = ["*** Begin Patch", "*** Update File: first.txt", "@@", "-one", "+ONE", "*** Update File: second.txt", "@@", "-two", "+TWO", "*** End Patch", ""].join("\n");
    assert.throws(
      () => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, undefined),
      (error: unknown) => error instanceof BrokerError && error.errorClass === "UNKNOWN_OUTCOME"
    );
    assert.equal(writes, 3);
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test("a patch reports a file whose write failed after it was already replaced", async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-late-failure-"));
  try {
    await writeFile(join(project, "first.txt"), "one\n", { mode: 0o600 });
    await writeFile(join(project, "second.txt"), "two\n", { mode: 0o600 });
    const native = loadNativePeerAdapter() as unknown as FilesystemNativeAdapter;
    let writes = 0;
    const inspector = new FilesystemInspector([writeRoot(project)], { ...native, writeFileAtomicWithinRoot: (...args) => {
      const result = native.writeFileAtomicWithinRoot(...args);
      writes += 1;
      if (writes === 2) throw new Error("injected failure after the rename");
      return result;
    } });
    const patch = ["*** Begin Patch", "*** Update File: first.txt", "@@", "-one", "+ONE", "*** Update File: second.txt", "@@", "-two", "+TWO", "*** End Patch", ""].join("\n");
    assert.throws(() => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, undefined),
      (error: unknown) => error instanceof BrokerError && error.errorClass === "UNKNOWN_OUTCOME" &&
        error.message.includes('"second.txt"') && !error.message.includes("first.txt"));
    assert.equal(await readFile(join(project, "first.txt"), "utf8"), "one\n");
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

const mode = async (path: string): Promise<number> => (await stat(path)).mode & 0o7777;

test("replacing a file keeps its permission bits and never adds access", { skip: process.platform !== "darwin" }, async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-mode-"));
  try {
    const inspector = new FilesystemInspector([writeRoot(project)]);
    const update = (name: string) => applyFilesystemPatch(inspector, inspector.planPath(project, "write"),
      `*** Begin Patch\n*** Update File: ${name}\n@@\n-one\n+two\n*** End Patch\n`, undefined);
    for (const [before, after] of [
      [0o755, 0o755], [0o644, 0o644], [0o600, 0o600], [0o700, 0o700], [0o664, 0o664], [0o444, 0o444], [0o6755, 0o755], [0o1644, 0o644]
    ] as const) {
      const name = `file-${before.toString(8)}.sh`;
      await writeFile(join(project, name), "one\n");
      await chmod(join(project, name), before);
      update(name);
      assert.equal(await readFile(join(project, name), "utf8"), "two\n");
      assert.equal(await mode(join(project, name)), after, name);
    }
    const restricted = join(project, "acl.sh");
    await writeFile(restricted, "one\n");
    await chmod(restricted, 0o755);
    execFileSync("/bin/chmod", ["+a", "everyone deny execute", restricted]);
    update("acl.sh");
    assert.equal(await mode(restricted), 0o700, "without the ACL, other users must not gain access");
    applyFilesystemPatch(inspector, inspector.planPath(project, "write"), "*** Begin Patch\n*** Add File: new.sh\n+one\n*** End Patch\n", undefined);
    assert.equal(await mode(join(project, "new.sh")), 0o600);
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test("patch rollback restores the permission bits", { skip: process.platform !== "darwin" }, async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-mode-rollback-"));
  try {
    const script = join(project, "first.sh");
    await writeFile(script, "one\n");
    await chmod(script, 0o755);
    await writeFile(join(project, "second.txt"), "two\n");
    const native = loadNativePeerAdapter() as unknown as FilesystemNativeAdapter;
    let writes = 0;
    const inspector = new FilesystemInspector([writeRoot(project)], {
      ...native,
      writeFileAtomicWithinRoot: (...args) => {
        writes += 1;
        if (writes === 2) throw new Error("injected write failure");
        return native.writeFileAtomicWithinRoot(...args);
      }
    });
    const patch = ["*** Begin Patch", "*** Update File: first.sh", "@@", "-one", "+ONE", "*** Update File: second.txt", "@@", "-two", "+TWO", "*** End Patch", ""].join("\n");
    assert.throws(() => applyFilesystemPatch(inspector, inspector.planPath(project, "write"), patch, undefined));
    assert.equal(writes, 3);
    assert.equal(await readFile(script, "utf8"), "one\n");
    assert.equal(await mode(script), 0o755);
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test("an older native adapter refuses the patch instead of dropping permissions", async () => {
  const project = await mkdtemp(join(tmpdir(), "mac-operator-patch-mode-old-"));
  try {
    await writeFile(join(project, "run.sh"), "one\n");
    const older = { ...(loadNativePeerAdapter() as unknown as FilesystemNativeAdapter) };
    delete (older as { nativeFilePermissionPreservationVersion?: number }).nativeFilePermissionPreservationVersion;
    const inspector = new FilesystemInspector([writeRoot(project)], older);
    assert.throws(() => applyFilesystemPatch(inspector, inspector.planPath(project, "write"),
      "*** Begin Patch\n*** Update File: run.sh\n@@\n-one\n+two\n*** End Patch\n", undefined), /preservation is unavailable/u);
    assert.equal(await readFile(join(project, "run.sh"), "utf8"), "one\n");
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

function writeRoot(path: string) {
  return { rootId: "patch-root", path, metadata: true, contentRead: true, write: true, denyRelativePaths: [] } as const;
}
