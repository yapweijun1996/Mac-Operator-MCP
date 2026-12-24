import { decodeUtf8Page } from "./utf8-page.js";
import { createHash } from "node:crypto";
import { parentPort, workerData } from "node:worker_threads";
import { BrokerError } from "@mac-operator/contracts";
import { FilesystemInspector } from "./filesystem-inspector.js";
import { applyFilesystemPatch } from "./filesystem-patch.js";
import type { FilesystemWorkerCommand, FilesystemWorkerResult } from "./filesystem-worker-protocol.js";
import { assertContentDoesNotContainSecrets } from "./secret-policy.js";
import type { WorkerResult } from "./worker-executor.js";
import { awaitPreMutationAuthority } from "./filesystem-pre-mutation-gate.js";

if (!parentPort) throw new Error("Filesystem worker requires a parent port");

try {
  const command = workerData as FilesystemWorkerCommand;
  const plans = command.operation === "find" || command.operation === "recent" || command.operation === "search_text" || command.operation === "project_discover" || command.operation === "storage_analysis"
    ? command.plans
    : [command.plan];
  const roots = [...new Map(plans.map((plan) => [plan.root.rootId, plan.root])).values()];
  const inspector = new FilesystemInspector(roots);
  let value: FilesystemWorkerResult;
  if (command.operation === "stat") {
    value = { operation: "stat", metadata: inspector.statPlanned(command.plan, command.followSymlink) };
  } else if (command.operation === "read") {
    const read = inspector.readPlanned(command.plan, command.offset, command.maxBytes);
    assertContentDoesNotContainSecrets(read.content);
    let bytesReturned = read.content.length;
    let content: string | undefined;
    if (command.encoding === "utf8") {
      try { ({ content, bytesReturned } = decodeUtf8Page(read.content, read.truncated)); }
      catch (error) { throw new BrokerError("PRECONDITION_FAILED", error instanceof RangeError ? error.message : "Filesystem content is not valid UTF-8"); }
    } else if (command.encoding === "base64") content = read.content.toString("base64");
    value = {
      operation: "read",
      path: read.path,
      encoding: command.encoding,
      ...(content !== undefined ? { content } : {}),
      sizeBytes: read.sizeBytes,
      sha256: createHash("sha256").update(read.content.subarray(0, bytesReturned)).digest("hex"),
      // Metadata mode requests zero bytes by design; there is no cut-off content to flag.
      truncated: command.encoding === "metadata" ? false : read.truncated,
      rootId: read.rootId,
      device: read.device,
      inode: read.inode,
      bytesReturned
    };
  } else if (command.operation === "hash") {
    const hash = inspector.hashPlanned(command.plan, command.algorithm);
    value = {
      operation: "hash",
      path: hash.path,
      algorithm: hash.algorithm,
      digest: hash.digest,
      sizeBytes: hash.sizeBytes,
      rootId: hash.rootId,
      device: hash.device,
      inode: hash.inode
    };
  } else if (command.operation === "list") {
    const listing = inspector.listPlanned(command.plan, command.cursor, command.limit, command.includeHidden);
    value = {
      operation: "list",
      path: listing.path,
      entries: listing.entries,
      nextCursor: listing.nextCursor,
      rootId: listing.rootId
    };
  } else if (command.operation === "tree") {
    const tree = inspector.treePlanned(command.plan, command.depth, command.maxEntries);
    value = {
      operation: "tree",
      root: tree.root,
      entries: tree.entries,
      truncated: tree.truncated,
      rootId: tree.rootId
    };
  } else if (command.operation === "find") {
    const search = inspector.findFilesPlanned(command.plans, command.query, command.maxResults);
    value = {
      operation: "find",
      roots: search.roots,
      query: search.query,
      matches: search.matches,
      truncated: search.truncated
    };
  } else if (command.operation === "recent") {
    const recent = inspector.recentFilesPlanned(command.plans, command.sinceSeconds, command.limit, command.nowMs);
    value = {
      operation: "recent",
      files: recent.files,
      truncated: recent.truncated
    };
  } else if (command.operation === "search_text") {
    const search = inspector.searchTextPlanned(command.plans, command.query, command.glob, command.maxResults);
    value = {
      operation: "search_text",
      query: search.query,
      matches: search.matches,
      truncated: search.truncated
    };
  } else if (command.operation === "project_discover") {
    const discovery = inspector.discoverProjectsPlanned(command.plans, command.types, command.maxResults);
    value = {
      operation: "project_discover",
      projects: discovery.projects,
      truncated: discovery.truncated
    };
  } else if (command.operation === "project_summary") {
    const summary = inspector.summarizeProjectPlanned(command.plan, command.includeTree, command.treeDepth);
    value = { operation: "project_summary", ...summary };
  } else if (command.operation === "storage_analysis") {
    const analysis = inspector.analyzeStoragePlanned(command.plans, command.topN, command.maxDepth, command.traversalBudgetMs);
    value = { operation: "storage_analysis", ...analysis };
  } else if (command.operation === "write") {
    // Structured clone transports Buffer values as Uint8Array instances.
    // Re-materialize the byte boundary before secret inspection and native I/O.
    const content = Buffer.from(command.content);
    assertContentDoesNotContainSecrets(content);
    const write = inspector.writePlanned(
      command.plan,
      content,
      command.expectedSha256,
      command.createOnly,
      command.tempName,
      undefined,
      () => awaitPreMutationAuthority(command.preMutationGate, (message) => parentPort!.postMessage(message)),
      "permissions"
    );
    value = {
      operation: "write",
      path: write.path,
      bytesWritten: write.bytesWritten,
      sha256: write.sha256,
      created: write.created,
      expectedSha256: write.expectedSha256,
      expectedMatched: write.expectedMatched,
      rootId: command.plan.rootId,
      device: write.device,
      inode: write.inode
    };
  } else if (command.operation === "patch") {
    value = applyFilesystemPatch(
      inspector,
      command.plan,
      command.patch,
      command.expectedBaseHash,
      undefined,
      () => awaitPreMutationAuthority(command.preMutationGate, (message) => parentPort!.postMessage(message))
    );
  } else {
    throw new BrokerError("PRECONDITION_FAILED", "Filesystem worker command is unsupported");
  }
  parentPort.postMessage({ ok: true, value } satisfies WorkerResult<FilesystemWorkerResult>);
} catch (error) {
  const brokerError = error instanceof BrokerError
    ? error
    : new BrokerError("EXECUTION_FAILED", "Filesystem worker failed");
  parentPort.postMessage({
    ok: false,
    errorClass: brokerError.errorClass,
    message: brokerError.message
  } satisfies WorkerResult<never>);
}
