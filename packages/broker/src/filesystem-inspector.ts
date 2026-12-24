import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { BrokerError } from "@mac-operator/contracts";
import { loadNativePeerAdapter } from "./peer-credentials.js";
import { isPlainDataRecord } from "./plain-record.js";
import { assertContentDoesNotContainSecrets, assertContentPathAllowed, assertSourceWritePathAllowed } from "./secret-policy.js";

export interface FilesystemRootPolicy {
  rootId: string;
  path: string;
  metadata: boolean;
  contentRead: boolean;
  write?: boolean;
  denyRelativePaths: readonly string[];
}

export interface SafeFileRead {
  rootId: string;
  path: string;
  content: Buffer;
  sizeBytes: number;
  truncated: boolean;
  device: string;
  inode: string;
}

export interface SafeFileHash {
  rootId: string;
  path: string;
  algorithm: "sha256" | "sha512";
  digest: string;
  sizeBytes: number;
  device: string;
  inode: string;
}

export interface SafeDirectoryEntry {
  name: string;
  type: "file" | "directory" | "symlink" | "other";
  sizeBytes: number;
  modifiedAt: string | null;
  hidden: boolean;
}

export interface SafeDirectoryListing {
  rootId: string;
  path: string;
  entries: readonly SafeDirectoryEntry[];
  nextCursor: string | null;
}

export interface SafeTreeEntry {
  path: string;
  type: SafeDirectoryEntry["type"];
  depth: number;
  sizeBytes: number;
}

export interface SafeDirectoryTree {
  rootId: string;
  root: string;
  entries: readonly SafeTreeEntry[];
  truncated: boolean;
}

export interface SafeFileMatch {
  path: string;
  type: SafeDirectoryEntry["type"];
  sizeBytes: number;
  modifiedAt: string | null;
}

export interface SafeFileSearch {
  roots: readonly string[];
  query: string;
  matches: readonly SafeFileMatch[];
  truncated: boolean;
}

export interface SafeRecentFiles {
  files: readonly SafeFileMatch[];
  truncated: boolean;
}

export interface SafeTextMatch {
  path: string;
  line: number;
  startColumn: number;
  endColumn: number;
  snippet: string;
}

export interface SafeTextSearch {
  query: string;
  matches: readonly SafeTextMatch[];
  truncated: boolean;
}

export interface SafeProject {
  root: string;
  type: string;
  indicators: readonly string[];
}

export interface SafeProjectDiscovery {
  projects: readonly SafeProject[];
  truncated: boolean;
}

export interface SafeProjectSummary {
  projectRoot: string;
  vcs: {
    system: "git" | "none" | "other";
    branch?: string;
    dirty?: boolean;
  };
  manifests: readonly string[];
  languages: readonly string[];
  treeEntries: readonly {
    path: string;
    type: SafeDirectoryEntry["type"];
    depth: number;
  }[];
  warnings: readonly string[];
  truncated: boolean;
}

export interface SafeStorageVolume {
  id: string;
  name: string;
  mountPath: string;
  totalBytes: number;
  availableBytes: number;
  usedBytes: number;
}

export interface SafeStorageConsumer {
  path: string;
  sizeBytes: number;
  type: "file" | "directory" | "other";
}

export interface SafeStorageAnalysis {
  volumes: readonly SafeStorageVolume[];
  consumers: readonly SafeStorageConsumer[];
  analyzedRoots: readonly string[];
  warnings: readonly string[];
  truncated: boolean;
}

export interface SafePathMetadata {
  rootId: string;
  path: string;
  type: "file" | "directory" | "symlink" | "other";
  sizeBytes: number;
  modifiedAt: string | null;
  mode: string;
  isSymlink: boolean;
  device: string;
  inode: string;
}

export interface FilesystemPathPlan {
  rootId: string;
  requestedPath: string;
  root: FilesystemRootPolicy;
  /** Native volume identity captured when the plan was authorized. */
  rootIdentity: FilesystemVolumeIdentity;
}

export interface FilesystemVolumeIdentity {
  rootPath: string;
  id: string;
  /** Device/inode identity of the authorized policy root directory. */
  device: string;
  inode: string;
}

export interface FilesystemIdentityPrecondition {
  present: boolean;
  device: string;
  inode: string;
}

export interface SafeWritePostcondition {
  status: "matches" | "mismatch" | "unavailable";
  path: string | null;
  bytes: number | null;
  device: string | null;
  inode: string | null;
}

export interface TemporaryWriteCleanupResult {
  status: "removed" | "absent";
  path: string;
  device: string | null;
  inode: string | null;
}

export interface UnlinkRecoveryResult {
  status: "recovered" | "absent" | "not_stale" | "ambiguous";
  rootPath: string;
  path: string;
  quarantinePath: string | null;
  device: string;
  inode: string;
}

interface NativePathMetadata {
  rootPath: string;
  path: string;
  type: SafePathMetadata["type"];
  sizeBytes: number;
  modifiedAtMs: number;
  mode: string;
  isSymlink: boolean;
  device: string;
  inode: string;
}

interface NativeStorageVolume extends SafeStorageVolume {
  rootPath: string;
}

export interface FilesystemNativeAdapter {
  readonly nativeCanonicalWriteAuthorizationVersion?: number;
  readonly nativeSourceExecutablePreservationVersion?: number;
  readonly nativeFilePermissionPreservationVersion?: number;
  statPathWithinRoot(rootPath: string, targetPath: string, followSymlink: boolean): unknown;
  statStorageVolumeWithinRoot(rootPath: string): unknown;
  listDirectoryWithinRoot(
    rootPath: string,
    targetPath: string,
    includeHidden: boolean,
    cursor: string | undefined,
    limit: number,
    authorizeCanonicalPath: (path: string) => boolean
  ): unknown;
  readFileWithinRoot(
    rootPath: string,
    targetPath: string,
    offset: number,
    maxBytes: number,
    authorizeCanonicalPath: (path: string) => void
  ): unknown;
  hashFileWithinRoot(
    rootPath: string,
    targetPath: string,
    algorithm: "sha256" | "sha512",
    authorizeCanonicalPath: (path: string) => void
  ): unknown;
  writeFileAtomicWithinRoot(
    rootPath: string,
    targetPath: string,
    content: Buffer,
    createOnly: boolean,
    expectedPresent: boolean,
    expectedDevice: string,
    expectedInode: string,
    temporaryName: string,
    authorizeCanonicalPath: (path: string) => void,
    preserveExecutable?: boolean,
    preservePermissions?: boolean
  ): unknown;
  unlinkFileWithinRoot(
    rootPath: string,
    targetPath: string,
    expectedPresent: boolean,
    expectedDevice: string,
    expectedInode: string
  ): unknown;
  recoverUnlinkFileWithinRoot(
    rootPath: string,
    targetPath: string,
    expectedDevice: string,
    expectedInode: string,
    minAgeMs: number
  ): unknown;
}

const ROOT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const MAX_SEARCH_DEPTH = 32;
const MAX_SEARCH_ENTRIES = 50_000;
const MAX_TEXT_FILE_BYTES = 1_048_576;
const MAX_TEXT_SEARCH_BYTES = 64 * 1024 * 1024;
const MAX_TEXT_MATCHES_PER_FILE = 100;
const MAX_PROJECT_DEPTH = 16;
const MAX_PROJECT_DIRECTORIES = 10_000;
const MAX_PROJECT_ENTRIES = 50_000;
const MAX_PROJECT_SUMMARY_TREE_ENTRIES = 1_000;
/** Per-directory share of the tree so one large folder cannot starve its siblings. */
const MAX_PROJECT_SUMMARY_TREE_ENTRIES_PER_DIRECTORY = 40;
/** Serialized tree budget, far below the 512 KiB tool cap: clients clip large payloads, losing the trailing truncated flag. */
const MAX_PROJECT_SUMMARY_TREE_BYTES = 49_152;
const MAX_STORAGE_DEPTH = 8;
const MAX_STORAGE_ENTRIES = 50_000;
const MAX_STORAGE_DIRECTORIES = 10_000;
/** Stops traversal before the 30 s tool deadline so a large tree yields a partial result instead of TIMEOUT. */
const MAX_STORAGE_TRAVERSAL_MS = 20_000;
/** Recent-file scans visit the whole allowed tree to rank by recency; stop before the 20 s tool deadline. */
const MAX_RECENT_TRAVERSAL_MS = 12_000;
const TEMPORARY_WRITE_NAME_PATTERN = /^\.mac-operator-write-[A-Za-z0-9._-]{1,96}$/u;
const MIN_UNLINK_RECOVERY_AGE_MS = 1_000;
const MAX_UNLINK_RECOVERY_AGE_MS = 604_800_000;
const PROJECT_SUMMARY_MANIFESTS = new Set([
  "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "tsconfig.json",
  "pyproject.toml", "setup.py", "requirements.txt", "Pipfile", "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
  "compose.yml", "compose.yaml", "Package.swift", "Cargo.toml", "go.mod", "Gemfile", "pom.xml", "build.gradle",
  "build.gradle.kts", "settings.gradle", "settings.gradle.kts"
]);
const XCODE_BUNDLE_SUFFIXES = [".xcodeproj", ".xcworkspace"];
const PROJECT_MARKERS: Readonly<Record<string, readonly string[]>> = {
  git: [".git"],
  node: ["package.json"],
  python: ["pyproject.toml", "setup.py", "requirements.txt", "Pipfile"],
  docker: ["Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"],
  swift: ["Package.swift", ...XCODE_BUNDLE_SUFFIXES],
  rust: ["Cargo.toml"],
  go: ["go.mod"],
  ruby: ["Gemfile"],
  java: ["pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"]
};
const PROJECT_SKIP_DIRECTORIES = new Set([
  ".git", ".svn", ".hg", "node_modules", ".venv", "venv", "Pods", "DerivedData", "build", "dist", "target", ".cache"
]);
export class FilesystemInspector {
  private readonly roots: readonly FilesystemRootPolicy[];
  private readonly native: FilesystemNativeAdapter;

  /**
   * The adapter override is reserved for controlled host tests. Production
   * callers omit it so the protected, artifact-validated native adapter is
   * loaded by default.
   */
  constructor(roots: readonly FilesystemRootPolicy[], nativeAdapter?: FilesystemNativeAdapter) {
    const rootIds = new Set<string>();
    this.roots = freezeFilesystemSnapshot(roots.map((root) => {
      if (!ROOT_ID_PATTERN.test(root.rootId) || rootIds.has(root.rootId)) {
        throw new Error("Filesystem root ID is malformed or duplicated");
      }
      rootIds.add(root.rootId);
      if (!isAbsolute(root.path) || root.path.includes("\0") || resolve(root.path) !== root.path) {
        throw new Error("Filesystem root path must be absolute and lexically normalized");
      }
      const denyRelativePaths = root.denyRelativePaths.map((path) => normalizeRelative(path));
      return { ...root, denyRelativePaths };
    }));
    try {
      this.native = nativeAdapter ?? loadNativePeerAdapter() as unknown as FilesystemNativeAdapter;
    } catch {
      throw new Error("Filesystem native adapter is unavailable");
    }
  }

  statPath(requestedPath: string, followSymlink = true): SafePathMetadata {
    return this.statPlanned(this.planPath(requestedPath, "metadata"), followSymlink);
  }

  planPath(requestedPath: string, capability: "metadata" | "content_read" | "write" = "metadata"): FilesystemPathPlan {
    if (!isAbsolute(requestedPath) || requestedPath.includes("\0") || requestedPath.length > 4096) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem path must be an absolute path of at most 4096 bytes; '~' and relative paths are not expanded");
    }
    const lexicalPath = resolve(requestedPath);
    if (capability === "content_read" || capability === "write") assertContentPathAllowed(lexicalPath);
    if (capability === "write") assertSourceWritePathAllowed(lexicalPath);
    const containing = this.roots.filter((root) => isContained(root.path, lexicalPath));
    const candidates = containing
      .filter((root) => capability === "metadata" ? root.metadata : capability === "content_read" ? root.contentRead === true : root.write === true)
      .sort((left, right) => right.path.length - left.path.length);
    if (candidates.length === 0) {
      // A root that contains the path but lacks this capability is not "outside": say which one it is.
      if (containing.length === 0) {
        throw new BrokerError("POLICY_DENIED", "Filesystem path is outside authorized roots; mac_capabilities lists authorized_roots", false, "OUTSIDE_AUTHORIZED_ROOTS");
      }
      throw new BrokerError("POLICY_DENIED", `Filesystem root does not grant ${capability} for this path; mac_capabilities lists authorized_roots`, false, "ROOT_CAPABILITY_NOT_GRANTED");
    }
    const root = candidates[0]!;
    const lexicalRelative = relative(root.path, lexicalPath);
    if (root.denyRelativePaths.some((denied) => isRelativeContained(denied, lexicalRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem path is inside a denied zone", false, "DENIED_ZONE");
    }
    let volume: NativeStorageVolume;
    let rootMetadata: NativePathMetadata;
    try {
      volume = parseNativeStorageVolume(this.native.statStorageVolumeWithinRoot(root.path));
      rootMetadata = parseNativeMetadata(this.native.statPathWithinRoot(root.path, root.path, false));
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem root volume identity could not be established");
    }
    if (rootMetadata.type !== "directory" || rootMetadata.isSymlink ||
        rootMetadata.path !== rootMetadata.rootPath || volume.rootPath !== rootMetadata.path ||
        !/^\d+$/u.test(rootMetadata.device) || !/^\d+$/u.test(rootMetadata.inode)) {
      throw new BrokerError("POLICY_DENIED", "Filesystem root identity could not be established");
    }
    return freezeFilesystemSnapshot({
      rootId: root.rootId,
      requestedPath: lexicalPath,
      root,
      rootIdentity: {
        rootPath: volume.rootPath,
        id: volume.id,
        device: rootMetadata.device,
        inode: rootMetadata.inode
      }
    });
  }

  readPlanned(plan: FilesystemPathPlan, offset: number, maxBytes: number): SafeFileRead {
    this.assertPlanVolumeStable(plan);
    let nativeRead: unknown;
    try {
      nativeRead = this.native.readFileWithinRoot(
        plan.root.path,
        plan.requestedPath,
        offset,
        maxBytes,
        (canonicalPath) => assertContentPathAllowed(canonicalPath)
      );
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem file escaped its authorized root, type, or volume");
    }
    this.assertPlanVolumeStable(plan);
    const read = parseNativeRead(nativeRead);
    const resolvedRelative = relative(read.rootPath, read.path);
    if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative)) {
      throw new BrokerError("POLICY_DENIED", "Filesystem file escaped its authorized root or volume");
    }
    if (plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem path is inside a denied zone", false, "DENIED_ZONE");
    }
    assertContentPathAllowed(read.path);
    return { rootId: plan.rootId, path: read.path, content: read.content, sizeBytes: read.sizeBytes,
      truncated: read.truncated, device: read.device, inode: read.inode };
  }

  hashPlanned(plan: FilesystemPathPlan, algorithm: "sha256" | "sha512"): SafeFileHash {
    assertContentPathAllowed(plan.requestedPath);
    this.assertPlanVolumeStable(plan);
    let nativeHash: unknown;
    try {
      nativeHash = this.native.hashFileWithinRoot(
        plan.root.path,
        plan.requestedPath,
        algorithm,
        (canonicalPath) => assertContentPathAllowed(canonicalPath)
      );
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem file escaped its authorized root, type, or volume");
    }
    this.assertPlanVolumeStable(plan);
    const hash = parseNativeHash(nativeHash);
    const resolvedRelative = relative(hash.rootPath, hash.path);
    if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative)) {
      throw new BrokerError("POLICY_DENIED", "Filesystem file escaped its authorized root or volume");
    }
    if (plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem path is inside a denied zone", false, "DENIED_ZONE");
    }
    assertContentPathAllowed(hash.path);
    return {
      rootId: plan.rootId,
      path: hash.path,
      algorithm: hash.algorithm,
      digest: hash.digest,
      sizeBytes: hash.sizeBytes,
      device: hash.device,
      inode: hash.inode
    };
  }

  listPlanned(
    plan: FilesystemPathPlan,
    cursor: string | undefined,
    limit: number,
    includeHidden: boolean
  ): SafeDirectoryListing {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500) {
      throw new BrokerError("PRECONDITION_FAILED", "Directory entry limit is outside the supported range");
    }
    if (cursor !== undefined && (cursor.length === 0 || cursor.length > 4096 || cursor.includes("\0") || cursor.includes("/"))) {
      throw new BrokerError("PRECONDITION_FAILED", "Directory cursor is malformed");
    }
    if (typeof includeHidden !== "boolean") {
      throw new BrokerError("PRECONDITION_FAILED", "include_hidden must be a boolean");
    }
    this.assertPlanVolumeStable(plan);
    let canonicalRootPath: string;
    try {
      canonicalRootPath = realpathSync.native(plan.root.path);
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem root could not be canonicalized");
    }
    let nativeListing: unknown;
    try {
      nativeListing = this.native.listDirectoryWithinRoot(
        plan.root.path,
        plan.requestedPath,
        includeHidden,
        cursor,
        limit,
        (canonicalPath) => {
          try {
            assertContentPathAllowed(canonicalPath);
            const resolvedRelative = relative(canonicalRootPath, canonicalPath);
            if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative)) return false;
            return !plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative));
          } catch {
            return false;
          }
        }
      );
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem directory escaped its authorized root, type, or volume");
    }
    this.assertPlanVolumeStable(plan);
    const listing = parseNativeDirectoryListing(nativeListing);
    const resolvedRelative = relative(listing.rootPath, listing.path);
    if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative)) {
      throw new BrokerError("POLICY_DENIED", "Filesystem directory escaped its authorized root or volume");
    }
    if (plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem path is inside a denied zone", false, "DENIED_ZONE");
    }
    assertContentPathAllowed(listing.path);
    return {
      rootId: plan.rootId,
      path: listing.path,
      entries: listing.entries,
      nextCursor: listing.nextCursor
    };
  }

  treePlanned(plan: FilesystemPathPlan, depth: number, maxEntries: number): SafeDirectoryTree {
    if (!Number.isSafeInteger(depth) || depth < 0 || depth > 8) {
      throw new BrokerError("PRECONDITION_FAILED", "Directory tree depth is outside the supported range");
    }
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 5000) {
      throw new BrokerError("PRECONDITION_FAILED", "Directory tree entry limit is outside the supported range");
    }

    const entries: SafeTreeEntry[] = [];
    let rootPath: string | undefined;
    let truncated = false;
    const walk = (directoryPlan: FilesystemPathPlan, currentDepth: number): void => {
      if (truncated) return;
      let cursor: string | undefined;
      while (!truncated) {
        const remaining = maxEntries - entries.length;
        if (remaining <= 0) {
          truncated = true;
          return;
        }
        const listing = this.listPlanned(directoryPlan, cursor, Math.min(500, remaining), false);
        if (rootPath === undefined) rootPath = listing.path;
        for (const entry of listing.entries) {
          if (entries.length >= maxEntries) {
            truncated = true;
            return;
          }
          const childPath = join(listing.path, entry.name);
          if (!isAbsolute(childPath) || childPath.length > 4096) {
            throw new BrokerError("OUTPUT_LIMIT", "Directory tree path exceeds the contract limit");
          }
          entries.push({ path: childPath, type: entry.type, depth: currentDepth, sizeBytes: entry.sizeBytes });
          if (entry.type === "directory" && currentDepth < depth) {
            walk({ ...directoryPlan, requestedPath: childPath }, currentDepth + 1);
            if (truncated) return;
          }
        }
        if (listing.nextCursor === null) return;
        cursor = listing.nextCursor;
      }
    };

    walk(plan, 0);
    if (rootPath === undefined) throw new BrokerError("EXECUTION_FAILED", "Directory tree returned no root identity");
    return { rootId: plan.rootId, root: rootPath, entries, truncated };
  }

  findFilesPlanned(
    plans: readonly FilesystemPathPlan[],
    query: string,
    maxResults: number
  ): SafeFileSearch {
    if (typeof query !== "string" || query.length < 1 || query.length > 256 || query.includes("\0")) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem search query is malformed");
    }
    const normalizedQuery = query.normalize("NFKC").toLocaleLowerCase("en-US");
    const result = this.traverseMetadata(plans, maxResults, (entry) =>
      entry.path.normalize("NFKC").toLocaleLowerCase("en-US").includes(normalizedQuery) ? entry : undefined
    , (entry) => entry.path);
    return { roots: result.roots, query, matches: result.matches, truncated: result.truncated };
  }

  recentFilesPlanned(
    plans: readonly FilesystemPathPlan[],
    sinceSeconds: number,
    limit: number,
    nowMs: number,
    traversalBudgetMs: number = MAX_RECENT_TRAVERSAL_MS
  ): SafeRecentFiles {
    if (!Number.isSafeInteger(sinceSeconds) || sinceSeconds < 1 || sinceSeconds > 31_536_000) {
      throw new BrokerError("PRECONDITION_FAILED", "Recent-file window is outside the supported range");
    }
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new BrokerError("PRECONDITION_FAILED", "Recent-file clock value is malformed");
    }
    const cutoffMs = nowMs - sinceSeconds * 1000;
    // Rank by recency instead of traversal order: collect every in-window file, then keep the newest `limit`.
    // Directories are skipped; their mtime only mirrors child churn and duplicates the files that caused it.
    const candidates = new Map<string, { entry: SafeFileMatch; modifiedAtMs: number }>();
    const rank = (left: { entry: SafeFileMatch; modifiedAtMs: number }, right: { entry: SafeFileMatch; modifiedAtMs: number }): number =>
      right.modifiedAtMs - left.modifiedAtMs || (left.entry.path < right.entry.path ? -1 : left.entry.path > right.entry.path ? 1 : 0);
    let dropped = false;
    const deadlineMs = Date.now() + traversalBudgetMs;
    const result = this.traverseMetadata(plans, limit, (entry) => {
      if (entry.type === "directory" || entry.modifiedAt === null) return undefined;
      const modifiedAtMs = Date.parse(entry.modifiedAt);
      if (Number.isFinite(modifiedAtMs) && modifiedAtMs >= cutoffMs) {
        candidates.set(entry.path, { entry, modifiedAtMs });
        // Keep memory bounded for the 32 MB worker: prune to the newest `limit` whenever the pool doubles.
        if (candidates.size >= limit * 2) {
          const kept = [...candidates.values()].sort(rank).slice(0, limit);
          dropped = true;
          candidates.clear();
          for (const candidate of kept) candidates.set(candidate.entry.path, candidate);
        }
      }
      return undefined;
    }, undefined, () => Date.now() > deadlineMs, true);
    const ranked = [...candidates.values()].sort(rank);
    return { files: ranked.slice(0, limit).map((candidate) => candidate.entry), truncated: result.truncated || dropped || ranked.length > limit };
  }

  searchTextPlanned(
    plans: readonly FilesystemPathPlan[],
    query: string,
    glob: string | undefined,
    maxResults: number
  ): SafeTextSearch {
    if (typeof query !== "string" || query.length < 1 || query.length > 512 || query.includes("\0")) {
      throw new BrokerError("PRECONDITION_FAILED", "Text search query is malformed");
    }
    try {
      assertContentDoesNotContainSecrets(Buffer.from(query, "utf8"));
    } catch {
      throw new BrokerError("POLICY_DENIED", "Text search query matched a protected secret signature");
    }
    const globPattern = compileSearchGlob(glob);
    let scannedBytes = 0;
    let scanBudgetExceeded = false;
    let perFileMatchesTruncated = false;
    const result = this.traverseMetadata(
      plans,
      maxResults,
      (entry, plan) => {
        if (entry.type !== "file" || entry.sizeBytes > MAX_TEXT_FILE_BYTES ||
            (globPattern && !globPattern.test(basename(entry.path)))) return undefined;
        if (scannedBytes + entry.sizeBytes > MAX_TEXT_SEARCH_BYTES) {
          scanBudgetExceeded = true;
          return undefined;
        }
        scannedBytes += entry.sizeBytes;
        let content: Buffer;
        try {
          content = this.readPlanned(plan, 0, MAX_TEXT_FILE_BYTES).content;
          assertContentDoesNotContainSecrets(content);
        } catch {
          return undefined;
        }
        let text: string;
        try {
          text = new TextDecoder("utf-8", { fatal: true }).decode(content);
        } catch {
          return undefined;
        }
        if (text.includes("\0")) return undefined;
        const matches: SafeTextMatch[] = [];
        const lines = text.split(/\r?\n/u);
        scanLines: for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
          const lineText = lines[lineIndex]!;
          let offset = lineText.indexOf(query);
          while (offset >= 0) {
            if (matches.length >= MAX_TEXT_MATCHES_PER_FILE) {
              perFileMatchesTruncated = true;
              break scanLines;
            }
            const snippetStart = Math.max(0, offset - 200);
            const snippetEnd = Math.min(lineText.length, offset + query.length + 200);
            matches.push({
              path: entry.path,
              line: lineIndex + 1,
              startColumn: offset + 1,
              endColumn: offset + query.length + 1,
              snippet: sanitizeSearchSnippet(lineText.slice(snippetStart, snippetEnd))
            });
            const nextOffset = offset + Math.max(query.length, 1);
            offset = lineText.indexOf(query, nextOffset);
          }
        }
        return matches;
      },
      (match) => `${match.path}:${match.line}:${match.startColumn}`,
      () => scanBudgetExceeded
    );
    return { query, matches: result.matches, truncated: result.truncated || perFileMatchesTruncated };
  }

  discoverProjectsPlanned(
    plans: readonly FilesystemPathPlan[],
    types: readonly string[],
    maxResults: number
  ): SafeProjectDiscovery {
    if (!Number.isSafeInteger(maxResults) || maxResults < 1 || maxResults > 500) {
      throw new BrokerError("PRECONDITION_FAILED", "Project discovery result limit is outside the supported range");
    }
    if (plans.length < 1 || plans.length > 32) {
      throw new BrokerError("PRECONDITION_FAILED", "Project discovery requires between 1 and 32 roots");
    }
    const requestedTypes = normalizeProjectTypes(types);
    const selectedTypes = requestedTypes.length > 0 ? requestedTypes : Object.keys(PROJECT_MARKERS);
    const projects: SafeProject[] = [];
    const visitedDirectories = new Set<string>();
    const pending: Array<{ plan: FilesystemPathPlan; depth: number }> = plans.map((plan) => ({ plan, depth: 0 }));
    let visitedEntries = 0;
    let visitedDirectoriesCount = 0;
    let truncated = false;
    let exhausted = false;

    while (pending.length > 0 && !exhausted) {
      const current = pending.shift()!;
      let cursor: string | undefined;
      let canonicalPath: string | undefined;
      // Retain only known marker labels, not every filename in a large directory.
      const markers = new Map<string, Set<string>>();
      while (!exhausted) {
        const listing = this.listPlanned(current.plan, cursor, 500, true);
        if (visitedDirectories.has(listing.path) && cursor === undefined) break;
        if (!visitedDirectories.has(listing.path)) {
          visitedDirectories.add(listing.path);
          visitedDirectoriesCount += 1;
          if (visitedDirectoriesCount > MAX_PROJECT_DIRECTORIES) {
            truncated = true;
            exhausted = true;
            break;
          }
        }
        canonicalPath = listing.path;
        for (const entry of listing.entries) {
          visitedEntries += 1;
          if (visitedEntries > MAX_PROJECT_ENTRIES) {
            truncated = true;
            exhausted = true;
            break;
          }
          if (entry.type !== "symlink") {
            for (const type of selectedTypes) {
              const marker = type === "swift" ? (entry.name === "Package.swift" ? entry.name : xcodeBundleMarker(entry)) : entry.name;
              if (marker !== undefined && PROJECT_MARKERS[type]?.includes(marker)) {
                const found = markers.get(type) ?? new Set<string>();
                found.add(marker);
                markers.set(type, found);
              }
            }
          }
          if (entry.type !== "directory" || PROJECT_SKIP_DIRECTORIES.has(entry.name) || xcodeBundleMarker(entry) !== undefined) continue;
          if (current.depth >= MAX_PROJECT_DEPTH) {
            truncated = true;
            continue;
          }
          const childPath = join(listing.path, entry.name);
          if (!isAbsolute(childPath) || childPath.length > 4096) {
            truncated = true;
            continue;
          }
          pending.push({ plan: { ...current.plan, requestedPath: childPath }, depth: current.depth + 1 });
        }
        if (exhausted || listing.nextCursor === null) break;
        cursor = listing.nextCursor;
      }
      if (canonicalPath !== undefined) {
        for (const type of selectedTypes) {
          const found = markers.get(type);
          if (!found?.size) continue;
          if (projects.length >= maxResults) {
            truncated = true;
            exhausted = true;
            break;
          }
          projects.push({ root: canonicalPath, type, indicators: PROJECT_MARKERS[type]!.filter(marker => found.has(marker)) });
        }
      }
    }
    return { projects, truncated };
  }

  summarizeProjectPlanned(
    plan: FilesystemPathPlan,
    includeTree: boolean,
    treeDepth: number,
    treeByteBudget: number = MAX_PROJECT_SUMMARY_TREE_BYTES
  ): SafeProjectSummary {
    if (typeof includeTree !== "boolean") {
      throw new BrokerError("PRECONDITION_FAILED", "include_tree must be a boolean");
    }
    if (!Number.isSafeInteger(treeDepth) || treeDepth < 0 || treeDepth > 4) {
      throw new BrokerError("PRECONDITION_FAILED", "Project summary tree depth is outside the supported range");
    }
    const root = this.statPlanned(plan, false);
    if (root.type !== "directory") throw new BrokerError("PRECONDITION_FAILED", "Project summary root must be a directory");

    const manifests = new Set<string>();
    const languages = new Set<string>();
    const treeEntries: Array<{ path: string; type: SafeDirectoryEntry["type"]; depth: number }> = [];
    const warnings: string[] = [];
    const pending: Array<{ plan: FilesystemPathPlan; depth: number }> = [{ plan, depth: 0 }];
    const visitedDirectories = new Set<string>();
    let visitedEntries = 0;
    let visitedDirectoriesCount = 0;
    let truncated = false;
    let treeFull = false;
    let treeDirectoryCapped = false;
    let treeBytes = 0;
    let hasGit = false;

    while (pending.length > 0 && !truncated) {
      const current = pending.shift()!;
      // A full tree stops descending; the root listing is still scanned for manifests and VCS.
      if (treeFull && current.depth > 0) break;
      let cursor: string | undefined;
      let treeEntriesInDirectory = 0;
      while (!truncated) {
        const listing = this.listPlanned(current.plan, cursor, 500, true);
        if (visitedDirectories.has(listing.path) && cursor === undefined) break;
        if (!visitedDirectories.has(listing.path)) {
          visitedDirectories.add(listing.path);
          visitedDirectoriesCount += 1;
          if (visitedDirectoriesCount > MAX_PROJECT_DIRECTORIES) {
            truncated = true;
            break;
          }
        }
        for (const entry of listing.entries) {
          visitedEntries += 1;
          if (visitedEntries > MAX_PROJECT_ENTRIES) {
            truncated = true;
            break;
          }
          const childPath = join(listing.path, entry.name);
          if (!isAbsolute(childPath) || childPath.length > 4096) {
            truncated = true;
            break;
          }
          if (current.depth === 0 && entry.type !== "symlink") {
            if (entry.name === ".git") hasGit = true;
            if (PROJECT_SUMMARY_MANIFESTS.has(entry.name)) manifests.add(entry.name);
          }
          addProjectLanguage(languages, entry.name, entry.type);
          if (includeTree && !treeFull && treeEntriesInDirectory >= MAX_PROJECT_SUMMARY_TREE_ENTRIES_PER_DIRECTORY) {
            // Fair share exhausted for this directory: omit the entry and do not descend into it.
            treeDirectoryCapped = true;
            continue;
          }
          if (includeTree && !treeFull) {
            treeEntriesInDirectory += 1;
            const item = { path: childPath, type: entry.type, depth: current.depth };
            const itemBytes = Buffer.byteLength(JSON.stringify(item), "utf8") + 1;
            if (treeEntries.length >= MAX_PROJECT_SUMMARY_TREE_ENTRIES || treeBytes + itemBytes > treeByteBudget) {
              treeFull = true;
            } else {
              treeBytes += itemBytes;
              treeEntries.push(item);
            }
          }
          if (!includeTree || treeFull || entry.type !== "directory" || current.depth >= treeDepth || PROJECT_SKIP_DIRECTORIES.has(entry.name)) continue;
          pending.push({ plan: { ...current.plan, requestedPath: childPath }, depth: current.depth + 1 });
        }
        if (truncated || listing.nextCursor === null) break;
        cursor = listing.nextCursor;
      }
    }
    if (hasGit) warnings.push("VCS branch and dirty state are omitted by the metadata-only summary");
    if (truncated) warnings.push("Project summary traversal was truncated by fixed metadata budgets");
    if (treeDirectoryCapped) {
      warnings.push(`Project summary tree lists at most ${MAX_PROJECT_SUMMARY_TREE_ENTRIES_PER_DIRECTORY} entries per directory; summarize a subdirectory to see the rest`);
    }
    if (treeFull) {
      warnings.push(`Project summary tree was truncated after ${treeEntries.length} entries (limit ${MAX_PROJECT_SUMMARY_TREE_ENTRIES} entries / ${treeByteBudget} bytes); lower tree_depth or summarize a subdirectory`);
    }
    return {
      projectRoot: root.path,
      vcs: { system: hasGit ? "git" : "none" },
      manifests: [...manifests].sort(),
      languages: [...languages].sort(),
      treeEntries,
      warnings: warnings.slice(0, 32),
      truncated: truncated || treeFull || treeDirectoryCapped
    };
  }

  analyzeStoragePlanned(
    plans: readonly FilesystemPathPlan[],
    topN: number,
    maxDepth: number,
    traversalBudgetMs: number = MAX_STORAGE_TRAVERSAL_MS
  ): SafeStorageAnalysis {
    if (plans.length < 1 || plans.length > 32) {
      throw new BrokerError("PRECONDITION_FAILED", "Storage analysis requires between 1 and 32 roots");
    }
    if (!Number.isSafeInteger(topN) || topN < 1 || topN > 100) {
      throw new BrokerError("PRECONDITION_FAILED", "Storage top_n must be an integer between 1 and 100");
    }
    if (!Number.isSafeInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_STORAGE_DEPTH) {
      throw new BrokerError("PRECONDITION_FAILED", "Storage max_depth must be an integer between 0 and 8");
    }

    const deadlineMs = Date.now() + traversalBudgetMs;
    const volumes = new Map<string, SafeStorageVolume>();
    const analyzedRoots: string[] = [];
    const warnings: string[] = [];
    const pending: Array<{ plan: FilesystemPathPlan; depth: number }> = [];
    const visitedDirectories = new Set<string>();
    const parentByPath = new Map<string, string>();
    const typeByPath = new Map<string, SafeStorageConsumer["type"]>();
    const sizeByPath = new Map<string, number>();
    let visitedEntries = 0;
    let visitedDirectoriesCount = 0;
    let truncated = false;

    for (const plan of plans) {
      const root = this.statPlanned(plan, false);
      if (root.type !== "directory" || root.isSymlink) {
        throw new BrokerError("PRECONDITION_FAILED", "Storage analysis roots must be non-symlink directories");
      }
      if (!analyzedRoots.includes(root.path)) analyzedRoots.push(root.path);
      this.assertPlanVolumeStable(plan);
      const nativeVolume = this.native.statStorageVolumeWithinRoot(plan.root.path);
      const volume = parseNativeStorageVolume(nativeVolume);
      let canonicalPolicyRoot: string;
      try { canonicalPolicyRoot = realpathSync.native(plan.root.path); }
      catch { throw new BrokerError("POLICY_DENIED", "Filesystem volume root could not be canonicalized"); }
      if (volume.rootPath !== canonicalPolicyRoot || !volume.id.startsWith(`dev:${root.device}:`)) {
        throw new BrokerError("POLICY_DENIED", "Filesystem volume identity changed during authorization");
      }
      this.assertPlanVolumeStable(plan);
      if (!volumes.has(volume.id)) volumes.set(volume.id, volume);
      pending.push({ plan: { ...plan, requestedPath: root.path }, depth: 0 });
    }

    const addWarning = (warning: string): void => {
      if (!warnings.includes(warning) && warnings.length < 32) warnings.push(warning);
    };
    let traversalStopped = false;
    const budgetExpired = (): boolean => {
      if (Date.now() <= deadlineMs) return false;
      truncated = true;
      traversalStopped = true;
      addWarning("Storage traversal stopped at its time budget; results are partial. Pass narrower roots or a lower max_depth");
      return true;
    };
    while (pending.length > 0 && !traversalStopped) {
      const current = pending.shift()!;
      let cursor: string | undefined;
      while (!traversalStopped) {
        if (budgetExpired()) break;
        const listing = this.listPlanned(current.plan, cursor, 500, true);
        if (visitedDirectories.has(listing.path) && cursor === undefined) break;
        if (!visitedDirectories.has(listing.path)) {
          visitedDirectories.add(listing.path);
          visitedDirectoriesCount += 1;
          if (visitedDirectoriesCount > MAX_STORAGE_DIRECTORIES) {
            truncated = true;
            traversalStopped = true;
            addWarning("Storage traversal exceeded the fixed directory budget");
            break;
          }
        }
        for (const entry of listing.entries) {
          visitedEntries += 1;
          if (visitedEntries % 64 === 0 && budgetExpired()) break;
          if (visitedEntries > MAX_STORAGE_ENTRIES) {
            truncated = true;
            traversalStopped = true;
            addWarning("Storage traversal exceeded the fixed entry budget");
            break;
          }
          const childPath = join(listing.path, entry.name);
          if (!isAbsolute(childPath) || childPath.length > 4096) {
            truncated = true;
            traversalStopped = true;
            addWarning("Storage traversal encountered a path outside the contract limit");
            break;
          }
          if (entry.type === "directory" && isPrivacyGatedProviderFolder(childPath)) {
            // Opening File Provider domains can block on a macOS privacy prompt, parking the worker past its deadline.
            typeByPath.set(childPath, "directory");
            parentByPath.set(childPath, listing.path);
            sizeByPath.set(childPath, entry.sizeBytes);
            addWarning("Skipped macOS cloud-provider folder Library/CloudStorage: reading File Provider data can block on a macOS privacy prompt; pass a specific folder in roots to analyze it");
            continue;
          }
          const childPlan = { ...current.plan, requestedPath: childPath };
          let child: SafePathMetadata;
          try {
            child = this.statPlanned(childPlan, false);
          } catch {
            addWarning("Some storage entries could not be verified during traversal");
            continue;
          }
          if (child.isSymlink || child.type === "symlink") continue;
          if (child.type === "directory") {
            typeByPath.set(child.path, "directory");
            parentByPath.set(child.path, listing.path);
            sizeByPath.set(child.path, child.sizeBytes);
            if (current.depth >= maxDepth) {
              truncated = true;
              addWarning("Storage traversal was truncated at max_depth");
              continue;
            }
            pending.push({ plan: childPlan, depth: current.depth + 1 });
          } else {
            const consumerType = child.type === "file" ? "file" : "other";
            typeByPath.set(child.path, consumerType);
            parentByPath.set(child.path, listing.path);
            sizeByPath.set(child.path, child.sizeBytes);
          }
        }
        if (traversalStopped || listing.nextCursor === null) break;
        cursor = listing.nextCursor;
      }
    }

    if (truncated) addWarning("Consumer sizes cover only the entries visited before truncation and are lower bounds of real usage");
    const aggregateSizes = new Map(sizeByPath);
    const pathsByDepth = [...parentByPath.keys()].sort((left, right) => right.length - left.length || right.localeCompare(left));
    for (const path of pathsByDepth) {
      const parent = parentByPath.get(path);
      if (parent === undefined || !typeByPath.has(parent)) continue;
      const currentSize = aggregateSizes.get(parent) ?? 0;
      const childSize = aggregateSizes.get(path) ?? 0;
      aggregateSizes.set(parent, Math.min(Math.max(currentSize, currentSize + childSize), 100_000_000_000_000));
    }
    const consumers = [...typeByPath.entries()]
      .filter(([path]) => !analyzedRoots.includes(path))
      .map(([path, type]) => ({ path, type, sizeBytes: aggregateSizes.get(path) ?? 0 }))
      .sort((left, right) => right.sizeBytes - left.sizeBytes || left.path.localeCompare(right.path))
      .slice(0, topN);
    return {
      volumes: [...volumes.values()]
        .sort((left, right) => left.id.localeCompare(right.id))
        .map(({ id, name, mountPath, totalBytes, availableBytes, usedBytes }) => ({
          id,
          name,
          mountPath,
          totalBytes,
          availableBytes,
          usedBytes
        })),
      consumers,
      analyzedRoots,
      warnings,
      truncated
    };
  }

  private traverseMetadata<T>(
    plans: readonly FilesystemPathPlan[],
    maxResults: number,
    select: (entry: SafeFileMatch, plan: FilesystemPathPlan) => T | readonly T[] | undefined,
    keyOf?: (value: T) => string,
    shouldStop?: () => boolean,
    tolerateUnreadableDirectories = false
  ): { roots: string[]; matches: T[]; truncated: boolean } {
    if (plans.length < 1 || plans.length > 32) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem search requires between 1 and 32 roots");
    }
    if (!Number.isSafeInteger(maxResults) || maxResults < 1 || maxResults > 1000) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem search result limit is outside the supported range");
    }
    const roots: string[] = [];
    for (const plan of plans) {
      const root = this.statPlanned(plan, false);
      if (root.type !== "directory") {
        throw new BrokerError("PRECONDITION_FAILED", "Filesystem search roots must be directories");
      }
      if (!roots.includes(root.path)) roots.push(root.path);
    }

    const matches: T[] = [];
    const matchKeys = new Set<string>();
    const visitedDirectories = new Set<string>();
    const pending: Array<{ plan: FilesystemPathPlan; depth: number }> = plans.map((plan) => ({ plan, depth: 0 }));
    let visitedEntries = 0;
    let truncated = false;
    while (pending.length > 0 && !truncated) {
      const current = pending.shift()!;
      let cursor: string | undefined;
      while (!truncated) {
        let listing: SafeDirectoryListing;
        try {
          listing = this.listPlanned(current.plan, cursor, 500, false);
        } catch (error) {
          // A whole-tree scan must not die on one unreadable directory; report it as a partial result.
          if (!tolerateUnreadableDirectories || !(error instanceof BrokerError) || error.errorClass !== "POLICY_DENIED") throw error;
          truncated = true;
          break;
        }
        if (!visitedDirectories.has(listing.path)) visitedDirectories.add(listing.path);
        else if (cursor === undefined) break;
        for (const entry of listing.entries) {
          visitedEntries += 1;
          if (visitedEntries > MAX_SEARCH_ENTRIES) {
            truncated = true;
            break;
          }
          const childPath = join(listing.path, entry.name);
          if (!isAbsolute(childPath) || childPath.length > 4096) {
            truncated = true;
            break;
          }
          const candidate: SafeFileMatch = {
            path: childPath,
            type: entry.type,
            sizeBytes: entry.sizeBytes,
            modifiedAt: entry.modifiedAt
          };
          const childPlan = { ...current.plan, requestedPath: childPath };
          const selected = select(candidate, childPlan);
          if (selected !== undefined) {
            const selectedValues = Array.isArray(selected) ? selected : [selected];
            for (const value of selectedValues) {
              const key = keyOf ? keyOf(value) : `${childPath}:${matches.length}`;
              if (matchKeys.has(key)) continue;
              matchKeys.add(key);
              matches.push(value);
              if (matches.length >= maxResults) {
                truncated = true;
                break;
              }
            }
          }
          if (truncated || shouldStop?.()) {
            truncated = true;
            break;
          }
          if (entry.type === "directory") {
            if (isPrivacyGatedProviderFolder(childPath)) {
              // Opening File Provider domains can block on a macOS privacy prompt; never descend into them.
              truncated = true;
              continue;
            }
            if (current.depth >= MAX_SEARCH_DEPTH) {
              truncated = true;
              break;
            }
            pending.push({ plan: childPlan, depth: current.depth + 1 });
          }
        }
        if (truncated || listing.nextCursor === null) break;
        cursor = listing.nextCursor;
      }
    }
    if (roots.length === 0) throw new BrokerError("EXECUTION_FAILED", "Filesystem search returned no root identity");
    return { roots, matches, truncated };
  }

  statPlanned(plan: FilesystemPathPlan, followSymlink = true): SafePathMetadata {
    this.assertPlanVolumeStable(plan);
    let metadata: NativePathMetadata;
    try {
      metadata = parseNativeMetadata(this.native.statPathWithinRoot(plan.root.path, plan.requestedPath, followSymlink));
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem target escaped its authorized root or volume");
    }
    this.assertPlanVolumeStable(plan);
    const resolvedRelative = relative(metadata.rootPath, metadata.path);
    if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative)) {
      throw new BrokerError("POLICY_DENIED", "Filesystem target escaped its authorized root or volume");
    }
    if (plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem path is inside a denied zone", false, "DENIED_ZONE");
    }
    if (!Number.isSafeInteger(metadata.sizeBytes) || metadata.sizeBytes < 0 || metadata.sizeBytes > 1_000_000_000_000) {
      throw new BrokerError("OUTPUT_LIMIT", "Filesystem metadata exceeds the contract limit");
    }
    return {
      rootId: plan.rootId,
      path: metadata.path,
      type: metadata.type,
      sizeBytes: metadata.sizeBytes,
      modifiedAt: Number.isFinite(metadata.modifiedAtMs) ? new Date(metadata.modifiedAtMs).toISOString() : null,
      mode: metadata.mode,
      isSymlink: metadata.isSymlink,
      device: metadata.device,
      inode: metadata.inode
    };
  }

  writePlanned(
    plan: FilesystemPathPlan,
    content: Buffer,
    expectedSha256: string | undefined,
    createOnly: boolean,
    temporaryName: string,
    expectedIdentity?: FilesystemIdentityPrecondition,
    beforeMutation?: () => void,
    /** What a replaced file keeps. "none" gives every written file mode 0600, which private configuration relies on. */
    keep: "none" | "owner_execute" | "permissions" = "none"
  ): {
    path: string;
    bytesWritten: number;
    sha256: string;
    created: boolean;
    expectedSha256: string | null;
    expectedMatched: boolean;
    device: string;
    inode: string;
  } {
    if (this.native.nativeCanonicalWriteAuthorizationVersion !== 1) {
      throw new BrokerError("POLICY_DENIED", "Filesystem canonical write authorization is unavailable");
    }
    if (keep === "owner_execute" && this.native.nativeSourceExecutablePreservationVersion !== 1) {
      throw new BrokerError("POLICY_DENIED", "Source executable preservation is unavailable");
    }
    if (keep === "permissions" && this.native.nativeFilePermissionPreservationVersion !== 1) {
      throw new BrokerError("POLICY_DENIED", "File permission preservation is unavailable; rebuild the native adapter");
    }
    assertSourceWritePathAllowed(plan.requestedPath);
    assertContentDoesNotContainSecrets(content);
    let existing: SafePathMetadata | undefined;
    try {
      existing = this.statPlanned(plan, false);
    } catch {
      existing = undefined;
    }
    if (existing && existing.type !== "file") {
      throw new BrokerError("POLICY_DENIED", "Filesystem write target must be a regular file or absent");
    }
    if (expectedIdentity !== undefined) {
      if (!/^\d+$/u.test(expectedIdentity.device) || !/^\d+$/u.test(expectedIdentity.inode)) {
        throw new BrokerError("PRECONDITION_FAILED", "Filesystem write identity precondition is malformed");
      }
      if (expectedIdentity.present !== (existing !== undefined) ||
          (expectedIdentity.present && (existing?.device !== expectedIdentity.device || existing.inode !== expectedIdentity.inode))) {
        throw new BrokerError("PRECONDITION_FAILED", "Filesystem write target identity precondition failed");
      }
    }
    if (existing && createOnly) throw new BrokerError("PRECONDITION_FAILED", "Filesystem write create-only precondition failed");
    let expectedMatched = true;
    if (expectedSha256 !== undefined) {
      if (!existing) throw new BrokerError("PRECONDITION_FAILED", "Filesystem write expected hash requires an existing file");
      const prior = this.readPlanned(plan, 0, 1_048_576);
      const priorDigest = createHash("sha256").update(prior.content).digest("hex");
      expectedMatched = priorDigest === expectedSha256.toLowerCase();
      if (!expectedMatched) throw new BrokerError("PRECONDITION_FAILED", "Filesystem write expected hash did not match");
    }
    this.assertPlanVolumeStable(plan);
    beforeMutation?.();
    let nativeWrite: unknown;
    try {
      nativeWrite = this.native.writeFileAtomicWithinRoot(
        plan.root.path,
        plan.requestedPath,
        content,
        createOnly,
        expectedIdentity?.present ?? (existing !== undefined),
        expectedIdentity?.device ?? existing?.device ?? "0",
        expectedIdentity?.inode ?? existing?.inode ?? "0",
        temporaryName,
        (canonicalPath) => {
          assertSourceWritePathAllowed(canonicalPath);
          const canonicalRelative = relative(plan.rootIdentity.rootPath, canonicalPath);
          if (!isContained(plan.rootIdentity.rootPath, canonicalPath) ||
              plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, canonicalRelative))) {
            throw new BrokerError("POLICY_DENIED", "Filesystem write target is inside a denied zone", false, "DENIED_ZONE");
          }
        },
        ...(keep === "none" ? [] : [keep === "owner_execute", keep === "permissions"])
      );
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem write target escaped its authorized root or changed during the write");
    }
    this.assertPlanVolumeStable(plan);
    const write = parseNativeWrite(nativeWrite);
    const resolvedRelative = relative(write.rootPath, write.path);
    if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative) ||
        plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem write result escaped its authorized root or deny zone");
    }
    assertContentPathAllowed(write.path);
    assertSourceWritePathAllowed(write.path);
    if (write.bytesWritten !== content.length) {
      throw new BrokerError("VERIFICATION_FAILED", "Filesystem write byte count did not match the request");
    }
    const readbackDigest = createHash("sha256").update(write.readback).digest("hex");
    const contentDigest = createHash("sha256").update(content).digest("hex");
    if (readbackDigest !== contentDigest || readbackDigest !== write.sha256) {
      throw new BrokerError("VERIFICATION_FAILED", "Filesystem write readback hash did not match");
    }
    return {
      path: write.path,
      bytesWritten: write.bytesWritten,
      sha256: readbackDigest,
      created: write.created,
      expectedSha256: expectedSha256?.toLowerCase() ?? null,
      expectedMatched,
      device: write.device,
      inode: write.inode
    };
  }

  /**
   * Inspect only the durable postcondition of an unresolved write. This does
   * not change Job state: a matching file can still have been produced by an
   * external actor during the crash window, so the Broker must not infer that
   * its own mutation completed.
   */
  verifyWritePostcondition(
    plan: FilesystemPathPlan,
    desiredSha256: string,
    expectedBytes: number
  ): SafeWritePostcondition {
    if (!/^[a-f0-9]{64}$/u.test(desiredSha256) || !Number.isSafeInteger(expectedBytes) || expectedBytes < 0 || expectedBytes > 1_048_576) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem write postcondition is malformed");
    }
    let metadata: SafePathMetadata;
    try {
      metadata = this.statPlanned(plan, false);
    } catch {
      return { status: "unavailable", path: null, bytes: null, device: null, inode: null };
    }
    if (metadata.type !== "file" || metadata.isSymlink) {
      return { status: "unavailable", path: metadata.path, bytes: metadata.sizeBytes, device: metadata.device, inode: metadata.inode };
    }
    let hash: SafeFileHash;
    try {
      hash = this.hashPlanned(plan, "sha256");
    } catch {
      return { status: "unavailable", path: metadata.path, bytes: metadata.sizeBytes, device: metadata.device, inode: metadata.inode };
    }
    const status = hash.sizeBytes === expectedBytes && hash.digest === desiredSha256 ? "matches" : "mismatch";
    return { status, path: hash.path, bytes: hash.sizeBytes, device: hash.device, inode: hash.inode };
  }

  unlinkPlanned(
    plan: FilesystemPathPlan,
    expectedIdentity: FilesystemIdentityPrecondition,
    beforeMutation?: () => void
  ): { path: string; removed: boolean; device: string; inode: string } {
    assertContentPathAllowed(plan.requestedPath);
    if (!/^\d+$/u.test(expectedIdentity.device) || !/^\d+$/u.test(expectedIdentity.inode)) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem unlink identity precondition is malformed");
    }
    this.assertPlanVolumeStable(plan);
    beforeMutation?.();
    let nativeUnlink: unknown;
    try {
      nativeUnlink = this.native.unlinkFileWithinRoot(
        plan.root.path,
        plan.requestedPath,
        expectedIdentity.present,
        expectedIdentity.device,
        expectedIdentity.inode
      );
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem unlink target escaped its authorized root or changed during deletion");
    }
    this.assertPlanVolumeStable(plan);
    const unlink = parseNativeUnlink(nativeUnlink);
    const resolvedRelative = relative(unlink.rootPath, unlink.path);
    if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative) ||
        plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem unlink result escaped its authorized root or deny zone");
    }
    if (unlink.removed !== expectedIdentity.present) {
      throw new BrokerError("VERIFICATION_FAILED", "Filesystem unlink postcondition did not match the request");
    }
    return unlink;
  }

  /**
   * Explicitly complete one stale native unlink quarantine. Recovery is never
   * automatic: the caller must provide the original target identity and a
   * bounded minimum quarantine age. Ambiguous or recent artifacts remain
   * untouched for operator review.
   */
  recoverUnlinkOrphan(
    plan: FilesystemPathPlan,
    expectedIdentity: FilesystemIdentityPrecondition,
    minAgeMs = 60_000
  ): UnlinkRecoveryResult {
    assertContentPathAllowed(plan.requestedPath);
    if (!expectedIdentity.present || !/^\d+$/u.test(expectedIdentity.device) || !/^\d+$/u.test(expectedIdentity.inode)) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem unlink recovery requires a present identity precondition");
    }
    if (!Number.isSafeInteger(minAgeMs) || minAgeMs < MIN_UNLINK_RECOVERY_AGE_MS || minAgeMs > MAX_UNLINK_RECOVERY_AGE_MS) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem unlink recovery age is malformed");
    }
    this.assertPlanVolumeStable(plan);
    let nativeRecovery: unknown;
    try {
      nativeRecovery = this.native.recoverUnlinkFileWithinRoot(
        plan.root.path,
        plan.requestedPath,
        expectedIdentity.device,
        expectedIdentity.inode,
        minAgeMs
      );
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem unlink recovery target escaped its authorized root or changed during recovery");
    }
    this.assertPlanVolumeStable(plan);
    const recovery = parseNativeUnlinkRecovery(nativeRecovery);
    const resolvedRelative = relative(recovery.rootPath, recovery.path);
    if (resolvedRelative.startsWith(`..${sep}`) || resolvedRelative === ".." || isAbsolute(resolvedRelative) ||
        plan.root.denyRelativePaths.some((denied) => isRelativeContained(denied, resolvedRelative))) {
      throw new BrokerError("POLICY_DENIED", "Filesystem unlink recovery result escaped its authorized root or deny zone");
    }
    if (recovery.status === "recovered" && (recovery.device !== expectedIdentity.device || recovery.inode !== expectedIdentity.inode)) {
      throw new BrokerError("VERIFICATION_FAILED", "Filesystem unlink recovery identity did not match the request");
    }
    if (recovery.quarantinePath !== null) {
      const quarantineRelative = relative(dirname(recovery.path), recovery.quarantinePath);
      if (quarantineRelative.startsWith(`..${sep}`) || quarantineRelative === ".." || isAbsolute(quarantineRelative) ||
          quarantineRelative.includes(sep)) {
        throw new BrokerError("POLICY_DENIED", "Filesystem unlink recovery artifact escaped its target directory");
      }
    }
    return recovery;
  }

  /**
   * Remove one Broker-recorded write temporary, never a directory prefix.
   * The first no-op unlink distinguishes a missing artifact without treating
   * arbitrary stat failures as absence. If the artifact exists, its current
   * descriptor identity must match the immediately-following unlink.
   */
  cleanupWriteTemporary(
    plan: FilesystemPathPlan,
    temporaryName: string,
    onIdentity?: (metadata: SafePathMetadata) => void
  ): TemporaryWriteCleanupResult {
    if (!TEMPORARY_WRITE_NAME_PATTERN.test(temporaryName)) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem temporary name is malformed");
    }
    const parentPath = dirname(plan.requestedPath);
    const temporaryPath = join(parentPath, temporaryName);
    if (resolve(temporaryPath) !== temporaryPath || dirname(temporaryPath) !== parentPath) {
      throw new BrokerError("PRECONDITION_FAILED", "Filesystem temporary path is malformed");
    }
    const temporaryPlan = this.planPath(temporaryPath, "write");
    try {
      const absent = this.unlinkPlanned(temporaryPlan, { present: false, device: "0", inode: "0" });
      if (!absent.removed) {
        return { status: "absent", path: temporaryPlan.requestedPath, device: null, inode: null };
      }
    } catch {
      // A present artifact fails the expected-absent precondition. Inspect it
      // below; policy or parent-identity failures still fail closed there.
    }
    let metadata: SafePathMetadata;
    try {
      metadata = this.statPlanned(temporaryPlan, false);
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem temporary artifact could not be inspected safely");
    }
    if (metadata.type !== "file" || metadata.isSymlink) {
      throw new BrokerError("POLICY_DENIED", "Filesystem temporary artifact is not a regular non-symlink file");
    }
    onIdentity?.(metadata);
    const removed = this.unlinkPlanned(temporaryPlan, {
      present: true,
      device: metadata.device,
      inode: metadata.inode
    });
    if (!removed.removed) {
      throw new BrokerError("VERIFICATION_FAILED", "Filesystem temporary cleanup did not remove the recorded artifact");
    }
    return { status: "removed", path: removed.path, device: removed.device, inode: removed.inode };
  }

  private assertPlanVolumeStable(plan: FilesystemPathPlan): void {
    let volume: NativeStorageVolume;
    try {
      volume = parseNativeStorageVolume(this.native.statStorageVolumeWithinRoot(plan.root.path));
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem root volume identity could not be verified");
    }
    if (volume.rootPath !== plan.rootIdentity.rootPath || volume.id !== plan.rootIdentity.id) {
      throw new BrokerError("POLICY_DENIED", "Filesystem root volume identity changed during authorization");
    }
    let rootMetadata: NativePathMetadata;
    try {
      rootMetadata = parseNativeMetadata(this.native.statPathWithinRoot(plan.root.path, plan.root.path, false));
    } catch {
      throw new BrokerError("POLICY_DENIED", "Filesystem root identity could not be verified");
    }
    if (
        rootMetadata.type !== "directory" || rootMetadata.isSymlink ||
        rootMetadata.path !== rootMetadata.rootPath || rootMetadata.path !== plan.rootIdentity.rootPath ||
        rootMetadata.device !== plan.rootIdentity.device || rootMetadata.inode !== plan.rootIdentity.inode) {
      throw new BrokerError("POLICY_DENIED", "Filesystem root identity changed during authorization");
    }
  }
}

function parseNativeRead(value: unknown): { rootPath: string; path: string; content: Buffer; sizeBytes: number; truncated: boolean; device: string; inode: string } {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, ["rootPath", "path", "content", "sizeBytes", "truncated", "device", "inode"])) throw new Error("Malformed native read");
  const record = value as Record<string, unknown>;
  if (typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
      typeof record.path !== "string" || !isAbsolute(record.path) || !Buffer.isBuffer(record.content) ||
      !Number.isSafeInteger(record.sizeBytes) || (record.sizeBytes as number) < 0 || (record.sizeBytes as number) > 1_000_000_000 ||
      typeof record.truncated !== "boolean" || typeof record.device !== "string" || !/^\d+$/u.test(record.device) ||
      typeof record.inode !== "string" || !/^\d+$/u.test(record.inode)) throw new Error("Malformed native read");
  return {
    rootPath: record.rootPath,
    path: record.path,
    content: Buffer.from(record.content),
    sizeBytes: record.sizeBytes as number,
    truncated: record.truncated,
    device: record.device,
    inode: record.inode
  };
}

function parseNativeHash(value: unknown): {
  rootPath: string;
  path: string;
  algorithm: "sha256" | "sha512";
  digest: string;
  sizeBytes: number;
  device: string;
  inode: string;
} {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, ["rootPath", "path", "algorithm", "digest", "sizeBytes", "device", "inode"])) throw new Error("Malformed native hash");
  const record = value as Record<string, unknown>;
  if (typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
      typeof record.path !== "string" || !isAbsolute(record.path) ||
      (record.algorithm !== "sha256" && record.algorithm !== "sha512") ||
      typeof record.digest !== "string" ||
      !((record.algorithm === "sha256" && /^[a-f0-9]{64}$/u.test(record.digest)) ||
        (record.algorithm === "sha512" && /^[a-f0-9]{128}$/u.test(record.digest))) ||
      !Number.isSafeInteger(record.sizeBytes) || (record.sizeBytes as number) < 0 || (record.sizeBytes as number) > 1_000_000_000 ||
      typeof record.device !== "string" || !/^\d+$/u.test(record.device) ||
      typeof record.inode !== "string" || !/^\d+$/u.test(record.inode)) {
    throw new Error("Malformed native hash");
  }
  return {
    rootPath: record.rootPath,
    path: record.path,
    algorithm: record.algorithm as "sha256" | "sha512",
    digest: record.digest,
    sizeBytes: record.sizeBytes as number,
    device: record.device,
    inode: record.inode
  };
}

function parseNativeDirectoryListing(value: unknown): {
  rootPath: string;
  path: string;
  entries: SafeDirectoryEntry[];
  nextCursor: string | null;
} {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, ["rootPath", "path", "entries", "nextCursor"])) throw new Error("Malformed native directory listing");
  const record = value as Record<string, unknown>;
  if (typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
      typeof record.path !== "string" || !isAbsolute(record.path) ||
      !isDenseNativeArray(record.entries, 501) ||
      (record.nextCursor !== null && typeof record.nextCursor !== "string")) {
    throw new Error("Malformed native directory listing");
  }
  const entries: SafeDirectoryEntry[] = [];
  for (const value of record.entries) {
    if (!isPlainDataRecord(value) || !hasExactNativeFields(value, ["name", "type", "sizeBytes", "modifiedAtMs", "hidden"])) throw new Error("Malformed native directory entry");
    const entry = value as Record<string, unknown>;
    if (typeof entry.name !== "string" || entry.name.length === 0 || entry.name.length > 1024 ||
        entry.name.includes("\0") || entry.name.includes("/") ||
        (entry.type !== "file" && entry.type !== "directory" && entry.type !== "symlink" && entry.type !== "other") ||
        !Number.isSafeInteger(entry.sizeBytes) || (entry.sizeBytes as number) < 0 || (entry.sizeBytes as number) > 1_000_000_000_000 ||
        typeof entry.modifiedAtMs !== "number" || !Number.isFinite(entry.modifiedAtMs) ||
        typeof entry.hidden !== "boolean") {
      throw new Error("Malformed native directory entry");
    }
    entries.push({
      name: entry.name,
      type: entry.type,
      sizeBytes: entry.sizeBytes as number,
      modifiedAt: new Date(entry.modifiedAtMs).toISOString(),
      hidden: entry.hidden
    });
  }
  return {
    rootPath: record.rootPath,
    path: record.path,
    entries,
    nextCursor: record.nextCursor as string | null
  };
}

function parseNativeWrite(value: unknown): {
  rootPath: string;
  path: string;
  bytesWritten: number;
  sha256: string;
  created: boolean;
  device: string;
  inode: string;
  readback: Buffer;
} {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, ["rootPath", "path", "bytesWritten", "sha256", "created", "device", "inode", "readback"])) throw new Error("Malformed native write");
  const record = value as Record<string, unknown>;
  if (typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
      typeof record.path !== "string" || !isAbsolute(record.path) ||
      !Number.isSafeInteger(record.bytesWritten) || (record.bytesWritten as number) < 0 || (record.bytesWritten as number) > 1_048_576 ||
      typeof record.sha256 !== "string" || !/^[a-f0-9]{64}$/u.test(record.sha256) ||
      typeof record.created !== "boolean" || typeof record.device !== "string" || !/^\d+$/u.test(record.device) ||
      typeof record.inode !== "string" || !/^\d+$/u.test(record.inode) || !Buffer.isBuffer(record.readback)) {
    throw new Error("Malformed native write");
  }
  return {
    rootPath: record.rootPath,
    path: record.path,
    bytesWritten: record.bytesWritten as number,
    sha256: record.sha256,
    created: record.created,
    device: record.device,
    inode: record.inode,
    readback: Buffer.from(record.readback)
  };
}

function parseNativeUnlink(value: unknown): {
  rootPath: string;
  path: string;
  removed: boolean;
  device: string;
  inode: string;
} {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, ["rootPath", "path", "removed", "device", "inode"])) throw new Error("Malformed native unlink");
  const record = value as Record<string, unknown>;
  if (typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
      typeof record.path !== "string" || !isAbsolute(record.path) ||
      typeof record.removed !== "boolean" ||
      typeof record.device !== "string" || !/^\d+$/u.test(record.device) ||
      typeof record.inode !== "string" || !/^\d+$/u.test(record.inode)) {
    throw new Error("Malformed native unlink");
  }
  return {
    rootPath: record.rootPath,
    path: record.path,
    removed: record.removed,
    device: record.device,
    inode: record.inode
  };
}

function parseNativeUnlinkRecovery(value: unknown): UnlinkRecoveryResult {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, ["rootPath", "path", "status", "quarantinePath", "device", "inode"])) {
    throw new Error("Malformed native unlink recovery");
  }
  const record = value as Record<string, unknown>;
  if (typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
      typeof record.path !== "string" || !isAbsolute(record.path) ||
      (record.status !== "recovered" && record.status !== "absent" && record.status !== "not_stale" && record.status !== "ambiguous") ||
      (record.quarantinePath !== null && (typeof record.quarantinePath !== "string" || !isAbsolute(record.quarantinePath))) ||
      typeof record.device !== "string" || !/^\d+$/u.test(record.device) ||
      typeof record.inode !== "string" || !/^\d+$/u.test(record.inode)) {
    throw new Error("Malformed native unlink recovery");
  }
  return {
    status: record.status as UnlinkRecoveryResult["status"],
    rootPath: record.rootPath,
    path: record.path,
    quarantinePath: record.quarantinePath as string | null,
    device: record.device,
    inode: record.inode
  };
}

function hasExactNativeFields(value: Record<string, unknown>, required: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === required.length && required.every((key) => Object.prototype.hasOwnProperty.call(value, key));
}

function isDenseNativeArray(value: unknown, maxLength: number): value is readonly unknown[] {
  if (!Array.isArray(value) || value.length > maxLength || Object.getOwnPropertySymbols(value).length > 0 ||
      Object.keys(value).length !== value.length || Object.getOwnPropertyNames(value).length !== value.length + 1) return false;
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !("value" in descriptor)) return false;
  }
  return true;
}

function normalizeRelative(path: string): string {
  if (path.length === 0 || path.includes("\0") || isAbsolute(path) || resolve("/", path) !== `/${path}`) {
    throw new Error("Denied filesystem path must be a normalized relative path");
  }
  return path;
}

/**
 * Authorization roots and plans cross asynchronous worker boundaries. Keep
 * the complete snapshot immutable so a caller cannot swap a target, policy,
 * or captured volume identity after authorization but before execution.
 */
function freezeFilesystemSnapshot<T>(value: T): T {
  const seen = new Set<object>();
  const freeze = (candidate: unknown): void => {
    if (candidate === null || typeof candidate !== "object" || seen.has(candidate)) return;
    seen.add(candidate);
    if (Array.isArray(candidate)) {
      for (const item of candidate) freeze(item);
    } else {
      for (const child of Object.values(candidate)) freeze(child);
    }
    Object.freeze(candidate);
  };
  freeze(value);
  return value;
}

function xcodeBundleMarker(entry: SafeDirectoryEntry): string | undefined {
  if (entry.type !== "directory") return undefined;
  return XCODE_BUNDLE_SUFFIXES.find(suffix => entry.name.length > suffix.length && entry.name.endsWith(suffix));
}

export function normalizeProjectTypes(types: readonly string[]): string[] {
  if (!Array.isArray(types) || types.length > 32) {
    throw new BrokerError("PRECONDITION_FAILED", "Project types must contain at most 32 values");
  }
  const normalized = new Set<string>();
  for (const type of types) {
    if (typeof type !== "string" || type.length < 1 || type.length > 64 || type.includes("\0")) {
      throw new BrokerError("PRECONDITION_FAILED", "Project type is malformed");
    }
    const value = type.normalize("NFKC").toLocaleLowerCase("en-US");
    if (!Object.hasOwn(PROJECT_MARKERS, value)) throw new BrokerError("PRECONDITION_FAILED", "Project type is unsupported");
    normalized.add(value);
  }
  return [...normalized].sort();
}

function addProjectLanguage(languages: Set<string>, name: string, type: SafeDirectoryEntry["type"]): void {
  if (type === "directory" && !PROJECT_SUMMARY_MANIFESTS.has(name)) return;
  const lowerName = name.normalize("NFKC").toLocaleLowerCase("en-US");
  const extension = lowerName.includes(".") ? lowerName.slice(lowerName.lastIndexOf(".")) : "";
  const language = lowerName === "package.json" || [".js", ".jsx", ".mjs", ".cjs"].includes(extension)
    ? "javascript"
    : ["tsconfig.json", ".ts", ".tsx", ".mts", ".cts"].includes(lowerName) || [".ts", ".tsx", ".mts", ".cts"].includes(extension)
      ? "typescript"
      : ["pyproject.toml", "setup.py", "requirements.txt", "pipfile", ".py"].includes(lowerName) || extension === ".py"
        ? "python"
        : ["packages.swift", "package.swift", ".swift"].includes(lowerName) || extension === ".swift"
          ? "swift"
          : ["cargo.toml", ".rs"].includes(lowerName) || extension === ".rs"
            ? "rust"
            : ["go.mod", ".go"].includes(lowerName) || extension === ".go"
              ? "go"
              : ["gemfile", ".rb"].includes(lowerName) || extension === ".rb"
                ? "ruby"
                : ["pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", ".java", ".kt"].includes(lowerName) || [".java", ".kt"].includes(extension)
                  ? "jvm"
                  : ["dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"].includes(lowerName)
                    ? "docker"
                    : undefined;
  if (language !== undefined && languages.size < 64) languages.add(language);
}

function compileSearchGlob(glob: string | undefined): RegExp | undefined {
  if (glob === undefined) return undefined;
  if (glob.length < 1 || glob.length > 256 || glob.includes("\0")) {
    throw new BrokerError("PRECONDITION_FAILED", "glob is malformed");
  }
  let pattern = "^";
  for (const character of glob) {
    if (character === "*") pattern += ".*";
    else if (character === "?") pattern += ".";
    else pattern += character.replace(/[\\^$+?.()|[\]{}]/gu, "\\$&");
  }
  try {
    return new RegExp(`${pattern}$`, "u");
  } catch {
    throw new BrokerError("PRECONDITION_FAILED", "glob is malformed");
  }
}

function sanitizeSearchSnippet(value: string): string {
  return value
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/gu, "�")
    .slice(0, 2_000);
}

/** macOS File Provider domain roots (Google Drive, OneDrive, iCloud Drive) live directly under Library/CloudStorage. */
function isPrivacyGatedProviderFolder(path: string): boolean {
  return /\/Library\/CloudStorage$/u.test(path);
}

function isContained(root: string, target: string): boolean {
  return target === root || target.startsWith(root.endsWith(sep) ? root : `${root}${sep}`);
}

function isRelativeContained(root: string, target: string): boolean {
  return target === root || target.startsWith(`${root}${sep}`);
}

function parseNativeMetadata(value: unknown): NativePathMetadata {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, [
    "rootPath", "path", "type", "sizeBytes", "modifiedAtMs", "mode", "isSymlink", "device", "inode"
  ])) throw new Error("Malformed native metadata");
  const record = value as Record<string, unknown>;
  const allowedTypes = new Set(["file", "directory", "symlink", "other"]);
  if (
    typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
    typeof record.path !== "string" || !isAbsolute(record.path) ||
    typeof record.type !== "string" || !allowedTypes.has(record.type) ||
    typeof record.sizeBytes !== "number" || typeof record.modifiedAtMs !== "number" ||
    typeof record.mode !== "string" || !/^[0-7]{4}$/u.test(record.mode) ||
    typeof record.isSymlink !== "boolean" ||
    typeof record.device !== "string" || !/^\d+$/u.test(record.device) ||
    typeof record.inode !== "string" || !/^\d+$/u.test(record.inode)
  ) throw new Error("Malformed native metadata");
  return {
    rootPath: record.rootPath,
    path: record.path,
    type: record.type as NativePathMetadata["type"],
    sizeBytes: record.sizeBytes,
    modifiedAtMs: record.modifiedAtMs,
    mode: record.mode,
    isSymlink: record.isSymlink,
    device: record.device,
    inode: record.inode
  };
}

function parseNativeStorageVolume(value: unknown): NativeStorageVolume {
  if (!isPlainDataRecord(value) || !hasExactNativeFields(value, [
    "rootPath", "id", "name", "mountPath", "totalBytes", "availableBytes", "usedBytes"
  ])) throw new Error("Malformed native storage volume");
  const record = value as Record<string, unknown>;
  if (typeof record.rootPath !== "string" || !isAbsolute(record.rootPath) ||
      typeof record.id !== "string" || !/^[A-Za-z0-9._:/-]{1,256}$/u.test(record.id) ||
      typeof record.name !== "string" || record.name.length < 1 || record.name.length > 256 || record.name.includes("\0") ||
      typeof record.mountPath !== "string" || !isAbsolute(record.mountPath) || record.mountPath.length > 4096 ||
      !Number.isSafeInteger(record.totalBytes) || (record.totalBytes as number) < 0 || (record.totalBytes as number) > 100_000_000_000_000 ||
      !Number.isSafeInteger(record.availableBytes) || (record.availableBytes as number) < 0 || (record.availableBytes as number) > 100_000_000_000_000 ||
      !Number.isSafeInteger(record.usedBytes) || (record.usedBytes as number) < 0 || (record.usedBytes as number) > 100_000_000_000_000 ||
      (record.availableBytes as number) > (record.totalBytes as number) || (record.usedBytes as number) > (record.totalBytes as number)) {
    throw new Error("Malformed native storage volume");
  }
  return {
    rootPath: record.rootPath,
    id: record.id,
    name: record.name,
    mountPath: record.mountPath,
    totalBytes: record.totalBytes as number,
    availableBytes: record.availableBytes as number,
    usedBytes: record.usedBytes as number
  };
}
