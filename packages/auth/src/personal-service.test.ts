import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { chmod, cp, copyFile, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { readFileSync } from "node:fs";
import { AuthStore } from "./store.js";
import { BrokerStore, PolicyBundleVerifier } from "@mac-operator/broker";
import { runAuthCli } from "./cli.js";
import { O1_SCOPES, O1_TOOLS, G1_SCOPES, G1_TOOLS, W1_READ_SCOPES, W1_SCOPES } from "./contracts.js";
import { assertO1Policy, assertG1Policy, assertW1Policy } from "./w1-policy.js";

const execFileAsync = promisify(execFile);

test("personal W1 provisioning signs a project-bound policy and attended approval issuer", async () => {
  if (process.platform !== "darwin" || process.getuid?.() === 0) return;
  const root = await realpath(await mkdtemp("/tmp/mac-w1-service-"));
  const project = await realpath(await mkdtemp(join(homedir(), ".mac-w1-project-")));
  const authDirectory = join(root, "auth");
  const tlsDirectory = join(root, "tls");
  const credentialsPath = join(root, "credentials.env");
  try {
    await mkdir(join(project, ".git"), { mode: 0o700 });
    await mkdir(tlsDirectory, { mode: 0o700 });
    await writeFile(credentialsPath, "MAC_OPERATOR_USERNAME=owner\nMAC_OPERATOR_PASSWORD=test-only-long-owner-passphrase\n", { mode: 0o600 });
    await initAuthForProject(project, ["init", "--dir", authDirectory, "--env-file", credentialsPath,
      "--redirect-uri", "https://client.example.test/callback", "--issuer", "https://mac.example.test/",
      "--grant-profile", "w1"]);
    await execFileAsync("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-keyout", join(tlsDirectory, "edge.key"), "-out", join(tlsDirectory, "edge.crt"), "-days", "1",
      "-subj", "/CN=mac.example.test", "-addext", "subjectAltName=DNS:mac.example.test",
      "-addext", "basicConstraints=critical,CA:TRUE"], { cwd: "/", timeout: 10_000, maxBuffer: 64 * 1024 });
    await chmod(join(tlsDirectory, "edge.key"), 0o600);
    await chmod(join(tlsDirectory, "edge.crt"), 0o600);
    await copyFile(join(tlsDirectory, "edge.crt"), join(tlsDirectory, "origin-ca.crt"));
    await chmod(join(tlsDirectory, "origin-ca.crt"), 0o600);
    const entrypoint = join(process.cwd(), "packages/auth/dist/personal-service.js");
    await execFileAsync(process.execPath, [entrypoint, "init", root, "abcdef0"], {
      cwd: process.cwd(), env: { ...process.env, MAC_OPERATOR_PROJECT_ROOT: project },
      timeout: 20_000, maxBuffer: 64 * 1024
    });
    await execFileAsync(process.execPath, [join(process.cwd(), "scripts/verify-personal-snapshot.mjs"), root], {
      cwd: process.cwd(), timeout: 10_000, maxBuffer: 64 * 1024
    });
    const personal = join(root, "personal");
    const verifier = await PolicyBundleVerifier.createFromKeyFile({
      schemaDirectory: join(process.cwd(), "schemas"), expectedKeyId: "personal-policy-1",
      publicKeyPath: join(personal, "policy-public.pem")
    });
    const policy = (await verifier.verifyFile(join(personal, "policy.json"))).policy;
    const auth = JSON.parse(await readFile(join(authDirectory, "auth-config.json"), "utf8")) as { principalId: string; issuerId: string };
    assert.doesNotThrow(() => assertW1Policy(policy, auth.principalId, auth.issuerId));
    assert.equal(policy.filesystemRoots.find(root => root.rootId === "owner-project")?.path, project);
    const edge = JSON.parse(await readFile(join(personal, "edge-service.json"), "utf8")) as { oauthScopes: string[]; requiredScopes: string[] };
    assert.deepEqual(edge.oauthScopes, [...W1_SCOPES]);
    assert.deepEqual(edge.requiredScopes, [...W1_READ_SCOPES]);
    const approval = JSON.parse(await readFile(join(personal, "approval-issuer.json"), "utf8")) as { enabled: boolean };
    assert.equal(approval.enabled, true);
    const keyConfig = JSON.parse(await readFile(join(personal, "approval-keys.json"), "utf8")) as {
      keys: { issuerId: string; allowUnattended: boolean }[]
    };
    assert.deepEqual(keyConfig.keys.map(key => key.allowUnattended), [false]);
    assert.notEqual(keyConfig.keys[0]?.issuerId, auth.principalId,
      "The browser approver must be distinct from the MCP requester");
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(project, { recursive: true, force: true });
  }
});

for (const profile of ["g1", "o1"] as const) test(`personal ${profile.toUpperCase()} provisioning binds its exact owner authority`, async () => {
  if (process.platform !== "darwin" || process.getuid?.() === 0) return;
  const root = await realpath(await mkdtemp("/tmp/mac-g1-service-"));
  const project = await realpath(await mkdtemp(join(homedir(), ".mac-g1-project-")));
  const authDirectory = join(root, "auth");
  const tlsDirectory = join(root, "tls");
  const credentialsPath = join(root, "credentials.env");
  try {
    await mkdir(join(project, ".git"), { mode: 0o700 });
    await mkdir(tlsDirectory, { mode: 0o700 });
    await writeFile(credentialsPath, "MAC_OPERATOR_USERNAME=owner\nMAC_OPERATOR_PASSWORD=test-only-long-owner-passphrase\n", { mode: 0o600 });
    await initAuthForProject(project, ["init", "--dir", authDirectory, "--env-file", credentialsPath,
      "--redirect-uri", "https://client.example.test/callback", "--issuer", "https://mac.example.test/",
      "--grant-profile", profile]);
    await execFileAsync("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-keyout", join(tlsDirectory, "edge.key"), "-out", join(tlsDirectory, "edge.crt"), "-days", "1",
      "-subj", "/CN=mac.example.test", "-addext", "subjectAltName=DNS:mac.example.test",
      "-addext", "basicConstraints=critical,CA:TRUE"], { cwd: "/", timeout: 10_000, maxBuffer: 64 * 1024 });
    await chmod(join(tlsDirectory, "edge.key"), 0o600);
    await chmod(join(tlsDirectory, "edge.crt"), 0o600);
    await copyFile(join(tlsDirectory, "edge.crt"), join(tlsDirectory, "origin-ca.crt"));
    await chmod(join(tlsDirectory, "origin-ca.crt"), 0o600);
    await execFileAsync(process.execPath, [join(process.cwd(), "packages/auth/dist/personal-service.js"), "init", root, "abcdef0"], {
      cwd: process.cwd(), env: { ...process.env, MAC_OPERATOR_PROJECT_ROOT: project },
      timeout: 20_000, maxBuffer: 64 * 1024
    });
    const personal = join(root, "personal");
    const verifier = await PolicyBundleVerifier.createFromKeyFile({ schemaDirectory: join(process.cwd(), "schemas"),
      expectedKeyId: "personal-policy-1", publicKeyPath: join(personal, "policy-public.pem") });
    const policy = (await verifier.verifyFile(join(personal, "policy.json"))).policy;
    const auth = JSON.parse(await readFile(join(authDirectory, "auth-config.json"), "utf8")) as { principalId: string; issuerId: string };
    assert.doesNotThrow(() => (profile === "o1" ? assertO1Policy : assertG1Policy)(policy, auth.principalId, auth.issuerId));
    assert.deepEqual([...policy.tools.values()].filter(tool => tool.enabled).map(tool => tool.tool).sort(), [...(profile === "o1" ? O1_TOOLS : G1_TOOLS)].sort());
    assert.equal(policy.tools.get("mac_task_run")?.enabled, false);
    assert.equal(policy.killSwitches.gui, false);
    const edge = JSON.parse(await readFile(join(personal, "edge-service.json"), "utf8")) as { oauthScopes: string[]; ipcTimeoutMs: number };
    assert.deepEqual(edge.oauthScopes, [...(profile === "o1" ? O1_SCOPES : G1_SCOPES)]);
    assert.equal(edge.ipcTimeoutMs, profile === "o1" ? 180_000 : 30_000);
    const keyConfig = JSON.parse(await readFile(join(personal, "approval-keys.json"), "utf8")) as {
      keys: { issuerId: string; allowUnattended: boolean }[]
    };
    assert.notEqual(keyConfig.keys[0]?.issuerId, auth.principalId,
      "The browser approver must be distinct from the MCP requester");
    assert.deepEqual(keyConfig.keys.map(key => key.allowUnattended), profile === "o1" ? [false, true] : [false]);
    const entrypoint = join(process.cwd(), "packages/auth/dist/personal-service.js");
    const store = new BrokerStore(join(personal, "broker.sqlite"), { runtimeFence: true,
      auditAnchor: { path: join(personal, "audit.anchor"), keySource: {
        keyId: "personal-audit-1", loadKey: () => readFileSync(join(personal, "audit.key"))
      } } });
    try {
      const now = Date.now();
      const requestId = "local-owner-browser-consent";
      const targetRef = "app_window:window:bundle:com.google.Chrome";
      store.admitRequest({ requestId, edgeId: "personal-edge", nonce: "browser-consent-nonce", nonceExpiresAtMs: now + 60000,
        principalId: auth.principalId, sessionId: "owner-session", tool: "mac_app_focus", policyVersion: policy.version,
        payloadDigest: "a".repeat(64), mutation: true, receivedAtMs: now });
      store.recordRequestDecision({ requestId, principalId: auth.principalId, tool: "mac_app_focus", eventType: "decision",
        decision: "allow", resultClass: "AUTHORIZED", targetRef, policyVersion: policy.version, evidence: {}, timestampMs: now });
      store.createApprovalPreview(requestId, { contractVersion: "0.1", targetKind: "app_window", targetRef,
        payloadDigest: "a".repeat(64), approvalClass: "trusted_gui", unattended: false }, now, now + 600000);
    } finally { store.close(); }
    await assert.rejects(execFileAsync(process.execPath, [entrypoint, "browser-access", root, "local-owner-browser-consent"], { timeout: 10000 }));
    await execFileAsync(process.execPath, [entrypoint, "browser-access", root, "local-owner-browser-consent", "--until-revoked"], { timeout: 10000 });
    const authStore = new AuthStore(authDirectory);
    try {
      assert.equal(authStore.browserGrants().length, 1);
      assert.equal(authStore.browserGrants()[0]?.principalId, auth.principalId);
      assert.equal(authStore.browserGrants()[0]?.revoked, false);
    } finally { authStore.close(); }
    if (profile === "g1") {
      await assert.rejects(execFileAsync(process.execPath, [entrypoint, "owner-terminal", root, "abcdef1"], { timeout: 10000 }));
      const copyRoot = await realpath(await mkdtemp("/tmp/mac-o1-copy-"));
      try {
        await cp(root, copyRoot, { recursive: true });
        const copiedPersonal = join(copyRoot, "personal");
        await execFileAsync(process.execPath, [entrypoint, "owner-terminal", copyRoot, "abcdef1", "--enable"], { timeout: 10000 });
        const upgraded = (await verifier.verifyFile(join(copiedPersonal, "policy.json"))).policy;
        assert.doesNotThrow(() => assertO1Policy(upgraded, auth.principalId, auth.issuerId));
        assert.equal(upgraded.version, "policy-2");
        assert.equal(JSON.parse(await readFile(join(copyRoot, "auth/auth-config.json"), "utf8")).grantProfile, "o1");
        const retained = new AuthStore(join(copyRoot, "auth"));
        try { assert.equal(retained.browserGrants().length, 1); assert.equal(retained.browserGrants()[0]?.policyVersion, upgraded.version); } finally { retained.close(); }
        const copiedEdge = JSON.parse(await readFile(join(copiedPersonal, "edge-service.json"), "utf8"));
        assert.equal(copiedEdge.dataRoot, copiedPersonal);
        assert.equal(copiedEdge.brokerSocketPath, join(copiedPersonal, "run/broker.sock"));
        assert.equal(copiedEdge.authenticationKeyPath, join(copiedPersonal, "edge.key"));
        const copiedIssuer = JSON.parse(await readFile(join(copiedPersonal, "approval-issuer.json"), "utf8"));
        assert.equal(copiedIssuer.keyConfigPath, join(copiedPersonal, "approval-keys.json"));
        assert.equal(copiedIssuer.socketPath, join(copiedPersonal, "run/approval.sock"));
        await execFileAsync(process.execPath, [join(process.cwd(), "scripts/verify-personal-snapshot.mjs"), copyRoot], { timeout: 10000 });
        assert.equal(JSON.parse(await readFile(join(authDirectory, "auth-config.json"), "utf8")).grantProfile, "g1");
      } finally { await rm(copyRoot, { recursive: true, force: true }); }
    }

  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(project, { recursive: true, force: true });
  }
});

async function initAuthForProject(project: string, argumentsValue: string[]): Promise<void> {
  const previous = process.env.MAC_OPERATOR_PROJECT_ROOT;
  process.env.MAC_OPERATOR_PROJECT_ROOT = project;
  try { await runAuthCli(argumentsValue); }
  finally {
    if (previous === undefined) delete process.env.MAC_OPERATOR_PROJECT_ROOT;
    else process.env.MAC_OPERATOR_PROJECT_ROOT = previous;
  }
}

for (const [name, profile, redirect, enabled] of [
  ["the Claude callback on r1", "r1", "https://claude.ai/api/mcp/auth_callback", true],
  ["another callback on r1", "r1", "https://client.example.test/callback", false],
  ["a look-alike callback on r1", "r1", "https://claude.ai/api/mcp/auth_callback2", false],
  ["the Claude callback on w1", "w1", "https://claude.ai/api/mcp/auth_callback", false],
  ["the Claude callback on o1", "o1", "https://claude.ai/api/mcp/auth_callback", true]
] as const) test(`personal provisioning ${enabled ? "enables" : "withholds"} legacy compatibility for ${name}`, async () => {
  if (process.platform !== "darwin" || process.getuid?.() === 0) return;
  const root = await realpath(await mkdtemp("/tmp/mac-cc-service-"));
  const project = await realpath(await mkdtemp(join(homedir(), ".mac-cc-project-")));
  const tlsDirectory = join(root, "tls");
  const credentialsPath = join(root, "credentials.env");
  try {
    await mkdir(join(project, ".git"), { mode: 0o700 });
    await mkdir(tlsDirectory, { mode: 0o700 });
    await writeFile(credentialsPath, "MAC_OPERATOR_USERNAME=owner\nMAC_OPERATOR_PASSWORD=test-only-long-owner-passphrase\n", { mode: 0o600 });
    await initAuthForProject(project, ["init", "--dir", join(root, "auth"), "--env-file", credentialsPath,
      "--redirect-uri", redirect, "--issuer", "https://mac.example.test/", "--grant-profile", profile]);
    await execFileAsync("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-keyout", join(tlsDirectory, "edge.key"), "-out", join(tlsDirectory, "edge.crt"), "-days", "1",
      "-subj", "/CN=mac.example.test", "-addext", "subjectAltName=DNS:mac.example.test",
      "-addext", "basicConstraints=critical,CA:TRUE"], { cwd: "/", timeout: 10_000, maxBuffer: 64 * 1024 });
    await chmod(join(tlsDirectory, "edge.key"), 0o600);
    await chmod(join(tlsDirectory, "edge.crt"), 0o600);
    await copyFile(join(tlsDirectory, "edge.crt"), join(tlsDirectory, "origin-ca.crt"));
    await chmod(join(tlsDirectory, "origin-ca.crt"), 0o600);
    await execFileAsync(process.execPath, [join(process.cwd(), "packages/auth/dist/personal-service.js"), "init", root, "abcdef0"], {
      cwd: process.cwd(), env: { ...process.env, MAC_OPERATOR_PROJECT_ROOT: project }, timeout: 20_000, maxBuffer: 64 * 1024
    });
    const edge = JSON.parse(await readFile(join(root, "personal/edge-service.json"), "utf8")) as
      { primaryLegacyCompatibility?: boolean; allowedOrigins: string[] };
    assert.equal(edge.primaryLegacyCompatibility, enabled ? true : undefined);
    assert.equal(edge.allowedOrigins.includes("claude.ai"), enabled);
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(project, { recursive: true, force: true });
  }
});
