import assert from "node:assert/strict";
import { promisify } from "node:util";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import https from "node:https";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import type { AuthInfo } from "@modelcontextprotocol/server";
import { O1_SCOPES, ownerTerminalOAuthContext, type BrokerResult } from "@mac-operator/contracts";
import { Client, StreamableHTTPClientTransport, type FetchLike } from "@modelcontextprotocol/client";
import { ToolContractRegistry } from "./contract-registry.js";
import { createHttpsMcpEdge, type HttpsMcpEdgeOptions } from "./https-edge.js";
import { createJwtAccessTokenVerifier } from "./jwt-verifier.js";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const contracts = await ToolContractRegistry.load(resolve(repositoryRoot, "tool-contracts"));

test("HTTPS Edge rejects malformed transport and policy configuration before startup", () => {
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    resourceServerUrl: new URL("http://edge.example.test/mcp")
  }), /must use HTTPS/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    allowedHosts: ["https://edge.example.test"]
  }), /Host allowlist contains an invalid hostname/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    allowedOrigins: ["https://client.example.test"]
  }), /Origin allowlist contains an invalid hostname/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    allowedHosts: ["other.example.test"]
  }), /include the public resource hostname/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    tlsCertificate: ""
  }), /TLS certificate and private key must not be empty/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    oauthIssuer: new URL("http://issuer.example.test")
  }), /OAuth issuer URL.*HTTPS/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    oauthMetadata: { ...baseOptions().oauthMetadata, issuer: "https://other-issuer.example.test" }
  }), /metadata issuer must match/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    oauthMetadata: { ...baseOptions().oauthMetadata, token_endpoint: "http://issuer.example.test/token" }
  }), /token endpoint.*HTTPS/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    requiredScopes: ["mac.control.read", "mac.control.read"]
  }), /required scopes are invalid/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    requiredScopes: ["mac.unknown.read"]
  }), /required scopes are invalid/u);
  assert.throws(() => createHttpsMcpEdge({ ...baseOptions(), legacyProtocol: "unknown" } as never), /Primary MCP endpoint/u);
});

test("HTTPS Edge normalizes case and rejects host-list syntax smuggling", () => {
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    allowedHosts: ["edge.example.test:443"]
  }), /Host allowlist contains an invalid hostname/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    allowedOrigins: ["client.example.test/path"]
  }), /Origin allowlist contains an invalid hostname/u);
  assert.throws(() => createHttpsMcpEdge({
    ...baseOptions(),
    allowedOrigins: ["client.example.test", " client.example.test"]
  }), /Origin allowlist contains an invalid hostname/u);

  const accessorHosts = ["edge.example.test"] as string[];
  Object.defineProperty(accessorHosts, "0", { enumerable: true, get: () => "edge.example.test" });
  assert.throws(() => createHttpsMcpEdge({ ...baseOptions(), allowedHosts: accessorHosts }), /Host allowlist must not be empty/u);
});

test("official MCP client discovers Broker-enabled tools over HTTPS", async () => {
  const tlsDirectory = await mkdtemp(join(tmpdir(), "mac-operator-edge-tls-"));
  const edgeOptions = baseOptions();
  const issuer = new URL("https://issuer.example.test");
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(publicKey);
  const revokedTokenIds = new Set<string>();
  let brokerRevoked = false;
  edgeOptions.requiredScopes = ["mac.control.read", "mac.system.read"];
  const accessToken = await createAccessToken(
    privateKey,
    issuer,
    edgeOptions.resourceServerUrl,
    "mac.control.read mac.system.read",
    "integration-token-1"
  );
  edgeOptions.tokenVerifier = createJwtAccessTokenVerifier({
    issuer,
    issuerId: "issuer-1",
    resourceServerUrl: edgeOptions.resourceServerUrl,
    jwks: { keys: [{ ...publicJwk, kid: "integration-key", alg: "RS256", use: "sig" }] },
    revocationCheck: async ({ tokenId }) => revokedTokenIds.has(tokenId)
  });
  edgeOptions.gateway = {
    async execute(tool): Promise<BrokerResult> {
      if (tool === "mac_capabilities" && brokerRevoked) {
        return {
          ok: false,
          request_id: "integration-capability-revoked",
          tool,
          result_class: "REVOKED",
          error: { message: "Request authority has been revoked", retryable: false },
          duration_ms: 1
        };
      }
      return {
        ok: true,
        request_id: `integration-${tool}`,
        tool,
        result_class: "SUCCEEDED",
        data: tool === "mac_capabilities"
          ? {
            protocol_version: "0.1",
            contract_version: "0.1",
            capabilities: [{ name: "mac_health", scopes: ["mac.control.read"], planned: true, implemented: true, enabled: true, contract_version: "0.1" }]
          }
          : { overall: "healthy", components: [] },
        warnings: [],
        truncated: false,
        verification: {},
        duration_ms: 1
      };
    }
  };
  const { certificatePath, keyPath } = await createTestCertificate(tlsDirectory);
  edgeOptions.tlsCertificate = await readFile(certificatePath);
  edgeOptions.tlsPrivateKey = await readFile(keyPath);
  const edge = createHttpsMcpEdge(edgeOptions);
  const client = new Client(
    { name: "mac-operator-integration-probe", version: "1.0.0" },
    { capabilities: {}, versionNegotiation: { mode: { pin: "2026-07-28" } } }
  );
  let transport: StreamableHTTPClientTransport | undefined;
  try {
    edge.server.listen(0, "127.0.0.1");
    await once(edge.server, "listening");
    const address = edge.server.address();
    assert.ok(address && typeof address === "object");
    const fetch = createPinnedFetch(address.port);
    transport = new StreamableHTTPClientTransport(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      {
        authProvider: { token: async () => accessToken },
        fetch,
        onInsufficientScope: "throw"
      }
    );
    await client.connect(transport);
    assert.equal(client.getServerVersion()?.name, "Mac-Operator-MCP");
    assert.equal(client.getServerVersion()?.version, "0.1.0");
    assert.equal(client.getNegotiatedProtocolVersion(), "2026-07-28");
    const listed = await client.listTools();
    assert.deepEqual(listed.tools.map((tool) => tool.name), ["mac_health"]);

    const metadataResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}/.well-known/oauth-protected-resource${edgeOptions.resourceServerUrl.pathname}`),
      { method: "GET" }
    );
    assert.equal(metadataResponse.status, 200);
    const metadata = await metadataResponse.json() as { resource?: string; authorization_servers?: string[]; scopes_supported?: string[] };
    assert.equal(metadata.resource, edgeOptions.resourceServerUrl.href);
    assert.deepEqual(metadata.authorization_servers, ["https://issuer.example.test"]);
    const rootMetadataResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}/.well-known/oauth-protected-resource`)
    );
    assert.equal(rootMetadataResponse.status, 200);
    assert.equal(rootMetadataResponse.headers.get("cache-control"), "no-store");
    assert.deepEqual(await rootMetadataResponse.json(), metadata);

    const malformedJsonResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      {
        ...createMcpAuthRequest(accessToken),
        body: "{"
      }
    );
    assert.equal(malformedJsonResponse.status, 400);
    assert.deepEqual(await malformedJsonResponse.json(), { error: "invalid_json" });

    const oversizedResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      {
        ...createMcpAuthRequest(accessToken),
        body: "x".repeat(1_048_577)
      }
    );
    assert.equal(oversizedResponse.status, 413);
    assert.deepEqual(await oversizedResponse.json(), { error: "request_too_large" });

    const invalidTokenResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      createMcpAuthRequest("not-a-jwt")
    );
    assert.equal(invalidTokenResponse.status, 401);
    assert.match(invalidTokenResponse.headers.get("www-authenticate") ?? "", /invalid_token/u);
    const challengedScope = /scope="([^"]*)"/u.exec(invalidTokenResponse.headers.get("www-authenticate") ?? "")?.[1]?.split(" ");
    assert.ok(metadata.scopes_supported && metadata.scopes_supported.length > 0);
    assert.deepEqual(challengedScope, metadata.scopes_supported);

    const scopeReducedToken = await createAccessToken(privateKey, issuer, edgeOptions.resourceServerUrl, "mac.control.read", "scope-reduced-token");
    const scopeResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      createMcpAuthRequest(scopeReducedToken)
    );
    assert.equal(scopeResponse.status, 403);
    assert.match(scopeResponse.headers.get("www-authenticate") ?? "", /insufficient_scope/u);
    assert.match(scopeResponse.headers.get("www-authenticate") ?? "", /mac\.control\.read mac\.system\.read/u);

    const expiredToken = await createAccessToken(privateKey, issuer, edgeOptions.resourceServerUrl, "mac.control.read mac.system.read", "expired-token", Math.floor(Date.now() / 1_000) - 10);
    const expiredResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      createMcpAuthRequest(expiredToken)
    );
    assert.equal(expiredResponse.status, 401);

    revokedTokenIds.add("integration-token-1");
    const revokedResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      createMcpAuthRequest(accessToken)
    );
    assert.equal(revokedResponse.status, 401);

    brokerRevoked = true;
    const brokerRevokedToken = await new SignJWT({
      sid: "session-2",
      azp: "client-2",
      scope: "mac.control.read mac.system.read"
    })
      .setProtectedHeader({ alg: "RS256", kid: "integration-key", typ: "at+jwt" })
      .setIssuer(issuer.href)
      .setAudience(edgeOptions.resourceServerUrl.href)
      .setSubject("principal-1")
      .setIssuedAt()
      .setExpirationTime("5 minutes")
      .setJti("broker-revoked-session-2")
      .sign(privateKey);
    const brokerRevokedResponse = await fetch(
      new URL(`https://edge.example.test:${address.port}${edgeOptions.resourceServerUrl.pathname}`),
      createMcpAuthRequest(brokerRevokedToken)
    );
    assert.equal(brokerRevokedResponse.status, 403);
    assert.deepEqual(await brokerRevokedResponse.json(), { error: "revoked", result_class: "REVOKED" });
  } finally {
    await client.close().catch(() => undefined);
    await transport?.close().catch(() => undefined);
    await edge.close().catch(() => undefined);
    await rm(tlsDirectory, { recursive: true, force: true });
  }
});

const execFileAsync = promisify(execFile);

async function createTestCertificate(directory: string): Promise<{ certificatePath: string; keyPath: string }> {
  const certificatePath = join(directory, "edge.crt");
  const keyPath = join(directory, "edge.key");
  await execFileAsync(
    "/usr/bin/openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certificatePath,
      "-days",
      "1",
      "-subj",
      "/CN=edge.example.test",
      "-addext",
      "subjectAltName=DNS:edge.example.test"
    ],
    {
      cwd: "/",
      env: { PATH: "/usr/bin:/bin" },
      timeout: 10_000,
      maxBuffer: 64 * 1024
    }
  );
  return { certificatePath, keyPath };
}

async function createAccessToken(
  privateKey: CryptoKey,
  issuer: URL,
  resourceServerUrl: URL,
  scope: string,
  tokenId: string,
  expiresAt?: number
): Promise<string> {
  return new SignJWT({ sid: "session-1", azp: "client-1", scope })
    .setProtectedHeader({ alg: "RS256", kid: "integration-key", typ: "at+jwt" })
    .setIssuer(issuer.href)
    .setAudience(resourceServerUrl.href)
    .setSubject("principal-1")
    .setIssuedAt()
    .setExpirationTime(expiresAt ?? "5 minutes")
    .setJti(tokenId)
    .sign(privateKey);
}

function createMcpAuthRequest(token: string): RequestInit {
  return {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "Mcp-Method": "server/discover",
      "Mcp-Protocol-Version": "2026-07-28"
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: "auth-boundary-probe",
      method: "server/discover",
      params: {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientInfo": { name: "auth-boundary-probe", version: "1.0.0" },
          "io.modelcontextprotocol/clientCapabilities": {}
        }
      }
    })
  };
}

function createPinnedFetch(port: number): FetchLike {
  return async (input, init = {}) => {
    const target = typeof input === "string" ? new URL(input) : new URL(input.href);
    const headers = new Headers(init.headers);
    headers.set("Host", "edge.example.test");
    headers.set("Origin", "https://client.example.test");
    const requestBody = init.body === undefined
      ? undefined
      : typeof init.body === "string"
        ? Buffer.from(init.body)
        : init.body as Uint8Array;
    return await new Promise<Response>((resolve, reject) => {
      const request = https.request({
        hostname: "127.0.0.1",
        port,
        path: `${target.pathname}${target.search}`,
        method: init.method ?? "GET",
        headers: Object.fromEntries(headers),
        rejectUnauthorized: false,
        agent: false
      }, (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () => {
          const responseHeaders = new Headers();
          for (const [name, value] of Object.entries(response.headers)) {
            if (value !== undefined) responseHeaders.set(name, Array.isArray(value) ? value.join(", ") : value);
          }
          resolve(new Response(Buffer.concat(chunks), {
            status: response.statusCode ?? 500,
            ...(response.statusMessage === undefined ? {} : { statusText: response.statusMessage }),
            headers: responseHeaders
          }));
        });
      });
      request.once("error", reject);
      if (init.signal) {
        if (init.signal.aborted) {
          request.destroy();
          reject(init.signal.reason ?? new Error("Request aborted"));
          return;
        }
        init.signal.addEventListener("abort", () => request.destroy(init.signal?.reason), { once: true });
      }
      if (requestBody !== undefined) request.write(requestBody);
      request.end();
    });
  };
}

function baseOptions(): HttpsMcpEdgeOptions {
  const resourceServerUrl = new URL("https://edge.example.test/mcp");
  const authInfo: AuthInfo = {
    token: "test-token",
    clientId: "client-1",
    scopes: ["mac.control.read"],
    expiresAt: Math.floor(Date.now() / 1_000) + 60,
    resource: resourceServerUrl,
    extra: {
      principalId: "principal-1",
      issuer: "issuer-1",
      sessionId: "session-1",
      issuedAtMs: Date.now()
    }
  };
  return {
    edgeId: "edge-1",
    brokerAudience: "mac-operator-broker",
    resourceServerUrl,
    contracts,
    gateway: {
      async execute(): Promise<BrokerResult> {
        return {
          ok: false,
          request_id: "test",
          tool: "mac_health",
          result_class: "EXECUTION_FAILED",
          error: { message: "test", retryable: true },
          duration_ms: 0
        };
      }
    },
    bindHost: "0.0.0.0",
    allowedHosts: ["EDGE.EXAMPLE.TEST"],
    allowedOrigins: ["CLIENT.EXAMPLE.TEST"],
    tlsCertificate: "test-certificate",
    tlsPrivateKey: "test-private-key",
    oauthIssuer: new URL("https://issuer.example.test"),
    tokenVerifier: {
      async verifyAccessToken(): Promise<AuthInfo> {
        return authInfo;
      }
    },
    oauthMetadata: {
      issuer: "https://issuer.example.test",
      authorization_endpoint: "https://issuer.example.test/authorize",
      token_endpoint: "https://issuer.example.test/token",
      response_types_supported: ["code"]
    }
  };
}


test("two OAuth MCP resources isolate tokens and serve native legacy requests only at the terminal resource", async () => {
  const directory = await mkdtemp(join(tmpdir(), "mac-edge-two-oauth-"));
  const options = baseOptions();
  const rootIssuer = new URL(options.resourceServerUrl.origin);
  const terminalIssuer = new URL("terminal/", rootIssuer);
  const terminalResource = new URL("terminal/mcp", options.resourceServerUrl.origin);
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(publicKey);
  const jwks = { keys: [{ ...publicJwk, kid: "integration-key", alg: "RS256", use: "sig" }] };
  options.oauthIssuer = rootIssuer;
  options.oauthMetadata = { ...options.oauthMetadata, issuer: rootIssuer.href, scopes_supported: ["mac.control.read"] };
  options.tokenVerifier = createJwtAccessTokenVerifier({ issuer: rootIssuer, issuerId: "issuer-1", resourceServerUrl: options.resourceServerUrl, jwks });
  options.additionalEndpoints = [{ oauthIssuer: terminalIssuer, resourceServerUrl: terminalResource, legacyProtocol: "2025-06-18",
    tokenVerifier: createJwtAccessTokenVerifier({ issuer: terminalIssuer, issuerId: "issuer-1", resourceServerUrl: terminalResource, jwks }),
    oauthMetadata: { ...options.oauthMetadata, issuer: terminalIssuer.href,
      authorization_endpoint: new URL("authorize", terminalIssuer).href, token_endpoint: new URL("token", terminalIssuer).href,
      scopes_supported: [...O1_SCOPES] } }];
  const observedScopes = new Set<string>();
  options.gateway = {
    async execute(tool, _arguments, principal, signal): Promise<BrokerResult> {
      observedScopes.add([...principal.scopes].sort().join(","));
      if (tool === "mac_health") assert.ok(signal instanceof AbortSignal);
      return { ok: true, request_id: `native-${tool}`, tool, result_class: "SUCCEEDED",
        data: tool === "mac_capabilities" ? { protocol_version: "0.1", contract_version: "0.1", capabilities: [
          { name: "mac_health", scopes: ["mac.control.read"], planned: true, implemented: true, enabled: true, contract_version: "0.1" }
        ] } : { overall: "healthy", components: [] }, warnings: [], truncated: false,
        verification: { required: false, status: "not_required", strategy: "component_health_result_validation" }, duration_ms: 1 };
    }
  };
  const { certificatePath, keyPath } = await createTestCertificate(directory);
  options.tlsCertificate = await readFile(certificatePath);
  options.tlsPrivateKey = await readFile(keyPath);
  const edge = createHttpsMcpEdge(options);
  try {
    edge.server.listen(0, "127.0.0.1");
    await once(edge.server, "listening");
    const address = edge.server.address();
    assert.ok(address && typeof address === "object");
    const fetch = createPinnedFetch(address.port);
    const request = (path: string, init?: RequestInit) => fetch(new URL(`https://edge.example.test:${address.port}${path}`), init);
    const rootMetadata = await (await request("/.well-known/oauth-authorization-server")).json() as { issuer: string };
    const terminalMetadata = await (await request("/.well-known/oauth-authorization-server/terminal")).json() as { issuer: string; token_endpoint: string };
    assert.equal(rootMetadata.issuer, rootIssuer.href);
    assert.equal(terminalMetadata.issuer, terminalIssuer.href);
    assert.equal(terminalMetadata.token_endpoint, new URL("token", terminalIssuer).href);
    const resourceMetadata = await (await request("/.well-known/oauth-protected-resource/terminal/mcp")).json() as { resource: string; authorization_servers: string[] };
    assert.equal(resourceMetadata.resource, terminalResource.href);
    assert.deepEqual(resourceMetadata.authorization_servers, [terminalIssuer.href]);
    const challenge = await request("/terminal/mcp");
    assert.equal(challenge.status, 401);
    assert.match(challenge.headers.get("www-authenticate")!, /oauth-protected-resource\/terminal\/mcp/u);
    const rootToken = await createAccessToken(privateKey, rootIssuer, options.resourceServerUrl, "mac.control.read", "root-token");
    const terminalToken = await createAccessToken(privateKey, terminalIssuer, terminalResource, "mac.control.read mac.terminal.exec", "terminal-token");
    assert.equal((await request("/terminal/mcp", createMcpAuthRequest(rootToken))).status, 401);
    assert.equal((await request("/mcp", createMcpAuthRequest(terminalToken))).status, 401);
    // Accepted bearer requests reach the same Broker gateway with their own projected resource.
    assert.notEqual((await request("/terminal/mcp", createMcpAuthRequest(terminalToken))).status, 401);
    assert.notEqual((await request("/mcp", createMcpAuthRequest(rootToken))).status, 401);
    const initialize = { jsonrpc: "2.0", id: "native-initialize", method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "native-client", version: "1.0" } } };
    const legacyRequest = (token?: string): RequestInit => ({ method: "POST", headers: {
      "content-type": "application/json", accept: "application/json, text/event-stream", ...(token ? { authorization: `Bearer ${token}` } : {})
    }, body: JSON.stringify(initialize) });
    assert.equal((await request("/terminal/mcp", legacyRequest())).status, 401);
    assert.equal((await request("/terminal/mcp", legacyRequest(rootToken))).status, 401);
    const defaultLegacy = await request("/mcp", legacyRequest(rootToken));
    assert.equal((await defaultLegacy.json() as { error: { code: number } }).error.code, -32022);
    const malformedModern = await request("/terminal/mcp", { ...legacyRequest(terminalToken), headers: {
      ...(legacyRequest(terminalToken).headers as Record<string, string>), "MCP-Protocol-Version": "2026-07-28", "MCP-Method": "initialize"
    } });
    assert.equal((await malformedModern.json() as { error: { code: number } }).error.code, -32020);
    const missingEnvelope = await request("/terminal/mcp", { ...legacyRequest(terminalToken), headers: {
      ...(legacyRequest(terminalToken).headers as Record<string, string>), "MCP-Protocol-Version": "2026-07-28", "MCP-Method": "tools/list"
    }, body: JSON.stringify({ jsonrpc: "2.0", id: "missing-envelope", method: "tools/list", params: {} }) });
    assert.equal((await missingEnvelope.json() as { error: { code: number } }).error.code, -32602);
    const insufficientToken = await createAccessToken(privateKey, terminalIssuer, terminalResource, "mac.system.read", "native-insufficient");
    assert.equal((await request("/terminal/mcp", legacyRequest(insufficientToken))).status, 403);
    const nativeClient = new Client({ name: "native-client", version: "1.0" }, {
      versionNegotiation: { mode: "legacy" }, supportedProtocolVersions: ["2025-06-18"] });
    const transport = new StreamableHTTPClientTransport(new URL(`https://edge.example.test:${address.port}/terminal/mcp`), {
      authProvider: { token: async () => terminalToken }, fetch, onInsufficientScope: "throw" });
    try {
      await nativeClient.connect(transport);
      assert.equal(nativeClient.getNegotiatedProtocolVersion(), "2025-06-18");
      assert.deepEqual((await nativeClient.listTools()).tools.map(tool => tool.name), ["mac_health"]);
      const result = await nativeClient.callTool({ name: "mac_health", arguments: {} });
      assert.equal(result.isError, undefined, JSON.stringify(result));
      assert.equal((result.structuredContent as { ok: boolean }).ok, true);
      assert.deepEqual(observedScopes, new Set(["mac.control.read", "mac.control.read,mac.terminal.exec"]));
    } finally { await nativeClient.close(); }
  } finally { await edge.close(); await rm(directory, { recursive: true, force: true }); }
});


test("independent owner terminal legacy compatibility is narrowly bound at startup", () => {
  const primary = baseOptions();
  primary.oauthIssuer = new URL(primary.resourceServerUrl.origin);
  primary.oauthMetadata = { ...primary.oauthMetadata, issuer: primary.oauthIssuer.href };
  const terminal = ownerTerminalOAuthContext(primary.oauthIssuer);
  const endpoint = { resourceServerUrl: terminal.resource, oauthIssuer: terminal.issuer,
    tokenVerifier: primary.tokenVerifier, legacyProtocol: "2025-06-18" as const,
    oauthMetadata: { ...primary.oauthMetadata, issuer: terminal.issuer.href, scopes_supported: [...O1_SCOPES] } };
  assert.throws(() => createHttpsMcpEdge({ ...primary, legacyProtocol: "2025-06-18" } as never), /Primary MCP/u);
  for (const mutation of [
    { resourceServerUrl: new URL("https://edge.example.test/other/mcp") },
    { oauthIssuer: new URL("https://edge.example.test/other/") },
    { legacyProtocol: "2025-11-25" },
    { oauthMetadata: { ...endpoint.oauthMetadata, scopes_supported: ["mac.control.read"] } },
    { oauthMetadata: { ...endpoint.oauthMetadata, scopes_supported: [...O1_SCOPES, "mac.agent.run"] } }
  ]) {
    assert.throws(() => createHttpsMcpEdge({ ...primary,
      additionalEndpoints: [{ ...endpoint, ...mutation } as never] }), /independent owner terminal|metadata issuer/u);
  }
});

test("saved-client protocol retains owner authorization and modern V2 isolation", async t => {
  const directory = await mkdtemp(join(tmpdir(), "mac-edge-terminal-legacy-"));
  const options = baseOptions();
  options.oauthIssuer = new URL(options.resourceServerUrl.origin);
  options.oauthMetadata = { ...options.oauthMetadata, issuer: options.oauthIssuer.href, scopes_supported: ["mac.control.read"] };
  const terminal = ownerTerminalOAuthContext(options.oauthIssuer);
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(publicKey);
  const jwks = { keys: [{ ...publicJwk, kid: "integration-key", alg: "RS256", use: "sig" }] };
  let revoked = false;
  let brokerRevoked = false;
  const verifier = (issuer: URL, resourceServerUrl: URL) => createJwtAccessTokenVerifier({ issuer,
    issuerId: "issuer-1", resourceServerUrl, jwks, revocationCheck: async () => revoked });
  options.tokenVerifier = verifier(options.oauthIssuer, options.resourceServerUrl);
  options.additionalEndpoints = [{ oauthIssuer: terminal.issuer, resourceServerUrl: terminal.resource,
    legacyProtocol: "2025-06-18", tokenVerifier: verifier(terminal.issuer, terminal.resource),
    oauthMetadata: { ...options.oauthMetadata, issuer: terminal.issuer.href, scopes_supported: [...O1_SCOPES] } }];
  const executed: string[] = [];
  options.gateway = { async execute(tool, _arguments, principal): Promise<BrokerResult> {
    executed.push(tool);
    if (brokerRevoked) return { ok: false, request_id: "revoked-test", tool, result_class: "REVOKED",
      error: { message: "Revoked", retryable: false }, duration_ms: 0 };
    const enabled = ["mac_health", ...(principal.scopes.includes("mac.terminal.exec") ? ["mac_terminal_exec"] : [])];
    return { ok: true, request_id: `legacy-${tool}`, tool, result_class: "SUCCEEDED",
      data: tool === "mac_capabilities" ? { protocol_version: "0.1", contract_version: "0.1",
        capabilities: enabled.map(name => ({ name, scopes: name === "mac_health" ? ["mac.control.read"] : ["mac.terminal.exec"],
          planned: true, implemented: true, enabled: true, contract_version: "0.1" })) }
        : tool === "mac_terminal_exec" ? { cwd: "/tmp", job_id: "mock-job", state: "completed", exit_code: 0,
          stdout: "O1_CONNECTION_OK", stderr: "", truncated: false, reused: false, execution_mode: "personal_owner_terminal" }
          : { overall: "healthy", components: [] },
      warnings: [], truncated: false, duration_ms: 1,
      verification: tool === "mac_terminal_exec" ? { required: true, status: "verified", strategy: "exit_status_and_declared_task_verification" } : {} };
  } };
  const { certificatePath, keyPath } = await createTestCertificate(directory);
  options.tlsCertificate = await readFile(certificatePath);
  options.tlsPrivateKey = await readFile(keyPath);
  const edge = createHttpsMcpEdge(options);
  try {
    edge.server.listen(0, "127.0.0.1");
    await once(edge.server, "listening");
    const address = edge.server.address();
    assert.ok(address && typeof address === "object");
    const fetch = createPinnedFetch(address.port);
    const request = (path: string, init?: RequestInit) => fetch(new URL(`https://edge.example.test:${address.port}${path}`), init);
    const owner = await createAccessToken(privateKey, terminal.issuer, terminal.resource, O1_SCOPES.join(" "), "owner-token");
    const reader = await createAccessToken(privateKey, terminal.issuer, terminal.resource, "mac.control.read", "reader-token");
    const root = await createAccessToken(privateKey, options.oauthIssuer, options.resourceServerUrl, "mac.control.read", "v2-token");
    const expired = await createAccessToken(privateKey, terminal.issuer, terminal.resource, O1_SCOPES.join(" "), "expired-token", Math.floor(Date.now() / 1000) - 120);
    const initialize = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18",
      capabilities: {}, clientInfo: { name: "native-client-wire-probe", version: "1.0.0" } } };
    const list = { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} };
    const call = (name: string, argumentsValue: Record<string, unknown> = {}) => ({ jsonrpc: "2.0", id: 3,
      method: "tools/call", params: { name, arguments: argumentsValue } });
    const legacy = (body: unknown, token = owner, protocol: string | null = "2025-06-18"): RequestInit => ({
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${token}`, ...(protocol === null ? {} : { "MCP-Protocol-Version": protocol }) }, body: JSON.stringify(body) });
    const rpc = async (response: Response): Promise<Record<string, unknown>> => {
      assert.equal(response.status, 200);
      assert.equal(response.headers.get("mcp-session-id"), null);
      const text = await response.text();
      const event = text.split(/\r?\n/u).find(line => line.startsWith("data: "));
      return JSON.parse(event ? event.slice(6) : text) as Record<string, unknown>;
    };
    await t.test("legacy initialize, tools/list and terminal use the governed factory without sessions", async () => {
      const initialized = await rpc(await request("/terminal/mcp", legacy(initialize, owner, null)));
      assert.equal((initialized.result as { protocolVersion: string }).protocolVersion, "2025-06-18");
      const notification = await request("/terminal/mcp", legacy({ jsonrpc: "2.0", method: "notifications/initialized" }));
      assert.equal(notification.status, 202);
      assert.equal(notification.headers.get("mcp-session-id"), null);
      const listed = await rpc(await request("/terminal/mcp", legacy(list)));
      assert.deepEqual((listed.result as { tools: { name: string }[] }).tools.map(tool => tool.name).sort(), ["mac_health", "mac_terminal_exec"]);
      const result = await rpc(await request("/terminal/mcp", legacy(call("mac_terminal_exec", {
        command: "printf O1_CONNECTION_OK", cwd: "/tmp", timeout_ms: 5000, idempotency_key: "legacy-probe" }))));
      assert.equal((result.result as { structuredContent: { data: { stdout: string } } }).structuredContent.data.stdout, "O1_CONNECTION_OK");
      assert.ok(executed.includes("mac_terminal_exec"));
    });
    await t.test("modern root and terminal still negotiate while root rejects legacy", async () => {
      assert.equal((await request("/mcp", legacy(initialize, root))).status, 400);
      assert.equal((await request("/mcp", createMcpAuthRequest(root))).status, 200);
      assert.equal((await request("/terminal/mcp", createMcpAuthRequest(owner))).status, 200);
    });
    await t.test("legacy requests reject foreign, absent, expired and revoked authority before Broker", async () => {
      const before = executed.length;
      assert.equal((await request("/terminal/mcp", legacy(initialize, root))).status, 401);
      assert.equal((await request("/mcp", legacy(initialize, owner))).status, 401);
      assert.equal((await request("/terminal/mcp", legacy(initialize, ""))).status, 401);
      assert.equal((await request("/terminal/mcp", legacy(initialize, expired))).status, 401);
      revoked = true;
      assert.equal((await request("/terminal/mcp", legacy(call("mac_health")))).status, 401);
      revoked = false;
      assert.equal(executed.length, before);
    });
    await t.test("reduced scopes and invalid arguments cannot dispatch the terminal", async () => {
      executed.length = 0;
      const denied = await rpc(await request("/terminal/mcp", legacy(call("mac_terminal_exec"), reader)));
      assert.ok(denied.error || (denied.result as { isError?: boolean } | undefined)?.isError);
      const malformed = await rpc(await request("/terminal/mcp", legacy(call("mac_terminal_exec", { command: "echo unsafe", cwd: "/tmp" }))));
      assert.equal((malformed.result as { isError: boolean }).isError, true);
      assert.equal(executed.includes("mac_terminal_exec"), false);
    });
    await t.test("Broker revocation remains a stable handshake denial and per-call failure", async () => {
      brokerRevoked = true;
      assert.equal((await request("/terminal/mcp", legacy(initialize))).status, 403);
      const result = await rpc(await request("/terminal/mcp", legacy(call("mac_health"))));
      assert.equal((result.result as { isError: boolean }).isError, true);
      brokerRevoked = false;
    });
    await t.test("unknown versions, absent subsequent headers, conflicts and batches fail before Broker", async () => {
      const before = executed.length;
      for (const init of [
        legacy({ ...initialize, params: { ...initialize.params, protocolVersion: "2025-11-25" } }),
        legacy(initialize, owner, "2025-03-26"), legacy(initialize, owner, "2026-07-28"),
        legacy(list, owner, null), legacy(list, owner, "2025-03-26"),
        legacy({ jsonrpc: "2.0", method: "notifications/initialized" }, owner, null),
        legacy([list, list]), legacy([]), legacy([initialize, list]),
        legacy({ ...initialize, params: { ...initialize.params, _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities": "invalid" } } }),
        { ...createMcpAuthRequest(owner), headers: { ...(createMcpAuthRequest(owner).headers as Record<string, string>), "Mcp-Method": "tools/call" } }
      ]) assert.equal((await request("/terminal/mcp", init)).status, 400);
      const correlated = await request("/terminal/mcp", legacy(initialize, owner, "2025-11-25"));
      assert.equal((await correlated.json() as { id: number }).id, initialize.id);
      const batch = await request("/terminal/mcp", legacy([list, list]));
      assert.equal((await batch.json() as { id: unknown }).id, null);
      assert.equal(executed.length, before);
    });
    await t.test("stateless terminal refuses persistent GET and DELETE sessions", async () => {
      for (const method of ["GET", "DELETE"]) {
        const response = await request("/terminal/mcp", { method, headers: { Authorization: `Bearer ${owner}`, Accept: "text/event-stream" } });
        assert.equal(response.status, 405);
        assert.equal(response.headers.get("mcp-session-id"), null);
      }
    });
    await t.test("legacy still enforces body size and malformed JSON limits", async () => {
      const before = executed.length;
      assert.equal((await request("/terminal/mcp", { ...legacy(list), body: "{" })).status, 400);
      assert.equal((await request("/terminal/mcp", legacy({ padding: "x".repeat(1024 * 1024) }))).status, 413);
      assert.equal(executed.length, before);
    });
  } finally { await edge.close(); await rm(directory, { recursive: true, force: true }); }
});

test("opt-in primary legacy compatibility serves only authenticated, versioned stateless clients", async () => {
  const directory = await mkdtemp(join(tmpdir(), "mac-edge-primary-legacy-"));
  const options = baseOptions();
  options.primaryLegacyCompatibility = true;
  options.gateway = { async execute(tool): Promise<BrokerResult> {
    return { ok: true, request_id: `legacy-${tool}`, tool, result_class: "SUCCEEDED",
      data: tool === "mac_capabilities" ? { protocol_version: "0.1", contract_version: "0.1", capabilities: [
        { name: "mac_health", scopes: ["mac.control.read"], planned: true, implemented: true, enabled: true, contract_version: "0.1" }
      ] } : { overall: "healthy", components: [] }, warnings: [], truncated: false,
      verification: { required: false, status: "not_required", strategy: "component_health_result_validation" }, duration_ms: 1 };
  } };
  const { certificatePath, keyPath } = await createTestCertificate(directory);
  options.tlsCertificate = await readFile(certificatePath);
  options.tlsPrivateKey = await readFile(keyPath);
  const edge = createHttpsMcpEdge(options);
  try {
    edge.server.listen(0, "127.0.0.1");
    await once(edge.server, "listening");
    const address = edge.server.address();
    assert.ok(address && typeof address === "object");
    const fetch = createPinnedFetch(address.port);
    const url = new URL(`https://edge.example.test:${address.port}/mcp`);
    const post = (body: unknown, headers: Record<string, string> = {}, token: string | null = "test-token") => fetch(url, {
      method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream",
        ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers }, body: JSON.stringify(body) });
    const initialize = (protocolVersion: string) => ({ jsonrpc: "2.0", id: "init", method: "initialize",
      params: { protocolVersion, capabilities: {}, clientInfo: { name: "hosted-client", version: "1.0" } } });
    const listTools = { jsonrpc: "2.0", id: "list", method: "tools/list", params: {} };
    assert.equal((await post(initialize("2025-11-25"), {}, null)).status, 401);
    assert.equal((await post(initialize("2025-03-26"))).status, 400);
    assert.equal((await post(initialize("2025-11-25"), { "MCP-Protocol-Version": "2025-06-18" })).status, 400);
    assert.equal((await post(listTools)).status, 400);
    assert.equal((await post([listTools], { "MCP-Protocol-Version": "2025-11-25" })).status, 400);
    for (const version of ["2025-06-18", "2025-11-25"]) {
      const client = new Client({ name: "hosted-client", version: "1.0" }, {
        versionNegotiation: { mode: "legacy" }, supportedProtocolVersions: [version] });
      const transport = new StreamableHTTPClientTransport(url, {
        authProvider: { token: async () => "test-token" }, fetch, onInsufficientScope: "throw" });
      try {
        await client.connect(transport);
        assert.equal(client.getNegotiatedProtocolVersion(), version);
        assert.deepEqual((await client.listTools()).tools.map(tool => tool.name), ["mac_health"]);
        const result = await client.callTool({ name: "mac_health", arguments: {} });
        assert.equal(result.isError, undefined, JSON.stringify(result));
      } finally { await client.close(); }
    }
  } finally { await edge.close(); await rm(directory, { recursive: true, force: true }); }
});
