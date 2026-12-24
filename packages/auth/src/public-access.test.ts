import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { request as httpRequest, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test, { type TestContext } from "node:test";
import { clientNetwork, KnownBrowsers, LoginGuard, RequestLimiter } from "./abuse-limits.js";
import { createAuthApp } from "./app.js";
import type { ApprovalBrowserBridge } from "./approval-browser-bridge.js";
import { configSchema } from "./contracts.js";
import { createPassword } from "./password.js";
import { AuthStore, AuthStoreBusyError } from "./store.js";

const password = "test-only-long-owner-passphrase";
const passwordRecord = await createPassword(password);
const redirectUri = "https://client.example.test/callback";
const STRANGER = "198.51.100.7";
const OWNER = "203.0.113.9";
const hash = "a".repeat(64);

async function privateDirectory(t: TestContext): Promise<string> {
  const directory = await realpath(await mkdtemp(join(tmpdir(), "mac-auth-public-")));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

async function fixture(t: TestContext, terminal = false) {
  const directory = await privateDirectory(t);
  const config = configSchema.parse({ version: 1, issuer: "https://mac.example.test/", resource: "https://mac.example.test/mcp",
    issuerId: "mac-operator-auth", principalId: "owner-1", keyId: "key-1", port: 3444, allowedRedirectUris: [redirectUri],
    grantProfile: terminal ? "v2" : "r1", ...(terminal ? { ownerTerminalConnection: true } : {}) });
  const store = new AuthStore(directory, true);
  store.put("account", "owner", { username: "owner", ...passwordRecord, principalId: config.principalId });
  const statusKey = randomBytes(32);
  const approvalBridge = { preview: async () => undefined, listSessions: async () => [] } as unknown as ApprovalBrowserBridge;
  const { app } = await createAuthApp({ config, store, signingKey: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey, statusKey, approvalBridge });
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => { server.closeAllConnections(); server.close(); await once(server, "close"); store.close(); });
  const { port } = server.address() as AddressInfo;
  const send = async (path: string, options: { from?: string; cookie?: string; form?: Record<string, string>; json?: unknown; key?: Buffer } = {}) => {
    const body = options.form ? new URLSearchParams(options.form).toString() : options.json ? JSON.stringify(options.json) : undefined;
    const request = httpRequest({ port, host: "127.0.0.1", path, method: body === undefined ? "GET" : "POST", agent: false, headers: {
      host: "mac.example.test", ...(options.from ? { "cf-connecting-ip": options.from } : {}), ...(options.cookie ? { cookie: options.cookie } : {}),
      ...(options.key ? { authorization: `Bearer ${options.key.toString("hex")}` } : {}),
      ...(body === undefined ? {} : { "content-type": options.json ? "application/json" : "application/x-www-form-urlencoded", "content-length": Buffer.byteLength(body) })
    } });
    request.end(body);
    const [response] = await once(request, "response") as [IncomingMessage];
    let text = "";
    for await (const chunk of response) text += String(chunk);
    return { status: response.statusCode!, headers: response.headers, text, cookies: (response.headers["set-cookie"] ?? []).map(value => value.split(";")[0]!) };
  };
  const status = () => send("/oauth/status", { key: statusKey, json: { sessionId: hash, subject: "owner-1" } });
  /** Open the approval login page as one visitor and return a function that submits a password. */
  const openLogin = async (from?: string, extraCookie?: string) => {
    const visitor = from ? { from } : {};
    const opened = await send("/approval/access", { ...visitor });
    assert.equal(opened.status, 303);
    const cookie = [opened.cookies[0]!, ...(extraCookie ? [extraCookie] : [])].join("; ");
    const csrf = /name="csrf" value="([a-f0-9]{64})"/u.exec((await send("/approval/login", { ...visitor, cookie })).text)![1]!;
    return (value: string) => send("/approval/login", { ...visitor, cookie, form: { csrf, username: "owner", password: value } });
  };
  return { directory, store, send, status, openLogin };
}

test("a flood from one visitor blocks neither the Edge status check nor other visitors", async t => {
  const f = await fixture(t);
  for (let index = 0; index < 300; index++) assert.equal((await f.send("/unknown", { from: STRANGER })).status, 404);
  assert.equal((await f.send("/unknown", { from: STRANGER })).status, 429);
  assert.equal((await f.status()).status, 200);
  assert.equal((await f.send("/jwks", { from: OWNER })).status, 200);
  // Guessing the Edge credential stays inside the visitor's own limit.
  const guess = { json: { sessionId: hash, subject: "owner-1" }, key: randomBytes(32) };
  assert.equal((await f.send("/oauth/status", { ...guess, from: STRANGER })).status, 429);
  assert.equal((await f.send("/oauth/status", { ...guess, from: OWNER })).status, 401);
});

test("the Edge status check also survives a flood when no visitor address is available", async t => {
  const f = await fixture(t);
  for (let index = 0; index < 301; index++) await f.send("/unknown");
  assert.equal((await f.send("/jwks")).status, 429);
  assert.equal((await f.status()).status, 200);
});

test("wrong passwords from a stranger do not lock the owner out", async t => {
  const f = await fixture(t);
  const stranger = await f.openLogin(STRANGER);
  for (let index = 0; index < 10; index++) assert.equal((await stranger("wrong-password")).status, 401);
  const locked = await stranger(password);
  assert.equal(locked.status, 429);
  assert.equal(locked.headers["retry-after"], "120");
  assert.equal((await (await f.openLogin(OWNER))(password)).status, 303);
});

test("a browser that logged in before is not locked by others, even without visitor addresses", async t => {
  const f = await fixture(t);
  const first = await (await f.openLogin())(password);
  assert.equal(first.status, 303);
  const marker = first.cookies.find(value => value.startsWith("__Host-mac-known-browser="))!;
  assert.ok(marker);
  const stranger = await f.openLogin();
  for (let index = 0; index < 11; index++) await stranger("wrong-password");
  assert.equal((await stranger(password)).status, 429);
  assert.equal((await (await f.openLogin(undefined, `${marker.slice(0, -1)}${marker.endsWith("0") ? "1" : "0"}`))(password)).status, 429);
  const known = await f.openLogin(undefined, marker);
  assert.equal((await known(password)).status, 303);
  // The marker is not a login: it still needs the password and has its own attempt limit.
  const guessing = await f.openLogin(undefined, marker);
  assert.equal((await guessing("wrong-password")).status, 401);
  for (let index = 0; index < 9; index++) await guessing("wrong-password");
  assert.equal((await guessing(password)).status, 429);
});

test("the main and terminal logins share one attempt limit", async t => {
  const f = await fixture(t, true);
  const stranger = await f.openLogin(STRANGER);
  for (let index = 0; index < 10; index++) assert.equal((await stranger("wrong-password")).status, 401);
  const client = await f.send("/terminal/register", { from: STRANGER, json: { redirect_uris: [redirectUri] } });
  assert.equal(client.status, 201, client.text);
  const begun = await f.send(`/terminal/authorize?${new URLSearchParams({ client_id: (JSON.parse(client.text) as { client_id: string }).client_id,
    redirect_uri: redirectUri, response_type: "code", state: "s", code_challenge: createHash("sha256").update("v").digest("base64url"),
    code_challenge_method: "S256", resource: "https://mac.example.test/terminal/mcp" })}`, { from: STRANGER });
  assert.equal(begun.status, 303, begun.text);
  const cookie = begun.cookies[0]!;
  const csrf = /name="csrf" value="([a-f0-9]{64})"/u.exec((await f.send("/terminal/oauth/login", { from: STRANGER, cookie })).text)![1]!;
  assert.equal((await f.send("/terminal/oauth/login", { from: STRANGER, cookie, form: { csrf, username: "owner", password } })).status, 429);
});

test("abandoned login pages never stop the owner, a new login or a new connector", async t => {
  const f = await fixture(t);
  const expiresAt = Date.now() + 600_000;
  const id = (index: number) => createHash("sha256").update(String(index)).digest("hex");
  f.store.transaction(() => {
    f.store.put("approval_session", "owner-session", { requestId: "manage-browser-access", csrf: hash, authenticated: true, expiresAt });
    for (let index = 0; index < 999; index++) {
      f.store.put("approval_session", id(index), { requestId: "manage-browser-access", csrf: hash, authenticated: false, expiresAt });
    }
    for (let index = 0; index < 1000; index++) {
      f.store.put("client", id(index), { id: id(index), name: "Stranger", redirectUris: [redirectUri], expiresAt: Number.MAX_SAFE_INTEGER });
      f.store.put("transaction", id(index), { clientId: id(index), redirectUri, state: "s", challenge: "a".repeat(43), scopes: ["mac.control.read"], expiresAt });
      f.store.put("session", id(index), { transactionId: id(index), csrf: hash, authenticated: index === 0, expiresAt });
    }
  });
  assert.equal((await (await f.openLogin(OWNER))(password)).status, 303);
  assert.ok(f.store.get("approval_session", "owner-session"));
  assert.equal(f.store.get("approval_session", id(0)), undefined);
  // Every client slot is held by an unfinished login, and every login slot is taken too.
  const client = await f.send("/register", { from: OWNER, json: { redirect_uris: [redirectUri] } });
  assert.equal(client.status, 201, client.text);
  assert.ok(f.store.get("session", id(0)));
  assert.ok(f.store.get("transaction", id(0)));
  assert.equal(f.store.get("transaction", id(1)), undefined);
  f.store.transaction(() => {
    for (let index = 1; index <= 100; index++) {
      f.store.put("transaction", id(index), { clientId: id(500), redirectUri, state: "s", challenge: "a".repeat(43), scopes: ["mac.control.read"], expiresAt });
      f.store.put("session", id(index), { transactionId: id(index), csrf: hash, authenticated: false, expiresAt });
    }
  });
  const begun = await f.send(`/authorize?${new URLSearchParams({ client_id: (JSON.parse(client.text) as { client_id: string }).client_id,
    redirect_uri: redirectUri, response_type: "code", state: "s", code_challenge: "a".repeat(43), code_challenge_method: "S256",
    resource: "https://mac.example.test/mcp" })}`, { from: OWNER });
  assert.equal(begun.status, 303, begun.text);
});

test("a busy or full database fails one call and then recovers", async t => {
  const directory = await privateDirectory(t);
  const store = new AuthStore(directory, true);
  t.after(() => store.close());
  const client = (id: string, name = "MCP client") => store.put("client", id, { id, name, redirectUris: [redirectUri], expiresAt: Number.MAX_SAFE_INTEGER });
  client("first");
  const other = new DatabaseSync(join(directory, "auth.sqlite"));
  t.after(() => other.close());
  other.exec("BEGIN EXCLUSIVE");
  assert.throws(() => store.get("client", "first"), AuthStoreBusyError);
  assert.throws(() => store.prune(), AuthStoreBusyError);
  other.exec("ROLLBACK");
  store.prune();
  assert.ok(store.get("client", "first"));

  const raw = (store as unknown as { db: DatabaseSync }).db;
  const pages = Number(raw.prepare("PRAGMA page_count").get()?.page_count);
  raw.exec(`PRAGMA max_page_count=${pages}`);
  assert.throws(() => store.transaction(() => { for (let index = 0; index < 200; index++) client(`filler-${index}`, "x".repeat(100)); }), AuthStoreBusyError);
  raw.exec("PRAGMA max_page_count=100000");
  assert.equal(store.get("client", "filler-0"), undefined);
  client("second");
  assert.ok(store.get("client", "second"));
});

test("a busy database is reported as temporary and login works again afterwards", async t => {
  const f = await fixture(t);
  const other = new DatabaseSync(join(f.directory, "auth.sqlite"));
  t.after(() => other.close());
  other.exec("BEGIN EXCLUSIVE");
  assert.equal((await f.status()).status, 503);
  assert.equal((await f.send("/jwks")).status, 503);
  other.exec("ROLLBACK");
  assert.equal((await f.status()).status, 200);
  assert.equal((await (await f.openLogin(OWNER))(password)).status, 303);
});

test("client networks come only from the Cloudflare header of a local peer", () => {
  const network = (remoteAddress: string, headers: Record<string, string>) =>
    clientNetwork({ headers, socket: { remoteAddress } } as unknown as IncomingMessage);
  assert.equal(network("127.0.0.1", { "cf-connecting-ip": STRANGER }), STRANGER);
  assert.equal(network("::ffff:127.0.0.1", { "cf-connecting-ip": `::ffff:${STRANGER}` }), STRANGER);
  assert.equal(network("127.0.0.1", { "x-forwarded-for": STRANGER }), "local");
  for (const value of ["", "unknown", `${STRANGER}, ${OWNER}`]) assert.equal(network("127.0.0.1", { "cf-connecting-ip": value }), "local");
  assert.equal(network("192.0.2.1", { "cf-connecting-ip": STRANGER }), "192.0.2.1");
  const v6 = (value: string) => network("::1", { "cf-connecting-ip": value });
  assert.equal(v6("2001:db8:1:2::1"), "2001:db8:1:2::/64");
  assert.equal(v6("2001:0db8:0001:0002:ffff:0:0:9"), v6("2001:db8:1:2::1"));
  assert.notEqual(v6("2001:db8:1:3::1"), v6("2001:db8:1:2::1"));
  assert.equal(v6("2001:db8::5"), "2001:db8:0:0::/64");
  assert.equal(v6("::1:2:3:4:5:6"), "0:0:1:2::/64");
});

test("request limits are counted per client under one shared ceiling", () => {
  const limiter = new RequestLimiter();
  const now = 1_000_000;
  for (let index = 0; index < 300; index++) assert.equal(limiter.allow("a", now), true);
  for (let index = 0; index < 10_000; index++) assert.equal(limiter.allow("a", now), false);
  let accepted = 300;
  for (let index = 0; index < 10_000; index++) if (limiter.allow(`client-${index}`, now)) accepted++;
  assert.equal(accepted, 6_000);
  assert.equal(limiter.allow("a", now + 60_000), true);
});

test("guessing from many addresses is bounded per hour without blocking a known browser", () => {
  const guard = new LoginGuard();
  const now = 10_000_000;
  let guesses = 0;
  for (let index = 0; index < 500; index++) {
    const source = { client: `198.51.100.${index}` };
    if (guard.begin(source, now) !== undefined) continue;
    guard.finish(source, false); guesses++;
  }
  assert.equal(guesses, 100);
  assert.equal(guard.begin({ client: OWNER }, now + 60_000), 3540);
  const known = { client: STRANGER, browser: "known" };
  assert.equal(guard.begin(known, now), undefined);
  guard.finish(known, true);
  assert.equal(guard.begin({ client: OWNER }, now + 3_600_000), undefined);
});

test("lockouts escalate per client and strangers cannot occupy every password slot", () => {
  const guard = new LoginGuard();
  const source = { client: STRANGER };
  let now = 10_000_000;
  for (const expected of [120, 300, 600, 600]) {
    for (let index = 0; index < 10; index++) { assert.equal(guard.begin(source, now), undefined); guard.finish(source, false); }
    assert.equal(guard.begin(source, now), expected);
    assert.equal(guard.begin(source, now + 1000), expected - 1);
    now += expected * 1000;
  }
  const other = new LoginGuard();
  assert.equal(other.begin({ client: "a" }, now), undefined);
  assert.equal(other.begin({ client: "b" }, now), undefined);
  assert.equal(other.begin({ client: "c" }, now), 60);
  assert.equal(other.begin({ client: "c", browser: "known" }, now), undefined);
});

test("known browser markers expire and end with a password reset", () => {
  const browsers = new KnownBrowsers(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
  const id = "b".repeat(32);
  const marker = browsers.issue("hash-1", id, 1000);
  assert.equal(browsers.verify(marker, "hash-1", 2000), id);
  assert.equal(browsers.verify(marker, "hash-2", 2000), undefined);
  assert.equal(browsers.verify(marker, "hash-1", 1000 + 181 * 86_400_000), undefined);
  assert.equal(browsers.verify(marker.replace("b", "c"), "hash-1", 2000), undefined);
  assert.equal(browsers.verify(undefined, "hash-1", 2000), undefined);
  assert.equal(new KnownBrowsers(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey).verify(marker, "hash-1", 2000), undefined);
});
