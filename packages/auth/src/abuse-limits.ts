import { createHmac, hkdfSync, randomBytes, timingSafeEqual, type KeyObject } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { isIP } from "node:net";

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const REQUESTS_PER_CLIENT = 300;
const REQUESTS_TOTAL = 6_000;
const LOGIN_ATTEMPTS = 10;
// Escalating lockout after repeated login bursts: 2, 5, then 10 minutes.
const LOCKOUT_SECONDS = [120, 300, 600];
const UNKNOWN_FAILURES_PER_HOUR = 100;
const UNKNOWN_PASSWORD_SLOTS = 2;
const KNOWN_PASSWORD_SLOTS = 3;
export const KNOWN_BROWSER_MS = 180 * 24 * HOUR_MS;

/**
 * Name the network a request came from. The listener is loopback-only, so the peer is the local
 * tunnel and Cloudflare's CF-Connecting-IP is the only address a visitor cannot choose; the edge
 * overwrites it. X-Forwarded-For is never read. Without the header all callers share one bucket.
 */
export function clientNetwork(request: Pick<IncomingMessage, "headers" | "socket">): string {
  const peer = request.socket.remoteAddress ?? "unknown";
  if (!/^(?:::ffff:)?127\.|^::1$/u.test(peer)) return peer;
  const visitor = request.headers["cf-connecting-ip"];
  return typeof visitor === "string" && isIP(visitor) !== 0 ? networkOf(visitor) : "local";
}

/** One IPv6 customer controls a whole /64, so count that instead of each address. */
function networkOf(address: string): string {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/iu.exec(address);
  if (mapped) return mapped[1]!;
  if (isIP(address) === 4) return address;
  const [left = "", right] = address.split("%")[0]!.split("::");
  const head = left.split(":").filter(Boolean);
  const tail = (right ?? "").split(":").filter(Boolean);
  const width = head.length + tail.length + (tail.at(-1)?.includes(".") ? 1 : 0);
  const groups = [...head, ...Array<string>(right === undefined ? 0 : Math.max(0, 8 - width)).fill("0"), ...tail];
  return `${groups.slice(0, 4).map(group => Number.parseInt(group, 16).toString(16)).join(":")}::/64`;
}

/** Fixed one-minute window per client, with a high total that only bounds load and memory. */
export class RequestLimiter {
  private windowStart = 0;
  private total = 0;
  private readonly counts = new Map<string, number>();

  allow(client: string, now = Date.now()): boolean {
    if (now - this.windowStart >= MINUTE_MS) { this.windowStart = now; this.total = 0; this.counts.clear(); }
    const count = this.counts.get(client) ?? 0;
    // A client over its own limit must not use up the shared total.
    if (count >= REQUESTS_PER_CLIENT || this.total >= REQUESTS_TOTAL) return false;
    this.counts.set(client, count + 1);
    this.total++;
    return true;
  }
}

interface Attempts { windowStart: number; count: number; lockedUntil: number; level: number; lastLockoutAt: number }
export interface LoginSource { client: string; browser?: string | undefined }

/**
 * Bound password guessing without letting strangers lock the owner out. A browser that has logged
 * in before is counted on its own; every other attempt is counted per client network, and their
 * failures share an hourly budget so that guessing from many addresses stays slow.
 */
export class LoginGuard {
  private readonly sources = new Map<string, Attempts>();
  private active = 0;
  private failureWindowStart = 0;
  private unknownFailures = 0;

  /** Reserve one password check, or return the seconds to wait. Pair a reservation with finish(). */
  begin(source: LoginSource, now = Date.now()): number | undefined {
    const known = source.browser !== undefined;
    if (now - this.failureWindowStart >= HOUR_MS) { this.failureWindowStart = now; this.unknownFailures = 0; }
    if (!known && this.unknownFailures >= UNKNOWN_FAILURES_PER_HOUR) {
      return Math.ceil((this.failureWindowStart + HOUR_MS - now) / 1000);
    }
    for (const [key, entry] of this.sources) {
      if (now - Math.max(entry.windowStart, entry.lastLockoutAt) >= HOUR_MS) this.sources.delete(key);
    }
    const key = sourceKey(source);
    const entry = this.sources.get(key) ?? { windowStart: now, count: 0, lockedUntil: 0, level: 0, lastLockoutAt: 0 };
    this.sources.set(key, entry);
    if (now < entry.lockedUntil) return Math.ceil((entry.lockedUntil - now) / 1000);
    if (now - entry.windowStart >= MINUTE_MS) { entry.windowStart = now; entry.count = 0; }
    if (now - entry.lastLockoutAt >= HOUR_MS) entry.level = 0;
    if (++entry.count > LOGIN_ATTEMPTS) {
      const seconds = LOCKOUT_SECONDS[Math.min(entry.level, LOCKOUT_SECONDS.length - 1)]!;
      entry.level++; entry.lastLockoutAt = now; entry.lockedUntil = now + seconds * 1000;
      return seconds;
    }
    // Strangers can keep their slots busy, so one stays reserved for known browsers.
    if (this.active >= (known ? KNOWN_PASSWORD_SLOTS : UNKNOWN_PASSWORD_SLOTS)) return 60;
    this.active++;
    return undefined;
  }

  finish(source: LoginSource, valid: boolean): void {
    this.active--;
    if (valid) {
      const entry = this.sources.get(sourceKey(source));
      if (entry) entry.level = 0;
    } else if (source.browser === undefined) this.unknownFailures++;
  }
}

function sourceKey(source: LoginSource): string {
  return source.browser === undefined ? `client:${source.client}` : `browser:${source.browser}`;
}

/**
 * Marker for a browser that has completed an owner login. It grants no access and never replaces the
 * password; it only selects that browser's own attempt counter. A password reset invalidates it.
 */
export class KnownBrowsers {
  private readonly key: Buffer;
  constructor(signingKey: KeyObject) {
    this.key = Buffer.from(hkdfSync("sha256", signingKey.export({ type: "pkcs8", format: "der" }), "", "mac-operator known browser v1", 32));
  }

  issue(passwordHash: string, id = randomBytes(16).toString("hex"), now = Date.now()): string {
    const payload = `${id}.${now + KNOWN_BROWSER_MS}`;
    return `${payload}.${this.sign(payload, passwordHash)}`;
  }

  /** Return the browser id, or undefined for a missing, forged, expired or outdated marker. */
  verify(value: string | undefined, passwordHash: string, now = Date.now()): string | undefined {
    const match = /^([a-f0-9]{32})\.(\d{1,16})\.([a-f0-9]{64})$/u.exec(value ?? "");
    if (!match || Number(match[2]) <= now) return undefined;
    const expected = this.sign(`${match[1]}.${match[2]}`, passwordHash);
    return timingSafeEqual(Buffer.from(expected), Buffer.from(match[3]!)) ? match[1] : undefined;
  }

  private sign(payload: string, passwordHash: string): string {
    return createHmac("sha256", this.key).update(`${payload}.${passwordHash}`).digest("hex");
  }
}
