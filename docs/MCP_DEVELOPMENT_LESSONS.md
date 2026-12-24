# MCP Development Lessons (landmines checklist)

Source: code review of Mac-Operator-MCP on 2026-10-02 (PR #4 and follow-up review).
Status legend: **Fixed** = changed in code; **Accepted** = known trade-off; **Open** = not changed.
Everything here came from reading code; items marked "not run" were not exercised by tests in the review sandbox (Node 22).

## How to use this list

Before starting a new MCP server, walk through each entry and write down for your project: does it apply, and what is the decision.

## 1. Authentication and OAuth

### 1.1 Constant-time compare can throw instead of returning false
- Risk: `crypto.timingSafeEqual` throws if the two buffers differ in length. A corrupted stored hash or MAC then crashes the login or integrity check path instead of failing cleanly.
- Check: every call site compares byte lengths (or validates a fixed hex format) first.
- Seen in: `verifyPassword`, audit anchor MAC check. Status: **Fixed** (verifyPassword change not run).

### 1.2 Anonymous dynamic client registration can exhaust capacity
- Risk: an unauthenticated `/register` that stores records which never expire, behind a fixed record cap, lets anyone fill the cap and block real connectors from registering. The same shape applies to any unauthenticated endpoint that writes durable records (authorize transactions, sessions).
- Check: every anonymous write has an expiry, or an eviction rule that never deletes records referenced by a grant.
- Status: **Fixed** for clients (evict oldest clients with no grant) and, on 2026-12-24, for login pages (evict oldest sessions nobody logged in to). Expiry alone was not enough: 1,000 page opens filled the table for ten minutes.
- Note: deduplicating by name does not help; the attacker just varies the name.

### 1.3 Good baseline to copy
PKCE S256 only, exact redirect URI allowlist, refresh-token rotation with replay detection that revokes the grant, ES256 with algorithm allowlist, issuer and audience checks, token size cap, strict zod schemas on every record.

## 2. Rate limiting and lockout behind a tunnel

### 2.1 A tunnel hides the client address
- Risk: behind Cloudflare Tunnel (or any reverse proxy) every request reaches the origin from `127.0.0.1`. Per-IP limits become one global limit, and trusting `X-Forwarded-For` is spoofable.
- First decision: keep `trust proxy` off and use global limiters. Replaced on 2026-12-24, because any visitor could lock the owner out of login, and 300 requests a minute stopped every MCP call (the Edge status check shared the counter).
- Current rule: count per `CF-Connecting-IP`, trusted only from a loopback peer; keep `X-Forwarded-For` ignored; answer the credentialed internal route before any public limit; give browsers that logged in before their own login counter. Status: **Fixed**.
- Check: exhaust every public limit as a stranger, then confirm that the owner can log in and that internal calls still work.

### 2.2 Order of middleware decides what is protected
- Risk: a rate limiter placed after bearer authentication only limits authenticated callers. Anonymous floods are unlimited at that layer.
- Reviewed and downgraded: with bind host `127.0.0.1`, a token size cap, an algorithm allowlist and local-only signature verification, a bogus token costs one local verify. Status: **Accepted** (no code change).
- Check: the server binds loopback only; token verification does no network call before the signature is valid.

### 2.3 Check the perimeter before stating exposure
- Seen: a flaw reproduced on a scratch instance was not always reachable from outside, because the proxy in front already restricted some of the routes.
- Check: test each route through the public address, and report "flaw in the code" and "reachable by strangers" as two separate facts. Fix both kinds, because proxy rules change.

## 3. Storage and availability

### 3.1 Fail-closed storage can become fail-dead
- Risk: strict schemas plus "seal the whole store on any parse error" is safe, but one unreadable record, or a new field added in a later version, makes the whole auth service unavailable until fixed by hand.
- Check: records carry a schema version; there is a migration step; logs name the failing record kind.
- A lock held for a few seconds or a full disk is not corruption. Fail that one call and keep the store open; sealing on it blocked login until a restart. Status: **Fixed** on 2026-12-24.
- Status: **Partly fixed**. Fail-closed behavior is unchanged, but the error now names the record kind and the schema issue codes (never payload values or record ids), so a bad record can be found. A schema version and migration step for records are still **Open**.

### 3.2 Do not do write work on every request
- Risk: `store.prune()` runs a DELETE on every HTTP request, including anonymous ones. Fine at small scale, wasteful under flood.
- Better: run it on a timer or on write. Status: **Open**.
- Seen too: every audit append counted and summed the whole ledger to check its limits, about 30 ms at 100,000 events, several times per request. Better: keep running totals, restore them on rollback, and count again only when `PRAGMA data_version` shows that another connection wrote. Status: **Fixed**.

### 3.3 A check on one project must not decide whether the service starts
- Seen: startup repeated the Git safety check of every project with a worktree or a registered command, so one ordinary line in one `.git/config` stopped health and terminal tools too.
- Better: fail startup only for the service's own state. For one project, log it, start without it and repeat the check on every request. Status: **Fixed** (`refusedAtStartup`).

### 3.4 A hard storage limit needs a warning before it is reached
- Seen: the audit ledger refused every request at its limit, and nothing had reported that it was filling up.
- Better: warn from 80% in the log and to the owner, and repeat it more often near the limit. Status: **Fixed**. The warning exists (`AUDIT_LEDGER_NEARLY_FULL`), and the personal service deletes events older than the newest 100,000 (`AUDIT_LEDGER_PRUNED`).
- Before deleting from a ledger, list everything that reads old rows. Here startup checks, restart recovery and project pins did; deleting by age alone would have stopped the service from starting.

### 3.5 A bounded retry list must let finished items leave
- Seen: every restart retried the same oldest 100 `unknown` jobs, wrote 100 more audit events, and never reached the 110 newer ones. Their result could never change: the processes were gone, but nothing could prove that no child had escaped.
- Better: give "settled, but not proven" its own final result (`PROCESS_EXIT_UNPROVEN`), retry only results that can still change, take untried and newest items first, and record only a changed result. Status: **Fixed** for host task processes.

## 4. Operating a real machine through MCP

### 4.1 UI automation needs the target to be frontmost
- `mac_ui_observe` fails with `PRECONDITION_FAILED` ("running but is not frontmost") until the app is focused. Focus first, then observe. Observation without a screenshot (`capture_mode: none`) avoids capturing screen content.

### 4.2 Capability listing is not authority
- `enabled`, `implemented` and `planned` are separate. Terminal execution, test/build runs and coding agents showed `scope_not_granted` until the owner re-consented. Always call the capabilities tool before assuming a tool works.

### 4.3 OAuth login can fail silently on the client side
- Seen: leftover tabs for the terminal authorize page and a loopback callback (`127.0.0.1:<port>/callback`) showing "Network error". A callback that cannot reach the local client means the grant never completes. Check the local listener before blaming the server.

### 4.4 Keep secrets out of what you echo
- Authorization URLs in browser tabs contain `client_id`, `state` and `code_challenge`. Do not paste them into chats or tickets.

## 5. Build, test and CI environment

### 5.1 Runtime version drives which tests can run
- The project needs Node 24.7+ for native Argon2id. On Node 22 the auth test file fails at import (`node:crypto` has no `argon2` export), so none of its tests run.
- Check: pin the Node version in CI and in `engines`; put tests that do not need the native feature in separate files so they still run on older runtimes (the eviction test did this).

### 5.2 A "proof" is only what you ran
- Distinguish in PRs: ran and passed / typechecked only / not run and why.

### 5.3 Test storage changes on a copy of the real ledger
- Seen: small fixtures passed while the real ledger showed the problems: startup took minutes without an index, recovery retried the same 100 jobs, and each append took 30 ms.
- Check: take a private copy, open it with the old and the new build, and compare startup time, append time, totals, and a second and third restart. Never point a test at the live database or its anchor.
- Measure with the same options as production. Without the signed anchor an append looked over 400 times faster; with it, the real gain was less than 3 times.

### 5.4 Deploy one stored-data change at a time
- Order that worked: wait until no job is queued or running, stop the service, back up state and build output, check the backup, build, start, wait for the port, then call real tools.
- Before the change, write down which older release can still open the data afterwards. A pruned ledger, for example, cannot be opened by a release that does not know pruning.

## 6. Git and cloud-session pitfalls

- A 403 on `git push` is a permission problem, not a network problem; retrying does not help. Reconnect GitHub and make sure the app covers the repository.
- Session credentials are chosen at session start. After fixing access, the same session may still fail; a new session with the repo selected is the reliable fix.
- Temporary containers are reclaimed. Keep a patch (`git format-patch`) of anything unpushed.
