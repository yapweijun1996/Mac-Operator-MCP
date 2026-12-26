# Mac-Operator-MCP Progress

## Second-Mac health: temperatures, SSD SMART and alerts: DEPLOYED — 2026-12-26

`usage` adds `disks` (SMART, temperature, wear, media errors) and CPU/GPU temperature where `macmon` is installed. The service
checks each Mac every five minutes and notifies on this Mac after two bad readings; limits are in `docs/host-monitoring.md`.
Suite on Node 24: 2,479 passed, 19 skipped, 0 failed.

`9d80713` is live since about 14:40 +08 (about 13 s offline). `macmon` 0.12.3 was installed on this Mac and the new probe
script copied to the M4. After the start `mac_health` and a `host=m4` summary succeeded, and no `HOST_ALERT` was logged
over two check intervals. Later the same day, a new session read `usage` through MCP for both Macs: CPU and GPU
temperatures and SMART for two SSDs on each, all `verified` with 0 media errors. No alert has been seen on screen yet.
Backup: `MacOperator-backups/host-health-20261226-144020` (previous build `d898d50`); the old M4 script is beside the
new one as `host-probe.sh.before-sensors`.

## Second-Mac monitoring in the existing tools: DEPLOYED — 2026-12-26

`17374dc` is live from `~/MacOperator-app` since about 14:20 +08, about 14 s offline. `mac_system_summary` takes `host`
(`local`/`m4`) and `include_usage`; `mac_process_list` takes `host`. See `docs/host-monitoring.md`. No new tool or scope.
Suite on Node 24 before the commit: 2,476 passed, 19 skipped, 0 failed.

Live through MCP: `mac_health`, the local summary, `host=m4` summary, `host=m4` process list and, later the same day,
`include_usage` for both hosts. The claude.ai client had kept the old input schema and sent the boolean as text; it worked
in a new session after the connector was reconnected. The M4 key can only run the probe script. Backup:
`MacOperator-backups/host-monitoring-20261226-141955` (previous build `462af92`). Pushed to GitHub through `53353db`.

The audit evidence for a `host=m4` process list said "native metadata". The fix went live with `d898d50` at about 14:32 +08
(about 12 s offline); `mac_health` and a `host=m4` process list with the new wording succeeded. Backup:
`MacOperator-backups/audit-wording-20261226-143208` (previous build `17374dc`).

## Unstarted terminal commands recorded as failed: DEPLOYED — 2026-12-26

`462af92` is live from `~/MacOperator-app` since 13:50 +08, about 15 s offline. A `mac_terminal_exec` refused before the shell
was spawned (missing `cwd`, no free process slot) was saved as an `unknown` Job; it is now `failed` with the reason. Full
suite on Node 24 before the commit: 2,468 passed, 19 skipped, 0 failed. After the start, `mac_health`, a terminal command, a
missing-`cwd` refusal and its same-key replay behaved as expected; the capacity case was checked by the test only.

The clone was fast-forwarded from the local checkout, not from GitHub: `462af92` and this entry are not pushed. Backup:
`MacOperator-backups/terminal-unstarted-20261226-134952` (previous build `1db5233`). Node 26, the default `node` on this
Mac, fails the terminal tests on unchanged code; use `/opt/homebrew/opt/node@24`.

## Running code moved out of ~/Documents: DEPLOYED — 2026-12-24

The service runs from `~/MacOperator-app` (clone of `main` at `1db5233`), live since 22:38 +08, about 7 s offline. Before the
switch the clone passed the full suite (2,467 passed, 19 skipped, 0 failed). After it, `mac_health`, `mac_capabilities`,
`mac_terminal_exec` and the public metadata route succeeded. A restart while `~/Documents` access is unanswered was not
tested. Deploy and rollback steps: `docs/personal-deployment.md`, "Where the running code lives".

## Code review of auth, broker and edge: ALL 14 FINDINGS FIXED AND DEPLOYED — 2026-12-24

| Commit | Change | Live since (+08) |
|---|---|---|
| `fb293d6` | Login and request limits count per visitor; internal routes come before public limits; a full session table evicts the oldest unauthenticated sessions; a busy or full database no longer seals the auth store | 15:30 |
| `aaa0fe0` | An unsafe Git setting in one project no longer stops startup | 15:45 |
| `2b35dd0` | Warning from 80% of either audit limit | 15:45 |
| `dd354bc` | Audit events older than the newest 100,000 are deleted automatically, without an archive (owner decision) | 15:58 |
| `db13204` | Restart recovery reaches new leftovers and stops repeating settled jobs | 16:05 |
| `0eb2945` | Audit appends keep running totals instead of counting the ledger | 16:11 |

Last full local suite, at `0eb2945`: 2,441 passed, 19 skipped, 0 failed. Each deployment took a stopped-state backup and was
followed by a successful `mac_health` and `mac_terminal_exec`; the last one was offline for about 15 s.

Measured on a copy of the live ledger (101,299 events): one append went from 46 ms to 17 ms with the signed anchor, and from
34 ms to under 0.1 ms without it, so the anchor is now nearly all of the cost. Live, a trivial terminal command took 227 and
276 ms before and 144, 172 and 180 ms after; that is too few samples for more than a rough comparison.

Rollback: `0eb2945` changes no stored data. The first automatic pruning ran at the 16:05 start, so a release older than
`dd354bc` refuses this ledger; going back that far needs the backup taken before that start and loses everything recorded since.

`7f4b8ac`, live since 16:22: replacing a file no longer drops its permission bits. The deployment also rebuilt the native
addon. The deployed build kept mode 755 on a scratch repository. The two live tools were not exercised end to end, because
every write needs an owner approval. The request records kept on this installation show no successful write by either tool.

`237a118`, live since 16:38: a terminal session that ends after its Job lease expired (sleep, long stall) is saved as
`unknown` and frees its slot; before, two of them blocked `mac_terminal_session` until a restart. Checked live: two sessions
at once, input and output, stop, and a new session afterwards. The expired lease itself was only tested with a simulated
clock. Full local suite: 2,447 passed, 19 skipped, 0 failed.

`09e1dd8`, live since 16:49: a patch over several files that is stopped (authority, timeout, cancellation, shutdown) restores
the files it already changed, or names the ones it could not restore. Checked with the deployed build on scratch folders; the
live tool was not exercised, because every write needs an owner approval. Full local suite: 2,456 passed, 19 skipped, 0 failed.
The connector got 401 until 16:50:37, because its 300 s access token expired during the restart; it then refreshed by itself.

`24e344d`, live since 17:02 (offline for about 9 s), closes the last three findings. Reads of one tool count from their start,
so at most 4 run at once and others wait. Read-only workers blocked in the kernel are replaced (up to 16). When a limit is
reached, the service logs `READS_STUCK` and restarts itself once idle, at the earliest 10 minutes after a start. A worktree
folder deleted by hand gives a warning in the list and can be removed and created again. Full local suite: 2,467 passed, 19
skipped, 0 failed. Workers blocked on a FIFO stood in for a dead mount in the tests. Not exercised: the automatic restart on the live
service, and the worktree tools live, because the current profile does not enable them.

The recovery of old jobs finished at the 16:22 start.

## Audit ledger full, every request refused: FIXED AND DEPLOYED — 2026-12-24

At 06:33Z the ledger reached its default bound of 100,000 events (57 MiB of the 128 MiB byte bound), and every MCP call
returned `Audit retention bound reached`. The chain and the anchor were intact. About 65% of the events came from
`mac_terminal_exec` (five per successful command, with its approval issue) and 33% from `mac_capabilities`, polled about
every 30 s. The busiest day, 2026-12-23, wrote 23,428 events.

A restart does not help. On a private copy the deployed build ran for 158 s and then failed with the same error, because
eight unfinished requests each needed a reconciliation event. Those 158 s were a second defect: startup looks up the
audit intent of each of 12,950 approved requests, and `audit_events` had no index on `request_id`.

Fix: bound raised to 200,000 events, an index on `audit_events(request_id, event_type)`, an export budget of 320 MiB
(100,000 events already take 81 MiB, so the old 128 MiB would have failed near 157,000), and
`scripts/export-audit-archive.mjs`, which exports a full ledger without opening the Broker store. On the copy: export
and readback of 100,000 events verified with the database hash unchanged; startup 4.1 s with all eight requests
reconciled; at 200,000 events startup took 4.9 s, the next append was refused and the export still worked (2.4 GB peak
memory). Full suite: 2,399 passed, 19 skipped, 0 failed.

Deployed at 14:54 +08 after the encrypted export of all 100,000 live events was read back and matched the live tail. The
service listened again 11 s after start, the eight requests were reconciled, the chain continued from event 100,000, and
`mac_health` and `mac_terminal_exec` succeeded. A build older than `0759fc9` can no longer start on this ledger, because it
now holds more than 100,000 events; roll back only to a build with the higher bound.

The two gaps left open here, no rotation or warning and a full-table sum on each append, were closed the same day; see
the entry above.

## Session slots held by hung requests: FIX CODED, NOT DEPLOYED — 2026-12-09

From 10:19Z every MCP call returned `Session request capacity is exhausted`. Eight
`mac_capabilities` requests (received 10:04:55Z to 10:07:32Z) stayed RUNNING for
over 40 minutes and filled the per-session limit of 8. Before 10:04:55Z the same
tool always answered at once, the GUI helper was last launched at 10:03:00Z and
never again, and the supervisor had no child process and an idle event loop. So
the requests waited on a promise that never settled before the helper was
started. A process sample of the stuck service then showed all four libuv
threadpool workers blocked inside the kernel `open()` call for the whole sample,
so every later `fs.promises` call queued behind them with nothing to wake it.
The restart on 2026-12-09 19:19 reproduced it: the new supervisor blocked on its
first `open()` of a `package.json` under `~/Documents`, the log showed the sandbox
asking TCC about `node` and getting no Full Disk Access, and the service started
only after the owner answered a macOS access prompt on screen. So the likely
cause is a pending Documents-folder consent that headless `node` cannot answer
(inferred, the dialog itself was not seen). The four earlier blocked opens were
not matched to a path. The same files open instantly from a fresh process, and
the probe run alone took 130 ms. Nothing bounded such a wait, because the
probe's 2.5 s deadline only limits child processes, and a client that retries
every 20 s turned one lost promise into a full outage.

Fix: `Broker.guiHelperStatus` gives up after 5 s with `GUI_HELPER_PROBE_TIMEOUT`
(fail closed), and every read-only request is failed with a retryable TIMEOUT at
its tool timeout plus 5 s, which releases its slot. Both log a warning naming the
tool. Mutations are unchanged, because they must not claim a command did not run.
A thread-pool watchdog covers the case those cannot: it tests a file call every 10 s
and, after 3 silent checks, logs `THREADPOOL_STARVED` and exits for launchd to restart.
Tests: two new cases in `gui-helper-broker.test.ts`; the broker package passed in
an isolated copy once the fault-injection native module was built. Restarting
the service clears the stuck slots, as `reconcileInterruptedRequests` fails
interrupted read-only requests at startup.

## Startup failure reason and low disk warning: CODE DONE, NOT DEPLOYED — 2026-12-01

A failed start now logs a second `Failure (...)` line with safe fields only. The
supervisor logs `LOW_DISK_SPACE` below 5 GiB and shows a rate-limited macOS
notification. In an isolated copy: build, typecheck, lint, process-boundary and
doc checks passed, auth tests passed 187/187, and a temporary anchor lag printed
the mismatch reason. Broker and edge tests were not rerun. The notification
script compiles but was not shown. The running service still has the previous
build until it is rebuilt and restarted.

## Outage from a full disk and an audit anchor lag: RECOVERED — 2026-12-01

The data volume filled with temporary copies from unrelated work. The service
crashed at 15:18 with the audit anchor one committed event behind SQLite, and
every restart then failed closed with `Audit anchor does not match the persisted
audit tail`. Freeing space alone did not recover it. The owner ran
`scripts/repair-audit-anchor.zsh` (anchor 10373 to 10374); the service stayed up,
and screenshot, window click and typing passed through the hosted connector.
Desktop-level click, browser actions and secure fields were not tested.

Open: the startup failure message hides the underlying error, and nothing warns
before the disk fills.

## Owner desktop enablement and one-command script: DONE — 2026-12-01

The owner enabled persistent desktop computer use on the running O1 service
(`policy-2`). A `mac_app_focus` of Chrome that had been denied for missing
approval then succeeded. Click, typing and desktop capture were not tested.

`scripts/enable-full-access.zsh` repeats the procedure with a new backup per
run and restores it on failure. It passed stubbed success, cancel, active-Job,
failed opt-in, crash-loop and non-interactive cases; it has not run against a
live service.

Open observation: a failed-state copy dated 2026-11-30 beside the live state is
in desktop mode. A link to the ledger fix in `9c32b1e` is inferred from timing
and not verified.

Details: [troubleshooting](docs/gui-computer-use.md#troubleshooting-a-gui-approval-denial)
and [one-command enablement](docs/personal-deployment.md#one-command-enablement).

## Current BUG-51 through BUG-53 remediation and Git integration: DONE — 2026-10-15

Project discovery now merges directory pages by canonical root/type before
applying result limits. Depth omissions set `truncated` while later pages and
siblings continue; ignored folders, symlinks and Xcode interiors stay excluded.
Text-search explanations share execution's content-read capability mapping,
bind detailed requests to the first search path, and authorize every extra root.

Verification: **2,394 total; 2,375 PASS, 0 FAIL, 19 SKIP** across 248 source-backed
files, including 15 new cases in this batch. Focused suites: 140 PASS, 0 FAIL,
6 existing skips. Original triggers failed before repair and pass afterward.
Build/native fault build, typecheck, style, docs, matrix, process-boundary and
58-contract checks pass. Full-suite concurrency is four, with unchanged timeouts
and assertions; obsolete compiled artifacts without source remain excluded and
preserved.

The report contains **53 findings: all 53 fixed locally, zero open**. The
cumulative BUG-38–53 repairs, regression tests and documentation are committed on
`codex/fix-review-bugs-38-53` and fast-forwarded into local `main`, as requested.
No remote push, deployment or live-service change occurred. Earlier progress and
batch evidence below describe historical states before this integration.

Details: [repair and integration evidence](evidence/2026-10-15-bugs51-53-remediation.md).
Node 24 runtime acceptance, existing opt-in/platform/integration skips and live
production/release acceptance remain outside this verification. Next step:
review or publish the verified local commit when remote delivery is wanted.

## BUG-49 through BUG-50 remediation (historical): DONE locally — 2026-10-15

Python project dependency arrays now handle supported inline/multiline string
layouts, comments, quoted markers and escapes without silently dropping items.
Unsupported/malformed arrays return warnings. Existing metadata/security limits
and Poetry behavior are preserved; no parser dependency or package execution was
introduced. Named Xcode project/workspace directories now identify their parent
Swift project using existing bounded marker labels. Automatic discovery excludes
links, lookalike files and traversal into discovered bundle internals.

Verification: **2,379 total; 2,360 PASS, 0 FAIL, 19 SKIP** across 247 files,
including 31 new cases. Focused suites pass 36 tests. Build/native fault build,
typecheck, style, docs, matrix, process-boundary and 58-contract checks pass.
The single full run used four concurrent files and unchanged timeouts/assertions.

The report contains **53 findings: 50 fixed locally and three open**
(BUG-51 through BUG-53). Scope, regression details and verification:
[repair evidence](evidence/2026-10-15-bugs49-50-remediation.md).
Supported formats and discovery behavior:
[Python/Xcode metadata](docs/mba-operational-tools.md#python-and-xcode-project-metadata).

Source/tests/docs remain uncommitted. No commit, push, deployment or live-service
change occurred. Node 24, actual Python dependency resolution/Xcode execution and
the existing 19 opt-in/platform/integration skips remain unverified. Next priority:
BUG-51–53; pagination identity and depth completeness are not claimed repaired.

## BUG-47 through BUG-48 remediation (historical): DONE locally — 2026-10-15

Application inventory now prioritizes running apps and reports incomplete results
at capacity or discovery limits. Running-only queries skip installed discovery.
Standard Utilities apps and bounded ordinary nested app folders are discoverable;
symlinks and bundle/package interiors are excluded. App-open returns an incomplete-
inventory error before launching when it cannot establish target presence.

Verification: **2,348 total; 2,329 PASS, 0 FAIL, 19 SKIP** across 246 files,
including 24 new cases. Focused suites pass 36 tests. The final isolated suite
used four concurrent files; earlier Git-clone fixture timeouts were rechecked
successfully without relaxing assertions/timeouts. Build/native fault build,
typecheck, style, docs, matrix, process-boundary and 58-contract checks pass.

The report contains **53 findings: 48 fixed locally and five open**
(BUG-49 through BUG-53). Regression details and verification:
[repair evidence](evidence/2026-10-15-bugs47-48-remediation.md).
Operational scope and limits:
[application discovery](docs/mba-operational-tools.md#application-discovery).

Read-only host inventory verified Activity Monitor's Utilities metadata. App-open
execution was tested with simulated process effects; no real app was launched.
Source/tests/docs remain uncommitted. No commit, push, deployment or live-service
change occurred. Node 24, physical app launch/GUI authorization and the existing
19 opt-in/platform/integration skips remained unverified. At that revision, the next priority was BUG-49/50.

## BUG-45 through BUG-46 remediation (historical): DONE locally — 2026-10-15

Revoked GUI grants now release hot capacity through transactional, bounded
consent tombstones. Ordinary history expires only after the maximum Broker
preview lifetime; default-browser revocations remain durable. A full history
kind retains the original revoked record rather than dropping replay evidence.
The existing total/per-kind and active-session limits remain in force.

Default-browser identity now uses an unambiguous fixed-length digest and
recognizes both legacy active grants and revocations. Long schema-valid owner
IDs work without expanding browser, desktop or explicit-approval authority.
The report contains **53 findings: 46 fixed locally and seven open**
(BUG-47 through BUG-53).

Verification: **2,324 total; 2,305 PASS, 0 FAIL, 19 SKIP** across 245 files,
including 18 new cases. Focused suites pass 45 tests. Build/native fault build,
typecheck, style, docs, matrix, process-boundary and 58-contract checks pass.

Verification and compatibility details:
[repair evidence](evidence/2026-10-15-bugs45-46-remediation.md).
Operations and rollback constraints:
[GUI consent history](docs/gui-computer-use.md#gui-consent-history-and-capacity).
Source/tests/docs remain uncommitted; no commit, push, deployment or live-state
change occurred. Node 24, live OAuth/GUI acceptance and the existing 19 opt-in/
platform/integration skips remained unverified. At that revision, the next priority was BUG-47/48.

## BUG-42 through BUG-44 remediation (historical): DONE locally — 2026-10-15

Executable source files now retain normalized execution permission through
snapshot, writable/read-only staging, guest edits and host import. Host imports
never accept guest-requested execution for new/nonexecutable files. Terminal
stop reads committed state without decoding output. Host and guest UTF-8 reads
return complete characters with accurate byte continuation and returned-byte
hashes; invalid encodings and too-small/unaligned ranges still fail explicitly.

Verification: **2,306 total; 2,287 PASS, 0 FAIL, 19 SKIP** across 244 test
files, including 34 new regression cases. Build/native fault build, typecheck,
style, docs, matrix, process-boundary and 58-contract checks pass.

The report contains **53 findings: 44 fixed locally and nine open**
(BUG-45 through BUG-53). Regression and verification details:
[repair evidence](evidence/2026-10-15-bugs42-44-remediation.md).
Read behavior: [operational guide](docs/mba-operational-tools.md#file-read-pagination).
Permission/upgrade constraints: [V2 runbook](docs/MAC_OPERATOR_V2_RUNBOOK.md#workspace-execution-permissions).

Source/tests/docs remain uncommitted. No commit, push, deployment or live-service
change occurred. The native addon must be rebuilt alongside the source release;
Node 24, live Docker/VM acceptance and the existing 19 opt-in/platform/integration
skips remained unverified. At that revision, the next priority was BUG-45/46.

## BUG-38 through BUG-41 remediation (historical): DONE locally — 2026-10-15

The four authorized fixes are implemented with 26 new regression cases:
root-helper cleanup always attempts both endpoints, Edge status reads settle
on incomplete EOF or an absolute deadline, auto-deploy recovery is serialized
by an owner-only SQLite kernel lock, and completed worktree removal retries
never delete a kept/recreated branch. The report now contains **53 findings:
41 fixed locally and 12 open** (BUG-42 through BUG-53).

Repair-revision current-source suite: **2,253 PASS, 0 FAIL, 19 SKIP** across
242 files (2,272 tests). Build/native fault build, typecheck, style, docs,
matrix, process-boundary and 58-contract checks pass. The earlier three stale
compiled-test failures remain outside the source-backed suite; the ignored
artifacts were preserved. Original triggers and current status:
[bug report](CODEBASE_BUG_REVIEW.md). Exact verification, compatibility and
limits: [repair evidence](evidence/2026-10-15-bugs38-41-remediation.md).

No new dependency or worktree format migration is required. Auto-deploy adds
an independent persistent `lock.sqlite`; preserve its identity while in use.
Completed removal replay reports current branch existence and leaves any
remaining branch for separate owner cleanup. Operations are updated in the
[lock guide](docs/auto-deploy.md#lock-recovery) and
[worktree runbook](docs/MAC_OPERATOR_V2_RUNBOOK.md#inventory-reconciliation-and-removal).

Source/tests/docs are uncommitted in this checkout. No push, deployment or live
state change occurred. Node 24, real privileged/root-helper deployment and the
19 opt-in/platform/integration skips remain unverified. At that revision, the next implementation priority was BUG-42 through BUG-44.

## Initial codebase review: DONE; 16 P2 defects OPEN at review time — 2026-10-15 (historical)

Reviewed clean `main` at `a7d599934d3def5105b24871cf5229d75fecea24` using
KB-MCP project recall, the SCMC and code/documentation-sync skills, independent
module reviews, and disposable reproductions. BUG-38 through BUG-53 are 16 new
confirmed P2 findings; no new P0/P1 was confirmed. The report now retains
53 findings: 16 open and 37 historically fixed. Source remains unchanged.

Prioritize root-helper cleanup, bounded Edge status completion, auto-deploy lock
recovery and worktree-removal replay, then script/UTF-8/terminal behavior and
grant/inventory/parser/diagnostic defects. Exact triggers, impact and repair
verification criteria: [bug report](CODEBASE_BUG_REVIEW.md).

Current-source verification: **2,227 PASS, 0 FAIL, 19 SKIP** across 242 test files
(2,246 tests), plus build/native fault build, typecheck, style, docs/matrix/
process-boundary and 58-contract checks. The ordinary `npm test` glob separately
reports three failures from two obsolete ignored compiled files; the passing
run enumerated only tests with current tracked source. Those artifacts were
preserved. Reproduction methods, coverage and exact result distinction:
[review evidence](evidence/2026-10-15-codebase-review.md).

Only Markdown changed. No source repair, commit, push, service mutation or
deployment occurred. Live OAuth/GUI/Docker/root/VM paths, Node 24 and the 19
skipped cases were not newly verified. Earlier live-service and PREDEPLOY
records below remain dated historical observations, not fresh runtime checks.

## Current service: AVAILABLE; authenticated MCP verified; deployment acceptance PARTIAL — 2026-10-13

Follow-up at 15:41 UTC found another deployment workflow had installed
`17bbdfd699d6a66c7dfafea4263470b98fec57ef`. Preserve that running release:
this follow-up did not deploy, roll back, switch an image/evidence binding or
restart the service. The exact original pinned image was restored earlier from
the 2026-10-05 archive; the prepared replacement image remains unused.

Verified now: PM2 `online`, PID 54278, zero restarts and no PID/restart-count
change during a 20-second window; original Engine/image identity and evidence
hash match. Signed policy, Auth configuration, runtime configuration and worktree
inventory are byte-identical to the stopped-state backup. Only Edge's release
directory, contracts directory and source revision differ from that backup.
Public unauthenticated `/mcp` returns 401; independent `/terminal/mcp` returns
the expected 404. Actual authenticated `mac_health`, `mac_capabilities` and a
read-only `mac_terminal_exec` smoke call pass. Installed GUI identity,
LaunchServices, Accessibility and Screen Recording checks pass through
`mac_capabilities`. These checks establish availability, not full deployment
acceptance.

PREDEPLOY-01 and PREDEPLOY-02 remain unresolved. A further supervisor drift,
PREDEPLOY-03, is verified: the installed service has `max_restarts: 3`,
`restart_delay: 5000` and no explicit `min_uptime`. The bounded 60/5000/30000
policy previously applied to the old service was not retained in this deployment.
No live policy correction was performed during this read-only follow-up.
The focused auto-deploy/cutover/recovery suite passes **71/71**.
See [current follow-up evidence](evidence/2026-10-13-predeployment-acceptance.md#authenticated-follow-up-and-installed-release-readback)
and [PM2 restart policy](docs/auto-deploy.md#pm2-restart-policy).

## Earlier pre-deployment acceptance: PARTIAL; recovery approval was pending — 2026-10-13 (historical)

The BUG-29 through BUG-37 repairs and documentation are committed locally as
`a7f24509eeb668c63334e1b154fc6b1b1300474b`; no push or repair rollout occurred.
The installed `09dd85b` service was healthy before its consistent state backup.
The complete stopped snapshot contains 554 files / 101,882,778 bytes, with
matching file content and ownership/modes. Its directory is owner-only.

The original service could not restart because its approved Docker image was
absent from the configured OrbStack Engine at restart. Startup failed closed;
the retry loop is stopped while the original release is recovered. A replacement
image is prepared from the retained pinned build inputs. Its public helper-file
permissions were corrected after actual build acceptance found an `EACCES`.
The corrected final image passed 17 physical checks, actual Codex read/write,
site build, approved Git commit and 16 fresh mapped runtime checks. Its private
archive retains the exact manifest. No production binding changed: automatic
approval review rejected switching the image/evidence and restarting without
explicit owner authorization. The original service remains stopped, awaiting
that approval. The new rollout is NO-GO: the installed test profile's input is
secret-filtered, and one historical active worktree has a stale primary Git
configuration identity. Preserve both guards and reconcile the causes.
Full evidence, backup location and the reviewed recovery action:
[pre-deployment record](evidence/2026-10-13-predeployment-acceptance.md).

## Current BUG-29 through BUG-37 remediation: DONE locally — 2026-10-13

All nine authorized P2 repairs are implemented and regression-verified. The
working tree now contains fixes for all 37 recorded findings (28 historical,
nine new). OAuth polling preserves valid scope expiry and detects genuine live
scope loss; Git commits use approved private index snapshots and actual commit
readback; worktree history releases capacity while keeping old retry keys.
Patch bytes, policy diagnostics and Git/Docker completeness are corrected.

Final repair-revision suite: **2,226 PASS, 0 FAIL, 19 SKIP** across 242 test files
(2,245 total; 32 new regression cases). Build/native fault build, typecheck,
style, docs/matrix/process-boundary checks and 58 contracts pass. All process
regressions that failed under the restricted sandbox pass in the final approved
host test run. Evidence and per-finding results: [bug report](CODEBASE_BUG_REVIEW.md).

Worktree compaction lazily publishes archive records before a versioned manifest;
older binaries reject the new format. Preserve the whole state directory for
backup and reconcile later work before a rollback. Git snapshot overrides are
limited to live Broker-created snapshots; general task profiles still deny them.
Operational details: [V2 runbook](docs/MAC_OPERATOR_V2_RUNBOOK.md).
The repairs were verified and committed locally as `a7f2450`. A separate workflow
has since installed descendant `17bbdfd`; current availability and incomplete
deployment acceptance are recorded above. The full host suite under Node 24 and
the live/opt-in skipped paths remain unverified.

## Codebase review before remediation: DONE; 9 P2 repairs identified — 2026-10-13

Reviewed main `09dd85b99b7ffc0246a14f85959a7b49473d7abc`. Confirmed nine
currently open P2 defects (BUG-29 through BUG-37) using ten disposable/synthetic
trigger checks, and restored the missing BUG-15 through BUG-28 records.
All 28 historical findings are fixed in this source revision. Recommended repair
order starts with false OAuth session revocation and Git staged-content integrity,
then worktree lifecycle and the remaining functional/completeness defects.
Current-source suite: **2,194 PASS, 0 FAIL, 19 SKIP** across 242 test files.
Build/native fault build, typecheck, lint, docs/matrix/process-boundary checks and
58 contracts pass. Full evidence, reproduction conditions, coverage limitations
and documented risks: [codebase bug report](CODEBASE_BUG_REVIEW.md).
Only review documentation changed; no runtime fixes, production verification,
deployment, commit or push were performed. Existing tests do not close the new
findings; live/opt-in skipped paths remain unverified.

## Historical original 14-bug remediation — 2026-10-11

The original 14 findings in `CODEBASE_BUG_REVIEW.md` are fixed and regression-verified.
Current-source full suite: **2,140 PASS, 0 FAIL, 19 SKIP** across 240 test files.
Build/native fault build, typecheck, lint, documentation/matrix/process-boundary
checks, 58 contracts and five native canonical vectors pass. Independent
terminal/native and deployment review accepted the final changes; 5,656
synthetic terminal boundary cases also passed. Complete repair details,
compatibility trade-offs and excluded checks: [bug report](CODEBASE_BUG_REVIEW.md).
No production deployment, state change, commit or push was performed. Two
obsolete ignored compiled tests remain excluded from the current-source suite;
real browser/service acceptance and the 19 skips remain outside this claim.
External npm advisory and KB transfer operations were not performed after
automatic approval review rejected the outbound disclosures.

## Historical Mac mini deployment: DONE — 2026-10-05

Latest GitHub main `5fbc317` is installed as `personal-20261005-5fbc317`.
The preexisting restart loop was caused by a deleted pinned Docker task image;
a rebuilt image passed fresh physical and actual Codex acceptance before its
protected runtime/evidence binding was updated. Signed policy and OAuth
permissions are preserved. Complete regression: 2,004 PASS, 19 SKIP, 0 FAIL.
Public V2 reads and independent owner-terminal execution/revocation passed.
The installed GUI identity and both production permissions are retained.
Exact deployment, limitations and recovery steps:
[evidence](evidence/2026-10-05-mac-mini-latest-deployment.md).

## Owner terminal PTY sessions: implemented on local branch, not deployed

2026-10-02: branch `feat/terminal-pty-sessions` adds `mac_terminal_session` (start, write,
read, stop) as an interactive PTY shell under the existing `mac.terminal.exec` scope and
delegated issuer, with a per-call approval for every write. ProcessSupervisor gained opt-in
streaming stdin/output. The tool is in the O1 tool list (O1 39, V2 50) but disabled in the
default policy and absent from existing signed policies. `personal-service.js terminal-sessions
<state> <revision> --enable` re-signs a pre-session O1 or V2 state with only that tool added (no
reconnect needed; see `docs/owner-terminal.md`); rehearsed on a provisioned O1 state and on a synthetic V2
state (fabricated runtime config and evidence; the upgrade reads but never contacts Docker/Codex) on the
MacBook Air, not yet run against a real V2 state or the live service. Not merged or deployed. Design and limits: `docs/owner-terminal.md`,
`docs/FULL_ACCESS_DESIGN.md`.

## Current Chrome GUI repair: PASS — production verified

2026-10-02: unified native AX/CG window resolution and stable process/window
identity, fixed strict Boolean serialization and browser navigation readback,
and completed existing launch/focus consent delegation without widening policy.
Final installed `personal-20261002-gui-window-c` and native bytes match source.
Production gui_launcher TCC readback is Accessibility=true / ScreenRecording=true.
Real MCP health, app inventory, open, focus, active/none/selected observations,
HTTPS address navigation, safe checkbox action, non-secure text entry and final
screenshot postcondition passed on the same logical Chrome window. Secure fields,
web submission and an unapproved app deny. Full regression: 1626 PASS, 18 SKIP,
0 FAIL; typecheck/native build/lint/contracts/document gates pass. Details:
`evidence/2026-10-02-chrome-window-resolution.md`.

## Current V2 task progress: 100% — DONE

V2 production completion (2026-10-02): source/physical/YAP/public acceptance PASS;
all 11 requested Definition-of-Done gates verified. Implementation commit
`6e332f1d3adeaaccdb100a03cf0a990b3fef96ad` is merged to local main and live.
Branch: `codex/v2-production-executor`. Disposable pinned containers and the
constrained Codex 0.153.4 inference controller replace the missing production
executor without promoting the rejected staging boundaries. Final image:
`sha256:540f2d2753dc5674d05ec0cb7963a1fbb75b77f1fdeaa63c48a3825660aa01c4`.
Actual physical enforcement passed six runs of 17/17 checks, including
cancellation, Broker SIGKILL, independent deadlines, exact recovery and
concurrent isolation. Actual YAP Codex readonly/write, registered test/task/build,
explicit stage, local commit and review passed; primary HEAD/index/source/status
were identical before/after. Synthetic commit: `e24ffbb64b9efd5895a03fef37dcdb46d140483b`.
Existing unrelated user changes are preserved. Ordinary fresh coding grants
exclude host terminal; push and other high-risk actions remain denied. Exact
current results: `evidence/2026-10-02-v2-production-gateway.md` and
`docs/MAC_OPERATOR_V2_CHANGE_REPORT.md`. The older entries below are historical
and retain the broader 92% formal installer/signing status separately. Standard
regression: 1577 PASS, 18 opt-in SKIP, 0 FAIL. Public coding read/write/test/build/
local commit/review passed twice with primary unchanged; 27 scopes/48 tools.
Old read grants passed 29 tools/26 real reads without scope expansion. Exact
owned synthetic worktrees were cleaned; branches remain local. Push stays denied.

V2/O1 source integration (2026-10-02): deployed and merged to local main at
`2c37194d9bd822e78ad088f61d79a5f91061e152`. Standard npm test: 1313 PASS,
17 SKIP, 0 FAIL; 57 contracts
verify; dependency audit reports zero vulnerabilities. Independent review
accepted the canonical native-write authorization fix with 55 related tests
passing and no unresolved P0/P1. The signed O1 policy remains 24 scopes/38 tools;
V2/task execution stays disabled. Release `personal-20261002-v2a` is healthy;
public OAuth checks passed 38-tool owner discovery, 27-tool read-only discovery,
26 reads for each grant, terminal idempotency/timeout/revocation cancellation
and denied writes outside the project. PM2 configuration is saved. No push.
Deployment evidence: `evidence/2026-10-02-v2-o1-personal-rollout.md`.
Production Codex isolation and YAP-MCP acceptance remain at 55%.

V2 safe development gateway (2026-10-01): PARTIAL, 55% acceptance completion
(6 of 11 gates verified). Additive worktrees, gateway admission, asynchronous
managed jobs, registered validation, Git review and audit are implemented;
1305 tests pass, 17 skip, and 56 contracts verify. Production coding isolation,
credential-free inference and the actual YAP-MCP E2E remain pending. V2 tools
stay default-disabled; no live V2 policy/service migration or push occurred.
Design: `docs/MAC_OPERATOR_V2_DESIGN.md`; operator runbook:
`docs/MAC_OPERATOR_V2_RUNBOOK.md`; exact evidence and remaining gates:
`evidence/2026-10-01-v2-gateway-validation.md` and
`docs/MAC_OPERATOR_V2_CHANGE_REPORT.md`.

Historical direct task unblock check (2026-10-01): BLOCKED at that checkpoint.
The then-live G1 policy and
OAuth configuration omit task authority, and the personal supervisor has no
task registry or executor. The physical Seatbelt probe and focused runner
checks pass, but the available experimental boundaries do not supply an
accepted deployed task executor. The root-helper route lacks its installed
helper/signing material, and non-interactive administrator access is unavailable.
No live policy or service was changed. The next step is an accepted isolated
executor deployment, followed by named-profile, signed-policy, OAuth and real
task-call verification. Evidence:
`evidence/2026-10-01-direct-task-run-enablement.md`.
Later V2 production acceptance is recorded in
`evidence/2026-10-02-v2-production-gateway.md`; this G1 check does not describe
the current deployment.

Personal owner terminal (2026-10-01): O1 is live under explicit owner opt-in
and OAuth consent, with 38 tools and 24 scopes. The public verifier passed
31-second terminal/CLI/network/file execution, idempotency, timeout, durable
cancellation after grant revocation, and 26 existing read calls. Old read
scope grants still expose only 27 tools. Full regression: 1,274 passed,
17 explicitly skipped, 0 failed. The previous G1 release/state is preserved
for rollback. This completes the requested owner-account terminal capability;
formal signing, installer and isolated-task acceptance remain separate at 92%.
Evidence: [owner terminal verification](evidence/2026-10-01-owner-terminal-control.md).

Owner-only W1 deployment (2026-09-24): the source provisions a separate
one-project file/Git write profile with attended browser approval. A signed
policy binds write authority to one canonical Git repository under the owner's
home; task execution, service control, GUI, and privileged tools are excluded.
W1 also omits Docker's three read tools because the new Broker requires an
unavailable kernel descriptor launcher for Docker; the preserved R1 rollback
keeps its existing Docker reads.
The signed-policy, OAuth scope, auth initialization, and temporary personal
snapshot provisioning tests pass. The full local regression passes 1,226,
skips 16, fails 0. The live W1 service exposes 32 tools under 20 scopes. Its
public verifier completed 26 real reads, denied a project-external write
without creating a file, and confirmed grant revocation. An attended
in-project write and ChatGPT reconnect remain open before full W1 acceptance.
Formal release progress remains 92%.

Linux EFI guest boot (2026-09-24): after an earlier repack lost the leading dot
from Alpine's `.boot_repository` marker, an xorriso-based derivative preserved
the original Rock Ridge tree and EFI boot record while replacing only GRUB's
serial-console configuration. A development-only, ad-hoc-signed probe booted
Alpine 3.24.2 ARM64 through initramfs, mounted the read-only ISO, installed its
28 local base packages, and reached `Welcome to Alpine Linux 3.24` plus the
`localhost login:` prompt. The VM had no network, directory-sharing, or socket
devices. Host hard-stop read back `stopped`, with zero later serial bytes.
This verifies real guest userspace startup and host stop, but not hostile-
descendant containment, per-task reset/isolation, or production signing. Direct-
kernel Alpine/Fedora attempts still fail before serial output. Production
`mac_task_run` remains disabled; overall completion remains 92% (2 PASS, 23
OPEN, 4 BLOCKED). Evidence:
`evidence/2026-09-24-process-containment-candidate-audit.md`.

Guest process stop canary (2026-09-24): two runs with fresh EFI variable stores
passed (2/2). After root login over guest serial, a nested background-shell
command launched a `setsid` descendant; its delayed alive marker arrived after
the parent command returned. Each host hard-stop read back `stopped`; neither
run produced a late marker during the 12-second post-stop window, and each had
zero post-stop serial bytes. This is repeatable development-only stop evidence,
not full guest isolation, reset/reuse, or production-runner acceptance. Public
`mac_task_run` remains disabled and overall progress remains 92%. Evidence:
`evidence/2026-09-24-process-containment-candidate-audit.md`.

Initial Virtualization prerequisite recheck (2026-09-24): at that checkpoint,
the physical SDK probe reported framework support but did not attempt VM boot.
Native lifecycle
source syntax and focused lifecycle/native tests pass (24/24). Installed Node reads back no
Virtualization entitlement and the host has zero valid signing identities; a
disposable ad-hoc-signed Node copy with that entitlement passes native readback
and reaches the native image-validation boundary. This enables local testing
of the entitlement guard, not framework acceptance or VM boot at that point.
Later development-only EFI/guest canaries are recorded above. No production
gate changed: hostile-process containment is unverified, public `mac_task_run`
stays disabled, and the completion audit remains 2 PASS / 23 OPEN / 4 BLOCKED.
Evidence:
`evidence/2026-09-24-process-containment-candidate-audit.md`.

Initial containment candidate review (2026-09-24): current Apple documentation
and the installed SDK disqualify launchd same-process-group cleanup, Endpoint Security
fork notifications, and nested `sandbox_init` as fixes for the reproduced
double-fork/`setsid` escape. A disposable Virtualization guest per untrusted
task remains the preferred candidate because the host can stop the VM and
require a `stopped` readback. A development-only, ad-hoc-entitled probe now
boots Alpine to its login prompt; two fresh-store `setsid` descendant canaries
did not outlive host VM stop. Broader guest reset/isolation, the production-
shaped Broker, and production acceptance remain unverified. No
production gate changed; `mac_task_run` remains disabled and overall progress
remains 92%. Evidence:
`evidence/2026-09-24-process-containment-candidate-audit.md`.

Physical App Sandbox quarantine canary (2026-09-24): the hostile D1 task
confirmed that a double-fork/`setsid` descendant survives the helper response.
The canary cleaned up only the captured PID/start-time identity, then verified
that runtime and restart quarantine kept `mac_task_run` unavailable; a new
approved request was denied without consuming approval or creating a Job. The
physical canary passes as a quarantine test, not as proof of process
containment. It also caught and fixed startup ledger validation that wrongly
compared approval/Job intent targets to a later canonical Request target. Full
regression passes 1,219, skips 16, fails 0; docs, matrix, process-boundary, and
whitespace checks pass. The completion audit remains 92%; public task execution
stays gated. Evidence: `evidence/2026-09-24-app-sandbox-quarantine-canary.md`.

Persistent host-task quarantine now survives Broker restart. Any unresolved
unknown host `mac_task_run` Job disables the configured host Runner and closes
it when observed; a runtime `UNKNOWN_OUTCOME` poisons and closes it immediately.
The quarantine clears only when the Job carries the exact no-fork ownership
proof, no descendants, and a durable recovery completion audit of
`PROCESS_ABSENT` or `PROCESS_DRAINED`. Missing or malformed identity and store
read failures stay denied. Virtualization guest Jobs remain on their separate
recovery path. Focused quarantine tests pass 5/5; full `npm test` passes
1,217/1,233 (16 skipped, 0 failed); lint, docs, matrix, process-boundary, and
diff checks pass. This is an admission/restart guard, not a fix for the proven
App Sandbox double-fork/`setsid` escape; public `mac_task_run` remains gated and
overall progress stays 92%. Evidence:
`evidence/2026-09-24-persistent-host-task-quarantine.md`.

App Sandbox canary re-verification: corrected the two opt-in fixtures to claim
`observer-only`, matching the current proof contract. The full regression passes
1,212, skips 16, and fails 0; the fixed-path physical executor probe passes, and
the authenticated Auth→Edge→Broker App Sandbox canary passes 1/1. The hostile
double-fork/`setsid` rerun still fails containment: it returned
`UNKNOWN_OUTCOME` in 27 ms while the escaped process survived the response.
The probe killed only the recorded PID/start-time identity and verified cleanup.
This repairs the evidence path, not the isolation boundary; public `mac_task_run`
remains gated and completion remains 92%. Evidence:
`evidence/2026-09-23-app-sandbox-executor-rerun.md`.

App Sandbox shared-container admission follow-up: the fixed helper uses one
App Sandbox container for all task runs, so per-run directory modes cannot
isolate concurrent tasks sharing that identity. The Broker now permits only
one run at a time and permanently stops that executor instance after an
uncertain process outcome or post-spawn transport failure; executor and runner
availability readback then changes to unavailable. Focused admission tests pass
2/2, and runner quarantine coverage passes 1/1; the focused App Sandbox suite
passes 15/15. Full regression passes 1,212, skips 16, fails 0. This does not
contain escaped descendants or survive Broker restart as a durable quarantine;
the candidate remains staging-only and overall completion stays 92%. Evidence:
`evidence/2026-09-23-app-sandbox-shared-container-admission.md`.

System-published Virtualization guest images now fail closed in both the
TypeScript preflight and native VM-creation boundary if extended ACL readback
fails or finds an ACL on the image or any canonical ancestor. Both native
modules share the same ACL reader, which handles regular files/directories and
rejects symlinks. The Darwin regression adds an allow-write ACL to temporary
fixtures and detects both. Full `npm test` passes 1,209, skips 16, fails 0.
This closes a path-integrity gap only: no VM was booted or image acquired,
production task gates remain closed, and completion stays 92%. Evidence:
`evidence/2026-09-23-virtualization-image-acl-boundary.md`.

App Sandbox process-tree proof now records the physical macOS result accurately:
the helper's events are `observer-only`, not proof that a double-fork/`setsid`
descendant is owned or terminated. `TaskIsolationProof` rejects the false
`app-sandbox`/`owned` claim, while the runner stays staging-only. The physical
escape remains unresolved and public `mac_task_run` remains gated. The latest
full regression passes 1,208 tests, skips 16, and fails 0; the completion audit
remains partial at 92%. See ADR-0006.

The staged Virtualization task path now serializes guest task/status work as
fresh VM object → start → operation/result-journal callback → hard-stop. The
native adapter recreates the `VZVirtualMachine` object from startup-bound
configuration only after confirmed stop and restores its virtio listener; the
Broker callback persists authenticated task results before teardown. A failed
reset or stop leaves VM state unknown and blocks later tasks. The runner
requires the Broker-owned lifecycle, identity-bound to its task proof, image,
and executor; without it the runner is unavailable rather than executing
directly. The image remains read-only and actual guest-state reset remains
unverified because no native guest VM was booted. A
timing-sensitive process-supervisor fixture was strengthened after the first
full suite exposed its 150 ms race. Latest `npm test`: 1,208 passed, 16 skipped,
0 failed. No native guest VM was booted; `mac_task_run` and VT-SBX gates remain
closed, so overall completion remains 92%. Evidence:
`evidence/2026-09-23-virtualization-task-scoped-lifecycle.md`.

The Broker LaunchAgent plan now requires both its executable and JavaScript
entrypoint to live inside the signed `MacOperatorBroker.app`, closing the gap
where one artifact could be verified while launchd ran files outside it. The
negative path tests, app-bundle signature test, filesystem fixtures, and
three-component handoff tests pass (30/30). This is a plan-level integrity
boundary only: no production Broker package was built or installed, and no
Developer ID signing, notarization, VM boot, or capability enablement occurred.
The full regression captured with that earlier LaunchAgent evidence passed
1,201/1,217 (16 skipped, 0 failed); lint,
docs, matrix, process-boundary, and diff checks pass. The read-only completion audit
remains partial at 92% (2/29 PASS, 23 OPEN, 4 BLOCKED): Developer ID/production
acceptance, Accessibility authorization, and installed service readback are
still unavailable. Evidence:
`evidence/2026-09-23-broker-signed-launch-binding.md`.

The read-only Virtualization.framework host audit confirms that this physical
Mac mini supports the framework, but no local guest image/boot source was
found, the current Node host is ad-hoc signed without entitlements, and no VM
boot was attempted. The existing native lifecycle seam therefore remains a
candidate only. Any future virtualization entitlement belongs on the
unprivileged Broker executable that hosts the native bridge, not the privileged
root helper; obtaining a guest boot source is a separate approval-dependent
step. No completion gate changed, so the verified overall percentage remains
92%. Evidence: `evidence/2026-09-23-virtualization-host-prerequisites.md`.

The virtualization bridge now reads the effective entitlement of its current
process through Security.framework and checks it in both the Broker adapter and
the native VM-creation entry point. An absent, false, or unreadable entitlement
is denied before VM configuration. This closes an authorization omission in
the staged VZ path; it does not sign or entitlement-enable the Broker, provide
a guest image, or enable task execution. Overall completion remains 92%.

The repository process-boundary verifier now reviews the three previously
unregistered privileged-helper build/probe scripts. Their child-process calls
explicitly disable shells and provide bounded execution settings; the verifier
reports 15 reviewed scripts and zero unreviewed entries. This static audit does
not establish a signed/installed helper or change the completion gate. Evidence:
`evidence/2026-09-23-process-boundary-script-audit.md`.

Latest App Sandbox process-tree adversarial rerun found a release-blocking
containment gap: a double-forked grandchild called `setsid`, escaped the task
process group, and remained alive after the helper returned `UNKNOWN_OUTCOME`.
The probe killed that exact PID/start-time identity and verified cleanup, but
the executor's single-process policy failed. Public task enablement must remain
disabled until the OS-enforced process boundary is corrected and this fixture
passes. The read-only machine audit remains partial at 92% (2/29 PASS,
23 OPEN, 4 BLOCKED, 0 FAIL); Developer ID is absent, Accessibility is denied,
and the production service labels and acceptance record are absent. Evidence:
`evidence/2026-09-23-app-sandbox-executor-rerun.md`.

The guest-task restart-loss gap is now addressed at the Broker source level.
After the virtualization transport returns a mapped, verified response, the
Broker writes a bounded, redacted result to SQLite with an atomic audit pair;
schema version 19 validates the journal against its admitted request and audit
evidence at startup. Restart reconciliation rechecks policy and revocations,
uses a valid local journal before considering a guest status lookup, and never
replays execution; unresolved, oversized, truncated, or unverified results
remain `UNKNOWN`. Encrypted ledger archives retain this recovery evidence.
Build/typecheck pass, and the four focused suites pass 176 tests with 6
explicit skips and 0 failures. This does not implement or validate per-task VM
boot/hard-stop: no approved guest image or VM cycle is available, and public
`mac_task_run`/VT-SBX gates remain closed. Overall completion remains 92%.
Evidence: `evidence/2026-09-23-virtualization-guest-result-journal.md`.

A separate fixed-script Seatbelt path now has physical evidence: the Broker
binds strict UTF-8 script bytes to a digest, delivers the snapshot through
bounded stdin to the fixed system `/bin/sh` route, and keeps script text/path
out of argv. The physical probe verified task-root write/read, denied sibling
root and synthetic `.env` reads, an empty `HOME`/`SSH_AUTH_SOCK` environment,
denied direct loopback access, and a denied subshell fork with no marker. The
focused opt-in suite passed 17 tests, skipped 5, and failed 0. The installed
SDK says nested `sandbox_init` is unsupported for a process already in a
sandbox, so it cannot be used to repair the App Sandbox helper boundary. This
does not repair the observed double-fork escape or promote deprecated
`sandbox-exec`; its runner remains staging-only and overall progress remains
92%. The full regression passes 1,195/1,211 (16 skipped); lint, docs, matrix,
and the direct Seatbelt probe pass. Evidence:
`evidence/2026-09-23-seatbelt-script-runner.md`.

The earlier simple-fork App Sandbox executor baseline ran on macOS arm64 using
the existing ad-hoc helper bundle without replacing it. The fixed script path
denied outside-file, direct network, persistence, and credential-zone probes; the combined
hostile run allowed one Broker-proxied loopback request and returned
`UNKNOWN_OUTCOME` for a background-fork attempt; the host observed one child
PID/start-time identity during execution and confirmed that exact identity was
absent afterward. Probe canaries now use random UUIDs and exclusive creation,
avoiding deletion or overwrite of pre-existing PID-named files. This remains
development-probe evidence: VT-SBX-01/02 and production `mac_task_run` remain
blocked, and overall progress stays 92%.
Evidence: `evidence/2026-09-23-app-sandbox-executor-rerun.md`.

The privileged-helper runtime now has a signed-app SEA entrypoint and
checksum-pinned app-bundle builder. Descriptor parsing rejects duplicate JSON
keys and invalid UTF-8; the builder verifies the official Node.js v24.21.0
arm64 archive and Node.js Foundation signature, compiles and runtime-smokes
the peer addon against matching headers, stages the runtime/dependency graph,
signs/verifies the bundle, and refuses ad-hoc builds with enabled
capabilities. The temporary macOS arm64 packaging probe passed, including
dynamic ESM import and code signature readback; typecheck, focused helper tests
(6/6), and lint pass. No
Developer ID signing, notarization, install, LaunchDaemon start, or host
readback was performed. Overall progress remains 92% while those production
acceptance gates and independent review are open. Evidence:
`evidence/2026-09-23-privileged-helper-app-builder.md`.

Separate read-only adversarial review found a native-module path race, helper
authorization that could outlive its Job lease, and an implicit replay-guard
durability contract. Source mitigations now protect module parent directories,
cap command expiry at the active Job lease, and recheck lease liveness. The
root key-material startup now creates its own SQLite replay ledger beneath the
planned helper root, enforces an owner-only state directory/database, and
accepts only trusted durable guard implementations. A separate-process
regression writes a command in one Node process and proves both its request ID
and nonce are rejected in fresh processes after restart. Focused helper,
runtime, package, and ledger tests pass 52/52; the full suite passes 1,185/1,200
with 15 skips and no failures. Typecheck, lint, docs, and matrix checks pass.
Overall progress remains 92%: the production LaunchDaemon executable
entrypoint and binary packaging, root-host readback, Developer ID/release
evidence, and independent review are still open. The completion audit remains
fail-closed and `partial`: host readiness is blocked, with 2/29 requirement
rows PASS, 23 OPEN, and 4 BLOCKED.
Evidence: `evidence/2026-09-23-privileged-helper-replay-ledger.md` and
`evidence/2026-09-23-privileged-helper-review-remediations.md`.

The production root-helper command socket now uses a per-user macOS ACL rather
than the shared Broker GID: the socket is root:wheel `0600`, with one
non-inheritable Broker-UID ACE granting connect/write and ACL-metadata readback
only. The immediate parent is root:root `0711`; the root helper checks that
socket ancestors have no extended ACLs before binding. Package readback checks
the exact socket owner, mode, and ACL peer UID. Native UID/GID/PID-start-time
checks still reject other peers before request parsing; Broker and authority
sockets remain `0600`. Typecheck, native build, focused helper/runtime/package
tests (64/64), and the full suite (1,188/1,203, 15 skipped, 0 failed) pass. A
real root-to-user connection/denial test and root-domain installation were not
run; no root service was started. Overall progress remains 92% because
production packaging, signing, and host acceptance gates remain open. Evidence:
`evidence/2026-09-23-privileged-helper-cross-uid-socket.md`.

Privileged-helper package planning now binds launchd's actual `Program` to the
artifact whose signature and notarization are checked: the executable must be
the signed artifact itself or reside inside its signed bundle. A native
executable elsewhere under the helper root is rejected, and both unit and CLI
fixtures use the signed app bundle's `Contents/MacOS` executable. Typecheck,
lint, and the full suite pass (1,188/1,203; 15 skipped, 0 failed). No helper
was installed or started. Overall progress remains 92% because Developer ID,
notarization, production installation/readback, and host acceptance are still
open. Evidence:
`evidence/2026-09-23-privileged-helper-signed-launch-target.md`.

A local macOS arm64 packaging probe now passes with the official Node.js
24.21.0 runtime: it creates a legacy SEA blob, injects it into a copied Node
binary with pinned `postject`, loads the matching-version native peer adapter,
and verifies process identity, SQLite, and ignored `NODE_OPTIONS`. The official
archive SHA-256 matched the HTTPS release checksum manifest, but its detached
PGP signature could not be checked because this host has no `gpg`/`gpgv`. The
probe uses only temporary files and an ad-hoc signature; it is not the
production helper entrypoint, Developer ID signing, notarization, installation,
or launchd readback. Overall progress remains 92% and production packaging is
still open. Evidence: `evidence/2026-09-23-privileged-helper-sea-probe.md`.

The key-material helper runtime now has a LaunchAgent-bound assembly factory:
it captures the exact Broker service PID/start-time identity before opening
helper key material, then derives the native peer policy internally. Positive
startup/runtime coverage passes, and an invalid service label is rejected
before the injected launchctl executor or helper-root path is touched. This is
not the missing native helper executable or LaunchDaemon deployment; signing,
root-host installation/readback, and capability enablement remain open.
Evidence: `evidence/2026-09-23-privileged-helper-launchd-key-material-runtime.md`.

Privileged service control now implements all five actions already declared by
the Broker and tool contract: start, stop, restart, enable, and disable.
Enablement changes use fixed `/bin/launchctl` argv and strict bounded
`print-disabled system` parsing, with state readback before success; malformed
or truncated output fails closed. Interrupted service commands now become
`UNKNOWN_OUTCOME` for durable Job reconciliation instead of being mislabeled
as cancelled or failed. The focused helper/service/contract set passes 51/51;
the full suite passes 1,185/1,200 with 15 skips and 0 failures. No service
enablement or other host state was changed. Root-helper release, actual
privileged capability enablement, and external independent review remain open. Evidence:
`evidence/2026-09-23-privileged-service-enable-disable.md`.

Native descriptor handoff rejection now collects and closes every delivered
SCM_RIGHTS descriptor before rejecting malformed or over-limit frames. The
protocol remains capped at four descriptors; the bounded receive buffer covers
XNU's 512-descriptor per-mbuf limit so an over-limit peer cannot leak installed
FDs. Current Darwin regression tests pass 6/6, the full suite passes 1,172 of
1,187 with 15 skips and 0 failures, and Clang static analysis reports no
warnings. The current lockfile also has 0 reported npm advisories across 120
dependencies. This does not close independent security review or production
helper installation. Evidence: `evidence/2026-09-21-native-descriptor-handoff-frame.md`
and `evidence/2026-09-23-dependency-audit.md`.

The host-owned LaunchAgent handoff now exposes a separate read-only
`readback:macos:launchagents` mode for post-restart verification. It reuses
protected status material and the exact launchd, PID/start-time, plist,
signature, metadata, and status observers; it performs no bootstrap, bootout,
authority mutation, or capability change and fails closed on absent material.
Focused handoff coverage passes 5/5. This improves operator recovery evidence
but does not close live production installation, Developer ID, active-work
termination, or final host acceptance. Evidence:
`evidence/2026-09-23-launchagent-restart-readback-cli.md`.

The LaunchAgent controller now persists an owner-only deployment journal under
the planned install root. It records only the manifest digest, operation,
dependency order, bounded component state, and recovery phase; atomic
same-directory publication and descriptor readback leave an explicit
`in-progress` marker across a controller crash, while `recovery-required`
remains fail-closed. Journal coverage passes 4/4, including a symlinked-ancestor
negative. This is controller-state
evidence only; physical production crash recovery and installed operator
acceptance remain open. Evidence:
`evidence/2026-09-23-launchagent-deployment-journal.md`.

The shared ProcessSupervisor now performs one final Broker-owned cancellation
check after child close and immediately before terminal result publication.
This prevents a kill-switch or session revocation that lands between periodic
polling and final readback from being reported as `SUCCEEDED`; uncertain
cleanup still remains `UNKNOWN_OUTCOME`. Focused ProcessSupervisor coverage
passes 47/47, and the latest full regression passes 1,165 of 1,180 tests,
with 15 skips and 0 failures. Evidence:
`evidence/2026-09-23-process-final-cancellation-fence.md`.

The durable Job ledger now requires a `cancelled` terminal row to retain the
Broker-owned cancellation marker that caused it. `BrokerStore.finishJob`
rejects an unmarked cancellation, and startup validation fails closed on a
tampered cancelled row before reconciliation can run. Focused persistence,
state, and row-invariant coverage passes 69/69; the latest full regression
passes 1,165 of 1,180 tests, with 15 skips and 0 failures. This closes only
the persisted terminal-state slice; physical termination, broader recovery,
and production acceptance remain open. Evidence:
`evidence/2026-09-23-job-terminal-invariants.md`.

Atomic approved-Job idempotency replay now returns `SUCCEEDED` only when the
existing Job is already a successful terminal Job owned by the same session.
Cross-session reuse now conflicts without persisting a Request. The general
Job-creation idempotency path also rejects a different session, and new
Request-to-Job links require exact Edge identity; legacy rows without Edge
provenance remain startup-readable but cannot be newly linked. The general
Job-creation path also refuses queued or running Job reuse, preventing a
second request from executing active work. Startup validation fails closed if
a persisted successful Request points to a non-successful Job. Focused
persistence and Request/Job linkage coverage passes 66/66; the latest full
regression passes 1,165 of 1,180 tests, with 15 skips and 0 failures. Evidence:
`evidence/2026-09-23-request-job-idempotency-fence.md`.

Queued Job recovery now clears service-control and privileged-helper metadata
when work is cancelled before dispatch, including kill-switch, revocation,
and Broker-restart cancellation. Running Jobs converted to `UNKNOWN` retain
their recovery metadata. Focused persistence coverage passes 66/66; the
latest full regression passes 1,165 of 1,180 tests, with 15 skips and 0
failures. Evidence:
`evidence/2026-09-23-queued-job-recovery-metadata.md`.

AuthStore revocation delivery now has a bounded, ordered, fail-closed bridge
through the personal service and authenticated Edge-to-Broker IPC. A notice is
removed only after transport acknowledgement; send failure or queue overflow
stops the service instead of silently dropping durable revocation state. A
post-ready Edge delivery failure also terminates the Edge child so the parent
supervisor stops. The real macOS AuthStore-to-Broker integration passes, the
affected Auth/Edge regression passes 39/39, and the latest full regression
passes 1,165 of 1,180 tests, with 15 skips and 0 failures. Remote issuer
delivery, installed
operator recovery, restart readback, and production host acceptance remain
open. Evidence:
`evidence/2026-09-23-auth-revocation-bridge-boundary.md`.

Filesystem worker mutations now have a Broker-owned pre-mutation gate. Atomic
writes and every changed file in a textual patch pause after precondition and
volume checks, revalidate active authority in the parent, and proceed only
after explicit release; rollback writes and unlinks use the same gate; a denied gate leaves the target untouched and drains
worker capacity. The full regression now passes 1,150 of 1,165 tests, with 15
skips and 0 failures. Physical remount durability, kernel-level behavior,
production task isolation, and host acceptance remain open. Evidence:
`evidence/2026-09-23-filesystem-pre-mutation-gate.md`.

The ProcessSupervisor now retains a bounded census of process groups whose
leaders were observed as owned descendants, so strict exit/recovery sampling
continues after a detached group leader exits. A real Darwin regression covers
the observed child -> new session -> grandchild window; the full regression
passes 1,151 of 1,166 tests, with 15 skips and 0 failures. Arbitrary
post-snapshot process groups, kernel isolation, production task isolation, and
installed operator recovery remain open. Evidence:
`evidence/2026-09-23-process-group-census-expansion.md`.

The Job ledger now closes a cancellation revision race for all worker-backed
adapters: if cancellation increments the persisted revision before a late
worker return, only a conservative `UNKNOWN` completion may reconcile against
the current running row, with lease identity preserved; late success remains
rejected. Focused build and cancellation/revocation regression passes 88/88
with 6 skips and 0 failures. Physical process termination, kernel-level
cancellation, production task isolation, and installed operator recovery remain
open. Evidence: `evidence/2026-09-23-cancellation-revision-fence.md`.

The local secret-output boundary now adds explicit, explainable signatures for
Stripe restricted keys, SendGrid, Hugging Face, Sentry, Vercel, and Supabase.
The same signatures are denied before content/environment/argument publication
and removed during bounded log redaction; unknown high-entropy values remain
allowed unless they match an explicit rule. Focused expansion coverage passes
9/9. Broader opaque-secret coverage, false-positive analysis, and production
release evidence remain open. Evidence:
`evidence/2026-09-23-secret-signature-corpus.md`.

The default Broker Docker adapter now uses a separate descriptor-required
ProcessSupervisor rather than inheriting ordinary pathname execution from the
shared adapter supervisor. Missing native descriptor-exec capability fails
before spawn with no pathname fallback; focused Docker and ProcessSupervisor
coverage passes 61/61 with one real-Docker test skipped. Native launcher and
production Docker evidence remain open. Evidence:
`evidence/2026-09-23-docker-descriptor-gate.md`.

Broker authentication now rejects signed principal sessions longer than a
fixed 24-hour lifetime, preventing a caller from converting a valid key into
long-lived authority by declaring a distant expiry. The existing expiry
regression covers the overlong case; refresh behavior and remote issuer
evidence remain open. Evidence:
`evidence/2026-09-23-session-lifetime-boundary.md`.

The host-only ledger archive boundary now exposes explicit `ledger-export`,
`ledger-inspect`, and stopped-service `ledger-rotate` operations. `BrokerStore`
validates persisted state, writes a bounded owner-only AES-256-GCM
`mac-operator-ledger-export-v1` snapshot, and verifies the canonical snapshot
digest before rotation. Schema v17 tombstones retain terminal Job status and
archive provenance while preserving Request replay rejection and Job
idempotency rejection; active, queued/running, and `unknown` rows remain live.
Focused ledger export/rotation plus archive-retention coverage passes 9/9;
the audit and Ledger archive export suites pass 11/11, and the latest full
 regression is 1,164 total, 1,149 passed, 15 skipped, and 0 failed. The
explicit owner-only `archive-prune` operation retains recent artifacts and
deletes only exact old encrypted archive names after header, symlink,
owner/mode/size/inode checks. Export and rotation now perform a bounded
free-space preflight before temporary-file creation. Production archive
lifecycle, physical disk exhaustion, production Keychain readback, and
acceptance remain open. Evidence:
`evidence/2026-09-23-ledger-export-recovery.md` and
`LEDGER_ARCHIVE_RUNBOOK.md`.

The privileged-helper handoff now has separate `plan:privileged-helper` and
`apply:privileged-helper` entrypoints. Planning is owner-only and read-only;
apply requires exact operation confirmation and a root process before host
mutation, then uses protected-key loading, double service readback,
authenticated helper status/readback, and inverse recovery. Handoff coverage
passes 3/3, and no host service or privilege state was changed. Real
Developer ID/notarization, Keychain provisioning, root-domain installation,
live readback, and capability enablement remain host-gated. Evidence:
`evidence/2026-09-23-privileged-helper-handoff.md`.

The latest physical-Darwin recheck confirms the disabled root-helper candidate's
native peer/FD transport, HMAC response proof, bounded sandbox child,
attestation rejection, authority polling, and revocation fail-closed behavior;
the production serve and public task scope remain explicitly disabled. Host
readiness still reports zero Developer ID identities, Accessibility denied, and
all target Mac-Operator LaunchAgent/LaunchDaemon labels absent. `npm audit
--omit=dev --audit-level=high` reports zero vulnerabilities.

The release and production-acceptance file boundaries now share a protected
parent-chain validator. It rejects user-controlled symlinks and group/other
writable ancestors while allowing only the fixed macOS `/var`, `/tmp`, and
`/etc` system aliases. Final evidence reads are descriptor-backed with
`O_NOFOLLOW`, bounded reads, and post-read inode/metadata stability checks.
Focused release tests pass 3/3 and acceptance tests pass 6/6; the latest full
regression is 1,164 total, 1,149 passed, 15 skipped, and 0 failed. This is
code-level hardening; production signing and host acceptance gates remain
unchanged.

Tool-contract safety is now enforced consistently at three boundaries: the
canonical JSON Schema, the build-time verifier, and the Edge registry. The
approval policy is a closed enum; the shared invariant rejects non-idempotent
read-only tools, mutation contracts without required postcondition
verification, all non-read-only contracts using trusted-read approval, and
privileged contracts without the privileged audit/approval pair. The focused
Edge registry suite passes 16/16 and all 45 contracts validate.
Evidence: `evidence/2026-09-23-contract-approval-policy-boundary.md`.

The shared `VERSION_COMPATIBILITY` matrix now governs Edge↔Broker,
Broker↔Helper, Authority Control, and capability discovery. Runtime parsers
use the matrix rather than boundary-specific version literals, and unknown or
cross-domain version pairs fail closed. The focused cross-boundary regression
passes 40/40; production packaging, upgrade, rollback, and cross-runtime
evidence remain open.
Evidence: `evidence/2026-09-23-version-compatibility-boundary.md`.

Broker semantic resource budgets now bound multiplicative adapter work before
filesystem planning or dispatch: search and project discovery use root-count ×
result-slot limits, directory trees use depth × entry slots, and storage
analysis uses resolved-root × ranking-slot × depth limits. Focused coverage
passes 3/3, and the cross-session process-family Job admission regression
passes 1/1; physical disk exhaustion, kernel-level cancellation, broader
adapter resource evidence, and production archive artifact lifecycle remain
open. Evidence:
`evidence/2026-09-23-semantic-resource-budgets.md`.

The audit privacy/integrity boundary now has an authenticated bounded
`audit-integrity-v1` host readback. `BrokerStore` re-verifies the complete
local chain and keyed tail before returning only count/sequence/digest facts;
raw evidence is not exposed through MCP or the status response, and a keyed
publication outage fails closed. Append-only retention now rejects the next
write at explicit event/byte bounds and rejects over-limit state at startup.
Focused readback coverage passes 70/70 and retention coverage 4/4. External
immutable anchoring, production export/recovery policy, installed operator
authentication, and final release evidence remain. Evidence:
`evidence/2026-09-22-audit-integrity-readback.md` and
`evidence/2026-09-22-audit-retention-boundary.md`.

Audit export/recovery now adds an owner-only encrypted
`mac-operator-audit-export-v1` snapshot path behind the existing authenticated
chain/keyed-tail readback. It validates strict archive structure, sequence and
hash continuity, evidence JSON, event hashes, wrong keys, ciphertext tamper,
symlink substitution, and target-swap publication paths. Archives are bounded,
mode `0600`, published without overwrite, and fsynced at both file and
directory boundaries; inspection exposes manifest metadata only. The combined
export/persistence slice passes 65/65, the focused CLI/config/Keychain-source
coverage passes 23/24 with one opt-in Keychain skip, and the latest full
    regression is 1,164 total, 1,149 passed, 15 skipped, and 0 failed. External immutable anchoring,
deployed archive access control, production Keychain identity, and final
acceptance evidence remain open. Evidence:
`evidence/2026-09-23-audit-export-recovery.md`.

The production Broker startup seam now supports an explicit, optional operator
LaunchAgent authority channel. It requires the fixed owner-domain service ID
`gui/<uid>/com.mac-operator.authority`, a separate key configuration and Unix
socket, bounded `launchctl` readback, and native PID/start-time identity before
constructing the separately authenticated Authority Control runtime. Missing,
malformed, substituted, or non-running operator identity fails closed; the
default startup path and live R1 deployment are unchanged. Focused native
identity coverage passes 10/10 and the service-startup suite passes 10/10.
This is a code-level boundary only: operator packaging, signed installation,
Keychain provisioning, persistent lifecycle, direct protocol acceptance, and
rollback remain open. Evidence:
`evidence/2026-09-22-operator-launchd-identity-boundary.md`.

The stable operator path now has a code-level `authority-control-service.js`
proxy and a separate owner-only operator socket. Interactive CLI frames are
peer-checked and HMAC-verified by the proxy, then forwarded through the
Broker-owned Authority Control socket; the Broker remains final authority.
`com.mac-operator.authority.plist.in` and the read-only
`npm run plan:macos:authority` compiler now emit fixed entrypoint/config and
inverse lifecycle actions. Authority readback rejects unsafe parent-chain
symlinks and double-samples the owner-only socket device/inode identity. The
host-owned coordinator now also has a dedicated Authority readback type and a
three-component transaction: `Authority -> Edge -> Broker` for
install/upgrade/rollback because Broker binds both stable peer identities at
startup, and the exact reverse for uninstall, with reverse-order recovery.
Authority is never represented as Broker status. Proxy, plan,
service-config, template, coordinator, and combined handoff coverage passes
1/1, 4/4, 10/10, 3/3, 12/12, and 4/4 respectively. The combined
`plan:macos:launchagents`/`apply:macos:launchagents` handoff accepts an
optional Authority component and exact inverse manifest. No service was
installed or started, and production signing, live readback, and recovery
remain open. The shared owner-socket parent-chain validator now protects
Authority Control, Broker Status, Approval IPC, Virtualization guest sockets,
and the base Broker IPC listener from ancestor symlink and
unprotected-directory substitution. The latest full repository regression is
1,164 total, 1,149 passed, 15 skipped, and 0 failed.

The separately authenticated privileged-helper boundary now has concrete,
disabled-by-default adapters for all three representable operations:
`mac_priv_service_control`, `mac_priv_package_install`, and `mac_priv_power`.
Package installation resolves only a host-owned exact catalog entry, verifies
root-protected artifact metadata and digest before and after the fixed
`/usr/sbin/installer` command, and requires exact `pkgutil` receipt readback.
Power control uses only fixed `/sbin/shutdown` argv, never forwards the caller's
reason to the child, bounds future schedules, and reports accepted/scheduled
handoff rather than claiming reboot completion. The composition factory
publishes only independently available handlers; no helper key, root service,
privileged capability, package installation, reboot, or shutdown was enabled.
The Broker dispatch integration now invokes the actual composed adapters through
approval, Job lease, signed command issuance, authenticated helper IPC with HMAC
response verification and durable replay guard, fixed command runners, and
postcondition mapping, with assertions for the fixed installer and shutdown
boundaries. Recovery coverage also exercises unresolved outcomes, Job-ledger
cancellation, and authority revocation over the authenticated helper path.
Focused adapter/composition/dispatch/recovery coverage passes 29/29 and the
full regression is 1,164 total, 1,149 passed, 15 skipped, and 0 failed. Evidence:
`evidence/2026-09-22-privileged-operation-adapters.md`.

UNKNOWN privileged Jobs now have an operation-specific, independently
authenticated `mac_job_status` recovery readback. The request binds the exact
Job identity, owner session, operation, target, payload digest, and policy
version; the helper and Broker authority poll both verify that binding. Service,
package, and power adapters return only `matches`, `mismatch`, or `unavailable`.
The Broker keeps the Job UNKNOWN and never retries the mutation command.
BrokerStore restart recovery selects only privileged rows reconciled from
`BROKER_RESTART` with their persisted payload descriptor. Focused status/restart
and helper readback coverage passes; production live readback remains open.

Durable replay admission now has capacity and exact-expiry retention coverage
for all nine Broker ledger families, including approval issuance, plus
fail-closed malformed-row readback. The focused persistence/replay slice
passes 74/74; production remote-issuer evidence remains open. Evidence:
`evidence/2026-09-22-replay-ledger-retention-rerun.md`.

D1 developer mutation exposure now has a uniform production startup gate for
atomic writes, patches, Git staging/commits, and Broker-owned Job cancellation.
The gate defaults to unavailable, rejects staging-only readiness before public
listener publication, and projects the affected tools as runtime-unavailable
before approval consumption. `mac_task_run` remains behind its separate
TaskRunner gate. The fixed production service entrypoint now reads the same
strict readiness enum from the owner-only startup config. The live R1
deployment is unchanged. Evidence:
`evidence/2026-09-22-developer-public-exposure-gate.md`.

Production GUI/D1 exposure now also requires a fresh owner-only
`macos-host-readiness-v1` record matching the current UID/platform/architecture
and the requested release/GUI readiness. Missing, stale, inconsistent, or
cross-host records fail startup. The safe recorder is
`npm run record:host-readiness -- <absolute-path>`. Evidence:
`packages/broker/src/host-readiness.ts`.

The physical D1 mutation, Git, and named-task canaries were rerun after the
exposure-gate changes and passed in disposable state. They remain staging-only
and do not widen the live R1 profile. Evidence:
`evidence/2026-09-22-d1-physical-canary-rerun.md`.

The opt-in D1 user-service canary now also passes the real Auth -> HTTPS Edge
-> Broker -> Job -> launchd readback path for `mac_service_control`: missing
approval is denied, exact owner approval permits disposable LaunchAgent
start/stop, and exact cleanup leaves no service or plist residue. The canary
also fixed the Edge request-ID contract mismatch and strict output-schema
evidence mismatch found during end-to-end execution. This remains staging-only
and does not widen live R1. Evidence:
`evidence/2026-09-22-d1-auth-edge-broker-user-service-canary.md`.

G1 now has an explicit production exposure gate for Accessibility-dependent
tools: `mac_app_focus`, `mac_ui_observe`, `mac_ui_action`, and `mac_ui_type`.
Production Broker startup defaults this gate to unavailable and rejects any
non-production readiness state before listener publication; direct staging
probes remain separate. The current host still reports Accessibility denied,
so no GUI capability was enabled. Evidence:
`evidence/2026-09-22-gui-public-exposure-gate.md`.

Production task exposure now has an explicit release-state gate. Every
TaskRunner reports `unavailable`, `staging-only`, or `production`; deprecated
`sandbox-exec` and the current Virtualization.framework seam cannot claim
production, while App Sandbox and Root Helper require their exact released
native artifact evidence. Production Broker startup refuses to expose an
enabled `mac_task_run` policy when the selected available runner is staging-only.
This separates physical canaries from public capability exposure without
changing the live R1 deployment. Evidence:
`evidence/2026-09-22-production-task-exposure-gate.md`.

The Root Helper package plan now requires persisted release evidence for the
exact native executable that LaunchDaemon would run. The plan validates the
artifact digest/identity, Developer ID signature, notarization, and exact
program-path equality, then stores a frozen copy so callers cannot mutate the
evidence after planning. Mismatched artifact and LaunchDaemon program paths
are covered by focused negative tests. This remains a non-executing release
boundary; no root-domain installation or live service state changed.
The companion `create:release:manifest` command now derives artifact identity
and runs the same preflight before writing an exclusive owner-only manifest;
the current ad-hoc artifact is rejected without creating output. Evidence:
`evidence/2026-09-22-release-manifest-generator.md`.

The install-plan lifecycle now has a real disposable Darwin arm64 probe. It
uses the plan's atomic plist write and fixed launchctl bootstrap/bootout argv,
verifies running LaunchAgent identity readback, uninstalls the plist, and
proves the target label is absent afterward. It remains ad-hoc staging evidence
and does not widen live R1. Evidence:
`evidence/2026-09-22-install-plan-launchagent-lifecycle.md`.

The packaged startup smoke also passed with real temporary Edge and Broker
LaunchAgents: TLS readiness, authenticated Unix IPC, owner-only sockets,
Keychain audit-anchor ACL delivery, Broker status readback, and full bootout
cleanup all passed. The live R1 snapshot was rechecked afterward. Evidence:
`evidence/2026-09-22-packaged-launchagent-smoke.md`.

The real temporary Keychain ACL rerun also passed 23/23 focused credential and
peer/native checks. It verified executable-bound ACL readback, rejection of a
different executable identity, wrong-digest retirement rejection, exact item
retirement, and finally-path cleanup without exposing secret bytes. This is
user-domain staging evidence only; stable signed installed identity,
production helper material, and rotation remain open. Evidence:
`evidence/2026-09-22-keychain-acl-readback.md`.

The machine-readable completion audit is now available through
`npm run verify:completion`. It checks the current owner-only evidence set and
invokes the read-only host-readiness probe with an explicit no-shell boundary;
it emits `mac-operator-completion-audit-v1` and exits non-zero until every
production gate is verified. The current result is intentionally `partial`
with 92% progress, zero Developer ID identities, Accessibility denied, and
all target production service labels absent. Evidence:
`evidence/2026-09-22-completion-audit-command.md`.

The Edge startup boundary now exposes an optional owner-only HMAC-authenticated
service-status IPC channel with freshness, replay, socket-identity, and
fail-closed lifecycle checks. The explicit
`npm run apply:macos:launchagents` handoff consumes primary and exact-inverse
owner-only manifests, production-only signature policy, authenticated Edge and
Broker status readback, and authority-gated uninstall; status keys are
digest-checked and wiped after use. The read-only plan compiler remains
non-mutating, while the apply command requires explicit `--apply` and never
changes live R1 by default. Edge/status focused coverage passes 8/8, and the
latest full regression reports 1,104 total, 1,089 passed, 15 skipped, and 0
failed.
Evidence: `evidence/2026-09-22-macos-launchagent-apply-boundary.md`.

The deployment handoff now has a strict, read-only macOS LaunchAgent plan
compiler: `npm run plan:macos:launchagents -- --manifest <absolute-path>`.
It validates an owner-only manifest, delegates Edge/Broker invariants to the
existing plan builders, and emits exact service IDs, plist digests, launchd
argv, signature policy, metadata, capabilities, and preflight data. The
compiler remains read-only; a separate explicit apply command consumes a
primary/recovery pair only after production release, authenticated status, and
authority gates are present. Development ad-hoc planning requires an explicit
probe flag, while production planning remains fail-closed until release
evidence exists. Evidence:
`evidence/2026-09-22-macos-launchagent-plan-cli.md`.

The root-helper handoff now has a matching strict, read-only plan compiler:
`npm run plan:root-helper -- --manifest <absolute-path>`. It validates the
owner-only manifest through the existing native root LaunchDaemon plan builder
and emits exact release, protected-path, rollback, and four-socket metadata
with `apply.available: false`. The separate host-only apply handoff requires
root and exact operation confirmation but was not run; no key material, plist,
launchd state, live R1, or root-helper state changed. Evidence:
`evidence/2026-09-22-root-helper-snapshot-plan-cli.md`.

The host-owned deployment boundary now coordinates the two reviewed
LaunchAgent executors as one transaction. Install, upgrade, and rollback run
Edge before Broker; uninstall reverses the order after authority shutdown. A
Broker/Edge failure invokes only the completed component's prebound inverse
action, and failed recovery returns an explicit `recovery-required` state
instead of claiming success. The concrete plan-set controller now calls the
existing component executors, rejects ad-hoc or non-notarized primary/inverse
plans in production mode, pairs exact inverse operations, and requires the
authority-gated Broker uninstall path. Focused coordinator/controller coverage
passes 7/7. This is host-owned staging logic only; it does not enable MCP scope
or change live R1.
Evidence: `evidence/2026-09-22-macos-launchagent-coordinator.md`.

The privileged-helper package now requires independent final readback for all
three local sockets: root-owned helper command, Broker-owned Broker IPC, and
Broker-owned authority polling. Each socket is sampled twice and binds its
canonical path, UID/GID, restricted mode, device, and inode; its parent chain
rejects arbitrary symlinks and permits only fixed macOS `/var` and `/tmp`
aliases. Path-only helper status cannot claim endpoint identity. Focused
package coverage passes 21/21,
including owner/path/mode/symlink drift negatives. This closes the code-level
three-socket composition boundary only; root installation, production signing,
and live root readback remain gated. Evidence:
`evidence/2026-09-22-privileged-helper-three-socket-readback.md`.

The root-helper snapshot package now applies the same independent four-socket
readback boundary to its root helper, root-helper status, Broker, and Broker
authority endpoints.
The executor composes separate socket sources only after launchd/process/plist
identity checks, and final validation rejects path, owner, mode, device, or
inode drift before release-evidence validation. A production-shaped host
observer now independently samples launchd, process identity/credentials,
plist identity, release evidence, and all four sockets; the executor prefers
that observer over a generic source callback. Root-helper package coverage
and authenticated status coverage pass 14/14. The explicit host-only apply
handoff now binds non-install preconditions to authenticated root-helper status
readback and retains fixed rollback/absence readback. The service entrypoint
now binds status metadata before startup and refuses an unbound status socket.
This remains code-level
evidence; no root-domain installation or live helper state changed. Evidence:
`evidence/2026-09-22-root-helper-snapshot-plan-cli.md`.

The owner-only control plane now has a verified Auth-status-to-Edge-to-Broker
revocation event boundary. A versioned HMAC event crosses real Unix IPC,
Broker replay protection is durable across restart, and the named session is
revoked before queued or active work can continue. A bounded Edge watcher also
polls the existing owner-authenticated status channel for recently accepted
sessions, so an idle active Job can be revoked without a new MCP request.
Direct Auth-to-Edge revocation push is now implemented in the working tree:
durable Auth grant revocation emits a strict non-secret child notice, the owner
supervisor forwards it only between the fixed Auth and Edge children, and Edge
reuses its authenticated Broker revocation event. Focused Auth/Edge/parser
coverage passes 26/26; the live personal R1 snapshot was not restarted. Production
signed deployment and final scope enablement remain open. Latest full
regression after this change: 1,076 passed, 15 skipped, 0 failed out of
1,091.

The current host release/GUI readiness evidence is now reproducible through
the read-only `npm run probe:host-readiness` command. It emits the versioned
`macos-host-readiness-v1` record and exits non-zero until the required release,
GUI, and persistent-install prerequisites are present; it does not change
permissions, policy, OAuth grants, or service state.

The fixed Auth/Edge supervisor child boundary now explicitly sets
`shell: false`, matching the Broker process supervisor and App Sandbox helper;
all three production spawn paths therefore declare the no-shell boundary in
source rather than relying on a runtime default.
The same boundary is now a repeatable gate through
`npm run verify:process-boundaries`; it scans production Auth/Edge/Broker
sources and repository probe/verification scripts, and currently reports
three reviewed production files plus eleven reviewed scripts with zero
unreviewed child-process entries. Evidence:
`evidence/2026-09-22-script-process-boundary-audit.md`.
The audit now also fails closed when a reviewed path loses its explicit
working directory, minimal environment, timeout/output bound, or asynchronous
termination path.
The physical Darwin system-published executable probe also passes for the
fixed `/bin/launchctl`, `/usr/bin/sandbox-exec`, and `/usr/bin/printf` paths.
This is host readback for the fixed adapter boundary only; it does not close
the separate production sandbox, signing, or arbitrary executable-selection
gates. Evidence:
`evidence/2026-09-22-production-process-boundary-audit.md`.

The Root Helper path now has the same explicit release provenance discipline as
the App Sandbox helper: server, runtime, Broker task, and transport capability
assembly require `development-probe` or `production`; production requires the
exact native artifact plus Developer ID/notarization evidence. Missing or
incomplete evidence remains fail-closed, and no live root-helper service was
installed or enabled. Evidence:
`evidence/2026-09-22-root-helper-release-gate.md`.
The corresponding read-only verifier is available through
`npm run build && npm run verify:release:root-helper -- --manifest <canonical-path>`;
it accepts only an owner-only manifest and regular native artifact.

The requirement-by-requirement completion audit is recorded in
`evidence/2026-09-22-completion-audit.md`. It confirms the governed R1 path and
staging boundaries while keeping production signing, Accessibility, supported
sandbox selection, persistent lifecycle, privileged installation, rollback,
and independent P0/P1 review explicitly open.

The physical App Sandbox helper and executor reruns now verify the fixed `/bin/sh`
descriptor-script path together with staged-root read/write, outside-root and
credential denial, direct network denial, the Broker-owned loopback proxy,
hostile fork detection, `UNKNOWN_OUTCOME` preservation, and cleanup. This
includes the standalone helper's descriptor handoff, attestation/HMAC, and
container/outside-write cases. A native descriptor-lifetime fix now preserves
the cwd descriptor across helper control-descriptor cleanup. This advances D1
isolation evidence only; arbitrary executable selection and public task
enablement remain closed. Evidence:
`evidence/2026-09-22-d1-app-sandbox-executor-rerun.md`.
The executor now also requires host-owned SHA-256 identity evidence for the
exact helper artifact and rechecks that identity after pathname spawn. This
reduces helper substitution risk while leaving Developer ID, notarization,
Gatekeeper, and persistent production lifecycle gates open.
The App Sandbox startup boundary now separates `development-probe` from
`production`: production construction requires the exact helper bundle's
Developer ID/CDHash and notarization readback, and each production run
rechecks the bundle tree identity before spawn. The current host has no valid
Developer ID identity, so the ad-hoc helper remains probe-only.
The helper-specific release verifier is now reproducible with
`npm run build && npm run verify:release:app-sandbox -- --manifest <canonical-path>`;
it binds the helper binary digest to the exact `.app` tree and emits only
Developer ID/notarization evidence accepted by the production startup gate.

The current personal deployment readback also passes against the correct
protected runtime state root: R1f source revision, PM2 online/zero restarts,
17 required R1 scopes, loopback OAuth status binding, and separate local Auth
and Edge listeners all match the deployment contract. Evidence:
`evidence/2026-09-22-personal-r1f-readback.md`.

The latest staging D1 Auth-to-Edge-to-Broker physical canary passes 1/1 with
the real OAuth grant, MCP tools/list, owner-approved writes/patch/Git, Job
cancellation, fixed system-published task profiles, active cancellation,
Edge revocation recovery, and redacted audit/readback. Live R1 remains
read-only and unchanged. Evidence:
`evidence/2026-09-22-d1-auth-edge-broker-rerun.md`.

The same canary now has an opt-in App Sandbox execution mode. A physical
`MOPS_REAL_APP_SANDBOX=1` run passes 1/1 through the real OAuth grant, HTTPS
Edge, Broker approval/Job admission, fixed `/bin/sh` script descriptor, and
verified Job readback. It does not fall back to `sandbox-exec`, change live R1,
or publish `mac_task_run`; active cancellation and hostile-process evidence
remain in the separate executor probe. Evidence:
`evidence/2026-09-22-d1-app-sandbox-auth-edge-broker.md`.

The current public HTTPS R1 rerun also passes the protected-resource challenge,
owner login/consent/S256 exchange, 17/17 claims, exact 30-tool discovery,
29/29 real read calls, and temporary-grant revocation. This confirms the live
R1 read-only chain only; no mutation or privileged tool was called. Evidence:
`evidence/2026-09-22-r1-public-readonly-rerun.md`.

The current host readiness readback is now explicit: Darwin arm64 has zero
valid code-signing identities, Gatekeeper assessments are enabled but cannot
prove Developer ID/notarization, Accessibility remains denied with fail-closed
output, the target LaunchAgent/root-helper labels are absent, and the separate
personal PM2 R1 service is online with zero restarts. No host state changed;
production release and G1 enablement remain externally gated. Evidence:
`evidence/2026-09-22-host-release-gui-readiness.md`.

Version: 0.1
Last verified: 2026-09-22 (personal public deployment)

## Latest native helper boundary progress

The disabled root-helper native candidate and the other native artifact
builders now publish only after compiling and strict-verifying a unique
temporary output, then atomically renaming it into `dist`; concurrent native
build invocations and the native self-test passed with no temporary artifacts
left behind. The
cross-process HMAC, descriptor digest, freshness, authority poll, revocation,
and native Ed25519 signature negative-case probes remain green. Native
attestation verification is now implemented through a dynamically resolved
macOS Security framework provider that loads a separate protected public-key
configuration, verifies the exact canonical envelope, and fails closed when
the provider is unavailable.
The root-helper TypeScript boundary now also requires an independent
supported-production sandbox evidence gate; generic host evidence or the
probe-only deprecated `sandbox_init` path cannot advertise an available
capability. The current host therefore remains fail-closed and production
root-helper execution remains disabled.
Native cryptographic verification remains an equally independent capability
gate with its own evidence reference. The local native probe now satisfies
that verification gate, but production capability remains unavailable until
supported sandbox, protected key distribution, root-domain package, service
readback, and enablement evidence are accepted.

The supported-sandbox investigation now has physical host evidence for a
separately signed App Sandbox helper: on macOS 26.2 arm64, the helper writes
inside its OS-owned container, cannot read outside it, and its fixed child
cannot write outside it. The Broker also has a disabled-by-default
`AppSandboxTaskRunner` seam and a native executor candidate wired through the
startup assembly seam. A physical executor round-trip now verifies the
descriptor-only handoff, native peer/helper identity, authenticated process
event and result, fixed `/bin/sh` script mode, and container write/readback.
The executor now materializes authorized filesystem roots into a private
per-run container using native root-bound listing/read operations, rejects
symlinks and unsupported entries under fixed budgets, passes only the staged
cwd descriptor, and keeps helper HMAC/key configuration in unlinked
close-on-exec descriptors. A physical hostile fixture verifies staged
read/write, outside-root read denial, and absence of the old path-based
control files.
macOS 26.2 still returns `EPERM` for executing a freshly materialized
arbitrary binary, so the fixed-interpreter mode is a compatibility-gated
candidate rather than generic executable support. Production capability remains
disabled. The physical executor probe now also denies a unique
`LaunchAgents` canary write, opening the existing `.ssh` credential zone, and
a controlled loopback connection through the shell's `/dev/tcp` builtin; the
separate boundary probe independently denies those paths and loopback. The
no-network hostile case is now verified at the executor level. A separate
Broker-owned loopback proxy candidate is now integrated behind an independent
network-evidence gate: the physical positive probe verifies a token-bound FD 7
channel, exact loopback allowlist routing, bounded response readback, and
continued denial of direct child `/dev/tcp` access. Developer ID/notarization,
full identity/launch readback, rollback, recovery, and public `mac_task_run`
remain open. An
optional hostile process-tree fixture now starts a background `/bin/sleep`; a
native `kqueue` fork monitor behind a pre-exec gate detects the fork, returns an
authenticated `UNKNOWN_OUTCOME` in about 52 ms, and leaves no helper, sleep, or
run residue. Evidence:
[`evidence/2026-09-22-app-sandbox-boundary.md`](evidence/2026-09-22-app-sandbox-boundary.md).

A disabled-by-default Broker-owned network proxy candidate now provides a
separate loopback TCP boundary. It normalizes `localhost`/`127.0.0.1`, binds
destinations and request/response/timeout budgets to a policy digest, rejects
policy drift and known credential-shaped payloads, maps cancellation/timeouts,
rejects replayed request IDs, and never grants raw network sockets to a task
child. Its focused proxy/channel suite passes 5/5. The App Sandbox executor
integrates the channel only behind the independent network-evidence gate; a
physical positive probe verifies the exact allowlisted loopback fixture while
direct child `/dev/tcp` remains denied. It is not an MCP tool or production
network grant. Evidence:
[`evidence/2026-09-22-network-proxy-candidate.md`](evidence/2026-09-22-network-proxy-candidate.md)
and [`evidence/2026-09-22-app-sandbox-network-proxy.md`](evidence/2026-09-22-app-sandbox-network-proxy.md).

## Current deployment snapshot (authoritative)

Status: The owner-only personal read-only deployment is accepted and running.
The broader Phase 1 Broker/Edge foundation and formal signed-release work
remain in progress.

Current personal deployment: the owner explicitly requested always-on hosting.
PM2 supervises Auth, Edge and the real native-IPC Broker using the protected
unsigned `personal-20260921-r1f` snapshot, a signed R1 policy and anchored
audit store. The public domain and shared tunnel routes are live. R1 grants 17
exact read scopes and enables 30 bounded read-only tools over two roots:
owner-home metadata/content read and system metadata only. No root can write;
system content is not readable. Process and network reads are intentionally
available in R1, while mutation, GUI, destructive and privileged adapters are
not enabled. Dynamic Docker objects are matched only through the fixed local
Docker inspector and the `mac.docker.read` scope.

Public HTTPS verification passed owner login, consent, S256 exchange, exact
30-tool listing, 29 real read calls, and revocation. The formal Developer
ID/notarized release remains unaccepted. See [current operations and renewal
dates](docs/personal-deployment.md).
The loopback-enabled r1f snapshot was provisioned with source revision
`6e971c38a660588fbea6bfbfc067896ebbad7aa2a7c46f7220d3f8726989fdf1`. Local
TLS discovery, PM2 executable/cwd/argument readback, and `pm2 save` passed. The
public probe then passed discovery, owner login/consent, S256 exchange, exact
30-tool listing, all 29 read calls, and temporary-grant revocation. The policy
authorizes only the exact current Git workspace as its finite Git/package
project target. Evidence:
[`evidence/2026-09-21-r1-loopback-snapshot-rollout.md`](evidence/2026-09-21-r1-loopback-snapshot-rollout.md).

The owner approval boundary now also has a reusable local client and bounded
`mac-operator-approval issue` command. It signs exact single-use,
non-unattended approvals through the owner-only IPC server, validates socket
identity/readback, loads only an activated protected issuer-key configuration,
and wipes client-held key bytes on disposal. This does not change R1, public
OAuth grants, or the tools list. Evidence:
[`evidence/2026-09-22-owner-approval-channel.md`](evidence/2026-09-22-owner-approval-channel.md).

The approval runtime is now wired into the personal supervisor as a separate,
disabled-by-default owner channel. Provisioning writes only a fixed protected
startup document; missing or disabled configuration does not read key material
or create a socket. An enabled configuration is root-bound to the personal
data/runtime directories, restores an already activated key, binds owner
UID/GID, and starts after Broker IPC with ordered shutdown cleanup. The CLI now
also displays a bounded exact preview and requires a TTY `APPROVE
<approvalId>` confirmation before transport. This closes the local terminal
confirmation and server-assembly boundaries but not public OAuth/tools parity
or mutation enablement. Evidence:
[`evidence/2026-09-22-owner-approval-channel.md`](evidence/2026-09-22-owner-approval-channel.md).

The Broker now persists a bounded, non-secret `approval_previews` record when
an authorized mutation reaches the approval boundary without a matching
single-use approval. It retains only the requesting principal, tool/contract,
normalized target, payload digest, policy version, approval class, and a
120-second expiry; startup validates the preview-to-Request linkage and raw
payload bytes are never stored. This gives the owner workflow a durable exact
preview source without changing the public R1 policy or tools list. Evidence:
the Broker and persistence approval-preview regression tests. The owner CLI
and optional browser workflow both resolve that exact preview by request ID;
the browser path requires a separate owner approval session, login, CSRF, and
same-origin decision, then asks the supervisor to issue through the local
approval IPC without loading issuer keys into Auth. A real staging controller
test now verifies the durable preview-to-approval linkage over the separate
owner socket; the provisioned R1 profile does not assemble this route. The
owner CLI accepts `--request-id`, copies only the pending preview binding,
derives a deterministic approval ID, and records `pending` → `issued` →
`consumed` without exposing raw arguments or enabling public mutation tools.
Evidence:
[`evidence/2026-09-22-browser-approval-staging.md`](evidence/2026-09-22-browser-approval-staging.md).

## OAuth grant-profile parity progress

Auth now selects an explicit `r1` or staging-only `d1` grant profile. R1
remains the default and the personal supervisor rejects non-R1 profiles. D1
contains the exact 17 R1 scopes plus six materialized developer scopes, while the
generated policy still enables only the existing 30 read-only tools.

The generated Edge fragment carries `oauthScopes` separately from the smaller
MCP `requiredScopes` initialization gate. Auth discovery, Edge discovery, the
Broker principal scope input, and the consent boundary now agree on the
selected profile. The isolated D1 Auth-to-Edge-to-Broker canary also proves
exact eight-tool `tools/list`, missing-approval previews, owner-approved
atomic write and bounded patch readbacks, owner-bound queued Job cancellation,
and explicit local Git staging/commit with staged-digest failure recovery;
Auth/Edge focused checks pass 26/26. The full repository regression
passes 1052/1067 with 15 explicit skips and 0 failures. Evidence:
[`evidence/2026-09-22-d1-oauth-canary.md`](evidence/2026-09-22-d1-oauth-canary.md).
An explicit `MOPS_REAL_SANDBOX=1` physical-host run also adds the ninth
temporary task tool with fixed `d1.printf` and `d1.sleep` profiles. It passes
unapproved denial, exact profile approval, fixed `/usr/bin/printf` output,
active owner-approved `/bin/sleep` cancellation, host-lifecycle Edge revocation
to a recovery-preserving `UNKNOWN` Job, terminal Job status, and process
metadata cleanup; see
[`evidence/2026-09-22-d1-auth-task-canary.md`](evidence/2026-09-22-d1-auth-task-canary.md).
The opt-in `MOPS_REAL_USER_SERVICE=1` run additionally verifies the bounded
owner-domain `mac_service_control` lifecycle, approval denial, Job completion,
launchd readback, and exact cleanup through the same path; see
[`evidence/2026-09-22-d1-auth-edge-broker-user-service-canary.md`](evidence/2026-09-22-d1-auth-edge-broker-user-service-canary.md).
No live
deployment, public mutation grant, tools-list entry, or ChatGPT mutation call
changed.

After the cutover, the owner-approved ChatGPT R1 app selected the live R1
connector and successfully executed a read-only `mac_health` call. The visible
result was `healthy` with components omitted, no warnings, and no truncation;
service logs confirmed the authenticated `/mcp` request returned HTTP 200.
See [`evidence/2026-09-21-chatgpt-r1-post-cutover-smoke.md`](evidence/2026-09-21-chatgpt-r1-post-cutover-smoke.md).

The D1 mutation boundary now has a dedicated Darwin arm64 temporary-root probe:
the real ApprovalAuthority issued signed preview-bound approvals, an
unapproved write was denied, an approved atomic write and bounded patch
completed with verified Job readback, an idempotent retry reused the original
Job, audit output contained no raw mutation content, and no temporary files
remained. Public mutation scopes remain disabled while task executable
selection and complete task isolation are still release gates. Evidence:
[`evidence/2026-09-21-d1-mutation-boundary.md`](evidence/2026-09-21-d1-mutation-boundary.md).

A companion Darwin arm64 temporary-Git probe now exercises the explicit staging
and local-commit paths through the real Broker. Signed preview-bound approval,
unapproved staging denial, explicit-path staged readback, staged-digest
precondition rejection with preserved index and `UNKNOWN` Job state, verified
HEAD/index/worktree readback, and audit redaction all pass. The fixture has no
remote configured; the fixed adapter exposes no push or force-reset operation.
Public Git mutation scopes remain disabled. Evidence:
[`evidence/2026-09-21-d1-git-boundary.md`](evidence/2026-09-21-d1-git-boundary.md).

A Broker-level Darwin arm64 task probe now exercises the fixed
system-published task boundary through signed named-profile requests. An
unapproved task was denied; `/usr/bin/printf` completed with verified output;
`/bin/sleep` recorded process identity, accepted an active cancellation request,
terminated, and reached a verified cancelled Job state. The probe uses a
single-process/no-network policy, a protected Broker state root, and redacted
audit output. It also found and fixed a real Job-revision race during active
cancellation. Generic descriptor-backed executable selection and public task
scope enablement remain closed. Evidence:
[`evidence/2026-09-21-d1-task-boundary.md`](evidence/2026-09-21-d1-task-boundary.md).

The focused physical Broker regression now runs the three active-work
revocation cases through the same explicit system-published `/bin/sleep`
boundary: durable session revocation, host-lifecycle Edge revocation, and the
global process kill switch all pass 3/3. Each cancels the Request without a
late success and leaves the Job as recovery-preserving `UNKNOWN` with the
non-secret ownership proof retained. This is Broker lifecycle evidence only;
automatic Auth grant-to-Broker propagation, remote distribution, production
deployment, and public task enablement remain open. Evidence:
[`evidence/2026-09-22-d1-broker-revocation-boundary.md`](evidence/2026-09-22-d1-broker-revocation-boundary.md).

A follow-up Darwin arm64 recovery probe now starts the fixed `/bin/sleep` task,
closes and reopens the BrokerStore, and uses a second Broker instance to drain
the exact persisted PID/start-time identity. The Job remains `UNKNOWN`, the
task is not replayed or promoted to success, and the redacted completion audit
records `PROCESS_DRAINED`. This strengthens restart recovery evidence without
enabling public task scope or changing the generic descriptor gate. Evidence:
[`evidence/2026-09-21-d1-task-recovery-boundary.md`](evidence/2026-09-21-d1-task-recovery-boundary.md).

The next protected-helper boundary is now represented by a strict,
disabled-by-default root-helper snapshot adapter. It requires independently
accepted evidence for FD identity, immutable selection, root-owned private
snapshots, close-on-exec, and native peer/HMAC authentication; verifies signed
argument/environment digests before dispatch; omits executable and cwd paths;
and treats unobserved termination or transport failure as `UNKNOWN_OUTCOME`.
This earlier contract entry did not claim a native transport or immutable
snapshot launch; the transport/server seam is now implemented separately, but
public task scope, OAuth grant, and policy entry remain disabled.
Evidence:
[`evidence/2026-09-21-root-helper-snapshot-contract.md`](evidence/2026-09-21-root-helper-snapshot-contract.md).

The root-helper snapshot transport/server seam is now implemented as a
separate disabled-by-default native boundary. It uses authenticated
SCM_RIGHTS descriptor handoff, signed attestations, HMAC-bound requests and
responses, replay/freshness checks, descriptor/content verification, and a
root-owned private snapshot path. The physical host probe verifies native FD
path readback and rejects the current non-root host with `POLICY_DENIED`; no
root-owned snapshot, production helper, public task scope, OAuth grant, or
policy entry was enabled. Evidence:
[`evidence/2026-09-21-root-helper-snapshot-transport.md`](evidence/2026-09-21-root-helper-snapshot-transport.md).

Native root-helper probe progress: HMAC-authenticated descriptor handoff,
digest-bound owner-only snapshot materialization, forged-proof rejection, and
probe-only bounded child execution now pass on the physical Darwin arm64 host.
The child applies a fixed deny-default Seatbelt profile and executes a
project-built native self-test directly in the managed PID/process group with
bounded output and termination readback. An independent native-peer/HMAC
authority poller binds the request digest and turns a denied final poll into
retryable `UNKNOWN_OUTCOME`. Production root-helper serving,
supported production sandbox selection, root-owned installation, authority
polling/cancellation, recovery, signing, and public task enablement remain
gated. Evidence:
[`evidence/2026-09-22-root-helper-native-roundtrip.md`](evidence/2026-09-22-root-helper-native-roundtrip.md).

The native descriptor receiver now applies an absolute bounded deadline across
the initial frame, continuation bytes, and stream-close observation. A physical
Darwin timeout regression rejects an authenticated peer that sends no frame;
this reduces bounded-channel blocking risk without changing the disabled
root-owned capability gate.
The server lifecycle also tracks active handler promises and waits for socket
shutdown handlers before wiping its authentication key.

The root-helper TaskRunner now binds the Broker-resolved profile to the
one-shot descriptor registry, sends only the signed descriptor handoff to the
authenticated helper, and accepts HMAC-bound process-ownership events for the
existing Job persistence and restart-recovery path. It remains unavailable
without root-owned host evidence and an accepted helper capability proof.

The root-helper snapshot boundary now also has an independent runtime factory
that loads protected root-domain key material without opening `BrokerStore`,
validates the named non-root Broker peer and distinct socket paths, and keeps
the listener unavailable until root ownership and host evidence are present.
It does not install launchd or expose a public capability.

The root-helper boundary now also has a dedicated authenticated Broker
authority channel. Root-helper polls bind a short-lived HMAC request to the
snapshot request digest; the Broker-side endpoint authenticates the native
root-helper peer, durably admits the poll nonce, rechecks Broker authority,
and returns an authenticated response. The root-helper server requires this
poller for availability and polls before dispatch, during execution, and
before publishing a result; authority loss becomes `UNKNOWN_OUTCOME`. Runtime
close now wipes the server and poller key copies even when startup is refused
because the host is non-root or the authority channel is unavailable.

The authority boundary now also has a Broker-owned active-request registry.
The final Broker task admission supplies a one-shot admission/release object
to the root-helper TaskRunner. The Broker rechecks request, target, policy,
session, and revocation state before admitting the exact signed envelope
digest; the executor and transport forward the same object, and the
root-helper poller denies a digest that is not currently active, expired, or
revoked. Broker startup has an explicit root-helper authority-channel
assembly, while the root-helper service entrypoint binds the Broker through
exact LaunchAgent readback, native PID/start-time identity, and an independent
native uid-0 ownership check. This remains a startup/test seam: it does not
install a LaunchDaemon or expose a public task capability.

Broker production startup now explicitly assembles the root-helper TaskRunner
boundary. Its default branch constructs disabled descriptor-registry,
executor, and TaskRunner objects without reading root-helper key material or
querying launchd. The enabled branch is separate and requires independent
capability evidence, host-owned descriptor signing/verifying keys, protected
persisted helper-key activation, exact root LaunchDaemon identity readback,
and a distinct snapshot socket before native transport construction. The same
Broker-owned active-request registry is passed through the selected task
runner. No root helper is installed or enabled on the current host. Evidence:
[`evidence/2026-09-22-root-helper-task-startup.md`](evidence/2026-09-22-root-helper-task-startup.md).

A separate non-executing root-helper snapshot package plan now binds the future
system LaunchDaemon to `com.mac-operator.root-helper-snapshot`, a native
Developer ID artifact, protected key/snapshot paths, distinct sockets, the
named Broker UID/GID, host evidence, fixed signature/notarization commands,
and explicit install/rollback/uninstall steps. It rejects interpreter or
script artifacts and never invokes `launchctl` or writes the system plist.
This closes a packaging-contract gap without claiming a production root
helper, because the current runtime is still a disabled Node/TS candidate.
Evidence:
[`evidence/2026-09-22-root-helper-snapshot-package-plan.md`](evidence/2026-09-22-root-helper-snapshot-package-plan.md).

A native root-helper snapshot candidate now compiles as an ad-hoc-signed
executable at `packages/broker/dist/root_helper_snapshot`. Its `--self-test`
performs a real Darwin Unix socketpair round-trip with peer credential
verification, bounded `MOPH` frame parsing, SCM_RIGHTS descriptor transfer, and
FD_CLOEXEC readback. The cross-process auth probe starts the candidate, sends a
signed envelope over the native descriptor handoff, verifies the HMAC-bound
`POLICY_DENIED` response from native code, and confirms that a forged request
proof is rejected. The valid path also materializes the executable FD into a
private owner-only snapshot with digest, atomic-rename, and post-rename
readback checks before cleanup. The artifact's production serve path remains an
explicit `POLICY_DENIED`; it does not load production key material, execute a
task, install a LaunchDaemon, or expose a public scope. This is native
transport/protocol/snapshot evidence only, not proof of root-domain execution
or production key distribution. Evidence:
[`evidence/2026-09-22-root-helper-native-roundtrip.md`](evidence/2026-09-22-root-helper-native-roundtrip.md).

The full repository regression was rerun after the R1 verifier timeout,
process-capacity test repairs, the user-service-control candidate, the
descriptor snapshot attestation seam, the native descriptor handoff frame,
the restricted system-published task boundary, the privileged fixed
service-control and root-helper TaskRunner boundaries, the root-helper
authority channel, active-request registry, native root-ownership readback,
service-startup seam, the root-helper snapshot package plan, and the App
Sandbox executor candidate. The current serial regression passes 1016 of 1031
tests with 15 explicit skips and no failures. The earlier capacity failure was
a timing-sensitive test assumption; the test now waits for authoritative
active-capacity state, while the production cancellation check remains
unchanged. The focused process-supervisor suite also passes 44/44.

A direct physical-host Seatbelt probe now also passes the fixed read/write
boundary: an allowed temporary task root is readable and writable, while a
separate protected root is denied for both operations. This is stronger host
evidence for profile behavior, but it does not close the Broker-owned
descriptor-launch or complete task-isolation gates, so `mac_task_run` remains
disabled. Evidence:
[`evidence/2026-09-21-seatbelt-boundary-probe.md`](evidence/2026-09-21-seatbelt-boundary-probe.md).

The first MOP-104 host-control candidate is now implemented as an independent,
versioned, disabled-by-default user-domain LaunchAgent adapter and isolated
Broker Job executor. It binds a finite
`gui/<uid>/com.mac-operator.*` identity to its plist, executable, argument
vector, and source revision; uses fixed `/bin/launchctl` argv with an empty
environment; verifies pre/post readback; and attempts inverse-state rollback
when a postcondition or command outcome is uncertain. Its scope and versioned
contract are now materialized as planned vocabulary, while the default policy
records the tool as `implemented: true` and `enabled: false`. The standard
Broker dispatch path now binds signed request authority, exact approval
consumption, target normalization, atomic Request/Job/audit state, and
idempotent execution to the existing adapter/executor, with strict completed
result validation, readback, host-startup recovery delegation, and explicit
production startup assembly. The
candidate, admission, contract, and Job-executor suites pass their focused
checks, including the separate
source-revision reader seam, durable precondition metadata,
cancellation/revocation fencing, conservative restart readback, public
completed-Job reuse, active-session revocation, and unresolved command/
rollback outcomes. This is
not runtime enablement: no OAuth grant or public tools-list enablement was
added. A bounded physical-host probe now mutates only the fixed disposable
`gui/501/com.mac-operator.boundary-probe` LaunchAgent, verifies Broker
start/stop readback, source-revision target-swap rejection, execution-time
kill-switch UNKNOWN handling, restart readback without mutation replay, and
exact bootout/plist cleanup. A second physical probe verifies a real stop
command, a launchd-throttled postcondition mismatch, and inverse rollback with
readback. Evidence:
[`evidence/2026-09-22-user-service-mutation-boundary.md`](evidence/2026-09-22-user-service-mutation-boundary.md)
and [`evidence/2026-09-22-user-service-rollback-boundary.md`](evidence/2026-09-22-user-service-rollback-boundary.md).
Native production wiring now has a fixed system-published `/bin/launchctl`
boundary: the executable and every canonical ancestor must be root-owned,
non-symlink, and not group/other writable, while the Broker remains
unprivileged. An explicit operator-acceptance gate remains required; injected
command runners and native launchers are mutually exclusive. This alternative
is limited to the fixed host adapter and does not change the descriptor-backed
generic task gate.
Evidence:
[`evidence/2026-09-21-user-service-control-candidate.md`](evidence/2026-09-21-user-service-control-candidate.md).
[`evidence/2026-09-21-system-published-executable-boundary.md`](evidence/2026-09-21-system-published-executable-boundary.md).

The named task profile boundary now captures the canonical executable's
SHA-256 content identity into the frozen resolved process request. A signed
profile may declare the expected digest and mismatches fail before runner
selection; this prepares the future helper/snapshot handoff without claiming
atomic descriptor execution. The focused task-profile/task-runner suites pass
20/20 and the production task runner remains unavailable.
Evidence:
[`evidence/2026-09-21-task-profile-executable-digest.md`](evidence/2026-09-21-task-profile-executable-digest.md).

The next descriptor handoff seam is now implemented as a separate,
disabled-by-default `DescriptorSnapshotRegistry`. It opens and retains
Broker-owned executable/cwd descriptors behind a one-shot opaque reference,
revalidates the held FDs before callback handoff, and signs only non-secret
plan and identity digests with a short-lived Ed25519 attestation. The future
helper callback receives no path, argv, environment, or filesystem root;
`immutableSelection` remains explicitly `revalidation-only`. The focused
attestation suite passes 5/5. This is a helper contract and FD lifecycle seam,
not native descriptor execution, cross-process FD transfer, or task enablement.
Evidence:
[`evidence/2026-09-21-descriptor-snapshot-helper-attestation.md`](evidence/2026-09-21-descriptor-snapshot-helper-attestation.md).

The G1 GUI boundary now has a fixed physical-host Accessibility probe. The
Broker-owned Finder observation returned `POLICY_DENIED` because Accessibility
permission is not granted, and the probe confirmed `failClosed: true` without
changing permissions or GUI state. Permission-granted real-app evidence and
GUI profile enablement remain release gates.
Evidence:
[`evidence/2026-09-21-accessibility-boundary-probe.md`](evidence/2026-09-21-accessibility-boundary-probe.md).
The native addon now also self-tests local `SCM_RIGHTS` descriptor transfer and
receiving-side `FD_CLOEXEC`, exposed through an independent
`darwin-scm-rights-v1` capability. A separate disabled-by-default receiver now
uses a bounded one-shot stream frame and authenticates UID/GID/PID plus optional
start-time identity before reading the opaque payload. This still does not
prove immutable executable selection, production helper packaging/launch, or
task admission; a real spawned child receiver fixture now verifies the
cross-process boundary and FD identity readback.
Evidence:
[`evidence/2026-09-21-native-scm-rights-capability.md`](evidence/2026-09-21-native-scm-rights-capability.md).
[`evidence/2026-09-21-native-descriptor-handoff-frame.md`](evidence/2026-09-21-native-descriptor-handoff-frame.md).
The native runtime descriptor-execution probe now records the host's actual
`fexecve`/`execveat` availability without changing launch admission. On the
physical Darwin host both are unavailable; the additional fixed `O_EXEC` plus
`/dev/fd/<fd>` experiment can open but not execute `/usr/bin/true`. Executable
coverage and immutable selection remain unproven and the task-launch gate
remains closed.
Evidence:
[`evidence/2026-09-21-native-descriptor-exec-probe.md`](evidence/2026-09-21-native-descriptor-exec-probe.md).

The disabled-by-default `SandboxExecTaskRunner` now also supports an explicit
system-published executable boundary for a Broker-owned allowlist. A physical
opt-in task run launched `/usr/bin/printf` through `/usr/bin/sandbox-exec` and
returned verified output; user-owned paths, interpreter paths, and dispatch
launchers remain rejected, while descriptor mode remains fail-closed. This is
restricted host evidence, not generic repository script execution or public
`mac_task_run` enablement.
Evidence:
[`evidence/2026-09-21-system-published-task-boundary.md`](evidence/2026-09-21-system-published-task-boundary.md).

The P1 root-helper service-control adapter now uses the same fixed,
system-published `/bin/launchctl` boundary when the native descriptor launcher
is unavailable. It still requires explicit host acceptance, authenticated
Helper IPC, Broker authority polling, approval, and verified launchd readback;
no privileged scope, LaunchDaemon, or live service mutation was enabled.
Evidence:
[`evidence/2026-09-21-privileged-service-published-boundary.md`](evidence/2026-09-21-privileged-service-published-boundary.md).

The latest repository R1 verifier attempt passed public discovery, owner login,
and the consent-page GET but timed out during consent POST before token issuance
or any tool call. A follow-up reached token issuance with a freshly issued
token whose issuer, audience, subject, 17/17 scopes, and required JWT identity
claims matched; the MCP client sent Authorization on every request; discovery,
tools/list, and the first tool call returned 200; then the next tool call
returned 401 invalid_token after about 3000ms. The corresponding PM2 log shows
the earlier calls reaching `/oauth/status` successfully but no status arrival
for the failed call, matching the bounded 3000ms revocation check. This is
strong evidence of an intermittent public HTTPS revocation-channel timeout;
the verifier fails closed as designed. PM2 remained online. These are recorded
as failed acceptance attempts, not new full-acceptance evidence; earlier
successful R1 evidence remains scoped to its own calls.
Evidence:
[`evidence/2026-09-21-r1-full-verifier-timeout.md`](evidence/2026-09-21-r1-full-verifier-timeout.md).
[`evidence/2026-09-21-r1-revocation-channel-timeout.md`](evidence/2026-09-21-r1-revocation-channel-timeout.md).
The source contains a disabled-by-default loopback HTTPS status channel for
newly provisioned personal snapshots. The r1f rollout now exercises that
channel live: it is fixed to `127.0.0.1`, binds Host/SNI to the issuer
hostname, validates a protected CA under the Edge data root, and retains the
separate status key. Real TLS loopback, startup-boundary, and full regression
tests pass, and the public verifier completed without the older public-status
timeout.
Evidence:
[`evidence/2026-09-21-r1-loopback-status-channel.md`](evidence/2026-09-21-r1-loopback-status-channel.md).
The read-only `verify:personal:snapshot` rollout gate passed against the current
r1f deployment with `loopbackStatus=bound`. The prior r1e release and data
root remain retained as the explicit rollback point.
The owner startup contract is now stricter as well: new code rejects an
owner-issuer config without the loopback channel, while non-owner compatibility
profiles retain their explicit public status fallback.
The shared launchd parser was also exercised against a real owner-domain
LaunchAgent on the physical host; macOS's `not running` state was conservatively
normalized to `stopped`, with exact type/program/argument/plist readback and no
mutation. This remains readback-only evidence and does not close source-
revision, descriptor-launch, approval, or rollback release gates. Evidence:
[`evidence/2026-09-21-user-service-readback.md`](evidence/2026-09-21-user-service-readback.md)
and the current rerun
[`evidence/2026-09-22-user-service-readback-rerun.md`](evidence/2026-09-22-user-service-readback-rerun.md).

The owner-only full-access expansion plan is documented in
[`ROADMAP.md`](ROADMAP.md). Profile `R1` is now deployed and API-verified. A
separate R1 ChatGPT app is connected with the full 17-scope grant and exactly
30 discovered read-only actions; the older app still holds its earlier R0
grant. This is a grant-lifecycle distinction, not a reason to widen the R1
policy or reinterpret existing tokens.

Owner-confirmed reconnect was attempted on September 21. ChatGPT completed the
authorize/login/consent redirect and created another grant with only the two
stored R0 scopes, then reported a connection error and retained the three-tool
app view. The new-app form successfully discovers all 17 R1 scopes and shows
them selected. A new `Mac Operator MCP R1 Read Only` app was then created and
appears in ChatGPT's installed list. The R1 management page shows a primary
connected account and exactly 30 discovered read-only actions. A composer test
selected the R1 app correctly and executed `mac_health` with
`include_components=false`; ChatGPT displayed `Healthy`, while the PM2 log
recorded `/token` 200, `/oauth/status` 200, and MCP `tools/call` 200. This
proves the R1 ChatGPT invocation path works for the simple health contract.
The earlier `mac_capabilities` internal-error result is now narrowed to a
tool-specific schema/output or invocation-compatibility issue. Evidence:
[`evidence/2026-09-21-chatgpt-r1-mac-health.md`](evidence/2026-09-21-chatgpt-r1-mac-health.md).
After a second owner-approved R1 reconnect, a fresh composer test selected the
same app and executed `mac_system_summary` successfully. ChatGPT visibly
returned bounded Darwin/ARM64/CPU/memory/uptime/load facts; the PM2 log recorded
`/token` 200, `/oauth/status` 200, and MCP `tools/call` 200. The earlier
expired-connection evidence remains useful as the failed first attempt:
[`evidence/2026-09-21-chatgpt-r1-system-summary-reconnect.md`](evidence/2026-09-21-chatgpt-r1-system-summary-reconnect.md).
The successful acceptance evidence is:
[`evidence/2026-09-21-chatgpt-r1-system-summary.md`](evidence/2026-09-21-chatgpt-r1-system-summary.md).
After the owner completed another approved R1 reconnect, ChatGPT visibly
executed `mac_capabilities` and `mac_storage_analysis` successfully. The
capability result reported 44 implemented actions, 30 enabled actions, and 14
actions disabled by policy, with the enabled read-only domains listed. The
storage result returned bounded capacity and top-consumer metadata for the
project root with `max_depth=2`. Fresh PM2 evidence recorded `/token` 200,
`/oauth/status` 200, and MCP `tools/call` 200. Evidence:
[`evidence/2026-09-21-chatgpt-r1-capabilities-storage.md`](evidence/2026-09-21-chatgpt-r1-capabilities-storage.md).
The next representative R1 acceptance pass also succeeded in ChatGPT for
`mac_process_list`, `mac_network_status`, `mac_project_discover`,
`mac_git_status`, and `mac_docker_status`. The visible results were bounded:
10 PID-sorted redacted processes; interface metadata with listeners excluded
and no active probing; five Node project markers without content reads;
read-only Git branch/status metadata; and Docker daemon availability in the
local context without image or storage enumeration. PM2 recorded fresh
`/token`, `/oauth/status`, and MCP `tools/call` HTTP 200 responses for each
call. Evidence:
[`evidence/2026-09-21-chatgpt-r1-representative-readonly.md`](evidence/2026-09-21-chatgpt-r1-representative-readonly.md).
The same live ChatGPT session also accepted `mac_app_list`,
`mac_project_summary`, `mac_git_branch_list`, and `mac_git_log`. The visible
results were bounded application inventory metadata, metadata-only project
summary with a shallow tree, local branch metadata without remote enumeration,
and bounded commit metadata. The package-inspection prompt reached an expired
OAuth connection before a tool result and is intentionally not counted as
accepted evidence. Evidence:
[`evidence/2026-09-21-chatgpt-r1-additional-readonly.md`](evidence/2026-09-21-chatgpt-r1-additional-readonly.md).

The current deployment snapshot above is the source of truth for the personal
read-only service. The addenda and status sections below retain earlier
implementation and preparation evidence; statements such as “no public
deployment”, “no working ChatGPT connector”, or “0 of 44 enabled tools” refer
to earlier checkpoints and must not be read as the current personal deployment
status.

## Historical implementation ledger

Owner OAuth addendum (uncommitted working tree): `packages/auth` provides an
owner username/password login, explicit consent, S256 authorization-code flow,
ES256 access tokens, durable rotating refresh grants, local password reset and
revoke-all. The Edge requires an authenticated, fail-closed grant-state check
for the `mac-operator-auth` issuer. Local tests verify the issuer-to-Edge-to-Broker
identity path for exactly three read-only tools. The full default regression
passes 894 tests with 14 explicit skips (908 total), with typecheck, style,
documentation and verification-matrix checks passing. Browser inspection
confirms the login and consent pages render. No real account, public listener,
tunnel or signed owner policy was provisioned. Subsequent local preparation
created protected origin TLS material and a standalone tunnel route draft;
certificate chains, TLS 1.3 handshakes and seven route selections were verified.
The shared live tunnel was not modified. An interactive owner setup entrypoint
is ready, pending local password entry. The September 21 connector preparation
adds RFC 9207 issuer identification to discovery and success/denial callbacks,
allowing setup to default to ChatGPT's documented stable redirect URI. The
affected auth/Edge startup suites pass 19/19; no real connector login has run.
Personal provisioning now supports an owner-only `.env` containing the username
and password, parsed without shell evaluation. Existing accounts remain protected
from replacement. This is a local setup change, not public deployment.
The owner subsequently completed the local `.env`; initialization succeeded
and the account is now provisioned. A temporary loopback Auth listener passed
verified-TLS discovery, exact issuer/RFC 9207 and public-only JWKS checks and
was stopped afterward. No password was printed. Edge/Broker installation and
public routing remain incomplete; there is still no working ChatGPT connector.
The selected next step is a supervised, 60-minute, three-tool foreground trial
using real OAuth and native authenticated Edge/Broker IPC. Its design is in
`docs/chatgpt-readonly-trial.md`. The existing separate-process test was rerun
successfully; the trial runner and public route are not implemented yet.
ChatGPT protocol compatibility, live key rotation and public deployment remain
unverified. See [OAuth operations](docs/oauth-login-operations.md) and
[design](docs/oauth-login-design.md); ADR-0003 remains Proposed.

ProcessSupervisor argument-array addendum at source revision `6e3a4dc`: child
launch now rejects custom-prototype argument vectors before executable checks or
spawn. The ProcessSupervisor suite passes 44/44 and the full default
regression passes 880/880 with 14 explicit skips (894 total); the physical
gated regression passes 882/882 with 12 explicit skips (894 total). Descriptor-
only execution remains unavailable and task capabilities remain disabled. Evidence:
`evidence/2026-09-16-process-array-prototype-boundary.md`.

Task-profile array prototype addendum at source revision `a3625e1`: profile
fixed arguments, cwd/filesystem roots, network allowlists, and task request
args now require native arrays with descriptor-backed elements. Hostile custom
array methods cannot alter task authority before resolution. Task profile tests
pass 6/6 and the full default regression passes 880/880 with 14 explicit
skips (894 total). Task execution remains disabled pending isolation evidence.
Evidence: `evidence/2026-09-16-task-profile-array-prototype-boundary.md`.

Request-array prototype addendum at source revision `8ba9e67`: signed request
parsing now rejects custom-prototype arrays and validates principal scopes using
descriptor-backed indexed reads, preventing custom iterators/methods from
projecting authority. Request/policy tests pass 13/13 and the full default
regression passes 880/880 with 14 explicit skips (894 total). Authentication,
scope, target, and kill-switch semantics are unchanged. Evidence:
`evidence/2026-09-16-request-array-prototype-boundary.md`.

Policy-array prototype addendum at source revision `dac0cb8`: Broker policy
validation now rejects authority arrays with a custom prototype before any
scope, target, or capability checks invoke array methods. Principal scopes and
target-rule regressions cover this path; the focused policy suite passes 14/14
and the full default regression passes 879/879 with 14 explicit skips (893
total). This preserves default deny and independent scope/target semantics.
Evidence: `evidence/2026-09-16-policy-array-prototype-boundary.md`.

Helper allowlist configuration-boundary addendum at source revision
`57cee04`: the executor now rejects non-boolean enablement and malformed
operation arrays (symbols, hidden fields, sparse slots, accessors, unsupported
values, or duplicates) before storing runtime capability state. The exported
supported-operation set is frozen. Helper executor tests pass 11/11, and
build/typecheck/lint pass. The physical gated regression passes 880/880 with
12 explicit skips and 0 failures. This is startup-boundary hardening only; no
production Helper or privileged capability is enabled. Evidence:
`evidence/2026-09-16-helper-allowlist-config-boundary.md`.

Physical regression addendum at source revision `39cb147`: with
`MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1`, the complete
repository run passes 880/880 with 12 explicit skips and 0 failures (892
total). Six Broker task and five sandbox tests remain skipped because this
host lacks the descriptor-backed launcher; Docker Desktop readback is also
skipped. Install and temporary Keychain gates pass; no production Helper,
privileged operation, task capability, or service mutation was enabled.
Evidence: `evidence/2026-09-16-physical-regression-helper-allowlist.md`.

Privileged Helper operation-capability addendum at source revision `39cb147`:
the Broker now requires an explicit duplicate-free Helper operation allowlist
when transport is enabled. Planning and capability discovery use the same
operation-level check, so a Helper that exposes only `service_control` cannot
advertise or admit package-install or power work; unsupported operations fail
closed before command dispatch. Focused Broker/Helper tests pass 96/96 with 6
skips; the full regression passes 878/878 with 14 explicit skips (892 total),
and typecheck/build/lint pass. The executor is test-only on this host; no
privileged capability is enabled. Evidence:
`evidence/2026-09-16-helper-operation-capability-state.md`.

Capability runtime-state addendum at source revision `08c54d6`: Broker
capability discovery and service readback now require both signed policy
enablement and the concrete runtime boundary. `mac_task_run` is advertised only
when an isolated task runner is available; privileged service/package/power
tools are advertised only when the authenticated Helper is available. A policy-
enabled but unavailable boundary returns the stable `runtime_unavailable`
reason, while scope, kill-switch, and target checks remain independent. Broker
and startup focused tests pass 89/89 with 6 skips; the full regression passes
877/877 with 14 explicit skips (891 total). The descriptor-backed launcher,
VM/guest isolation, production signing, Helper installation, and capability
enablement gates remain open. Evidence:
`evidence/2026-09-16-capability-runtime-state.md`.

Virtualization native readback addendum at source revision `cb0e59e`: the
physical Darwin host passes the focused native guest/configuration and VM
lifecycle/channel suite 12/12. It verifies protected read-only image
preflight, symlink/digest rejection, handle fencing, disabled startup gates,
bounded lifecycle parsing, virtio frame/listener behavior, and cancellation
cleanup. The complete regression passes 876/876 with 14 skips. This does not
claim VM boot, guest isolation, attestation production, or task enablement.
Evidence: `evidence/2026-09-16-virtualization-native-readback.md`.

Task-sandbox privacy-zone addendum at source revision `0b2245e`: the
Broker-rendered Seatbelt profile now denies user/system TCC, `dslocal`,
ConfigurationProfiles, system keychain, `authd`, and `lockdown` database zones
using fixed patterns for both `/var` and `/private/var`, while user TCC
application-support variants are included in the project deny regex. The
serialized profile remains bounded at 8 KiB so a valid multi-root profile can
carry the fixed deny set. Renderer/runner tests pass 13/13 with 5 skips and
the complete regression passes 876/876 with 14 skips. The real-sandbox opt-in
still skips because descriptor-backed execution is unavailable; no task
capability is enabled. Evidence:
`evidence/2026-09-16-task-sandbox-privacy-zones.md`.

macOS privacy-database secret-zone addendum at source revision `94f7faf`:
Broker content authorization now denies user/system TCC, `dslocal`,
ConfigurationProfiles, system keychain, `authd`, and `lockdown` database paths
before reads, including `/var` and `/private/var` forms; user TCC application-
support paths are also covered. Bounded diagnostics redact the same path
families. Focused secret-policy tests pass 9/9; the complete regression passes
876/876 with 14 explicit skips, and build/lint/document/matrix checks pass.
This closes fixed macOS database path variants only; opaque secret detection,
full credential isolation, and task enablement remain open. Evidence:
`evidence/2026-09-16-macos-privacy-database-secret-zone.md`.

Shell-history secret-zone addendum at source revision `8974dcc`: Broker
content authorization now denies common Bash/Zsh/Fish/Node/Python/IRB/
PostgreSQL/SQLite/less/wget history files before content reads, including
dotted and undotted platform variants. Bounded diagnostics redact the same
history path forms. Focused secret-policy tests pass 9/9; the complete
regression passes 876/876 with 14 explicit skips, and lint/build pass. This
closes the fixed history-name gap only; opaque secret detection, production
credential isolation, and task enablement remain open. Evidence:
`evidence/2026-09-16-shell-history-secret-zone.md`.

Release artifact preflight addendum at source revision `471632f`: a read-only
manifest CLI now binds a canonical artifact's bounded deterministic tree
SHA-256/byte summary, owner UID, Developer ID identifier/Team ID/CDHash, fixed
`codesign` verification, and fixed `spctl` notarization assessment. Descriptor
hashing rejects symlinks, special files, unsafe modes/owners, target identity
changes, path escapes, and entry/depth/byte budget overruns; raw command output
is discarded.
Focused release-preflight tests pass 4/4, including a real Darwin ad-hoc
codesign probe and strict manifest-field negatives; the full regression passes
876/876 with 14 explicit skips (890 total), and typecheck/build/lint pass.
No production Developer ID artifact exists on the host, so successful release
assessment and enablement remain open. Evidence:
`evidence/2026-09-16-release-artifact-preflight.md`.

Notarization assessment addendum at source revision `93a9850`: the fixed
Gatekeeper contract is now enforced by production Developer ID Broker/Edge
LaunchAgent plans and the root helper package. Execution assesses the exact
canonical artifact after code-signature verification and before any plist or
launchd mutation; final service readback requires matching notarization
evidence. Explicit ad-hoc development plans omit this gate. Broker/Edge
install tests pass 25/25, helper package tests pass 20/20, and the full
regression passes 872/872 with 14 explicit skips. No notarized artifact,
service, helper, or capability is enabled. Evidence:
`evidence/2026-09-16-notarization-assessment-boundary.md`.

Keychain ACL rerun addendum at source revision `31a78c0`: the physical Darwin
credential suite passes 11/11 with `MOPS_REAL_KEYCHAIN=1`. It provisions a
random file-based ACL item bound to the current executable, rejects a foreign
executable, enforces digest-bound retirement, and verifies post-retirement
absence. The unique item is cleaned; no production credential or capability is
enabled. Evidence: `evidence/2026-09-16-keychain-acl-rerun.md`.

Signature provenance addendum: `codesign -dv --verbose=4` readback now
classifies artifacts as `developer-id` or `development-ad-hoc`. Developer ID
readback requires a bounded `Developer ID Application` authority whose Team ID
matches `TeamIdentifier` plus a CDHash; ad-hoc readback is accepted only for
explicit development policy. Ambiguous provenance fails closed and raw command
output is never returned. Broker/Edge and privileged-helper package observers
share this parser. Focused install/helper tests pass 45/45 and the full
regression passes 870/870 with 14 explicit skips. No signed release, service,
helper, or capability was installed. Evidence:
`evidence/2026-09-16-signature-provenance-readback.md`.

LaunchAgent precondition addendum: Broker and Edge install executors now
derive the existing-service precondition from a host-owned LaunchAgent
observer and sample it twice before signature verification, plist writes, or
launchd transitions. The observer binds the exact per-user service ID,
LaunchAgent type, reviewed program/arguments, and plist path; upgrades,
rollbacks, and uninstalls also require the prior source revision from the
authenticated runtime channel. Caller-supplied state is optional and checked
only as a consistency hint. The host-observer factory now assembles these
readers from bounded Launchd plus authenticated Broker/Edge status sources.
Focused macOS install tests pass 24/24; the full regression passes 863/863
with 14 explicit skips, and typecheck/build pass.
No real service mutation was performed. Evidence:
`evidence/2026-09-16-launchagent-precondition-readback.md`.

Keychain delivery replay addendum: the Edge-to-Broker secret delivery channel
now requires a Broker-owned durable replay guard backed by an independent
`keychain_delivery_nonces` ledger. Admission occurs only after the fixed key ID
is checked, uses a bounded five-minute retention window, prunes exact-expiry
rows, and fails closed at capacity without evicting live identities. Schema
migration 12, restart/replay/expiry and corruption checks pass; focused
persistence/replay/schema/keychain tests pass 72/72. No real Keychain item or service was
mutated. The latest full regression passes 869/869 with 14 explicit skips.
Evidence:
`evidence/2026-09-16-keychain-delivery-replay-ledger.md`.

Native host-compatibility addendum: all three macOS native N-API artifacts now
export their compile-time platform and CPU architecture, and Broker loaders
require an exact match with the running Node host before use. The check is in
addition to protected artifact identity, N-API, and exact Node-runtime
validation; mismatch remains unavailable with no pathname fallback. Focused
peer/Virtualization native tests pass 24/24 on the physical Darwin arm64 host.
No capability or service was enabled. Evidence:
`evidence/2026-09-16-native-host-compatibility.md`.

Helper package precondition addendum: host-only package execution now samples
the existing-service status twice before any signature command, plist write,
or launchd transition. Caller-supplied snapshots are optional consistency
hints only; drift or malformed host readback fails closed as
`SERVICE_MISMATCH`/`READBACK_FAILED`. Focused helper package tests pass 19/19;
root installation remains gated. Evidence:
`evidence/2026-09-16-helper-package-precondition-readback.md`.

Replay-expiry boundary addendum: all durable replay ledgers now reclaim rows
when `expires_at_ms` is exactly the current admission time, matching the
strict `expires_at_ms > now` validity rule. Request and privileged-helper
capacity tests cover exact-expiry recovery without allowing an extra live row;
the full regression remains fail-free. Evidence:
`evidence/2026-09-16-replay-expiry-boundary.md`.

Released helper readback addendum: the package observer now exercises an
authenticated helper status readback for an explicit
`mac_priv_service_control` release and rejects a false/empty capability drift
with stable `SERVICE_MISMATCH`. Focused package tests pass 17/17 and typecheck
passes. This verifies the package observer boundary only; root installation,
descriptor execution, and live privileged enablement remain open. Evidence:
`evidence/2026-09-16-helper-package-release-readback.md`.

Process descendant fixture addendum: the Darwin persisted-descendant test now
keeps its child alive until native PID/start-time observation is recorded, then
terminates the test-owned child explicitly. Three isolated runs and the latest
875-test regression pass; production process-control behavior is unchanged.
Evidence: `evidence/2026-09-16-process-descendant-fixture-stability.md`.

Helper runtime service-control addendum: the key-material helper runtime now
dispatches an authenticated command through the concrete
`createPrivilegedServiceControlHelper` handler map. The test verifies the
fixed launchctl argv, empty environment, service-state pre/postcondition, and
authenticated response proof. An authenticated status readback also matches
the handler map's `mac_priv_service_control` projection. Runtime tests pass
8/8; no production capability is enabled. Evidence:
`evidence/2026-09-16-helper-service-control-runtime-ipc.md`.

Privileged helper capability-release addendum: root package plans now accept
only an explicit host-verified capability projection. The plan derives
`adapterAvailable` and exact enabled capability names from that release, and
final helper readback compares both fields before accepting readiness. Only
the implemented `mac_priv_service_control` capability is releasable; the
default remains zero capabilities. Focused package/service-control tests pass
23/23 and typecheck passes. This closes package projection drift but does not
claim root installation or live privileged enablement. Evidence:
`evidence/2026-09-16-helper-capability-release.md`.

Privileged service-control adapter addendum: a host-owned Helper adapter now
accepts only `start`, `stop`, and `restart`, uses fixed `/bin/launchctl`
arguments with empty environment and bounded budgets, and verifies a final
LaunchDaemon state readback. Idempotent requests still perform postcondition
readback; unsupported enable/disable actions and unresolved readbacks fail
closed. The production adapter also requires a root helper process and host
descriptor-exec evidence. Focused adapter tests pass 6/6, latest full regression passes 861/861 with
14 explicit skips, and typecheck passes. Production availability remains
gated by descriptor-exec evidence. Evidence:
`evidence/2026-09-16-privileged-service-control-adapter.md`.

Privileged-helper capability binding addendum: the allowlisted helper now
snapshots and derives `adapterAvailable` and exact `mac_priv_*` capability
names from its own handler map. Authenticated status readback rejects unsorted, duplicate,
unknown, or handler/status-drifted projections before signing a response;
the fail-closed adapter still advertises none. Focused helper tests pass
17/17 and typecheck passes. This closes capability/status drift only; root
LaunchDaemon installation, Developer ID provenance, and real privileged
adapter enablement remain open. Evidence:
`evidence/2026-09-16-helper-capability-status-binding.md`.

Immutable-snapshot probe addendum: on the physical Darwin 25.2.0 / macOS 26.2
host, the unprivileged user can clear `uchg` after setting it, while setting
`schg` returns `Operation not permitted`. Immutable file flags therefore do
not provide an attacker-resistant executable snapshot for the unprivileged
Broker. Descriptor execution remains unavailable and no pathname snapshot
shim was added. Evidence:
`evidence/2026-09-16-immutable-snapshot-probe.md`.

Descriptor-exec SDK probe addendum: a physical Darwin 25.2.0 / macOS 26.2
probe confirmed that descriptor-relative cwd actions exist, but both
`posix_spawn("/dev/fd/<fd>")` and a direct `execve("/dev/fd/<fd>")` return
`Permission denied`. The Broker keeps executable descriptor launch disabled;
cwd-descriptor support is not treated as an atomic executable-selection proof.
Evidence: `evidence/2026-09-16-descriptor-exec-sdk-probe.md`.

Process-supervisor regression addendum at source revision `a04f628`: the
detached-descendant recovery test now accepts `UNKNOWN` when concurrent Edge
fixtures make the native PID observer uncertain, while asserting that only a
verified `drained` result may claim termination. The cancellation test waits
for active admission instead of a wall-clock guess, so full-suite scheduling
cannot accidentally test pre-spawn revocation. The complete `npm test`
regression passes 846/846 with 14 explicit skips and 0 failures. Evidence:
`evidence/2026-09-16-process-supervisor-concurrency.md`.

Opaque signing-container addendum at source revision `8dce667`: the F0 path
boundary now denies private-key and credential containers by filename suffix
(`.key`, `.p8`, `.p12`, `.pfx`, `.ppk`, `.jks`, `.keystore`, and provisioning
profiles) before content reads or writes. Bounded log redaction removes those
path forms as defense in depth. Secret-policy tests pass 9/9, and the related
ProcessSupervisor/task-profile/guest/Edge regression passes 145/145. Encrypted
or opaque containers remain unavailable by design rather than relying on
content parsing. Evidence: `evidence/2026-09-16-opaque-signing-container-boundary.md`.

Binary-private-key secret addendum: bounded DER PKCS#8/PKCS#1/SEC1 private
keys and the OpenSSH binary envelope are now denied, including matching
Base64 representations; public DER remains allowed. Secret-policy tests pass
9/9, focused security-fuzz passes 8/8, and the related Broker/ProcessSupervisor/
task-profile/guest/Edge regression passes 209/209 with six explicit skips.
Evidence: `evidence/2026-09-16-binary-private-key-secret-boundary.md`.

Private-root secret-zone addendum: content authorization now denies both
`/private/var/root/` and `/var/root/` for arbitrary filenames, and bounded log
redaction removes unrecognized paths under those roots. Secret-policy tests
pass 8/8 and the focused path/secret security-fuzz corpus passes 8/8;
broader opaque-secret and production isolation evidence remains open. Evidence:
`evidence/2026-09-16-private-root-secret-zone.md`.

Write-recovery regression addendum at the current test revision: restart
cleanup fixtures now place Broker recovery timestamps after the host-recorded
restart boundary, and the retry fixture avoids double-closing its initial
store. The focused post-rename and restart-recovery tests pass 3/3 after
rebuilding the native fault fixture; production recovery ordering and exact
artifact identity checks remain unchanged. Evidence:
`evidence/2026-09-16-write-recovery-regression-fix.md`.

Process-detail PID-binding addendum at source revision `a8cec0e`: the native
process-inspection adapter now rejects a parsed detail payload whose `pid`
differs from the requested target after the before/after identity fence. The
Broker-layer check remains in place as defense in depth. The focused Broker
process-inspection tests pass 2/2 and the adapter suite passes 7/7; typecheck
and build pass. Continuous post-read identity, descriptor execution, and
production sandbox evidence remain open. Evidence:
`evidence/2026-09-16-process-detail-pid-binding.md`.

Launchd service-id bound addendum at source revision `c5d48fd`: the
system-domain service-status adapter now shares the strict parser's 128-character
label grammar and rejects a 129-character label before invoking `launchctl`.
The service-inspector suite passes 6/6; typecheck and build pass. Persistent
launchd ownership, signing provenance, descriptor execution, helper installation,
and remote issuer deployment remain open. Evidence:
`evidence/2026-09-16-launchd-service-id-bound.md`.

Privileged-helper launchd bootstrap addendum at source revision `316e303`:
Broker LaunchAgent caller capture now retries only an exact top-level
`xpcproxy` state within a five-second deadline, preserving strict service type,
PID, and native start-time checks. The focused launchd/startup/helper suite
passes 26/26; typecheck, build, lint, matrix, and documentation checks pass.
Persistent launchd ownership, Developer ID provenance, descriptor execution,
root-domain installation, and remote issuer deployment remain open. Evidence:
`evidence/2026-09-16-helper-launchd-bootstrap-retry.md`.

Launchd status type-binding addendum at source revision `583fa09`: the
system-domain service inspector now requires `type = LaunchDaemon` after strict
readback parsing, rejecting missing status identity as `EXECUTION_FAILED` while
preserving the public `xpcproxy -> loaded` mapping. The focused launchd,
service-inspector, startup, and helper suites pass 25/25; typecheck, build,
lint, matrix, and documentation checks pass. Persistent launchd ownership,
Developer ID provenance, descriptor execution, root-domain installation, and
remote issuer deployment remain open. Evidence:
`evidence/2026-09-16-launchd-status-type-binding.md`.

Launchd startup type-binding addendum at source revision `bd14cba`: Edge and
privileged-helper Broker-caller identity capture now requires the strict
readback to explicitly report `type = LaunchAgent` after domain and field
validation. Missing or substituted startup type fails closed as the stable
service-unavailable class; focused launchd/startup/helper tests pass 20/20,
with typecheck and build passing. Persistent launchd ownership, Developer ID
provenance, descriptor execution, root-domain installation, and remote issuer
deployment remain open. Evidence:
`evidence/2026-09-16-launchd-startup-type-binding.md`.

Launchd service-inspector parser addendum at source revision `917d479`: the
read-only service status adapter now reuses strict launchd parsing and rejects
forged headers, duplicate/nested fields, malformed PIDs, and unsupported states
before returning status. The combined launchd/install/helper/startup suite
passes 60/60; typecheck and build pass. Persistent launchd ownership,
Developer ID provenance, descriptor execution, root-domain installation, and
remote issuer deployment remain open. Evidence:
`evidence/2026-09-16-launchd-service-inspector-parser.md`.

Launchd startup-parser reuse addendum at source revision `3fa25e1`: Edge and
privileged-helper startup identity capture now share the strict launchd parser,
rejecting duplicate/nested fields and malformed PID readback before native
identity capture. The combined launchd/startup suite passes 23/23; typecheck
and build pass. Persistent launchd ownership, Developer ID provenance,
descriptor execution, root-domain installation, and remote issuer deployment
remain open. Evidence:
`evidence/2026-09-16-launchd-startup-parser-reuse.md`.

Launchd conflicting-field addendum at source revision `1b09cfa`: the bounded
`launchctl print` parser now rejects duplicate service headers, duplicate
top-level singleton fields, and duplicate argument blocks, while ignoring
nested state dictionaries and argument values for top-level extraction. The
focused launchd suite passes 6/6; install-plan, privileged-helper, service-startup, and packaged
service suites pass 43/43 with one opt-in smoke skip. Typecheck and build pass.
Persistent launchd ownership, code-signing provenance, helper execution, and
remote deployment remain open. Evidence:
`evidence/2026-09-16-launchd-conflicting-fields.md`.

Process-output redaction addendum at source revision `16cc28c`: the shared
`ProcessSupervisor` now redacts known credential signatures from child stdout
and stderr before returning results, adding defense in depth for fixed
adapters. Process-supervisor, launchd, and service-inspector tests pass 51/51;
typecheck, lint, and build pass. Opaque/binary secret formats and production
sandbox isolation remain open. Evidence:
`evidence/2026-09-16-process-output-redaction-boundary.md`.

Privileged-helper readback addendum at source revision `866f4ee`: the final
root-domain helper readback now retains and validates `type: "LaunchDaemon"`
alongside `domain: "system"`; a type-substitution regression is covered.
Helper package/runtime/dispatch tests pass 23/23; typecheck, lint, and build
pass. Root-domain installation, signing provenance, adapter execution, and
independent review remain open. Evidence:
`evidence/2026-09-16-helper-readback-launchd-type.md`.

Process-stdin secret addendum at source revision `dddbdbc`: the shared
`ProcessSupervisor` now rejects known credential signatures and bounded Base64
representations in stdin before child creation, while retaining
bounded non-secret input. Process-supervisor and secret-policy tests pass
51/51; typecheck, lint, and build pass. Opaque-secret detection, complete
credential-store isolation, and production sandbox evidence remain open.
Evidence: `evidence/2026-09-16-process-stdin-secret-boundary.md`.

Install-readback identity addendum at source revision `acc1924`: composed
Broker and Edge readbacks now retain and validate the reviewed `gui/<uid>`
domain and `LaunchAgent` type, with negative substitution tests for both
components. Focused install-plan, launchd-readback, and helper suites pass
40/40; typecheck, lint, and build pass. Persistent launchd ownership, signing
provenance, descriptor execution, and helper enablement remain open. Evidence:
`evidence/2026-09-16-install-readback-launchd-binding.md`.

Remote JWKS content-length addendum at source revision `dc80e9f`: corrected
the digit grammar so valid numeric `content-length` headers are accepted while
malformed and oversized lengths remain denied. The JWT verifier suite passes
8/8 with typecheck, lint, and build passing; issuer deployment, provenance,
distributed rotation, and remote revocation remain open. Evidence:
`evidence/2026-09-16-jwks-content-length-fix.md`.

Process cwd permission addendum at source revision `5feda4c`:
`ProcessSupervisor` now rejects group/other-writable working directories in
the final Broker-owned validation, while preserving canonical/no-follow and
pre/post identity checks. The physical-Darwin ProcessSupervisor suite passes
42/42; typecheck, lint, and build pass. Atomic descriptor execution,
remount resistance, and production sandbox/process-tree isolation remain
open. Evidence: `evidence/2026-09-16-process-cwd-permission-boundary.md`.

Launchd readback identity addendum at source revision `cd9f0bf`: bounded
`launchctl print` parsing now binds `gui/<uid>` to `LaunchAgent` and `system`
to `LaunchDaemon`, and requires the first program argument to equal the
declared program path. Identity substitutions fail as
`MALFORMED_READBACK`. Focused launchd/package/helper suites pass 43/43 on the
physical Mac mini, including a read-only `system/com.apple.logd` probe. Live
installation, code-signing provenance, and helper execution remain open.
Evidence: `evidence/2026-09-16-launchd-readback-identity.md`.

Package-inspection host addendum at source revision `0260dde`: the physical
Darwin repository-root readback selected `npm`, reported four bounded
dependencies and `package-lock.json`, and returned no warnings or truncation
without executing a package manager. The focused package-inspector suite
passes 5/5. Installation, registry trust, mutation, and broader filesystem
evidence remain open. Evidence:
`evidence/2026-09-16-package-inspection-host-readback.md`.

HTTPS request-body addendum at source revision `f7669d2`: the Edge's bounded
1 MiB JSON parser now maps malformed bodies to HTTP 400 `invalid_json` and
oversized bodies to HTTP 413 `request_too_large`, without exposing parser
details. The physical-Darwin HTTPS test passes 3/3 and the full Edge suite
passes 66/66; typecheck, lint, and build pass. Durable distributed rate
limits and deployment-scale ingress evidence remain open. Evidence:
`evidence/2026-09-16-https-body-boundary.md`.

Encoded-secret representation addendum at source revisions `b1732bd`,
`b83d043`: the
Broker secret policy conservatively detects UTF-16LE/BE content and bounded
Base64 candidates when decoded bytes match an existing credential signature.
The same guard covers argv and allowlisted environment values, while bounded
log redaction removes matching encoded candidates. The focused secret,
security-fuzz, ProcessSupervisor, task-profile, and guest-profile suites pass
63/63; typecheck,
lint, and build pass. Opaque secrets, binary key formats, complete
credential-store coverage, production-corpus false-positive analysis, and
production isolation remain open. Evidence:
`evidence/2026-09-16-encoded-secret-representations.md`.

Packaged LaunchAgent smoke addendum at source revision `e8a2ea8`: a physical
Darwin opt-in test bootstraps temporary Edge-first/Broker-second user agents,
checks exact launchd PID/start-time and program readback, verifies owner-only
native sockets and authenticated Broker status, then boots out and cleans up
the disposable root and synthetic Keychain item. The smoke passes 1/1 on the
latest revision.
Persistent production installation, Developer ID/notarization, remote OAuth,
privileged-helper installation, and release approval remain open. Evidence:
`evidence/2026-09-16-packaged-launchagent-smoke.md`.

Secret-corpus and split-argv addendum at source revision `2e5d08b`: expanded
known credential signatures are denied/redacted consistently across content,
environment, argv, and logs, and split credential labels such as `Bearer`
followed by a separate value are rejected before child spawn. Secret-policy
tests pass 6/6 with synthetic values; related ProcessSupervisor/task-profile
tests pass 47/47; typecheck, lint, documentation, and matrix checks pass.
Opaque secrets, binary key formats, complete credential-store coverage,
false-positive analysis, and production isolation remain open. Evidence:
`evidence/2026-09-16-secret-corpus-expansion.md`.

HTTPS Edge new-session revocation addendum at source revision `c0fa6f0`: the
session-less `initialize`/`server/discover` boundary now probes Broker
capability authority and returns stable HTTP 403 `REVOKED` when that authority
is revoked, avoiding the MCP SDK's generic 500 fallback. Session-bound calls
remain Broker-authorized. Focused HTTPS/MCP tests pass 11/11; complete Edge
suite 66/66; typecheck, lint, documentation, and matrix checks pass. Remote
revocation distribution, launchd lifecycle, physical worker termination, and
production key rotation remain open. Evidence:
`evidence/2026-09-16-edge-new-session-revocation.md`.

Cross-process Edge revocation addendum at source revision `37ab0fc`: a
separately spawned Edge process now has an authenticated HTTPS/native-IPC
regression that receives stable `REVOKED` on the same MCP session after the
parent Broker revokes its Edge identity. Focused HTTPS tests pass 2/2 and the
complete Edge suite passes 66/66; launchd lifecycle, remote distribution, and
physical worker-termination evidence remain open. Evidence:
`evidence/2026-09-16-edge-cross-process-revocation.md`.

HTTPS Edge mutation-authority addendum at the current working revision:
the authenticated MCP path now covers a Broker-enabled atomic write, active
`mutations` kill-switch cancellation, queued mutation cancellation with
HTTPS status readback, provenance-bound queued-job cancellation on Edge
revocation, and stable `REVOKED` plus replay-denial responses after revocation.
The controlled executor proves Broker revalidation keeps the active write Job
`UNKNOWN` and prevents success publication. Focused HTTPS tests pass 2/2 and
the complete Edge suite passes 66/66; physical durability, production startup,
and OS-level worker termination remain open. Evidence:
`evidence/2026-09-16-edge-https-mutation-authority.md`.

Task sandbox Docker-socket denial addendum at source revision `314189c`:
the Broker-owned Seatbelt renderer now emits explicit read/write denies for
both `/var/run/docker.sock` and `/private/var/run/docker.sock`, independent of
task arguments or filesystem-root grants. The deterministic sandbox-profile
suite passes 13/13 with five real-macOS opt-in skips. This is static SBPL
evidence only because the native descriptor launcher is unavailable in the
current runtime; physical kernel enforcement, socket aliases, daemon/VM
isolation, mutation, and production evidence remain open. Evidence:
`evidence/2026-09-16-docker-sandbox-deny.md`.

Docker CLI code-signature addendum at source revision `872198b`: the Broker
default now requires `DockerInspectorImpl` to verify the canonical Docker CLI
with fixed `/usr/bin/codesign` commands, an empty environment, bounded
budgets, and the Broker-owned Docker Inc identity (`Identifier=docker`,
`TeamIdentifier=9BNSXJN65R`) before status, inspect, or logs. Missing,
malformed, duplicate, or mismatched readback fails closed as `POLICY_DENIED`
without returning raw codesign output. The attested executable content SHA-256
is carried into every Docker child admission, so a replacement between
signature readback and spawn is rejected by the shared supervisor. Focused
Docker tests pass 16/16 with one explicit opt-in skip; the physical
signature/status/inspect readback passes 1/1. This proves current signature
identity and a bounded content handoff only, not notarization, a kernel-held
descriptor, native daemon isolation, host socket denial, VM isolation,
mutation, or production evidence. Evidence:
`evidence/2026-09-16-docker-code-signature.md`.

Docker inspect object-identity addendum at source revision `13537e6`: the
fixed adapter and Broker boundary now bind a response to the requested Docker
target before serialization. Exact IDs and one-way bounded hexadecimal
prefixes are accepted; non-ID names require exact `Name` readback (with
Docker's single leading slash normalized), while ID-looking names remain ID
targets. Name targets are re-inspected by their canonical ID and a change
between observations fails closed. A different returned ID, object type, or
missing identity fails closed, and the Broker repeats the check even for
adapter-provided results. Object/log targets beginning with CLI option syntax,
absolute paths, or socket/HTTP URL schemes are rejected before Docker is
invoked, and the Inspect/Logs contract schemas encode the same negative
pattern. Focused Docker identity/parser tests pass 14/14, the Broker mismatch test
passes 1/1, the physical Docker Desktop status/inspect readback passes 1/1,
and typecheck passes. This narrows result substitution but is not a
kernel-held Docker object handle; same-name replacement between name
resolution and command execution, native macOS daemon isolation, socket
denial, mutation, and production evidence remain
open. Evidence: `evidence/2026-09-16-docker-object-identity.md`.

Docker CLI executable-boundary addendum at source revision `ff4f4d6`: the
shared `ProcessSupervisor` keeps root-owned execution as the default while a
fixed Docker adapter may use only a Broker-listed canonical app-bundle path
owned by the current user with owner-only write permissions. The explicit
exception is not available through MCP arguments or task profiles. Focused
ProcessSupervisor/Docker tests pass 49/49 with one explicit opt-in skip, and
the physical Docker Desktop readback passes 1/1. Native macOS daemon
isolation, OS-level socket denial, and production deployment remain open;
code-signature provenance is covered by the newer `872198b` addendum above.
Evidence:
`evidence/2026-09-16-docker-cli-executable-boundary.md`.

Real Docker readback addendum at source revision `a0c753a`: the strict local
Docker adapter accepts Docker 29's bounded `Platform` metadata field and now
returns 24 container records from the host's Docker Desktop daemon without
warnings or truncation. The focused Docker suite passes 9/9; real container
inspect returns bounded sanitized metadata. This closes the installed local
Docker Desktop compatibility slice only; the daemon is a Linux VM context,
arbitrary socket access remains excluded, and container mutation, VM isolation,
and production evidence remain open. Evidence:
`evidence/2026-09-16-real-docker-readback.md`.

Process inspection start-time addendum at source revision `f01ddb8`: the
native adapter reads PID plus `startTimeMicros` before and after bounded
inspection and rejects any identity change, while keeping start time out of
the public result. Focused process/Broker tests pass 8/8 and the physical
Darwin L0/L1 readback passes 1/1; typecheck, lint, and diff checks pass. This
narrows PID-reuse observation races but is not a kernel-held process handle or
proof of post-readback liveness, installed identity, remote revocation, or
release readiness. Evidence:
`evidence/2026-09-16-process-inspect-start-time.md`.

Process inspection target-binding addendum at source revision `93daffb`:
`mac_process_inspect` now rejects a worker/native adapter result whose returned
PID differs from the requested PID, before response serialization or success
completion. The negative Broker test confirms a stable `CONFLICT`, failed
request state, and redacted completion audit; the focused process-inspect suite
passes 2/2 with typecheck, lint, and diff checks passing. This closes the
adapter-result identity substitution boundary only; OS PID-reuse/start-time
proof, installed service identity, remote revocation, and release evidence
remain open. Evidence:
`evidence/2026-09-16-process-inspect-target-binding.md`.

Signed policy schema alignment addendum at source revision `3c76604`, with
grammar centralization revalidated at `9a4554e`: the
policy document schema now represents `docker_runtime` and `docker_object` and
constrains every target kind with its canonical reference form. The signed
policy verifier materializes and validates the Broker policy before returning a
verified bundle, so malformed target rules fail before activation. The
policy-loader suite passes 16/16 and the combined policy/loader/target suites
pass 30/30 after the shared target-authority refactor. This closes schema/runtime alignment and early target-rule
validation at that revision; finite-set parameterized matching is covered by
the later `1ea5ab4` addendum below. Live resource readback, native transport,
remote issuer, and release evidence remain open. Evidence:
`evidence/2026-09-16-signed-policy-target-schema.md`.

Parameterized target-constraint addendum at source revision `1ea5ab4`: signed
target rules now support a bounded `target_constraint` finite set of canonical
same-kind references. The anchor, uniqueness, lexical ordering, cross-kind
grammar, policy-loader materialization, immutable clone, deny-over-allow, and
default-deny matching checks pass in the focused 33/33 policy/loader/target
regression. This closes finite-set serialization and local matching only;
physical resource identity readback, native transport, remote issuer, and
release evidence remain open. Evidence:
`evidence/2026-09-16-parameterized-target-constraints.md`.

Real macOS layered Edge/L0-L1 addendum at source revision `c82d04a`: Darwin
25.2.0 arm64 with Node.js 25.5.0 passed the bounded metadata-only host probe,
same-process signed HTTPS-to-Broker path, and separately spawned Edge process
with native UID/GID/PID-start-time peer binding (3/3). Replay rejection and
bearer-token audit isolation also passed. Installed launchd identity, external
issuer/certificate provenance, remote deployment, and release evidence remain
open. Evidence: `evidence/2026-09-16-real-edge-https-l0-l1.md`.

Real read-only adapter addendum at source revision `c82d04a`: the app-inventory,
launchd-service, log, and Docker adapter suites pass 21/21 on Darwin 25.2.0
arm64. Physical cases are bounded running-app, `system/com.apple.logd`, and
sanitized `system` log readback; Docker coverage is deterministic without a
live-daemon claim. App control, Accessibility, live Docker identity, mutation,
helper, and release evidence remain open. Evidence:
`evidence/2026-09-16-real-readonly-adapters.md`.

Signed policy target validation addendum at source revision `7e92fe9`:
`validateBrokerPolicy` now applies target-kind-specific, bounded reference
grammars to every active target rule after generic shape validation. Host and
Docker runtime identities, filesystem root IDs, canonical projects,
process/Job/profile IDs, app/window/UI identities, service/log sources, Docker
objects, packages, and power targets cannot carry traversal or cross-kind
references into active policy. Focused policy-target coverage passes 2/2 (18
canonical/malformed target cases); the
combined policy/policy-loader regression passes 29/29. Unknown but safely shaped
caller targets retain normal default-deny behavior. This closes signed target
reference syntax validation only; parameterized grant serialization, live
resource identity readback, and release evidence remain open. Evidence:
`evidence/2026-09-16-signed-policy-target-validation.md`.

Policy-query target normalization addendum at source revision `81bf9fa`:
`mac_policy_explain` now applies target-kind-specific reference grammars before
policy lookup, including canonical app/window/UI identities, absolute
filesystem/project paths, bounded service/log/Docker/Job/package/profile
references, and `docker_runtime:local`. Traversal, cross-kind, malformed
resource, control-character, and unknown-kind inputs fail closed with stable
`PRECONDITION_FAILED`; omitted input defaults only to `host:broker`. Focused
tests pass 3/3. This closes the in-process policy-query reference grammar only;
signed-policy, native transport, remote issuer, live resource readback, and
release-gate evidence remain independent. Evidence:
`evidence/2026-09-16-policy-query-target-normalization.md`.

Broker request-snapshot and IPC handoff addendum at source revision
`0795958`: `parseBrokerRequest` now copies and recursively freezes the full
validated envelope, and `Broker.handleForIpc` carries that snapshot through
asynchronous dispatch and response signing. Focused request-boundary tests
pass 3/3, including mutation of the original request during the first Broker
time read. This closes same-process request-object substitution only; native
transport, remote issuer, replay, policy, target, and installed-service gates
remain independent. Evidence:
`evidence/2026-09-16-broker-request-snapshot.md`.

Replay-ledger capacity addendum at source revision `aec1bc8`: request,
authenticated-approval, policy-signer, Authority Control, privileged-helper,
Broker-status, and virtualization-guest nonce ledgers enforce a shared
4,096-row transactional limit. Expired rows are reclaimed before admission;
an over-capacity ledger fails closed without a partial request, while a full
but bounded ledger may restart and reclaim expired rows. Focused capacity
coverage passes 1/1. This closes unbounded local replay-ledger growth only;
remote retention, disk exhaustion, cross-runtime, and installed recovery
evidence remain open. Evidence:
`evidence/2026-09-16-replay-ledger-capacity.md`.

Guest identity authority-snapshot addendum at source revision `5d1084e`:
the Guest Agent, transport client, VM lifecycle, and composed runtime now
copy and freeze expected or published Guest identities at construction.
Focused Guest lifecycle/transport/agent/startup tests pass 32/32; the serial
physical regression passes 669/674 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-identity-authority-snapshots.md`.

Guest attestation key snapshot addendum at source revision `3325376`:
the loader and KeyManager now copy and recursively freeze the complete active
key authority graph; protected PEM bytes are exposed only as immutable strings.
Focused keyring tests pass 4/4; the serial physical regression passes 667/672
with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-attestation-key-snapshot.md`.

Signed Guest attestation snapshot addendum at source revision `08770f3`:
the verifier, `VirtualizationGuestTransportExecutor`, and
`VirtualizationTaskRunner` now copy and recursively freeze the complete signed
attestation envelope and verification result before long-lived retention.
Focused attestation/runner tests pass 20/20; the serial physical regression
passes 667/672 with 0 failures and 5 explicit descriptor-capability skips.
Evidence: `evidence/2026-09-16-signed-guest-attestation-snapshot.md`.

Guest image binding addendum at source revision `e613a5a`:
`VirtualizationTaskRunner` now copies and recursively freezes the startup-bound
`LoadedVirtualizationGuestImage` (path, Guest identity, publication, and
captured device/inode/size) before retaining it across asynchronous dispatch
and recovery. Focused task-runner tests pass 13/13; the serial physical
regression passes 666/671 with 0 failures and 5 explicit descriptor-capability
skips. Evidence:
`evidence/2026-09-16-guest-image-binding-snapshot.md`.

Guest admission evidence addendum at source revision `b726d69`:
`VirtualizationGuestTransportExecutor` now recursively freezes the bounded
guest-request admission snapshot before Job persistence callbacks receive it,
protecting request/nonce/digest, Guest identity, task digests, and budgets.
Focused Guest/Runner/Agent tests pass 17/17; the serial physical regression
passes 666/671 with 0 failures and 5 explicit descriptor-capability skips.
Evidence: `evidence/2026-09-16-guest-admission-evidence-snapshot.md`.

Process ownership evidence addendum at source revision `17aa71e`:
`ProcessSupervisor` now recursively freezes ownership snapshots before
`onStarted` and `onOwnershipChanged` persistence callbacks, preventing PID,
process-group, start-time, descendant, or no-fork-proof substitution. Focused
supervisor tests pass 39/39; the serial physical regression passes 666/671
with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-process-ownership-evidence-snapshot.md`.

Guest transport provenance-snapshot addendum at source revision `6241e24`:
`VirtualizationGuestTransportExecutor` now recursively freezes validated Guest
identity and attestation snapshots, including nested identity, before any
exchange or recovery. Focused Guest/Runner/Agent tests pass 33/33; the serial
physical regression passes 666/671 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-transport-provenance-snapshot.md`.

Filesystem authorization-snapshot addendum at source revision `29abdd0`:
`FilesystemInspector` now recursively freezes normalized root policies and
planned targets, including deny zones and captured volume/device/inode
identity, before asynchronous worker execution. Focused filesystem tests pass
38/38; the serial physical regression passes 666/671 with 0 failures and 5
explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-filesystem-authorization-snapshot.md`.

Privileged Helper adapter command-boundary addendum at source revision
`60fe9ec`: `AllowlistedPrivilegedHelper` now validates the complete unsigned
or signed command shape, target, operation, and payload digest before invoking
any operation handler. Focused Helper/Job tests pass 27/27; the serial
physical regression passes 665/670 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-privileged-helper-adapter-command-boundary.md`.

Privileged Helper Job input-boundary addendum at source revision `340eb2c`:
`PrivilegedHelperJobExecutor` now rejects unknown operations and malformed
Job/Lease identities before store lookup, lease renewal, or command signing.
Focused Helper Job executor tests pass 10/10; the serial physical regression
passes 664/669 with 0 failures and 5 explicit descriptor-capability skips.
Evidence: `evidence/2026-09-16-privileged-helper-job-input-boundary.md`.

Guest status-lookup validation addendum at source revision `6ad2046`:
`VirtualizationGuestProfileExecutor.lookup()` now snapshots and strictly
validates status requests before consulting the bounded ledger or publishing
readback. Direct status callers therefore cannot bypass the version, kind,
identifier, guest-identity, operation, or limit contract. Focused Guest
executor/agent/transport tests pass 32/32; the serial physical regression
passes 663/668 with 0 failures and 5 explicit descriptor-capability skips.
Evidence: `evidence/2026-09-16-guest-status-lookup-validation.md`.

Guest request-envelope validation addendum at source revision `19099e4`:
`VirtualizationGuestProfileExecutor` snapshots now pass through the strict
transport validator, and the profile registry repeats that validation for
direct callers. Version, kind, identifiers, guest identity, operation, and
resource bounds therefore remain Broker-owned on every executor entry path.
Focused guest-executor tests pass 12/12; the related Guest suite passes 78/78;
the serial physical regression passes 663/668 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-request-envelope-validation.md`.

Resolved task-profile snapshot addendum at source revision `45e1472`:
`TaskProfileRegistry.resolve()` now recursively freezes the Broker-authorized
profile handed to task adapters, including executable/cwd, environment,
filesystem roots, network allowlist, and budgets. Focused task-profile,
task-runner, and sandbox tests pass 32/32 with 5 explicit
descriptor-capability skips; the serial physical regression passes 662/667
with 0 failures and 5 skips. Evidence:
`evidence/2026-09-16-resolved-task-profile-snapshot.md`.

Task isolation-proof immutability addendum at source revision `d179132`:
validated `TaskIsolationProof` objects are recursively frozen before a runner
retains or exposes them. Sandbox and virtualization proof fields, including
nested guest identity, therefore remain the host-validated runtime snapshot.
Focused task-runner/sandbox/guest tests pass 32/32 with 5 explicit
descriptor-capability skips; the serial physical regression passes 662/667
with 0 failures and 5 skips. Evidence:
`evidence/2026-09-16-task-isolation-proof-immutability.md`.

Edge contract immutable-snapshot addendum at source revision `1bedb5d`:
validated contract objects are recursively frozen before they are retained by
the Edge registry or exposed to MCP registration. Required scopes and the
functional input schema therefore remain the exact validated snapshot and
cannot be mutated by later callers. Focused Edge contract/readback tests pass
19/19; the serial physical regression passes 662/667 with 0 failures and 5
explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-contract-immutable-snapshot.md`.

Filesystem parent-directory identity addendum at source revision `bba64c1`:
native write, unlink, and unlink-recovery operations now compare the
canonical parent directory device/inode with the opened parent descriptor
before acting on a child name. Focused filesystem tests pass 37/37; the
serial physical regression passes 661/666 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-filesystem-parent-identity.md`.

Edge runtime functional-schema addendum at source revision `e1c10a2`: the
contract loader now recursively rejects forbidden authority-shaped input
fields and bounds schema depth, nodes, arrays, and properties before MCP SDK
registration. Focused contract/readback tests pass 18/18; the serial physical
regression passes 661/666 with 0 failures and 5 explicit descriptor-capability
skips. Evidence: `evidence/2026-09-16-edge-runtime-schema-boundary.md`.

Edge contract canonical-path addendum at source revision `a688bfb`:
`ToolContractRegistry.load()` now requires a canonical absolute directory,
rejects parent-directory symlinks before parsing, and rechecks canonicality at
final readback. Focused contract/readback tests pass 17/17; the serial
physical regression passes 660/665 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-contract-canonical-path.md`.

Edge contract owner readback addendum at source revision `32c277e`: the final
contract-directory readback now rechecks the current Edge UID after all files
are parsed, and a simulated owner change during loading is rejected. Focused
contract/readback tests pass 16/16; the serial physical regression passes
659/664 with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-contract-owner-readback.md`.

Edge contract foreign-owner regression addendum at source revision `edd2cff`:
the contract registry now has direct negative coverage for a mismatched Edge
UID before parsing, with the simulated process identity restored in a
`finally` block. Focused contract/readback tests pass 15/15; the serial
physical regression passes 658/663 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-contract-owner-test.md`.

Edge contract ownership addendum at source revision `1500196`: the Edge
contract directory and each contract file must be owned by the Edge UID in
addition to being regular, non-symlink, and not group/other writable before
parsing or MCP advertisement. Focused contract/readback tests pass 14/14; the
serial physical regression passes 657/662 with 0 failures and 5 explicit
descriptor-capability skips. This closes owner-integrity admission only;
installed provenance, signing, native descriptor execution, remote issuer
deployment, and capability enablement remain open. Evidence:
`evidence/2026-09-16-edge-contract-owner.md`.

Descriptor launcher executable-and-cwd boundary addendum at source revision
`d8f0202`: descriptor-required ProcessSupervisor execution now opens and
identity-checks both the executable and working directory, passing only their
borrowed FDs to the native adapter. Neither pathname is supplied to the
adapter, and pathname spawn remains unavailable as a fallback. Focused
process/capability tests pass 42/42; the serial physical regression passes
657/662 with 0 failures and 5 explicit descriptor-capability skips. Native
descriptor execution, close-on-exec, immutable snapshots, remount resistance,
production isolation, and task enablement remain open. Evidence:
`evidence/2026-09-16-descriptor-launcher-cwd-boundary.md`.

Descriptor launcher FD-boundary addendum at source revision `2c2b10d`:
descriptor-required `ProcessSupervisor` execution now opens the validated
executable with `O_NOFOLLOW`, rechecks complete descriptor metadata, and gives
the native adapter only a borrowed executable FD; the adapter receives no
pathname and pathname spawn is never a fallback. Focused process/capability
tests pass 42/42; the serial physical regression passes 657/662 with 0
failures and 5 explicit descriptor-capability skips. This makes the future
adapter seam truthful but does not provide native descriptor execution,
close-on-exec, immutable snapshots, remount resistance, production isolation,
or task enablement. Evidence:
`evidence/2026-09-16-descriptor-launcher-fd-boundary.md`.

Edge protected descriptor readback addendum at source revision `a01f540`:
Edge authentication-key, TLS, startup-config, and tool-contract readers now
compare device, inode, owner, group, mode, size, mtime, and ctime after
reading through an opened descriptor, wiping changed or oversized bytes before
rejection. Authentication-key temporary source bytes are wiped after key
derivation, and Broker readers now wipe bytes if post-read stat fails. Focused
Edge/Broker tests pass 32/32; the serial physical regression passes 657/662
with 0 failures and 5 explicit descriptor-capability skips. This closes the
Edge protected read-window race only; atomic executable selection, remount
resistance, production isolation, installed signing, and capability
enablement remain open. Evidence:
`evidence/2026-09-16-edge-protected-descriptor-readback.md`.

Protected descriptor readback addendum at source revision `ea50824`: policy,
Edge-key, approval-key, policy-signer, authority-control, privileged-helper,
and guest-attestation readers now compare descriptor identity and metadata
after reading. In-place changes or size violations wipe the read bytes and
fail before parsing or key activation. Focused protected-reader tests pass
38/38; the serial physical regression passes 652/657 with 0 failures and 5
explicit descriptor-capability skips. This closes the read-window race only;
atomic executable selection, remount resistance, production isolation,
installed signing, and capability enablement remain open. Evidence:
`evidence/2026-09-16-protected-descriptor-readback.md`.

Descriptor child-handle validation addendum at source revision `537bb37`:
native launcher results are validated as ChildProcess-like handles before
output capture, process identity observation, or cleanup; malformed native
return shapes fail with bounded `EXECUTION_FAILED`. Focused
process-supervisor and capability tests pass 42/42, and the serial physical
regression passes 649/654 with 0 failures and 5 explicit
descriptor-capability skips. This hardens the future native seam only;
descriptor execution, immutable snapshots, remount resistance, production
isolation, and task enablement remain open. Evidence:
`evidence/2026-09-16-descriptor-child-handle.md`.

Descriptor-launcher seam addendum at source revision `b228089`: a
descriptor-required `ProcessSupervisor` now requires both the attested host
capability and a Broker-owned concrete launcher seam. If the seam is absent,
admission fails with stable `POLICY_DENIED`; pathname `spawn` is never used as
a fallback. Focused process-supervisor and capability tests pass 42/42. The
serial physical regression passes 649/654 with 0 failures and 5 explicit
descriptor-capability skips; the three pre-existing long-running suites were
excluded and left untouched. This closes the latent fallback condition only;
native descriptor execution, immutable snapshots, remount resistance,
production isolation, and task enablement remain open. Evidence:
`evidence/2026-09-16-descriptor-launcher-seam.md`.

Serial physical regression addendum at source revision `d3ebdf3`: with
installation, sandbox, and Keychain opt-ins enabled, the bounded serial run
passes 648/653 tests with 0 failures and 5 explicit descriptor-capability
skips. The three pre-existing long-running suites were excluded and left
untouched. This is a host regression readback only; native immutable
descriptor execution, remount resistance, production isolation, installed
helper/signing, and capability enablement remain open. Evidence:
`evidence/2026-09-16-serial-physical-regression.md`.

Edge capability-scope binding addendum: source revision `d4c9bbf` keeps the
contract registry's required scopes and requires every authenticated Broker
capability item to carry a non-empty, unique scope list that exactly matches
the registered contract before MCP tool registration. Scope drift now fails
closed alongside version and lifecycle mismatches; bearer tokens remain out of
the Broker principal projection. Focused Edge contract/MCP tests pass 18/18;
no runtime capability was enabled. Evidence:
`evidence/2026-09-16-edge-capability-scope-binding.md`.

Contract-policy parity addendum: source revision `20b5d9b` corrects six
default-policy budget/target values that had drifted from the materialized
contracts and adds a fail-closed parity test for all 44 tool entries. The
test compares required scopes, Broker target vocabulary (including explicit
caller-facing aliases), timeout, output cap, approval policy, mutation safety,
and the complete tool set. This prevents Edge contract metadata from silently
describing a broader or different Broker authority. Focused parity test passes
1/1; no runtime capability was enabled. Evidence:
`evidence/2026-09-16-contract-policy-parity.md`.

Contract-schema identity addendum: source revision `f7cd4fe` makes the
top-level `$schema` identity mandatory in the machine-readable tool-contract
schema, matching the Edge loader's fail-closed validation. The focused
contract-registry suite passes 10/10, all 44 contracts pass `verify:contracts`,
and no runtime or host configuration was changed. Evidence:
`evidence/2026-09-16-contract-schema-identity.md`.

Task-descriptor persistence addendum: source revision `0229fe3` derives a
non-secret SHA-256 digest from the complete Broker-resolved task descriptor
(profile, executable, arguments, cwd, environment, filesystem/network/
credential/process-tree policy, sandbox, verification, and budgets). The
digest is written with the first process ownership snapshot, must remain
identical on every later ownership update, and is validated on restart
readback; malformed values fail closed while legacy rows without a digest
remain readable and are not upgraded. Focused descriptor persistence tests
pass 2/2. The serial physical regression with install, sandbox, and Keychain
opt-ins passes 643/648 with 0 failures and 5 explicit descriptor-capability
skips; the three pre-existing long-running suites were excluded and left
untouched. This binds recovery metadata to the resolved execution contract
only; the versioned ledger schema now accepts the matching optional digest and
host-owned proof fields. Native descriptor execution, immutable snapshots,
remount resistance, credential/process isolation, and production task
enablement remain open.
Evidence: `evidence/2026-09-16-task-descriptor-persistence.md`.

Descriptor-required process admission addendum: source revisions `a05cce8`,
`c23cfb7`, and `495cd6e`
connects the host-owned descriptor-execution capability gate to
`ProcessSupervisor`. A Broker-owned supervisor configured for descriptor
execution now checks the native capability after request validation and before
any child spawn; unavailable or malformed host support returns stable
`POLICY_DENIED`, with no pathname fallback. The experimental
`SandboxExecTaskRunner` uses this requirement for its default supervisor, so
host sandbox evidence cannot accidentally enable task execution without an
atomic executable-selection boundary; the capability proof must cover all
child executables, not only a wrapper launcher. Focused process-supervisor
tests pass 38/38; descriptor-capability, sandbox, and task-runner tests pass
29/34 (5 explicit real-sandbox skips); build, typecheck, and lint checks pass.
This closes admission wiring only; native descriptor execution, immutable
snapshots, remount resistance, and production task enablement remain open. The
serial physical regression passes 641/646 with 0 failures and 5 explicit skips
for the unavailable descriptor-gated real sandbox probes; the three
pre-existing long-running suites were excluded and left untouched.
Evidence: `evidence/2026-09-16-descriptor-admission-boundary.md`.

Write-recovery root-identity addendum: source revision `cd649e6` persists the
canonical policy-root path/device/inode with each new write Job. Restart
cleanup and unresolved-write postcondition checks compare that identity before
probing or unlinking; legacy metadata without the proof is preserved and
skipped. A cross-restart root rename/replacement regression passes 1/1, the
write-recovery journal suite passes 3/3, and the serial physical regression
passes 644/644 with no skips or failures. This closes the persisted write
recovery target-swap gap only; remount durability, kernel-held descriptors,
external actor attribution, production enablement, and installed evidence
remain open. Evidence:
`evidence/2026-09-16-write-recovery-root-identity.md`.

Filesystem-root identity addendum: source revision `bed6a75` binds each
filesystem plan to the authorized policy-root directory's native device/inode
as well as its storage-volume identity. Planned operations recheck both before
and after native target access; renaming the authorized root and creating a
same-volume replacement at the original path is rejected before result
publication. Focused filesystem and security-fuzz suites pass 37/37 and 8/8;
the serial physical regression passes 643/643 with no skips or failures.
This closes same-volume policy-root replacement for the implemented plan
boundary only; kernel-held descriptor execution, in-syscall remount proof,
production task enablement, and installed evidence remain open. Evidence:
`evidence/2026-09-16-filesystem-root-identity.md`.

Additional-target authority addendum: source revision `b2d3264` makes the
Broker's final success gate revalidate every normalized target, including
additional filesystem roots. A same-version policy revision that removes a
second root during dispatch now yields `CANCELLED` before success publication;
the focused regression passes 1/1 and the serial physical regression passes
642/642 with no skips or failures. This closes the final multi-root
readback-to-publication gap only; remote propagation, installed recovery,
remount races, and production enablement remain open. Evidence:
`evidence/2026-09-16-additional-target-authority.md`.

Broker status response-schema addendum: source revision `d6f704b` requires
exact nested failure fields and bounds status error text to 512 characters
without NUL or line breaks before signing. Focused Broker status tests pass
3/3, and the serial physical regression passes 641/641 with no skips or
failures. This closes the local status IPC response boundary only; production
installation, signing, and privileged capability gates remain open. Evidence:
`evidence/2026-09-16-broker-status-response-schema.md`.

Privileged-helper response-schema addendum: source revision `cd80e0d` makes
command results and success/failure responses exact-field envelopes, including
the nested verification and error records. Unknown fields, accessors, inherited
records, unbounded error messages, and unsupported result classes fail closed
after the existing HMAC identity checks. Focused privileged-helper tests pass
15/15, and the serial physical regression passes 640/640 with no skips or
failures. This closes response-shape integrity for the implemented helper IPC
contract only; helper enablement, production signing/install, real privileged
adapters, and independent-review gates remain open. Evidence:
`evidence/2026-09-16-privileged-helper-response-schema.md`.

Process-path owner-identity addendum: source revision `138b6ed` makes
`assertProcessPathIdentityStable` compare executable/cwd owner UID and GID in
addition to device, inode, mode, timestamps, and content identity. Focused
process-supervisor tests pass 37/37, and the serial physical regression passes
640/640 with no skips or failures. This closes an ownership-field omission in
the supervised process target check only; kernel isolation, post-snapshot
escape, and production task enablement remain open. Evidence:
`evidence/2026-09-16-process-path-owner-identity.md`.

Passing-evidence enforcement addendum: source revision `168da62` makes the
matrix checker fail closed when a `PASS` target lacks a repository evidence
path. The two existing PASS rows now reference their ledger/capability
artifacts. Matrix, docs, lint, typecheck, and diff checks pass for 28 targets,
24 threats, 30 tasks, and 3 evidence references. This enforces traceability
presence only; OPEN/BLOCKED runtime gates and independent review remain.
Evidence: `evidence/2026-09-16-verification-matrix-pass-evidence.md`.

Sandbox Keychain-canary addendum: source revision `bc5ee74` adds an opt-in
physical-Darwin canary that provisions a synthetic Broker-owned Keychain item
bound to the task executable, then runs `/usr/bin/security` through the
experimental sandbox runner. The child cannot read the item and returns no
secret stdout; digest-bound retirement removes the canary after the test.
Focused sandbox checks pass 17/17, and the serial physical regression passes
639/639 with 0 skips or failures under install, sandbox, and Keychain opt-ins.
This closes one ACL-bound credential path only; other Keychain APIs, controller
credential surfaces, Docker/persistence, remount/process escape, deprecated
`sandbox-exec` production selection, and `mac_task_run` enablement remain
blocked. Evidence: `evidence/2026-09-16-sandbox-keychain-canary.md`.

Verification-matrix enforcement addendum: source revision `64ee61c` adds
`npm run verify:matrix` and runs it in the macOS CI workflow. The check parses
the seven-column Requirement-to-release matrix, rejects duplicate or malformed
targets/statuses/gates, validates every threat/task reference against the
authoritative ledgers, and requires every threat-model verification target to
be represented. Local matrix, docs, lint, typecheck, and diff checks pass for
28 targets, 24 threats, and 30 task references. This improves traceability
integrity only; OPEN/BLOCKED runtime gates and first remote CI evidence remain.
Evidence: `evidence/2026-09-16-verification-matrix.md`.

Process-group census addendum: source revision `ea7b133` supplements native
descendant traversal with a bounded census of the detached root process group.
The Broker merges both snapshots by PID and start time, rejects conflicting or
truncated observations, and requires the new export at its capability gates;
an incomplete addon therefore remains unavailable. Focused process/peer tests
pass 47/47, and the serial physical regression passes 638/638 with no skips or
failures. This closes the reparented-child observation gap only; post-window
`setsid`, kernel termination, credential isolation, and production enablement
remain open. Evidence:
`evidence/2026-09-15-process-group-census.md`.

Native artifact signing-readiness addendum: source revision `54d4590` performs
a read-only probe of all three Broker native extensions. Strict `codesign`
verification passes for each, while the host reports `0 valid identities` and
each artifact remains `Signature=adhoc` with `TeamIdentifier=not set`. The
production package/helper gates therefore remain fail-closed; this is complete
artifact coverage, not Developer ID or notarization evidence. Evidence:
`evidence/2026-09-15-native-artifact-signing-readiness.md`.

Serial physical regression addendum: source revision `54d4590` passes 637/637
non-overlapping tests with 0 skipped and 0 failed under install, sandbox, and
Keychain opt-ins with serial execution. The run includes exact native Node
runtime binding, native IPC, filesystem/write recovery, process supervision,
sandbox, helper, GUI, virtualization, packaged LaunchAgent, and HTTPS Edge
boundaries; the three pre-existing long-running suites were excluded and left
undisturbed. Evidence:
`evidence/2026-09-15-serial-physical-regression-native-node-runtime.md`.

Native Node runtime-binding addendum: source revision `54d4590` makes all three
Broker native addons export their build-time Node version and requires exact
equality with the running `process.versions.node`, in addition to N-API
compatibility. Malformed or mismatched versions fail closed before loading.
The physical Darwin arm64 build and focused native loader regression pass
22/22; typecheck, lint, and diff checks pass. This closes runtime-version
selection for the local artifacts but requires a rebuild after Node upgrades
and does not close Developer ID provenance or installed deployment evidence.
Evidence: `evidence/2026-09-15-native-node-runtime-binding.md`.

Edge runtime contract-integrity addendum: source revision `d35f1f7` makes the
runtime contract registry fail closed unless each loaded tool has the complete
versioned governance envelope: known scopes, normalized target, bounded
budgets, independent filesystem/network/secret/approval policies, idempotency,
postcondition, audit class, delivery wave, planned lifecycle state, functional
schemas, and source provenance. Incomplete metadata, unsupported enum values,
unknown scopes, malformed schemas/postconditions, and invalid provenance are
rejected before MCP registration. The Edge package regression passes 52/52;
the full contract directory loads successfully; build, typecheck, lint,
contract verification (44/44), and diff checks pass. This hardens the runtime
package boundary but does not replace Broker authority or close production
signing/deployment gates. Evidence:
`evidence/2026-09-15-edge-runtime-contract-integrity.md`.

Safe-integer physical regression addendum: source revision `350ebbc` and
`6f6bf2f` pass 634/634 non-overlapping tests with 0 skipped and 0 failed on
the physical Darwin arm64 host under install, sandbox, and Keychain opt-ins,
serializing execution. The run includes the inbound numeric parser boundary,
native IPC, filesystem/write recovery, helper, GUI, virtualization, HTTPS
Edge, and packaged-service checks; the three pre-existing long-running suites
were excluded and left undisturbed. Evidence:
`evidence/2026-09-15-serial-physical-regression-safe-integer.md`.

Strict numeric-input addendum: source revision `350ebbc` rejects non-safe plain
decimal integer tokens during inbound canonical JSON parsing, preventing a
JavaScript/foreign-runtime integer interpretation split during authentication
or audit-digest verification. The versioned ECMAScript `JSON.stringify`
canonicalizer remains unchanged, so scientific-notation vectors such as
`1e20` and `1e21` retain their locked wire representation and are still
bounded by each consuming contract. The focused contracts/authentication
suite passes 10/10, the native canonical-vector check passes 5/5,
`verify:contracts` validates all 44 tool contracts and the ledger schema, and
lint passes. Evidence:
`evidence/2026-09-15-safe-integer-canonicalization.md`.

Descriptor launch capability-gate addendum: source revision `07ba885` adds a
versioned host-owned descriptor-execution capability record and a stable
`POLICY_DENIED` requirement gate. Availability requires both a native
descriptor launcher and an attestation of immutable executable selection and
close-on-exec behavior; missing or malformed adapter support stays unavailable
and never falls back to pathname execution. The physical Darwin adapter lacks
those optional exports, so the focused capability suite passes 3/3 with the
gate denied, while typecheck and lint pass. This is an explicit fail-closed
boundary, not a kernel launcher implementation; descriptor/fexec, remount, and
production task enablement remain open. Evidence:
`evidence/2026-09-15-descriptor-launch-capability-gate.md`.

Serial physical regression addendum: source revision `eaca6c6` passes 633/633
non-overlapping tests with 0 skips and 0 failures under the install, sandbox,
and Keychain opt-ins, serializing execution. This includes the rebuilt native
mount-flag identity checks and descriptor capability gate; the three existing
long-running suites were excluded and left undisturbed. Evidence:
`evidence/2026-09-15-serial-physical-regression-mount-flags.md`.

Filesystem mount-flag identity addendum: source revision `eaca6c6` extends the
native descriptor boundary to compare `f_fsid`, filesystem type, and `f_flags`
and includes flags in storage-volume IDs. The physical Darwin adapter returns
the new flags-bearing identity, and the filesystem/native focused regression
passes 38/38 with typecheck and lint passing. This detects remounts that alter
reported flags but is not an in-syscall mount namespace proof; physical
remount durability and production task enablement remain open. Evidence:
`evidence/2026-09-15-filesystem-mount-flags.md`.

Serial physical regression addendum: source revision `339d932` passes 630/630
tests with 0 skips and 0 failures under
`MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1`, using
`--test-concurrency=1`. The run includes real sandbox, Keychain, temporary
LaunchAgent, native IPC, write-recovery, helper, GUI, virtualization, and
HTTPS Edge boundaries, and verifies the fixed-adapter root-owner gate. The
already-running `broker.test.js`, `persistence.test.js`, and
`privileged-helper-authority-ipc.test.js` suites were deliberately excluded
and not restarted. Kernel-held descriptor execution, remount resistance,
production Developer ID deployment, and task enablement remain open. Evidence:
`evidence/2026-09-15-serial-physical-regression.md`.

Process executable permission addendum: source revision `339d932` rejects
group- or other-writable executable files before child admission and lets the
Broker's fixed-adapter supervisor require root ownership. Owner UID/GID now
participate in identity readback; canonical path, non-symlink, descriptor-backed
digest, and post-spawn checks remain. Build, lint, and the focused
ProcessSupervisor suite pass 36/36 on the physical Darwin host. This hardens
fixed adapter preflight but does not provide kernel-held descriptor execution or
remount resistance; those remain open with production task enablement. Evidence:
`evidence/2026-09-15-process-executable-permissions.md`.

Packaged-service host addendum: source revision `339d932` passes the physical
Darwin `MOPS_REAL_INSTALL=1 node --test
packages/broker/dist/packaged-service-smoke.test.js` smoke (1/1). The test
bootstraps temporary-user Edge and Broker LaunchAgents, verifies executable and
argument readback, PID/start-time identity, owner-only IPC sockets, authenticated
Broker status, then boots both out and confirms label absence with temporary
Keychain/data cleanup. It skips without mutation when fixed labels are already
loaded. This closes the temporary packaged lifecycle slice only; Developer ID,
production fixed-label ownership, deployment/rotation, and crash/remount
durability remain open. Evidence:
`evidence/2026-09-15-packaged-service-smoke.md`.

Write-cleanup Job-recovery addendum: source revision `bfc9a28` persists the
temporary device/inode before unlink and reconnects restart reconciliation to
the explicit native quarantine recovery boundary. Recovery derives the exact
temporary basename from the Job record, removes only a unique stale
identity-bound quarantine, and preserves recent, ambiguous, replacement, or
unproven artifacts. Completion audit classes distinguish removed, recovered,
absent, and skipped outcomes. Build, lint, and the focused filesystem plus
Job-recovery suites pass 39/39, including a child-process SIGKILL immediately
after native quarantine rename. Production remount injection and
installed-service evidence remain open. Evidence:
`evidence/2026-09-15-write-recovery-journal.md`.

Service-lock and audit-anchor orphan-recovery addendum: source revision
`3ddc056` adds timestamped UUID/basename-fingerprint quarantine
names plus explicit recovery. Service locks require stale PID/start-time
proof; audit locks require the host stop gate. Both paths require stable
owner-only parents, exact regular single-link identity, bounded age, unique
selection, and post-removal readback; active, unknown, recent, malformed, or
ambiguous candidates remain untouched. Build, lint, diff checks, and the
dedicated 6-test service-lock and 10-test audit-anchor/read-only suites pass.
Production crash/remount evidence remains open. Evidence:
`evidence/2026-09-15-service-lock-orphan-recovery.md` and
`evidence/2026-09-15-audit-anchor-lock-orphan-recovery.md`.

IPC socket orphan-recovery addendum: source revision `49b575a` adds
timestamped UUID/basename-fingerprint quarantine names and explicit recovery
requiring canonical owner-only parent identity, matching socket device/inode,
inactive liveness, bounded age, and a unique stale candidate. Recent, active,
mixed-age, and ambiguous entries remain untouched; removal has absence
readback. Build, lint, diff checks, and the dedicated 11-test Darwin IPC suite
pass. Production crash/remount evidence remains open. Evidence:
`evidence/2026-09-15-ipc-socket-orphan-recovery.md`.

Filesystem unlink orphan-recovery addendum: the native unlink boundary now
records a timestamped, nonce-bearing basename fingerprint in its private
quarantine name and exposes explicit recovery that requires the original
device/inode, bounded age, same-root canonical parent, and a unique regular
single-link match. Recent or ambiguous artifacts remain untouched. Build,
lint, typecheck, diff checks, and the dedicated 36-test filesystem suite pass;
the Darwin physical probe covers stale, recent, and wrong-target cases.
Production crash/remount evidence remains open; persisted Job integration is
covered by `def8e82` above.
Evidence: `evidence/2026-09-15-filesystem-unlink-orphan-recovery.md`.

Backup-quarantine age-test addendum: source revision `4db2d0d` adds dedicated
coverage for stale cleanup, recent-entry preservation, and invalid timestamp
fail-closed behavior. Build, lint, typecheck, diff checks, and the 3-test
quarantine suite pass; native unlink recovery and production crash/remount
evidence remain open. Evidence:
`evidence/2026-09-15-backup-quarantine-age-tests.md`.

Backup-quarantine age addendum: source revision `8119e94` adds a bounded
creation timestamp to quarantine names and bases stale recovery on that value,
not the original file mtime. This prevents an active deletion of an old file
from being mistaken for an orphan. Build, lint, typecheck, diff checks, and the
dedicated regression pass; native unlink recovery and production crash/remount
evidence remain open. Evidence:
`evidence/2026-09-15-backup-quarantine-age.md`.

Backup quarantine recovery addendum: source revision `38c5381` adds a bounded
strict-name scan for stale Broker backup cleanup quarantines. Recent entries
remain untouched; stale owner-only regular files are identity-checked and
removed, while unexpected entries fail closed. Build, lint, typecheck, diff
checks, the dedicated regression, and a physical probe pass. Native unlink,
IPC/lock/anchor orphan recovery and production crash/remount evidence remain
open. Evidence: `evidence/2026-09-15-backup-quarantine-recovery.md`.

IPC key-copy gate addendum: source revision `af68248` validates non-secret
constructor limits and bindings before copying authentication keys for Policy
Signer, Authority Control, Broker Status, Privileged Helper, and guest
transport channels. Build, lint, typecheck, diff checks, and the focused
41-test boundary suite pass; production cross-process delivery and signing
identity remain open. Evidence: `evidence/2026-09-15-ipc-key-copy-gate.md`.

Edge-factory disposal addendum: source revision `e3ad73d` makes request-factory
shutdown terminal and idempotent; post-disposal request creation fails closed
and response verification returns false instead of using a wiped key. Build,
lint, typecheck, diff checks, and the focused 18-test Edge auth/IPC/TLS/startup
suite pass; production lifecycle and installed shutdown readback remain open.
Evidence: `evidence/2026-09-15-edge-factory-disposal.md`.

Credential-loader buffer addendum: source revision `43fec85` wipes raw
file-read buffers after defensive key copies and clears native Keychain read,
write, and delete argument buffers on all paths. Build, lint, typecheck, diff
checks, and the focused 28-test credentials/keyring suite pass (27 pass, 1
explicit physical-Keychain skip); production cross-process Keychain memory
evidence remains open. Evidence:
`evidence/2026-09-15-credential-loader-buffers.md`.

Provisioned-key lifetime addendum: source revision `5f4bc61` clears the random
file-provisioning key after digest use and replaces failure-path direct unlink
with identity-fenced quarantine cleanup. Build, lint, typecheck, diff checks,
and the focused 28-test credentials/keyring suite pass (27 pass, 1 explicit
physical-Keychain skip); production Keychain distribution and recovery remain
open. Evidence: `evidence/2026-09-15-provisioned-key-lifetime.md`.

Audit-anchor lock quarantine addendum: source revision `61e6acb` replaces
normal direct lock unlink with a private same-directory quarantine rename,
device/inode/type recheck, and post-check deletion. Replacement locks fail
closed; stopped-service native recovery remains separately gated. Build, lint,
typecheck, diff checks, and the focused 9-test audit-anchor/read-only suite
pass; orphan quarantine recovery and installed-service evidence remain open.
Evidence: `evidence/2026-09-15-audit-anchor-lock-quarantine.md`.

Service-lock quarantine addendum: source revision `d3ca767` replaces direct
owner-lock unlink with an identity-fenced same-directory quarantine rename and
post-rename recheck before deletion. Replacement lock identities fail closed
and are not removed. Build, lint, typecheck, diff checks, and the focused
5-test service-lock suite pass; orphan quarantine recovery and installed
service evidence remain open. Evidence:
`evidence/2026-09-15-service-lock-quarantine.md`.

IPC socket quarantine addendum: source revision `6e246bf` atomically moves
stale and owned Unix sockets to private same-directory quarantine names,
rechecks device/inode identity, and only then unlinks the quarantine. Identity
mismatch fails closed without deleting a replacement socket. Build, lint,
typecheck, diff checks, and the focused 10-test Broker IPC suite pass; orphan
quarantine recovery and installed-service evidence remain open. Evidence:
`evidence/2026-09-15-ipc-socket-quarantine.md`.

TLS material lifetime addendum: source revision `96adc2d` returns the validated
protected-file buffer without an unnecessary duplicate and wipes the loaded
certificate if private-key loading fails. Build, lint, typecheck, diff checks,
and the focused 8-test Edge TLS/service-startup suite pass; production TLS key
packaging and full HTTPS Edge evidence remain open. Evidence:
`evidence/2026-09-15-tls-material-lifetime.md`.

Edge key handoff lifetime addendum: source revision `5695db0` clears the
protected-file loader buffer after `EdgeRequestFactory` copies it, matching the
Keychain delivery lifecycle. Build, lint, typecheck, diff checks, and the
focused 5-test Edge key/request-factory suite pass; full HTTPS Edge and
production key-storage evidence remain open. Evidence:
`evidence/2026-09-15-edge-key-handoff-lifetime.md`.

Request-authentication key lifetime addendum: source revision `fec6e5b` clears
per-request Edge HMAC copies after verification and response signing on both
success and failure paths. Build, lint, typecheck, diff checks, and the focused
18-test IPC boundary suite pass; production key storage and full Broker
regression remain open. Evidence:
`evidence/2026-09-15-request-authentication-key-lifetime.md`.

Authentication-key memory lifecycle addendum: source revision `42766c9` wipes
partially loaded Edge and approval issuer key buffers on failure, clears old
manager snapshots on replacement, and adds explicit disposal. Native Edge
startup clears its raw snapshot after handing defensive copies to the Broker.
Build, lint, typecheck, diff checks, and the focused 10-test keyring suite pass;
production cross-process delivery and signing gates remain open. Evidence:
`evidence/2026-09-15-authentication-key-memory-lifecycle.md`.

Backup-cleanup target-fence addendum: source revision `f25c900` routes backup
retention, stale temporary, restore, publication, and decrypt-failure cleanup
through a same-directory quarantine and identity recheck before deletion.
Non-overwriting hard-link restoration is attempted on failure. Build, lint,
typecheck, diff checks, and a physical encrypted-backup prune probe pass; fresh
full persistence and orphan-quarantine recovery evidence remain open. Evidence:
`evidence/2026-09-15-backup-cleanup-target-fence.md`.

Filesystem unlink target-swap addendum: source revision `a6971fc` changes
descriptor-relative deletion to quarantine the pathname with an exclusive
same-directory rename, recheck device/inode/type/link-count identity, and
delete only the verified quarantine inode. Identity mismatch restores through
non-overwriting `linkat`; failed restoration leaves an explicit recovery
artifact. Build, lint, typecheck, 40 filesystem tests, and a physical temp-root
probe pass. Orphan-quarantine crash recovery and production packaging remain
open. Evidence:
`evidence/2026-09-15-filesystem-unlink-quarantine.md`.

Credential retirement identity-fence addendum: source revision `737ab3a`
checks the exact owner/mode/device/inode/size/mtime before and after moving a
revoked file-backed authentication or approval key to quarantine. Failed
retirement restores only through a non-overwriting hard link, and all loaded
key buffers are cleared in `finally`. The physical Keychain-enabled credential
suite passes 11/11; production Keychain distribution, installed recovery, and
release enablement remain open. Evidence:
`evidence/2026-09-15-credential-retirement-fence.md`.

UNKNOWN write recovery addendum: source revision `2fadf8a` retries a prior
`TEMPORARY_CLEANUP_SKIPPED` observation using only the persisted root, target,
and exact temporary name. Filesystem root, symlink, and device/inode checks
still gate unlinking; no write is replayed or promoted. A physical-host probe
and regression coverage verify skip-then-safe-removal behavior.
Evidence: `evidence/2026-09-15-write-recovery-retry.md`.

UNKNOWN process recovery addendum: source revision `436917d` treats
`PROCESS_RECOVERY_UNKNOWN` as retryable observer uncertainty. Later startup
reconciliation retries the exact persisted PID/start-time/process-group
identity without replaying task execution or promoting the Job; definitive
drained, absent, and identity-mismatch outcomes remain terminal. A physical
host probe and regression coverage verify unknown-then-drained recovery.
Evidence: `evidence/2026-09-15-process-recovery-retry.md`.

Persistence backup publication addendum: source revision `8e57790` replaces
backup/restore `rename` publication with same-directory hard-link publication
that cannot overwrite an existing destination. The source temporary identity
is checked before and after linking, and file identity checks include device,
inode, owner, mode, size, and modification time. The new no-replace restore
regression and a physical-host probe preserve an existing destination and
return `CONFLICT`; build, lint, typecheck, and diff checks pass. Evidence:
`evidence/2026-09-15-persistence-backup-publication.md`.

Documentation navigation addendum: `npm run verify:docs` now rejects README
local-link escapes/unavailable targets and requires the eight named operator
runbooks. The physical host check passed for 29 README local links and all 8
runbooks; runbook content remains draft where production signing, installed
launchd ownership, remote deployment, or operator approval evidence is absent.
Evidence: `evidence/2026-09-15-documentation-link-check.md`.

Production signing readiness addendum: a read-only physical-host probe found
`0 valid identities` from `security find-identity -v -p codesigning`. The
rebuilt native adapter passes strict ad-hoc verification but has no
TeamIdentifier or Developer ID provenance. MOP-061 root installation and
privileged enablement therefore remain fail-closed; no root LaunchDaemon
mutation was attempted. Evidence:
`evidence/2026-09-15-production-signing-readiness.md`.

Keychain trusted-executable ownership addendum: source revisions `7f725bf`
and `0c21edb`
binds the ACL executable to the current process owner in both TypeScript and
the macOS native adapter. Missing POSIX identity, foreign ownership, writable
modes, symlinks, and non-canonical paths fail closed before secret access; the
native layer repeats the owner check with `geteuid()` around its canonical
path double-read and now includes UID/mode in its before/after identity fence.
Focused peer/credentials/helper suites pass 30/30 with `MOPS_REAL_KEYCHAIN=1`;
the latest physical non-overlapping suite passes 618/618 with zero skips and
zero failures. The existing Broker/Persistence process was left undisturbed.
Evidence:
`evidence/2026-09-15-keychain-trusted-executable-ownership.md`.

Root-helper Keychain ACL binding addendum: source revisions `4bc0308`,
`666a978`, and `711f3e4` keep the BrokerStore-backed key loader bound to the
Broker executable and make the no-`BrokerStore` root-helper loader require an
explicit canonical helper executable path for Keychain-backed keys. It now
verifies non-secret ACL/protection metadata before loading key bytes, and
missing or non-canonical binding fails with a stable error before Keychain
access. Focused helper keyring/runtime tests pass 10/10; focused credential
tests pass 14/14 with one explicit physical Keychain skip. The latest physical
non-overlapping suite passes 617/617 with zero skips and zero failures; the
existing Broker/Persistence process was left undisturbed. Evidence:
`evidence/2026-09-15-root-helper-keychain-acl-binding.md`.

Privileged helper runtime disposal addendum: source revision `2ce0945`, with
failed-cleanup coverage in test revision `ccb248b`, makes authority poller
cleanup idempotent across startup failure, failed listener cleanup,
close-before-start, and ordinary close. A runtime cannot restart after its
poller has been disposed, preventing reuse after authentication key material
has been wiped. Focused runtime tests pass 6/6 and the latest
physical non-overlapping suite passes 616/616 with zero skips and zero
failures; the existing Broker/Persistence process was left undisturbed.
Evidence: `evidence/2026-09-15-privileged-helper-runtime-disposal.md`.

Root-helper authority-poller construction addendum: source revision `a79d813`
removes injectable poller selection from the no-`BrokerStore` root-helper
factory. Enabled adapters now require a fixed authority socket and native
Broker peer policy so the factory itself constructs the authenticated
`PrivilegedHelperAuthorityClient`; missing authority configuration fails
closed. Focused runtime tests pass 5/5 and the latest physical
non-overlapping suite passes 615/615 with zero skips and zero failures.
Evidence: `evidence/2026-09-15-privileged-helper-poller-construction.md`.

Privileged helper authority-socket ACL addendum: source revision `fe9d681`
adds an independent Broker-owned Unix-socket readback. It checks expected
Broker UID/GID, owner-only permissions, socket type, and stable
device/inode/mode/ownership across two reads, while keeping the endpoint out
of the root-owned helper filesystem set. Focused package tests pass 14/14 and
the latest physical non-overlapping suite passes 615/615 with zero skips and
zero failures. Evidence:
`evidence/2026-09-15-privileged-helper-authority-socket-acl.md`.

Privileged helper package authority-socket addendum: source revision
`ee2c934` binds the root-domain package plan and helper status readback to the
Broker-owned `helperAuthoritySocketPath`. The plan rejects reuse with the
helper or Broker sockets and rejects an authority endpoint inside the
root-owned helper package; readback checks the exact path. Focused
helper/package/status tests pass 31/31, and the prior physical
non-overlapping suite passes 614/614 with zero skips and zero failures.
Evidence: `evidence/2026-09-15-privileged-helper-package-authority-socket.md`.

Privileged helper key-material isolation addendum: source revision
`e786002` adds `createPrivilegedHelperRuntimeFromKeyMaterial`, a root-helper
startup path with no `BrokerStore` dependency. It reads only protected local
key material, performs local validity checks, and requires the separately
authenticated Broker authority poller when an adapter is enabled. The
BrokerStore-backed activation factory remains for Broker-side compatibility;
the root-helper path does not create or open Broker SQLite state. Focused
helper/runtime/keyring/authority tests pass 11/11, and the latest physical
non-overlapping suite passes 614/614 with zero skips and zero failures.
Evidence: `evidence/2026-09-15-privileged-helper-key-material.md`.

Privileged helper authority-polling IPC addendum: source revision `2c3e01d`
(building on `b9d038a`, `d717525`, `2660bdf`, `becea16`, and `1eea5cb`) adds an independent
helper-to-Broker Unix socket, wires it into native Broker startup with
rollback, wipes copied keys on setup failure, and strictly validates failure
bodies and enforces the root-helper/non-root-Broker peer roles at production
startup. Both peers are explicitly
authenticated, request/response HMAC domains are direction-separated, replay
IDs/nonces use durable admission, and the Broker endpoint invokes the final
Request/Approval/Job authority gate. The helper client fences socket identity,
bounds transport, verifies response proofs, and clears key material. Active
operations poll before dispatch, during execution, and before publishing
success; a post-dispatch authority change becomes retryable
`UNKNOWN_OUTCOME`. Runtime startup rejects enabled adapters without the
poller. Focused helper/authority tests pass 18/18, runtime/keyring tests pass
7/7, native startup assembly tests pass 8/8, and the prior physical
non-overlapping suite passes 613/613 with zero skips and zero failures. The
default helper/policy remain disabled and the
existing Broker/Persistence process was left undisturbed. Evidence:
`evidence/2026-09-15-privileged-authority-polling-ipc.md`.

Broker-backed privileged authority addendum: source revision `91806ae` adds
`assertPrivilegedHelperCommandAuthority`, a reusable final Broker gate for
helper IPC. It reconstructs Request/Approval/Job identity from durable state,
checks deterministic command/intent proofs, and fails closed on disabled
switches, Edge/key/principal/session revocation, expired approval, cancelled
or non-running Jobs, and identity substitution. The combined
helper/executor/dispatch suite passes 26/26. The latest physical
non-overlapping suite passes 607/607 with zero skips and zero failures; the
default helper/policy remain disabled and the existing Broker/Persistence
process remained undisturbed. Evidence:
`evidence/2026-09-15-privileged-authority-gate.md`.

Privileged cancellation/lease addendum: source revision `6fab84d` closes the
running-Job cancellation race before helper IPC, rechecks cancellation after
command signing, retains `UNKNOWN_OUTCOME` after a command may have crossed
the helper boundary, and renews long helper leases at a bounded interval. The
focused executor/dispatch suite passes 12/12. The latest physical
non-overlapping suite passes 606/606 with zero skips and zero failures under
the install, Keychain, and sandbox gates; the existing Broker/Persistence
process remained undisturbed. This remains fail-closed candidate behavior:
the default helper/policy are disabled and no privileged operation was run.
Evidence: `evidence/2026-09-15-privileged-cancellation-lease-regression.md`.

Privileged Broker dispatch addendum: source revision `1f7451b` wires all three
L5 contracts through Broker planning, normalized payload validation, approval
intent, Broker-owned Job creation/lease, and the separately authenticated
`PrivilegedHelperJobExecutor`. The helper boundary remains explicitly
disabled by default, while the default policy now records the tools as
`implemented=true` and `enabled=false`; no root operation is enabled by this
change. A fake authenticated helper integration test passes 3/3, including a
fail-closed no-helper admission check. The helper factory now keeps the signed
Edge-envelope digest separate from the normalized privileged-argument digest.
Physical helper signing, root-domain installation, real adapters, and
production enablement remain open. Evidence:
`evidence/2026-09-15-privileged-broker-dispatch.md`.

Post-dispatch physical regression addendum: source revision `1f7451b` runs the
non-overlapping built suite at 602/602 with zero skips and zero failures under
`MOPS_REAL_INSTALL=1`, `MOPS_REAL_KEYCHAIN=1`, and `MOPS_REAL_SANDBOX=1`.
This confirms the privileged dispatch wiring did not regress the existing
physical sandbox, Keychain ACL, install, IPC, filesystem, Edge, guest, or
adapter boundary tests. It is not evidence that a real privileged operation
was executed. The long-running Broker/Persistence suites remained
undisturbed. Evidence:
`evidence/2026-09-15-real-privileged-dispatch-regression.md`.

Physical secret-boundary regression addendum: source revision `356ebd4`
passes the non-overlapping built suite 598/598 with zero skips and zero
failures under `MOPS_REAL_SANDBOX=1`, `MOPS_REAL_KEYCHAIN=1`, and
`MOPS_REAL_INSTALL=1`. Real sandbox, Keychain ACL, and temporary
Edge/Broker LaunchAgent gates ran successfully; process ownership tests now
use bounded snapshot handshakes and explicit shutdown-cancellation assertions.
The existing Broker/Persistence process was left undisturbed. Evidence:
`evidence/2026-09-15-real-secret-boundary-regression.md`.

Latest secret-boundary regression addendum: after source revision `f921714`,
the non-overlapping built suite passes 598 total (592 passed, 6 explicit
opt-in skips, 0 failed) after the shared process, TaskProfile, and guest
argument/environment secret checks. The existing Broker/Persistence process
was left undisturbed. Evidence:
`evidence/2026-09-15-secret-boundary-full-regression.md`.

Process environment secret-value addendum: source revision `98b36ac` extends
the shared policy across ProcessSupervisor, TaskProfile, and virtualization
guest validation so explicitly allowlisted environment values are rejected
when they match known token, credential, or authorization signatures; guest
task arguments also reject protected credential options. The focused process,
task-profile, and guest suites pass 51/51, with typecheck, lint, and diff
checks passing. This is defense-in-depth and does not close production sandbox
credential isolation or `mac_task_run` enablement. Evidence:
`evidence/2026-09-15-process-environment-secret-values.md`.

Broker lifecycle serialization addendum: source revision `6297c58` serializes
Broker service `start()` and `stop()` transitions around the native runtime;
the focused service-entrypoint suite passes 3/3, with typecheck, lint, and
diff checks passing. Evidence:
`evidence/2026-09-15-broker-lifecycle-serialization.md`.

Edge lifecycle serialization addendum: source revision `04132fe` serializes
Edge `start()` and `stop()` transitions through one lifecycle queue, so a
stop requested during listener startup cannot be followed by a stale
`running` publication. The focused Edge startup suite passes 5/5, with
typecheck, lint, and diff checks passing. Evidence:
`evidence/2026-09-15-edge-lifecycle-serialization.md`.

Latest local regression addendum: the non-overlapping built test set now
passes 595 total (589 pass, 6 explicit skips, 0 fail), including the new
audit credential-field and secret-shaped-string redaction tests. Broker/persistence suites were not
restarted because their existing long-running process remained active.
Evidence: `evidence/2026-09-15-latest-local-regression.md`.

Persistence integrity rerun addendum: source revision `8077a6d` passes 33/33
focused replay, Approval, authority, configuration, Request, Job,
Request-to-Job, and complete schema-layout invariants with no skips or
failures. The existing Broker/persistence process remains undisturbed. This
does not close physical crash/remount durability, production Keychain,
installed recovery, external rollback, or independent P0/P1 review. Evidence:
`evidence/2026-09-15-ledger-integrity-rerun.md`.

Physical Darwin full-regression addendum: after rebuilding source revision
`cd62bbc`, the serial non-overlapping package set passes 595/595 with zero
skips and zero failures under `MOPS_REAL_INSTALL=1`, `MOPS_REAL_KEYCHAIN=1`,
and `MOPS_REAL_SANDBOX=1`. The old Broker/persistence process remains
undisturbed. This is a host regression checkpoint, not production signing,
persistent installation, isolation, VM, remote issuer, or independent-review
acceptance. Evidence: `evidence/2026-09-15-real-full-regression-rerun.md`.

Test-timeout boundary addendum: source revision `7d99b98` makes the root
`npm test` command enforce a fixed 120-second per-test-case timeout. Lint,
typecheck, and the 11-test contracts smoke pass; the existing Broker/
persistence process remains undisturbed. This bounds verification hangs only
and does not change production task budgets or close release gates. Evidence:
`evidence/2026-09-15-test-timeout-boundary.md`.

Release-gate rerun addendum: source revision `7e0cc43` passes contract
verification (44 unique contracts), native canonical JSON (5/5), high-level
dependency audit (0 vulnerabilities), lint (611 tracked files), typecheck,
and diff checks. The old Broker/persistence process remains undisturbed, so
their complete result and the physical production/release gates are not
claimed. Evidence: `evidence/2026-09-15-release-gate-rerun.md`.

Audit-outage availability decision addendum: BrokerStore now explicitly
documents and tests the fail-closed policy that an unavailable keyed audit
tail blocks all MCP request admissions, including read-only requests, until
restart with a verified tail. The focused audit-anchor read-only test proves
no Request row is created after publication failure; direct host recovery
readback remains available. Evidence: `evidence/2026-09-15-audit-readonly-fail-closed.md`.

Physical Darwin sandbox addendum: with `MOPS_REAL_SANDBOX=1` correctly
exported to the test processes, the same non-overlapping built set passes 595
total (593 pass, 2 explicit skips, 0 fail) on Darwin arm64/macOS 26.2. The
real sandbox, credential-canary, fork/`setsid`, TCP/UDP allowlist, and active
cancellation checks ran; only real Keychain ACL and temporary install gates
skipped. Evidence: `evidence/2026-09-15-real-sandbox-regression.md`.

Physical Keychain/install addendum: with `MOPS_REAL_INSTALL=1`,
`MOPS_REAL_KEYCHAIN=1`, and `MOPS_REAL_SANDBOX=1` exported to the test
processes, the same non-overlapping built set passes 595/595 with 0 skips and
0 failures. Temporary Keychain ACL retirement and per-user Edge/Broker
LaunchAgent bootstrap/readback/bootout passed; post-test launchd readback
confirmed both fixed labels absent. Evidence:
`evidence/2026-09-15-real-install-keychain-regression.md`.

Audit-evidence redaction addendum: source revision `42ca30c` expands both the
recursive persistence redactor and the separately authenticated privileged
helper response redactor to cover common API/access/refresh token,
client/HMAC/signing/SSH key, bearer/JWT, password/passphrase, cookie,
credential, and private/secret field aliases, and sanitizes secret-shaped
string values under ordinary fields. Focused alias/content/helper tests, build,
and diff checks pass. This is defense-in-depth and does not close the broader
secret corpus or physical isolation gates. Evidence:
`evidence/2026-09-15-audit-evidence-redaction.md`.

Failure-audit target addendum: source revision `3ed2e02` carries the
Broker-normalized target into post-authorization failure audit rows while
preserving `unresolved` for earlier parse/auth/authorization failures. The
existing post-authorization test now asserts `host:broker` readback, and a
built-distribution harness reproduces the same bounded target pair. Build,
lint, contract verification, and diff checks pass; the already-running full
Broker/persistence suites were not restarted. Evidence:
`evidence/2026-09-15-failure-audit-target.md`.

Schema-startup error and coverage addendum: source revision `183ecd4` maps
malformed persistence versions, migration registries, runtime fences, replay
schemas, and metadata migrations to stable `AUDIT_UNAVAILABLE` failures. The
schema-layout regression now injects an unknown column into every persisted
table and passes 2/2; the non-overlapping package regression passes 593 total
(587 pass, 6 skipped, 0 fail). Production crash recovery, signing/Keychain,
installed lifecycle, isolation, disk exhaustion, and independent review remain
open. Evidence: `evidence/2026-09-15-core-schema-layout.md`.

Schema-migration readback addendum: the current BrokerStore successfully opens
legacy Request and Job layouts, preserves historical records, and accepts the
post-migration complete column sets at source revision `a26e6d8`. Temporary
physical-host checks confirmed nullable Request linkage and absence of
fabricated Job metadata, while the schema-layout guard remained fail-closed for
unknown columns. Production backup restore, crash recovery, disk exhaustion,
and release upgrade/rollback evidence remain open. Evidence:
`evidence/2026-09-15-schema-migration-readback.md`.

Core-schema-layout addendum: commit `a26e6d8` extends the complete
post-migration column-set check to every Broker persistence table, including
nonce ledgers, runtime fence, active/history configuration, Request/Approval/
Job ledgers, audit events, revocations, and kill-switches; unknown or missing
columns fail closed as `AUDIT_UNAVAILABLE`. The schema-layout test passes 1/1
and the non-overlapping package regression passes 592 total (586 pass, 6
skipped, 0 fail). Build, lint, and diff checks pass. Physical crash recovery,
production signing/Keychain, installed lifecycle, isolation, disk exhaustion,
and independent review remain open. Evidence:
`evidence/2026-09-15-core-schema-layout.md`.

Local-gate checkpoint addendum: source revision `a26e6d8` passes 5/5 native
canonical-JSON vectors, `npm audit --audit-level=high` reports zero
vulnerabilities, lint passes for 602 tracked files, and `git diff --check`
passes. The non-overlapping package regression remains 592 total (586 pass,
6 skipped, 0 fail); the already-running Broker/persistence suites were not
restarted. The working tree is clean and no remote push was performed.
Evidence: `evidence/2026-09-15-final-local-gates.md`.

Persisted Job-output integrity addendum: commit `1cfc62c` revalidates Job
stdout/stderr bounds and secret policy at startup, along with exit-code,
cancellation-reason, and metadata-column types. Job-row/state tests pass 7/7;
Request-link tests pass 3/3; the non-overlapping package regression passes 591
total (585 pass, 6 skipped, 0 fail). Build, lint (599 tracked files), and diff checks pass.
Physical crash/old-worker ownership, credential rotation, remount durability,
installed recovery, and independent review remain open. Evidence:
`evidence/2026-09-15-job-output-integrity.md`.

Request-link integrity addendum: commit `24c0641` binds Request-to-Job linkage
to an existing Job whose owner, session, tool, target, policy, and Edge
provenance match; missing or substituted Jobs fail with stable errors. Broker
startup now cross-checks persisted Request Approval/Job references before
recovery. Focused link tests pass 3/3; the non-overlapping package regression
passes 590 total (584 pass, 6 skipped, 0 fail). Build, lint, and diff checks
pass. Physical crash/old-worker ownership, credential rotation, remount
durability, installed recovery, and independent review remain open.
Evidence: `evidence/2026-09-15-request-link-integrity.md`.

Authority-ledger startup-integrity addendum: commit `ba34100` makes BrokerStore
scan every persisted Approval, Revocation, and Kill-switch row before policy
evaluation and recovery. Approval lifecycle pairing, bounded authority
identities/targets, revocation subjects, and switch state now fail closed as
`AUDIT_UNAVAILABLE` when malformed. Focused authority startup tests pass 5/5;
the combined Request/Job/Approval/authority slice passes 15/15, and the
non-overlapping package regression remains 587 total (581 pass, 6 skipped, 0
fail). Build, lint, and diff checks pass. Production Keychain distribution,
external rollback detection, physical crash recovery, and approval UI remain
open. Evidence: `evidence/2026-09-15-authority-ledger-startup-integrity.md`.

Request-ledger startup-integrity addendum: commit `040284a` makes BrokerStore
scan every persisted Request before restart reconciliation. Request identity,
tool, policy, payload digest, capability-family storage, lifecycle state, and
mutation linkage now fail closed as `AUDIT_UNAVAILABLE` when malformed. The
focused Request-state/startup tests pass 4/4; the non-overlapping package
regression passes 587 total (581 pass, 6 skipped, 0 fail). Build, lint, and
diff checks pass. Physical crash recovery, old-worker ownership, credential
rotation, remount durability, and production task enablement remain open.
Evidence: `evidence/2026-09-15-request-ledger-startup-integrity.md`.

Job-ledger startup-integrity addendum: the BrokerStore now validates every
persisted Job row before restart reconciliation. Job identity fields, lease
owner/token formats, heartbeat/expiry ordering, and the bounded lease window
fail closed, while mixed local-process and virtualization guest ownership
metadata is rejected. Focused Job-state/startup tests pass 6/6; the
non-overlapping package regression passes 586 total (580 pass, 6 skipped, 0
fail). Build, lint, and diff checks pass. Physical crash/old-worker process
ownership, credential rotation, remount durability, and production task
enablement remain open.
Evidence: `evidence/2026-09-15-job-ledger-startup-integrity.md`.

Filesystem-worker result boundary addendum: commits `5657267` and `86a6792`
apply exact-field, plain-data, dense-array, and bounded nested-record checks
to all filesystem worker operations. Storage volume results are explicitly
projected to their public fields, removing the internal `rootPath` authority
before result validation. Focused filesystem/contract tests pass 3/3; the
non-overlapping package regression passes 521 total (515 pass, 6 skipped,
0 fail). Native provenance, remount, sandbox, credential, VM, persistence,
and capability enablement evidence remains open.
Evidence: `evidence/2026-09-15-filesystem-worker-result-boundary.md`.

Read-only adapter result-boundary addendum: commits `a9d1b2a` and `e1ae276`
apply plain-data, exact-field, and dense-array validation to native network,
JSON app inventory, and Accessibility observation/action results. Unknown
fields or unstable nested records fail closed before Broker consumers use
identity or UI metadata. Focused app/UI/network tests pass 15/15; the
non-overlapping package regression passes 523 total (517 pass, 6 skipped,
0 fail). Native provenance, permission-granted GUI, sandbox, credential, VM,
persistence, and capability enablement evidence remains open.
Evidence: `evidence/2026-09-15-readonly-adapter-result-boundaries.md`.

Virtualization VM result-boundary addendum: commit `c22fc98` applies exact
plain-data checks to native guest lifecycle start/stop/status results before
boot and guest identities are compared. Focused native VM lifecycle tests
pass 9/9; the non-overlapping package regression passes 524 total (518 pass,
6 skipped, 0 fail). Native attestation, VM isolation, credential/persistence
isolation, and `mac_task_run` enablement evidence remains open.
Evidence: `evidence/2026-09-15-virtualization-vm-result-boundary.md`.

Persisted Job readback addendum: commits `2cc1db7`, `937ffcd`, and `5f4980d`
require exact plain-data shapes for stored app, UI, write, and patch results plus
nested target/precondition/file records. Unknown or malformed persisted
fields fail closed as `UNKNOWN_OUTCOME` before idempotent reuse or readback
publication. Focused persisted-result tests pass 2/2; the non-overlapping
package regression passes 527 total (521 pass, 6 skipped, 0 fail). SQLite
corruption, crash ownership, disk exhaustion, service recovery, and release
evidence remain open.
Evidence: `evidence/2026-09-15-persisted-job-readbacks.md`.

Process worker executor addendum: commit `8a9a89c` unifies WorkerProcessExecutor
validation with the strict native process parsers and rejects sparse
inventory arrays or unknown/accessor result fields. Focused process
executor/inspector tests pass 6/6; the non-overlapping package regression
passes 528 total (522 pass, 6 skipped, 0 fail). Native provenance, process
ownership, kernel limits, and production task enablement evidence remain open.
Evidence: `evidence/2026-09-15-process-worker-executor-boundary.md`.

Filesystem native-result addendum: commit `645f57b` applies exact plain-data
and dense-array validation to native filesystem stat/read/hash/list/write/
unlink/storage records, with fresh buffer and entry projection. Focused
filesystem tests pass 37/37; the non-overlapping package regression passes
530 total (524 pass, 6 skipped, 0 fail). Physical remount, kernel I/O,
native provenance, and production resource evidence remain open.
Evidence: `evidence/2026-09-15-filesystem-native-result-boundary.md`.

Audit-anchor readback addendum: commit `e54a862` validates the audit sidecar
and native lock-recovery readback as exact plain records before MAC/tail or
unlink decisions. Focused audit-anchor tests pass 8/8; the non-overlapping
package regression passes 530 total (524 pass, 6 skipped, 0 fail). SQLite
corruption, key provenance, disk exhaustion, and service recovery evidence
remain open.
Evidence: `evidence/2026-09-15-audit-anchor-result-boundary.md`.

Process-worker result boundary addendum: commit `a01b62e` applies plain-data
and exact-field validation to native process inventory/detail results and
worker envelopes. Owner identities and child PID arrays receive bounded,
ordered checks; extra worker fields cannot turn a malformed result into a
success. Focused process-inspector/worker tests pass 14/14; the
non-overlapping package regression passes 520 total (514 pass, 6 skipped,
0 fail). Native provenance, sandbox, credential, VM, persistence, and
capability enablement evidence remains open.
Evidence: `evidence/2026-09-15-process-worker-result-boundary.md`.

Task-profile request snapshot addendum: commit `04f77eb` copies the validated
TaskProfileRegistry request before asynchronous filesystem readback. All
profile argument matching and process construction use that snapshot, so
caller changes cannot substitute arguments or cwd after admission. Focused
task-profile tests pass 6/6; the non-overlapping package regression passes 518
total (512 pass, 6 skipped, 0 fail). Sandbox, credential, VM, persistence,
and `mac_task_run` enablement evidence remains open.
Evidence: `evidence/2026-09-15-task-profile-request-snapshot.md`.

Guest-request snapshot addendum: commit `31dc880` copies the authenticated
guest task request and nested identity before asynchronous profile target
readback. All ledger, adapter, budget, cancellation, response, and recovery
paths use the snapshot; a caller mutation cannot substitute task identity or
execution limits after admission. Focused guest executor tests pass 11/11;
the non-overlapping package regression passes 517 total (511 pass, 6 skipped,
0 fail). This closes one local guest-request TOCTOU window only; native
attestation, VM, credential, persistence, and `mac_task_run` evidence remains
open.
Evidence: `evidence/2026-09-15-guest-request-snapshot.md`.

Guest-profile boundary addendum: commit `5f67e18` applies strict plain-record,
known-field, dense-array, and bounded-collection checks to startup-owned guest
profiles and digest-bound guest task requests. Inherited/accessor/symbolic,
sparse, unknown, and malformed environment data fails closed before profile
resolution or target readback. Focused guest executor tests pass 10/10; the
non-overlapping package regression passes 516 total (510 pass, 6 skipped,
0 fail). Native attestation, VM, credential, persistence, and
`mac_task_run` enablement evidence remains open.
Evidence: `evidence/2026-09-15-guest-profile-boundary.md`.

Process-request snapshot addendum: commit `aa8040e` copies the complete
validated ProcessSupervisor request before asynchronous path identity checks.
All spawn, budget, environment, callback, stability, and cancellation logic
uses the immutable snapshot; a caller mutation during validation cannot change
what is admitted. Focused process-supervisor/task-profile/task-runner tests
pass 50/50; the non-overlapping package regression passes 515 total (509
pass, 6 skipped, 0 fail). This closes one local request TOCTOU window only;
sandbox, credential, VM, persistence, and `mac_task_run` evidence remains
open.
Evidence: `evidence/2026-09-15-process-request-snapshot.md`.

Process-request boundary addendum: commit `78dd404` makes ProcessSupervisor
admit only plain, exact-shape requests before spawning. Canonical executable
and cwd paths, dense bounded string arguments, plain environment data,
bounded integer limits, and callable control callbacks are validated; unknown,
inherited, accessor, symbolic, sparse, malformed, and callback-substitution
inputs fail closed. Focused process-supervisor/task-profile/task-runner tests
pass 49/49; the non-overlapping package regression passes 514 total (508
pass, 6 skipped, 0 fail). This closes local process-request representation
integrity only; sandbox, credential, VM, persistence, and `mac_task_run`
enablement evidence remains open.
Evidence: `evidence/2026-09-15-process-request-boundary.md`.

Task-profile authority-shape addendum: commit `956e95f` makes named
TaskProfile documents and task-run requests accept only plain records with
known fields. Path, argument, and network arrays are dense bounded string
arrays; environment values cannot be accessor/inherited authority; resolved
arguments are copied before execution. The focused task-profile/task-runner
suite passes 18/18; the non-overlapping package regression passes 513 total
(507 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff checks pass.
This closes local task-profile representation integrity only; sandbox,
credential, VM, and `mac_task_run` evidence remains open.
Evidence: `evidence/2026-09-15-task-profile-authority-shape.md`.

Task-runner result-boundary addendum: commit `0c486c9` applies the shared
plain-data check and exact field set to host isolation proofs and runner
results. Accessors, inherited/symbolic fields, unknown keys, oversized UTF-8
output, and overlong durations fail closed before Broker persistence/audit;
guest verification summaries remain explicitly optional. The focused
task-runner/guest-attestation suite passes 19/19; the non-overlapping package
regression passes 512 total (506 pass, 6 skipped, 0 fail); build, typecheck,
lint, and diff checks pass. This closes local parser/result integrity only;
production sandbox, credential, VM, and `mac_task_run` evidence remain open.
Evidence: `evidence/2026-09-15-task-runner-result-boundary.md`.

Filesystem mutation rename-race addendum: commit `e83bf1e` adds a
physical-host atomic-write race harness alongside the read harness. It
repeatedly renames an authorized child directory, replaces it with an outside
symlink, and restores it while bounded writes execute. Successful write
readbacks remain under the canonical authorized root, and the outside file is
unchanged. The focused filesystem suite passes 34/34; the non-overlapping
package regression passes 511 total (505 pass, 6 skipped, 0 fail); build,
typecheck, lint, and diff checks pass. Physical remount, broader volume, and
production resource evidence remain open.
Evidence: `evidence/2026-09-15-filesystem-mutation-rename-race.md`.

Filesystem directory-rename race addendum: commit `7fe59fd` adds a
physical-host runtime race harness that renames an authorized child directory,
briefly replaces it with an outside symlink, and restores it during bounded
descriptor-relative reads. Only authorized bytes are accepted; outside
resolution is rejected. The focused filesystem suite passes 33/33; the
non-overlapping package regression passes 510 total (504 pass, 6 skipped,
0 fail); build, typecheck, lint, and diff checks pass. Runtime directory
create/rename evidence is now covered, while physical remount, broader volume,
and production resource evidence remain open.
Evidence: `evidence/2026-09-15-filesystem-directory-rename-race.md`.

Filesystem root-descriptor addendum: commit `6fb5372` makes native
metadata/list/read/hash and atomic write/unlink operations descriptor-relative
to the authorized root. A traversal-free relative-path helper rejects
`.`/`..`/empty components, while target-parent canonicalization preserves
final-symlink semantics and handles macOS `/var` aliases. Filesystem focused
tests pass 32/32; the non-overlapping package regression passes 509 total
(503 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff checks pass.
This reduces root-directory rename/target-swap exposure but leaves physical
remount and production-scale resource evidence open.
Evidence: `evidence/2026-09-15-filesystem-root-descriptor-binding.md`.

System-published guest-image addendum: commits `e00554c`, `f74e485`, and `a08d2a5` make image
publication explicit and requires the enabled native VM path to consume only
root-owned, canonical, non-symlink images and every canonical ancestor without
group/other write bits; both TypeScript and native paths reject a root Broker.
The native C++ boundary repeats the check before
`initWithURL:` because Virtualization.framework accepts a pathname, while
descriptor/inode/digest readback remains in place. Focused image/native tests
pass 12/12; the non-overlapping package regression passes 508 total (502
pass, 6 skipped, 0 fail); build, typecheck, lint, and diff checks pass. This
is a compensating control against unprivileged target replacement, not proof
of atomic descriptor attachment, VM boot, guest isolation, or capability
enablement.
Evidence: `evidence/2026-09-15-system-published-guest-image.md`.

Nested authenticated-data addendum: source revision `54fe71a` applies
plain-data checks to helper payloads/results/verification/evidence, Broker and
Helper status readbacks, and nested authority/status failures. Malformed
accessor, hidden, symbolic, and prototype-bearing values fail closed before
canonicalization, redaction, or postcondition checks. Focused suites pass
17/17; the non-overlapping package regression passes 506 total (500 pass,
6 skipped, 0 fail); build, typecheck, lint, and diff checks pass. This closes
local nested representation integrity only; production peer, packaging, VM,
credential, helper, and capability evidence remain open.
Evidence: `evidence/2026-09-15-nested-authenticated-data.md`.

Guest attestation data-shape addendum: source revision `d276615` makes the
signed guest attestation envelope, payload, and nested identity accept only
plain data records before canonicalization or signature verification.
Inherited, accessor, hidden, and symbolic values fail closed. Focused
attestation tests pass 6/6; the non-overlapping package regression passes 505
total (499 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff checks
pass. This closes local provenance representation integrity only; native
attestation production, private-key distribution, VM isolation, and
enablement evidence remain open.
Evidence: `evidence/2026-09-15-guest-attestation-data-shapes.md`.

Operator IPC data-shape addendum: source revision `8ed6e298` makes the
policy-signer and approval issuance parsers accept only plain data records,
including the nested signed approval payload. Inherited, accessor, hidden,
and symbolic fields are rejected before authority verification or persistence.
Focused suites pass 14/14; the non-overlapping package regression passes 504
total (498 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff checks
pass. This closes local operator parser integrity only; protected key
distribution, production packaging, VM, helper, and capability enablement
evidence remain open.
Evidence: `evidence/2026-09-15-operator-ipc-data-shapes.md`.

Real sandbox readback addendum: on the physical Mac mini (macOS 26.2,
Darwin 25.2.0, arm64), `MOPS_REAL_SANDBOX=1 node --test
packages/broker/dist/sandbox-profile.test.js` passes 16/16 with no skips.
The run covers the current deny-default profile, environment and protected
surface denials, TCP/UDP loopback allowlists, fork/setsid escape denial, and
owned cancellation. This remains partial evidence for deprecated
`sandbox-exec`; real credential-content, remount, crash/restart, Docker,
production packaging, and task-runner enablement gates remain open.
Evidence: `evidence/2026-09-15-real-sandbox-16-tests.md`.

Authenticated IPC data-shape addendum: source revision `27e102b` applies the
shared plain-data-record guard to Authority Control, Broker Status, Privileged
Helper, and Virtualization Guest transport parsers. Accessors, hidden fields,
symbols, and prototype-bearing envelopes fail closed before proof verification
or dispatch. Focused IPC tests pass 32/32; the non-overlapping package
regression passes 502 total (496 pass, 6 skipped, 0 fail); build, typecheck,
lint, and diff checks pass. This closes local parser integrity only; OS peer,
production packaging, VM, credential, helper, and enablement evidence remain
open. Evidence: `evidence/2026-09-15-authenticated-ipc-data-shapes.md`.

Signed request data-shape addendum: source revision `14d3cc0` applies a shared
plain-data-record check and bounded recursive validation to the complete Broker
request value. Inherited, hidden, accessor, sparse-array, cyclic, symbolic, and
unsupported nested values now fail closed before authentication. Security-fuzz
tests pass 8/8; the non-overlapping package regression passes 498 total
(492 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff checks pass.
This closes local request representation integrity only; production transport,
VM, credential, helper, and enablement evidence remain open.
Evidence: `evidence/2026-09-15-request-data-shape.md`.

Request object authority-boundary addendum: source revision `8a8f335` makes
request parsing reject prototype-bearing envelope, arguments, and principal
objects before authentication or execution. The security-fuzz suite passes
8/8; the non-overlapping package regression passes 498 total (492 pass,
6 skipped, 0 fail); build, typecheck, lint, and diff checks pass. This closes
local request object-shape integrity only; transport, policy signing, VM,
credential, helper, and production enablement evidence remain open.
Evidence: `evidence/2026-09-15-request-object-authority-boundary.md`.

Policy prototype authority-boundary addendum: source revision `b164da0` makes
runtime policy validation reject prototype-bearing authority records instead
of accepting inherited kill-switch, key-window, principal, or tool fields.
Policy tests pass 4/4; the security-fuzz policy corpus passes 7/7; the
non-overlapping package regression passes 497 total (491 pass, 6 skipped,
0 fail); build, typecheck, lint, and diff checks pass. This closes policy
object-shape integrity only; production signing, Keychain distribution, VM
isolation, helper installation, and capability enablement remain open.
Evidence: `evidence/2026-09-15-policy-prototype-authority-boundary.md`.

Guest executor close-recovery addendum: source revision `3245482` makes
`VirtualizationGuestProfileExecutor.close()` abort and fully drain active work
even when adapter cleanup fails. The rejected close Promise is cleared for an
explicit retry, while the executor remains permanently fenced against new
tasks; successful close remains idempotent. Guest executor tests pass 10/10,
the non-overlapping package regression passes 496 total (490 pass, 6 skipped,
0 fail), and build, typecheck, lint, and diff checks pass. This is shutdown
semantics only; VM boot/isolation, native attestation, credential isolation,
and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-guest-executor-close-recovery.md`.

Broker shutdown recovery addendum: source revision `505d28a` keeps the Broker
shutdown fence active while clearing a rejected aggregate close Promise for an
explicit retry. New requests remain denied with `CANCELLED`; only a fully
successful resource cleanup becomes idempotently complete. Broker close tests,
the non-overlapping package regression (495 total, 489 pass, 6 skipped, 0
fail), build, typecheck, lint, and diff checks pass. This closes local cleanup
retry semantics only; installed service recovery, VM/guest isolation,
credential isolation, helper operation, and production enablement remain open.
Evidence: `evidence/2026-09-15-broker-close-recovery.md`.

Virtualization guest attestation key-validity addendum: source revision
`5aa7d2e` requires each signed guest attestation lifetime to fit completely
inside the trusted Ed25519 key's validity window, in addition to current-time,
freshness, revocation, digest, and signature checks. Attestation tests pass
5/5; the non-overlapping package regression passes 495 total (489 pass, 6
skipped, 0 fail); build, typecheck, lint, and diff checks pass. This closes
key-window binding only; native attestation production, protected key
distribution, VM boot/isolation, and `mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-virtualization-guest-attestation-key-validity.md`.

Virtualization guest runtime close-recovery addendum: source revisions
`d68176b` and `28007cf` keep `VirtualizationGuestRuntimeImpl` retryable when
connection, task-runner, or lifecycle shutdown fails. A failed close no longer
caches a rejected promise or permanently marks the runtime closed; while the
explicit close retry is pending, new start/stop operations are fenced and only
lifecycle status recovery remains available. Only a fully successful shutdown
marks the runtime closed. Virtualization startup tests pass 3/3, the
non-overlapping package regression passes 494 total (488 pass, 6 skipped, 0
fail), and build, typecheck, lint, and diff checks pass. This is a lifecycle
recovery boundary only; VM boot, guest isolation, production signing,
credential isolation, and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-runtime-close-recovery.md`.

Darwin descriptor-exec boundary addendum: a physical Darwin 25.2.0 probe found
no public `fexecve`/`execveat` SDK declaration, no executable-fd API in
`spawn.h`, and `/dev/fd/N` execution returned permission denied (status 126).
The Broker therefore does not claim descriptor/fexec atomicity; the existing
canonical path, no-follow, digest, and startup revalidation remain compensating
controls. `VT-FS-02`, immutable snapshot alternatives, and production
`mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-darwin-descriptor-exec-boundary.md`.

Process argv false-positive addendum: source revision `7231964` limits
sensitive option-name matching to explicit Unix options while retaining
full-argument token-signature scanning. A real-Darwin sandbox run now passes
16/16 after exposing and fixing the canary-script false positive; the focused
process/secret suite passes 35/35 and the non-overlapping package regression
passes 494 total (488 pass, 6 skipped, 0 fail). Build, typecheck, lint, and
diff checks pass. This closes one false-positive boundary only; opaque secret
classification and production credential isolation remain open. Evidence:
`evidence/2026-09-15-secret-argv-script-boundary.md`.

Capability-list integrity addendum: source revision `399a17c` makes the Edge
reject duplicate or unregistered capability names and malformed name/version
fields before MCP registration. The non-overlapping package regression passes
494 total (488 pass, 6 skipped, 0 fail); Edge tests, contract validation,
build, lint, and diff checks pass. This is a response-integrity guard only and
does not enable capabilities or close production host/VM/credential/privileged
evidence gates. Evidence:
`evidence/2026-09-15-capability-list-integrity.md`.

Capability lifecycle-state addendum: source revision `e22f025` carries
`planned`, `implemented`, and `enabled` for every `mac_capabilities` item,
requires those fields in the versioned output schema, and makes the Edge reject
an enabled item with an inconsistent lifecycle state. Broker capability and
kill-switch tests plus Edge MCP/HTTPS tests pass; the non-overlapping package
regression passes 493 total (487 pass, 6 skipped, 0 fail); 44 contracts
validate, and build, typecheck, lint, and diff checks pass. This changes representation and
fail-closed admission only; it does not enable disabled capabilities or close
production host/VM/credential/privileged evidence gates. Evidence:
`evidence/2026-09-15-capability-lifecycle-states.md`.

Worker startup-failure addendum: `BoundedWorkerExecutor` now maps synchronous
worker-factory exceptions to stable `EXECUTION_FAILED` without incrementing
active capacity or exposing raw startup text. Worker-executor tests pass 8/8;
the non-overlapping package regression passes 492 total (486 pass, 6 skipped,
0 fail); build, typecheck, lint, and diff checks pass. This closes error
normalization only; worker sandboxing, credential separation, and production
task-runner enablement remain open. Evidence:
`evidence/2026-09-15-worker-startup-failure-boundary.md`.

Edge JWKS response-status addendum: source revision `fc04641` requires the
Edge-owned remote JWKS fetch to return a 2xx response before body handling or
`jose` parsing. JWT tests pass 8/8, all Edge tests pass 41/41, and the
non-overlapping physical-Darwin regression passes 491 total (485 pass, 6
skipped, 0 fail). Build, typecheck, lint, and diff checks pass. External OAuth
issuer, DNS/TLS, and remote deployment evidence remain unproven. Evidence:
`evidence/2026-09-15-edge-jwks-status-boundary.md`.

Edge JWKS redirect-boundary addendum: source revision `c97140a` rejects
redirected responses and non-empty final URLs that differ from the configured
JWKS endpoint before key parsing. JWT tests pass 7/7, all Edge tests pass
40/40, and the non-overlapping physical-Darwin regression passes 490/490 with
0 skipped tests. Build, typecheck, lint, and diff checks pass. External OAuth
issuer, DNS/TLS, and remote deployment evidence remain unproven. Evidence:
`evidence/2026-09-15-edge-jwks-redirect-boundary.md`.

Process-argument secret-boundary addendum: source revision `17d10e2` adds a
shared Broker policy that rejects credential-bearing argv option names and
known token signatures when fixed profiles load, task arguments resolve, and
immediately before child spawn. Secret-policy tests pass 5/5, task-profile
tests pass 4/4, process-supervisor tests pass 30/30, and the non-overlapping
physical-Darwin regression passes 489/489 with 0 skipped tests. Build,
typecheck, lint, contract, canonical-JSON, audit, and diff checks pass.
Evidence: `evidence/2026-09-15-process-argument-secret-boundary.md`.

Edge remote-JWKS response addendum: source revision `3cca22c` installs a
bounded streaming fetch wrapper before `jose` JSON parsing. Only JSON JWKS MIME
types are accepted and responses over 256 KiB or with invalid length metadata
fail closed. JWT tests pass 6/6, all Edge tests pass 39/39, and the
non-overlapping physical-Darwin regression passes 488/488 with 0 skipped
tests. Build, typecheck, lint, contract, canonical-JSON, audit, and diff
checks pass. External OAuth issuer and remote deployment evidence remain
unproven. Evidence: `evidence/2026-09-15-edge-jwks-response-boundary.md`.

Virtualization lifecycle timeout-fence addendum: source revision `ea85237`
keeps a timed-out or cancelled native lifecycle promise fenced until it
settles, so a later status or transition cannot overlap an unknown VM
mutation. Lifecycle tests pass 7/7; the focused guest/transport/lifecycle/
startup/native/task-runner suite passes 86/86; and the non-overlapping
physical-Darwin regression passes 486/486 with 0 skipped tests. Build,
typecheck, lint, and diff checks pass. VM boot, guest isolation, and
production `mac_task_run` enablement remain disabled. Evidence:
`evidence/2026-09-15-virtualization-guest-lifecycle-timeout-fence.md`.

Process-supervisor early-capture addendum: source revision `efb9d5c` fixes the
spawn-to-observer race by capturing bounded child output and exit/close state
immediately after spawn, then handing that state to the later path/process
observer. The fast-child regression and cancellation/capacity path now pass;
process-supervisor tests pass 30/30 and the non-overlapping physical-Darwin
regression passes 485/485 with 0 skipped tests. Build, typecheck, lint, and
diff checks pass. Descriptor/fexec, remount, production isolation, and
`mac_task_run` enablement remain disabled. Evidence:
`evidence/2026-09-15-process-supervisor-early-capture.md`.

Guest-executor close-drain addendum: source revision `9f772fe` now waits for
all tracked adapter promises after aborting active controllers and invoking
the adapter close hook. The close regression stays pending until the adapter
settles; guest executor tests pass 8/8 and the combined guest/transport/
lifecycle/startup/native focused suite passes 53/53 with 0 skipped tests.
Build, typecheck, lint, and diff checks pass. VM boot, guest isolation, and
production `mac_task_run` enablement remain disabled. Evidence:
`evidence/2026-09-15-virtualization-guest-close-drain.md`.

Guest-executor admission-concurrency addendum: source revision `eb9aa47`
counts pending manifest admission as in-flight work, reserving the bounded
slot synchronously before filesystem identity readback. A `maxConcurrent: 1`
regression rejects the competing request and permits the first to complete;
guest executor tests pass 8/8 and the combined guest/transport/lifecycle/
startup/native focused suite passes 53/53 with 0 skipped tests. Build,
typecheck, lint, and diff checks pass. VM boot, guest isolation, and
production `mac_task_run` enablement remain disabled. Evidence:
`evidence/2026-09-15-virtualization-guest-concurrency.md`.

Guest-bootstrap timeout-cancellation addendum: source revision `9148013`
changes each connection handler to retain its abort controller and abort
guest work before closing the stream on deadline, transport, or normal
teardown. A focused deadline regression observes callback cancellation and
prevents a completed response. Bootstrap tests pass 6/6 and the combined
guest/transport/lifecycle/startup/native focused suite passes 52/52 with 0
skipped tests; build, typecheck, lint, and diff checks pass. This remains a
guest protocol boundary only—VM boot, guest isolation, and production
`mac_task_run` enablement are still disabled. Evidence:
`evidence/2026-09-15-virtualization-guest-bootstrap-timeout.md`.

Task-profile startup-wiring addendum: the explicit host startup seam now
requires a validated `TaskProfileRegistry` whenever sandbox or virtualization
task execution is configured, injects that registry into the Broker, and
rejects a registry without an isolated runner or a malformed registry. This
keeps the packaged empty-registry/fail-closed default unchanged. Service-startup
tests pass 7/7, and a gated physical-Darwin smoke executes one fixed profile
through startup, native UDS, approval, sandbox, and Job readback. The same
startup path denies an approved read of the protected Broker database with
`VERIFICATION_FAILED` and a failed Job. Production profile enablement still
requires independent host evidence. Evidence:
`evidence/2026-09-15-task-profile-startup-wiring.md`.

Task-profile regex-safety addendum: source revision `c42c7a8` restricts
host-owned argument patterns to a bounded anchored fragment without groups,
alternation, or backreferences before JavaScript compilation. Nested,
unbounded-range, and oversized patterns fail closed; task-profile tests pass
4/4. This closes only the profile-configuration regex DoS boundary, not
production task enablement.
Evidence: `evidence/2026-09-15-task-profile-regex-safety.md`.

Sandbox startup-wiring addendum: source revision `2e605ea` connects the
explicit host sandbox runner seam to Broker service assembly and always merges
validated package/data/runtime roots into its protected set. Competing
virtualization and sandbox runners fail closed; the default service remains
unchanged and disabled. Service-startup tests pass 5/5 and sandbox tests pass
16/16. Evidence:
`evidence/2026-09-15-sandbox-startup-wiring.md`.

Sandbox UDP addendum: source revision `02fec55` verifies the existing
loopback-UDP allowlist on physical Darwin using a fixed Perl Socket task. The
listed destination receives a datagram; an unlisted port fails and receives
none. Sandbox tests pass 16/16 and the complete serial physical-Darwin suite
passes 607/607 with 0 skipped tests. External networking and production task
enablement remain disabled. Evidence:
`evidence/2026-09-15-sandbox-udp.md`.

Sandbox protected-root addendum: source revision `5fb0f3a` threads an explicit,
bounded Broker-owned protected-root set into the sandbox renderer. Deny rules
follow task allow rules and are validated as canonical absolute paths; the
physical-Darwin smoke allows the synthetic root but rejects its ledger file.
The complete serial physical-Darwin suite passes 606/606 with 0 skipped tests.
This advances persistence-surface policy and is now reachable through the
explicit startup seam, but the packaged runner remains disabled and remount,
descriptor, credential, and Docker isolation are not proven. Evidence:
`evidence/2026-09-15-sandbox-protected-roots.md`.

Executable-content identity addendum: source revision `a0e62e2` makes the
ProcessSupervisor executable snapshot include device/inode/mode, ordinary
metadata, and a bounded SHA-256 digest read through an `O_NOFOLLOW`
descriptor. Startup and final readbacks now reject an executable rewrite even
when the path and inode are unchanged; cwd directories intentionally retain
identity-only checks because task writes change directory timestamps. The
same-inode Darwin regression and complete serial physical-Darwin suite pass
606/606 with 0 skipped tests. This narrows the startup target-swap window but
is not a kernel-held descriptor/fexec proof. Evidence:
`evidence/2026-09-15-process-executable-content-identity.md`.

Sandbox-root identity addendum: source revision `f562bc2` extends the task
boundary from volume identity to each unique Broker-owned filesystem-root
directory. Device/inode/mode snapshots are captured before dispatch and
rechecked through awaited startup ownership and final execution readback;
volume identity checks remain in place. A Darwin regression swaps a non-cwd
allowed root and proves the runner rejects it. The complete physical-Darwin
regression passes 604/604 with 0 skipped tests. This detects root-path swaps in
the implemented windows but is not an in-syscall remount or kernel descriptor
proof. Evidence: `evidence/2026-09-15-sandbox-root-identity.md`.

Sandbox-task path addendum: source revision `2599502` reuses the Broker-owned
process path identity gate for the executable and cwd embedded inside a
`sandbox-exec` task profile. The runner captures device/inode/mode before
dispatch, awaits asynchronous startup ownership checks, rechecks those paths
after startup and after execution, and leaves the Job unresolved when the
target changes. A physical-Darwin regression replaces the inner task
executable after authorization and proves rejection; the complete suite passes
603/603 with 0 skipped tests. The checks detect startup-window swaps but do
not claim a kernel-held descriptor/fexec guarantee. Evidence:
`evidence/2026-09-15-sandbox-task-path-identity.md`.

Process-path identity addendum: source revision `5efe002` makes
`ProcessSupervisor` retain the device/inode/mode identity of the canonical
executable and cwd during request validation, recheck both immediately after
spawn and after the startup ownership callback, and abort with a stable
fail-closed error when either target changes. A real physical-Darwin test
replaces the executable after authorization and proves the swap is rejected;
the complete physical-Darwin regression passes 602/602 with 0 skipped tests.
This detects startup target swaps but does not yet provide a kernel-held
descriptor/fexec guarantee for all post-check filesystem changes. Evidence:
`evidence/2026-09-15-process-path-identity.md`.

Policy-helper gate addendum: source revision `21559e7` makes principal
projection, target authorization, capability-family kill-switch evaluation,
and capability discovery invoke the same complete Broker policy validator
before acting. Partial or malformed policy objects can no longer use a helper
entrypoint to bypass the authority gate. The security-fuzz policy corpus and
full physical-Darwin regression pass; the latter is 601/601 with 0 skipped
tests. Evidence:
`evidence/2026-09-15-policy-helper-gate.md`.

Runtime-policy semantic-validation addendum: source revision `83a733e`
extends the Broker policy gate beyond ToolPolicy fields to validate exact
policy keys, trusted-key windows, principal grants, target-rule identity and
scope binding, filesystem-root identifiers and normalized deny paths, and
target-kind/reference constraints. Malformed in-memory authority now fails
closed before authorization while planned-but-unimplemented tools remain
supported. The complete physical-Darwin regression passes 601/601 with
0 skipped tests. Evidence:
`evidence/2026-09-15-runtime-policy-semantics.md`.

Runtime-policy snapshot addendum: source revision `0be82c4` deep-copies
Broker policy authority at the plain-policy Broker boundary and inside
PolicyManager transitions/readback. Mutable caller references to target rules,
principal grants, kill switches, filesystem roots, ToolPolicy scopes, and
capability families can no longer alter active authorization or capability
state. The focused Broker/policy selection passes 82 tests (76 passed, 6
explicit platform skips); the complete physical-Darwin regression passes
601/601 with 0 skipped tests. Evidence:
`evidence/2026-09-15-policy-authority-snapshot.md`.

Runtime-policy validation addendum: source revision `ee994a8` adds a
Broker-owned validation gate for in-memory and signed `BrokerPolicy` values.
Construction, activation, restore, rollback, and every tool authorization now
fail closed on malformed policy metadata or ToolPolicy fields, including
unknown tools, contract-version drift, invalid scopes/capability families,
invalid target or approval types, unsafe budgets, and an enabled-but-not-
implemented state. This prevents a mutable caller-owned policy map from
advertising or authorizing an unsafe contract. Policy and PolicyManager tests
pass 17/17; the complete physical-Darwin regression passes 600/600 with
0 skipped tests. Evidence:
`evidence/2026-09-15-runtime-policy-validation.md`.

Runtime contract-integrity addendum: source revision `2dedae0` makes the Edge
contract loader reject group/other-writable contract directories and files,
rejects symlinked paths, and rechecks device/inode/mode before and after each
read plus the directory-wide load. This protects the MCP schema/purpose
surface from an untrusted package replacement while Broker authorization
remains authoritative. Focused contract-registry tests pass 5/5 and the full
physical-Darwin regression passes 598/598 with 0 skipped tests. Evidence:
`evidence/2026-09-15-runtime-contract-integrity.md`.

Idempotency authorization addendum: source revision `d715512` makes the
BrokerStore Job reuse path bind
the existing Job's policy version in addition to principal, tool, target, and
payload digest. A repeated idempotency key under a different policy revision
returns `CONFLICT` and cannot reuse the prior Job. Focused persistence and
full regression tests pass. Evidence:
`evidence/2026-09-15-idempotency-policy-binding.md`.

Strict UTF-8 boundary addendum: source revision `1ce5bee` adds a shared fatal
UTF-8 decoder and applies it to implemented Broker/Edge IPC, approval,
policy-signer, authority-control, status, helper, Keychain, virtualization
guest, contract, persistence, audit, lock, and protected configuration JSON
paths. Malformed frames fail closed before parsing or replay admission. Focused
boundary tests pass 78/78, the native canonical JSON probe passes 5/5 vectors,
and the complete physical-Darwin regression passes 587/587 with 0 skipped
tests. Evidence: `evidence/2026-09-15-strict-utf8-boundary.md`.

Strict JSON parser addendum: source revision `ecc3a98` adds a bounded recursive
wire scanner before `JSON.parse`. Implemented protocol, protected
configuration, persistence, audit, and Edge contract readers now reject
duplicate object keys (including escaped equivalents), unpaired UTF-16
surrogates, malformed grammar, and trailing data while preserving strict
UTF-8 decoding. Focused trust-boundary tests pass 49/49, the native canonical
JSON probe passes 5/5 vectors, and the complete physical-Darwin regression
passes 588/588 with 0 skipped tests. Evidence:
`evidence/2026-09-15-strict-json-parser.md`.

Runtime strict-JSON addendum: source revision `0bcb354` routes implemented
child-adapter, Authority Control IPC, stored-result, Job metadata, audit, and
encrypted-backup evidence readers through `parseJsonStrict` before validation
or canonical hashing. Static schema loading and parser internals remain
separate trusted implementation inputs. Targeted runtime-reader tests pass
79/79; the complete physical-Darwin regression passes 592/592 with 0 skipped
tests. Evidence:
`evidence/2026-09-15-runtime-strict-json-boundaries.md`.

Cross-runtime number addendum: source revision `c31f82a` makes the strict JSON
scanner compare every numeric token's lexical canonical form with Node's
ECMAScript `JSON.stringify` representation. Precision-changing integers,
floating-point spellings that round differently, underflow, overflow, and
oversized exponents now fail closed before authentication or persistence.
Focused canonical JSON tests pass 5/5 and the complete physical-Darwin
regression passes 593/593 with 0 skipped tests. Evidence:
`evidence/2026-09-15-cross-runtime-json-number-canonicalization.md`.

Capability-family capacity addendum: source revisions `db129b3`, `0b7d3b9`, `d7c4689`, and `8ad120b` add a schema-v9
request-ledger marker and BrokerStore admission gates for independent
`read`/`write`/`process`/`network`/`gui`/`destructive`/`privileged` families.
Broker-resolved families are persisted before authorization and counted inside
the same SQLite `BEGIN IMMEDIATE` transaction across Broker handles. Unknown
legacy markers conservatively consume every requested family, while malformed
markers fail closed as `AUDIT_UNAVAILABLE`; every admission validates existing
markers even when the new request has no family. Focused Broker/persistence
tests pass 123/123 with 6 explicit skips; RequestRecord and the versioned
ledger schema expose the resolved family list while preserving legacy records;
malformed readback is covered directly;
the complete physical-Darwin
regression passes 597/597 with 0 skipped tests. Evidence:
`evidence/2026-09-15-capability-family-capacity.md`.

Durable request-capacity addendum: source revision `31e89f0` moves active
request admission limits into the BrokerStore `BEGIN IMMEDIATE` transaction.
The Broker now supplies a default global cap of 64 and principal/session cap
of 8 (hard maxima 256 and 64); saturation returns retryable `CONFLICT` before
nonce/request persistence, and terminal/restart reconciliation releases
capacity. Two SQLite handles prove session and global conflicts, no durable
record for rejected requests, and release after terminal failure. Focused
Broker/persistence tests pass 125 cases with 119 pass and 6 explicit
non-Darwin/real-sandbox skips; full physical-Darwin regression passes 589/589
with 0 skipped tests. Evidence:
`evidence/2026-09-15-durable-request-capacity.md`.

Process-quota addendum: source revision `a135396` adds a Broker-owned
per-executable admission gate to the shared ProcessSupervisor. Active and
pending starts for the same canonical executable share a default cap of 4,
bounded by the existing global cap of 16 in the Broker runtime; cancellation,
startup abort, unknown-outcome drain, and close release both counters. Focused
ProcessSupervisor tests pass 26/26, and the complete physical-Darwin suite
passes 592/592 with 0 skipped tests. Evidence:
`evidence/2026-09-15-process-quota-isolation.md`.

Broker session-concurrency addendum: source revisions `d185f12` and `9d92f0d` validate
request-age and clock-skew limits at Broker startup and bounds active work per
authenticated principal/session (default 8, maximum 64). Capacity rejection
returns retryable `CONFLICT` before durable request admission or audit, and
reservations release on every completion path. Broker focused tests pass 78/78,
the native canonical JSON probe passes 5/5 vectors, and the complete
physical-Darwin regression passes 585/585 with 0 skipped tests. Evidence:
`evidence/2026-09-15-broker-session-concurrency.md`.

Approval TTL-gate addendum: source revision `0ab3fc9` rejects a signed Approval
whose own TTL has elapsed at the current Broker clock before persistence or
audit. Approval Authority/IPC tests pass 10/10, including current-expired
nonce and Approval cases with no records created; the complete physical-Darwin
regression passes 583/583 with 0 skipped tests. Evidence:
`evidence/2026-09-15-approval-ttl-gate.md`.

Task isolation proof addendum: source revision `7a101d9` requires an explicit
`persistence: "isolated"` claim alongside filesystem, network, credentials,
and process-tree guarantees. Strict validation rejects missing or non-isolated
persistence claims before runner availability; all proof fixtures and guest
startup paths preserve the new field. The complete physical-Darwin regression
passes 582/582 with 0 skipped tests. Evidence:
`evidence/2026-09-15-task-persistence-proof.md`.

Approval issuance expiry-gate addendum: source revision `8552210` makes the
Broker-owned Approval Authority reject a current-expired signed issuance nonce
before approval persistence or audit. The regression leaves both the Approval
record and audit ledger unchanged; Approval Authority/IPC tests pass 9/9 and
the complete physical-Darwin regression passes 582/582 with 0 skipped tests.
Evidence: `evidence/2026-09-15-approval-expiry-gate.md`.

IPC expiry-gate addendum: source revision `6947608` makes Privileged Helper
command/status authentication reject current-expired nonce/command windows
before replay admission, authorization, adapter dispatch, or status readback;
Policy Signer applies the current nonce-expiry gate before manager mutation.
Structurally valid stale Helper requests retain authenticated `AUTH_EXPIRED`
proofs, while malformed envelopes use the fallback proof. Focused Helper tests
pass 9/9 and Policy Signer tests pass 2/2; the complete physical-Darwin
regression passes 581/581 with 0 skipped tests. Evidence:
`evidence/2026-09-15-ipc-expiry-gates.md`.

Broker Status IPC error-proof addendum: source revision `ad3adc9` binds
structurally valid status requests to authenticated `AUTH_EXPIRED` and
`REPLAY_DENIED` failure responses before freshness/auth checks, while unknown
fields remain on the invalid-request fallback and no candidate reaches replay
admission or status execution. The focused Broker Status IPC test passes 1/1;
the complete physical-Darwin regression passes 581/581 with 0 skipped tests.
Evidence: `evidence/2026-09-15-broker-status-error-proof.md`.

Authority Control CLI and IPC error-proof addendum: source revisions
`447e4aa`, `f359360`, `5962efc`, and `032bf8f` add
the bounded
`mac-operator-authority` operator entrypoint. It accepts only switch readback,
expected-state switch changes, and identity revocation; restores the exact
active key through the Broker key manager, requires explicit confirmation for
mutations, verifies each mutation with authenticated readback, and exposes no
raw key, command, executable, or capability grant. The revocation allowlist
includes guest-attestation keys. Focused CLI tests pass 4/4, including a
protected file/authenticated-IPC round trip; Authority Control IPC tests pass
3/3, including stable authenticated `AUTH_EXPIRED` readback without
admission, audit, or mutation side effects. The complete physical-Darwin
regression passes 581/581 with 0 skipped tests. Evidence:
`evidence/2026-09-15-authority-control-cli.md`.

Privileged helper command-factory disposal addendum: the Broker-owned helper
command factory now wipes its defensive authentication-key copy at an
idempotent disposal boundary and rejects all later issuance with stable
`CANCELLED`, preventing stale factories from signing with cleared material.
Focused privileged-helper tests pass 9/9; the complete physical-Darwin
regression passes 576/576 with 0 skipped tests. Evidence:
`evidence/2026-09-15-privileged-helper-factory-disposal.md`.

Virtualization guest active-I/O drain addendum: the Native VM handle now
tracks every Broker-owned Virtio exchange, closes tracked connections before a
VM stop or close, and closes a late connection immediately after shutdown is
marked. Retained Objective-C references are released only after tracking is
removed, so cancellation cannot race an invalid pointer. Native build,
focused VM-native tests (7/7), and the complete physical-Darwin regression
(576/576, 0 skipped) pass. Evidence:
`evidence/2026-09-15-virtualization-native-connection-drain.md`.

Virtualization guest native-handle fencing addendum: the native VM lifecycle
adapter now uses an atomic handle-validity marker, never restores that marker
after a retained async transition completes, and keeps the serial dispatch
queue alive until the external handle finalizer. This prevents a closed handle
from being resurrected and lets in-flight callbacks observe the closed state
instead of dispatching through a null queue. Native build, focused VM-native
tests (7/7), and the complete physical-Darwin regression (576/576, 0 skipped)
pass. Evidence: `evidence/2026-09-15-virtualization-native-handle-fencing.md`.

Local IPC shutdown-drain addendum: Node UDS servers for Broker, Approval,
Authority Control, Broker Status, Policy Signer, and Privileged Helper now
track and destroy accepted sockets before close waits. The cross-channel IPC
suite passes 29/29, including an idle Broker peer, and the full physical-
Darwin regression passes 575/575 with 0 skipped tests. Evidence:
`evidence/2026-09-15-local-ipc-shutdown-drain.md`.

Broker IPC framing addendum: the authenticated Broker socket now rejects
non-whitespace bytes after its first newline frame before JSON parsing or
Broker admission. The signed request can be retried cleanly, proving the
rejection does not consume replay state or write audit. Focused Broker IPC
tests pass 6/6 and the full physical-Darwin regression remains 574/574 with
0 skipped tests. Evidence:
`evidence/2026-09-15-local-ipc-framing-hardening.md`.

Approval IPC framing addendum: the owner-only approval channel now rejects
non-whitespace bytes after its authenticated newline frame before issuer
verification, durable replay, approval creation, or audit. The regression
proves the same signed issuance can be retried cleanly after a trailing-frame
rejection; focused approval tests pass 8/8 and the full physical-Darwin
regression remains 574/574 with 0 skipped tests. Evidence:
`evidence/2026-09-15-local-ipc-framing-hardening.md`.

Approval issuer key lifecycle addendum: `ApprovalAuthority` now owns
defensive issuer-key copies, wipes and clears them through an idempotent
`dispose()` boundary, and rejects later issuance or key addition with
`CANCELLED`. Approval authority and owner-only IPC tests pass 8/8; the
implementation build and diff checks pass. Evidence:
`evidence/2026-09-15-approval-key-lifecycle.md`.

Authority-control key lifecycle addendum: `AuthorityControlIpcClient` now
copies its HMAC key, wipes it on explicit `dispose()`, and rejects further
requests with `CANCELLED`. Authority Control and Privileged Helper servers
also wipe copied keys when socket detachment or close cleanup fails. Focused
Authority Control tests pass 2/2, Privileged Helper IPC tests pass 9/9, and
the complete physical-Darwin regression passes 573/573 with 0 skipped tests.
Evidence: `evidence/2026-09-15-authority-control-key-lifecycle.md`.

Local IPC framing hardening addendum: the Privileged Helper, Policy Signer,
and Broker Status owner-only channels now reject non-whitespace bytes after
their authenticated first frame before replay admission, status readback, or
mutation. Their clients reject appended response frames as well, and the
Policy Signer wipes its copied HMAC key on every close path. The complete
physical-Darwin regression passes 573/573 with 0 skipped tests. Evidence:
`evidence/2026-09-15-local-ipc-framing-hardening.md`.

Capability kill-switch readback addendum: `mac_capabilities` now evaluates
both persisted runtime switches and signed-policy family kill-switches before
advertising an enabled capability. Disabled families return the stable
`disabled_by_kill_switch` reason, keeping Edge discovery consistent with the
Broker's final execution authority. The focused regression covers persisted
and policy `process` switches; the full physical-Darwin regression passes
572/572 with 0 skipped tests. Evidence:
`evidence/2026-09-15-capability-kill-switch-readback.md`.

Authority-control framing addendum: the owner-only IPC now rejects non-
whitespace bytes after the single newline-delimited command. It authenticates
the command but skips replay admission, authority mutation, and audit when
trailing data is present. Focused IPC tests pass 2/2 and the full
physical-Darwin regression passes 571/571 with 0 skipped tests. Evidence:
`evidence/2026-09-15-authority-control-framing.md`.

Authority-control restart readback addendum: after closing and reopening the
BrokerStore and Authority Control IPC server, a fresh authenticated client now
reads back persisted global/process switches and session/Edge revocations;
replayed mutation commands remain denied. Focused IPC tests pass 2/2 and the
full physical-Darwin regression passes 571/571 with 0 skipped tests. Installed
operator identity, active process termination, and safe re-enable procedures
remain open. Evidence:
`evidence/2026-09-15-authority-control-restart-readback.md`.

Guest transport shutdown hardening addendum: the host transport client now
tracks active exchanges, aborts them on close, rejects a stable `CANCELLED`
outcome, and blocks a post-admission frame send or response success after
shutdown. Focused transport tests pass 15/15 and the full physical-Darwin
regression passes 571/571 with 0 skipped tests. Evidence:
`evidence/2026-09-15-virtualization-guest-transport-close.md`.

Guest-agent shutdown hardening addendum: `VirtualizationGuestAgent` now owns
an abort controller for every admitted task/status request, propagates caller
cancellation, aborts all active work on close, and checks the close state
before signing or publishing a response. Focused guest-agent tests pass 4/4
and the full physical-Darwin regression passes 571/571 with 0 skipped tests.
This closes only the protocol-service shutdown race; VM boot, guest
isolation, and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-agent.md`.

Latest guest bootstrap addendum: `VirtualizationGuestBootstrap` now serves one
bounded length-prefixed authenticated frame per startup-owned connection. It
keeps vsock acceptance transport-specific, enforces frame/response,
connection-time, and concurrency budgets, rejects trailing request data, and
propagates shutdown cancellation into the guest executor before wiping the
guest-agent key. Focused bootstrap tests pass 5/5 and the full physical-Darwin
regression passes 560/560 with 0 skipped tests. This does
not claim a production AF_VSOCK acceptor, bootable image, VM boot, guest
isolation, or `mac_task_run` enablement. Evidence:
`evidence/2026-09-15-virtualization-guest-bootstrap.md`.

Virtualization listener addendum: the protected native lifecycle artifact now
exposes a fixed-port `VZVirtioSocketListener` boundary with bounded pending
connections, finite accept/read/write deadlines, external connection-handle
lifetime fencing, and listener/VM close draining. The TypeScript adapter wraps
it as a `VirtualizationGuestConnectionSource` for the bootstrap protocol;
accept cancellation closes a connection that arrives after the caller stops
waiting. Focused VM/listener tests pass 6/6 and the full physical-Darwin
regression passes 562/562 with 0 skipped tests. This closes only the host-side
virtio-socket acceptor seam; it does not claim a guest AF_VSOCK service,
bootable image, guest execution/isolation, attestation production, or
`mac_task_run` enablement. Evidence:
`evidence/2026-09-15-virtualization-guest-vsock-listener.md`.

Guest profile executor addendum: the guest-side manifest registry now
recomputes the shared profile/task digests, rejects shell and unsafe
environment entries, rechecks canonical executable/cwd/root targets at
admission, and dispatches only fixed startup-owned process material. A
bounded terminal ledger serves status recovery, maps timeout/cancellation/
output failures to stable redacted results, and keeps the process adapter
behind an explicit isolation-evidence gate. The host Broker also redacts task
verification summaries before publishing the final success envelope. Focused guest-executor tests pass
7/7 and the full physical-Darwin regression passes 569/569 with 0 skipped
tests. This proves manifest binding and executor semantics only; it does not
claim a bootable guest, guest filesystem/network/credential isolation, or
`mac_task_run` enablement. Evidence:
`evidence/2026-09-15-virtualization-guest-executor.md`.

Latest startup composition addendum: the optional
`virtualizationGuest` startup seam now composes the protected image, native VM
lifecycle, fixed virtio channel, optional guest-initiated listener source,
authenticated guest transport, and virtualization task runner. Enabled startup
boots the guest before Job Ledger
recovery and closes transport/VM resources before the Broker store; absent
startup input leaves the existing fail-closed runner unchanged. Focused startup
tests pass 3/3 and the full physical-Darwin regression passes 555/555 with 0
skipped tests. The host still rejects the synthetic image before VM creation,
so no production VM boot, guest handshake, isolation, attestation production,
or `mac_task_run` enablement is claimed. Evidence:
`evidence/2026-09-15-virtualization-guest-startup.md`.

Latest virtio connector addendum: commit `b8551d6` adds a bounded native
`exchangeGuestFrame` over `VZVirtioSocketDevice.connectToPort` and a
`NativeVirtualizationGuestChannel` adapter for the existing authenticated guest
transport. The connector is handle-only, uses a monotonic connect/write/read
deadline, enforces port/frame/response caps, rejects truncation and trailing
data, protects SIGPIPE, and releases connections across callback races. Focused
lifecycle/native/channel tests pass 10/10 and the full physical-Darwin
regression passes 552/552 with 0 skipped tests. The host still rejects the
synthetic VM configuration before creation, so this is connector/framing
evidence only; no guest server, VM boot, isolation, or `mac_task_run`
enablement is claimed. Evidence:
`evidence/2026-09-15-virtualization-guest-virtio-connector.md`.

Latest native virtualization lifecycle addendum: commit `40f0461` connects the
Broker-owned lifecycle controller to a separate Objective-C++ N-API artifact
linked against `Virtualization.framework`. The startup constructor revalidates
the protected image identity, creates a read-only block attachment with no
host network or directory sharing and one future virtio-socket device, and
exposes asynchronous handle-bound start/stop/status/close operations with
random boot IDs and unknown-state mapping. The TypeScript adapter rechecks the
image before every operation and never accepts MCP paths. Focused lifecycle/
adapter tests pass 9/9 and the full physical-Darwin regression passes 551/551
with 0 skipped tests. The current host rejects the synthetic configuration
before VM creation, so no VM boot or guest isolation is claimed; production
entitlement, bootable image, guest serving, attestation production, and
`mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-native-lifecycle.md`.

Latest Broker virtualization lifecycle addendum: commit `042517a` adds a
disabled-by-default, Broker-owned `VirtualizationGuestVmLifecycle` state
machine. Start, stop, status, cancellation, timeout, close, and recovery are
serialized and bounded; every adapter result is checked against the immutable
guest identity and boot ID, while failures remain `unknown` until fresh status
readback. Focused lifecycle tests pass 5/5 and the full physical-Darwin
regression passes 547/547 with 0 skipped tests. This is a native-adapter
lifecycle seam only: it does not boot a VM or prove guest isolation, virtio
serving, attestation production, or `mac_task_run` enablement. Evidence:
`evidence/2026-09-15-virtualization-guest-lifecycle.md`.

Latest guest-agent addendum: commit `c8a856e` adds `VirtualizationGuestAgent`,
a bounded guest-side protocol service for the future native virtio channel. It
verifies HMAC, freshness, guest/profile digest binding, and replay identity
before invoking a guest-owned executor; it signs request-bound task/status
responses, enforces frame limits, excludes host paths/commands/credentials from
the executor API, and clears its guest-only key on close. Focused guest-agent
tests pass 3/3 and the full physical-Darwin regression passes 542/542 with 0
skipped tests. This is protocol-serving code only: native VM lifecycle,
bootable image deployment, guest isolation evidence, and `mac_task_run`
enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-agent.md`.

Latest native Virtualization guest-preflight addendum: commit `7de8385` adds a
protected `virtualization_guest.node` N-API artifact and startup-only wrapper.
The artifact accepts only a canonical owner-only image whose device/inode/size
and SHA-256 are supplied by the host preflight, opens it with `O_NOFOLLOW`,
constructs a read-only `VZDiskImageStorageDeviceAttachment`, and reports that
network and directory-sharing devices are absent. It never boots a VM. Focused
native tests pass 2/2 and the full physical-Darwin regression passes 539/539
with 0 skipped tests. This is a real native image/configuration boundary, not
guest execution or isolation evidence: a bootable production image, VM
lifecycle, guest channel serving, signed attestation production, independent
credential/filesystem/network/process isolation, and `mac_task_run`
enablement remain open. Evidence:
`evidence/2026-09-15-native-virtualization-guest-preflight.md`.

Latest canonical JSON wire-profile addendum: commits `7860a00`, `a26a188`,
`1aa0eea`, and `ae2e9eb`
publish the versioned `jcs-utf8-v1` profile, exact UTF-8 byte helper, and a
bounded read-only native Swift standard-library probe over five fixed SHA-256
vectors. Focused TypeScript tests pass 2/2, the native probe passes 5/5, the
full physical-Darwin regression passes 537/537 with 0 skipped tests, and
typecheck passes. The protected C++ N-API artifact additionally reproduces all
five native digest vectors and enforces a 1 MiB input cap. This establishes
repository and independent native serialization readback without
changing existing digest bytes; the production Swift/C++ adapter, VM
isolation, and cross-runtime release evidence remain open. Evidence:
`evidence/2026-09-15-canonical-json-wire-profile.md`.

Latest guest-attestation keyring addendum: commits `73148a6`, `db83881`, and
`c56aa0a` add a Broker
startup/operator key manager for signed guest provenance. It loads only
owner-only canonical public-key files with `O_NOFOLLOW`, device/inode and
digest binding, bounded sizes, and Ed25519 validation. BrokerStore schema
version `8` persists this configuration independently with monotonic
activation, exact restart restore, audited rollback, and a dedicated
`guest_attestation_key` revocation kind checked dynamically by each verifier.
Focused persistence/keyring tests pass 50/50 and the full physical-Darwin
regression passes 533/533. Host private signing keys are never loaded; native
guest signing, protected key distribution, VM boot, guest isolation, and
capability enablement remain open. Commit `db83881` also makes the policy,
policy-signer, and guest verification loaders reject private-key material
instead of deriving a public key from it; `c56aa0a` restores an optional
dataRoot-bound guest trust set before packaged startup proceeds. Evidence:
`evidence/2026-09-15-virtualization-guest-attestation-keyring.md`.

Latest signed guest-provenance addendum: commit `84da3e0` extracts the
Virtualization guest attestation contract into a dedicated module and adds a
versioned Ed25519 envelope. The verifier binds key ID, algorithm, issue/expiry
window, payload digest, and complete claims; it enforces startup-trusted key
validity, revocation, bounded lifetime, and fail-closed freshness. When
configured, `VirtualizationTaskRunner` requires a matching signed attestation
at construction and revalidates it before dispatch and restart status lookup.
Focused attestation/runner tests pass 15/15 and the full physical-Darwin
regression passes 527/527. This is signed provenance verification only;
Keychain-backed key distribution, native attestation production, VM boot,
guest isolation, and capability enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-attestation.md`.

Latest authority-lifecycle addendum: commit `d0c96be` adds a bounded
deterministic BrokerStore state-machine regression. Sixteen reproducible seeds
run 72 actions each across independent kill switches, principal/session and
upstream revocation, expected-state conflicts, queued/running cancellation,
terminal completion, and restart reconciliation. Invariants prove blocked
queued Jobs are cancelled without cross-principal impact, revisions never
regress, terminal Jobs do not change state, and no queued/running Job survives
restart reconciliation. The focused persistence suite passes 46/46 and the
full physical-Darwin regression passes 527/527. This advances MOP-070 coverage
but remains bounded model-based testing; exhaustive fuzzing, active
process-tree proof, remote propagation, and installed-service evidence remain
open. Evidence:
`evidence/2026-09-15-authority-state-machine.md`.

Latest guest-image binding addendum: commits `846eca5` and `81faff0` add a
startup-owned, owner-only image preflight and require its immutable identity
for `VirtualizationTaskRunner` availability. The Broker re-hashes and checks
device/inode/size before every dispatch and restart status recovery, rejecting
content replacement before the executor is called. Focused runner/image tests
pass 15/15 and the full physical-Darwin regression remains 527/527. This is
host image provenance and target-swap evidence only; native signed-attestation
production, VM boot, guest isolation, and capability enablement remain open.
Evidence: `evidence/2026-09-15-virtualization-guest-image-preflight.md`.

Latest virtualization channel addendum: commits `521eecc` and `4592cad` add a
Broker-side, disabled-by-default Unix-socket channel for the future native
guest adapter. The startup-owned socket target is owner-only and bound to
device/inode identity before and after connect; the connected peer is checked
through native UID/GID/PID credentials and optional PID/start-time identity
before any response frame is accepted. One bounded length-prefixed frame is
allowed per connection, with cancellation, timeout, output, trailing-data,
symlink, and transport-loss handling. The physical Darwin regression passes
527/527 and the focused channel tests pass 4/4. This closes only the local
Broker-to-adapter transport seam; native guest serving, VM boot, guest
isolation evidence, and `mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-virtualization-guest-channel.md`.

Latest Virtualization.framework host probe: source revision `75c8fd7` links the
active macOS 26.2 SDK on the physical Darwin arm64 host and reports framework
support. The intentionally guest-less configuration remains invalid, and no
VM boot, image fetch, guest channel, or capability enablement was attempted.
This refreshes SDK evidence only; guest image provenance, attestation, VM
isolation, credential/process/network proof, and production signing remain
open. Evidence:
`evidence/2026-09-15-virtualization-framework-probe.md`.

Latest hardening addendum: commit `bccc02d` adds deterministic bounded security
fuzz regression suites for Broker and guest authentication mutation, replay,
strict envelopes, traversal/protected zones, secret and prompt-injection-shaped
content, canonicalization, policy precedence, and output/resource budgets. On the physical Darwin
arm64 host, `MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1 npm
test` passes 527/527, including the focused security-fuzz suite at 7/7 and the
authority state-machine regression. This advances MOP-070 coverage; exhaustive
fuzzing, kernel-level resource/isolation evidence, and independent review
remain open. Evidence:
`evidence/2026-09-15-security-fuzz-regression.md`.

Latest strict-exit addendum: governed sandbox tasks now request a final native
process-tree readback after child close. Missing observation, truncation, PID
replacement, or unresolved descendants returns `UNKNOWN_OUTCOME`; ordinary
fixed adapters retain their bounded exit behavior. Focused process-supervisor/
sandbox tests pass 29/32 with three explicit Darwin-boundary skips, and the
full real sandbox/Keychain regression passes 475/476 with one explicit skip.
This is an observation guard, not kernel-held process or remount isolation;
post-snapshot detached descendants, in-syscall remounts, credential contents,
and task enablement remain open. Evidence:
`evidence/2026-09-14-post-snapshot-exit-proof.md`.

Latest exit-event addendum: strict task proof now begins at the native child
`exit` event, records process-group survival before Node stream `close`, and
performs a second descendant observation after one bounded poll interval. A
Darwin fork-and-detach fixture that keeps the output pipe open is rejected as
`UNKNOWN_OUTCOME`; the focused process-supervisor suite passes 20/20 and the
full real sandbox/Keychain regression passes 477/478 with one explicit skip.
This reduces the close-event reparenting race but does not prove descendants
created after the final window, remount resistance, or credential isolation.
Evidence: `evidence/2026-09-14-exit-observation-window.md`.

Latest restart-recovery addendum: a persisted task snapshot is not a complete
post-exit process census. When the root and all previously observed
descendants are gone, recovery therefore remains `UNKNOWN_OUTCOME` with no
termination claim instead of reporting `PROCESS_ABSENT`; a descendant could
have been created after the final persisted observation and escaped into
another process group. The Darwin regression passes 21/21 focused
process-supervisor tests, and the full real sandbox/Keychain run passes
478/479 with one explicit install skip. Evidence:
`evidence/2026-09-14-restart-descendant-absence.md`.

Latest audit-outage addendum: a held audit-anchor sidecar lock now has a
physical regression proving that SQLite commit and keyed-tail publication are
separate failure boundaries. A post-commit publication outage returns the
retryable `AUDIT_UNAVAILABLE` error, leaves the database ahead of the sidecar,
freezes further writes in the same BrokerStore, and makes the next BrokerStore
startup reject the mismatch. The focused persistence suite passes 41/41.
Evidence:
`evidence/2026-09-14-audit-anchor-publication-outage.md`.

Latest packaged-startup addendum: the compiled Broker service entrypoint now
requires an owner-controlled audit-anchor path plus fixed Keychain
service/account/key-id configuration, constructs `BrokerStore` with the
executable-bound Keychain HMAC source, and fails closed before readiness when
the item or sidecar cannot be verified. The service-startup suite passes 3/3.
The opt-in real temporary LaunchAgent smoke
(`MOPS_REAL_INSTALL=1 MOPS_REAL_KEYCHAIN=1 node --test
packages/broker/dist/packaged-service-smoke.test.js`) passes 1/1 and cleans up
the exact temporary Keychain item and both labels. This is startup wiring and
host evidence only; Developer ID/persistent production installation,
cross-process sidecar locking, and external rollback-resistant anchoring remain
open. Evidence:
`evidence/2026-09-14-packaged-audit-anchor-startup.md`.

Latest audit-lock addendum: `AuditAnchorManager` now takes an owner-only
atomically-created sibling lock across sidecar read, validation, atomic
publication, and directory `fsync`. Release rechecks device/inode identity;
an existing lock is never auto-reclaimed and causes fail-closed recovery. The
focused audit-anchor plus persistence suite passes 44/44. This closes the
same-target sidecar race but is not a kernel lease or external immutable log;
stale-lock operator recovery, production Keychain rotation, Developer ID
installation, and rollback-resistant external anchoring remain open. Evidence:
`evidence/2026-09-14-audit-anchor-lock.md`.

Latest audit-lock recovery addendum: a host-only `recoverAuditAnchorLock`
boundary now requires an authenticated stopped-service callback and the exact
owner-only lock device/inode captured by operator readback. On Darwin it uses
the existing native descriptor-relative `unlinkat` + parent `fsync` boundary,
validates the removal readback, and refuses replacement or symlink targets;
startup and normal publication never invoke it automatically. Focused recovery
tests pass 3/3, and the full `MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1 npm
test` regression passes 483/484 with one explicit skip. This is an explicit
stopped-service recovery primitive, not proof of external immutable anchoring
or production operator authentication. Evidence:
`evidence/2026-09-14-audit-anchor-lock-recovery.md`.

Latest Broker runtime-fence addendum: packaged Broker startup now enables a
persisted singleton runtime fence in SQLite. Each service instance claims the
next monotonic generation and a fresh token before restart reconciliation;
every subsequent write transaction verifies that generation/token pair while
holding the SQLite write lock. A later instance therefore invalidates stale
`BrokerStore` writers, which fail closed with stable `CONFLICT` instead of
publishing an old terminal Job, audit, or authority write. The focused
persistence suite passes 42/42; the complete real sandbox/Keychain regression
passes 484/485 with one explicit install skip. This is persistence-level Broker
fencing, not kernel process ownership: generic fixture stores may leave the
option off, and crashed-process, detached-worker, launchd, and installed-service
evidence remain open. Evidence:
`evidence/2026-09-14-broker-runtime-fence.md`.

Latest process-start admission addendum: `ProcessSupervisor` now counts a
child from validated spawn through PID/start-time observation and ownership
persistence, so pending starts consume shared concurrency capacity. Broker
shutdown also waits for those pending starts to abort and release their
capacity; it cannot return while an untracked startup is still proving
ownership. The focused Darwin ProcessSupervisor suite passes 23/23, and the
full `MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1 npm test`
regression passes 488/488, including the temporary LaunchAgent smoke. This is
an in-process admission and shutdown race fix; native Darwin root checks also
bind the observed process-group ID to the detached PID. It is not kernel
quotas or generic proof of crashed-Broker descendant ownership. A validated
single-process sandbox snapshot now carries a no-fork proof and can report
`PROCESS_ABSENT` only when its original process group is gone; observed-
descendant snapshots remain unresolved after root exit. Evidence:
`evidence/2026-09-14-process-start-admission.md`.

Latest controller-secret-zone addendum: Broker-owned sandbox profiles now
deny `.codex` and `.openai` controller-state directories in addition to the
existing SSH, cloud, Docker, browser, Mail, Messages, and Keychain zones. The
real `MOPS_REAL_SANDBOX=1` sandbox/task-runner readback passes 21/21 and
confirms those surfaces are denied without opening contents. This is stronger
deny-list evidence, not real credential-content isolation or production
`sandbox-exec` enablement. Evidence:
`evidence/2026-09-14-sandbox-controller-secret-zones.md`.

Latest Virtualization seam addendum: the disabled runner now requires a
digest-bound native guest attestation tied to the immutable guest identity,
resolved profile, external evidence reference, guest-private filesystem,
profile-bound network, unavailable host credentials, and guest-owned process
tree/policy. Construction and dispatch both revalidate the attestation. This is a
fail-closed adapter contract, not VM boot, entitlement, credential-isolation,
or production enablement evidence. Evidence:
`evidence/2026-09-14-virtualization-framework-sdk.md`.

Latest authenticated guest-transport addendum: `virtualization-guest-transport.ts`
adds a versioned, domain-separated HMAC protocol seam for a future native
Virtualization guest bridge. Request proofs bind guest identity, profile/task
digests, nonce, freshness, process policy, and bounded budgets; response proofs
bind the complete request digest, guest identity, result, verification, and
Broker-redacted output. Strict envelope validation rejects unknown fields,
wrong keys, stale requests, oversized output, and replayed request IDs/nonces.
Schema version 6 now adds a Broker-owned SQLite replay ledger and an adapter
that rejects the same request after Broker restart; the live ledger is capped
at 4,096 rows and cleans expired entries before admission; the in-memory guard
remains test-only. The bounded `VirtualizationGuestTransportClient` now admits before
exchange, enforces response framing/timeout/cancellation, and maps transport
loss to `UNKNOWN_OUTCOME`. Focused transport tests pass 10/10 and the
persistence plus transport run passes 54/54. Evidence:
`evidence/2026-09-14-virtualization-guest-transport.md`.

Latest guest-executor addendum: commit `2761bbb` adds
`VirtualizationGuestTransportExecutor`, which adapts the authenticated
transport to the Broker `TaskRunner` contract. It derives separate SHA-256
policy and exact-task digests from the resolved Broker-owned profile, sends
only those digests plus the guest identity and bounded budgets, revalidates the
response envelope and guest identity, and refuses to publish a guest success
without verified postcondition status. Focused task-runner plus guest-transport
tests pass 21/21, and the complete
`MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1 npm test`
regression passes 502/502. This is Broker-side adapter wiring only; the native
Virtualization channel, VM boot, signed attestation source, guest isolation,
and production `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-14-virtualization-guest-transport.md`.

Latest guest-recovery addendum: commit `c2a7888` adds a separate authenticated
guest status envelope. A lookup uses a fresh replay-protected request ID and
nonce, binds the original task request ID/nonce/digest and immutable guest
identity, applies bounded timeout/output limits, and verifies a signed status
response. The client requires an explicit Broker-owned authority callback
before sending any lookup, so status queries cannot become a new execution
authority. Focused task-runner plus guest-transport tests pass 25/25, and the
complete `MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1 npm
test` regression passes 506/506. This is a recovery protocol boundary only;
Broker Job reconciliation, native guest status serving, VM boot, and production
enablement remain open. Evidence:
`evidence/2026-09-14-virtualization-guest-transport.md`.

Latest guest Job reconciliation addendum: the Broker now persists a bounded,
non-secret guest request descriptor (`guest_metadata_json`) immediately after
authenticated replay admission and before a native guest frame is sent. The
schema is version `7`; it records only request ID/nonce/digest, immutable guest
identity, profile/task digests, and timeout/output budgets. On restart,
`reconcileRestartedGuestTasks()` selects only `mac_task_run` Jobs that are
already `UNKNOWN`, marked `BROKER_RESTART`, and retain that descriptor. It
performs a fresh status lookup through the TaskRunner recovery boundary with
current policy, kill-switch, revocation, owner, and identity checks. Only a
verified terminal result can close the Job; unavailable, cancelled, malformed,
unverified, or transport-uncertain results remain `UNKNOWN` and are audited.
Focused Broker, persistence, task-runner, and guest-transport tests pass, and
the complete `MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1
npm test` regression passes 509/509. Native guest status serving, VM boot,
guest isolation evidence, and production enablement remain open. Evidence:
`evidence/2026-09-14-virtualization-guest-transport.md`.

Latest keyed-audit addendum: optional `BrokerStore` startup configuration now
binds the SQLite audit tail to a separate Broker-owned 0600 sidecar using an
explicit memory-only HMAC key source; a dedicated Keychain source factory now
loads that key through the Broker executable ACL. Every committed audit transaction
publishes the latest sequence/event hash after commit; startup rejects a
missing, stale, forged, or key-mismatched anchor, and a publication failure
cannot be mistaken for verified persistence. The focused persistence suite
passes 43/43, including restart and forged-sidecar readback; the full real
sandbox/Keychain regression passes 474/475 with one explicit skip. This is a local
keyed-integrity boundary, not an external immutable log; packaged startup,
production Keychain anchor provisioning, cross-process locking, and rollback
detection remain open. Evidence:
`evidence/2026-09-14-keyed-audit-anchor.md`.

Latest encrypted-backup addendum: Broker persistence backups now require an
explicit Broker-owned 32-byte key source and publish only authenticated
AES-256-GCM `.sqlite.enc` files. Creation and restore use descriptor-backed
streaming, decrypt-and-verify SQLite/audit readback, identity checks before
rename, and owner-only temporary cleanup; missing or mismatched keys,
ciphertext tampering, and legacy plaintext names fail closed. The dedicated
Keychain source factory keeps the key out of files, logs, and MCP arguments.
Focused persistence and credential tests pass 47/47. Evidence:
`evidence/2026-09-14-encrypted-backup.md`.

Persistence-schema addendum (v5): `BrokerStore` now reads SQLite
`user_version` before initialization, rejects a database marked newer than the
runtime, and applies a versioned forward-only migration registry transactionally
before publishing schema version `5`. Each known migration is shape-checked and
recorded in `schema_migrations`; registry gaps, identity changes, malformed
timestamps, and future markers fail closed. Fresh initialization, legacy data
preservation, future-version refusal, registry-integrity refusal, failed
migration rollback, and persisted runtime-fence takeover pass 42/42 focused
persistence tests. Rollback is explicitly
restore-from-encrypted-backup only; no automatic down-migration is exposed.
ADR-0005 acceptance remains open.
Evidence:
`evidence/2026-09-14-persistence-schema-version.md`.

Latest persistence replay-ledger addendum: schema version `6` adds the
owner-controlled `virtualization_guest_nonces` table and a strict
`BrokerStore.admitVirtualizationGuestRequest()` boundary. The
`BrokerStoreVirtualizationGuestReplayGuard` binds Guest transport admission to
that ledger, so request IDs and nonces remain rejected after Broker restart;
duplicate and persistence failures map to stable `REPLAY_DENIED` and
`AUDIT_UNAVAILABLE` errors. Migration identity/shape checks remain
transactional and future schema markers remain refused. The focused
persistence plus Guest transport run passes 50/50. Evidence:
`evidence/2026-09-14-virtualization-guest-transport.md`.

Schema version `7` extends the Job Ledger with the bounded guest task request
descriptor used by restart reconciliation. The descriptor contains no host
paths, executable text, arguments, environment, credentials, or raw output;
terminal recovery clears it after verified readback, while unresolved Jobs
retain it for a later bounded lookup. Migration is forward-only and future
schema markers remain refused.

Schema version `8` adds independently persisted guest-attestation key
configuration history and active identity, plus the dedicated
`guest_attestation_key` revocation kind. Activation and rollback are monotonic,
revision/precondition bound, and audited; restart restore requires an exact
payload digest. The key manager loads only protected Ed25519 public keys and
never handles guest private signing material. Evidence:
`evidence/2026-09-15-virtualization-guest-attestation-keyring.md`.

Latest process-tree identity addendum: ProcessSupervisor now rejects a
descendant PID whose start-time changes between observations, marks native
observation failed, and stops descendant signalling instead of targeting a
replacement process. The deterministic PID-reuse regression passes; unresolved
work remains `UNKNOWN`; the full real-sandbox regression now passes 466/467
with one explicit opt-in skip. Evidence:
`evidence/2026-09-14-process-pid-reuse.md`.

Latest Keychain ACL addendum: the macOS credential boundary now targets the
file-based Keychain model required for launchd daemons. Provisioning accepts an
explicit canonical protected Broker executable and creates a `SecAccess` ACL
bound to its trusted-application requirement; native readback checks that ACL
before touching secret bytes. Native search rejects duplicate service/account
identities, and retirement requires the exact 32-byte value plus a bound item
reference. A real physical-host run provisioned a random item, verified
`file-based-acl` metadata, rejected a different executable identity, and
retired the item; focused credential/native tests pass 16/16. The previous
data-protection `SecAccessControl` attempt correctly failed with missing
entitlement on the unsigned development host and is not used as a daemon
fallback. Production Developer ID/provisioning, installed executable identity,
cross-process rotation, and final ADR acceptance remain open. Evidence:
`evidence/2026-09-14-keychain-acl.md`.

Latest production-signature addendum: Broker and Edge LaunchAgent install plans
now default to a strict `developer-id` signature policy requiring the exact
component identifier, Developer ID Team Identifier, and CDHash before any plan
can render launchd mutation actions. An explicit `development-ad-hoc` mode is
limited to zero-capability temporary fixtures. The focused install-plan suite
passes 21/21; no Developer ID artifact or persistent service was available on
the host. Evidence: `evidence/2026-09-14-production-signature-gate.md`.

Latest task credential-proof addendum: `TaskIsolationProof` now binds an
explicit credential-isolation statement to the selected `sandbox-exec` or
virtualization mechanism. The host sandbox proof names empty inherited
environment plus secret-zone denial; a future guest proof names no host
credentials. Mechanism mismatch fails closed before dispatch. Focused
runner/sandbox tests pass 18/21 with three explicit Darwin skips. Evidence:
`evidence/2026-09-14-task-credential-isolation-proof.md`.

Latest persistence operations addendum: `PERSISTENCE_CUTOVER.md` defines the
forward migration, encrypted-backup restore, authority freeze, UNKNOWN-job
handling, rollback, and final readback order without inventing an installer or
in-place down-migration. This is a host/operator procedure; production service
cutover and external audit anchoring remain open.

Latest process-identity exit-window addendum: `ProcessSupervisor` now keeps
the bounded 100ms native PID/start-time retry alive even when a short-lived
child closes first, without inventing an identity or registering unowned work.
Five consecutive real Broker task/crash runs passed 2/2; the full regression
passes 457/458 with one explicit host-boundary/opt-in skip. Evidence:
`evidence/2026-09-14-process-identity-exit-window.md`.

Latest Virtualization.framework candidate addendum: the active Darwin 26.2
SDK exposes Virtualization.framework headers/modules, and the checked-in native
Objective-C probe links the framework, reports host support, and constructs an
intentionally invalid guest-less `VZVirtualMachineConfiguration`; Xcode is
absent, Swift compiler/SDK versions do not match, and no VM image or guest boot
was attempted. A disabled-by-default
`VirtualizationTaskRunner` seam now requires an externally reviewed guest
image SHA-256/runtime identity, a native-adapter executor, and a matching
identity recheck immediately before dispatch; missing or changed identity
fails closed, and adapter failures remain retryable `UNKNOWN_OUTCOME`. New
proof-validation, target-swap, and adapter-failure tests pass 8/8; the full
real-sandbox regression passes 463/464 with one explicit host-boundary/opt-in
skip. This is SDK and
boundary evidence only, not VM isolation or `mac_task_run` enablement.
Evidence: `evidence/2026-09-14-virtualization-framework-sdk.md`.

Latest startup-authority addendum: `ProcessSupervisor` rechecks close and
cancellation authority after startup ownership sampling and before active-run
registration. A real `/bin/sleep` closes this window by invoking `close()` from
the startup callback; the child is drained, `CANCELLED` is returned, and no
active capacity remains. Focused process-supervisor tests pass 17/17; the full
real-sandbox suite passes 454/455 with one explicit host-boundary/opt-in skip.
Missing or failed native process-tree observation now returns unresolved
cleanup rather than inferring detached descendants are gone.
Evidence: `evidence/2026-09-14-process-supervisor-startup-authority.md`.

Latest process-identity startup addendum: native PID/start-time capture now
uses a bounded 100ms retry window for transient process-table visibility after
spawn, including short-lived children that exit while the table is settling,
without synthesizing identities or weakening fail-closed cleanup. The
focused process-supervisor/sandbox suite passes 29/29, and two consecutive full
real-sandbox runs each pass 452/453 with one explicit host-boundary/opt-in skip.
Evidence: `evidence/2026-09-14-process-identity-startup-retry.md`.

Latest task-crash mapping addendum: `SandboxExecTaskRunner` maps an observed
`SIGKILL`/signal execution failure to `UNKNOWN_OUTCOME` with unknown
verification, preserving a Broker Job as unresolved when a writes-local task
may have partially changed state before crashing. A real Broker integration
confirms the Request and Job remain unresolved. Focused
Broker/process-supervisor/sandbox/task-runner tests pass 106/106; the full
real-sandbox suite passes 453/454 with one explicit host-boundary/opt-in skip.
Explicit timeout, cancellation, and output-limit classes remain distinct. Evidence:
`evidence/2026-09-14-task-crash-unknown.md`.

Latest process-crash addendum: `ProcessSupervisor` treats a non-null child
termination signal as an abnormal exit, so a real self-`SIGKILL` returns
`EXECUTION_FAILED` rather than `SUCCEEDED` even when `exitCode` is null.
Focused process-supervisor tests pass 16/16; the full real-sandbox suite passes
451/452 with one explicit host-boundary/opt-in skip. This prevents false-success
readback but does not provide mutation actor attribution or production sandbox
evidence. Evidence:
`evidence/2026-09-14-process-supervisor-crash-attribution.md`.

Latest real Broker network addendum: an opt-in Darwin integration sends a
signed `mac_task_run` request through a profile-owned loopback TCP allowlist.
The Broker fixes `/usr/bin/curl`, URL, empty environment, and no extra args;
the experimental sandbox reaches only the selected local fixture and returns
verified readback. Focused Broker tests pass 72/72, and the full
`MOPS_REAL_SANDBOX=1 npm test` suite passes 449/450 with one explicit
host-boundary/opt-in skip. Evidence:
`evidence/2026-09-14-real-broker-task-network.md`.

Latest task-volume identity addendum: the experimental task runner reads each
authorized filesystem root's native volume identity twice before launch, again
at process start, and after completion. A changed canonical root or volume ID
fails closed with `POLICY_DENIED` instead of publishing the child result.
Focused TaskProfile/runner/sandbox tests pass 20/20, and the real-sandbox suite
passes 449/450 with one explicit host-boundary/opt-in skip. This catches
remount or target replacement at the Broker execution boundary but does not
yet provide a kernel-held mount namespace or prevent a swap during child
syscalls. Evidence:
`evidence/2026-09-14-task-volume-identity.md`.

Latest startup-abort addendum: `ProcessSupervisor` now force-terminates a
spawned detached process group when startup ownership persistence fails, waits
for the native root and tracked descendants to drain, and returns retryable
`UNKNOWN_OUTCOME` if bounded cleanup cannot be proved. A real Darwin
`/bin/sleep` callback-failure test confirms the PID disappears and capacity is
released; focused process-supervisor/sandbox tests pass 27/27 and the full
real-sandbox suite passes 450/451 with one explicit host-boundary/opt-in skip.
This closes the process-start volume-identity failure path but does not select a
production sandbox or prove in-syscall remount and credential isolation.
Evidence: `evidence/2026-09-14-process-supervisor-startup-abort.md`.

Latest task credential-policy addendum: versioned TaskProfiles now carry an
explicit `credentialPolicy`, and the only supported value is `none`. Registry
resolution, sandbox profile rendering, and isolation-proof admission all fail
closed on any future credential-bearing value, while process environments stay
explicit and allowlisted. Focused task-profile/runner/sandbox tests pass 17/17;
the current real-sandbox suite remains 445/446 with one explicit skip. This is
an enforceable Broker policy boundary, not proof of real credential-store
contents or production sandbox selection. Evidence:
`evidence/2026-09-14-task-credential-policy.md`.

Latest real process-kill-switch addendum: an opt-in Darwin Broker integration
flips the durable `process` kill switch while a real sandboxed task is active.
The control callback observes the switch, the ProcessSupervisor drains the
detached group, and Broker returns `CANCELLED` with an `unknown` Job. The full
`MOPS_REAL_SANDBOX=1 npm test` suite passes 445/446 with one explicit
host-boundary/opt-in skip; focused Broker tests pass 71/71. Evidence:
`evidence/2026-09-14-real-broker-task-kill-switch.md`.

Latest real active-revocation addendum: an opt-in Darwin Broker integration
revokes the session while a real sandboxed `/bin/sleep` task is running. The
ProcessSupervisor observes the authority loss, drains the detached process
group, returns `CANCELLED`, and the Broker keeps the Job `unknown` rather than
publishing success. The run records decision/intent/completion audit events.
The full `MOPS_REAL_SANDBOX=1 npm test` suite passes 444/445 with one explicit
host-boundary/opt-in skip; focused Broker tests pass 70/70. Evidence:
`evidence/2026-09-14-real-broker-task-revocation.md`.

Latest real Edge-revocation addendum: an opt-in Darwin Broker integration
revokes the authenticated Edge identity while a real sandboxed `/bin/sleep`
task is running. The active authority check observes the revocation,
ProcessSupervisor drains the detached process group, and Broker returns
`CANCELLED` while keeping the Job `unknown`; no late success is published.
The focused integration passes 1/1. Evidence:
`evidence/2026-09-14-real-broker-task-edge-revocation.md`.

Latest real Broker task-path addendum: an opt-in Darwin integration now
exercises the signed `mac_task_run` request through Broker policy admission,
single-use approval, Job creation, `SandboxExecTaskRunner`, and verified
completion/readback. `MOPS_REAL_SANDBOX=1 npm test` passes 443/444 with one
explicit host-boundary/opt-in skip; the focused Broker suite passes 69/69. The
default policy and production task capability remain disabled while MOP-086
still lacks the required credential, remount, crash-attribution, and
production-boundary evidence. Evidence:
`evidence/2026-09-14-real-broker-task-path.md`.

Latest process-supervisor lifecycle addendum: active runs are now registered
before the first ownership observation. A synchronous persistence failure can
therefore terminate and remove its run without leaving a close-time ghost
entry. The focused Darwin process-supervisor suite passes 14/14, including
capacity release and close idempotency. Evidence:
`evidence/2026-09-14-process-supervisor-registration.md`.

Latest bounded-Git-log addendum: `mac_git_log` now preserves complete commit
records from a supervisor-confirmed output prefix, marks the result truncated,
and rejects output-limit reports without observed termination as retryable
`UNKNOWN_OUTCOME`. Focused Git tests pass 17/17. Evidence:
`evidence/2026-09-14-git-log-output-budget.md`.

Latest bounded-log addendum: `mac_log_tail` now preserves a safe, redacted
prefix when the Broker-owned process supervisor reaches its fixed 512 KiB
output cap. The adapter exposes `truncated: true` and an explicit warning only
after process termination has been observed; an unresolved supervisor outcome
still fails closed as `UNKNOWN_OUTCOME`. Focused log tests pass 5/5, and the
latest Darwin real-sandbox suite passes 442/442 with one explicit skip.
Evidence: `evidence/2026-09-14-log-output-budget.md`.

Latest bounded-write addendum: `mac_apply_patch` is now implemented behind a
disabled-by-default `mac.files.write` + `mac.project.write` policy gate. The
Broker owns a textual patch parser with project-relative path checks, fixed
file/count/byte limits, secret-content denial, expected-base hashing,
descriptor-relative atomic writes, identity preconditions, rollback, and
conservative UNKNOWN outcomes. The worker protocol, Broker Job lifecycle,
approval/audit binding, and readback result validation are wired end to end;
focused Broker and filesystem tests pass. Evidence:
`evidence/2026-09-14-bounded-patch.md`. Contract enablement, remount and
crash attribution evidence, and production release gates remain open.

## Historical foundation situation

Latest transport addendum: commit `18e9103` adds a Darwin-only cross-process
HTTPS smoke. A separately spawned Edge process loads the compiled Edge package,
protected authentication key, contracts, TLS material, and local JWT verifier;
the parent native Broker binds the child by exact UID/GID and PID/start-time.
The official MCP client completes version negotiation and `mac_health`, while
the Broker audit ledger excludes the bearer token. This extends the earlier
same-process HTTPS/native-UDS evidence but remains a temporary process fixture;
launchd installation/readback, Developer ID/notarization, remote OAuth/JWKS,
and production key rotation remain open. Evidence:
`evidence/2026-09-14-separate-edge-process.md`.

Latest packaging-shape addendum: commit `576038e` adds a reviewable
`com.mac-operator.edge.plist.in` to the macOS packaging boundary alongside the
Broker template. The
documented order is Edge launchd identity/readback first, Broker startup second,
and reverse order for authority-disabled uninstall. A template regression test
keeps both agents free of shell, environment, user, and privileged launchd
fields. This is a packaging artifact and static boundary check; it does not
claim persistent installation, signing provenance, or remote deployment.

Latest packaged-service host addendum: the opt-in Darwin smoke now copies the
compiled Edge/Broker packages and runtime dependencies into an isolated
temporary root, bootstraps the real Edge LaunchAgent before Broker, verifies
the exact launchd argument vectors, Edge TLS listener, native/status socket
ownership and mode, HMAC Broker status, native PID identity, and empty
capability readback, then bootouts both labels and verifies absence. The smoke
is gated by `MOPS_REAL_INSTALL=1` and refuses to run when either fixed label is
already loaded. This is temporary host evidence, not production signing or
persistent installation. Evidence:
`evidence/2026-09-14-packaged-edge-broker-launchd.md`.

Latest component-plan addendum: the packaging boundary now exposes separate
`buildMacOsEdgeInstallPlan` and `buildMacOsInstallPlan` contracts. Edge plans
bind the exact Edge label and expected listener, while Edge readback is
composed from independently sampled launchd, PID/start-time, plist, signature,
and process-owned listener sources; Broker plans retain their native transport
and capability checks. Both host-only executors require exact operation
confirmation and existing-service preconditions before atomic plist mutation,
and Edge has no Broker-status fallback. Focused and full tests cover listener
substitution, target swaps, and pre-confirmation rejection. Production signed
artifacts, unattended installer authorization, and upgrade/rollback evidence
remain open.

Latest repository-quality addendum: the current change adds `npm run lint`, a
dependency-free checker over the tracked source/document surface for CRLF,
trailing whitespace, missing final newlines, and non-regular tracked inputs.
CI runs it before typecheck and test; it does not execute repository scripts or
inspect ignored build artifacts. Local style, typecheck, contract, audit, and
full-test checks pass; first remote CI execution remains unverified.

Latest real-sandbox addendum: `MOPS_REAL_SANDBOX=1 npm test` passed 430/430
with one explicit non-sandbox skip on the current Darwin arm64 host. The three
real sandbox runner checks exercised environment/credential-surface denial,
single-process fork/setsid and external-network denial, selected loopback
allowlisting, and active process-group cancellation. This strengthens host
evidence but does not select deprecated `sandbox-exec`; credential contents,
post-snapshot descendants, remounts, and production task enablement remain
open. Evidence: `evidence/2026-09-14-real-sandbox-regression.md`.

Latest isolation-proof hardening: `TaskIsolationProof` now binds an explicit
`sandboxMechanism` (`sandbox-exec` for the experimental runner) in addition to
the profile and process-tree policy. Validation rejects unknown mechanisms, so
future App Sandbox or Virtualization evidence cannot be reused accidentally by
the deprecated runner. The `TaskRunner` also declares its host mechanism, and
Broker admission/dispatch reject missing or mismatched declarations before
approval consumption or process launch. The runner remains opt-in and
unavailable by default.

Current committed implementation baseline: install-plan raw-readback hardening.

The current install-plan readback hardening adds a raw-source observer boundary:
`executeMacOsInstallPlan` no longer accepts a caller-preassembled final
`MacOsInstallReadback`. A production-shaped host observer reads bounded
launchd/codesign data, native PID/start-time identity, descriptor-backed plist
identity, and a Broker-owned status source; collection waits through transient
`launching`, double-reads mutable identities, and composes the final readback
inside the executor. A physical-Mac temporary package smoke starts the real
zero-capability Broker assembly under LaunchAgent, verifies running readback,
and completes exact uninstall. Ad-hoc signing, production status-channel
binding, Developer ID/notarization, remote Edge, upgrade/rollback, and helper
installation remain open. Evidence:
`evidence/2026-09-14-live-install-plan.md`.

The latest privileged-helper host-adapter addendum is `a3d7765`: the
production-shaped observer now wires bounded `launchctl print`, native
PID/start-time capture, descriptor-backed plist readback, and strict bounded
`codesign` verification/details parsing. Helper runtime metadata remains an
explicit helper-owned source; no root service is installed. The full suite
passes 397 tests (394 passed, 3 opt-in sandbox tests skipped). Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

The latest privileged-helper observer addendum is `30b69df`: the host-only
observer reads launchd, PID/start-time, and plist identities twice and rejects
service/process/target replacement during collection before composing helper
readback. The injected observer fixture passes stable success and PID-swap
failure cases; no root service is installed. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

The latest privileged-helper executor addendum is `56ab0ca`: the host-only
lifecycle executor now accepts only raw readback sources and invokes
`composePrivilegedHelperPackageReadback` internally. A caller cannot bypass
independent launchd/process/plist/signature checks by supplying a preassembled
package readback. Root-owned installation and live LaunchDaemon evidence remain
open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

The latest privileged-helper source-composition addendum is `1405b99`:
`composePrivilegedHelperPackageReadback` accepts only independently observed
launchd, native process, plist, helper-runtime, and code-signature sources. It
requires the exact `system/com.mac-operator.privileged-helper` service ID,
LaunchDaemon type, running state, PID, native argv, plist path, and
process-identity binding before constructing the final readback. Caller-built
plan fields are not treated as raw launchd evidence. Real root installation
and live LaunchDaemon evidence remain open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

The latest privileged-helper plist addendum is `d3efae1`: final helper
readback now requires the exact root-domain plist path, rendered byte count,
SHA-256, and descriptor device/inode identity. The host-only reader uses the
Broker filesystem inspector with no caller-supplied path or inspector, and
tampered/truncated content fails closed. Root-owned installation and live
LaunchDaemon readback remain open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

The latest privileged-helper identity addendum is `cc103a7`: an installed
helper readback must now provide a positive launchd PID plus a matching native
PID/start-time identity. Missing, null, reused, or zero start-time identities
fail closed before helper readiness is reported. This remains a non-installing
boundary; root-owned launchd installation and final helper evidence remain
open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

The latest privileged-helper readback addendum is `8fd5814`: the root-domain
LaunchDaemon readback now carries and exactly matches the planned
`ProgramArguments` array, so an otherwise matching helper cannot substitute a
different executable argument vector. The negative readback test rejects an
attacker-supplied extra argument. This remains a non-installing boundary; real
root-owned launchd installation and final helper readback remain open.
Evidence: `evidence/2026-09-13-privileged-helper-readback-arguments.md`.

The latest exact-arguments readback addendum is `9d90138`: bounded launchd
readback now parses an optional `arguments` block, and Broker installation
composition requires the exact planned Node binary plus JavaScript entrypoint.
Missing, malformed, oversized, incomplete, or substituted arguments fail
closed, while generic system-service readback remains compatible when launchd
omits arguments. The final plist identity/digest check remains in force. This
is still a non-installing boundary; real LaunchAgent bootstrap and final host
evidence remain open. Evidence:
`evidence/2026-09-13-installed-readback-identity.md`.

The latest final-plist-readback addendum is `70ca1e9`: the installed-service
readback now requires a descriptor-backed plist path, device/inode identity,
byte count, and SHA-256 matching the exact rendered plan. The protected
filesystem reader rejects truncation, target changes, and tampered content,
including macOS `/var` to `/private/var` canonicalization. This remains a
non-installing boundary; real LaunchAgent bootstrap and final host evidence
remain open. Evidence:
`evidence/2026-09-13-installed-readback-identity.md`.

The latest verified-launchd-readback addendum is `4cb4e1a`: the installer now
has a composition function that binds the bounded `launchctl print` service ID,
per-user domain, LaunchAgent type, running state, PID, program, and plist path
to the same native PID/start-time identity before validating Broker metadata and
code-signature readback. The composition layer never installs or bootstraps a
service; real LaunchAgent installation and final host readback remain open.
Evidence: `evidence/2026-09-13-installed-readback-identity.md`.

The latest installer-readback addendum is `6da24f6`: post-bootstrap Broker
readback now requires a positive launchd PID bound to the same native Darwin
PID/start-time identity. Missing, malformed, mismatched, or non-positive
process identities fail closed before install/upgrade/rollback readiness is
reported. This strengthens the planned installer boundary but does not claim a
real LaunchAgent installation or bootstrap; that host evidence remains open.
Evidence: `evidence/2026-09-13-installed-readback-identity.md`.

The latest Broker startup-serialization addendum is `0c34c65`: packaged
service startup now holds an owner-only runtime-root instance lock containing
the exact PID/start-time identity before socket preflight, BrokerStore open, or
restart recovery. Duplicate live owners are rejected; stale locks are
reclaimed only after exact identity observation proves the owner is gone, and
observer uncertainty or target replacement fails closed. Normal and failed
startup cleanup paths release the lock after Broker/store disposal. The default
suite passes 394 tests (391 passed, 3 opt-in sandbox tests skipped), and
`MOPS_REAL_SANDBOX=1 npm test` passes 394/394. Launchd installation/bootstrap,
non-cooperating-process kernel locking, and physical crash/remount evidence
remain open. Evidence:
`evidence/2026-09-13-service-instance-lock.md`.

The latest IPC ownership-hardening addendum is `44cae6a`: all local Unix IPC
servers now probe existing socket paths before stale cleanup, bind close to a
recorded device/inode identity, and use a temporary symlink barrier around
generic Node listener shutdown. Broker service assembly performs the active
socket preflight before opening the Job Ledger or reconciling restart-unknown
work. Active-listener refusal, startup preflight, replacement-listener close
fencing, native IPC, and authenticated operator-channel tests pass; the
default suite passes 390 tests (387 passed, 3 opt-in sandbox tests skipped),
and `MOPS_REAL_SANDBOX=1 npm test` passes 390/390. This does not prove
installed launchd singleton enforcement, a kernel lock against arbitrary
non-cooperating processes, or physical crash/remount behavior. Evidence:
`evidence/2026-09-13-ipc-socket-ownership.md`.

The latest Broker startup-recovery wiring addendum is `9c96605`: the packaged
service assembly now reconciles restart-unknown task processes and write
artifacts before native IPC runtime startup, so no listener is exposed while
the bounded recovery pass is pending. Failed assembly and disposal-before-
start paths close Broker-owned resources before key and store disposal. The
default suite remains 387 tests (384 passed, 3 opt-in sandbox tests skipped),
and the native service-startup boundary remains covered on the supported Mac
profile. This does not prove installed launchd singleton enforcement,
stale-socket ownership fencing, post-snapshot descendant cleanup, credential
isolation, or production task-runner enablement. Evidence:
`evidence/2026-09-13-startup-recovery-wiring.md`.

The latest Broker restart-recovery addendum is `a20fed7`: task Jobs now retain
bounded non-secret PID/process-group/start-time identities for the root and
observed descendants after process start. The host-startup hook
`reconcileRestartedTaskProcesses()` selects only restart-reconciled `UNKNOWN`
Jobs. A new Broker verifies exact Darwin identities before terminating the
process tree; PID/start-time substitution is rejected, observed detached
descendants can be recovered after root exit, an empty post-exit snapshot stays
unresolved rather than claiming absence, recovery is audited, and the Job
never becomes success. The cross-Broker real-process fixture and process-tree
fail-closed fixtures pass, the default suite passes 387 tests (384 passed, 3
opt-in sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes
387/387. This proves controlled
restart recovery for observed identities, not recovery of descendants created
after the last snapshot, post-snapshot `setsid` resistance, credential
isolation, or production task-runner enablement. Evidence:
`evidence/2026-09-13-task-process-recovery.md`.

The latest child-process environment addendum is `e9d8570`: a shared
environment-key policy rejects secret-shaped, interpreter-loader, command
resolution, temporary-directory, and Git/Docker configuration injection keys
for task profiles. The lower-level Supervisor permits only the exact fixed
Git/Docker adapter keys, preserving those adapters without allowing arbitrary
`GIT_*` or `DOCKER_*` names. Negative tests cover `PATH` and `NODE_OPTIONS`,
and the full real-Mac suite remains 387/387. This closes environment
construction and injection control, not real Keychain/credential-content
isolation or production task-runner enablement. Evidence:
`evidence/2026-09-13-process-environment-boundary.md`.

The latest Broker OS-process ownership addendum is `1a8b0cc`: default
launchd, log, Git, Docker, app, and UI adapters now receive one Broker-owned
`ProcessSupervisor` with a union of explicit non-secret environment keys and a
bounded shared concurrency limit. `Broker.close()` drains this supervisor in
addition to worker executors and the task runner. The integration close test
passes; the opt-in host regression passes 381/381. This closes live Broker
shutdown ownership for these adapter processes, not ownership after a crashed
Broker or evidence for production task-runner enablement. Evidence:
`evidence/2026-09-13-broker-process-ownership.md`.

The latest OS-process lifecycle addendum is `889ccdf`: `ProcessSupervisor`
now owns an explicit close boundary that stops new admissions, cancels every
active process group, waits for tracked process-tree drain, and preserves
`UNKNOWN_OUTCOME` when termination cannot be observed. `SandboxExecTaskRunner`
forwards that boundary and `Broker.close()` drains it after transport shutdown.
The default task runner remains disabled, and the `owned_group` profile remains
unavailable. The focused close tests pass; the default suite passes 381 tests
(378 passed, 3 opt-in sandbox tests skipped), while
`MOPS_REAL_SANDBOX=1 npm test` passes 381/381. This proves graceful shutdown of
live Broker-owned OS task processes, not ownership after a crashed Broker,
post-snapshot `setsid` escape resistance, credential isolation, or production
task-runner enablement. Evidence:
`evidence/2026-09-13-process-supervisor-close.md`.

The latest cross-Broker stale-completion addendum is `f2ce163`: an actual
`Broker.handle` write is held in `running`, a second `BrokerStore` reopen
reconciles it to `UNKNOWN`, and the prior Broker's delayed worker result is
rejected rather than published as success. The restarted Broker reads the Job
as `UNKNOWN`. Focused Broker tests pass 64/64; the full suite passes 378 tests
(375 passed, 3 opt-in real-sandbox tests skipped), and
`MOPS_REAL_SANDBOX=1 npm test` passes 378/378. This proves persisted Job
lease/revision fencing across BrokerStore reopen, not OS-process ownership or
proof that a crashed Broker's old worker has exited. Evidence:
`evidence/2026-09-13-stale-broker-completion.md`.

The latest Broker worker-lifecycle addendum is `84f4991`: `BoundedWorkerExecutor`
now owns its active Worker set, rejects new work after close, terminates and
waits for owned workers, and releases capacity from the Worker exit event.
`WorkerFilesystemExecutor` and `WorkerProcessExecutor` expose that close
boundary; `Broker.close()` fences new requests and active completion checks;
`LocalBrokerRuntime` closes transport channels before Broker resources. The
focused lifecycle tests pass, and the real-Mac full suite passes 377/377.
This proves graceful in-process worker drain, not OS-process ownership after a
crashed Broker or complete restart fencing. Evidence:
`evidence/2026-09-13-broker-worker-shutdown.md`.

The latest worker-crash addendum is `61b0865`: a test-only filesystem worker
performs a real atomic write and then exits without returning a result. The
Broker maps the abrupt worker exit to `EXECUTION_FAILED`, preserves the Job as
`UNKNOWN`, and `mac_job_status` reports `matches / remains_unknown`; a separate
executor test proves the capacity slot is released only after the worker exits
and the next request can run. Production construction remains fixed to
`filesystem-worker.js`. This proves worker-thread crash ambiguity and capacity
recovery, not Broker-process restart fencing or OS-process ownership. Evidence:
`evidence/2026-09-13-worker-crash-unknown.md`.

The latest sandbox hostile-descendant addendum is `01a26ba`: the opt-in
real-Mac `single_process` profile runs a Broker-resolved `/usr/bin/perl`
fixture that attempts `fork()` followed by `setsid()` and a marker write. The
host returns `fork-denied` with a non-success result and leaves no marker in
the temporary root. The focused sandbox suite passes 8/8; the complete
`MOPS_REAL_SANDBOX=1 npm test` regression passes 373/373. This strengthens
no-fork evidence only; owned-group enforcement, post-snapshot session escape,
crash/restart cleanup, credential contents, persistence, and production task
runner enablement remain open. Evidence:
`evidence/2026-09-13-sandbox-hostile-descendant.md`.

The latest Broker real-worker post-rename addendum is `42268d2`: a controlled
test-only worker URL and fault native adapter drive a real descriptor-relative
write through `WorkerFilesystemExecutor`, inject `ENOSPC` after rename before
parent `fsync`, and verify the target is committed while the worker fails.
Broker preserves the mutation Job as `UNKNOWN`; `mac_job_status` reads
`matches / remains_unknown`. The production default worker/native paths remain
fixed. Focused Broker tests pass 62/62; the full suite passes 372 tests (370
passed, 2 opt-in real-sandbox tests skipped). `MOPS_REAL_SANDBOX=1 npm test`
passes 372/372. Physical disk-full, remount, kernel-blocked I/O, and
Broker-process restart fencing remain open. Evidence:
`evidence/2026-09-13-broker-worker-post-rename.md`.

The latest Broker real-worker write-failure addendum is `2371eba`: a real
`WorkerFilesystemExecutor` fails to create a temporary file under a
read-only parent after policy authorization and plan capture. Broker returns a
stable failure, persists the mutation Job as `UNKNOWN`, leaves the target
absent, and `mac_job_status` reads `unavailable / remains_unknown`. Focused
Broker tests pass 61/61; the full suite passes 371 tests (369 passed, 2
opt-in real-sandbox tests skipped). `MOPS_REAL_SANDBOX=1 npm test` passes
371/371. Post-rename failure through the real worker, physical disk-full,
kernel-blocked I/O, Broker-process restart fencing, and remount evidence remain open.
Evidence: `evidence/2026-09-13-broker-worker-write-failure.md`.

The latest current-revision sandbox readback is `4d18b31`: the opt-in
`SandboxExecTaskRunner` smoke passes 7/7 on the Mac mini M4, and the complete
`MOPS_REAL_SANDBOX=1 npm test` regression passes 370/370. The run remains
temporary-fixture evidence only; credential contents, hostile descendants,
crash/restart cleanup, persistence, Docker/privilege isolation, external
allowlisted networking, and remount behavior remain unproven. The default task
runner and `mac_task_run` remain disabled. Evidence:
`evidence/2026-09-13-sandbox-profile-rerun.md`.

The latest macOS volume-inventory addendum is `92137e2`: read-only `diskutil
list`, `mount`, `/Volumes`, and `df -P` readback shows only the internal APFS
layout and the system `Macintosh HD -> /` alias; no removable, network, or
secondary user volume is mounted for a remount exercise. No mount, unmount,
erase, repartition, or write operation was performed. Physical/removable
remount evidence remains open because the required disposable target is absent.
Evidence: `evidence/2026-09-13-volume-inventory.md`.

The latest atomic-write post-commit-error addendum is `93eeaf8`: the
fault-test-only native module injects `ENOSPC` after atomic rename and before
parent-directory `fsync`. The target contains the new bytes, the temporary
artifact is absent, and the call fails non-zero, modelling the ambiguous
post-commit window that must remain `UNKNOWN`. Focused filesystem tests pass
31/31; the full suite passes 370 tests (368 passed, 2 opt-in real-sandbox
tests skipped). `MOPS_REAL_SANDBOX=1 npm test` passes 370/370. Physical
disk-full, remount, kernel-blocked I/O, and restart evidence remain open.
Evidence: `evidence/2026-09-13-write-post-commit-error.md`.

The latest atomic-write storage-error addendum is `0ac3e15`: the fault-test
native module can deterministically inject `ENOSPC` at temporary-file write and
`fsync` boundaries. Create and replace fixtures fail non-zero, preserve the
prior target state, and remove the exact temporary artifact; the production
native module does not expose the injection hook. Focused filesystem tests pass
31/31; the full suite passes 370 tests (368 passed, 2 opt-in real-sandbox
tests skipped). `MOPS_REAL_SANDBOX=1 npm test` has the same two
environment-gated skips. This is error-path evidence, not physical disk-full,
remount, kernel-blocked I/O, or restart-recovery evidence. Evidence:
`evidence/2026-09-13-write-storage-error.md`.

The latest filesystem-worker concurrency addendum is `df4ba85`: a real
`WorkerFilesystemExecutor` fixture authorizes two independent roots, performs
a bounded multi-root search, rejects an overlapping request at the fixed
concurrency cap, and verifies capacity recovery after worker exit. A separate
worker-executor test proves active cancellation returns `CANCELLED` before the
slot is released and that a later request succeeds only after termination.
Focused filesystem/worker tests pass 36/36; the full suite passes 369 tests
(367 passed, 2 opt-in real-sandbox tests skipped). `MOPS_REAL_SANDBOX=1 npm
test` has the same two environment-gated skips. Production-scale exhaustion,
kernel-blocked I/O interruption, restart recovery, and process isolation
remain open. Evidence:
`evidence/2026-09-13-filesystem-worker-concurrency.md`.

The latest filesystem pressure-budget addendum is `9d6d6b0`: a bounded fixture
creates 600 temporary files and verifies 500-entry listing pagination,
128-entry tree truncation, 100-result metadata/text search truncation, and
oversized argument rejection. Focused filesystem tests pass 30/30; the full
suite passes 367 tests (365 passed, 2 opt-in real-sandbox tests skipped), and
`MOPS_REAL_SANDBOX=1 npm test` passes 367/367. Evidence:
`evidence/2026-09-13-filesystem-pressure-budgets.md`.

The latest character/block-device addendum is `8fbd148`: the real-host
negative fixture rejects `/dev/null`, `/dev/tty`, `/dev/random`, and the
available `/dev/disk0` block device at the local-volume boundary without
reading device bytes. Focused filesystem tests remain 29/29; the full suite
passes 366 tests (364 passed, 2 opt-in real-sandbox tests skipped), and
`MOPS_REAL_SANDBOX=1 npm test` passes 366/366. Evidence:
`evidence/2026-09-13-character-block-device-boundary.md`.

The latest special-file hardening addendum is `7a136ef`: native metadata,
content-read, and hash opens use `O_NONBLOCK`, so an untrusted FIFO cannot
stall the Broker; FIFO metadata is `other`, generic content/hash/write fail
closed, and `/dev/null`/`/dev` volume crossings are denied. Focused filesystem
tests pass 29/29; the full suite passes 366 tests (364 passed, 2 opt-in
real-sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes 366/366.
Evidence: `evidence/2026-09-13-special-file-hardening.md`.

The latest special-file boundary addendum is `cd74420`: a disposable
Unix-domain socket is returned only as bounded `other` metadata and generic
content-read, hash, and atomic-write attempts fail closed. Focused filesystem
tests pass 28/28; the full suite passes 365 tests (363 passed, 2 opt-in
real-sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes 365/365.
FIFO/device/pseudo-filesystem coverage remains open and no production adapter
was enabled. Evidence:
`evidence/2026-09-13-special-file-boundary.md`.

The latest filesystem volume-identity addendum is `1807ebc`: every
`FilesystemPathPlan` now binds the native canonical root and volume identity at
authorization, checks it before and after metadata/read/hash/list/write/unlink
operations, and the native adapter compares target/parent `f_fsid` and
filesystem type in addition to `st_dev`. Focused filesystem/native tests pass
33/33; the full suite passes 364 tests (362 passed, 2 opt-in real-sandbox tests
skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes 364/364. No volume was
unmounted or mounted and no capability was enabled. Evidence:
`evidence/2026-09-13-filesystem-volume-identity.md`.

The latest filesystem canonicalization addendum is `a742fbc`: a temporary
adversarial fixture proves that lexical containment rejects case-altered root
aliases, while metadata search matches decomposed Unicode queries against
composed filenames using the existing NFKC/lowercase key and verifies the
native canonical return path. Focused filesystem tests pass 26/26; the full
suite passes 363 tests (361 passed, 2 opt-in real-sandbox tests skipped), and
`MOPS_REAL_SANDBOX=1 npm test` passes 363/363. No protected content, service,
policy, or capability state was changed. Evidence:
`evidence/2026-09-13-filesystem-canonicalization.md`.

The latest secret-zone/redaction addendum is `0bcd893`: Broker content policy
now denies full `.docker` state, GitHub CLI state, browser application data,
and containerized macOS Mail/Messages/Safari paths, while evidence redaction
handles `/private/var/root`, paths containing spaces, Bearer/Basic credentials,
and JWT-shaped values. Focused policy tests pass 4/4; the full suite passes 362
tests (360 passed, 2 opt-in real-sandbox tests skipped), and
`MOPS_REAL_SANDBOX=1 npm test` passes 362/362. No credential/private-data
content was opened and no capability was enabled. Evidence:
`evidence/2026-09-13-secret-zone-redaction.md`.

The latest L0/L1 host-readback addendum is `b7ea5fb`: a macOS-only,
read-only test now observes bounded system facts, interface state without
active probes or listener enumeration, redacted process metadata/current
process identity, canonical `/System/Library` metadata/list/tree output, and
depth-limited APFS volume/capacity readback with content reads disabled and
protected relative zones denied. It performs
no mutation, child launch, credential read, policy change, or service install.
The focused host test passes 1/1; the full suite passes 362 tests (360 passed,
2 opt-in real-sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes
362/362. A one-second JWT test assertion race found during the real-host run
was fixed by binding the expected expiry second to the signed token input.
Evidence: `evidence/2026-09-13-l0-l1-host-readback.md`.

The experimental sandbox boundary was rerun from source `b7ea5fb`: the
focused opt-in real-Mac smoke passes 7/7 and `MOPS_REAL_SANDBOX=1 npm test`
passes 362/362. This refresh confirms the existing partial environment,
temporary-root, selected-loopback, credential-surface, child-launch, and
cancellation observations but does not prove credential contents,
descendant/`setsid` ownership, remount/crash/restart cleanup, persistence,
Docker, or production isolation; `mac_task_run` remains blocked. Evidence:
`evidence/2026-09-13-sandbox-profile-runner.md`.

The latest governed HTTPS Edge service-entrypoint addendum is `0e8612d`:
the packaged Edge now has a fixed `service-main.js` and strict owner-only
`edge-service.json` loader. Startup binds canonical package/data/runtime roots,
protected TLS and digest-bound Edge HMAC files, the contract directory, fixed
HTTPS/OAuth/JWKS/IPC/rate-limit budgets, and a Broker gateway without accepting
MCP arguments or ambient environment authority. Listener host/port readback is
required before readiness; shutdown wipes HMAC/TLS buffers. Focused startup
tests pass 3/3, the full suite passes 361 tests (359 passed, 2 opt-in
real-sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes 361/361.
No LaunchAgent, public listener, production credential, or Keychain item was
used. Evidence: `evidence/2026-09-13-governed-edge-service-entrypoint.md`.

The latest governed service-entrypoint addendum is `8ac5fe0`: the packaged
Broker now has a fixed `service-main.js` entrypoint and strict owner-only
`broker-service.json` loader. Startup restores the exact persisted signed
Policy and Edge-key activations, checks that policy trusts the configured Edge,
captures the launchd Edge PID/start-time identity, and only then constructs the
native Broker runtime. Package/data/runtime roots and every state path are
canonical and root-bound; startup closes by wiping loaded Edge keys. Focused
startup tests pass 3/3, the full suite passes 358 tests (356 passed, 2 opt-in
real-sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes 358/358.
No live LaunchAgent state was changed. Evidence:
`evidence/2026-09-13-governed-broker-service-entrypoint.md`.

The latest packaged-process/readback addendum is `018565d`: a bounded,
read-only `/bin/launchctl print` adapter now validates service identity, state,
PID, canonical paths, type, and exit code, with a real Mac smoke against
`system/com.apple.logd`. A second native IPC smoke starts Broker and Edge as
separate package processes; the Broker captures the Edge PID/start-time before
listening, while the Edge signs and verifies a complete `mac_health` round
trip. The focused readback/IPC suite passes 11/11, the full suite passes 354
tests (352 passed, 2 opt-in real-sandbox tests skipped), and
`MOPS_REAL_SANDBOX=1 npm test` passes 354/354. This remains local evidence;
launchd installation, production signing, Keychain ACLs, and live upgrade or
rollback are not proven. Evidence:
`evidence/2026-09-13-packaged-process-and-launchd-readback.md`.

The latest native process-boundary addendum is `511f8a6`: a real separately
spawned Node Edge fixture now signs a `mac_health` request, connects across the
native Unix-domain socket, verifies the complete Broker response proof, and is
accepted only under the captured macOS PID/start-time identity. The fixture
uses an explicit `/` working directory, a minimal environment, and a temporary
owner-only key file; the peer-loss case remains covered. The focused native IPC
suite passes 7/7, the full suite passes 350 tests (348 passed, 2 opt-in
real-sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes 350/350.
This remains local process-boundary evidence: installed launchd packaging,
signed production binaries, Keychain distribution, and remote deployment are
not proven. Evidence: `evidence/2026-09-13-native-edge-process-boundary.md`.

The latest local layered Edge/Broker addendum is `1fecf5b`: a real RS256
JWT-authenticated MCP client now reaches the Broker through the signed,
peer-checked local UDS, discovers only the scope- and policy-enabled
`mac_capabilities`/`mac_health` tools, and receives a verified `mac_health`
success response. The full suite passes 350 tests (348 passed, 2 opt-in
real-sandbox tests skipped), and `MOPS_REAL_SANDBOX=1 npm test` passes 350/350
on the current host. This remains temporary local evidence; no
installed service, public endpoint, mutation, or production credential was
used. Evidence:
`evidence/2026-09-13-edge-broker-https-e2e.md`.

The latest helper package execution addendum is `eb9ee6a`: the host-only
executor now consumes the fixed lifecycle plan, defaults to the bounded
`ProcessSupervisor`, requires the real current UID to be root before any
command/filesystem/readback access, and runs operation-specific recovery when
bootstrap or final readback fails. Root-domain success remains unverified;
the default suite passes 349 tests (347 passed, 2 opt-in real-sandbox tests
skipped), and the opt-in real-Mac suite passes 349/349. Evidence:
`evidence/2026-09-13-privileged-helper-package-boundary.md`.

The latest helper lifecycle addendum is `3d5d257`: a host-only dry-run
execution contract now validates the exact existing service revision and fixes
the install/upgrade/rollback/uninstall step order, including signature
verification, bootout/bootstrap, plist action, final readback, and recovery
steps. It is a plan-only boundary; no launchctl command or root mutation is
executed. The default full suite passes 348 tests (346 passed, 2 opt-in
real-sandbox tests skipped). Evidence:
`evidence/2026-09-13-privileged-helper-package-boundary.md`.

The latest helper apply hardening is `c8dcb2c`: host-only plist mutation now
checks the real current process UID in addition to the caller-supplied root
identity, so a non-root process cannot forge `ownerUid: 0`. The rejection is
tested before any helper filesystem preflight, and the writer is pinned to the
internal root filesystem inspector rather than caller-injected state. The
default full suite passes
347 tests (345 passed, 2 opt-in real-sandbox tests skipped); the real-Mac
opt-in suite passes 347/347. Evidence:
`evidence/2026-09-13-privileged-helper-package-boundary.md`.

The latest real-Mac sandbox readback was rerun from `eb9ee6a` with
`MOPS_REAL_SANDBOX=1`: both opt-in sandbox tests passed, and the full suite
passed 349/349 with no skipped tests. The smoke remains synthetic and
disabled-by-default; it does not establish real credential/persistence
isolation, descendant/`setsid` ownership, remount safety, or a production
replacement for deprecated `sandbox-exec`. `mac_task_run` remains disabled.
Evidence: `evidence/2026-09-13-sandbox-profile-runner.md`.

The latest helper caller-boundary addendum is `7a4a788`: a real macOS
cross-process test starts a separately spawned Broker fixture, captures its
native PID/start-time identity before helper construction, proves the bound
caller reaches the helper parser, and proves a second spawned caller is
dropped before parsing. The test uses a temporary socket only; it installs no
launchd service and starts no root process. The full suite passes 346 tests
(344 passed, 2 opt-in real-sandbox tests skipped). Evidence:
`evidence/2026-09-13-privileged-helper-native-caller.md`.

The latest helper-plist apply addendum is `4afbe75`: the root-domain package
now exposes a host-only, explicitly confirmed descriptor-relative plist
apply/upgrade/rollback/uninstall primitive backed by the native filesystem
writer, exact device/inode preconditions, and restoration on failed upgrade or
uninstall. It rejects non-root callers before filesystem access and never runs
launchctl. Successful root-owned host execution remains unverified. The full
suite passes 345 tests (343 passed, 2 opt-in real-sandbox tests skipped).
Evidence: `evidence/2026-09-13-privileged-helper-package-boundary.md`.

The latest helper-key lifecycle addendum is `72a3284`: already-constructed
helper factories and IPC servers now recheck helper-key revocation, active
revision/digest identity, and validity windows before issue, parse, or
authorization. Expiry and activation replacement fence old key owners without
relying on a restart. The full suite remains 344 tests (342 passed, 2 opt-in
real-sandbox tests skipped). Evidence:
`evidence/2026-09-13-privileged-helper-key-lifecycle.md`.

The latest helper-filesystem addendum is `7f8f285`: the package boundary now
has a read-only root-owned preflight with double `lstat`, symlink/type/mode/
owner checks, device/inode stability, owner-only helper-key/plist files, and
owner-executable native helper validation. This remains preflight evidence;
descriptor-relative installation and real root-owned package readback remain
open. The full suite passes 344 tests (342 passed, 2 opt-in real-sandbox tests
skipped). Evidence: `evidence/2026-09-13-privileged-helper-package-boundary.md`.

The latest helper-signature addendum is `4bdcf94`: on the real macOS host,
the package test now builds a temporary helper bundle, runs the fixed
`/usr/bin/codesign` ad-hoc signing command, verifies the exact plan command,
and reads back `com.mac-operator.privileged-helper`. This is temporary
ad-hoc evidence only; Developer ID provenance, notarization, installation,
and root-domain readback remain open. The full suite passes 343 tests (341
passed, 2 opt-in real-sandbox tests skipped). Evidence:
`evidence/2026-09-13-privileged-helper-package-boundary.md`.

The latest helper-caller addendum is `7af182e`: helper startup can now derive
the caller from the exact per-user `gui/<uid>/com.mac-operator.broker`
LaunchAgent readback, use fixed empty-environment `launchctl print`, and bind
the returned PID to native start-time identity before constructing the helper.
Service-label smuggling and non-running readbacks fail closed. The full suite
passes 342 tests (340 passed, 2 opt-in real-sandbox tests skipped). No launchd
mutation or root process was run. Evidence:
`evidence/2026-09-13-privileged-helper-caller-identity.md`.

The latest helper-package addendum is `e0c1e17`: a separate non-executing
system LaunchDaemon plan now fixes the helper label/domain, native-only argv,
root-owned plist actions, exact helper signature identity, protected helper
root/key/socket paths, Broker peer UID/GID binding, and exact upgrade/rollback/
uninstall commands. Readback rejects an enabled adapter or any capability
advertisement. This is packaging-boundary evidence only; no launchd mutation,
root process, signing, or privileged action was performed. The full suite
passes 341 tests (339 passed, 2 opt-in real-sandbox tests skipped). Evidence:
`evidence/2026-09-13-privileged-helper-package-boundary.md`.

The latest helper-runtime addendum is `12a1ac3`: an independent helper
runtime now restores the exact active `helper_key` configuration before
constructing the separately authenticated listener, requires a native peer
process identity, rejects socket reuse with the Broker/control channels, and
owns serialized start/close rollback. The default adapter remains
fail-closed; no root process or privileged operation is started. The full
suite passes 337 tests (335 passed, 2 opt-in real-sandbox tests skipped).
Evidence: `evidence/2026-09-13-privileged-helper-runtime.md`.

The latest helper-key addendum is `d91d406`: helper factories now recheck
key-specific `helper_key` revocation at issue/authorization time, so revoking
an activated key fences already-constructed helper command paths. The full
suite remains green; no privileged operation is enabled.

The latest privileged-helper key addendum is `afe73c4`: the separately
authenticated L5 helper now has a dedicated protected file/Keychain key
configuration, `helper_key` revocation kind, digest-bound secret loading,
audited monotonic activation, exact restart restore, validity-window checks,
and defensive key disposal. The helper command factory and IPC server copy and
wipe their HMAC keys; helper construction requires an activated manager while
the adapter remains fail-closed. The full suite passes 335 tests (333 passed,
2 opt-in real-sandbox tests skipped), with 33 focused helper-key/IPC/persistence
tests passing. Caller identity packaging, root/helper separation, signed
artifacts, real adapters, and privileged host evidence remain open. Evidence:
`evidence/2026-09-13-privileged-helper-key-activation.md`.

The latest startup-assembly addendum is `a06eb81`: the launchd Edge startup
factory now restores both the active Edge key configuration and the active
Authority Control key configuration before constructing the native Broker and
separate owner-only Authority channel. The Authority channel has its own
socket, requires an explicit native peer PID/start-time identity, joins the
same fail-closed LocalBrokerRuntime lifecycle, and wipes its defensive key copy
on close. Partial startup closes the new channel and releases the source key
without misclassifying Edge failures. The full suite passes 333 tests (331
passed, 2 opt-in real-sandbox tests skipped), with six native startup tests
passing. No persistent service was installed. Evidence:
`evidence/2026-09-13-authority-runtime-assembly.md`.

The latest authority-key addendum is `f47ecc5`: owner-only Authority Control
key metadata now has an explicit versioned file/Keychain source, digest-bound
secret loading, a dedicated `authority_key` revocation kind, monotonic audited
activation, exact restart restore, validity-window enforcement, and explicit
secret disposal. The host-only uninstall assembly selects the activated key
manager before constructing the authenticated Authority Control IPC client;
raw uninstall arguments cannot supply a key. The full suite passes 332 tests
(330 passed, 2 opt-in real-sandbox tests skipped), with focused keyring, IPC,
and persistence coverage passing. Installed keychain ACLs, launchd startup,
live rotation/deletion, and final real-Mac evidence remain open. Evidence:
`evidence/2026-09-13-authority-key-activation.md`.

The latest authority-control addendum is `eeebec3`: the host-only uninstall
coordinator can now bind to the real owner-only `AuthorityControlIpcClient`
rather than a test callback. The client signs complete protocol-`0.1`
commands, authenticates complete response bodies, rejects replayed requests
through the durable server ledger, validates owner-only socket and stable
device/inode identity before and after connect, and enforces timeout,
cancellation, and response-size limits. Authenticated switch/revocation
readback is available for pre/post uninstall fencing, and the uninstall action
factory is idempotent while binding revocation to the selected Edge ID. The
full suite passes 329 tests (327 passed, 2 opt-in real-sandbox tests skipped),
with 14 focused authority/install tests passing. This remains a host-only
library boundary; protected key delivery, installed startup, live uninstall,
active-process termination, remote propagation, and final real-Mac readback
remain open. Evidence: `evidence/2026-09-13-authority-control-client.md`.

The latest compatibility addendum is `ee6d37b`: separately authenticated
privileged-helper commands now carry and validate the shared contract version;
the value is included in the complete HMAC proof and must match before replay
admission or dispatch. The helper remains disabled and no privileged action was
run. Evidence: `evidence/2026-09-13-helper-contract-version.md`.

The latest security addendum is `f24b506`: host-only uninstall coordination now
requires global kill-switch disable and selected Edge revocation through the
separately authenticated authority channel before exact-revision plist/launchd
removal, then verifies service absence and authority state again. It never
re-enables authority after a failed removal. Callback, temporary-root, and
full-regression tests pass; installed packaging, key cleanup, and live
launchd/readback evidence remain open. Evidence:
`evidence/2026-09-13-uninstall-authority-gate.md`.

The current revision also reruns the host-only macOS install-plan boundary:
10 focused tests pass for fixed LaunchAgent planning, owner-only temporary-root
preflight, signature readback, atomic plist install/upgrade/rollback/uninstall,
explicit confirmation, exact revision preconditions, and mismatch recovery.
No live LaunchAgent or installed service was touched. Evidence:
`evidence/2026-09-13-install-plan-executor.md`; live launchd, signing,
installed identity, and production rollback gates remain open.

The latest implementation addendum is `8061254`: Broker capability discovery
now returns shared protocol/contract versions and per-tool contract versions;
the versioned `mac_capabilities` schema requires those fields. The MCP Edge
fails closed unless the top-level versions match shared constants and every
enabled capability matches the local contract registry. This binds local
Broker-to-Edge capability exposure without granting Edge authority. Installed,
remote, helper, upgrade/rollback, and cross-runtime compatibility evidence
remain open. Evidence: `evidence/2026-09-13-capability-version-binding.md`.

The following paragraph records the preceding `e8112ea` baseline for evidence continuity:

The accepted documentation baseline is commit `2e389b8`; the current committed implementation baseline is `e8112ea`, which adds a separate owner-only policy signer UDS with HMAC-authenticated, replay-bound reload/rollback/revoke commands on top of the versioned owner-only policy signer metadata file, per-key public-key digests, monotonic activation and restore, local operator reload/rollback, durable audited signer revocation, bounded policy signer-key rotation, and a restart-persistent operator-command replay regression on top of the post-decision approval/intent/Job fault-injected rollback and restart fail-closed recovery to the atomic task admission boundary with target, payload, timestamp, and owner binding on the profile timeout/output-budget-enforced, active-revocation-checked, fail-closed named-task boundary on top of startup OAuth issuer/metadata consistency checks and bounded unknown-`kid` JWKS rotation evidence, HTTP-level metadata, malformed-token, scope-reduction, expiry, and post-revocation boundary checks, internal issuer-ID projection and fail-closed revocation, local certificate/key ignore rules, bounded HTTPS request, header, keep-alive, and per-socket request budgets, fail-closed HTTPS Edge configuration validation and adversarial transport-policy tests, bounded Edge contract loading with regular-file and `O_NOFOLLOW` checks, size/file-count limits, strict tool/version identifiers, canonical Docker Desktop executable resolution, bounded post-authentication Edge rate limiting, stable governed MCP Edge failure mapping, governed L2 Docker status, object inspection, and bounded container logs plus Git status, branch-list, log, and diff inspection and bounded package-manifest inspection alongside L0 log tail and launchd service status, process-detail inspection, network inspection, storage analysis, and the L1 project summary, project discovery, bounded text search, recent-file metadata, file discovery, process listing, file hashing, directory listing, and depth/entry-bounded directory trees with same-volume entry filtering. Shared contracts, a Broker core, authenticated Unix-socket transport, an authenticated MCP 2026-07-28 HTTPS Edge factory, SQLite prototype persistence, tests, and developer commands are present. No public deployment, installed service, deployment artifact, privileged helper, or production-enabled tool exists.

The implementation baseline above is superseded by `10ef33a`, which adds a fail-closed `LocalBrokerRuntime` lifecycle boundary: Broker IPC starts before separate operator channels, partial startup rolls back in reverse order, failed cleanup is retained for explicit recovery, lifecycle operations are serialized, and duplicate channel ownership is rejected. This remains an in-process library primitive; no installed launchd service or production capability is implied.

The latest implementation addendum is `87f3a72`: Edge TLS material can now be loaded only from bounded owner-only regular files opened with `O_NOFOLLOW` and checked for canonical path, ownership, permissions, and stable device/inode identity. This protects the HTTPS private key at the file boundary but does not establish remote deployment, certificate rotation, or Keychain storage.

The latest implementation addendum is `0cdb8f0`: a macOS-native Broker IPC transport now owns Unix listener creation, accept, UID/GID/PID peer lookup, and descriptor lifecycle before handing accepted descriptors to Node through the public `Socket({ fd })` API. The legacy compatibility verifier remains private-handle based; installed startup must select and package the native transport before that path can be treated as production-ready.

The latest implementation addendum is `ebe5a62`: the native peer adapter loader
now checks canonical realpath, regular-file and symlink state, bounded size,
current-user ownership, no group/other write bits, stable device/inode/size
across loading, and the required export set before returning an adapter. A
failure is treated as unavailable and fails closed. This is packaging/runtime
boundary evidence only; code signing/provenance, ABI pinning, Keychain
distribution, installed startup, and production enablement remain open.

The latest test addendum is `fa96330`: native adapter path validation now has
focused negative coverage for symlinked, writable, and non-canonical artifacts.
The validator is exercised with a canonical temporary path so the test matches
macOS `/var` to `/private/var` behavior. This strengthens local artifact
boundary evidence but does not close native signing/provenance or runtime ABI
gates.

The latest implementation addendum is `22881f9`: filesystem, process, network,
and process-tree native consumers now load through the protected peer-adapter
loader. A source boundary check finds no production direct `.node` requires,
closing the consumer-side bypass of canonical path, ownership, permission, and
load-identity checks. Native signing/provenance, ABI pinning, Keychain
distribution, installed startup, and production enablement remain open.

The latest implementation addendum is `d01cf95`: the protected native loader
binds Node's cached module to the first artifact's device, inode, size, and
SHA-256 digest, rejecting later path replacement or in-place content changes
before returning the cached adapter. This closes the loader's cache target-swap
gap; code signing/provenance, ABI pinning, Keychain distribution, installed
startup, and production enablement remain open.

The latest implementation addendum is `a447cb1`: the shared loader now
requires all 17 production native exports before any consumer receives the
module, so incomplete or capability-truncated artifacts fail closed at load
time instead of failing later during an operation. Native signing/provenance,
ABI pinning, Keychain distribution, installed startup, and production
enablement remain open.

The latest implementation addendum is `f12ab8a`: the native addon exposes its
compiled N-API version and the protected loader requires version 8 or newer,
compatible with the active Node runtime. A real built-addon readback test
passes; this narrows runtime ABI compatibility but does not prove code
signing/provenance or package trust.

The latest implementation addendum is `18a418a`: the macOS native adapter
build invokes fixed `/usr/bin/codesign --verify --strict` immediately after
compilation and fails closed if the emitted artifact cannot be verified. The
current host readback is a valid ad-hoc linker-signed arm64 module with no Team
ID; this is build-integrity evidence only and does not establish Developer ID
provenance, notarization, Keychain distribution, installed startup, or
production enablement. Evidence: `evidence/2026-09-13-native-adapter-code-signing.md`.

The latest implementation addendum is `f76e8a0`: native Broker and
compatibility IPC peer policies can bind the accepted UID/GID/PID to a captured
native `startTimeMicros`, rejecting PID reuse before socket construction or
request parsing. The stronger identity policy is explicit and preserves a
PID-only compatibility mode; installed Edge startup still must capture and
configure the intended caller identity. Evidence:
`evidence/2026-09-13-native-peer-process-identity.md`.

The latest implementation addendum is `752f73a`: the production
`createMacOsNativeBrokerRuntime` assembly rejects a PID-only peer policy before
constructing the native listener. The lower-level compatibility server remains
available for migration/tests, but the documented production assembly cannot
silently fall back to numeric-PID authorization.

The latest test addendum is `cd84e37`: a separately spawned Node Edge fixture
connects over the native UDS after the Broker captures its PID/start-time
identity. The fixture is accepted and reaches the bounded JSON handler, while
the same boundary rejects substituted identities before parsing. Full
regression is 300/302 with two opt-in sandbox tests skipped; the real sandbox
smoke is 7/7. Evidence: `evidence/2026-09-13-native-peer-process-identity.md`.

The latest lifecycle addendum is `9c48359`: the native peer server now checks
the captured PID/start-time identity before listener creation and on a bounded
unref'd monitor. If the Edge exits or the PID is replaced, the listener and
accepted sockets are closed, the socket path is removed, and the explicit
production runtime callback durably revokes that Edge in the Broker. New work
is rejected and active authority polling cannot publish a late success. A
separately spawned `/bin/sleep` fixture proves identity-loss detection and
socket removal; the Broker test proves the redacted revocation audit pair and
stable `REVOKED` response. Full regression is 302/304 with two opt-in sandbox
tests skipped; the real sandbox smoke is 7/7. This remains local lifecycle
evidence, not installed launchd restart/readback or signed caller provenance.
Evidence: `evidence/2026-09-13-native-peer-process-identity.md`.

The latest packaging addendum is `c59983e`: `executeMacOsInstallPlan` now
provides the host-only execution boundary for the existing install plan. It
requires an exact operation confirmation and existing-service precondition,
runs fixed bounded signature/launchctl commands with an empty environment,
applies the descriptor-backed atomic plist, requires final launchd/Broker/
signature readback, and boots out a mismatched service without attempting an
uncertain target overwrite. Temporary-root tests cover no-command confirmation
denial, successful install orchestration, and readback failure with an
upgrade backup left for explicit recovery. This remains non-live evidence:
no LaunchAgent was installed or bootstrapped on the host. Evidence:
`evidence/2026-09-13-install-plan-executor.md`.

The latest startup addendum is `f3fc18e`: the native Broker startup assembly
can capture an Edge PID from an exact per-user LaunchAgent `launchctl print`,
require the running state and bounded PID, read its native start time, and pass
that identity into the production runtime before it listens. Wrong domains,
stopped/malformed services, and unavailable native identity fail closed. The
focused tests also start and close a real native listener with the captured
identity. This is startup assembly evidence only; no Mac-Operator LaunchAgent
was installed or bootstrapped on the host. Evidence:
`evidence/2026-09-13-launchd-edge-identity-startup.md`.

The latest credential addendum is `ef5e336`, `44c16ad`, `be02907`, plus
`26cc667`: the native adapter now provides a
non-interactive Security.framework generic-password read for one exact
`com.mac-operator.*` service/account pair. It requires a unique 32-byte item,
fails instead of presenting a Keychain UI, and exposes no secret in logs or
files. A TypeScript loader and read-only missing-item/namespace tests are
implemented; Approval issuer configuration can select this source only with an
explicit `keySource: "keychain"` entry, while file-backed entries remain
compatible. Explicit provisioning now generates one random 32-byte item,
rejects duplicates, binds `kSecAttrAccessControl` to
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, disables synchronizable
replication, and returns only a digest. No MCP tool exposes provisioning, and
live-item ACL/rotation/deletion remain open. An opt-in native peer-authenticated
Edge-side Keychain delivery channel is now implemented with a fresh challenge,
strict bounded messages, replay rejection, fixed service/account startup
binding, Edge digest verification, and launchd startup gating; it is not
enabled or installed. Evidence:
`evidence/2026-09-13-keychain-key-read.md`.

The latest Edge-key addendum is `e9dd75e`, `7d91c8f`, `49843cc`, `a0b31fe`,
`ad781c2`, `5d5d2ce`, plus `e47137a`:
versioned owner-only
Edge key metadata now requires an explicit `file` or `keychain` source per
entry, binds an expected secret-byte SHA-256 digest, rejects mixed or unsafe
metadata, rechecks config device/inode identity, and requires BrokerStore
revocation preflight before constructing the EdgeKeyring. A BrokerStore-backed
manager persists monotonic revision/digest activation with audited intent and
completion and restores only an exact matching config after restart.
The Edge request factory now has a protected-file loader/factory with the same
owner-only, `O_NOFOLLOW`, canonical-path, bounded-encoding, and expected-digest
checks; it never falls back to environment variables or MCP arguments.
The Edge IPC client also checks the owner-only socket parent and revalidates
socket device/inode identity after connect before sending request bytes.
The request factory copies key bytes at construction and validates the key ID,
so callers cannot mutate the signing secret through an aliased Buffer or inject
an unbounded key identity.
The LaunchAgent startup assembly now restores the exact active Edge-key config
before launchd PID/start-time capture and native runtime construction, injecting
the restored keyring through a Broker factory; unactivated or mismatched config
or a config containing another Edge identity fails before `launchctl` is
called.
Overlapping validity windows provide a tested rotation path while the Broker
continues to enforce signed-policy validity and key-specific revocation on each
request. This is still a startup/configuration primitive, not installed
launchd or production enablement; the implemented delivery boundary is
documented separately. Evidence:
`evidence/2026-09-13-edge-key-source-rotation.md`.

The latest implementation addendum is `24f1824`: `createMacOsNativeBrokerRuntime` is now the explicit macOS startup assembly boundary. It constructs the native Broker channel before optional operator channels and delegates ordering, rollback, and recovery to `LocalBrokerRuntime`; no installed launchd entrypoint or production enablement is implied.

The latest implementation addendum is `6683344`: Broker, policy-signer, and approval IPC now share a native peer-accept transport. Supplying `peerPolicy` performs UID/GID/PID authorization before handler parsing; the legacy private-descriptor verifier remains compatibility-only.

The latest implementation addendum is `fde7341`: the source-level launchd boundary now validates and renders an unprivileged no-shell plist, exposes a signal-aware Broker service entrypoint with bounded readback, and includes a reviewable LaunchAgent template. No service installation or signing is implied.

The latest implementation addendum is `5804f04`: the packaging boundary now exposes a non-executing `buildMacOsInstallPlan` with explicit non-root user domain, package-owned JavaScript entrypoint, signed-artifact path, fixed `/usr/bin/codesign` and `/bin/launchctl` argv, bounded command budgets, exact previous-revision preconditions, rollback/uninstall file actions, and post-bootstrap launchd/Broker/signature readback validation. This remains source-level evidence; no signing, filesystem installation, `launchctl` mutation, or live host readback is implied.

The latest implementation addendum is `8fe6663`: `inspectMacOsInstallFilesystem` now performs read-only double-`lstat` checks over the user-home parent chain and package-owned executable, entrypoint, artifact, logs, and plist paths. It fails closed on symlinks, foreign owners, group/other write bits, unexpected types, and device/inode changes. This still does not perform descriptor-relative writes or launchd mutation.

The latest implementation addendum is `b4945c3`: `applyMacOsPlistPlan` now binds target device/inode preconditions and uses the existing native `openat`/`renameat`/`fsync` writer for temporary-root-tested install, upgrade backup, and rollback. It verifies reopened bytes/identity and attempts restoration on upgrade failure; uninstall deletion and launchd mutation remain disabled.

The latest implementation addendum is `662801b`: the native filesystem boundary now exposes exact-target `unlinkat` with root, regular-file, owner-domain, and device/inode preconditions. `applyMacOsPlistPlan` uses it for temporary-root-tested plist/backup uninstall and restores the plist if backup deletion fails; recursive deletion and launchd mutation remain unavailable.

The latest implementation addendum is `53a6550`: the disabled-by-default `mac_app_focus` boundary now binds independent `mac.app.control` authority to an exact `app_window` target, `trusted_gui` approval, durable mutation intent, a principal/session-bound Job lease, and active authority checks before dispatch and terminal success. A fixed Broker-owned JXA adapter uses `/usr/bin/osascript`, `/` cwd, an empty environment, a 10-second timeout, and a 128 KiB output cap to resolve and focus only an allowlisted running bundle/window, then verifies focused state. Sensitive system/security applications and credential/password/sign-in/verification-code targets are denied at Broker, adapter, and parser layers. This remains implemented but disabled by default. Evidence: `evidence/2026-09-13-app-focus-boundary.md`.

The current implementation addendum is `9bba3cd`: disabled-by-default `mac_ui_action` binds an exact observed Accessibility element to an owner/session-scoped 30-second snapshot, parent app-window authority, `trusted_gui` approval, a Broker Job ID, fixed Broker-owned JXA, and exact before/after window/index/role/label reobservation. The fixed action allowlist is `press`, `select`, `increment`, `decrement`, `show_menu`, and `focus`; secure, redacted, sensitive, stale, mismatched, cancelled, and permission-denied paths fail closed. Credential typing, real permission-granted GUI evidence, structured automation, and capability enablement remain open. Evidence: `evidence/2026-09-13-ui-action-boundary.md`.

The current implementation addendum is `96acb1a`: the proposed L5 helper boundary now has a separately authenticated owner-only IPC server, HMAC command/response binding, durable BrokerStore nonce/request replay admission, strict target/operation and handler-map validation, no raw executable or argument fields, bounded redacted evidence, and a mandatory Broker-owned authority callback checked before dispatch, during active cancellation polling, and before response publication. A Broker-owned command factory derives helper operations only from the three `mac_priv_*` tools and requires a matching explicit approval, intent-linked running Job, payload/policy/target identity, principal/session ownership, active kill switches, and revocation checks before signing. Authority loss or expiry yields `UNKNOWN_OUTCOME`; no root process or privileged operation is enabled. Evidence: `evidence/2026-09-13-privileged-helper-boundary.md`.

The current implementation addendum is `2e6cd57`: an experimental,
disabled-by-default `SandboxExecTaskRunner` now renders a Broker-owned
deny-default macOS Seatbelt profile from the resolved named TaskProfile and
invokes only `/usr/bin/sandbox-exec` through the bounded ProcessSupervisor.
The renderer rejects raw SBPL, broad roots, cwd escapes, and non-loopback
network destinations; loopback allowlists are rendered as exact
`localhost:port` rules. The runner requires a profile-matched `TaskIsolationProof`, an
explicit opt-in, and an external host-evidence gate. On the Mac mini M4/macOS
26.2 host, the opt-in smoke passed allowed-root read/write, denied
`/private/etc/passwd`, a root-contained `.env`, and an outside-file symlink, hid
four synthetic inherited environment canaries, allowed the selected loopback
destination while denying an unlisted loopback port and external curl
DNS/network access,
and mapped active `/bin/sleep` cancellation to process-group termination; a
Bash child-launch attempt was rejected by the default no-fork policy. The
resolved profile defaults to `single_process` without `process-fork`; explicit
`owned_group` remains a separate unevidenced extension. `TaskIsolationProof`
now binds this selected process-tree policy, preventing proof reuse across
variants.
Evidence is partial and does not select the
deprecated `sandbox-exec` boundary for production or unblock `mac_task_run`:
real credential stores, descendants/`setsid`, crash/restart cleanup, remounts,
Docker, persistence, privilege, and allowlisted networking remain open.
Evidence: `evidence/2026-09-13-sandbox-profile-runner.md`.

The latest implementation addendum is `f0f6d1e`: the disabled
`ProcessSupervisor` now binds macOS descendant termination to bounded native
PID/start-time identities in addition to the detached process group. It binds
the root process group to its own start-time identity before signalling,
signals only identities that still match their observed start time, refuses
Darwin execution when the native observer is unavailable, and returns
`UNKNOWN_OUTCOME` while retaining capacity when descendant observation is
malformed, truncated, or failed. A hostile fork-plus-`setsid` fixture now
terminates within the bounded timeout. Snapshot races, post-snapshot `setsid`,
crash/restart cleanup, sandbox enforcement, credential isolation, and
production task-runner enablement remain open. Evidence:
`evidence/2026-09-13-process-group-drain.md`.

The latest implementation addendum is `dd824b4`: the Broker now exposes a
separate owner-only Authority Control IPC with native UID/GID/PID peer checks,
HMAC-authenticated protocol-`0.1` commands, bounded timestamps/nonces, durable
replay admission across restart, strict `set_switch`/`revoke` allowlists, and
expected-state switch preconditions. Authority request IDs flow into the
transactional intent/completion audit pair, while audit evidence stores only a
SHA-256 reason digest. This remains a source-level control boundary and does
not prove protected key distribution, installed startup/readback, active
process termination, remote propagation, or an executable operator recovery
procedure. Evidence: `evidence/2026-09-13-job-authority-lifecycle.md`.

The latest implementation addendum is `1e3eb86`: the experimental
`SandboxExecTaskRunner` now refuses the unevidenced `owned_group` process-tree
policy even when an external isolation proof is supplied. The only executable
task policy remains the no-fork `single_process` variant. The real Mac opt-in
smoke was rerun at 7/7 tests and checked only readability of the current
user's existing `.ssh`, `.docker`, Chrome, Safari, Mail, Messages, and Keychains
directories plus `/var/run/docker.sock`, all denied without reading contents.
This is an enablement guard and partial host evidence, not a production
selection of deprecated `sandbox-exec`.
Evidence: `evidence/2026-09-13-sandbox-profile-runner.md`.

## Historical completed work ledger

- Created the Git repository and initial commit.
- Established LF text normalization through `.gitattributes`.
- Created the initial KB planning set for goal, design, specification, security, Epics, roadmap, tasks, progress, tool contracts, and the 44-tool catalog.
- Selected the high-level topology: Remote MCP Edge to authenticated local IPC to Mac Local Broker to adapters, with separate audit and privileged boundaries.
- Selected the governing security direction: Broker final authority, default deny, secret deny zones, bounded execution, redacted audit, kill switches, and no unrestricted shell or root interface.
- Completed an architecture deep dive identifying identity-chain, path-race, child-process isolation, active revocation, mutation recovery, GUI target, and tool-lifecycle requirements.
- Materialized, reviewed, verified, and committed the repository documentation baseline through `MOP-002`.
- Added a protected Edge TLS material loader with owner-only permissions, non-symlink opening, bounded file size, canonical-path validation, and device/inode readback checks; the loader is explicit and does not enable HTTPS deployment by itself.
- Added a macOS-native Broker IPC transport with bounded owner-only UDS creation, CLOEXEC/SIGPIPE controls, native `getpeereid`/`LOCAL_PEERPID` acceptance, public Node descriptor handoff, denied-peer pre-parse behavior, and fail-closed listener cleanup; the transport is explicit and does not enable installed service packaging or production capability enablement by itself.
- Added an explicit `createMacOsNativeBrokerRuntime` factory so a future macOS packaging entrypoint selects the native Broker IPC channel and cannot accidentally wire the legacy private-handle server; startup/rollback/close semantics remain owned by `LocalBrokerRuntime`.
- Added a shared `MacOsNativePeerIpcServer` and native peer-policy mode for policy-signer and approval channels, keeping their HMAC/signed-command semantics after pre-parse OS identity authorization; compatibility verifier mode remains explicit and non-production.
- Added a launchd packaging boundary with canonical path/argv validation, no shell or environment injection, bounded restart settings, a signal-aware service lifecycle, component/policy/source readback, and an unprivileged LaunchAgent template; installation, signing, and live launchd readback remain disabled.
- Added a non-executing macOS install preflight plan with fixed signature/service command argv, empty environments, bounded timeout/output, per-user/root denial, package-owned entrypoint/path checks, exact upgrade/rollback/uninstall preconditions, rollback/uninstall actions, and exact post-bootstrap identity validation; live installation and signature/launchd host evidence remain disabled.
- Added a read-only macOS install filesystem preflight with double-`lstat` identity checks across package paths and parent directories; symlink, owner, mode, type, and target-swap boundaries fail closed, while descriptor-relative atomic installation remains future work.
- Added a bounded plist apply primitive that reuses the native descriptor-relative atomic writer, binds external identity preconditions, verifies content/identity readback, and restores upgrade content on failure in temporary-root tests; it never invokes launchd and intentionally does not delete uninstall targets.
- Added exact-target native `unlinkat` with postcondition verification and recovery around plist/backup uninstall; no recursive or arbitrary deletion surface is exposed, and real service removal remains unverified.
- Started documentation-only remediation against the newer KB SSOT: repaired stale dynamic-state ownership; materialized locked Security, Filesystem Policy, Tool Contract Standard, and Tool Catalog documents; added threat, scope, persistence, verification, ADR, sandbox-research, navigation, testing, configuration, deployment, operations, incident, rollback, and kill-switch documents.
- Resolved the two representation conflicts: every contract now has deterministic `audit_class` and structured `postcondition_verification`, and the legacy contract `phase` field is now canonical `tool_delivery_wave`.
- Completed MOP-084 functional API schema materialization: all 44 planned tools now have explicit bounded `input_schema` and tool-specific `output_schema` objects integrated with the common result envelope. Envelope validation, functional schema compilation, semantic review, authority-surface review, and catalog parity pass; runtime compatibility remains a separate gate.
- Prepared the KB writeback manifest without changing KB-MCP; orchestration review is still required before upstream synchronization.
- Accepted TypeScript/Node 24+ for the Edge/Broker baseline under ADR-0001 and created npm workspaces for shared contracts and Broker code.
- Implemented signed payload binding, strict request parsing, timestamp/session expiry, persistent nonce/request replay denial, exact scope authorization, revocation, independent kill-switch primitives, bounded structured outputs, recursive audit redaction, and hash-linked audit records.
- Implemented local handlers for `mac_health`, `mac_capabilities`, `mac_policy_explain`, `mac_stat_path`, bounded `mac_read_file`, descriptor-backed `mac_hash_file`, bounded descriptor-backed `mac_list_directory`, and bounded `mac_directory_tree`; production defaults keep the filesystem handlers disabled.
- Implemented bounded `mac_system_summary`, `mac_process_list`, `mac_process_inspect`, `mac_service_status`, `mac_log_tail`, `mac_git_status`, `mac_git_branch_list`, `mac_git_log`, `mac_git_diff`, and `mac_package_inspect` Broker handlers and adapters. Host summary returns sanitized OS version, architecture, CPU, memory, uptime, and optional load facts; process inventory/detail inspection use native metadata, bounded output, numeric owner labels, parent/child identity, and no argv/environment exposure; service status uses an allowlisted system launchd identifier and fixed `/bin/launchctl` execution with bounded output; log tail uses allowlisted sources, fixed `/usr/bin/log`, bounded compact-format parsing, and mandatory redaction; Git status, branch listing, log, and diff use exact project-root authorization, fixed `/usr/bin/git`, bounded porcelain/ref/log/diff parsing, literal path and revision validation, repository-script rejection, secret-pattern redaction, and post-execution identity readback; package inspection uses independent `mac.package.read` scope, descriptor-backed manifest/lock probing, npm/pnpm/yarn/pip/uv/poetry/Brewfile parsing, no script execution, and explicit disabled-outdated warnings.
- Implemented bounded `mac_docker_status`, `mac_docker_inspect`, and `mac_docker_logs` through an exact `mac.docker.read` scope and Broker-authorized local runtime/object targets. The adapter uses a fixed canonical Docker Desktop/Homebrew executable allowlist, `/` cwd, a fixed local Unix socket, an empty synthetic HOME/config path, fixed non-mutating CLI arguments, bounded JSON/line parsing, omission of environment fields, mount/log redaction, cancellation/timeout mapping, and no raw socket proxy or arbitrary command surface. A real Mac daemon status readback observed local Docker version `29.1.3` without enumerating containers/images; storage facts, object/log compatibility, and host-level socket negative evidence remain open.
- The MCP Edge factory uses SDK v2 modern protocol handling, discovers only tools returned as enabled by the Broker, and maps `BrokerError` or unknown gateway failures to a stable redacted failure envelope without exposing transport internals. External OAuth issuer issuance/discovery, revocation propagation, and HTTPS deployment evidence remain open.
- `EdgeRequestFactory` binds the protocol/contract versions, tool arguments, immutable projected principal, policy audience/version, timestamp, single-use nonce, and `(edge_id, key_id)` identity into the signed request; `BrokerIpcClient` verifies a response proof bound to the complete request/result and rejects a replaced or mismatched socket. Cross-runtime canonicalization and protected production key distribution remain open.
- The HTTPS Edge applies a fixed-window, bounded in-memory rate limiter after Bearer verification, keyed only by verifier-provided client/principal identity, with fixed request/window/key budgets and `Retry-After` responses. Shared multi-instance counters, durable rate-limit state, and load evidence remain open.
- The Edge contract registry rejects symlinked/non-regular contract files, symlinked directories, invalid tool/version identifiers, and oversized file/count/aggregate inputs before parsing; regular files are opened with `O_NOFOLLOW` and read under fixed byte budgets. Adversarial loader tests cover regular-file success, symlink denial, directory denial, size denial, and invalid schema versions.
- The HTTPS Edge validates non-empty TLS material, dedicated HTTPS resource URLs, canonical host/origin hostname lists, resource-host inclusion, and duplicate normalization before constructing the server. Tests reject insecure URLs, scheme/port/path smuggling, empty TLS material, and host-list mismatches.
- The HTTPS Edge sets fixed request, header, keep-alive, and per-socket request limits (`30s`, `10s`, `5s`, and `100` respectively) in addition to the 1 MiB JSON body limit. These are local transport controls; shared multi-instance admission and load evidence remain open.
- A real local HTTPS probe with an ephemeral certificate verified protected-resource metadata (`200`), bearer challenge (`401`), Host/Origin rejection (`403`), MCP route reachability (`405` for unsupported GET), fixed-window `429` with `Retry-After`, TLS 1.2 rejection, and readback of the connection budgets. Real OAuth issuer/client interoperability and deployment remain open.
- The official `@modelcontextprotocol/client` SDK completed a pinned `2026-07-28` `server/discover` and `tools/list` exchange against the local HTTPS Edge, and received exactly the Broker-enabled `mac_health` tool. The test uses a temporary self-signed certificate and loopback fetch adapter; real OAuth issuer, certificate-chain, and remote deployment evidence remain open.
- The Edge now verifies the same probe's RS256 JWT signature against a configured JWKS, checks issuer/resource/audience/expiry/iat/jti, maps the external issuer URL to the bounded internal issuer ID, filters scopes, and supports a fail-closed revocation callback. Startup binds OAuth metadata to the configured issuer and endpoint scheme; local and bounded remote-JWKS cache/rotation tests cover valid, malformed, expired, wrong-audience, missing-identity, revoked, and rotated-key tokens.
- Implemented bounded `mac_find_files` over explicitly authorized filesystem roots. Search runs in Broker-owned filesystem workers, uses metadata-only descriptor-backed traversal, filters protected entries before result construction, caps roots/results/visited entries/depth, and authorizes every requested root independently.
- Implemented bounded `mac_recent_files` over explicitly authorized metadata roots. Recent-file results use a Broker-owned worker, a Broker-bound time window, fixed traversal/result budgets, protected-entry filtering, independent per-root authorization, and no content reads.
- Implemented bounded `mac_search_text` over explicitly content-authorized filesystem roots. Search runs in a Broker-owned worker, accepts only bounded literal/glob queries, scans UTF-8 text within fixed per-file and aggregate byte budgets, caps matches per file/results, filters protected paths and secret-shaped content, and authorizes every requested root independently.
- Implemented bounded `mac_project_discover` over explicitly metadata-authorized filesystem roots. Discovery runs in a Broker-owned worker, reports only safe project-marker types and indicator names, bounds roots/depth/directories/entries/results, skips symlinked and dependency directories, filters protected entries, and authorizes every requested root independently without reading file contents.
- Implemented bounded `mac_project_summary` for one explicitly metadata-authorized project root. Summary runs in a Broker-owned worker, returns only safe VCS type, root manifests, inferred languages, bounded structure metadata, and explicit warnings when branch/dirty state is omitted; it never reads source, credential, or VCS control-file content.
- Implemented bounded `mac_storage_analysis` over explicitly metadata-authorized filesystem roots. Storage analysis runs in a Broker-owned worker, reads volume capacity through a descriptor-verified native `statfs` adapter, ranks bounded file/directory metadata without content reads, aggregates directory consumers within fixed depth/entry/directory budgets, excludes protected paths and symlinks, and returns truncation warnings without exposing secret content.
- Implemented bounded `mac_network_status` for local interface metadata and inferred connectivity. The native adapter uses `getifaddrs` only, performs no active probe or packet capture, bounds interface/address output, and fails closed with an explicit warning when optional listener metadata is requested because the version-neutral adapter does not yet expose a pinned listener ABI.
- Implemented bounded `mac_service_status` for allowlisted `system/<label>` launchd identifiers. The Broker authorizes the exact service target before a fixed `/bin/launchctl print` call; the adapter uses `/` cwd, an empty environment, detached process-group timeout/cancellation, a 128 KiB output cap, safe state/exit/PID parsing, and stable not-found/timeout/error mapping without mutation.
- Implemented bounded `mac_log_tail` for exact `system` or `process/<name>` sources. The Broker authorizes the exact log-source target before a fixed `/usr/bin/log show --style compact` call; the adapter uses `/` cwd, an empty environment, detached process-group timeout/cancellation, a 512 KiB output cap, a 24-hour effective window cap, bounded line output, malformed-record warnings, and secret/path redaction before return or audit.
- Implemented bounded `mac_git_status` for one exact authorized project root. The Broker authorizes the canonical project target before a fixed `/usr/bin/git status --porcelain=v2 -z --branch` call; the adapter uses a non-symlink project and `.git` directory, rejects executable Git integrations in repository config, supplies only fixed non-secret Git environment settings, disables hooks/fsmonitor/optional locks, enforces a 256 KiB output cap and 10-second timeout/cancellation, parses branch/head and bounded status paths, redacts sensitive text, and verifies project identity after execution.
- Implemented bounded `mac_git_branch_list` for one exact authorized project root. The Broker authorizes the same canonical project target before a fixed `/usr/bin/git for-each-ref` call; the adapter optionally lists local and already-known remote refs without fetch, uses the same non-secret environment and repository-config checks, bounds branches to 500 and output to 256 KiB, parses current/upstream/ahead/behind metadata, redacts branch text, and verifies project identity after execution.
- Implemented bounded `mac_git_log` for one exact authorized project root. The Broker authorizes the same canonical project target before a fixed `/usr/bin/git log` call; the adapter accepts only a bounded ref name and limit, uses fixed NUL-delimited commit metadata, disables external diff/textconv/rename behavior and hooks/fsmonitor/optional locks, uses the same non-secret environment and repository-config checks, bounds output to 256 KiB and commits to 200, normalizes timestamps, redacts author/subject text, and verifies project identity after execution.
- Implemented a mode-`0600` Unix-domain socket prototype with application-layer HMAC authentication and a 1 MiB request cap.
- Added functional input/output schemas for all 44 planned tools, a common stable failure schema, automated compilation/uniqueness checks, and implemented-handler conformance tests.
- Added an owner/mode/symlink/identity-checked authentication-key loader and a least-privilege macOS CI workflow; neither installs or enables a service.
- Implemented the signed-policy candidate: JSON Schema 2020-12, Ed25519 verification with a protected pinned public key, monotonic revisions, Broker-owned grants, exact typed target rules, deny-over-allow, static kill switches, atomic in-memory activation, and request-to-policy-version binding.
- Extended policy verification to support up to 32 protected Ed25519 signer entries with overlapping validity windows, bounded key IDs, revocation callbacks, and fail-closed unknown/expired/revoked-key handling. This is a verifier primitive; durable signer metadata, operator rotation/reload, and revocation persistence remain open.
- Added a versioned owner-only policy signer configuration manager. Atomic metadata writes bind each key path to a SHA-256 public-key digest; BrokerStore persists monotonic activation/restore identities, audited revocation, and verified-history rollback. The manager exposes reload/rollback only as a local Broker API and is not wired to the remote MCP Edge or installed startup path.
- Added a separate owner-only policy signer UDS. Commands use a distinct HMAC key, OS peer verification, strict operation schemas, timestamp/nonce bounds, durable replay admission, and no MCP Edge route; successful reload, rollback, and revocation remain Broker-audited.
- Implemented Edge key IDs and overlapping HMAC-key rotation windows. Signed policy authorizes exact Edge/key validity metadata, protected local files provide secret bytes, and persisted key-specific revocation overrides both.
- Implemented an MCP SDK v2 Edge candidate for the 2026-07-28 protocol: OAuth bearer verification is injected, token resources are checked, bearer secrets never cross IPC, capability discovery is caller-filtered, a fresh MCP server is built per request, legacy protocol traffic is rejected, and HTTPS requires TLS 1.3 plus Host/Origin allowlists.
- Added bidirectional request/response HMAC domain separation. Edge verifies the socket owner/mode and a response proof bound to the exact request and complete Broker result, so a replaced socket cannot forge success.
- Added startup verification for the redacted audit hash chain and an atomic migration from the legacy revocation table to key-specific Edge revocation support.
- Added a macOS N-API peer-credential adapter using `getpeereid` and `LOCAL_PEERPID`. Broker IPC now requires an injected UID/GID/PID policy and drops the connection before parsing when OS identity is denied or unavailable.
- Added Broker-owned HMAC key provisioning and retirement primitives: protected parent directories, exclusive `0600` creation, file/directory fsync, digest preconditions, mandatory persisted key revocation, quarantine rename, and unlink. No physical overwrite guarantee is claimed for APFS/SSD storage.
- Added signed filesystem metadata roots and a descriptor-backed macOS `mac_stat_path` handler. The native adapter opens and identifies the configured root and target, enforces same-volume canonical containment, reapplies deny zones after descriptor readback, and records canonical path plus device/inode evidence.
- Added adversarial metadata tests for traversal, root and target symlinks, deny-inside-allow aliases, root `/` containment, and a 2,000-iteration atomic symlink target-swap race. These are bounded dirty-tree prototype results, not closure of the L0/L1 filesystem gate.
- Added an independently enabled signed content-read root flag and a descriptor-backed `mac_read_file` prototype for regular files. It rejects final symlinks and special files, bounds byte ranges, validates UTF-8 strictly, caps base64 expansion, and records the opened device/inode; an intermediate-directory symlink race confirms successful reads never escape the root.
- Hardened content reads with Broker-mandatory secret path/signature rules that signed policy cannot disable, canonical-path authorization before descriptor I/O, single-link inode enforcement, local-volume enforcement, and post-read inode/link/size/mtime/ctime stability checks. Successful ranges carry a SHA-256 readback hash and consistent truncation state.
- Implemented a disabled `mac_write_file_atomic` L2 filesystem handler. Broker-owned policy roots must opt into `write`, exact approvals bind the canonical arguments and root target, content/path secret rules run before mutation, and the macOS native adapter uses same-volume descriptor identity, `openat` temporary files, `fsync`, atomic rename, create-only exclusion, expected identity/hash preconditions, and readback hash verification. Each write now requires an explicit idempotency key, creates a Broker-owned Job Ledger record, exposes its durable `job_id` for `mac_job_status`, and marks unresolved running outcomes `UNKNOWN` on restart. The handler is not enabled by default and its contract remains planned until controlled-write rollback, crash, and final readback gates are complete.
- Moved filesystem stat/read execution into Broker-owned worker threads with an empty environment, empty argv/execArgv, V8 memory/stack limits, a four-worker admission cap, per-tool deadlines, 25 ms active-authority polling, termination requests, and post-result authority revalidation. Timed-out workers retain capacity until actual exit, preventing unbounded timeout-driven thread creation.
- Moved process inventory/detail execution into a separate Broker-owned worker boundary with empty environment/arguments, bounded V8 memory/stack settings, a two-worker admission cap, per-tool deadlines, active-authority polling, termination requests, and strict result validation. This keeps native process inspection off the Broker event loop; it is still not a process-memory or OS sandbox boundary.
- Added bounded `mac_find_files` traversal to the same worker boundary with empty environment/arguments, a fixed 50,000-entry/32-level search budget, output validation, deadline/cancellation handling, and metadata-only root planning. It does not read file contents and protected paths are excluded before output or audit evidence.
- Added bounded `mac_recent_files` traversal to the filesystem worker with empty environment/arguments, metadata-only output validation, Broker-supplied clock binding, deadline/cancellation handling, and the same fixed traversal budget. It returns only canonical path, type, size, and modified time.
- Added bounded `mac_search_text` traversal to the filesystem worker with empty environment/arguments, content-read root planning, 1 MiB per-file and 64 MiB aggregate scan budgets, 100 matches per file, strict UTF-8 decoding, sanitized snippets, protected-entry/secret filtering, deadline/cancellation handling, and strict result validation.
- Added bounded `mac_project_discover` traversal to the filesystem worker with empty environment/arguments, metadata-only root planning, fixed 16-level/10,000-directory/50,000-entry budgets, allowlisted project marker types, dependency-directory pruning, protected-entry filtering, deadline/cancellation handling, and strict result validation.
- Added bounded `mac_project_summary` traversal to the filesystem worker with empty environment/arguments, metadata-only project-root planning, fixed 4-level/1,000-tree-entry/50,000-entry budgets, dependency-directory pruning, protected-entry filtering, safe manifest/language inference, deadline/cancellation handling, and strict result validation.
- Added runtime validation for worker success/error messages and tests for completion, capacity exhaustion, timeout, cancellation, environment canary isolation, and session revocation during execution. Worker threads protect the Broker event loop but are not a filesystem/network sandbox or process-memory isolation boundary.
- Started MOP-086 real-Mac sandbox research. A redacted host record proves partial canonical filesystem/symlink, executable-allowlist, network-deny, and fake credential-canary behavior with deprecated `sandbox-exec`; it also proves inherited environment visibility and that a child can survive parent termination, leaving process-tree, real credential, Docker, persistence, cleanup, and allowlisted-network guarantees unresolved. `mac_task_run` remains disabled.
- Added a disabled `ProcessSupervisor` prototype for the future Broker-owned task boundary. It requires a Broker-resolved canonical executable/cwd, no shell string, explicit allowlisted and size-bounded environment, detached process group, fixed stdio, bounded arguments/output, timeout, cancellation, TERM/KILL escalation, descendant cleanup, and capacity accounting; it remains unavailable until sandbox/credential-isolation evidence is accepted.
- Added a host-side descriptor canary fixture proving the current `ProcessSupervisor` launch does not inherit a non-stdio parent descriptor on the tested POSIX host. This is partial launch-boundary evidence only; it does not prove OS sandbox descriptor policy, credential isolation, or production task-runner safety.
- Hardened the disabled `ProcessSupervisor` termination boundary to verify detached process-group disappearance with bounded `kill(-pgid, 0)` polling for normal completion, timeout, cancellation, output overflow, and orphan detection. Unresolved groups return `UNKNOWN_OUTCOME` and retain the capacity slot until an unref'd reaper observes group disappearance; `setsid` escape resistance, sandbox enforcement, credential isolation, and production enablement remain open.
- Added a real macOS packaging smoke test that creates and ad-hoc signs a synthetic temporary app bundle, then verifies it through the install plan's fixed `/usr/bin/codesign --verify --strict --deep` boundary. It is host command-wiring evidence only; production Developer ID identity, notarization, and installed-service readback remain open.
- Added a 500-iteration hostile create-only write fixture that races a temporary target against attacker-created regular files and symlinks. Native `renameatx_np(RENAME_EXCL)` plus descriptor identity checks either commit the Broker's own file or fail closed; the outside canary remains unchanged. Controlled-write recovery and release evidence remain open.
- Added durable, non-secret write-job descriptors (root/path/size/digests/preconditions and exact generated temporary name) with schema migration and restart readback. `mac_job_status` now probes an unresolved write's current postcondition as `matches`, `mismatch`, or `unavailable` while retaining `UNKNOWN`; a matching digest is evidence only and cannot be promoted to success without actor attribution. The host-startup recovery pass now selects only restart-reconciled unknown write Jobs and cleans one recorded temporary artifact with descriptor-relative identity checks, audited intent/completion, no prefix scan, and kill-switch skip behavior; service assembly invokes it before native IPC startup, while the explicit Broker hook remains available to controlled hosts. Legacy descriptors without a temporary name remain untouched. Synthetic restart/readback/cleanup tests and a test-only native `SIGKILL` fixture at selected syscall boundaries for create/replace writes pass; remount durability, prior-worker/process ownership proof, and broader partial-mutation evidence remain open.
- Added final authority revalidation before a filesystem write Job is marked completed. If the mutations kill switch trips while the adapter is active, the request fails closed as `CANCELLED` and the Job remains `UNKNOWN`; an integration test covers this active-work boundary.
- Added a Broker-owned `TaskProfileRegistry` boundary for named L2 tasks and connected it to a disabled-by-default `mac_task_run` handler. The handler requires a profile-owned canonical executable/cwd/args/environment/network declaration, exact `mac.task.run` target authorization, a single-use `trusted_profile` approval, Broker Job creation/status linkage, bounded redacted output, verified postconditions, and fail-closed unknown outcomes. The default `FailClosedTaskRunner` rejects execution until a separately evidenced sandbox runner is supplied.
- Added a versioned `TaskIsolationProof` gate: an available runner must attest to the selected sandbox profile plus enforced filesystem/network boundaries, isolated credentials, and owned process-tree cleanup before Broker admission can consume approval or create a task Job. Missing, malformed, extra-field, or profile-mismatched proof fails closed; test-only proof fixtures remain explicitly non-production evidence.
- Added a SQLite Job Ledger with principal-scoped payload-bound idempotency, revision-checked transitions, owner/session/tool/target/policy identity, bounded secret-sanitized output, cancellation state, and terminal outcome invariants. Startup recovery maps abandoned queued jobs to `cancelled` and running jobs to `unknown`, with hash-linked recovery audit events.
- Added durable execution leases to the Job Ledger. A Broker instance claims a queued Job with a random owner/token and bounded expiry, renews the lease during cancellable work, and must present the matching unexpired lease before publishing a terminal success/failure/cancelled state. Lease fields are cleared on terminal transition or restart fencing; stale owners can only close an expired lease as `UNKNOWN`, never as success. Process-tree identity/termination and lease-backed recovery remain open.
- Added transactional queued-job authority reconciliation: disabling global/mutations/process/network switches cancels the applicable queued tool families before commit, principal/session revocation cancels matching queued ownership, and upstream edge/key revocation conservatively cancels all queued jobs because their provenance is not yet persisted. Broker request handling revalidates authority immediately before starting a queued job, closing the stale-plan dispatch window while active process-tree ownership and restart-safe worker leases remain open.
- Implemented local `mac_job_status` and `mac_job_cancel` handlers against Broker-owned job identity. Dynamic job IDs resolve to the Broker-owned `job:owned` policy target; foreign jobs return `TARGET_NOT_FOUND`. Cancellation writes a payload-digest audit intent before state mutation, is idempotent for terminal jobs, and reports termination as pending for running jobs until an executor confirms it.
- Added a SQLite Request Ledger with atomic nonce/request admission, canonical payload binding, revisioned lifecycle states, and state-plus-audit transactions for decisions, mutation intent, and completion. Startup recovery fails interrupted reads/pre-dispatch mutations and marks dispatched mutations `UNKNOWN`; authenticated denials remain replay-reserved and no recovery path infers success.
- Added a Broker-owned Approval Ledger prototype. Single-use records bind both principals, tool/contract, normalized target, canonical arguments digest, policy version, approval class, attended mode and TTL. `mac_job_cancel` now fails closed without an exact approval; consumption, request linkage, mutation intent, and redacted audit evidence commit in one transaction, while revocation before `RUNNING` prevents dispatch.
- Added a separately authenticated `ApprovalAuthority` plus dedicated owner-only `ApprovalIpcServer` prototype for operator-issued approvals. Issuer/key identity, validity window, signed canonical payload, bounded preview digest, attended/unattended policy, durable issuance nonce, and approval decision/completion provenance are verified before one transaction persists the approval and audit evidence. Approval issuer key files reuse owner-only non-symlink `0600` loading/provisioning and revoke-before-retire deletion, with a separate durable `approval_key` revocation kind. A versioned owner-only key metadata document now atomically writes and reloads non-secret paths, revision, validity, and unattended flags with canonical payload digest readback; a BrokerStore-backed manager persists activation history, audits intent/completion, rejects revision rollback, and restores only an exact revision/digest after restart. Key bytes remain in separate protected files. It is not exposed through the remote MCP Edge and does not claim protected Keychain storage or a production UI.
- Materialized and compiled the versioned internal approval-issuance envelope at `schemas/approval-issuance.schema.json`; it rejects unknown fields and binds the approval payload, preview digest, issuance digest, and proof fields.
- Added `BrokerStore.admitApprovedJob`, an atomic future-task admission primitive that links nonce/request admission, authorized decision, exact approval consumption, mutation intent, principal-scoped idempotency reservation and queued Job creation. Added `admitApprovedJobAfterDecision` for the active task path so approval consumption, intent audit, queued Job creation, and request linkage commit together with owner/target/payload/timestamp preconditions. Idempotent retries return the original Job without consuming approval again; conflicting reuse and injected post-decision failures roll back without exposing a partial approval, intent, or Job. Restart reconciliation fails an authorized-but-not-intented request closed without consuming approval.
- Added a default-off, test-only fault-injection hook for the atomic admission phases. Reopening the SQLite store after failures at request, authorization, approval-consumption, and Job-insert boundaries verified that no request, audit event, approval consumption, or Job half-commits.

## Historical implementation status

- Runtime implementation: local foundation only; no meaningful whole-program percentage is claimed.
- Released tools: 0 of 44 planned.
- Implemented local Broker dispatch paths: 44 of 44 planned. The three
  privileged helper paths remain disabled in the default policy until
  independent root-domain signing, installation, live readback, and real
  adapter evidence is accepted.
- Enabled tools: 0 of 44 planned.
- Automated tests: the latest non-overlapping built regression passes 602
  total (596 passed, 6 explicit opt-in skips, 0 failed); the existing
  Broker/Persistence test process remains separately undisturbed.
- Real-Mac execution evidence: bounded local foundation, a synthetic temporary-repository Git staging/commit run, a real-host running-app inventory query, a real-host Finder Accessibility probe that failed closed without permission, and partial sandbox research records on Mac mini M4/macOS 26.2; UI action remains fixed-command/fake-adapter prototype evidence with no real app mutation or permission-granted release evidence.
- Remote MCP deployment: none.
- Privileged helper: protocol/IPC plus Broker Job dispatch candidate; no
  privileged process, real adapter, signing, or enablement.
- Machine-readable tool contracts: 44 of 44 materialized with unique KB
  provenance; all remain planned, the Broker dispatch paths are implemented,
  and enabled delivery remains 0 of 44.

Percentages beyond these objective counts are intentionally omitted because the delivery scope and estimates are not yet baselined.

## Historical contract schema status

- Contract envelope schema: complete and validated for all 44 materialized contracts. This covers identity, capability, policy, budgets, lifecycle, audit, delivery wave, provenance, and summary fields.
- Per-tool functional input/output schema objects exist and compile for all 44 contracts. Success schemas use `SUCCEEDED`; failures use the shared stable-error schema.
- Schema presence is complete. Semantic review, compatibility fixtures, and
  runtime conformance currently cover all forty-four Broker dispatch paths;
  separately authenticated root-domain helper release gates remain open.

## Historical phase snapshot

Phase 1 — Broker and Edge foundation with initial L0/L1 inspection slices. Runtime/package selection, signed-policy activation/rollback, HMAC plus macOS UID/GID/PID-authenticated local IPC, authenticated MCP introspection, sanitized system/process/network inspection, descriptor-backed path metadata, bounded regular-file reads, directory listing, depth/entry-bounded trees, metadata-only file discovery, recent-file metadata, bounded secret-filtered text search, bounded project discovery, bounded project summaries, and bounded storage/capacity analysis run in tests. Network listener enumeration remains explicitly limited until a version-pinned native ABI is available. Production key distribution, native-adapter packaging/runtime compatibility, remote issuer integration, operational policy tooling, audit reliability, packaging, configurable secret classification, physical/remount evidence, and enforceable I/O deadlines remain open.

## Historical decisions recorded

- Keep Edge, Broker, adapters, Job Manager, Audit Store, and Privileged Helper responsibilities explicit.
- Treat the Broker as the sole final host authorization point.
- Keep L0-L5 as planning labels rather than inherited permission levels.
- Distinguish planned, implemented, and enabled tool states.
- Require durable audit intent before mutations and privileged actions.
- Bind filesystem authority to the resolved/opened target, not only a path string check.
- Treat repository task scripts as untrusted child code.
- Add idempotency, status lookup, and unknown-outcome reconciliation for mutations.
- Define revocation and kill-switch effects for queued and active work.
- Defer generic shell, GUI action, and privileged execution until their boundary evidence passes.

## Historical pending decisions

- Remote OAuth issuer and tunnel/provider deployment choice.
- Native peer-adapter packaging, Node socket-descriptor compatibility, Edge process-ID lifecycle, cross-process/keychain distribution, storage-level erasure limits, cross-process/global session quotas, and broader numeric canonicalization compatibility.
- Child-process sandbox technology on the target macOS version.
- Installed startup wiring, native caller/process identity packaging, Keychain distribution, general schema-version framework, crash-window recovery, and rollback runbook.
- Audit backend, integrity, retention, and read-only outage behavior.
- Production filesystem allow roots, operator-configurable secret classifications, physical/removable-volume remount evidence, and cross-volume Unicode/case policy remain open; plan/native volume-identity guards plus bounded lexical case-alias and NFKC search behavior are covered by adversarial fixtures.
- macOS packaging, signing, launch, update, and rollback strategy.
- Runtime compatibility fixtures and host conformance for unimplemented tools.
- KB-MCP writeback review for the resolved contract and progress changes.

## Historical blockers snapshot

There is no blocker to continued local implementation. Production enablement is blocked by protected Keychain/cross-process secret distribution, native peer-adapter packaging/compatibility, real OAuth issuer and remote transport integration, audit crash/disk/backup behavior, operational policy tooling, packaging, and clean-revision evidence. `node:sqlite` is prototype-only pending ADR-0005 evidence. Named task execution remains blocked by sandbox and credential-isolation proof. Controlled writes, GUI actions, public access, and the privileged helper remain closed behind their documented gates.

## Historical verification ledger

- Confirmed accepted documentation baseline `2e389b8` and implementation baseline `10ef33a`; the exact-revision evidence record is refreshed after the governed HTTPS Edge configuration, contract-loader, rate-limit/failure, Docker, process, hash, directory-listing, directory-tree, file-discovery, recent-file, text-search, project-discovery, project-summary, storage-analysis, network-status, process-inspect, service-status, log-tail, Git-status, Git-branch-list, Git-log, Git-diff, package-inspect, signed JWT/JWKS verifier, OAuth metadata consistency, rotated-key refresh, official MCP client HTTPS discovery, HTTP-level OAuth failure-boundary, fail-closed task-runner Job/approval, active-revocation, profile-budget, atomic post-decision task-admission, policy signer lifecycle, authenticated operator-channel, restart-persistent operator-command replay, and fail-closed local Broker runtime lifecycle slices.
- Confirmed all 44 catalog tools have one valid JSON materialization, a unique tool name, a unique KB item ID, preserved source text, and a catalog link.
- Confirmed the runtime catalog reports all 44 tools separately; forty-one
  have local handlers and the three privileged helper tools remain planned in
  the default policy. The production default enables none, and the read-
  enabled test policy enables only bounded read tools including
  `mac_app_list` and `mac_ui_observe` (the latter still fails closed when
  host Accessibility permission is absent).
- Confirmed all 44 contracts have one taxonomy-valid `audit_class` and one structured `postcondition_verification`; all remain `planned`.
- Confirmed canonical contracts contain `tool_delivery_wave` and no top-level legacy `phase` field; roadmap lifecycle phases remain separate.
- Validated all 44 contract envelopes and compiled all 44 functional input/output schemas; checked unique tool and provenance IDs, bounded fields, forbidden authority-field absence, and output/verification compatibility.
- Ran the full suite at 247 passing tests after adding durable Job execution leases and stale-terminal-commit fencing, alongside transactional queued-job cancellation for authority changes and a pre-start Broker authority recheck, durable write-descriptor migration, exact temporary-name persistence, the explicit fail-closed restart cleanup hook, the unknown-write postcondition probe, a Broker completion-failure simulation, a test-only native syscall crash-boundary fixture, and active mutations-kill-switch revalidation; `npm run typecheck`, `npm run verify:contracts`, and `git diff --check` also pass. Evidence: `evidence/2026-09-13-write-recovery-postcondition.md`, `evidence/2026-09-13-write-temporary-cleanup.md`, `evidence/2026-09-13-job-authority-lifecycle.md`, and `evidence/2026-09-13-job-lease-fencing.md`.
- Reran the full suite at 247 passing tests after adding bounded ProcessSupervisor process-group drain/readback and unresolved-group capacity retention; `npm run typecheck` also passes. Evidence: `evidence/2026-09-13-process-group-drain.md`.
- Reran the full suite at 252 passing tests after adding the disabled-by-default controlled Git staging/local-commit boundary and a real temporary-repository integration run through `/usr/bin/git`, including explicit-path validation, staged-diff hash and HEAD/index/status readback, fixed no-hook/no-network/no-push/no-reset command wiring, Broker approval/intent/Job lease integration, and unknown-outcome mapping; `npm run typecheck`, `npm run verify:contracts`, `npm audit --omit=dev --audit-level=high`, and `git diff --check` also pass. Evidence: `evidence/2026-09-13-git-write-boundary.md`.
- Reran the full suite at 257 passing tests after adding the governed `mac_app_list` inventory boundary. The Broker binds an `app_set:all` target and independent `mac.app.read` scope, while a fixed `/usr/bin/osascript -l JavaScript` adapter returns only bounded bundle identities, names, versions, and running state with path, PID, argument, and environment omission. Parser, policy, contract-conformance, Broker integration, fixed-command, and real-host running-app tests pass; `npm run typecheck`, `npm run verify:contracts`, `npm audit --omit=dev --audit-level=high`, and `git diff --check` also pass. Evidence: `evidence/2026-09-13-app-inventory-boundary.md`.
- Reran the full suite at 264 passing tests after adding the disabled-by-default `mac_app_open` boundary, runtime contract-conformance coverage, and one global launch deadline at commit `85d1e96`. App launch binds `mac.app.control`, an exact `app:bundle:<id>` target, `trusted_gui` approval, a Broker Job lease, fixed `/usr/bin/open -b`, bounded inventory/open/reobservation time, and running-state reobservation; active revocation maps to cancellation/unknown Job state. Document and URL arguments remain explicitly rejected until independent filesystem/network target policy exists. App-control, policy-schema, policy-loader, GUI kill-switch, contract-envelope, deadline, and existing regression tests pass; `npm run typecheck`, `npm run verify:contracts`, `npm audit --omit=dev --audit-level=high`, and `git diff --check` also pass. Evidence: `evidence/2026-09-13-app-open-boundary.md`.
- Reran the full suite at 270 passing tests after adding the read-only `mac_ui_observe` Accessibility boundary and conservative sensitive-target denial. The Broker binds the independent `mac.ui.observe` scope to an exact `window:bundle:<id>` target, applies the GUI kill switch, denies known security/credential/sign-in targets, and emits only bounded secure-masked nodes with opaque snapshot-derived refs. The fixed JXA adapter checks host Accessibility trust and maps permission denial, missing app/window, cancellation, timeout, output overflow, and malformed results to stable fail-closed classes. Policy-schema, policy-loader, contract-envelope, Broker integration, redaction, sensitive-target, fixed-command, and permission-denial tests pass; a real Finder probe correctly returned `POLICY_DENIED` without permission. Evidence: `evidence/2026-09-13-ui-observe-boundary.md`.
- Ran 214 automated tests covering the identity, IPC, authenticated policy-signer operator UDS with HMAC, peer denial and replay persistence across a store reopen, HTTPS Edge configuration/contract loading/discovery/error mapping/rate limiting, signed JWT/JWKS verification, issuer/metadata consistency, rotated-key refresh, official MCP client HTTPS discovery, policy, protected policy signer-file loading with per-key digest binding, durable signer activation/restore/reload/rollback/revocation and revocation-schema migration, fail-closed local Broker runtime startup ordering/partial-start rollback/failed-cleanup recovery/concurrent lifecycle/duplicate-channel rejection, filesystem metadata/content/hash/list/tree/find/recent/search-text/project-discover/project-summary/storage-analysis/write adapters, local network interface inspection, bounded process inventory/detail inspection, fixed launchd service status inspection, bounded allowlisted log tail inspection with secret redaction, exact-target Git status/branch-list/log/diff inspection with literal path/revision validation, sanitized diff hashing, repository integration rejection, bounded package manifest/lock inspection for Node/Python/Brewfile formats, fixed local-only Docker status/object/log inspection with raw-socket and secret-output boundaries, package symlink/cancellation boundaries, disabled outdated lookup, and bounded UTF-8 redaction, system/process-summary adapters, native process inventory, worker, secret, audit, contract, Request/Approval/Job Ledgers, authenticated approval issuance, protected issuer-key lifecycle, named task profile resolution, fail-closed task-runner validation and Broker Job/approval integration, active session-revocation handling, profile timeout/output-budget rejection, atomic post-decision approval/intent/Job admission, post-decision fault-injected rollback and restart fail-closed recovery, disabled process supervisor, including bounded recent-file windows/results/visited entries/depth, bounded search roots/results/visited entries/depth, content-authorized text roots, UTF-8/binary handling, fixed per-file/aggregate text search budgets, sanitized snippets, secret filtering, metadata-only project marker discovery, project type validation, fixed project depth/directory/entry budgets, dependency-directory pruning, metadata-only project summaries, safe manifest/language inference, bounded project tree output, branch/dirty omission warnings, bounded storage depth/entry/directory traversal, descriptor-verified volume capacity, ranked directory aggregation, independent multi-root authorization, protected-entry filtering, bounded process output and numeric owner redaction, parent/child PID bounds, bounded service output/state/exit/PID parsing, log compact-format parsing/malformed-record handling/redaction, Git porcelain-v2/ref/log/diff parsing/head/revision/path/commit/diff budgets/config checks, bounded directory pagination/tree depth and protected-entry filtering, exact write-approval binding, durable write-job idempotency/status/restart recovery, descriptor-backed create/replace, expected hash and create-only preconditions, atomic rename/readback, descriptor-backed SHA-256/SHA-512 hashing without content return, hash target-change rejection, symlink/intermediate escape rejection, issuer/key authentication, preview binding, issuance replay denial, attended/unattended profile gating, durable approval-key revocation, revoke-before-retire deletion, versioned key metadata atomic write/reload and digest readback, persisted monotonic activation, exact restart restore, activation audit, rollback rejection, fixed executable/cwd/environment selection, anchored argument allowlists, symlink/duplicate/revoked config rejection, expiry/revocation/exhaustion, competing consumption, pre-dispatch invalidation, atomic future-job admission, idempotent reuse, conflict rollback, fault-injected admission rollback and restart readback, atomic replay admission, revisioned request lifecycle, fail-closed restart reconciliation, owner isolation, cancellation, explicit environment/argument/cwd validation, bounded output, process-group timeout/cancellation, descendant cleanup, capacity accounting, and schema conformance.
- A later source revision `87f3a72` reran the full suite at 217 passing tests and added the protected Edge TLS material boundary; the exact addendum is recorded separately in `VERIFICATION.md` and `evidence/2026-09-13-edge-tls-material.md`.
- A later source revision `0cdb8f0` reran the full suite at 220 passing tests and added the native Broker IPC transport boundary; the exact addendum is recorded separately in `VERIFICATION.md` and `evidence/2026-09-13-native-ipc-transport.md`.
- A later source revision `24f1824` reran the full suite at 221 passing tests and added the explicit native runtime assembly boundary; the exact addendum is recorded separately in `VERIFICATION.md` and `evidence/2026-09-13-native-runtime-assembly.md`.
- A later source revision `6683344` reran the full suite at 221 passing tests and moved operator-channel peer checks onto the shared native transport; the exact addendum is recorded separately in `VERIFICATION.md` and `evidence/2026-09-13-native-operator-ipc.md`.
- A later source revision `fde7341` reran the full suite at 225 passing tests and added the launchd/service-entrypoint boundary; the exact addendum is recorded separately in `VERIFICATION.md` and `evidence/2026-09-13-launchd-service-boundary.md`.
- Recorded initial real-Mac sandbox evidence in `SANDBOX_RESEARCH.md` and `evidence/2026-09-12-sandbox-research.json`; the result is explicitly partial and does not unblock `mac_task_run`.
- Reran the full suite at 291 tests (289 passed, two default opt-in real-host tests skipped) on clean source commit `41e83c0`; `MOPS_REAL_SANDBOX=1 node --test packages/broker/dist/sandbox-profile.test.js` passed 6/6 on the Mac mini M4/macOS 26.2 host. The experimental runner smoke proves only Broker-rendered deny-default profile construction, default single-process/no-fork policy, explicit empty-environment filtering for four canaries, allowed temporary-root read/write, `/private/etc/passwd`/`.env`/symlink denial, curl DNS/network denial, child-launch denial, active sleep cancellation, and profile-matched process-tree proof validation. It does not prove real credential, descendant/`setsid`, crash/restart, remount, Docker, persistence, privilege, or allowlisted-network isolation. Evidence: `evidence/2026-09-13-sandbox-profile-runner.md`.
- Recorded bounded host evidence in `evidence/2026-09-12-local-broker-foundation.md`.
- Added atomic audit coverage for generic switch and revocation changes; focused persistence, Broker, and approval tests pass with the authority audit pair present.
- On source revisions through `f12ab8a`, the ProcessSupervisor focused suite passes 8/8, including a detached `setsid` descendant fixture and root-PID identity binding; native peer credential/IPC focused tests pass 8/8, including native adapter artifact rejection, complete-export loading, and runtime N-API compatibility. The full suite passes 296 of 298 tests with two opt-in real-sandbox tests skipped by default. The focused real-Mac sandbox run passes 7/7 with `MOPS_REAL_SANDBOX=1`; `npm run typecheck`, `npm run verify:contracts` (44 unique contracts), `npm audit --omit=dev --audit-level=high`, `git diff --check`, and the production native-loader bypass check also pass.

The passing tests prove only the local foundation, bounded filesystem workers/search, and initial persistent Request/Approval/Job Ledgers on the recorded clean revision. They do not satisfy a release gate or prove protected Keychain-backed secret storage, installed cross-process code identity, a human approval UI/channel, production unattended profiles, remote deployment, removable-volume remount identity, process-tree ownership/termination, credential isolation, sandbox, GUI, helper, packaging, or whole-service rollback.

## Historical next steps (superseded by current deployment)

1. Close native peer-adapter packaging/runtime compatibility and cross-process/keychain distribution under `MOP-081`.
2. Integrate a real OAuth issuer and test MCP metadata, expiry, revocation, scope reduction, rate limits, and Broker outage without exposing the Broker publicly.
3. Use `LocalBrokerRuntime` in an installed startup/packaging entrypoint and complete the policy-signer rollback runbook, only after ADR-0007 and native caller identity are accepted.
4. Supply a real sandboxed `TaskRunner` only after MOP-086 isolation evidence passes, then connect running-job cancellation to verified process-tree ownership.
5. Keep task execution, writes, GUI, public deployment, and helper capabilities disabled until their gates pass.

## Related documents

See `README.md`, `TASK.md`, `VERIFICATION.md`, and `docs/adr/README.md`.

## Historical helper status addendum

Source revisions `2240870` and `86a99ca` add and harden a helper-owned,
read-only status boundary. The
status request uses a distinct HMAC domain, bounded timestamp/expiry, strict
envelope fields, durable replay admission, and the same native peer policy as
the command channel. The response is HMAC-bound to the request and accepts
only the fixed runtime readback shape: native transport required, adapter
disabled, canonical distinct helper/Broker sockets, Broker UID/GID, source,
contract, policy, and an empty enabled-capability set. The status source and
Broker authority gate are explicit runtime inputs; launchd state and request
arguments cannot fabricate them. The client rechecks the socket device/inode
after the read to reject a replacement endpoint. Key-manager-created servers
apply the active-key validity/revocation fence to status reads as well.

No helper operation, root service, launchd mutation, or remote deployment is
enabled. The full suite now reports 398 tests (395 passed, 3 opt-in sandbox
tests skipped), with typecheck, contract verification, audit, and diff checks
passing.

## Historical real-Mac sandbox addendum

On source revision `a8d9007`, `MOPS_REAL_SANDBOX=1 npm test` passed 398/398 on
the Mac mini host, including the focused sandbox suite at 9/9. The run covers
empty child environment, protected-file and symlink denial, selected local
network allow/deny behavior, fork/`setsid` escape denial, and active
cancellation. It is host evidence only: real credential/Docker/persistence
isolation, remount identity, owned-group semantics, post-snapshot descendants,
UDP, external allowlisted networking, and production packaging remain open.
Evidence: `evidence/2026-09-13-real-sandbox-regression.md`.

## Historical helper signature addendum

Source revision `46a3167` makes the root-domain helper package reject any
signature expectation without the exact helper identifier, a ten-character
Developer ID TeamIdentifier, and a CDHash. Codesign readback must match all
three values before package readiness can be accepted. This closes the
incomplete/ad-hoc identity path but does not claim a Developer ID-signed or
notarized artifact, installed root helper, or live launchd evidence.
Evidence: `evidence/2026-09-13-helper-signature-gate.md`.

## Historical helper observer integration addendum

Source revision `3b24604` wires the authenticated helper status client into the
production-shaped package observer. Callers must select either the explicit
helper socket/key client or a controlled test callback; no runtime source means
observer construction fails closed. The observer integration test completes a
real local signed status exchange and feeds the result through package
readback. The latest default suite reports 399 tests, 396 passed, 3 opt-in
sandbox tests skipped. An already-created key-manager server also rejects status
reads immediately after helper-key revocation. The latest suite is now 400
tests, 397 passed, 3 opt-in sandbox tests skipped. Evidence:
`evidence/2026-09-13-helper-observer-ipc-integration.md`.

## Historical helper command client addendum

Source revision `6d6087d` adds the Broker-side bounded client for already-signed
helper commands. It authenticates the complete response, caps bytes and time,
fences socket device/inode identity, returns stable helper failures, and maps
transport loss to retryable `UNKNOWN_OUTCOME` without inferring privileged
success. Evidence: `evidence/2026-09-13-helper-command-client.md`.

## Historical helper Job executor addendum

The disabled-by-default `PrivilegedHelperJobExecutor` now binds the existing
Broker command factory/client to a running Job lease. It rechecks authority
before and after dispatch, validates command identity against the persisted
Job, accepts success only for a verified completed helper result, and records
transport/timeout/accepted-but-incomplete/post-revocation uncertainty as
retryable `UNKNOWN_OUTCOME`. The short-lived command key buffer is cleared by
the client binding. The default policy and MCP dispatch still expose no
privileged operation; helper installation, adapters, and root launchd remain
disabled. The latest default suite is 407 tests (404 passed, 3 opt-in sandbox
tests skipped). Evidence: `evidence/2026-09-13-helper-job-executor.md`.

The Broker now owns the executor through an explicit optional dependency and a
host-only `executePrivilegedHelperJob()` seam. The seam performs an initial
authority check, while the executor repeats it around helper IPC; the default
constructor remains fail-closed and disabled.

The helper envelope now carries a persisted typed payload descriptor as well as
its digest. Strict service-control, package-install, and power shapes reject
unknown fields, secret-shaped content, unbounded text, target mismatches, and
digest mismatches. No MCP route accepts these descriptors and privileged policy
and adapters remain disabled. Persistence/restart and command-binding tests
cover the new boundary.

MOP-004 now has a versioned machine-readable ledger contract at
`schemas/ledger-records.schema.json` for Request, Approval, Job, and Audit
envelopes. The contract is compiled by `verify:contracts` and has positive and
negative AJV coverage, including raw helper-authority rejection. It documents
the persistence boundary without weakening the runtime Broker validators. A
host-only SQLite recovery slice now adds owner-only atomic backup publication,
SQLite quick-check and audit-chain verification, fresh-target restore,
numeric timestamp retention, and fail-closed symlink/ownership/mode/size/
target-swap checks. Encrypted backup storage, disk exhaustion, general
migrations, and stronger audit anchoring remain open.
Evidence: `evidence/2026-09-13-ledger-record-contracts.md`.

The ledger-contract revision reran the full suite at 409 tests (406 passed,
3 opt-in sandbox tests skipped), with typecheck, contract verification,
dependency audit, and diff checks passing. `verify:contracts` now reports both
the 44 MCP contracts and the versioned ledger-record schema.

The persistence recovery revision reran the full suite at 412 tests (409
passed, 3 opt-in sandbox tests skipped). The focused Broker persistence suite
passes 29/29, including owner-only backup/restore readback, numeric retention,
symlink refusal, and modified-audit-chain rejection. Typecheck, contract
verification, dependency audit, and diff checks are recorded after the local
commit. Evidence: `evidence/2026-09-14-persistence-backup-restore.md`.

The persistence crash/concurrency addendum adds stale temporary-artifact and
SQLite WAL/SHM/journal sidecar cleanup after a hard-killed backup child, a
five-second SQLite busy timeout, a simulated ENOSPC retryable-failure test,
an insufficient-capacity preflight, and a two-process audit-writer test that
preserves the hash chain. The focused Broker persistence suite now passes
33/33; real kernel/disk-quota exhaustion and explicit single-owner service
policy remain open. Evidence:
`evidence/2026-09-14-persistence-backup-restore.md`.

The crash/concurrency addendum reran the full suite at 416 tests (413 passed,
3 opt-in sandbox tests skipped), with no failures.

The physical macOS host evidence reran the same suite with
`MOPS_REAL_SANDBOX=1`: 416 tests passed, 0 failed, and 0 skipped. This closes
the opt-in host sandbox, process-group cancellation, service-lock, launchd
read-only, and authenticated Edge/Broker integration checks for the current
revision. Kernel-level disk-quota exhaustion, installed production launchd
readback, encrypted/Keychain backup storage, external audit anchoring, and
rollback/runbook decisions remain open.

Live launchd smoke evidence then exposed and fixed a transient-state parser
gap: macOS reports `state = xpcproxy` immediately after a user LaunchAgent is
bootstrapped. The bounded readback adapter now maps that state to `launching`
without claiming `running`; strict Edge/helper startup paths still require
`running` plus native PID/start-time identity. A unique temporary `/bin/sleep`
LaunchAgent was bootstrapped, read through the production adapter, booted out,
and confirmed absent. Focused launchd readback and service-inspector tests pass
7/7. Evidence:
`evidence/2026-09-14-live-launchd-readback.md`. The updated default suite is
420 tests (417 passed, 3 opt-in sandbox tests skipped), and the
`MOPS_REAL_SANDBOX=1` suite is 420/420 with no skips.

The same live smoke then exercised `captureLaunchdEdgeProcessIdentity` against
a temporary user LaunchAgent. It captured the positive PID/start-time identity
after the `xpcproxy` transition, with retry limited to that state and a
five-second global deadline, then booted the service out and confirmed absence.
The native startup focused suite passes 7/7; malformed, stopped, and identity
failure paths remain fail-closed.

The Broker instance-lock boundary now also has a real non-cooperating-process
test: a child holds the owner-only lock, the parent receives `ALREADY_ACTIVE`,
and reclamation succeeds only after the child's PID/start-time identity is
proven stale. Focused lock tests pass 5/5. This does not claim launchd
singleton enforcement or remount durability. Evidence:
`evidence/2026-09-14-service-instance-lock-process.md`.

The host-only macOS install plan now has a physical-Mac package smoke:
ad-hoc signature verification, owner-only package layout, atomic plist
publication, fixed `launchctl bootstrap`, real zero-capability Broker startup,
independent double-read launchd/native/plist/Broker/signature verification,
exact uninstall, and final service/plist absence all passed. The package smoke
used its historical owner-only fixture, while the current Broker startup
assembly now exposes a separate HMAC-authenticated status socket with native
peer credentials and durable replay rejection. Production package provenance,
upgrade/rollback, and helper gates remain open.
Evidence: `evidence/2026-09-14-live-install-plan.md` and
`evidence/2026-09-14-broker-status-ipc.md`.

The physical host now also exercises `createBrokerServiceFromStartupConfig`
against a real temporary per-user LaunchAgent without a synthetic launchd
executor. Signed policy and Edge-key activations restore before native
PID/start-time capture; the Broker starts its native socket with zero enabled
capabilities and mode `0600`, then closes cleanly and leaves no temporary
service or socket. This closes only the live startup-assembly slice; Edge
request exchange is now covered by a native HTTPS-to-UDS smoke, while
installed production packaging, Developer ID signing, upgrade/rollback, and
helper installation remain open. Evidence:
`evidence/2026-09-14-live-broker-startup.md` and
`evidence/2026-09-14-native-https-edge.md`.

Docker result-boundary hardening (source revision `50fd2fb`) now requires
plain known-field container/image records and unambiguous object identities;
inspection nested data is bounded and Docker logs cap both line count and line
bytes before redaction. Focused Docker tests pass 9/9. The non-overlapping
package regression passes 533 total (527 pass, 6 skipped, 0 fail). Daemon
compatibility, storage readback, isolation, raw-socket negatives, packaging,
and capability enablement remain open. Evidence:
`evidence/2026-09-15-docker-result-boundary.md`.

Install-plan readback hardening (source revision `61e7357`) now routes
service, component, existing-service, and signature observations through a
plain-data record boundary. Inherited and accessor-shaped readbacks fail
closed before identity or capability validation. Focused install-plan tests
pass 22/22; Developer ID provenance, persistent installed lifecycle,
production upgrade/rollback, helper execution, and final capability
enablement remain open. Evidence:
`evidence/2026-09-15-install-readback-boundary.md`.

Edge IPC response hardening (source revision `adddedd`) now validates a plain
exact response envelope plus stable Broker success/failure fields before MCP
publication. Unknown fields, invalid error classes, oversized warnings or
duration, and accessor-shaped observations fail closed. Focused Edge IPC tests
pass 4/4; production key lifecycle, remote deployment, installed provenance,
and capability enablement remain open. Evidence:
`evidence/2026-09-15-edge-ipc-response-boundary.md`.

Persisted process ownership recovery hardening (source revision `7ad478c`)
now validates exact plain root identities, dense bounded descendants, and the
Broker-owned no-fork marker before native signalling. Focused supervisor tests
pass 33/33; descendant escape resistance, kernel termination, credential
isolation, production task enablement, and installed recovery remain open.
Evidence: `evidence/2026-09-15-process-ownership-readback.md`.

The post-hardening non-overlapping package regression passes 536 total tests
(530 passed, 6 skipped, 0 failed). Release-style typecheck, style, contract,
canonical-JSON, and diff checks also pass; the two pre-existing long-lived
Broker/persistence test processes remain intentionally excluded and untouched.

Audit evidence hardening (source revision `fbb197b`) now projects and redacts
only plain records and dense arrays; non-data values become a fixed marker
before canonical hashing or persistence. Focused audit evidence tests pass
2/2. SQLite corruption/disk exhaustion, external anchoring, production
Keychain, installed recovery, and release acceptance remain open. Evidence:
`evidence/2026-09-15-audit-evidence-boundary.md`.

Privileged-helper status request hardening (source revision `026a83f`) now
applies a shared plain-data boundary before status classification, candidate
recovery, key enumeration, or field access. Focused hostile accessor/inherited
status tests pass 1/1; the non-overlapping package regression passes 537 total
(531 passed, 6 skipped, 0 failed). This does not close helper provenance,
production Keychain, root-domain installation, real privileged execution,
crash recovery, or enablement gates. Evidence:
`evidence/2026-09-15-helper-status-boundary.md`.

The helper status readback validator now shares the same plain-data boundary
before key enumeration or helper-owned state access (source revision `e9d67e6`).
Focused request/readback tests pass 2/2; the complete non-overlapping package
regression passes 538 total (532 passed, 6 skipped, 0 failed). Helper
provenance, production Keychain, root-domain installation, real privileged
execution, crash recovery, and enablement remain open. Evidence:
`evidence/2026-09-15-helper-status-boundary.md`.

Broker status request validation now checks plain-data shape before key
enumeration or field access (source revision `240ee88`). The focused parser
test passes 1/1 with accessor/inherited fixtures, and the non-overlapping
package regression passes 538 total (532 passed, 6 skipped, 0 failed).
Production deployment, Keychain, remote transport, privileged operations, and
capability enablement remain open. Evidence:
`evidence/2026-09-15-broker-status-boundary.md`.

Status readback capability arrays are now dense and bounded on both Broker and
privileged-helper paths (source revision `987cadc`). Focused hostile-array
tests pass 2/2; the non-overlapping package regression passes 538 total (532
passed, 6 skipped, 0 failed). Production deployment, Keychain, remote
transport, privileged operations, and capability enablement remain open.
Evidence: `evidence/2026-09-15-status-array-boundary.md`.

Broker startup configuration now enforces the shared plain-data boundary before
key enumeration, path normalization, or authority checks (source revision
`345b329`). Focused accessor/inherited fixtures pass 1/1; the non-overlapping
package regression passes 538 total (532 passed, 6 skipped, 0 failed).
Developer ID, installed lifecycle, Keychain, remote deployment, helper, and
release gates remain open. Evidence:
`evidence/2026-09-15-startup-config-boundary.md`.

Broker persistence migration now performs an in-transaction final readback of
the schema marker and complete ordered registry (source revision `7ce59c1`).
Focused migration tests pass 3/3; the non-overlapping package regression passes
538 total (532 passed, 6 skipped, 0 failed). Physical disk recovery,
production backups, Keychain deployment, installed recovery, and release
acceptance remain open. Evidence:
`evidence/2026-09-15-schema-migration-readback.md`.

Runtime policy authority arrays now require dense bounded data-only shapes
before authorization or capability discovery (source revision `d1f96f2`).
Focused hostile-array tests pass 2/2; the non-overlapping package regression
passes 539 total (533 passed, 6 skipped, 0 failed). ADR-0004, production
signer/Keychain, installed reload, and capability enablement remain open.
Evidence: `evidence/2026-09-15-policy-array-boundary.md`.

Broker capability-family limit configuration now requires a plain data record
before default-limit merging (source revision `0a97e3f`). Inherited and
accessor-shaped overrides fail closed without reading a limit. Focused Broker
constructor tests pass 2/2; the non-overlapping package regression passes 539
total (533 passed, 6 skipped, 0 failed). Process-wide/adapter quotas, kernel
and disk limits, production packaging, and capability enablement remain open.
Evidence: `evidence/2026-09-15-broker-family-limit-boundary.md`.

Durable request-admission limit validation now applies the same plain-data
boundary inside `BrokerStore` (source revision `999435d`). Inherited and
accessor-shaped global/session/family limit records fail closed before any
value read or request-row insertion. Focused persistence validation passes 1/1;
the non-overlapping package regression remains 539 total (533 passed, 6
skipped, 0 failed). Kernel/process quotas, disk exhaustion, and production
service evidence remain open. Evidence:
`evidence/2026-09-15-admission-limit-boundary.md`.

Active mutation approval revalidation now runs during Broker pre-dispatch,
control callbacks, and final readback (source revision `b4cac00`). A revoked
or expired consumed approval cancels active work and prevents success
publication; started Jobs remain `unknown`. Focused Broker verification passes
1/1 and the non-overlapping package regression remains 539 total (533 passed,
6 skipped, 0 failed). Human approval UI/channel, protected Keychain,
unattended ownership, and production evidence remain open. Evidence:
`evidence/2026-09-15-active-approval-revalidation.md`.

Edge startup and HTTPS allowlist configuration now require plain records and
dense bounded data-only host/origin arrays (source revision `04fcffc`).
Inherited, accessor, symbolic, and sparse authority data fail closed before
URL/path validation or listener setup. Focused Edge tests pass 2/2; the
non-overlapping package regression passes 540 total (534 passed, 6 skipped, 0
failed). TLS/key lifecycle, remote deployment, launchd installation, and
capability enablement remain open. Evidence:
`evidence/2026-09-15-edge-config-shape-boundary.md`.

Edge contract loading now rejects non-data records and unknown top-level
contract fields (source revision `fa0dc50`) before MCP tool construction.
Focused registry tests pass 2/2; the non-overlapping package regression passes
541 total (535 passed, 6 skipped, 0 failed). Handler completeness, signing
provenance, remote deployment, and capability enablement remain open. Evidence:
`evidence/2026-09-15-contract-registry-boundary.md`.

MCP capability readback now validates plain response data, dense bounded
capability arrays, governed item fields, and optional Broker `scopes`/`reason`
metadata (source revisions `0b8c7e2`, `3f65dc8`). Unknown, accessor, symbolic,
and sparse structures fail closed before tool registration. Focused Edge tests
pass 2/2; the non-overlapping package regression passes 542 total (536 passed,
6 skipped, 0 failed). Broker handler completeness, remote deployment, and
capability enablement remain open. Evidence:
`evidence/2026-09-15-mcp-capability-boundary.md`.

Edge principal projection now rejects non-data identity metadata and
accessor/sparse/symbolic scope arrays before governed identity creation (source
revision `ce198e1`). Focused projection tests pass 3/3; the non-overlapping
package regression passes 543 total (537 passed, 6 skipped, 0 failed). OAuth
provider behavior, key rotation, remote deployment, and capability enablement
remain open. Evidence:
`evidence/2026-09-15-principal-projection-boundary.md`.

Direct policy authorization now rejects malformed projected scopes and target
records before policy matching (source revision `88d9179`). Dense known-scope
arrays and canonical policy targets are required even for exported helper
calls. Focused policy tests pass 2/2; the non-overlapping package regression
passes 544 total (538 passed, 6 skipped, 0 failed). Production signer/Keychain,
installed reload, and capability enablement remain open. Evidence:
`evidence/2026-09-15-policy-input-boundary.md`.

Scope authority is now consistent at both request parsing and direct tool
authorization boundaries (source revision `cb704af`). Principal
scope arrays must be dense, known, unique, and bounded by the registered scope
set; malformed lists fail with `AUTH_INVALID` before policy lookup. Focused
policy/security-fuzz verification passes 15/15; the non-overlapping package
regression passes 545 total (539 passed, 6 skipped, 0 failed). Production token issuance,
cross-process identity packaging, and capability enablement remain open.
Evidence: `evidence/2026-09-15-scope-boundary.md`.

Target authorization now independently requires an enabled principal grant and
checks every requested scope against that grant (source revision `d785eb0`).
Disabled grants fail with `POLICY_DENIED`; out-of-grant scopes fail with
`SCOPE_DENIED` before target-rule matching. Focused policy/security-fuzz
verification passes 16/16; the non-overlapping package regression passes 546
total (540 passed, 6 skipped, 0 failed). Production policy distribution and
capability enablement remain open. Evidence:
`evidence/2026-09-15-target-grant-boundary.md`.

Queued-job kill-switch reconciliation now preserves read-only Jobs when the
`mutations` switch is disabled and cancels only the explicit mutation tool
allowlist (source revision `6bf29d4`). The `global` switch remains an
all-capability stop; process, GUI, destructive, and privileged mappings remain
independent. Build and a temporary BrokerStore smoke pass; the non-overlapping
package regression remains 546 total (540 passed, 6 skipped, 0 failed).
Evidence: `evidence/2026-09-15-kill-switch-scope-isolation.md`.

The mutation kill-switch mapping is now fail-closed for future tools (source
revision `fe6a187`): known read-only tools are the only queued Jobs preserved;
unknown or newly introduced tools are cancelled until explicitly classified as
read-only. Build and a temporary BrokerStore smoke pass; the non-overlapping
package regression remains 546 total (540 passed, 6 skipped, 0 failed).
Evidence: `evidence/2026-09-15-kill-switch-fail-closed.md`.

Broker-owned Job records now persist the admitting Edge identity in schema
version `11` (source revisions `e0b9db8`, `66688ec`, `9a52c59`, `8dbbd67`, `08c8100`, `b31cf4c`). All Broker mutation Job
paths bind the authenticated request Edge; idempotent reuse rejects a different
Edge, and legacy Jobs migrate with null provenance. Edge revocation now cancels
only matching queued Jobs while null or malformed provenance fails closed
conservatively. Edge-key revocation now has the same precision through persisted
key identity. Restarted guest recovery also rechecks a persisted Job Edge before
status lookup, including Edge-key revocation checks. Build, typecheck, lint, and a temporary schema/readback and
revocation smoke pass; the non-overlapping package regression remains 546
total (540 passed, 6 skipped, 0 failed). Evidence:
`evidence/2026-09-15-job-edge-provenance.md`.

Edge authentication identity validation is now owned by the keyring itself
(source revision `a2580e0`). Direct `EdgeKeyring` construction rejects malformed
or traversal-shaped Edge/key IDs before authority is loaded, and config,
persisted Job provenance, and `Broker.revokeEdge` reuse the same bounded Edge
identity predicate. Focused keyring/config tests pass 9/9; build, typecheck,
lint, contract verification, and diff checks pass; the non-overlapping package
regression now passes 547 total (541 passed, 6 skipped, 0 failed). This closes a constructor
versus loader validation drift but does not close production key distribution,
Developer ID provenance, or installed-service evidence. Evidence:
`evidence/2026-09-15-edge-keyring-identity-boundary.md`.

Maximum Edge/key identity length is now consistent across admission, persisted
Job provenance, and operator revocation (source revision `6fdc725`). A 128
character Edge plus 128 character key yields the supported 257-character
composite identity; keyring and Authority Control boundary tests accept it,
while malformed identities remain rejected. The non-overlapping package
regression passes 549 total (543 passed, 6 skipped, 0 failed). This remains
local bounded-identity evidence; production key distribution and installation
evidence remain open. Evidence:
`evidence/2026-09-15-edge-key-identity-length.md`.

The disabled-by-default `mac_ui_type` slice is now implemented behind the same
snapshot, approval, Job, revocation, and readback boundary as `mac_ui_action`.
(source revision `adf9fd8`).
Bounded text and nine allowlisted keys are delivered through a bounded
ProcessSupervisor stdin channel, so input never appears in argv or persisted
Job output; secret-like input, secure or redacted snapshots, non-text controls,
stale targets, and focus/readback drift fail closed. Focused UI, policy-loader,
and process-supervisor tests pass; the non-overlapping package regression
passes 553 total (547 passed, 6 skipped, 0 failed). Real Accessibility-
permission, focus-race, and adversarial application evidence remains open.
Evidence: `evidence/2026-09-15-ui-type-boundary.md`.

BrokerStore Job state invariants are now enforced at the persistence readback
boundary (source revision `9f8a927`). Stored state/result
class combinations, lifecycle timestamps, lease fields, and cancellation
markers must agree or the row fails closed as `AUDIT_UNAVAILABLE`. A durable
running-Job cancellation revision also prevents a late `completed/success`
transition; recovery must retain `UNKNOWN`. Focused invariant and corruption
tests pass; persistence regression remains green. Disk-exhaustion, production
Keychain/code-signing identity, and ADR acceptance remain open. Evidence:
`evidence/2026-09-15-job-state-invariants.md`.

BrokerStore Request state invariants are now enforced at the persistence
readback boundary (source revision `f607f41`). `RECEIVED`, authorization,
intent, running, and terminal result classes are cross-checked with mutation
approval and Job linkage; timestamp rollback and malformed identifiers fail
closed as `AUDIT_UNAVAILABLE`. Focused request corruption tests pass 3/3; the
non-overlapping package regression passes 558 total (552 passed, 6 skipped, 0
failed). Evidence: `evidence/2026-09-15-request-state-invariants.md`.

Audit-event readback invariants are now enforced at the persistence boundary
(source revision `ed22f71`). Audit sequence ordering, bounded identity/text
fields, event/decision enums, timestamp, hash shape, and strict evidence JSON
are validated before audit verification or caller readback. Focused audit-row
corruption tests pass 1/1; the non-overlapping package regression passes 559
total (553 passed, 6 skipped, 0 failed). Evidence:
`evidence/2026-09-15-audit-row-invariants.md`.

Audit events are now validated before persistence as well as on readback
(source revision `3cc9c80`): malformed identity/text, event, decision,
timestamp, or evidence budgets fail closed before an SQLite row is written.
Focused audit write/read tests pass 2/2; the non-overlapping package
regression passes 560 total (554 passed, 6 skipped, 0 failed). Evidence:
`evidence/2026-09-15-audit-row-invariants.md`.

The current physical-host `mac_app_list` readback passes 4/4 at source revision
`c4bf986`, including the real running-app inventory case and fixed-command,
bounded-result, redaction, and malformed-result checks. This remains read-only
host evidence; GUI mutation, Accessibility permission, packaging, and final
readback gates remain open. Evidence:
`evidence/2026-09-15-app-inventory-host-readback.md`.

The current physical-host Accessibility probe for Finder fails closed with
stable `POLICY_DENIED` when Accessibility permission is absent, without
returning UI content. Permission-granted observation, focus races, GUI
mutation, packaging, and final readback remain open. Evidence:
`evidence/2026-09-15-ui-permission-denial-host-readback.md`.

The current production dependency audit reports zero high-severity-or-greater
npm advisories with `npm audit --omit=dev --audit-level=high`. This is
point-in-time dependency evidence only and does not close native signing,
runtime isolation, or release review gates. Evidence:
`evidence/2026-09-15-dependency-audit.md`.

The L5 privileged-helper boundary suite passes 38/38, covering independent
peer/HMAC authentication, replay rejection, fixed operation allowlists, typed
payloads, helper-owned status, trailing frames, denied peers, Job binding, and
active revocation. No root command or real privileged mutation was executed;
production signing, installation, Keychain, approval UI, and enablement remain
gated. Evidence: `evidence/2026-09-15-helper-boundary-38-tests.md`.

The helper/install-plan focused boundary suite passes 47/47 on the physical
macOS host at source revision `3d9e326`. It covers fixed per-user and
root-domain package plans, signature/readback binding, socket separation,
native peer identity, exact revision preconditions, host-only confirmation,
non-root rejection, and operation recovery. No root command, launchd
bootstrap, package install, reboot, shutdown, or privileged mutation was
executed. Developer ID provenance, protected production Keychain material,
real root-domain lifecycle, and independent release review remain open.
Evidence: `evidence/2026-09-15-helper-install-plan-47-tests.md`.

The local CI-equivalent canonical-JSON native check passes all 5/5 vectors and
`npm audit --audit-level=high` reports zero vulnerabilities at source revision
`48d5b12`. This is local, point-in-time evidence; it does not claim a remote
GitHub Actions run or close packaging, signing, runtime-isolation, or release
review gates. Evidence: `evidence/2026-09-15-ci-local-equivalent.md`.

BrokerStore Approval readback now enforces single-use lifecycle invariants at
source revision `28b26db`. Corrupted consumption counters, expiry ordering,
revocation pairing, identity/target/digest fields, and revision values fail
closed as `AUDIT_UNAVAILABLE` before approval authority is used. Focused
approval authority and corruption tests pass 14/14; protected production
Keychain/cross-process storage, human approval UI, unattended ownership, and
ADR acceptance remain open. Evidence:
`evidence/2026-09-15-approval-row-invariants.md`.

The non-overlapping package regression after the Approval readback change
reports 563 tests total (557 passed, 6 explicitly skipped, 0 failed). The
existing `broker.test.js` and `persistence.test.js` processes were excluded
because they were already running; no test was restarted or killed. Evidence:
`evidence/2026-09-15-approval-row-invariants.md`.

BrokerStore revocation and kill-switch readback now validates authority rows at
source revision `e11127e`. Malformed query identities fail with
`PRECONDITION_FAILED`; corrupted persisted rows fail closed as
`AUDIT_UNAVAILABLE` before policy, Job cancellation, or capability evaluation.
Focused Authority Control IPC, Policy, and corruption tests pass 15/15.
Production Keychain distribution, installed operator recovery, external
rollback detection, and ADR acceptance remain open. Evidence:
`evidence/2026-09-15-authority-row-invariants.md`.

The non-overlapping package regression after the authority-row change reports
565 tests total (559 passed, 6 explicitly skipped, 0 failed). The existing
`broker.test.js` and `persistence.test.js` processes were excluded because
they were already running; this remains bounded local evidence rather than a
fresh full-suite run. Evidence:
`evidence/2026-09-15-authority-row-invariants.md`.

Broker startup now scans all seven persisted replay ledgers after migration
and rejects malformed identities, nonce formats, timestamp ordering, or guest
ledger over-capacity as `AUDIT_UNAVAILABLE` before runtime or admission
decisions (source revision `100133e`). Focused replay corruption tests pass
7/7; the combined replay/Approval/Authority slice passes 12/12, and the
non-overlapping package regression passes 572 total (566 passed, 6 explicitly
skipped, 0 failed). Broader canonicalization, retention, protected Keychain,
installed recovery, external rollback detection, and ADR acceptance remain
open. Evidence: `evidence/2026-09-15-replay-row-invariants.md`.

Broker startup now validates every Policy/configuration history row and active
singleton after migration, binds active identities to matching history, and
repeats the checks in identity getters (source revision `7a34191`). Malformed
revisions, digests, timestamps, Policy metadata, or active/history mismatches
fail closed as `AUDIT_UNAVAILABLE`. Focused configuration plus Policy and
policy-signer tests pass 26/26; the non-overlapping package regression passes
579 total (573 passed, 6 explicitly skipped, 0 failed). Production Keychain
distribution, installed recovery, external rollback detection, and ADR
acceptance remain open. Evidence:
`evidence/2026-09-15-configuration-row-invariants.md`.

Restart reconciliation now rejects a recovery timestamp earlier than a
persisted Request received/updated time or Job created/start/heartbeat time
before any state transition (source revision `5148a8b`). Focused Request, Job,
and runtime tests pass 9/9; the non-overlapping package regression passes 582
total (576 passed, 6 explicitly skipped, 0 failed). Crash ownership, real
clock/rollback behavior, production Keychain, installed recovery, external
rollback detection, and ADR acceptance remain open. Evidence:
`evidence/2026-09-15-reconciliation-clock-order.md`.

## Personal owner terminal expansion (2026-10-01)

The owner explicitly requested terminal and CLI control of their Mac. O1 adds the independently enabled `mac_terminal_exec` capability under `mac.terminal.exec`, with authenticated owner grants, exact delegated approvals, durable Jobs, bounded output, cancellation and audit. This mode executes arbitrary commands under the macOS owner account and makes no isolation claim. R1/W1/G1 and isolated task-run acceptance remain unchanged. Online O1 enablement and public OAuth verification passed at runtime source revision `fa215d61ba553c306127a0f0a676dffd39bd6cc3`. Implementation and operating limits are recorded in [Owner terminal operations](docs/owner-terminal.md); final results are in [verification evidence](evidence/2026-10-01-owner-terminal-control.md).


## October 2, 2026: independent terminal OAuth connection

Implemented an explicit offline opt-in for `/terminal/mcp` (O1 24 scopes), while
preserving fresh `/mcp` V2 consent (27 scopes). Clients, transactions, codes,
grants, refresh/replay checks, browser cookies and status/revocation endpoints
are bound to their resource; legacy records remain at the origin's `/mcp`.
Auth and Edge share existing owner keys/policy but use separate providers,
verifiers, status monitors and MCP handlers. Terminal consent discloses owner
shell/CLI authentication-state access accurately. Under shared policy the O1
scope set projects 43 tools, including five existing Git worktree/review tools.

Independent review found and reproduced a P1 in refresh scope-reduction
monitoring: a newer narrow token could overwrite old active terminal authority.
The fix retains each accepted scope only until its own latest token expiry.
Independent revalidation passed propagation retries, token arrival orders and
precise expiry. Latest full regression: 1603 tests, 1585 passed, 18 existing
opt-in cases skipped, zero failures. Build, typecheck, style, doc links and
process-boundary audit passed. Immutable source release: `8165721`.

Rollout enabled paired configuration after a full stopped-state backup, updated
only Mac-specific tunnel routes and switched PM2 to the immutable release.
Default V2 public OAuth lists 48 tools and passes 26 reads; terminal public OAuth
lists 43 tools and passes the same reads plus real 31-second CLI execution,
network/file access, idempotency, Job status, timeout and active grant revocation.
Final scope-reduction execution evidence is recorded in
`evidence/2026-10-02-independent-terminal-oauth.md`.

## October 2, 2026: Codex native terminal connection completed

Added and authenticated the independent `mac-terminal` connection in the owner
Codex configuration. Auth now permits exact allowlisted canonical IPv4 loopback
callbacks with an explicit unprivileged port; issuer/resource URLs still require
HTTPS. Codex uses `http://127.0.0.1:61989/callback`, S256, and the separate terminal
resource. Only its `mac_terminal_exec` client approval is automatic; global
approvals and the default V2 connection remain unchanged.

Actual Codex 0.153.4 required MCP 2025 compatibility. The independent terminal
endpoint now uses the official SDK's stateless legacy handler behind the same
authentication and Broker authorization, while default V2 stays modern-only.
Independent review reproduced an SDK pre-abort race; captured HTTP/tool signals
now prevent terminal delivery before, during and after factory construction and
cancel activity on disconnect. All 109 Auth and 81 Edge tests passed, plus
independent normal/cancelled delivery checks.

Native AI execution succeeded without a confirmation: owner identity, cwd,
Git and Node version commands returned exit 0 with a durable completed Job.
A 150 ms timeout stopped `/bin/sleep 3`, with durable failure and cleared process
metadata. Default V2 still passed 48 tools/26 public reads. Bundled Codex 0.159.2
also reports the connection OAuth-authenticated. Live source is `8066356`, with
stopped-state backups and saved PM2 configuration. Details:
`evidence/2026-10-02-codex-native-terminal-connection.md`.

## October 2, 2026: Chrome focus protected-session diagnosis

PARTIAL: current physical MCP health/inventory pass, but Chrome focus reproduces
PRECONDITION_FAILED because the Mac is locked. Workspace/system AX both identify
loginwindow; activation is accepted but cannot transition. Production GUI AX and
Screen Recording permissions are true. This differs from the earlier repaired
AX/CG title-correlation failure. Source now diagnoses protected sessions, checks
activation, uses one monotonic focus deadline, independently verifies app/window
focus, and rechecks capture identity. Full regression: 1657 total, 1639 passed,
18 existing conditional skips, zero failures. Finder policy denial and System
Settings secret-boundary denial pass through real MCP. Production/native identity
is unchanged while owner unlock and physical 20/20 focus/observe, current Chrome
JPEG/AX and multi-window acceptance remain pending. Evidence:
`evidence/2026-10-02-chrome-focus-protected-session.md`.

## October 4, 2026: MCP usability review fixes (source only, not deployed)

PARTIAL: triaged an external nine-item usability report against source and the
live MBA service. Confirmed and fixed: `mac_storage_analysis` now stops at a 20 s
traversal budget with a partial-result warning and, without `roots`, defaults to
content-readable roots instead of the metadata-only `/`; `mac_capabilities` adds
`authorized_roots` (only for callers holding a `mac.files.*`, `mac.storage.*` or
`mac.project.*` scope); `mac_process_inspect` returns `TARGET_NOT_FOUND` or
`POLICY_DENIED` instead of "Process worker failed"; an unprefixed `job_id` gets an
explicit `job:<id>` message (a well-formed unknown id already returned
`TARGET_NOT_FOUND`); `mac_ui_observe` points to `mac_app_focus`; path errors explain
that `~` is not expanded and point to `authorized_roots`; `mac_log_tail` reports how
many malformed records were omitted. Not changed: `include_listeners` already
warns that listener data is unavailable on the current adapter, and Docker
`include_storage` is implemented behind policy; `mac_service_status` still has no
way to list its allowlist. Focused tests pass (221 broker/edge, new unit tests for
each fix); `contract-conformance` and one filesystem pressure test fail identically
on the unmodified baseline (volume-identity check). The running MBA service still
needs a restart on the new build to expose these changes.

## October 4, 2026: second MCP read-only review fixes (source only, not deployed)

PARTIAL: triaged a 31-call read-only report against source, a real repository and the MBA
policy. Confirmed and fixed: `mac_git_log` returned only the first commit and
`mac_git_branch_list` prefixed every branch after the first with U+FFFD because
`git --format` adds a newline between NUL-terminated records (parsers now split on
`\0\n`; verified on a real checkout: 5 of 5 commits, clean branch names, no false
"redacted" warning); `mac_log_tail` counted wrapped multi-line messages as malformed and
returned a half-cut final line (continuation lines are now folded into their record, a
cut-off tail is dropped with a warning, messages are capped at the contract's 8192);
`mac_docker_inspect` reported IPv4 and IPv6 bindings of one port twice; `cpu_percent` is
rounded to two decimals. The `mac_execution_audit` / `mac_codex_preflight` denial is
policy, not a bug: the MBA policy grants `mac.project.read`, `mac.agent.read`,
`mac.audit.read` and `mac.task.run` only for `/Users/yapweijun/DevelopmentProjects/Mac-Operator-MCP`
(the `Documents/GitHub` clone has git/package/write scopes only), while capabilities reports
a tool enabled when any project qualifies. `mac_capabilities` now also lists
`authorized_projects` (path plus the caller's scopes) and `authorized_services`, and the
target-denial and service-id messages point to them. Documentation only: `mac_read_file`'s
`sha256` covers the returned (possibly truncated) content. Not changed: storage analysis
still cannot size a whole disk (it now says sizes are lower bounds when truncated), network
listeners and Docker storage facts stay unavailable behind their existing warnings, and
`mac_project_summary` only returns a tree when `include_tree` is set. Focused tests pass;
the remaining failures are the existing native/virtualization and volume-identity ones that
also fail on the unmodified baseline, plus timing-flaky snapshot tests. Not deployed.

## October 4, 2026: third MCP review fixes (full-test report; source only until deployed)

Triaged a 12-item mba-mcp full-test report with ten read-only investigators, implemented the
confirmed fixes and had six adversarial lenses (47 agents) review them; every confirmed
finding that mattered was fixed before commit. Fixed: `mac_storage_analysis` timeouts were not slow traversal
but macOS privacy prompts (TCC) raised when the Broker opened `Library/CloudStorage` File
Provider domains, parking the worker thread past its deadline; every traversal (storage, find,
recent, search, discover) now skips `Library/CloudStorage`, the storage budget derives from the
tool timeout, and a timeout now explains the likely cause. `mac_project_summary` trees are capped at
48 KiB serialized (flag and warning set), `mac_recent_files` ranks newest first, excludes
directories, keeps a bounded pool for the 32 MB worker and tolerates an unreadable directory,
`mac_policy_explain` adds static reason codes (OUTSIDE_AUTHORIZED_ROOTS, ROOT_CAPABILITY_NOT_GRANTED,
DENIED_ZONE, SECRET_PATH_ACCESS, TARGET_NOT_AUTHORIZED, ...) via `BrokerError.reasonCode`, and the
direct "outside authorized roots" error no longer mislabels a path inside a root that lacks the
capability. `mac_log_tail` validation names the bad argument; capabilities lists
`authorized_log_sources`; `mac_execution_audit` mirrors data.truncated; `mac_read_file` warns that
sha256 covers only returned bytes; `mac_test_run` rejections state the profile budget in ms and
deadline failures state the phase. Contract text for health, size_bytes, recent files and
max_runtime was corrected. Not done (decisions or larger work): worker progress snapshots for any
blocked native call, optional max_runtime, real network listeners and Docker storage, deletion of
leftover task branches and syncing the DevelopmentProjects clone (documented in the runbook), and
capabilities lists ignoring finite-set/deny refinements. Owner action for full protection: add
`Library/CloudStorage` to the signed policy's deny_relative_paths. Tests: 1606 pass; failures are
the known baseline set (volume-identity pressure test, contract-conformance, four native
virtualization tests) plus load-sensitive worktree tests that pass in isolation. Auth tests need Node 24.

## October 4, 2026: fourth MCP review triage (40-call read-only report; source only until deployed)

Verified six new claims against source. Fixed: `mac_find_files`, `mac_recent_files`, `mac_search_text` and
`mac_project_discover` now return a warning whenever `truncated` is set (result limit reached versus a fixed
traversal budget ending the breadth-first scan, which misses deep paths under a large root); `mac_log_tail`
states that an output-limited `log show` returns the oldest records of the window and misses the newest
(use a smaller `since_seconds`); `mac_read_file` with `encoding=metadata` no longer sets `truncated`;
`mac_project_summary` trees cap each directory at 40 entries so one folder (for example `evidence/`) cannot
starve siblings. Not changed: `mac_search_text` latency (a synchronous bounded content scan, not a defect),
and `mac_storage_analysis` consumers deliberately list nested aggregates (`.git` and `.git/index`). The
reporter's observations may also reflect an older build: CloudStorage skipping and recent-file ranking were
already fixed in the previous entry. Tests: broker, inspector and log suites pass; the filesystem pressure
test fails identically on the baseline.

## October 4, 2026: fifth MCP review triage (33-call read-only report; source only until deployed)

HIGH, fixed: `mac_read_file` returned an exported API key from `~/.zshrc`. Two gaps: shell startup files
(`.zshrc`, `.zshenv`, `.zprofile`, `.zlogin`, `.bashrc`, `.bash_profile`, `.profile`, `.envrc`) were not denied by
name, and the generic `api_key|token|secret|password = value` signature began with `\b`, which never matches
after `_` (`KB_API_KEY=...`, `GITHUB_TOKEN=...`); content scan and log redaction now use a
non-alphanumeric lookbehind. Also fixed: `mac_log_tail` now narrows the window (x1/4, up to four times)
until the newest records fit the output budget and says so; `mac_git_diff` accepts ancestor forms such as
`HEAD~1` and the error explains what is allowed; `mac_job_status` rejects a bare id with a message naming the
`job:<id>` form; `mac_system_summary` prefixes the macOS product version. Not changed: listeners and Docker
storage stay unavailable behind warnings, the `Documents/GitHub` clone is a stale second checkout
(owner action: pull it), and `mac_project_summary` succeeding there is correct (tree is empty unless
`include_tree` is set), `running_only` XPC helper noise. Owner action: rotate the exposed `KB_API_KEY`.
Tests: 1620 pass; failures are the known baseline set plus the container-snapshot test, which fails
identically without these changes.

## October 4, 2026: sixth MCP review triage (development-tool probe; source only until deployed)

Fixed: `mac_pr_prepare` listed `INTENT_RECORDED` / `AUTHORIZED` audit rows as test evidence before any run had a
result; only outcome classes of runs that executed now count and the empty case reads "No completed validation run
recorded". Error text now explains: the `codex/` branch prefix (with the full rule and an example), that UI
`element_ref` values come from a fresh `mac_ui_observe` with a capture mode, are session-bound, and expire or are
consumed after use, and that a focused-input approval is invalidated by an earlier `ui_type` or focus change.
By design, not changed: managed worktrees under `DevelopmentWorktrees/MBA-MCP` are denied to ordinary filesystem
tools by the signed policy (the runbook requires every ordinary root to deny the private worktree root), so
`mac_write_file_atomic` / `mac_apply_patch` cannot write there; code changes inside a worktree belong to
`mac_codex_run`, validated by `mac_test_run` / `mac_build_run`. Making worktrees writable would be a signed-policy
decision for the owner. Also unchanged: `mac_test_run` container start and staging overhead, empty
`mac_job_status` stdout while a container job runs, and `mac_app_focus` raising the window (its contract says
so). Owner cleanup: TextEdit Untitled window with probe text, branch `codex/claude-mba-probe`.

## October 4, 2026: seventh MCP review triage (second development-tool probe; source only until deployed)

Root cause of the "unexplained" build_run cancellation, from the MBA ledger: the job started 19:27:16 and was cancelled
at 19:28:44, which is exactly the approval/token expiry (`expiresAtMs`). A task's authority is bound to the 5-minute
access token (`ACCESS_SECONDS = 300`, documented in `oauth-login-design.md`), so a ~100 s build started with 88 s of
token left was cancelled with reason "Active task authority ended"; the rerun with a fresh token (221 s left) succeeded.
Not a defect in the binding (work must not outlive its grant) but it was unexplained: the job now reports that its
access token expired (with the time) or that authority was revoked, and the accept receipt warns when the remaining
token lifetime is shorter than the task budget. `mac_pr_prepare` test_evidence omitted the cancelled build because
failure completions carry no worktree/task evidence; completions are now matched through the request id of the task's
authorization row. `mac_git_worktree_create` / `mac_git_branch_create` input schemas now require the `codex/` prefix
with a description. Not reproduced: the claimed `mac_job_status` lag (the ledger shows polls at 19:25:29 and 19:25:33
running, finished 19:25:44, and the next poll at 19:26:20 completed). Unchanged by design or owner decision: worktree
writes through the ordinary filesystem tools (denied by signed policy, see the sixth entry), the 120 s profile budgets
(host-owned development runtime config; staging dominates), and a longer access-token lifetime.

## October 4, 2026: worktree removal also deletes the task branch (source only until deployed)

`mac_git_worktree_remove` now runs `git branch -d` on the managed `codex/...` task branch after the worktree is
removed and recorded. `-d` refuses unmerged commits, so work is never lost: such a branch is kept and reported with
`branch_deleted: false` plus a warning. The removal itself never fails because of the branch step, and a retry with
the same idempotency key only re-attempts the cleanup. The contract output gained optional `branch_name` and
`branch_deleted`. Existence is read with `for-each-ref` so a Git failure is not mistaken for an absent branch.
New tests cover deleted, kept-unmerged and retry. Not deployed.

## October 4, 2026: eighth MCP review triage (nine-claim report; source only until deployed)

Verdicts. C1 true: a worktree could not be removed because of four mechanisms, namely an unfinished job pinning the
whole project (including other principals' jobs and unknown jobs nobody can cancel), a clean-status rule that counts
ignored files with no tool able to discard them, a removed task id whose key and record could not be reused, and a
single opaque refusal message for all of these. C2 by design, with the message fixed: ordinary file tools stay out of
managed worktrees. C3 partial: the token-expiry cause was already explained in the seventh entry; that staging
dominates wall time was never measured, so the sixth and seventh entries' "staging dominates / unchanged" rationale is
corrected here and phase timing was added. C4 true (cancel of a finished job). C5 true, stated precisely: the outcome
row of the failed git run was written but invisible to project-scoped audit reads, and the real defect was a git Job
stranded as `unknown` that pins the worktree. C6 true (failed job without a failure cause). C7 stale or partial
(branch and `base_ref` schema drift). C8 true, including the `mac_pr_prepare` window bug (finished runs could fall out
of the audit window and the oldest 32 outcomes were kept). C9 partial (idempotency key behaviour).

Fixed (commits on `triage/eighth-mcp-review`): `176e6cf` worktree removal resolved by record state, state-specific
create/remove conflict messages, branch pre-check, status counts instead of file names, job-pin message naming the
caller's jobs, list warnings for pending/removing records. `6561952` git stage/commit Jobs fail cleanly before the
spawn boundary, failure rows carry project/worktree/task/job, clearer empty-index text. `178dfbba` `mac_execution_audit`
cursor paging with a correct `truncated`, task-scoped `mac_pr_prepare` test evidence (newest 32, chronological).
`346c009` cancel of a finished job is `CONFLICT` before approval; optional `outcome_class` on `mac_job_status`.
`590e96f` token-expiry warning and cancel text with new-key advice, `IDEMPOTENT_REUSE` warning on replayed task
receipts. `f58b194` the managed-worktree denial names the cause (reason code `MANAGED_WORKTREE_PATH`). `42d167b`
idempotency conflicts name the holding job and the first differing binding; `idempotency_key` descriptions in the 12
contracts listed under Deployment. `fa54b2b` `phase_ms` on completed container runs in `mac_execution_audit`. `8fc263c` branch_name rules and a
narrowed `base_ref` pattern in the input schemas.

Correction to the sixth entry: lifting the worktree denial is not only "a signed-policy decision". The denial is
derived by `v2FilesystemRoots` / `assertV2Policy` (`packages/auth/src/v2-policy.ts`) and enforced by
`DevelopmentGateway.assertProtectedStorage` at startup and in every plan, so it also needs code changes, a
per-principal/per-task path authorization and a new signed policy revision. The denial also applies to reads, not only writes.

Deliberately not changed: remove() still does not accept pending records and pending/removing records are not
auto-healed; no tool discards ignored files or uncommitted changes; the 256-record inventory cap still counts removed
records; no stderr marker for timeouts; no change to timeout/teardown accounting; no JobState/JobResultClass widening
and no persisted job column; no schema migration (`BROKER_SCHEMA_VERSION` unchanged); no advisory empty-index
pre-check before approval, so a single-use approval is still consumed by a pre-spawn precondition failure; no
session/Edge comparison in the write/terminal pre-checks. Git failures after the spawn (a missing untracked path in an
existing directory, a staged-secret denial after `git add`, a non-zero `git commit`, "did not advance HEAD") still
strand the Job as `unknown`, so C5 is not fully closed. Runtime behaviour of `base_ref` is unchanged (`HEAD~1` not accepted).

Owner decisions (each: question; options; recommended default):
1. Discard path for dirty or ignored worktree contents. Options: keep the current rule (commit with
   `mac_git_stage`/`mac_git_commit`, then remove; ignored files cannot be discarded by any tool), or add a reviewed
   discard tool. Recommended: no discard path; keep commit-then-remove.
2. Auto-reconcile of `removing`/`pending` worktree records, and whether remove() may accept `pending` records. Options:
   keep operator-only reconciliation (the runbook's "no MCP reconciliation" rule), or auto-heal after verifying the
   checkout state. Recommended: no auto-reconcile until the approver delegation (item 3) is reviewed.
3. The delegated approver in `personal-development-approval.ts` approves only active-record removal and does not
   approve `mac_job_cancel`, so completed-removal retries and the cancel advice need explicit owner approval. Options:
   extend the approver to those two cases, or leave them owner-approved. Recommended: leave as is until reviewed with item 2.
4. The 256-record inventory cap, which counts removed records. Options: raise the cap, prune the oldest removed records,
   or relax startup validation for removed records. Recommended: prune oldest removed records only.
5. Git Jobs already stranded as `unknown` on the MBA ledger (they pin the project, and the owner decides each).
   Options: reviewed host repair per Job, or a reviewed git-Job reconcile such as the unimplemented `FAILED_RECOVERED`.
   Recommended: reviewed host repair per Job. Find them with this read-only query (run with the broker stopped, or
   `sqlite3 -readonly`; replace `<devProjectRoot>`): `SELECT job_id, tool, state, target_ref, cancel_reason FROM jobs
   WHERE state IN ('queued','running','unknown') AND (target_ref='project:<devProjectRoot>' OR EXISTS (SELECT 1 FROM
   audit_events i WHERE i.event_type='intent' AND json_extract(i.evidence_json,'$.jobId')=jobs.job_id AND
   json_extract(i.evidence_json,'$.project')='<devProjectRoot>'));`. Metadata-less unknown task jobs stay owner-only.
6. Staging-reduction levers (per-profile input scope, runner-wide exclusions, larger staging payload). Options: build
   them now, or wait for data. Recommended: decide after `phase_ms` data exists.
7. Making worktree contents readable. Options: allow ordinary read tools inside worktrees, or add a worktree-scoped
   read tool. Recommended: a separate worktree-scoped read tool.
8. Whether `phase_ms` is persisted on the job for `mac_job_status` (recording it for failed/timed-out/cancelled runs
   was done afterwards, see the October 5 phase-timing follow-up). Options: audit-only (today), or persist it (a schema
   change). Recommended: audit-only until item 6 has data.
9. Idempotency key lifetime (permanent today) and an additive `reused` field on development receipts. Options: keep
   keys permanent, or expire them. Recommended: keep permanent; add `reused` only if clients need it.

Follow-ups: raw ENOENT from `list()`/`verify()` for a missing checkout is not mapped; session/Edge comparison before the
approval is consumed for write and terminal replays (and a clearer `linkRequestJob` mismatch text); teardown time still
counts against the task timeout budget; `mac_policy_explain` discrepancies (`mac_apply_patch` on a worktree target,
git tools on a worktree target); `mac_capabilities.authorized_roots` omits `deny_relative_paths`; historical failure
rows stay invisible in `mac_execution_audit(project_root)`; `assertGitMutationResult` discards stderr; a read-back of
HEAD and the staged digest after a failed git spawn could settle more Jobs as `failed`; pre-existing bug found while
testing: rotating a Job whose Request stays live makes the store unopenable (`Stored Request Job linkage is missing`,
`verifyRequestLedgerIntegrity` / `rotateLedgerArchive`), needs its own change; a second cancel of an already-cancelling
running job still consumes an approval.

Deployment: nothing is deployed. Edge loads `tool-contracts/` at startup, so restart Edge and Broker together and
ship the contracts before or with `broker.js`. Ship together: compiled `broker.js`, `managed-worktrees.js`,
`development-gateway.js`, `git-inspector.js`, `persistence.js`, `task-runner.js`, `container-task-runner.js`,
`idempotency-conflict.js`, `owner-terminal-dispatch.js` and `packages/contracts/dist/errors.js` plus `errors.d.ts`; and
these contracts: `mac_execution_audit`, `mac_job_status`, `mac_git_worktree_create`, `mac_git_branch_create`,
`mac_pr_prepare`, `mac_write_file_atomic`, `mac_apply_patch`, `mac_codex_run` and the 12 contracts with the new
`idempotency_key` description (`mac_build_run`, `mac_codex_run`, `mac_git_branch_create`, `mac_git_push`,
`mac_git_worktree_create`, `mac_git_worktree_remove`, `mac_service_control`, `mac_task_run`, `mac_terminal_exec`,
`mac_terminal_session`, `mac_test_run`, `mac_write_file_atomic`). `phase_ms` needs `broker.js`, `container-task-runner.js`, `task-runner.js` and
`mac_execution_audit.json` rolled out and back together. An old Broker with the new audit contract is compatible. The
first authenticated verification of this set is still pending, and `evidence/` is not updated until then.

Review follow-up (after the independent review of this branch): `unresolved()` now runs behind any in-flight
create/remove so a healthy operation is no longer warned about; the branch pre-flight compares refs exactly and refuses a
parent/child ref conflict before the pending record exists (`deleteTaskBranch` uses the same exact check); the
unfinished-jobs refusal no longer says "none of them are yours" when ids were dropped to fit 512 characters, with a
test of the shrink loop. The `idempotency_key` descriptions and `docs/mba-operational-tools.md` now state what a repeat
returns per tool (a write replays only a completed result; terminal exec replays completed or failed; a repeated
terminal session start is `CONFLICT`).

Tests: full run of 197 files on Node 23.10 (before the review follow-up): 1712 tests, 1674 pass, 3 fail, 16 cancelled.
The 3 failures are pre-existing on main: `filesystem-inspector` "filesystem traversal stays within bounded pressure
budgets", `container-snapshot` "asynchronous snapshot permits authority heartbeats...", and `contract-conformance`
"implemented broker results conform to versioned success and failure schemas". The 16 cancelled are
`process-supervisor` subtests that hit the 120 s timeout under full-suite load (58/58 pass alone).
`packages/auth` tests need Node 24 and were not run.

## October 5, 2026: regression found in the ninth MBA deployment verification (fix on branch, not deployed)

After deploying `v2-usability9-20261005-267cdc2`, `mac_git_worktree_list` returned `POLICY_DENIED` "Primary project
identity changed" for the whole project. Cause: the stored project identity includes the inode of `.git/config`, and
`git branch -d` (added to worktree removal in `60f71ea`) rewrites that file through a lock file and rename, giving it a
new inode with identical bytes. Every removal therefore invalidated every other active managed worktree of the project,
and `list()` verifies all active records, so it failed for all of them. Reproduced with git 2.39.5 (inode changes,
sha256 unchanged) and by comparing the live inventory (stored config inode 120852820, current 127466086, equal digest).
`ManagedWorktrees.verify()` now compares the project identity without the config inode (the config content digest is
still compared), so a real configuration change is still rejected. The regression test removes one worktree and checks
that another stays listed and usable, and that an altered config is still refused; it fails on the previous source.
The live inventory also shows the earlier "task id reused after removal" situation for `mba-fulltest-20261004` (a removed
and an active record on the same path); the active one is the worktree that `list` could not verify.

## October 5, 2026: phase timing for timed-out, cancelled and failed container runs (on branch, not deployed)

The eighth triage entry said only completed runs carry `phase_ms`. The runner already returned `phaseMs` for every
outcome (the in-progress phase is booked when the run ends, and `cleanup` when the container was removed), and the
Broker validator accepts it for every state; the loss was in the Broker, which copied it only into the success
evidence. Now a run that does not succeed writes its `phaseMs` onto the failure completion row: the task path
attaches it to the error it throws (`CANCELLED` including token expiry, `UNKNOWN_OUTCOME`, `TIMEOUT`, `OUTPUT_LIMIT`,
`VERIFICATION_FAILED`, `EXECUTION_FAILED`) through a `WeakMap` keyed by that error, and `auditFailure` adds it to the
evidence. A timeout in the export phase therefore shows `prepare` to `command` with their real durations, `export`
with the time it had run, and `cleanup`. `mac_execution_audit` already projected `phase_ms` from any completion row, so
the only contract edit is the field description. The deadline text in the job `stderr` now ends with a compact
`phases (ms): prepare=..., ..., export=... (in progress), cleanup=...` line (timed-out container runs only; the existing
stderr assertions are prefix matches). Unchanged: `durationMs` and the timeout budget check, the guest result journal,
persistence and schema, host-process runners (no `phaseMs`). Still not exposed by `mac_job_status`. Not deployed.

Compiled files to ship: `packages/broker/dist/broker.js`, `packages/broker/dist/container-task-runner.js` and
`tool-contracts/mac_execution_audit.json` (description only; no `.d.ts` or `task-runner` change). An old Broker with the
new contract description is compatible.
