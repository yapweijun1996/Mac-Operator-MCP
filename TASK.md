# Mac-Operator-MCP Task Ledger

Status: Active
Version: 0.1
Last verified: 2026-09-24 (disposable Virtualization boot probes)

Linux EFI guest boot: after an earlier repack lost the leading dot from
`.boot_repository`, an xorriso-based derivative preserved the original Rock
Ridge tree and EFI record. The development-only, ad-hoc-signed probe booted
Alpine 3.24.2 ARM64 through initramfs, mounted the read-only ISO, installed 28
local base packages, and reached the Alpine welcome banner and `localhost
login:` prompt. The VM had no network, directory-sharing, or socket devices.
Host hard-stop read back `stopped`, with zero later serial bytes. This proves
guest userspace startup, not per-task reset/isolation or hostile-descendant
containment. Public `mac_task_run` remains disabled; overall progress remains
92% (2 PASS, 23 OPEN, 4 BLOCKED). Evidence:
`evidence/2026-09-24-process-containment-candidate-audit.md`.

Guest process stop canary: two runs with fresh EFI variable stores passed
(2/2). In each run, a nested background-shell command launched a `setsid`
descendant in Alpine, and its delayed alive marker arrived after the parent
command returned. The host hard-stopped each VM; both read back `stopped`, no
late marker arrived during either 12-second post-stop window, and post-stop
serial bytes were zero. This is repeatable development-only stop evidence, not
full guest isolation, reset/reuse, or production-runner acceptance. Public
`mac_task_run` remains disabled; overall progress remains 92%. Evidence:
`evidence/2026-09-24-process-containment-candidate-audit.md`.

Containment candidate review: launchd cleanup only targets the job's process
group, Endpoint Security exposes fork as a notification rather than an
authorization event, and the local SDK says nested `sandbox_init` profiles are
ignored. None closes the demonstrated double-fork/`setsid` escape. A
short-lived Virtualization guest per untrusted task is the preferred candidate,
and a development-only ad-hoc-entitled probe now boots Alpine to its login
prompt; two fresh-store guest `setsid` descendant canaries did not outlive host
VM stop. Broader production-shaped Broker and guest reset/isolation evidence
remain unverified. This is not an accepted sandbox decision; `mac_task_run`
remains disabled and progress remains 92%.
Evidence: `evidence/2026-09-24-process-containment-candidate-audit.md`.

Initial Virtualization prerequisite recheck (2026-09-24): at that checkpoint,
the physical host reported Virtualization.framework support but no VM had yet
been booted. Native source syntax and focused lifecycle/native adapter tests
passed 24/24 then. Installed Node remains
unentitled and the host has no valid signing identity; a disposable ad-hoc-
signed copy reads the entitlement successfully and reaches the native image
guard. Later development-only EFI/guest canaries are recorded above; this
initial check did not change production gates. Guest reset/isolation and
hostile-descendant acceptance remain open, and progress remains 92%. Evidence:
`evidence/2026-09-24-process-containment-candidate-audit.md`.

Physical App Sandbox quarantine canary: the hostile D1 double-fork/`setsid`
task confirmed that an escaped descendant survives the helper response. The
canary cleaned up only its exact captured PID/start-time identity and verified
runtime plus restart quarantine: the capability remained unavailable, and a
new approved request was denied with its approval unconsumed and no Job linked.
Startup ledger checks were corrected to bind approval/Job linkage to the
admitted intent even when a terminal Request refines its target. The physical
canary passes as a quarantine check only; it does not prove process
containment. Full regression passes 1,219 tests, skips 16, and fails 0. Public
`mac_task_run` remains gated; overall progress remains 92%. Evidence:
`evidence/2026-09-24-app-sandbox-quarantine-canary.md`.

Persistent host-task quarantine: unknown host `mac_task_run` Jobs now disable
and close the host Runner across Broker restart. A runtime unknown result also
poisons/closes the Runner immediately. Admission reopens only with the exact
no-fork proof, an empty descendant list, and a matching durable
`PROCESS_ABSENT`/`PROCESS_DRAINED` recovery audit. Invalid or unavailable state
fails closed; virtualization guest Jobs remain separate. Five focused tests and
the full regression pass (1,217 passed, 16 skipped, 0 failed). This does not
contain the known App Sandbox double-fork escape or enable public task execution;
overall progress remains 92%. Evidence:
`evidence/2026-09-24-persistent-host-task-quarantine.md`.

App Sandbox canary re-verification: the physical probe and opt-in Auth→Edge→Broker
canary now use the truthful `observer-only` process-tree proof. Full regression
passes 1,212/1,228 (16 skipped, 0 failed), the fixed-path executor probe passes,
and the Auth→Edge→Broker canary passes 1/1. The hostile double-fork/`setsid`
probe still confirms an escaped process survives the task response; it returned
`UNKNOWN_OUTCOME` in 27 ms. Exact PID/start-time cleanup then passed. This does
not close VT-SBX-01/02 or enable public `mac_task_run`; completion stays 92%.
Evidence: `evidence/2026-09-23-app-sandbox-executor-rerun.md`.

App Sandbox shared-container follow-up: tasks now pass through a Broker-owned
single-run admission gate because every staged task directory lives in the
same helper container and same-UID directory modes do not isolate sibling
runs. If the helper returns `UNKNOWN_OUTCOME` or fails after spawn, the current
executor instance is poisoned and rejects further tasks; runner availability
is covered after quarantine. Admission tests pass 2/2, runner quarantine
coverage passes 1/1, and the focused App Sandbox suite passes 15/15. Full
regression passes 1,212/1,228 (16 skipped, 0 failed). This reduces
cross-run exposure and updates runner availability to unavailable, but does not
prove descendant termination, persist quarantine across Broker restart, or
close VT-SBX-01/02; production execution remains disabled. Evidence:
`evidence/2026-09-23-app-sandbox-shared-container-admission.md`.

Virtualization image path-integrity follow-up: system-published images and every
canonical ancestor now reject extended ACL entries in both TypeScript and the
native VM-creation boundary, and ACL readback failures deny startup/revalidation.
The Broker peer adapter and VM lifecycle addon share one native ACL reader; it
supports regular files/directories and rejects symlinks. A Darwin test added
allow-write ACLs to temporary file/directory fixtures and detected both. Full
regression passes 1,209/1,225 (16 skipped, 0 failed). This does not establish VM
boot, guest reset, or public task readiness; overall completion remains 92%.
Evidence:
`evidence/2026-09-23-virtualization-image-acl-boundary.md`.

App Sandbox process-tree proof update: `TaskIsolationProof` now distinguishes
`observer-only` process events from an owned process tree and rejects the
previous unsupported `app-sandbox`/`owned` combination. The App Sandbox runner
remains staging-only; the physical double-fork/`setsid` escape is not fixed.
The regression also proves the false ownership claim is rejected. Latest full
regression passes 1,208/1,224 (16 skipped, 0 failed); public task capability
and overall completion gates remain unchanged at 92%. See ADR-0006 and
`evidence/2026-09-23-app-sandbox-executor-rerun.md`.

Virtualization lifecycle addendum: each staged guest execution and status
recovery now runs inside a serialized fresh-VM-object/start/operation/result/
hard-stop cycle. The native adapter recreates the `VZVirtualMachine` object
from startup-bound configuration only after confirmed stop and restores the
virtio listener; the authenticated Broker result callback runs before stop.
An unconfirmed reset/stop leaves lifecycle `UNKNOWN` and blocks later tasks.
`VirtualizationTaskRunner` refuses availability unless the actual Broker-owned
lifecycle is supplied and identity-matched, closing the direct executor
fallback. The fake-adapter lifecycle and callback ordering are
regression-tested, but no native VM was booted and actual guest-state reset is
unverified. A
timing-sensitive process-descendant fixture was strengthened after the first
full suite exposed its 150 ms race. Full regression passes 1,208/1,224 (16
skipped, 0 failed). Public `mac_task_run`/VT-SBX-01/02 remain gated; overall
completion stays 92%. Evidence:
`evidence/2026-09-23-virtualization-task-scoped-lifecycle.md`.

Authenticated guest-result recovery addendum: schema version 19 now stores the
bounded, redacted response from the virtualization transport before the
Broker returns it. The journal is bound to the admitted guest request and an
atomic audit pair, is preserved in encrypted ledger archives, and is consumed
after restart only after current policy/revocation checks; no task replay is
introduced. Build/typecheck pass and the four focused suites pass 176 tests,
skip 6 host-only cases, and fail 0. This is code-level recovery evidence only:
no guest VM was booted, no native task-scoped hard-stop was exercised, and public
`mac_task_run`/VT-SBX-01/02 remain gated. Evidence:
`evidence/2026-09-23-virtualization-guest-result-journal.md`.

Broker LaunchAgent integrity follow-up: the executable and JavaScript entrypoint
must both reside within the signed `MacOperatorBroker.app`; plan construction
rejects either target when it sits outside the verified artifact. Focused plan,
temporary app-signature, filesystem, and manifest-handoff tests pass 30/30.
The full regression captured with that earlier evidence passed 1,201/1,217
(16 skipped, 0 failed), and
lint/docs/matrix/process-boundary checks pass. The read-only completion audit remains
partial at 92% (2 PASS, 23 OPEN, 4 BLOCKED). No production package was built or
installed. Evidence:
`evidence/2026-09-23-broker-signed-launch-binding.md`.

Virtualization host prerequisite audit: the physical host reports framework
support, but the probe used an intentionally incomplete guest-less
configuration and did not boot a VM. No local guest boot image was found, and
the current Node host is ad-hoc signed without entitlements. If pursued, the VM
entitlement must be designed for the unprivileged Broker host, not added to the
privileged root helper. Guest image acquisition and VM boot remain separate
gates; the runner stays disabled and overall progress remains 92%. Evidence:
`evidence/2026-09-23-virtualization-host-prerequisites.md`.

Runtime follow-up: the native VM bridge and its TypeScript caller now both
require `com.apple.security.virtualization` on the current Broker process;
native VM creation checks again at the boundary. Missing or unreadable
entitlement denies creation. No signing, VM boot, image acquisition, or
capability enablement occurred; overall progress remains 92%.

The repository child-process verifier now includes the three privileged-helper
build/probe scripts it previously flagged. Explicit shell denial and bounded
process settings are checked; the audit reports 15 reviewed scripts and no
unreviewed entries. No packaging or install command was run. Evidence:
`evidence/2026-09-23-process-boundary-script-audit.md`.

Latest App Sandbox process-tree follow-up: the physical double-fork/`setsid`
probe falsified single-process containment. A grandchild escaped the task
process group and remained alive after the helper returned `UNKNOWN_OUTCOME`;
the probe bound its identity by PID/start time, killed that exact process, and
verified it was gone. Do not enable public task execution through this path
until the process-tree boundary is corrected and this adversarial fixture
passes repeatedly. The completion audit remains partial at 92% (2/29 PASS,
23 OPEN, 4 BLOCKED, 0 FAIL). Evidence:
`evidence/2026-09-23-app-sandbox-executor-rerun.md`.

Separate Seatbelt-script evidence: a physical system-published runner now
executes only a Broker-resolved, digest-bound script snapshot through stdin;
script content/path do not enter argv. The probe verified task-root write/read,
denied sibling-root and synthetic `.env` reads, an empty `HOME`/
`SSH_AUTH_SOCK` environment, denied direct loopback access, and a subshell fork
denied by Seatbelt with no marker. The focused opt-in suite passed 17 tests,
skipped 5, and failed 0. The installed SDK says nested `sandbox_init` is
unsupported for an already-sandboxed process. This remains staging evidence
for deprecated `sandbox-exec`, does not fix the App Sandbox double-fork
escape, and does not change 92% overall progress or production gates. Evidence:
`evidence/2026-09-23-seatbelt-script-runner.md`.

Earlier simple-fork App Sandbox executor addendum: the physical macOS arm64
probe was rerun against the existing ad-hoc helper bundle without rebuilding or
replacing it. Fixed-path filesystem, direct-network, persistence, and
credential-zone denials passed; the combined probe allowed one Broker-owned
loopback request and returned `UNKNOWN_OUTCOME` for a hostile background-fork
attempt. The host observed one child identity by PID/start time during the run
and confirmed that exact identity was absent afterward. Probe canaries now use
random UUIDs and exclusive creation. This is bounded development evidence
only: VT-SBX-01/02, production `mac_task_run`, and the overall 92% completion
gate remain open. Evidence:
`evidence/2026-09-23-app-sandbox-executor-rerun.md`.

Current privileged-helper packaging addendum: the macOS arm64 SEA app builder
now verifies the pinned official Node.js v24.21.0 archive and signature,
builds the native adapter with matching headers, packages the Broker/contracts
runtime dependencies, and validates the signed app plus ESM import path.
Duplicate-key and malformed-UTF-8 runtime descriptors are rejected. The
temporary ad-hoc probe passes and cannot enable privileged capabilities. No
Developer ID production signature, notarization, root install/start, or
LaunchDaemon readback was performed; overall completion remains 92% and the
host gates remain open. Evidence:
`evidence/2026-09-23-privileged-helper-app-builder.md`.

Current verification note: the latest full repository regression reports
1,217 total, 1,201 passed, 16 skipped, and 0 failures; older ledger entries
retain the counts recorded when they were written.

Current privileged service-control addendum: the adapter now implements the
five actions in the Broker and tool contract (`start`, `stop`, `restart`,
`enable`, `disable`). Enablement uses fixed `launchctl enable|disable` argv and
strict bounded `print-disabled system` readback; interrupted commands are
recorded as `UNKNOWN_OUTCOME` so the durable Job readback path can reconcile
them. Focused service/helper/contract tests pass 51/51, and the latest full
regression passes 1,185/1,200 with 15 skips and 0 failures. This does not enable the
privileged capability or prove a production root-domain installation.
Evidence: `evidence/2026-09-23-privileged-service-enable-disable.md`.

Current privileged-helper replay-ledger addendum: root key-material startup
now creates a dedicated SQLite nonce/request ledger under the planned helper
root; no BrokerStore access or caller-supplied durability marker is used. The
ledger uses an owner-only state directory and database, FULL synchronous
commits, bounded expiry cleanup, uniqueness checks, integrity/schema readback,
and fail-closed behavior when storage is unprotected. A separate-process test
proves old request IDs and nonces remain rejected after restart. Focused
helper/runtime/package/ledger coverage passes 52/52; the full suite passes
1,185/1,200 with 15 skips and 0 failures; typecheck and lint pass.
Production LaunchDaemon entrypoint wiring, root-host readback, Developer ID
release evidence, and independent review remain open; VT-PRIV-01 stays
BLOCKED. Evidence: `evidence/2026-09-23-privileged-helper-replay-ledger.md`.

Current privileged-helper review addendum: a separate read-only adversarial
review also found a native-module path race and a Job-lease expiry gap in
Broker authority. Source-level mitigations enforce protected module parent
directories, cap signed command lifetime at the active Job lease, and recheck
lease liveness. Evidence:
`evidence/2026-09-23-privileged-helper-review-remediations.md`.

Current native handoff cleanup addendum: the Darwin receiver now reads enough
bounded ancillary space to close every XNU-deliverable SCM_RIGHTS descriptor
before rejecting protocol-invalid frames; the protocol limit remains four.
Physical-host rejection tests cover both declared-count mismatch and a
five-descriptor frame, and pass 6/6. Clang static analysis is warning-free, and
the latest full regression passes 1,172/1,187 with 15 skips and 0 failures.
This does not establish production helper installation, task admission, or an
independent security review. Evidence:
`evidence/2026-09-21-native-descriptor-handoff-frame.md`.

Current dependency audit addendum: `npm audit --json` and
`npm audit --omit=dev --json` report zero known advisories across 120 entries
in the current lockfile (98 production, 22 development, and one peer). This
is registry advisory evidence, not a source-code or supply-chain provenance
review. Evidence: `evidence/2026-09-23-dependency-audit.md`.

Current operator readback addendum: the LaunchAgent handoff now exposes a
separate read-only `readback:macos:launchagents` command for post-restart
verification. It reuses protected status material and exact launchd,
PID/start-time, plist, signature, metadata, and status observers, and fails
closed without bootstrap, bootout, Authority mutation, or capability changes.
Focused handoff coverage passes 5/5. Live production installation, Developer
ID provenance, active-work termination, and final host acceptance remain open.
Evidence: `evidence/2026-09-23-launchagent-restart-readback-cli.md`.

Current deployment journal addendum: the owner-invoked LaunchAgent controller
now persists an owner-only, manifest-bound journal beneath the planned install
root. It records bounded operation/order/component/recovery state only, uses
atomic same-directory publication plus descriptor readback, and fails closed
on stale, malformed, absent, or recovery-required state. Journal coverage
passes 4/4, including a symlinked-ancestor negative. This remains code-level
controller recovery evidence; physical
production crash recovery, installed operator recovery, and final acceptance
remain open. Evidence:
`evidence/2026-09-23-launchagent-deployment-journal.md`.

Current final-cancellation addendum: the shared ProcessSupervisor rechecks the
Broker-owned cancellation callback after child close and before terminal
publication. A final-window kill-switch/revocation therefore returns
`CANCELLED` rather than `SUCCEEDED`, while uncertain cleanup remains
`UNKNOWN_OUTCOME`. Focused ProcessSupervisor coverage passes 47/47 and the
full repository regression reports 1,180 total, 1,165 passed, 15 skipped, and
0 failures. Evidence:
`evidence/2026-09-23-process-final-cancellation-fence.md`.

Current Job terminal-invariant addendum: `BrokerStore.finishJob` now requires
the durable cancellation marker before persisting a `cancelled` terminal row,
and startup validation rejects a tampered cancelled row before reconciliation.
Focused persistence, Job-state, and row-invariant coverage passes 69/69; the
latest full repository regression reports 1,180 total, 1,165 passed, 15
skipped, and 0 failures. This closes only the persisted terminal-state slice;
physical termination, broader recovery, and production acceptance remain open.
Evidence: `evidence/2026-09-23-job-terminal-invariants.md`.

Current Request/Job idempotency addendum: atomic approved-Job replay now
returns `SUCCEEDED` only when the existing Job is already a successful
terminal Job owned by the same session. Cross-session reuse conflicts without
persisting a Request. General Job idempotency also rejects a different
session; new Request-to-Job links require exact Edge identity, while startup
remains compatible with historical Jobs that lack Edge provenance. The
general Job-creation path also refuses queued or running Job reuse, preventing
a second request from executing active work. Startup fails closed if a
persisted successful Request points to a non-successful Job. Focused
persistence and Request/Job linkage coverage passes 66/66; the latest full
repository regression reports 1,180 total, 1,165 passed, 15 skipped, and 0
failures.
Evidence: `evidence/2026-09-23-request-job-idempotency-fence.md`.

Current queued-recovery addendum: queued service-control and privileged-helper
Jobs now clear recovery metadata when cancelled before dispatch, including
Broker-restart reconciliation; running Jobs converted to `UNKNOWN` retain the
metadata required for conservative recovery. Focused persistence and Job-state
coverage passes 66/66; the latest full repository regression reports 1,180
total, 1,165 passed, 15 skipped, and 0 failures. Evidence:
`evidence/2026-09-23-queued-job-recovery-metadata.md`.

Current AuthStore revocation addendum: durable AuthStore notices now cross a
bounded FIFO bridge through the personal service and authenticated Edge-to-
Broker IPC. Transport acknowledgement is required before removal; transport
failure and queue overflow fail closed rather than dropping revocation state;
post-ready delivery failure terminates the Edge child for parent supervision.
The real macOS AuthStore-to-Broker integration passes, the affected Auth/Edge
regression passes 39/39, and the full repository regression reports 1,180
total, 1,165 passed, 15 skipped, and 0 failures. Remote issuer propagation,
installed operator recovery, restart readback, and production acceptance
remain open. Evidence:
`evidence/2026-09-23-auth-revocation-bridge-boundary.md`.

Current cancellation-fence addendum: `BrokerStore.finishJob` now converges a
stale worker return to `UNKNOWN` when a durable cancellation incremented the
Job revision first, but never accepts a late success or arbitrary revision
change. Focused build and cancellation/revocation regression passes 88/88
with 6 skips and 0 failures. Physical termination, kernel-level cancellation,
production task isolation, and installed operator recovery remain open.
Evidence: `evidence/2026-09-23-cancellation-revision-fence.md`.

Current filesystem authority addendum: worker-backed atomic writes and textual
patches now pause at a Broker-owned pre-mutation gate after precondition and
volume checks. The parent revalidates authority before every changed-file
mutation and rollback write or unlink; denied work leaves the target untouched. The full
regression reports 1,165 total, 1,150 passed, 15 skipped, and 0 failures.
Physical remount durability, kernel-level behavior, production task isolation,
and host acceptance remain open. Evidence:
`evidence/2026-09-23-filesystem-pre-mutation-gate.md`.

Current process ownership addendum: strict ProcessSupervisor sampling now
retains a bounded census of process groups led by observed descendants. A real
Darwin test covers a child-created session whose leader exits before a running
grandchild; ProcessSupervisor regression passes 46/46 and the full repository
regression reports 1,166 total, 1,151 passed, 15 skipped, and 0 failures.
Arbitrary post-snapshot groups, kernel isolation, production task isolation,
and installed operator recovery remain open. Evidence:
`evidence/2026-09-23-process-group-census-expansion.md`.

Current privileged-helper handoff addendum: `plan:privileged-helper` now emits
an owner-only, read-only plan for the exact root-domain LaunchDaemon, while
`apply:privileged-helper` is a separate root- and confirmation-gated host
mutation path with protected-key loading, double existing-service readback,
authenticated helper status/readback, and inverse recovery. Focused handoff
coverage passes 3/3; no host service or privilege state was changed. Evidence:
`evidence/2026-09-23-privileged-helper-handoff.md`. Real Developer
ID/notarization, Keychain provisioning, root-domain installation, live
readback, and capability enablement remain host-gated.

Current ledger-archive addendum: the host-only `mac-operator-audit` CLI now
supports explicit `ledger-export`, `ledger-inspect`, and stopped-service
`ledger-rotate` operations. BrokerStore exports terminal Request/Job history
into an owner-only AES-256-GCM archive with canonical snapshot digest and
strict readback; rotation then writes archive-bound schema-v17 tombstones and
deletes only old known-terminal rows under the runtime fence. Active,
queued/running, and `unknown` records remain live; archived Job status remains
readable, Request replay remains denied, and archived Job idempotency keys
cannot be reused. Focused ledger export/rotation plus archive-retention
coverage passes 9/9; the audit and Ledger archive export suites pass 11/11,
and the latest full repository regression reports 1,164 total, 1,149 passed,
15 skipped, and 0 failures. The local `archive-prune` boundary now provides
explicit age/count retention for encrypted audit/ledger artifacts, while
export and rotation perform a bounded free-space preflight before creating a
temporary file; production archive lifecycle, physical disk exhaustion,
production Keychain readback, and final acceptance remain open. Evidence:
`evidence/2026-09-23-ledger-export-recovery.md` and
`LEDGER_ARCHIVE_RUNBOOK.md`.

Current follow-up verification note: after adding the terminal Request/Job
ledger archive boundary and the Authority-specific
LaunchAgent readback, three-component host coordinator, and authenticated
privileged recovery coverage, the latest full repository regression reports
1,164 total, 1,149 passed, 15 skipped, and 0
failures. The deployment dependency order is `Authority -> Edge -> Broker`
for install/upgrade/rollback and `Broker -> Edge -> Authority` for uninstall;
no live service state changed. Production signing, persistent lifecycle,
direct operator acceptance, and final rollback evidence remain open.

Release/acceptance path hardening addendum: a shared protected-parent validator
now rejects symlinked or group/other-writable ancestors for release manifests,
root-helper/app-sandbox release manifests, generated manifest output, and the
production acceptance record/evidence references. Final evidence reads now use
one `O_NOFOLLOW` descriptor with bounded reads and post-read inode/metadata
stability checks. macOS's fixed `/var`, `/tmp`, and `/etc` aliases are the only
accepted parent symlink aliases. Focused release verification passes 3/3 and
production-acceptance verification passes 6/6; the latest full repository
regression reports 1,164 total, 1,149 passed, 15 skipped, and 0 failures.
Evidence:
`evidence/2026-09-22-release-manifest-generator.md` and
`evidence/2026-09-22-production-acceptance-record.md`.

Contract-safety invariant addendum: the canonical tool-contract schema, build
verifier, and Edge registry now enforce the same cross-field rules: approval
policies are a closed enum; read-only tools are idempotent; mutating tools
require postcondition verification and cannot use trusted-read approval; and
privileged tools require the privileged audit class and explicit privileged
approval policy. The focused Edge registry suite passes 16/16 and all 45
contracts validate.
Evidence: `evidence/2026-09-23-contract-approval-policy-boundary.md`.

Version-compatibility boundary addendum: Edge↔Broker, Broker↔Helper,
Authority Control, and capability discovery now use one exact shared version
matrix. Unknown protocol versions, contract versions, and cross-domain version
pairs fail closed before parsing or capability publication. The focused
cross-boundary regression passes 40/40; production packaging, upgrade,
rollback, and cross-runtime evidence remain open.
Evidence: `evidence/2026-09-23-version-compatibility-boundary.md`.

Semantic resource-budget addendum: Broker planning now applies fixed,
adapter-specific fan-out budgets before filesystem planning or dispatch. Search
and project-discovery requests are bounded by root-count × result slots;
directory trees are bounded by depth × entry slots; storage analysis is bounded
by resolved-root count × ranking slots × depth. Focused resource-budget tests
pass 3/3, and the latest full repository regression reports 1,164 total, 1,149
passed, 15 skipped, and 0 failures. Cross-session process-family Job admission
is now covered; archive export capacity preflight is deterministic and
fail-closed before temporary-file creation. Physical disk exhaustion,
kernel-level cancellation, broader adapter resource evidence, and
non-destructive durable Request/Job history retention remain open. Evidence:
`evidence/2026-09-23-semantic-resource-budgets.md`.

Audit integrity readback addendum: the Broker now exposes only a bounded,
non-sensitive `audit-integrity-v1` summary through the authenticated owner-only
status channel. The readback re-verifies the full local chain and keyed tail,
fails closed after publication outage, and never returns raw audit evidence.
Append-only event/byte retention now rejects the next write at a configured
bound and rejects over-limit state at startup. Focused readback coverage passes
70/70 and retention coverage 4/4; external immutable anchoring, production
export/recovery policy, installed operator authentication, and final release
evidence remain open. Evidence:
`evidence/2026-09-22-audit-integrity-readback.md` and
`evidence/2026-09-22-audit-retention-boundary.md`.

Audit export/recovery addendum: `BrokerStore.exportAuditArchive` now performs
the authenticated chain/keyed-tail readback before exporting a bounded,
owner-only encrypted `mac-operator-audit-export-v1` snapshot. Archive
inspection returns manifest metadata only; strict payload, sequence, previous
hash, evidence, and event-hash validation fail closed, as do wrong-key,
tamper, symlink, and target-swap paths. Publication uses no-overwrite hard
link semantics with descriptor identity checks and file/directory fsync. The
    local export/recovery slice passes 65/65 and the latest full repository
    regression reports 1,164 total, 1,149 passed, 15 skipped, and 0 failures.
External immutable anchoring, deployed archive access control, production
Keychain identity, and final acceptance evidence remain open. Evidence:
`evidence/2026-09-23-audit-export-recovery.md`.
The host-only `mac-operator-audit` entrypoint now binds this capability to the
fixed service config, a distinct archive Keychain item, an inactive Broker
socket, and the Broker instance lock; its destination is always
`<dataRoot>/audit-exports`. The export/recovery procedure is documented in
`AUDIT_ARCHIVE_RUNBOOK.md`.

Replay-ledger retention addendum: all nine Broker protocol ledgers now have
capacity and exact-expiry reclamation coverage through their real admission
paths, including authenticated approval issuance. The focused persistence and
row-integrity slice passes 74/74; production remote-issuer evidence remains
open for `VT-AUTH-02`. Evidence:
`evidence/2026-09-22-replay-ledger-retention-rerun.md`.

`MOP-072` operator-identity addendum: production Broker startup now has an
explicit optional operator LaunchAgent authority seam. It validates a separate
authority key configuration and socket, binds the exact
`gui/<uid>/com.mac-operator.authority` service, retries only bounded `xpcproxy`
transience, and captures native PID/start-time identity before constructing
the separately authenticated Authority Control runtime. Missing, substituted,
non-running, or unavailable identity fails closed, and the default startup
path is unchanged. Focused native identity coverage passes 10/10 and the
service-startup suite passes 10/10. Operator package/entrypoint, Developer ID
signing/notarization, Keychain provisioning, persistent lifecycle, direct
protocol acceptance, recovery, and production readback remain open. Evidence:
`evidence/2026-09-22-operator-launchd-identity-boundary.md`.

`MOP-072` operator-proxy addendum: the stable `authority-control-service.js`
entrypoint now fronts a separate owner-only socket, verifies CLI command HMAC
and native owner peer credentials, and forwards only authenticated commands to
the Broker-owned Authority socket. The fixed
`com.mac-operator.authority.plist.in` template and read-only
`npm run plan:macos:authority` compiler include inverse lifecycle actions.
The combined launchagent plan/apply handoff accepts an optional Authority
component and binds the exact operator socket in both primary and inverse
manifests. Proxy coverage passes 1/1, authority plan/readback coverage 4/4,
handoff plan coverage 2/2, apply coverage 2/2, and template coverage 3/3. No service is installed
or enabled; production signing, live readback, recovery, and final acceptance
remain open.

`MOP-072` socket-boundary addendum: the shared owner-socket parent-chain
validator now protects Authority Control, Broker Status, Approval IPC,
Virtualization guest sockets, and the base Broker IPC listener from ancestor
symlink and unprotected-directory substitution. The focused IPC/helper
regression slice passes 42/42.

`MOP-105` adapter addendum: L5 package installation and power handoff now have
real disabled-by-default adapters. Package installation resolves only a
host-owned exact package/version/source-profile catalog entry, verifies a
root-protected artifact path and digest before and after execution, invokes
only fixed `/usr/sbin/installer -pkg <catalog-path> -target /`, and verifies
`/usr/sbin/pkgutil --pkg-info <package-id>` readback. Power control invokes
only fixed `/sbin/shutdown` arguments, never forwards reason text, rounds a
future lower-bound schedule upward, and reports accepted/scheduled handoff
state without claiming that reboot already occurred. Both operations use
bounded cancellation/timeouts, stable unknown outcomes, and independent
capability projection through the helper composition factory. The Broker
dispatch integration now invokes the actual composed package/power adapters
through approval, Job lease, signed command issuance, the authenticated helper
socket with HMAC response verification and durable replay guard, fixed command
runners, and postcondition mapping, and asserts the fixed
`/usr/sbin/installer` and `/sbin/shutdown` boundaries. Focused
adapter/composition/dispatch/recovery coverage passes 29/29, including
unresolved-outcome, Job-cancellation, and authority-revocation recovery;
full regression now passes 1,125 of 1,140 tests with 15 skipped and 0
failures. `mac_job_status` now performs an independently authenticated,
Job-bound, read-only helper readback for unresolved privileged Jobs; it reports
`matches`, `mismatch`, or `unavailable`, always keeps the Job `UNKNOWN`, and
never replays the mutation command. Restart readback still selects only exact
Broker-reconciled privileged rows without replay. No helper, package
installation, reboot, root-domain service, or capability was enabled on the
host. Production release, protected catalog/key material, live readback,
rollback, and independent review remain open.

`MOP-072` coordinator addendum: Authority now has a dedicated install-plan
readback type and is included in the host-owned three-component coordinator.
The coordinator never maps Authority into Broker status, requires the exact
operator socket path, safe parent chain, and owner-only socket device/inode
identity, and recovers completed components in reverse dependency order.
Focused coordinator/readback
coverage passes 12/12.

`MOP-102` production-exposure addendum: TaskRunner instances now carry an
explicit `publicEnablement` state. Production Broker startup rejects an
enabled `mac_task_run` policy when the selected available runner is
`staging-only`; deprecated `sandbox-exec` and the current virtualization seam
cannot satisfy the production state. App Sandbox and Root Helper require
their exact production release evidence before they can expose the state.
Focused task-runner and package-plan/executor coverage passes 22/22. This
separates physical canaries from public capability exposure and does not
change live R1 or enable D1.

`MOP-103` GUI-exposure addendum: production Broker startup now requires an
explicit production `guiPublicEnablement` state before exposing Accessibility-
dependent focus/observe/action/type tools. The default is unavailable and
staging-only evidence is rejected at startup. Focused GUI readiness coverage
passes 2/2; the physical host remains Accessibility-denied and G1 remains
disabled. Evidence: `evidence/2026-09-22-gui-public-exposure-gate.md`.

`MOP-102` developer-exposure addendum: production Broker startup now requires
an explicit production `developerPublicEnablement` state before exposing D1
atomic writes, patches, Git staging/commits, and Broker-owned Job cancellation.
The default is unavailable; staging-only readiness is rejected before listener
publication and requests fail before approval consumption. `mac_task_run`
continues to use its separate TaskRunner gate. Evidence:
`evidence/2026-09-22-developer-public-exposure-gate.md`.

`MOP-102` host-evidence addendum: production GUI/D1 exposure now requires a
fresh owner-only `macos-host-readiness-v1` record matching the current host and
the requested release/GUI readiness. Missing, stale, inconsistent, and
cross-host evidence fail before listener startup. The safe recorder is
`npm run record:host-readiness -- <absolute-path>`; the current host produces a
blocked record and remains disabled.

`MOP-102` physical-canary rerun addendum: the mutation, Git, and named-task
Darwin arm64 canaries were rerun after the exposure-gate changes. All passed in
disposable state with approval binding, readback, cancellation, conservative
unknown handling, and no public D1 enablement. Evidence:
`evidence/2026-09-22-d1-physical-canary-rerun.md`.

`MOP-105` release-plan addendum: the root-helper LaunchDaemon package plan
now requires validated, artifact-bound Developer ID/notarization evidence and
requires `Program` to equal the proven native executable. The plan stores a
frozen evidence snapshot and rejects artifact/program mismatches before any
future installation path can be selected. Focused package-plan coverage is
5/5; no root-domain mutation or live service change occurred.

`MOP-105` lifecycle addendum: the package now has a root-only host executor
with fixed signature/notarization commands, double-sampled service
preconditions, descriptor-relative plist writes, rollback/recovery, exact
LaunchDaemon/process/plist readback, and artifact stability verification.
Negative coverage proves operation confirmation and root authority fail before
host mutation. The executor is not an MCP handler and remains unenabled.

The production child-process audit now has an explicit `shell: false` setting
in the Auth/Edge supervisor as well as the Broker supervisor and App Sandbox
helper. The live R1 process topology remains unchanged.
`npm run verify:process-boundaries` now makes this audit reproducible and fails
closed if a new production child-process entry is added outside the reviewed
allowlist.

`MOP-105` release-manifest addendum: `npm run create:release:manifest` now
derives the exact artifact digest and byte count, runs the Developer ID and
Gatekeeper preflight, and writes an exclusive owner-only manifest only after
success. The current ad-hoc artifact is rejected without output. Evidence:
`evidence/2026-09-22-release-manifest-generator.md`.

`MOP-105` lifecycle addendum: the opt-in Darwin arm64 install-plan probe now
performs a real disposable owner-domain LaunchAgent bootstrap, exact launchd
readback, bootout, plist uninstall, and post-cleanup absence check using the
fixed plan boundary. It does not install or enable the live service. Evidence:
`evidence/2026-09-22-install-plan-launchagent-lifecycle.md`.

`MOP-101` packaged-startup addendum: the real temporary Edge/Broker LaunchAgent
smoke passed TLS readiness, authenticated Unix IPC, owner-only socket modes,
Keychain audit-anchor ACL delivery, authenticated Broker status readback, and
complete bootout/Keychain/disposable-root cleanup. The live R1 snapshot was
rechecked afterward. Evidence:
`evidence/2026-09-22-packaged-launchagent-smoke.md`.

`MOP-105` Keychain addendum: the real temporary user-Keychain ACL rerun passed
23/23 focused credential and peer/native checks. It verified executable-bound
ACL readback, rejection of a different executable identity, wrong-digest
retirement rejection, exact item retirement, and finally-path cleanup without
secret output. This remains staging evidence; stable signed installed
identity, production helper material, and rotation remain release gates.
Evidence: `evidence/2026-09-22-keychain-acl-readback.md`.

`MOP-106` completion-audit addendum: `npm run verify:completion` now emits a
machine-readable `mac-operator-completion-audit-v1` record and exits non-zero
until the production release, GUI, persistent lifecycle, protected material,
rollback, and independent-review gates are all verified. The current audit is
`partial` at 92% and reports the current host's zero Developer ID identities,
Accessibility denial, and absent target service labels without changing host
state. Evidence: `evidence/2026-09-22-completion-audit-command.md`.

`MOP-106` process-boundary addendum: every repository probe and verification
script that invokes a child process now declares `shell: false`, including
`execFile` calls. `npm run verify:process-boundaries` audits three production
files and eleven scripts with zero unreviewed entries. Evidence:
`evidence/2026-09-22-script-process-boundary-audit.md`.

`MOP-106` process-limit addendum: the same source gate now requires explicit
cwd/minimal-env, timeout, output-cap, and cancellation/termination controls for
the reviewed production and repository-script child paths. The fixed Seatbelt,
standalone App-Sandbox helper, packaged executor, and hostile process-tree
probes pass their bounded physical readbacks. The native helper preserves the
cwd descriptor across control-descriptor cleanup; production host enablement
remains separately gated.

`MOP-101` apply-boundary addendum: Edge startup now has an optional owner-only
HMAC service-status channel with replay, freshness, and socket-identity checks,
and `npm run apply:macos:launchagents` is an explicit host-owned apply
entrypoint for primary plus exact-inverse manifests. Production apply rejects
ad-hoc plans, binds authenticated Edge/Broker status readback, prebinds
recovery, and requires authority-control material whenever either manifest
operation is uninstall. The plan compiler remains read-only; no live R1 state
changed. Evidence: `evidence/2026-09-22-macos-launchagent-apply-boundary.md`.

`MOP-061` socket-readback addendum: privileged-helper package composition now
independently samples the root helper, Broker, and Broker authority sockets
twice and binds each endpoint's canonical path, UID/GID, restricted mode,
device, and inode; its parent chain rejects arbitrary symlink traversal while
allowing only fixed macOS `/var` and `/tmp` aliases. Focused package coverage
passes 21/21 with owner/path/mode/symlink negatives. This does not install the
root LaunchDaemon or close
Developer ID, root-domain, or independent-review evidence. Evidence:
`evidence/2026-09-22-privileged-helper-three-socket-readback.md`.

`MOP-105` root-helper readback/status addendum: the root-helper snapshot
package now independently composes root-helper, root-helper status, Broker,
and Broker-authority socket observations and rejects path, owner, mode, device,
or inode drift before release-evidence validation. The root helper also has a
separate native-peer/HMAC/replay-protected read-only status IPC, and the
explicit host-only apply handoff binds non-install preconditions to its
authenticated `sourceRevision` readback. Focused package/status coverage
passes 14/14; no root LaunchDaemon or live helper state changed. Evidence:
`evidence/2026-09-22-root-helper-snapshot-plan-cli.md`.

`MOP-101` packaging addendum: the deployment handoff has a strict read-only
`npm run plan:macos:launchagents -- --manifest <absolute-path>` compiler plus a
separate explicit `npm run apply:macos:launchagents` entrypoint. The compiler
delegates Edge/Broker validation to the existing install-plan builders and
never mutates state; apply requires signed production primary/recovery plans,
authenticated status sources, explicit confirmation, and rollback authority.
No service or plist state changed. Evidence:
`evidence/2026-09-22-macos-launchagent-plan-cli.md`.

`MOP-105` package-handoff addendum: the root-helper package now has a strict
read-only `npm run plan:root-helper -- --manifest <absolute-path>` compiler and
a separate `npm run apply:root-helper -- --manifest <absolute-path> --confirm
install` host-only handoff (use `upgrade`, `rollback`, or `uninstall` for
those exact operations). Planning emits exact
native release, protected-path, rollback, and four-socket metadata while
reporting `apply.available: false`; apply requires root and exact operation
confirmation, and was not run. Evidence:
`evidence/2026-09-22-root-helper-snapshot-plan-cli.md`.

`MOP-101` deployment-transaction addendum: the host-owned coordinator now
binds Edge/Broker actions and the optional Authority action into fixed-order
transactions. The complete path installs Authority then Edge then Broker and
uninstalls in reverse; the second/third-step failure path invokes all prebound
inverse actions in reverse order and distinguishes recovered failure from
`recovery-required`; missing recovery is rejected before mutation. The
concrete plan-set controller calls the existing component executors, rejects
ad-hoc/non-notarized production primary and inverse plans, pairs exact inverse
operations, and requires the authority-gated Broker uninstall path. Focused
coordinator/controller coverage passes 11/11 and no live R1 state changed. Evidence:
`evidence/2026-09-22-macos-launchagent-coordinator.md`.

## Current owner-only access expansion plan

The personal service now has an API-verified R1 bounded read-only deployment;
the separate owner-approved ChatGPT R1 app has a full 17-scope grant while an
older installed app retains its historical R0 grant. The following tasks define the controlled path toward broader
Mac mini operation. They are the current task source for this objective; the
detailed scope, policy, tool, and acceptance matrix is in `ROADMAP.md`.

- `MOP-100` — `DONE` — Document the owner-only full-access expansion roadmap, grant profiles (`R0` through `P1`), exact existing scopes, proposed new scopes, phase gates, and permanently excluded unrestricted interfaces.
- `MOP-101` OAuth revocation propagation addendum: a versioned, HMAC-authenticated `oauth_authority_revoked` event now crosses the real Edge-to-Broker Unix IPC channel. Edge validates the Broker response, Broker persists a schema-version-16 replay ledger, revokes the named session, cancels matching queued work, and lets active work fail closed at its next authority check. A bounded Edge watcher now polls the existing owner-authenticated status channel for recently accepted sessions, retries status outages, and propagates explicit idle-session revocation without a new MCP request. Contract, JWT, monitor, persistence, Broker, and real IPC tests pass. Direct Auth-to-Edge revocation push is now implemented and focused-tested through the fixed Auth child, owner supervisor, and Edge child; the live personal R1 snapshot was not restarted. Evidence: `evidence/2026-09-22-oauth-authority-revocation-ipc.md` and `evidence/2026-09-22-oauth-direct-auth-push.md`.
- `MOP-101` — `PARTIAL` — The R1 bounded read-only profile is deployed in the loopback-enabled `personal-20260921-r1f` snapshot. It has the exact 17-scope grant, two read-only roots, 30 enabled tools, and a finite Git/package project target for the current workspace. The public verifier passed discovery, owner login, explicit consent, S256 token exchange, 17/17 scope claims, all 29 real read calls, Docker readback, and grant revocation. PM2 readback, `verify:personal:snapshot`, and a post-cutover ChatGPT `mac_health` smoke all passed; the prior r1e snapshot remains available for rollback. Formal Developer ID/notarized release acceptance remains open. Evidence: `evidence/2026-09-21-r1-loopback-snapshot-rollout.md` and `evidence/2026-09-21-chatgpt-r1-post-cutover-smoke.md`. The current full repository regression passes 1,080/1,095 with 15 explicit skips and 0 failures.
- `MOP-101` R1f readback addendum: `evidence/2026-09-22-personal-r1f-readback.md` confirms the correct protected state root, source revision, PM2 online/zero-restart status, loopback OAuth status binding, 17 required R1 scopes, and separate loopback Auth/Edge listeners. The release artifact directory and runtime state directory are intentionally distinct; no live configuration was changed.
- `MOP-101` public rerun addendum: `evidence/2026-09-22-r1-public-readonly-rerun.md` records the current public HTTPS challenge/login/consent/S256 flow, 17/17 claims, exact 30-tool list, 29/29 read calls, and temporary-grant revocation. No mutation or privileged capability was called.
- `MOP-101` host readiness addendum: `evidence/2026-09-22-host-release-gui-readiness.md` records the current Darwin arm64 read-only gate: zero valid Developer ID identities, Gatekeeper assessments enabled, Accessibility permission denied with fail-closed behavior, target LaunchAgent/root-helper labels absent, and the separate personal PM2 R1 service online with zero restarts.
- `MOP-101` readiness probe addendum: `scripts/probe-host-readiness.mjs` and `npm run probe:host-readiness` now provide a bounded, read-only `macos-host-readiness-v1` gate for Developer ID identity, Gatekeeper state, Accessibility fail-closed behavior, and exact launchd labels. The probe exits non-zero while any production prerequisite is absent and does not change permissions, policy, OAuth grants, or service state.
- `MOP-101` direct-push addendum: AuthStore now emits a bounded non-secret grant-revocation notice only after durable commit; the personal supervisor accepts it only from the fixed Auth child and forwards it to the fixed Edge child, which uses the existing Edge-to-Broker HMAC revocation event. Failed propagation remains retryable in the Edge monitor. Focused Auth/Edge/parser coverage passes 26/26; live R1 was not restarted or changed. Evidence: `evidence/2026-09-22-oauth-direct-auth-push.md`.
- `MOP-101` completion-audit addendum: `evidence/2026-09-22-completion-audit.md` maps each objective requirement to current source, test, host, and release evidence. It records the governed R1 path as accepted for its covered boundary while keeping production signing, Accessibility, supported sandbox selection, persistent lifecycle, privileged installation, rollback, and independent P0/P1 review open.
- `MOP-102` — `PARTIAL` — Release the `D1` controlled developer profile for named task execution, atomic file writes, bounded patches, explicit Git staging/commits, and Broker-owned job cancellation. Task profiles now capture the canonical executable's SHA-256 content identity and reject a signed digest mismatch before runner selection. A separate disabled-by-default descriptor snapshot registry now provides one-shot opaque FD handoff with short-lived signed plan/identity digests and pre-handoff revalidation; the native addon and spawned receiver fixture prove local SCM_RIGHTS transfer, receiver-side FD_CLOEXEC, a bounded one-shot stream frame, FD identity readback, and peer-authentication ordering, but neither seam claims native immutable selection, production helper packaging, or production helper launch. A runtime descriptor-exec probe now confirms that the physical host has no `fexecve` or `execveat`; the additional fixed `O_EXEC` plus `/dev/fd/<fd>` experiment can open but not execute `/usr/bin/true`, so executable coverage and immutable selection remain unproven. A direct physical-host Seatbelt probe verifies the fixed allowed-root read/write boundary. A dedicated Darwin arm64 temporary-root mutation probe now verifies signed preview-bound ApprovalAuthority issuance, unapproved-write denial, atomic write and bounded patch success, idempotent Job reuse, physical readback, audit redaction, and temporary-file cleanup. Broker-owned atomic executable selection, complete task isolation, public capability enablement, rollback, and `UNKNOWN` outcome handling remain release gates. Evidence: `evidence/2026-09-21-task-profile-executable-digest.md`, `evidence/2026-09-21-descriptor-snapshot-helper-attestation.md`, `evidence/2026-09-21-native-scm-rights-capability.md`, `evidence/2026-09-21-native-descriptor-handoff-frame.md`, `evidence/2026-09-21-native-descriptor-exec-probe.md`, `evidence/2026-09-21-seatbelt-boundary-probe.md`, and `evidence/2026-09-21-d1-mutation-boundary.md`.
- `MOP-102` Git evidence addendum: `evidence/2026-09-21-d1-git-boundary.md` records a Darwin arm64 temporary-repository probe with signed preview-bound approvals, unapproved staging denial, explicit-path staging, staged-digest precondition rejection with preserved index and `UNKNOWN` Job state, verified local commit/HEAD/index/worktree readback, no configured remote, and redacted audit output. Public mutation scopes remain disabled.
- `MOP-102` task evidence addendum: `evidence/2026-09-21-d1-task-boundary.md` records a Darwin arm64 Broker-level named-task probe through the fixed system-published `/usr/bin/printf` and `/bin/sleep` allowlist. Signed profile approval, unapproved denial, verified task output, single-process/no-network policy, process identity capture, active cancellation, terminal Job readback, and audit redaction pass. A cancellation revision race found by this probe is fixed and covered by a focused regression test. Generic descriptor-backed executable selection, interpreter/repository-script execution, public task scope enablement, and final recovery gates remain open.
- `MOP-102` App Sandbox executor evidence addendum: `evidence/2026-09-22-d1-app-sandbox-executor-rerun.md` records a physical macOS arm64 rerun of the fixed `/bin/sh` descriptor-script path with staged-root read/write, outside-root and credential denial, direct network denial, Broker loopback proxy, hostile fork detection, `UNKNOWN_OUTCOME`, and cleanup. The executor now requires host-owned SHA-256 identity evidence for the exact helper artifact and rechecks it after pathname spawn. This advances the D1 isolation gate only; ad-hoc signing, arbitrary executable selection, public task enablement, and production deployment remain open.
- `MOP-102` App Sandbox release-mode addendum: startup now distinguishes `development-probe` from `production`; production construction requires the exact helper bundle's Developer ID/CDHash and notarization readback, and production runs re-read the bundle tree identity before spawn. The current host has zero valid Developer ID identities, so no production evidence or enablement was created.
- `MOP-102` App Sandbox release-verifier addendum: `npm run verify:release:app-sandbox -- --manifest <canonical-path>` now binds the helper executable SHA-256 to the exact `.app` bundle and emits the redacted Developer ID/notarization evidence consumed by production startup.
- `MOP-102` D1 end-to-end rerun: `evidence/2026-09-22-d1-auth-edge-broker-rerun.md` records the latest `MOPS_REAL_SANDBOX=1` Auth→Edge→Broker canary, passing 1/1 through grant/profile parity, approval-bound writes/patch/Git, Job cancellation, fixed task profiles, active cancellation, Edge revocation recovery, and redacted readback. Live R1 remains unchanged.
- `MOP-102` App Sandbox D1 end-to-end addendum: `evidence/2026-09-22-d1-app-sandbox-auth-edge-broker.md` records the opt-in `MOPS_REAL_APP_SANDBOX=1` Auth→Edge→Broker canary, passing 1/1 through the real OAuth grant, MCP tools/list, owner-approved mutations, queued cancellation, fixed `/bin/sh` script execution, and Job readback. The App Sandbox runner is staging-only and does not alter live R1 or public task enablement.
- `MOP-102` Broker revocation addendum: `evidence/2026-09-22-d1-broker-revocation-boundary.md` records a physical Darwin arm64 3/3 focused run through the explicit system-published `/bin/sleep` boundary. Durable session revocation, host-lifecycle Edge revocation, and the process kill switch each cancel active work without late success; Requests become `CANCELLED`, Jobs remain recovery-preserving `UNKNOWN` with the ownership proof retained, and the audit sequence remains bounded. This is Broker-side lifecycle evidence only; it does not claim automatic Auth grant propagation, remote distribution, production deployment, or public task enablement.
- `MOP-102` task recovery addendum: `evidence/2026-09-21-d1-task-recovery-boundary.md` records a Darwin arm64 BrokerStore reopen with a real system-published `/bin/sleep` task. The second Broker drained the exact persisted PID/start-time identity, retained the Job as `UNKNOWN`, did not replay or promote success, and recorded `PROCESS_DRAINED`. Generic descriptor-backed executable selection, interpreter/repository-script execution, public task scope enablement, and final recovery gates remain open.
- `MOP-102` root-helper snapshot addendum: `evidence/2026-09-21-root-helper-snapshot-contract.md` records a strict, disabled-by-default Broker adapter for the future authenticated root helper. It requires independent host evidence for FD identity, immutable selection, root-owned private snapshots, close-on-exec, and native peer/HMAC authentication; verifies signed argument/environment digests before dispatch; omits executable/cwd paths; forwards authenticated process-ownership events into Broker Job recovery; and converts unobserved termination or transport failure to `UNKNOWN_OUTCOME`. The working tree now also has a protected-key-material runtime factory with distinct socket and named-peer validation. The production helper, root-owned immutable snapshot launch, and public task scope remain unavailable.
- `MOP-103` — `PARTIAL` — The Broker already contains the bounded G1 app/GUI contracts, app identity checks, Accessibility observation/action/type adapters, opaque fresh snapshots, sensitive-target denial, stale-target rejection, approval/Job/revocation handling, and no-secret stdin typing boundary. A fixed physical-host Accessibility probe now returns `POLICY_DENIED` with `failClosed: true` because Accessibility permission is not granted; no permission or GUI state was changed. Release still requires owner-granted Accessibility permission, permission-granted real-application observation, target-swap/action evidence, and final rollback/readback. Evidence: `evidence/2026-09-21-accessibility-boundary-probe.md`.
- `MOP-104` — `PARTIAL` — The design-only bounded host-control contract matrix is documented in [`docs/adr/0010-bounded-host-control-contracts.md`](docs/adr/0010-bounded-host-control-contracts.md), and a versioned, disabled-by-default user-domain service-control adapter, standard Broker dispatch path, durable Job executor, explicit `service-startup` assembly seam, and owner-only approval client/CLI now exist in [`evidence/2026-09-21-user-service-control-candidate.md`](evidence/2026-09-21-user-service-control-candidate.md). The machine-readable `mac_service_control` contract and `mac.service.control` scope are now materialized as planned vocabulary, while the default policy records the tool as `implemented: true` and `enabled: false`; no live OAuth grant or public tools-list enablement was added. The Broker path binds normal authentication, target authorization, approval consumption, Job lease/authority checks, idempotency, strict service-state readback, and startup recovery readback without mutation replay. Fixed native `launchctl` wiring now has a separate system-published executable boundary: root-owned, non-symlink, non-group/other-writable ancestors are checked while the Broker remains unprivileged. Physical bounded probes now cover only disposable owner-domain identities: signed Broker start/stop, transient-state settling, source-revision target-swap rejection, execution-time kill-switch UNKNOWN handling, restart readback without mutation replay, exact cleanup, and a real stop followed by verified inverse rollback after a launchd-throttled postcondition mismatch. The opt-in D1 Auth -> HTTPS Edge -> Broker -> Job -> launchd canary adds approval denial, owner-approved start/stop, strict output-schema validation, and exact residue cleanup; see `evidence/2026-09-22-user-service-mutation-boundary.md`, `evidence/2026-09-22-user-service-rollback-boundary.md`, and `evidence/2026-09-22-d1-auth-edge-broker-user-service-canary.md`. The owner CLI is separately verified in `evidence/2026-09-22-owner-approval-channel.md`. It is an explicit alternative for this fixed host adapter, not a generic task or repository-script launcher; descriptor-backed task execution remains closed. Public enablement still requires installed issuer/server assembly, audit/OAuth/tools-list parity, human confirmation, production lifecycle evidence, and ChatGPT call evidence.
- `MOP-104` approval-startup addendum: the reusable approval server assembly is now connected to the personal supervisor through a fixed owner-controlled `approval-issuer.json`. Provisioning writes it disabled and does not create or activate issuer keys; missing or disabled configuration leaves the current R1 deployment unchanged. An enabled configuration is limited to fixed protected key/socket paths, restores only an already activated key, binds owner UID/GID, starts after Broker IPC, and closes in reverse order. The local CLI now renders the exact bounded preview, supports `--request-id` lookup of a live Broker preview, derives a deterministic approval ID for crash recovery, and requires a TTY `APPROVE <approvalId>` confirmation before transport. Focused CLI preview checks pass 6/6 and auth/Broker startup checks pass 13/13. This closes local terminal confirmation and startup assembly only; browser workflow, audit/OAuth/tools-list parity, live ChatGPT mutation evidence, and public enablement remain open. Evidence: `evidence/2026-09-22-owner-approval-channel.md`.
- `MOP-104` approval-startup addendum: the reusable approval server assembly is now connected to the personal supervisor through a fixed owner-controlled `approval-issuer.json`. Provisioning writes it disabled and does not create or activate issuer keys; missing or disabled configuration leaves the current R1 deployment unchanged. An enabled configuration is limited to fixed protected key/socket paths, restores only an already activated key, binds owner UID/GID, starts after Broker IPC, and closes in reverse order. The local CLI now renders the exact bounded preview and requires a TTY `APPROVE <approvalId>` confirmation before transport. The Broker also persists a 120-second non-secret `approval_previews` record for authorized mutation requests that lack a matching approval, with startup linkage validation and no raw payload storage. Focused CLI preview checks pass 5/5, approval-preview persistence/Broker checks pass, and auth/Broker startup checks pass 13/13. This closes local terminal confirmation and startup assembly only; browser workflow, audit/OAuth/tools-list parity, live ChatGPT mutation evidence, and public enablement remain open. Evidence: `evidence/2026-09-22-owner-approval-channel.md`.
- `MOP-105` — `PARTIAL` — The separately authenticated root-helper protocol, key-material startup, root-helper-specific authority IPC/polling, active request-digest registry, operation allowlist, and Broker Job dispatch are implemented as fail-closed candidates. Native `mac_priv_service_control` wiring now uses an explicitly accepted fixed `/bin/launchctl` system-published boundary when descriptor execution is unavailable; a separate non-executing root-domain package plan now binds the future `com.mac-operator.root-helper-snapshot` LaunchDaemon to a native Developer ID artifact, protected paths, distinct snapshot/Broker/authority sockets, Broker identity, fixed lifecycle commands, and rollback steps. Broker startup now has an explicit root-helper authority-channel assembly, and the helper startup entrypoint binds the Broker through launchd readback plus native PID/start-time and uid-0 ownership checks. It remains outside the MCP catalog and default policy. Developer ID/notarization, protected production Keychain material, root LaunchDaemon installation, exact runtime readback, live rollback, and independent review remain release gates. Evidence: `evidence/2026-09-21-privileged-service-published-boundary.md`, `evidence/2026-09-22-root-helper-snapshot-package-plan.md`, and `evidence/2026-09-22-root-helper-snapshot-service-startup.md`.
- `MOP-105` operation-adapter addendum: the host helper now contains bounded `package_install` and `power` adapters in addition to service control. They remain disabled unless a root-helper release supplies the corresponding independent host projection; package installation is catalog/digest/receipt-bound and power is fixed-argv handoff-only. Evidence: `evidence/2026-09-22-privileged-operation-adapters.md`.
- `MOP-105` admission addendum: the final Broker task path now supplies a one-shot root-helper request admission/release seam. Broker authority is rechecked before the exact signed helper envelope digest enters the active registry; the root-helper TaskRunner, executor, and transport forward that same gate, and the runner refuses execution without it. Evidence: `evidence/2026-09-22-root-helper-task-admission.md`.
- `MOP-105` startup addendum: production Broker startup now has an explicit root-helper task assembly seam. The disabled branch constructs the descriptor registry, executor, and TaskRunner without reading helper keys or querying launchd; the enabled branch requires independent capability evidence, restores the persisted helper key, binds the exact root LaunchDaemon identity, and constructs the native transport. The startup config validates a distinct snapshot socket, and the Broker passes the same active-request registry to the task path. Evidence: `evidence/2026-09-22-root-helper-task-startup.md`.
- `MOP-105` native candidate addendum: a separate ad-hoc-signed native root-helper snapshot candidate now compiles as `packages/broker/dist/root_helper_snapshot`. Its self-test performs a real Darwin Unix socketpair round-trip with peer credential verification, bounded `MOPH` framing, SCM_RIGHTS transfer, and FD_CLOEXEC readback. The cross-process auth probe sends a signed envelope to the native candidate, verifies the HMAC-bound failure response, confirms forged-proof rejection, and verifies executable-FD digest-bound private snapshot materialization plus cleanup. The production serve mode remains an explicit `POLICY_DENIED`; no key, LaunchDaemon, root socket, task execution, or public scope is enabled. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-105` sandbox gate addendum: root-helper capability completeness, native transport validation, and protected runtime startup now require independent `supported-production` sandbox evidence and a bounded sandbox evidence reference. Generic host evidence cannot make the root helper available, and the current probe-only deprecated `sandbox_init` path intentionally cannot satisfy this gate. Focused runtime and capability regressions cover the missing-evidence rejection. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-105` release-provenance addendum: root-helper server/runtime/task/transport assembly now requires an explicit `development-probe` or `production` mode. Production binds the exact native helper artifact to Developer ID identifier/Team ID/CDHash and notarization evidence, and capability projection rejects an incomplete production release. Regular-file native artifact evidence and missing-evidence rejection are covered; no live root-helper state changed. Evidence: `evidence/2026-09-22-root-helper-release-gate.md`.
- `MOP-105` release-verifier addendum: `npm run verify:release:root-helper -- --manifest <canonical-path>` now validates an owner-only manifest and regular native artifact before running the Developer ID/notarization preflight, then emits only the redacted evidence consumed by production startup. Missing-manifest verification fails closed without host mutation. Evidence: `evidence/2026-09-22-root-helper-release-gate.md`.
- `MOP-105` native attestation provider addendum: the native candidate now loads a separate protected Ed25519 public-key configuration and verifies the exact canonical unsigned attestation envelope through the macOS Security framework's native EdDSA verifier. The cross-process probe accepts a valid Node-signed envelope and rejects an HMAC-valid envelope signed by a different Ed25519 key. The capability remains fail-closed pending supported sandbox, protected production key distribution, root-domain package, service readback, and enablement evidence. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-105` native authority addendum: the native cross-process probe now connects to an independent owner-only authority socket using a separate key, validates native peer/PID identity and socket device/inode stability, binds each poll to the signed snapshot request digest, verifies response HMACs, and maps a denied final poll to authenticated retryable `UNKNOWN_OUTCOME`. This strengthens the disabled candidate only; installed Broker polling/cancellation, root-domain lifecycle, supported sandbox selection, signing, recovery, and public task enablement remain open. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-105` native build addendum: the root-helper, peer-credential, Virtualization guest, lifecycle, and fault-fixture builders now compile into unique temporary artifacts and publish only after their applicable verification, using atomic rename. Concurrent native builds passed with no temporary outputs left behind. The Ed25519 provider is dynamically resolved from the macOS Security framework and fails closed when its symbols or algorithm are unavailable; protected production key distribution and deployment readback remain open. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-105` native envelope addendum: the candidate now rejects stale envelopes, validates bounded request identity, attestation lifetime/algorithm/signature encoding, and payload digest, then verifies the canonical Ed25519 signature before snapshot materialization. The probe uses a real Node signature and verifies expired-request and wrong-signature-key rejection. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-105` native envelope negative-case addendum: the probe recomputes valid envelope HMACs over mismatched attestation payload digests and wrong-key signatures, and verifies native rejection before materialization. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-105` native contract-parity addendum: native now enforces the TypeScript request-id minimum suffix length, with a short-id negative probe; freshness, digest, native signature, and forged-HMAC negative cases remain green. Evidence: `evidence/2026-09-22-root-helper-native-roundtrip.md`.
- `MOP-102` App Sandbox addendum: a separately signed `com.apple.security.app-sandbox` native probe now verifies on the physical macOS 26.2 arm64 host that the helper can write inside its OS-owned container, cannot read outside it, and cannot have a fixed `/usr/bin/touch` child write outside it. The same physical boundary probe denies a controlled loopback connect, a unique LaunchAgents canary write, and opening the existing `.ssh` credential zone without reading secret content. A disabled-by-default `AppSandboxTaskRunner` now binds a descriptor snapshot, distinct helper audience, bounded arguments/environment, and ownership callbacks without crossing host pathnames. The native executor candidate now stages authorized regular files through the native root-bound adapter, rejects symlinks/unsupported entries, passes only the staged cwd FD, keeps helper key material in unlinked close-on-exec descriptors, and physically verifies staged read/write from a host root outside the helper container, outside read denial, control-material absence, network-connect denial through the shell `/dev/tcp` builtin, persistence-write denial, credential-zone denial, and run cleanup. macOS 26.2 still returns `EPERM` when the candidate tries to execute a freshly materialized arbitrary binary, so the fixed-interpreter path remains a compatibility-gated candidate and production enablement remains disabled. The optional hostile process-tree probe now uses a native `kqueue` fork monitor behind a pre-exec gate and returns authenticated `UNKNOWN_OUTCOME` in about 52 ms with no helper, sleep, or run residue. The separate network candidate now verifies a Broker-owned, token-bound loopback proxy channel while direct child `/dev/tcp` remains denied. Signing/notarization, identity readback, rollback/recovery, and public task enablement remain open. Evidence: `evidence/2026-09-22-app-sandbox-boundary.md` and `evidence/2026-09-22-app-sandbox-network-proxy.md`.
- `MOP-102` network boundary addendum: a disabled-by-default Broker-owned loopback TCP proxy candidate now normalizes destinations, binds the complete policy to a SHA-256 digest, bounds request/response/timeout budgets, rejects policy drift, known credential-shaped content, and replayed request IDs, and maps cancellation/timeouts to stable errors. Focused proxy/channel tests pass 5/5. The App Sandbox executor integrates a per-run inherited FD/token channel only behind the independent network evidence gate; the physical positive probe verifies exact allowlisted loopback routing, bounded response readback, and direct child network denial. It is not an MCP tool or production network grant. Evidence: `evidence/2026-09-22-network-proxy-candidate.md` and `evidence/2026-09-22-app-sandbox-network-proxy.md`.
- `MOP-106` — `PARTIAL` — Final R1 acceptance is complete for the loopback-enabled r1f snapshot: protected-resource challenge, active 17-scope grant, exact 30-tool discovery, 29 real calls, PM2 readback, revocation, and a post-cutover ChatGPT `mac_health` call all passed. Formal Developer ID/notarized release acceptance and D1/G1/P1 live gates remain open. Evidence: `evidence/2026-09-21-r1-loopback-snapshot-rollout.md`, `evidence/2026-09-21-chatgpt-r1-post-cutover-smoke.md`, `evidence/2026-09-21-chatgpt-r1-representative-readonly.md`, and `evidence/2026-09-21-r1-revocation-channel-timeout.md`. The current full repository regression passes 1,080/1,095 with 15 explicit skips and 0 failures.

MOP-104 browser approval addendum: when the protected issuer runtime is
explicitly enabled, the Auth child exposes a separate owner approval session
with owner login, CSRF, same-origin decision, non-secret preview rendering,
and a supervisor IPC bridge. Auth does not load issuer-key bytes; the
supervisor resolves the exact Broker preview and performs deterministic
issuance/linkage through the owner-only channel. Browser/Auth checks pass
2/2 focused checks, and the real staging controller-to-approval-IPC check
passes 1/1 against a temporary activated owner key and durable BrokerStore
preview. The provisioned R1 profile remains disabled and public
mutation/OAuth/tools-list enablement is unchanged. Evidence:
`evidence/2026-09-22-owner-approval-channel.md` and
`evidence/2026-09-22-browser-approval-staging.md`.

MOP-106 OAuth grant-profile parity addendum: Auth now has an explicit default
R1 profile and a staging-only D1 profile with 23 exact scopes. The CLI accepts
`--grant-profile`, generated Edge settings carry `oauthScopes` separately from
MCP `requiredScopes`, and Edge discovery follows the selected OAuth profile.
The personal supervisor rejects D1, while D1 policy generation still enables
only the 30 read-only tools. The isolated Auth-to-Edge-to-Broker D1 canary
proves an exact eight-tool tools/list, missing-approval previews, owner-approved
atomic write and bounded patch readbacks, owner-bound queued Job cancellation,
and explicit local Git staging/commit with staged-digest failure recovery.
Auth/Edge focused checks pass 26/26; no public
mutation grant, tools-list entry, deployment, or live ChatGPT mutation call was
made. An opt-in physical-host run also verifies the named `d1.printf` and
`d1.sleep` profiles through the same Auth→Edge→Broker path, including active
owner-approved cancellation, host-lifecycle Edge revocation to an `UNKNOWN`
recovery state, and terminal process-metadata cleanup; public task enablement
remains closed. The same canary now has a separate opt-in user-service run
covering approval denial, owner-approved disposable LaunchAgent start/stop,
strict service-control output validation, launchd readback, and exact cleanup.
Evidence: `evidence/2026-09-22-d1-oauth-canary.md`,
`evidence/2026-09-22-d1-auth-task-canary.md`, and
`evidence/2026-09-22-d1-auth-edge-broker-user-service-canary.md`.

Current verification after the latest fixed-adapter, restricted-task,
privileged-service, root-helper TaskRunner, root-helper authority, root-helper
active-request registry, native root-ownership readback, service-startup,
root-helper package-plan, App Sandbox executor, disabled network-proxy
candidate boundaries, audit-integrity readback boundary, and production-acceptance-record gate passes 1,080/1,095
tests with 15 explicit skips and 0 failures. The task-process recovery test waits for authoritative persistence
instead of a fixed delay. Build, lint, typecheck, docs, verification-matrix,
and diff checks also pass. Older historical entries below may retain the test
count from the revision when they were recorded.

The latest D1 evidence adds an explicit, disabled-by-default
system-published executable allowlist to `SandboxExecTaskRunner`; an opt-in
physical run verified `/usr/bin/printf` through deny-default Seatbelt, while
interpreter and dispatch-launcher paths are rejected at configuration time.
This does not enable generic repository-script execution or public
`mac_task_run`.

The latest P1 implementation evidence adds the same fixed system-published
boundary to the root-helper service-control adapter. It does not enable a
privileged scope, install a LaunchDaemon, or execute a live service mutation.
Evidence: `evidence/2026-09-21-privileged-service-published-boundary.md`.
Evidence: `evidence/2026-09-21-system-published-task-boundary.md`.

No task in this plan authorizes arbitrary shell strings, unrestricted root,
raw Keychain/private-key reads, raw Docker socket access, arbitrary
AppleScript/JXA, credential autofill, Git push/force-reset, or security-setting
bypass. The current deployment and grant remain unchanged until these tasks
are implemented and accepted.

The task records below preserve the historical implementation and evidence
ledger; older completion notes do not supersede the current expansion plan.

MOP-045/086 ProcessSupervisor argument-array addendum at source revision
`6e3a4dc`: process launch rejects custom-prototype argument vectors before
executable validation or child spawn. ProcessSupervisor tests pass 44/44 and
the full default regression passes 880/880 with 14 explicit skips (894 total).
The physical gated regression passes 882/882 with 12 explicit skips (894
total). Descriptor-backed execution and task capability enablement remain blocked.
Evidence: `evidence/2026-09-16-process-array-prototype-boundary.md`.

MOP-043/086 task-profile array prototype addendum at source revision
`a3625e1`: profile-owned roots, fixed arguments, network allowlists, and task
request args require native arrays with descriptor-backed elements; hostile
custom methods fail closed before task resolution. Task profile tests pass 6/6
and the full default regression passes 880/880 with 14 explicit skips (894
total). Isolation evidence and task enablement remain blocked. Evidence:
`evidence/2026-09-16-task-profile-array-prototype-boundary.md`.

MOP-011/080 request-array prototype addendum at source revision `8ba9e67`:
the signed request parser rejects arrays with custom prototypes and checks
principal scopes through descriptor-backed indexed reads plus a local duplicate
set. Request/policy tests pass 13/13; the full default regression passes
880/880 with 14 explicit skips (894 total). No authentication, scope, target,
or kill-switch semantics changed. Evidence:
`evidence/2026-09-16-request-array-prototype-boundary.md`.

MOP-080 policy-array prototype addendum at source revision `dac0cb8`: policy
authority arrays must use the native `Array.prototype`; custom-prototype
principal scopes and target-rule arrays fail closed before scope/target
matching. Policy/target tests pass 14/14 and the full default regression passes
879/879 with 14 explicit skips (893 total). No target model or capability
enablement changed; task isolation, production packaging, and independent
review remain open. Evidence:
`evidence/2026-09-16-policy-array-prototype-boundary.md`.

MOP-090 Helper configuration-boundary addendum at source revision `57cee04`:
Helper startup now fails closed on a non-boolean enable flag or a malformed
operation allowlist. The list is bounded and dense, rejects symbols, hidden
fields, sparse slots, accessors, unsupported values, and duplicates, and the
fixed supported-operation set is frozen. Helper executor tests pass 11/11;
build/typecheck/lint pass; the physical gated regression passes 880/880 with
12 explicit skips and 0 failures. This does not enable a production Helper or
close signing, installation, task-isolation, or privileged-capability gates.
Evidence: `evidence/2026-09-16-helper-allowlist-config-boundary.md`.

Physical regression addendum at source revision `39cb147`: the full test run
with all available host gates (`MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1
MOPS_REAL_KEYCHAIN=1`) passes 880/880 with 12 explicit skips and 0 failures
(892 total). The six Broker task and five sandbox skips require the missing
descriptor-backed launcher; Docker Desktop readback is unavailable. No
production Helper, privileged operation, task capability, or service mutation
was enabled. Evidence:
`evidence/2026-09-16-physical-regression-helper-allowlist.md`.

MOP-090 Helper operation-capability addendum at source revision `39cb147`:
Helper transport enablement is now separate from its explicit operation
allowlist. Enabled executors require a duplicate-free list of supported
operations; Broker planning and capability discovery gate each privileged tool
against that list, and direct executor calls reject non-allowlisted operations
before dispatch. Focused Broker/Helper tests pass 96/96 with 6 skips; full
regression passes 878/878 with 14 explicit skips (892 total). This is a
boundary/test milestone only: production Helper installation, signed
artifacts, real task isolation, and capability enablement remain open.
Evidence: `evidence/2026-09-16-helper-operation-capability-state.md`.

MOP-089 capability runtime-state addendum at source revision `08c54d6`: the
Broker now projects `enabled` only when signed tool policy and its concrete
runtime agree. Task execution requires an available isolated runner; all three
privileged tools require an available authenticated Helper. Missing runtime
authority is reported as `runtime_unavailable`, without masking independent
scope, kill-switch, or target decisions. Service startup readback uses the
same Broker-owned gate. Focused Broker/startup tests pass 89/89 with 6 skips;
the full regression passes 877/877 with 14 explicit skips (891 total). Missing
descriptor execution, VM/guest isolation, production artifact, Helper
installation, and capability enablement gates remain open. Evidence:
`evidence/2026-09-16-capability-runtime-state.md`.

MOP-086/081 Virtualization native readback addendum at source revision
`cb0e59e`: the physical Darwin host passes the focused native guest
configuration/lifecycle/channel suite 12/12. It verifies protected read-only
image preflight, symlink/digest rejection, native artifact identity, retained
handle fencing, disabled startup gates, bounded lifecycle result parsing,
virtio frame/listener behavior, and cancellation cleanup. The complete
regression passes 876/876 with 14 explicit skips. This is adapter evidence
only; VM boot, guest isolation, signed attestation production, crash/restart
recovery, and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-16-virtualization-native-readback.md`.

MOP-086/037 task-sandbox privacy-zone addendum at source revision `0b2245e`:
the Broker-rendered Seatbelt profile denies user/system TCC, `dslocal`,
ConfigurationProfiles, system keychain, `authd`, and `lockdown` database zones
with fixed `/var` and `/private/var` patterns; user TCC application-support
variants are included in the project secret deny regex. The serialized profile
budget is bounded at 8 KiB to accommodate the fixed deny set and valid
multi-root profiles. Renderer/runner tests pass 13/13 with 5 skips and the
complete regression passes 876/876 with 14 skips. Real-sandbox opt-in remains
unavailable because descriptor-backed execution is unavailable; no task
capability is enabled. Credential-content, remount, crash/restart,
process-tree, packaging, and `mac_task_run` gates remain open. Evidence:
`evidence/2026-09-16-task-sandbox-privacy-zones.md`.

MOP-037/081 macOS privacy-database secret-zone addendum at source revision
`94f7faf`: Broker content authorization denies user/system TCC, `dslocal`,
ConfigurationProfiles, system keychain, `authd`, and `lockdown` database paths
before reads, including `/var` and `/private/var` forms; user TCC
application-support paths are covered too. Bounded diagnostics redact the same
path families. Focused secret-policy tests pass 9/9 and the complete
regression passes 876/876 with 14 explicit skips; build/lint/document/matrix
checks pass. Opaque secret detection, full credential isolation, and task
enablement remain open. Evidence:
`evidence/2026-09-16-macos-privacy-database-secret-zone.md`.

MOP-037 shell-history secret-zone addendum at source revision `8974dcc`:
Broker content authorization denies common dotted and undotted Bash, Zsh,
Fish, Node, Python, IRB, PostgreSQL, SQLite, less, and wget history files
before reads, while bounded log redaction removes their user/root path forms.
Focused secret-policy tests pass 9/9 and the complete regression passes
876/876 with 14 explicit skips. Opaque secret detection, full credential
isolation, and production task enablement remain open. Evidence:
`evidence/2026-09-16-shell-history-secret-zone.md`.

MOP-061/072 release-artifact preflight addendum at source revision `471632f`:
the Broker now exposes a manifest-only, read-only release gate that binds a
canonical artifact's deterministic tree digest/byte count and owner UID to
Developer ID identifier, Team ID, CDHash, fixed `codesign` verification, and
fixed Gatekeeper notarization assessment. Bounded descriptor hashing rejects
symlink/special-file entries, unsafe owners/modes, target swaps/path escapes,
digest mismatches, and resource overruns; the CLI emits only redacted evidence.
Focused tests pass 4/4, including a real Darwin ad-hoc codesign probe and
strict manifest-field negatives; the full regression passes 876/876 with 14
explicit skips (890 total), and typecheck/build/lint pass. No production signed
artifact is available, so release assessment, installation, and enablement
remain open. Evidence:
`evidence/2026-09-16-release-artifact-preflight.md`.

MOP-061/072 notarization assessment addendum at source revision `93a9850`:
the fixed `/usr/sbin/spctl` Gatekeeper boundary is enforced by production
Developer ID Broker/Edge LaunchAgent plans and the root helper package. The
assessment runs after code-signature verification and before mutation, and
matching evidence is required in final service readback; ad-hoc development
plans omit it. Broker/Edge install tests pass 25/25, helper package tests pass
20/20, and typecheck/build/full regression pass. Real Developer
ID/notarization artifact evidence and enablement remain open. Evidence:
`evidence/2026-09-16-notarization-assessment-boundary.md`.

MOP-037/081 Keychain ACL rerun addendum at source revision `31a78c0`: the real
Darwin credential suite passes 11/11 with a random ACL item, exact executable
binding, foreign-executable denial, wrong-digest rejection, and cleanup
readback. Production signed identity and installed rotation remain open.
Evidence: `evidence/2026-09-16-keychain-acl-rerun.md`.

MOP-061/072 signature provenance addendum: package readback now distinguishes
Developer ID authority from development ad-hoc signatures. The first bounded
`Developer ID Application` authority must bind the exact Team ID and a CDHash;
missing or conflicting provenance is a stable `SIGNATURE_MISMATCH`. The same
parser is used by Broker/Edge and privileged-helper observers. Focused tests
pass 45/45; the full regression passes 870/870 with 14 explicit skips. Real
Developer ID/notarization and installed lifecycle evidence remain open.
Evidence: `evidence/2026-09-16-signature-provenance-readback.md`.

MOP-061/072 LaunchAgent precondition addendum: Broker and Edge package
executors now require a host-owned, double-sampled existing-service reader.
Launchd presence and reviewed target identity are checked before any command,
plist mutation, or service transition; non-install operations additionally
bind the prior source revision from the authenticated runtime channel. A
caller snapshot cannot authorize the operation and is retained only as a
checked hint. Host-observer factories assemble the readers from bounded
Launchd plus authenticated Broker/Edge status sources. Focused install tests
pass 24/24 and the full regression passes 863/863 with 14 explicit skips. Real
LaunchAgent mutation remains unperformed.
Evidence: `evidence/2026-09-16-launchagent-precondition-readback.md`.

MOP-081 Keychain replay addendum: Edge-to-Broker Keychain delivery now
requires a durable BrokerStore-backed replay guard and its own bounded
`keychain_delivery_nonces` ledger. Requests are admitted only after the fixed
key ID check, survive Broker restart, reclaim exact-expiry rows, and fail
closed at capacity. Schema migration, corruption, restart, replay, and expiry
tests pass 72/72; the latest full regression passes 869/869 with 14 explicit
skips. Production Keychain rotation and installed lifecycle remain gated.
Evidence:
`evidence/2026-09-16-keychain-delivery-replay-ledger.md`.

MOP-081 native compatibility addendum: `peer_credentials.node`,
`virtualization_guest.node`, and `virtualization_guest_lifecycle.node` now
export compile-time `darwin` plus CPU-ABI metadata. Broker loaders require an
exact platform/architecture match with the running Node host before native
operations are exposed; mismatches remain unavailable with no pathname
fallback. Focused native tests pass 24/24 on the physical Darwin arm64 host.
Developer ID provenance and notarization remain open. Evidence:
`evidence/2026-09-16-native-host-compatibility.md`.

MOP-072 helper package precondition addendum: the host-only executor now owns
the existing-service readback, samples it twice before mutation, and treats a
caller snapshot only as a checked hint. A changed or malformed precondition
cannot authorize a root-domain package operation. Evidence:
`evidence/2026-09-16-helper-package-precondition-readback.md`.

MOP-012 replay-retention addendum: durable request, approval, signer,
authority, helper, Broker-status, and guest replay ledgers now prune rows at
`expires_at_ms <= admission_now`, preventing exact-boundary capacity denial
while preserving single-use replay rejection. Request and privileged-helper
capacity tests cover the boundary. Evidence:
`evidence/2026-09-16-replay-expiry-boundary.md`.

Binary-private-key secret addendum: bounded private-key parsers now deny DER
PKCS#8/PKCS#1/SEC1 and OpenSSH binary private-key material, including Base64
representations, while public DER remains permitted. Secret-policy 9/9 and
focused security-fuzz 8/8 pass; broader opaque-secret and production
isolation work remains open. Evidence:
`evidence/2026-09-16-binary-private-key-secret-boundary.md`.

Private-root secret-zone addendum: arbitrary content paths under
`/private/var/root/` and `/var/root/` are now denied and generic private-root
paths are redacted from logs. Secret-policy and focused security-fuzz tests
pass 8/8; opaque-secret and production-isolation work remains open. Evidence:
`evidence/2026-09-16-private-root-secret-zone.md`.

Write-recovery regression addendum: restart cleanup tests now model the real
host restart clock and avoid double-closing the pre-restart store. The rebuilt
fault-fixture and focused post-rename/recovery suite pass 3/3; no production
recovery guard was relaxed. Evidence:
`evidence/2026-09-16-write-recovery-regression-fix.md`.

MOP-013/030 process-detail PID-binding addendum at source revision `a8cec0e`:
the native process adapter rejects a detail result for a different PID after
the before/after identity fence, preventing direct adapter callers from
receiving a target-swapped success. The focused Broker tests pass 2/2 and the
adapter suite passes 7/7; typecheck, build, lint, matrix, and documentation
checks pass. Continuous identity, descriptor execution, and production
sandbox evidence remain open. Evidence:
`evidence/2026-09-16-process-detail-pid-binding.md`.

MOP-030/081 launchd service-id bound addendum at source revision `c5d48fd`:
the system-domain service-status adapter now rejects labels longer than the
strict launchd readback contract before invoking `launchctl`; the injected
executor regression confirms zero invocation. The service-inspector suite
passes 6/6; typecheck, build, lint, matrix, and documentation checks pass.
Persistent launchd ownership, signing provenance, descriptor execution,
helper installation, and remote issuer deployment remain open. Evidence:
`evidence/2026-09-16-launchd-service-id-bound.md`.

MOP-060/081/087 helper bootstrap addendum at source revision `316e303`:
privileged-helper Broker-caller capture retries only exact top-level
`xpcproxy` state within a bounded five-second deadline, then requires the
validated LaunchAgent type and native PID/start-time identity. Focused
launchd/startup/helper tests pass 26/26; typecheck, build, lint, matrix, and
documentation checks pass. Persistent launchd ownership, signing provenance,
descriptor execution, helper installation, and remote deployment remain open.
Evidence: `evidence/2026-09-16-helper-launchd-bootstrap-retry.md`.

MOP-030/081/087 launchd status type-binding addendum at source revision
`583fa09`: the system-domain service inspector requires `LaunchDaemon` in the
validated readback before status publication; missing type is a stable
`EXECUTION_FAILED` denial. Focused launchd/service-inspector/startup/helper
tests pass 25/25; typecheck, build, lint, matrix, and documentation checks
pass. Persistent launchd ownership, signing provenance, descriptor execution,
helper installation, and remote deployment remain open. Evidence:
`evidence/2026-09-16-launchd-status-type-binding.md`.

MOP-081/087 launchd startup type-binding addendum at source revision
`bd14cba`: Edge startup and privileged-helper Broker-caller capture require an
explicit `LaunchAgent` type in the validated GUI-domain readback; missing type
is rejected before PID identity is accepted. Focused launchd/startup/helper
tests pass 20/20; typecheck, build, lint, matrix, and documentation checks are
passing. Persistent launchd ownership, signing provenance, descriptor
execution, helper installation, and remote deployment remain open. Evidence:
`evidence/2026-09-16-launchd-startup-type-binding.md`.

MOP-030/081/087 launchd service-inspector addendum at source revision `917d479`:
the read-only launchd status adapter now consumes the shared strict parser,
rejecting forged headers, duplicate/nested fields, malformed PIDs, and
unsupported states before status publication while preserving public
`xpcproxy -> loaded` behavior and stable Broker errors. The combined
launchd/install/helper/startup suite passes 60/60; typecheck, build, lint,
matrix, and documentation checks pass. Persistent launchd ownership,
Developer ID provenance, descriptor execution, root-domain installation, and
remote issuer deployment remain open. Evidence:
`evidence/2026-09-16-launchd-service-inspector-parser.md`.

MOP-081/087 launchd startup-parser reuse addendum at source revision `3fa25e1`:
Edge startup and privileged-helper Broker-caller capture now reuse the strict
launchd readback parser, rejecting duplicate/nested fields and malformed PID
values before native process-identity capture while preserving stable
component error classes and exact top-level `xpcproxy` retry behavior. The
combined launchd/startup suite passes 23/23; typecheck, build, lint, matrix,
and documentation checks pass. Persistent launchd ownership, Developer ID
provenance, descriptor execution, root-domain installation, and remote issuer
deployment remain open. Evidence:
`evidence/2026-09-16-launchd-startup-parser-reuse.md`.

MOP-081/087 launchd parser-hardening addendum at source revision `1b09cfa`:
bounded `launchctl print` parsing now rejects duplicate service headers,
duplicate top-level singleton fields, and duplicate program-argument blocks as
`MALFORMED_READBACK`; nested dictionaries and argument values cannot shadow
top-level service state. The focused launchd suite passes 6/6, while install-plan,
privileged-helper, service-startup, and packaged-service suites pass 43/43
with one opt-in smoke skip. Typecheck, build, lint, matrix, and documentation
checks pass. Persistent launchd ownership, signing provenance, descriptor
execution, helper installation, and remote deployment remain open. Evidence:
`evidence/2026-09-16-launchd-conflicting-fields.md`.

MOP-037/045 output addendum at source revision `16cc28c`:
`ProcessSupervisor` centrally redacts known credential signatures from child
stdout/stderr before adapter consumers receive them. Process-supervisor,
launchd, and service-inspector tests pass 51/51; typecheck, lint, and build
pass. Opaque/binary formats and production sandbox isolation remain open.
Evidence: `evidence/2026-09-16-process-output-redaction-boundary.md`.

MOP-060/061 helper readback addendum at source revision `866f4ee`: final
root-domain helper readback retains the approved `system`/`LaunchDaemon`
identity and rejects post-composition type substitution. Helper
package/runtime/dispatch tests pass 23/23; typecheck, lint, and build pass.
Installation, signing provenance, adapter execution, and independent review
remain open. Evidence:
`evidence/2026-09-16-helper-readback-launchd-type.md`.

MOP-045 stdin addendum at source revision `dddbdbc`: `ProcessSupervisor`
applies the known-secret corpus to bounded stdin before child creation,
rejecting plaintext and Base64 credential representations while preserving
public input. Process-supervisor and secret-policy tests pass 51/51;
typecheck, lint, and build pass. Opaque-secret detection, credential-store
isolation, and production sandbox evidence remain open. Evidence:
`evidence/2026-09-16-process-stdin-secret-boundary.md`.

MOP-081/087 install-readback addendum at source revision `acc1924`: final
Broker and Edge readbacks retain the approved `gui/<uid>` LaunchAgent identity
and reject domain/type substitutions during post-bootstrap validation. Focused
install-plan, launchd-readback, and helper suites pass 40/40; typecheck, lint,
and build pass. Persistent ownership, signing provenance, descriptor execution,
and helper enablement remain open. Evidence:
`evidence/2026-09-16-install-readback-launchd-binding.md`.

MOP-013 remote JWKS addendum at source revision `dc80e9f`: corrected the
`content-length` digit grammar so normal numeric headers are accepted while
malformed and oversized values remain fail-closed. The JWT verifier suite
passes 8/8 with typecheck, lint, and build passing; issuer deployment,
provenance, distributed rotation, and remote revocation remain open. Evidence:
`evidence/2026-09-16-jwks-content-length-fix.md`.

MOP-045 process cwd permission addendum at source revision `5feda4c`:
`ProcessSupervisor` rejects group/other-writable working directories before
child start and repeats the existing canonical/no-follow identity checks.
The physical-Darwin ProcessSupervisor suite passes 42/42; typecheck, lint,
and build pass. Atomic descriptor execution, remount resistance, and
production sandbox/process-tree isolation remain open. Evidence:
`evidence/2026-09-16-process-cwd-permission-boundary.md`.

MOP-081/087 launchd readback addendum at source revision `cd9f0bf`: bounded
`launchctl print` parsing binds GUI domains to `LaunchAgent`, system domains to
`LaunchDaemon`, and requires the first program argument to match the declared
program path. Substitutions fail as `MALFORMED_READBACK`. Focused
launchd/package/helper suites pass 43/43 on the physical Mac mini, including
a read-only `system/com.apple.logd` probe. Live installation, signing
provenance, and helper execution remain open. Evidence:
`evidence/2026-09-16-launchd-readback-identity.md`.

MOP-034 package-inspection host addendum at source revision `0260dde`: a
physical Darwin read-only run against the canonical repository root selected
`npm`, reported four bounded dependencies and `package-lock.json`, and
returned no warnings or truncation without running a package manager. The
focused package-inspector suite passes 5/5. Installation, registry trust,
mutation, and broader filesystem evidence remain open. Evidence:
`evidence/2026-09-16-package-inspection-host-readback.md`.

MOP-070 HTTPS body-boundary addendum at source revision `f7669d2`: the Edge
JSON parser remains bounded at 1 MiB and now returns stable HTTP 400
`invalid_json` or HTTP 413 `request_too_large` responses for malformed or
oversized requests, without leaking parser diagnostics. The physical-Darwin
HTTPS test passes 3/3 and the complete Edge suite passes 66/66; typecheck,
lint, and build pass. Durable distributed rate limits and deployment-scale
ingress evidence remain open. Evidence:
`evidence/2026-09-16-https-body-boundary.md`.

MOP-037 encoded-secret addendum at source revisions `b1732bd`, `b83d043`:
content policy
now detects UTF-16LE/BE and bounded Base64 representations only when decoded
bytes match an existing credential signature. The same conservative check is
applied to argv and allowlisted environment values, and bounded log
redaction removes matching encoded candidates. Focused secret,
security-fuzz, ProcessSupervisor, task-profile, and guest-profile suites pass
63/63 with
typecheck, lint, and build passing. Opaque values, binary key formats,
complete credential-store coverage, production-corpus false-positive
analysis, and child-process isolation remain open. Evidence:
`evidence/2026-09-16-encoded-secret-representations.md`.

MOP-081/083 packaged-startup addendum at source revision `e8a2ea8`: the
physical Darwin smoke bootstraps temporary Edge and Broker LaunchAgents in
the reviewed order, verifies exact PID/start-time/program readback, native
socket ownership/mode, authenticated Broker status, and cleanup/absence.
The smoke passes 1/1 on the latest revision. Persistent installation, Developer ID/notarization,
remote transport, privileged-helper installation, and release approval remain
open. Evidence: `evidence/2026-09-16-packaged-launchagent-smoke.md`.

MOP-037 secret-corpus addendum at source revision `2e5d08b`: expanded
synthetic AWS/Google/GitHub/GitLab/npm/PyPI/Stripe/OpenAI/Cloudflare/Heroku
signatures are denied before result construction or child spawn and redacted
from bounded logs. Credential labels split across argv entries are rejected
as a sequence. Secret-policy tests pass 6/6; related
ProcessSupervisor/task-profile tests pass 47/47; typecheck, lint,
documentation, and matrix checks pass. Opaque-secret, binary-key-format,
complete credential-store, false-positive, and production-isolation evidence
remain open. Evidence:
`evidence/2026-09-16-secret-corpus-expansion.md`.

MOP-016/046 new-session revocation addendum at source revision `c0fa6f0`:
the authenticated HTTPS Edge probes Broker capability authority before
session-less MCP `initialize`/`server/discover` requests enter the SDK factory.
Broker `REVOKED` now yields stable HTTP 403 `{error: revoked,
result_class: REVOKED}`; established sessions keep the normal Broker
authorization path. Focused HTTPS/MCP tests pass 11/11 and the complete Edge
suite passes 66/66; typecheck, lint, documentation, and matrix checks pass.
Remote distribution, launchd lifecycle, physical worker termination, and
production key rotation remain open. Evidence:
`evidence/2026-09-16-edge-new-session-revocation.md`.

MOP-016/046 Edge mutation-authority regression addendum at source revisions
`7207b72` and `17793f2`: the authenticated HTTPS -> signed IPC path now
exercises a Broker-enabled atomic write with a single-use approval, active
`mutations` kill-switch cancellation, queued-write cancellation with HTTPS
status readback, Edge-provenance queued cancellation, and stable
post-revocation `REVOKED` plus replay denial. A separately spawned Edge
process also receives `REVOKED` on the same MCP session after parent Broker
revocation over native peer-checked IPC. Focused HTTPS tests pass 2/2 and the
complete Edge suite passes 66/66. This remains controlled boundary evidence;
physical durability, installed launchd lifecycle, remote revocation
distribution, and OS-level worker-termination evidence remain open. Evidence:
`evidence/2026-09-16-edge-https-mutation-authority.md` and
`evidence/2026-09-16-edge-cross-process-revocation.md`.

MOP-042 task-sandbox Docker-socket denial addendum at source revision
`314189c`: the Broker-owned Seatbelt renderer emits explicit read/write deny
rules for `/var/run/docker.sock` and `/private/var/run/docker.sock`, even when
task filesystem roots change. The deterministic sandbox-profile suite passes
13/13 with five real-macOS opt-in skips. This is static profile evidence only;
the current runtime lacks the native descriptor launcher, so physical kernel
enforcement, socket aliases, daemon/VM isolation, mutation, and production
evidence remain open. Evidence:
`evidence/2026-09-16-docker-sandbox-deny.md`.

MOP-042 Docker CLI code-signature addendum at source revision `872198b`: the
Broker default requires the fixed Docker adapter to verify the canonical CLI
with strict `/usr/bin/codesign` commands, an empty environment, bounded
budgets, and the Broker-owned Docker Inc identity (`Identifier=docker`,
`TeamIdentifier=9BNSXJN65R`) before status, inspect, or logs. Missing,
malformed, duplicate, or mismatched fields fail closed as `POLICY_DENIED`
without returning raw signature output. The attested executable content
SHA-256 is carried into every Docker child admission, so replacement between
signature readback and spawn is rejected by ProcessSupervisor. Focused Docker
tests pass 16/16 with one explicit opt-in skip; physical
signature/status/inspect readback passes 1/1. This closes current
code-signature identity and bounded content-handoff evidence only;
notarization, kernel-held descriptor execution, native daemon/socket
isolation, VM isolation, mutation, and production evidence remain open.
Evidence:
`evidence/2026-09-16-docker-code-signature.md`.

MOP-042 Docker object-identity addendum at source revision `13537e6`: the
Docker inspect adapter and Broker response boundary bind returned metadata to
the requested target before success. Exact IDs and one-way short hexadecimal
ID prefixes are accepted; mutable names require exact normalized name
readback, and ID-looking names cannot fall back to name matching. Different
IDs, object types, or missing identity fail closed as `CONFLICT` or
`EXECUTION_FAILED`; name targets are rechecked by canonical ID, while
option-like targets, absolute paths, and socket/HTTP URL targets are rejected
before invocation, and the Inspect/Logs contracts encode the same boundary.
Focused identity/parser tests pass 14/14, the Broker
mismatch test passes 1/1, and the physical Docker Desktop status/inspect
readback passes 1/1. Same-name replacement races, kernel object handles,
native daemon/socket isolation, mutation, and production evidence remain open;
code-signature provenance is covered by the newer `872198b` addendum above.
Evidence:
`evidence/2026-09-16-docker-object-identity.md`.

MOP-042 executable-boundary addendum at source revision `ff4f4d6`: the shared
ProcessSupervisor preserves root-owned execution by default and admits the
Docker CLI only through a fixed Broker-listed canonical user-owned path with
owner-only write permissions and an internal adapter flag. Focused tests pass
49/49 with one explicit opt-in skip; the physical Docker Desktop readback
passes 1/1. Native daemon isolation, OS-level socket denial, and production
deployment remain open; code-signature provenance is covered by the newer
`872198b` addendum above. Evidence:
`evidence/2026-09-16-docker-cli-executable-boundary.md`.

MOP-042 real Docker readback addendum at source revision `a0c753a`: Docker
29.1.3 on the physical Mac mini's Docker Desktop `desktop-linux` context now
passes the strict container-record parser, including its bounded `Platform`
field. Status returned 24 containers without warnings/truncation and bounded
container inspect succeeded; the focused Docker suite passes 9/9. This is
local Docker Desktop compatibility evidence only and does not enable mutation
or arbitrary Docker socket access. Evidence:
`evidence/2026-09-16-real-docker-readback.md`.

MOP-031 native identity addendum at source revision `f01ddb8`: bounded process
inspection now fences the native PID and `startTimeMicros` before and after
metadata collection, rejecting PID reuse or target replacement. Focused
process/Broker tests pass 8/8 and the physical Darwin L0/L1 readback passes
1/1; this remains an observation fence rather than a kernel-held handle or
post-readback liveness guarantee. Evidence:
`evidence/2026-09-16-process-inspect-start-time.md`.

MOP-031 target-identity addendum at source revision `93daffb`:
`mac_process_inspect` now binds the adapter result PID to the requested PID;
substitution is rejected as `CONFLICT` before success publication and is
persisted as a failed request with its completion audit. Focused process
inspection tests pass 2/2, with typecheck, lint, and diff checks passing.
Native PID-reuse/start-time proof and installed-process evidence remain open.
Evidence: `evidence/2026-09-16-process-inspect-target-binding.md`.

MOP-086/012 Guest identity authority-snapshot addendum at source revision
`5d1084e`: Guest Agent, transport client, VM lifecycle, and runtime now retain
copied, frozen identity authority; caller mutation cannot alter digest/runtime
checks used for exchanges or lifecycle readback. Focused Guest tests pass
32/32; the serial physical regression passes 669/674 with 0 failures and 5
explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-identity-authority-snapshots.md`.

MOP-086/012 Guest attestation key snapshot addendum at source revision
`3325376`: the loader and KeyManager expose a copied, recursively frozen
authority graph, converting protected public-key bytes to immutable PEM
strings. Focused keyring tests pass 4/4; the serial physical regression passes
667/672 with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-attestation-key-snapshot.md`.

MOP-086/012 Signed Guest attestation snapshot addendum at source revision
`08770f3`: the verifier, Guest transport executor, and TaskRunner bind copied,
recursively frozen signed attestation envelopes and verification results before
later freshness, revocation, signature, or proof checks. Focused
attestation/runner tests pass 20/20; the serial physical regression passes
667/672 with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-signed-guest-attestation-snapshot.md`.

MOP-045/086 Guest image binding addendum at source revision `e613a5a`:
`VirtualizationTaskRunner` copies and recursively freezes the startup-bound
guest image path, identity, publication class, and captured device/inode/size
before asynchronous dispatch and recovery. Focused task-runner tests pass
13/13; the serial physical regression passes 666/671 with 0 failures and 5
explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-image-binding-snapshot.md`.

MOP-086/012 Guest admission evidence addendum at source revision `b726d69`:
the guest transport freezes its bounded admission snapshot before Broker Job
persistence callbacks, preventing request/nonce/digest, identity, task-digest,
or budget substitution. Focused Guest/Runner/Agent tests pass 17/17; the
serial physical regression passes 666/671 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-admission-evidence-snapshot.md`.

MOP-044/045 Process ownership evidence addendum at source revision `17aa71e`:
`ProcessSupervisor` recursively freezes ownership snapshots before persistence
callbacks, protecting PID, process-group, start-time, descendant, and no-fork
proof data used for cancellation and recovery. Focused supervisor tests pass
39/39; the serial physical regression passes 666/671 with 0 failures and 5
explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-process-ownership-evidence-snapshot.md`.

MOP-086/012 Guest transport provenance-snapshot addendum at source revision
`6241e24`: `VirtualizationGuestTransportExecutor` recursively freezes its
validated Guest identity and attestation snapshots, including nested identity,
before exchanges and recovery. Focused Guest/Runner/Agent tests pass 33/33; the
serial physical regression passes 666/671 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-transport-provenance-snapshot.md`.

MOP-045/080/081 Filesystem authorization-snapshot addendum at source revision
`29abdd0`: normalized root policies and filesystem plans are recursively frozen
before asynchronous worker execution, preventing target, deny-zone, or volume
identity substitution after authorization. Focused filesystem tests pass
38/38; the serial physical regression passes 666/671 with 0 failures and 5
explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-filesystem-authorization-snapshot.md`.

MOP-091/092 Privileged Helper adapter command-boundary addendum at source
revision `60fe9ec`: `AllowlistedPrivilegedHelper` validates command shape,
target, operation, and payload binding before selecting or invoking a handler.
Focused Helper/Job tests pass 27/27; the serial physical regression passes
665/670 with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-privileged-helper-adapter-command-boundary.md`.

MOP-091/092 Privileged Helper Job input-boundary addendum at source revision
`340eb2c`: the helper Job executor validates the operation allowlist and
Broker Job/Lease identities before any store lookup, renewal, or command
signing. Focused Helper Job executor tests pass 10/10; the serial physical
regression passes 664/669 with 0 failures and 5 explicit descriptor-capability
skips. Evidence:
`evidence/2026-09-16-privileged-helper-job-input-boundary.md`.

MOP-086/012 Guest status-lookup validation addendum at source revision
`6ad2046`: `VirtualizationGuestProfileExecutor.lookup()` snapshots and
validates the complete status envelope before bounded-ledger access and
readback publication. Direct status callers cannot bypass the transport
contract. Focused Guest executor/agent/transport tests pass 32/32; the serial
physical regression passes 663/668 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-status-lookup-validation.md`.

MOP-086/012 Guest request-envelope validation addendum at source revision
`19099e4`: the virtualization guest executor snapshot and profile registry
both invoke the strict transport validator, so direct callers cannot bypass
version, kind, identifier, guest-identity, operation, or limit checks.
Focused guest-executor tests pass 12/12; the related Guest suite passes 78/78;
the serial physical regression passes 663/668 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-guest-request-envelope-validation.md`.

MOP-043/045/086 resolved task-profile snapshot addendum at source revision
`45e1472`: `TaskProfileRegistry.resolve()` recursively freezes the
Broker-authorized profile handed to adapters, covering executable/cwd,
environment, filesystem roots, network allowlist, and budgets. Focused
task-profile/task-runner/sandbox tests pass 32/32 with 5 explicit
descriptor-capability skips; the serial physical regression passes 662/667
with 0 failures and 5 skips. Evidence:
`evidence/2026-09-16-resolved-task-profile-snapshot.md`.

MOP-045/086 task isolation-proof immutability addendum at source revision
`d179132`: validated `TaskIsolationProof` objects are recursively frozen
before runner retention or
exposure, including nested virtualization guest identity. Mutation attempts
against proof fields now fail at runtime. Focused task-runner/sandbox/guest
tests pass 32/32 with 5 explicit descriptor-capability skips; the serial
physical regression passes 662/667 with 0 failures and 5 skips. Evidence:
`evidence/2026-09-16-task-isolation-proof-immutability.md`.

MOP-084/085 Edge contract immutable-snapshot addendum at source revision
`1bedb5d`: validated contract objects are recursively frozen before registry
retention and MCP registration, preventing later mutation of required scopes
or functional input schemas. Focused Edge contract/readback tests pass 19/19;
the serial physical regression passes 662/667 with 0 failures and 5 explicit
descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-contract-immutable-snapshot.md`.

MOP-045/080/081 Filesystem parent-directory identity addendum at source
revision `bba64c1`: native write, unlink, and unlink-recovery operations bind
the canonical parent directory device/inode to the opened descriptor before
using child names. Focused filesystem tests pass 37/37; the serial physical
regression passes 661/666 with 0 failures and 5 explicit descriptor-capability
skips. Evidence:
`evidence/2026-09-16-filesystem-parent-identity.md`.

MOP-084/085 Edge runtime functional-schema addendum at source revision
`e1c10a2`: recursively reject forbidden authority-shaped input fields and
enforce bounded schema structure before MCP registration. Focused
contract/readback tests pass 18/18; the serial physical regression passes
661/666 with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-runtime-schema-boundary.md`.

MOP-084/085 Edge contract canonical-path addendum at source revision
`a688bfb`: the exported loader rejects relative paths and parent-directory
symlinks, then rechecks canonicality at final readback. Focused
contract/readback tests pass 17/17; the serial physical regression passes
660/665 with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-contract-canonical-path.md`.

MOP-084/085 Edge contract owner readback addendum at source revision
`32c277e`: final directory readback rechecks the Edge UID after parsing, with
direct negative coverage for a simulated owner change during loading. Focused
contract/readback tests pass 16/16; the serial physical regression passes
659/664 with 0 failures and 5 explicit descriptor-capability skips. Evidence:
`evidence/2026-09-16-edge-contract-owner-readback.md`.

MOP-084/085 Edge contract foreign-owner regression addendum at source revision
`edd2cff`: direct negative coverage rejects a mismatched Edge UID before
contract parsing and restores the simulated identity in a `finally` block.
Focused contract/readback tests pass 15/15; the serial physical regression
passes 658/663 with 0 failures and 5 explicit descriptor-capability skips.
Evidence: `evidence/2026-09-16-edge-contract-owner-test.md`.

MOP-084/085 Edge contract ownership addendum at source revision `1500196`:
the Edge contract directory and files are required to be owned by the Edge UID
before parsing or MCP advertisement, alongside existing non-symlink and
write-permission checks. Focused contract/readback tests pass 14/14; the serial
physical regression passes 657/662 with 0 failures and 5 explicit
descriptor-capability skips. Installed provenance, signing, native descriptor
execution, remote issuer deployment, and capability enablement remain open.
Evidence: `evidence/2026-09-16-edge-contract-owner.md`.

MOP-045 descriptor launcher executable-and-cwd boundary addendum at source
revision `d8f0202`: descriptor-required ProcessSupervisor execution opens and
identity-checks both the Broker-validated executable and cwd, then passes only
borrowed descriptors to the native adapter. Neither pathname is supplied and
pathname spawn cannot be selected as fallback. Focused process/capability tests
pass 42/42; the serial physical regression passes 657/662 with 0 failures and
5 explicit descriptor-capability skips. Native descriptor execution,
close-on-exec, immutable snapshot, remount, production isolation, and task
enablement remain open. Evidence:
`evidence/2026-09-16-descriptor-launcher-cwd-boundary.md`.

MOP-045 descriptor launcher FD-boundary addendum at source revision `2c2b10d`:
descriptor-required ProcessSupervisor execution opens and identity-checks the
Broker-validated executable, then passes only a borrowed descriptor FD to the
native adapter. The adapter receives no executable pathname, and pathname
spawn cannot be selected as fallback. Focused process/capability tests pass
42/42; the serial physical regression passes 657/662 with 0 failures and 5
explicit descriptor-capability skips. Native descriptor execution,
close-on-exec, immutable snapshot, remount, production isolation, and task
enablement remain open. Evidence:
`evidence/2026-09-16-descriptor-launcher-fd-boundary.md`.

MOP-080/081/084/085/086 Edge protected descriptor readback addendum at source
revision `a01f540`: Edge authentication-key, TLS, startup-config, and
tool-contract readers compare complete descriptor metadata after reading and
wipe changed or oversized bytes; authentication-key source bytes are wiped
after derivation, and Broker readers wipe bytes when post-read stat fails.
Focused Edge/Broker tests pass 32/32; the serial physical regression passes
657/662 with 0 failures and 5 explicit descriptor-capability skips. Atomic
executable selection, remount, production isolation, signing, and enablement
gates remain open. Evidence:
`evidence/2026-09-16-edge-protected-descriptor-readback.md`.

MOP-080/081/084/085/086 protected descriptor readback addendum at source
revision `ea50824`: all protected policy and key metadata readers perform a
post-read descriptor identity/metadata check and wipe changed or oversized
bytes before parsing. Focused protected-reader tests pass 38/38; the serial
physical regression passes 652/657 with 0 failures and 5 explicit
descriptor-capability skips. Atomic executable selection, remount, production
isolation, signing, and enablement gates remain open. Evidence:
`evidence/2026-09-16-protected-descriptor-readback.md`.

MOP-045 descriptor child-handle validation addendum at source revision
`537bb37`: the future native launcher result is validated as a
ChildProcess-like handle before output, identity, or cleanup handling. Invalid
native shapes map to bounded `EXECUTION_FAILED`. Focused process-supervisor
and capability tests pass 42/42; the serial physical regression passes
649/654 with 0 failures and 5 explicit descriptor-capability skips. Native
descriptor execution, immutable snapshot, remount, production isolation, and
task enablement remain open. Evidence:
`evidence/2026-09-16-descriptor-child-handle.md`.

MOP-045 descriptor-launcher seam addendum at source revision `b228089`:
descriptor-required process admission now requires a Broker-owned concrete
launcher seam after host capability attestation. Missing wiring returns stable
`POLICY_DENIED`, and pathname execution is never selected as a fallback.
Focused process-supervisor and capability tests pass 42/42; the serial
physical regression passes 649/654 with 0 failures and 5 explicit
descriptor-capability skips. Native descriptor execution, immutable snapshot,
remount, production isolation, and task enablement gates remain open.
Evidence: `evidence/2026-09-16-descriptor-launcher-seam.md`.

Serial physical regression addendum at source revision `d3ebdf3`: the
installation, sandbox, and Keychain opt-in run passes 648/653 tests with 0
failures and 5 explicit descriptor-capability skips. The three pre-existing
long-running suites were excluded and left untouched. This evidence is a
regression readback only and does not enable any capability or close native
descriptor, remount, production isolation, signing, or installation gates.
Evidence: `evidence/2026-09-16-serial-physical-regression.md`.

MOP-022 Edge capability-scope binding addendum: source revision `d4c9bbf`
retains required scopes in the immutable contract view and rejects any
Broker capability envelope whose non-empty scope list differs from the
registered contract. Scope metadata is now checked before MCP registration,
in addition to contract version and planned/implemented state. Focused Edge
contract and MCP tests pass 18/18; no runtime capability was enabled. Evidence:
`evidence/2026-09-16-edge-capability-scope-binding.md`.

MOP-005 contract-policy parity addendum: source revision `20b5d9b` fixes six
default Broker policy values that differed from the versioned contracts and
adds a complete 44-tool parity regression. Required scopes, normalized target
aliases, timeout, output cap, approval policy, mutation safety, and tool-set
membership are checked; `mac_project_summary` records its explicit
`project_root`-to-descriptor-backed-`path` normalization. Focused parity test
passes 1/1 and no tool was enabled. Evidence:
`evidence/2026-09-16-contract-policy-parity.md`.

MOP-084 contract-schema identity addendum: source revision `f7cd4fe` requires
the top-level `$schema` identity in the machine-readable tool-contract
schema, matching the Edge loader. The focused contract-registry suite passes
10/10 and `verify:contracts` validates all 44 contracts; no runtime or host
configuration changed. Evidence:
`evidence/2026-09-16-contract-schema-identity.md`.

MOP-045 task-descriptor persistence addendum: source revision `0229fe3`
derives and persists a non-secret SHA-256 digest of the complete
Broker-resolved task descriptor, including executable, arguments, cwd,
environment, policy, sandbox, verification, and budgets. The digest is bound
to the first process ownership snapshot, required to match on subsequent
ownership updates, and preserved across restart readback; malformed values
fail closed and legacy rows without a digest remain compatible without an
automatic upgrade. Focused descriptor persistence tests pass 2/2. The serial
physical regression with install, sandbox, and Keychain opt-ins passes
643/648 with 0 failures and 5 explicit descriptor-capability skips; the three
pre-existing long-running suites were excluded and left untouched. Native
descriptor execution, immutable snapshots, remount resistance, and the
versioned ledger schema's matching optional digest/proof fields are now
covered. Credential/process isolation and production task enablement remain
open.
Evidence: `evidence/2026-09-16-task-descriptor-persistence.md`.

MOP-045 descriptor-admission addendum: source revisions `a05cce8`, `c23cfb7`,
and `495cd6e` wire the
host-owned descriptor-execution capability requirement into the real
`ProcessSupervisor` admission path. Descriptor-required supervisors reject
unavailable or malformed native support after validation and before `spawn`,
using stable `POLICY_DENIED` and never substituting pathname execution. The
capability contract requires proof coverage for all child executables, so a
launcher-only native proof cannot enable a sandbox task whose profile target
would still be selected by pathname. The
default `SandboxExecTaskRunner` supervisor is descriptor-required, keeping the
deprecated host sandbox from becoming a production task boundary by accident.
Focused process-supervisor tests pass 38/38; descriptor-capability,
sandbox, and task-runner tests pass 29/34 with five explicit real-sandbox
skips. Build, typecheck, and lint checks pass. Native descriptor execution or
an independently verified immutable snapshot, remount proof, and production
task enablement remain open. The serial physical regression passes 641/646
with 0 failures and 5 explicit descriptor-capability skips; the three
pre-existing long-running suites were excluded and left untouched. Evidence:
`evidence/2026-09-16-descriptor-admission-boundary.md`.

MOP-046 write-recovery root-identity addendum: source revision `cd649e6`
persists the canonical policy-root path/device/inode with new write Jobs and
requires an exact match before restart cleanup or postcondition inspection.
Legacy rows without the proof remain preserved and skipped. The focused
write-recovery suites pass 4/4 and the serial physical regression passes
644/644 with no skips or failures. Evidence:
`evidence/2026-09-16-write-recovery-root-identity.md`.

MOP-018 filesystem-root identity addendum: source revision `bed6a75` binds
filesystem plans to the authorized policy-root directory device/inode in
addition to the storage-volume identity. A same-volume root rename and
replacement at the original pathname is rejected before planned readback;
focused filesystem and security-fuzz suites pass 37/37 and 8/8, and the
serial physical regression passes 643/643 with no skips or failures. This
closes the policy-root target-swap gap for the implemented filesystem plan
boundary only; remount, kernel-held descriptor, packaging, and release gates
remain open. Evidence:
`evidence/2026-09-16-filesystem-root-identity.md`.

MOP-016 additional-target authority addendum: source revision `b2d3264` passes
the full normalized target set into Broker's final success recheck. A dynamic
policy revocation of a second multi-root search target during dispatch is
returned as `CANCELLED`, with no false success completion. The focused
regression passes 1/1 and the serial physical regression passes 642/642 with
no skips or failures. Evidence:
`evidence/2026-09-16-additional-target-authority.md`.

Broker status response-schema addendum: source revision `d6f704b` requires
exact nested status failure fields and sanitizes hostile error text before
signing. Focused status tests pass 3/3; the serial physical regression passes
641/641 with no skips or failures. Evidence:
`evidence/2026-09-16-broker-status-response-schema.md`.

Privileged-helper response-schema addendum: source revision `cd80e0d` requires
exact top-level and nested fields for helper command results, command
responses, status responses, and failure records. Focused helper tests pass
15/15; the serial physical regression passes 640/640 with no skips or
failures. Evidence:
`evidence/2026-09-16-privileged-helper-response-schema.md`.

MOP-017 process-path identity addendum: source revision `138b6ed` binds
executable and cwd owner UID/GID into the post-authorization stability check.
The focused process-supervisor suite passes 37/37 and the serial physical
regression passes 640/640 with no skips or failures. This addresses ownership
drift in the supervised path only; kernel isolation, PID-reuse timing,
post-snapshot escape, and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-16-process-path-owner-identity.md`.

MOP-085 passing-evidence addendum: source revision `168da62` makes
`npm run verify:matrix` reject any `PASS` row without a repository evidence
reference, while retaining path containment and regular-file checks. The two
existing PASS rows now reference concrete ledger/capability artifacts. Local
matrix, docs, lint, typecheck, and diff checks pass for 28 targets, 24 threats,
30 tasks, and 3 evidence references. This is traceability enforcement only;
runtime gates remain OPEN/BLOCKED. Evidence:
`evidence/2026-09-16-verification-matrix-pass-evidence.md`.

MOP-086 Keychain-canary addendum: source revision `bc5ee74` adds an opt-in
physical-Darwin regression using a synthetic Broker-owned Keychain item bound
to the task executable. A sandboxed `/usr/bin/security` lookup is denied with
empty stdout, and digest-bound cleanup retires the canary. Focused checks pass
17/17; the serial physical regression passes 639/639 with no skips or
failures. This is partial credential-surface evidence only and does not close
MOP-045, Docker/persistence/remount/process escape, deprecated
`sandbox-exec` production support, or `mac_task_run` enablement. Evidence:
`evidence/2026-09-16-sandbox-keychain-canary.md`.

MOP-007/MOP-085 traceability addendum: source revision `64ee61c` adds
`npm run verify:matrix` to the local commands and macOS CI workflow. It
machine-checks matrix row shape, unique verification IDs, allowed statuses and
gates, known Threat/Task references, local evidence paths, and complete
coverage of the threat-model verification targets. The local check passes for
28 targets, 24 threats, and 30 task references, with docs/lint/typecheck/diff
checks also passing. This closes the matrix-reference integrity boundary only;
remote CI, focused runtime evidence, and OPEN/BLOCKED release gates remain.
Evidence: `evidence/2026-09-16-verification-matrix.md`.

MOP-017 process-group census addendum: source revision `ea7b133` adds a
bounded native `listProcessGroupMembers` observer for the detached root group
and merges it with descendant traversal using PID/start-time identity checks.
Malformed, conflicting, truncated, or unavailable observations remain
fail-closed, and runtime/recovery capability gates require the new export.
Focused process/peer tests pass 47/47; the serial physical regression passes
638/638 with no skips or failures. This closes the reparented-child census
gap only; post-window `setsid`, kernel termination, credential isolation, and
production task enablement remain open. Evidence:
`evidence/2026-09-15-process-group-census.md`.

MOP-061/MOP-081 signing-readiness addendum: source revision `54d4590` probes
all three Broker native extensions with strict `codesign` verification. The
host has `0 valid identities`; every artifact is `Signature=adhoc` with
`TeamIdentifier=not set`, so production Developer ID/notarization and
installed readback remain fail-closed release gates. Evidence:
`evidence/2026-09-15-native-artifact-signing-readiness.md`.

MOP-007 physical regression addendum: source revision `54d4590` passes 637/637
non-overlapping tests with 0 skipped and 0 failed under the install, sandbox,
and Keychain opt-ins with serial execution. Exact native Node runtime binding,
native IPC, filesystem/write recovery, process supervision, sandbox, helper,
GUI, virtualization, packaged LaunchAgent, and HTTPS Edge boundaries are
covered; the three pre-existing long-running suites were excluded and left
untouched. Evidence:
`evidence/2026-09-15-serial-physical-regression-native-node-runtime.md`.

Native Node runtime-binding addendum: commit `54d4590` exports the exact
build-time Node version from the peer-credentials, read-only virtualization,
and virtualization lifecycle addons. Loaders require exact equality with the
running Node version after N-API validation; malformed or mismatched artifacts
fail closed. Build and the focused physical native suite pass 22/22, with
typecheck, lint, runtime export readback, and diff checks passing. Rebuilds are
required on Node upgrades; Developer ID provenance and installed deployment
evidence remain open. Evidence:
`evidence/2026-09-15-native-node-runtime-binding.md`.

Edge runtime contract-integrity addendum: source revision `d35f1f7` requires
the complete versioned governance envelope at runtime before MCP registration,
including known scopes, normalized target, bounded budgets, independent
filesystem/network/secret/approval policies, idempotency, postcondition,
audit class, delivery wave, planned lifecycle state, functional schemas, and
source provenance. Missing, unsupported, malformed, or unknown metadata fails
closed. The Edge regression passes 52/52 and the full 44-contract verifier
passes; this hardens the package boundary but does not replace Broker
authority or close production signing/deployment evidence. Evidence:
`evidence/2026-09-15-edge-runtime-contract-integrity.md`.

Descriptor launch capability-gate addendum: source revision `07ba885` adds a
versioned host-owned descriptor-execution capability contract and a stable
fail-closed requirement gate. The gate requires a native launcher and
attestation of immutable executable selection plus close-on-exec behavior;
missing/malformed adapter support cannot silently fall back to pathname
execution. The physical Darwin adapter has no such exports and the focused
3/3 suite records the denial. This is boundary hardening only; descriptor/
fexec, remount, immutable-snapshot, and production `mac_task_run` evidence
remain open. Evidence:
`evidence/2026-09-15-descriptor-launch-capability-gate.md`.

Serial physical regression addendum: source revision `eaca6c6` passes 633/633
non-overlapping tests with 0 skips and 0 failures using the install, sandbox,
and Keychain opt-ins with serial execution. Mount-flag identity checks and
the descriptor capability gate are covered; the three existing long-running
test suites were excluded without interruption. Evidence:
`evidence/2026-09-15-serial-physical-regression-mount-flags.md`.

Filesystem mount-flag identity addendum: source revision `eaca6c6` binds the
native filesystem identity to `f_fsid`, filesystem type, and `f_flags`, and
includes flags in volume IDs. The physical adapter readback and focused
38/38 filesystem regression pass. This detects flag-changing remounts but is
not a kernel mount namespace or in-syscall remount proof; physical remount,
descriptor-exec, and production task enablement remain release gates. Evidence:
`evidence/2026-09-15-filesystem-mount-flags.md`.

Serial physical regression addendum: source revision `339d932` passes 630/630
non-overlapping tests with 0 skips and 0 failures under the install, sandbox,
and Keychain opt-ins. The three existing long-running Broker/persistence/
privileged-helper IPC suites were excluded and left undisturbed. Descriptor
execution, remount durability, production signing/deployment, and task-runner
enablement remain release gates. Evidence:
`evidence/2026-09-15-serial-physical-regression.md`.

Process executable permission addendum: commit `339d932` rejects executable
files with group/other write bits before child spawn; the Broker's fixed
adapter supervisor additionally requires root ownership, and owner UID/GID are
part of identity readback. Build, lint, and ProcessSupervisor tests pass 36/36.
This is a preflight hardening boundary only and does not close descriptor/fexec,
remount, or production task-runner evidence. Evidence:
`evidence/2026-09-15-process-executable-permissions.md`.

Packaged-service host addendum: source revision `339d932` passes the physical
Darwin `MOPS_REAL_INSTALL=1 node --test
packages/broker/dist/packaged-service-smoke.test.js` smoke (1/1). Temporary
user-domain Edge and Broker LaunchAgents bootstrap, authenticate, expose the
expected sockets/status, and cleanly boot out with label-absence readback.
Already-loaded fixed labels are not mutated. This closes temporary lifecycle
evidence only; Developer ID/provenance, production service ownership,
deployment/rotation, and crash/remount durability remain open. Evidence:
`evidence/2026-09-15-packaged-service-smoke.md`.

Write-cleanup Job-recovery addendum: commit `bfc9a28` records the exact
temporary device/inode before unlink and reconnects restart reconciliation to
the explicit native quarantine recovery boundary. Only unique stale
identity-bound artifacts are removed; recent, ambiguous, replacement, and
unproven artifacts remain untouched. Focused Job-recovery and filesystem
tests pass 39/39, including a child-process SIGKILL after native quarantine
rename. Production remount injection and installed-service
readback remain open. Evidence:
`evidence/2026-09-15-write-recovery-journal.md`.

Service-lock and audit-anchor orphan-recovery addendum: source revision
`3ddc056` adds explicit stale recovery with timestamped
basename-fingerprint quarantine names. Service owner identity must be stale;
audit lock recovery requires the host stop gate. Stable protected parents,
single-link exact identity, age bounds, ambiguity preservation, directory sync,
and absence readback are enforced. Build, lint, diff checks, and the 6-test
service-lock plus 10-test audit-anchor/read-only suites pass. Production
crash/remount evidence remains open. Evidence:
`evidence/2026-09-15-service-lock-orphan-recovery.md` and
`evidence/2026-09-15-audit-anchor-lock-orphan-recovery.md`.

IPC socket orphan-recovery addendum: source revision `49b575a`
adds explicit identity/age-gated recovery for crash leftovers, with strict
basename fingerprints, owner-only parent checks, inactive-liveness checks,
ambiguity preservation, and post-removal readback. Build, lint, diff checks,
and the 11-test Darwin IPC suite pass. Production crash/remount evidence
remains open. Evidence:
`evidence/2026-09-15-ipc-socket-orphan-recovery.md`.

Filesystem unlink orphan-recovery addendum: the native adapter now uses
timestamped quarantine names with a basename fingerprint and provides an
explicit identity/age-gated recovery operation. The Broker boundary rejects
malformed ages, root/deny-zone escapes, non-unique candidates, and identity
mismatches; recent artifacts are preserved. Build, lint, typecheck, diff
checks, and the dedicated 36-test filesystem suite pass, including the Darwin
physical probe. Production crash/remount evidence remains open; persisted Job
integration is covered by `def8e82` above. Evidence:
`evidence/2026-09-15-filesystem-unlink-orphan-recovery.md`.

Backup-quarantine age-test addendum: commit `4db2d0d` covers stale deletion,
recent quarantine preservation, and invalid timestamp rejection. Dedicated
quarantine tests pass 3/3; native unlink recovery and production
crash/remount evidence remain open. Evidence:
`evidence/2026-09-15-backup-quarantine-age-tests.md`.

Backup-quarantine age addendum: commit `8119e94` encodes a bounded creation
timestamp in new quarantine names and uses it for stale recovery, protecting
active deletion of old files from concurrent cleanup. Dedicated regression
passes 1/1; native unlink recovery and production crash/remount evidence
remain open. Evidence: `evidence/2026-09-15-backup-quarantine-age.md`.

Backup quarantine recovery addendum: commit `38c5381` adds bounded strict-name
recovery for stale Broker backup cleanup quarantines, with recent-entry skip,
owner-only validation, and identity-fenced removal. Dedicated regression and
physical probe pass; native unlink, IPC/lock/anchor orphan recovery and
production crash/remount evidence remain open. Evidence:
`evidence/2026-09-15-backup-quarantine-recovery.md`.

IPC key-copy gate addendum: commit `af68248` validates all non-secret
constructor limits/bindings before copying authentication keys in Policy
Signer, Authority Control, Broker Status, Privileged Helper, and guest
transport channels. Focused boundary tests pass 41/41; production delivery,
signing identity, and installed evidence remain open. Evidence:
`evidence/2026-09-15-ipc-key-copy-gate.md`.

Edge-factory disposal addendum: commit `e3ad73d` makes disposal terminal and
idempotent; post-disposal request creation fails closed and response checking
returns false after the key is wiped. Focused Edge auth/IPC/TLS/startup tests
pass 18/18; production lifecycle and installed shutdown readback remain open.
Evidence: `evidence/2026-09-15-edge-factory-disposal.md`.

Credential-loader buffer addendum: commit `43fec85` clears raw file-read key
buffers and native Keychain read/write/delete defensive copies on all paths.
Focused credentials/keyring tests report 28 total (27 passed, 1 explicit
physical-Keychain skip, 0 failed); production cross-process Keychain memory
evidence remains open. Evidence:
`evidence/2026-09-15-credential-loader-buffers.md`.

Provisioned-key lifetime addendum: commit `5f4bc61` wipes random file-key
buffers after digest use and cleans failed provisioning through exact-identity
quarantine removal instead of direct unlink. Focused credentials/keyring tests
report 28 total (27 passed, 1 explicit physical-Keychain skip, 0 failed);
production Keychain distribution and recovery remain open. Evidence:
`evidence/2026-09-15-provisioned-key-lifetime.md`.

Audit-anchor lock quarantine addendum: commit `61e6acb` atomically moves the
normal exact lock identity to a private sibling quarantine, rechecks its
device/inode/type, and only then removes it. Replacement locks fail closed;
focused audit-anchor/read-only tests pass 9/9. Orphan quarantine recovery and
installed service readback remain open. Evidence:
`evidence/2026-09-15-audit-anchor-lock-quarantine.md`.

Service-lock quarantine addendum: commit `d3ca767` atomically moves exact
owner-lock identities to private same-directory quarantine names, rechecks
device/inode/type, and only then removes them. Replacement locks fail closed;
focused service-lock tests pass 5/5. Orphan quarantine recovery and installed
service readback remain open. Evidence:
`evidence/2026-09-15-service-lock-quarantine.md`.

IPC socket quarantine addendum: commit `6e246bf` moves stale and owned Unix
sockets to private same-directory quarantine names before identity recheck and
unlink, so a replacement pathname is not deleted after the initial check.
Focused Broker IPC tests pass 10/10; orphan quarantine recovery and installed
service readback remain open. Evidence:
`evidence/2026-09-15-ipc-socket-quarantine.md`.

TLS material lifetime addendum: commit `96adc2d` returns the validated TLS
file buffer without an unnecessary duplicate and wipes a partially loaded
certificate when private-key loading fails. Focused Edge TLS/service-startup
tests pass 8/8; production TLS packaging, shutdown readback, and full HTTPS
Edge evidence remain open. Evidence:
`evidence/2026-09-15-tls-material-lifetime.md`.

Edge key handoff lifetime addendum: commit `5695db0` clears the protected-file
loader buffer after request-factory copy. Focused Edge key/request-factory
tests pass 5/5; full HTTPS Edge and production key-storage evidence remain
open. Evidence: `evidence/2026-09-15-edge-key-handoff-lifetime.md`.

Request-authentication key lifetime addendum: commit `fec6e5b` clears transient
Edge HMAC key copies in Broker authentication and response signing `finally`
paths. Focused IPC tests pass 18/18. Production key storage and full Broker
regression remain open. Evidence:
`evidence/2026-09-15-request-authentication-key-lifetime.md`.

Authentication-key memory lifecycle addendum: commit `42766c9` clears partial
loads and superseded raw Edge/approval snapshots, with explicit manager
disposal and startup cleanup after Broker handoff. Focused keyring tests pass
10/10. Production delivery, signing, and shutdown evidence remain open.
Evidence: `evidence/2026-09-15-authentication-key-memory-lifecycle.md`.

Backup-cleanup target-fence addendum: commit `f25c900` removes Broker backup
and temporary files through identity-checked same-directory quarantine with
non-overwriting restoration on failure. Build, lint, typecheck, diff checks,
and a physical prune probe pass. Fresh persistence regression and orphan
quarantine recovery remain open. Evidence:
`evidence/2026-09-15-backup-cleanup-target-fence.md`.

Filesystem unlink target-swap addendum: commit `a6971fc` atomically quarantines
the selected pathname before verifying and deleting its exact inode, and uses
non-overwriting restoration on mismatch. Focused filesystem tests and the
physical temp-root probe pass. Orphan-quarantine recovery and production
packaging remain open. Evidence:
`evidence/2026-09-15-filesystem-unlink-quarantine.md`.

Credential-retirement fence addendum: commit `737ab3a` validates the exact
revoked key identity before and after quarantine rename, restores only with a
non-overwriting hard link when retirement fails, and clears loaded key bytes on
all paths. The physical Keychain-enabled credential suite passes 11/11.
Production Keychain distribution, installed helper recovery, and final release
gates remain open. Evidence:
`evidence/2026-09-15-credential-retirement-fence.md`.

Privileged policy-state addendum: source revision `7926c99` gives all 44
catalog tools explicit default-policy lifecycle records. The three L5 helper
tools carry independent scopes, privileged family, target types, budgets, and
explicit approval policy while remaining unimplemented and disabled; package
targets are now first-class policy targets. Focused policy and
contract-conformance checks pass 10/10. Root-domain signing, installation,
and privileged enablement remain open. Evidence:
`evidence/2026-09-15-privileged-policy-state.md`.

Physical secret-boundary regression addendum: source revision `356ebd4`
passes 598/598 non-overlapping built tests with zero skips and zero failures
under all three physical gates. Real sandbox, temporary Keychain ACL, and
Edge/Broker LaunchAgent bootstrap/bootout checks ran; process ownership tests
now await bounded startup snapshots and verify shutdown cancellation. The old
Broker/Persistence process was left undisturbed. Production signing, VM,
remote issuer, helper installation, and task enablement remain open. Evidence:
`evidence/2026-09-15-real-secret-boundary-regression.md`.

Latest secret-boundary regression addendum: source revision `f921714` passes
598 non-overlapping built tests (592 pass, 6 explicit opt-in skips, 0 fail)
after shared local-process and virtualization guest secret checks. The old
Broker/Persistence process was left undisturbed; production signing,
installation, isolation, and helper gates remain open. Evidence:
`evidence/2026-09-15-secret-boundary-full-regression.md`.

Process environment secret-value addendum: source revision `98b36ac` extends
the shared ProcessSupervisor, TaskProfile, and virtualization guest boundary
to reject known token, credential, and authorization signatures in explicitly
allowlisted environment values before child dispatch; guest task arguments also
reject protected credential options. The focused suites pass 51/51 with
typecheck, lint, and diff checks passing. This is defense-in-depth only;
production credential/process isolation and `mac_task_run` enablement remain
gated by MOP-045/MOP-086.
Evidence: `evidence/2026-09-15-process-environment-secret-values.md`.

Latest regression addendum: the non-overlapping built suite passes 595 total
(589 pass, 6 skipped, 0 fail), including audit-target, credential-field, and
secret-shaped-string redaction coverage; the existing Broker/persistence process was left
undisturbed. Evidence: `evidence/2026-09-15-latest-local-regression.md`.

Persistence integrity rerun addendum: source revision `8077a6d` passes 33/33
focused replay, Approval, authority, configuration, Request, Job,
Request-to-Job, and complete schema-layout invariant tests with no skips or
failures. The existing Broker/persistence process was left undisturbed;
physical crash/remount durability, production Keychain, installed recovery,
external rollback, and independent P0/P1 review remain open. Evidence:
`evidence/2026-09-15-ledger-integrity-rerun.md`.

Physical Darwin full-regression addendum: after rebuilding source revision
`cd62bbc`, the serial non-overlapping package set passes 595/595 with zero
skips and zero failures under all three explicit physical gates. The old
Broker/persistence process was left undisturbed. Persistent production
installation, Developer ID provenance, real isolation, VM isolation, remote
issuer/deployment, and independent P0/P1 review remain open. Evidence:
`evidence/2026-09-15-real-full-regression-rerun.md`.

Test-timeout boundary addendum: source revision `7d99b98` adds a fixed
120-second timeout to each root `npm test` case so verification cannot hang
indefinitely. Lint, typecheck, and the 11-test contracts smoke pass; this
does not alter Broker task budgets or satisfy production crash/isolation,
installed-service, remote, or independent-review gates. Evidence:
`evidence/2026-09-15-test-timeout-boundary.md`.

Release-gate rerun addendum: source revision `7e0cc43` passes 44-contract
verification, 5/5 native canonical vectors, `npm audit --audit-level=high`
with zero vulnerabilities, lint across 611 tracked files, typecheck, and
diff checks. The old Broker/persistence process was left undisturbed; full
suite and production/release gates remain open. Evidence:
`evidence/2026-09-15-release-gate-rerun.md`.

Audit-outage availability decision addendum: BrokerStore now fails closed for
all MCP admissions, including read-only tools, after keyed audit-tail
publication failure; a focused test proves no Request row is created until a
restart with verified tail. The host recovery/readback path remains separate.
Evidence: `evidence/2026-09-15-audit-readonly-fail-closed.md`.

Physical Darwin sandbox addendum: correctly exporting `MOPS_REAL_SANDBOX=1`
to the test processes yields 595 total (593 pass, 2 skipped, 0 fail) on
Darwin arm64/macOS 26.2. Real sandbox, protected-surface, fork/`setsid`,
TCP/UDP allowlist, and active cancellation checks passed; real Keychain ACL
and temporary install gates remain skipped. Evidence:
`evidence/2026-09-15-real-sandbox-regression.md`.

Physical Keychain/install addendum: exporting all physical gates yields
595/595 with 0 skips and 0 failures. Temporary Keychain ACL retirement and
per-user Edge/Broker LaunchAgent bootstrap, authenticated readback, bootout,
and post-test label absence passed. Persistent production installation,
Developer ID provenance, and helper deployment remain open. Evidence:
`evidence/2026-09-15-real-install-keychain-regression.md`.

Audit-evidence redaction addendum: the persistence and privileged-helper
response boundaries now redact common credential and key field aliases and
secret-shaped strings before canonicalization or response publication; focused
alias/content/helper tests pass. This is defense-in-depth only and leaves the
broader secret-corpus, physical isolation, and release gates open. Evidence:
`evidence/2026-09-15-audit-evidence-redaction.md`.

Failure-audit target addendum: commit `3ed2e02` records the normalized target
for post-authorization failure completion rows and keeps pre-authorization
denials bounded as `unresolved`. Focused source assertions and an independent
built harness pass; the long-running Broker/persistence suites were left
undisturbed. Evidence: `evidence/2026-09-15-failure-audit-target.md`.

Schema-startup error and coverage addendum: source revision `183ecd4` gives
malformed persistence migrations a stable `AUDIT_UNAVAILABLE` class and tests
unknown-column rejection across all 29 Broker persistence tables (2/2 schema
tests; 593 total package regression, 587 passed, 6 skipped, 0 failed).
Production crash recovery, signing/Keychain, installed lifecycle, isolation,
disk exhaustion, and independent review remain open. Evidence:
`evidence/2026-09-15-core-schema-layout.md`.

Schema-migration readback addendum: legacy Request and Job database layouts
open successfully under the current BrokerStore, retain historical records,
and pass the complete post-migration schema-layout check at source revision
`a26e6d8`. The temporary host check does not claim production backup restore,
crash recovery, disk exhaustion, or release upgrade/rollback acceptance.
Evidence: `evidence/2026-09-15-schema-migration-readback.md`.

Filesystem-worker result boundary addendum: source revisions `5657267` and
`86a6792` harden every filesystem worker result as plain data with exact
operation-specific fields, dense bounded arrays, and validated nested
records. Storage volume results now explicitly project away the internal
`rootPath` field before crossing the worker boundary, so internal planning
authority cannot be exposed as public result data. Focused filesystem and
contract-conformance tests pass 3/3; the non-overlapping package regression
passes 521 total (515 pass, 6 skipped, 0 fail). This closes local filesystem
result-shape integrity only; native provenance, remount, sandbox, credential,
VM, persistence, and capability enablement evidence remain open.
Evidence: `evidence/2026-09-15-filesystem-worker-result-boundary.md`.

Read-only adapter result-boundary addendum: commits `a9d1b2a` and `e1ae276`
close unstable result-shape paths for network, app inventory, and
Accessibility adapters. Native network records now require plain exact
fields and dense bounded address/listener arrays. JSON app and UI results now
reject unknown fields, non-data records, sparse node arrays, and unstable
nested node shapes before identity or sensitive-content handling. Focused
app/UI/network tests pass 15/15; the non-overlapping package regression passes
523 total (517 pass, 6 skipped, 0 fail). This closes local read-only adapter
result-shape integrity only; native provenance, permission-granted GUI
evidence, sandbox, credential, VM, persistence, and capability enablement
evidence remain open.
Evidence: `evidence/2026-09-15-readonly-adapter-result-boundaries.md`.

Virtualization VM result-boundary addendum: source revision `c22fc98` makes
native guest lifecycle start/stop/status readbacks plain records with the
exact `bootId`, `guestIdentity`, and `state` fields. Accessor, inherited,
symbolic, and unknown result fields fail closed before guest identity or boot
identity comparison. Focused native VM lifecycle tests pass 9/9; the
non-overlapping package regression passes 524 total (518 pass, 6 skipped,
0 fail). This closes local VM readback shape integrity only; native
attestation production, VM isolation, credential/persistence isolation, and
`mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-virtualization-vm-result-boundary.md`.

Persisted Job readback addendum: source revisions `2cc1db7`, `937ffcd`, and
`5f4980d`
make completed app-open, app-focus, UI-action, filesystem-write, and
filesystem-patch Job results exact plain-data records before reuse or
postcondition publication. Nested targets, preconditions, reobservations,
and patch files reject unknown fields; malformed stored data remains
`UNKNOWN_OUTCOME`. Focused persisted-result tests pass 2/2; the
non-overlapping package regression passes 527 total (521 pass, 6 skipped,
0 fail). This closes local stored-result integrity only; SQLite corruption,
crash ownership, disk exhaustion, service recovery, and final release gates
remain open.
Evidence: `evidence/2026-09-15-persisted-job-readbacks.md`.

Process worker executor addendum: source revision `8a9a89c` makes the
WorkerProcessExecutor reuse the strict native process inventory/detail
parsers, including exact fields, plain records, dense bounded collections,
and fresh projection. A sparse inventory or extra/accessor field now fails
closed before the process result reaches Broker handlers. Focused process
executor/inspector tests pass 6/6; the non-overlapping package regression
passes 528 total (522 pass, 6 skipped, 0 fail). Native provenance, process
ownership, kernel limits, and production task enablement evidence remain
open.
Evidence: `evidence/2026-09-15-process-worker-executor-boundary.md`.

Filesystem native-result addendum: source revision `645f57b` makes native
filesystem stat/read/hash/list/write/unlink/storage records exact plain data;
directory entries and buffers are copied, and sparse/accessor/unknown fields
fail closed before path or postcondition checks. Focused filesystem tests
pass 37/37; the non-overlapping package regression passes 530 total (524
pass, 6 skipped, 0 fail). Physical remount, kernel I/O, native provenance,
and production resource evidence remain open.
Evidence: `evidence/2026-09-15-filesystem-native-result-boundary.md`.

Audit-anchor readback addendum: source revision `e54a862` requires the
Broker-owned audit sidecar and native lock-recovery result to be plain records
with exact fields before MAC, tail, or unlink readback checks. Unknown or
accessor authority fields fail closed. Focused audit-anchor tests pass 8/8;
the non-overlapping package regression passes 530 total (524 pass, 6 skipped,
0 fail). SQLite corruption, key provenance, disk exhaustion, and installed
service recovery evidence remain open.
Evidence: `evidence/2026-09-15-audit-anchor-result-boundary.md`.

Docker result-boundary addendum: source revision `50fd2fb` makes Docker CLI
container and image records require plain data, known fields, and unambiguous
identities before projection. Inspection identity aliases now fail closed on
conflict, nested state/config/network/port/mount data is consumed only from
plain bounded shapes, and Docker log parsing caps line count and individual
line bytes before redaction. Focused Docker tests pass 9/9; the
non-overlapping package regression passes 533 total (527 pass, 6 skipped,
0 fail). This closes Docker CLI result-shape and output-budget integrity
only; daemon compatibility, storage readback, isolation, raw-socket negative
coverage, packaging, and capability enablement remain open.
Evidence: `evidence/2026-09-15-docker-result-boundary.md`.

Install-readback boundary addendum: source revision `61e7357` routes macOS
install-plan service, component, existing-service, and signature observations
through the shared plain-data record guard. Inherited, accessor, symbolic, and
non-record readbacks now fail closed before service identity or capability
validation. Focused install-plan tests pass 22/22. This closes local readback
representation integrity only; Developer ID provenance, persistent installed
service lifecycle, production upgrade/rollback, helper execution, and final
capability enablement remain open.
Evidence: `evidence/2026-09-15-install-readback-boundary.md`.

Edge IPC response-boundary addendum: source revision `adddedd` makes the Edge
accept only a plain exact response envelope and a stable Broker success/failure
shape. Unknown envelope/result fields, invalid error classes, oversized
warnings/duration, and accessor-shaped observations fail closed before MCP
publication. Focused Edge IPC tests pass 4/4; Broker correctness, remote
OAuth/JWKS deployment, production key lifecycle, installed provenance, and
capability enablement remain open.
Evidence: `evidence/2026-09-15-edge-ipc-response-boundary.md`.

Persisted process-ownership addendum: source revision `7ad478c` makes native
recovery accept only exact plain root identities, dense bounded descendant
arrays, and the single Broker-owned no-fork proof marker. Inherited/accessor/
unknown persisted fields fail before signalling or observer use. Focused
process-supervisor tests pass 33/33; post-snapshot descendant escapes,
kernel-level termination, credential isolation, production task enablement,
and installed recovery evidence remain open.
Evidence: `evidence/2026-09-15-process-ownership-readback.md`.

Audit-evidence boundary addendum: source revision `fbb197b` restricts audit
evidence projection and recursive redaction to plain records and dense data
arrays. Accessor, inherited, symbolic, and other non-data values are replaced
with a fixed marker before canonical hashing or persistence. Focused audit
evidence tests pass 2/2; SQLite corruption, disk exhaustion, external anchor,
production Keychain, installed recovery, and release acceptance remain open.
Evidence: `evidence/2026-09-15-audit-evidence-boundary.md`.

Process-worker result boundary addendum: source revision `a01b62e` hardens
native process metadata and worker-result parsers. Inventory/detail records
now require plain data and exact fields; owners are bounded uid identities,
child PID arrays are dense and strictly increasing, and worker envelopes
reject unknown fields before consumers can treat a result as successful. The
focused process-inspector/worker suite passes 14/14; the non-overlapping
package regression passes 520 total (514 pass, 6 skipped, 0 fail). This
closes local result-shape integrity only; native identity provenance,
sandbox, credential, VM, persistence, and capability enablement evidence
remain open.
Evidence: `evidence/2026-09-15-process-worker-result-boundary.md`.

Task-profile request snapshot addendum: source revision `04f77eb` snapshots
the validated TaskProfileRegistry request before asynchronous cwd, root, and
executable readback. Profile selection, argument matching, environment and
process construction now use the snapshot, preventing caller mutation during
filesystem awaits from substituting task arguments or targets. The focused
task-profile suite passes 6/6; the non-overlapping package regression passes
518 total (512 pass, 6 skipped, 0 fail). This closes one local task-request
TOCTOU window only; sandbox, credential isolation, VM, persistence, and
`mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-task-profile-request-snapshot.md`.

Guest-request snapshot addendum: source revision `31dc880` snapshots the
authenticated guest task request, including its nested guest identity, before
the registry's asynchronous executable/cwd readback. Ledger keys, adapter
input, budgets, cancellation, response binding, and terminal recovery now use
the snapshot, so caller mutation during target checks cannot change the
admitted task or published result. The focused guest executor suite passes
11/11; the non-overlapping package regression passes 517 total (511 pass,
6 skipped, 0 fail). This closes one local guest-request TOCTOU window only;
native attestation production, VM isolation, credentials, persistence, and
`mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-guest-request-snapshot.md`.

Guest-profile boundary addendum: source revision `5f67e18` hardens the
startup-owned Virtualization guest profile registry and task request parser.
Profiles and requests must be plain records with known fields; executable,
cwd, filesystem-root, argument, network, and environment collections reject
symbolic, inherited, accessor, sparse, and oversized shapes before digest
resolution or target readback. The focused guest executor suite passes 10/10;
the non-overlapping package regression passes 516 total (510 pass, 6 skipped,
0 fail). This closes guest manifest representation integrity only; native
attestation production, VM isolation, credentials, persistence, and
`mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-guest-profile-boundary.md`.

Process-request snapshot addendum: source revision `aa8040e` snapshots the
validated ProcessSupervisor request before the first asynchronous executable
or cwd identity check. The spawn path, capacity keys, environment, callbacks,
and every later stability/revocation check now use that snapshot, so caller
mutation during filesystem awaits cannot substitute a target, argument, or
environment after authorization. The focused process-supervisor,
task-profile, and task-runner suite passes 50/50; the non-overlapping package
regression passes 515 total (509 pass, 6 skipped, 0 fail). Build, typecheck,
lint, and diff checks are required before release. This closes one local
request TOCTOU window only; child sandbox, credential isolation, VM,
persistence, and `mac_task_run` enablement evidence remains open.
Evidence: `evidence/2026-09-15-process-request-snapshot.md`.

Process-request boundary addendum: source revision `78dd404` makes
ProcessSupervisor validate requests as plain data records with an exact
allowlist before any child-process admission. Executable and cwd paths must
be canonical absolute paths; argument arrays are dense bounded string arrays;
environment records reject inherited/accessor authority; limits are safe
bounded integers; and control callbacks must be callable. Unknown fields,
prototype/accessor/symbol/sparse shapes, malformed environments, and invalid
callbacks fail closed before spawning. The focused process-supervisor,
task-profile, and task-runner suite passes 49/49; the non-overlapping package
regression passes 514 total (508 pass, 6 skipped, 0 fail). Build, typecheck,
lint, and diff checks are required before release. This closes local process
request representation integrity only; child sandbox, credential isolation,
VM, persistence, and `mac_task_run` enablement evidence remains open.
Evidence: `evidence/2026-09-15-process-request-boundary.md`.

Task-profile authority-shape addendum: source revision `956e95f` makes named
TaskProfile documents and task-run requests accept only plain data records with
known fields. Path, argument, and network arrays must be dense bounded string
arrays; environment data rejects accessors and inherited fields; resolved
arguments are copied before execution. The focused task-profile/task-runner
suite passes 18/18; the non-overlapping package regression passes 513 total
(507 pass, 6 skipped, 0 fail). Build, typecheck, lint, and diff checks pass.
This closes local task-profile representation integrity only; sandbox,
credential, VM, and `mac_task_run` enablement evidence remains open.
Evidence: `evidence/2026-09-15-task-profile-authority-shape.md`.

Task-runner result-boundary addendum: source revision `0c486c9` applies the
plain-data boundary to host isolation proofs and runner results. Both records
reject inherited/accessor/symbolic fields and unknown keys; result verification
records allow only their declared optional summary, while UTF-8 output and
duration remain bounded before Broker persistence or audit. The focused
task-runner/guest-attestation suite passes 19/19; the non-overlapping package
regression passes 512 total (506 pass, 6 skipped, 0 fail). Build, typecheck,
lint, and diff checks pass. This closes local result-shape integrity only;
production sandbox, credential isolation, VM, and `mac_task_run` gates remain
open.
Evidence: `evidence/2026-09-15-task-runner-result-boundary.md`.

Filesystem mutation rename-race addendum: source revision `e83bf1e` adds a
physical-host atomic-write race harness alongside the read harness. It
repeatedly renames an authorized child directory, replaces it with an outside
symlink, and restores it while bounded writes execute. Successful write
readbacks remain under the canonical authorized root, and the outside file is
unchanged. The focused filesystem suite passes 34/34; the non-overlapping
package regression passes 511 total (505 pass, 6 skipped, 0 fail). Build,
typecheck, lint, and diff checks pass. Physical remount, broader volume, and
production resource-exhaustion evidence remain open.
Evidence: `evidence/2026-09-15-filesystem-mutation-rename-race.md`.

Filesystem directory-rename race addendum: source revision `7fe59fd` adds a
physical-host runtime race test that repeatedly renames an authorized child
directory, replaces it with an outside symlink, and restores it while a
descriptor-relative content read is in flight. Successful reads contain only
the authorized bytes and remain under the canonical authorized root; escape
observations fail closed. The focused filesystem suite passes 33/33; the
non-overlapping package regression passes 510 total (504 pass, 6 skipped,
0 fail). Build, typecheck, lint, and diff checks pass. This adds runtime
directory create/rename evidence but does not close physical remount, broader
volume, or production resource-exhaustion evidence.
Evidence: `evidence/2026-09-15-filesystem-directory-rename-race.md`.

Filesystem root-descriptor addendum: source revision `6fb5372` changes native
metadata/list/read/hash and atomic write/unlink paths to derive traversal-free
relative targets and open them through the already-pinned root descriptor.
Canonical parent aliases are preserved for final-symlink policy, while
`.`/`..`/empty components and lexical escapes fail closed. Filesystem focused
tests pass 32/32; the non-overlapping package regression passes 509 total
(503 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff checks pass.
This closes the absolute-open root rename window but does not close physical
remount, broader volume, or production resource-exhaustion evidence.
Evidence: `evidence/2026-09-15-filesystem-root-descriptor-binding.md`.

System-published guest-image addendum: source revisions `e00554c`, `f74e485`,
and `a08d2a5` add an
explicit image publication mode. Enabled native Virtualization.framework
creation now requires a root-owned, non-symlink image and canonical ancestor
chain with no group/other write bits; the native path also rejects a root
Broker. Broker-owned fixtures remain available for
protocol/test seams but are rejected before native loading. The native C++
preflight repeats this publication check because attachment uses a pathname
after descriptor hashing. Focused image/native suites pass 12/12; the
non-overlapping package regression passes 508 total (502 pass, 6 skipped,
0 fail); build, typecheck, lint, and diff checks pass. This narrows the
unprivileged target-swap window but does not close root rotation, VM boot,
guest isolation, attestation production, or `mac_task_run` enablement.
Evidence: `evidence/2026-09-15-system-published-guest-image.md`.

Nested authenticated-data addendum: source revision `54fe71a` validates
plain-data shapes for helper payloads/results/verification/evidence, Broker
and Helper status readbacks, and nested authority/status failures. Accessors,
hidden, symbolic, and prototype-provided fields fail closed before
canonicalization, redaction, or postcondition checks. Focused authority,
status, and helper suites pass 17/17; the non-overlapping package regression
passes 506 total (500 pass, 6 skipped, 0 fail); build, typecheck, lint, and
diff checks pass. This closes local nested parser integrity only; production
peer, packaging, VM, credential, helper, and enablement gates remain open.
Evidence: `evidence/2026-09-15-nested-authenticated-data.md`.

Guest attestation data-shape addendum: source revision `d276615` requires the
signed guest attestation envelope, payload, and nested identity to be plain
data records before canonical digest and Ed25519 verification. Inherited,
accessor, hidden, and symbolic fields fail closed as `POLICY_DENIED`. The
focused attestation suite passes 6/6; the non-overlapping package regression
passes 505 total (499 pass, 6 skipped, 0 fail); build, typecheck, lint, and
diff checks pass. This protects local provenance parsing only and does not
close native attestation production, private-key distribution, VM isolation,
or task-runner enablement.
Evidence: `evidence/2026-09-15-guest-attestation-data-shapes.md`.

Operator IPC data-shape addendum: source revision `8ed6e298` applies the
shared plain-data-record guard to policy-signer command and approval issuance
parsers, including nested approval payloads. Inherited, accessor, symbolic,
and hidden fields fail closed before signature/digest verification or
persistence. Focused policy-signer and approval suites pass 14/14; the
non-overlapping package regression passes 504 total (498 pass, 6 skipped,
0 fail); build, typecheck, lint, and diff checks pass. This local parser
hardening does not close production key distribution, packaging, VM,
credential, helper, or capability enablement gates.
Evidence: `evidence/2026-09-15-operator-ipc-data-shapes.md`.

Real sandbox readback addendum: source revision `a8b4660` records a fresh
physical-Mac run of the opt-in sandbox suite with 16/16 tests passing and no
skips. It strengthens host evidence for deny-default filesystem/environment,
TCP/UDP loopback, fork/setsid, and cancellation behavior, but does not close
MOP-086/MOP-045 or enable `mac_task_run` because deprecated sandbox-exec,
credential-content, remount, crash/restart, Docker, and production packaging
evidence remain incomplete.
Evidence: `evidence/2026-09-15-real-sandbox-16-tests.md`.

Authenticated IPC data-shape addendum: source revision `27e102b` makes the
Authority Control, Broker Status, Privileged Helper, and guest transport
parsers accept only plain data records at their authenticated boundaries.
Focused IPC tests pass 32/32; the non-overlapping package regression passes
502 total (496 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff
checks pass. This local hardening does not close OS peer identity, production
packaging, VM, credential, helper, or enablement gates.
Evidence: `evidence/2026-09-15-authenticated-ipc-data-shapes.md`.

Signed request data-shape addendum: source revision `14d3cc0` validates the
complete request as a bounded JSON-shaped tree of ordinary or null-prototype
data records and dense arrays. Hidden/accessor/inherited fields, cycles, and
unsupported nested values cannot escape the canonical signed payload boundary.
Security-fuzz tests pass 8/8; the non-overlapping package regression passes
498 total (492 pass, 6 skipped, 0 fail); build, typecheck, lint, and diff
checks pass. This remains local parser hardening and does not close production
transport, VM, credential, helper, or enablement gates.
Evidence: `evidence/2026-09-15-request-data-shape.md`.

Request object authority-boundary addendum: source revision `8a8f335` limits
the Broker request envelope, arguments, and principal to ordinary or
null-prototype records, preventing inherited fields from escaping the signed
payload boundary. Security-fuzz tests pass 8/8; the non-overlapping package
regression passes 498 total (492 pass, 6 skipped, 0 fail); build, typecheck,
lint, and diff checks pass. This is local parser hardening only and does not
close production transport, VM, credential, helper, or enablement gates.
Evidence: `evidence/2026-09-15-request-object-authority-boundary.md`.

Policy prototype authority-boundary addendum: source revision `b164da0`
restricts runtime policy records to ordinary or null-prototype objects, so
inherited fields cannot become Broker authority. Policy tests pass 4/4, the
security-fuzz policy corpus passes 7/7, and the non-overlapping package
regression passes 497 total (491 pass, 6 skipped, 0 fail); build, typecheck,
lint, and diff checks pass. This is a local validation boundary only and does
not establish production signing, Keychain, VM, helper, or enablement gates.
Evidence: `evidence/2026-09-15-policy-prototype-authority-boundary.md`.

Guest executor close-recovery addendum: source revision `3245482` always drains
active guest work after cancellation, preserves the first adapter cleanup
failure, and permits explicit cleanup retry without reopening execution. The
focused guest executor suite passes 10/10 and the non-overlapping package
regression passes 496 total (490 pass, 6 skipped, 0 fail); build, typecheck,
lint, and diff checks pass. VM boot/isolation, attestation production,
credential isolation, and production task enablement remain open. Evidence:
`evidence/2026-09-15-guest-executor-close-recovery.md`.

Broker shutdown recovery addendum: source revision `505d28a` leaves the Broker
permanently fenced against new work while allowing an explicit retry after a
resource close failure. The Broker close regression passes, the
non-overlapping package regression passes 495 total (489 pass, 6 skipped, 0
fail), and build, typecheck, lint, and diff checks pass. This does not prove
installed launchd recovery or any VM, credential, helper, or production
capability gate. Evidence: `evidence/2026-09-15-broker-close-recovery.md`.

Virtualization guest attestation key-validity addendum: source revision
`5aa7d2e` binds `issuedAtMs` and `expiresAtMs` to the configured signing-key
validity window. The focused attestation suite passes 5/5 and the
non-overlapping package regression passes 495 total (489 pass, 6 skipped, 0
fail); build, typecheck, lint, and diff checks pass. This does not establish a
native attestation producer, protected private-key distribution, VM boot or
guest isolation, or production task-runner enablement. Evidence:
`evidence/2026-09-15-virtualization-guest-attestation-key-validity.md`.

Virtualization guest runtime close-recovery addendum: source revisions
`d68176b` and `28007cf` leave the runtime retryable after a failed shutdown and
mark it closed only after every shutdown step succeeds. While an explicit
close retry is pending, new start/stop operations are fenced and lifecycle
status recovery remains available. The focused startup suite passes 3/3 and
the non-overlapping package regression passes 494 total (488 pass, 6 skipped,
0 fail); build, typecheck, lint, and diff checks pass. This does not close the
VM boot, guest isolation, credential/process isolation, signing, or production
task-runner gates. Evidence:
`evidence/2026-09-15-virtualization-guest-runtime-close-recovery.md`.

Darwin descriptor-exec boundary addendum: the physical host probe records no
public `fexecve`/`execveat` declaration or executable-fd `posix_spawn` API, and
direct `/dev/fd/N` execution fails with permission denied (status 126). No
pathname shim is accepted as fexec evidence. Descriptor/fexec or an immutable
Broker-owned snapshot with code-signing proof remains required for `VT-FS-02`;
the existing ProcessSupervisor path revalidation is compensating control only.
Evidence: `evidence/2026-09-15-darwin-descriptor-exec-boundary.md`.

Process argv false-positive addendum: source revision `7231964` applies
sensitive option-name checks only to explicit Unix options and keeps concrete
token/credential signature checks on every argument. Real-Darwin sandbox tests
pass 16/16 after the canary regression was fixed; focused process/secret tests
pass 35/35 and the non-overlapping package regression passes 494 total (488
pass, 6 skipped, 0 fail). Build, typecheck, lint, and diff checks pass. This
does not close opaque secret classification or production credential/process
isolation. Evidence: `evidence/2026-09-15-secret-argv-script-boundary.md`.

Capability-list integrity addendum: source revision `399a17c` makes Edge
capability parsing fail closed on duplicate or unregistered tool names and
malformed name/version fields. The non-overlapping package regression passes
494 total (488 pass, 6 skipped, 0 fail); Edge tests, contract validation,
build, typecheck, lint, and diff checks pass. Capability enablement is
unchanged and production host/VM/credential/privileged evidence remains open.
Evidence: `evidence/2026-09-15-capability-list-integrity.md`.

Capability lifecycle-state addendum: source revision `e22f025` exposes the
Broker-owned `planned`, `implemented`, and `enabled` fields in every
`mac_capabilities` item, requires them in the versioned contract, and makes
the Edge reject an enabled item unless all three authority states are true.
Focused Broker/Edge tests and the non-overlapping package regression pass 493
total (487 pass, 6 skipped, 0 fail); contract validation, build, typecheck,
lint, and diff checks pass. This does not change enablement and leaves production host,
VM, credential-isolation, and privileged-helper evidence gates open. Evidence:
`evidence/2026-09-15-capability-lifecycle-states.md`.

Worker startup-failure addendum: `BoundedWorkerExecutor` catches synchronous
worker-factory failures and returns the stable `EXECUTION_FAILED` class while
leaving capacity unchanged. Worker-executor tests pass 8/8; the non-overlapping
package regression passes 492 total (486 pass, 6 skipped, 0 fail); build,
typecheck, lint, and diff checks pass. This is a bounded error-normalization fix; worker
sandboxing, credential/process isolation, and production task enablement
remain governed by the existing MOP-045/MOP-086 gates. Evidence:
`evidence/2026-09-15-worker-startup-failure-boundary.md`.

Edge JWKS response-status addendum: source revision `fc04641` rejects any
non-2xx remote JWKS response before body handling or key parsing. JWT tests
pass 8/8, all Edge tests pass 41/41, and the non-overlapping physical-Darwin
regression passes 491 total (485 pass, 6 skipped, 0 fail). Build, typecheck,
lint, and diff checks pass. This closes response-status interpretation only;
external issuer and deployment evidence remain open. Evidence:
`evidence/2026-09-15-edge-jwks-status-boundary.md`.

Edge JWKS redirect-boundary addendum: source revision `c97140a` rejects
redirected remote responses and any non-empty final URL that differs from the
startup-configured JWKS endpoint. JWT tests pass 7/7, all Edge tests pass
40/40, and the non-overlapping physical-Darwin regression passes 490/490 with
0 skipped tests. Build, typecheck, lint, and diff checks pass. This closes
endpoint-identity handling only; external issuer and deployment evidence
remain open. Evidence:
`evidence/2026-09-15-edge-jwks-redirect-boundary.md`.

Process-argument secret-boundary addendum: source revision `17d10e2` rejects
credential-bearing option names and known token signatures in fixed profile
arguments, combined task arguments, and the final `ProcessSupervisor` spawn
boundary. Secret-policy tests pass 5/5, task-profile tests pass 4/4,
process-supervisor tests pass 30/30, and the non-overlapping physical-Darwin
regression passes 489/489 with 0 skipped tests. Build, typecheck, lint,
contract, canonical-JSON, audit, and diff checks pass. Arbitrary opaque
strings, sandbox isolation, and Broker-managed credential workflows remain
separate boundaries. Evidence:
`evidence/2026-09-15-process-argument-secret-boundary.md`.

Edge remote-JWKS response addendum: source revision `3cca22c` wraps every
remote JWKS fetch with an Edge-owned 256 KiB streaming body cap and strict JSON
MIME check before `jose` parses key material; invalid or oversized responses
fail closed as invalid tokens. JWT tests pass 6/6, all Edge tests pass 39/39,
and the non-overlapping physical-Darwin regression passes 488/488 with 0
skipped tests. Build, typecheck, lint, contract, canonical-JSON, audit, and
diff checks pass. External issuer deployment, certificate-chain proof,
rotation/revocation propagation, and remote production hosting remain open.
Evidence: `evidence/2026-09-15-edge-jwks-response-boundary.md`.

Virtualization lifecycle timeout-fence addendum: source revision `ea85237`
retains a timed-out or cancelled native VM operation until its promise settles;
later status or transition calls fail closed with retryable `UNKNOWN_OUTCOME`
instead of overlapping an unknown mutation. Lifecycle tests pass 7/7; the
focused guest/transport/lifecycle/startup/native/task-runner suite passes
86/86; and the non-overlapping physical-Darwin regression passes 486/486 with
0 skipped tests. Build, typecheck, lint, and diff checks pass. VM boot,
guest isolation, descriptor/fexec, remount resistance, production isolation,
and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-lifecycle-timeout-fence.md`.

Process-supervisor early-capture addendum: source revision `efb9d5c` installs
bounded stdout/stderr and exit/close capture immediately after child spawn,
before asynchronous path and ownership checks, preventing short-lived child
events from being lost. Process-supervisor tests pass 30/30; the physical-
Darwin regression over non-overlapping test files passes 485/485 with 0
skipped tests. Build, typecheck, lint, and diff checks pass. Descriptor/fexec,
remount, production isolation, and `mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-process-supervisor-early-capture.md`.

Guest-executor close-drain addendum: source revision `9f772fe` tracks active
adapter promises and makes executor close abort, invoke the adapter close hook,
and await all active executions before returning. Guest executor tests pass
8/8; the combined guest/transport/lifecycle/startup/native focused suite passes
53/53 with 0 skipped tests. Build, typecheck, lint, and diff checks pass. VM
boot, guest isolation, and production `mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-virtualization-guest-close-drain.md`.

Guest-executor admission-concurrency addendum: source revision `eb9aa47`
reserves a slot before asynchronous manifest readback and enforces
`active + inFlight <= maxConcurrent`, preventing concurrent admissions from
oversubscribing guest process capacity. Guest executor tests pass 8/8; the
combined guest/transport/lifecycle/startup/native focused suite passes 53/53
with 0 skipped tests. Build, typecheck, lint, and diff checks pass. VM boot,
guest isolation, and production `mac_task_run` enablement remain open.
Evidence: `evidence/2026-09-15-virtualization-guest-concurrency.md`.

Guest-bootstrap timeout-cancellation addendum: source revision `9148013`
propagates connection deadline and transport failure into the per-connection
guest executor before stream close, so timed-out work cannot continue after
rejection. Bootstrap tests pass 6/6; the combined guest/transport/lifecycle/
startup/native focused suite passes 52/52 with 0 skipped tests. Build,
typecheck, lint, and diff checks pass. VM boot, guest isolation, and
production `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-bootstrap-timeout.md`.

Task-profile startup-wiring addendum: the explicit host startup seam now
requires a validated `TaskProfileRegistry` whenever an isolated task runner
is configured, injects it into the Broker, and rejects malformed or runnerless
registry configuration. The default packaged assembly keeps an empty registry
and fail-closed task runner. A gated physical-Darwin smoke now executes one
fixed profile through startup, native UDS, approval, sandbox, and Job readback;
an approved read of the protected Broker database is denied with
`VERIFICATION_FAILED` and a failed Job. Production profile enablement remains
evidence-gated. Evidence:
`evidence/2026-09-15-task-profile-startup-wiring.md`.

Task-profile regex-safety addendum: source revision `c42c7a8` bounds
host-owned argument patterns to a short anchored fragment without grouping,
alternation, or backreferences before compiling JavaScript `RegExp`; nested,
unbounded-range, and oversized inputs fail closed, closing a profile-
configuration denial-of-service surface. Task-profile tests pass 4/4. This
does not close descriptor/fexec, remount, production sandbox, or task
enablement evidence.
Evidence: `evidence/2026-09-15-task-profile-regex-safety.md`.

Sandbox startup-wiring addendum: source revision `2e605ea` adds an explicit
host-only `sandboxTaskRunner` startup seam. It automatically protects the
validated package, data, and runtime roots, rejects simultaneous sandbox and
virtualization runner configuration, and injects the selected runner into the
Broker without accepting MCP or ambient-environment authority. Service-startup
tests pass 5/5 and sandbox tests pass 16/16. The packaged default still uses
the fail-closed runner; production evidence and `mac_task_run` enablement
remain blocked. Evidence:
`evidence/2026-09-15-sandbox-startup-wiring.md`.

Sandbox UDP addendum: source revision `02fec55` adds a physical-Darwin
loopback UDP regression. A Broker-rendered `udp://localhost:port` allowlist
delivers a datagram only to the listed port; an unlisted loopback port fails
without delivery. The sandbox suite passes 16/16 and the complete serial
physical-Darwin suite passes 607/607 with 0 skipped tests. External networking,
DNS policy, and production task-runner enablement remain open. Evidence:
`evidence/2026-09-15-sandbox-udp.md`.

Sandbox protected-root addendum: source revision `5fb0f3a` adds a bounded,
Broker-owned list of canonical protected filesystem roots to the Seatbelt
renderer and `SandboxExecTaskRunner`. Read/write deny rules are emitted after
task allow rules, so a persistence-shaped root remains inaccessible even when
it overlaps an allowed task root. A real-Darwin regression verifies denial of
`broker-persistence/ledger.sqlite` while ordinary task writes still succeed;
the complete serial physical-Darwin suite passes 606/606 with 0 skipped tests.
This is now available through an explicit host startup seam, while the
packaged default remains fail-closed; mount-namespace and remount resistance,
and full credential/Docker isolation remain open.
Evidence: `evidence/2026-09-15-sandbox-protected-roots.md`.

Executable-content identity addendum: source revision `a0e62e2` extends the
Broker-owned executable identity snapshot from device/inode/mode and ordinary
metadata to a bounded SHA-256 content digest read through an `O_NOFOLLOW`
descriptor. ProcessSupervisor rechecks the digest after spawn and awaited
startup ownership capture; SandboxExecTaskRunner repeats the check on final
readback. Directory identities remain device/inode/mode-only so legitimate
task writes do not look like cwd replacement. Physical-Darwin regressions
rewrite an executable in place at the same path/inode and verify digest
readback; the complete serial physical-Darwin suite passes 606/606 with 0
skipped tests. Descriptor/fexec atomicity, post-read mutation windows, and
remount resistance remain open. Evidence:
`evidence/2026-09-15-process-executable-content-identity.md`.

Sandbox-root identity addendum: source revision `f562bc2` binds every
Broker-owned task filesystem root to a device/inode/mode snapshot, with
startup and post-execution rechecks alongside the existing volume identity
guard. A physical-Darwin regression replaces a non-cwd allowed root and
rejects the synthetic success; the complete suite passes 604/604 with
0 skipped tests. This closes root-path swap detection only; atomic descriptor
execution and in-syscall remount resistance remain open. Evidence:
`evidence/2026-09-15-sandbox-root-identity.md`.

Sandbox-task path addendum: source revision `2599502` extends process identity
binding into `SandboxExecTaskRunner`, covering the profile's actual executable
and cwd in addition to the outer `sandbox-exec` process. Device/inode/mode
readback runs before dispatch, through awaited startup ownership capture, and
after execution; a real Darwin regression rejects an executable replaced
after authorization. The complete physical-Darwin suite passes 603/603 with
0 skipped tests. This is startup swap detection only; descriptor/fexec
atomicity remains open. Evidence:
`evidence/2026-09-15-sandbox-task-path-identity.md`.

Process-path identity addendum: source revision `5efe002` binds process
execution to canonical executable/cwd device, inode, and mode readback before
spawn, after spawn, and after startup ownership capture. The physical-Darwin
target-swap regression rejects a replaced executable and verifies cleanup;
the complete physical-Darwin regression passes 602/602 with 0 skipped tests.
This closes the implemented startup swap-detection boundary only; an atomic
kernel descriptor/fexec proof remains a later hardening item. Evidence:
`evidence/2026-09-15-process-path-identity.md`.

Policy-helper gate addendum: source revision `21559e7` routes principal
projection, target authorization, family kill-switch checks, and capability
discovery through the complete Broker policy validator before use. Security
fuzz policy mutations now exercise full policy shapes; the complete physical-
Darwin regression passes 601/601 with 0 skipped tests. This closes the
helper-entry policy gate only; broader release evidence remains open. Evidence:
`evidence/2026-09-15-policy-helper-gate.md`.

Runtime-policy semantic-validation addendum: source revision `83a733e`
extends the Broker final-authority gate to policy metadata, trusted-key
windows, principal grants, target rules, filesystem roots, kill switches, and
target references. It rejects unknown fields, malformed identities, scope
projection outside a grant, duplicate IDs, wildcard/path escapes, and invalid
root deny paths before authorization. The complete physical-Darwin regression
passes 601/601 with 0 skipped tests. This closes only the in-memory policy
semantic boundary; broader release gates remain open. Evidence:
`evidence/2026-09-15-runtime-policy-semantics.md`.

Runtime-policy snapshot addendum: source revision `0be82c4` deep-copies
BrokerPolicy authority at plain Broker construction and PolicyManager
activation/restore/rollback/current readback. Retained caller references to
target rules, principal grants, kill switches, filesystem roots, or ToolPolicy
entries cannot mutate active authorization after the trust-boundary handoff.
Focused Broker/policy selection passes 82 tests (76 passed, 6 explicit
platform skips); the complete physical-Darwin regression passes 601/601 with
0 skipped tests. This closes the mutable-policy-reference boundary only;
broader release gates remain open. Evidence:
`evidence/2026-09-15-policy-authority-snapshot.md`.

Runtime-policy validation addendum: source revision `ee994a8` makes the
Broker final authority fail closed when its in-memory policy or any ToolPolicy
entry is malformed. Validation is repeated at PolicyManager transitions and
authorization, so post-construction Map mutation cannot expand capability
advertising or execution. It covers contract version, known tool identity,
independent scopes and capability families, target/approval types, bounded
budgets, and implemented/enabled consistency. Policy and PolicyManager tests
pass 17/17; the complete physical-Darwin regression passes 600/600 with
0 skipped tests. This closes the runtime policy-shape boundary only; broader
release gates and host evidence remain open. Evidence:
`evidence/2026-09-15-runtime-policy-validation.md`.

Strict UTF-8 boundary addendum: source revision `1ce5bee` makes implemented
JSON protocol and protected configuration readers use fatal UTF-8 decoding.
Malformed bytes fail closed before JSON parsing or replay admission, including
Broker IPC, owner channels, helper, Keychain, guest, persistence, audit, and
Edge contract/configuration paths. Focused boundary tests pass 78/78, the
native canonical JSON probe passes 5/5 vectors, and the complete physical-
Darwin regression passes 587/587 with 0 skipped tests. This closes malformed
encoding handling only; full numeric canonicalization compatibility,
duplicate-key handling, and release acceptance remain open. Evidence:
`evidence/2026-09-15-strict-utf8-boundary.md`.

Strict JSON parser addendum: source revision `ecc3a98` adds bounded recursive
validation before `JSON.parse` at implemented trust boundaries. Duplicate
object keys (including escaped equivalents), unpaired UTF-16 surrogates,
malformed grammar, and trailing data now fail closed without replay admission
or mutation. Focused trust-boundary tests pass 49/49, the native canonical
JSON probe passes 5/5 vectors, and the complete physical-Darwin regression
passes 588/588 with 0 skipped tests. This closes duplicate-key and lone-
surrogate parser divergence; broader numeric canonicalization, runtime fuzzing,
and release acceptance remain open. Evidence:
`evidence/2026-09-15-strict-json-parser.md`.

Runtime strict-JSON addendum: source revision `0bcb354` routes implemented
child-adapter, Authority Control IPC, stored-result, Job metadata, audit, and
encrypted-backup evidence readers through `parseJsonStrict` before validation
or canonical hashing. Static schema loading and parser internals remain
separate trusted implementation inputs. Targeted runtime-reader tests pass
79/79; the complete physical-Darwin regression passes 592/592 with 0 skipped
tests. This closes runtime parser divergence at these readers only; broader
numeric canonicalization, fuzzing, and release acceptance remain open.
Evidence: `evidence/2026-09-15-runtime-strict-json-boundaries.md`.

Cross-runtime number addendum: source revision `c31f82a` compares each strict
JSON number token's lexical canonical form with Node's ECMAScript
`JSON.stringify` output. Precision-changing, underflowing, overflowing, and
oversized-exponent values fail closed before authentication or persistence.
Focused canonical JSON tests pass 5/5 and the complete physical-Darwin suite
passes 593/593 with 0 skipped tests. This closes the implemented numeric input
boundary; broader independent native vector coverage and release acceptance
remain open. Evidence:
`evidence/2026-09-15-cross-runtime-json-number-canonicalization.md`.

Capability-family capacity addendum: source revisions `db129b3`, `0b7d3b9`, `d7c4689`, and `8ad120b` persist the
Broker-resolved capability families on each request and enforces independent
durable active-request quotas for read, write, process, network, GUI,
destructive, and privileged work inside the SQLite admission transaction.
Cross-handle tests prove that one saturated family does not block another;
unknown legacy markers are counted against every requested family and
malformed markers return `AUDIT_UNAVAILABLE` before replay persistence, even
for a family-less request. Focused Broker/persistence tests pass 123/123 with
6 explicit skips; the complete physical-Darwin suite passes 597/597 with 0
skipped tests, and RequestRecord/ledger-schema readback exposes the resolved
family list, including fail-closed malformed readback. This closes
the durable family-capacity boundary only; adapter-specific semantic quotas,
kernel/disk/depth limits, and release acceptance remain open. Evidence:
`evidence/2026-09-15-capability-family-capacity.md`.

Durable request-capacity addendum: source revision `31e89f0` adds a durable
global and principal/session admission gate inside the SQLite write
transaction. Default caps are global 64 and per principal/session 8, with
hard maxima 256/64. Saturation fails with retryable `CONFLICT` before nonce or
request persistence; terminal and restart reconciliation release capacity.
Cross-handle tests prove this boundary. Full physical-Darwin regression passes
589/589 with 0 skipped tests. This closes only durable request admission
capacity; process/adapter-specific quotas, disk/depth budgets, and release
acceptance remain open. Evidence:
`evidence/2026-09-15-durable-request-capacity.md`.

Process-quota addendum: source revision `a135396` adds a Broker-owned
per-executable admission gate to the shared ProcessSupervisor. Active and
pending starts for one canonical executable share a default cap of 4, while
the Broker-wide pool remains bounded at 16. Focused ProcessSupervisor tests
pass 26/26; the complete physical-Darwin regression passes 592/592 with 0
skipped tests. This closes the shared per-executable process quota only;
adapter-specific semantic quotas, disk/depth budgets, and release acceptance
remain open. Evidence: `evidence/2026-09-15-process-quota-isolation.md`.

Broker session-concurrency addendum: source revisions `d185f12` and `9d92f0d` add bounded
request-age/clock-skew constructor validation and an in-process active-request
cap per authenticated principal/session (default 8, maximum 64). A saturated
session receives retryable `CONFLICT` before request persistence or audit, and
capacity is released on success or failure. Broker focused tests pass 78/78;
the native canonical JSON probe passes 5/5 vectors; the complete
physical-Darwin regression passes 585/585 with 0 skipped tests.
This closes only the local Broker budget boundary; cross-process quotas,
installed service packaging, and release acceptance remain open. Evidence:
`evidence/2026-09-15-broker-session-concurrency.md`.

Approval TTL-gate addendum: source revision `0ab3fc9` rejects a signed Approval
whose TTL has already elapsed before Approval or audit persistence. Approval
Authority/IPC tests pass 10/10 and the complete physical-Darwin regression
passes 583/583 with 0 skipped tests. This closes only source-level Approval
expiry admission; human approval UI, protected production issuer-key storage,
and unattended profile ownership remain open. Evidence:
`evidence/2026-09-15-approval-ttl-gate.md`.

Task isolation proof addendum: source revision `7a101d9` adds a required
`persistence: "isolated"` field to the Broker-owned `TaskIsolationProof` and
rejects missing or non-isolated claims before runner availability. Proof and
guest-startup fixtures pass, and the complete physical-Darwin regression
passes 582/582 with 0 skipped tests. This strengthens the contract only;
real persistence/credential/VM isolation evidence and `mac_task_run`
enablement remain blocked. Evidence:
`evidence/2026-09-15-task-persistence-proof.md`.

Approval issuance expiry-gate addendum: source revision `8552210` rejects a
current-expired signed Approval issuance nonce before persistence or audit.
Approval Authority/IPC tests pass 9/9 and the complete physical-Darwin
regression passes 582/582 with 0 skipped tests. This closes only the
source-level current-clock nonce boundary; human approval UI, protected
production issuer-key storage, and unattended profile ownership remain open.
Evidence: `evidence/2026-09-15-approval-expiry-gate.md`.

IPC expiry-gate addendum: source revision `6947608` rejects current-expired
Privileged Helper command/status requests before replay, authorization,
dispatch, or readback, and rejects current-expired Policy Signer nonces before
manager mutation. Focused Helper tests pass 9/9 and Policy Signer tests pass
2/2; the complete physical-Darwin regression passes 581/581 with 0 skipped
tests. This closes only source-level current-clock expiry admission; installed
helper provenance, production key distribution, and real privileged execution
remain open. Evidence: `evidence/2026-09-15-ipc-expiry-gates.md`.

Broker Status IPC error-proof addendum: source revision `ad3adc9` binds
structurally valid status requests to authenticated `AUTH_EXPIRED` and
`REPLAY_DENIED` failure responses before freshness/auth checks. Unknown fields
remain on the invalid-request fallback, and the candidate never reaches replay
admission or status execution. The focused Broker Status IPC test passes 1/1;
the complete physical-Darwin regression passes 581/581 with 0 skipped tests.
Evidence: `evidence/2026-09-15-broker-status-error-proof.md`.

Authority Control CLI and IPC error-proof addendum: source revisions
`447e4aa`, `f359360`, `5962efc`, and `032bf8f` add a
source-level `mac-operator-authority` entrypoint that exposes only bounded
switch readback, expected-state switch
changes, and identity revocation. It requires canonical protected paths,
restores the persisted active key through `AuthorityControlKeyManager`, uses
explicit mutation confirmation, and verifies mutations by authenticated
readback; guest-attestation key revocation is included. Focused tests pass
4/4, including a protected-file/authenticated-IPC round trip. Authority
Control IPC tests pass 3/3, including stable authenticated `AUTH_EXPIRED`
readback without admission, audit, or mutation side effects; the complete
physical-Darwin regression passes 581/581 with 0 skipped tests. Installed
launchd ownership, active process-tree termination, and
production operator-key distribution remain open. Evidence:
`evidence/2026-09-15-authority-control-cli.md`.

Privileged helper command-factory disposal addendum: the Broker-owned helper
command factory now owns a one-way disposal boundary, wipes its copied HMAC
key once, and fails closed with `CANCELLED` on every later command issuance;
repeated disposal is harmless. Focused privileged-helper tests pass 9/9 and
the complete physical-Darwin regression passes 576/576 with 0 skipped tests.
This closes factory key lifetime only; production operator-key distribution,
root helper installation, real privileged execution, and deployed kill-switch
readback remain open. Evidence:
`evidence/2026-09-15-privileged-helper-factory-disposal.md`.

Virtualization guest active-I/O drain addendum: the Native VM lifecycle now
tracks Broker-owned Virtio exchanges and closes them before stop/close. Late
connection callbacks observe the atomic closed state and close immediately;
tracked Objective-C references are released only after set removal. Native
build and focused VM-native tests pass 7/7; the complete physical-Darwin
regression passes 576/576 with 0 skipped tests. This strengthens active-work
shutdown but does not prove VM boot, guest isolation, attestation, or
`mac_task_run` enablement. Evidence:
`evidence/2026-09-15-virtualization-native-connection-drain.md`.

Virtualization guest native-handle fencing addendum: the Native
Virtualization.framework lifecycle no longer resurrects a closed handle when
retained async work completes. Its validity marker is atomic, and the serial
queue remains available until finalization so delayed callbacks fail closed
instead of dispatching through a null queue. Native build and focused
VM-native tests pass 7/7; the complete physical-Darwin regression passes
576/576 with 0 skipped tests. VM boot, guest isolation, production
attestation, and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-native-handle-fencing.md`.

Local IPC shutdown-drain addendum: all Node owner-only/local UDS servers now
own an accepted-socket set and destroy those sockets before waiting for server
close, preventing idle peers from extending shutdown to the read timeout.
Cross-channel IPC tests pass 29/29 and the complete physical-Darwin regression
passes 575/575 with 0 skipped tests. Evidence:
`evidence/2026-09-15-local-ipc-shutdown-drain.md`.

Broker IPC framing addendum: the authenticated Broker socket rejects
non-whitespace trailing data before JSON parsing or request admission; the
same signed request retries successfully, so no replay or audit state is
consumed by the rejected frame. Focused Broker IPC tests pass 6/6 and the
complete physical-Darwin regression passes 574/574 with 0 skipped tests.
Evidence: `evidence/2026-09-15-local-ipc-framing-hardening.md`.

Approval IPC framing addendum: the owner-only approval channel enforces one
authenticated newline-delimited frame and rejects non-whitespace trailing data
before replay admission, approval persistence, or audit. A clean retry of the
same signed issuance succeeds after the rejection. Focused approval tests pass
8/8 and the complete physical-Darwin regression passes 574/574 with 0 skipped
tests. Evidence: `evidence/2026-09-15-local-ipc-framing-hardening.md`.

Approval issuer key lifecycle addendum: the Broker-owned approval authority
now wipes its defensive issuer HMAC-key copies on idempotent disposal and
fails closed on all later issuance or key addition. Approval authority and
owner-only IPC tests pass 8/8; build and diff checks pass. Evidence:
`evidence/2026-09-15-approval-key-lifecycle.md`.

Authority-control key lifecycle addendum: the Authority Control client owns a
copied HMAC key, wipes it on explicit disposal, and fails closed on all later
requests. Authority Control and Privileged Helper server cleanup now wipes
copied keys even if socket detachment raises. Focused Authority Control tests
pass 2/2, Privileged Helper IPC tests pass 9/9, and the complete
physical-Darwin regression passes 573/573 with 0 skipped tests. Evidence:
`evidence/2026-09-15-authority-control-key-lifecycle.md`.

Local IPC framing hardening addendum: Privileged Helper, Policy Signer, and
Broker Status channels now enforce one authenticated frame and reject
non-whitespace trailing data before replay or side effects; clients reject
trailing response frames, and the Policy Signer wipes its copied HMAC key on
close. The complete physical-Darwin regression passes
573/573 with 0 skipped tests. Evidence:
`evidence/2026-09-15-local-ipc-framing-hardening.md`.

Capability kill-switch readback addendum: capability discovery now reflects
both persisted runtime and signed-policy family kill-switches. Enabled
process capabilities become `disabled_by_kill_switch` when the process family
is disabled, and the regression covers both authority sources. The complete
physical-Darwin regression passes 572/572 with 0 skipped tests. Evidence:
`evidence/2026-09-15-capability-kill-switch-readback.md`.

Authority-control framing addendum: the owner-only IPC rejects non-whitespace
trailing bytes after its one newline-delimited command and performs no replay
admission, authority mutation, or audit for that frame. Focused IPC tests pass
2/2; the full physical-Darwin regression passes 571/571 with 0 skipped tests.
Evidence: `evidence/2026-09-15-authority-control-framing.md`.

Authority-control restart readback addendum: the owner-only IPC now has a
cross-restart regression that reads back persisted switch and revocation state
through a fresh authenticated client and confirms replay denial remains in
force. Focused IPC tests pass 2/2; the full physical-Darwin regression passes
571/571 with 0 skipped tests. Installed operator identity, active process
termination, and safe re-enable procedures remain open. Evidence:
`evidence/2026-09-15-authority-control-restart-readback.md`.

Guest transport shutdown hardening addendum: the host transport client tracks
active exchanges, aborts them on close, and rejects post-close sends or signed
success publication. Focused transport tests pass 15/15; the full
physical-Darwin regression passes 571/571 with 0 skipped tests. Evidence:
`evidence/2026-09-15-virtualization-guest-transport-close.md`.

Guest-agent shutdown hardening addendum: the guest protocol service now tracks
each admitted request with a Broker-owned abort controller, propagates caller
cancellation, aborts active work on close, and refuses to sign a success after
shutdown. Focused guest-agent tests pass 4/4; the full physical-Darwin
regression passes 571/571 with 0 skipped tests. This is protocol shutdown
evidence only; VM boot, guest isolation, and `mac_task_run` enablement remain
open. Evidence: `evidence/2026-09-15-virtualization-guest-agent.md`.

Guest bootstrap addendum: `VirtualizationGuestBootstrap` adds a disabled-by-
default, transport-independent guest protocol loop. It accepts a native
startup-owned connection source, admits exactly one bounded length-prefixed
frame, delegates to the authenticated guest agent, writes one bounded response,
rejects trailing data, and closes streams and key material deterministically.
Focused bootstrap tests pass 5/5; the full physical-Darwin regression passes
560/560 with 0 skipped tests. AF_VSOCK acceptance, bootable image, isolation,
attestation production, and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-bootstrap.md`.

Virtio listener addendum: the native lifecycle artifact now provides a
startup-owned fixed-port `VZVirtioSocketListener` with bounded queued accepts,
finite asynchronous chunk I/O, connection-handle lifetime fencing, and
deterministic listener/VM draining. The TypeScript wrapper exposes the
transport-independent bootstrap source and cleans up a late connection after
accept cancellation. Focused VM/listener tests pass 6/6; the full
physical-Darwin regression passes 562/562 with 0 skipped tests. Guest-side
AF_VSOCK serving, bootable image, guest profile execution/isolation, attestation
production, and `mac_task_run` enablement remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-vsock-listener.md`.

Guest profile executor addendum: a startup-owned Guest manifest registry now
recomputes profile/task digests, denies shell executables and unsafe
environment entries, rechecks canonical targets, and passes only fixed
manifest material to a bounded process adapter. Terminal outcomes are kept in
a bounded status ledger with stable redacted summaries; active work is
cancelled before executor close can publish success; the concrete process
adapter remains evidence-gated. The host Broker redacts runner verification
summaries before publishing task success. Focused guest-executor tests pass 7/7; the
full physical-Darwin regression passes 569/569 with 0 skipped tests. Guest
isolation evidence, bootable image deployment, and `mac_task_run` enablement
remain open. Evidence:
`evidence/2026-09-15-virtualization-guest-executor.md`.

Startup composition addendum: an optional startup-only factory now wires the
native guest VM, serialized lifecycle, fixed virtio channel, optional
guest-initiated listener source, HMAC transport, durable replay guard, and
virtualization task runner into Broker service
startup. It validates the immutable image before construction, starts an
enabled guest before restart recovery, and drains it before store close. The
default path remains disabled and fail closed. Focused startup tests pass 3/3;
the full physical-Darwin regression passes 555/555 with 0 skipped tests. This
does not close the bootable-image, guest-serving, isolation, attestation, or
`mac_task_run` release gates. Evidence:
`evidence/2026-09-15-virtualization-guest-startup.md`.

Virtio connector addendum: commit `b8551d6` connects the native VM handle to a
bounded `VZVirtioSocketDevice` frame exchange and the existing authenticated
guest transport client. Connect/write/read deadlines, port and frame caps,
single-frame response parsing, trailing-data rejection, SIGPIPE protection,
callback-race cleanup, and generic native errors are implemented and tested.
Focused lifecycle/native/channel tests pass 10/10; the full physical-Darwin
regression passes 552/552 with 0 skipped tests. The host rejects the synthetic
VM configuration before creation, so guest serving, VM boot/isolation,
attestation production, and `mac_task_run` enablement remain blocked. Evidence:
`evidence/2026-09-15-virtualization-guest-virtio-connector.md`.

Native virtualization lifecycle addendum: commit `40f0461` connects the
Broker lifecycle state machine to a protected Objective-C++ N-API artifact.
It revalidates the startup-owned image, builds a read-only Virtualization
framework configuration without host network or directory sharing, exposes
asynchronous handle-only start/stop/status/close operations, and binds every
transition to an adapter-owned boot ID. The TypeScript adapter rechecks image
identity before every call and maps malformed or uncertain native outcomes
fail-closed. Focused lifecycle/adapter tests pass 9/9; full physical-Darwin
regression passes 551/551 with 0 skipped tests. The host rejected the
synthetic VM configuration before boot, so entitlement, bootable image, guest
serving/isolation, attestation production, and `mac_task_run` enablement remain
blocked. Evidence:
`evidence/2026-09-15-virtualization-guest-native-lifecycle.md`.

Virtualization lifecycle addendum: commit `042517a` adds the disabled,
Broker-owned VM lifecycle state machine. It serializes start/stop/status and
close, enforces caller cancellation and bounded deadlines, binds every result
to the immutable guest identity and boot ID, and leaves failed or ambiguous
operations in `unknown` until fresh status recovery. Focused tests pass 5/5;
the full physical-Darwin regression passes 547/547 with 0 skipped tests. This
does not boot a VM or close the guest isolation, virtio serving, attestation
production, or `mac_task_run` release gates. Evidence:
`evidence/2026-09-15-virtualization-guest-lifecycle.md`.

Guest-agent protocol addendum: commit `c8a856e` adds a bounded
`VirtualizationGuestAgent` service for the future native guest channel. It
performs HMAC/freshness/profile/guest-identity verification and replay admission
before guest execution, binds signed task and status responses to their
admitted requests, enforces frame budgets, and keeps host paths, commands, and
credentials out of the executor surface. Focused tests pass 3/3 and the full
physical-Darwin regression passes 542/542 with 0 skipped tests. This advances
the guest protocol boundary only; VM lifecycle, bootable image deployment,
guest isolation, native serving integration, and `mac_task_run` enablement
remain blocked. Evidence:
`evidence/2026-09-15-virtualization-guest-agent.md`.

Native Virtualization guest-preflight addendum: commit `7de8385` adds a
protected, artifact-validated `virtualization_guest.node` N-API seam. Its
startup-only image readback binds canonical owner-only device/inode/size/SHA-256
identity, creates a read-only Virtualization.framework disk attachment, and
confirms no host network or directory-sharing devices are configured. Focused
tests pass 2/2 and the full physical-Darwin regression passes 539/539 with 0
skipped tests. This advances MOP-086/MOP-010 native boundary evidence only;
the artifact does not boot a VM or provide guest execution, attestation
production, isolation proof, or `mac_task_run` enablement. Evidence:
`evidence/2026-09-15-native-virtualization-guest-preflight.md`.

Canonical JSON wire-profile addendum: commits `7860a00`, `a26a188`, `1aa0eea`,
and `ae2e9eb` export
the versioned `jcs-utf8-v1` profile, exact UTF-8 byte helper, and a bounded
read-only native Swift standard-library probe. Five fixed digest vectors pass
2/2 focused TypeScript tests, 5/5 Swift readback, and the 537/537 full Darwin
regression with 0 skipped tests; the protected C++ N-API artifact also passes
the five digest readbacks and its 1 MiB cap check. This advances `MOP-012`
serialization compatibility but does not
close production Swift/C++ adapter integration, corruption, retention, VM
isolation, or accepted persistence design.

Guest-attestation keyring addendum: commits `73148a6`, `db83881`, and `c56aa0a` add a startup-only
Broker manager for protected Ed25519 public-key configuration. Owner-only
canonical files are opened with `O_NOFOLLOW`, device/inode and digest bound,
size limited, and rejected on duplicate paths, weak modes, replacement, or
non-Ed25519 content. The schema-version-8 migration persists an independent
 revisioned activation/rollback history and `guest_attestation_key` revocation
kind; verifier construction checks revocation dynamically. Focused
persistence/keyring tests pass 50/50 and full physical-Darwin regression passes
533/533. Guest private signing keys remain outside the host; native producer,
Keychain distribution, VM boot/isolation, and capability enablement remain
blocked. The policy, policy-signer, and guest verification loaders also reject
private-key material before constructing trusted public keys. Packaged startup
restores an optional dataRoot-bound trust set before listeners or recovery.
Evidence:
`evidence/2026-09-15-virtualization-guest-attestation-keyring.md`.

Authority-lifecycle addendum: commit `d0c96be` adds a deterministic
BrokerStore state-machine regression with 16 seeds and 72 authority/job
actions per seed. It covers independent kill switches, principal/session and
upstream revocation, expected-state conflicts, queued/running cancellation,
terminal completion, and restart reconciliation while checking cross-principal
isolation, monotonic revisions, and terminal-state immutability. The focused
persistence suite passes 46/46 and the full physical-Darwin regression passes
527/527. Evidence:
`evidence/2026-09-15-authority-state-machine.md`.

Signed guest-provenance addendum: commit `84da3e0` extracts the Virtualization
guest attestation contract and adds a versioned Ed25519 envelope covering key,
algorithm, freshness, payload digest, and complete claims. Startup-trusted key
validity/revocation and bounded lifetime are enforced; a configured
`VirtualizationTaskRunner` verifier rechecks provenance before dispatch and
restart status lookup. Focused attestation/runner tests pass 15/15 and the
full physical-Darwin regression passes 527/527. Native attestation production,
Keychain key distribution, VM boot, guest isolation, and production enablement
remain blocked. Evidence:
`evidence/2026-09-15-virtualization-guest-attestation.md`.

Guest-image binding addendum: commits `846eca5` and `81faff0` add a protected
startup-owned image preflight and make its digest/runtime/device/inode/size
identity a required `VirtualizationTaskRunner` gate. The Broker rechecks the
image before dispatch and restart recovery; content replacement is denied
before executor invocation. Focused runner/image tests pass 15/15 and the
full physical-Darwin regression passes 527/527. Native signed-attestation
production, VM boot, isolation, and production enablement remain blocked.

Virtualization channel addendum: commits `521eecc` and `4592cad` add a
disabled-by-default Broker-side Unix-socket channel for the future native
guest adapter. It verifies owner-only socket target/device/inode identity,
native UID/GID/PID peer credentials with optional PID/start-time binding, and
parses exactly one bounded frame only after peer authorization. Physical
Darwin focused channel tests pass 4/4 and the full regression passes 527/527.
This is transport evidence only; native guest serving, VM boot, guest
isolation, and `mac_task_run` enablement remain blocked by MOP-086/MOP-045.

Strict-exit addendum: the governed sandbox task path sets a Broker-owned
`requireCleanExitProof` flag. `ProcessSupervisor` performs a final native
descendant snapshot after child close and keeps the result `UNKNOWN_OUTCOME`
on observer uncertainty, truncation, PID replacement, or unresolved
descendants. Focused process-supervisor/sandbox tests pass 29/32 with three
explicit Darwin-boundary skips; full real sandbox/Keychain regression passes
475/476 with one explicit skip. This does not prove kernel-held process or
remount isolation, post-snapshot detached-descendant prevention, credential
contents, or task enablement. Evidence:
`evidence/2026-09-14-post-snapshot-exit-proof.md`.

Keyed-audit addendum: `BrokerStore` can bind its audit tail to an explicit
owner-only 0600 sidecar with a memory-only HMAC key; a dedicated Keychain
source factory binds that key to the Broker executable ACL. The Broker
publishes only after SQLite commit and fails closed on missing, stale, forged,
or key-mismatched readback.
Focused persistence tests pass 43/43. This does not claim an external
immutable log, production Keychain anchor provisioning, cross-process sidecar
locking, or packaged enablement. Evidence:
`evidence/2026-09-14-keyed-audit-anchor.md`.

Process-identity exit-window addendum: short-lived children now retain the
bounded native PID/start-time retry after close, without synthetic identity or
unowned registration. Evidence:
`evidence/2026-09-14-process-identity-exit-window.md`.

Virtualization.framework candidate addendum: the current Darwin SDK exposes
the framework surface and the native probe links it without booting a VM while
reporting host support and rejecting a guest-less configuration; a
disabled `VirtualizationTaskRunner` seam now
requires externally reviewed guest image digest/runtime evidence plus a
matching native-adapter identity at dispatch. Identity mismatch, absent guest
evidence, unavailable adapter, and adapter failure all fail closed or remain
`UNKNOWN_OUTCOME`; this does not enable `mac_task_run`.
Evidence: `evidence/2026-09-14-virtualization-framework-sdk.md`.

Startup-authority addendum: the Supervisor rechecks close/cancellation state
after ownership sampling and before active-run registration, draining a child
and returning `CANCELLED` when authority is lost in that window. Evidence:
`evidence/2026-09-14-process-supervisor-startup-authority.md`.

Process-identity startup addendum: native PID/start-time capture retries for a
bounded 100ms after spawn, including a child that exits while the process table
settles, and never synthesizes an identity. Evidence:
`evidence/2026-09-14-process-identity-startup-retry.md`.

Task-crash mapping addendum: an observed child signal is retained as
`UNKNOWN_OUTCOME` at the task boundary so writes-local work cannot be reported
successful without post-crash attribution; a real Broker integration confirms
the Request and Job remain unresolved. Evidence:
`evidence/2026-09-14-task-crash-unknown.md`.

Process-crash addendum: an observed child termination signal is now classified
as `EXECUTION_FAILED` even when `exitCode` is null, preventing false-success
task readback. Evidence:
`evidence/2026-09-14-process-supervisor-crash-attribution.md`.

Real Broker network addendum: an opt-in Darwin integration verifies a signed
task can reach only its profile-owned loopback TCP destination and return
verified readback. Evidence:
`evidence/2026-09-14-real-broker-task-network.md`.

Task-volume identity addendum: the experimental runner double-reads and
rechecks native volume identity for every authorized task root, failing closed
on a changed root or volume before publishing a result. Evidence:
`evidence/2026-09-14-task-volume-identity.md`.

Process-supervisor startup-abort addendum: startup ownership persistence
failure now force-terminates the detached process group and waits for bounded
native root/descendant drain before returning; an unproven drain is reported as
retryable `UNKNOWN_OUTCOME`. Evidence:
`evidence/2026-09-14-process-supervisor-startup-abort.md`.

Task credential-policy addendum: versioned TaskProfiles explicitly declare
`credentialPolicy: none`; registry, sandbox renderer, and isolation-proof
admission reject unsupported credential-bearing values. Evidence:
`evidence/2026-09-14-task-credential-policy.md`.

Real process-kill-switch addendum: an opt-in Darwin integration flips the
durable `process` switch during a running task, verifies process-group drain,
and keeps the Job `unknown` after `CANCELLED`. Evidence:
`evidence/2026-09-14-real-broker-task-kill-switch.md`.

Real active-revocation addendum: an opt-in Darwin integration revokes a
session during a running `/bin/sleep` task, verifies process-group drain, and
keeps the Broker Job `unknown` after returning `CANCELLED`. Evidence:
`evidence/2026-09-14-real-broker-task-revocation.md`.

Real Edge-revocation addendum: an opt-in Darwin integration revokes the
authenticated Edge identity during a running `/bin/sleep` task, verifies
process-group drain, and keeps the Broker Job `unknown` after returning
`CANCELLED`. Evidence:
`evidence/2026-09-14-real-broker-task-edge-revocation.md`.

Real Broker task-path addendum: an opt-in Darwin integration now proves the
signed `mac_task_run` request can traverse Broker admission, single-use
approval, Job linkage, the experimental `SandboxExecTaskRunner`, and verified
readback. The default policy remains disabled; production execution is still
blocked by MOP-086. Evidence:
`evidence/2026-09-14-real-broker-task-path.md`.

Keychain ACL addendum: the native credential boundary now uses the file-based
Keychain model required by launchd daemons. Provisioning binds a canonical
protected Broker executable through `SecAccess` ACL, readback checks the exact
trusted-application identity before secret access, and digest-bound retirement
uses the exact item reference. The protected loader now requires 21 native
exports, including ACL inspection and retirement. Real host evidence covers
wrong-executable denial and cleanup; production signing/provenance and
installed rotation remain open. Evidence:
`evidence/2026-09-14-keychain-acl.md`.

Production-signature addendum: Broker and Edge install plans now default to a
strict Developer ID identity gate requiring the exact component identifier,
TeamIdentifier, and CDHash; explicit ad-hoc development plans cannot enable
capabilities. Focused install-plan tests pass 21/21. Developer ID artifact,
notarization, and persistent launchd evidence remain open. Evidence:
`evidence/2026-09-14-production-signature-gate.md`.

Task credential-proof addendum: `TaskIsolationProof` now requires a
mechanism-bound credential-isolation value for sandbox-exec or virtualization;
generic `credentials: isolated` claims are insufficient. Mechanism mismatch is
rejected before child dispatch. Focused runner/sandbox tests pass 18/21 with
three explicit Darwin skips. Production credential-store isolation remains
open. Evidence:
`evidence/2026-09-14-task-credential-isolation-proof.md`.

Persistence operations addendum: `PERSISTENCE_CUTOVER.md` records the forward
migration, encrypted-backup restore, authority freeze, UNKNOWN-job handling,
rollback, and final readback procedure. It is host/operator documentation and
does not imply an installed service cutover.

Status values: `DONE`, `IN_PROGRESS`, `PLANNED`, `BLOCKED`. Completion requires repository evidence. Current implementation, test, and working-tree state is owned by `PROGRESS.md`; this ledger records task status and acceptance evidence. `BLOCKED` is reserved for an evidenced unmet prerequisite, not merely future-phase placement. Every blocked task records `blocked_by`, `unblock_condition`, and `expected_evidence`.

Privileged-helper source-composition addendum: commit `1405b99` adds an
independent-source composition boundary for launchd, native process, plist,
runtime, and signature readback. It rejects service identity, state, type,
PID, argv, plist-path, and process-identity substitution before readiness.
Real root installation remains open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

Privileged-helper executor addendum: commit `56ab0ca` forces the host-only
lifecycle executor to accept raw readback sources and compose the final
readback internally, preventing a preassembled-readback bypass. Root-owned
installation remains open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

Privileged-helper host-adapter addendum: commit `a3d7765` wires bounded
`launchctl print`, native PID/start-time capture, descriptor plist reading, and
strict `codesign` verify/details parsing into the observer factory. Runtime
metadata remains helper-owned input; no root service is installed. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

Privileged-helper observer addendum: commit `30b69df` re-reads launchd,
PID/start-time, and plist identities before composition and rejects replacement
during collection. The observer fixture covers success and PID-swap failure;
real root installation remains open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

Privileged-helper plist addendum: commit `d3efae1` requires the exact
root-domain plist path, rendered byte count, SHA-256, and descriptor
device/inode identity in helper readback; descriptor-backed reads reject
target swaps and tampering. Root-owned installation and real helper readback
remain open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

Privileged-helper identity addendum: commit `cc103a7` requires a positive
launchd PID and matching native PID/start-time identity in every helper
readback; missing, null, mismatched, or non-positive values fail closed. This
remains a contract-only hardening change; root-owned installation and real
helper readback remain open. Evidence:
`evidence/2026-09-13-privileged-helper-readback-arguments.md`.

Privileged-helper readback addendum: commit `8fd5814` carries the exact native
helper `ProgramArguments` vector into the root-domain LaunchDaemon readback and
rejects missing, reordered, or substituted arguments. This is a contract-only
hardening change; root-owned installation and real helper readback remain open.
Evidence: `evidence/2026-09-13-privileged-helper-readback-arguments.md`.

Installer readback addendum: commit `6da24f6` requires a positive launchd PID
and matching native PID/start-time identity in every post-bootstrap Broker
readback. The host composition layer must obtain that identity from the native
observer; installed LaunchAgent/bootstrap and final real-service evidence remain
open. Evidence: `evidence/2026-09-13-installed-readback-identity.md`.

Verified launchd readback addendum: commit `4cb4e1a` adds
`composeMacOsInstallReadback`, binding the bounded launchd service identity,
running state, LaunchAgent type, PID, program, and plist path to the native
process identity before Broker/signature validation. It remains a non-installing
host composition boundary; real LaunchAgent bootstrap and final service evidence
remain open. Evidence: `evidence/2026-09-13-installed-readback-identity.md`.

Final plist readback addendum: commit `70ca1e9` requires descriptor-backed
plist identity and SHA-256 content matching the rendered plan, with canonical
`/var`/`/private/var` path handling and tamper/truncation rejection. Real
LaunchAgent bootstrap and installed-service evidence remain open. Evidence:
`evidence/2026-09-13-installed-readback-identity.md`.

Exact-arguments readback addendum: commit `9d90138` parses bounded launchd
arguments and requires the exact planned Node binary plus Broker entrypoint;
missing or substituted arguments fail closed. Generic system-service readback
remains compatible when launchd omits arguments. Real LaunchAgent bootstrap and
installed-service evidence remain open. Evidence:
`evidence/2026-09-13-installed-readback-identity.md`.

Live launchd readback addendum: a reversible physical-macOS smoke bootstrapped
and booted out a unique temporary user LaunchAgent running only `/bin/sleep`.
The production readback adapter parsed the live service and exposed a real
macOS transient `state = xpcproxy`; that value is now normalized to
`launching` without claiming `running`. The separate service inspector applies
the same conservative mapping to `loaded`. Strict Edge/helper readiness still
requires `running` plus native PID/start-time identity. Focused launchd tests
pass 7/7 and the full real-sandbox suite passes 420/420. This does not close
signed production artifacts, installed Broker/Edge handshake, or real-package
upgrade/rollback/uninstall evidence. Evidence:
`evidence/2026-09-14-live-launchd-readback.md`.

The Edge identity capture path now retries only the observed `xpcproxy`
bootstrap state within a five-second global deadline. A second reversible live
LaunchAgent smoke captured a positive PID/start-time identity through that
path, then booted the service out and confirmed absence; stopped/malformed
states remain terminal failures. This strengthens startup readback but does
not claim an installed Broker/Edge service.

The Broker instance-lock boundary additionally has a real non-cooperating
process test: a child holds the owner-only lock, the parent is denied with
`ALREADY_ACTIVE`, and reclamation succeeds only after native PID/start-time
observation proves the child stale. Focused lock tests pass 5/5. This does not
claim launchd singleton enforcement or remount durability. Evidence:
`evidence/2026-09-14-service-instance-lock-process.md`.

Current-host sandbox addendum: `MOPS_REAL_SANDBOX=1 npm test` passed 430/430
with one explicit non-sandbox skip on the Darwin arm64 host. Environment and
protected-surface denial, single-process fork/setsid and external-network
denial, selected loopback allowlisting, and active process-group cancellation
all ran successfully. This strengthens MOP-086 evidence but leaves its
deprecated-`sandbox-exec` production decision, post-snapshot descendants,
remounts, credential contents, and `mac_task_run` enablement open. Evidence:
`evidence/2026-09-14-real-sandbox-regression.md`.

Current runner-binding addendum: `TaskRunner` now declares the exact host
sandbox mechanism alongside `TaskIsolationProof`. Broker admission and task
dispatch reject missing or mismatched declarations before consuming approval or
launching a child process; `mac_task_run` remains disabled.

Install-plan readback hardening is committed locally. The host-only install
plan now has a physical-Mac package smoke that calls the
real executor with only independent launchd, native PID/start-time, plist,
Broker-status, and signature sources. It waits through transient `launching`,
double-reads mutable identities, starts a temporary zero-capability Broker
under a user LaunchAgent, and completes exact uninstall with final absence.
The package uses ad-hoc signing and the host observer now supports a distinct,
HMAC-authenticated Broker status socket with native peer credentials and
durable replay rejection. The recorded package smoke still used its historical
owner-only fixture; Developer ID, production artifact provenance,
upgrade/rollback, remote Edge, and helper installation remain open. Evidence:
`evidence/2026-09-14-live-install-plan.md` and
`evidence/2026-09-14-broker-status-ipc.md`.

The real Broker startup assembly now has a physical-host smoke: a temporary
user LaunchAgent supplied the native PID/start-time identity, signed policy and
Edge-key activations were restored from a temporary BrokerStore, and the
native Broker socket started with zero enabled capabilities and mode `0600`.
Close removed the socket and cleanup booted out the temporary service. This is
startup-assembly evidence, not installed-package, Edge request-exchange,
Developer ID, or privileged-helper evidence. Evidence:
`evidence/2026-09-14-live-broker-startup.md`.

Packaging-shape addendum: the repository now carries a reviewable Edge
LaunchAgent template beside the Broker template. The deployment notes bind
Edge launchd identity/readback before Broker startup and keep the Broker status
socket as a separate authenticated operator/readback channel. A static
template regression rejects shell, environment, user, and privileged fields;
this does not claim persistent installation or signing provenance.

## P0 — Foundation

- `MOP-001` — `DONE` — Git repository, npm workspace/package baseline, developer commands, dependency lockfile, ignore rules, and a least-privilege macOS CI definition exist. First remote CI execution remains verification evidence rather than bootstrap scope.
- `MOP-002` — `DONE` — Materialized and synchronized GOAL, DESIGN, SPEC, EPIC, ROADMAP, TASK, PROGRESS, and GOAL_PROMPT with repository-state, consistency, whitespace, task-ID, and prompt-length checks.
- `MOP-003` — `DONE` — Accepted TypeScript/Node 24+ for Edge/Broker/shared contracts; Swift remains available for native adapters/helper. Package direction and prototype evidence are recorded in ADR-0001.
- `MOP-004` — `IN_PROGRESS` — Versioned request/result/failure/principal/scope types, signed policy schemas, and a shared stable failure schema exist. A versioned `schemas/ledger-records.schema.json` now machine-validates bounded Request, Approval, Job, and Audit record envelopes, including typed privileged payloads and rejection of raw authority fields; persistence runtime validation remains the implementation authority. Host-only SQLite backup/restore/retention primitives now add owner-only atomic encrypted publication, AES-256-GCM authentication, audit-chain/SQLite integrity checks, fresh-target restore refusal, numeric timestamp retention, and symlink/ownership/mode/size/target-swap guards; missing or mismatched Broker-owned key sources and legacy plaintext backup names fail closed. BrokerStore now records and enforces monotonic SQLite schema version `19`, applies a versioned forward-only migration registry transactionally, preserves legacy data, rejects future markers and inconsistent registry identities, verifies the complete post-migration column set for every persistence table, and defines rollback as restore-from-encrypted-backup only. Schema version 6 adds the durable virtualization-guest replay ledger; schema version 7 adds bounded guest request metadata used for restart status reconciliation and clears it after verified terminal readback; schema version 8 adds independently persisted guest-attestation key configuration and its dedicated revocation kind; schema version 9 adds durable request capability-family markers; schema version 10 adds nullable Job Edge provenance; schema version 11 adds nullable Edge-key provenance with conservative legacy migration behavior; schema version 12 adds the independent Keychain-delivery replay ledger; migrations 13-18 add service metadata, approval previews, Edge replay protection, tombstones, and Request Edge-key provenance; schema version 19 adds the bounded authenticated guest-result journal and startup audit verification. Packaged Broker startup additionally claims a persisted singleton runtime fence so stale writers fail closed after service takeover. The macOS Keychain source now has a real physical ACL readback and digest-bound retirement path; Job state/result/timestamp/lease/cancellation invariants now fail closed on readback, and a durable cancellation revision fences late success. Disk-exhaustion behavior, production code-signing/Keychain identity, and final ADR acceptance remain incomplete.
- MOP-004 schema clarification: source revisions `db129b3`, `e0b9db8`, and
  `8dbbd67` add schema versions `9`, `10`, and `11` for durable request
  capability-family markers, nullable Job Edge provenance, and nullable
  Edge-key provenance. Version `8` remains the guest-attestation key
  configuration migration; the current BrokerStore runtime and migration
  registry are at version `12`; schema version `12` adds the independent
  Keychain-delivery replay ledger.
- `MOP-005` — `DONE` — Materialized the locked capability taxonomy, lifecycle, catalog, standard, and all 44 KB tool contracts with unique provenance, deterministic mandatory fields, and canonical delivery-wave naming. Upstream KB writeback is tracked separately in `KB_SYNC.md`.
- `MOP-006` — `DONE` — Created the initial threat model for remote client, Edge, IPC, Broker, adapters, child processes, GUI, helper, audit, policy, and secret stores, with verification targets.
- `MOP-007` — `IN_PROGRESS` — Strict typecheck, build, Node test, AJV contract validation, dependency audit, unit/integration/adversarial foundation tests, a dependency-free tracked-file style/lint check, and a least-privilege macOS CI workflow exist. First remote CI evidence remains pending.
- MOP-007 physical regression addendum: source revisions `350ebbc` and `6f6bf2f` pass 634/634 non-overlapping tests with 0 skipped and 0 failed under `MOPS_REAL_INSTALL=1 MOPS_REAL_SANDBOX=1 MOPS_REAL_KEYCHAIN=1` and `--test-concurrency=1` on the physical Darwin arm64 host. Existing `broker.test.js`, `persistence.test.js`, and `privileged-helper-authority-ipc.test.js` runs were excluded and left untouched. Evidence: `evidence/2026-09-15-serial-physical-regression-safe-integer.md`.
- MOP-007 local-gate addendum: source revision `48d5b12` passes the native
  canonical-JSON check (5/5 vectors) and `npm audit --audit-level=high` reports
  zero vulnerabilities. This is local evidence only; first remote CI execution
  remains pending.
- `MOP-008` — `IN_PROGRESS` — Established the initial evidence and verification matrix; machine enforcement and real evidence remain pending the test baseline.

## P0 — Architecture closure

- `MOP-080` — `IN_PROGRESS` — Freeze exact scope, principal, session, parameterized-target, wildcard, inheritance, and revocation semantics. Revision `1ea5ab4` implements the first signed parameterized-target form as a bounded same-kind `target_constraint` finite set with canonical-reference, anchor, uniqueness, ordering, clone, deny-over-allow, and default-deny tests. Wildcards/prefixes, physical target identity readback, revocation propagation, and ADR-0002/ADR-0004 acceptance remain open.
- MOP-080 session-lifetime addendum: Broker authentication now rejects a signed principal session whose `expiresAtMs - issuedAtMs` exceeds the fixed 24-hour maximum, while preserving shorter issuer/access-token expiries. The existing session-expiry regression covers the overlong case. Refresh UX, revocation propagation, physical target identity, and ADR acceptance remain open. Evidence: `evidence/2026-09-23-session-lifetime-boundary.md`.
- `MOP-081` — `IN_PROGRESS` — Exact Edge/key identity, signed key metadata, protected/exclusive key provisioning, revoke-before-retire deletion, overlapping rotation, validity windows, key-specific revocation, request/response policy-key binding, replay persistence, forged-socket response rejection, macOS UID/GID/PID peer verification, optional native PID/start-time identity binding, legacy revocation migration, a BrokerStore-backed monotonic activation/restore guard, and a native public-`Socket({ fd })` IPC candidate are implemented and tested. Edge key metadata now has an owner-only versioned loader requiring an explicit `file` or `keychain` source, an expected secret-byte digest, protected config target readback, BrokerStore revocation preflight, and a BrokerStore-backed monotonic activation/restore manager with exact restart matching and audited activation; the owner-only Authority Control channel now has a dedicated `authority_key` source/loader with digest, validity, audited activation, exact restore, revocation, and host uninstall client assembly. The Edge request factory has matching protected-file and opt-in native peer-authenticated Keychain delivery factories using a fresh challenge, strict bounded messages, replay rejection, fixed service/account startup binding, response digest checks, and no environment-variable or MCP-argument fallback. The Edge IPC client checks the owner-only socket parent and revalidates socket device/inode identity after connect before sending request bytes. LaunchAgent startup now restores the exact active key config before launchd PID/start-time capture and native runtime construction, injecting the restored keyring through a Broker factory; unactivated, changed, or cross-Edge config fails before `launchctl` readback. Overlapping source-backed rotation remains startup/configuration-only without installed hot reload. Broker-owned Jobs now persist the admitting Edge identity, and Edge revocation precisely cancels matching queued Jobs while legacy/null provenance remains conservative. The protected native adapter loader rejects non-canonical/symlinked, writable, foreign-owned, oversized, changed, or incomplete `.node` artifacts before use, binds Node's cached module to the first artifact's device/inode/size/digest, requires all 24 required native exports including non-interactive Keychain read/provisioning, checks compiled N-API and exact build-time Node runtime compatibility with the active runtime, and is the only production consumer path for filesystem, process, network, and process-tree adapters. The macOS native build now fails closed if `/usr/bin/codesign --verify --strict` cannot validate the emitted adapter, but the observed artifact remains ad-hoc signed only. The Broker now validates request-age/clock-skew constructor limits and bounds active work per principal/session (default 8, maximum 64), rejecting saturated sessions before durable admission; focused Broker and physical-Darwin regressions pass. Developer ID code identity/provenance, notarization, Edge PID lifecycle packaging, Keychain ACL review, live-item rotation/deletion, physical-erasure limits, cross-process/global quotas, broader numeric canonicalization, and general corruption/migration handling remain open. Evidence: `evidence/2026-09-13-edge-key-source-rotation.md`, `evidence/2026-09-13-edge-keychain-delivery.md`, `evidence/2026-09-13-authority-key-activation.md`, `evidence/2026-09-15-broker-session-concurrency.md`, `evidence/2026-09-15-strict-json-parser.md`, `evidence/2026-09-15-job-edge-provenance.md`, and `evidence/2026-09-15-native-node-runtime-binding.md`.
- MOP-081 numeric-canonicalization addendum: source revision `350ebbc` rejects non-safe plain decimal integer tokens during inbound canonical JSON parsing while preserving the locked ECMAScript scientific-notation vectors. The focused contracts/authentication suite passes 10/10, the native canonical-vector check passes 5/5, contract verification validates all 44 tool contracts and the versioned ledger schema, and lint passes. This closes only the generic wire-parser integer ambiguity; field-specific safe-integer bounds remain mandatory. Evidence: `evidence/2026-09-15-safe-integer-canonicalization.md`.
- Durable request-capacity clarification: source revision `31e89f0` now closes
  the shared BrokerStore global and principal/session admission boundary that
  was previously described as open in the MOP-081 summary. Remaining quota
  work is process/adapter-specific enforcement, disk/depth budgets, and
  production service evidence.
- Durable capability-family clarification: source revision `db129b3` extends
  the request ledger to schema version `9` and closes the cross-handle durable
  family-capacity boundary for read, write, process, network, GUI, destructive,
  and privileged work. Remaining quota work is adapter-specific semantic
  enforcement plus kernel/disk/depth limits and production service evidence.
- Idempotency authorization clarification: source revision `d715512` binds
  durable Job reuse to the original policy version as well as principal, tool,
  target, and payload digest. A retry under a different policy revision is
  rejected with `CONFLICT` before reusing the old Job; crash-window,
  concurrency, and installed-service mutation evidence remain open.
- Runtime contract-integrity clarification: source revision `2dedae0` makes
  Edge reject group/other-writable contract directories/files and verifies
  device/inode/mode stability while loading. This hardens the untrusted
  package boundary; Developer ID/package provenance and installed-service
  evidence remain open.
- Job provenance clarification: source revisions `8dbbd67`, `08c8100`, and
  `b31cf4c` add schema version
  `11` and persists the authenticated Edge-key identity alongside Edge
  provenance for Broker-created Jobs. Edge-key revocation now isolates matching
  queued Jobs; legacy/null or malformed provenance remains conservative or
  fails closed. Restarted guest recovery rechecks persisted Edge authority
  before status lookup, including Edge-key revocation.
- `MOP-082` — `IN_PROGRESS` — Broker-owned single-use approval records bind approver/requester, tool/contract, normalized target, arguments digest, policy version, approval class, attended mode and TTL. Exact consumption is atomic with request intent; substitution, expiry, revocation, exhaustion, competing use, missing approval, and pre-dispatch invalidation tests pass. A separately authenticated issuer prototype now binds issuer/key identity, signed payload, preview digest, issuance nonce, attended/unattended policy, and decision/completion provenance before persistence. Owner-only issuer-key file loading/provisioning and a separate durable `approval_key` revocation kind pass revoke-before-retire tests. A versioned owner-only metadata config atomically rotates and reloads non-secret key paths with revision/digest readback; BrokerStore activation history now rejects rollback and startup restore requires the exact persisted identity. Protected Keychain/cross-process storage, human approval UI/channel, unattended profile ownership, privileged approval, active-work semantics and ADR acceptance remain.
- `MOP-083` — `IN_PROGRESS` — SQLite Request records atomically bind nonce admission, request/payload identity, lifecycle, decisions, approval-backed mutation intent, completion, and restart-safe recovery to audit evidence. Broker startup now validates every persisted Request, Approval, Revocation, Kill-switch, and Job row before policy evaluation or reconciliation, rejecting malformed authority identities and lifecycle state as `AUDIT_UNAVAILABLE`; persisted Request Approval/Job references are cross-checked for existence and owner/session/tool/target/policy/Edge consistency. Request-to-Job linkage validates the same bindings transactionally before writing. Single-use Approval records and Job records persist their bounded identities, including the admitting Edge provenance for Broker-created Jobs. `admitApprovedJob` atomically binds future-request approval/intent/idempotency/new-job creation with idempotent reuse and conflict rollback, while `admitApprovedJobAfterDecision` atomically binds the already-authorized task path's approval consumption, intent audit, and queued Job linkage with owner/Edge/target/payload/timestamp preconditions. Fault-injected rollback proves the post-decision path leaves no partial approval, intent, or Job; restart reconciliation fails an authorized-but-not-intented request closed without consuming approval. Generic authority switches and revocations now persist redacted intent/completion audit pairs in the same transaction as the authority change and queued-job cancellation, and the separate Authority Control IPC durably admits the request/nonce before applying only bounded switch/revocation operations. Edge revocation cancels only matching queued Jobs while legacy/null provenance fails closed conservatively. Job execution now persists owner/token/expiry/heartbeat leases and fences stale terminal commits. Virtualization guest task admission now persists a bounded signed-request descriptor after replay admission; startup recovery performs a fresh authority-checked status lookup, rechecks persisted Job Edge revocation, and only promotes a restart-unknown Job after verified terminal readback, otherwise retaining `UNKNOWN`. Host-only `backupTo`, `restoreBackup`, and `pruneBackups` measure source/destination capacity before writing, provide atomic owner-only encrypted `.sqlite.enc` snapshots, AES-256-GCM authentication, SQLite/audit-chain verification, fresh-target restore, numeric retention, and fail-closed symlink/ownership/mode/size/target-swap/key-source checks. Crash recovery removes stale hidden backup and WAL/SHM sidecar temporaries, simulated `ENOSPC` and insufficient-capacity preflight return retryable `AUDIT_UNAVAILABLE`, and a two-process writer test preserves the audit chain with a bounded SQLite busy timeout. Process-tree ownership, real kernel/disk exhaustion, explicit single-owner service policy, and ADR-0005 acceptance remain.
- `MOP-084` — `DONE` — Contract envelope and per-tool functional `input_schema`/`output_schema` objects are complete for all 44 tools. Envelope validation, functional schema compilation, semantic review, authority-surface review, and catalog parity pass. The mandatory audit taxonomy, structured postcondition field, and `tool_delivery_wave` migration are closed. This documentation/schema closure does not implement runtime behavior or close `MOP-004` or `MOP-080..083`.
- `MOP-085` — `IN_PROGRESS` — Maintain Requirement -> Threat -> Task -> Test -> Evidence -> Release Gate traceability. Depends on test IDs from `MOP-007` and contracts from `MOP-084`.
- `MOP-086` — `IN_PROGRESS` — Initial real-macOS sandbox probe is recorded in `SANDBOX_RESEARCH.md` and `evidence/2026-09-12-sandbox-research.json`. Commit `2e6cd57` adds a disabled-by-default `SandboxExecTaskRunner` and Broker-owned deny-default profile renderer: resolved profiles default to `processTreePolicy: single_process` without `process-fork`; `owned_group` profiles may render the explicit fork rule but the runner now refuses to enable them even with an external proof until a separate process-tree decision is accepted. `TaskIsolationProof` binds the explicit sandbox mechanism and selected process-tree policy and rejects proof reuse across variants. The opt-in host smoke reads/writes an allowed temporary root, denies `/private/etc/passwd`, a root-contained `.env`, an outside-file symlink, and existing `.ssh`, `.docker`, Chrome, Safari, Mail, Messages, and Keychains surfaces plus `/var/run/docker.sock` readability, without opening their contents; it filters controller/`HOME`/SSH-agent/AWS_PROFILE environment canaries, allows only a selected loopback `tcp` destination, denies an unlisted loopback port and external curl DNS/network access, rejects a Bash child-launch attempt, and maps active `/bin/sleep` cancellation to detached process-group termination. Source `01a26ba` adds a real-Mac Perl hostile-descendant fixture: `fork()`/`setsid()`/marker-write returns `fork-denied` under `single_process`, with no marker left behind; focused sandbox checks now include volume-identity target-swap coverage and pass 10/10, while the full `MOPS_REAL_SANDBOX=1` suite passes 446/447 with one explicit skip. The new shared environment policy rejects task-profile `PATH`, `NODE_OPTIONS`, dynamic-loader, interpreter-startup, temp-directory, and arbitrary Git/Docker configuration keys; fixed adapters retain only exact explicit non-secret keys. The experimental runner now captures and rechecks native root volume identity around each task, refusing to publish a result after a root/volume change; this is a readback guard, not a kernel-held mount namespace. Filesystem/symlink, executable-allowlist, network-deny, fake credential-canary, and Broker launch file-descriptor behavior remain partial evidence; real credential/Docker/persistence isolation, owned-group or post-snapshot `setsid` ownership, descendants created after the last persisted snapshot, in-syscall remount resistance, external allowlisted networking, and UDP behavior remain open. A disabled Broker `ProcessSupervisor` plus named `TaskProfileRegistry` prove explicit profile-owned executable/cwd/args/environment/stdio budgets, non-inherited descriptor canary behavior, bounded detached process-group drain/readback, shared live adapter ownership, exact PID/start-time recovery for a live root plus an observed detached descendant after BrokerStore reopen, and conservative `UNKNOWN` handling when an empty post-exit snapshot cannot prove absence; `SandboxExecTaskRunner.close()` and `Broker.close()` now forward that boundary. Broker admission additionally requires a versioned profile-matched `TaskIsolationProof` covering the explicit sandbox mechanism, sandbox, filesystem, network, credentials, process-tree, and selected process-tree policy guarantees; the fail-closed `mac_task_run` Job/approval handler remains unwired to a production runner. Still blocks `MOP-043`, `MOP-045`, and `mac_task_run` enablement.
- MOP-086 virtualization containment addendum: source review found a promising task-scoped hard-stop candidate because the native VM attaches a read-only image without host network or directory-sharing devices, and Virtualization.framework stop terminates the VM without guest shutdown. The Broker-side prerequisite is now implemented: schema version 19 journals bounded/redacted authenticated guest results with atomic audit binding, restart authority checks, and encrypted archive preservation. Build and four focused suites pass (176 passed, 6 skipped, 0 failed). This closes only the memory-only-result gap in source; no bootable approved image or VM cycle exists, the hard-stop is not adopted or exercised, and public `mac_task_run` plus VT-SBX-01/02 remain blocked. Uncertain outcomes remain `UNKNOWN` without replay. Evidence: `evidence/2026-09-23-virtualization-guest-result-journal.md`.
- `MOP-087` — `IN_PROGRESS` — Complete README navigation and testing, configuration, deployment, operations, incident, rollback, and kill-switch runbooks. Verified commands depend on runtime and packaging work.
- MOP-087 navigation clarification: `npm run verify:docs` now rejects README
  local-link escapes or unavailable targets and requires the eight named
  runbooks. The physical host check passes for 29 README local links and all
  8 runbooks; draft content still depends on production signing, installed
  launchd ownership, remote deployment, and operator approval evidence.
  Evidence: `evidence/2026-09-15-documentation-link-check.md`.
- MOP-083 persistence publication clarification: source revision `8e57790`
  replaces backup/restore `rename` publication with same-directory hard-link
  publication that fails closed with `CONFLICT` if a destination already
  exists. Source temporary identity is revalidated at publication, and file
  identity checks include device, inode, owner, mode, size, and modification
  time. The no-replace restore regression and a physical-host probe preserve
  an existing destination; build, lint, typecheck, and diff checks pass.
  Evidence: `evidence/2026-09-15-persistence-backup-publication.md`.
- MOP-071 process-recovery clarification: source revision `436917d` treats
  `PROCESS_RECOVERY_UNKNOWN` as retryable observer uncertainty. A later Broker
  startup retries the exact persisted PID/start-time/process-group identity
  without replaying task execution or promoting the Job; definitive drained,
  absent, and identity-mismatch outcomes remain terminal. Physical-host probe
  and regression coverage verify unknown-then-drained recovery. Evidence:
  `evidence/2026-09-15-process-recovery-retry.md`.
- Process-recovery follow-up (2026-12-24): when every recorded process is gone
  and the process group is empty, but absence is not proven, recovery records
  the final outcome `PROCESS_EXIT_UNPROVEN`. The Job stays `unknown` and the
  host quarantine stays closed. Recovery takes untried Jobs first, newest
  first, skips final outcomes and does not repeat an unchanged one.
- MOP-071 write-recovery clarification: source revision `2fadf8a` retries a
  prior `TEMPORARY_CLEANUP_SKIPPED` observation using only the persisted root,
  target, and exact temporary name. Root, symlink, and device/inode checks gate
  unlinking; no write is replayed or promoted. Physical-host probe and
  regression coverage verify skip-then-safe-removal recovery. Evidence:
  `evidence/2026-09-15-write-recovery-retry.md`.
- `MOP-088` — `DONE` — Resolved the two repo representation conflicts, recorded decision/rationale/migration/evidence, and prepared `KB_SYNC.md` for owner-reviewed upstream writeback. This documentation-only task does not mutate KB-MCP.

Authority-control note: generic runtime switches and revocations now append redacted hash-linked `intent`/`completion` audit pairs in the same persistence transaction as the authority change and queued-job cancellation. A separate owner-only, native-peer/HMAC/replay-bound Authority Control IPC now admits only switch and revocation commands and carries its request ID into those audit pairs. Its operator key is selected by a protected, digest-bound, monotonic activation manager with a dedicated revocation kind and exact restart restore, and the uninstall coordinator constructs its client from that manager. This does not close active process-tree termination, installed startup, or operator recovery evidence.

IPC ownership addendum: source revision `44cae6a` now probes configured Unix
socket paths before stale cleanup, rejects active listeners without unlinking
them, binds generic close cleanup to device/inode identity with a temporary
symlink barrier, limits native cleanup to the recorded listener identity, and
preflights the Broker socket before startup Job recovery. Repository-level
tests pass; installed launchd singleton enforcement and physical crash/remount
readback remain open.

Startup serialization addendum: source revision `0c34c65` adds an owner-only
runtime-root instance lock with exact PID/start-time identity. It is acquired
before socket preflight, BrokerStore access, and restart reconciliation;
duplicate live owners are rejected and stale locks are reclaimed only after
proof of owner death or PID reuse. Normal and failed startup cleanup paths
release the lock after resource disposal. Launchd install/bootstrap and
non-cooperating-process lock evidence remain open.

## P1 — Local Broker vertical slice

- `MOP-010` — `IN_PROGRESS` — Broker core plus local `mac_health`, `mac_capabilities`, `mac_policy_explain`, `mac_system_summary`, `mac_process_list`, `mac_process_inspect`, `mac_network_status`, `mac_service_status`, `mac_log_tail`, exact-target `mac_git_status`/`mac_git_branch_list`/`mac_git_log`, `mac_stat_path`, bounded `mac_read_file`, descriptor-backed `mac_hash_file`, bounded descriptor-backed `mac_list_directory`, bounded `mac_directory_tree`, metadata-only `mac_find_files`, metadata-only `mac_recent_files`, bounded secret-filtered `mac_search_text`, bounded `mac_project_discover`, bounded `mac_project_summary`, and bounded `mac_storage_analysis` handlers exist and pass tests. A fail-closed `LocalBrokerRuntime` now orders Broker IPC before operator channels, rolls back partial startup, retains failed cleanup for explicit recovery, and `createMacOsNativeBrokerRuntime` binds that lifecycle to the native Broker channel. The launchd startup assembly now restores the protected Authority key and places its separate native-peer channel under the same lifecycle. Installed launchd lifecycle, operator startup, listener ABI pinning, and production enablement remain open.
- `MOP-011` — `IN_PROGRESS` — Mode-`0600` Unix IPC, macOS `getpeereid`/`LOCAL_PEERPID`, optional native PID/start-time identity binding, domain-separated request/response HMAC authentication, and a shared native accept path for Broker, policy-signer, and approval channels that hands descriptors through public `Socket({ fd })` pass prototype tests, including OS identity denial and rejection of a replacement socket using another key. The Edge IPC client now rejects non-plain or unknown-field response envelopes and malformed Broker success/failure results before MCP publication. Separate spawned Broker and Edge package-process fixtures now complete a signed request/response across native UDS under the captured Edge PID/start-time identity and verify the Broker response proof. A bounded read-only launchd readback adapter and real system-service smoke are also present. The fixed Broker service entrypoint restores exact persisted Policy/Edge-key activation before native listener construction and wipes loaded Edge keys on close. Production key lifecycle, native packaging/code identity, Edge PID lifecycle wiring, and installed transport selection remain open under ADR-0002. Evidence: `evidence/2026-09-15-edge-ipc-response-boundary.md`.
- `MOP-012` — `IN_PROGRESS` — Timestamp/session expiry, canonical payload binding, atomic nonce/request admission, persistent replay denial, terminal request lookup, and restart replay/reconciliation tests exist. Broker startup now validates every persisted replay ledger (request, approval, operator, helper, status, and virtualization guest) and fails closed on malformed identities or timestamp ordering; focused corruption tests pass. Broader canonicalization cross-runtime, retention, accepted persistence design, and production recovery evidence remain open.
- MOP-012 clarification: the atomic admission boundary now includes durable
  global and principal/session active-request limits; corruption, broader
  numeric canonicalization, retention, and the accepted persistence design
  remain open.
- `MOP-013` — `IN_PROGRESS` — Ed25519-signed policy loading, Broker-owned principal grants, exact typed target rules, deny-over-allow, default deny, immutable request snapshots, durable activation/rollback, policy-version binding, filesystem-root authorization, and unimplemented-tool enable rejection pass tests. The signer lifecycle now has a versioned owner-only metadata file, per-key public-key digests, bounded overlap/validity windows, monotonic activation and restart restore, audited durable key revocation, and a separate owner-only UDS operator channel with HMAC authentication, OS peer verification, replay persistence, reload, rollback, and revoke commands; it is not exposed through the MCP Edge. Installed startup wiring, native caller/process identity packaging, Keychain distribution, and the complete filesystem policy matrix remain open.
- `MOP-014` — `IN_PROGRESS` — A non-executing `mac_policy_explain` handler reports allow/deny, normalized query target, required/missing scopes, reason codes, and policy version. Path queries are mapped to Broker-owned signed root identities before authorization; remaining target types depend on MOP-013.
- `MOP-015` — `IN_PROGRESS` — Broker-owned request states commit atomically with decision, mutation-intent, and completion audit records; recursive redaction, a SHA-256 event chain, startup tamper rejection, and transactional policy intent/completion are implemented as prototype behavior. Audit evidence projection and redaction now reject non-data records and arrays before canonical hashing. The packaged Broker startup now requires a keyed 0600 audit-tail sidecar and loads its HMAC source through the executable-bound Keychain factory, failing closed on missing or forged readback; the sidecar read/publication path now has an owner-only atomic sibling lock with target-identity recheck on release. Crash/outage injection, retention, access control, production Keychain provisioning/rotation, stale-lock operator recovery, external rollback detection, and ADR-0005 acceptance remain open. Evidence: `evidence/2026-09-15-audit-evidence-boundary.md`.
- `MOP-016` — `IN_PROGRESS` — Persistent global/capability-family switches plus principal/session/Edge revocation checks exist. Filesystem workers poll active authority, request termination, revalidate before returning success, and audit active revocation as `CANCELLED`; mutation writes now keep the Job `UNKNOWN` when a mutations kill switch trips before completion persistence. Disabling global/mutations/process/network switches now transactionally cancels applicable queued Jobs, and principal/session revocation does the same using persisted Job ownership. Upstream identities without persisted Job provenance remain conservative. Edge revocation uses persisted Job provenance to isolate matching queued Jobs and conservatively cancels legacy/null-provenance rows. A separate owner-only Authority Control IPC enforces native peer identity, HMAC authentication, durable replay denial, strict operation allowlists, and expected-state switch preconditions. The host-only uninstall path now binds to its authenticated client with response proof, socket identity revalidation, bounded transport, and switch/revocation readback. A deterministic 16-seed authority/job state-machine regression checks queued/running/terminal/restart invariants and cross-principal isolation. Active process-tree termination, restart behavior, protected key distribution, installed startup, and operator recovery controls remain open.
- `MOP-017` — `IN_PROGRESS` — Bounded filesystem workers implement concurrency admission, per-tool deadline, active cancellation polling, termination requests, output caps, and post-result authority revalidation. Fixtures cover a real multi-root filesystem worker request, fixed-capacity overlap rejection, cancellation capacity release only after worker exit, an abrupt worker crash after a committed write that preserves an `UNKNOWN` Job while releasing capacity only after the exit event, explicit executor shutdown that terminates active workers and rejects new work, and a real `Broker.handle` stale-completion attempt rejected after a second `BrokerStore` reopen reconciles the Job to `UNKNOWN`. Packaged Broker startup now enables a persisted singleton runtime fence; after a second instance claims the next generation, stale writers fail closed with `CONFLICT` inside their SQLite transaction. Broker admission rechecks authority immediately before starting a queued Job, while the Job Ledger persists queued cancellation, idempotency, and execution owner/token/expiry/heartbeat leases. The disabled ProcessSupervisor now binds the macOS root PID and descendants to start-time identities, counts pending starts against shared capacity, waits for pending startup cleanup during close, requires the native root process-group ID to match the detached PID, rechecks that group identity before treating the root as alive, signals verified descendants in addition to the detached process group, supplements descendant traversal with a bounded native census of detached process-group members, merges observations by PID/start time, suppresses group signalling when the root identity is unavailable, and fails closed when the native observer is unavailable or truncated; it waits for group and tracked-descendant disappearance before reporting observed termination, holds capacity while unresolved work is reaped, rejects new work after close, drains the shared Broker-owned OS process authority plus active task-runner process groups during live Broker shutdown, and supports explicit restart recovery using persisted exact PID/start-time snapshots while retaining UNKNOWN Job state; an observed detached descendant is recovered after root exit without relying on group membership, and an empty post-exit snapshot remains UNKNOWN rather than claiming absence. Persisted process ownership recovery now rejects non-plain identity/snapshot/descendant records before native signalling. The validated `sandbox-exec` single-process path now persists a Broker-owned no-fork proof and may report `PROCESS_ABSENT` after a dead root only when no descendants were recorded and the original group is gone; generic descendant trees, post-snapshot `setsid` escape resistance, unknown-outcome recovery, and old-process OS ownership remain. Evidence: `evidence/2026-09-15-process-group-census.md`, `evidence/2026-09-15-process-ownership-readback.md`.
- Process-quota clarification: `ProcessSupervisor` now counts active and
  pending starts per canonical executable in addition to the Broker-wide pool;
  a saturated executable fails with retryable `CONFLICT` while another
  executable may still use available global capacity. Adapter-specific
  semantic quotas and kernel-level resource limits remain separate work.
- Authority-provenance clarification: source revision `8dbbd67` extends queued
  Job revocation isolation to authenticated Edge-key identities. Matching Edge
  or Edge-key revocations cancel only their queued Jobs; legacy/null and
  malformed provenance is handled conservatively or fails closed.
- `MOP-018` — `IN_PROGRESS` — Descriptor-backed bounded regular-file metadata, content-read, full-file `mac_hash_file`, bounded `mac_list_directory`, and depth/entry-bounded `mac_directory_tree` slices have canonical target binding, independent root policy, final-symlink/special-file denial, single-link enforcement where content is opened, local-volume restriction, plan-captured volume plus policy-root device/inode identity, native `f_fsid`/filesystem-type checks, canonical secret checks before I/O, post-operation identity stability, strict encoding/digest handling, protected-entry filtering, and audit identity. A same-volume root-directory rename/replacement regression now fails closed before planned readback. Physical/removable remount evidence, configurable secret corpus, syscall timeout/cancellation, packaging, and release evidence remain.
- `MOP-019` — `IN_PROGRESS` — Bounded local success and adversarial metadata/content-read cases pass on the real Mac; a dedicated read-only host probe now records bounded system/network/process facts and `/System/Library` metadata/list/tree readback without active probes, content reads, credential access, or mutation. Clean-revision, installed-service, full filesystem/secret, and production policy evidence remain. Evidence: `evidence/2026-09-13-l0-l1-host-readback.md`.

## P2 — Remote Edge

- `MOP-020` — `IN_PROGRESS` — MCP SDK v2 initialize/modern protocol handling, Broker-filtered tool discovery, `mac_health` routing, stable Broker failure mapping, strict HTTPS Edge configuration, bounded connection budgets, and a real local HTTPS boundary probe are implemented and tested. A fixed packaged Edge service entrypoint now loads a strict owner-only, root-bound startup document, assembles the protected TLS/key/contract/JWT/IPC boundary, requires listener host/port readback, and wipes in-memory key material on close. A real RS256-authenticated MCP client now completes pinned `2026-07-28` discovery and reaches `mac_health` through the signed, peer-checked local Broker UDS; bearer material is absent from Broker audit rows. Pagination/notification behavior, separate packaged processes, remote deployment, and production key distribution remain. Evidence: `evidence/2026-09-13-governed-edge-service-entrypoint.md`.
- `MOP-021` — `IN_PROGRESS` — The MCP Edge validates signed JWT access tokens with pinned issuer/resource/audience, explicit asymmetric algorithms, bounded local/remote JWKS retrieval, controlled unknown-`kid` refresh cooldown, short token age, required identity claims, internal issuer-ID projection, known-scope filtering, and a fail-closed revocation callback. Startup also requires the configured OAuth issuer to match metadata and rejects non-HTTPS authorization/token endpoints. Local HTTPS tests verify bearer challenge/route ordering, metadata mismatch denial, official-client discovery, and in-process JWKS key rotation using a signed JWT; external issuer issuance/discovery, issuer-to-internal-ID operational mapping, live rotation/propagation latency, and remote client interoperability remain open; the local fixed-window rate limiter is tracked under MOP-023.
- `MOP-021` security addendum — Protected TLS certificate and private-key loading is implemented with owner-only regular-file checks, `O_NOFOLLOW`, canonical paths, bounded sizes, and device/inode stability readback. The fixed Edge startup loader additionally rejects weak/symlinked config, root escapes, and non-canonical target parents before constructing HTTPS. Remote issuer deployment, certificate rotation, Keychain storage, and installed Edge startup remain open.
- `MOP-022` — `IN_PROGRESS` — `EdgeRequestFactory` constructs canonical signed Broker requests with contract/protocol versions, policy audience/version, principal projection, timestamp, nonce, and key identity; `BrokerIpcClient` verifies the response proof against the exact request/result. The service-owned factory now exposes explicit disposal that wipes its HMAC key on shutdown. Cross-runtime canonicalization, protected production key distribution, and rotation/compatibility evidence remain.
- `MOP-023` — `IN_PROGRESS` — Implemented a bounded in-memory fixed-window Edge limiter after Bearer verification, keyed by verifier-provided client/principal identity, with fixed request/window/key budgets and `Retry-After` responses; Broker-filtered discovery is bounded. Shared multi-instance limits, durable counters, and real-client load evidence remain.
- `MOP-024` — `IN_PROGRESS` — Broker session/principal/Edge/key revocation and request/session expiry pass local tests; the JWT verifier accepts a host-owned revocation callback keyed by issuer/subject/session/jti. External issuer revocation, refresh/session lifecycle, propagation latency, and active-work behavior remain open.
- `MOP-025` — `PLANNED` — Select authenticated HTTPS/tunnel deployment and verify a real client end to end.

## P3 — L0/L1 inspection

- `MOP-030` — `IN_PROGRESS` — Implemented bounded `mac_system_summary` with sanitized host facts and optional load, local-interface-only `mac_network_status` with inferred connectivity, plus descriptor-verified, metadata-only `mac_storage_analysis` with capacity facts, ranked consumers, and fixed traversal budgets. The real Mac host probe now verifies system facts and interface state with listener enumeration/active probing disabled; listener ABI pinning, physical real-volume remount behavior, and release evidence remain.
- `MOP-031` — `IN_PROGRESS` — Implemented bounded native `mac_process_list` and `mac_process_inspect` with independent `mac.process.read` scope, process target authorization, numeric owner redaction, executable identity, CPU/memory bounds, parent/child PID bounds, sort/limit/PID validation, and no argv/environment exposure. The real Mac host probe verifies bounded inventory and current-process readback; network listener remains intentionally unavailable, while service status, allowlisted log inspection, exact-target Git status/branch/log/diff inspection, and the independent `mac.app.read` app inventory boundary are implemented through fixed adapters.
- `MOP-032` — `IN_PROGRESS` — Descriptor-backed `mac_stat_path`, bounded `mac_list_directory`, bounded `mac_directory_tree`, and metadata-only `mac_recent_files` are implemented with signed roots, canonical readback, plan/native volume-identity binding, same-volume containment, deny-zone revalidation, protected-entry filtering, fixed traversal/result limits, Broker-bound time windows, and audit identity. A real `/System/Library` metadata/list/tree probe now verifies canonical host readback with content reads disabled; physical remount and broader release evidence remain.
- `MOP-033` — `IN_PROGRESS` — Implemented bounded metadata-only `mac_find_files` and bounded secret-filtered `mac_search_text` over explicitly authorized roots with independent `mac.files.search` scope, per-root target authorization, descriptor-backed traversal, protected-entry/secret-content filtering, fixed entry/depth/result/text-byte budgets, worker cancellation, and strict result validation. `mac_log_tail` now preserves and redacts a supervisor-confirmed bounded output prefix on `OUTPUT_LIMIT`, reports explicit truncation, and fails closed on unresolved process outcomes. Packaging and release evidence remain.
- `MOP-034` — `IN_PROGRESS` — The bounded safe-file-read, full-file hash, descriptor-backed directory-list, depth/entry-bounded directory-tree, metadata-only file-discovery, and bounded content-search handlers are implemented. Binary policy expansion, secret controls, and broader read behavior remain.
- `MOP-035` — `IN_PROGRESS` — Implemented bounded metadata-only `mac_project_discover` and `mac_project_summary` with allowlisted marker types, safe manifest/language inference, bounded traversal/tree output, protected-entry filtering, dependency-directory pruning, per-root/root authorization, worker cancellation, strict result validation, and explicit VCS branch/dirty omission warnings. Packaging and release evidence remain.
- `MOP-036` — `IN_PROGRESS` — Traversal, root/target symlink, deny-inside-allow alias, root `/`, metadata/hash/content-read/list/tree target-change, content-read intermediate-symlink target-swap, protected directory-entry filtering, bounded depth/entry truncation, multiply-linked inode denial, post-authorization mutation, concurrent create-only target/symlink-swap, Unix-domain-socket generic-tool, FIFO/non-blocking pseudo-device, observed character/block-device, bounded pressure-budget, and real multi-root worker-capacity tests pass. Lexical case-alias rejection, NFKC-normalized Unicode search identity, and plan/native volume-identity guards are covered by adversarial fixtures. Physical remount identity, cross-volume normalization policy, broader device/pseudo-filesystem coverage, production-scale resource exhaustion, and kernel-blocked I/O recovery remain.
- `MOP-037` — `IN_PROGRESS` — Broker-mandatory F0/F1 path rules cover representative SSH, GPG, cloud, Docker, Kubernetes, Keychain, Mail, Messages, Safari, Chrome, Photos, dot-env, GitHub CLI, browser, and containerized Apple data paths; returned byte ranges are denied on representative private-key/token/credential signatures without audit leakage. Evidence redaction now covers protected paths with spaces, `/private/var/root`, Bearer/Basic credentials, JWT-shaped values, Stripe restricted keys, SendGrid, Hugging Face, Sentry, Vercel, and Supabase signatures. Configurable classification, split-range signatures, false-positive corpus, and broader no-secret-output regressions remain. Focused expanded corpus coverage passes 9/9. Evidence: `evidence/2026-09-13-secret-zone-redaction.md` and `evidence/2026-09-23-secret-signature-corpus.md`.

## P4 — L2 developer operations

- `MOP-040` — `IN_PROGRESS` — Implemented governed Git status, diff, log, and branch metadata through exact project-root authorization, fixed `/usr/bin/git` commands, repository integration rejection, literal path/revision validation, bounded outputs, secret redaction, identity readback, and schema/conformance tests. Git log now preserves complete records from a supervisor-confirmed bounded prefix while rejecting unverified termination. A disabled-by-default controlled Git write prototype now adds explicit-path staging and local commit through Broker-owned Jobs, approval binding, fixed no-hook/no-network commands, staged-diff/HEAD/index/status readback, and fail-closed unknown-outcome handling. A real opt-in Broker task integration now exercises a profile-owned loopback TCP allowlist through the sandbox runner; external destinations and broader network release evidence remain open. Network operations remain excluded; real-Mac repository evidence and write-gate closure remain open.
- `MOP-041` — `IN_PROGRESS` — Implemented bounded `mac_package_inspect` with independent `mac.package.read` scope, exact project-root authorization, descriptor-backed manifest/lock identity checks, npm/pnpm/yarn/pip/uv/poetry/Brewfile parsing, protected-content denial, cancellation/timeout checks, and no package-manager script execution. Outdated registry reads remain disabled until an allowlisted registry profile and network-scope binding are released.
- `MOP-042` — `IN_PROGRESS` — Implemented fixed local-only Docker status, object inspection, and bounded container logs through a Broker-owned adapter with exact `mac.docker.read` targets, a canonical Docker Desktop executable allowlist, fixed arguments, bounded parsing, environment/mount/log redaction, cancellation, and no raw socket proxy. Container/image CLI records now require plain known-field data with unambiguous IDs; inspection aliases fail closed, nested metadata stays bounded, and logs cap line count and line bytes before redaction. The default Broker Docker path now uses a separate descriptor-required ProcessSupervisor and fails before spawn when the native launcher is unavailable, with no pathname fallback. A real Mac daemon readback observed local Docker version `29.1.3` without listing containers/images; native launcher, same-name replacement races, daemon-version/object compatibility, storage readback, and independent raw-socket negative tests remain. Evidence: `evidence/2026-09-15-docker-result-boundary.md` and `evidence/2026-09-23-docker-descriptor-gate.md`.
- `MOP-043` — `BLOCKED` — Implemented the named-profile validation boundary and Broker-owned `mac_task_run` admission/Job lifecycle; versioned profiles now explicitly declare `credentialPolicy: none`, and an opt-in Darwin integration proves signed-request admission, single-use approval, Job linkage, experimental sandbox dispatch, and verified readback, but production execution remains disabled. `blocked_by: MOP-086`; `unblock_condition: per-tool functional schemas remain complete and sandbox/credential-isolation evidence passes`; `expected_evidence: hostile task-profile PoC, resource-bound tests, and L2 release-gate evidence (VT-SBX-01, VT-SBX-02)`.
- `MOP-044` — `IN_PROGRESS` — Owner-bound `mac_job_status` and `mac_job_cancel` handlers, bounded output, durable cancellation intent, queued cancellation, terminal idempotency, lease-fenced terminal transitions, restart reconciliation, and a stale-worker cancellation revision fence are implemented and schema-tested. Opt-in Darwin integrations now verify session revocation, Edge revocation, and the durable `process` kill switch during real running tasks; each drains the process group and leaves the Job `unknown` after `CANCELLED`. Broader restart/crash and production process-tree evidence remains gated by MOP-086.
- `MOP-045` — `BLOCKED` — Prove child processes cannot access Edge/Broker/controller credentials or exceed filesystem/network policy. The handler accepts only a Broker-owned runner and records unknown outcomes when runner evidence or active authority is not trusted; no production child-process runner is enabled. `blocked_by: MOP-086`; `unblock_condition: real-Mac hostile sandbox PoC passes or task capability is restricted/removed`; `expected_evidence: credential canary, filesystem, network, process, Docker, and persistence isolation evidence (VT-SBX-01, VT-SBX-02)`.
- `MOP-046` — `IN_PROGRESS` — Implemented a disabled `mac_write_file_atomic` Broker/native prototype with independent write-root policy, exact approval binding, secret-content denial, descriptor identity checks, atomic same-directory rename, expected hash/create-only preconditions, explicit idempotency key, Broker Job Ledger linkage/status lookup, restart-to-`UNKNOWN` recovery, readback verification, and focused tests. Write jobs now persist only a bounded non-secret descriptor, including the exact generated temporary filename and canonical policy-root path/device/inode identity; legacy recovery rows without root proof remain untouched. `mac_job_status` probes `matches`/`mismatch`/`unavailable` postconditions without inferring success when the root identity is missing or changed. An explicit host-startup recovery hook now selects only restart-reconciled unknown write Jobs and cleans one recorded temporary artifact with descriptor-relative identity checks, audited intent/completion, and no prefix scan. Real `WorkerFilesystemExecutor` pre-commit, post-rename, and test-only post-commit worker-crash failures now prove Broker preserves the Job as `UNKNOWN`; a Broker completion-failure simulation, deterministic fault-test-only `ENOSPC` cleanup before temporary write/`fsync` and after rename before parent `fsync`, a test-only fault-instrumented native `SIGKILL` boundary at selected syscalls, and final authority revalidation when the mutations kill switch trips confirm a committed atomic target cannot be published as an unauthorized success and remains inspectable as `UNKNOWN`. A 500-iteration hostile fixture now exercises concurrent create and symlink replacement; `RENAME_EXCL`/identity checks prevent replacement of the attacker target, while outside content remains unchanged. `mac_apply_patch` now adds a separate disabled-by-default textual patch path with independent `mac.files.write` + `mac.project.write` scopes, approval/Job/audit binding, expected-base hashing, bounded relative targets, secret denial, identity-bound atomic writes, rollback, and structured readback; focused Broker and filesystem tests pass. Release remains gated by physical remount/durability, prior-worker/process ownership proof, broader partial-mutation coverage, and final readback evidence (`MOP-013, MOP-015, MOP-017, MOP-082, MOP-083`; VT-FS-01, VT-FS-02, VT-APR-01, VT-AUD-01, VT-REL-01).
- `MOP-047` — `IN_PROGRESS` — Implemented a disabled-by-default controlled Git staging/local-commit prototype. Broker admission binds the exact project target, arguments, approval, mutation intent, idempotency key, and generic Job lease; staging accepts only bounded explicit literal paths after canonical/symlink/secret checks, and commit binds an optional staged-diff hash precondition. Fixed `/usr/bin/git` commands disable hooks, fsmonitor, optional locks, signing, and network integrations; no push/reset/remote command surface exists. Staged diff hash, HEAD/parent, index-empty, working-tree, target identity, redaction, and unknown-outcome readbacks are enforced by tests, including a real temporary repository run. Release remains gated by MOP-046 write-gate closure, broader crash/concurrency/remount/actor-attribution coverage, and final readback (VT-GIT-01, VT-REL-01, VT-AUD-01, VT-DOS-01).

## P5 — L3/L4 applications and GUI

- `MOP-050` — `IN_PROGRESS` — Implemented the read-only `mac_app_list` inventory slice, disabled-by-default `mac_app_open` launch and `mac_app_focus` focus slices, the first read-only `mac_ui_observe` Accessibility snapshot boundary, and disabled-by-default snapshot-bound `mac_ui_action`/`mac_ui_type` slices. Inventory/launch/focus use stable `bundle:<bundle_id>` identities; launch and focus require exact target authorization, `trusted_gui` approval, Broker Job leases, fixed `/usr/bin/open -b` or Broker-owned JXA, bounded timeout/output, and launch/focus readback. UI observation requires an independent `mac.ui.observe` scope, `window:bundle:<bundle_id>` target rule, GUI kill-switch coverage, fixed Broker-owned JXA, empty environment, bounded node output, secure-label masking, and opaque window/element references. UI actions and typing require `mac.ui.control`, exact parent app-window authority, a 30-second owner/session-bound snapshot, GUI approval, exact role/label/index matching, and before/after Accessibility reobservation. Document/URL launch, structured automation, and broader GUI actions remain planned or disabled.
- `MOP-051` — `PLANNED` — Implement structured AppleScript/JXA/Shortcuts adapters without raw script input.
- `MOP-052` — `IN_PROGRESS` — Implemented bounded read-only Accessibility-tree observation with permission-denied fail-closed behavior, secure-node masking, redacted labels, and opaque window/element identity derivation. The observation now feeds an owner/session-bound 30-second snapshot registry, and action adapters reobserve exact window/index/role/label identity before completion. Permission-granted real-app evidence remains open.
- `MOP-053` — `IN_PROGRESS` — Implemented disabled-by-default `mac_ui_action` for the fixed allowlist `press`, `select`, `increment`, `decrement`, `show_menu`, and `focus`, plus disabled-by-default `mac_ui_type` for bounded text and nine allowlisted keys. Both require a fresh owned snapshot, exact parent app-window authority, `trusted_gui` approval, a Broker Job ID, fixed Broker-owned JXA, stale/sensitive/secure-target denial, and verified before/after Accessibility reobservation. UI text travels through bounded stdin rather than argv and is never written to Job output; secret-like input is rejected before execution. Real permission-granted, focus-race, and adversarial app evidence remain open.
- `MOP-054` — `IN_PROGRESS` — Added a conservative sensitive UI deny policy for SecurityAgent, Keychain Access, System Settings, loginwindow, security/privacy/password/credential/sign-in window hints and returned titles; secure Accessibility nodes remain masked and labels are redacted. Clipboard, cross-app data, broader credential-surface classification, and permission-granted adversarial evidence remain open.
- `MOP-055` — `PLANNED` — Verify macOS permission-denied, revoked-permission, stale-target, and real-app workflows.

## P6 — L5 privileged helper

- `MOP-060` — `IN_PROGRESS` — Added the proposed separately authenticated helper protocol: owner-only peer-authenticated IPC, HMAC command/response binding, durable request/nonce replay rejection, fixed `service_control`/`package_install`/`power` operation names, Broker argument digests, approval/intent identity, bounded redacted evidence, and fail-closed postcondition validation. Added a Broker-owned factory that signs only matching explicit-approval, intent-linked running Jobs and rechecks target, payload, policy, principal/session, kill switches, and revocation before signing. A dedicated protected `helper_key` manager now binds explicit file/Keychain source, digest, validity, monotonic activation, exact restore, revocation, and disposal before constructing the factory or helper server; both helper HMAC owners defensively wipe key copies and recheck active key authority. Already-constructed factory/server paths now fence helper-key expiry and activation replacement without restart. An independent helper runtime now restores the exact activation, requires native peer identity, rejects Broker/control socket reuse, and owns serialized start/close rollback. A separate root-domain package plan now fixes native-only launchd argv, signature identity, socket separation, Broker peer binding, disabled capabilities, and rollback/readback invariants. Helper startup can derive the caller from the exact Broker LaunchAgent readback and bind native PID/start-time identity; a real macOS cross-process test rejects a spawned caller spoof before request parsing. No helper operation is enabled; signed artifact provenance, real root-domain host evidence, and independent review remain open under ADR-0009 and VT-PRIV-01.
- MOP-060 cancellation/lease clarification: source revision `6fab84d` closes the
  pre-dispatch cancellation race, rechecks the Job after command signing before
  helper IPC, retains `UNKNOWN_OUTCOME` when cancellation occurs after a
  command may have crossed the boundary, and renews long helper leases at a
  bounded interval. Focused executor/dispatch tests pass 12/12 and the latest
  physical non-overlapping regression passes 606/606. Default helper policy and
  executor remain disabled. Evidence:
  `evidence/2026-09-15-privileged-cancellation-lease-regression.md`.
- MOP-060 authority-gate clarification: source revision `91806ae` adds a
  Broker-backed helper callback that reconstructs Request/Approval/Job
  authority and rejects disabled switches, Edge/key/principal/session
  revocation, cancelled or non-running Jobs, expired approvals, and command
  identity substitution. The combined helper/executor/dispatch suite passes
  26/26 and the latest physical non-overlapping regression passes 607/607.
  Evidence: `evidence/2026-09-15-privileged-authority-gate.md`.
- MOP-060 authority-polling clarification: source revision `2c3e01d` (building
  on `b9d038a`, `d717525`, `2660bdf`, `becea16`, and `1eea5cb`) adds an
  independent helper-to-Broker Unix socket with mandatory peer authentication
  on both directions, direction-separated HMAC domains, durable replay
  admission, and the Broker-backed Request/Approval/Job authority callback.
  The helper polls before dispatch, during execution, and before success;
  post-dispatch authority loss is retryable `UNKNOWN_OUTCOME`. Runtime startup
  rejects enabled adapters without this poller and enforces root-helper/
  non-root-Broker peer roles. Focused helper/authority tests
  pass 18/18, runtime/keyring tests pass 7/7, native startup assembly tests
  pass 8/8, and the latest physical non-overlapping regression passes 613/613.
  Evidence: `evidence/2026-09-15-privileged-authority-polling-ipc.md`.
- MOP-060 root-helper key-material clarification: source revision `e786002`
  adds `createPrivilegedHelperRuntimeFromKeyMaterial`, which does not accept
  or open `BrokerStore`. It loads protected local key material, checks its
  validity window, and requires the separately authenticated Broker authority
  poller whenever an adapter is enabled. The existing BrokerStore-backed
  activation factory remains a Broker-side compatibility path. Focused
  helper/runtime/keyring/authority tests pass 11/11 and the latest physical
  non-overlapping regression passes 614/614. Evidence:
  `evidence/2026-09-15-privileged-helper-key-material.md`.
- MOP-061 authority-socket clarification: source revision `ee2c934` binds the
  root-domain package plan and helper status readback to the Broker-owned
  `helperAuthoritySocketPath`. It rejects socket reuse and authority endpoints
  placed inside the root-owned helper package, and requires exact runtime
  readback of the three socket identities. Focused helper/package/status tests
  pass 31/31 and the latest physical non-overlapping regression passes
  614/614. Evidence:
  `evidence/2026-09-15-privileged-helper-package-authority-socket.md`.
- MOP-061 authority-socket ACL clarification: source revision `fe9d681` adds
  independent readback of the Broker-owned authority Unix socket. It requires
  the expected Broker UID/GID, owner-only permissions, socket type, and stable
  device/inode/mode/ownership across two reads; the endpoint remains outside
  the root-owned helper filesystem set. Focused package tests pass 14/14 and
  the latest physical non-overlapping regression passes 615/615. Evidence:
  `evidence/2026-09-15-privileged-helper-authority-socket-acl.md`.
- MOP-060 root-helper poller construction clarification: source revision
  `a79d813` removes injectable authority-poller selection from the
  no-`BrokerStore` root-helper factory. Enabled adapters must use a fixed
  authority socket and native Broker peer policy to construct the authenticated
  client; missing authority configuration fails closed. Focused runtime tests
  pass 5/5 and the latest physical non-overlapping regression passes 615/615.
  Evidence: `evidence/2026-09-15-privileged-helper-poller-construction.md`.
- MOP-060 runtime disposal clarification: source revision `2ce0945` (with
  failed-cleanup coverage in test revision `ccb248b`) makes authority-poller
  disposal idempotent across startup failure, failed cleanup, close-before-
  start, and ordinary close. A runtime whose separately authenticated poller
  has been disposed cannot restart with wiped key material. Focused runtime
  tests pass 6/6 and the latest physical
  non-overlapping regression passes 616/616; the existing Broker/Persistence
  process remained undisturbed. Evidence:
  `evidence/2026-09-15-privileged-helper-runtime-disposal.md`.
- MOP-060 root-helper Keychain ACL clarification: source revisions `4bc0308`,
  `666a978`, and `711f3e4` keep the BrokerStore-backed key loader bound to the
  Broker executable and require the no-`BrokerStore` root-helper loader to
  receive an explicit canonical helper executable path for Keychain-backed
  keys. The loader verifies non-secret ACL/protection metadata before loading
  key bytes, and missing or non-canonical binding fails with a stable error
  before Keychain access. Focused helper keyring/runtime tests pass 10/10;
  focused credential tests pass 14/14 with one explicit physical Keychain
  skip; the latest physical non-overlapping regression passes 617/617 and the
  existing Broker/Persistence process remained undisturbed.
  Evidence: `evidence/2026-09-15-root-helper-keychain-acl-binding.md`.
- MOP-060/061 signing-readiness clarification: source revisions `7f725bf` and
  `0c21edb` bind Keychain trusted executable ACL checks to the current owner
  and include UID/mode in the native before/after identity fence. A physical
  host probe on 2026-09-15 found zero available Developer ID signing
  identities; the rebuilt native adapter is strict ad-hoc/linker-signed with
  no TeamIdentifier. This is recorded as a release blocker rather than a
  policy relaxation. Evidence:
  `evidence/2026-09-15-keychain-trusted-executable-ownership.md` and
  `evidence/2026-09-15-production-signing-readiness.md`.
- `MOP-061` — `BLOCKED` — Added a non-executing root-domain helper package plan with native-only argv, exact code-signature identity, root-owned plist actions, protected helper-root/key/socket paths, Broker peer UID/GID binding, and exact upgrade/rollback/uninstall commands plus readback rejection for enabled capabilities. Helper startup now derives the Broker caller from the exact per-user `gui/<uid>/com.mac-operator.broker` LaunchAgent readback and binds PID/start-time identity before constructing the helper. A real macOS temporary bundle smoke test executes the fixed ad-hoc `codesign` verification command and reads back the exact helper identifier; the package also has a double-`lstat` root-owned preflight and a host-only, explicitly confirmed descriptor-relative plist apply/upgrade/rollback/uninstall primitive with identity-bound restoration. A real cross-process native IPC test now proves the bound Broker caller is accepted while a second spawned caller is dropped before parsing, and plist apply verifies the real current process UID before any filesystem access. A host-only dry-run execution contract and gated executor now bind exact service-revision preconditions, fixed command/file order, final readback, and operation-specific recovery steps; non-root callers fail before command or readback access. These do not prove Developer ID provenance, successful root-owned execution, or real root-domain readback. `blocked_by: MOP-003, MOP-081, ADR-0007`; `unblock_condition: runtime, IPC identity, package/signing, launch ownership, and credential-cleanup decisions are accepted`; `expected_evidence: Developer ID signature and provenance, install/upgrade/rollback, helper mismatch, uninstall, caller identity, caller-spoof, and real root-domain readback tests (VT-PRIV-01, VT-OPS-01)`.
- `MOP-062` — `BLOCKED` — Code-level service control now implements all five fixed contract actions (`start`, `stop`, `restart`, `enable`, `disable`), validates action preconditions, reads back service/enablement state, and preserves interrupted mutations as `UNKNOWN_OUTCOME` for Job reconciliation; focused helper/service/contract tests pass 51/51. Evidence: `evidence/2026-09-23-privileged-service-enable-disable.md`. Release remains blocked by `MOP-060, MOP-061`: the authenticated root helper and service allowlist are not released or installed, and production audit, rollback, and bypass evidence is still required. `unblock_condition: authenticated helper protocol and service allowlist are released and root-domain host acceptance passes`; `expected_evidence: allowlist, precondition, service-state readback, audit, rollback, and bypass tests (VT-PRIV-01)`.
- `MOP-063` — `BLOCKED` — Implement approved package installation with exact identity/version policy. `blocked_by: MOP-060, MOP-061`; `unblock_condition: authenticated helper, package source policy, and version allowlist are released`; `expected_evidence: package identity/version, source, approval, installed-version, rollback, and bypass tests (VT-PRIV-01)`.
- `MOP-064` — `BLOCKED` — Implement reboot/shutdown with explicit policy and verified audit intent. `blocked_by: MOP-060, MOP-061, MOP-082, MOP-083`; `unblock_condition: helper auth, privileged approval, durable audit intent, and handoff semantics are released`; `expected_evidence: accepted/scheduled handoff, policy denial, audit-intent, cancellation/reconciliation, and recovery tests (VT-PRIV-01, VT-AUD-01)`.

## P7 — Hardening and release

- `MOP-070` — `IN_PROGRESS` — Added deterministic bounded security-fuzz regression coverage in `packages/broker/src/security-fuzz.test.ts` for request/guest authentication mutations, replay IDs/nonces, strict extra-field and authority-shaped inputs, traversal/protected-zone paths, secret and prompt-injection-shaped content, output/resource budgets, canonical JSON rejection, deny-overrides-allow, and projected-scope expansion attempts. Commit `d0c96be` adds a 16-seed authority/job state-machine campaign covering independent switches, revocation, cancellation, terminal immutability, revision monotonicity, and restart reconciliation; the full physical-Darwin suite passes 527/527. Broader schema/property fuzzing, long-running campaigns, policy-downgrade exploration, kernel/resource-exhaustion evidence, and independent review remain open.
- `MOP-071` — `IN_PROGRESS` — Verify crash, restart, partial mutation, audit outage, credential rotation, and kill-switch recovery. Audit-anchor outage, stopped-service exact lock recovery, persisted Broker runtime fencing, core schema-shape checks, and startup-wide Request/Approval/Revocation/Kill-switch/Job ledger validation now have focused persistence/Darwin evidence; malformed persisted identities, lifecycle state, authority linkage, lease ownership, secret-shaped/oversized Job output, unknown core columns, and mixed local-process/guest recovery metadata are rejected before reconciliation or policy evaluation. Physical crashed-process/old-worker ownership, credential rotation, partial-mutation durability, and installed operator recovery remain open. Evidence: `evidence/2026-09-15-request-ledger-startup-integrity.md`, `evidence/2026-09-15-authority-ledger-startup-integrity.md`, `evidence/2026-09-15-job-ledger-startup-integrity.md`, `evidence/2026-09-15-job-output-integrity.md`, and `evidence/2026-09-15-core-schema-layout.md`.
- `MOP-072` — `IN_PROGRESS` — Added source-level launchd plist rendering, reviewed Edge/Broker LaunchAgent templates, signal-aware Broker/Edge service lifecycles, bounded startup readback, fixed packaged Broker and HTTPS Edge entrypoints with owner-only root-bound startup configuration, component-specific `buildMacOsEdgeInstallPlan`/`buildMacOsInstallPlan` boundaries and Edge/Broker readback composition, host-only install-plan executors requiring exact operation confirmation and existing-service preconditions, fixed bounded `codesign`/`launchctl` argv, exact previous-revision preconditions, rollback/uninstall actions, post-bootstrap identity validation, double-`lstat` owner/mode/symlink/device/inode checks, and temporary-root-tested descriptor-relative atomic plist install/upgrade/rollback/uninstall. Install-plan readback now rejects inherited/accessor/symbolic observations before identity or capability checks. Read-only launchd metadata parsing and an opt-in Darwin smoke of separate real Edge/Broker LaunchAgents now verify exact arguments, Edge TLS readiness, native/status socket ownership, HMAC Broker readback, PID identity, empty capabilities, and post-bootout absence. The Edge entrypoint has local listener readback and remote JWKS configuration, while the uninstall coordinator binds to the real owner-only Authority Control client with authenticated readback and exact Edge revocation. A real macOS temporary ad-hoc artifact smoke test executes the plan's fixed signature verification command. Developer ID signing/notarization, production artifact identity, unattended installer authorization, remote OAuth/JWKS, Keychain ACLs, production upgrade/rollback, observability, retention, and final operator runbooks remain. Evidence: `evidence/2026-09-15-install-readback-boundary.md`.
- `MOP-073` — `IN_PROGRESS` — A separate read-only adversarial code review identified one P1 native-module path race and two P2 authority/replay-durability gaps. Source-level mitigations and regressions now enforce protected module parent directories, cap helper command validity at an active Job lease and deny expired-lease authority, and reject process-local/unmarked replay guards for enabled privileged operations. Focused coverage passes 68/68 and the full suite passes 1,183/1,198 with 15 skips and 0 failures. This was not an external security audit; root-owned installed-path evidence, actual durable root-helper replay storage, Developer ID provenance, and production helper acceptance remain open. Evidence: `evidence/2026-09-23-privileged-helper-review-remediations.md`.
- `MOP-074` — `PLANNED` — Produce exact-revision release candidate and real-client/real-Mac evidence.

### Privileged helper status addendum (`2240870`, hardened in `86a99ca`)

`MOP-060`/`MOP-061` now include a helper-owned read-only status IPC slice. It
uses a separate HMAC domain, native peer authorization, durable replay
admission, fixed status/readback schemas, socket identity fencing, and active
helper-key authority checks. The status source is explicit and is not exposed
as an MCP tool; no privileged operation or root-domain service is enabled.
Verification: 398 tests (395 passed, 3 opt-in sandbox tests skipped),
typecheck, contract verification, audit, and diff checks pass. Evidence:
`evidence/2026-09-13-privileged-helper-status-ipc.md`.

`MOP-086` host-evidence addendum: source revision `a8d9007` passed the full
`MOPS_REAL_SANDBOX=1 npm test` run at 398/398 and the focused sandbox suite at
9/9 on the Mac mini host. This strengthens, but does not close, the sandbox
gate; real credential/Docker/persistence isolation, remount identity,
owned-group/post-snapshot process ownership, UDP, external allowlisted
networking, and production packaging remain open.

Latest MOP-086 exit-proof addendum: governed tasks now request a final native
descendant snapshot after child close and retain `UNKNOWN_OUTCOME` when the
observer is unavailable, truncated, replaced, or non-empty. The current full
real sandbox/Keychain regression is 475/476 with one explicit skip. This is an
observation guard only; post-snapshot detached descendants, remount identity,
credential-store isolation, and production task enablement remain open.

Latest Virtualization seam addendum: the disabled `VirtualizationTaskRunner`
now requires a digest-bound native guest attestation tied to the immutable
guest identity, resolved sandbox profile, external evidence reference,
guest-private filesystem, profile-bound network, unavailable host credentials,
and guest-owned process tree/policy. Commit `84da3e0` additionally defines a
versioned Ed25519 envelope with startup-trusted key validity/revocation and
freshness checks; a configured runner revalidates the signed claims before
dispatch and recovery. SDK presence, guest-less configuration validation, and
this structural/signature check still do not prove VM boot, entitlement,
credential isolation, or production enablement. Evidence:
`evidence/2026-09-15-virtualization-guest-attestation.md`.

Latest exit-event addendum: strict task proof now begins at child `exit`,
records process-group survival before stream `close`, and performs a second
native descendant sample after one bounded poll interval. A Darwin
fork-and-detach fixture that keeps the output pipe open remains
`UNKNOWN_OUTCOME`; focused process-supervisor tests pass 20/20 and the full
real sandbox/Keychain regression passes 477/478 with one explicit skip. This
closes the close-event reparenting race but not post-window descendants,
remount resistance, credential isolation, or production task enablement.
Evidence:
`evidence/2026-09-14-exit-observation-window.md`.

Latest restart-recovery addendum: when a persisted task root has exited and
its previously observed descendants are gone, the Broker no longer reports
`PROCESS_ABSENT`. A persisted snapshot is not a complete post-exit census, so
descendants created after the last observation could have escaped into another
process group; recovery now remains `UNKNOWN_OUTCOME` with no termination
claim. The Darwin regression and full real sandbox/Keychain run pass 21/21
focused process-supervisor tests and 478/479 tests with one explicit install
skip. Evidence:
`evidence/2026-09-14-restart-descendant-absence.md`.

Latest audit-outage addendum: a held owner-only audit-anchor lock now proves
the post-commit publication failure boundary. The audit append returns
retryable `AUDIT_UNAVAILABLE` after SQLite has committed, the same BrokerStore
freezes further writes, the sidecar remains at its previous tail, and the next
BrokerStore startup rejects the mismatch. The focused persistence suite passes
41/41. Evidence:
`evidence/2026-09-14-audit-anchor-publication-outage.md`.

Latest packaged-startup addendum: the compiled Broker service entrypoint now
requires the owner-controlled audit-anchor path and fixed Keychain
service/account/key-id configuration, loads the HMAC source through the
executable-bound ACL, and verifies the sidecar before readiness. The
service-startup suite passes 3/3. The real temporary LaunchAgent smoke with
`MOPS_REAL_INSTALL=1 MOPS_REAL_KEYCHAIN=1` passes 1/1 and cleans up the exact
temporary Keychain item and both labels. Production Developer ID provisioning,
persistent installation, cross-process locking, and external rollback-
resistant anchoring remain open. Evidence:
`evidence/2026-09-14-packaged-audit-anchor-startup.md`.

Latest audit-lock addendum: `AuditAnchorManager` now holds an owner-only
atomic sibling lock across sidecar read, validation, publication, and
directory `fsync`, then rechecks device/inode identity before release. A
pre-existing lock is never auto-reclaimed and fails closed for authenticated
operator recovery. The focused audit-anchor plus persistence suite passes
44/44. This closes the local sidecar race but leaves stale-lock recovery,
external immutable anchoring, production Keychain rotation, and Developer ID
installation open. Evidence:
`evidence/2026-09-14-audit-anchor-lock.md`.

Audit-lock recovery addendum: `recoverAuditAnchorLock` is now a host-only
stopped-service boundary. It requires the exact owner-only lock device/inode
from operator readback and uses the existing Darwin native descriptor-relative
`unlinkat` + parent `fsync` path with removal readback; startup never applies
age/PID-based cleanup. Focused recovery tests pass 3/3. This remains a
recovery primitive rather than external immutable anchoring or installed
operator authentication. Evidence:
`evidence/2026-09-14-audit-anchor-lock-recovery.md`.

Latest controller-secret-zone addendum: Broker-owned sandbox profiles now
deny `.codex` and `.openai` controller-state directories alongside SSH, cloud,
Docker, browser, Mail, Messages, and Keychain zones. The real
`MOPS_REAL_SANDBOX=1` sandbox/task-runner readback passes 21/21 and confirms
those surfaces are denied without opening contents. This strengthens the
credential-surface boundary but does not prove real credential-content
isolation or production `sandbox-exec` enablement. Evidence:
`evidence/2026-09-14-sandbox-controller-secret-zones.md`.

`MOP-061` signature addendum: source revision `46a3167` requires the exact
helper identifier, Developer ID TeamIdentifier, and CDHash in the root-domain
package plan and final codesign readback. Missing fields fail closed before
filesystem or launchd actions. Developer ID signing/notarization, installation,
live readback, and independent review remain blocked. Evidence:
`evidence/2026-09-13-helper-signature-gate.md`.

`MOP-061` observer addendum: source revision `3b24604` wires the authenticated
helper socket/key status client into the package observer and rejects a missing
runtime source. The integration test completes a real local signed status
exchange through the production-shaped observer. Root installation and live
launchd evidence remain blocked. Evidence:
`evidence/2026-09-13-helper-observer-ipc-integration.md`.

Helper/install-plan boundary addendum: source revision `3d9e326` passes the
focused 47-test package/runtime/install-plan suite on the physical macOS host.
The suite covers fixed package plans, signature/readback binding, socket and
native peer identity, exact revision preconditions, host confirmation,
non-root rejection, and recovery ordering. It does not prove Developer ID
provenance, protected production Keychain material, or root-domain lifecycle;
those gates remain blocked.

Approval persistence boundary addendum: source revision `28b26db` validates
persisted Approval rows before they influence intent admission, consumption,
status readback, or revocation. Single-use counters, timestamp/expiry order,
consumption and revocation pairing, bounded identity/target/digest fields, and
revision values fail closed as `AUDIT_UNAVAILABLE`; focused approval authority
and corruption tests pass 14/14. The non-overlapping package regression reports
563 tests total (557 passed, 6 explicitly skipped, 0 failed). Protected
production Keychain/cross-process storage, human approval UI, unattended
ownership, and ADR acceptance remain open.

Authority-row boundary addendum: source revision `e11127e` validates persisted
revocation and kill-switch rows before policy, Job cancellation, or capability
evaluation. Malformed query identities fail with `PRECONDITION_FAILED` and
corrupted rows fail closed as `AUDIT_UNAVAILABLE`; focused Authority Control
IPC, Policy, and corruption tests pass 15/15. Production Keychain
distribution, installed operator recovery, external rollback detection, and
ADR acceptance remain open.

Replay-row boundary addendum: source revision `100133e` scans all seven
Broker-owned replay ledgers after migration and rejects malformed identities,
nonce formats, timestamp ordering, or guest-ledger over-capacity as
`AUDIT_UNAVAILABLE` before runtime or admission decisions. Focused replay,
Approval, Authority Control, and Policy tests pass 12/12 in the replay-focused
slice; the non-overlapping package regression passes 572 total (566 passed, 6
explicitly skipped, 0 failed). Broader canonicalization, retention, protected
Keychain, installed recovery, and ADR acceptance remain open. Evidence:
`evidence/2026-09-15-replay-row-invariants.md`.

Configuration-row boundary addendum: source revision `7a34191` validates every
Policy/configuration history row and active singleton after migration, binds
active identities to matching history, and repeats those checks in identity
getters. Malformed revisions, digests, timestamps, Policy metadata, or
active/history mismatches fail closed as `AUDIT_UNAVAILABLE`; focused
configuration plus Policy/policy-signer tests pass 26/26 and the
non-overlapping package regression passes 579 total (573 passed, 6 explicitly
skipped, 0 failed). Production Keychain distribution, installed recovery,
external rollback detection, and ADR acceptance remain open. Evidence:
`evidence/2026-09-15-configuration-row-invariants.md`.

Restart-reconciliation clock addendum: source revision `5148a8b` rejects a
recovery timestamp earlier than a persisted Request received/updated time or
Job created/start/heartbeat time before any state transition. Focused Request,
Job, and runtime tests pass 9/9; the non-overlapping package regression passes
582 total (576 passed, 6 explicitly skipped, 0 failed). Crash ownership,
real clock/rollback behavior, production Keychain, installed recovery, and
ADR acceptance remain open. Evidence:
`evidence/2026-09-15-reconciliation-clock-order.md`.

The non-overlapping package regression after the authority-row change reports
565 tests total (559 passed, 6 explicitly skipped, 0 failed). The existing
`broker.test.js` and `persistence.test.js` processes were excluded because
they were already running, so this is bounded local evidence rather than a
fresh full-suite run. Evidence:
`evidence/2026-09-15-authority-row-invariants.md`.

Source revision `a1bd63c` additionally verifies that an already-created
key-manager server rejects status reads immediately after helper-key revocation;
the latest default suite is 400 tests with 397 passed and 3 sandbox tests
skipped.

Source revision `6d6087d` adds the bounded Broker-side client for already-signed
helper commands. It authenticates complete responses and maps transport loss
to retryable `UNKNOWN_OUTCOME`; no privileged adapter or root service is
enabled. Evidence: `evidence/2026-09-13-helper-command-client.md`.

The helper Job executor slice adds a disabled-by-default Broker Job executor above the
client. It renews the Job lease, enforces command-to-Job identity binding,
rechecks authority before/after dispatch, redacts validated helper evidence,
and persists conservative `UNKNOWN_OUTCOME` for unresolved execution. The
executor is not wired to an MCP tool, and helper installation/root launchd
remain blocked. Evidence: `evidence/2026-09-13-helper-job-executor.md`.

The Broker owns the seam through an optional `privilegedHelperExecutor`
dependency and `executePrivilegedHelperJob()`; the default constructor injects
the disabled implementation and performs no privileged dispatch.

The helper command boundary also persists a strict typed payload descriptor and
includes it in the signed envelope. Only Broker-owned service, package, and
power descriptors can cross the helper boundary; raw shell text, executable
paths, environments, credentials, and arbitrary maps remain unrepresentable.
Target, operation, secret-policy, and canonical digest checks run at Job
creation and command validation. This is still disabled and does not unblock
the privileged capability rows.

`MOP-017` process-tree identity addendum: ProcessSupervisor now treats a
changed start-time for an already tracked descendant PID as a target-swap
failure, stops descendant signalling, and preserves unresolved work as
`UNKNOWN`. The deterministic regression is covered; OS PID-reuse timing and
post-snapshot descendant escapes remain open. Evidence:
`evidence/2026-09-14-process-pid-reuse.md`.

## Immediate next steps

1. Close `MOP-080` through `MOP-083` before implementing authority-sensitive handlers.
2. Establish test IDs and automated matrix checks through `MOP-007` and `MOP-085`.
3. Execute `MOP-086` before implementing or enabling `mac_task_run`.
4. Decide `MOP-003` and create the runtime/package baseline.
5. Review the `KB_SYNC.md` writeback manifest before any upstream KB mutation.
6. Implement the local Broker vertical slice before selecting production remote transport.

The Virtualization guest bridge now has a disabled protocol-only seam in
`virtualization-guest-transport.ts`. It is implemented/tested as an
HMAC-authenticated, request/response-bound contract with bounded output and a
BrokerStore-backed replay guard that survives restart. It remains `PLANNED`
for production enablement until a native VM adapter, host/guest credential and
filesystem/network evidence, cancellation/readback proof, and signing are
available. Evidence: `evidence/2026-09-14-virtualization-guest-transport.md`.

Latest guest recovery addendum: commit `c2a7888` adds a separate
HMAC-authenticated status lookup bound to the original task request and a
Broker-owned authority callback. It provides a tested recovery protocol but
now persists the admitted request identity in schema version `7` and
reconciles restart-unknown guest Jobs only through a fresh, authority-checked
status lookup. Only a signed, verified terminal result can close the Job;
unavailable or uncertain status leaves it `UNKNOWN`. This still does not serve
status from a native guest, boot a VM, or enable `mac_task_run`; the capability
remains `PLANNED` for production.

## Definition of Done

A task is `DONE` only when implementation, focused verification, affected regression and security checks, real-Mac evidence where relevant, documentation updates, and final repository readback are complete. Code existence alone is insufficient.

## Related documents

See `EPIC.md`, `ROADMAP.md`, `PROGRESS.md`, `VERIFICATION.md`, and `docs/adr/README.md`.

Privileged-helper status request boundary addendum: commit `026a83f` now
requires plain-data status envelopes before classification, candidate recovery,
`Object.keys`, or field access. Accessor and inherited status fields fail closed
with stable `PRECONDITION_FAILED` behavior. Focused status-boundary tests pass
1/1 and the non-overlapping package regression passes 537 total (531 passed,
6 skipped). This is representation evidence only; Developer ID, root-domain,
production Keychain, real privileged adapter, crash-recovery, and helper
enablement gates remain open. Evidence:
`evidence/2026-09-15-helper-status-boundary.md`.

Helper status readback addendum: commit `e9d67e6` applies the same plain-data
check before readback key enumeration and helper-owned state access. Focused
status request/readback tests pass 2/2; the non-overlapping package regression
passes 538 total (532 passed, 6 skipped, 0 failed). This remains
representation evidence only and does not close helper provenance, root-domain
installation, production Keychain, real privileged adapters, crash recovery,
or enablement. Evidence:
`evidence/2026-09-15-helper-status-boundary.md`.

Broker status request boundary addendum: commit `240ee88` applies the shared
plain-data check before unsigned request key enumeration and field access.
Accessor and inherited request fields fail closed; the focused parser test
passes 1/1 and the non-overlapping package regression passes 538 total (532
passed, 6 skipped). This representation evidence does not close production
deployment, Keychain, remote transport, privileged operations, or capability
enablement. Evidence: `evidence/2026-09-15-broker-status-boundary.md`.

Status-array boundary addendum: commit `987cadc` requires dense bounded
capability arrays in Broker and privileged-helper status readbacks, rejecting
extra enumerable/accessor properties and sparse or symbolic shapes. Focused
status readback tests pass 2/2; the non-overlapping package regression passes
538 total (532 passed, 6 skipped). This remains representation evidence only;
production deployment, Keychain, remote transport, privileged operations, and
capability enablement remain open. Evidence:
`evidence/2026-09-15-status-array-boundary.md`.

Startup-config boundary addendum: commit `345b329` applies the shared
plain-data check before Broker startup configuration key enumeration, path
normalization, or authority checks. Accessor and inherited fixtures are
rejected; the focused startup-config test passes 1/1 and the non-overlapping
package regression passes 538 total (532 passed, 6 skipped). Developer ID,
installed lifecycle, Keychain, remote deployment, helper, and release gates
remain open. Evidence:
`evidence/2026-09-15-startup-config-boundary.md`.

Schema migration readback addendum: commit `7ce59c1` now reads back the exact
schema marker and ordered migration registry inside the migration transaction
before startup recovery. Marker, registry, and tampering tests pass 3/3; the
non-overlapping package regression passes 538 total (532 passed, 6 skipped).
Physical disk recovery, production backups, Keychain deployment, installed
recovery, and release acceptance remain open. Evidence:
`evidence/2026-09-15-schema-migration-readback.md`.

Runtime policy array-boundary addendum: commit `d1f96f2` requires dense bounded
plain arrays for principal scopes, target rules, filesystem roots, deny paths,
tool scopes, and capability families before authorization or discovery.
Focused hostile-array tests pass 2/2; the non-overlapping package regression
passes 539 total (533 passed, 6 skipped). ADR-0004, production signer/Keychain,
installed reload, and capability gates remain open. Evidence:
`evidence/2026-09-15-policy-array-boundary.md`.

Broker family-limit boundary addendum: commit `0a97e3f` requires a plain
data-only `maxActiveRequestsByFamily` object before default-limit merging;
inherited and accessor overrides fail closed. Focused constructor tests pass
2/2; the non-overlapping package regression passes 539 total (533 passed, 6
skipped, 0 failed). Process-wide/adapter quotas, kernel/disk limits,
production packaging, and capability gates remain open. Evidence:
`evidence/2026-09-15-broker-family-limit-boundary.md`.

Durable admission-limit boundary addendum: commit `999435d` applies the
plain-data check inside `BrokerStore.admitRequest` before reading global,
session, or capability-family limits. Focused persistence validation passes
1/1; the non-overlapping package regression remains 539 total (533 passed, 6
skipped, 0 failed). Kernel/process quotas, disk exhaustion, production
service evidence, and capability gates remain open. Evidence:
`evidence/2026-09-15-admission-limit-boundary.md`.

Active approval revalidation addendum: commit `b4cac00` rechecks consumed
mutation approvals during pre-dispatch, active control callbacks, and final
readback. Revocation or expiry cancels active work and prevents success
publication, leaving a started Job `unknown`. Focused Broker verification
passes 1/1; the non-overlapping package regression remains 539 total (533
passed, 6 skipped, 0 failed). Human approval UI/channel, protected Keychain,
unattended ownership, production evidence, and capability gates remain open.
Evidence: `evidence/2026-09-15-active-approval-revalidation.md`.

Edge configuration-shape addendum: commit `04fcffc` requires plain startup
records and dense bounded Host/Origin arrays before URL/path validation or
listener setup. Focused Edge tests pass 2/2; the non-overlapping package
regression passes 540 total (534 passed, 6 skipped, 0 failed). TLS/key
lifecycle, remote deployment, launchd installation, and capability gates
remain open. Evidence: `evidence/2026-09-15-edge-config-shape-boundary.md`.

Contract-registry boundary addendum: commit `fa0dc50` rejects non-data records
and unknown top-level contract fields before MCP construction. Focused registry
tests pass 2/2; the non-overlapping package regression passes 541 total (535
passed, 6 skipped, 0 failed). Handler completeness, signing provenance,
remote deployment, and capability gates remain open. Evidence:
`evidence/2026-09-15-contract-registry-boundary.md`.

MCP capability-readback addendum: commits `0b8c7e2` and `3f65dc8` enforce
plain response data, dense bounded capability arrays, governed fields, and
optional Broker `scopes`/`reason` metadata before tool registration. Focused
Edge tests pass 2/2; the non-overlapping package regression passes 542 total
(536 passed, 6 skipped, 0 failed). Broker handler completeness, remote
deployment, and capability gates remain open. Evidence:
`evidence/2026-09-15-mcp-capability-boundary.md`.

Principal-projection boundary addendum: commit `ce198e1` rejects non-data
identity metadata and accessor/sparse/symbolic scope arrays before governed
principal creation. Focused projection tests pass 3/3; the non-overlapping
package regression passes 543 total (537 passed, 6 skipped, 0 failed). OAuth
provider correctness, key rotation, remote deployment, and capability gates
remain open. Evidence:
`evidence/2026-09-15-principal-projection-boundary.md`.

Direct policy-input boundary addendum: commit `88d9179` validates dense known
scope arrays and canonical plain target records inside exported authorization
helpers before matching or grant lookup. Focused policy tests pass 2/2; the
non-overlapping package regression passes 544 total (538 passed, 6 skipped, 0
failed). Production signer/Keychain, installed reload, and capability gates
remain open. Evidence: `evidence/2026-09-15-policy-input-boundary.md`.

Scope-list boundary addendum: commit `cb704af` validates principal scope
arrays at request parsing and direct tool authorization. Duplicate, unknown,
sparse, and oversized lists fail with `AUTH_INVALID` before policy lookup;
focused policy/security-fuzz verification passes 15/15; the non-overlapping
package regression passes 545 total (539 passed, 6 skipped, 0 failed).
Production token issuance, cross-process identity packaging, and capability
gates remain open.
Evidence: `evidence/2026-09-15-scope-boundary.md`.

Target-grant boundary addendum: commit `d785eb0` requires an enabled principal
grant and in-grant scopes inside `authorizeTarget` before target-rule matching.
Disabled grants fail with `POLICY_DENIED`; out-of-grant scopes fail with
`SCOPE_DENIED`. Focused policy/security-fuzz verification passes 16/16; the
non-overlapping package regression passes 546 total (540 passed, 6 skipped, 0
failed). Production policy distribution and capability gates remain open.
Evidence: `evidence/2026-09-15-target-grant-boundary.md`.

Kill-switch isolation addendum: commit `6bf29d4` narrows the `mutations`
queued-Job reconciliation to an explicit mutation tool allowlist, preserving
read-only queued work while retaining the global all-capability stop. Build and
a temporary BrokerStore smoke pass; the non-overlapping package regression
remains 546 total (540 passed, 6 skipped, 0 failed). Process ownership,
physical resource limits, and production service evidence remain open.
Evidence: `evidence/2026-09-15-kill-switch-scope-isolation.md`.

Fail-closed kill-switch addendum: commit `fe6a187` preserves only a bounded
known-read-only tool set when `mutations` is disabled; unknown or future tools
are cancelled until explicitly classified. Build and a temporary BrokerStore
smoke pass; the non-overlapping package regression remains 546 total (540
passed, 6 skipped, 0 failed). Process ownership, physical resource limits, and
production service evidence remain open. Evidence:
`evidence/2026-09-15-kill-switch-fail-closed.md`.

BrokerStore Request state invariants are now enforced at the persistence
readback boundary (source revision `f607f41`). Stored request states must agree
with their result class, mutation approval and Job linkage, and lifecycle
timestamps must be monotonic; malformed rows fail closed as
`AUDIT_UNAVAILABLE`. Focused request corruption tests pass 3/3 and the
non-overlapping package regression passes 558 total (552 passed, 6 skipped, 0
failed). Disk exhaustion, production identity, and final ADR acceptance remain
open. Evidence: `evidence/2026-09-15-request-state-invariants.md`.

Audit-event readback invariants are now enforced at the persistence boundary
(source revision `ed22f71`). Audit sequence ordering, bounded identity/text
fields, event/decision enums, timestamp, hash shape, and strict evidence JSON
are validated before audit verification or caller readback. Focused audit-row
corruption tests pass 1/1 and the non-overlapping package regression passes 559
total (553 passed, 6 skipped, 0 failed). Evidence:
`evidence/2026-09-15-audit-row-invariants.md`.

Audit events are now validated before persistence as well as on readback
(source revision `3cc9c80`): malformed identity/text, event, decision,
timestamp, or evidence budgets fail closed before an SQLite row is written.
Focused audit write/read tests pass 2/2; the non-overlapping package
regression passes 560 total (554 passed, 6 skipped, 0 failed). Evidence:
`evidence/2026-09-15-audit-row-invariants.md`.

MOP-086 current-host readback was rerun at source revision `633f538`: the
physical Mac mini sandbox profile suite passes 16/16 with no skips. This is
fresh host evidence only; deprecated `sandbox-exec`, credential-content,
remount, crash/restart, Docker/persistence, process-tree, packaging, and
independent review gates remain open. Evidence:
`evidence/2026-09-15-real-sandbox-16-tests.md`.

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

Current root-helper transport addendum: the native transport/server seam is
implemented and the non-root physical gate is verified, while production
helper installation, root-owned immutable snapshot launch, live root-domain
readback, and public task scope remain unavailable. Evidence:
`evidence/2026-09-21-root-helper-snapshot-transport.md`.

Latest native probe addendum: the separately built helper now verifies a
probe-only bounded child path after HMAC authentication and digest-bound private
snapshot materialization. The child loads a fixed deny-default Seatbelt profile,
clears inherited environment state, directly executes a project-built native
self-test in the same PID/process group, bounds output and timeout handling,
and returns a versioned process result with observed termination. An independent
authority socket now authenticates native peer/PID identity, binds each poll to
the signed request digest, verifies HMAC responses, and maps a denied final poll
to an authenticated retryable `UNKNOWN_OUTCOME`. The cross-process probe passes
authenticated response proof, forged-proof rejection, snapshot materialization,
bounded child execution, authority polling, and authority-loss handling. This is
not production root-domain execution: the native production serve mode remains
`POLICY_DENIED`, the probe uses deprecated `sandbox_init` only as local
evidence, and protected root-owned installation, authority
polling/cancellation, recovery, signing, and public task enablement remain
open. Evidence:
`evidence/2026-09-22-root-helper-native-roundtrip.md`.
