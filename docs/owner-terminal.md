# Personal owner terminal (O1)

O1 is an explicit owner authorization profile for controlling a personal Mac through terminal and local CLIs. It adds `mac_terminal_exec` and `mac.terminal.exec` to G1. Existing profiles never acquire this scope automatically. The separate isolated `mac_task_run` tool retains its named-profile and isolation requirements.

## Execution contract

```json
{
  "command": "pwd; git --version; node --version",
  "cwd": "/Users/owner/project",
  "idempotency_key": "inspect-project-001",
  "timeout_ms": 30000
}
```

The Broker starts the immutable system `/bin/zsh -f -s` as the non-root owner, records process identity before delivering command input, and changes to the canonical requested directory. Commands support shell syntax, pipes, subprocesses and network access. The explicit environment includes the owner's HOME and a fixed Homebrew/system PATH; Broker credentials and ambient environment variables are not inherited. Local CLIs may use the owner's existing authentication files.

Command text is bounded to 32 KiB, delivered over stdin, and omitted from argv and audit records. Known literal credentials are rejected; bounded stdout and stderr are scanned and redacted before persistence. This is signature-based redaction, not a guarantee that arbitrary owner commands cannot disclose sensitive files. The owner shell has access to any state the owner account can access, including local application credentials and service configuration.

Each command has a durable Job and an exact single-use delegated approval bound to owner, tool, payload digest, policy revision and target `host:owner-terminal`. The delegated terminal issuer has its own key; the browser issuer remains attended. The two issuers use the existing versioned keyring and authenticated local approval channel. No browser approval dialog is required for each O1 command after the explicit local owner opt-in and OAuth consent.

Commands have a default 30-second timeout and a 120-second maximum. Output is limited to 128 KiB total and retained at no more than 64 KiB per stream. A nonzero program exit produces a recorded failed command with its exit code; observing the exit does not prove application-specific success. A command the Broker ended or failed (output limit, timeout, leftover processes) records no exit code (`null`) even if its shell exited 0. A command refused before the shell was spawned (missing `cwd`, no free process slot, revoked authority) returns that error and records a `failed` Job (`cancelled` if cancellation was requested) with the reason in `stderr`; retry it with a new idempotency key. A matching owner/idempotency key reuses the persisted result. Changed payloads conflict, and running or unresolved Jobs are never executed again automatically.

Authority revocation, job cancellation, shutdown and timeout terminate observed process groups and tracked descendants. Arbitrary owner programs can daemonize or intentionally persist outside observed process ownership; this mode makes no complete containment or rollback claim. Restart recovery uses recorded PID/start-time identities and never converts an unresolved Job into success. The MCP call is synchronous and noninteractive; password prompts and interactive terminal sessions require a separate PTY feature.

## Interactive sessions (`mac_terminal_session`)

`mac_terminal_session` adds a PTY-backed interactive shell to O1. It reuses the `mac.terminal.exec` scope, the `host:owner-terminal` target, the delegated terminal issuer and the same owner-account authority as `mac_terminal_exec`; it adds no scope. The tool is disabled in the default policy, and an O1 or V2 policy signed by an earlier release does not list it. A service running this build against such state fails its startup capability check, so run the re-signing upgrade below first.

Actions (one tool, exact per-action arguments):

- `start` — `cwd`, `idempotency_key`, optional `rows`, `cols`, `lifetime_ms` (default 300 s, max 600 s), `idle_timeout_ms` (default 120 s). Creates a durable Job, persists the shell's process identity, returns `session_id` and `job_id`, and keeps the start request open until the session ends. At most two sessions run at once.
- `write` — `session_id`, `data` (at most 4 KiB, no NUL, known literal credentials rejected). Control characters such as Ctrl-C (`\u0003`) are allowed. Every write is its own request with its own single-use delegated approval bound to the payload digest; a start approval never covers later input.
- `read` — `session_id`, `cursor`, optional `max_bytes` (at most 32 KiB), `wait_ms` (at most 5 s). Returns redacted output, `next_cursor`, and `dropped_bytes` when the 256 KiB ring buffer overwrote unread output. Cursors count bytes in the stable sanitized stream. A cursor inside a UTF-8 character or a page budget too small for the next complete character returns `PRECONDITION_FAILED`; retry with the last returned cursor and a larger budget.
- `stop` — hangs up the foreground terminal group and shell and waits for the session to end; if the shell ignores the hangup the Job is cancelled and the observed process tree drained. Repeated stops are idempotent while the session is retained. `mac_job_cancel` on the session Job does the same.

The session publishes its finished state only after the final Job is committed. Finished sessions retain their output and outcome for 60 seconds, then expire with `TARGET_NOT_FOUND`. Writes during stopping or after completion return structured `CONFLICT`; reads and repeated stops return the retained terminal outcome. Input backpressure means bytes were accepted and queued, not a write failure. Relay/stdin/output-consumer failures are isolated to their execution, and a disconnected IPC caller cannot crash the Broker. Startup failures are finalized rather than silently deleting the session. If the precise final state cannot be saved, for example because the Job lease expired while the Mac slept, the Job is saved as `unknown` with the diagnostic `PTY_OUTCOME_UNRECORDED` and the session finishes normally. If that also fails, operations return a structured error and eviction is withheld; shutdown reports that failure instead of erasing the uncommitted session. A session that has ended never keeps one of the two slots, even when its final state could not be saved.

A relay failure or orphan cleanup with a proven drained process tree is `failed`, never fabricated `completed`. Genuine missing process-tree proof still uses `unknown`, retains ownership for recovery, and records `PTY_TERMINATION_UNOBSERVED` (or `PTY_START_UNRESOLVED`) in the Job diagnostic. Broker/OS interruption can still produce restart-reconciled `unknown` with `cancel_reason=BROKER_RESTART`; this is an uncertainty boundary rather than evidence of successful execution. See the [PTY reliability evidence](../evidence/2026-10-03-pty-lifecycle-reliability.md) for the reproduced connection crash, Claude checks, stress test and remaining limits.

Limits and behaviour: sessions are in memory and bound to the starting principal; another principal receives not-found. Revocation, Job cancellation, idle timeout, the absolute lifetime and Broker shutdown terminate the observed process tree. A Broker restart never resumes a session. The Job uses the generic terminal-Job process-identity recovery (the tool is covered by those queries), but no session-specific restart test exists yet. The session lifetime is also capped by the OAuth token: the start approval and the request authority end at the principal's expiry, which cancels the session. Output is never persisted. The PTY is created by `/usr/bin/python3`, a root-owned system executable, so no native Node dependency is added. The same disclaimers as one-shot O1 apply: no isolation, no rollback, daemonized descendants can escape observation.

Output is sanitized before it enters the ring, so page sizes and process chunk boundaries cannot split a known credential around the redactor. Incomplete words, credential labels and paths are withheld until their boundary is known; ordinary completed words and prompts stream immediately. Private-key bodies are suppressed through their footer, including unfinished bodies at exit. An unfinished record exceeding 64 KiB is replaced with a redaction marker and its continuation is discarded through the next line break. This bounds memory and prevents oversized credential fragments from becoming visible, at the cost of omitting very long terminal records. Remaining ordinary text is flushed when execution ends. Redaction still recognizes known signatures rather than all arbitrary sensitive output.

### Enabling sessions on an existing O1 or V2 installation

1. Stop the personal supervisor and keep a complete protected copy of its state and the previous release (do not copy a live SQLite file).
2. Using the new release, run against the stopped state:

   ```sh
   node packages/auth/dist/personal-service.js terminal-sessions /absolute/protected/state SOURCE_REVISION --enable
   ```

3. The command accepts only an O1 or V2 state whose enabled tool set is exactly the previous signed set, and refuses anything else without changing state. It signs one new policy revision that appends `mac_terminal_session` and nothing else, so scopes, targets, grants, approval keys and OAuth consent are unchanged: existing OAuth grants keep working and **no reconnect is needed**. It then verifies the full O1 or V2 policy, rebinds `edge-service.json` to the new release and policy version, updates `broker-policy-input.json`, moves retained browser grants to the new policy version, and writes intent and completion audit records. Re-running it is a no-op.
4. Start the new release against the upgraded state. Roll back by stopping it and restoring the complete previous release/state pair; an interrupted upgrade fails startup validation, so keep the backup until readback succeeds.

`owner-terminal` still only upgrades G1 to O1; for an O1 state that predates this tool it refuses and the error points to `terminal-sessions`.

## Permissions and disablement

O1 runs with the owner's existing macOS permissions. Administrator authentication, Accessibility, Automation, Screen Recording, Full Disk Access and other macOS controls remain OS-owned. Commands can launch applications, manipulate owner files, invoke CLIs and use networks or persistence allowed to that account. Structured-tool path restrictions and destructive/privileged kill switches do not constrain shell command contents. Revoke `mac.terminal.exec`, disable `mac_terminal_exec`, revoke the OAuth grant, or use the global/mutation/process/network kill switches to remove this execution authority.

## Installation and upgrade

For a fresh personal installation, pass `--grant-profile o1` to the existing Auth `init` command, then provision the personal service normally. O1 startup verifies the exact owner policy and delegated issuer boundary.

For an existing G1 installation:

1. Stop the personal supervisor and preserve a complete protected copy of its state and previous release. Do not copy live SQLite state during writes.
2. Use the verified O1 release against a protected offline copy of the state:

   ```sh
   node packages/auth/dist/personal-service.js owner-terminal /absolute/protected/state SOURCE_REVISION --enable
   ```

3. This preserves owner identity, TLS material, registered OAuth clients and browser grants; it increments signed policy and approval-key revisions, rebases fixed socket/key/TLS paths to the selected state directory, migrates retained browser consent to the new policy revision, and adds the terminal issuer.
4. Start the new release against the upgraded state and reconnect the MCP client to consent to the new scope. Existing grants retain their original scopes.

The offline upgrade changes several files and database activation identities; an interrupted upgrade fails startup validation. Preserve the original state until readback succeeds. Roll back by stopping the new supervisor and selecting the complete previous release/state pair, rather than decreasing a policy revision in the upgraded database.

## Verification

`owner-terminal.test.ts` exercises real shell/CLI execution, pipelines, file writes, environment isolation, refusal before command delivery when ownership audit fails, nonzero exits, timeout termination, denied scope/delegation, durable audits, idempotent replay, exact capability discovery and durable session-revocation cancellation. Personal service tests verify G1/O1 policy provisioning, issuer separation, offline G1 upgrade and browser-grant retention. The public verifier supports `--owner-terminal` for an OAuth-backed terminal smoke test and ordinary read regression checks. Its active-revocation check requires both a `CANCELLED` response and a persisted cancelled Job with cleared process ownership. The October 1 live rollout passed; see [verification evidence](../evidence/2026-10-01-owner-terminal-control.md).
