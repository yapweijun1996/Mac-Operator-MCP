import { Worker } from "node:worker_threads";
import { BrokerError, ERROR_CLASSES, type ErrorClass } from "@mac-operator/contracts";
import { isPlainDataRecord } from "./plain-record.js";

export type WorkerResult<T> =
  | { ok: true; value: T }
  | { ok: false; errorClass: ErrorClass; message: string };

export type WorkerFactory<TCommand> = (command: TCommand) => Worker;

export interface WorkerPreMutationGate {
  gate: SharedArrayBuffer;
  beforeMutation: () => void;
  /**
   * The worker undoes its own earlier mutations when the gate denies the next one. Once it has mutated something it is
   * therefore stopped through the gate and gets a short time to finish, instead of being terminated half way.
   */
  undoesOnDenial?: boolean;
}

const DEFAULT_UNDO_GRACE_MS = 5_000;
/** A terminated worker normally exits within milliseconds; after this it is blocked inside a system call. */
const STUCK_AFTER_MS = 2_000;
/** Stuck workers that no longer count against the concurrency limit. Each one costs a thread and some memory. */
const MAX_STUCK_WORKERS = 16;

export class BoundedWorkerExecutor<TCommand, TResult> {
  private activeWorkers = 0;
  /** Terminated read-only workers that are blocked in the kernel. They can change nothing, so others may take their place. */
  private readonly stuckWorkers = new Set<Worker>();
  /** Each active worker with the action that stops it at shutdown. */
  private readonly workers = new Map<Worker, () => Promise<void>>();
  private closing = false;
  private closePromise: Promise<void> | undefined;

  constructor(
    private readonly workerFactory: WorkerFactory<TCommand>,
    private readonly maxConcurrent: number,
    private readonly undoGraceMs = DEFAULT_UNDO_GRACE_MS,
    private readonly stuckAfterMs = STUCK_AFTER_MS
  ) {
    if (!Number.isSafeInteger(maxConcurrent) || maxConcurrent < 1 || maxConcurrent > 64) {
      throw new Error("Worker concurrency limit must be between 1 and 64");
    }
  }

  run(command: TCommand, timeoutMs: number, shouldCancel: () => boolean, preMutation?: WorkerPreMutationGate): Promise<TResult> {
    if (this.closing) {
      return Promise.reject(new BrokerError("CANCELLED", "Worker executor is shutting down"));
    }
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600_000) {
      return Promise.reject(new BrokerError("PRECONDITION_FAILED", "Worker timeout is outside the supported range"));
    }
    if (this.cancelled(shouldCancel)) {
      return Promise.reject(new BrokerError("CANCELLED", "Work authority was revoked before execution"));
    }
    if (this.activeWorkers >= this.maxConcurrent) {
      if (this.stuck()) {
        return Promise.reject(new BrokerError("CONFLICT", "Too many earlier requests never finished. Retrying now does not help: " +
          "this works again when they finish or after the service restarts", false));
      }
      return Promise.reject(new BrokerError("CONFLICT", "Worker capacity is exhausted", true));
    }

    let worker: Worker;
    try {
      worker = this.workerFactory(command);
    } catch {
      return Promise.reject(new BrokerError("EXECUTION_FAILED", "Worker could not be started"));
    }
    this.activeWorkers += 1;
    return new Promise<TResult>((resolve, reject) => {
      let settled = false;
      let released = false;
      let mutated = false;
      let stopError: BrokerError | undefined;
      let undoTimer: NodeJS.Timeout | undefined;
      const release = () => {
        if (!released) {
          released = true;
          if (!this.stuckWorkers.delete(worker)) this.activeWorkers -= 1;
          this.workers.delete(worker);
        }
      };
      const finish = (error?: BrokerError, value?: TResult) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        clearInterval(cancellationPoll);
        clearTimeout(undoTimer);
        if (error) reject(error);
        else resolve(value as TResult);
      };
      const terminate = () => {
        void worker.terminate().catch(() => undefined);
        if (preMutation !== undefined) return;
        const replace = () => {
          if (released) return;
          if (this.stuck()) { setTimeout(replace, this.stuckAfterMs).unref(); return; }
          this.stuckWorkers.add(worker);
          this.workers.delete(worker);
          this.activeWorkers -= 1;
          console.warn(`WORKER_STUCK: a read-only worker did not stop within ${this.stuckAfterMs} ms; ${this.stuckWorkers.size} of ${MAX_STUCK_WORKERS} are stuck`);
        };
        setTimeout(replace, this.stuckAfterMs).unref();
      };
      const mustUndo = () => mutated && preMutation?.undoesOnDenial === true;
      const stop = (error: BrokerError) => {
        if (settled || stopError !== undefined) return;
        if (!mustUndo()) {
          finish(error);
          terminate();
          return;
        }
        // Every later gate request is denied from here on, which makes the worker undo its changes and report.
        stopError = error;
        clearTimeout(timeout);
        clearInterval(cancellationPoll);
        undoTimer = setTimeout(() => {
          finish(new BrokerError("UNKNOWN_OUTCOME", "Work was stopped before its changes could be undone; some target files may still be changed", true));
          terminate();
        }, this.undoGraceMs);
      };
      const timeout = setTimeout(() => stop(new BrokerError("TIMEOUT", "Worker execution exceeded its deadline", true)), timeoutMs);
      const cancellationPoll = setInterval(() => {
        if (this.cancelled(shouldCancel)) stop(new BrokerError("CANCELLED", "Active work authority was revoked"));
      }, 25);
      timeout.unref();
      cancellationPoll.unref();

      worker.on("message", (message: unknown) => {
        if (settled) return;
        if (isPreMutationRequest(message)) {
          if (preMutation === undefined) {
            finish(new BrokerError("EXECUTION_FAILED", "Worker requested an unavailable mutation authority gate"));
            terminate();
            return;
          }
          if (stopError === undefined) {
            try {
              preMutation.beforeMutation();
              mutated = true;
              releasePreMutationAuthority(preMutation.gate, true);
              return;
            } catch (error) {
              stop(error instanceof BrokerError ? error : new BrokerError("CANCELLED", "Pre-mutation authority was revoked"));
            }
          }
          releasePreMutationAuthority(preMutation.gate, false);
          return;
        }
        if (!isWorkerResult<TResult>(message)) {
          finish(new BrokerError("EXECUTION_FAILED", "Worker returned a malformed result"));
          terminate();
          return;
        }
        if (!message.ok) {
          // After a stop, the reason for the stop matters more than the denial the worker saw, unless files are left changed.
          finish(stopError !== undefined && message.errorClass !== "UNKNOWN_OUTCOME" ? stopError
            : new BrokerError(message.errorClass, message.message));
          return;
        }
        finish(undefined, message.value);
      });
      const lost = (message: string) => mustUndo()
        ? new BrokerError("UNKNOWN_OUTCOME", "Worker ended while it was changing files; some target files may still be changed", true)
        : new BrokerError("EXECUTION_FAILED", message);
      const exited = new Promise<void>((resolveExit) => { worker.once("exit", () => resolveExit()); });
      this.workers.set(worker, async () => {
        if (mustUndo() && !settled) stop(new BrokerError("CANCELLED", "Worker executor is shutting down"));
        else await worker.terminate();
        await exited;
      });
      worker.once("error", () => finish(lost("Worker execution failed")));
      worker.once("exit", (code) => {
        release();
        if (!settled) finish(lost(`Worker exited before returning a result (${code})`));
      });
    });
  }

  activeCount(): number {
    return this.activeWorkers;
  }

  /** As many workers are stuck as may be replaced, so the next stuck ones use up the capacity until a restart. */
  stuck(): boolean {
    return this.stuckWorkers.size >= MAX_STUCK_WORKERS;
  }

  /**
   * Stop accepting work and terminate every worker still owned by this
   * executor; one that must undo its changes first gets a bounded time. The
   * promise resolves only after each Worker has exited, except read-only ones
   * already known to be stuck; capacity is released
   * from the Worker `exit` event, so callers can safely close persistence after
   * this boundary.
   */
  close(): Promise<void> {
    if (this.closePromise !== undefined) return this.closePromise;
    this.closing = true;
    this.closePromise = Promise.all([...this.workers.values()].map(async (stopWorker) => {
      try { await stopWorker(); }
      catch { /* the exit handler still owns capacity release */ }
    })).then(() => undefined);
    return this.closePromise;
  }

  private cancelled(check: () => boolean): boolean {
    try { return check(); }
    catch { return true; }
  }
}

function isPreMutationRequest(value: unknown): boolean {
  return isPlainDataRecord(value) && value.type === "pre_mutation" && Object.keys(value).length === 1;
}

function releasePreMutationAuthority(gate: SharedArrayBuffer, allowed: boolean): void {
  const state = new Int32Array(gate);
  Atomics.store(state, 0, allowed ? 1 : 2);
  Atomics.notify(state, 0);
}

function isWorkerResult<T>(value: unknown): value is WorkerResult<T> {
  if (!isPlainDataRecord(value)) return false;
  const record = value;
  if (record.ok === true) return hasExactKeys(record, ["ok", "value"]);
  return record.ok === false && hasExactKeys(record, ["ok", "errorClass", "message"]) && typeof record.errorClass === "string" &&
    ERROR_CLASSES.includes(record.errorClass as ErrorClass) && typeof record.message === "string" &&
    record.message.length >= 1 && record.message.length <= 512;
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const expectedSet = new Set(expected);
  const keys = Object.keys(value);
  return keys.length === expectedSet.size && keys.every((key) => expectedSet.has(key));
}
