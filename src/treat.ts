/**
 * Admits and runs signed treatment steps, one at a time.
 *
 * Each remedy has a deadline (Config.remedyTimeoutMs). JavaScript can't stop
 * a running function: at its deadline the remedy's AbortSignal fires and the
 * step is reported FAILED with an undo_ref; if the remedy still completes,
 * its undo is kept under that ref (or rolled back here at once when that
 * result was undelivered, unless another step applied after it started). An
 * apply that overran counts as a change whatever comes of it (what it did
 * may stay), so no older step is rolled back here over it; once it fails or
 * gives up at its AbortSignal it is no longer awaited. At
 * most `maxOverrunning` remedies may still be running past their deadline;
 * while that many are, further remedies fail without starting. A remedy's
 * `validate` runs within the same deadline. The kill switch has no lock to
 * wait for, so it can be set while a step runs. An undo is used up when its
 * rollback starts.
 *
 * Undo values are bounded: at most MAX_UNDO are kept, each for at most
 * UNDO_TTL_MS. Past either bound the oldest is forgotten, and a rollback of a
 * forgotten ref is refused (`invalid_params`, as for any unknown undo_ref).
 *
 * Refusals are logged sampled: the first, then every 100th, with the count.
 * After MAX_BAD_SIGNATURES steps in a minute refused for a bad signature, or
 * with a valid one but for another patient, expired or replayed, further
 * steps are refused `rate_limited` without checking their signature until
 * the minute has passed.
 *
 * A step applied whose result never reached the healer (see
 * undeliveredMany) is rolled back here, when its remedy can be undone and
 * the kill switch is off: without the undo_ref the healer can't roll it back.
 */

import { randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";
import { create } from "@bufbuild/protobuf";
import * as adm from "./admission.js";
import {
  Action,
  Outcome,
  TreatmentResultSchema,
  type SignedEnvelope,
  type TreatmentResult,
  type TreatmentStep,
} from "./gen/heals/v1/probe_pb.js";
import { describe, quoted } from "./text.js";
import { defaultLogger, Reversibility, type Logger, type Params, type Remedy, type RemedyContext } from "./types.js";

/** The most undo values kept; the oldest is forgotten first. */
export const MAX_UNDO = 1000;
/** How long an undo value is kept, in milliseconds. */
export const UNDO_TTL_MS = 24 * 3600 * 1000;
/** How long a spent nonce is kept, in milliseconds (monotonic): past the
 * longest a step may be valid, and the skew either side of it. */
export const NONCE_KEPT_MS = Number((adm.MAX_LIFETIME_NS + 2n * adm.SKEW_NS) / 1_000_000n);
/** Bad signatures in a minute past which steps are refused unchecked. */
export const MAX_BAD_SIGNATURES = 10;

const COSTLY: ReadonlySet<adm.Reason> = new Set<adm.Reason>([
  adm.Reason.BAD_SIGNATURE,
  adm.Reason.PATIENT_MISMATCH,
  adm.Reason.EXPIRED,
  adm.Reason.REPLAY,
]);

const OVERRAN = "overran deadline";
const DEADLINE = "deadline exceeded";

/** A remedy never started: nothing ran. */
class StartError extends Error {}

interface Undo {
  remedy: string;
  undo: unknown;
  at: number; // when it was kept, monotonic ms
  seq: number; // the order of the changes: highest is newest
}

interface Late {
  start: number; // its own seq, taken as it overran
  undelivered: boolean; // its result never went out: undone as it lands
}

export interface ExecutorOptions {
  patient: string;
  keys: ReadonlyMap<string, adm.PinnedKey>;
  remedies: ReadonlyMap<string, Remedy<any>>;
  killSwitch?: boolean;
  perMinute?: number;
  timeoutMs?: number;
  allowed?: readonly string[];
  /** Wall clock, nanoseconds since the epoch. */
  now?: () => bigint;
  /** Monotonic clock, milliseconds. */
  monotonic?: () => number;
  maxOverrunning?: number;
  maxUndo?: number;
  undoTtlMs?: number;
  logger?: Logger;
}

const wallNs = (): bigint => BigInt(Date.now()) * 1_000_000n;

/** The probe's side of treatments: admission, then the remedy with a deadline. */
export class Executor {
  private readonly patient: string;
  private readonly keys: ReadonlyMap<string, adm.PinnedKey>;
  private readonly remedies: ReadonlyMap<string, Remedy<any>>;
  private kill: boolean;
  private readonly perMinute: number;
  private readonly timeoutMs: number;
  private readonly allowed: readonly string[];
  private readonly now: () => bigint;
  private readonly monotonic: () => number;
  private readonly maxOverrunning: number;
  private readonly maxUndo: number;
  private readonly undoTtlMs: number;
  private readonly log: Logger;

  private chain: Promise<unknown> = Promise.resolve();
  private nonces = new Map<string, { seen: number; expires: bigint }>();
  private forgottenUntil: bigint | undefined;
  private readonly started: number;
  private recent: number[] = [];
  private bad: number[] = [];
  private refused = 0;
  private undo = new Map<string, Undo>();
  private seq = 0;
  private late = new Map<string, Late>();
  private running = 0;

  constructor(o: ExecutorOptions) {
    this.patient = o.patient;
    this.keys = o.keys;
    this.remedies = o.remedies;
    this.kill = o.killSwitch ?? false;
    // 0 refuses every step (rate_limited): an owner's choice, not a default.
    this.perMinute = Math.max(o.perMinute ?? 6, 0);
    this.timeoutMs = (o.timeoutMs ?? 0) > 0 ? o.timeoutMs! : 10_000;
    this.allowed = o.allowed ?? adm.DEFAULT_ALLOWED;
    this.now = o.now ?? wallNs;
    this.monotonic = o.monotonic ?? (() => performance.now());
    this.maxOverrunning = (o.maxOverrunning ?? 0) > 0 ? o.maxOverrunning! : 4;
    this.maxUndo = (o.maxUndo ?? 0) > 0 ? o.maxUndo! : MAX_UNDO;
    this.undoTtlMs = (o.undoTtlMs ?? 0) > 0 ? o.undoTtlMs! : UNDO_TTL_MS;
    this.log = o.logger ?? defaultLogger;
    this.started = this.monotonic();
  }

  setKillSwitch(on: boolean): void {
    this.kill = on;
  }

  /** Undo values kept (for tests and status). */
  get kept(): number {
    return this.undo.size;
  }

  /** Runs fn when every step before it has finished: steps run one at a time. */
  private locked<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn);
    this.chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**
   * Admits and runs one step that arrived on the link session `session`
   * (Welcome's; a step issued for any other session is a replay). Always
   * answers with a result. `live` says whether that session still is: a step
   * still queued when its session ends is refused as a replay, without
   * running.
   */
  handle(envelope: SignedEnvelope, session: string, live: () => boolean = () => true): Promise<TreatmentResult> {
    return this.locked(() => this.handleLocked(envelope, session, live));
  }

  private async handleLocked(
    envelope: SignedEnvelope,
    session: string,
    live: () => boolean,
  ): Promise<TreatmentResult> {
    if (!live()) {
      return this.refuse(envelope, undefined, adm.Reason.REPLAY, "its session ended");
    }
    const now = this.now();
    const mono = this.monotonic();
    this.prune(mono);
    // A flood of bad signatures is refused without checking each one.
    if (this.bad.length >= MAX_BAD_SIGNATURES) {
      return this.refuse(envelope, undefined, adm.Reason.RATE_LIMITED, "too many bad signatures");
    }
    let params: Params = {};
    const { step, reason } = await adm.admit(envelope, {
      keys: this.keys,
      patient: this.patient,
      now,
      seenNonce: (n) => this.nonces.has(hex(n)),
      registered: (name) => this.remedies.has(name),
      killSwitch: this.kill,
      withinLimits: () => this.recent.length < this.perMinute,
      validate: async (s) => {
        params = s.params ?? {};
        await this.validate(s, params);
        return true;
      },
      allowedAlgorithms: this.allowed,
      storeStartedAt: now - BigInt(Math.round((mono - this.started) * 1e6)),
      sessionId: session,
      ...(this.forgottenUntil === undefined ? {} : { forgottenUntil: this.forgottenUntil }),
    });
    // A step refused past the session check spends its nonce as well: sent
    // again later in the session, it is a replay, not a second chance.
    if (step !== undefined && adm.spendsNonce(step, reason)) {
      this.nonces.set(hex(step.nonce), { seen: mono, expires: adm.timestampNs(step.expiresAt) ?? 0n });
    }
    if (reason !== undefined || step === undefined) {
      const why = reason ?? adm.Reason.BAD_SIGNATURE;
      if (COSTLY.has(why)) {
        this.bad.push(mono);
      } else if (why === adm.Reason.INVALID_PARAMS) {
        // Validation may run the remedy's own validate: it counts as a step,
        // so refused ones can't repeat it without limit.
        this.recent.push(mono);
      }
      return this.refuse(envelope, step, why);
    }
    this.recent.push(mono);
    // Validation may have taken a while: the switch is read again right
    // before the remedy (or rollback) runs.
    if (this.kill) {
      return this.refuse(envelope, step, adm.Reason.KILL_SWITCH);
    }
    if (!live()) {
      return this.refuse(envelope, step, adm.Reason.REPLAY, "its session ended");
    }
    let result: TreatmentResult;
    try {
      result = await this.run(step, params);
    } catch (err) {
      result = create(TreatmentResultSchema, {
        treatmentId: step.treatmentId,
        stepIndex: step.stepIndex,
        outcome: Outcome.FAILED,
        detail: describe(err),
      });
    }
    this.log.info(
      `heals: treatment ${quoted(step.treatmentId)} step ${step.stepIndex} ${Action[step.action]} ` +
        `${quoted(step.remedy)}: ${Outcome[result.outcome]}`,
    );
    return result;
  }

  private refuse(
    envelope: SignedEnvelope,
    step: TreatmentStep | undefined,
    reason: adm.Reason,
    why = "",
  ): TreatmentResult {
    this.refused++;
    if (this.refused === 1 || this.refused % 100 === 0) {
      this.log.warn(`heals: treatment refused: ${reason}${why ? ` (${why})` : ""} (${this.refused} refused so far)`);
    }
    return rejected(envelope, step, reason);
  }

  /**
   * Results that never reached the healer (those a session left behind),
   * rolled back newest apply first: each undo restores the state its apply
   * found, so undoing an older step first would let a newer undo bring its
   * effect back. One is not rolled back (it is logged) once a step from
   * outside the batch has applied after it, or one that started after it
   * overran and may still complete, or the healer has rolled back another
   * step since; nor is one older than a step of the batch that wasn't rolled
   * back.
   */
  undeliveredMany(results: readonly TreatmentResult[]): Promise<void> {
    const refs = results.filter((r) => r.outcome === Outcome.APPLIED && r.undoRef).map((r) => r.undoRef);
    const overran = results.filter((r) => r.outcome === Outcome.FAILED && r.undoRef).map((r) => r.undoRef);
    if (refs.length === 0 && overran.length === 0) {
      return Promise.resolve();
    }
    return this.locked(async () => {
      for (const ref of overran) {
        const late = this.late.get(ref);
        if (late !== undefined) {
          late.undelivered = true;
          this.log.warn(`heals: undelivered step overran; rolled back if it completes: ${ref}`);
        } else if (this.undo.has(ref)) {
          refs.push(ref); // it completed meanwhile
        }
      }
      refs.sort((a, b) => (this.undo.get(b)?.seq ?? 0) - (this.undo.get(a)?.seq ?? 0));
      const ours = new Set(refs.flatMap((r) => (this.undo.has(r) ? [this.undo.get(r)!.seq] : [])));
      let stays = false;
      for (const ref of refs) {
        const kept = this.undo.get(ref);
        if (stays) {
          this.log.warn(`heals: undo_ref ${ref} not rolled back here: a newer one stays applied`);
        } else if (kept !== undefined && this.newerApply(kept.seq, ours)) {
          this.log.warn(
            `heals: undo_ref ${ref} not rolled back here: a newer step has applied or been rolled back since`,
          );
          stays = true;
        } else if (kept !== undefined && [...this.late.values()].some((l) => l.start >= kept.seq)) {
          this.log.warn(`heals: undo_ref ${ref} not rolled back here: a newer step that overran may still complete`);
          stays = true;
        } else {
          stays = !(await this.rollBackHere(ref));
        }
      }
    });
  }

  private newerApply(seq: number, ours: ReadonlySet<number>): boolean {
    let mine = 0;
    for (const s of ours) if (s > seq) mine++;
    return this.seq - seq > mine;
  }

  /** The local rollback of an undelivered step; whether it rolled back. Under the lock. */
  private async rollBackHere(ref: string): Promise<boolean> {
    const kept = this.undo.get(ref);
    const remedy = kept ? this.remedies.get(kept.remedy) : undefined;
    if (kept === undefined || remedy === undefined || remedy.rollback === undefined) {
      this.log.warn(`heals: undo_ref ${ref} can't be rolled back here`);
      return false;
    }
    if (remedy.reversibility === Reversibility.FORWARD_ONLY) {
      this.log.warn(`heals: undo_ref ${ref} is forward only; not rolled back`);
      return false;
    }
    if (this.kill) {
      this.log.warn(`heals: undo_ref ${ref} not rolled back: kill switch on`);
      return false;
    }
    const rollback = remedy.rollback;
    this.undo.delete(ref);
    let err: string | undefined;
    try {
      ({ err } = await this.deadline((ctx) => rollback(kept.undo, ctx)));
    } catch (failed) {
      this.undo.set(ref, kept);
      err = failed instanceof Error ? failed.message : String(failed);
    }
    if (err === undefined) {
      this.log.warn(`heals: undo_ref ${ref} rolled back locally`);
      return true;
    }
    this.log.warn(`heals: undo_ref ${ref}: local rollback failed: ${quoted(err)}`);
    return false;
  }

  private async validate(step: TreatmentStep, params: Params): Promise<void> {
    const remedy = this.remedies.get(step.remedy)!;
    if (step.action === Action.APPLY) {
      const check = remedy.validate;
      if (check !== undefined) {
        let err: string | undefined;
        try {
          ({ err } = await this.deadline((ctx) => check(params, ctx)));
        } catch (failed) {
          err = failed instanceof Error ? failed.message : String(failed);
        }
        if (err !== undefined) {
          throw new Error(err);
        }
      }
      return;
    }
    if (step.action === Action.ROLLBACK) {
      const undo = this.undo.get(step.undoRef);
      if (undo === undefined || undo.remedy !== step.remedy) {
        throw new Error("unknown undo_ref");
      }
      return;
    }
    throw new Error("unknown action");
  }

  private async run(step: TreatmentStep, params: Params): Promise<TreatmentResult> {
    const remedy = this.remedies.get(step.remedy)!;
    const started = performance.now();
    const result = create(TreatmentResultSchema, { treatmentId: step.treatmentId, stepIndex: step.stepIndex });
    if (step.action === Action.ROLLBACK) {
      const ref = step.undoRef;
      result.undoRef = ref;
      if (remedy.rollback === undefined || remedy.reversibility === Reversibility.FORWARD_ONLY) {
        result.outcome = Outcome.FAILED;
        result.detail = "forward_only";
      } else {
        const rollback = remedy.rollback;
        // The undo is used up when its rollback starts, whatever the outcome:
        // one that fails or overruns can't run a second time.
        const kept = this.undo.get(ref)!;
        this.undo.delete(ref);
        let err: string | undefined;
        try {
          ({ err } = await this.deadline((ctx) => rollback(kept.undo, ctx)));
          // A change too: an older step undone under a newer one changes the
          // state the newer one's undo would restore.
          this.seq++;
        } catch (failed) {
          this.undo.set(ref, kept); // it never started: the undo stays
          err = failed instanceof Error ? failed.message : String(failed);
        }
        if (err === undefined) {
          result.outcome = Outcome.ROLLED_BACK;
        } else {
          result.outcome = Outcome.FAILED;
          result.detail = err;
        }
      }
    } else {
      // The undo ref is chosen up front: a remedy that overruns is reported
      // FAILED with it, and if it still completes, its undo is kept under it.
      const ref = randomBytes(16).toString("hex");
      const name = step.remedy;
      let err: string | undefined;
      let value: unknown;
      try {
        ({ err, value } = await this.deadline(
          (ctx) => remedy.apply(params, ctx),
          (u) => void this.keepLate(ref, name, u),
          (why) => void this.lateFailed(ref, name, why),
        ));
      } catch (failed) {
        err = failed instanceof Error ? failed.message : String(failed);
      }
      if (err === undefined) {
        this.keep(ref, name, value);
        result.outcome = Outcome.APPLIED;
        result.undoRef = ref;
      } else if (err === OVERRAN) {
        this.seq++;
        this.late.set(ref, { start: this.seq, undelivered: false });
        result.outcome = Outcome.FAILED;
        result.undoRef = ref;
        result.detail = `overran deadline; if it still completes, undo_ref ${ref} rolls it back`;
      } else {
        result.outcome = Outcome.FAILED;
        result.detail = err;
      }
    }
    result.durationMs = Math.min(Math.max(Math.round(performance.now() - started), 0), 0xffffffff);
    return result;
  }

  /** Keeps an undo under ref, forgetting the oldest past maxUndo: the newest
   * change, or under seq (an apply that overran). */
  private keep(ref: string, remedy: string, undo: unknown, seq?: number): void {
    while (this.undo.size >= this.maxUndo) {
      let oldest: string | undefined;
      let low = Infinity;
      for (const [r, u] of this.undo) {
        if (u.seq < low) {
          low = u.seq;
          oldest = r;
        }
      }
      this.undo.delete(oldest!);
    }
    if (seq === undefined) {
      this.seq++;
      seq = this.seq;
    }
    this.undo.set(ref, { remedy, undo, at: this.monotonic(), seq });
  }

  /** A remedy reported FAILED for overrunning has completed after all: its
   * undo is kept under the ref that result carried, or, when that result was
   * undelivered, rolled back here at once, unless anything changed after it
   * started. */
  private keepLate(ref: string, remedy: string, undo: unknown): Promise<void> {
    return this.locked(async () => {
      const late = this.late.get(ref);
      this.late.delete(ref);
      this.keep(ref, remedy, undo, late?.start);
      if (late !== undefined && this.seq !== late.start) {
        this.log.warn(
          `heals: remedy ${quoted(remedy)} completed after its deadline, after a newer step applied or was ` +
            `rolled back; its undo is kept as undo_ref ${ref}, not rolled back here`,
        );
        return;
      }
      if (late?.undelivered) {
        await this.rollBackHere(ref);
        return;
      }
      this.log.warn(`heals: remedy ${quoted(remedy)} completed after its deadline; its undo is kept as undo_ref ${ref}`);
    });
  }

  /** A remedy reported FAILED for overrunning has failed after all (or
   * stopped at its AbortSignal): nothing of it is awaited any more. Its
   * overrun stays counted as a change. */
  private lateFailed(ref: string, remedy: string, why: string): Promise<void> {
    return this.locked(async () => {
      if (this.late.delete(ref)) {
        this.log.warn(`heals: remedy ${quoted(remedy)} failed after its deadline (${quoted(why)}); undo_ref ${ref} has nothing to undo`);
      }
    });
  }

  /**
   * Runs fn within the deadline: {err} or {value}. With late, fn that
   * overruns is OVERRAN and late gets its value if it still returns one (or
   * lateErr its error if it fails); without, DEADLINE. Throws StartError when
   * fn can't start because maxOverrunning remedies still run past their
   * deadline.
   */
  private async deadline<T>(
    fn: (ctx: RemedyContext) => T | Promise<T>,
    late?: (value: T) => void,
    lateErr?: (why: string) => void,
  ): Promise<{ err?: string; value?: T }> {
    if (this.running >= this.maxOverrunning) {
      throw new StartError("earlier remedies still running past their deadline");
    }
    this.running++;
    const abort = new AbortController();
    let overran = false;
    const work = (async () => fn({ signal: abort.signal, deadlineMs: this.timeoutMs }))();
    const settled = work.then(
      (value) => {
        this.running--;
        if (overran && late !== undefined) late(value);
        return { value } as const;
      },
      (err: unknown) => {
        this.running--;
        if (overran && lateErr !== undefined) lateErr(describe(err));
        return { err: describe(err) } as const;
      },
    );
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<"timeout">((resolve) => {
      timer = setTimeout(() => resolve("timeout"), this.timeoutMs);
    });
    const outcome = await Promise.race([settled, timeout]);
    clearTimeout(timer);
    if (outcome === "timeout") {
      overran = true;
      abort.abort(new Error(DEADLINE));
      return { err: late !== undefined ? OVERRAN : DEADLINE };
    }
    if ("err" in outcome) {
      return { err: outcome.err };
    }
    return { value: outcome.value };
  }

  /** Forgets what has aged out, by the monotonic clock. */
  private prune(now: number): void {
    for (const [nonce, { seen, expires }] of this.nonces) {
      if (now - seen > NONCE_KEPT_MS) {
        this.nonces.delete(nonce);
        if (this.forgottenUntil === undefined || expires > this.forgottenUntil) {
          this.forgottenUntil = expires;
        }
      }
    }
    this.recent = this.recent.filter((t) => now - t < 60_000);
    this.bad = this.bad.filter((t) => now - t < 60_000);
    for (const [ref, u] of this.undo) {
      if (now - u.at >= this.undoTtlMs) this.undo.delete(ref);
    }
  }
}

/** A REJECTED result, naming the step. Without a verified step its ids come
 * from the unverified payload, read by label (they only name the answer). */
export function rejected(
  envelope: SignedEnvelope,
  step: TreatmentStep | undefined,
  reason: adm.Reason,
): TreatmentResult {
  const [treatmentId, stepIndex] =
    step !== undefined ? [step.treatmentId, step.stepIndex] : adm.label(envelope.payload);
  return create(TreatmentResultSchema, {
    treatmentId,
    stepIndex,
    outcome: Outcome.REJECTED,
    rejectReason: adm.wireReason(reason),
  });
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}
