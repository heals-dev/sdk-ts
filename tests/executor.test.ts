// The executor on its own: local rollbacks of undelivered steps and their
// ordering rules, overruns, the clocks the windows are kept on, and what
// counts towards the limits. Steps are signed with ML-DSA-87 as the healer
// signs them.

import { describe, expect, it } from "vitest";
import { readPinned } from "../src/admission.js";
import { Action, Outcome, RejectReason, type TreatmentResult } from "../src/gen/heals/v1/probe_pb.js";
import { Executor, NONCE_KEPT_MS, type ExecutorOptions } from "../src/treat.js";
import type { Remedy } from "../src/types.js";
import { Signer, waitUntil } from "./healer.js";

const SESSION = "00112233445566778899aabbccddeeff.s-1";

interface World {
  ex: Executor;
  signer: Signer;
  /** what the remedies change: each apply sets it and returns what it was;
   * each undo sets it back */
  state: { value: number };
  warnings: string[];
  /** wall clock and monotonic clock, in milliseconds, both settable */
  clock: { wallMs: number; monoMs: number };
  apply(o?: Parameters<Signer["sign"]>[0]): Promise<TreatmentResult>;
  rollback(ref: string, stepIndex?: number, remedy?: string): Promise<TreatmentResult>;
}

let seq = 0;

/** An executor whose remedies set a value (params.v), with the clocks in the test's hands. */
function world(o: Partial<ExecutorOptions> = {}, remedies: Record<string, Partial<Remedy<any>>> = {}): World {
  const signer = new Signer();
  const state = { value: 0 };
  const warnings: string[] = [];
  const clock = { wallMs: Date.now(), monoMs: 1_000_000 };
  const set: Remedy<number> = {
    name: "bump",
    description: "Set the value.",
    apply: (params) => {
      const was = state.value;
      state.value = Number(params["v"] ?? 0);
      return was;
    },
    rollback: (undo) => {
      state.value = undo;
    },
  };
  const all = new Map<string, Remedy<any>>([["bump", set]]);
  for (const [name, r] of Object.entries(remedies)) {
    all.set(name, { ...set, name, ...r });
  }
  const ex = new Executor({
    patient: "payments",
    keys: readPinned([signer.path]),
    remedies: all,
    perMinute: 1000,
    timeoutMs: 100,
    now: () => BigInt(clock.wallMs) * 1_000_000n,
    monotonic: () => clock.monoMs,
    logger: { debug() {}, info() {}, warn: (m) => warnings.push(m) },
    ...o,
  });
  const sign = (step: Parameters<Signer["sign"]>[0]) =>
    signer.sign({
      sessionId: SESSION,
      treatmentId: `t${++seq}`,
      issuedMs: clock.wallMs,
      expiresMs: clock.wallMs + 60_000,
      ...step,
    });
  return {
    ex,
    signer,
    state,
    warnings,
    clock,
    apply: (step = {}) => ex.handle(sign(step), SESSION),
    rollback: (ref, stepIndex = 1000, remedy = "bump") =>
      ex.handle(sign({ action: Action.ROLLBACK, undoRef: ref, stepIndex, remedy }), SESSION),
  };
}

/** A remedy that sets the value only when the test lets it finish (past its deadline). */
function slow(w: () => World, v = 9): [Partial<Remedy<number>>, { finish(): void; fail(e: Error): void }] {
  const gate = { finish: () => {}, fail: (_e: Error) => {} };
  return [
    {
      apply: () =>
        new Promise<number>((resolve, reject) => {
          gate.finish = () => {
            const was = w().state.value;
            w().state.value = v;
            resolve(was);
          };
          gate.fail = reject;
        }),
    },
    { finish: () => gate.finish(), fail: (e) => gate.fail(e) },
  ];
}

describe("undelivered steps", () => {
  it("are rolled back here newest first", async () => {
    const w = world();
    const a = await w.apply({ params: { v: 1 } });
    const b = await w.apply({ params: { v: 2 } });
    const c = await w.apply({ params: { v: 3 } });
    // Handed on oldest first, as a session leaves them: undone newest first,
    // each undo restores the state its apply found.
    await w.ex.undeliveredMany([a, b, c]);
    expect(w.state.value).toBe(0);
    expect(w.ex.kept).toBe(0);
  });

  it("are not rolled back with the kill switch on", async () => {
    const w = world();
    const a = await w.apply({ params: { v: 1 } });
    w.ex.setKillSwitch(true);
    await w.ex.undeliveredMany([a]);
    expect(w.state.value).toBe(1);
    expect(w.warnings.some((m) => m.includes("kill switch"))).toBe(true);
  });

  it("are not rolled back over a newer apply outside the batch", async () => {
    const w = world();
    const old = await w.apply({ params: { v: 1 } });
    await w.apply({ params: { v: 2 } }); // a step of the next session, delivered
    await w.ex.undeliveredMany([old]);
    expect(w.state.value).toBe(2);
    expect(w.warnings.some((m) => m.includes("a newer step has applied or been rolled back since"))).toBe(true);
  });

  it("are not rolled back after the healer rolled back an older step under them", async () => {
    const w = world();
    const a = await w.apply({ params: { v: 1 } });
    const b = await w.apply({ params: { v: 2 } }); // its result is lost
    // The healer rolls back a (it had its result): the value goes back to 0.
    expect((await w.rollback(a.undoRef)).outcome).toBe(Outcome.ROLLED_BACK);
    expect(w.state.value).toBe(0);
    // b's undo (1) would bring a's effect back: it stays.
    await w.ex.undeliveredMany([b]);
    expect(w.state.value).toBe(0);
  });

  it("stop at one that stays applied: an older one is not rolled back under it", async () => {
    const w = world({}, { stays: { rollback: () => Promise.reject(new Error("can't")) } });
    const a = await w.apply({ params: { v: 1 } });
    const b = await w.apply({ remedy: "stays", params: { v: 2 } });
    await w.ex.undeliveredMany([a, b]);
    expect(w.state.value).toBe(2);
    expect(w.warnings.some((m) => m.includes("a newer one stays applied"))).toBe(true);
  });

  it("are not rolled back under a newer apply that overran, landed or not", async () => {
    let w!: World;
    const [remedy, gate] = slow(() => w);
    w = world({}, { slow: remedy });
    const a = await w.apply({ params: { v: 1 } });
    const late = await w.apply({ remedy: "slow" });
    expect([late.outcome, late.undoRef !== ""]).toEqual([Outcome.FAILED, true]);
    await w.ex.undeliveredMany([a]);
    expect(w.state.value).toBe(1);
    gate.finish();
    await waitUntil(() => w.state.value === 9);
    await w.ex.undeliveredMany([a]);
    expect(w.state.value).toBe(9);
  });

  it("an apply stopped at its deadline counts as a change, and is no longer awaited", async () => {
    let w!: World;
    const [remedy, gate] = slow(() => w);
    w = world({}, { slow: remedy });
    const a = await w.apply({ params: { v: 1 } });
    await w.apply({ remedy: "slow" });
    gate.fail(new Error("stopped at its AbortSignal"));
    await waitUntil(() => w.warnings.some((m) => m.includes("failed after its deadline")));
    expect((w.ex as unknown as { late: Map<string, unknown> }).late.size).toBe(0);
    // What it did before it stopped may stay: the older step is not undone under it.
    await w.ex.undeliveredMany([a]);
    expect(w.state.value).toBe(1);
    expect(w.warnings.some((m) => m.includes("a newer step has applied or been rolled back since"))).toBe(true);
  });

  it("an undelivered overrun is rolled back as it lands", async () => {
    let w!: World;
    const [remedy, gate] = slow(() => w);
    w = world({}, { slow: remedy });
    const late = await w.apply({ remedy: "slow" });
    await w.ex.undeliveredMany([late]);
    gate.finish();
    await waitUntil(() => w.warnings.some((m) => m.includes("rolled back locally")));
    expect(w.state.value).toBe(0);
  });

  it("a late overrun is not rolled back over a step applied while it overran", async () => {
    let w!: World;
    const [remedy, gate] = slow(() => w);
    w = world({}, { slow: remedy });
    const late = await w.apply({ remedy: "slow" });
    await w.ex.undeliveredMany([late]);
    await w.apply({ params: { v: 2 } });
    gate.finish();
    await waitUntil(() => w.warnings.some((m) => m.includes("after a newer step applied")));
    expect(w.state.value).toBe(9);
  });
});

describe("undo values", () => {
  it("are used up when their rollback starts, even one that fails", async () => {
    let fails = true;
    const w = world({}, {
      flaky: {
        rollback: () => {
          if (fails) throw new Error("not now");
        },
      },
    });
    const a = await w.apply({ remedy: "flaky", params: { v: 1 } });
    expect((await w.rollback(a.undoRef, 1000, "flaky")).outcome).toBe(Outcome.FAILED);
    fails = false;
    expect((await w.rollback(a.undoRef, 1001, "flaky")).rejectReason).toBe(RejectReason.INVALID_PARAMS);
  });

  it("are bounded in number and age; a forgotten one is refused as invalid_params", async () => {
    const w = world({ maxUndo: 2, undoTtlMs: 60_000 });
    const a = await w.apply({ params: { v: 1 } });
    await w.apply({ params: { v: 2 } });
    const c = await w.apply({ params: { v: 3 } });
    expect(w.ex.kept).toBe(2);
    expect((await w.rollback(a.undoRef)).rejectReason).toBe(RejectReason.INVALID_PARAMS);
    w.clock.monoMs += 60_000;
    expect((await w.rollback(c.undoRef, 1001)).rejectReason).toBe(RejectReason.INVALID_PARAMS);
  });
});

describe("the executor's clocks", () => {
  it("a wall clock stepped back can't readmit a step whose nonce was forgotten", async () => {
    const w = world();
    const t0 = w.clock.wallMs;
    const env = w.signer.sign({ sessionId: SESSION, params: { v: 1 }, issuedMs: t0, expiresMs: t0 + 60_000 });
    expect((await w.ex.handle(env, SESSION)).outcome).toBe(Outcome.APPLIED);
    // Long enough for the nonce to be forgotten, then the wall clock back to t0.
    w.clock.monoMs += NONCE_KEPT_MS + 1;
    w.clock.wallMs += NONCE_KEPT_MS + 1;
    expect((await w.apply({ params: { v: 2 } })).outcome).toBe(Outcome.APPLIED); // prunes
    w.clock.wallMs = t0;
    expect((await w.ex.handle(env, SESSION)).rejectReason).toBe(RejectReason.REPLAY);
    expect(w.state.value).toBe(2);
  });

  it("a wall clock jumped forward and corrected doesn't lock treatments out", async () => {
    const w = world();
    const t0 = w.clock.wallMs;
    w.clock.wallMs = t0 + 3600_000;
    expect((await w.apply({ issuedMs: t0, expiresMs: t0 + 60_000 })).rejectReason).toBe(RejectReason.EXPIRED);
    w.clock.wallMs = t0 + 1000;
    w.clock.monoMs += 1000;
    expect((await w.apply({ issuedMs: t0 + 1000, expiresMs: t0 + 61_000 })).outcome).toBe(Outcome.APPLIED);
  });

  it("a step issued before the executor started is expired: no replay after a restart", async () => {
    const w = world();
    const t0 = w.clock.wallMs;
    expect((await w.apply({ issuedMs: t0 - 1000, expiresMs: t0 + 59_000 })).rejectReason).toBe(RejectReason.EXPIRED);
  });
});

describe("the limits", () => {
  it("replayed and expired signed steps count towards the bad-signature gate", async () => {
    const w = world();
    const env = w.signer.sign({ sessionId: SESSION, issuedMs: w.clock.wallMs, expiresMs: w.clock.wallMs + 60_000 });
    expect((await w.ex.handle(env, SESSION)).outcome).toBe(Outcome.APPLIED);
    for (let i = 0; i < 10; i++) {
      expect((await w.ex.handle(env, SESSION)).rejectReason).toBe(RejectReason.REPLAY);
    }
    // Past 10 in a minute, refused unchecked, even a good step.
    expect((await w.apply()).rejectReason).toBe(RejectReason.RATE_LIMITED);
    w.clock.monoMs += 60_000;
    expect((await w.apply()).outcome).toBe(Outcome.APPLIED);
  });

  it("steps refused by validate count towards the per-minute limit", async () => {
    let validated = 0;
    const w = world({ perMinute: 2 }, {
      picky: {
        validate: () => {
          validated++;
          throw new Error("no");
        },
      },
    });
    expect((await w.apply({ remedy: "picky" })).rejectReason).toBe(RejectReason.INVALID_PARAMS);
    expect((await w.apply({ remedy: "picky" })).rejectReason).toBe(RejectReason.INVALID_PARAMS);
    expect((await w.apply({ remedy: "picky" })).rejectReason).toBe(RejectReason.RATE_LIMITED);
    expect(validated).toBe(2);
  });

  it("a validate that hangs is refused at the deadline", async () => {
    const w = world({}, { hangs: { validate: () => new Promise(() => {}) } });
    const started = Date.now();
    expect((await w.apply({ remedy: "hangs" })).rejectReason).toBe(RejectReason.INVALID_PARAMS);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("a step refused past the session check spends its nonce", async () => {
    const w = world();
    const env = w.signer.sign({ sessionId: SESSION, issuedMs: w.clock.wallMs, expiresMs: w.clock.wallMs + 60_000 });
    w.ex.setKillSwitch(true);
    expect((await w.ex.handle(env, SESSION)).rejectReason).toBe(RejectReason.KILL_SWITCH);
    w.ex.setKillSwitch(false);
    expect((await w.ex.handle(env, SESSION)).rejectReason).toBe(RejectReason.REPLAY);
  });

  it("a step still queued when its session ends is refused as a replay, without running", async () => {
    const w = world();
    const live = false;
    const r = await w.ex.handle(
      w.signer.sign({ sessionId: SESSION, issuedMs: w.clock.wallMs, expiresMs: w.clock.wallMs + 60_000 }),
      SESSION,
      () => live,
    );
    expect(r.rejectReason).toBe(RejectReason.REPLAY);
    expect(w.state.value).toBe(0);
  });
});
