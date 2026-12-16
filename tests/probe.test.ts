// The probe end to end against a fake healer over real gRPC on loopback
// (plaintext, as loopback allows): Hello and Welcome, batches and acks,
// signed steps admitted and run, refusals, and results kept across a
// reconnect (protocol 1.4).

import { createSign, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { create, toBinary } from "@bufbuild/protobuf";
import { afterEach, describe, expect, it } from "vitest";
import * as heals from "../src/index.js";
import {
  Action,
  Outcome,
  RejectReason,
  SignedEnvelopeSchema,
  TreatmentStepSchema,
  type TreatmentResult,
} from "../src/gen/heals/v1/probe_pb.js";
import { serve, Signer, waitUntil, type Server } from "./healer.js";

const servers: Server[] = [];
const probes: heals.Probe[] = [];

afterEach(async () => {
  await Promise.all(probes.splice(0).map((p) => p.stop()));
  for (const s of servers.splice(0)) s.stop();
});

async function healer(...args: Parameters<typeof serve>): Promise<Server> {
  const s = await serve(...args);
  servers.push(s);
  return s;
}

interface Tally {
  count: number;
  applied: unknown[];
  rolledBack: unknown[];
  warnings: string[];
}

function probeFor(
  addr: string,
  signer?: Signer,
  extra: Partial<heals.Config> = {},
  remedy: Partial<heals.Remedy<number>> = {},
): [heals.Probe, Tally] {
  const tally: Tally = { count: 0, applied: [], rolledBack: [], warnings: [] };
  const p = new heals.Probe({
    patient: "payments",
    healer: addr,
    healerKeys: signer ? [signer.path] : [],
    flushEveryMs: 50,
    minBackoffMs: 50,
    maxBackoffMs: 200,
    logger: { debug() {}, info() {}, warn: (m) => tally.warnings.push(m) },
    ...extra,
  });
  p.remedy<number>({
    name: "bump",
    description: "Add one to the counter.",
    level: 1,
    apply: (params) => {
      tally.count++;
      tally.applied.push(params);
      return tally.count;
    },
    rollback: (undo) => {
      tally.count--;
      tally.rolledBack.push(undo);
    },
    validate: (params) => {
      if (params["bad"] === true) throw new Error("bad params");
    },
    ...remedy,
  });
  probes.push(p);
  return [p, tally];
}

async function ready(p: heals.Probe): Promise<void> {
  await waitUntil(() => p.status().state === "ready", 5000, "ready");
}

describe("session", () => {
  it("says Hello with its patient, version, remedies and a fresh nonce, and takes the Welcome", async () => {
    const s = await healer("ack");
    const [p] = probeFor(s.addr);
    p.remedy(heals.smokeNoop());
    await p.start();
    await ready(p);
    const hello = s.healer.hellos[0]!.body;
    expect(hello.case).toBe("hello");
    if (hello.case !== "hello") return;
    expect(hello.value.patient).toBe("payments");
    expect(hello.value.probeKind).toBe("sdk-ts");
    expect(hello.value.probeVersion).toBe(heals.VERSION);
    expect(hello.value.protocolVersion).toBe("1.4");
    expect(hello.value.probeNonce.length).toBe(16);
    expect(hello.value.remedies.map((r) => r.name)).toEqual(["bump", "smoke_noop"]);
    const smoke = hello.value.remedies[1]!;
    expect([smoke.level, smoke.domain, smoke.blastRadius, smoke.reversibility]).toEqual([
      0,
      heals.Domain.OPS,
      heals.BlastRadius.PROCESS,
      heals.Reversibility.REVERSIBLE,
    ]);
    expect(p.status().session).toBe(s.healer.session);
  });

  it("drops a Welcome whose session isn't for this connection, and reconnects", async () => {
    const s = await healer("foreign");
    const [p, tally] = probeFor(s.addr);
    await p.start();
    await waitUntil(() => s.healer.hellos.length >= 2, 5000, "a reconnect");
    expect(p.status().state).not.toBe("ready");
    expect(tally.warnings.some((w) => w.includes("isn't for this connection"))).toBe(true);
    // Every Hello carries a fresh nonce.
    const nonces = s.healer.hellos.map((h) => (h.body.case === "hello" ? Buffer.from(h.body.value.probeNonce).toString("hex") : ""));
    expect(new Set(nonces).size).toBe(nonces.length);
  });

  it("logs a refusal, quoted, and never becomes ready", async () => {
    const s = await healer("refuse");
    const [p, tally] = probeFor(s.addr);
    await p.start();
    await waitUntil(() => tally.warnings.some((w) => w.includes("refused this probe")));
    expect(tally.warnings.find((w) => w.includes("refused this probe"))).toContain('"nope"');
    expect(p.status().state).not.toBe("ready");
  });

  it("refuses plaintext to a healer not on loopback", async () => {
    const [p] = probeFor("192.0.2.1:7443");
    await expect(p.start()).rejects.toThrow(heals.HealsError);
    await expect(p.start()).rejects.toThrow(/plaintext/);
  });

  it("ends a session on a message over 64 KiB from the healer", async () => {
    const s = await healer("large");
    const [p] = probeFor(s.addr);
    await p.start();
    await waitUntil(() => s.healer.hellos.length >= 2, 5000, "a reconnect");
  });

  it("takes at most 64 KiB of headers from the healer", async () => {
    const small = await healer("ack");
    small.healer.headerBytes = 32 << 10;
    const [ok] = probeFor(small.addr);
    await ok.start();
    await ready(ok);
    const big = await healer("ack");
    big.healer.headerBytes = 100 << 10;
    const [p] = probeFor(big.addr);
    await p.start();
    await waitUntil(() => big.healer.hellos.length >= 2, 5000, "a reconnect");
    expect(p.status().state).not.toBe("ready");
  });

  it("takes a healer silent for three heartbeats as gone", async () => {
    const s = await healer("deaf");
    const [p] = probeFor(s.addr);
    await p.start();
    await ready(p);
    await waitUntil(() => s.healer.hellos.length >= 2, 6000, "a reconnect");
  });
});

describe("signals", () => {
  it("sends batches with ids and forgets them once acknowledged", async () => {
    const s = await healer("ack");
    const [p] = probeFor(s.addr);
    await p.start();
    await ready(p);
    p.signal("crash", "consumer", { subject: "orders", data: { n: 1 } });
    const msg = await s.healer.next("signals");
    if (msg.body.case !== "signals") throw new Error("not signals");
    const batch = msg.body.value;
    expect(batch.batchId).toBe(1n);
    const sig = batch.signals[0]!;
    expect(sig.type).toBe("heals.signal.crash");
    expect(sig.patient).toBe("payments");
    expect(sig.fingerprint).toBe(heals.fingerprint("payments", "crash", "consumer", "orders"));
    expect(sig.data).toEqual({ n: 1 });
    await waitUntil(() => p.status().pending === 0);
  });

  it("sends a batch again when the healer asks for a retry", async () => {
    const s = await healer("retry");
    const [p] = probeFor(s.addr);
    await p.start();
    await ready(p);
    p.signal("crash", "consumer");
    const first = await s.healer.next("signals");
    const again = await s.healer.next("signals", 3000);
    expect(again.body.value).toEqual(first.body.value);
    await waitUntil(() => p.status().pending === 0);
  });

  it("sends a 1.1 healer batch_id 0 and keeps nothing", async () => {
    const s = await healer("old");
    const [p] = probeFor(s.addr);
    await p.start();
    await ready(p);
    p.signal("crash", "consumer");
    const msg = await s.healer.next("signals");
    expect(msg.body.case === "signals" && msg.body.value.batchId).toBe(0n);
    expect(p.status().pending).toBe(0);
  });

  it("sends unacknowledged batches again after a reconnect, same id and signals", async () => {
    const s = await healer("silent");
    const [p] = probeFor(s.addr);
    await p.start();
    await ready(p);
    p.signal("crash", "consumer");
    const first = await s.healer.next("signals");
    await waitUntil(() => p.status().pending === 1);
    s.stop();
    await waitUntil(() => p.status().state !== "ready");
    const s2 = await healer("ack", { port: s.port });
    const again = await s2.healer.next("signals");
    expect(again.body.value).toEqual(first.body.value);
    await waitUntil(() => p.status().pending === 0);
  });

  it("buffers signals reported before start, and counts drops", async () => {
    const s = await healer("ack");
    const [p] = probeFor(s.addr, undefined, { maxBuffer: 2 });
    p.signal("crash", "a");
    p.signal("crash", "a");
    p.signal("crash", "b");
    expect(p.status().buffered).toBe(2);
    await p.start();
    const got = [];
    for (let i = 0; i < 2; i++) got.push(await s.healer.next("signals"));
    const sources = got.flatMap((m) => (m.body.case === "signals" ? m.body.value.signals.map((x) => x.source) : []));
    // The flood of "a" dropped its own repeat, not "b".
    expect(sources.sort()).toEqual(["a", "b"]);
    const dropped = got.reduce((n, m) => n + (m.body.case === "signals" ? m.body.value.dropped : 0n), 0n);
    expect(dropped).toBe(1n);
  });

  it("cleans signal data and refuses data that isn't JSON-like", async () => {
    const s = await healer("ack");
    const [p] = probeFor(s.addr);
    await p.start();
    await ready(p);
    p.signal("vital", "pool\x1fx", {
      severity: "warning",
      data: { nan: NaN, inf: -Infinity, lone: "a\uD800b", nul: "a\0b", skip: undefined, list: [1, "x", null, true] },
    });
    const msg = await s.healer.next("signals");
    if (msg.body.case !== "signals") throw new Error("not signals");
    const sig = msg.body.value.signals[0]!;
    expect(sig.source).toBe("pool�x");
    expect(sig.data).toEqual({ nan: "NaN", inf: "-Infinity", lone: "a�b", nul: "a�b", list: [1, "x", null, true] });

    let deep: Record<string, unknown> = {};
    for (let i = 0; i < 20; i++) deep = { d: deep };
    expect(() => p.signal("vital", "x", { data: deep })).toThrow(heals.HealsError);
    expect(() => p.signal("vital", "x", { data: { f: () => 1 } })).toThrow(heals.HealsError);
    expect(() => p.signal("vital", "x", { data: { d: new Date() } })).toThrow(heals.HealsError);
    expect(() => p.signal("vital", "x", { severity: "loud" as heals.Severity })).toThrow(heals.HealsError);
    expect(() => p.signal("", "x")).toThrow(heals.HealsError);

    // Data surely over 64 KiB is dropped and counted.
    p.signal("vital", "big", { data: { s: "x".repeat(1000), many: Array.from({ length: 200 }, () => "y".repeat(1000)) } });
    const after = await s.healer.got.next((m) => m.body.case === "signals" && m.body.value.dropped > 0n);
    expect(after.body.case === "signals" && after.body.value.dropped).toBe(1n);
  });
});

describe("treatments", () => {
  it("admits a signed step and runs it, then rolls it back", async () => {
    const s = await healer("ack");
    const signer = new Signer();
    const [p, tally] = probeFor(s.addr, signer);
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session, params: { by: 2 } }));
    const applied = await s.healer.results.next();
    expect(applied.outcome).toBe(Outcome.APPLIED);
    expect(applied.undoRef).toMatch(/^[0-9a-f]{32}$/);
    expect(applied.sessionId).toBe(s.healer.session);
    expect(tally.count).toBe(1);
    expect(tally.applied).toEqual([{ by: 2 }]);

    await s.healer.treat(
      signer.sign({
        sessionId: s.healer.session,
        action: Action.ROLLBACK,
        stepIndex: 1000,
        undoRef: applied.undoRef,
      }),
    );
    const back = await s.healer.results.next();
    expect(back.outcome).toBe(Outcome.ROLLED_BACK);
    expect(back.stepIndex).toBe(1000);
    expect(tally.count).toBe(0);
    expect(tally.rolledBack).toEqual([1]);

    // The undo is used up: the same rollback again has no undo to run.
    await s.healer.treat(
      signer.sign({ sessionId: s.healer.session, action: Action.ROLLBACK, stepIndex: 1001, undoRef: applied.undoRef }),
    );
    const again = await s.healer.results.next();
    expect(again.rejectReason).toBe(RejectReason.INVALID_PARAMS);
  });

  it("refuses, in order, and runs nothing", async () => {
    const s = await healer("ack");
    const signer = new Signer();
    const [p, tally] = probeFor(s.addr, signer, { maxTreatmentsPerMinute: 3 });
    await p.start();
    await ready(p);
    const session = s.healer.session;
    const other = new Signer("healer-1"); // same key id, another key
    const refusal = async (env: ReturnType<Signer["sign"]>): Promise<TreatmentResult> => {
      await s.healer.treat(env);
      return s.healer.results.next();
    };

    const forged = await refusal(other.sign({ sessionId: session, treatmentId: "forged", stepIndex: 7 }));
    expect([forged.outcome, forged.rejectReason]).toEqual([Outcome.REJECTED, RejectReason.BAD_SIGNATURE]);
    // A refusal before the signature check is named from the unverified payload.
    expect([forged.treatmentId, forged.stepIndex]).toEqual(["forged", 7]);

    expect((await refusal(signer.sign({ sessionId: session, patient: "checkout" }))).rejectReason).toBe(
      RejectReason.PATIENT_MISMATCH,
    );
    const now = Date.now();
    expect(
      (await refusal(signer.sign({ sessionId: session, issuedMs: now - 200_000, expiresMs: now - 100_000 }))).rejectReason,
    ).toBe(RejectReason.EXPIRED);
    expect((await refusal(signer.sign({ sessionId: "another" }))).rejectReason).toBe(RejectReason.REPLAY);
    expect((await refusal(signer.sign({ sessionId: "" }))).rejectReason).toBe(RejectReason.REPLAY);
    expect((await refusal(signer.sign({ sessionId: session, remedy: "nope" }))).rejectReason).toBe(
      RejectReason.UNKNOWN_REMEDY,
    );
    expect((await refusal(signer.sign({ sessionId: session, params: { bad: true } }))).rejectReason).toBe(
      RejectReason.INVALID_PARAMS,
    );
    p.setKillSwitch(true);
    expect((await refusal(signer.sign({ sessionId: session }))).rejectReason).toBe(RejectReason.KILL_SWITCH);
    p.setKillSwitch(false);
    expect(tally.count).toBe(0);

    // A replayed envelope: the first runs, the second is a replay.
    const once = signer.sign({ sessionId: session, treatmentId: "once" });
    expect((await refusal(once)).outcome).toBe(Outcome.APPLIED);
    expect((await refusal(once)).rejectReason).toBe(RejectReason.REPLAY);
    // invalid_params and the run count towards 3 a minute.
    expect((await refusal(signer.sign({ sessionId: session }))).outcome).toBe(Outcome.APPLIED);
    expect((await refusal(signer.sign({ sessionId: session }))).rejectReason).toBe(RejectReason.RATE_LIMITED);
    expect(tally.count).toBe(2);
    // Every result names the session its step came on, refusals too.
    expect(forged.sessionId).toBe(session);
  });

  it("refuses unchecked after 10 bad signatures in a minute", async () => {
    const s = await healer("ack");
    const signer = new Signer();
    const [p, tally] = probeFor(s.addr, signer);
    await p.start();
    await ready(p);
    const other = new Signer("healer-1");
    for (let i = 0; i < 10; i++) {
      await s.healer.treat(other.sign({ sessionId: s.healer.session }));
      expect((await s.healer.results.next()).rejectReason).toBe(RejectReason.BAD_SIGNATURE);
    }
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    expect((await s.healer.results.next()).rejectReason).toBe(RejectReason.RATE_LIMITED);
    expect(tally.count).toBe(0);
    // Logged sampled: the first refusal only, so far.
    expect(tally.warnings.filter((w) => w.includes("treatment refused")).length).toBe(1);
  });

  it("accepts ECDSA P-384 and refuses Ed25519 unless allowed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "heals-keys-"));
    const ec = generateKeyPairSync("ec", { namedCurve: "P-384" });
    const ed = generateKeyPairSync("ed25519");
    const raw = (k: typeof ec.publicKey, cut: number) => k.export({ type: "spki", format: "der" }).subarray(cut);
    const ecFile = join(dir, "ec.json");
    const edFile = join(dir, "ed.json");
    writeFileSync(ecFile, JSON.stringify({ key_id: "ec", algorithm: "ecdsa-p384-sha384", public: raw(ec.publicKey, 23).toString("base64") }));
    writeFileSync(edFile, JSON.stringify({ key_id: "ed", algorithm: "ed25519", public: raw(ed.publicKey, 12).toString("base64") }));
    const signer = new Signer();
    const s = await healer("ack");
    const run = async (allowed?: string[]) => {
      const [p] = probeFor(s.addr, undefined, {
        healerKeys: [ecFile, edFile],
        ...(allowed ? { allowedAlgorithms: allowed } : {}),
      });
      await p.start();
      await ready(p);
      const step = signer.step({ sessionId: s.healer.session });
      const payload = toBinary(TreatmentStepSchema, step);
      const signEc = createSign("sha384").update(payload).sign(ec.privateKey);
      await s.healer.treat(create(SignedEnvelopeSchema, { payload, keyId: "ec", algorithm: "ecdsa-p384-sha384", signature: signEc }));
      const a = await s.healer.results.next();
      const step2 = signer.step({ sessionId: s.healer.session, treatmentId: "t2" });
      const payload2 = toBinary(TreatmentStepSchema, step2);
      const { sign } = await import("node:crypto");
      const signEd = sign(null, payload2, ed.privateKey);
      await s.healer.treat(create(SignedEnvelopeSchema, { payload: payload2, keyId: "ed", algorithm: "ed25519", signature: signEd }));
      const b = await s.healer.results.next();
      await p.stop();
      return [a.outcome, b.outcome === Outcome.REJECTED ? b.rejectReason : b.outcome];
    };
    expect(await run()).toEqual([Outcome.APPLIED, RejectReason.BAD_SIGNATURE]);
    expect(await run(["ecdsa-p384-sha384", "ed25519"])).toEqual([Outcome.APPLIED, Outcome.APPLIED]);
  });

  it("reports a remedy that throws as failed", async () => {
    const s = await healer("ack");
    const signer = new Signer();
    const [p] = probeFor(s.addr, signer, {}, {
      apply: () => {
        throw new TypeError("queue\nis gone");
      },
    });
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    const r = await s.healer.results.next();
    expect(r.outcome).toBe(Outcome.FAILED);
    expect(r.detail).toBe("TypeError: queue\nis gone");
  });

  it("fails a remedy that overruns its deadline, aborts it, and keeps its undo if it lands", async () => {
    const s = await healer("ack");
    const signer = new Signer();
    let aborted = false;
    const [p, tally] = probeFor(s.addr, signer, { remedyTimeoutMs: 100 }, {
      apply: async (_params, ctx) => {
        ctx.signal.addEventListener("abort", () => (aborted = true));
        await new Promise((r) => setTimeout(r, 300));
        tally.count++;
        return 42;
      },
    });
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    const r = await s.healer.results.next();
    expect(r.outcome).toBe(Outcome.FAILED);
    expect(r.undoRef).not.toBe("");
    expect(r.detail).toContain("overran deadline");
    expect(aborted).toBe(true);
    await waitUntil(() => tally.count === 1);
    await waitUntil(() => tally.warnings.some((w) => w.includes("completed after its deadline")));
    // Its undo was kept under the ref the FAILED result carried.
    await s.healer.treat(
      signer.sign({ sessionId: s.healer.session, action: Action.ROLLBACK, stepIndex: 1000, undoRef: r.undoRef }),
    );
    expect((await s.healer.results.next()).outcome).toBe(Outcome.ROLLED_BACK);
    expect(tally.rolledBack).toEqual([42]);
  });

  it("refuses beyond the treatments in flight at once", async () => {
    const s = await healer("ack");
    const signer = new Signer();
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const [p] = probeFor(s.addr, signer, { maxTreatmentsInFlight: 1, remedyTimeoutMs: 5000 }, {
      apply: async () => {
        await gate;
        return 1;
      },
    });
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session, treatmentId: "slow" }));
    await new Promise((r) => setTimeout(r, 100));
    await s.healer.treat(signer.sign({ sessionId: s.healer.session, treatmentId: "busy" }));
    const busy = await s.healer.results.next();
    expect([busy.treatmentId, busy.rejectReason]).toEqual(["busy", RejectReason.RATE_LIMITED]);
    release();
    expect((await s.healer.results.next()).outcome).toBe(Outcome.APPLIED);
  });
});

describe("results after a reconnect (1.4)", () => {
  it("keeps a result until its ack", async () => {
    const s = await healer("ack", { version: "1.4" });
    s.healer.ackResults = false;
    const signer = new Signer();
    const [p] = probeFor(s.addr, signer);
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    const r = await s.healer.results.next();
    expect(p.status().keptResults).toBe(1);
    await new Promise((res) => setTimeout(res, 200));
    expect(p.status().keptResults).toBe(1);
    await s.healer.send({ case: "resultAck", value: { treatmentId: r.treatmentId, stepIndex: r.stepIndex } });
    await waitUntil(() => p.status().keptResults === 0);
  });

  it("keeps nothing with a 1.3 healer", async () => {
    const s = await healer("ack", { version: "1.3" });
    const signer = new Signer();
    const [p] = probeFor(s.addr, signer);
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    const r = await s.healer.results.next();
    expect(r.sessionId).toBe(s.healer.session);
    expect(p.status().keptResults).toBe(0);
  });

  it("sends kept results again after a reconnect, unchanged and before any batch", async () => {
    const s = await healer("silent", { version: "1.4" });
    s.healer.ackResults = false;
    const signer = new Signer();
    const [p, tally] = probeFor(s.addr, signer);
    await p.start();
    await ready(p);
    const old = s.healer.session;
    await s.healer.treat(signer.sign({ sessionId: old }));
    await s.healer.treat(signer.sign({ sessionId: old, stepIndex: 1 }));
    const first = [await s.healer.results.next(), await s.healer.results.next()];
    p.signal("crash", "consumer", { subject: "payments" });
    await s.healer.next("signals");
    await waitUntil(() => p.status().pending === 1);

    s.stop();
    await waitUntil(() => p.status().state !== "ready");
    const s2 = await healer("ack", { port: s.port, version: "1.4" });
    await s2.healer.next("hello");
    const got = [];
    while (got.length < 3) {
      const m = await s2.healer.got.next((x) => x.body.case !== "heartbeat");
      got.push(m);
    }
    expect(got.map((m) => m.body.case)).toEqual(["treatmentResult", "treatmentResult", "signals"]);
    const again = got.slice(0, 2).map((m) => m.body.value as TreatmentResult);
    expect(again).toEqual(first);
    expect(again.every((r) => r.sessionId === old)).toBe(true);
    expect(s2.healer.session).not.toBe(old);
    await waitUntil(() => p.status().keptResults === 0 && p.status().pending === 0);
    expect(tally.count).toBe(2); // nothing rolled back
  });

  it("with a 1.3 healer, rolls back here a step whose result could not go out", async () => {
    const s = await healer("ack", { version: "1.3" });
    const signer = new Signer();
    let started = false;
    const [p, tally] = probeFor(s.addr, signer, {}, {
      apply: async () => {
        started = true;
        await new Promise((r) => setTimeout(r, 400));
        tally.count++;
        return 7;
      },
    });
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    await waitUntil(() => started);
    s.stop(); // the session ends while the step runs
    await waitUntil(() => tally.rolledBack.length === 1, 5000, "a local rollback");
    expect(tally.rolledBack).toEqual([7]);
    expect(tally.count).toBe(0);
    expect(tally.warnings.some((w) => w.includes("rolled back locally"))).toBe(true);
  });

  it("with a 1.4 healer, sends a result that finished while the link was down on the next session", async () => {
    const s = await healer("ack", { version: "1.4" });
    const signer = new Signer();
    let started = false;
    const [p, tally] = probeFor(s.addr, signer, {}, {
      apply: async () => {
        started = true;
        await new Promise((r) => setTimeout(r, 400));
        tally.count++;
        return 7;
      },
    });
    await p.start();
    await ready(p);
    const old = s.healer.session;
    await s.healer.treat(signer.sign({ sessionId: old }));
    await waitUntil(() => started);
    s.stop();
    const s2 = await healer("ack", { port: s.port, version: "1.4" });
    const r = await s2.healer.results.next((x) => x.outcome === Outcome.APPLIED, 6000);
    expect(r.sessionId).toBe(old);
    await waitUntil(() => p.status().keptResults === 0);
    expect(tally.rolledBack).toEqual([]);
    expect(tally.count).toBe(1);
  });
});
