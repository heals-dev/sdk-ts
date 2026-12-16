// The link's bounds against a fake healer over real gRPC on loopback: the
// healer's message budget, the heartbeat interval, the backoff, pending
// batches and their sends, a session's maximum age, and results sent but not
// confirmed.

import { create } from "@bufbuild/protobuf";
import { afterEach, describe, expect, it } from "vitest";
import * as heals from "../src/index.js";
import {
  Outcome,
  ProbeMessageSchema,
  TreatmentResultSchema,
  WelcomeSchema,
  type ProbeMessage,
} from "../src/gen/heals/v1/probe_pb.js";
import {
  heartbeatEvery,
  KEPT_RESULT_AGE_MS,
  MAX_BATCH_SENDS,
  MAX_HEALER_MESSAGES_PER_MINUTE,
  MAX_KEPT_RESULTS,
  MAX_UNCONFIRMED,
  Results,
  Unconfirmed,
  type Link,
} from "../src/link.js";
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

function probeFor(
  addr: string,
  extra: Partial<heals.Config> = {},
  remedy: Partial<heals.Remedy<number>> = {},
): [heals.Probe, string[]] {
  const warnings: string[] = [];
  const p = new heals.Probe({
    patient: "payments",
    healer: addr,
    flushEveryMs: 20,
    minBackoffMs: 50,
    maxBackoffMs: 200,
    logger: { debug() {}, info: (m) => warnings.push(m), warn: (m) => warnings.push(m) },
    ...extra,
  });
  p.remedy<number>({ name: "bump", description: "Add one.", apply: () => 1, rollback: () => undefined, ...remedy });
  probes.push(p);
  return [p, warnings];
}

function linkOf(p: heals.Probe): Link {
  return (p as unknown as { link: Link }).link;
}

async function ready(p: heals.Probe): Promise<void> {
  await waitUntil(() => p.status().state === "ready", 5000, "ready");
}

const batchIds = (msgs: ProbeMessage[]): bigint[] =>
  msgs.flatMap((m) => (m.body.case === "signals" ? [m.body.value.batchId] : []));

describe("the healer's message budget", () => {
  it("ends a session past it, waits the longest backoff, and carries over into the next session", async () => {
    const s = await healer("ack");
    const [p, warnings] = probeFor(s.addr, { maxBackoffMs: 1500 });
    await p.start();
    await ready(p);
    for (let i = 0; i < MAX_HEALER_MESSAGES_PER_MINUTE + 1; i++) {
      await s.healer.send({ case: "query", value: { queryId: `q${i}`, name: "x" } });
    }
    await waitUntil(() => warnings.some((w) => w.includes("more than 1000 messages")), 5000, "flooded");
    const endedAt = Date.now();
    await waitUntil(() => s.healer.hellos.length === 2, 5000, "a reconnect");
    // The longest backoff, not the shortest.
    expect(s.healer.helloAt[1]! - endedAt).toBeGreaterThanOrEqual(1400);
    // Same minute: the next message is past the budget already.
    await ready(p);
    await s.healer.send({ case: "query", value: { queryId: "one more", name: "x" } });
    await waitUntil(() => warnings.filter((w) => w.includes("more than 1000 messages")).length === 2, 5000);
  });

  it("doesn't count an ack that answers the probe's own batch", async () => {
    const s = await healer("ack");
    const [p, warnings] = probeFor(s.addr);
    await p.start();
    await ready(p);
    // Each signal its own batch (the fake's max_batch_size is 1), each acknowledged: 1000
    // acks, with the message after them past the budget if they counted.
    for (let i = 0; i < 1000; i++) p.signal("crash", "flood", { subject: `${i}` });
    await waitUntil(() => linkOf(p).stats().sent === 1000 && p.status().pending === 0, 15_000, "every batch acknowledged");
    await s.healer.send({ case: "query", value: { queryId: "after", name: "x" } });
    await new Promise((r) => setTimeout(r, 200));
    expect(p.status().state).toBe("ready");
    expect(s.healer.hellos.length).toBe(1);
    expect(warnings.some((w) => w.includes("more than 1000 messages"))).toBe(false);
  });
});

describe("the heartbeat", () => {
  it("takes the interval from Welcome within 1 and 60 seconds", () => {
    expect(heartbeatEvery(create(WelcomeSchema, { heartbeatSeconds: 0 }))).toBe(1000);
    expect(heartbeatEvery(create(WelcomeSchema, { heartbeatSeconds: 15 }))).toBe(15_000);
    expect(heartbeatEvery(create(WelcomeSchema, { heartbeatSeconds: 2 ** 32 - 1 }))).toBe(60_000);
  });
});

describe("the backoff", () => {
  it("doesn't start over after sessions the healer ends right after Welcome", async () => {
    const s = await healer("ack");
    s.healer.endAfterWelcome = true;
    const [p] = probeFor(s.addr, { minBackoffMs: 50, maxBackoffMs: 800 });
    await p.start();
    await waitUntil(() => s.healer.hellos.length >= 6, 15_000, "six sessions");
    const gaps = s.healer.helloAt.slice(1).map((t, i) => t - s.healer.helloAt[i]!);
    // 50, 100, 200, 400, 800 (and up to a quarter more): it backs off as after a failure.
    expect(gaps[4]!).toBeGreaterThanOrEqual(750);
    expect(gaps[0]!).toBeLessThan(400);
  });

  it("starts over after a session that stayed up the longest backoff", async () => {
    const s = await healer("ack");
    s.healer.endAfterWelcome = true;
    const [p] = probeFor(s.addr, { minBackoffMs: 50, maxBackoffMs: 300 });
    await p.start();
    await waitUntil(() => s.healer.hellos.length >= 5, 10_000, "five sessions");
    s.healer.endAfterWelcome = false;
    await ready(p);
    await new Promise((r) => setTimeout(r, 400)); // stable
    s.healer.end();
    const n = s.healer.hellos.length;
    const endedAt = Date.now();
    await waitUntil(() => s.healer.hellos.length > n, 5000);
    expect(s.healer.helloAt[n]! - endedAt).toBeLessThan(200);
  });
});

describe("pending batches", () => {
  it("sends no new batch while maxPending wait for an ack; signals wait in the buffer", async () => {
    const s = await healer("silent");
    const [p] = probeFor(s.addr, { maxPending: 2 });
    await p.start();
    await ready(p);
    for (let i = 0; i < 4; i++) p.signal("crash", "a", { subject: `${i}` });
    await s.healer.next("signals");
    await s.healer.next("signals");
    expect(await s.healer.got.none((m) => m.body.case === "signals", 300)).toBe(true);
    expect([p.status().pending, p.status().buffered]).toEqual([2, 2]);
    await s.healer.send({ case: "batchAck", value: { batchId: 1n, accepted: 1 } });
    const next = await s.healer.next("signals");
    expect(batchIds([next])).toEqual([3n]);
  });

  it(`gives up a batch after ${MAX_BATCH_SENDS} sends, retries counted, and reports its signals as dropped`, async () => {
    const s = await healer("silent");
    const [p, warnings] = probeFor(s.addr);
    await p.start();
    await ready(p);
    p.signal("crash", "a");
    for (let send = 1; send <= MAX_BATCH_SENDS; send++) {
      const m = await s.healer.next("signals", 3000);
      expect(batchIds([m])).toEqual([1n]);
      await s.healer.send({ case: "batchAck", value: { batchId: 1n, retry: true } });
    }
    await waitUntil(() => warnings.some((w) => w.includes(`no ack after ${MAX_BATCH_SENDS} sends for batch 1`)), 3000);
    expect(p.status().pending).toBe(0);
    // Its signal is reported dropped in a later batch (one of its own, or b's).
    p.signal("crash", "b");
    let dropped = 0n;
    for (;;) {
      const m = await s.healer.next("signals");
      if (m.body.case !== "signals") continue;
      dropped += m.body.value.dropped;
      if (m.body.value.signals.some((x) => x.source === "b")) break;
    }
    expect(dropped).toBe(1n);
  });

  it("after a reconnect sends the oldest alone, and the rest once it is acknowledged", async () => {
    const s = await healer("silent");
    const [p] = probeFor(s.addr);
    await p.start();
    await ready(p);
    for (let i = 0; i < 3; i++) p.signal("crash", "a", { subject: `${i}` });
    for (let i = 0; i < 3; i++) await s.healer.next("signals");
    s.stop();
    await waitUntil(() => p.status().state !== "ready");
    const s2 = await healer("silent", { port: s.port });
    const first = await s2.healer.next("signals");
    expect(batchIds([first])).toEqual([1n]);
    expect(await s2.healer.got.none((m) => m.body.case === "signals", 400)).toBe(true);
    await s2.healer.send({ case: "batchAck", value: { batchId: 1n, accepted: 1 } });
    const rest = [await s2.healer.next("signals"), await s2.healer.next("signals")];
    expect(batchIds(rest)).toEqual([2n, 3n]);
  });
});

describe("a session's maximum age", () => {
  it("ends the session, and the link reconnects at once", async () => {
    const s = await healer("ack");
    const [p, log] = probeFor(s.addr, { maxBackoffMs: 100 });
    linkOf(p).maxSessionAgeMs = 300;
    await p.start();
    await waitUntil(() => s.healer.hellos.length >= 2, 5000, "a reconnect");
    expect(log.some((m) => m.includes("reconnecting to check the healer again"))).toBe(true);
  });

  it("waits for a step running and its result's confirmation", async () => {
    const s = await healer("ack", { version: "1.3" });
    const signer = new Signer();
    let done = false;
    const [p] = probeFor(s.addr, { healerKeys: [signer.path], remedyTimeoutMs: 5000 }, {
      apply: async () => {
        await new Promise((r) => setTimeout(r, 800));
        done = true;
        return 1;
      },
    });
    linkOf(p).maxSessionAgeMs = 300;
    linkOf(p).sessionAgeGraceMs = 10_000;
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    await new Promise((r) => setTimeout(r, 400)); // past its age, the step still running
    expect(s.healer.hellos.length).toBe(1);
    s.healer.answerBeats = false;
    const r = await s.healer.results.next(() => true, 5000);
    expect(r.outcome).toBe(Outcome.APPLIED);
    expect(done).toBe(true);
    // Still the first session until a heartbeat after the result is answered.
    await new Promise((r) => setTimeout(r, 500));
    expect(s.healer.hellos.length).toBe(1);
    s.healer.answerBeats = true;
    await waitUntil(() => s.healer.hellos.length === 2, 5000, "a reconnect");
  });

  it("ends the session a grace past its age, whatever is in flight", async () => {
    const s = await healer("ack");
    const signer = new Signer();
    const [p, log] = probeFor(s.addr, { healerKeys: [signer.path], remedyTimeoutMs: 60_000 }, {
      apply: () => new Promise<number>(() => {}),
    });
    linkOf(p).maxSessionAgeMs = 300;
    linkOf(p).sessionAgeGraceMs = 300;
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session }));
    await waitUntil(() => s.healer.hellos.length === 2, 5000, "a reconnect");
    expect(log.some((m) => m.includes("past its age and its grace"))).toBe(true);
  });
});

describe("results sent but not confirmed", () => {
  it("are confirmed by the answer to a later heartbeat", () => {
    const u = new Unconfirmed();
    const result = (id: string) =>
      create(ProbeMessageSchema, {
        body: { case: "treatmentResult", value: { treatmentId: id, outcome: Outcome.APPLIED } },
      });
    const beat = create(ProbeMessageSchema, { body: { case: "heartbeat", value: {} } });
    u.sent(result("a"));
    u.sent(beat);
    u.sent(result("b"));
    u.answered(); // the first heartbeat: "a" was read before it
    expect(u.results.map(([, r]) => r.treatmentId)).toEqual(["b"]);
    u.sent(create(ProbeMessageSchema, { body: { case: "treatmentResult", value: { outcome: Outcome.REJECTED } } }));
    expect(u.results).toHaveLength(1); // a refusal ran nothing
    for (let i = 0; i < MAX_UNCONFIRMED + 5; i++) u.sent(result(`r${i}`));
    expect(u.results).toHaveLength(MAX_UNCONFIRMED);
  });

  it("are logged as possibly undelivered when the session ends first (before 1.4)", async () => {
    const s = await healer("deaf", { version: "1.3" });
    const signer = new Signer();
    const [p, warnings] = probeFor(s.addr, { healerKeys: [signer.path] });
    await p.start();
    await ready(p);
    await s.healer.treat(signer.sign({ sessionId: s.healer.session, treatmentId: "lost?" }));
    expect((await s.healer.results.next()).outcome).toBe(Outcome.APPLIED);
    // A deaf healer answers no heartbeat: the session ends after three.
    await waitUntil(
      () => warnings.some((w) => w.includes("may not have reached the healer") && w.includes('"lost?"')),
      8000,
      "the warning",
    );
  });
});

describe("kept results (1.4)", () => {
  const result = (id: string, outcome: Outcome) => create(TreatmentResultSchema, { treatmentId: id, outcome });

  it("give up a refusal first past the bound, then the oldest", () => {
    const kept = new Results(() => 0);
    kept.on = true;
    expect(kept.keep(result("refused", Outcome.REJECTED))[0]).toBe(true);
    for (let i = 0; i < MAX_KEPT_RESULTS - 1; i++) kept.keep(result(`ran${i}`, Outcome.APPLIED));
    let [, gone] = kept.keep(result("one more", Outcome.APPLIED));
    expect(gone.map((k) => k.refusal)).toEqual([true]);
    [, gone] = kept.keep(result("and another", Outcome.APPLIED));
    expect(gone).toHaveLength(1);
    expect(gone[0]!.refusal).toBe(false);
    expect(kept.size).toBe(MAX_KEPT_RESULTS);
  });

  it(`give up what is older than ${KEPT_RESULT_AGE_MS / 60_000} minutes`, () => {
    let now = 0;
    const kept = new Results(() => now);
    kept.on = true;
    kept.keep(result("old", Outcome.APPLIED));
    now = KEPT_RESULT_AGE_MS;
    const [again, gone] = kept.due();
    expect([again.length, gone.length]).toEqual([0, 1]);
  });
});
