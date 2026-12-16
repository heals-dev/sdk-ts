// Signals as the probe sends them: their time, their data cleaned within the
// size budget, their names and fingerprint, and the buffer that holds them
// while the healer is unreachable.

import { describe, expect, it } from "vitest";
import * as heals from "../src/index.js";
import { timestampMs } from "@bufbuild/protobuf/wkt";
import { create, fromBinary } from "@bufbuild/protobuf";
import { SignalSchema, type Signal as PbSignal } from "../src/gen/heals/v1/probe_pb.js";
import { Link, MAX_SIGNAL_BYTES } from "../src/link.js";

const quiet = { debug() {}, info() {}, warn() {} };

function probe(): heals.Probe {
  return new heals.Probe({ patient: "payments", healer: "127.0.0.1:1", logger: quiet });
}

/** The signal as the probe would send it (undefined: dropped as too large). */
function wire(p: heals.Probe, s: heals.Signal): PbSignal | undefined {
  return (p as unknown as { wire(s: heals.Signal): PbSignal | undefined }).wire(s);
}

describe("a signal's time", () => {
  it("is the one given, or now when it is unset, invalid or out of a Timestamp's range", () => {
    const p = probe();
    const at = new Date("2026-12-16T10:00:00.123Z");
    expect(timestampMs(wire(p, { kind: "k", source: "s", at })!.time!)).toBe(at.getTime());
    for (const bad of [new Date(NaN), new Date(-62_135_596_800_001), new Date(253_402_300_800_000), new Date(8.64e15)]) {
      const before = Date.now();
      const sent = timestampMs(wire(p, { kind: "k", source: "s", at: bad })!.time!);
      expect(sent).toBeGreaterThanOrEqual(before);
      expect(sent).toBeLessThanOrEqual(Date.now());
    }
    // The edges of the range are kept.
    expect(timestampMs(wire(p, { kind: "k", source: "s", at: new Date(-62_135_596_800_000) })!.time!)).toBe(
      -62_135_596_800_000,
    );
    expect(() => wire(p, { kind: "k", source: "s", at: 5 as unknown as Date })).toThrow(heals.HealsError);
  });
});

describe("signal data", () => {
  it("takes a Uint8Array as its base64, charged to the budget before it is made", () => {
    const p = probe();
    expect(wire(p, { kind: "k", source: "s", data: { b: Uint8Array.from([0, 1, 254, 255]) } })!.data).toEqual({
      b: "AAH+/w==",
    });
    const big = new Uint8Array(MAX_SIGNAL_BYTES);
    expect(wire(p, { kind: "k", source: "s", data: { b: big } })).toBeUndefined();
  });

  it("drops data surely too large without converting it: a huge list costs no copy", () => {
    const p = probe();
    const huge = new Array<number>(5_000_000).fill(1);
    const started = performance.now();
    expect(wire(p, { kind: "k", source: "s", data: { huge } })).toBeUndefined();
    expect(performance.now() - started).toBeLessThan(500);
  });

  it("charges the kind, source and subject to the budget first: a huge one is dropped, not refused", () => {
    const p = probe();
    expect(wire(p, { kind: "k".repeat(MAX_SIGNAL_BYTES + 1), source: "s" })).toBeUndefined();
    p.signal("k".repeat(MAX_SIGNAL_BYTES + 1), "s");
    expect(p.status().buffered).toBe(0);
  });
});

describe("crash", () => {
  it("reports an error whose text can't be rendered", () => {
    const p = probe();
    const err = new Error("x");
    Object.defineProperty(err, "message", {
      get() {
        throw new Error("no text");
      },
    });
    expect(() => p.crash("worker", "orders", err)).not.toThrow();
    expect(p.status().buffered).toBe(1);
  });
});

describe("a signal's names", () => {
  it("make the fingerprint from the whole kind; the type carries 200 characters of it", () => {
    const p = probe();
    const kind = "k".repeat(300);
    const s = wire(p, { kind, source: "src", subject: "sub" })!;
    expect(s.type).toBe("heals.signal." + "k".repeat(200));
    expect(s.fingerprint).toBe(heals.fingerprint("payments", kind, "src", "sub"));
  });

  it("must be valid Unicode in the patient and a remedy", () => {
    expect(() => new heals.Probe({ patient: "pay\uD800", healer: "127.0.0.1:1" })).toThrow(heals.HealsError);
    const p = probe();
    const remedy = { description: "d", apply: () => null, rollback: () => undefined };
    expect(() => p.remedy({ ...remedy, name: "bad\uDC00" })).toThrow(heals.HealsError);
    expect(() => p.remedy({ ...remedy, name: "ok", description: "\uD800" })).toThrow(heals.HealsError);
  });
});

/** A signal for the buffer, of a kind and source, about subject. */
function sig(kind: string, source: string, subject = ""): PbSignal {
  return create(SignalSchema, {
    id: `${kind}/${source}/${subject}`,
    type: "heals.signal." + kind,
    source,
    subject,
    fingerprint: heals.fingerprint("payments", kind, source, subject),
  });
}

/** The ids of what the link has buffered, oldest first. */
function buffered(link: Link): string[] {
  return (link as unknown as { buf: Uint8Array[] }).buf.map((b) => fromBinary(SignalSchema, b).id);
}

describe("the buffer", () => {
  it("drops a flood's own repeats, not other signals", () => {
    const link = new Link({ addr: "127.0.0.1:1", patient: "payments", probeKind: "t", probeVersion: "0", maxBuffer: 3, logger: quiet });
    link.enqueue(sig("crash", "a"));
    link.enqueue(sig("crash", "b"));
    for (let i = 0; i < 5; i++) link.enqueue(sig("crash", "flood"));
    expect(buffered(link)).toEqual(["crash/a/", "crash/b/", "crash/flood/"]);
    expect(link.stats().dropped).toBe(4);
  });

  it("drops from the kind and source with the most first, whatever its subjects", () => {
    const link = new Link({ addr: "127.0.0.1:1", patient: "payments", probeKind: "t", probeVersion: "0", maxBuffer: 4, logger: quiet });
    link.enqueue(sig("crash", "a", "x"));
    link.enqueue(sig("crash", "a", "x"));
    for (let i = 0; i < 6; i++) link.enqueue(sig("crash", "input", `client-${i}`));
    // The flood with varying subjects pushes out its own oldest; "a" keeps both.
    expect(buffered(link)).toEqual(["crash/a/x", "crash/a/x", "crash/input/client-4", "crash/input/client-5"]);
  });

  it("drops a signal over MAX_SIGNAL_BYTES encoded as it is buffered", () => {
    const link = new Link({ addr: "127.0.0.1:1", patient: "payments", probeKind: "t", probeVersion: "0", logger: quiet });
    const big = sig("crash", "a");
    big.subject = "x".repeat(MAX_SIGNAL_BYTES);
    link.enqueue(big);
    expect([link.stats().buffered, link.stats().dropped]).toEqual([0, 1]);
  });
});
