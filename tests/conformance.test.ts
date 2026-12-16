// The shared vectors: the same fingerprints, signatures and admission
// decisions as every other heals probe.

import { mkdtempSync, writeFileSync } from "node:fs";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fromBinary } from "@bufbuild/protobuf";
import { describe, expect, it } from "vitest";
import * as adm from "../src/admission.js";
import { fingerprint } from "../src/fingerprint.js";
import { SignedEnvelopeSchema, type SignedEnvelope } from "../src/gen/heals/v1/probe_pb.js";

interface Case {
  name: string;
  envelope_b64: string;
  expect: string;
  signature_valid: boolean;
  spends_nonce: boolean;
  context: {
    allowed_algorithms: string[];
    kill_switch: boolean;
    now: string;
    patient: string;
    registered: string[];
    seen_nonces_hex: string[];
    session_id: string;
    store_started_at: string;
    valid_params: boolean;
    within_limits: boolean;
  };
}

interface Vectors {
  admission: Case[];
  admission_order: string[];
  fingerprints: { fingerprint: string; kind: string; patient: string; source: string; subject: string }[];
  keys: { algorithm: string; key_id: string; public_key_hex: string }[];
}

const VECTORS = JSON.parse(
  readFileSync(new URL("./testdata/vectors.json", import.meta.url), "utf8"),
) as Vectors;

const KEYS = new Map(
  VECTORS.keys.map((k) => [k.key_id, adm.pinKey(k.algorithm, Buffer.from(k.public_key_hex, "hex"))]),
);

const envelope = (c: Case): SignedEnvelope =>
  fromBinary(SignedEnvelopeSchema, Buffer.from(c.envelope_b64, "base64"));

const ns = (iso: string): bigint => BigInt(Date.parse(iso)) * 1_000_000n;

describe("conformance vectors", () => {
  it("has the vectors this suite expects", () => {
    expect(VECTORS.fingerprints.length).toBe(4);
    expect(VECTORS.admission.length).toBe(30);
    expect(VECTORS.keys.map((k) => k.algorithm).sort()).toEqual(["ecdsa-p384-sha384", "ed25519", "ml-dsa-87"]);
  });

  it.each(VECTORS.fingerprints)("fingerprint $fingerprint", (f) => {
    expect(fingerprint(f.patient, f.kind, f.source, f.subject)).toBe(f.fingerprint);
  });

  it.each(VECTORS.admission)("signature: $name", (c) => {
    expect(adm.verify(envelope(c), KEYS, adm.ALGORITHMS) !== undefined).toBe(c.signature_valid);
  });

  it("exercises every algorithm", () => {
    const seen = new Set(
      VECTORS.admission
        .filter((c) => adm.verify(envelope(c), KEYS, adm.ALGORITHMS) !== undefined)
        .map((c) => envelope(c).algorithm),
    );
    expect([...seen].sort()).toEqual(["ecdsa-p384-sha384", "ed25519", "ml-dsa-87"]);
  });

  it.each(VECTORS.admission)("admission: $name", async (c) => {
    const cx = c.context;
    const { step, reason } = await adm.admit(envelope(c), {
      keys: KEYS,
      patient: cx.patient,
      now: ns(cx.now),
      seenNonce: (n) => cx.seen_nonces_hex.includes(Buffer.from(n).toString("hex")),
      registered: (r) => cx.registered.includes(r),
      killSwitch: cx.kill_switch,
      withinLimits: () => cx.within_limits,
      validate: () => {
        if (!cx.valid_params) throw new Error("invalid");
        return true;
      },
      allowedAlgorithms: cx.allowed_algorithms,
      storeStartedAt: ns(cx.store_started_at),
      sessionId: cx.session_id,
    });
    expect(reason ?? "ok").toBe(c.expect);
    expect(adm.spendsNonce(step, reason)).toBe(c.spends_nonce);
  });

  it("checks in the protocol's order", () => {
    expect(adm.ORDER).toEqual(VECTORS.admission_order);
  });
});

describe("pinned key files", () => {
  const dir = mkdtempSync(join(tmpdir(), "heals-keys-"));
  const file = (name: string, body: unknown): string => {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(body));
    return path;
  };
  const vec = (alg: string) => VECTORS.keys.find((k) => k.algorithm === alg)!;

  it("reads every algorithm", () => {
    const paths = VECTORS.keys.map((k) =>
      file(`${k.key_id}.json`, {
        key_id: k.key_id,
        algorithm: k.algorithm,
        public: Buffer.from(k.public_key_hex, "hex").toString("base64"),
      }),
    );
    const keys = adm.readPinned(paths);
    expect([...keys.keys()].sort()).toEqual(VECTORS.keys.map((k) => k.key_id).sort());
    for (const k of VECTORS.keys) {
      expect(Buffer.from(keys.get(k.key_id)!.public).toString("hex")).toBe(k.public_key_hex);
    }
  });

  it("refuses bad files, naming them", () => {
    const ml = Buffer.from(vec("ml-dsa-87").public_key_hex, "hex").toString("base64");
    for (const body of [
      { key_id: "k", algorithm: "rot13", public: ml },
      { key_id: "k", algorithm: "ml-dsa-87", public: "!!" },
      { key_id: "", algorithm: "ml-dsa-87", public: ml },
      { key_id: "k", algorithm: "ml-dsa-87", public: "AAEC" }, // wrong size
      // An Ed25519 key declared as ML-DSA-87 (or any mismatch) is refused.
      { key_id: "k", algorithm: "ml-dsa-87", public: Buffer.from(vec("ed25519").public_key_hex, "hex").toString("base64") },
      // A P-384 point that is not on the curve.
      { key_id: "k", algorithm: "ecdsa-p384-sha384", public: Buffer.from([4, ...new Uint8Array(96).fill(7)]).toString("base64") },
    ]) {
      const path = file("bad.json", body);
      expect(() => adm.readPinned([path])).toThrow(/bad\.json/);
    }
    expect(() => adm.readPinned([join(dir, "missing.json")])).toThrow(/missing\.json/);
  });
});

describe("label", () => {
  it("reads the ids of an unverified step off the wire", () => {
    const c = VECTORS.admission[0]!;
    expect(adm.label(envelope(c).payload)).toEqual(["tr-1", 0]);
  });

  it(`reads at most ${adm.MAX_LABEL_FIELDS} fields of it`, () => {
    // Fields 3, two bytes each, then the treatment id: past the bound it is not read.
    const junk = (n: number) => Array.from({ length: n }, () => [0x18, 0x01]).flat();
    const id = [0x0a, 0x02, 0x69, 0x64];
    expect(adm.label(Uint8Array.from([...junk(adm.MAX_LABEL_FIELDS - 1), ...id]))).toEqual(["id", 0]);
    expect(adm.label(Uint8Array.from([...junk(adm.MAX_LABEL_FIELDS), ...id]))).toEqual(["", 0]);
  });

  it("gives nothing for a malformed payload", () => {
    expect(adm.label(Uint8Array.from([0x0a, 0x05, 0x61]))).toEqual(["", 0]);
    expect(adm.label(Uint8Array.from([0x0f]))).toEqual(["", 0]);
    expect(adm.label(Uint8Array.from([0x0a, 0x01, 0xff]))).toEqual(["", 0]);
  });
});
