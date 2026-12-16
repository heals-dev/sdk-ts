/**
 * The checks a probe runs on a signed treatment step before running anything.
 *
 * The order is fixed by the protocol and is the same in every heals probe; the
 * first failure wins and nothing runs:
 *
 *     bad_signature -> patient_mismatch -> expired -> replay -> unknown_remedy ->
 *     kill_switch -> rate_limited -> invalid_params
 *
 * Signatures are verified by node:crypto on the OpenSSL Node links: ML-DSA-87
 * (pure, empty context, FIPS 204) needs OpenSSL 3.5 or later, which Node
 * ships from 22.20.0. The shared conformance vectors pin the behaviour across
 * languages.
 */

import { createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { fromBinary } from "@bufbuild/protobuf";
import type { Timestamp } from "@bufbuild/protobuf/wkt";
import {
  RejectReason,
  TreatmentStepSchema,
  type SignedEnvelope,
  type TreatmentStep,
} from "./gen/heals/v1/probe_pb.js";

export const MLDSA87 = "ml-dsa-87";
export const ECDSA_P384 = "ecdsa-p384-sha384";
export const ED25519 = "ed25519";
export const ALGORITHMS: readonly string[] = [MLDSA87, ECDSA_P384, ED25519];

/** CNSA-approved only; Ed25519 must be allowed explicitly. */
export const DEFAULT_ALLOWED: readonly string[] = [MLDSA87, ECDSA_P384];

const NS = 1_000_000_000n;
/** How far clocks may disagree, in nanoseconds: a step is still accepted this
 * long after expires_at, and may be issued this far in the future. */
export const SKEW_NS = 30n * NS;
/** The longest a step may be valid, from issued_at to expires_at, in
 * nanoseconds. With storeStartedAt it keeps every admissible step inside the
 * life of the probe's in-memory nonce store. */
export const MAX_LIFETIME_NS = 300n * NS;

/** Why a step was refused, in the order the checks run. */
export const Reason = {
  BAD_SIGNATURE: "bad_signature",
  PATIENT_MISMATCH: "patient_mismatch",
  EXPIRED: "expired",
  REPLAY: "replay",
  UNKNOWN_REMEDY: "unknown_remedy",
  KILL_SWITCH: "kill_switch",
  RATE_LIMITED: "rate_limited",
  INVALID_PARAMS: "invalid_params",
} as const;
export type Reason = (typeof Reason)[keyof typeof Reason];

/** The check order, as the protocol lists it. */
export const ORDER: readonly Reason[] = Object.values(Reason);

const WIRE: Record<Reason, RejectReason> = {
  bad_signature: RejectReason.BAD_SIGNATURE,
  patient_mismatch: RejectReason.PATIENT_MISMATCH,
  expired: RejectReason.EXPIRED,
  replay: RejectReason.REPLAY,
  unknown_remedy: RejectReason.UNKNOWN_REMEDY,
  kill_switch: RejectReason.KILL_SWITCH,
  rate_limited: RejectReason.RATE_LIMITED,
  invalid_params: RejectReason.INVALID_PARAMS,
};

/** The RejectReason enum value on the wire. */
export function wireReason(reason: Reason): RejectReason {
  return WIRE[reason];
}

const SPENDS: ReadonlySet<Reason> = new Set<Reason>([
  Reason.UNKNOWN_REMEDY,
  Reason.KILL_SWITCH,
  Reason.RATE_LIMITED,
  Reason.INVALID_PARAMS,
]);

/**
 * Whether admit's outcome uses up the step's nonce: an admitted step, or one
 * refused past the session check. A step refused for a passing reason (the
 * kill switch, a rate limit, its params) can't be sent again and run later in
 * the session.
 */
export function spendsNonce(step: TreatmentStep | undefined, reason: Reason | undefined): boolean {
  return step !== undefined && (reason === undefined || SPENDS.has(reason));
}

/** A pinned healer key: its algorithm, raw public key, and the key node:crypto verifies with. */
export interface PinnedKey {
  readonly algorithm: string;
  readonly public: Uint8Array;
  readonly key: KeyObject;
}

/** The probe's own state, passed in so the checks stay pure. Times are
 * nanoseconds since the Unix epoch. */
export interface Context {
  keys: ReadonlyMap<string, PinnedKey>;
  patient: string;
  now: bigint;
  seenNonce: (nonce: Uint8Array) => boolean;
  registered: (remedy: string) => boolean;
  killSwitch: boolean;
  withinLimits: (step: TreatmentStep) => boolean;
  /** Resolves true when the params are valid; false or a throw refuses. */
  validate: (step: TreatmentStep) => boolean | Promise<boolean>;
  allowedAlgorithms?: readonly string[];
  /** When the probe's nonce store was created. A step issued before it is
   * expired: the store can't know whether it already ran. No skew applies. */
  storeStartedAt?: bigint;
  /** The probe's current session (Welcome.session_id). A step issued for
   * another session, or for none, is a replay. Empty admits nothing. */
  sessionId: string;
  /** The latest expires_at of a step whose nonce the probe has forgotten. A
   * step that expires at or before it is a replay. */
  forgottenUntil?: bigint;
}

export interface Admission {
  /** The decoded step, when its signature verified. */
  step: TreatmentStep | undefined;
  /** Why it was refused; undefined when it may run. */
  reason: Reason | undefined;
}

/** Runs every check in order. */
export async function admit(envelope: SignedEnvelope, ctx: Context): Promise<Admission> {
  const step = verify(envelope, ctx.keys, ctx.allowedAlgorithms ?? DEFAULT_ALLOWED);
  if (step === undefined) {
    return { step: undefined, reason: Reason.BAD_SIGNATURE };
  }
  const checks: [() => boolean, Reason][] = [
    [() => step.patient === ctx.patient, Reason.PATIENT_MISMATCH],
    [() => fresh(step, ctx.now, ctx.storeStartedAt), Reason.EXPIRED],
    [() => ctx.sessionId !== "" && step.sessionId === ctx.sessionId, Reason.REPLAY],
    [() => !ctx.seenNonce(step.nonce), Reason.REPLAY],
    [() => !forgotten(step, ctx.forgottenUntil), Reason.REPLAY],
    [() => ctx.registered(step.remedy), Reason.UNKNOWN_REMEDY],
    [() => !ctx.killSwitch, Reason.KILL_SWITCH],
    [() => ctx.withinLimits(step), Reason.RATE_LIMITED],
  ];
  for (const [ok, reason] of checks) {
    if (!ok()) {
      return { step, reason };
    }
  }
  let valid: boolean;
  try {
    valid = (await ctx.validate(step)) === true;
  } catch {
    valid = false; // any refusal by the remedy means invalid params
  }
  return { step, reason: valid ? undefined : Reason.INVALID_PARAMS };
}

/** The step, if the envelope names its pinned key's algorithm, that algorithm
 * is allowed, and the signature verifies over the payload. */
export function verify(
  envelope: SignedEnvelope,
  keys: ReadonlyMap<string, PinnedKey>,
  allowed: readonly string[] = DEFAULT_ALLOWED,
): TreatmentStep | undefined {
  const key = keys.get(envelope.keyId);
  if (key === undefined || envelope.algorithm !== key.algorithm || !allowed.includes(key.algorithm)) {
    return undefined;
  }
  if (!signatureValid(key, envelope.payload, envelope.signature)) {
    return undefined;
  }
  try {
    return fromBinary(TreatmentStepSchema, envelope.payload);
  } catch {
    return undefined;
  }
}

function signatureValid(key: PinnedKey, payload: Uint8Array, signature: Uint8Array): boolean {
  try {
    switch (key.algorithm) {
      case MLDSA87:
      case ED25519:
        return cryptoVerify(null, payload, key.key, signature);
      case ECDSA_P384:
        return cryptoVerify("sha384", payload, { key: key.key, dsaEncoding: "der" }, signature);
      default:
        return false;
    }
  } catch {
    return false;
  }
}

/** A timestamp in nanoseconds since the epoch; undefined when it is outside
 * what a protobuf Timestamp may hold (years 1 to 9999, nanos 0 to 1e9-1). */
export function timestampNs(ts: Timestamp | undefined): bigint | undefined {
  if (ts === undefined) {
    return undefined;
  }
  const MIN = -62_135_596_800n; // 0001-01-01T00:00:00Z
  const MAX = 253_402_300_799n; // 9999-12-31T23:59:59Z
  if (ts.seconds < MIN || ts.seconds > MAX || ts.nanos < 0 || ts.nanos >= 1_000_000_000) {
    return undefined;
  }
  return ts.seconds * NS + BigInt(ts.nanos);
}

function fresh(step: TreatmentStep, now: bigint, storeStarted: bigint | undefined): boolean {
  const issued = timestampNs(step.issuedAt);
  const expires = timestampNs(step.expiresAt);
  if (issued === undefined || expires === undefined) {
    return false;
  }
  return (
    now <= expires + SKEW_NS &&
    issued <= now + SKEW_NS &&
    expires - issued <= MAX_LIFETIME_NS &&
    (storeStarted === undefined || issued >= storeStarted)
  );
}

function forgotten(step: TreatmentStep, until: bigint | undefined): boolean {
  if (until === undefined) {
    return false;
  }
  const expires = timestampNs(step.expiresAt);
  return expires === undefined || expires <= until;
}

// ---- Pinned keys --------------------------------------------------------------

// DER AlgorithmIdentifiers for the SubjectPublicKeyInfo each raw key is wrapped
// in: the algorithm is fixed here, by the pinned key's declared algorithm,
// never read from the key bytes.
const ALG_ID: Record<string, Uint8Array> = {
  // id-ml-dsa-87, 2.16.840.1.101.3.4.3.19 (RFC 9881), no parameters
  [MLDSA87]: Uint8Array.from([0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]),
  // id-ecPublicKey 1.2.840.10045.2.1, secp384r1 1.3.132.0.34
  [ECDSA_P384]: Uint8Array.from([
    0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
  ]),
  // id-Ed25519 1.3.101.112
  [ED25519]: Uint8Array.from([0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]),
};

const RAW_SIZES: Record<string, readonly number[]> = {
  [MLDSA87]: [2592],
  [ECDSA_P384]: [97, 49], // uncompressed or compressed point
  [ED25519]: [32],
};

function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return [0x80 | bytes.length, ...bytes];
}

function spki(algorithm: string, raw: Uint8Array): Buffer {
  const algId = ALG_ID[algorithm];
  if (algId === undefined) {
    throw new Error(`unknown algorithm ${JSON.stringify(algorithm)}`);
  }
  const bitString = [0x03, ...derLength(raw.length + 1), 0x00];
  const body = Buffer.concat([algId, Buffer.from(bitString), raw]);
  return Buffer.concat([Buffer.from([0x30, ...derLength(body.length)]), body]);
}

/** A pinned key from its algorithm and raw public key bytes. Throws when the
 * key is malformed, or when this Node's OpenSSL can't verify the algorithm
 * (ML-DSA-87 needs OpenSSL 3.5, Node 22.20 or later). */
export function pinKey(algorithm: string, raw: Uint8Array): PinnedKey {
  const sizes = RAW_SIZES[algorithm];
  if (sizes === undefined) {
    throw new Error(`unknown algorithm ${JSON.stringify(algorithm)}`);
  }
  if (!sizes.includes(raw.length)) {
    throw new Error(`a ${algorithm} public key is ${sizes.join(" or ")} bytes, not ${raw.length}`);
  }
  let key: KeyObject;
  try {
    key = createPublicKey({ key: spki(algorithm, raw), format: "der", type: "spki" });
  } catch (err) {
    if (algorithm === MLDSA87 && !mldsaSupported()) {
      throw new Error(mldsaRequirement());
    }
    throw new Error(`bad ${algorithm} public key: ${err instanceof Error ? err.message : String(err)}`);
  }
  // The key node:crypto made must be the one declared.
  const type = key.asymmetricKeyType;
  const ok =
    algorithm === MLDSA87
      ? type === undefined || type === ("ml-dsa-87" as string)
      : algorithm === ECDSA_P384
        ? type === "ec" && key.asymmetricKeyDetails?.namedCurve === "secp384r1"
        : type === "ed25519";
  if (!ok) {
    throw new Error(`public key is not ${algorithm}`);
  }
  return { algorithm, public: Uint8Array.from(raw), key };
}

let mldsa: boolean | undefined;

/** Whether this Node's OpenSSL verifies ML-DSA-87 (OpenSSL 3.5 or later). */
export function mldsaSupported(): boolean {
  if (mldsa === undefined) {
    try {
      createPublicKey({ key: spki(MLDSA87, new Uint8Array(2592)), format: "der", type: "spki" });
      mldsa = true;
    } catch {
      mldsa = false;
    }
  }
  return mldsa;
}

export function mldsaRequirement(): string {
  return (
    "heals: ML-DSA-87 step signatures need OpenSSL 3.5 or later (Node 22.20.0 or later); " +
    `this is Node ${process.versions.node} with OpenSSL ${process.versions.openssl}`
  );
}

/** Reads the healer's public key files ({"key_id", "algorithm", "public"},
 * base64 key), the format of heals' key files. Throws Error naming the file. */
export function readPinned(paths: Iterable<string>): Map<string, PinnedKey> {
  const keys = new Map<string, PinnedKey>();
  for (const path of paths) {
    let data: unknown;
    try {
      data = JSON.parse(readFileSync(path, "utf8"));
    } catch (err) {
      throw new Error(`${path}: ${err instanceof Error ? err.message : String(err)}`);
    }
    const rec = (typeof data === "object" && data !== null ? data : {}) as Record<string, unknown>;
    const algorithm = rec["algorithm"];
    const keyId = rec["key_id"];
    const pub = rec["public"];
    if (typeof algorithm !== "string" || !ALGORITHMS.includes(algorithm)) {
      throw new Error(`${path}: unknown algorithm ${JSON.stringify(algorithm)}`);
    }
    if (typeof keyId !== "string" || keyId === "" || typeof pub !== "string" || pub === "") {
      throw new Error(`${path}: missing key id or public key`);
    }
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(pub) || pub.length % 4 !== 0) {
      throw new Error(`${path}: bad public key`);
    }
    try {
      keys.set(keyId, pinKey(algorithm, Buffer.from(pub, "base64")));
    } catch (err) {
      throw new Error(`${path}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return keys;
}

// ---- Naming a refusal ------------------------------------------------------------

/** The most fields label reads. A TreatmentStep has about a dozen, its ids
 * first. */
export const MAX_LABEL_FIELDS = 32;

/**
 * The treatment_id (field 1) and step_index (field 2) of an unverified
 * TreatmentStep payload, read off the wire: every other field is skipped by
 * its wire type, never decoded, so a peer without the signing key can't make
 * a refusal cost a parse of its params. ["", 0] when the payload is not well
 * formed.
 */
export function label(payload: Uint8Array): [string, number] {
  let treatmentId: Uint8Array = new Uint8Array();
  let stepIndex = 0;
  let i = 0;
  const n = payload.length;
  const varint = (): bigint => {
    let value = 0n;
    for (let shift = 0n; shift < 70n; shift += 7n) {
      if (i >= n) throw new RangeError("short");
      const b = payload[i++]!;
      value |= BigInt(b & 0x7f) << shift;
      if (b < 0x80) return value;
    }
    throw new RangeError("long");
  };
  try {
    for (let f = 0; f < MAX_LABEL_FIELDS && i < n; f++) {
      const tag = varint();
      const field = tag >> 3n;
      const wire = Number(tag & 7n);
      if (wire === 0) {
        const value = varint();
        if (field === 2n) stepIndex = Number(value & 0xffffffffn);
      } else if (wire === 2) {
        const size = Number(varint());
        if (i + size > n) return ["", 0];
        if (field === 1n) treatmentId = payload.subarray(i, i + size);
        i += size;
      } else if (wire === 1 || wire === 5) {
        i += wire === 1 ? 8 : 4;
        if (i > n) return ["", 0];
      } else {
        return ["", 0];
      }
    }
    return [new TextDecoder("utf-8", { fatal: true }).decode(treatmentId), stepIndex];
  } catch {
    return ["", 0];
  }
}
