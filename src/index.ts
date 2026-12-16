/**
 * The heals probe for Node.js services.
 *
 * Register the remedies your service allows, report what goes wrong, and the
 * healer can run those remedies for you: signed by the healer, checked here
 * first.
 *
 *     import * as heals from "@heals-dev/sdk";
 *
 *     const probe = new heals.Probe({
 *       patient: "payments",
 *       healer: "healer.internal:7443",
 *       credentials: heals.clientTls("probe.crt", "probe.key", "ca.crt"),
 *       healerKeys: ["/etc/heals/healer.pub.json"],
 *     });
 *     probe.remedy({ name: "quarantine_message", level: 2, ... });
 *     await probe.start();
 *     probe.crash("consumer", "payments", err);
 *
 * The probe dials out to the healer (the service opens no port) over gRPC
 * with mutual TLS 1.3 and ML-KEM-1024 key exchange, streams signals with
 * delivery acknowledgements, and runs a treatment step only after the
 * admission checks every heals probe runs, in the same order.
 */

import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { randomBytes } from "node:crypto";
import * as adm from "./admission.js";
import { HealsError } from "./errors.js";
import { fingerprint } from "./fingerprint.js";
import {
  RemedyDescriptorSchema,
  Severity as PbSeverity,
  SignalSchema,
  type RemedyDescriptor,
  type Signal as PbSignal,
  type SignedEnvelope,
  type TreatmentResult,
} from "./gen/heals/v1/probe_pb.js";
import { Link, MAX_SIGNAL_BYTES, type LinkState } from "./link.js";

import { clean, describe } from "./text.js";
import { joinAddr, plaintextTarget, splitAddr, type TlsCredentials } from "./tls.js";
import { Executor } from "./treat.js";
import {
  BlastRadius,
  defaultLogger,
  Domain,
  Reversibility,
  type JsonObject,
  type JsonValue,
  type Logger,
  type Remedy,
  type Severity,
  type Signal,
} from "./types.js";

export { HealsError } from "./errors.js";
export { fingerprint } from "./fingerprint.js";
export { PROTOCOL_VERSION } from "./link.js";
export { smokeNoop } from "./smoke.js";
export { clientTls, profileSupport, HEALER_ID, GROUPS, CIPHERSUITE, type ClientTlsOptions, type TlsCredentials } from "./tls.js";
export {
  BlastRadius,
  Domain,
  Reversibility,
  type JsonObject,
  type JsonValue,
  type Logger,
  type Params,
  type Remedy,
  type RemedyContext,
  type Severity,
  type Signal,
} from "./types.js";
export { ALGORITHMS, DEFAULT_ALLOWED, ECDSA_P384, ED25519, MLDSA87, mldsaSupported } from "./admission.js";

/** Version of this SDK, sent in Hello. */
export const VERSION = "0.1.0";

const SEVERITIES: Record<Severity, PbSeverity> = {
  debug: PbSeverity.DEBUG,
  info: PbSeverity.INFO,
  warning: PbSeverity.WARNING,
  error: PbSeverity.ERROR,
  critical: PbSeverity.CRITICAL,
};

/** The deepest signal data may nest: the data object is level 1, and each
 * object or list in it one more. Deeper data is refused (HealsError). */
export const MAX_DATA_DEPTH = 16;

/** What a protobuf Timestamp holds: 0001-01-01T00:00:00Z to
 * 9999-12-31T23:59:59.999Z, in milliseconds since the epoch. */
const MIN_TIME_MS = -62_135_596_800_000;
const MAX_TIME_MS = 253_402_300_799_999;

/** How the probe reaches the healer and what it allows. */
export interface Config {
  /** the service's patient name */
  patient: string;
  /** host:port of the healer */
  healer: string;
  /** Mutual TLS from clientTls. Without it the link is plaintext, allowed
   * only to a healer on loopback (127.0.0.0/8, ::1, or a name that resolves
   * only to them). */
  credentials?: TlsCredentials;
  /** The name in the healer's certificate, when `healer` is an IP address. */
  serverName?: string;
  /** Public key files of the healer to pin; without them no treatment runs. */
  healerKeys?: string[];
  /** Ed25519 is refused unless listed here; the default is ML-DSA-87 and ECDSA P-384. */
  allowedAlgorithms?: readonly string[];
  /** Start with treatments refused. */
  killSwitch?: boolean;
  /** 0 refuses every step (rate_limited). Default 6. */
  maxTreatmentsPerMinute?: number;
  /** Milliseconds for one remedy (and its validate). Default 10 000. */
  remedyTimeoutMs?: number;
  /** Treatments running or waiting at once; more are refused as rate_limited. Default 4. */
  maxTreatmentsInFlight?: number;
  flushEveryMs?: number;
  maxBuffer?: number;
  maxPending?: number;
  minBackoffMs?: number;
  maxBackoffMs?: number;
  logger?: Logger;
}

/** The link's state. */
export interface Status {
  state: LinkState;
  session: string;
  buffered: number;
  /** batches waiting for an acknowledgement */
  pending: number;
  /** treatment results waiting for an acknowledgement (protocol 1.4) */
  keptResults: number;
}

/** One service's connection to heals. */
export class Probe {
  private readonly cfg: Config;
  private readonly keys: Map<string, adm.PinnedKey>;
  private readonly remedies = new Map<string, Remedy<any>>();
  private readonly host: string;
  private readonly port: number;
  private readonly log: Logger;
  private started = false;
  private executor: Executor | undefined;
  private readonly link: Link;
  private killSwitch: boolean;

  constructor(config: Config) {
    if (!config.patient || !config.healer) {
      throw new HealsError("heals: Config.patient and Config.healer are required");
    }
    if (!config.patient.isWellFormed()) {
      throw new HealsError("heals: Config.patient must be valid Unicode (no lone surrogates)");
    }
    if (config.patient.includes("\x1f")) {
      throw new HealsError("heals: Config.patient may not contain the byte 0x1F");
    }
    [this.host, this.port] = splitAddr(config.healer);
    this.cfg = { ...config };
    this.log = config.logger ?? defaultLogger;
    this.killSwitch = config.killSwitch ?? false;
    try {
      this.keys = adm.readPinned(config.healerKeys ?? []);
    } catch (err) {
      throw new HealsError(`heals: healer keys: ${err instanceof Error ? err.message : String(err)}`);
    }
    const credentials = config.credentials;
    // Built now, so signals reported before start() are buffered (bounded,
    // with the same drop rule); it dials only at start().
    this.link = new Link({
      addr: config.healer,
      patient: config.patient,
      probeKind: "sdk-ts",
      probeVersion: VERSION,
      credentials: credentials === undefined ? undefined : () => credentials.channelCredentials(),
      serverName: config.serverName,
      remedies: () => this.descriptors(),
      treat: (envelope: SignedEnvelope, session: string, live: () => boolean) => this.executor!.handle(envelope, session, live),
      undelivered: (results: TreatmentResult[]) => this.executor!.undeliveredMany(results),
      ...(config.flushEveryMs === undefined ? {} : { flushEveryMs: config.flushEveryMs }),
      ...(config.maxBuffer === undefined ? {} : { maxBuffer: config.maxBuffer }),
      ...(config.maxPending === undefined ? {} : { maxPending: config.maxPending }),
      ...(config.minBackoffMs === undefined ? {} : { minBackoffMs: config.minBackoffMs }),
      ...(config.maxBackoffMs === undefined ? {} : { maxBackoffMs: config.maxBackoffMs }),
      ...(config.maxTreatmentsInFlight === undefined ? {} : { maxInFlight: config.maxTreatmentsInFlight }),
      logger: this.log,
    });
  }

  /** Registers a remedy the healer may ask for. Register them all before
   * start(): the list goes to the healer in Hello. */
  remedy<U>(remedy: Remedy<U>): void {
    checkRemedy(remedy);
    if (this.started) {
      throw new HealsError("heals: register remedies before start()");
    }
    if (this.remedies.has(remedy.name)) {
      throw new HealsError(`heals: remedy ${JSON.stringify(remedy.name)} registered twice`);
    }
    this.remedies.set(remedy.name, remedy);
  }

  /**
   * Connects to the healer in the background and keeps reconnecting until
   * stop(). Signals reported before the link is up are buffered. Rejects
   * with HealsError, and connects nowhere, when the link would be plaintext
   * to a healer not on loopback.
   */
  async start(): Promise<void> {
    if (this.started) return;
    this.started = true;
    let dial = this.cfg.healer;
    if (this.cfg.credentials === undefined) {
      // Plaintext only to this machine. A name is resolved once, every
      // address must be loopback, and the link dials that address.
      const target = await plaintextTarget(this.host);
      if (target === undefined) {
        this.started = false;
        throw new HealsError(
          `heals: plaintext to ${this.cfg.healer} refused; use clientTls, or a healer on loopback ` +
            "(127.0.0.0/8, ::1, or a name that resolves only to them)",
        );
      }
      dial = joinAddr(target, this.port);
    }
    this.executor = new Executor({
      patient: this.cfg.patient,
      keys: this.keys,
      remedies: new Map(this.remedies),
      killSwitch: this.killSwitch,
      perMinute: this.cfg.maxTreatmentsPerMinute ?? 6,
      timeoutMs: this.cfg.remedyTimeoutMs ?? 10_000,
      allowed: this.cfg.allowedAlgorithms ?? adm.DEFAULT_ALLOWED,
      logger: this.log,
    });
    this.link.start(dial);
  }

  /** Closes the link. */
  async stop(): Promise<void> {
    await this.link.stop();
  }

  /** With it on, no treatment from the healer runs here, whatever its signature. */
  setKillSwitch(on: boolean): void {
    this.killSwitch = on;
    this.executor?.setKillSwitch(on);
  }

  status(): Status {
    const s = this.link.stats();
    return { state: s.state, session: s.session, buffered: s.buffered, pending: s.pending, keptResults: s.keptResults };
  }

  /** Reports something that went wrong. Repeats with the same kind, source
   * and subject become one incident. */
  signal(
    kind: string,
    source: string,
    opts: { subject?: string; severity?: Severity; data?: Record<string, unknown>; at?: Date } = {},
  ): void {
    this.report({ kind, source, ...opts });
  }

  /** Reports a crash of source about subject, with the error's text as the
   * reason (cut to 200 characters). */
  crash(source: string, subject = "", error?: unknown): void {
    const reason = error === undefined ? "" : describe(error);
    this.signal("crash", source, { subject, severity: "error", data: { reason } });
  }

  /** Reports a Signal. Throws HealsError, and only that, for a signal that
   * can't be sent: no kind or source, an unknown severity, or data that isn't
   * JSON-like. A signal over MAX_SIGNAL_BYTES encoded is dropped and counted. */
  report(signal: Signal): void {
    const wired = this.wire(signal);
    if (wired === undefined) {
      this.link.drop();
    } else {
      this.link.enqueue(wired);
    }
  }

  private wire(s: Signal): PbSignal | undefined {
    if (!s.kind || !s.source) {
      throw new HealsError("heals: a signal needs a kind and a source");
    }
    const severity = s.severity ?? "error";
    if (!Object.hasOwn(SEVERITIES, severity)) {
      throw new HealsError(`heals: unknown severity ${JSON.stringify(severity)}`);
    }
    if (s.at !== undefined && !(s.at instanceof Date)) {
      throw new HealsError("heals: a signal's at must be a Date");
    }
    const budget = { left: MAX_SIGNAL_BYTES };
    let data: JsonObject;
    try {
      spend(budget, s.kind.length + Math.min(s.source.length, 200) + Math.min((s.subject ?? "").length, 200));
      data = cleanObject(s.data ?? {}, 1, budget);
    } catch (err) {
      if (err instanceof TooLarge) return undefined;
      throw new HealsError(`heals: signal data must be JSON-like: ${describe(err)}`);
    }
    // 0x1F joins the fingerprint's fields: in a source or subject it becomes U+FFFD.
    const source = clean(s.source, 200).replaceAll("\x1f", "�");
    const subject = clean(s.subject ?? "", 200).replaceAll("\x1f", "�");
    // The whole kind makes the fingerprint, as in every heals probe; the
    // type sent carries at most 200 characters of it.
    const kind = clean(s.kind, s.kind.length).replaceAll("\x1f", "�");
    // An unset time, an invalid Date, or one a Timestamp can't hold (outside
    // years 1 to 9999: an epoch value gone wrong, say) goes as now: the healer
    // can't use the signal, or the batch that carries it, otherwise.
    const atMs = s.at?.getTime();
    const at = timestampFromMs(atMs !== undefined && atMs >= MIN_TIME_MS && atMs <= MAX_TIME_MS ? atMs : Date.now());
    return create(SignalSchema, {
      id: randomBytes(16).toString("hex"),
      source,
      type: "heals.signal." + kind.slice(0, 200).toWellFormed(),
      subject,
      time: at,
      data,
      patient: this.cfg.patient,
      severity: SEVERITIES[severity],
      fingerprint: fingerprint(this.cfg.patient, kind, source, subject),
    });
  }

  private descriptors(): RemedyDescriptor[] {
    return [...this.remedies.keys()].sort().map((name) => {
      const r = this.remedies.get(name)!;
      return create(RemedyDescriptorSchema, {
        name: r.name,
        domain: r.domain ?? Domain.APP,
        level: r.level ?? 0,
        reversibility: r.reversibility ?? Reversibility.REVERSIBLE,
        blastRadius: r.blastRadius ?? BlastRadius.PROCESS,
        description: r.description,
      });
    });
  }
}

function checkRemedy<U>(r: Remedy<U>): void {
  if (!r.name) {
    throw new HealsError("heals: a remedy needs a name");
  }
  if (typeof r.name !== "string" || !r.name.isWellFormed() || (typeof r.description === "string" && !r.description.isWellFormed())) {
    throw new HealsError("heals: a remedy's name and description must be valid Unicode (no lone surrogates)");
  }
  const level = r.level ?? 0;
  if (!Number.isInteger(level) || level < 0 || level > 4) {
    throw new HealsError(`heals: remedy ${JSON.stringify(r.name)}: level must be 0 to 4`);
  }
  if (!r.description) {
    throw new HealsError(`heals: remedy ${JSON.stringify(r.name)} needs a description`);
  }
  if (typeof r.apply !== "function") {
    throw new HealsError(`heals: remedy ${JSON.stringify(r.name)} needs apply`);
  }
  if ((r.reversibility ?? Reversibility.REVERSIBLE) !== Reversibility.FORWARD_ONLY && r.rollback === undefined) {
    throw new HealsError(`heals: remedy ${JSON.stringify(r.name)} can be undone, so it needs rollback`);
  }
}

class TooLarge extends Error {}

function spend(budget: { left: number }, n: number): void {
  budget.left -= n;
  if (budget.left < 0) throw new TooLarge();
}

/** value as JSON for a Struct: strings made valid UTF-8 and bounded, NaN and
 * infinities as their proto3 JSON spelling, undefined members left out. Past
 * MAX_DATA_DEPTH, or for anything not JSON-like, it throws; past the budget,
 * TooLarge. */
function cleanValue(value: unknown, depth: number, budget: { left: number }): JsonValue {
  if (typeof value === "string") {
    const text = clean(value, 1000);
    spend(budget, text.length);
    return text;
  }
  if (typeof value === "number") {
    if (Number.isNaN(value)) return "NaN";
    if (!Number.isFinite(value)) return value > 0 ? "Infinity" : "-Infinity";
    spend(budget, 2);
    return value;
  }
  if (value instanceof Uint8Array) {
    // Sent as its base64, as protobuf's JSON gives bytes: spent before it is made.
    spend(budget, 4 * Math.ceil(value.length / 3));
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("base64");
  }
  if (typeof value === "boolean" || value === null) {
    spend(budget, 2);
    return value;
  }
  if (Array.isArray(value)) {
    if (depth > MAX_DATA_DEPTH) throw new Error(`nested deeper than ${MAX_DATA_DEPTH} levels`);
    spend(budget, 2 * value.length);
    return value.map((v) => cleanValue(v, depth + 1, budget));
  }
  if (typeof value === "object" && isPlain(value)) {
    return cleanObject(value as Record<string, unknown>, depth, budget);
  }
  throw new Error(`${value === undefined ? "undefined" : typeof value} is not JSON-like`);
}

function cleanObject(value: Record<string, unknown>, depth: number, budget: { left: number }): JsonObject {
  if (typeof value !== "object" || value === null || !isPlain(value)) {
    throw new Error("data must be a plain object");
  }
  if (depth > MAX_DATA_DEPTH) throw new Error(`nested deeper than ${MAX_DATA_DEPTH} levels`);
  const entries = Object.entries(value).filter(([, v]) => v !== undefined);
  spend(budget, 2 * entries.length);
  const out: JsonObject = {};
  for (const [k, v] of entries) {
    const key = clean(k, 200);
    spend(budget, key.length);
    out[key] = cleanValue(v, depth + 1, budget);
  }
  return out;
}

function isPlain(value: object): boolean {
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

