/**
 * One patient's connection to the healer, over the heals probe protocol.
 *
 * The link speaks gRPC with @grpc/grpc-js: dial out, Hello, wait for Welcome,
 * then signal batches and heartbeats on one bidirectional stream. A bounded
 * buffer holds signals while the healer is unreachable; when it is full the
 * oldest signal of the fingerprint with the most buffered, within the kind and
 * source with the most, is dropped and counted (so one noisy signal can't push
 * out the others), and the count goes out with the next batch.
 *
 * Delivery (1.2): a healer that announces a version in Welcome acknowledges
 * batches. Each batch carries a batch_id and stays pending until its
 * BatchAck; after a reconnect pending batches are sent again, oldest first:
 * the oldest alone, the rest once the healer acknowledges it; an ack with
 * retry sends the batch again at the next heartbeat. Pending batches are
 * bounded: at the bound no new batch is sent and signals wait in the buffer.
 * A batch sent MAX_BATCH_SENDS times without an ack is given up and reported
 * as dropped. A 1.1 healer (no version in Welcome) gets batch_id 0 and nothing
 * is kept.
 *
 * Results (1.4): every TreatmentResult names the session its step came on.
 * With a 1.4 healer the link keeps each result until its ResultAck, and after
 * a reconnect sends every kept one again, oldest first and unchanged, right
 * after Welcome and before any batch. At most MAX_KEPT_RESULTS are kept, none
 * longer than KEPT_RESULT_AGE_MS; past the count a kept refusal is given up
 * first (a step past the in-flight bound is refused unchecked, so refusals
 * can't push out a step that ran), then the oldest; past the age the oldest.
 * One given up is logged, and rolled back here if it was never sent. With an
 * older healer nothing is kept: a result that could not go out on its own
 * session is handed to `undelivered` (the executor rolls an applied step
 * back), and one sent but not yet confirmed when its session ends is logged
 * as possibly undelivered: a send completes when the bytes are handed to the
 * transport, and the healer's answer to a later heartbeat is what confirms it
 * (it reads in order and answers every heartbeat).
 *
 * Each Hello carries 16 fresh random bytes; a Welcome whose session id doesn't
 * start with their hex and "." is not for this connection, and the link drops
 * it and reconnects. Connecting and the Welcome each have a deadline, a
 * message from the healer may be at most MAX_RECV_BYTES, the healer may send
 * at most MAX_HEALER_MESSAGES_PER_MINUTE messages (counted across reconnects),
 * a message that can't be sent within SEND_TIMEOUT_MS ends the session, and a
 * healer silent for IDLE_HEARTBEATS heartbeat intervals is taken as gone. A
 * session lasts at most MAX_SESSION_AGE_MS (less up to 10% jitter), so the
 * healer's certificate (and CRL) is checked again at least hourly: it ends
 * once none of its steps runs and none of its results waits to go out or to
 * be confirmed, and at the latest a tenth of the age later, whatever is in
 * flight (a send the healer drags out too). The healer's headers and
 * trailers may be at most MAX_HEADER_LIST_BYTES, and no service config is
 * taken from DNS.
 */

import { randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { timestampNow } from "@bufbuild/protobuf/wkt";
import * as grpc from "@grpc/grpc-js";
import * as adm from "./admission.js";
import {
  HealerMessageSchema,
  HelloSchema,
  Outcome,
  ProbeMessageSchema,
  SignalBatchSchema,
  SignalSchema,
  SignedEnvelopeSchema,
  TreatmentResultSchema,
  type BatchAck,
  type HealerMessage,
  type ProbeMessage,
  type RemedyDescriptor,
  type ResultAck,
  type Signal,
  type SignalBatch,
  type SignedEnvelope,
  type TreatmentResult,
  type Welcome,
} from "./gen/heals/v1/probe_pb.js";
import { quoted } from "./text.js";
import { rejected } from "./treat.js";
import { defaultLogger, type Logger } from "./types.js";

/** The probe protocol version this link speaks. */
export const PROTOCOL_VERSION = "1.4";
const METHOD = "/heals.v1.ProbeLink/Connect";

/** How long connecting (TCP and TLS) may take. */
export const CONNECT_TIMEOUT_MS = 10_000;
/** How long a healer has to answer Hello. */
export const WELCOME_TIMEOUT_MS = 10_000;
/** How long one message to the healer may take to send; past it, reconnect. */
export const SEND_TIMEOUT_MS = 30_000;
/** The largest message the healer may send. */
export const MAX_RECV_BYTES = 64 << 10;
/** The most header bytes (headers and trailers, uncompressed) the healer may
 * send on the stream: Node's HTTP/2 default (maxHeaderListSize), which
 * grpc-js keeps; past it Node resets the stream, and the session ends. */
export const MAX_HEADER_LIST_BYTES = 64 << 10;
/** A signal larger than this once encoded is dropped and counted. */
export const MAX_SIGNAL_BYTES = 64 << 10;
/** The most a batch carries, encoded. */
export const MAX_BATCH_BYTES = 1 << 20;
/** How many times a batch is sent without an ack before it is given up. */
export const MAX_BATCH_SENDS = 5;
/** Heartbeat intervals without any message from the healer after which the
 * session is taken as lost. */
export const IDLE_HEARTBEATS = 3;
/** The longest heartbeat interval taken from Welcome, in seconds. */
export const MAX_HEARTBEAT_SECONDS = 60;
/** The most messages the healer may send in a minute (fixed windows on the
 * monotonic clock, kept on the link across sessions). The first ack after
 * each send of a batch or result answers the probe's own send and isn't
 * counted. */
export const MAX_HEALER_MESSAGES_PER_MINUTE = 1000;
/** The longest a session lasts, less up to 10% jitter. */
export const MAX_SESSION_AGE_MS = 3600_000;
/** The most treatment results kept until the healer acknowledges them (1.4). */
export const MAX_KEPT_RESULTS = 16;
/** How long a result is kept at most, since it was first kept (1.4). */
export const KEPT_RESULT_AGE_MS = 600_000;
/** Results sent but not yet confirmed (see Unconfirmed) kept per session. */
export const MAX_UNCONFIRMED = 64;
/** Room kept in a batch for its own fields and the ProbeMessage around it. */
const BATCH_FRAMING = 32;

export type LinkState = "disconnected" | "connecting" | "ready";

/** A snapshot of the link. */
export interface Stats {
  state: LinkState;
  session: string;
  buffered: number;
  dropped: number;
  sent: number;
  /** batches awaiting an ack */
  pending: number;
  /** results kept until acknowledged (1.4) */
  keptResults: number;
  /** treatments in flight */
  treating: number;
}

export interface LinkOptions {
  /** host:port to dial */
  addr: string;
  patient: string;
  probeKind: string;
  probeVersion: string;
  /** Fresh credentials for each connection; undefined is plaintext. */
  credentials?: (() => grpc.ChannelCredentials) | undefined;
  /** The name to check in the healer's certificate, when addr is an IP. */
  serverName?: string | undefined;
  remedies?: () => RemedyDescriptor[];
  treat?: ((envelope: SignedEnvelope, session: string, live: () => boolean) => Promise<TreatmentResult>) | undefined;
  undelivered?: ((results: TreatmentResult[]) => void | Promise<void>) | undefined;
  maxBuffer?: number;
  flushEveryMs?: number;
  minBackoffMs?: number;
  maxBackoffMs?: number;
  maxPending?: number;
  maxInFlight?: number;
  maxOutbound?: number;
  /** Monotonic clock in milliseconds. */
  clock?: () => number;
  logger?: Logger;
}

type Outcome_ = "refused" | "flooded" | "ready" | "brief" | "failed";

/** Thrown inside a session to end it with an outcome. */
class SessionEnd extends Error {
  constructor(readonly outcome: Outcome_, why: string) {
    super(why);
  }
}

/** The bounded queue to the healer: treatment results and heartbeats go out
 * before everything else; signal batches wait in it encoded. */
class Outbound {
  private first: ProbeMessage[] = [];
  private rest: (ProbeMessage | Uint8Array)[] = [];
  private getters: (() => void)[] = [];
  private putters: (() => void)[] = [];
  closed = false;

  constructor(private readonly max: number) {}

  get size(): number {
    return this.first.length + this.rest.length;
  }

  /** Whether a treatment result waits to go out. */
  resultsQueued(): boolean {
    return this.first.some((m) => m.body.case === "treatmentResult");
  }

  /** Queues msg, waiting for room; false when the queue closed first. */
  async put(msg: ProbeMessage): Promise<boolean> {
    while (this.size >= this.max && !this.closed) {
      await new Promise<void>((resolve) => this.putters.push(resolve));
    }
    if (this.closed) return false;
    const kind = msg.body.case;
    if (kind === "treatmentResult" || kind === "heartbeat") {
      this.first.push(msg);
    } else if (kind === "signals") {
      this.rest.push(toBinary(ProbeMessageSchema, msg));
    } else {
      this.rest.push(msg);
    }
    this.getters.shift()?.();
    return true;
  }

  /** The next message; undefined once closed. */
  async get(): Promise<ProbeMessage | undefined> {
    while (this.size === 0 && !this.closed) {
      await new Promise<void>((resolve) => this.getters.push(resolve));
    }
    if (this.closed) return undefined;
    const item = this.first.shift() ?? this.rest.shift()!;
    this.putters.shift()?.();
    return item instanceof Uint8Array ? fromBinary(ProbeMessageSchema, item) : item;
  }

  /** Closes the queue: what was left in it, results first. */
  close(): ProbeMessage[] {
    this.closed = true;
    const left = [
      ...this.first,
      ...this.rest.map((i) => (i instanceof Uint8Array ? fromBinary(ProbeMessageSchema, i) : i)),
    ];
    this.first = [];
    this.rest = [];
    for (const wake of [...this.getters, ...this.putters]) wake();
    this.getters = [];
    this.putters = [];
    return left;
  }
}

/** One session's results that never went out, handed on together by the last
 * of its treatments to finish (or by the session's end when none runs), so
 * they are rolled back newest first. */
class Leftover {
  running = 0;
  private closed = false;
  private results: TreatmentResult[] = [];

  finish(lost: TreatmentResult | undefined): TreatmentResult[] {
    this.running--;
    if (lost !== undefined) this.results.push(lost);
    return this.take();
  }

  close(lost: TreatmentResult[]): TreatmentResult[] {
    this.closed = true;
    this.results.push(...lost);
    return this.take();
  }

  private take(): TreatmentResult[] {
    if (!this.closed || this.running > 0) return [];
    const out = this.results;
    this.results = [];
    return out;
  }
}

/** One session's treatment results that went out but may not have been
 * read. The healer reads the stream in order and answers every heartbeat, so
 * its k-th answer proves the k-th heartbeat, and everything sent before it,
 * was read: a result is confirmed by the answer to the first heartbeat sent
 * after it. At most MAX_UNCONFIRMED are kept; the oldest is forgotten. */
export class Unconfirmed {
  private beatsSent = 0;
  private beatsAnswered = 0;
  readonly results: [number, TreatmentResult][] = [];

  sent(msg: ProbeMessage): void {
    if (msg.body.case === "heartbeat") {
      this.beatsSent++;
    } else if (msg.body.case === "treatmentResult" && msg.body.value.outcome !== Outcome.REJECTED) {
      if (this.results.length >= MAX_UNCONFIRMED) this.results.shift();
      this.results.push([this.beatsSent + 1, msg.body.value]);
    }
  }

  answered(): void {
    this.beatsAnswered++;
    while (this.results.length > 0 && this.results[0]![0] <= this.beatsAnswered) this.results.shift();
  }
}

interface KeptResult {
  encoded: Uint8Array;
  since: number;
  sent: boolean;
  /** a refusal: given up first past MAX_KEPT_RESULTS */
  refusal: boolean;
}

/** Treatment results kept until the healer acknowledges them (1.4), oldest
 * first, by treatment_id and step_index. */
export class Results {
  on = false;
  private kept = new Map<string, KeptResult>();

  constructor(private readonly clock: () => number) {}

  get size(): number {
    return this.kept.size;
  }

  /** Keeps nothing from now on: everything kept, given up. */
  stop(): KeptResult[] {
    this.on = false;
    const gone = [...this.kept.values()];
    this.kept.clear();
    return gone;
  }

  /** Keeps result until its ack: whether it is kept, and what was given up
   * for it: past MAX_KEPT_RESULTS the oldest refusal, else the oldest. A
   * second result for the same step leaves the first kept. */
  keep(result: TreatmentResult): [boolean, KeptResult[]] {
    if (!this.on) return [false, []];
    const gone = this.expired();
    const key = resultKey(result);
    if (!this.kept.has(key)) {
      this.kept.set(key, {
        encoded: toBinary(TreatmentResultSchema, result),
        since: this.clock(),
        sent: false,
        refusal: result.outcome === Outcome.REJECTED,
      });
    }
    while (this.kept.size > MAX_KEPT_RESULTS) {
      let victim: [string, KeptResult] | undefined;
      for (const entry of this.kept) {
        if (entry[1].refusal) {
          victim = entry;
          break;
        }
      }
      victim ??= this.kept.entries().next().value!;
      this.kept.delete(victim[0]);
      gone.push(victim[1]);
    }
    return [true, gone];
  }

  sent(result: TreatmentResult): void {
    const k = this.kept.get(resultKey(result));
    if (k !== undefined) k.sent = true;
  }

  holds(result: TreatmentResult): boolean {
    return this.kept.has(resultKey(result));
  }

  /** Whether the ack answered a kept result (then forgotten). */
  ack(ack: ResultAck): boolean {
    return this.kept.delete(resultKey(ack));
  }

  /** What to send again after a reconnect, oldest first, and what was given
   * up for its age. */
  due(): [TreatmentResult[], KeptResult[]] {
    const gone = this.expired();
    return [[...this.kept.values()].map((k) => fromBinary(TreatmentResultSchema, k.encoded)), gone];
  }

  private expired(): KeptResult[] {
    const now = this.clock();
    const gone: KeptResult[] = [];
    for (const [key, k] of this.kept) {
      if (now - k.since < KEPT_RESULT_AGE_MS) break;
      this.kept.delete(key);
      gone.push(k);
    }
    return gone;
  }
}

const resultKey = (r: { treatmentId: string; stepIndex: number }): string => `${r.stepIndex}\0${r.treatmentId}`;

interface Pending {
  encoded: Uint8Array;
  signals: number;
  dropped: bigint;
}

interface Session {
  id: string;
  out: Outbound;
  leftover: Leftover;
  unconfirmed: Unconfirmed;
  abort: AbortController;
  keeps: boolean;
}

/** Streams one patient's signals and serves the healer's treatments. */
export class Link {
  /** Where start() dials; start(addr) may set it (a resolved loopback address). */
  addr: string;
  private readonly o: Required<Omit<LinkOptions, "credentials" | "serverName" | "treat" | "undelivered">> &
    Pick<LinkOptions, "credentials" | "serverName" | "treat" | "undelivered">;
  private readonly log: Logger;

  /** MAX_SESSION_AGE_MS and its grace; fields so tests can shorten them. */
  maxSessionAgeMs = MAX_SESSION_AGE_MS;
  sessionAgeGraceMs = MAX_SESSION_AGE_MS / 10;

  // Signals, kept encoded, with their fingerprint and kind+source.
  private buf: Uint8Array[] = [];
  private fps: string[] = [];
  private srcs: string[] = [];
  private perFp = new Map<string, number>();
  private perSrc = new Map<string, number>();
  private dropped = 0n;
  private state: LinkState = "disconnected";
  private session = "";
  private sentCount = 0;
  private acks = false;
  private nextBatch = 1n;
  private pending = new Map<bigint, Pending>();
  private resend = new Set<bigint>();
  private sends = new Map<bigint, number>();
  private asked = new Set<bigint>();
  private held: [bigint, bigint[]] | undefined;
  private released: bigint[] = [];
  private inFlight = 0;
  private refused = 0;
  private live = new Set<string>();
  private window: number;
  private heard = 0;
  private readonly results: Results;
  private current: Session | undefined;
  private stopper = new AbortController();
  private running: Promise<void> | undefined;

  constructor(options: LinkOptions) {
    const pos = (v: number | undefined, d: number): number => (v !== undefined && v > 0 ? v : d);
    this.o = {
      addr: options.addr,
      patient: options.patient,
      probeKind: options.probeKind,
      probeVersion: options.probeVersion,
      credentials: options.credentials,
      serverName: options.serverName,
      remedies: options.remedies ?? (() => []),
      treat: options.treat,
      undelivered: options.undelivered,
      maxBuffer: pos(options.maxBuffer, 1000),
      flushEveryMs: pos(options.flushEveryMs, 500),
      minBackoffMs: pos(options.minBackoffMs, 500),
      maxBackoffMs: pos(options.maxBackoffMs, 30_000),
      maxPending: pos(options.maxPending, 64),
      maxInFlight: pos(options.maxInFlight, 4),
      maxOutbound: pos(options.maxOutbound, 16),
      clock: options.clock ?? (() => performance.now()),
      logger: options.logger ?? defaultLogger,
    };
    this.addr = options.addr;
    this.log = this.o.logger;
    this.window = this.o.clock();
    this.results = new Results(this.o.clock);
  }

  // ---- Signals -------------------------------------------------------------

  /** Buffers a signal; see the module notes on what is dropped when full. A
   * signal over MAX_SIGNAL_BYTES encoded is dropped and counted at once. */
  enqueue(signal: Signal): void {
    const encoded = encodeSignal(signal);
    if (encoded === undefined) {
      this.dropped++;
      return;
    }
    const src = `${signal.type}\0${signal.source}`;
    this.buf.push(encoded);
    this.fps.push(signal.fingerprint);
    this.srcs.push(src);
    this.perFp.set(signal.fingerprint, (this.perFp.get(signal.fingerprint) ?? 0) + 1);
    this.perSrc.set(src, (this.perSrc.get(src) ?? 0) + 1);
    while (this.buf.length > this.o.maxBuffer) {
      this.dropOne();
    }
  }

  /** Counts a signal dropped before it was encoded. */
  drop(): void {
    this.dropped++;
  }

  private dropOne(): void {
    let most = 0;
    for (const n of this.perSrc.values()) most = Math.max(most, n);
    const src = this.srcs.find((s) => this.perSrc.get(s) === most)!;
    let top = 0;
    this.fps.forEach((fp, i) => {
      if (this.srcs[i] === src) top = Math.max(top, this.perFp.get(fp)!);
    });
    const i = this.fps.findIndex((fp, j) => this.srcs[j] === src && this.perFp.get(fp) === top);
    this.forget(this.fps[i]!, src);
    this.buf.splice(i, 1);
    this.fps.splice(i, 1);
    this.srcs.splice(i, 1);
    this.dropped++;
  }

  private forget(fp: string, src: string): void {
    const f = this.perFp.get(fp)! - 1;
    if (f > 0) this.perFp.set(fp, f);
    else this.perFp.delete(fp);
    const s = this.perSrc.get(src)! - 1;
    if (s > 0) this.perSrc.set(src, s);
    else this.perSrc.delete(src);
  }

  stats(): Stats {
    return {
      state: this.state,
      session: this.session,
      buffered: this.buf.length,
      dropped: Number(this.dropped),
      sent: this.sentCount,
      pending: this.pending.size,
      keptResults: this.results.size,
      treating: this.inFlight,
    };
  }

  // ---- Running ---------------------------------------------------------------

  /** Connects (to addr, when given) and keeps reconnecting until stop(). */
  start(addr?: string): void {
    if (addr !== undefined) this.addr = addr;
    if (this.running === undefined) {
      this.running = this.run();
    }
  }

  /** Ends the session and stops reconnecting. */
  async stop(): Promise<void> {
    this.stopper.abort();
    this.current?.abort.abort();
    await this.running;
  }

  private async run(): Promise<void> {
    let backoff = this.o.minBackoffMs;
    while (!this.stopper.signal.aborted) {
      let outcome: Outcome_;
      try {
        outcome = await this.runSession();
      } catch (err) {
        this.log.debug(`heals: healer link: ${quoted(err instanceof Error ? err.message : err)}`);
        outcome = "failed";
      }
      this.setState("disconnected", "");
      if (this.stopper.signal.aborted) return;
      if (outcome === "ready") backoff = this.o.minBackoffMs;
      const wait = outcome === "refused" || outcome === "flooded" ? this.o.maxBackoffMs : backoff;
      backoff = Math.min(backoff * 2, this.o.maxBackoffMs);
      const jitter = Math.random() * (wait / 4);
      this.log.debug(`heals: healer link down, retrying in ${((wait + jitter) / 1000).toFixed(1)}s`);
      await sleep(wait + jitter, this.stopper.signal);
    }
  }

  private async runSession(): Promise<Outcome_> {
    this.setState("connecting", "");
    const creds = this.o.credentials ? this.o.credentials() : grpc.credentials.createInsecure();
    const options: grpc.ChannelOptions = {
      "grpc.max_receive_message_length": MAX_RECV_BYTES,
      "grpc.max_send_message_length": MAX_BATCH_BYTES + 1024,
      "grpc.use_local_subchannel_pool": 1,
      "grpc.enable_retries": 0,
      "grpc.service_config_disable_resolution": 1,
    };
    if (this.o.serverName !== undefined) {
      options["grpc.ssl_target_name_override"] = this.o.serverName;
      options["grpc.default_authority"] = this.o.serverName;
    }
    const client = new grpc.Client(this.addr, creds, options);
    let call: grpc.ClientDuplexStream<ProbeMessage, HealerMessage> | undefined;
    let reached: Outcome_ = "failed";
    let welcomed = 0;
    try {
      if (!(await connected(client, CONNECT_TIMEOUT_MS, this.stopper.signal))) {
        this.log.debug(`heals: could not connect to the healer at ${this.addr}`);
        return "failed";
      }
      call = client.makeBidiStreamRequest<ProbeMessage, HealerMessage>(
        METHOD,
        (m) => Buffer.from(toBinary(ProbeMessageSchema, m)),
        (b) => fromBinary(HealerMessageSchema, b),
      );
      call.on("error", () => {}); // surfaced through the iterator
      const inbox = call[Symbol.asyncIterator]() as AsyncIterator<HealerMessage>;
      const nonce = randomBytes(16);
      const hello = create(HelloSchema, {
        patient: this.o.patient,
        probeKind: this.o.probeKind,
        probeVersion: this.o.probeVersion,
        protocolVersion: PROTOCOL_VERSION,
        remedies: this.o.remedies(),
        probeNonce: nonce,
      });
      await write(call, create(ProbeMessageSchema, { body: { case: "hello", value: hello } }), CONNECT_TIMEOUT_MS);
      const first = await within(inbox.next(), WELCOME_TIMEOUT_MS, this.stopper.signal);
      if (first === undefined || first.done) return "failed";
      const welcome = this.welcome(first.value);
      if (welcome === undefined) return "failed";
      if (!ownSession(welcome.sessionId, nonce)) {
        this.log.warn(`heals: Welcome session ${quoted(welcome.sessionId)} isn't for this connection; reconnecting`);
        return "failed";
      }
      reached = "ready";
      welcomed = this.o.clock();
      this.setState("ready", welcome.sessionId);
      this.acks = acknowledges(welcome.protocolVersion);
      if (keepsResults(welcome.protocolVersion)) {
        this.results.on = true;
      } else {
        const gone = this.results.stop();
        if (gone.length > 0) this.giveUpResults(gone, "the healer no longer acknowledges results");
      }
      await this.serve(call, inbox, welcome);
    } catch (err) {
      if (err instanceof SessionEnd) {
        if (err.outcome === "flooded") {
          this.log.warn(
            `heals: the healer sent more than ${MAX_HEALER_MESSAGES_PER_MINUTE} messages in a minute; reconnecting later`,
          );
        }
        if (err.outcome === "refused" || err.outcome === "flooded") return err.outcome;
      }
      this.log.debug(`heals: healer link: ${quoted(err instanceof Error ? err.message : err)}`);
    } finally {
      call?.cancel();
      client.close();
    }
    // Stable once up maxBackoff: a healer that ends sessions sooner can't
    // make the probe reconnect more often than the longest backoff would.
    if (reached === "ready" && this.o.clock() - welcomed < this.o.maxBackoffMs) {
      return "brief";
    }
    return reached;
  }

  private welcome(msg: HealerMessage): Welcome | undefined {
    if (msg.body.case === "refusal") {
      this.log.warn(
        `heals: healer refused this probe: ${quoted(msg.body.value.reason)} (${quoted(msg.body.value.detail)})`,
      );
      throw new SessionEnd("refused", "refused");
    }
    return msg.body.case === "welcome" ? msg.body.value : undefined;
  }

  /** Until the stream ends: one sender, one reader, one clock. */
  private async serve(
    call: grpc.ClientDuplexStream<ProbeMessage, HealerMessage>,
    inbox: AsyncIterator<HealerMessage>,
    welcome: Welcome,
  ): Promise<void> {
    const session: Session = {
      id: welcome.sessionId,
      out: new Outbound(this.o.maxOutbound),
      leftover: new Leftover(),
      unconfirmed: new Unconfirmed(),
      abort: new AbortController(),
      keeps: this.results.on,
    };
    const stop = () => session.abort.abort();
    this.stopper.signal.addEventListener("abort", stop);
    this.live.add(session.id);
    this.current = session;
    const every = heartbeatEvery(welcome);
    const tasks = [
      this.send(call, session),
      this.read(inbox, session, IDLE_HEARTBEATS * every),
      this.tick(session, welcome, every),
      this.ageOut(session),
      new Promise<void>((resolve) => session.abort.signal.addEventListener("abort", () => resolve())),
    ];
    try {
      await Promise.race(tasks);
    } finally {
      session.abort.abort();
      this.stopper.signal.removeEventListener("abort", stop);
      this.live.delete(session.id);
      if (this.current === session) this.current = undefined;
      const left = session.out.close();
      call.cancel();
      await Promise.allSettled(tasks);
      // With a 1.4 healer results are kept until acknowledged and sent again
      // after the reconnect: nothing here is lost.
      if (!session.keeps) {
        // Sent but not confirmed: they may not have been read. Logged, not
        // rolled back (the healer may have them).
        for (const [, r] of session.unconfirmed.results) {
          this.log.warn(
            `heals: treatment result may not have reached the healer: its session ended before the healer ` +
              `answered a later heartbeat: treatment ${quoted(r.treatmentId)} step ${r.stepIndex} ` +
              `${Outcome[r.outcome]} undo_ref ${r.undoRef}`,
          );
        }
      }
      const lost = session.keeps
        ? []
        : left.flatMap((m) => (m.body.case === "treatmentResult" ? [m.body.value] : []));
      const handed = session.leftover.close(lost);
      if (handed.length > 0) this.lost(handed);
    }
  }

  private async send(call: grpc.ClientDuplexStream<ProbeMessage, HealerMessage>, session: Session): Promise<void> {
    for (;;) {
      const msg = await session.out.get();
      if (msg === undefined) return;
      try {
        await write(call, msg, SEND_TIMEOUT_MS);
      } catch (err) {
        if (msg.body.case === "treatmentResult" && !this.results.holds(msg.body.value)) {
          const r = msg.body.value;
          this.log.warn(
            `heals: treatment result may not have reached the healer: treatment ${quoted(r.treatmentId)} ` +
              `step ${r.stepIndex} ${Outcome[r.outcome]} undo_ref ${r.undoRef}`,
          );
        }
        throw err;
      }
      session.unconfirmed.sent(msg);
      if (msg.body.case === "treatmentResult") this.results.sent(msg.body.value);
    }
  }

  private async read(inbox: AsyncIterator<HealerMessage>, session: Session, idleMs: number): Promise<void> {
    for (;;) {
      const next = await within(inbox.next(), idleMs, session.abort.signal);
      if (next === undefined) {
        if (session.abort.signal.aborted) return;
        throw new Error(`nothing from the healer in ${Math.round(idleMs / 1000)}s`);
      }
      if (next.done) return;
      const msg = next.value;
      const body = msg.body;
      // An ack that answers the probe's own send is not counted: a flood of
      // signals must not end an honest healer's session.
      const answered =
        (body.case === "batchAck" && this.ack(body.value)) || (body.case === "resultAck" && this.results.ack(body.value));
      if (!answered && !this.counted()) {
        throw new SessionEnd("flooded", "flooded");
      }
      if (body.case === "heartbeat") {
        session.unconfirmed.answered();
      } else if (body.case === "treatment") {
        const envelope = body.value.envelope ?? create(SignedEnvelopeSchema);
        if (this.inFlight >= this.o.maxInFlight) {
          this.refused++;
          if (this.refused === 1 || this.refused % 100 === 0) {
            this.log.warn(`heals: ${this.o.maxInFlight} treatments in flight; refused (${this.refused} so far)`);
          }
          await this.putResult(session, rejected(envelope, undefined, adm.Reason.RATE_LIMITED));
          continue;
        }
        this.startTreatment(envelope, session);
      } else if (body.case === "query") {
        this.log.debug("heals: query from the healer ignored: this probe answers none");
      }
    }
  }

  /** Kept results again, then pending batches, then a flush every
   * flushEveryMs and, on its own clock, a heartbeat every interval. */
  private async tick(session: Session, welcome: Welcome, everyMs: number): Promise<void> {
    await this.resendResults(session);
    await this.resendPending(session);
    const maxBatch = welcome.maxBatchSize || 500;
    await Promise.all([
      (async () => {
        while (await sleep(this.o.flushEveryMs, session.abort.signal)) {
          await this.sendReleased(session);
          await this.flush(session, maxBatch);
        }
      })(),
      (async () => {
        while (await sleep(everyMs, session.abort.signal)) {
          const beat = create(ProbeMessageSchema, { body: { case: "heartbeat", value: { at: timestampNow() } } });
          await session.out.put(beat);
          await this.resendRetries(session);
        }
      })(),
    ]);
  }

  /** Returns, ending the session, once it is maxSessionAgeMs old (less
   * jitter) and none of its steps runs, none of its results waits to go out
   * and every result it sent is confirmed, or at the latest
   * sessionAgeGraceMs later, whatever is in flight. */
  private async ageOut(session: Session): Promise<void> {
    const age = this.maxSessionAgeMs * (1 - Math.random() * 0.1);
    if (!(await sleep(age, session.abort.signal))) return;
    const giveUp = this.o.clock() + this.sessionAgeGraceMs;
    while (session.leftover.running > 0 || session.out.resultsQueued() || session.unconfirmed.results.length > 0) {
      if (this.o.clock() >= giveUp) {
        this.log.warn("heals: session is past its age and its grace with work in flight; ending it");
        return;
      }
      if (!(await sleep(Math.min(this.o.flushEveryMs, 1000), session.abort.signal))) return;
    }
    this.log.info(`heals: session is ${Math.round(age / 1000)}s old; reconnecting to check the healer again`);
  }

  /** The healer's messages this minute; false once past the budget. */
  private counted(): boolean {
    const now = this.o.clock();
    if (now - this.window >= 60_000) {
      this.window = now;
      this.heard = 0;
    }
    this.heard++;
    return this.heard <= MAX_HEALER_MESSAGES_PER_MINUTE;
  }

  // ---- Treatments ------------------------------------------------------------

  private startTreatment(envelope: SignedEnvelope, session: Session): void {
    this.inFlight++;
    session.leftover.running++;
    void (async () => {
      let result: TreatmentResult;
      try {
        result = this.o.treat
          ? await this.o.treat(envelope, session.id, () => this.live.has(session.id))
          : rejected(envelope, undefined, adm.Reason.UNKNOWN_REMEDY);
      } catch (err) {
        this.log.warn(`heals: treatment failed: ${quoted(err instanceof Error ? err.message : err)}`);
        result = rejected(envelope, undefined, adm.Reason.INVALID_PARAMS);
      }
      result.sessionId = session.id;
      const kept = this.keepResult(result);
      let delivered = false;
      try {
        delivered = await this.deliver(result, session, kept);
      } finally {
        this.inFlight--;
        const left = session.leftover.finish(delivered || kept ? undefined : result);
        if (left.length > 0) this.lost(left);
      }
    })();
  }

  /** Puts a result in its session's queue: false when that session has
   * ended. A kept one (1.4) whose session has ended goes on the session up
   * now, if any. */
  private async deliver(result: TreatmentResult, session: Session, kept: boolean): Promise<boolean> {
    let target = session;
    if (!this.live.has(session.id)) {
      if (!kept || this.current === undefined) return false;
      target = this.current;
    }
    return target.out.put(create(ProbeMessageSchema, { body: { case: "treatmentResult", value: result } }));
  }

  private async putResult(session: Session, result: TreatmentResult): Promise<void> {
    result.sessionId = session.id;
    this.keepResult(result);
    await session.out.put(create(ProbeMessageSchema, { body: { case: "treatmentResult", value: result } }));
  }

  private keepResult(result: TreatmentResult): boolean {
    const [kept, gone] = this.results.keep(result);
    if (gone.length > 0) this.giveUpResults(gone, "no ack for treatment result");
    return kept;
  }

  private async resendResults(session: Session): Promise<void> {
    const [again, gone] = this.results.due();
    if (gone.length > 0) this.giveUpResults(gone, "no ack for treatment result");
    for (const result of again) {
      await session.out.put(create(ProbeMessageSchema, { body: { case: "treatmentResult", value: result } }));
    }
  }

  /** Kept results given up: logged; those that never went out are handed on
   * as undelivered (an applied step is rolled back here). */
  private giveUpResults(gone: KeptResult[], why: string): void {
    const neverSent: TreatmentResult[] = [];
    for (const k of gone) {
      const r = fromBinary(TreatmentResultSchema, k.encoded);
      this.log.warn(
        `heals: ${why}; given up: treatment ${quoted(r.treatmentId)} step ${r.stepIndex} ` +
          `${Outcome[r.outcome]} undo_ref ${r.undoRef}`,
      );
      if (!k.sent) neverSent.push(r);
    }
    if (neverSent.length > 0) this.lost(neverSent);
  }

  /** Results that never went out on their session: logged, and the applied
   * steps handed on together, to be rolled back here. */
  private lost(results: TreatmentResult[]): void {
    const applied: TreatmentResult[] = [];
    for (const r of results) {
      if (r.outcome === Outcome.REJECTED) {
        this.log.debug("heals: refusal not delivered: its session ended");
        continue;
      }
      this.log.warn(
        `heals: treatment result not delivered: its session ended: treatment ${quoted(r.treatmentId)} ` +
          `step ${r.stepIndex} ${Outcome[r.outcome]} undo_ref ${r.undoRef}`,
      );
      if (r.outcome === Outcome.APPLIED || (r.outcome === Outcome.FAILED && r.undoRef)) {
        applied.push(r);
      }
    }
    if (applied.length > 0 && this.o.undelivered !== undefined) {
      void Promise.resolve(this.o.undelivered(applied)).catch((err: unknown) =>
        this.log.warn(`heals: local rollback: ${quoted(err instanceof Error ? err.message : err)}`),
      );
    }
  }

  // ---- Batches ---------------------------------------------------------------

  /** Sends at most the signals buffered when it starts. While maxPending
   * batches wait for an ack it sends none. */
  private async flush(session: Session, maxBatch: number): Promise<void> {
    let budget = this.buf.length;
    let first = true;
    while (first || budget > 0) {
      first = false;
      if (this.acks && this.pending.size >= this.o.maxPending) return;
      const [batch, taken] = this.take(maxBatch, budget);
      const dropped = this.dropped;
      this.dropped = 0n;
      budget -= taken;
      if (batch.length === 0 && dropped === 0n) return;
      const sb = create(SignalBatchSchema, { signals: batch, dropped });
      this.keep(sb);
      if (!(await session.out.put(create(ProbeMessageSchema, { body: { case: "signals", value: sb } })))) {
        return;
      }
      this.sentCount += batch.length;
    }
  }

  /** The next batch: at most maxBatch signals and MAX_BATCH_BYTES framed, from
   * the first limit buffered, and how many it took off the buffer. */
  private take(maxBatch: number, limit: number): [Signal[], number] {
    const batch: Signal[] = [];
    let size = BATCH_FRAMING;
    let taken = 0;
    for (const encoded of this.buf) {
      if (batch.length >= maxBatch || taken >= limit) break;
      const n = encoded.length;
      const framed = 1 + varintSize(n) + n;
      if (batch.length > 0 && size + framed > MAX_BATCH_BYTES) break;
      batch.push(fromBinary(SignalSchema, encoded));
      size += framed;
      taken++;
    }
    for (let i = 0; i < taken; i++) this.forget(this.fps[i]!, this.srcs[i]!);
    this.buf.splice(0, taken);
    this.fps.splice(0, taken);
    this.srcs.splice(0, taken);
    return [batch, taken];
  }

  /** Gives the batch an id and holds it until acknowledged. A batch that only
   * reports a dropped count is sent once, without an id. */
  private keep(sb: SignalBatch): void {
    if (!this.acks || sb.signals.length === 0) return;
    sb.batchId = this.nextBatch++;
    this.pending.set(sb.batchId, {
      encoded: toBinary(SignalBatchSchema, sb),
      signals: sb.signals.length,
      dropped: sb.dropped,
    });
    this.sends.set(sb.batchId, 1);
    this.asked.add(sb.batchId);
    if (this.pending.size > this.o.maxPending) {
      this.giveUp(minKey(this.pending), "no ack for batch");
    }
  }

  private giveUp(id: bigint, why: string): void {
    const gone = this.pending.get(id)!;
    this.pending.delete(id);
    this.releaseHeld(id);
    this.resend.delete(id);
    this.sends.delete(id);
    this.asked.delete(id);
    this.dropped += BigInt(gone.signals) + gone.dropped;
    this.log.warn(`heals: ${why} ${id}; ${gone.signals} signals dropped`);
  }

  /** The pending batches of ids to send once more, each counted; one sent
   * MAX_BATCH_SENDS times already is given up instead. */
  private again(ids: bigint[]): bigint[] {
    const out: bigint[] = [];
    for (const id of ids) {
      if ((this.sends.get(id) ?? 0) >= MAX_BATCH_SENDS) {
        this.giveUp(id, `no ack after ${MAX_BATCH_SENDS} sends for batch`);
        continue;
      }
      this.sends.set(id, (this.sends.get(id) ?? 0) + 1);
      this.asked.add(id);
      out.push(id);
    }
    return out;
  }

  private async sendPending(session: Session, ids: bigint[]): Promise<void> {
    for (const id of ids) {
      const kept = this.pending.get(id);
      if (kept !== undefined) {
        const sb = fromBinary(SignalBatchSchema, kept.encoded);
        await session.out.put(create(ProbeMessageSchema, { body: { case: "signals", value: sb } }));
      }
    }
  }

  /** Takes a BatchAck: whether it answers a send of a pending batch, the
   * first ack since that send. */
  private ack(ack: BatchAck): boolean {
    if (!this.pending.has(ack.batchId)) return false;
    const answered = this.asked.delete(ack.batchId);
    if (ack.retry) {
      this.resend.add(ack.batchId);
      return answered;
    }
    this.pending.delete(ack.batchId);
    this.releaseHeld(ack.batchId);
    this.resend.delete(ack.batchId);
    this.sends.delete(ack.batchId);
    return answered;
  }

  private releaseHeld(id: bigint): void {
    if (this.held !== undefined && this.held[0] === id) {
      this.released = this.held[1];
      this.held = undefined;
    }
  }

  /** After Welcome: the pending batches again, the oldest alone and the rest
   * once the healer acknowledges it. A healer that no longer acknowledges
   * gets them all once, without ids. */
  private async resendPending(session: Session): Promise<void> {
    this.held = undefined;
    this.released = [];
    this.resend.clear();
    if (this.acks) {
      const ids = [...this.pending.keys()].sort(cmp);
      while (ids.length > 0 && this.again(ids.slice(0, 1)).length === 0) ids.shift();
      if (ids.length > 0) this.held = [ids[0]!, ids.slice(1)];
      await this.sendPending(session, ids.slice(0, 1));
      return;
    }
    const unacked = [...this.pending.keys()].sort(cmp).map((id) => this.pending.get(id)!);
    this.pending.clear();
    this.sends.clear();
    this.asked.clear();
    for (const kept of unacked) {
      const sb = fromBinary(SignalBatchSchema, kept.encoded);
      sb.batchId = 0n;
      await session.out.put(create(ProbeMessageSchema, { body: { case: "signals", value: sb } }));
    }
  }

  private async sendReleased(session: Session): Promise<void> {
    const ids = this.again(this.released.filter((id) => this.pending.has(id)));
    this.released = [];
    await this.sendPending(session, ids);
  }

  private async resendRetries(session: Session): Promise<void> {
    const ids = this.again([...this.resend].filter((id) => this.pending.has(id)).sort(cmp));
    this.resend.clear();
    await this.sendPending(session, ids);
  }

  private setState(state: LinkState, session: string): void {
    this.state = state;
    this.session = session;
  }
}

/** The signal encoded; undefined when it is over MAX_SIGNAL_BYTES or can't be
 * encoded. */
export function encodeSignal(signal: Signal): Uint8Array | undefined {
  try {
    const encoded = toBinary(SignalSchema, signal);
    return encoded.length <= MAX_SIGNAL_BYTES ? encoded : undefined;
  } catch {
    return undefined;
  }
}

/** Whether a Welcome's session id belongs to the connection whose Hello
 * carried nonce: it starts with the nonce's hex and a ".". */
export function ownSession(session: string, nonce: Uint8Array): boolean {
  return nonce.length === 16 && session.startsWith(Buffer.from(nonce).toString("hex") + ".");
}

/** The heartbeat interval Welcome asks for, within 1 and
 * MAX_HEARTBEAT_SECONDS seconds, in milliseconds. */
export function heartbeatEvery(welcome: Welcome): number {
  return Math.min(Math.max(welcome.heartbeatSeconds, 1), MAX_HEARTBEAT_SECONDS) * 1000;
}

/** A healer that announces a compatible version in Welcome acknowledges
 * batches (1.2+; 1.1 healers leave it empty). */
export function acknowledges(version: string): boolean {
  const major = PROTOCOL_VERSION.split(".")[0]!;
  return version !== "" && version.startsWith(major + ".");
}

/** A healer that announces 1.4 or later (of our major version) acknowledges
 * results, so they are kept until it does. */
export function keepsResults(version: string): boolean {
  const major = PROTOCOL_VERSION.split(".")[0]!;
  const parts = version.split(".");
  if (parts.length < 2 || parts[0] !== major || !/^\d+$/.test(parts[1]!)) return false;
  return Number(parts[1]) >= 4;
}

function varintSize(n: number): number {
  let size = 1;
  while (n >= 0x80) {
    n = Math.floor(n / 128);
    size++;
  }
  return size;
}

const cmp = (a: bigint, b: bigint): number => (a < b ? -1 : a > b ? 1 : 0);

function minKey(m: Map<bigint, unknown>): bigint {
  return [...m.keys()].sort(cmp)[0]!;
}

/** Waits ms; true when the time passed, false when signal aborted first. */
function sleep(ms: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", done);
      resolve(true);
    }, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

/** p's value, or undefined when ms pass (or signal aborts) first. */
async function within<T>(p: Promise<T>, ms: number, signal: AbortSignal): Promise<T | undefined> {
  p.catch(() => {}); // a late rejection is not unhandled
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  const timeout = new Promise<undefined>((resolve) => {
    timer = setTimeout(() => resolve(undefined), ms);
    onAbort = () => resolve(undefined);
    signal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([p, timeout]);
  } finally {
    clearTimeout(timer);
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

/** Writes msg, or throws when it can't be sent within ms. */
function write(call: grpc.ClientDuplexStream<ProbeMessage, HealerMessage>, msg: ProbeMessage, ms: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`send took over ${ms / 1000}s`)), ms);
    call.write(msg, (err?: Error | null) => {
      clearTimeout(timer);
      if (err) reject(err);
      else resolve();
    });
  });
}

/** Whether the channel reaches READY (TCP and TLS done, the healer's
 * certificate checked) within ms. A failed attempt ends it at once: the link
 * backs off by its own rule. */
async function connected(client: grpc.Client, ms: number, stop: AbortSignal): Promise<boolean> {
  const channel = client.getChannel();
  const deadline = Date.now() + ms;
  let state = channel.getConnectivityState(true);
  for (;;) {
    if (state === grpc.connectivityState.READY) return true;
    if (
      state === grpc.connectivityState.TRANSIENT_FAILURE ||
      state === grpc.connectivityState.SHUTDOWN ||
      stop.aborted ||
      Date.now() >= deadline
    ) {
      return false;
    }
    const was = state;
    const changed = await new Promise<boolean>((resolve) => {
      channel.watchConnectivityState(was, deadline, (err) => resolve(err === undefined));
    });
    if (!changed) return false;
    state = channel.getConnectivityState(false);
  }
}
