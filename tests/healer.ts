// A fake healer over real gRPC (@grpc/grpc-js), and signing helpers.

import { randomBytes } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { SecureContextOptions } from "node:tls";
import { create, fromBinary, toBinary, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import * as grpc from "@grpc/grpc-js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  Action,
  HealerMessageSchema,
  ProbeMessageSchema,
  SignedEnvelopeSchema,
  TreatmentStepSchema,
  type HealerMessage,
  type ProbeMessage,
  type SignedEnvelope,
  type TreatmentResult,
  type TreatmentStep,
} from "../src/gen/heals/v1/probe_pb.js";

export async function waitUntil<T>(fn: () => T, timeoutMs = 5000, what = "condition"): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = fn();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`${what} not met in time`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

/** A queue whose consumer can wait for the next item. */
export class Inbox<T> {
  private items: T[] = [];
  private waiters: (() => void)[] = [];

  push(item: T): void {
    this.items.push(item);
    for (const w of this.waiters.splice(0)) w();
  }

  get length(): number {
    return this.items.length;
  }

  /** The next item (matching pred, others are dropped), or a throw after timeoutMs. */
  async next(pred: (item: T) => boolean = () => true, timeoutMs = 5000): Promise<T> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      while (this.items.length > 0) {
        const item = this.items.shift()!;
        if (pred(item)) return item;
      }
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("nothing arrived in time");
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, left);
        this.waiters.push(() => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  }

  /** Whether nothing matching pred arrives within ms. */
  async none(pred: (item: T) => boolean, ms: number): Promise<boolean> {
    try {
      await this.next(pred, ms);
      return false;
    } catch {
      return true;
    }
  }
}

export type Mode = "ack" | "silent" | "refuse" | "old" | "retry" | "foreign" | "mute" | "large" | "deaf";

type Call = grpc.ServerDuplexStream<ProbeMessage, HealerMessage>;
type Body = NonNullable<MessageInitShape<typeof HealerMessageSchema>["body"]>;

/**
 * mode: "ack" acknowledges batches, "silent" doesn't, "refuse" refuses Hello,
 * "old" welcomes like a 1.1 healer (no version, no acks), "retry" asks once
 * for a retry, "foreign" welcomes with a session id for another connection,
 * "mute" never answers Hello, "large" sends a message over the probe's 64 KiB
 * receive limit after Welcome, "deaf" welcomes and then sends nothing. Every
 * other mode answers each heartbeat, as the healer does. From version 1.4
 * every result is acknowledged (ResultAck) while ackResults is set.
 */
export class FakeHealer {
  ackResults = true;
  /** Bytes of header the healer sends before Welcome (none when 0). */
  headerBytes = 0;
  /** Answers heartbeats (unless deaf). */
  answerBeats = true;
  /** Ends each stream right after its Welcome. */
  endAfterWelcome = false;
  /** When each Hello came (Date.now()). */
  readonly helloAt: number[] = [];
  readonly got = new Inbox<ProbeMessage>();
  readonly results = new Inbox<TreatmentResult>();
  readonly hellos: ProbeMessage[] = [];
  /** The subjectAltName of each connection's client certificate (TLS). */
  readonly peers: string[] = [];
  session = "";
  private call: Call | undefined;
  private retried = false;

  constructor(
    public mode: Mode = "ack",
    public version = "1.4",
  ) {}

  connect(call: Call): void {
    this.call = call;
    this.peers.push(call.getAuthContext().sslPeerCertificate?.subjectaltname ?? "");
    call.on("data", (msg: ProbeMessage) => this.on(msg, call));
    call.on("end", () => call.end());
    call.on("error", () => {});
  }

  private on(msg: ProbeMessage, call: Call): void {
    this.got.push(msg);
    const body = msg.body;
    const send = (m: Body) => call.write(create(HealerMessageSchema, { body: m }));
    if (body.case === "hello") {
      this.hellos.push(msg);
      this.helloAt.push(Date.now());
      if (this.mode === "refuse") {
        send({ case: "refusal", value: { reason: "nope", detail: "test" } });
        call.end();
        return;
      }
      if (this.mode === "mute") return;
      if (this.headerBytes > 0) {
        const md = new grpc.Metadata();
        md.set("x-heals-test", "x".repeat(this.headerBytes));
        call.sendMetadata(md);
      }
      this.session = Buffer.from(body.value.probeNonce).toString("hex") + ".s-" + this.hellos.length;
      if (this.mode === "foreign") this.session = "00".repeat(16) + ".stolen";
      send({
        case: "welcome",
        value: {
          sessionId: this.session,
          maxBatchSize: 1,
          heartbeatSeconds: 1,
          protocolVersion: this.mode === "old" ? "" : this.version,
        },
      });
      if (this.endAfterWelcome) {
        call.end();
        return;
      }
      if (this.mode === "large") {
        send({ case: "query", value: { queryId: "q", name: "x".repeat(100 << 10) } });
      }
    } else if (body.case === "signals" && (this.mode === "ack" || this.mode === "retry")) {
      const retry = this.mode === "retry" && !this.retried;
      this.retried ||= retry;
      send({ case: "batchAck", value: { batchId: body.value.batchId, retry, accepted: body.value.signals.length } });
    } else if (body.case === "treatmentResult") {
      this.results.push(body.value);
      if (this.version >= "1.4" && this.mode !== "old" && this.ackResults) {
        send({ case: "resultAck", value: { treatmentId: body.value.treatmentId, stepIndex: body.value.stepIndex } });
      }
    } else if (body.case === "heartbeat" && this.mode !== "deaf" && this.answerBeats) {
      send({ case: "heartbeat", value: { ...(body.value.at ? { at: body.value.at } : {}) } });
    }
  }

  /** Ends the current stream. */
  end(): void {
    this.call?.end();
  }

  /** Sends msg on the current stream. */
  async send(body: Body): Promise<void> {
    await waitUntil(() => this.call, 5000, "a stream");
    this.call!.write(create(HealerMessageSchema, { body }));
  }

  async treat(envelope: SignedEnvelope): Promise<void> {
    await this.send({ case: "treatment", value: { envelope } });
  }

  /** The next message of kind from the probe. */
  async next<K extends ProbeMessage["body"]["case"]>(kind: K, timeoutMs = 5000): Promise<ProbeMessage> {
    return this.got.next((m) => m.body.case === kind, timeoutMs);
  }
}

/** Server credentials with any TLS context options (groups, versions). */
class ProfileServerCredentials extends grpc.ServerCredentials {
  constructor(options: SecureContextOptions) {
    // Mutual TLS: the probe must present a certificate from the CA.
    super({ requestCert: true, rejectUnauthorized: true }, options);
  }
  override _equals(other: grpc.ServerCredentials): boolean {
    return other === this;
  }
}

export function serverTls(options: SecureContextOptions): grpc.ServerCredentials {
  return new ProfileServerCredentials(options);
}

export class Server {
  constructor(
    readonly healer: FakeHealer,
    private readonly server: grpc.Server,
    readonly port: number,
  ) {}

  get addr(): string {
    return `127.0.0.1:${this.port}`;
  }

  stop(): void {
    this.server.forceShutdown();
  }
}

export async function serve(
  mode: Mode = "ack",
  opts: { version?: string; port?: number; tls?: grpc.ServerCredentials } = {},
): Promise<Server> {
  const healer = new FakeHealer(mode, opts.version ?? "1.4");
  const server = new grpc.Server({ "grpc.max_receive_message_length": 4 << 20 });
  server.addService(
    {
      Connect: {
        path: "/heals.v1.ProbeLink/Connect",
        requestStream: true,
        responseStream: true,
        requestSerialize: (m: ProbeMessage) => Buffer.from(toBinary(ProbeMessageSchema, m)),
        requestDeserialize: (b: Buffer) => fromBinary(ProbeMessageSchema, b),
        responseSerialize: (m: HealerMessage) => Buffer.from(toBinary(HealerMessageSchema, m)),
        responseDeserialize: (b: Buffer) => fromBinary(HealerMessageSchema, b),
      },
    },
    { Connect: (call: Call) => healer.connect(call) },
  );
  const port = await new Promise<number>((resolve, reject) =>
    server.bindAsync(
      `127.0.0.1:${opts.port ?? 0}`,
      opts.tls ?? grpc.ServerCredentials.createInsecure(),
      (err, p) => (err ? reject(err) : resolve(p)),
    ),
  );
  return new Server(healer, server, port);
}

export type StepInit = MessageInitShape<typeof TreatmentStepSchema> & { issuedMs?: number; expiresMs?: number };

/** The healer's side: an ML-DSA-87 key (signed with @noble/post-quantum,
 * verified by the probe with OpenSSL), its pinned key file, signed steps. */
export class Signer {
  readonly keyId: string;
  readonly path: string;
  private readonly secret: Uint8Array;
  readonly publicKey: Uint8Array;

  constructor(keyId = "healer-1") {
    const { secretKey, publicKey } = ml_dsa87.keygen(randomBytes(32));
    this.secret = secretKey;
    this.publicKey = publicKey;
    this.keyId = keyId;
    const dir = mkdtempSync(join(tmpdir(), "heals-signer-"));
    this.path = join(dir, `${keyId}.pub.json`);
    writeFileSync(
      this.path,
      JSON.stringify({ key_id: keyId, algorithm: "ml-dsa-87", public: Buffer.from(publicKey).toString("base64") }),
    );
  }

  step(o: StepInit = {}): TreatmentStep {
    const now = Date.now();
    const { issuedMs, expiresMs, ...fields } = o;
    return create(TreatmentStepSchema, {
      treatmentId: "t1",
      stepIndex: 0,
      patient: "payments",
      action: Action.APPLY,
      remedy: "bump",
      nonce: randomBytes(16),
      params: {},
      issuedAt: timestampFromMs(issuedMs ?? now),
      expiresAt: timestampFromMs(expiresMs ?? now + 60_000),
      ...fields,
    });
  }

  envelope(step: TreatmentStep): SignedEnvelope {
    const payload = toBinary(TreatmentStepSchema, step);
    return create(SignedEnvelopeSchema, {
      payload,
      keyId: this.keyId,
      signature: ml_dsa87.sign(payload, this.secret),
      algorithm: "ml-dsa-87",
    });
  }

  sign(o: StepInit = {}): SignedEnvelope {
    return this.envelope(this.step(o));
  }
}
