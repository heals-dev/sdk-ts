# heals TypeScript SDK

The heals probe for Node.js services. Register the remedies your service
allows, report what goes wrong, and the healer can run those remedies for you:
signed by the healer, checked here first.

```ts
import * as heals from "@heals-dev/sdk";

const probe = new heals.Probe({
  patient: "payments",
  healer: "healer.internal:7443",
  credentials: heals.clientTls("probe.crt", "probe.key", "ca.crt"),
  healerKeys: ["/etc/heals/healer.pub.json"],
});

probe.remedy<Message>({
  name: "quarantine_message",
  level: 2,
  reversibility: heals.Reversibility.REVERSIBLE,
  description: "Move the payment at the head of the queue to the dead-letter list.",
  apply: (params, { signal }) => queue.quarantineHead({ signal }),
  rollback: (message) => queue.restore(message),
});

await probe.start();

// Report what goes wrong; repeats of the same kind, source and subject
// become one incident.
probe.crash("consumer", "payments", err);
probe.signal("vital", "consumer", { subject: "queue", severity: "warning", data: { depth: 120 } });

// On shutdown.
await probe.stop();
```

Install (not published yet; the package name is `@heals-dev/sdk`):

```sh
pnpm add @heals-dev/sdk
```

Node 22.20.0 or later (its bundled OpenSSL is 3.5 or later), ESM only.
Dependencies: @grpc/grpc-js, @bufbuild/protobuf.

## Why Node 22.20.0

The heals profile (`docs/15-cryptography.md` in heals-dev/app) needs two
things from the runtime, and Node gets both from its bundled OpenSSL:

| Needs | OpenSSL | Node |
|---|---|---|
| TLS 1.3 key exchange `SecP384r1MLKEM1024` or `MLKEM1024` | 3.5 | 22.20.0 (OpenSSL 3.5.2), 24.5.0 (3.5.1), every 25 and 26 |
| ML-DSA-87 verification of treatment steps | 3.5 | the same |

Node 22.0 to 22.19 and 24.0 to 24.4 ship OpenSSL 3.0, which has neither.
There `clientTls` throws `HealsError` ("the probe's TLS needs TLS 1.3 with
ML-KEM-1024 key exchange ... this is Node 22.18.0 with OpenSSL 3.0.16"), and
`new Probe` throws `HealsError` for an ML-DSA-87 healer key. The probe never
falls back to a classical group or skips a signature. `.nvmrc` pins 22.24.0.

Node 22 has no ML-DSA in its JavaScript API: `crypto.generateKeyPair` and
`crypto.sign` refuse it. The probe only verifies, which works: each pinned key
is wrapped in a SubjectPublicKeyInfo with the algorithm's OID (chosen by the
key file's `algorithm`, never read from the key bytes) and passed to
`crypto.verify`, which OpenSSL 3.5 runs as pure ML-DSA-87 with an empty
context (FIPS 204). That is the same OpenSSL implementation the healer (OTP
on OpenSSL 3.5) and the Python SDK use. No JavaScript ML-DSA implementation
is shipped: `@noble/post-quantum` is used only in the tests, to sign steps as
the healer would.

## What the probe does

- **Dials out.** The service opens no port. The link is gRPC over HTTP/2
  (@grpc/grpc-js), one bidirectional stream, on a fresh connection for each
  session.
- **TLS is CNSA 2.0.** `clientTls` gives mutual TLS 1.3 with
  AES-256-GCM (`TLS_AES_256_GCM_SHA384` only), pinned to your CA, and offers
  only ML-KEM-1024 key exchange: the hybrid P-384 + ML-KEM-1024 group first,
  then pure ML-KEM-1024. A healer that offers neither, only TLS 1.2, or only
  another cipher suite is refused. Set `serverName` when `healer` is an IP
  address.
- **The healer's identity is checked.** Its certificate must chain to your CA,
  match the host name, and carry the URI SAN `spiffe://heals.dev/healer`
  (`clientTls(..., { healerId })` names another), so no other certificate
  from the same CA can pose as the healer. Nothing is sent before that check.
  With `clientTls(..., { crlFile })` a healer certificate its CA has revoked
  is refused. The file holds one CRL in DER, or any number in PEM blocks;
  every certificate of the chain but your CA is checked against its issuer's
  CRL there (signed by that issuer, not past its next update), so an
  intermediate CA revoked by the CA above it is refused too. It fails closed:
  a CRL that can't be read, and a certificate whose issuer has no CRL in the
  file (an intermediate's too: give each CA of the chain's CRL), refuse the
  healer. The check is OpenSSL's, through Node's `crl` option. No TLS
  session is ever resumed, so every connection checks the certificate and
  CRL again. The certificate, key, CA and CRL files are read again for every
  connection, and a session lasts at most an hour (less up to 10% jitter)
  before it reconnects, so a revocation or a replaced file takes effect
  within the hour. The session ends at the first moment past its age that
  none of its steps runs and every result it sent is confirmed (see below),
  and at the latest six minutes later whatever is in flight.
- **Plaintext only on loopback.** Without `credentials` the healer must be a
  `127.0.0.0/8` or `::1` address, or a name whose every address is one of
  those (the probe then dials that address); anything else makes `start()`
  reject with `HealsError`.
- **The session is this connection's.** Each Hello carries 16 fresh random
  bytes, and the probe drops a Welcome whose session id doesn't start with
  their hex: a step signed for one connection never runs on another.
  Connecting (TCP and TLS) and the Welcome each have a 10 s deadline, a
  message from the healer may be at most 64 KiB, and its headers and trailers
  64 KiB too (no service config is taken from DNS), the healer may send at most
  1000 messages a minute, counted across reconnects (the first ack after each
  of the probe's own sends isn't counted), and a message that can't be sent
  within 30 s ends the session. A healer silent for three heartbeat intervals
  (its interval, at most 60 s) is taken as gone. Text from the healer is
  logged quoted and cut to 200 characters.
- **Signals are delivered.** With a healer of protocol 1.2 or later, batches
  carry ids and are kept until the healer acknowledges them, then sent again
  after a reconnect: the oldest alone, the rest once it is acknowledged. An
  ack with `retry` sends the batch again at the next heartbeat. At most 64
  batches wait; while that many do, no new batch is sent and signals wait in
  the buffer. A batch sent 5 times without an ack is given up and reported as
  dropped. A 1.1 healer gets `batch_id` 0 and nothing is kept. The buffer
  holds `maxBuffer` signals (1000), encoded; when it is full the oldest signal
  of the fingerprint with the most buffered, within the kind and source with
  the most, is dropped and counted, so a flood of one signal pushes out its
  own repeats. Signals reported before `start()` are buffered the same way.
- **Signal data is JSON.** Plain objects, arrays, strings, finite numbers,
  booleans and null, nesting at most 16 levels; anything else (a function, a
  Date, a class instance, a bigint) makes `signal()` and `report()` throw
  `HealsError`. `undefined` members are left out. NaN and the infinities go
  as "NaN", "Infinity" and "-Infinity", and a `Uint8Array` as its base64. Strings are made valid UTF-8 (a lone
  surrogate becomes U+FFFD), NUL becomes U+FFFD, and text is bounded (1000
  characters a value, 200 a key, source and subject). 0x1F in a kind,
  source or subject becomes U+FFFD, since it separates the fingerprint's
  fields; a patient with it is refused. A signal over 64 KiB encoded is
  dropped and counted; data, kind, source and subject surely over it are
  dropped before they are converted. A signal's `at` outside years 1 to 9999
  (what a protobuf Timestamp holds), or an invalid Date, goes as now.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384;
  Ed25519 only if you add it to `allowedAlgorithms`), this patient, not
  expired (30 s of clock skew allowed; a step issued more than 30 s in the
  future, valid for more than 300 s, or issued before this probe started is
  expired too), issued for this link's session and not replayed, a
  registered remedy, the kill switch off (`probe.setKillSwitch`, read again
  right before the remedy runs), within the rate limit (6 a minute), and the
  remedy's own `validate`. A step refused past the session check uses up its
  nonce. Spent nonces are kept by the monotonic clock. After 10 steps in a
  minute refused for a bad signature, or with a valid one but for another
  patient, expired or replayed, further steps are refused `rate_limited`
  without checking their signature until the minute has passed. Refusals are
  logged sampled (the first, then every 100th).
- **Treatments in flight are bounded** (`maxTreatmentsInFlight`, 4); a
  request beyond that is answered REJECTED `rate_limited` at once. Steps run
  one at a time.
- **Results (protocol 1.4).** Every result names the session its step came
  on. With a 1.4 healer each result is kept until its `ResultAck` and sent
  again, unchanged and oldest first, right after the next Welcome and before
  any batch; a result that finishes while the link is down goes out on the
  next session. At most 16 are kept, none longer than 10 minutes; past 16 a
  kept refusal is given up first, then the oldest; one given up that was
  never sent is rolled back here. With an older healer a result that could
  not go out on its own session is rolled back here, when its remedy can be
  undone and the kill switch is off; one that was sent but not yet confirmed
  when its session ended (the healer answers every heartbeat and reads in
  order, so its answer to a later heartbeat confirms it) is logged as
  possibly undelivered. Several are rolled back newest first, and none once
  another step has applied, overrun or been rolled back after it.
- **A remedy runs with a deadline** (`remedyTimeoutMs`, 10 s). It gets an
  `AbortSignal` that fires at the deadline. A remedy that throws or overruns
  is reported FAILED; one that overruns carries an undo_ref, and if it still
  completes its undo is kept under that ref. While four remedies run past
  their deadline, further ones fail without starting. Its error text goes out
  cut to 200 characters. Undo data stays here; the healer only holds an
  opaque reference, used up when its rollback starts. At most 1000 undo
  values are kept, each for at most 24 hours.
- **Params arrive as JSON** (`Params`, a read-only JSON object).

Without `healerKeys` the probe reports signals but runs nothing.

**`heals doctor --smoke`.** To let the healer's operator check the whole
path with a real heal that changes nothing, offer the no-op remedy:

```ts
probe.remedy(heals.smokeNoop());
```

`smokeNoop` has the descriptor every heals probe gives it (level 0,
reversible, domain `OPS`, blast radius `PROCESS`), takes no params, and does
nothing, nor does its undo.

A full example is `examples/checkout`: it reports payment failures and
registers `open_circuit`; `tools/dev/sdk-demo-ts.sh` in heals-dev/app runs it
against a dev healer, which fixes it end to end.

## Known limits

- **JavaScript can't stop a running function.** An overrunning remedy is
  reported FAILED at its deadline and its `AbortSignal` fires, but it runs
  until it returns. A remedy that blocks the event loop blocks the whole
  service, the probe included: keep remedies asynchronous.
- **No HTTP/2 frame budget.** The Python SDK also counts the healer's
  HTTP/2 frames and SETTINGS; @grpc/grpc-js has no hook for that, so this SDK
  bounds messages (count and size) only.
- **The negotiated group can't be read back.** Node reports nothing for
  ML-KEM groups (`getEphemeralKeyInfo()` is empty); the probe offers no
  other group, and the tests check that a healer offering only classical
  groups is refused.
- **No queries or vitals yet.** Hello lists none, and a `Query` from the
  healer is ignored.
- **Pending batches and kept results live in memory**, so a restart of the
  service loses those not yet acknowledged.
- **The link keeps the process alive** until `probe.stop()`.

## In this repository

| Path | What |
|---|---|
| `src/index.ts` | The public API: `Probe`, `Config`, `Remedy`, `Signal`, the enums, `clientTls`, `smokeNoop` (`smoke.ts`) |
| `src/admission.ts` | The admission checks and the healer key files |
| `src/link.ts` | The probe link: Hello, batches and acknowledgements, results and acknowledgements, heartbeats, reconnects |
| `src/treat.ts` | Treatments: admission, then the remedy with a deadline |
| `src/tls.ts` | The TLS profile (TLS 1.3, AES-256-GCM, ML-KEM-1024) and the loopback rule |
| `src/text.ts` | Text to the healer (valid UTF-8, bounded) and from it (quoted for logs) |
| `src/gen/` | Code generated from `proto/` by `gen.sh` (committed) |
| `proto/` | A copy of the heals protocol definition |
| `tests/testdata/vectors.json` | The shared conformance vectors every heals probe must pass |
| `tests/testdata/tls/` | Test-only certificates, P-384 and ML-DSA-87 (`tools/testcerts.sh`) |
| `tests/healer.ts` | A fake healer over real gRPC, and a signer |
| `examples/checkout` | A small service that heals a failing payment gateway (`node examples/checkout/main.ts` after `pnpm run build`, see its top) |

The protocol is defined in heals-dev/app (`protocol/`); `tools/sync-sdks.sh`
there copies the definition and the vectors into each SDK repository.

## Development

```sh
nvm use              # Node 22.24.0 (.nvmrc)
pnpm install
tools/ci.sh          # runtime check, strict types, build, tests, pnpm audit --prod
./gen.sh             # after the protocol changes
OPENSSL=/path/to/openssl-3.5+ tools/testcerts.sh   # new test certificates
```

Toolchain: Node 22.24.0, pnpm 9, and protoc (35.1 or later) for `gen.sh`.
