// The TLS profile, with real handshakes: TLS 1.3, AES-256-GCM, ML-KEM-1024 key
// exchange only, the healer's SPIFFE id, CRLs, and the loopback rule for
// plaintext.

import { existsSync, readFileSync } from "node:fs";
import { createSecureServer, type Http2SecureServer } from "node:http2";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { afterEach, describe, expect, it } from "vitest";
import * as heals from "../src/index.js";
import { Outcome } from "../src/gen/heals/v1/probe_pb.js";
import { crls, isLoopbackIp, plaintextTarget, uris } from "../src/tls.js";
import { serve, serverTls, Signer, waitUntil, type Server } from "./healer.js";

const TLS = new URL("./testdata/tls/", import.meta.url).pathname;

const servers: Server[] = [];
const probes: heals.Probe[] = [];

afterEach(async () => {
  await Promise.all(probes.splice(0).map((p) => p.stop()));
  for (const s of servers.splice(0)) s.stop();
});

type Alg = "p384" | "mldsa87";

/** A healer over TLS: its certificate (healer, impostor, revoked) and what it offers. */
async function tlsHealer(
  alg: Alg,
  opts: { cert?: string; groups?: string; maxVersion?: "TLSv1.2" | "TLSv1.3"; ciphers?: string } = {},
): Promise<Server> {
  const f = (name: string) => readFileSync(`${TLS}${alg}/${name}`);
  const cert = opts.cert ?? "healer";
  // A healer under an intermediate CA sends its chain: its certificate, then the intermediate's.
  const chain = existsSync(`${TLS}${alg}/${cert}.chain`) ? `${cert}.chain` : `${cert}.crt`;
  const s = await serve("ack", {
    tls: serverTls({
      key: f(`${cert}.key`),
      cert: f(chain),
      ca: f("ca.crt"),
      ecdhCurve: opts.groups ?? "SecP384r1MLKEM1024:MLKEM1024:secp384r1",
      ...(opts.maxVersion === "TLSv1.2" ? { minVersion: "TLSv1.2", maxVersion: "TLSv1.2" } : { minVersion: "TLSv1.3" }),
      ...(opts.ciphers ? { ciphers: opts.ciphers } : {}),
    }),
  });
  servers.push(s);
  return s;
}

function tlsProbe(s: Server, alg: Alg, tls: heals.ClientTlsOptions = {}, signer?: Signer): heals.Probe {
  const p = new heals.Probe({
    patient: "payments",
    healer: `localhost:${s.port}`,
    credentials: heals.clientTls(`${TLS}${alg}/probe.crt`, `${TLS}${alg}/probe.key`, `${TLS}${alg}/ca.crt`, tls),
    healerKeys: signer ? [signer.path] : [],
    minBackoffMs: 50,
    maxBackoffMs: 200,
    logger: { debug() {}, info() {}, warn() {} },
  });
  p.remedy({ name: "bump", description: "Add one.", apply: () => 1, rollback: () => undefined });
  probes.push(p);
  return p;
}

/** Whether the probe stays short of ready, and the healer never sees a Hello. */
async function refused(p: heals.Probe, s: Server): Promise<boolean> {
  await p.start();
  await new Promise((r) => setTimeout(r, 800));
  return p.status().state !== "ready" && s.healer.hellos.length === 0;
}

describe("the TLS profile", () => {
  for (const alg of ["p384", "mldsa87"] as const) {
    it(`connects over mutual TLS with ${alg} certificates and the hybrid group`, async () => {
      const s = await tlsHealer(alg, { groups: "SecP384r1MLKEM1024" });
      const p = tlsProbe(s, alg);
      await p.start();
      await waitUntil(() => p.status().state === "ready", 5000, "ready");
      expect(s.healer.peers[0]).toContain("URI:spiffe://heals.dev/patient/payments");
    });

    it(`connects with ${alg} certificates and ML-KEM-1024 alone`, async () => {
      const s = await tlsHealer(alg, { groups: "MLKEM1024" });
      const p = tlsProbe(s, alg);
      await p.start();
      await waitUntil(() => p.status().state === "ready", 5000, "ready");
    });

    it(`never falls back to a classical group (${alg})`, async () => {
      const s = await tlsHealer(alg, { groups: "secp384r1:X25519:prime256v1" });
      expect(await refused(tlsProbe(s, alg), s)).toBe(true);
    });
  }

  it("runs a signed step over ML-DSA-87 mutual TLS", async () => {
    const s = await tlsHealer("mldsa87");
    const signer = new Signer();
    const p = tlsProbe(s, "mldsa87", {}, signer);
    await p.start();
    await waitUntil(() => p.status().state === "ready", 5000, "ready");
    await s.healer.treat(signer.sign({ sessionId: s.healer.session, remedy: "bump" }));
    expect((await s.healer.results.next()).outcome).toBe(Outcome.APPLIED);
  });

  it("refuses a healer offering only TLS 1.2", async () => {
    const s = await tlsHealer("p384", { maxVersion: "TLSv1.2", groups: "secp384r1" });
    expect(await refused(tlsProbe(s, "p384"), s)).toBe(true);
  });

  it("refuses a healer offering only AES-128-GCM", async () => {
    const s = await tlsHealer("p384", { ciphers: "TLS_AES_128_GCM_SHA256" });
    expect(await refused(tlsProbe(s, "p384"), s)).toBe(true);
  });

  it("refuses a certificate from the same CA without the healer's SPIFFE id", async () => {
    const s = await tlsHealer("mldsa87", { cert: "impostor" });
    expect(await refused(tlsProbe(s, "mldsa87"), s)).toBe(true);
  });

  it("takes another healer id when told to", async () => {
    const s = await tlsHealer("p384", { cert: "impostor" });
    const p = tlsProbe(s, "p384", { healerId: "spiffe://heals.dev/patient/other" });
    await p.start();
    await waitUntil(() => p.status().state === "ready", 5000, "ready");
  });

  for (const alg of ["p384", "mldsa87"] as const) {
    it(`refuses a revoked healer certificate with a CRL (${alg})`, async () => {
      const s = await tlsHealer(alg, { cert: "revoked" });
      expect(await refused(tlsProbe(s, alg, { crlFile: `${TLS}${alg}/ca.crl` }), s)).toBe(true);
    });

    it(`takes a healer certificate the CRL doesn't list (${alg})`, async () => {
      const s = await tlsHealer(alg);
      const p = tlsProbe(s, alg, { crlFile: `${TLS}${alg}/ca.crl` });
      await p.start();
      await waitUntil(() => p.status().state === "ready", 5000, "ready");
    });
  }

  it("refuses a CA without a CRL in the file (fails closed)", async () => {
    const s = await tlsHealer("p384");
    // The ML-DSA CA's CRL says nothing about the P-384 CA's certificates.
    expect(await refused(tlsProbe(s, "p384", { crlFile: `${TLS}mldsa87/ca.crl` }), s)).toBe(true);
  });

  for (const alg of ["p384", "mldsa87"] as const) {
    it(`takes a healer under an intermediate CA with every CRL of its chain (${alg})`, async () => {
      const s = await tlsHealer(alg, { cert: "inthealer" });
      const p = tlsProbe(s, alg, { crlFile: `${TLS}${alg}/chain.crl` });
      await p.start();
      await waitUntil(() => p.status().state === "ready", 5000, "ready");
    });

    it(`refuses a healer under an intermediate CA its CA's CRL revokes (${alg})`, async () => {
      const s = await tlsHealer(alg, { cert: "badhealer" });
      expect(await refused(tlsProbe(s, alg, { crlFile: `${TLS}${alg}/chain.crl` }), s)).toBe(true);
    });
  }

  it("refuses a healer whose issuer has no CRL in the file, an intermediate too", async () => {
    // ca.crl is the CA's alone: the intermediate's own CRL is missing.
    const s = await tlsHealer("p384", { cert: "inthealer" });
    expect(await refused(tlsProbe(s, "p384", { crlFile: `${TLS}p384/ca.crl` }), s)).toBe(true);
  });

  it("reads a CRL in DER", async () => {
    const good = await tlsHealer("p384");
    const p = tlsProbe(good, "p384", { crlFile: `${TLS}p384/ca.crl.der` });
    await p.start();
    await waitUntil(() => p.status().state === "ready", 5000, "ready");
    const bad = await tlsHealer("p384", { cert: "revoked" });
    expect(await refused(tlsProbe(bad, "p384", { crlFile: `${TLS}p384/ca.crl.der` }), bad)).toBe(true);
  });

  it("reads every CRL of a PEM file, and refuses a PEM file without one", () => {
    expect(crls(readFileSync(`${TLS}p384/chain.crl`), "chain.crl")).toHaveLength(3);
    expect(crls(readFileSync(`${TLS}p384/ca.crl.der`), "ca.crl.der")).toHaveLength(1);
    expect(() => crls(Buffer.from("-----BEGIN CERTIFICATE-----\n"), "x.pem")).toThrow(heals.HealsError);
  });

  it("never resumes a TLS session: every connection checks the healer's certificate again", async () => {
    const f = (name: string) => readFileSync(`${TLS}p384/${name}`);
    const options = {
      key: f("healer.key"),
      cert: f("healer.crt"),
      ca: f("ca.crt"),
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: "TLSv1.3" as const,
      ecdhCurve: "SecP384r1MLKEM1024",
      allowHTTP1: false,
    };
    const reused: boolean[] = [];
    const server: Http2SecureServer = createSecureServer(options);
    server.on("secureConnection", (sock: TLSSocket) => reused.push(sock.isSessionReused()));
    // Not a healer: each stream is closed, so the probe reconnects.
    server.on("stream", (stream) => setTimeout(() => stream.close(), 100));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    try {
      // The server does resume a session offered to it...
      const ticket = await new Promise<Buffer>((resolve, reject) => {
        const sock = tlsConnect({ port, host: "127.0.0.1", servername: "localhost", ca: f("ca.crt"), cert: f("probe.crt"), key: f("probe.key"), ecdhCurve: "SecP384r1MLKEM1024", ALPNProtocols: ["h2"] });
        sock.once("session", (session: Buffer) => {
          resolve(session);
          sock.destroy();
        });
        sock.on("error", reject);
      });
      await new Promise<void>((resolve, reject) => {
        const sock = tlsConnect({ port, host: "127.0.0.1", servername: "localhost", ca: f("ca.crt"), cert: f("probe.crt"), key: f("probe.key"), ecdhCurve: "SecP384r1MLKEM1024", ALPNProtocols: ["h2"], session: ticket }, () => {
          // Closed once the server has the handshake's end too.
          setTimeout(() => {
            sock.destroy();
            resolve();
          }, 200);
        });
        sock.on("error", reject);
      });
      await waitUntil(() => reused.length === 2);
      expect(reused).toEqual([false, true]);
      // ...but the probe never offers one.
      const p = new heals.Probe({
        patient: "payments",
        healer: `localhost:${port}`,
        credentials: heals.clientTls(`${TLS}p384/probe.crt`, `${TLS}p384/probe.key`, `${TLS}p384/ca.crt`),
        minBackoffMs: 20,
        maxBackoffMs: 50,
        logger: { debug() {}, info() {}, warn() {} },
      });
      probes.push(p);
      await p.start();
      await waitUntil(() => reused.length >= 5, 10_000, "three probe connections");
      expect(reused.slice(2).every((r) => !r)).toBe(true);
    } finally {
      await Promise.all(probes.splice(0).map((p) => p.stop()));
      server.close();
    }
  });

  it("throws HealsError for a missing file", () => {
    expect(() => heals.clientTls(`${TLS}p384/nope.crt`, `${TLS}p384/probe.key`, `${TLS}p384/ca.crt`)).toThrow(
      heals.HealsError,
    );
  });
});

describe("names and addresses", () => {
  it("reads URI SANs, quoted ones too", () => {
    expect(uris("DNS:localhost, IP Address:127.0.0.1, URI:spiffe://heals.dev/healer")).toEqual([
      "spiffe://heals.dev/healer",
    ]);
    expect(uris('URI:"spiffe://heals.dev/a, URI:spiffe://heals.dev/healer", DNS:x')).toEqual([
      "spiffe://heals.dev/a, URI:spiffe://heals.dev/healer",
    ]);
    expect(uris("")).toEqual([]);
  });

  it("takes only loopback for plaintext", async () => {
    expect(isLoopbackIp("127.0.0.1")).toBe(true);
    expect(isLoopbackIp("127.9.9.9")).toBe(true);
    expect(isLoopbackIp("::1")).toBe(true);
    expect(isLoopbackIp("0:0:0:0:0:0:0:1")).toBe(true);
    expect(isLoopbackIp("10.0.0.1")).toBe(false);
    expect(isLoopbackIp("::")).toBe(false);
    expect(await plaintextTarget("127.0.0.1")).toBe("127.0.0.1");
    expect(await plaintextTarget("192.0.2.1")).toBeUndefined();
    expect(await plaintextTarget("healer", async () => ["127.0.0.1", "::1"])).toBe("127.0.0.1");
    expect(await plaintextTarget("healer", async () => ["127.0.0.1", "10.0.0.1"])).toBeUndefined();
    expect(await plaintextTarget("healer", async () => [])).toBeUndefined();
  });
});
