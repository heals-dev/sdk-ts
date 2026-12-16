/**
 * The probe's TLS profile and where plaintext is allowed.
 *
 * The heals healer speaks TLS 1.3 with AES-256-GCM and a CNSA 2.0 key
 * exchange. This probe offers only ML-KEM-1024: the hybrid P-384 +
 * ML-KEM-1024 group first, then pure ML-KEM-1024, and never a classical
 * group, so a link that comes up is post-quantum. Node knows these groups
 * from OpenSSL 3.5, which it ships from 22.20.0; with less, clientTls throws
 * HealsError rather than settling for P-384.
 *
 * Beyond the CA chain and the host name, the healer's certificate must carry
 * its identity as a URI SAN (spiffe://heals.dev/healer by default), so no
 * other certificate from the same CA can pose as the healer. With a CRL file
 * a revoked certificate is refused too. Every file is read again for each
 * connection, so replacing one takes effect at the next.
 *
 * The CRL file holds one CRL in DER, or any number in PEM blocks; OpenSSL
 * checks every certificate of the verified chain but the pinned CA against
 * its issuer's CRL there, signed by that issuer and not past its next
 * update, so a revoked intermediate CA is refused like a revoked healer
 * certificate. It fails closed: a CRL that can't be read, and a certificate
 * whose issuer has no CRL in the file (an intermediate too), refuse the
 * healer.
 *
 * Every connection makes a full handshake: no TLS session is resumed (the
 * link offers none), since a resumed handshake would skip the certificate
 * and CRL checks.
 */

import { lookup } from "node:dns/promises";
import { readFileSync } from "node:fs";
import { BlockList, isIP } from "node:net";
import { checkServerIdentity, createSecureContext, type PeerCertificate, type SecureContext } from "node:tls";
import { credentials as grpcCredentials, type ChannelCredentials } from "@grpc/grpc-js";
import { HealsError } from "./errors.js";

/** The key exchange groups offered, in order of preference (OpenSSL names). */
export const GROUPS = "SecP384r1MLKEM1024:MLKEM1024";
/** The one TLS 1.3 cipher suite offered. */
export const CIPHERSUITE = "TLS_AES_256_GCM_SHA384";
/** The identity a healer's certificate carries, as a URI SAN. */
export const HEALER_ID = "spiffe://heals.dev/healer";

/** What the profile needs, for error messages and the README. */
export const REQUIREMENT =
  "heals: the probe's TLS needs TLS 1.3 with ML-KEM-1024 key exchange (SecP384r1MLKEM1024 or MLKEM1024): " +
  "Node 22.20.0 or later (OpenSSL 3.5 or later)";

/** Whether this Node's OpenSSL can offer the profile; why not, when it can't. */
export function profileSupport(): { ok: true } | { ok: false; why: string } {
  try {
    createSecureContext({
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ciphers: CIPHERSUITE,
      ecdhCurve: GROUPS,
    });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      why:
        `${REQUIREMENT}; this is Node ${process.versions.node} with OpenSSL ${process.versions.openssl}, ` +
        `which refused ${GROUPS}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export interface ClientTlsOptions {
  /** The URI SAN the healer's certificate must carry. */
  healerId?: string;
  /** A CRL file from the healer's CA (one DER CRL, or PEM blocks: one per
   * CA in the healer's chain); with it a revoked healer certificate, or
   * intermediate CA, is refused, and so is one whose issuer has no CRL in
   * the file. */
  crlFile?: string;
}

/** Mutual TLS to the healer, from clientTls. Builds fresh credentials (files
 * read again) for each connection. */
export interface TlsCredentials {
  readonly kind: "tls";
  readonly healerId: string;
  /** Throws HealsError when a file can't be read or the profile can't be set. */
  channelCredentials(): ChannelCredentials;
}

/**
 * Mutual TLS to the healer: this probe's certificate and key, and the CA
 * that pins the healer. The healer's certificate must also match the host
 * name and carry healerId (spiffe://heals.dev/healer) as a URI SAN. TLS 1.3
 * only, AES-256-GCM, and ML-KEM-1024 key exchange only (the P-384 +
 * ML-KEM-1024 hybrid, then pure ML-KEM-1024): CNSA 2.0. Throws HealsError
 * when this Node can't offer that (it needs Node 22.20.0 or later, with
 * OpenSSL 3.5 or later); it never falls back to P-384.
 */
export function clientTls(certFile: string, keyFile: string, caFile: string, opts: ClientTlsOptions = {}): TlsCredentials {
  const support = profileSupport();
  if (!support.ok) {
    throw new HealsError(support.why);
  }
  const healerId = opts.healerId ?? HEALER_ID;
  const build = (): ChannelCredentials => {
    const context = secureContext(certFile, keyFile, caFile, opts.crlFile);
    return grpcCredentials.createFromSecureContext(context, {
      checkServerIdentity: (host, cert) => checkHealer(host, cert, healerId),
    });
  };
  build(); // fail now, not at the first connection, on a missing file
  return { kind: "tls", healerId, channelCredentials: build };
}

function secureContext(certFile: string, keyFile: string, caFile: string, crlFile?: string): SecureContext {
  let files: { cert: Buffer; key: Buffer; ca: Buffer; crl?: string[] };
  try {
    files = {
      cert: readFileSync(certFile),
      key: readFileSync(keyFile),
      ca: readFileSync(caFile),
      ...(crlFile === undefined ? {} : { crl: crls(readFileSync(crlFile), crlFile) }),
    };
  } catch (err) {
    throw new HealsError(`heals: TLS files: ${err instanceof Error ? err.message : String(err)}`);
  }
  try {
    return createSecureContext({
      ...files,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ciphers: CIPHERSUITE,
      ecdhCurve: GROUPS,
    });
  } catch (err) {
    throw new HealsError(`heals: TLS context: ${err instanceof Error ? err.message : String(err)}`);
  }
}

const PEM_CRL = /-----BEGIN X509 CRL-----[\s\S]+?-----END X509 CRL-----/g;

/**
 * The CRLs in a CRL file as PEM, one string each: every X509 CRL block of a
 * PEM file, or the one CRL of a DER file. Node's OpenSSL takes only the
 * first CRL of a PEM string, so each goes on its own. Throws HealsError for
 * a PEM file without a CRL block.
 */
export function crls(data: Buffer, path: string): string[] {
  const text = data.toString("latin1");
  if (text.trimStart().startsWith("-----")) {
    const blocks = text.match(PEM_CRL);
    if (blocks === null) {
      throw new HealsError(`heals: TLS files: ${path}: no X509 CRL block`);
    }
    return blocks;
  }
  const b64 = data.toString("base64").replace(/.{1,64}/g, "$&\n");
  return [`-----BEGIN X509 CRL-----\n${b64}-----END X509 CRL-----\n`];
}

/** The host name check, then the healer's identity as a URI SAN. */
export function checkHealer(host: string, cert: PeerCertificate, healerId: string): Error | undefined {
  const err = checkServerIdentity(host, cert);
  if (err !== undefined) {
    return err;
  }
  if (!uris(cert.subjectaltname ?? "").includes(healerId)) {
    return new Error(`heals: the server certificate does not name ${healerId}`);
  }
  return undefined;
}

/** The URI SANs of node:tls's subjectaltname string ("DNS:a, URI:b", values
 * with special characters as JSON strings). */
export function uris(subjectaltname: string): string[] {
  const out: string[] = [];
  let i = 0;
  const s = subjectaltname;
  while (i < s.length) {
    const colon = s.indexOf(":", i);
    if (colon < 0) break;
    const kind = s.slice(i, colon);
    let value: string;
    let j = colon + 1;
    if (s[j] === '"') {
      // A JSON string: find its closing quote.
      let k = j + 1;
      while (k < s.length && s[k] !== '"') k += s[k] === "\\" ? 2 : 1;
      try {
        value = JSON.parse(s.slice(j, k + 1)) as string;
      } catch {
        return out; // unparsable: nothing more is trusted
      }
      j = k + 1;
    } else {
      const comma = s.indexOf(", ", j);
      const end = comma < 0 ? s.length : comma;
      value = s.slice(j, end);
      j = end;
    }
    if (kind === "URI") out.push(value);
    if (s.startsWith(", ", j)) j += 2;
    i = j;
  }
  return out;
}

/** host:port, or [v6]:port, as [host, port]. */
export function splitAddr(addr: string): [string, number] {
  const sep = addr.lastIndexOf(":");
  let host = sep < 0 ? "" : addr.slice(0, sep);
  const port = sep < 0 ? "" : addr.slice(sep + 1);
  if (!host || !/^\d+$/.test(port) || Number(port) <= 0 || Number(port) >= 65536) {
    throw new HealsError(`heals: Config.healer must be host:port, not ${JSON.stringify(addr)}`);
  }
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  return [host, Number(port)];
}

/** host:port, with an IPv6 address in brackets. */
export function joinAddr(host: string, port: number): string {
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");

/** Whether ip (an address) is loopback: 127.0.0.0/8 or ::1. */
export function isLoopbackIp(ip: string): boolean {
  const v = isIP(ip);
  return v !== 0 && LOOPBACK.check(ip, v === 4 ? "ipv4" : "ipv6");
}

/**
 * The address to dial for a plaintext healer: a loopback IP as given, or the
 * loopback address a name resolves to (every address it resolves to must be
 * loopback). undefined for anything else.
 */
export async function plaintextTarget(
  host: string,
  resolve: (host: string) => Promise<string[]> = resolveAll,
): Promise<string | undefined> {
  if (isIP(host) !== 0) {
    return isLoopbackIp(host) ? host : undefined;
  }
  let addrs: string[];
  try {
    addrs = await resolve(host);
  } catch {
    return undefined;
  }
  if (addrs.length > 0 && addrs.every(isLoopbackIp)) {
    return addrs[0];
  }
  return undefined;
}

async function resolveAll(host: string): Promise<string[]> {
  const found = await lookup(host, { all: true, verbatim: true });
  return [...new Set(found.map((a) => a.address.split("%")[0]!))];
}
