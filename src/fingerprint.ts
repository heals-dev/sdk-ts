import { createHash } from "node:crypto";

/** The language-neutral signal fingerprint, the same in every heals probe:
 * the first 16 hex characters of SHA-256 over patient, kind, source and
 * subject joined by the unit separator 0x1F. */
export function fingerprint(patient: string, kind: string, source: string, subject: string): string {
  return createHash("sha256")
    .update([patient, kind, source, subject].join("\x1f"), "utf8")
    .digest("hex")
    .slice(0, 16);
}
