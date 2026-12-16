// Fails the run at once, with one message, on a Node whose OpenSSL can't meet
// the heals profile: the probe refuses to run there (HealsError), so most
// tests could only fail.

import { mldsaSupported } from "../src/admission.js";
import { profileSupport } from "../src/tls.js";

export default function setup(): void {
  const tls = profileSupport();
  if (!tls.ok || !mldsaSupported()) {
    throw new Error(
      "heals SDK tests need Node 22.20.0 or later (OpenSSL 3.5 or later: ML-KEM-1024 TLS groups and " +
        `ML-DSA-87); this is Node ${process.versions.node} with OpenSSL ${process.versions.openssl}. ` +
        "See .nvmrc.",
    );
  }
}
