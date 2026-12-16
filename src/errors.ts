/** A misuse of the probe: bad config, a bad remedy, a bad signal, or a Node
 * whose OpenSSL can't meet the heals TLS and signature profile. */
export class HealsError extends Error {
  override name = "HealsError";
}
