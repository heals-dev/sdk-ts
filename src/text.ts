/** Text that goes out to the healer, and text from it that goes into logs. */

/** The most characters of one peer string that go into a log line. */
export const MAX_LOGGED = 200;

/**
 * value as text that encodes to valid UTF-8, cut to limit UTF-16 units. A lone
 * surrogate (also one left by the cut) and NUL become U+FFFD: protobuf
 * strings must be valid UTF-8, and the healer's store takes no NUL. Cut
 * first, so a long value costs no more than limit.
 */
export function clean(value: string, limit: number): string {
  return value.slice(0, limit).toWellFormed().replaceAll("\0", "�");
}

/** An error as "Name: message", clean and cut to limit. Anything whose text
 * can't be rendered is described by its type name. */
export function describe(err: unknown, limit = 200): string {
  let text: string;
  try {
    if (err instanceof Error) {
      text = `${err.name}: ${err.message}`;
    } else {
      text = `${typeof err}: ${String(err)}`;
    }
  } catch {
    text = err instanceof Error ? "Error" : typeof err;
  }
  return clean(text, limit);
}

/**
 * value as a quoted, escaped literal of at most MAX_LOGGED characters (and
 * "..." when cut): a line break or other control character from the healer
 * can't start a forged log line, and a long string can't flood the log.
 */
export function quoted(value: unknown): string {
  const text = typeof value === "string" ? value : String(value);
  let out = JSON.stringify(text.slice(0, MAX_LOGGED).toWellFormed());
  if (text.length > MAX_LOGGED || out.length > MAX_LOGGED) {
    out = out.slice(0, MAX_LOGGED) + "...";
  }
  return out;
}
