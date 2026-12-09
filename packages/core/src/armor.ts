/**
 * ASCII armor for envelopes (SPEC.md §2).
 *
 * Gmail is a text medium, so a binary envelope has to survive being pasted
 * through a composer, a quoted reply, and a plain-text mailer. The armor is
 * deliberately boring: fixed delimiters, a short header block, standard
 * base64 at 64 characters per line.
 *
 * The armor carries no security properties of its own. CRC-24 lives inside the
 * binary envelope and is checked by {@link parseEnvelope}; the base64 decoder
 * rejects non-canonical input. Anything that looks like a valid armor block is
 * still fully validated as an envelope before a byte of key material is used.
 */

import { base64Decode, base64Encode } from "./base64.js";
import { ParseError } from "./errors.js";

/** Opening delimiter of a Gossip armor block. */
export const ARMOR_BEGIN = "-----BEGIN GOSSIP MESSAGE-----";

/** Closing delimiter of a Gossip armor block. */
export const ARMOR_END = "-----END GOSSIP MESSAGE-----";

/** Characters per base64 line. */
const LINE_LENGTH = 64;

/** Human-readable suite label echoed back in the armor header. */
export interface ArmorHeaders {
  /** Suite name, e.g. `gossip-default`. Informational only. */
  readonly Suite?: string;
}

/**
 * Wrap `envelope` in an armor block.
 *
 * @param suiteName - Optional suite name written into the header block.
 */
export function armor(envelope: Uint8Array, suiteName?: string): string {
  const headers = suiteName === undefined ? "" : `Suite: ${suiteName}\n`;
  return `${ARMOR_BEGIN}\nVersion: 1\n${headers}\n${base64Encode(envelope, LINE_LENGTH)}\n${ARMOR_END}\n`;
}

/**
 * Unwrap an armor block back into bytes.
 *
 * Accepts CRLF or LF line endings and surrounding whitespace, but nothing
 * else: the delimiters must be present, the header block must be well formed,
 * and the base64 body must be canonical.
 *
 * @throws {ParseError} On any deviation.
 */
export function dearmor(text: string): Uint8Array {
  if (typeof text !== "string") {
    throw new ParseError("armored input must be a string");
  }

  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const beginIndex = lines.findIndex((line) => line.trim() === ARMOR_BEGIN);
  if (beginIndex < 0) {
    throw new ParseError(`missing ${ARMOR_BEGIN} delimiter`);
  }
  const endIndex = lines.findIndex(
    (line, index) => index > beginIndex && line.trim() === ARMOR_END,
  );
  if (endIndex < 0) {
    throw new ParseError(`missing ${ARMOR_END} delimiter`);
  }

  const bodyLines = lines.slice(beginIndex + 1, endIndex);
  const headerLines: string[] = [];
  let position = 0;
  for (; position < bodyLines.length; position++) {
    const line = bodyLines[position]!;
    if (line.trim() === "") break;
    headerLines.push(line);
    if (!/^[A-Za-z][A-Za-z0-9-]*:\s*\S.*$/.test(line)) {
      throw new ParseError(`malformed armor header line ${JSON.stringify(line)}`);
    }
  }
  const headerCount = headerLines.length;
  if (headerCount === 0) {
    throw new ParseError("armor block has no header section");
  }
  if (!headerLines.some((line) => line.startsWith("Version:"))) {
    throw new ParseError("armor block is missing its Version header");
  }

  const body = bodyLines.slice(position + 1).join("\n");
  if (body.trim() === "") {
    throw new ParseError("armor block has an empty body");
  }
  return base64Decode(body);
}
