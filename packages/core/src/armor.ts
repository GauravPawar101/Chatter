/**
 * ASCII armor for Gossip documents (SPEC.md §2).
 *
 * Gmail is a text medium, so a binary envelope has to survive being pasted
 * through a composer, a quoted reply, and a plain-text mailer. The armor is
 * deliberately boring: fixed delimiters, a short header block, standard
 * base64 at 64 characters per line.
 *
 * Three document kinds share this machinery with *different delimiters*:
 * messages (`GOSSIP MESSAGE`) and key-vault backups (`GOSSIP BACKUP`,
 * see `backup.ts`). Invites (`GOSSIP INVITE`, see `invite.ts`) are the
 * third kind, added with the contacts section (SPEC.md §7.1). Distinct
 * delimiters are the point — a backup cannot be pasted into a composer
 * and decrypted as mail, a captured message cannot be offered as a
 * restore file, and none of the three can be read as another.
 *
 * The armor carries no security properties of its own. CRC-24 lives inside
 * the binary envelope and is checked by {@link parseEnvelope}; the base64
 * decoder rejects non-canonical input. Anything that looks like a valid
 * armor block is still fully validated as an envelope before a byte of key
 * material is used.
 */

import { base64Decode, base64Encode } from "./base64.js";
import { ParseError } from "./errors.js";

/** Opening delimiter of a Gossip message armor block. */
export const ARMOR_BEGIN = "-----BEGIN GOSSIP MESSAGE-----";

/** Closing delimiter of a Gossip message armor block. */
export const ARMOR_END = "-----END GOSSIP MESSAGE-----";

/** Opening delimiter of a Gossip backup armor block. */
export const BACKUP_ARMOR_BEGIN = "-----BEGIN GOSSIP BACKUP-----";

/** Closing delimiter of a Gossip backup armor block. */
export const BACKUP_ARMOR_END = "-----END GOSSIP BACKUP-----";

/** Opening delimiter of a Gossip invite armor block (SPEC.md §7.1). */
export const INVITE_ARMOR_BEGIN = "-----BEGIN GOSSIP INVITE-----";

/** Closing delimiter of a Gossip invite armor block (SPEC.md §7.1). */
export const INVITE_ARMOR_END = "-----END GOSSIP INVITE-----";

/** Characters per base64 line. */
const LINE_LENGTH = 64;

/** A header line must look like `Name: value`. */
const HEADER_LINE = /^[A-Za-z][A-Za-z0-9-]*:\s*\S.*$/;

/** Human-readable suite label echoed back in the armor header. */
export interface ArmorHeaders {
  /** Suite name, e.g. `gossip-default`. Informational only. */
  readonly Suite?: string;
}

/**
 * Wrap `bytes` in an armor block with the given delimiters and header
 * lines.
 *
 * The header lines are validated here with the same rule {@link dearmorBlock}
 * enforces on the way out, so this function can never emit a block its own
 * parser would reject.
 *
 * @throws {ParseError} On an empty header block or a malformed header line.
 */
export function armorBlock(
  begin: string,
  end: string,
  bytes: Uint8Array,
  headerLines: readonly string[],
): string {
  if (headerLines.length === 0) {
    throw new ParseError("armor block needs at least one header line");
  }
  for (const line of headerLines) {
    if (!HEADER_LINE.test(line)) {
      throw new ParseError(`malformed armor header line ${JSON.stringify(line)}`);
    }
  }
  return `${begin}\n${headerLines.join("\n")}\n\n${base64Encode(bytes, LINE_LENGTH)}\n${end}\n`;
}

/**
 * Unwrap an armor block with the given delimiters back into bytes.
 *
 * Accepts CRLF or LF line endings and surrounding whitespace, but nothing
 * else: the delimiters must be present, the header block must be well
 * formed, and the base64 body must be canonical.
 *
 * @throws {ParseError} On any deviation.
 */
export function dearmorBlock(
  begin: string,
  end: string,
  text: string,
): Uint8Array {
  if (typeof text !== "string") {
    throw new ParseError("armored input must be a string");
  }

  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const beginIndex = lines.findIndex((line) => line.trim() === begin);
  if (beginIndex < 0) {
    throw new ParseError(`missing ${begin} delimiter`);
  }
  const endIndex = lines.findIndex(
    (line, index) => index > beginIndex && line.trim() === end,
  );
  if (endIndex < 0) {
    throw new ParseError(`missing ${end} delimiter`);
  }

  const bodyLines = lines.slice(beginIndex + 1, endIndex);
  const headerLines: string[] = [];
  let position = 0;
  for (; position < bodyLines.length; position++) {
    const line = bodyLines[position]!;
    if (line.trim() === "") break;
    headerLines.push(line);
    if (!HEADER_LINE.test(line)) {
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

/**
 * Wrap `envelope` in a message armor block.
 *
 * @param suiteName - Optional suite name written into the header block.
 */
export function armor(envelope: Uint8Array, suiteName?: string): string {
  const headerLines =
    suiteName === undefined
      ? ["Version: 1"]
      : ["Version: 1", `Suite: ${suiteName}`];
  return armorBlock(ARMOR_BEGIN, ARMOR_END, envelope, headerLines);
}

/**
 * Unwrap a message armor block back into bytes.
 *
 * @throws {ParseError} On any deviation, including a block armored as a
 *   different document kind.
 */
export function dearmor(text: string): Uint8Array {
  return dearmorBlock(ARMOR_BEGIN, ARMOR_END, text);
}
