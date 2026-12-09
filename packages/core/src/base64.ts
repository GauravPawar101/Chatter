/**
 * Strict RFC 4648 §4 base64 codec with no DOM or Node dependencies.
 *
 * The decoder is deliberately unforgiving: wrong length, stray characters,
 * padding in the wrong block, or non-zero trailing bits are all
 * {@link ParseError}s. A lenient decoder is how a "corrupted" message turns
 * into a "decrypted to the wrong thing" incident.
 */

import { ParseError } from "./errors.js";

const ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** charCode -> 6-bit value, or -1 when the code is not in the alphabet. */
const LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) {
  LOOKUP[ALPHABET.charCodeAt(i)] = i;
}

/**
 * Encode `data` as base64.
 *
 * @param lineLength - Wrap output at this many characters per line; `0` disables wrapping.
 */
export function base64Encode(data: Uint8Array, lineLength = 64): string {
  let out = "";
  for (let i = 0; i < data.length; i += 3) {
    const b0 = data[i]!;
    const has1 = i + 1 < data.length;
    const has2 = i + 2 < data.length;
    const b1 = has1 ? data[i + 1]! : 0;
    const b2 = has2 ? data[i + 2]! : 0;
    out += ALPHABET[b0 >>> 2]!;
    out += ALPHABET[((b0 & 0x03) << 4) | (b1 >>> 4)]!;
    out += has1 ? ALPHABET[((b1 & 0x0f) << 2) | (b2 >>> 6)]! : "=";
    out += has2 ? ALPHABET[b2 & 0x3f]! : "=";
  }
  if (lineLength <= 0 || out.length <= lineLength) return out;
  const lines: string[] = [];
  for (let i = 0; i < out.length; i += lineLength) {
    lines.push(out.slice(i, i + lineLength));
  }
  return lines.join("\n");
}

function base64Value(ch: string): number {
  const code = ch.charCodeAt(0);
  const value = code < 128 ? LOOKUP[code]! : -1;
  if (value < 0) {
    throw new ParseError(`invalid base64 character ${JSON.stringify(ch)}`);
  }
  return value;
}

/**
 * Decode base64, ignoring whitespace.
 *
 * @throws {ParseError} On any structural or canonicality violation.
 */
export function base64Decode(text: string): Uint8Array {
  if (typeof text !== "string") {
    throw new ParseError("base64 input must be a string");
  }
  const cleaned = text.replace(/\s+/g, "");
  if (cleaned.length % 4 !== 0) {
    throw new ParseError(
      `base64 length must be a multiple of 4, got ${cleaned.length}`,
    );
  }
  const padding = cleaned.endsWith("==") ? 2 : cleaned.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((cleaned.length / 4) * 3 - padding);
  let outPosition = 0;

  for (let i = 0; i < cleaned.length; i += 4) {
    const c0 = cleaned[i]!;
    const c1 = cleaned[i + 1]!;
    const c2 = cleaned[i + 2]!;
    const c3 = cleaned[i + 3]!;
    const blockPadding =
      (c2 === "=" ? 1 : 0) + (c3 === "=" ? 1 : 0);
    const isFinalBlock = i + 4 === cleaned.length;

    if (blockPadding > 0 && !isFinalBlock) {
      throw new ParseError("base64 padding appears before the final block");
    }
    if (blockPadding === 1 && c2 === "=") {
      throw new ParseError("base64 padding must be '==' or a single trailing '='");
    }
    if (c0 === "=" || c1 === "=") {
      throw new ParseError("base64 padding inside a block");
    }

    const v0 = base64Value(c0);
    const v1 = base64Value(c1);
    const v2 = c2 === "=" ? 0 : base64Value(c2);
    const v3 = c3 === "=" ? 0 : base64Value(c3);

    // A final block of two characters carries 8 bits in `v1`, leaving its low
    // four bits unused; a final block of three carries 16 bits, leaving `v2`'s
    // low two unused. Non-zero padding bits mean the encoding was not produced
    // by this encoder, which is how a "corrupted" block gets re-read.
    if (blockPadding === 1 && (v2 & 0x03) !== 0) {
      throw new ParseError("non-canonical base64 trailing bits");
    }
    if (blockPadding === 2 && (v1 & 0x0f) !== 0) {
      throw new ParseError("non-canonical base64 trailing bits");
    }

    out[outPosition++] = (v0 << 2) | (v1 >>> 4);
    if (blockPadding < 2) out[outPosition++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
    if (blockPadding < 1) out[outPosition++] = ((v2 & 0x03) << 6) | v3;
  }

  if (outPosition !== out.length) {
    throw new ParseError("base64 decoded length mismatch");
  }
  return out;
}
