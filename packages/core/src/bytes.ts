/**
 * Byte-level helpers shared by the wire format and the crypto layers.
 *
 * {@link Reader} is the parser's only source of bytes. Every read is bounds
 * checked *before* a slice is taken, so a declared length can never cause an
 * allocation larger than the input that declared it.
 */

import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { ParseError } from "./errors.js";

export { bytesToHex, concatBytes, utf8ToBytes };

/** Big-endian 16-bit integer. */
export function u16be(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RangeError(`u16 out of range: ${value}`);
  }
  return Uint8Array.of((value >>> 8) & 0xff, value & 0xff);
}

/** Big-endian 32-bit integer. */
export function u32be(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`u32 out of range: ${value}`);
  }
  return Uint8Array.of(
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  );
}

/**
 * Bounds-checked cursor over a byte buffer.
 *
 * Slices are views, not copies, so parsing never doubles the memory of the
 * input it was given.
 */
export class Reader {
  private readonly buffer: Uint8Array;
  private position = 0;

  constructor(buffer: Uint8Array) {
    this.buffer = buffer;
  }

  /** Bytes not yet consumed. */
  get remaining(): number {
    return this.buffer.length - this.position;
  }

  /** Consume `length` bytes as a view, or throw {@link ParseError}. */
  take(length: number, label: string): Uint8Array {
    if (!Number.isSafeInteger(length) || length < 0 || length > this.remaining) {
      throw new ParseError(
        `truncated input reading ${label}: wanted ${length} byte(s), ${this.remaining} available`,
      );
    }
    const view = this.buffer.subarray(this.position, this.position + length);
    this.position += length;
    return view;
  }

  /** Consume one byte. */
  u8(label: string): number {
    const view = this.take(1, label);
    return view[0]!;
  }

  /** Consume a big-endian 16-bit unsigned integer. */
  u16(label: string): number {
    const view = this.take(2, label);
    return ((view[0]! << 8) | view[1]!) >>> 0;
  }

  /** Consume one big-endian 32-bit unsigned integer. */
  u32(label: string): number {
    const view = this.take(4, label);
    return (
      ((view[0]! << 24) | (view[1]! << 16) | (view[2]! << 8) | view[3]!) >>> 0
    );
  }

  /** Fail unless the whole buffer has been consumed. */
  expectEnd(label: string): void {
    if (this.remaining !== 0) {
      throw new ParseError(
        `trailing data after ${label}: ${this.remaining} byte(s)`,
      );
    }
  }
}

/**
 * Byte equality whose running time does not depend on the contents.
 *
 * Length is compared first and is not secret (it is on the wire), but content
 * comparison is accumulated into a single integer so no early exit leaks where
 * two keys or tags first differ.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

const CRC24_POLYNOMIAL = 0x1864cfb;
const CRC24_INITIAL = 0xb704ce;

/**
 * PGP-style CRC-24.
 *
 * This is a corruption check, not a security control: it catches a truncated
 * or mistyped armor block before any key material is touched. Authenticity
 * comes from the AEAD tag and the signature.
 */
export function crc24(data: Uint8Array): number {
  let crc = CRC24_INITIAL;
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i]! << 16;
    for (let bit = 0; bit < 8; bit++) {
      crc <<= 1;
      if ((crc & 0x1000000) !== 0) crc ^= CRC24_POLYNOMIAL;
    }
  }
  return crc & 0xffffff;
}

/** CRC-24 of `data` as three big-endian bytes. */
export function crc24Bytes(data: Uint8Array): Uint8Array {
  const crc = crc24(data);
  return Uint8Array.of((crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff);
}

const HEX_DIGITS = "0123456789abcdef";

/** Lowercase hexadecimal encoding. */
export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i]!;
    out += HEX_DIGITS[byte >>> 4]! + HEX_DIGITS[byte & 0x0f]!;
  }
  return out;
}

/** Strict hexadecimal decoding; throws {@link ParseError} on any bad character. */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0) {
    throw new ParseError("hex input must be a string of even length");
  }
  if (!/^[0-9a-fA-F]*$/.test(hex)) {
    throw new ParseError("hex input contains a non-hexadecimal character");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
