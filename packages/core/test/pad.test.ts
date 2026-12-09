/**
 * Length-hiding padding.
 *
 * The property that matters is that the pad is *indistinguishable from no pad*
 * by length alone: `padLength` is never zero for a non-zero bucket, so a
 * message that happens to land on a boundary still grows by a full bucket.
 */

import { describe, expect, it } from "vitest";
import fc from "fast-check";

import { CryptoError, PAD, ParseError, pad, padBucket, padLength, unpad } from "../src/index";

describe("padBucket", () => {
  it.each([
    [PAD.NONE, 0],
    [PAD.KB1, 1024],
    [PAD.KB4, 4096],
    [PAD.KB16, 16384],
    [PAD.KB64, 65536],
  ])("component %i has a %i-byte bucket", (id, bucket) => {
    expect(padBucket(id)).toBe(bucket);
  });

  it("rejects an unregistered component", () => {
    expect(() => padBucket(99)).toThrow(CryptoError);
  });
});

describe("padLength", () => {
  it("is zero only for the no-padding component", () => {
    expect(padLength(0, PAD.NONE)).toBe(0);
    expect(padLength(1_000_000, PAD.NONE)).toBe(0);
  });

  it("always adds between 1 and the bucket size, inclusive", () => {
    for (const bucket of [1024, 4096, 16384, 65536]) {
      const padId =
        bucket === 1024
          ? PAD.KB1
          : bucket === 4096
            ? PAD.KB4
            : bucket === 16384
              ? PAD.KB16
              : PAD.KB64;
      for (const length of [0, 1, bucket - 1, bucket, bucket + 1, bucket * 3]) {
        const added = padLength(length, padId);
        expect(added).toBeGreaterThanOrEqual(1);
        expect(added).toBeLessThanOrEqual(bucket);
        expect((length + added) % bucket).toBe(0);
      }
    }
  });

  it("gives an already-aligned message a full bucket", () => {
    expect(padLength(4096, PAD.KB4)).toBe(4096);
    expect(padLength(0, PAD.KB4)).toBe(4096);
  });

  it("rejects a nonsensical length", () => {
    expect(() => padLength(-1, PAD.KB4)).toThrow(CryptoError);
    expect(() => padLength(1.5, PAD.KB4)).toThrow(CryptoError);
  });
});

describe("pad / unpad", () => {
  it("preserves the message and zero-fills the rest", () => {
    const message = new Uint8Array([1, 2, 3, 4, 5]);
    const padded = pad(message, PAD.KB4);

    expect(padded.length).toBe(4096);
    expect(padded.subarray(0, 5)).toEqual(message);
    expect(padded.subarray(5).every((byte) => byte === 0)).toBe(true);
    expect(unpad(padded, message.length, PAD.KB4)).toEqual(message);
  });

  it("round-trips arbitrary messages through any bucket", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 9000 }),
        fc.constantFrom(PAD.NONE, PAD.KB1, PAD.KB4, PAD.KB16),
        (message, padId) => {
          const padded = pad(message, padId);
          expect(padded.length).toBe(
            message.length + padLength(message.length, padId),
          );
          expect(unpad(padded, message.length, padId)).toEqual(message);
        },
      ),
      { numRuns: 200 },
    );
  });

  it("rejects a padded buffer whose length does not match", () => {
    const message = new Uint8Array(10);
    const padded = pad(message, PAD.KB4);

    expect(() => unpad(padded.subarray(0, 4095), 10, PAD.KB4)).toThrow(ParseError);
    // A buffer one byte too long is the interesting case: `subarray` would
    // silently clamp, so build it outright.
    expect(() => unpad(new Uint8Array(4097), 10, PAD.KB4)).toThrow(ParseError);
    // Claiming a longer message than the buffer can hold changes what the
    // pad must be, and must not silently return a shorter slice.
    expect(() => unpad(padded, 4096, PAD.KB4)).toThrow(ParseError);
  });
});
