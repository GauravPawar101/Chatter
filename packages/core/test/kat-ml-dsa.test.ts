/**
 * NIST ACVP known-answer tests for ML-DSA (FIPS 204).
 *
 * These run against `@noble/post-quantum` directly rather than through
 * `signMessage`, because the fixture's `context` varies per vector while
 * Gossip pins its own. The point is to prove the primitive answers to NIST's
 * questions; `signMessage`'s fixed context is covered by the round-trip and
 * tamper tests.
 *
 * ML-DSA-44 is absent on purpose: Gossip does not offer it.
 */

import { describe, expect, it } from "vitest";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import type { DSA } from "@noble/post-quantum/ml-dsa.js";

import { hexToBytes, toHex } from "../src/bytes";
import kat from "./vectors/kat.json";

function dsaFor(set: string): DSA {
  switch (set) {
    case "ML-DSA-65":
      return ml_dsa65;
    case "ML-DSA-87":
      return ml_dsa87;
    default:
      throw new Error(`fixture names an unoffered parameter set: ${set}`);
  }
}

describe("ML-DSA known-answer tests (NIST ACVP)", () => {
  it("has vectors for both offered parameter sets", () => {
    const sets = new Set(kat.mlDsa.keyGen.map((v) => v.set));
    expect(sets).toEqual(new Set(["ML-DSA-65", "ML-DSA-87"]));
  });

  it.each(kat.mlDsa.keyGen.map((v, i) => [i, v] as const))(
    "keyGen #%i (%s)",
    (_index, vector) => {
      const dsa = dsaFor(vector.set);
      const pair = dsa.keygen(hexToBytes(vector.seed));
      expect(toHex(pair.publicKey)).toBe(vector.pk);
      expect(toHex(pair.secretKey)).toBe(vector.sk);
      expect(toHex(dsa.getPublicKey(pair.secretKey))).toBe(vector.pk);
    },
  );

  it.each(kat.mlDsa.sigGen.map((v, i) => [i, v] as const))(
    "sigGen #%i (%s/%s)",
    (_index, vector) => {
      const dsa = dsaFor(vector.set);
      const context = hexToBytes(vector.context);
      const message = hexToBytes(vector.message);
      const secretKey = hexToBytes(vector.sk);

      // Deterministic groups answer to `extraEntropy: false`; hedged groups
      // supply the 32-byte `rnd` that ACVP put in the prompt.
      const opts = vector.deterministic
        ? { context, extraEntropy: false as const }
        : { context, extraEntropy: hexToBytes(vector.rnd ?? "") };

      const signature = dsa.sign(message, secretKey, opts);
      expect(toHex(signature)).toBe(vector.signature);

      // The public key is recoverable from the secret key alone, and the
      // signature must verify under it.
      const publicKey = dsa.getPublicKey(secretKey);
      expect(
        dsa.verify(signature, message, publicKey, { context }),
      ).toBe(true);
    },
  );

  it.each(kat.mlDsa.sigVer.map((v, i) => [i, v] as const))(
    "sigVer #%i (%s)",
    (_index, vector) => {
      const dsa = dsaFor(vector.set);
      const context = hexToBytes(vector.context);
      const message = hexToBytes(vector.message);
      const signature = hexToBytes(vector.signature);
      const publicKey = hexToBytes(vector.pk);

      const valid = dsa.verify(signature, message, publicKey, { context });
      expect(valid).toBe(vector.valid);

      if (vector.valid) {
        // Flipping one bit anywhere in the signature must invalidate it.
        const corrupted = Uint8Array.from(signature);
        corrupted[0] = corrupted[0]! ^ 0x01;
        expect(dsa.verify(corrupted, message, publicKey, { context })).toBe(false);
      }
    },
  );
});
