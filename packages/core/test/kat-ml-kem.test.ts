/**
 * NIST ACVP known-answer tests for ML-KEM (FIPS 203).
 *
 * Gossip never uses bare ML-KEM on the wire, but the hybrid KEM's post-quantum
 * half *is* ML-KEM, so the component has to be right before the combiner means
 * anything. ML-KEM-512 is absent from the fixture and from {@link KEMS} on
 * purpose: it is not an offered parameter set (SPEC.md §2).
 */

import { describe, expect, it } from "vitest";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import type { MLKEM } from "@noble/post-quantum/ml-kem.js";

import { concatBytes, hexToBytes, toHex } from "../src/bytes";
import kat from "./vectors/kat.json";

function kemFor(set: string): MLKEM {
  switch (set) {
    case "ML-KEM-768":
      return ml_kem768;
    case "ML-KEM-1024":
      return ml_kem1024;
    default:
      throw new Error(`fixture names an unoffered parameter set: ${set}`);
  }
}

describe("ML-KEM known-answer tests (NIST ACVP)", () => {
  it("has vectors for both offered parameter sets", () => {
    const sets = new Set(kat.mlKem.keyGen.map((v) => v.set));
    expect(sets).toEqual(new Set(["ML-KEM-768", "ML-KEM-1024"]));
    expect(kat.mlKem.keyGen.length).toBeGreaterThan(0);
    expect(kat.mlKem.encap.length).toBeGreaterThan(0);
    expect(kat.mlKem.decap.length).toBeGreaterThan(0);
  });

  it.each(kat.mlKem.keyGen.map((v, i) => [i, v] as const))(
    "keyGen #%i (%s)",
    (_index, vector) => {
      const kem = kemFor(vector.set);
      // FIPS 203 KeyGen is seeded with d || z, 32 bytes each.
      const seed = concatBytes(hexToBytes(vector.d), hexToBytes(vector.z));
      expect(seed.length).toBe(64);

      const pair = kem.keygen(seed);
      expect(toHex(pair.publicKey)).toBe(vector.ek);
      expect(toHex(pair.secretKey)).toBe(vector.dk);
      // The public key must also be recoverable from the secret key alone.
      expect(toHex(kem.getPublicKey(pair.secretKey))).toBe(vector.ek);
    },
  );

  it.each(kat.mlKem.encap.map((v, i) => [i, v] as const))(
    "encapsulation #%i (%s)",
    (_index, vector) => {
      const kem = kemFor(vector.set);
      const { cipherText, sharedSecret } = kem.encapsulate(
        hexToBytes(vector.ek),
        hexToBytes(vector.m),
      );
      expect(toHex(cipherText)).toBe(vector.c);
      expect(toHex(sharedSecret)).toBe(vector.k);
    },
  );

  it.each(kat.mlKem.decap.map((v, i) => [i, v] as const))(
    "decapsulation #%i (%s)",
    (_index, vector) => {
      const kem = kemFor(vector.set);
      const sharedSecret = kem.decapsulate(
        hexToBytes(vector.c),
        hexToBytes(vector.dk),
      );
      expect(toHex(sharedSecret)).toBe(vector.k);
    },
  );
});
