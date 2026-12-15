/**
 * Raw post-quantum key import (SPEC.md §4.2; issue #4, first table row).
 *
 * The KATs matter most here: they run *NIST's* bytes through *our* import
 * function, so a wrapper that keygen'd something else, truncated a key, or
 * swapped a parameter set cannot pass. The negative cases pin the error
 * contract — unoffered algorithms are `CryptoError` (registry), wrong
 * shapes are `ParseError` (input) — and the property tests prove no other
 * exception type can escape, whatever bytes arrive.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  ParseError,
  generateIdentity,
  importMlDsa,
  importMlKem,
  signIdentity,
  verifyIdentity,
  type MlDsaAlgorithm,
  type MlKemParameterSet,
} from "../src/index";
import { hexToBytes, toHex } from "../src/bytes";
import kat from "./vectors/kat.json";

function parameterSetFor(set: string): MlKemParameterSet {
  switch (set) {
    case "ML-KEM-768":
      return "ml-kem-768";
    case "ML-KEM-1024":
      return "ml-kem-1024";
    default:
      throw new Error(`fixture names an unoffered parameter set: ${set}`);
  }
}

function dsaAlgorithmFor(set: string): MlDsaAlgorithm {
  switch (set) {
    case "ML-DSA-65":
      return "ml-dsa-65";
    case "ML-DSA-87":
      return "ml-dsa-87";
    default:
      throw new Error(`fixture names an unoffered algorithm: ${set}`);
  }
}

const SECRET_KEY_LENGTHS: Readonly<Record<MlKemParameterSet, number>> = {
  "ml-kem-768": 2400,
  "ml-kem-1024": 3168,
};

describe("importMlKem", () => {
  it("imports a NIST KeyGen seed to exactly the vector's key pair", () => {
    expect(kat.mlKem.keyGen.length).toBeGreaterThan(0);
    for (const vector of kat.mlKem.keyGen) {
      const parameterSet = parameterSetFor(vector.set);
      // FIPS 203 KeyGen input: d || z, 32 bytes each — the same seed the
      // ACVP answer file was generated from.
      const seed = concatSeed(vector.d, vector.z);
      const imported = importMlKem(parameterSet, seed);

      expect(toHex(imported.publicKey)).toBe(vector.ek);
      expect(toHex(imported.secretKey)).toBe(vector.dk);
      expect(imported.parameterSet).toBe(parameterSet);
    }
  });

  it("imports a full decapsulation key and recovers the vector's ek", () => {
    for (const vector of kat.mlKem.keyGen) {
      const imported = importMlKem(
        parameterSetFor(vector.set),
        hexToBytes(vector.dk),
      );
      // FIPS 203: the public key is embedded in dk, so it must come back
      // out byte-identical — no re-derivation, no substitution.
      expect(toHex(imported.publicKey)).toBe(vector.ek);
      expect(toHex(imported.secretKey)).toBe(vector.dk);
    }
  });

  it("rejects lengths that are not a seed or a secret key", () => {
    for (const [parameterSet, secretLength] of Object.entries(
      SECRET_KEY_LENGTHS,
    ) as [MlKemParameterSet, number][]) {
      for (const length of [0, 32, 63, 65, secretLength - 1, secretLength + 1]) {
        expect(() =>
          importMlKem(parameterSet, new Uint8Array(length)),
        ).toThrow(ParseError);
      }
      // A valid length for the *other* parameter set is a wrong length here.
      const otherLength =
        parameterSet === "ml-kem-768" ? secretLength + 768 : secretLength - 768;
      expect(() =>
        importMlKem(parameterSet, new Uint8Array(otherLength)),
      ).toThrow(ParseError);
    }
  });

  it("rejects parameter sets that are not offered", () => {
    const seed = new Uint8Array(64);
    // ML-KEM-512 exists in the library and is not in any registry (SPEC §2).
    expect(() => importMlKem("ml-kem-512" as never, seed)).toThrow(CryptoError);
    expect(() => importMlKem(undefined as never, seed)).toThrow(CryptoError);
    expect(() => importMlKem("ML-KEM-768" as never, seed)).toThrow(CryptoError);
  });

  it("rejects input that is not bytes", () => {
    expect(() => importMlKem("ml-kem-768", "seed" as never)).toThrow(
      ParseError,
    );
    expect(() => importMlKem("ml-kem-768", [] as never)).toThrow(ParseError);
    expect(() => importMlKem("ml-kem-768", undefined as never)).toThrow(
      ParseError,
    );
  });

  it("detaches the imported secret key from the caller's array", () => {
    const dk = hexToBytes(kat.mlKem.keyGen[0]!.dk);
    const imported = importMlKem("ml-kem-768", dk);
    dk.fill(0);
    expect(toHex(imported.secretKey)).toBe(kat.mlKem.keyGen[0]!.dk);
  });

  it("only ever throws ParseError or CryptoError for arbitrary bytes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 3500 }), (bytes) => {
        const outcome = ((): unknown => {
          try {
            return importMlKem("ml-kem-768", bytes);
          } catch (error) {
            return error;
          }
        })();
        if (
          outcome !== null &&
          typeof outcome === "object" &&
          "publicKey" in outcome
        ) {
          // Success is legitimate for exactly the two accepted lengths, and
          // the outputs must be the right shape when it happens.
          const pair = outcome as { publicKey: Uint8Array; secretKey: Uint8Array };
          expect(pair.publicKey.length).toBe(1184);
          expect(pair.secretKey.length).toBe(2400);
          return;
        }
        expect(outcome).toBeInstanceOf(ParseError);
      }),
    );
  });
});

describe("importMlDsa", () => {
  it("imports a NIST KeyGen seed to exactly the vector's key pair", () => {
    expect(kat.mlDsa.keyGen.length).toBeGreaterThan(0);
    for (const vector of kat.mlDsa.keyGen) {
      const algorithm = dsaAlgorithmFor(vector.set);
      const imported = importMlDsa(algorithm, hexToBytes(vector.seed));

      expect(imported.algorithm).toBe(algorithm);
      expect(toHex(imported.publicKey)).toBe(vector.pk);
      expect(toHex(imported.secretKey)).toBe(vector.sk);
    }
  });

  it("imports a full secret key and recovers the vector's public key", () => {
    for (const vector of kat.mlDsa.keyGen) {
      const imported = importMlDsa(
        dsaAlgorithmFor(vector.set),
        hexToBytes(vector.sk),
      );
      expect(toHex(imported.publicKey)).toBe(vector.pk);
      expect(toHex(imported.secretKey)).toBe(vector.sk);
    }
  });

  it("produces the same key pair generation from the same seed would", () => {
    // Import and generation must not be two subtly different key paths:
    // same seed, same identity, whichever door the key came through.
    for (const vector of kat.mlDsa.keyGen) {
      const algorithm = dsaAlgorithmFor(vector.set);
      const imported = importMlDsa(algorithm, hexToBytes(vector.seed));
      const generated = generateIdentity(algorithm, hexToBytes(vector.seed));
      expect(toHex(imported.secretKey)).toBe(toHex(generated.secretKey));
      expect(toHex(imported.publicKey)).toBe(toHex(generated.publicKey));
    }
  });

  it("is a full identity key: signs and verifies like a generated one", () => {
    for (const vector of kat.mlDsa.keyGen) {
      const algorithm = dsaAlgorithmFor(vector.set);
      const imported = importMlDsa(algorithm, hexToBytes(vector.sk));
      const message = new TextEncoder().encode("identity bundle v1");

      const signature = signIdentity(algorithm, message, imported.secretKey);
      expect(
        verifyIdentity(algorithm, signature, message, imported.publicKey),
      ).toBe(true);

      // Negative cases: altered message, altered signature, wrong key.
      const other = importMlDsa(algorithm, hexToBytes(vector.sk));
      const tampered = Uint8Array.from(message);
      tampered[0] = tampered[0]! ^ 0x01;
      expect(
        verifyIdentity(algorithm, signature, tampered, imported.publicKey),
      ).toBe(false);
      expect(
        verifyIdentity(algorithm, signature.slice(0, -1), message, imported.publicKey),
      ).toBe(false);
      const stranger = generateIdentity(algorithm);
      expect(
        verifyIdentity(algorithm, signature, message, stranger.publicKey),
      ).toBe(false);
      expect(toHex(other.publicKey)).toBe(toHex(imported.publicKey));
    }
  });

  it("rejects lengths that are not a seed or a secret key", () => {
    for (const length of [0, 31, 33, 4031, 4033, 4896, 1952]) {
      // 1952 is a *public* key: public-only import is not part of this
      // contract, so an identity public key is a wrong shape, not a key.
      expect(() => importMlDsa("ml-dsa-65", new Uint8Array(length))).toThrow(
        ParseError,
      );
    }
  });

  it("rejects algorithms this import does not offer", () => {
    const seed = new Uint8Array(32);
    // ML-DSA-44 exists in the library and is not registered (SPEC §2).
    expect(() => importMlDsa("ml-dsa-44" as never, seed)).toThrow(CryptoError);
    // SLH-DSA is an identity algorithm, but a generated-only one: its seed
    // shape is outside this import's contract.
    expect(() =>
      importMlDsa("slh-dsa-sha2-128s" as never, seed),
    ).toThrow(CryptoError);
    expect(() => importMlDsa(undefined as never, seed)).toThrow(CryptoError);
  });

  it("rejects input that is not bytes", () => {
    expect(() => importMlDsa("ml-dsa-65", "seed" as never)).toThrow(ParseError);
    expect(() => importMlDsa("ml-dsa-65", [] as never)).toThrow(ParseError);
  });

  it("detaches the imported secret key from the caller's array", () => {
    const sk = hexToBytes(kat.mlDsa.keyGen[0]!.sk);
    const imported = importMlDsa("ml-dsa-65", sk);
    sk.fill(0);
    expect(toHex(imported.secretKey)).toBe(kat.mlDsa.keyGen[0]!.sk);
  });

  it("only ever throws ParseError or CryptoError for arbitrary bytes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 5000 }), (bytes) => {
        const outcome = ((): unknown => {
          try {
            return importMlDsa("ml-dsa-65", bytes);
          } catch (error) {
            return error;
          }
        })();
        if (
          outcome !== null &&
          typeof outcome === "object" &&
          "publicKey" in outcome
        ) {
          const pair = outcome as { publicKey: Uint8Array; secretKey: Uint8Array };
          expect(pair.publicKey.length).toBe(1952);
          expect(pair.secretKey.length).toBe(4032);
          return;
        }
        expect(outcome).toBeInstanceOf(ParseError);
      }),
    );
  });
});

/** FIPS 203 KeyGen seed: d || z, as the ACVP fixture stores it split. */
function concatSeed(d: string, z: string): Uint8Array {
  const seed = new Uint8Array(64);
  seed.set(hexToBytes(d), 0);
  seed.set(hexToBytes(z), 32);
  return seed;
}
