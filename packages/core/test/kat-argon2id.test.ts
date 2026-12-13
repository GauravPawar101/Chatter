/**
 * Known-answer test for Argon2id (RFC 9106 §5.3) — the vault's KDF.
 *
 * The RFC's vector carries a *secret* and *associated data*, which Gossip's
 * default vault derivation does not use. Both are passed through
 * `deriveVaultKey` explicitly, so what is pinned is the whole path our code
 * controls — input encoding, option mapping, the version byte — and not just
 * the library's arithmetic. If the wrapper silently dropped an option, this
 * vector would not reproduce the RFC's tag.
 */

import { describe, expect, it } from "vitest";

import {
  deriveVaultKey,
  deriveVaultKeyAsync,
  type Argon2idParams,
} from "../src/index";
import { hexToBytes, toHex } from "../src/bytes";
import kat from "./vectors/kat.json";

const vectors = kat.argon2id.rfc9106;

/** The RFC's cost parameters as Gossip expresses them. */
function paramsFor(vector: (typeof vectors)[number]): Argon2idParams {
  return {
    preset: "custom",
    memoryKiB: vector.memoryKiB,
    iterations: vector.iterations,
    parallelism: vector.parallelism,
  };
}

describe("Argon2id known-answer test (RFC 9106 §5.3)", () => {
  it("has the RFC vector in the fixture", () => {
    expect(vectors.length).toBeGreaterThan(0);
  });

  it.each(vectors.map((v, i) => [i, v] as const))(
    "derives the RFC tag, vector #%i",
    (_index, vector) => {
      // The RFC's password is 32 bytes of 0x01. As a string it must UTF-8
      // encode to exactly those bytes — assert it rather than assume it, or
      // the tag comparison below would be testing an encoding coincidence.
      const passphrase = String.fromCharCode(0x01).repeat(
        vector.password.length / 2,
      );
      expect(toHex(new TextEncoder().encode(passphrase))).toBe(vector.password);

      const key = deriveVaultKey(
        passphrase,
        hexToBytes(vector.salt),
        paramsFor(vector),
        vector.dkLen,
        { secret: hexToBytes(vector.secret), context: hexToBytes(vector.ad) },
      );

      expect(toHex(key)).toBe(vector.tag);
    },
  );

  it.each(vectors.map((v, i) => [i, v] as const))(
    "async derivation produces the same tag, vector #%i",
    async (_index, vector) => {
      const passphrase = String.fromCharCode(0x01).repeat(
        vector.password.length / 2,
      );
      const key = await deriveVaultKeyAsync(
        passphrase,
        hexToBytes(vector.salt),
        paramsFor(vector),
        vector.dkLen,
        { secret: hexToBytes(vector.secret), context: hexToBytes(vector.ad) },
      );
      expect(toHex(key)).toBe(vector.tag);
    },
  );

  it("secret and context actually change the output", () => {
    // Negative case: if the wrapper ignored these inputs, both derivations
    // would agree and the RFC vector above could only pass by accident.
    const vector = vectors[0];
    expect(vector).toBeDefined();
    if (vector === undefined) return;

    const passphrase = String.fromCharCode(0x01).repeat(
      vector.password.length / 2,
    );
    const salt = hexToBytes(vector.salt);
    const params = paramsFor(vector);

    const plain = deriveVaultKey(passphrase, salt, params, vector.dkLen);
    const withSecret = deriveVaultKey(passphrase, salt, params, vector.dkLen, {
      secret: hexToBytes(vector.secret),
    });
    const withContext = deriveVaultKey(passphrase, salt, params, vector.dkLen, {
      context: hexToBytes(vector.ad),
    });

    expect(toHex(plain)).not.toBe(vector.tag);
    expect(toHex(withSecret)).not.toBe(toHex(plain));
    expect(toHex(withContext)).not.toBe(toHex(plain));
    expect(toHex(withSecret)).not.toBe(toHex(withContext));
  });
});
