/**
 * The translation layer: Gossip's algorithm names → OpenPGP algorithm IDs.
 *
 * ## Why this file exists
 *
 * Most of the other tests in this package exercise behaviour end to end, and
 * an end-to-end round-trip proves less than it looks like it does: openpgp.js
 * defaults to AES-256 and SHA-512, so a round-trip passes even if Gossip's
 * profile translation were deleted entirely — both sides would simply agree
 * on the library's default. That is testing openpgp.js, not Gossip.
 *
 * These tests deliberately do **no cryptography**. They pin the mapping
 * itself: the exact ID each of our names resolves to, the exact config object
 * a profile becomes, the defaults that carry the interoperability promise, and
 * the registries' shape. If `symmetricId("twofish")` starts returning 9, or
 * someone quietly changes the default cipher, these fail — even though every
 * round-trip in the package would still be green.
 *
 * The end-to-end proof that a pick reaches the wire lives in
 * `message.test.ts` ("sends %s on the wire"), which reads the session key
 * back out of the ciphertext. Between the two, the mapping is covered from
 * both ends.
 */

import { describe, expect, it } from "vitest";

import {
  AEAD_PROFILE,
  COMPRESSION_ALGORITHMS,
  DEFAULT_KEY_ALGORITHM,
  DEFAULT_PROFILE,
  HASH_ALGORITHMS,
  KEY_ALGORITHMS,
  KEY_ALGORITHMS_INFO,
  SYMMETRIC_ALGORITHMS,
  WRITABLE_COMPRESSION_ALGORITHMS,
  aeadId,
  compressionId,
  hashId,
  profileConfig,
  resolveProfile,
  symmetricId,
} from "../src/index";

/** Every ID a registry hands out must be distinct — no aliasing two names. */
function assertUniqueIds(
  names: readonly string[],
  toId: (name: never) => number,
): void {
  const ids = names.map((name) => toId(name as never));
  expect(new Set(ids).size).toBe(ids.length);
}

describe("symmetric registry", () => {
  // Pinned to the RFC 4880 / RFC 9580 algorithm numbers. These literals are
  // the contract: if openpgp.js renumbered an enum, or a typo swapped two
  // names, every message would go out under a different cipher than the user
  // asked for — and the round-trip tests would still pass, because both ends
  // would agree on the wrong one.
  it.each([
    ["aes256", 9],
    ["aes192", 8],
    ["aes128", 7],
    ["twofish", 10],
    ["tripledes", 2],
    ["cast5", 3],
    ["blowfish", 4],
  ] as const)("maps %s to algorithm ID %i", (name, id) => {
    expect(symmetricId(name)).toBe(id);
  });

  it("gives every cipher a distinct ID", () => {
    assertUniqueIds(SYMMETRIC_ALGORITHMS, symmetricId);
  });

  it("registers exactly the ciphers the engine can both write and read", () => {
    // IDEA and Camellia are absent on purpose: openpgp.js does not implement
    // them, so registering them would promise an option that fails at encrypt
    // time. Asserting the full list means an accidental addition is a review
    // question, not a silent capability claim.
    expect([...SYMMETRIC_ALGORITHMS]).toEqual([
      "aes256",
      "aes192",
      "aes128",
      "twofish",
      "tripledes",
      "cast5",
      "blowfish",
    ]);
  });

  it("rejects a name it does not know", () => {
    expect(() => symmetricId("aes999" as never)).toThrow(RangeError);
    expect(() => symmetricId("idea" as never)).toThrow(RangeError);
  });

  it("is frozen, so the registry cannot be rewritten at runtime", () => {
    expect(Object.isFrozen(SYMMETRIC_ALGORITHMS)).toBe(true);
  });
});

describe("hash registry", () => {
  it.each([
    ["sha512", 10],
    ["sha3_512", 14],
    ["sha384", 9],
    ["sha256", 8],
    ["sha3_256", 12],
    ["sha224", 11],
    ["sha1", 2],
    ["ripemd", 3],
    ["md5", 1],
  ] as const)("maps %s to algorithm ID %i", (name, id) => {
    expect(hashId(name)).toBe(id);
  });

  it("gives every hash a distinct ID", () => {
    assertUniqueIds(HASH_ALGORITHMS, hashId);
  });

  it("offers every hash openpgp.js implements, strongest first", () => {
    expect([...HASH_ALGORITHMS]).toEqual([
      "sha512",
      "sha3_512",
      "sha384",
      "sha256",
      "sha3_256",
      "sha224",
      "sha1",
      "ripemd",
      "md5",
    ]);
  });

  it("rejects a name it does not know", () => {
    expect(() => hashId("sha3_384" as never)).toThrow(RangeError);
  });
});

describe("compression registry", () => {
  it.each([
    ["uncompressed", 0],
    ["zip", 1],
    ["zlib", 2],
    ["bzip2", 3],
  ] as const)("maps %s to algorithm ID %i", (name, id) => {
    expect(compressionId(name)).toBe(id);
  });

  it("gives every compression algorithm a distinct ID", () => {
    assertUniqueIds(COMPRESSION_ALGORITHMS, compressionId);
  });

  it("advertises bzip2 but refuses to send it", () => {
    // Readable ≠ writable. openpgp.js implements bzip2 decompression only,
    // so a key that advertises it can open foreign mail without the settings
    // page ever offering an option that would fail at encrypt time.
    expect([...COMPRESSION_ALGORITHMS]).toContain("bzip2");
    expect([...WRITABLE_COMPRESSION_ALGORITHMS]).not.toContain("bzip2");
    expect([...WRITABLE_COMPRESSION_ALGORITHMS]).toEqual([
      "uncompressed",
      "zip",
      "zlib",
    ]);
  });

  it("rejects a name it does not know", () => {
    expect(() => compressionId("lzma" as never)).toThrow(RangeError);
  });
});

describe("AEAD registry", () => {
  it.each([
    ["ocb", 2],
    ["gcm", 3],
    ["eax", 1],
  ] as const)("maps %s to algorithm ID %i", (name, id) => {
    expect(aeadId(name)).toBe(id);
  });

  it("gives every AEAD algorithm a distinct ID", () => {
    assertUniqueIds(
      ["ocb", "gcm", "eax"] as const,
      aeadId as (name: never) => number,
    );
  });

  it("rejects a name it does not know", () => {
    expect(() => aeadId("siv" as never)).toThrow(RangeError);
  });
});

describe("profiles", () => {
  it("pins the interoperability defaults", () => {
    // These four values are the whole reason OpenPGP can be the default
    // format: every OpenPGP implementation reads them, and gpg 2.4 parses
    // SEIPD v1 but not the version-6 session-key packet that AEAD emits.
    // Changing any of them is a compatibility decision, not a refactor.
    expect(DEFAULT_PROFILE).toEqual({
      symmetric: "aes256",
      hash: "sha512",
      compression: "uncompressed",
      aead: false,
      aeadAlgorithm: "ocb",
    });
    expect(DEFAULT_KEY_ALGORITHM).toBe("curve25519Legacy");
  });

  it("keeps AEAD opt-in and off in the default", () => {
    expect(AEAD_PROFILE.aead).toBe(true);
    expect(AEAD_PROFILE.symmetric).toBe(DEFAULT_PROFILE.symmetric);
    expect(DEFAULT_PROFILE.aead).toBe(false);
  });

  it("merges a partial profile over the defaults", () => {
    expect(resolveProfile()).toEqual(DEFAULT_PROFILE);
    expect(resolveProfile({})).toEqual(DEFAULT_PROFILE);
    expect(resolveProfile({ symmetric: "twofish" })).toEqual({
      ...DEFAULT_PROFILE,
      symmetric: "twofish",
    });
    expect(resolveProfile({ hash: "sha256", aead: true })).toEqual({
      ...DEFAULT_PROFILE,
      hash: "sha256",
      aead: true,
    });
  });

  it("does not mutate the defaults when resolving", () => {
    resolveProfile({ symmetric: "cast5" });
    expect(DEFAULT_PROFILE.symmetric).toBe("aes256");
  });

  it("turns a profile into exactly one OpenPGP config object", () => {
    // The only place Gossip's names become wire values. A deep equality
    // here means an added or dropped field is a deliberate edit rather than
    // something that quietly changes what gets written.
    expect(profileConfig(resolveProfile())).toEqual({
      preferredSymmetricAlgorithm: 9,
      preferredHashAlgorithm: 10,
      preferredCompressionAlgorithm: 0,
      aeadProtect: false,
      preferredAEADAlgorithm: 2,
    });

    expect(
      profileConfig(resolveProfile({ symmetric: "twofish", aead: true })),
    ).toEqual({
      preferredSymmetricAlgorithm: 10,
      preferredHashAlgorithm: 10,
      preferredCompressionAlgorithm: 0,
      aeadProtect: true,
      preferredAEADAlgorithm: 2,
    });
  });
});

describe("key algorithm metadata", () => {
  it("describes every key type it offers", () => {
    for (const algorithm of KEY_ALGORITHMS) {
      expect(KEY_ALGORITHMS_INFO[algorithm]).toBeDefined();
      expect(KEY_ALGORITHMS_INFO[algorithm]?.label.length).toBeGreaterThan(0);
      expect(typeof KEY_ALGORITHMS_INFO[algorithm]?.interoperable).toBe(
        "boolean",
      );
    }
    expect(Object.keys(KEY_ALGORITHMS_INFO).sort()).toEqual(
      [...KEY_ALGORITHMS].sort(),
    );
  });

  it("marks exactly the gpg 2.4-compatible key types interoperable", () => {
    // Verified against gpg 2.4.9 in gpg-interop.test.ts, which asserts the
    // same claim from the other direction: the RFC 9580 algorithm numbers
    // (27/25, 28/26) are rejected. A metadata flag that drifts from reality
    // would mislead the settings UI, so both sides are pinned.
    const interoperable = KEY_ALGORITHMS.filter(
      (algorithm) => KEY_ALGORITHMS_INFO[algorithm].interoperable,
    );
    expect([...interoperable]).toEqual([
      "curve25519Legacy",
      "nistP256",
      "nistP384",
      "nistP521",
      "brainpoolP256r1",
      "rsa2048",
      "rsa4096",
    ]);
    expect(KEY_ALGORITHMS_INFO.curve25519.interoperable).toBe(false);
    expect(KEY_ALGORITHMS_INFO.curve448.interoperable).toBe(false);
    expect(KEY_ALGORITHMS_INFO.curve25519Legacy.interoperable).toBe(true);
  });
});
