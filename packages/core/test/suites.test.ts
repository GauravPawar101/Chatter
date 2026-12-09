/**
 * The suite registry.
 *
 * Suites are the only thing a user picks, so the registry is where "these five
 * bytes name a supported combination" is decided. Anything not listed here is
 * rejected by the parser, which is what keeps ML-KEM-512 and ML-DSA-44 off the
 * wire even if a future build grows a code path for them.
 */

import { describe, expect, it } from "vitest";

import {
  AEAD,
  DEFAULT_SUITE,
  KDF,
  KEM,
  PAD,
  SIG,
  SUITES,
  findSuite,
  knownIds,
} from "../src/index";

describe("suite registry", () => {
  it("gives every suite a unique name", () => {
    const names = SUITES.map((suite) => suite.name);
    expect(new Set(names).size).toBe(names.length);
  });

  it("makes the default suite the first entry", () => {
    expect(DEFAULT_SUITE).toBe(SUITES[0]);
    expect(DEFAULT_SUITE.name).toBe("gossip-default");
  });

  it("defaults to ML-KEM-768 + X25519, ML-DSA-65, XChaCha20, HKDF-SHA-512", () => {
    expect(DEFAULT_SUITE.kem).toBe(KEM.MLKEM768_X25519);
    expect(DEFAULT_SUITE.sig).toBe(SIG.MLDSA65);
    expect(DEFAULT_SUITE.aead).toBe(AEAD.XCHACHA20_POLY1305);
    expect(DEFAULT_SUITE.kdf).toBe(KDF.HKDF_SHA512);
    expect(DEFAULT_SUITE.pad).toBe(PAD.KB4);
  });

  it("registers exactly two KEMs and neither is ML-KEM-512", () => {
    expect(knownIds("kem")).toEqual([
      KEM.MLKEM768_X25519,
      KEM.MLKEM1024_X25519,
    ]);
    expect(knownIds("kem")).not.toContain(0);
  });

  it("registers exactly two signature schemes and neither is ML-DSA-44", () => {
    expect(knownIds("sig")).toEqual([SIG.MLDSA65, SIG.MLDSA87]);
  });

  it("finds every registered suite by its component ids", () => {
    for (const suite of SUITES) {
      expect(
        findSuite({
          kem: suite.kem,
          sig: suite.sig,
          aead: suite.aead,
          kdf: suite.kdf,
          pad: suite.pad,
        }),
      ).toBe(suite);
    }
  });

  it("rejects a combination that is individually valid but unregistered", () => {
    // ML-DSA-87 with the default KEM is a real set of components, but no suite
    // offers it, so the parser must not accept it.
    expect(
      findSuite({
        kem: KEM.MLKEM768_X25519,
        sig: SIG.MLDSA87,
        aead: AEAD.XCHACHA20_POLY1305,
        kdf: KDF.HKDF_SHA512,
        pad: PAD.KB4,
      }),
    ).toBeUndefined();
  });

  it("exposes only registered component ids", () => {
    expect(knownIds("aead").sort()).toEqual(
      [AEAD.XCHACHA20_POLY1305, AEAD.AES_256_GCM, AEAD.AES_256_GCM_SIV].sort(),
    );
    expect(knownIds("kdf").sort()).toEqual(
      [KDF.HKDF_SHA512, KDF.HKDF_SHA3_256].sort(),
    );
    expect(knownIds("pad").sort()).toEqual(
      [PAD.NONE, PAD.KB1, PAD.KB4, PAD.KB16, PAD.KB64].sort(),
    );
    expect(knownIds("pad")).not.toContain(5);
  });
});
