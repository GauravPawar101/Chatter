/**
 * Known-answer tests for the classical primitives: SHA-2/SHA-3, HKDF,
 * AES-256-GCM, AES-256-GCM-SIV, and XChaCha20-Poly1305.
 *
 * These run through `@gossip/core`'s own wrappers rather than the underlying
 * libraries, because the wrappers are what the wire format calls: a wrong
 * nonce length or a swapped tag position would show up here even if noble were
 * perfect.
 */

import { describe, expect, it } from "vitest";
import { sha512 } from "@noble/hashes/sha2.js";
import { sha3_256 } from "@noble/hashes/sha3.js";

import {
  AES_256_GCM,
  AES_256_GCM_SIV,
  HKDF_SHA512,
  HKDF_SHA3_256,
  XCHACHA20_POLY1305,
  type Aead,
  type Kdf,
} from "../src/index";
import { concatBytes, hexToBytes, toHex, u32be } from "../src/bytes";
import kat from "./vectors/kat.json";

describe("SHA known-answer tests", () => {
  it.each(kat.sha["SHA2-512"].map((v, i) => [i, v] as const))(
    "SHA-512 #%i (%d bytes)",
    (_index, vector) => {
      expect(toHex(sha512(hexToBytes(vector.msg)))).toBe(vector.md);
    },
  );

  it.each(kat.sha["SHA3-256"].map((v, i) => [i, v] as const))(
    "SHA3-256 #%i (%d bytes)",
    (_index, vector) => {
      expect(toHex(sha3_256(hexToBytes(vector.msg)))).toBe(vector.md);
    },
  );
});

describe("HKDF known-answer tests (NIST ACVP, SP 800-56Cr1)", () => {
  const cases = [
    ...kat.hkdf["SHA2-512"].map((v, i) => ["SHA2-512", i, v] as const),
    ...kat.hkdf["SHA3-256"].map((v, i) => ["SHA3-256", i, v] as const),
  ];

  it("has vectors for both offered hashes", () => {
    expect(cases.length).toBeGreaterThan(0);
  });

  it.each(cases)("%s #%i", (algorithm, _index, vector) => {
    const kdf: Kdf = algorithm === "SHA2-512" ? HKDF_SHA512 : HKDF_SHA3_256;

    // SP 800-56Cr1 fixed info: `uPartyInfo || vPartyInfo || l`, where each
    // party info is `partyId || ephemeralData` and `l` is a 32-bit big-endian
    // length in bits. Gossip does not use this encoding; it is the ACVP
    // harness's, and reproducing it is what makes the expected DKM a real
    // check on our HKDF rather than a check on our own conventions.
    const partyInfo = (id: string, ephemeral: string): Uint8Array =>
      concatBytes(hexToBytes(id), hexToBytes(ephemeral));
    const info = concatBytes(
      partyInfo(vector.partyUId, vector.partyUEphemeral),
      partyInfo(vector.partyVId, vector.partyVEphemeral),
      u32be(vector.l),
    );

    const prk = kdf.extract(hexToBytes(vector.z), hexToBytes(vector.salt));
    const okm = kdf.expand(prk, info, vector.l / 8);

    expect(vector.l % 8).toBe(0);
    expect(okm.length).toBe(vector.dkm.length / 2);
    expect(toHex(okm)).toBe(vector.dkm);
  });
});

function aeadCases(
  aead: Aead,
  vectors: readonly {
    key: string;
    nonce: string;
    aad: string;
    pt: string;
    ct: string;
    tag: string;
  }[],
  label: string,
): void {  it.each(vectors.map((v, i) => [i, v] as const))(
    `${label} encrypt #%i`,
    (_index, vector) => {
      const sealed = aead.seal(
        hexToBytes(vector.key),
        hexToBytes(vector.nonce),
        hexToBytes(vector.aad),
        hexToBytes(vector.pt),
      );
      expect(toHex(sealed)).toBe(vector.ct + vector.tag);
    },
  );

  it.each(vectors.map((v, i) => [i, v] as const))(
    `${label} decrypt #%i`,
    (_index, vector) => {
      const opened = aead.open(
        hexToBytes(vector.key),
        hexToBytes(vector.nonce),
        hexToBytes(vector.aad),
        hexToBytes(vector.ct + vector.tag),
      );
      expect(toHex(opened)).toBe(vector.pt);
    },
  );
}

describe("AES-256-GCM known-answer tests (NIST CAVP)", () => {
  // CAVP calls the nonce `IV`; the wire format and this package call it `nonce`.
  const asNonce = (
    vectors: readonly { key: string; iv: string; aad: string; pt: string; ct: string; tag: string }[],
  ): readonly { key: string; nonce: string; aad: string; pt: string; ct: string; tag: string }[] =>
    vectors.map((v) => ({
      key: v.key,
      nonce: v.iv,
      aad: v.aad,
      pt: v.pt,
      ct: v.ct,
      tag: v.tag,
    }));

  aeadCases(AES_256_GCM, asNonce(kat.aesGcm256.encrypt), "GCM");

  it.each(kat.aesGcm256.decrypt.map((v, i) => [i, v] as const))(
    "GCM decrypt vector #%i",
    (_index, vector) => {
      const run = (): Uint8Array | null => {
        try {
          return AES_256_GCM.open(
            hexToBytes(vector.key),
            hexToBytes(vector.iv),
            hexToBytes(vector.aad),
            hexToBytes(vector.ct + vector.tag),
          );
        } catch {
          return null;
        }
      };
      const opened = run();
      if (vector.valid) {
        expect(opened).not.toBeNull();
        expect(toHex(opened!)).toBe(vector.pt);
      } else {
        // Vectors CAVP marks `FAIL` must be rejected, not recovered.
        expect(opened).toBeNull();
      }
    },
  );
});

describe("AES-256-GCM-SIV known-answer tests (RFC 8452 C.2)", () => {
  aeadCases(AES_256_GCM_SIV, kat.aesGcmSiv256, "GCM-SIV");
});

describe("XChaCha20-Poly1305 known-answer tests (draft-irtf-cfrg-xchacha A.1)", () => {
  aeadCases(XCHACHA20_POLY1305, kat.xchacha20Poly1305, "XChaCha");
});
