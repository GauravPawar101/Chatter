/**
 * Component-form hybrid keys (SPEC.md §4.2; issue #4).
 *
 * The claim this file has to prove: a hybrid key built from *imported*
 * component keys is indistinguishable on the wire from a Gossip-generated
 * root-seeded key — same public key bytes, same ciphertext, byte-identical
 * shared secret — and every malformed key or ciphertext shape fails with a
 * typed error before any decapsulation runs.
 *
 * The interop test is the load-bearing one: it expands a root seed the way
 * noble does, then compares our component-form decapsulation against noble's
 * root-seeded decapsulation byte-for-byte. If the combiner replication in
 * `kem.ts` ever drifts from `createKitchenSink`, that test fails.
 */

import { shake256 } from "@noble/hashes/sha3.js";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import type { MLKEM } from "@noble/post-quantum/ml-kem.js";
import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_SUITE,
  KEM,
  ParseError,
  VerificationError,
  decrypt,
  encrypt,
  generateIdentity,
  generateKemKeyPair,
  importMlDsa,
  importMlKem,
  kemDecapsulate,
  kemFor,
  kemGetPublicKey,
  kemKeyPairFromComponents,
} from "../src/index";
import { hexToBytes, toHex } from "../src/bytes";
import kat from "./vectors/kat.json";

const utf8 = new TextEncoder();
const decode = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

function kemVector(set: "ML-KEM-768" | "ML-KEM-1024") {
  const vector = kat.mlKem.keyGen.find((v) => v.set === set);
  if (vector === undefined) throw new Error(`no ${set} keyGen vector`);
  return vector;
}

function dsaVector(set: "ML-DSA-65" | "ML-DSA-87") {
  const vector = kat.mlDsa.keyGen.find((v) => v.set === set);
  if (vector === undefined) throw new Error(`no ${set} keyGen vector`);
  return vector;
}

function mlKemFor(id: number): MLKEM {
  return id === KEM.MLKEM768_X25519 ? ml_kem768 : ml_kem1024;
}

/**
 * Expand a hybrid root seed into its component secret keys exactly the way
 * noble's `combineKeys` does: SHAKE-256 over the root, split into the
 * ML-KEM seed (64 bytes) and the X25519 seed (32 bytes) in component order.
 * The X25519 component secret *is* its seed — noble's Montgomery keygen
 * hands the seed back as the secret key — so no clamping step happens here
 * or there.
 */
function componentKeysFromRootSeed(
  id: number,
  root: Uint8Array,
): { mlKemSecretKey: Uint8Array; x25519SecretKey: Uint8Array } {
  const expanded = shake256(root, { dkLen: 96 });
  const mlKem = mlKemFor(id);
  return {
    mlKemSecretKey: mlKem.keygen(expanded.subarray(0, 64)).secretKey,
    x25519SecretKey: expanded.subarray(64, 96),
  };
}

function fixedRoot(seedByte: number): Uint8Array {
  return new Uint8Array(32).map((_, index) => (index * 7 + seedByte) & 0xff);
}

describe("component form matches the root-seeded path", () => {
  it.each([KEM.MLKEM768_X25519, KEM.MLKEM1024_X25519])(
    "decapsulates a root-seeded ciphertext to the byte-identical secret (id %i)",
    (id) => {
      const root = fixedRoot(1);
      const kem = kemFor(id);
      const rootPair = kem.keygen(root);
      const built = kemKeyPairFromComponents(id, componentKeysFromRootSeed(id, root));

      // Wire identity first: same public key bytes means the two forms are
      // interchangeable everywhere a public key appears.
      expect(toHex(built.publicKey)).toBe(toHex(rootPair.publicKey));
      expect(toHex(kemGetPublicKey(id, built.secretKey))).toBe(
        toHex(rootPair.publicKey),
      );
      expect(toHex(kemGetPublicKey(id, root))).toBe(toHex(rootPair.publicKey));

      // Then the shared secret: one ciphertext, two key forms, one answer.
      const { cipherText, sharedSecret } = kem.encapsulate(rootPair.publicKey);
      expect(toHex(kemDecapsulate(id, cipherText, built.secretKey))).toBe(
        toHex(sharedSecret),
      );
      expect(toHex(kemDecapsulate(id, cipherText, root))).toBe(
        toHex(sharedSecret),
      );
    },
  );
});

describe("kemKeyPairFromComponents", () => {
  it("writes the documented component secret-key layout", () => {
    const vector = kemVector("ML-KEM-768");
    const dk = hexToBytes(vector.dk);
    const x25519Seed = new Uint8Array(32).fill(9);
    const built = kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
      mlKemSecretKey: dk,
      x25519SecretKey: x25519Seed,
    });

    // GSCK | version(1) | component id(1) | ML-KEM dk | X25519 sk.
    expect(built.secretKey.length).toBe(6 + 2400 + 32);
    expect(toHex(built.secretKey.subarray(0, 4))).toBe("4753434b");
    expect(built.secretKey[4]).toBe(1);
    expect(built.secretKey[5]).toBe(KEM.MLKEM768_X25519);
    expect(toHex(built.secretKey.subarray(6, 6 + 2400))).toBe(vector.dk);
    expect(toHex(built.secretKey.subarray(6 + 2400))).toBe(toHex(x25519Seed));

    // Public key layout: ML-KEM ek first, then the X25519 point — noble's
    // component order, so encapsulation cannot tell the forms apart.
    expect(built.publicKey.length).toBe(1216);
    expect(toHex(built.publicKey.subarray(0, 1184))).toBe(vector.ek);
    expect(built.publicKey.subarray(1184)).toHaveLength(32);
  });

  it("round-trips a pair built entirely from imported keys", () => {
    // No root seed exists anywhere in this test: the ML-KEM half comes from
    // a NIST vector's dk, the classical half from a raw 32-byte seed.
    const vector = kemVector("ML-KEM-768");
    const ml = importMlKem("ml-kem-768", hexToBytes(vector.dk));
    const x25519Seed = new Uint8Array(32).fill(3);
    const pair = kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
      mlKemSecretKey: ml.secretKey,
      x25519SecretKey: x25519Seed,
    });
    expect(toHex(pair.publicKey.subarray(0, 1184))).toBe(vector.ek);

    const { cipherText, sharedSecret } = kemFor(
      KEM.MLKEM768_X25519,
    ).encapsulate(pair.publicKey);
    expect(
      toHex(kemDecapsulate(KEM.MLKEM768_X25519, cipherText, pair.secretKey)),
    ).toBe(toHex(sharedSecret));
  });

  it("rejects component secrets of the wrong shape", () => {
    const vector = kemVector("ML-KEM-768");
    const dk = hexToBytes(vector.dk);
    const good = { mlKemSecretKey: dk, x25519SecretKey: new Uint8Array(32) };

    expect(() =>
      kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
        ...good,
        mlKemSecretKey: new Uint8Array(2399),
      }),
    ).toThrow(ParseError);
    expect(() =>
      kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
        ...good,
        x25519SecretKey: new Uint8Array(31),
      }),
    ).toThrow(ParseError);
    expect(() =>
      kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
        ...good,
        mlKemSecretKey: "dk" as never,
      }),
    ).toThrow(ParseError);
    // ML-KEM-1024's dk is the wrong length for the 768 hybrid.
    expect(() =>
      kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
        ...good,
        mlKemSecretKey: hexToBytes(kemVector("ML-KEM-1024").dk),
      }),
    ).toThrow(ParseError);
    // Unregistered component ids fail like everywhere else in this file.
    expect(() => kemKeyPairFromComponents(0, good)).toThrow(CryptoError);
    expect(() => kemKeyPairFromComponents(3, good)).toThrow(CryptoError);
  });
});

describe("malformed key and ciphertext shapes fail typed", () => {
  const id = KEM.MLKEM768_X25519;
  const vector = kemVector("ML-KEM-768");
  const built = kemKeyPairFromComponents(id, {
    mlKemSecretKey: hexToBytes(vector.dk),
    x25519SecretKey: new Uint8Array(32).fill(5),
  });
  const { cipherText } = kemFor(id).encapsulate(built.publicKey);

  function withVersion(version: number): Uint8Array {
    const blob = Uint8Array.from(built.secretKey);
    blob[4] = version;
    return blob;
  }

  function withComponentId(componentId: number): Uint8Array {
    const blob = Uint8Array.from(built.secretKey);
    blob[5] = componentId;
    return blob;
  }

  it("rejects a wrong version, a wrong component id, and truncations", () => {
    expect(() => kemDecapsulate(id, cipherText, withVersion(2))).toThrow(
      ParseError,
    );
    expect(() => kemDecapsulate(id, cipherText, withVersion(0))).toThrow(
      ParseError,
    );
    expect(() =>
      kemDecapsulate(id, cipherText, withComponentId(KEM.MLKEM1024_X25519)),
    ).toThrow(ParseError);
    // Cut inside the payloads, and cut down to just the header.
    expect(() =>
      kemDecapsulate(id, cipherText, built.secretKey.subarray(0, 2437)),
    ).toThrow(ParseError);
    expect(() =>
      kemGetPublicKey(id, built.secretKey.subarray(0, 6)),
    ).toThrow(ParseError);
    // Five bytes is too short even to be component-form, so it falls through
    // to the root-seed path — and fails there instead of being misread.
    expect(() => kemGetPublicKey(id, built.secretKey.subarray(0, 5))).toThrow(
      ParseError,
    );
  });

  it("rejects root seeds of the wrong length with a typed error", () => {
    // Not a TypeError from inside the library: the contract is ours.
    expect(() => kemGetPublicKey(id, new Uint8Array(31))).toThrow(ParseError);
    expect(() => kemGetPublicKey(id, new Uint8Array(33))).toThrow(ParseError);
    expect(() => kemGetPublicKey(id, new Uint8Array(0))).toThrow(ParseError);
    expect(() =>
      kemDecapsulate(id, cipherText, new Uint8Array(31)),
    ).toThrow(ParseError);
    expect(() => kemGetPublicKey(id, "seed" as never)).toThrow(ParseError);
  });

  it("rejects ciphertexts of the wrong length before decapsulating", () => {
    expect(() => kemDecapsulate(id, new Uint8Array(1119), built.secretKey)).toThrow(
      ParseError,
    );
    expect(() => kemDecapsulate(id, new Uint8Array(1121), built.secretKey)).toThrow(
      ParseError,
    );
    expect(() => kemDecapsulate(id, new Uint8Array(0), built.secretKey)).toThrow(
      ParseError,
    );
    expect(() => kemDecapsulate(id, cipherText, new Uint8Array(31))).toThrow(
      ParseError,
    );
    // Unregistered ids fail with CryptoError, like kemFor everywhere else.
    expect(() => kemDecapsulate(0, cipherText, built.secretKey)).toThrow(
      CryptoError,
    );
    expect(() => kemDecapsulate(3, cipherText, built.secretKey)).toThrow(
      CryptoError,
    );
    expect(() => kemGetPublicKey(3, built.secretKey)).toThrow(CryptoError);
  });

  it("never yields the honest secret for a tampered ciphertext", () => {
    const honest = kemDecapsulate(id, cipherText, built.secretKey);

    // Tamper in the ML-KEM half: FIPS 203 decapsulation is total for a
    // well-formed length, so the expected outcome is implicit rejection —
    // a *different* shared secret, which the envelope's key commitment
    // then refuses.
    const pqTampered = Uint8Array.from(cipherText);
    pqTampered[0] = pqTampered[0]! ^ 0x01;
    const pqOutcome = runToOutcome(() => kemDecapsulate(id, pqTampered, built.secretKey));
    if (pqOutcome instanceof Uint8Array) {
      expect(toHex(pqOutcome)).not.toBe(toHex(honest));
    } else {
      expect(pqOutcome).toBeInstanceOf(CryptoError);
    }

    // Tamper in the X25519 half: a garbage point may be rejected outright —
    // either way the caller must never receive the honest secret.
    const ecTampered = Uint8Array.from(cipherText);
    const last = ecTampered.length - 1;
    ecTampered[last] = ecTampered[last]! ^ 0x01;
    const ecOutcome = runToOutcome(() => kemDecapsulate(id, ecTampered, built.secretKey));
    if (ecOutcome instanceof Uint8Array) {
      expect(toHex(ecOutcome)).not.toBe(toHex(honest));
    } else {
      expect(ecOutcome).toBeInstanceOf(CryptoError);
    }
  });

  it("keeps root-seeded keys working through the dispatch", () => {
    const pair = generateKemKeyPair(id);
    expect(pair.secretKey).toHaveLength(32);
    const { cipherText: rootCt, sharedSecret } = kemFor(id).encapsulate(
      pair.publicKey,
    );
    expect(toHex(kemGetPublicKey(id, pair.secretKey))).toBe(
      toHex(pair.publicKey),
    );
    expect(toHex(kemDecapsulate(id, rootCt, pair.secretKey))).toBe(
      toHex(sharedSecret),
    );
  });
});

describe("an envelope carried by imported keys", () => {
  it("round-trips with an imported ML-DSA identity and component recipient", () => {
    const identity = importMlDsa(
      "ml-dsa-65",
      hexToBytes(dsaVector("ML-DSA-65").sk),
    );
    const ml = importMlKem(
      "ml-kem-768",
      hexToBytes(kemVector("ML-KEM-768").dk),
    );
    const recipient = kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
      mlKemSecretKey: ml.secretKey,
      x25519SecretKey: new Uint8Array(32).fill(7),
    });

    const message = utf8.encode("imported keys all the way down");
    const envelope = encrypt(message, [recipient.publicKey], {
      signingSecretKey: identity.secretKey,
      suite: DEFAULT_SUITE,
    });
    const opened = decrypt(envelope, {
      recipientSecretKey: recipient.secretKey,
      senderPublicKey: identity.publicKey,
    });
    expect(decode(opened)).toBe("imported keys all the way down");

    // A different recipient finds no wrap for its key.
    const stranger = generateKemKeyPair(KEM.MLKEM768_X25519);
    expect(() =>
      decrypt(envelope, {
        recipientSecretKey: stranger.secretKey,
        senderPublicKey: identity.publicKey,
      }),
    ).toThrow(VerificationError);

    // A different sender is rejected before any key material is derived.
    const otherSender = generateIdentity("ml-dsa-65");
    expect(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: otherSender.publicKey,
      }),
    ).toThrow(VerificationError);
    expect(toHex(otherSender.publicKey)).not.toBe(toHex(identity.publicKey));
  });
});

describe("dispatch error contract", () => {
  it("only ever throws ParseError or CryptoError for arbitrary input", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 3300 }),
        fc.uint8Array({ maxLength: 1200 }),
        fc.integer({ min: 0, max: 255 }),
        (secretKey, cipherText, id) => {
          for (const run of [
            () => kemGetPublicKey(id, secretKey),
            () => kemDecapsulate(id, cipherText, secretKey),
          ]) {
            const outcome = runToOutcome(run);
            if (outcome instanceof Uint8Array) continue;
            expect(
              outcome instanceof ParseError || outcome instanceof CryptoError,
            ).toBe(true);
          }
        },
      ),
    );
  });

  it("only ever throws ParseError or CryptoError for arbitrary components", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 3300 }),
        fc.uint8Array({ maxLength: 64 }),
        fc.integer({ min: 0, max: 255 }),
        (mlKemSecretKey, x25519SecretKey, id) => {
          const outcome = runToOutcome(() =>
            kemKeyPairFromComponents(id, { mlKemSecretKey, x25519SecretKey }),
          );
          if (outcome !== null && typeof outcome === "object" && "publicKey" in outcome) {
            const pair = outcome as { publicKey: Uint8Array; secretKey: Uint8Array };
            expect(pair.publicKey.length).toBeGreaterThan(0);
            expect(pair.secretKey.length).toBeGreaterThan(6);
            return;
          }
          expect(
            outcome instanceof ParseError || outcome instanceof CryptoError,
          ).toBe(true);
        },
      ),
    );
  });
});

function runToOutcome(run: () => unknown): unknown {
  try {
    return run();
  } catch (error) {
    return error;
  }
}
