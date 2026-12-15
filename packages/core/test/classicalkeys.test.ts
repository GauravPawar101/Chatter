/**
 * Classical key import (SPEC.md §4.3; issue #4, second table row).
 *
 * The KATs are the spine: RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8410
 * (PKCS#8 and SPKI), and the age specification's own identity/recipient pair
 * run through *this* importer, so a wrapper that keygen'd something else
 * cannot pass. The OpenSSH layout is exercised by a builder that follows
 * PROTOCOL.key field by field — and by a real `ssh-keygen` in
 * `packages/openpgp/test/classical-interop.test.ts`, because `packages/core`
 * may not spawn processes (AGENTS.md §3), so the builder's bytes are never
 * the only evidence for that format.
 *
 * Negatives pin the error contract: capability misses (`CryptoError`), every
 * input problem (`ParseError`), and the property tests prove no other
 * exception type can escape whatever bytes arrive.
 */

import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_SUITE,
  KEM,
  ParseError,
  VerificationError,
  cosign,
  decrypt,
  encrypt,
  generateCosignKeyPair,
  generateIdentity,
  generateKemKeyPair,
  importClassicalKeyPair,
  importMlKem,
  kemKeyPairFromComponents,
  keyIdFor,
  parseEnvelope,
  verifyCosign,
  type ClassicalAlgorithm,
  type ClassicalKeyFormat,
} from "../src/index";
import {
  concatBytes,
  hexToBytes,
  toHex,
  u32be,
  utf8ToBytes,
} from "../src/bytes";
import { base64Decode, base64Encode } from "../src/base64";
import kat from "./vectors/kat.json";

const decode = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

// ---------------------------------------------------------------------------
// Standards vectors (the evidence; see each source below)
// ---------------------------------------------------------------------------

/** RFC 7748 §6.1 — Alice's X25519 key pair. */
const RFC7748_ALICE_SECRET =
  "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const RFC7748_ALICE_PUBLIC =
  "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

/** RFC 8032 §7.1 TEST 1 — Ed25519. */
const RFC8032_SECRET =
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUBLIC =
  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/** RFC 8410 §10.3 — the example Ed25519 private key, and §10.1 its public key. */
const RFC8410_SEED =
  "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842";
const RFC8410_PUBLIC =
  "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1";
const RFC8410_PKCS8_PEM = [
  "-----BEGIN PRIVATE KEY-----",
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
  "-----END PRIVATE KEY-----",
  "",
].join("\n");
/** RFC 8410 §10.3's second example: PKCS#8 with attributes — deliberately not our fixed form. */
const RFC8410_PKCS8_ATTRIBUTES_PEM = [
  "-----BEGIN PRIVATE KEY-----",
  "MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
  "oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB",
  "Z9w7lshQhqowtrbLDFw4rXAxZuE=",
  "-----END PRIVATE KEY-----",
  "",
].join("\n");
/** RFC 8410 §10.1 — the example Ed25519 public key (SubjectPublicKeyInfo). */
const RFC8410_SPKI_BODY =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
const RFC8410_SPKI_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  RFC8410_SPKI_BODY,
  "-----END PUBLIC KEY-----",
  "",
].join("\n");

/** RFC 8410's fixed headers, written out so the tests do not reuse the production constants. */
const PKCS8_ED25519_PREFIX = "302e020100300506032b657004220420";
const PKCS8_X25519_PREFIX = "302e020100300506032b656e04220420";
const SPKI_ED25519_PREFIX = "302a300506032b6570032100";

/**
 * The age specification, "The X25519 recipient type": one example identity
 * and the recipient derived from it. The secret it decodes to is `0x42` × 32
 * — obviously synthetic, exactly as a spec example should be.
 */
const AGE_IDENTITY =
  "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX";
const AGE_RECIPIENT =
  "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj";
const AGE_SECRET =
  "4242424242424242424242424242424242424242424242424242424242424242";

// ---------------------------------------------------------------------------
// Test-local encoders, independent of production code
// ---------------------------------------------------------------------------

/**
 * bech32 (BIP-173) encoder used only by this file, so the age pair
 * assertion cannot pass by sharing a bug with the production decoder: the
 * spec's printed recipient is the oracle.
 */
const TEST_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const TEST_BECH32_GENERATORS = [
  0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3,
];

function testBech32Polymod(values: readonly number[]): number {
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) {
      if (((top >>> i) & 1) !== 0) checksum ^= TEST_BECH32_GENERATORS[i]!;
    }
  }
  return checksum >>> 0;
}

function testBech32Words(bytes: Uint8Array): number[] {
  let accumulator = 0;
  let bits = 0;
  const words: number[] = [];
  for (const byte of bytes) {
    accumulator = ((accumulator << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((accumulator >>> bits) & 31);
    }
  }
  if (bits > 0) words.push((accumulator << (5 - bits)) & 31);
  return words;
}

function testBech32String(hrp: string, payload: readonly number[]): string {
  const expanded: number[] = [];
  for (let i = 0; i < hrp.length; i++) expanded.push(hrp.charCodeAt(i) >>> 5);
  expanded.push(0);
  for (let i = 0; i < hrp.length; i++) expanded.push(hrp.charCodeAt(i) & 31);
  const raw =
    testBech32Polymod([...expanded, ...payload, 0, 0, 0, 0, 0, 0]) ^ 1;
  const combined = [...payload];
  for (let i = 0; i < 6; i++) combined.push((raw >>> (5 * (5 - i))) & 31);
  return (
    hrp +
    "1" +
    combined.map((value) => TEST_BECH32_CHARSET[value]!).join("")
  );
}

// ---------------------------------------------------------------------------
// OpenSSH builder (PROTOCOL.key) and PEM armor
// ---------------------------------------------------------------------------

interface OpensshOverrides {
  readonly cipher?: string;
  readonly kdf?: string;
  readonly keyCount?: number;
  readonly headerType?: string;
  readonly innerType?: string;
  readonly headerPublicKey?: Uint8Array;
  readonly embeddedPublicKey?: Uint8Array;
  readonly secondCheckint?: number;
  readonly declaredPublicKeyBytes?: number;
  readonly declaredSecretBytes?: number;
  readonly comment?: string;
  readonly padBytes?: Uint8Array;
  readonly trailing?: Uint8Array;
}

function sshString(bytes: Uint8Array): Uint8Array {
  return concatBytes(u32be(bytes.length), bytes);
}

/**
 * Build an unencrypted `openssh-key-v1` file from a key pair, field by field
 * as PROTOCOL.key specifies — including the SSH-agent form of the secret key
 * (seed ‖ public key, 64 bytes) and the comment that real `ssh-keygen`
 * output carries. Real tool output is parsed in the interop suite; this
 * builder exists so each field can be corrupted in isolation, which a real
 * tool will not do on demand.
 */
function buildOpenssh(
  secretKey: Uint8Array,
  publicKey: Uint8Array,
  overrides: OpensshOverrides = {},
): Uint8Array {
  const firstCheckint = 0x4753434b; // fixed and obviously synthetic ("GSCK")
  const secondCheckint = overrides.secondCheckint ?? firstCheckint;
  const headerType = utf8ToBytes(overrides.headerType ?? "ssh-ed25519");
  const innerType = utf8ToBytes(overrides.innerType ?? "ssh-ed25519");
  const headerKey = overrides.headerPublicKey ?? publicKey;
  const embeddedKey = overrides.embeddedPublicKey ?? publicKey;
  const embeddedField =
    overrides.declaredPublicKeyBytes === undefined
      ? sshString(embeddedKey)
      : concatBytes(u32be(overrides.declaredPublicKeyBytes), embeddedKey);
  // PROTOCOL.key §3: the secret key is the SSH-agent form — 64 bytes,
  // seed ‖ public key.
  const storedSecret = concatBytes(secretKey, publicKey);
  const secretField =
    overrides.declaredSecretBytes === undefined
      ? sshString(storedSecret)
      : concatBytes(u32be(overrides.declaredSecretBytes), storedSecret);

  const privateCore = concatBytes(
    u32be(firstCheckint),
    u32be(secondCheckint),
    sshString(innerType),
    embeddedField,
    secretField,
    sshString(utf8ToBytes(overrides.comment ?? "")),
  );
  // Padding: the bytes 1, 2, 3, … up to the 8-byte boundary — empty when
  // the section already lands on it (a five-character comment does that).
  const pad =
    overrides.padBytes ??
    Uint8Array.from(
      { length: (8 - (privateCore.length % 8)) % 8 },
      (_, i) => i + 1,
    );

  return concatBytes(
    utf8ToBytes("openssh-key-v1\u0000"),
    sshString(utf8ToBytes(overrides.cipher ?? "none")),
    sshString(utf8ToBytes(overrides.kdf ?? "none")),
    sshString(new Uint8Array(0)),
    u32be(overrides.keyCount ?? 1),
    sshString(concatBytes(sshString(headerType), sshString(headerKey))),
    sshString(concatBytes(privateCore, pad)),
    overrides.trailing ?? new Uint8Array(0),
  );
}

function armorOpenssh(binary: Uint8Array, label = "OPENSSH PRIVATE KEY"): string {
  return `-----BEGIN ${label}-----\n${base64Encode(binary, 64)}\n-----END ${label}-----\n`;
}

// ---------------------------------------------------------------------------
// raw
// ---------------------------------------------------------------------------

describe("raw classical keys", () => {
  it("imports Alice's RFC 7748 X25519 key to exactly the vector's public key", () => {
    const imported = importClassicalKeyPair(
      "x25519",
      "raw",
      hexToBytes(RFC7748_ALICE_SECRET),
    );
    expect(imported.algorithm).toBe("x25519");
    expect(toHex(imported.secretKey)).toBe(RFC7748_ALICE_SECRET);
    expect(toHex(imported.publicKey)).toBe(RFC7748_ALICE_PUBLIC);
  });

  it("imports RFC 8032 TEST 1 to exactly the vector's key pair", () => {
    const imported = importClassicalKeyPair(
      "ed25519",
      "raw",
      hexToBytes(RFC8032_SECRET),
    );
    expect(imported.algorithm).toBe("ed25519");
    expect(toHex(imported.secretKey)).toBe(RFC8032_SECRET);
    expect(toHex(imported.publicKey)).toBe(RFC8032_PUBLIC);
  });

  it("is the key generation would have produced from the same bytes", () => {
    // The library's own keygen is the oracle: importing a seed and
    // generating from it must be one key path, not two that agree today.
    const seed = hexToBytes(RFC8032_SECRET);
    const importedEd = importClassicalKeyPair("ed25519", "raw", seed);
    const generatedEd = ed25519.keygen(seed);
    expect(toHex(importedEd.secretKey)).toBe(toHex(generatedEd.secretKey));
    expect(toHex(importedEd.publicKey)).toBe(toHex(generatedEd.publicKey));

    const scalar = hexToBytes(RFC7748_ALICE_SECRET);
    const importedX = importClassicalKeyPair("x25519", "raw", scalar);
    const generatedX = x25519.keygen(scalar);
    expect(toHex(importedX.secretKey)).toBe(toHex(generatedX.secretKey));
    expect(toHex(importedX.publicKey)).toBe(toHex(generatedX.publicKey));
  });

  it("accepts a 64-byte Ed25519 seed || public key only when the halves agree", () => {
    const seed = hexToBytes(RFC8032_SECRET);
    const pair = importClassicalKeyPair("ed25519", "raw", seed);
    const expanded = concatBytes(seed, pair.publicKey);

    const imported = importClassicalKeyPair("ed25519", "raw", expanded);
    expect(toHex(imported.secretKey)).toBe(RFC8032_SECRET);
    expect(toHex(imported.publicKey)).toBe(RFC8032_PUBLIC);

    // A second half that does not match the seed is not a key: accepting it
    // would import a "secret key" whose public key is a different key's.
    const tampered = Uint8Array.from(expanded);
    tampered[40] = tampered[40]! ^ 0x01;
    expect(() => importClassicalKeyPair("ed25519", "raw", tampered)).toThrow(
      ParseError,
    );

    // X25519 has no 64-byte representation in any specification.
    expect(() => importClassicalKeyPair("x25519", "raw", expanded)).toThrow(
      ParseError,
    );
  });

  it("rejects lengths that are neither shape", () => {
    for (const length of [0, 1, 31, 33, 63, 65]) {
      expect(() =>
        importClassicalKeyPair("x25519", "raw", new Uint8Array(length)),
      ).toThrow(ParseError);
      expect(() =>
        importClassicalKeyPair("ed25519", "raw", new Uint8Array(length)),
      ).toThrow(ParseError);
    }
    // The error names the shapes that would have worked.
    expect(() =>
      importClassicalKeyPair("x25519", "raw", new Uint8Array(31)),
    ).toThrow(/32-byte/);
  });

  it("detaches the imported secret key from the caller's array", () => {
    const seed = hexToBytes(RFC8032_SECRET);
    const imported = importClassicalKeyPair("ed25519", "raw", seed);
    seed.fill(0);
    expect(toHex(imported.secretKey)).toBe(RFC8032_SECRET);
    expect(toHex(imported.publicKey)).toBe(RFC8032_PUBLIC);
  });
});

// ---------------------------------------------------------------------------
// PKCS#8 / PEM
// ---------------------------------------------------------------------------

describe("PKCS#8 keys", () => {
  it("imports the RFC 8410 example key from PEM and from raw DER", () => {
    const fromPem = importClassicalKeyPair(
      "ed25519",
      "pkcs8",
      utf8ToBytes(RFC8410_PKCS8_PEM),
    );
    expect(toHex(fromPem.secretKey)).toBe(RFC8410_SEED);
    expect(toHex(fromPem.publicKey)).toBe(RFC8410_PUBLIC);

    // The same key as bare DER: RFC 8410's fixed header plus the seed.
    const der = hexToBytes(PKCS8_ED25519_PREFIX + RFC8410_SEED);
    const fromDer = importClassicalKeyPair("ed25519", "pkcs8", der);
    expect(toHex(fromDer.secretKey)).toBe(RFC8410_SEED);
    expect(toHex(fromDer.publicKey)).toBe(RFC8410_PUBLIC);

    // RFC 8410 §10.1's SPKI carries the same public key; the two sections
    // must agree through our importer, byte for byte.
    const spki = base64Decode(RFC8410_SPKI_BODY);
    expect(toHex(spki.subarray(12))).toBe(RFC8410_PUBLIC);
    expect(toHex(fromPem.publicKey)).toBe(toHex(spki.subarray(12)));
  });

  it("imports an X25519 PKCS#8 key to the RFC 7748 vector", () => {
    // The X25519 header is the same shape with OID 1.3.101.110; that header
    // is proven against real OpenSSL output in the interop suite.
    const der = hexToBytes(PKCS8_X25519_PREFIX + RFC7748_ALICE_SECRET);
    const imported = importClassicalKeyPair("x25519", "pkcs8", der);
    expect(toHex(imported.secretKey)).toBe(RFC7748_ALICE_SECRET);
    expect(toHex(imported.publicKey)).toBe(RFC7748_ALICE_PUBLIC);
  });

  it("rejects a key of the other algorithm", () => {
    expect(() =>
      importClassicalKeyPair("x25519", "pkcs8", utf8ToBytes(RFC8410_PKCS8_PEM)),
    ).toThrow(/is ed25519 but x25519 was requested/);
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "pkcs8",
        hexToBytes(PKCS8_X25519_PREFIX + RFC7748_ALICE_SECRET),
      ),
    ).toThrow(/is x25519 but ed25519 was requested/);
  });

  it("refuses public keys with a message that says so", () => {
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(RFC8410_SPKI_PEM)),
    ).toThrow(/public key/);
    // …and the same for bare SPKI DER, without armor to read a label from.
    const spkiDer = hexToBytes(SPKI_ED25519_PREFIX + RFC8410_PUBLIC);
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", spkiDer),
    ).toThrow(/public key/);
  });

  it("refuses an encrypted PKCS#8 block with the command that decrypts it", () => {
    const encrypted = RFC8410_PKCS8_PEM.replaceAll("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(encrypted)),
    ).toThrow(/decrypt the key first/);
  });

  it("points an OpenSSH-armored key at the OpenSSH format, and vice versa", () => {
    const openssh = armorOpenssh(
      buildOpenssh(hexToBytes(RFC8032_SECRET), hexToBytes(RFC8032_PUBLIC)),
    );
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(openssh)),
    ).toThrow(/format "openssh"/);

    const pkcs8AsOpenssh = armorOpenssh(
      hexToBytes(PKCS8_ED25519_PREFIX + RFC8410_SEED),
      "PRIVATE KEY",
    );
    expect(() =>
      importClassicalKeyPair("ed25519", "openssh", utf8ToBytes(pkcs8AsOpenssh)),
    ).toThrow(/format "pkcs8"/);
  });

  it("refuses the attribute-carrying RFC 8410 variant rather than reinterpreting it", () => {
    // RFC 8410 §10.3's second example carries attributes and a public key.
    // Only the fixed 48-byte form exists here, so this is input we do not
    // parse — not input we quietly accept in a second shape.
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "pkcs8",
        utf8ToBytes(RFC8410_PKCS8_ATTRIBUTES_PEM),
      ),
    ).toThrow(ParseError);
  });

  it("rejects wrong lengths and foreign keys", () => {
    const der = hexToBytes(PKCS8_ED25519_PREFIX + RFC8410_SEED);
    for (const length of [0, 1, 47, 49, 114]) {
      const bytes = new Uint8Array(length);
      bytes.set(der.subarray(0, Math.min(length, der.length)));
      expect(() => importClassicalKeyPair("ed25519", "pkcs8", bytes)).toThrow(
        ParseError,
      );
    }
    // 48 bytes that are not RFC 8410's shape at all.
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", new Uint8Array(48)),
    ).toThrow(/not an RFC 8410/);
  });

  it("rejects malformed PEM strictly", () => {
    const der = hexToBytes(PKCS8_ED25519_PREFIX + RFC8410_SEED);
    const body = base64Encode(der, 0);

    // END label does not match BEGIN.
    const mismatched = `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PUBLIC KEY-----\n`;
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(mismatched)),
    ).toThrow(/closes with/);

    // Anything after the END line.
    const trailing = `${RFC8410_PKCS8_PEM}junk\n`;
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(trailing)),
    ).toThrow(/malformed PEM/);

    // Data before the BEGIN line.
    const prefixed = `here is my key:\n${RFC8410_PKCS8_PEM}`;
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(prefixed)),
    ).toThrow(/data before the PEM block/);

    // A character outside the base64 alphabet.
    const badChar = RFC8410_PKCS8_PEM.replace("MC4CAQ", "MC4C*Q");
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(badChar)),
    ).toThrow(/invalid base64/);

    // A body whose base64 length is not a multiple of four.
    const shortBody = RFC8410_PKCS8_PEM.replace(
      "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
      "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVh",
    );
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(shortBody)),
    ).toThrow(/base64 length/);

    // An unknown label.
    const rsa = `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\n`;
    expect(() =>
      importClassicalKeyPair("ed25519", "pkcs8", utf8ToBytes(rsa)),
    ).toThrow(/unsupported PEM label/);
  });

  it("detaches the imported secret key from the caller's array", () => {
    const der = hexToBytes(PKCS8_ED25519_PREFIX + RFC8410_SEED);
    const imported = importClassicalKeyPair("ed25519", "pkcs8", der);
    der.fill(0);
    expect(toHex(imported.secretKey)).toBe(RFC8410_SEED);
    expect(toHex(imported.publicKey)).toBe(RFC8410_PUBLIC);
  });
});

// ---------------------------------------------------------------------------
// OpenSSH
// ---------------------------------------------------------------------------

describe("OpenSSH keys", () => {
  const secret = hexToBytes(RFC8032_SECRET);
  const publicKey = hexToBytes(RFC8032_PUBLIC);

  it("imports an unencrypted openssh-key-v1 file, armored or binary", () => {
    const binary = buildOpenssh(secret, publicKey);
    const fromBinary = importClassicalKeyPair("ed25519", "openssh", binary);
    expect(toHex(fromBinary.secretKey)).toBe(RFC8032_SECRET);
    expect(toHex(fromBinary.publicKey)).toBe(RFC8032_PUBLIC);

    const fromArmored = importClassicalKeyPair(
      "ed25519",
      "openssh",
      utf8ToBytes(armorOpenssh(binary)),
    );
    expect(toHex(fromArmored.secretKey)).toBe(RFC8032_SECRET);
    expect(toHex(fromArmored.publicKey)).toBe(RFC8032_PUBLIC);
  });

  it("agrees with the raw and PKCS#8 doors on the same key", () => {
    const raw = importClassicalKeyPair("ed25519", "raw", secret);
    const pkcs8 = importClassicalKeyPair(
      "ed25519",
      "pkcs8",
      hexToBytes(PKCS8_ED25519_PREFIX + RFC8032_SECRET),
    );
    const openssh = importClassicalKeyPair(
      "ed25519",
      "openssh",
      buildOpenssh(secret, publicKey),
    );
    expect(toHex(pkcs8.secretKey)).toBe(toHex(raw.secretKey));
    expect(toHex(openssh.secretKey)).toBe(toHex(raw.secretKey));
    expect(toHex(openssh.publicKey)).toBe(toHex(raw.publicKey));
  });

  it("refuses an encrypted file with the command that converts it", () => {
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        buildOpenssh(secret, publicKey, { cipher: "aes256-ctr" }),
      ),
    ).toThrow(/ssh-keygen -p/);
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        buildOpenssh(secret, publicKey, { kdf: "bcrypt_kdf" }),
      ),
    ).toThrow(/KDF/);
  });

  it("rejects a file that disagrees with itself", () => {
    const stranger = hexToBytes(RFC7748_ALICE_PUBLIC);
    const cases: readonly (readonly [OpensshOverrides, RegExp])[] = [
      // The two checkints must be equal (PROTOCOL.key).
      [{ secondCheckint: 0xdeadbeef }, /checkints/],
      // The header's public key must be the one stored with the secret key.
      [{ headerPublicKey: stranger }, /file header does not match/],
      // …the public key stored beside the secret key must agree with the
      // rest of the file…
      [{ headerPublicKey: stranger, embeddedPublicKey: stranger }, /stored beside/],
      // Padding is the bytes 1, 2, 3, … up to the 8-byte boundary: a wrong
      // value at a legal length…
      [{ padBytes: Uint8Array.of(9, 2, 3, 4, 5) }, /padding/],
      // …more padding than a boundary allows…
      [
        { padBytes: Uint8Array.from({ length: 13 }, (_, i) => i + 1) },
        /padding byte/,
      ],
      // …and too little to reach the boundary at all.
      [{ padBytes: Uint8Array.of(2) }, /8-byte boundary/],
      // The embedded public key must be 32 bytes, as declared.
      [{ declaredPublicKeyBytes: 31 }, /must be 32 bytes/],
      // The secret key is the 64-byte SSH-agent form, declared as such.
      [{ declaredSecretBytes: 63 }, /must be 64 bytes/],
      // Nothing may follow the private key section.
      [{ trailing: Uint8Array.of(0x00) }, /trailing data/],
      // One key per file.
      [{ keyCount: 2 }, /multi-key/],
    ];
    for (const [overrides, message] of cases) {
      expect(() =>
        importClassicalKeyPair(
          "ed25519",
          "openssh",
          buildOpenssh(secret, publicKey, overrides),
        ),
      ).toThrow(message);
    }
  });

  it("rejects a file whose pieces agree with each other but not with the math", () => {
    // Header, embedded, and stored public keys all match — but the secret
    // key is a different key's seed, so the derived public key disagrees.
    // Every internal consistency check passing is not enough; the key has
    // to actually derive the public key the file claims.
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        buildOpenssh(hexToBytes(RFC7748_ALICE_SECRET), publicKey),
      ),
    ).toThrow(/does not match its public key/);
  });

  it("reads the comment field and both padding shapes ssh-keygen writes", () => {
    // An empty comment (the default) leaves the section off the boundary,
    // so 1, 2, 3, … padding follows — the first positive test covers it.
    const padded = buildOpenssh(secret, publicKey, { comment: "" });
    expect(toHex(importClassicalKeyPair("ed25519", "openssh", padded).secretKey)).toBe(
      RFC8032_SECRET,
    );

    // A five-character comment lands the section exactly on the boundary:
    // ssh-keygen then writes no padding at all, and that is valid.
    const aligned = buildOpenssh(secret, publicKey, { comment: "probe" });
    expect(
      toHex(importClassicalKeyPair("ed25519", "openssh", aligned).secretKey),
    ).toBe(RFC8032_SECRET);

    // A longer comment exercises a different pad length.
    const long = buildOpenssh(secret, publicKey, {
      comment: "gossip interop key",
    });
    expect(toHex(importClassicalKeyPair("ed25519", "openssh", long).secretKey)).toBe(
      RFC8032_SECRET,
    );
  });

  it("refuses key types other than ssh-ed25519", () => {
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        buildOpenssh(secret, publicKey, { headerType: "ssh-rsa" }),
      ),
    ).toThrow(/file header/);
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        buildOpenssh(secret, publicKey, {
          innerType: "ssh-ed25519-cert-v01@openssh.com",
        }),
      ),
    ).toThrow(/private key/);
  });

  it("refuses anything that is not an OpenSSH key file", () => {
    expect(() =>
      importClassicalKeyPair("ed25519", "openssh", new Uint8Array(32)),
    ).toThrow(/openssh-key-v1 magic/);

    const binary = buildOpenssh(secret, publicKey);
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        utf8ToBytes(armorOpenssh(binary, "PUBLIC KEY")),
      ),
    ).toThrow(/public key/);
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        utf8ToBytes(armorOpenssh(binary, "ENCRYPTED PRIVATE KEY")),
      ),
    ).toThrow(/decrypt the key first/);
    expect(() =>
      importClassicalKeyPair(
        "ed25519",
        "openssh",
        utf8ToBytes(armorOpenssh(new Uint8Array(40))),
      ),
    ).toThrow(/magic/);
  });
});

// ---------------------------------------------------------------------------
// age
// ---------------------------------------------------------------------------

describe("age identities", () => {
  it("imports the age specification's example identity to its example recipient", () => {
    const imported = importClassicalKeyPair(
      "x25519",
      "age",
      utf8ToBytes(AGE_IDENTITY),
    );
    expect(imported.algorithm).toBe("x25519");
    expect(toHex(imported.secretKey)).toBe(AGE_SECRET);
    // The recipient the age spec prints must be exactly our public key,
    // re-encoded by this file's independent encoder: the whole chain
    // (bech32 decode → scalar → basepoint multiplication) is checked
    // against the specification's own bytes.
    expect(testBech32String("age", testBech32Words(imported.publicKey))).toBe(
      AGE_RECIPIENT,
    );
  });

  it("reads a whole identity file with comment lines, in either case", () => {
    const file = [
      "# created: 2026-12-15T00:00:00Z",
      `# public key: ${AGE_RECIPIENT}`,
      "",
      AGE_IDENTITY,
      "",
    ].join("\r\n");
    const fromFile = importClassicalKeyPair("x25519", "age", utf8ToBytes(file));
    expect(toHex(fromFile.secretKey)).toBe(AGE_SECRET);

    // bech32 is case-insensitive across the whole string (BIP-173); mixed
    // case is not.
    const lower = importClassicalKeyPair(
      "x25519",
      "age",
      utf8ToBytes(AGE_IDENTITY.toLowerCase()),
    );
    expect(toHex(lower.secretKey)).toBe(AGE_SECRET);
    expect(toHex(lower.publicKey)).toBe(toHex(fromFile.publicKey));
  });

  it("agrees with the raw and PKCS#8 doors on the same key", () => {
    const age = importClassicalKeyPair("x25519", "age", utf8ToBytes(AGE_IDENTITY));
    const raw = importClassicalKeyPair("x25519", "raw", hexToBytes(AGE_SECRET));
    const pkcs8 = importClassicalKeyPair(
      "x25519",
      "pkcs8",
      hexToBytes(PKCS8_X25519_PREFIX + AGE_SECRET),
    );
    expect(toHex(raw.publicKey)).toBe(toHex(age.publicKey));
    expect(toHex(pkcs8.publicKey)).toBe(toHex(age.publicKey));
    expect(toHex(pkcs8.secretKey)).toBe(AGE_SECRET);
  });

  it("rejects mistyped, corrupted, or non-canonical identities", () => {
    // One character changed: the checksum catches it.
    const mistyped = AGE_IDENTITY.slice(0, -1) + "Q";
    expect(() =>
      importClassicalKeyPair("x25519", "age", utf8ToBytes(mistyped)),
    ).toThrow(/checksum/);

    // Mixed case is rejected by BIP-173, not normalized away.
    const mixed = "a" + AGE_IDENTITY.slice(1);
    expect(() =>
      importClassicalKeyPair("x25519", "age", utf8ToBytes(mixed)),
    ).toThrow(/mixed case/);

    // An age *recipient* is not an identity: different HRP, different key.
    expect(() =>
      importClassicalKeyPair("x25519", "age", utf8ToBytes(AGE_RECIPIENT)),
    ).toThrow(/AGE-SECRET-KEY-1/);

    // A valid-checksum identity that decodes to the wrong size.
    const shortWords = testBech32Words(new Uint8Array(31));
    const shortIdentity = testBech32String("age-secret-key-", shortWords);
    expect(() =>
      importClassicalKeyPair("x25519", "age", utf8ToBytes(shortIdentity)),
    ).toThrow(/32 bytes/);

    // A valid-checksum identity whose padding bits are set: two strings
    // that decode to the same key would be a malleability.
    const words = testBech32Words(hexToBytes(AGE_SECRET));
    words[words.length - 1] = words[words.length - 1]! | 1;
    const nonCanonical = testBech32String("age-secret-key-", words);
    expect(() =>
      importClassicalKeyPair("x25519", "age", utf8ToBytes(nonCanonical)),
    ).toThrow(/padding/);

    // Two identities in one input: exactly one is the contract.
    expect(() =>
      importClassicalKeyPair(
        "x25519",
        "age",
        utf8ToBytes(`${AGE_IDENTITY}\n${AGE_IDENTITY}`),
      ),
    ).toThrow(/exactly one/);
    expect(() =>
      importClassicalKeyPair("x25519", "age", utf8ToBytes("# only a comment\n")),
    ).toThrow(/exactly one/);
  });

  it("rejects bytes that are not an ASCII identity", () => {
    const nonAscii = concatBytes(utf8ToBytes(AGE_IDENTITY), Uint8Array.of(0xc3, 0xa9));
    expect(() => importClassicalKeyPair("x25519", "age", nonAscii)).toThrow(
      /non-ASCII/,
    );
  });
});

// ---------------------------------------------------------------------------
// Capability table and input contract
// ---------------------------------------------------------------------------

describe("the import contract", () => {
  it("refuses algorithms and formats that are not offered", () => {
    const bytes = new Uint8Array(32);
    expect(() => importClassicalKeyPair("rsa" as never, "raw", bytes)).toThrow(
      CryptoError,
    );
    expect(() =>
      importClassicalKeyPair("x25519", "pem" as never, bytes),
    ).toThrow(CryptoError);
    expect(() =>
      importClassicalKeyPair("x25519", "der" as never, bytes),
    ).toThrow(CryptoError);
  });

  it("refuses a format that cannot carry the algorithm, before reading input", () => {
    expect(() =>
      importClassicalKeyPair("ed25519", "age", utf8ToBytes(AGE_IDENTITY)),
    ).toThrow(/x25519 only/);
    expect(() =>
      importClassicalKeyPair("x25519", "openssh", new Uint8Array(32)),
    ).toThrow(/ed25519 only/);
    // The capability miss is a CryptoError even though the input is fine:
    // it is the *request* that is unsupported, not the file.
    expect(() =>
      importClassicalKeyPair("ed25519", "age", utf8ToBytes(AGE_IDENTITY)),
    ).toThrow(CryptoError);
  });

  it("rejects input that is not bytes", () => {
    const valid: readonly (readonly [ClassicalAlgorithm, ClassicalKeyFormat])[] =
      [
        ["x25519", "raw"],
        ["ed25519", "pkcs8"],
        ["ed25519", "openssh"],
        ["x25519", "age"],
      ];
    for (const [algorithm, format] of valid) {
      expect(() =>
        importClassicalKeyPair(algorithm, format, "key" as never),
      ).toThrow(ParseError);
      expect(() =>
        importClassicalKeyPair(algorithm, format, undefined as never),
      ).toThrow(ParseError);
      expect(() =>
        importClassicalKeyPair(algorithm, format, [] as never),
      ).toThrow(ParseError);
    }
  });
});

// ---------------------------------------------------------------------------
// Downstream use: the existing paths, no parallel code
// ---------------------------------------------------------------------------

describe("imported keys work in the existing paths", () => {
  it("carries the classical half of a hybrid recipient, addressed on the wire", () => {
    const classical = importClassicalKeyPair(
      "x25519",
      "age",
      utf8ToBytes(AGE_IDENTITY),
    );
    const mlKem = importMlKem("ml-kem-768", hexToBytes(kat.mlKem.keyGen[0]!.dk));
    const recipient = kemKeyPairFromComponents(KEM.MLKEM768_X25519, {
      mlKemSecretKey: mlKem.secretKey,
      x25519SecretKey: classical.secretKey,
    });

    // The hybrid public key is ML-KEM `ek` (1184 bytes) followed by the
    // classical point this import derived — nothing else may be in there.
    expect(toHex(recipient.publicKey.subarray(1184))).toBe(
      toHex(classical.publicKey),
    );

    const sender = generateIdentity("ml-dsa-65");
    const message = utf8ToBytes("classical half");
    const envelope = encrypt(message, [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite: DEFAULT_SUITE,
    });

    // Wire level: the envelope's recipient record is keyed by the key id of
    // the public key this import produced, so the sender really did address
    // *this* key.
    const parsed = parseEnvelope(envelope);
    expect(parsed.recipients).toHaveLength(1);
    expect(toHex(parsed.recipients[0]!.keyId)).toBe(
      toHex(keyIdFor(recipient.publicKey)),
    );

    const opened = decrypt(envelope, {
      recipientSecretKey: recipient.secretKey,
      senderPublicKey: sender.publicKey,
    });
    expect(decode(opened)).toBe("classical half");

    // The same scalar through the raw door builds the same recipient.
    const rawDoor = importClassicalKeyPair("x25519", "raw", hexToBytes(AGE_SECRET));
    expect(toHex(rawDoor.publicKey)).toBe(toHex(classical.publicKey));
  });

  it("co-signs an envelope with an imported Ed25519 key", () => {
    const imported = importClassicalKeyPair(
      "ed25519",
      "openssh",
      buildOpenssh(hexToBytes(RFC8032_SECRET), hexToBytes(RFC8032_PUBLIC)),
    );
    const message = utf8ToBytes("co-signed");

    const signature = cosign(message, imported.secretKey);
    expect(verifyCosign(signature, message, imported.publicKey)).toBe(true);
    expect(verifyCosign(signature, utf8ToBytes("tampered"), imported.publicKey)).toBe(
      false,
    );

    const sender = generateIdentity("ml-dsa-65");
    const recipient = generateKemKeyPair(KEM.MLKEM768_X25519);
    const envelope = encrypt(message, [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      cosignSecretKey: imported.secretKey,
      suite: DEFAULT_SUITE,
    });

    const opened = decrypt(envelope, {
      recipientSecretKey: recipient.secretKey,
      senderPublicKey: sender.publicKey,
      senderCosignKey: imported.publicKey,
    });
    expect(decode(opened)).toBe("co-signed");

    // Fails closed without the co-signing key…
    expect(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    ).toThrow(VerificationError);
    // …and under a stranger's.
    expect(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
        senderCosignKey: generateCosignKeyPair().publicKey,
      }),
    ).toThrow(/co-signature is invalid/);
  });
});

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

const VALID_COMBOS: readonly (readonly [ClassicalAlgorithm, ClassicalKeyFormat])[] =
  [
    ["x25519", "raw"],
    ["ed25519", "raw"],
    ["x25519", "pkcs8"],
    ["ed25519", "pkcs8"],
    ["ed25519", "openssh"],
    ["x25519", "age"],
  ];

describe("the import parsers' error contract", () => {
  it("only ever throws ParseError or CryptoError for arbitrary bytes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 1024 }), (bytes) => {
        for (const [algorithm, format] of VALID_COMBOS) {
          const outcome = ((): unknown => {
            try {
              return importClassicalKeyPair(algorithm, format, bytes);
            } catch (error) {
              return error;
            }
          })();
          if (
            outcome !== null &&
            typeof outcome === "object" &&
            "publicKey" in outcome
          ) {
            // Success is legitimate — e.g. exactly 32 bytes through the raw
            // door — and the pair must be well shaped when it happens.
            const pair = outcome as {
              algorithm: ClassicalAlgorithm;
              publicKey: Uint8Array;
              secretKey: Uint8Array;
            };
            expect(pair.algorithm).toBe(algorithm);
            expect(pair.publicKey.length).toBe(32);
            expect(pair.secretKey.length).toBe(32);
            continue;
          }
          expect(
            outcome instanceof ParseError || outcome instanceof CryptoError,
          ).toBe(true);
        }
      }),
    );
  });
});
