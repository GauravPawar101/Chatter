/**
 * The invite format (SPEC.md §7.1).
 *
 * An invite is the object a contact pin is built from, so the tests hold
 * it to two standards. On the way *in*: every field must be where the
 * documented layout says it is — asserted by reading the raw bytes back
 * at computed offsets, not just by round-tripping through our own parser
 * (both sides could agree on the wrong layout and still round-trip). On
 * the way *out*: `parseInvite` must never return fields it did not
 * verify — tampered bytes are `VerificationError`, malformed structure is
 * `ParseError`, an unregistered algorithm is `CryptoError`, and a fuzzed
 * string can only ever produce one of those three.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  IDENTITY_ALGORITHMS,
  INVITE_ARMOR_BEGIN,
  INVITE_ARMOR_END,
  INVITE_VERSION,
  MAX_INVITE_PGP_LENGTH,
  MAX_ADDRESS_LENGTH,
  ParseError,
  VerificationError,
  armorBlock,
  createInvite,
  dearmorBlock,
  generateIdentity,
  generateKemKeyPair,
  identityAlgorithmById,
  identityAlgorithmId,
  identityPublicKey,
  identitySigner,
  kemPublicKeyLength,
  parseInvite,
  signIdentity,
  verifyIdentity,
} from "../src/index";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

// Deterministic fixtures: the identity key from a fixed seed, a fresh KEM
// key (its bytes are asserted by value only where the layout needs them).
const SEED = new Uint8Array(32).fill(0x42);
const IDENTITY = generateIdentity("ml-dsa-65", SEED);
const KEM = generateKemKeyPair(1);

const SAMPLE_PGP =
  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n" +
  "\n" +
  "aGVsbG8sIHRoaXMgaXMgc3ludGhldGljIGtleW1hdGVyaWFs\n" +
  "-----END PGP PUBLIC KEY BLOCK-----\n";

interface RawInviteParts {
  readonly magic?: Uint8Array;
  readonly version?: number;
  /** The address exactly as written — the builder does *not* canonicalize. */
  readonly address?: string;
  readonly identityId?: number;
  readonly identityPk?: Uint8Array;
  readonly kemId?: number;
  readonly kemPk?: Uint8Array;
  readonly pgp?: Uint8Array;
  readonly signature?: Uint8Array;
  readonly addressLen?: number;
  readonly identityLen?: number;
  readonly kemLen?: number;
  readonly pgpLen?: number;
  readonly sigLen?: number;
  readonly trailing?: Uint8Array;
  /** Secret key to sign with when no explicit signature is given. */
  readonly signer?: Uint8Array;
}

/**
 * Assemble an invite from raw parts, exactly as SPEC.md §7.1 writes it —
 * the test's independent reading of the layout, so a bug shared with
 * `createInvite` cannot hide behind agreement.
 */
function rawInvite(parts: RawInviteParts): string {
  const addressBytes = utf8(parts.address ?? "alice@example.com");
  const identityPk = parts.identityPk ?? IDENTITY.publicKey;
  const kemPk = parts.kemPk ?? KEM.publicKey;
  const pgp = parts.pgp ?? new Uint8Array(0);
  const version = parts.version ?? INVITE_VERSION;

  const prefixParts: Uint8Array[] = [
    parts.magic ?? utf8("GSIV"),
    Uint8Array.of(version),
    u32beOf(parts.addressLen ?? addressBytes.length),
    addressBytes,
    Uint8Array.of(parts.identityId ?? identityAlgorithmId("ml-dsa-65")),
    u32beOf(parts.identityLen ?? identityPk.length),
    identityPk,
    Uint8Array.of(parts.kemId ?? 1),
    u32beOf(parts.kemLen ?? kemPk.length),
    kemPk,
    u32beOf(parts.pgpLen ?? pgp.length),
    pgp,
  ];
  const prefix = concat(prefixParts);

  const signature =
    parts.signature ??
    (parts.signer !== undefined
      ? signIdentity("ml-dsa-65", prefix, parts.signer)
      : signIdentity("ml-dsa-65", prefix, IDENTITY.secretKey));

  const signed = concat([
    prefix,
    u32beOf(parts.sigLen ?? signature.length),
    signature,
    ...(parts.trailing === undefined ? [] : [parts.trailing]),
  ]);
  return armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, signed, [
    "Version: 1",
  ]);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u32beOf(value: number): Uint8Array {
  return Uint8Array.of(
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  );
}

function u32At(bytes: Uint8Array, offset: number): number {
  return (
    (((bytes[offset] ?? 0) << 24) |
      ((bytes[offset + 1] ?? 0) << 16) |
      ((bytes[offset + 2] ?? 0) << 8) |
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

describe("createInvite", () => {
  it("canonicalizes the address onto the wire", () => {
    const invite = createInvite({
      address: "John.Doe+tag@gmail.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    });

    const parsed = parseInvite(invite);
    expect(parsed.address).toBe("johndoe@gmail.com");

    // The wire carries the canonical bytes, not the spelling typed in:
    // one mailbox, one invite (SPEC.md §4.1).
    const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, invite);
    const addressLength = u32At(bytes, 5);
    const addressBytes = bytes.slice(9, 9 + addressLength);
    expect(new TextDecoder().decode(addressBytes)).toBe("johndoe@gmail.com");
  });

  it("carries the PGP block byte for byte, or none at all", () => {
    const withPgp = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
      pgpPublicKey: SAMPLE_PGP,
    });
    expect(parseInvite(withPgp).pgpPublicKey).toBe(SAMPLE_PGP);

    // An empty string and an omitted field are the same invite: a
    // bundle-only invite carries no PGP block at all.
    const withoutPgp = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    });
    const emptyString = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
      pgpPublicKey: "",
    });
    expect(parseInvite(withoutPgp).pgpPublicKey).toBe("");
    // Omitting the field and passing "" are the same invite — the two
    // blocks differ only in signature bytes (FIPS 204 hedging) and carry
    // identical fields.
    expect(parseInvite(emptyString)).toEqual(parseInvite(withoutPgp));
  });

  it("builds the same invite every time, with a fresh signature", () => {
    const build = (): string =>
      createInvite({
        address: "alice@example.com",
        identityAlgorithm: "ml-dsa-65",
        identitySecretKey: IDENTITY.secretKey,
        kemId: 1,
        kemPublicKey: KEM.publicKey,
        pgpPublicKey: SAMPLE_PGP,
      });
    // The identity signature is hedged (FIPS 204), so the blocks are not
    // byte-identical — what must be reproducible is everything they
    // carry.
    expect(parseInvite(build())).toEqual(parseInvite(build()));
  });

  it("refuses inputs that are not the right shape", () => {
    const base = {
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65" as const,
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    };

    expect(() => createInvite(null as never)).toThrow(ParseError);
    expect(() => createInvite({ ...base, address: 42 as never })).toThrow(
      ParseError,
    );
    expect(() => createInvite({ ...base, address: "not-an-address" })).toThrow(
      ParseError,
    );
    expect(() =>
      createInvite({ ...base, identitySecretKey: "sk" as never }),
    ).toThrow(ParseError);
    expect(() => createInvite({ ...base, kemPublicKey: 7 as never })).toThrow(
      ParseError,
    );
    expect(() =>
      createInvite({ ...base, pgpPublicKey: 9 as never }),
    ).toThrow(ParseError);
    // Wrong length for the algorithm named — refused with both lengths,
    // before any signing runs.
    expect(() =>
      createInvite({ ...base, identitySecretKey: new Uint8Array(3) }),
    ).toThrow(/3 bytes; expected \d+/);
    expect(() =>
      createInvite({ ...base, kemPublicKey: new Uint8Array(16) }),
    ).toThrow(/16 bytes; expected \d+/);
    // The PGP field is bounded so no invite can drive an unbounded
    // allocation (SPEC.md §7.1).
    expect(() =>
      createInvite({ ...base, pgpPublicKey: "x".repeat(MAX_INVITE_PGP_LENGTH + 1) }),
    ).toThrow(new RegExp(`cap is ${MAX_INVITE_PGP_LENGTH}`));
  });

  it("refuses unregistered algorithms with CryptoError, not ParseError", () => {
    const base = {
      address: "alice@example.com",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    };
    // Naming crypto that does not exist is a crypto-level refusal, the
    // same rule as §4.2 — it must not be misreported as malformed input.
    expect(() =>
      createInvite({ ...base, identityAlgorithm: "rsa" as never }),
    ).toThrow(CryptoError);
    expect(() => createInvite({ ...base, identityAlgorithm: 9 as never })).toThrow(
      CryptoError,
    );
    expect(() =>
      createInvite({ ...base, identityAlgorithm: "ml-dsa-65", kemId: 99 }),
    ).toThrow(CryptoError);
  });
});

describe("parseInvite", () => {
  it("round-trips every field through the armor", () => {
    const invite = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
      pgpPublicKey: SAMPLE_PGP,
    });

    const parsed = parseInvite(invite);
    expect(parsed.address).toBe("alice@example.com");
    expect(parsed.identityAlgorithm).toBe("ml-dsa-65");
    // The public key in the invite is the one derived from the secret
    // key that signed it — never a caller-supplied value.
    expect(Array.from(parsed.identityPublicKey)).toEqual(
      Array.from(identityPublicKey("ml-dsa-65", IDENTITY.secretKey)),
    );
    expect(parsed.kemId).toBe(1);
    expect(Array.from(parsed.kemPublicKey)).toEqual(Array.from(KEM.publicKey));
    expect(parsed.pgpPublicKey).toBe(SAMPLE_PGP);
  });

  it("reads the documented wire layout byte for byte", () => {
    const invite = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
      pgpPublicKey: SAMPLE_PGP,
    });

    // The armor is the documented kind, with the required Version header.
    expect(invite.startsWith(INVITE_ARMOR_BEGIN)).toBe(true);
    expect(invite).toContain(INVITE_ARMOR_END);
    expect(invite).toContain("Version: 1");

    const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, invite);

    // Offsets straight from the SPEC §7.1 layout, computed independently
    // of the parser.
    expect(new TextDecoder().decode(bytes.slice(0, 4))).toBe("GSIV");
    let offset = 4;
    expect(bytes[offset]).toBe(INVITE_VERSION);
    offset += 1;
    const addressLength = u32At(bytes, offset);
    offset += 4;
    expect(new TextDecoder().decode(bytes.slice(offset, offset + addressLength))).toBe(
      "alice@example.com",
    );
    offset += addressLength;
    expect(bytes[offset]).toBe(identityAlgorithmId("ml-dsa-65"));
    offset += 1;
    const identityLength = u32At(bytes, offset);
    offset += 4;
    expect(identityLength).toBe(
      identitySigner("ml-dsa-65").lengths.publicKey ?? -1,
    );
    const identityPk = bytes.slice(offset, offset + identityLength);
    offset += identityLength;
    expect(bytes[offset]).toBe(1);
    offset += 1;
    const kemLength = u32At(bytes, offset);
    offset += 4;
    expect(kemLength).toBe(kemPublicKeyLength(1));
    offset += kemLength;
    const pgpLength = u32At(bytes, offset);
    offset += 4;
    expect(pgpLength).toBe(utf8(SAMPLE_PGP).length);
    offset += pgpLength;

    // The signature covers *every preceding byte* — the prefix is
    // everything up to (not including) its own length field.
    const signatureLength = u32At(bytes, offset);
    const prefixEnd = offset;
    offset += 4;
    expect(signatureLength).toBe(identitySigner("ml-dsa-65").lengths.signature ?? -1);
    const signature = bytes.slice(offset, offset + signatureLength);
    expect(offset + signatureLength).toBe(bytes.length);

    // Verified independently of parseInvite: the signature checks out
    // over exactly the prefix the layout defines.
    expect(
      verifyIdentity(
        "ml-dsa-65",
        signature,
        bytes.slice(0, prefixEnd),
        identityPk,
      ),
    ).toBe(true);
    // …and the public key on the wire is the derived one.
    expect(Array.from(identityPk)).toEqual(
      Array.from(identityPublicKey("ml-dsa-65", IDENTITY.secretKey)),
    );
  });

  it("rejects a tampered field with VerificationError, not ParseError", () => {
    const invite = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    });
    const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, invite);

    // Flip a bit inside the KEM public key: every length still agrees, so
    // the structure parses — and the self-signature must catch it.
    // Offset: magic(4) + version(1) + len(4) + address + alg(1) + len(4)
    //         + identity key + kem id(1) + len(4).
    const addressLength = u32At(bytes, 5);
    const identityLength = u32At(bytes, 9 + addressLength + 1);
    const kemOffset =
      9 + addressLength + 1 + 4 + identityLength + 1 + 4;
    bytes[kemOffset] = (bytes[kemOffset] ?? 0) ^ 0x01;

    const tampered = armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, bytes, [
      "Version: 1",
    ]);
    expect(() => parseInvite(tampered)).toThrow(VerificationError);
  });

  it("rejects a tampered signature with VerificationError", () => {
    const invite = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    });
    const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, invite);
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0x80;

    const tampered = armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, bytes, [
      "Version: 1",
    ]);
    expect(() => parseInvite(tampered)).toThrow(VerificationError);
  });

  it("rejects an invite whose public key does not match its signature", () => {
    // Same algorithm, same key length — so the swap keeps every field
    // boundary intact, and only the binding between key and signature
    // breaks. The signature below is the *fixture* key's, made over a
    // prefix that advertises a different key pair: well-formed, wrong
    // claim.
    const other = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x11));
    const prefix = concat([
      utf8("GSIV"),
      Uint8Array.of(INVITE_VERSION),
      u32beOf(utf8("alice@example.com").length),
      utf8("alice@example.com"),
      Uint8Array.of(identityAlgorithmId("ml-dsa-65")),
      u32beOf(other.publicKey.length),
      other.publicKey,
      Uint8Array.of(1),
      u32beOf(KEM.publicKey.length),
      KEM.publicKey,
      u32beOf(0),
    ]);
    const swapped = rawInvite({
      address: "alice@example.com",
      identityPk: other.publicKey,
      signature: signIdentity("ml-dsa-65", prefix, IDENTITY.secretKey),
    });
    expect(() => parseInvite(swapped)).toThrow(VerificationError);
  });

  it("rejects malformed structure with ParseError", () => {
    const good = createInvite({
      address: "alice@example.com",
      identityAlgorithm: "ml-dsa-65",
      identitySecretKey: IDENTITY.secretKey,
      kemId: 1,
      kemPublicKey: KEM.publicKey,
    });
    const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, good);
    const rearmored = (mutated: Uint8Array): string =>
      armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, mutated, ["Version: 1"]);

    // Wrong document magic: this is not an invite at all.
    const wrongMagic = bytes.slice();
    wrongMagic[0] = 0x58;
    expect(() => parseInvite(rearmored(wrongMagic))).toThrow(ParseError);

    // A version this build does not know is refused, not guessed at.
    const wrongVersion = bytes.slice();
    wrongVersion[4] = 9;
    expect(() => parseInvite(rearmored(wrongVersion))).toThrow(/version 9/);

    // Truncated and over-long inputs both fail closed.
    expect(() => parseInvite(rearmored(bytes.slice(0, bytes.length - 8)))).toThrow(
      ParseError,
    );
    expect(() => parseInvite(rearmored(concat([bytes, Uint8Array.of(0)])))).toThrow(
      /trailing data/,
    );

    // An address that is valid but not canonical would pin one mailbox
    // under two spellings (SPEC.md §4.1) — refused, not repaired.
    expect(() =>
      parseInvite(rawInvite({ address: "John.Doe@gmail.com" })),
    ).toThrow(/not canonical/);
    // An address that is not an address at all fails earlier, still
    // typed.
    expect(() => parseInvite(rawInvite({ address: "nope" }))).toThrow(ParseError);

    // Declared lengths are checked against the algorithm named before a
    // single key byte is read.
    expect(() => parseInvite(rawInvite({ addressLen: MAX_ADDRESS_LENGTH + 1 }))).toThrow(
      /address field/,
    );
    expect(() => parseInvite(rawInvite({ identityLen: 4 }))).toThrow(
      /identity public key field/,
    );
    expect(() => parseInvite(rawInvite({ kemLen: 4 }))).toThrow(
      /KEM public key field/,
    );
    expect(() => parseInvite(rawInvite({ pgpLen: MAX_INVITE_PGP_LENGTH + 1 }))).toThrow(
      /PGP public key field/,
    );
    expect(() => parseInvite(rawInvite({ sigLen: 4 }))).toThrow(/signature field/);

    // Not armor, not a string of armor's shape.
    expect(() => parseInvite("hello there")).toThrow(ParseError);
    expect(() => parseInvite(good.replace(INVITE_ARMOR_END, "-----END X-----"))).toThrow(
      ParseError,
    );
  });

  it("refuses unregistered algorithm IDs with CryptoError", () => {
    // Well-formed structure, an ID that names no algorithm: the §4.2
    // rule — crypto-level refusal, not malformed input.
    expect(() => parseInvite(rawInvite({ identityId: 99 }))).toThrow(CryptoError);
    expect(() => parseInvite(rawInvite({ kemId: 99 }))).toThrow(CryptoError);
    // Valid IDs for every registered identity algorithm resolve.
    for (const algorithm of IDENTITY_ALGORITHMS) {
      expect(identityAlgorithmById(identityAlgorithmId(algorithm))).toBe(algorithm);
    }
    expect(() => identityAlgorithmById(0)).toThrow(CryptoError);
    expect(() => identityAlgorithmId("rot13" as never)).toThrow(CryptoError);
  });

  it("only ever answers with ParseError, CryptoError, or VerificationError", async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 300 }), async (text) => {
        try {
          parseInvite(text);
        } catch (error) {
          // Parsing *is* verification here (SPEC.md §7.1): the three
          // typed failures are the whole error contract — a bare Error
          // escaping would be the bug this property exists to find.
          expect(
            error instanceof ParseError ||
              error instanceof CryptoError ||
              error instanceof VerificationError,
          ).toBe(true);
        }
      }),
    );
  });
});
