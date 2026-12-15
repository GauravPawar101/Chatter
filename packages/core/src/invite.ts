/**
 * Invite format — keys out of band (SPEC.md §7.1).
 *
 * An invite is how keys are exchanged before any mail exists: a QR code,
 * a string read aloud, a paste into a chat — anything but Gmail. It
 * carries the sender's canonical address, their Gossip bundle (identity
 * and hybrid KEM public keys), optionally their PGP public key, and an
 * identity-key signature over every field.
 *
 * The signature is **tamper evidence, not authenticity**: it is made by a
 * key the invite itself carries, so a modified invite fails to parse, but
 * a fresh invite can claim any address. Trust begins when the receiver
 * pins what they parsed — the invite's job is only to arrive intact,
 * complete, and impossible to mistake for another Gossip document.
 *
 * Parsing is deliberately one function that either returns verified
 * fields or throws: `parseInvite` never hands back a parsed-but-
 * unverified invite, because that is exactly the object a caller would
 * pin. The error contract follows from the failure mode:
 *
 * - **Structure** — armor, magic, version, declared lengths, trailing
 *   bytes, an invalid or non-canonical address — is `ParseError`.
 * - **An algorithm ID that names no registered algorithm** is
 *   `CryptoError`, the same rule as an unregistered KEM (§4.2): the
 *   input is well-formed, it just asks for crypto that does not exist.
 * - **A well-formed invite whose self-signature does not verify** is
 *   `VerificationError`: every length agreed, and the claim failed.
 *
 * Invites are fresh rather than byte-reproducible: the identity
 * signature carries FIPS 204's hedged randomness, so two builds of the
 * same invite differ in their signature bytes and agree on everything
 * else — which is what makes the wire layout below assertable field by
 * field against the bytes actually written.
 *
 * ```
 * invite    = "GSIV" | version(1) = 1 | address | identity | kem | pgp | signature
 * address   = u32be(len) | utf8 canonical address (§4.1)
 * identity  = identityAlgId(1) | u32be(len) | identity public key
 * kem       = kemId(1) | u32be(len) | hybrid KEM public key (§2)
 * pgp       = u32be(len) | utf8 armored PGP public key — len 0 when not carried
 * signature = u32be(len) | identity-key signature (§2), over every preceding byte
 * ```
 */

import {
  INVITE_ARMOR_BEGIN,
  INVITE_ARMOR_END,
  armorBlock,
  dearmorBlock,
} from "./armor.js";
import { MAX_ADDRESS_LENGTH, canonicalizeAddress } from "./address.js";
import { Reader, concatBytes, u32be, utf8ToBytes } from "./bytes.js";
import { CryptoError, ParseError, VerificationError } from "./errors.js";
import {
  identityAlgorithmId,
  identityAlgorithmById,
  identityPublicKey,
  identitySigner,
  signIdentity,
  verifyIdentity,
  type IdentityAlgorithm,
} from "./identity.js";
import { kemPublicKeyLength } from "./kem.js";

/** Document version written into every invite; bumping rejects old ones. */
export const INVITE_VERSION = 1;

/** Magic at the head of the signed bytes: `"GSIV"` (Gossip inVite). */
const INVITE_MAGIC = Uint8Array.of(0x47, 0x53, 0x49, 0x56);

/**
 * Cap on the optional armored PGP public key, in bytes (SPEC.md §7.1).
 *
 * Real public key blocks are a few kilobytes; this bounds the field so no
 * invite can drive an unbounded allocation, without being tight enough to
 * reject a large but legitimate keyring export of one key.
 */
export const MAX_INVITE_PGP_LENGTH = 64 * 1024;

/** What {@link createInvite} needs to publish one sender's keys. */
export interface CreateInviteOptions {
  /** The sender's mailbox; canonicalized here (SPEC.md §4.1). */
  readonly address: string;
  /** Identity-key algorithm that signs the invite (SPEC.md §2). */
  readonly identityAlgorithm: IdentityAlgorithm;
  /** Identity secret key — the signature is derived from it, never from a caller-supplied public key. */
  readonly identitySecretKey: Uint8Array;
  /** Registered hybrid KEM component ID (SPEC.md §2). */
  readonly kemId: number;
  /** The KEM public key other contacts encrypt envelopes to. */
  readonly kemPublicKey: Uint8Array;
  /** Armored PGP public key to carry along, or omitted for a bundle-only invite. */
  readonly pgpPublicKey?: string;
}

/** A verified invite: every field bound by the self-signature (SPEC.md §7.1). */
export interface ParsedInvite {
  /** The sender's canonical address (SPEC.md §4.1). */
  readonly address: string;
  /** Identity algorithm whose public key signed this invite. */
  readonly identityAlgorithm: IdentityAlgorithm;
  /** The sender's identity public key — verify their bundles with it. */
  readonly identityPublicKey: Uint8Array;
  /** Registered hybrid KEM component ID. */
  readonly kemId: number;
  /** The sender's hybrid KEM public key. */
  readonly kemPublicKey: Uint8Array;
  /** Armored PGP public key as carried, byte for byte; `""` if none. */
  readonly pgpPublicKey: string;
}

/**
 * Build and sign an invite.
 *
 * The identity *public* key is derived from the secret key — importing
 * the rule from §4: a caller cannot advertise a public key that does not
 * match the signature, because it is never read from the input.
 *
 * @param options - the sender's address, identity key, KEM key, and
 *   optional PGP block.
 * @returns the ASCII-armored invite.
 * @throws {ParseError} If the inputs are not the right shapes, the
 *   address cannot be canonicalized, a key has the wrong length for the
 *   algorithm named, or a field exceeds its bound.
 * @throws {CryptoError} If the algorithm or KEM ID is not registered, or
 *   the signature cannot be produced.
 */
export function createInvite(options: CreateInviteOptions): string {
  if (options === null || typeof options !== "object") {
    throw new ParseError("gossip/core: createInvite needs an options object");
  }
  const { address, identityAlgorithm, identitySecretKey, kemId, kemPublicKey } =
    options;
  if (typeof address !== "string") {
    throw new ParseError("gossip/core: the address must be a string");
  }
  if (!(identitySecretKey instanceof Uint8Array)) {
    throw new ParseError("gossip/core: the identity secret key must be bytes");
  }
  if (!(kemPublicKey instanceof Uint8Array)) {
    throw new ParseError("gossip/core: the KEM public key must be bytes");
  }
  if (
    options.pgpPublicKey !== undefined &&
    typeof options.pgpPublicKey !== "string"
  ) {
    throw new ParseError("gossip/core: the PGP public key must be a string");
  }

  // Canonicalize on the way in; the wire then carries exactly one
  // spelling of the mailbox (SPEC.md §4.1).
  const canonical = canonicalizeAddress(address);

  // Unregistered algorithms are refused before a byte is built — the
  // crypto-level refusal, not a malformed-input one (SPEC.md §4.2).
  const signer = identitySigner(identityAlgorithm);
  const expectedSecret = signer.lengths.secretKey;
  if (expectedSecret !== undefined && identitySecretKey.length !== expectedSecret) {
    throw new ParseError(
      `gossip/core: the identity secret key for ${identityAlgorithm} is ` +
        `${identitySecretKey.length} bytes; expected ${expectedSecret}`,
    );
  }
  const identityKey = identityAlgorithmId(identityAlgorithm);

  const expectedKemKey = kemPublicKeyLength(kemId); // CryptoError if unregistered
  if (kemPublicKey.length !== expectedKemKey) {
    throw new ParseError(
      `gossip/core: the KEM public key for id ${kemId} is ` +
        `${kemPublicKey.length} bytes; expected ${expectedKemKey}`,
    );
  }

  const pgpBytes =
    options.pgpPublicKey === undefined || options.pgpPublicKey === ""
      ? new Uint8Array(0)
      : utf8ToBytes(options.pgpPublicKey);
  if (pgpBytes.length > MAX_INVITE_PGP_LENGTH) {
    throw new ParseError(
      `gossip/core: the PGP public key field is ${pgpBytes.length} bytes; ` +
        `the cap is ${MAX_INVITE_PGP_LENGTH}`,
    );
  }

  let identityKeyPublic: Uint8Array;
  try {
    // Derived, never taken from the input: the public key in the invite
    // is the one the signature will actually verify under.
    identityKeyPublic = identityPublicKey(identityAlgorithm, identitySecretKey);
  } catch (cause) {
    throw new CryptoError("gossip/core: could not derive the identity public key", {
      cause,
    });
  }

  const addressBytes = utf8ToBytes(canonical);
  const prefix = concatBytes(
    INVITE_MAGIC,
    Uint8Array.of(INVITE_VERSION),
    u32be(addressBytes.length),
    addressBytes,
    Uint8Array.of(identityKey),
    u32be(identityKeyPublic.length),
    identityKeyPublic,
    Uint8Array.of(kemId),
    u32be(kemPublicKey.length),
    kemPublicKey,
    u32be(pgpBytes.length),
    pgpBytes,
  );

  let signature: Uint8Array;
  try {
    signature = signIdentity(identityAlgorithm, prefix, identitySecretKey);
  } catch (cause) {
    throw new CryptoError("gossip/core: could not sign the invite", { cause });
  }

  const signed = concatBytes(prefix, u32be(signature.length), signature);
  return armorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, signed, [
    "Version: 1",
  ]);
}

/**
 * Parse and **verify** an armored invite.
 *
 * Verification is part of parsing: the fields are only returned once the
 * self-signature over them has checked out, so there is no state in which
 * an unverified invite escapes to be pinned.
 *
 * @param text - the ASCII-armored invite.
 * @returns every field of the verified invite.
 * @throws {ParseError} On malformed armor, structure, or address — never
 *   anything else.
 * @throws {CryptoError} If an algorithm ID names no registered
 *   algorithm, or a key length disagrees with the algorithm named.
 * @throws {VerificationError} If the invite is well formed but its
 *   self-signature does not verify — the fields were tampered with, or
 *   they do not belong together.
 */
export function parseInvite(text: string): ParsedInvite {
  const bytes = dearmorBlock(INVITE_ARMOR_BEGIN, INVITE_ARMOR_END, text);
  const reader = new Reader(bytes);

  const magic = reader.take(INVITE_MAGIC.length, "invite magic");
  for (let i = 0; i < INVITE_MAGIC.length; i++) {
    if (magic[i] !== INVITE_MAGIC[i]) {
      throw new ParseError(
        "gossip/core: not a Gossip invite (bad document magic)",
      );
    }
  }
  const version = reader.u8("invite version");
  if (version !== INVITE_VERSION) {
    throw new ParseError(
      `gossip/core: unsupported invite version ${version}; ` +
        `this build reads version ${INVITE_VERSION}`,
    );
  }

  const addressLength = reader.u32("invite address length");
  if (addressLength > MAX_ADDRESS_LENGTH) {
    throw new ParseError(
      `gossip/core: invite address field is ${addressLength} bytes; ` +
        `the limit is ${MAX_ADDRESS_LENGTH}`,
    );
  }
  const addressBytes = reader.take(addressLength, "invite address");
  const address = decodeUtf8(addressBytes, "invite address");
  // Valid *and* canonical: an invite that spelled the mailbox any other
  // way would pin the same person under two addresses (SPEC.md §4.1).
  const canonical = canonicalizeAddress(address);
  if (canonical !== address) {
    throw new ParseError(
      `gossip/core: invite address ${JSON.stringify(address)} is not canonical; ` +
        `expected ${JSON.stringify(canonical)}`,
    );
  }

  const identityAlgorithm = identityAlgorithmById(
    reader.u8("identity algorithm id"),
  );
  const signer = identitySigner(identityAlgorithm);
  const expectedPublic = requireLength(
    signer.lengths.publicKey,
    `${identityAlgorithm} public key`,
  );
  const identityDeclared = reader.u32("identity public key length");
  if (identityDeclared !== expectedPublic) {
    throw new ParseError(
      `gossip/core: identity public key field is ${identityDeclared} bytes; ` +
        `${identityAlgorithm} uses ${expectedPublic}`,
    );
  }
  const identityPublicKeyBytes = reader.take(
    identityDeclared,
    "identity public key",
  );

  const kemId = reader.u8("KEM id");
  const expectedKem = kemPublicKeyLength(kemId); // CryptoError if unregistered
  const kemDeclared = reader.u32("KEM public key length");
  if (kemDeclared !== expectedKem) {
    throw new ParseError(
      `gossip/core: KEM public key field is ${kemDeclared} bytes; ` +
        `KEM id ${kemId} uses ${expectedKem}`,
    );
  }
  const kemPublicKeyBytes = reader.take(kemDeclared, "KEM public key");

  const pgpDeclared = reader.u32("PGP public key length");
  if (pgpDeclared > MAX_INVITE_PGP_LENGTH) {
    throw new ParseError(
      `gossip/core: PGP public key field is ${pgpDeclared} bytes; ` +
        `the cap is ${MAX_INVITE_PGP_LENGTH}`,
    );
  }
  const pgpBytes = reader.take(pgpDeclared, "PGP public key");

  // Everything read so far is exactly what the signature covers; the
  // reader's position marks the boundary before the signature field.
  const prefixEnd = bytes.length - reader.remaining;

  const expectedSignature = requireLength(
    signer.lengths.signature,
    `${identityAlgorithm} signature`,
  );
  const signatureDeclared = reader.u32("signature length");
  if (signatureDeclared !== expectedSignature) {
    throw new ParseError(
      `gossip/core: signature field is ${signatureDeclared} bytes; ` +
        `${identityAlgorithm} uses ${expectedSignature}`,
    );
  }
  const signature = reader.take(signatureDeclared, "signature");
  reader.expectEnd("invite");

  const prefix = bytes.subarray(0, prefixEnd);
  if (!verifyIdentity(identityAlgorithm, signature, prefix, identityPublicKeyBytes)) {
    throw new VerificationError(
      "gossip/core: invite self-signature does not verify — the fields were " +
        "modified or do not belong together",
    );
  }

  return {
    address,
    identityAlgorithm,
    identityPublicKey: identityPublicKeyBytes,
    kemId,
    kemPublicKey: kemPublicKeyBytes,
    pgpPublicKey: decodeUtf8(pgpBytes, "PGP public key"),
  };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Decode UTF-8 strictly; invalid sequences are malformed input. */
function decodeUtf8(bytes: Uint8Array, label: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (cause) {
    throw new ParseError(`gossip/core: ${label} is not valid UTF-8`, { cause });
  }
}

/**
 * The algorithm's fixed length for a field, or a typed refusal when it
 * has none — a signer that cannot say how long its keys are must not be
 * parsed into (fail closed, as `kemPublicKeyLength` does).
 */
function requireLength(length: number | undefined, what: string): number {
  if (length === undefined) {
    throw new CryptoError(`gossip/core: ${what} has no fixed length`);
  }
  return length;
}
