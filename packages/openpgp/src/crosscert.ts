/**
 * Cross-certification: the user's PGP identity key vouches for their Gossip
 * identity bundle (SPEC.md §4.4; import table row 3).
 *
 * The problem it solves: a contact who already trusts your PGP key — from a
 * keyserver, from years of mail — has no way to connect that trust to the
 * new Gossip bundle you just generated. The bridge is a signature: your PGP
 * key signs a **statement** that names your canonical address and your
 * Gossip bundle's public identity key, and the contact verifies it with the
 * key they already trust. Nothing is published, nothing is automatic, and
 * the contact's decision stays theirs.
 *
 * Two properties make the statement safe to sign and safe to check:
 *
 * - **It is one exact encoding.** `identityStatement` builds it: a domain
 *   separator, the canonical address length-prefixed (so two different
 *   address/key splits can never produce the same bytes), and the bundle
 *   key. The address is canonicalized inside the builder — an un-canonical
 *   spelling would produce bytes no verifier ever builds.
 * - **It is marked as this kind of signature.** `crossCertify` attaches the
 *   Gossip context notation (the same notation message context binding
 *   uses) with the cross-certification value, and verification *requires*
 *   it: a valid signature over the same bytes made by other means — a plain
 *   gpg sign of the statement, a signature for another Gossip purpose — is
 *   not a cross-certification and reports `false`.
 *
 * `verifyCrossCertification` answers one question — *is this exact bundle
 * cross-signed by this exact key?* — with a boolean, because "not
 * cross-signed" is a real answer the UI acts on (classical-only badge),
 * not a failure. Malformed input is still `ParseError`; a signature that
 * cannot be checked at all is `VerificationError`/`CryptoError`; `false` is
 * reserved for "checked, and no: this is not a valid cross-certification".
 */

import {
  createMessage,
  readKey,
  sign as openpgpSign,
  verify as openpgpVerify,
  type Key,
  type PublicKey,
  type RawNotation,
} from "openpgp";

import {
  CryptoError,
  ParseError,
  canonicalizeAddress,
  u32be,
} from "@gossip/core";

import { CONTEXT_NOTATION, operationError, readContext } from "./message.js";
import { keyParseError, readPrivateArmoredKey } from "./keyimport.js";

/**
 * Domain separator bound into every cross-certification statement and into
 * the signature's context notation (SPEC.md §4.4).
 */
export const CROSS_CERT_CONTEXT = "GossipCrossCertV1";

const CONTEXT_BYTES = new TextEncoder().encode(CROSS_CERT_CONTEXT);

/**
 * Build the statement a cross-certification signs: everything, and only
 * everything, that the signature vouches for.
 *
 * Layout: `utf8(CROSS_CERT_CONTEXT) || u32be(len(address)) || utf8(address)
 * || bundlePublicKey`. The length prefix makes the split unambiguous, so no
 * two (address, key) pairs can produce the same statement bytes.
 *
 * @param address - the mailbox; canonicalized here (SPEC.md §4.1) so every
 *   spelling of one mailbox yields one statement.
 * @param bundlePublicKey - the Gossip identity bundle's public key.
 * @returns the statement bytes.
 * @throws {ParseError} If the address is not a string or cannot be
 *   canonicalized, or the bundle key is not bytes or is empty.
 */
export function identityStatement(
  address: string,
  bundlePublicKey: Uint8Array,
): Uint8Array {
  if (typeof address !== "string") {
    throw new ParseError("gossip/openpgp: the address must be a string");
  }
  if (!(bundlePublicKey instanceof Uint8Array)) {
    throw new ParseError("gossip/openpgp: the bundle public key must be a Uint8Array");
  }
  if (bundlePublicKey.length === 0) {
    throw new ParseError("gossip/openpgp: the bundle public key is empty");
  }
  const canonical = canonicalizeAddress(address);
  const addressBytes = new TextEncoder().encode(canonical);
  const statement = new Uint8Array(
    CONTEXT_BYTES.length + 4 + addressBytes.length + bundlePublicKey.length,
  );
  statement.set(CONTEXT_BYTES, 0);
  statement.set(u32be(addressBytes.length), CONTEXT_BYTES.length);
  statement.set(addressBytes, CONTEXT_BYTES.length + 4);
  statement.set(bundlePublicKey, CONTEXT_BYTES.length + 4 + addressBytes.length);
  return statement;
}

/** Options for {@link crossCertify}. */
export interface CrossCertifyOptions {
  /**
   * Armored private key. `importIdentityKey`'s output is already
   * decrypted; a passphrase-protected block is refused, not guessed at.
   */
  readonly armoredKey: string;
  /** The statement to vouch for, from {@link identityStatement}. */
  readonly statement: Uint8Array;
}

/**
 * Sign a cross-certification statement with the identity's PGP key.
 *
 * The signature is detached, armored, and carries the cross-certification
 * context notation, so a verifier can tell it apart from every other
 * signature this key could make.
 *
 * @returns the detached armored signature.
 * @throws {ParseError} If the inputs are not the right shapes, the key
 *   does not parse or is public, or the statement does not carry the Gossip
 *   context — this API signs Gossip statements only, never arbitrary bytes.
 * @throws {CryptoError} If the key is passphrase-protected or signing fails.
 */
export async function crossCertify(options: CrossCertifyOptions): Promise<string> {
  if (options === null || typeof options !== "object") {
    throw new ParseError("gossip/openpgp: crossCertify needs an options object");
  }
  if (!(options.statement instanceof Uint8Array)) {
    throw new ParseError("gossip/openpgp: the statement must be a Uint8Array");
  }
  if (!startsWithContext(options.statement)) {
    throw new ParseError(
      "gossip/openpgp: the statement does not begin with the Gossip " +
        `cross-certification context "${CROSS_CERT_CONTEXT}" (SPEC.md §4.4)`,
    );
  }
  const key = await readPrivateArmoredKey(options.armoredKey);
  if (!key.isDecrypted()) {
    throw new CryptoError(
      "gossip/openpgp: the key is passphrase-protected; cross-certify with " +
        "importIdentityKey's decrypted output",
    );
  }
  try {
    const message = await createMessage({ binary: options.statement });
    return await openpgpSign({
      message,
      signingKeys: key,
      detached: true,
      format: "armored",
      signatureNotations: [crossCertNotation()],
    });
  } catch (cause) {
    throw operationError("cross-certify", cause);
  }
}

/** Options for {@link verifyCrossCertification}. */
export interface VerifyCrossCertificationOptions {
  /** Armored public key of the party expected to have cross-signed. */
  readonly armoredKey: string;
  /** The statement that must have been signed, from {@link identityStatement}. */
  readonly statement: Uint8Array;
  /** Detached armored signature, as returned by {@link crossCertify}. */
  readonly signature: string;
}

/**
 * Answer: is this statement cross-certified by this key?
 *
 * `true` only for a signature that verifies under the given key *and*
 * carries the cross-certification notation — a valid signature of the same
 * bytes made some other way is not a cross-certification. `false` covers
 * every "no": wrong key, wrong statement, tampered signature, missing
 * notation. Failures to even parse the inputs throw instead of answering.
 *
 * @returns whether the exact statement is cross-signed by the exact key.
 * @throws {ParseError} If the key, statement, or signature armor is
 *   malformed or not the right type.
 * @throws {CryptoError} / {VerificationError} If verification itself
 *   cannot run.
 */
export async function verifyCrossCertification(
  options: VerifyCrossCertificationOptions,
): Promise<boolean> {
  if (options === null || typeof options !== "object") {
    throw new ParseError(
      "gossip/openpgp: verifyCrossCertification needs an options object",
    );
  }
  if (!(options.statement instanceof Uint8Array)) {
    throw new ParseError("gossip/openpgp: the statement must be a Uint8Array");
  }
  if (typeof options.signature !== "string") {
    throw new ParseError("gossip/openpgp: the signature must be a string");
  }
  const key = await readVerificationKey(options.armoredKey);

  let message;
  try {
    message = await createMessage({ binary: options.statement });
    await message.appendSignature(options.signature);
  } catch (cause) {
    // Armor that will not even attach is malformed input, not a failed
    // verification: the question could not be asked.
    throw keyParseError(cause);
  }

  let result;
  try {
    result = await openpgpVerify({ message, verificationKeys: [key] });
  } catch (cause) {
    throw operationError("cross-certification verification", cause);
  }

  for (const entry of result.signatures) {
    try {
      await entry.verified;
    } catch {
      // Not signed by this key, or the signature does not verify: that is
      // one of the "no" answers, and `false` is the fail-closed side of it.
      continue;
    }
    let context: string | null;
    try {
      const signature = await entry.signature;
      context = readContext(signature.packets);
    } catch {
      // A signature that verifies but whose notation cannot be read is not
      // a cross-certification this code made: `false`, never `true`.
      context = null;
    }
    if (context === CROSS_CERT_CONTEXT) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Whether the statement opens with the cross-certification context. */
function startsWithContext(statement: Uint8Array): boolean {
  if (statement.length < CONTEXT_BYTES.length) return false;
  for (let i = 0; i < CONTEXT_BYTES.length; i++) {
    if (statement[i] !== CONTEXT_BYTES[i]) return false;
  }
  return true;
}

/**
 * The context notation marking a signature as a cross-certification: the
 * same notation name message context binding uses, so there is exactly one
 * notation in the codebase, with the purpose carried in its value.
 */
function crossCertNotation(): RawNotation {
  return {
    name: CONTEXT_NOTATION,
    value: new TextEncoder().encode(CROSS_CERT_CONTEXT),
    humanReadable: true,
    critical: false,
  };
}

/**
 * Parse an armored key for verification: a public key is the expected
 * shape (a contact hands over theirs), and a private block is tolerated
 * because verifying with it proves the same thing.
 */
async function readVerificationKey(armoredKey: string): Promise<PublicKey> {
  if (typeof armoredKey !== "string" || armoredKey.length === 0) {
    throw new ParseError("gossip/openpgp: the armored key must be a non-empty string");
  }
  let key: Key;
  try {
    key = await readKey({ armoredKey });
  } catch (cause) {
    throw keyParseError(cause);
  }
  return key.isPrivate() ? key.toPublic() : key;
}
