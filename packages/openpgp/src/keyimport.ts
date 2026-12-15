/**
 * Importing PGP keys: the user's own private key (SPEC.md §4.4; import
 * table row 3) and a contact's public key (SPEC.md §4.5; row 4).
 *
 * Both imports share the same spine — parse, prove the key is alive, prove
 * it carries the canonical address — because both keys become an identity
 * anchor, and a pin that does not match the key it pins is the failure
 * mode §4.1 exists to prevent. They part ways on which block is acceptable
 * (private for yours, public for theirs) and on what happens next (your
 * key is rewritten and unsealed; a contact's is returned as-is, ready to
 * encrypt to).
 *
 * Your own key's import has to be stricter than a parser, not looser than
 * one. Five gates stand between the armored blob and the keystore, in this
 * order, because each one is cheaper than the next:
 *
 * 1. **It parses, and it is private.** Malformed armor is `ParseError`; a
 *    *public* key gets its own message, because "paste your key here" is
 *    exactly where a user grabs the wrong block.
 * 2. **It is usable.** A revoked or expired key is rejected outright — a
 *    key that says "do not use me" cannot become an identity, and an
 *    expired one cannot produce signatures anyone will accept.
 * 3. **It is bound to this address.** The address the caller names is
 *    canonicalized first (SPEC.md §4.1), and the key must already carry a
 *    user ID for exactly that mailbox. The binding is matched, never typed
 *    into place: importing someone else's key under your address, or your
 *    key under theirs, fails here.
 * 4. **It opens.** An encrypted key needs its passphrase; a wrong one is
 *    `CryptoError`, with no hint about which part of the key failed —
 *    the same answer as an unreadable one.
 * 5. **It advertises what Gossip can use.** The self-signature is rewritten
 *    with the full algorithm registry (`installFullPreferences`) while the
 *    key is decrypted, so a recipient of this key can be sent whatever the
 *    user picked rather than only openpgp.js's short default list — the
 *    same rewrite `generateIdentityKey` performs, through the same code.
 *
 * The returned key is armored **without a passphrase**: the passphrase
 * above only *reads* the user's existing key, and sealing the result at
 * rest is the key vault's job (SPEC.md §5.1), not a second passphrase
 * scheme layered into the import.
 */

import { readKey, decryptKey, type Key, type PrivateKey, type PublicKey } from "openpgp";

import { CryptoError, ParseError, canonicalizeAddress } from "@gossip/core";

import { installFullPreferences } from "./preferences.js";

/** Options for {@link importIdentityKey}. */
export interface ImportIdentityOptions {
  /** The user's own OpenPGP private key, ASCII-armored. */
  readonly armoredKey: string;
  /**
   * The account this identity is for. Canonicalized first (SPEC.md §4.1);
   * the key must already carry a user ID for exactly this mailbox.
   */
  readonly email: string;
  /** Passphrase, if the key is encrypted. A wrong one is `CryptoError`. */
  readonly passphrase?: string;
  /** Advertise AEAD (SEIPD v2) capabilities, as in `generateIdentityKey`. */
  readonly aead?: boolean;
}

/** An imported identity, armored and ready for the key vault. */
export interface ImportedIdentity {
  /** The canonical address this identity is bound to (SPEC.md §4.1). */
  readonly address: string;
  /** Primary key fingerprint (lowercase hex, as openpgp.js reports it). */
  readonly fingerprint: string;
  /** Primary key ID (lowercase hex). */
  readonly keyID: string;
  /** Armored public key — safe to publish or import into another client. */
  readonly publicKey: string;
  /**
   * Armored private key with full preferences installed and **no
   * passphrase** (see the module note): ready for the vault to seal.
   */
  readonly privateKey: string;
  /**
   * Armored revocation certificate **if the key already carries one**, else
   * `null` — an import cannot mint one (openpgp.js has no creation path for
   * an existing key), and the certificate a key was born with travels as a
   * separate artifact, not inside the private key block.
   */
  readonly revocationCertificate: string | null;
}

/**
 * Classify an openpgp.js key-parsing failure as `ParseError`.
 *
 * Keys are input like anything else: armor that will not read is a
 * malformed-input problem, never a crypto failure and never a bare `Error`.
 */
export function keyParseError(cause: unknown): ParseError {
  const detail = cause instanceof Error ? cause.message : String(cause);
  return new ParseError(`gossip/openpgp: the key could not be parsed: ${detail}`, {
    cause,
  });
}

/**
 * Parse an armored key and require it to be private.
 *
 * Shared by {@link importIdentityKey} and `crossCertify`: both need the
 * secret key, both must refuse a public block with the message that says
 * which one they were handed.
 *
 * @throws {ParseError} If the input is not a non-empty string, does not
 *   parse, or is a public key.
 */
export async function readPrivateArmoredKey(armoredKey: string): Promise<PrivateKey> {
  if (typeof armoredKey !== "string" || armoredKey.length === 0) {
    throw new ParseError("gossip/openpgp: the armored key must be a non-empty string");
  }
  let key: Key;
  try {
    key = await readKey({ armoredKey });
  } catch (cause) {
    throw keyParseError(cause);
  }
  if (!key.isPrivate()) {
    throw new ParseError(
      "gossip/openpgp: this is a public key; the private key is required here (SPEC.md §4)",
    );
  }
  return key;
}

/**
 * Parse an armored key and require it to be *public*.
 *
 * The mirror of {@link readPrivateArmoredKey} for a contact's key: a
 * private block pasted into the contact field is refused with a message
 * that says which one it is, so a user who grabs their own secret key by
 * mistake finds out here rather than at the moment it is needed.
 *
 * @throws {ParseError} If the input is not a non-empty string, does not
 *   parse, or is a private key.
 */
export async function readPublicArmoredKey(armoredKey: string): Promise<PublicKey> {
  if (typeof armoredKey !== "string" || armoredKey.length === 0) {
    throw new ParseError("gossip/openpgp: the armored key must be a non-empty string");
  }
  let key: Key;
  try {
    key = await readKey({ armoredKey });
  } catch (cause) {
    throw keyParseError(cause);
  }
  if (key.isPrivate()) {
    throw new ParseError(
      "gossip/openpgp: this is a private key; a contact import takes the public " +
        "block (SPEC.md §4.5)",
    );
  }
  return key.toPublic();
}

/**
 * Require the key to still be usable: not revoked, not expired, and able
 * to prove itself with a valid self-signature.
 *
 * Reads only public material, so it runs before any passphrase work in
 * either import. A failure *inside* these checks — a key so broken the
 * library cannot even answer — is `ParseError` like the rest of the input
 * problems, never a bare `Error`.
 *
 * @param key - the parsed key to check.
 * @param purpose - what the key is being imported as, article included
 *   ("an identity" or "a contact key"), so the refusal names the import
 *   it blocks.
 * @throws {ParseError} If the key is revoked, expired, has no valid
 *   self-signature, or cannot be checked at all.
 */
async function requireAliveKey(key: Key, purpose: string): Promise<void> {
  let revoked: boolean;
  let expiry: Date | number | null;
  try {
    revoked = await key.isRevoked();
    expiry = await key.getExpirationTime();
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new ParseError(
      `gossip/openpgp: the key could not be validated: ${detail}`,
      { cause },
    );
  }
  if (revoked) {
    throw new ParseError(
      `gossip/openpgp: the key is revoked and cannot be imported as ${purpose}`,
    );
  }
  if (expiry === null) {
    // openpgp.js returns null when no valid self-signature can be found —
    // the key cannot prove anything about itself, so it cannot be one.
    throw new ParseError("gossip/openpgp: the key has no valid self-signature");
  }
  if (expiry instanceof Date && expiry.getTime() <= Date.now()) {
    throw new ParseError(
      `gossip/openpgp: the key expired on ${expiry.toISOString()} and cannot be ` +
        `imported as ${purpose}`,
    );
  }
}

/**
 * Import the user's own PGP private key as their Gossip identity.
 *
 * @param options - the armored key, the account it is for, and whether it
 *   is passphrase-protected.
 * @returns the identity in armored form: canonical address, fingerprints,
 *   public and (preference-rewritten, unencrypted) private key.
 * @throws {ParseError} If the key does not parse, is public, is revoked or
 *   expired, is not bound to the canonical address, or the inputs are not
 *   strings.
 * @throws {CryptoError} If the key is encrypted and the passphrase is
 *   missing or wrong, or the preference rewrite fails.
 */
export async function importIdentityKey(
  options: ImportIdentityOptions,
): Promise<ImportedIdentity> {
  if (options === null || typeof options !== "object") {
    throw new ParseError("gossip/openpgp: importIdentityKey needs an options object");
  }
  if (typeof options.email !== "string") {
    throw new ParseError("gossip/openpgp: the address must be a string");
  }
  // The binding cannot be bypassed by an un-canonical spelling: whatever
  // the caller typed, the user ID the key must carry is the canonical
  // address (SPEC.md §4.1). An address that cannot be canonicalized fails
  // here, before the key is even read.
  const address = canonicalizeAddress(options.email);

  const parsed = await readPrivateArmoredKey(options.armoredKey);
  // A key that says "do not use me" cannot become an identity. Both checks
  // read only public material, so they run before any passphrase work.
  await requireAliveKey(parsed, "an identity");

  requireAddressBinding(parsed, address);

  let key: PrivateKey = parsed;
  if (!key.isDecrypted()) {
    if (options.passphrase === undefined) {
      throw new CryptoError(
        "gossip/openpgp: the key is encrypted; a passphrase is required to import it",
      );
    }
    try {
      key = await decryptKey({ privateKey: key, passphrase: options.passphrase });
    } catch {
      // Wrong passphrase and unusable key material get the same answer by
      // design: CryptoError, with no hint about which part failed.
      throw new CryptoError("gossip/openpgp: the passphrase does not decrypt this key");
    }
  }

  // The preference rewrite re-signs the self-signature, so it needs the
  // decrypted key — the state it is in right here — and must finish before
  // anything else hands the key onward.
  try {
    await installFullPreferences(key, { aead: options.aead === true });
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new CryptoError(
      `gossip/openpgp: could not install preferences on the imported key: ${detail}`,
      { cause },
    );
  }

  // openpgp.js only *extracts* a revocation certificate the key already
  // carries — it cannot mint one for an existing key, and a key exported
  // without its certificate (the common case: the certificate is a
  // separate artifact the user stores offline) has none to extract.
  // Absence is the normal answer here, not a failed import.
  let revocationCertificate: string | null;
  try {
    const certificate = await key.getRevocationCertificate();
    revocationCertificate = typeof certificate === "string" ? certificate : null;
  } catch {
    revocationCertificate = null;
  }

  return {
    address,
    fingerprint: key.getFingerprint(),
    keyID: key.getKeyID().toHex(),
    publicKey: key.toPublic().armor(),
    privateKey: key.armor(),
    revocationCertificate,
  };
}

/** Options for {@link importContactKey}. */
export interface ImportContactOptions {
  /** The contact's OpenPGP **public** key, ASCII-armored. */
  readonly armoredKey: string;
  /**
   * The contact's mailbox. Canonicalized first (SPEC.md §4.1); the key
   * must already carry a user ID for exactly this address, so the pin and
   * the key agree before anything is stored.
   */
  readonly email: string;
}

/** A contact's imported public key: the identity anchor (SPEC.md §4.5). */
export interface ImportedContactKey {
  /** The canonical address this key is pinned under (SPEC.md §4.1). */
  readonly address: string;
  /** Primary key fingerprint (lowercase hex, as openpgp.js reports it). */
  readonly fingerprint: string;
  /** Primary key ID (lowercase hex). */
  readonly keyID: string;
  /** OpenPGP algorithm name of the primary key (e.g. `ed25519Legacy`). */
  readonly algorithm: string;
  /** Armored public key — encrypt to it straight away, no conversion. */
  readonly publicKey: string;
}

/**
 * Import a contact's PGP public key as their identity anchor.
 *
 * The fourth row of the import table (SPEC.md §4.5): a contact who has
 * only a PGP key is the ordinary case in Gossip, so their key goes in
 * exactly as it arrived and is usable as a recipient immediately — no
 * conversion, no bundle required. What the import guarantees is that the
 * anchor *is* an anchor:
 *
 * - **Public only.** A private block is `ParseError` naming what it is —
 *   the mistake this catches is a user pasting their own secret key into
 *   a contact field.
 * - **Alive.** A revoked or expired key is refused, through the same
 *   check the identity import uses: mail encrypted to a dead key is
 *   mail nobody can read.
 * - **Bound to the address.** The pin is (canonical address, key), and
 *   the key must already carry that address — matched through the same
 *   canonicalization as §4.4, with the same "here is what it does carry"
 *   refusal. A key that does not claim the mailbox cannot be pinned to it.
 *
 * Verifying whether the contact cross-signed their Gossip bundle (§4.4) is
 * a separate, boolean question — `verifyCrossCertification` — because "not
 * cross-signed" is an answer, not an error.
 *
 * @param options - the armored public key and the address it is for.
 * @returns the anchor: canonical address, fingerprints, algorithm, and the
 *   armored public key, ready to encrypt to.
 * @throws {ParseError} If the input does not parse, is a private key, is
 *   revoked or expired, is not bound to the canonical address, or is not
 *   the right shape.
 */
export async function importContactKey(
  options: ImportContactOptions,
): Promise<ImportedContactKey> {
  if (options === null || typeof options !== "object") {
    throw new ParseError("gossip/openpgp: importContactKey needs an options object");
  }
  if (typeof options.email !== "string") {
    throw new ParseError("gossip/openpgp: the address must be a string");
  }
  // Same rule as the identity import: the binding is the canonical
  // address, whatever spelling the caller typed (SPEC.md §4.1).
  const address = canonicalizeAddress(options.email);

  const key = await readPublicArmoredKey(options.armoredKey);
  await requireAliveKey(key, "a contact key");
  requireAddressBinding(key, address);

  return {
    address,
    fingerprint: key.getFingerprint(),
    keyID: key.getKeyID().toHex(),
    algorithm: key.getAlgorithmInfo().algorithm,
    publicKey: key.armor(),
  };
}

/**
 * Require the key to already carry a user ID for the canonical address.
 *
 * Every email on the key is canonicalized the same way the caller's was, so
 * `John.Doe@gmail.com` on the key matches `johndoe@gmail.com` in the
 * request — and nothing else does.
 *
 * @throws {ParseError} If no user ID lands on the canonical address.
 */
function requireAddressBinding(key: Key, address: string): void {
  const carried = new Set<string>();
  for (const user of key.users) {
    const userID = user.userID;
    if (userID === null) continue;
    const email = userID.email;
    if (!email) continue;
    let canonical: string;
    try {
      canonical = canonicalizeAddress(email);
    } catch {
      // A user ID whose email is not a valid address cannot be the
      // binding — but it cannot veto the search either. The match below is
      // required, so skipping a broken candidate fails closed, never open.
      continue;
    }
    carried.add(canonical);
    if (canonical === address) return;
  }
  const list = [...carried];
  const summary =
    list.length === 0
      ? "no email address at all"
      : `${list.slice(0, 3).join(", ")}${list.length > 3 ? ", …" : ""}`;
  throw new ParseError(
    `gossip/openpgp: this key is not bound to ${address}; it carries ${summary} ` +
      "(SPEC.md §4.1)",
  );
}
