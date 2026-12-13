import { encryptKey, generateKey } from "openpgp";

import { canonicalizeAddress } from "@gossip/core";

import {
  DEFAULT_KEY_ALGORITHM,
  type KeyAlgorithm,
} from "./algorithms.js";
import { installFullPreferences } from "./preferences.js";

/** Options for {@link generateIdentityKey}. */
export interface GenerateKeyOptions {
  /** Primary user ID name, e.g. `"Ada"`. */
  name: string;
  /**
   * Primary user ID email, e.g. `"ada@example.com"`.
   *
   * Validated and canonicalized (SPEC.md §4.1): the user ID written into
   * the key carries the *canonical* address, so every spelling of one
   * mailbox produces the same binding and a contact's pin cannot miss it.
   */
  email: string;
  /**
   * Key algorithm. Defaults to {@link DEFAULT_KEY_ALGORITHM}
   * (`curve25519Legacy`), the one every OpenPGP implementation reads.
   */
  algorithm?: KeyAlgorithm;
  /**
   * Optional passphrase. Applied *after* the preferences are installed, so an
   * encrypted key is never handed to the re-signer without its secret.
   */
  passphrase?: string;
  /** Advertise AEAD (SEIPD v2) capabilities. Off by default for gpg interop. */
  aead?: boolean;
  /** Comment appended to the user ID. Defaults to `"Gossip"`. */
  comment?: string;
}

/** A generated identity, in both object and armored form. */
export interface GossipKeyPair {
  /** The algorithm actually used. */
  readonly algorithm: KeyAlgorithm;
  /**
   * The canonical address this identity is bound to (SPEC.md §4.1).
   *
   * This — not the spelling the caller typed — is the binding input for
   * pins, commitments, and `addressBytes`.
   */
  readonly address: string;
  /** Primary key fingerprint (lowercase hex, as openpgp.js reports it). */
  readonly fingerprint: string;
  /** Primary key ID (lowercase hex). */
  readonly keyID: string;
  /** Armored public key — safe to publish or import into another client. */
  readonly publicKey: string;
  /** Armored private key — encrypted when a passphrase was supplied. */
  readonly privateKey: string;
  /** Armored revocation certificate, to be stored offline. */
  readonly revocationCertificate: string;
}

function keySpec(
  algorithm: KeyAlgorithm,
):
  | { type: "ecc"; curve: "curve25519Legacy" | "nistP256" | "nistP384" | "nistP521" | "brainpoolP256r1" }
  | { type: "curve25519" }
  | { type: "curve448" }
  | { type: "rsa"; rsaBits: 2048 | 4096 } {
  switch (algorithm) {
    case "curve25519Legacy":
      return { type: "ecc", curve: "curve25519Legacy" };
    case "nistP256":
      return { type: "ecc", curve: "nistP256" };
    case "nistP384":
      return { type: "ecc", curve: "nistP384" };
    case "nistP521":
      return { type: "ecc", curve: "nistP521" };
    case "brainpoolP256r1":
      return { type: "ecc", curve: "brainpoolP256r1" };
    case "rsa2048":
      return { type: "rsa", rsaBits: 2048 };
    case "rsa4096":
      return { type: "rsa", rsaBits: 4096 };
    case "curve25519":
      return { type: "curve25519" };
    case "curve448":
      return { type: "curve448" };
    default: {
      const exhaustive: never = algorithm;
      throw new RangeError(`unknown key algorithm ${String(exhaustive)}`);
    }
  }
}

/**
 * Generate a Gossip identity key.
 *
 * Three things happen that a plain `generateKey()` does not do: the address
 * is canonicalized and is what the user ID is built from, so the identity is
 * bound to the canonical mailbox rather than to a spelling (SPEC.md §4.1);
 * the self-signature advertises the full algorithm registry
 * ({@link installFullPreferences}), so a recipient of this key can be sent
 * whatever the user picked rather than only the library's short default list;
 * and the key type defaults to the interoperable `curve25519Legacy` so gpg
 * and Thunderbird can read it.
 *
 * @param options - identity and algorithm choices.
 * @returns the key pair in both object and armored form.
 * @throws {ParseError} If the address cannot be canonicalized.
 */
export async function generateIdentityKey(
  options: GenerateKeyOptions,
): Promise<GossipKeyPair> {
  const algorithm = options.algorithm ?? DEFAULT_KEY_ALGORITHM;
  const comment = options.comment ?? "Gossip";
  // The binding cannot be bypassed by an un-canonical spelling: whatever
  // the caller typed, the user ID a contact pins is the canonical address
  // (SPEC.md §4.1). An address that cannot be canonicalized fails here,
  // before a key exists.
  const address = canonicalizeAddress(options.email);
  const keyPair = await generateKey({
    userIDs: [{ name: options.name, email: address, comment }],
    format: "object",
    ...keySpec(algorithm),
  });

  // Preferences must be installed while the secret key is still decrypted;
  // only afterwards is it sealed under a passphrase.
  await installFullPreferences(keyPair.privateKey, {
    aead: options.aead === true,
  });

  const privateKey = options.passphrase
    ? await encryptKey({
        privateKey: keyPair.privateKey,
        passphrase: options.passphrase,
      })
    : keyPair.privateKey;

  return {
    algorithm,
    address,
    fingerprint: keyPair.publicKey.getFingerprint(),
    keyID: keyPair.publicKey.getKeyID().toHex(),
    publicKey: keyPair.publicKey.armor(),
    privateKey: privateKey.armor(),
    revocationCertificate: keyPair.revocationCertificate,
  };
}
