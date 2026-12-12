import {
  config,
  type PartialConfig,
  type PrivateKey,
  type SignaturePacket,
  type UserIDPacket,
} from "openpgp";

import {
  AEAD_ALGORITHMS,
  COMPRESSION_ALGORITHMS,
  HASH_ALGORITHMS,
  SYMMETRIC_ALGORITHMS,
  aeadId,
  compressionId,
  hashId,
  symmetricId,
} from "./algorithms.js";

// `writeForHash` and the secret-packet parameter of `SignaturePacket.sign` are
// public in the implementation but not in the published .d.ts; so is the fifth
// argument of `sign`, the config object without which the call throws. All
// three are reached through the narrowest possible casts so a future
// openpgp.js bump that changes them fails typecheck rather than silently
// rewriting the wrong bytes.
type SecretKeyPacketArg = Parameters<SignaturePacket["sign"]>[0];
type SignWithConfig = (
  key: SecretKeyPacketArg,
  data: { key: unknown; userID?: unknown },
  date?: Date,
  detached?: boolean,
  config?: PartialConfig,
) => Promise<void>;

/** MDC (modification-detection code) — required by RFC 4880 for v1 packets. */
const FEATURE_MDC = 0x01;
/** SEIPD v2 / AEAD — required before a sender may emit AEAD ciphertext. */
const FEATURE_SEIPD_V2 = 0x02;

/**
 * Configuration for the re-sign.
 *
 * Key generation already stamped a random salt notation into the
 * self-signature, and `SignaturePacket.sign` refuses to see one twice — but
 * the existing notation is preserved and simply re-hashed alongside the new
 * preferences, which is exactly what a re-sign should do. So the
 * "add a salt if there isn't one" behaviour is switched off, and everything
 * else stays at the library default.
 */
const resignConfig: PartialConfig = {
  ...config,
  nonDeterministicSignaturesViaNotation: false,
};

/**
 * Rewrite a self-signature's algorithm preferences so the key advertises every
 * algorithm Gossip can encrypt, decrypt, sign and verify with, then re-sign it.
 *
 * Gossip's promise is that the user chooses the algorithm, and a choice is only
 * real if the *recipients'* published preferences permit it — that is how
 * OpenPGP negotiates, and Gossip does not bypass it. A freshly generated key
 * from openpgp.js advertises a short list (`[aes256, aes128]` for ciphers),
 * which would silently forbid `twofish`, `aes192`, or `cast5` for anyone
 * encrypting to it. Installing the full list means a Gossip recipient never
 * forces a downgrade, while foreign keys are still honoured exactly as they
 * published themselves.
 *
 * The re-sign is done here rather than through `key.signAllUsers()` because
 * that API creates *additional* certifications; we need the existing
 * self-signature to carry the new preferences, keeping the key otherwise
 * byte-identical to what a plain `generateKey()` produced.
 *
 * @param key - a decrypted private key whose self-certifications are rewritten
 *   in place (the key object is mutated).
 * @param options - `aead` also advertises the SEIPD v2 feature bit and AEAD
 *   cipher suites, which is what makes AEAD ciphertext legal to produce.
 */
export async function installFullPreferences(
  key: PrivateKey,
  options: { aead?: boolean } = {},
): Promise<void> {
  for (const user of key.users) {
    const userID: UserIDPacket | null = user.userID;
    if (userID === null) continue;
    for (const selfCert of user.selfCertifications) {
      selfCert.preferredSymmetricAlgorithms = SYMMETRIC_ALGORITHMS.map(
        symmetricId,
      );
      selfCert.preferredHashAlgorithms = HASH_ALGORITHMS.map(hashId);
      selfCert.preferredCompressionAlgorithms = COMPRESSION_ALGORITHMS.map(
        compressionId,
      );

      const features = new Uint8Array(selfCert.features ?? []);
      features[0] = (features[0] ?? 0) | FEATURE_MDC;
      if (options.aead) {
        features[0] |= FEATURE_SEIPD_V2;
        selfCert.preferredAEADAlgorithms = AEAD_ALGORITHMS.map(aeadId);
      } else {
        features[0] &= ~FEATURE_SEIPD_V2;
        selfCert.preferredAEADAlgorithms = null;
      }
      selfCert.features = features;

      const created = selfCert.created ?? key.getCreationTime();
      const signWithConfig = selfCert.sign.bind(
        selfCert,
      ) as unknown as SignWithConfig;
      await signWithConfig(
        key.keyPacket as unknown as SecretKeyPacketArg,
        { key: key.keyPacket, userID },
        created,
        false,
        resignConfig,
      );
    }
  }
}

/** Features bitset a Gossip key should advertise, for tests and diagnostics. */
export function advertisedFeatures(aead: boolean): number {
  return aead ? FEATURE_MDC | FEATURE_SEIPD_V2 : FEATURE_MDC;
}
