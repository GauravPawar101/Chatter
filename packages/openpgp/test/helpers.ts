/**
 * Shared fixtures for the `@gossip/openpgp` tests.
 *
 * Key generation is the expensive part of this suite, so each file gets one
 * lazily-built default identity and reuses it; tests that need a second party
 * build their own.
 */

import { readKey, readPrivateKey, type PrivateKey, type PublicKey } from "openpgp";

import { crc24Bytes, base64Decode, base64Encode } from "@gossip/core";

import { generateIdentityKey, type GossipKeyPair, type KeyAlgorithm } from "../src/index";

/**
 * Read an armored key as a *public* key.
 *
 * openpgp.js's `readKey` returns the base `Key` type because it cannot know
 * which kind of block it was handed; narrowing it here keeps every call site
 * downstream honest about what it is encrypting to.
 */
export async function readPublic(armored: string): Promise<PublicKey> {
  const key = await readKey({ armoredKey: armored });
  return key.isPrivate() ? key.toPublic() : (key as PublicKey);
}

/** A parsed key pair, ready for the openpgp.js message API. */
export interface Party {
  readonly keys: GossipKeyPair;
  readonly privateKey: PrivateKey;
  readonly publicKey: PublicKey;
}

/** Build a party from an armored key pair. */
export async function party(keys: GossipKeyPair): Promise<Party> {
  return {
    keys,
    privateKey: await readPrivateKey({ armoredKey: keys.privateKey }),
    publicKey: await readPublic(keys.publicKey),
  };
}

/** Generate a fresh identity with the given options. */
export async function newParty(
  options: { name?: string; email?: string; algorithm?: KeyAlgorithm; passphrase?: string; aead?: boolean } = {},
): Promise<Party> {
  const name = options.name ?? "Test";
  const email = options.email ?? `${name.toLowerCase().replace(/[^a-z0-9]+/g, "")}@example.com`;
  return party(
    await generateIdentityKey({
      name,
      email,
      ...(options.algorithm !== undefined ? { algorithm: options.algorithm } : {}),
      ...(options.passphrase !== undefined ? { passphrase: options.passphrase } : {}),
      ...(options.aead !== undefined ? { aead: options.aead } : {}),
    }),
  );
}

const defaultCache = new Map<string, Promise<Party>>();

/**
 * A memoized identity, keyed by label — `"alice"` and `"bob"` in one test
 * file are two different people, and the same person across `it` blocks is
 * the same key.
 */
export function partyNamed(label: string): Promise<Party> {
  let existing = defaultCache.get(label);
  if (existing === undefined) {
    existing = newParty({ name: label, email: `${label}@example.com` });
    defaultCache.set(label, existing);
  }
  return existing;
}

/**
 * Flip one bit of an armored message's body **and repair the armor CRC-24**.
 *
 * Leaving the checksum broken only proves that a corruption check catches
 * corruption. Repairing it forces the failure down into the layer that
 * matters — the MDC or the AEAD tag — which is what the tamper tests are
 * actually about.
 */
export function tamper(armored: string, byteIndex: number): string {
  const lines = armored.split("\n");
  const begin = lines.findIndex((line) => line.startsWith("-----BEGIN"));
  const end = lines.findIndex((line) => line.startsWith("-----END"));
  const blank = lines.findIndex((line, i) => i > begin && line === "");
  const crc = lines.findIndex((line, i) => i > blank && line.startsWith("="));
  if (begin < 0 || end < 0 || blank < 0 || crc < 0) {
    throw new Error("tamper(): not an armored OpenPGP block");
  }

  const bytes = base64Decode(lines.slice(blank + 1, crc).join(""));
  const target = ((byteIndex % bytes.length) + bytes.length) % bytes.length;
  bytes[target] = (bytes[target] ?? 0) ^ 0x01;

  return [
    ...lines.slice(0, blank + 1),
    ...base64Encode(bytes, 64).split("\n"),
    `=${base64Encode(crc24Bytes(bytes), 64)}`,
    ...lines.slice(crc + 1),
  ].join("\n");
}

/** Decode the body of an armored block, for structural assertions. */
export function armorBody(armored: string): Uint8Array {
  const lines = armored.split("\n");
  const begin = lines.findIndex((line) => line.startsWith("-----BEGIN"));
  const blank = lines.findIndex((line, i) => i > begin && line === "");
  const crc = lines.findIndex((line, i) => i > blank && line.startsWith("="));
  return base64Decode(lines.slice(blank + 1, crc).join(""));
}
