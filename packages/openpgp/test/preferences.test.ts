/**
 * The preference rewrite — Gossip's own code, tested as Gossip's own code.
 *
 * `installFullPreferences` reaches into a third-party library's object model,
 * mutates a signature, and re-signs it in place. That is the single most
 * fragile thing in this package: mutate without re-signing and the key fails
 * its own verification; re-sign with the wrong data and every client that
 * reads the key rejects it; touch the wrong packet and the key silently stops
 * working as an identity.
 *
 * So these tests are about *restraint*. The library's ability to produce a
 * valid signature is openpgp.js's business and is covered by its own suite;
 * what is Gossip's business is changing exactly the fields it claims to change
 * and nothing else — and proving that by comparing packet bytes before and
 * after.
 */

import { describe, expect, it } from "vitest";

import { enums, generateKey, readPrivateKey, type PrivateKey } from "openpgp";

import {
  COMPRESSION_ALGORITHMS,
  HASH_ALGORITHMS,
  SYMMETRIC_ALGORITHMS,
  advertisedFeatures,
  compressionId,
  hashId,
  installFullPreferences,
  symmetricId,
} from "../src/index";

/**
 * A key straight from openpgp.js, with the library's own short default
 * preference list — i.e. the state a rewrite is supposed to fix.
 */
async function unrewrittenKey(): Promise<PrivateKey> {
  const generated = await generateKey({
    userIDs: [{ name: "Prefs", email: "prefs@example.com" }],
    format: "object",
    type: "ecc",
    curve: "curve25519Legacy",
  });
  return generated.privateKey;
}

describe("installFullPreferences", () => {
  it("changes the self-signature and nothing else", async () => {
    const key = await unrewrittenKey();
    const user = key.users[0];
    const cert = user?.selfCertifications[0];
    const subkey = key.subkeys[0];
    expect(user).toBeDefined();
    expect(cert).toBeDefined();
    expect(subkey).toBeDefined();
    expect(subkey?.bindingSignatures[0]).toBeDefined();

    const before = {
      // Secret key material, identity, and the subkey binding must be
      // byte-identical afterwards: none of them are what this function is
      // for, and a difference here would mean the rewrite reached further
      // than the preferences it advertises.
      secretKey: key.keyPacket.write(),
      userID: user?.userID?.write(),
      subkeyPacket: subkey?.keyPacket.write(),
      subkeyBinding: subkey?.bindingSignatures[0]?.write(),
      // Capabilities and lifetime ride in the same signature we rewrite, so
      // they are the easy things to lose by accident.
      keyFlags: Array.from(cert?.keyFlags ?? []),
      expiration: cert?.keyExpirationTime,
      created: cert?.created?.getTime(),
      otherCertifications: user?.otherCertifications.length ?? 0,
      packetCount: key.toPacketList().length,
    };

    await installFullPreferences(key);

    expect(key.keyPacket.write()).toEqual(before.secretKey);
    expect(user?.userID?.write()).toEqual(before.userID);
    expect(subkey?.keyPacket.write()).toEqual(before.subkeyPacket);
    expect(subkey?.bindingSignatures[0]?.write()).toEqual(before.subkeyBinding);
    expect(Array.from(cert?.keyFlags ?? [])).toEqual(before.keyFlags);
    expect(cert?.keyExpirationTime).toBe(before.expiration);
    expect(cert?.created?.getTime()).toBe(before.created);
    expect(user?.otherCertifications.length ?? 0).toBe(
      before.otherCertifications,
    );
    expect(key.toPacketList().length).toBe(before.packetCount);
  });

  it("leaves a self-signature that still verifies", async () => {
    const key = await unrewrittenKey();
    await installFullPreferences(key);
    // `verifyPrimaryKey` re-checks the signature over the rewritten fields.
    // A rewrite that signs the wrong bytes fails here, which is the whole
    // reason the re-sign exists rather than an in-place field mutation.
    await expect(key.verifyPrimaryKey()).resolves.toBeUndefined();
  });

  it("advertises the full registry after re-reading from the wire", async () => {
    const key = await unrewrittenKey();
    await installFullPreferences(key);

    // Re-serialize and re-parse: the assertion has to hold for what a
    // recipient's client actually decodes, not for the object we mutated.
    const reparsed = await readPrivateKey({ armoredKey: key.armor() });
    const cert = reparsed.users[0]?.selfCertifications[0];

    expect(cert?.preferredSymmetricAlgorithms).toEqual(
      SYMMETRIC_ALGORITHMS.map(symmetricId),
    );
    expect(cert?.preferredHashAlgorithms).toEqual(HASH_ALGORITHMS.map(hashId));
    expect(cert?.preferredCompressionAlgorithms).toEqual(
      COMPRESSION_ALGORITHMS.map(compressionId),
    );
  });

  it("is safe to run twice on the same key", async () => {
    // Plausible in production: an imported key gets upgraded on read and
    // again on save. The salt notation the library left in the signature
    // must not make the second pass throw, and the key must still verify.
    const key = await unrewrittenKey();
    await installFullPreferences(key);
    await expect(installFullPreferences(key)).resolves.toBeUndefined();
    await expect(key.verifyPrimaryKey()).resolves.toBeUndefined();
  });

  it("adds and removes the AEAD feature bit without touching the rest", async () => {
    const key = await unrewrittenKey();
    const cert = key.users[0]?.selfCertifications[0];
    const flagsBefore = Array.from(cert?.keyFlags ?? []);

    await installFullPreferences(key, { aead: true });
    expect(Array.from(cert?.features ?? [])).toEqual([
      advertisedFeatures(true),
    ]);
    expect(cert?.preferredAEADAlgorithms).toEqual([
      enums.aead.ocb,
      enums.aead.gcm,
      enums.aead.eax,
    ]);
    expect(Array.from(cert?.keyFlags ?? [])).toEqual(flagsBefore);

    // Turning it back off has to clear the bit, not just skip setting it —
    // a stale SEIPD v2 bit would license AEAD output from a later session
    // that never asked for it.
    await installFullPreferences(key, { aead: false });
    expect(Array.from(cert?.features ?? [])).toEqual([
      advertisedFeatures(false),
    ]);
    expect(cert?.preferredAEADAlgorithms).toBeNull();
    await expect(key.verifyPrimaryKey()).resolves.toBeUndefined();
  });

  it("keeps the MDC bit set either way, since v1 packets require it", async () => {
    const key = await unrewrittenKey();
    for (const aead of [false, true]) {
      await installFullPreferences(key, { aead });
      const features = key.users[0]?.selfCertifications[0]?.features ?? [];
      expect((features[0] ?? 0) & advertisedFeatures(false)).toBe(
        advertisedFeatures(false),
      );
    }
  });
});
