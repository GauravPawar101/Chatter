/**
 * Key generation: algorithm coverage, the advertised-preference rewrite, and
 * passphrase sealing.
 *
 * The preference rewrite is the load-bearing part. Gossip promises the user
 * gets to pick the algorithm, and in OpenPGP that pick is only honoured if
 * the *recipient* published a preference list containing it — so a key that
 * advertises openpgp.js's short default list would quietly forbid Twofish,
 * AES-192, or CAST5 for anyone sending to it.
 */

import { describe, expect, it } from "vitest";

import {
  decryptKey,
  enums,
  readPrivateKey,
} from "openpgp";

import {
  COMPRESSION_ALGORITHMS,
  HASH_ALGORITHMS,
  KEY_ALGORITHMS,
  ParseError,
  SYMMETRIC_ALGORITHMS,
  advertisedFeatures,
  compressionId,
  decrypt,
  encrypt,
  generateIdentityKey,
  hashId,
  symmetricId,
} from "../src/index";
import { newParty, party, partyNamed, readPublic } from "./helpers";

describe("generateIdentityKey", () => {
  it("defaults to the gpg-interoperable curve25519Legacy key", async () => {
    const { keys } = await newParty({ name: "Default", email: "default@example.com" });

    expect(keys.algorithm).toBe("curve25519Legacy");
    expect(keys.fingerprint).toMatch(/^[0-9a-f]{40}$/);
    expect(keys.keyID).toMatch(/^[0-9a-f]{16}$/);
    expect(keys.publicKey).toContain("-----BEGIN PGP PUBLIC KEY BLOCK-----");
    expect(keys.privateKey).toContain("-----BEGIN PGP PRIVATE KEY BLOCK-----");
    expect(keys.revocationCertificate.length).toBeGreaterThan(0);
  });

  it("advertises every symmetric cipher, hash, and compression algorithm", async () => {
    const { keys, privateKey } = await partyNamed("prefs");

    // Re-read from the wire: the assertion must hold for what a recipient
    // actually receives, not for the in-memory object we just mutated.
    const parsed = await readPrivateKey({ armoredKey: keys.privateKey });
    const user = parsed.users[0];
    expect(user).toBeDefined();
    const selfCert = user?.selfCertifications[0];
    expect(selfCert).toBeDefined();

    expect(selfCert?.preferredSymmetricAlgorithms).toEqual(
      SYMMETRIC_ALGORITHMS.map(symmetricId),
    );
    expect(selfCert?.preferredHashAlgorithms).toEqual(
      HASH_ALGORITHMS.map(hashId),
    );
    expect(selfCert?.preferredCompressionAlgorithms).toEqual(
      COMPRESSION_ALGORITHMS.map(compressionId),
    );

    // ...and the rewritten signature is still a valid self-signature.
    await expect(parsed.verifyPrimaryKey()).resolves.toBeUndefined();
    expect(privateKey.users[0]?.selfCertifications[0]?.preferredSymmetricAlgorithms).toHaveLength(
      SYMMETRIC_ALGORITHMS.length,
    );
  });

  it("generates a usable key for every supported algorithm", async () => {
    for (const algorithm of KEY_ALGORITHMS) {
      const { keys } = await newParty({
        name: `Algo ${algorithm}`,
        email: `${algorithm}@example.com`,
        algorithm,
      });
      const recipient = await party(keys);
      const armored = await encrypt({
        plaintext: `hello from ${algorithm}`,
        recipients: recipient.publicKey,
      });
      const result = await decrypt({ armored, privateKey: recipient.privateKey });
      expect(result.text).toBe(`hello from ${algorithm}`);
    }
  }, 120_000);

  it("seals the private key under a passphrase", async () => {
    const { keys } = await newParty({
      name: "Sealed",
      email: "sealed@example.com",
      passphrase: "correct horse battery staple",
    });

    const locked = await readPrivateKey({ armoredKey: keys.privateKey });
    expect(locked.isDecrypted()).toBe(false);

    const unlocked = await decryptKey({
      privateKey: locked,
      passphrase: "correct horse battery staple",
    });
    expect(unlocked.isDecrypted()).toBe(true);

    await expect(
      decryptKey({ privateKey: locked, passphrase: "wrong" }),
    ).rejects.toThrow();
  });

  it("leaves the private key usable without a passphrase by default", async () => {
    const { keys } = await newParty({ name: "Open", email: "open@example.com" });
    const parsed = await readPrivateKey({ armoredKey: keys.privateKey });
    expect(parsed.isDecrypted()).toBe(true);
    // Private keys stay private and stay usable: destruction is a separate,
    // explicit choice (issue #11), never a side effect of key generation.
    expect(parsed.toPublic().armor()).toBe(
      (await readPublic(keys.publicKey)).armor(),
    );
  });

  it("advertises AEAD only when asked, and never by default", async () => {
    const plain = await newParty({ name: "Plain", email: "plain@example.com" });
    const aead = await newParty({
      name: "Aead",
      email: "aead@example.com",
      aead: true,
    });

    const plainCert = plain.privateKey.users[0]?.selfCertifications[0];
    const aeadCert = aead.privateKey.users[0]?.selfCertifications[0];

    expect(Array.from(plainCert?.features ?? [])).toEqual([
      advertisedFeatures(false),
    ]);
    expect(Array.from(aeadCert?.features ?? [])).toEqual([
      advertisedFeatures(true),
    ]);
    expect(plainCert?.preferredAEADAlgorithms).toBeNull();
    expect(aeadCert?.preferredAEADAlgorithms).toEqual([
      enums.aead.ocb,
      enums.aead.gcm,
      enums.aead.eax,
    ]);
  });
});

describe("address binding (SPEC.md §4.1)", () => {
  it("writes the canonical address into the key, whatever spelling was given", async () => {
    const generated = await generateIdentityKey({
      name: "John",
      email: "John.Doe+news@GoogleMail.com",
    });
    expect(generated.address).toBe("johndoe@gmail.com");

    // Re-read from the wire: what a contact pins is the user ID inside the
    // armored key, not the string the caller passed in or an in-memory
    // object we could have mutated.
    const parsed = await readPublic(generated.publicKey);
    expect(parsed.users[0]?.userID?.email).toBe("johndoe@gmail.com");
  });

  it("leaves a non-Gmail address exactly as typed", async () => {
    // Workspace and every other provider treat dots as significant; the
    // binding must not silently merge mailboxes there.
    const generated = await generateIdentityKey({
      name: "Ada",
      email: "first.last@example.com",
    });
    expect(generated.address).toBe("first.last@example.com");
    const parsed = await readPublic(generated.publicKey);
    expect(parsed.users[0]?.userID?.email).toBe("first.last@example.com");
  });

  it("gives every spelling of one mailbox the same binding", async () => {
    const spellings = [
      "johndoe@gmail.com",
      "John.Doe@gmail.com",
      "john.doe+newsletter@GMAIL.COM",
      "johndoe@googlemail.com",
    ];
    const addresses: string[] = [];
    for (const email of spellings) {
      const generated = await generateIdentityKey({ name: "Same", email });
      addresses.push(generated.address);
    }
    expect(new Set(addresses).size).toBe(1);
    expect(addresses[0]).toBe("johndoe@gmail.com");
  });

  it("refuses an address it cannot bind, before a key exists", async () => {
    for (const email of [
      "not an address",
      "johndoe",
      "@gmail.com",
      "a@b@gmail.com",
      "jöhn@gmail.com",
    ]) {
      await expect(
        generateIdentityKey({ name: "Bad", email }),
      ).rejects.toBeInstanceOf(ParseError);
    }
  });
});
