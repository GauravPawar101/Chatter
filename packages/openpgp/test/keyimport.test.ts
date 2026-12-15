/**
 * Importing the user's own PGP private key, and cross-certifying the Gossip
 * identity bundle with it (SPEC.md §4.4; import table row 3).
 *
 * The import is checked as a *security* path, not a parser: it must refuse
 * the wrong address, a public block, a revoked or expired key, and a key it
 * cannot open — each with the error type the contract promises — and the key
 * it does accept must work afterwards on the wire (encrypt/decrypt) with its
 * preferences intact on the re-read object, not the one it just mutated.
 *
 * The cross-certification is checked as a *claim*: true only for the exact
 * statement, signed by the exact key, carrying the cross-certification
 * notation. Every neighbouring answer — another bundle, another address,
 * another key, a tampered signature, the same bytes signed without the
 * notation — must be `false`, and malformed input must still be typed.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  createMessage,
  generateKey,
  readPrivateKey,
  revokeKey,
  sign as openpgpSign,
} from "openpgp";

import {
  CryptoError,
  ParseError,
  VerificationError,
  generateIdentity,
  toHex,
} from "@gossip/core";

import {
  COMPRESSION_ALGORITHMS,
  CROSS_CERT_CONTEXT,
  HASH_ALGORITHMS,
  SYMMETRIC_ALGORITHMS,
  advertisedFeatures,
  compressionId,
  crossCertify,
  decrypt,
  encrypt,
  generateIdentityKey,
  hashId,
  identityStatement,
  importIdentityKey,
  symmetricId,
  verifyCrossCertification,
} from "../src/index";
import { armorBody, newParty, partyNamed, readPublic, tamper } from "./helpers";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

describe("importIdentityKey", () => {
  it("binds the key to the canonical address, whatever spelling is typed", async () => {
    // The key was *generated* from a tagged, dotted Gmail address, so its
    // user ID already carries the canonical form (SPEC.md §4.1)…
    const generated = await generateIdentityKey({
      name: "Ada",
      email: "john.doe+tag@gmail.com",
    });
    expect(generated.address).toBe("johndoe@gmail.com");

    // …and the import matches on canonical form, not on the spelling.
    const imported = await importIdentityKey({
      armoredKey: generated.privateKey,
      email: "John.Doe@Gmail.com",
    });

    expect(imported.address).toBe("johndoe@gmail.com");
    expect(imported.fingerprint).toBe(generated.fingerprint);
    expect(imported.keyID).toBe(generated.keyID);
    expect(imported.publicKey).toContain("-----BEGIN PGP PUBLIC KEY BLOCK-----");
    expect(imported.privateKey).toContain("-----BEGIN PGP PRIVATE KEY BLOCK-----");
    // generateKey's revocation certificate is a separate artifact and is
    // not embedded in the private key, so an import of the same key has
    // none to extract: null is the documented answer (SPEC.md §4.4).
    expect(imported.revocationCertificate).toBeNull();
  });

  it("produces a working identity: wire round trip, preferences on re-read", async () => {
    const generated = await generateIdentityKey({
      name: "Wire",
      email: "wire@example.com",
    });
    const imported = await importIdentityKey({
      armoredKey: generated.privateKey,
      email: "wire@example.com",
    });

    // On the wire: mail written to the imported key opens with it.
    const armored = await encrypt({
      plaintext: "hello, imported identity",
      recipients: await readPublic(imported.publicKey),
    });
    const opened = await decrypt({
      armored,
      privateKey: await readPrivateKey({ armoredKey: imported.privateKey }),
    });
    expect(opened.text).toBe("hello, imported identity");

    // Re-read from the armor: the preference rewrite must hold on the
    // object a recipient actually receives, not on the one we just
    // imported — and the rewritten self-signature must still be valid.
    const parsed = await readPrivateKey({ armoredKey: imported.privateKey });
    const selfCert = parsed.users[0]?.selfCertifications[0];
    expect(selfCert).toBeDefined();
    expect(selfCert?.preferredSymmetricAlgorithms).toEqual(
      SYMMETRIC_ALGORITHMS.map(symmetricId),
    );
    expect(selfCert?.preferredHashAlgorithms).toEqual(HASH_ALGORITHMS.map(hashId));
    expect(selfCert?.preferredCompressionAlgorithms).toEqual(
      COMPRESSION_ALGORITHMS.map(compressionId),
    );
    expect(selfCert?.features?.[0]).toBe(advertisedFeatures(false));
    await expect(parsed.verifyPrimaryKey()).resolves.toBeUndefined();

    // The output is unencrypted: the passphrase reads the user's key, the
    // vault seals the result (SPEC.md §5.1).
    expect(parsed.isDecrypted()).toBe(true);
  });

  it("refuses a key that is not bound to the requested address", async () => {
    const { keys } = await partyNamed("import-mismatch");
    const attempt = importIdentityKey({
      armoredKey: keys.privateKey,
      email: "someone-else@example.com",
    });
    await expect(attempt).rejects.toThrow(ParseError);
    await expect(
      importIdentityKey({
        armoredKey: keys.privateKey,
        email: "someone-else@example.com",
      }),
    ).rejects.toThrow(/not bound to someone-else@example\.com/);
    // The message says what the key *does* carry, so the user can see which
    // account it belongs to.
    await expect(
      importIdentityKey({
        armoredKey: keys.privateKey,
        email: "someone-else@example.com",
      }),
    ).rejects.toThrow(/import-mismatch@example\.com/);
  });

  it("refuses a public key with a message that says which block it is", async () => {
    const { keys } = await partyNamed("import-public");
    await expect(
      importIdentityKey({
        armoredKey: keys.publicKey,
        email: "import-public@example.com",
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      importIdentityKey({
        armoredKey: keys.publicKey,
        email: "import-public@example.com",
      }),
    ).rejects.toThrow(/public key/);
  });

  it("refuses malformed armor and inputs that are not strings", async () => {
    await expect(
      importIdentityKey({ armoredKey: "this is not a key", email: "a@b.c" }),
    ).rejects.toThrow(ParseError);
    await expect(
      importIdentityKey({ armoredKey: "", email: "a@b.c" }),
    ).rejects.toThrow(ParseError);
    await expect(
      importIdentityKey({ armoredKey: 42 as never, email: "a@b.c" }),
    ).rejects.toThrow(ParseError);
    await expect(
      importIdentityKey({ armoredKey: "x", email: 42 as never }),
    ).rejects.toThrow(ParseError);
    await expect(importIdentityKey(null as never)).rejects.toThrow(ParseError);
  });

  it("opens an encrypted key only with its passphrase, and never re-seals it", async () => {
    const sealed = await newParty({
      name: "Sealed",
      email: "sealed@example.com",
      passphrase: "correct horse battery staple",
    });

    // Missing passphrase and wrong passphrase are both CryptoError: the
    // answer to "what is the passphrase" is the same either way.
    const missing = importIdentityKey({
      armoredKey: sealed.keys.privateKey,
      email: "sealed@example.com",
    });
    await expect(missing).rejects.toThrow(CryptoError);
    await expect(
      importIdentityKey({
        armoredKey: sealed.keys.privateKey,
        email: "sealed@example.com",
      }),
    ).rejects.toThrow(/passphrase is required/);

    const wrong = importIdentityKey({
      armoredKey: sealed.keys.privateKey,
      email: "sealed@example.com",
      passphrase: "wrong",
    });
    await expect(wrong).rejects.toThrow(CryptoError);
    await expect(
      importIdentityKey({
        armoredKey: sealed.keys.privateKey,
        email: "sealed@example.com",
        passphrase: "wrong",
      }),
    ).rejects.toThrow(/does not decrypt/);

    // The right passphrase imports it — and the output is not re-encrypted:
    // the vault (SPEC.md §5.1) seals at rest, this layer does not.
    const imported = await importIdentityKey({
      armoredKey: sealed.keys.privateKey,
      email: "sealed@example.com",
      passphrase: "correct horse battery staple",
    });
    expect(imported.address).toBe("sealed@example.com");
    const reRead = await readPrivateKey({ armoredKey: imported.privateKey });
    expect(reRead.isDecrypted()).toBe(true);
  });

  it("refuses a revoked key", async () => {
    const generated = await generateIdentityKey({
      name: "Rex",
      email: "rex@example.com",
    });
    const parsed = await readPrivateKey({ armoredKey: generated.privateKey });
    const revoked = await revokeKey({ key: parsed, format: "object" });
    // The revocation really is on the key, so the refusal below is the
    // import's check and not an artifact of a broken fixture.
    await expect(revoked.privateKey.isRevoked()).resolves.toBe(true);

    await expect(
      importIdentityKey({
        armoredKey: revoked.privateKey.armor(),
        email: "rex@example.com",
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      importIdentityKey({
        armoredKey: revoked.privateKey.armor(),
        email: "rex@example.com",
      }),
    ).rejects.toThrow(/revoked/);
  });

  it("refuses an expired key", async () => {
    // Created two hours ago, valid for one: expired an hour ago, with no
    // sleeping in the test.
    const expired = await generateKey({
      userIDs: [{ name: "Old", email: "old@example.com" }],
      format: "object",
      type: "ecc",
      curve: "curve25519Legacy",
      keyExpirationTime: 3600,
      date: new Date(Date.now() - 2 * 60 * 60 * 1000),
    });

    await expect(
      importIdentityKey({
        armoredKey: expired.privateKey.armor(),
        email: "old@example.com",
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      importIdentityKey({
        armoredKey: expired.privateKey.armor(),
        email: "old@example.com",
      }),
    ).rejects.toThrow(/expired/);
  });

  it("refuses a key that carries no email address to bind to", async () => {
    const noEmail = await generateKey({
      userIDs: [{ name: "NoEmail" }],
      format: "object",
      type: "ecc",
      curve: "curve25519Legacy",
    });

    await expect(
      importIdentityKey({
        armoredKey: noEmail.privateKey.armor(),
        email: "someone@example.com",
      }),
    ).rejects.toThrow(/no email address/);
  });

  it("only ever answers with ParseError or CryptoError for arbitrary input", async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 200 }), async (armoredKey) => {
        const outcome = await (async (): Promise<unknown> => {
          try {
            await importIdentityKey({
              armoredKey,
              email: "fuzz@example.com",
            });
            return null;
          } catch (error) {
            return error;
          }
        })();
        // Success is theoretically possible (the string *is* a key) and
        // fine; anything that escapes must be one of the two typed errors.
        expect(
          outcome === null ||
            outcome instanceof ParseError ||
            outcome instanceof CryptoError,
        ).toBe(true);
      }),
    );
  });
});

describe("identityStatement", () => {
  it("is one exact, canonical, length-prefixed encoding", async () => {
    const bundle = await generateIdentity("ml-dsa-65");
    const statement = identityStatement("Ada@Example.com", bundle.publicKey);

    // Domain separator first, verbatim on the wire.
    expect(toHex(statement.subarray(0, CROSS_CERT_CONTEXT.length))).toBe(
      toHex(utf8(CROSS_CERT_CONTEXT)),
    );
    // …then the u32be length of the canonical address, then the address,
    // then the bundle key: the split is written down, not guessed.
    const lengthOffset = CROSS_CERT_CONTEXT.length;
    const addressLength =
      ((statement[lengthOffset] ?? 0) << 24) |
      ((statement[lengthOffset + 1] ?? 0) << 16) |
      ((statement[lengthOffset + 2] ?? 0) << 8) |
      (statement[lengthOffset + 3] ?? 0);
    const address = "ada@example.com";
    expect(addressLength).toBe(address.length);
    expect(
      toHex(
        statement.subarray(
          lengthOffset + 4,
          lengthOffset + 4 + addressLength,
        ),
      ),
    ).toBe(toHex(utf8(address)));
    expect(statement.length).toBe(
      CROSS_CERT_CONTEXT.length + 4 + addressLength + bundle.publicKey.length,
    );

    // Canonicalization inside the builder: one mailbox, one statement.
    expect(
      toHex(identityStatement("ada@example.com", bundle.publicKey)),
    ).toBe(toHex(statement));

    // Different address or different bundle, different statement.
    expect(
      toHex(identityStatement("bob@example.com", bundle.publicKey)),
    ).not.toBe(toHex(statement));
    const otherBundle = await generateIdentity("ml-dsa-65");
    expect(
      toHex(identityStatement("Ada@Example.com", otherBundle.publicKey)),
    ).not.toBe(toHex(statement));

    // Inputs that are not a bindable statement are rejected, not repaired.
    expect(() => identityStatement("not-an-address", bundle.publicKey)).toThrow(
      ParseError,
    );
    expect(() => identityStatement("ada@example.com", new Uint8Array(0))).toThrow(
      ParseError,
    );
    expect(() => identityStatement(42 as never, bundle.publicKey)).toThrow(
      ParseError,
    );
    expect(() =>
      identityStatement("ada@example.com", "not bytes" as never),
    ).toThrow(ParseError);
  });
});

describe("cross-certification", () => {
  it("verifies for exactly the statement, the key, and the notation", async () => {
    const identity = await partyNamed("cross");
    const imported = await importIdentityKey({
      armoredKey: identity.keys.privateKey,
      email: "cross@example.com",
    });
    const bundle = await generateIdentity("ml-dsa-65");
    const statement = identityStatement(imported.address, bundle.publicKey);
    const signature = await crossCertify({
      armoredKey: imported.privateKey,
      statement,
    });

    // On the wire: a detached armored signature, the shape a contact's
    // client receives alongside the bundle.
    expect(signature).toContain("-----BEGIN PGP SIGNATURE-----");

    // The exact triple verifies — under the public block a contact holds…
    expect(
      await verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement,
        signature,
      }),
    ).toBe(true);
    // …and under the private block, because either may be handed over.
    expect(
      await verifyCrossCertification({
        armoredKey: imported.privateKey,
        statement,
        signature,
      }),
    ).toBe(true);

    // Another bundle at the same address: not this signature's claim.
    const otherBundle = await generateIdentity("ml-dsa-65");
    expect(
      await verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement: identityStatement(imported.address, otherBundle.publicKey),
        signature,
      }),
    ).toBe(false);

    // Another address: not this signature's claim either.
    expect(
      await verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement: identityStatement("other@example.com", bundle.publicKey),
        signature,
      }),
    ).toBe(false);

    // Another key: this signature is nobody's claim for it.
    const stranger = await newParty({
      name: "Stranger",
      email: "stranger@example.com",
    });
    expect(
      await verifyCrossCertification({
        armoredKey: stranger.keys.publicKey,
        statement,
        signature,
      }),
    ).toBe(false);

    // A tampered signature — one bit flipped deep in the packet, armor
    // CRC repaired so the damage reaches the signature itself — never
    // answers true.
    const bodyLength = armorBody(signature).length;
    expect(
      await verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement,
        signature: tamper(signature, bodyLength - 4),
      }),
    ).toBe(false);
  });

  it("is not a cross-certification when the same bytes are signed without the notation", async () => {
    const identity = await partyNamed("cross-plain");
    const imported = await importIdentityKey({
      armoredKey: identity.keys.privateKey,
      email: "cross-plain@example.com",
    });
    const bundle = await generateIdentity("ml-dsa-65");
    const statement = identityStatement(imported.address, bundle.publicKey);

    // A perfectly valid detached signature over the identical statement,
    // made without Gossip's notation — another protocol's signature of the
    // same bytes must not pass as a cross-certification.
    const plain = await openpgpSign({
      message: await createMessage({ binary: statement }),
      signingKeys: await readPrivateKey({ armoredKey: imported.privateKey }),
      detached: true,
      format: "armored",
    });
    expect(
      await verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement,
        signature: plain,
      }),
    ).toBe(false);
  });

  it("crossCertify signs Gossip statements only, and only with a usable key", async () => {
    const identity = await partyNamed("cross-sign");
    const imported = await importIdentityKey({
      armoredKey: identity.keys.privateKey,
      email: "cross-sign@example.com",
    });
    const bundle = await generateIdentity("ml-dsa-65");
    const statement = identityStatement(imported.address, bundle.publicKey);

    // Not a Gossip statement: refused, so the identity key cannot be used
    // as a general signing oracle through this API.
    await expect(
      crossCertify({
        armoredKey: imported.privateKey,
        statement: utf8("arbitrary bytes"),
      }),
    ).rejects.toThrow(/cross-certification context/);
    await expect(
      crossCertify({
        armoredKey: imported.privateKey,
        statement: "not bytes" as never,
      }),
    ).rejects.toThrow(ParseError);

    // A public block cannot sign.
    await expect(
      crossCertify({ armoredKey: identity.keys.publicKey, statement }),
    ).rejects.toThrow(/public key/);

    // A passphrase-protected block is refused, not guessed at.
    const sealed = await newParty({
      name: "SealedSign",
      email: "sealedsign@example.com",
      passphrase: "open sesame",
    });
    await expect(
      crossCertify({ armoredKey: sealed.keys.privateKey, statement }),
    ).rejects.toThrow(CryptoError);
  });

  it("rejects malformed verification inputs with typed errors", async () => {
    const identity = await partyNamed("cross-inputs");
    const bundle = await generateIdentity("ml-dsa-65");
    const statement = identityStatement("cross-inputs@example.com", bundle.publicKey);
    const signature = await crossCertify({
      armoredKey: (
        await importIdentityKey({
          armoredKey: identity.keys.privateKey,
          email: "cross-inputs@example.com",
        })
      ).privateKey,
      statement,
    });

    // Keys and signatures that do not parse are ParseError, not a boolean
    // and not a bare Error.
    await expect(
      verifyCrossCertification({
        armoredKey: "not a key",
        statement,
        signature,
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement,
        signature: "not a signature",
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement: "not bytes" as never,
        signature,
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement,
        signature: 42 as never,
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      verifyCrossCertification(null as never),
    ).rejects.toThrow(ParseError);

    // A well-formed signature over this statement, from this key, is the
    // one shape that answers — the fixture above proves the inputs work.
    expect(
      await verifyCrossCertification({
        armoredKey: identity.keys.publicKey,
        statement,
        signature,
      }),
    ).toBe(true);
  });

  it("only ever answers with a boolean or a typed error for arbitrary signatures", async () => {
    const identity = await partyNamed("cross-fuzz");
    const imported = await importIdentityKey({
      armoredKey: identity.keys.privateKey,
      email: "cross-fuzz@example.com",
    });
    const bundle = await generateIdentity("ml-dsa-65");
    const statement = identityStatement(imported.address, bundle.publicKey);

    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 160 }), async (signature) => {
        try {
          const answer = await verifyCrossCertification({
            armoredKey: identity.keys.publicKey,
            statement,
            signature,
          });
          expect(typeof answer).toBe("boolean");
        } catch (error) {
          // `false` is the fail-closed answer for anything that verifies
          // as "no"; what escapes must still be typed.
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
