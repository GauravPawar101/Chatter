/**
 * Importing a contact's PGP public key (SPEC.md §4.5; import table row 4).
 *
 * This is the thin import — the key goes in as it arrived and must be
 * usable as a recipient immediately, with no conversion step — so the tests
 * prove that straight-away use on the wire (encrypt to the imported block,
 * open with the contact's real key) and then hold the anchor to the three
 * guarantees that make it an anchor: public only, alive, and bound to the
 * canonical address.
 *
 * The cross-certification question answers as a boolean, never as a
 * failure: true only for the exact statement, signed by that contact,
 * carrying the notation — and "not cross-signed" is `false`, the answer
 * the classical-only badge acts on, not an error.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { generateKey, readPrivateKey, revokeKey } from "openpgp";

import { CryptoError, ParseError, generateIdentity } from "@gossip/core";

import {
  CROSS_CERT_CONTEXT,
  crossCertify,
  decrypt,
  encrypt,
  identityStatement,
  importContactKey,
  verifyCrossCertification,
} from "../src/index";
import { newParty, partyNamed, readPublic } from "./helpers";

describe("importContactKey", () => {
  it("imports a contact's key and encrypts to it straight away", async () => {
    const contact = await partyNamed("contact-straight");
    const imported = await importContactKey({
      armoredKey: contact.keys.publicKey,
      email: "contact-straight@example.com",
    });

    // The anchor records exactly what was pinned: the canonical address,
    // the key's own identities, and the algorithm openpgp.js reports for
    // the block we handed back — nothing invented, nothing dropped.
    expect(imported.address).toBe("contact-straight@example.com");
    expect(imported.fingerprint).toBe(contact.keys.fingerprint);
    expect(imported.keyID).toBe(contact.keys.keyID);
    expect(imported.algorithm).toBe(
      (await readPublic(contact.keys.publicKey)).getAlgorithmInfo().algorithm,
    );
    expect(imported.publicKey).toContain("-----BEGIN PGP PUBLIC KEY BLOCK-----");
    // The public block comes back whole: re-reading it yields the same
    // fingerprint, so nothing was re-wrapped or truncated on the way out.
    expect((await readPublic(imported.publicKey)).getFingerprint()).toBe(
      contact.keys.fingerprint,
    );

    // Usable as a recipient straight away: mail written to the imported
    // block opens with the contact's actual key, no intermediate step.
    const armored = await encrypt({
      plaintext: "ping — no bundle required",
      recipients: await readPublic(imported.publicKey),
    });
    const opened = await decrypt({
      armored,
      privateKey: await readPrivateKey({ armoredKey: contact.keys.privateKey }),
    });
    expect(opened.text).toBe("ping — no bundle required");
  });

  it("refuses a private key, saying which block it is", async () => {
    const contact = await partyNamed("contact-private");
    const attempt = importContactKey({
      armoredKey: contact.keys.privateKey,
      email: "contact-private@example.com",
    });
    await expect(attempt).rejects.toThrow(ParseError);
    // The message names the mistake: a secret key pasted where a public
    // one belongs.
    await expect(
      importContactKey({
        armoredKey: contact.keys.privateKey,
        email: "contact-private@example.com",
      }),
    ).rejects.toThrow(/this is a private key/);
  });

  it("refuses a key that does not claim the address it is pinned under", async () => {
    const contact = await partyNamed("contact-mismatch");
    const attempt = importContactKey({
      armoredKey: contact.keys.publicKey,
      email: "someone-else@example.com",
    });
    await expect(attempt).rejects.toThrow(ParseError);
    await expect(
      importContactKey({
        armoredKey: contact.keys.publicKey,
        email: "someone-else@example.com",
      }),
    ).rejects.toThrow(/not bound to someone-else@example\.com/);
    // What the key does carry, so the user can see the real address.
    await expect(
      importContactKey({
        armoredKey: contact.keys.publicKey,
        email: "someone-else@example.com",
      }),
    ).rejects.toThrow(/contact-mismatch@example\.com/);
  });

  it("refuses a key with no email address to pin under", async () => {
    const noEmail = await generateKey({
      userIDs: [{ name: "NoEmail" }],
      format: "object",
      type: "ecc",
      curve: "curve25519Legacy",
    });
    await expect(
      importContactKey({
        armoredKey: noEmail.publicKey.armor(),
        email: "anyone@example.com",
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      importContactKey({
        armoredKey: noEmail.publicKey.armor(),
        email: "anyone@example.com",
      }),
    ).rejects.toThrow(/no email address/);
  });

  it("refuses a revoked contact key", async () => {
    const contact = await partyNamed("contact-revoked");
    // openpgp.js revokes through the private key (the revocation is a
    // signature), then we hand the *public* block to the import — the
    // shape a contact record actually holds.
    const parsed = await readPrivateKey({ armoredKey: contact.keys.privateKey });
    const revoked = await revokeKey({ key: parsed, format: "object" });
    // The revocation really is on the key, so the refusal below is the
    // import's check, not a broken fixture.
    await expect(revoked.publicKey.isRevoked()).resolves.toBe(true);

    await expect(
      importContactKey({
        armoredKey: revoked.publicKey.armor(),
        email: "contact-revoked@example.com",
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      importContactKey({
        armoredKey: revoked.publicKey.armor(),
        email: "contact-revoked@example.com",
      }),
    ).rejects.toThrow(/revoked/);
  });

  it("refuses an expired contact key", async () => {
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
      importContactKey({
        armoredKey: expired.publicKey.armor(),
        email: "old@example.com",
      }),
    ).rejects.toThrow(ParseError);
    await expect(
      importContactKey({
        armoredKey: expired.publicKey.armor(),
        email: "old@example.com",
      }),
    ).rejects.toThrow(/expired/);
  });

  it("refuses malformed armor and inputs that are not the right shape", async () => {
    await expect(
      importContactKey({ armoredKey: "this is not a key", email: "a@b.c" }),
    ).rejects.toThrow(ParseError);
    await expect(
      importContactKey({ armoredKey: "", email: "a@b.c" }),
    ).rejects.toThrow(ParseError);
    await expect(
      importContactKey({ armoredKey: 42 as never, email: "a@b.c" }),
    ).rejects.toThrow(ParseError);
    await expect(
      importContactKey({ armoredKey: "x", email: 42 as never }),
    ).rejects.toThrow(ParseError);
    await expect(importContactKey(null as never)).rejects.toThrow(ParseError);
    // An address that cannot be canonicalized fails before the key is
    // read — the binding input, not a repaired spelling (SPEC.md §4.1).
    await expect(
      importContactKey({ armoredKey: "x", email: "not-an-address" }),
    ).rejects.toThrow(ParseError);
  });

  it("answers the bundle question with a boolean, only when cross-signed", async () => {
    const contact = await partyNamed("contact-bundle");
    const imported = await importContactKey({
      armoredKey: contact.keys.publicKey,
      email: "contact-bundle@example.com",
    });
    const bundle = await generateIdentity("ml-dsa-65");
    const statement = identityStatement(imported.address, bundle.publicKey);

    // Before the contact cross-signs, another key's signature over the
    // same statement is not their claim: `false`, not a failure.
    const stranger = await newParty({
      name: "Stranger",
      email: "stranger@example.com",
    });
    const strangerSig = await crossCertify({
      armoredKey: stranger.keys.privateKey,
      statement,
    });
    expect(
      await verifyCrossCertification({
        armoredKey: imported.publicKey,
        statement,
        signature: strangerSig,
      }),
    ).toBe(false);

    // After they cross-sign with the very key we pinned, the exact
    // statement verifies — checked through the *imported* block, which is
    // what the contact record holds.
    const signature = await crossCertify({
      armoredKey: contact.keys.privateKey,
      statement,
    });
    expect(
      await verifyCrossCertification({
        armoredKey: imported.publicKey,
        statement,
        signature,
      }),
    ).toBe(true);

    // Still `false` for a neighbouring claim: another bundle at the same
    // address, and the right bundle at another address.
    const otherBundle = await generateIdentity("ml-dsa-65");
    expect(
      await verifyCrossCertification({
        armoredKey: imported.publicKey,
        statement: identityStatement(imported.address, otherBundle.publicKey),
        signature,
      }),
    ).toBe(false);
    expect(
      await verifyCrossCertification({
        armoredKey: imported.publicKey,
        statement: identityStatement("other@example.com", bundle.publicKey),
        signature,
      }),
    ).toBe(false);

    // The context the notation carries is the documented one, so a
    // signature from a different Gossip context is a different claim.
    expect(CROSS_CERT_CONTEXT).toBe("GossipCrossCertV1");
  });

  it("only ever answers with ParseError for arbitrary input", async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 200 }), async (armoredKey) => {
        const outcome = await (async (): Promise<unknown> => {
          try {
            await importContactKey({
              armoredKey,
              email: "fuzz@example.com",
            });
            return null;
          } catch (error) {
            return error;
          }
        })();
        // A random string is not a key, so `null` is theoretical — but
        // what must never escape is an untyped error: this path runs no
        // passphrase and no crypto, so `CryptoError` would be a lie too.
        expect(outcome === null || outcome instanceof ParseError).toBe(true);
      }),
    );
  });

  it("never leaks a CryptoError from a path that derives nothing", async () => {
    // A CryptoError means "a secret failed to check out". This import
    // derives no secrets: pinning an address to a public block must not
    // be able to produce one, whatever the input.
    const contact = await partyNamed("contact-nocrypto");
    let leaked: CryptoError | null = null;
    try {
      await importContactKey({
        armoredKey: contact.keys.publicKey.slice(0, 40),
        email: "contact-nocrypto@example.com",
      });
    } catch (error) {
      if (error instanceof CryptoError) leaked = error;
    }
    expect(leaked).toBeNull();
  });
});
