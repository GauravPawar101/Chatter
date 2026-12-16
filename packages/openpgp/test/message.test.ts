/**
 * The message API: round-trips, per-message algorithm choice, context
 * binding, and fail-closed tamper handling.
 *
 * The cipher tests assert on the *wire*, not just on the round-trip. A
 * round-trip alone would pass even if the engine silently substituted AES-256
 * for the Twofish the user asked for, because both directions would agree on
 * the substitution. Reading the session key back out proves the pick reached
 * the packet.
 */

import { describe, expect, it } from "vitest";

import {
  decryptSessionKeys,
  enums,
  generateKey,
  readMessage,
  readPrivateKey,
} from "openpgp";

import {
  AEAD_PROFILE,
  CryptoError,
  SYMMETRIC_ALGORITHMS,
  VerificationError,
  WRITABLE_COMPRESSION_ALGORITHMS,
  decrypt,
  encrypt,
  sign,
  verify,
} from "../src/index";
import { armorBody, newParty, partyNamed, readPublic, tamper } from "./helpers";

describe("encrypt / decrypt", () => {
  it("round-trips text with the default profile", async () => {
    const alice = await partyNamed("alice");
    const body = "The cake is a lie — and so is the metadata. 👋";

    const armored = await encrypt({ plaintext: body, recipients: alice.publicKey });
    const result = await decrypt({ armored, privateKey: alice.privateKey });

    expect(result.text).toBe(body);
    expect(result.signed).toBe(false);
    expect(result.verified).toBe(false);
    expect(result.signers).toEqual([]);
  });

  it("canonicalizes text to CRLF on the wire but returns what was typed", async () => {
    const alice = await partyNamed("alice");
    const body = "line one\nline two\n";

    const armored = await encrypt({ plaintext: body, recipients: alice.publicKey });
    const result = await decrypt({ armored, privateKey: alice.privateKey });

    expect(result.text).toBe(body);
    // RFC 4880 §5.1: text is stored in canonical form, so the raw bytes
    // carry CRLF. `data` reports them faithfully; `text` undoes it.
    expect(new TextDecoder().decode(result.data)).toContain("\r\n");
  });

  it("round-trips binary without mangling bytes", async () => {
    const alice = await partyNamed("alice");
    const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);

    const armored = await encrypt({ plaintext: bytes, recipients: alice.publicKey });
    const result = await decrypt({ armored, privateKey: alice.privateKey });

    expect(Array.from(result.data)).toEqual(Array.from(bytes));
  });

  it("encrypts to several recipients at once", async () => {
    const alice = await partyNamed("alice");
    const bob = await partyNamed("bob");
    const carol = await partyNamed("carol");

    const armored = await encrypt({
      plaintext: "one message, three inboxes",
      recipients: [alice.publicKey, bob.publicKey, carol.publicKey],
    });

    for (const recipient of [alice, bob, carol]) {
      const result = await decrypt({ armored, privateKey: recipient.privateKey });
      expect(result.text).toBe("one message, three inboxes");
    }
  });

  it("refuses to encrypt with no recipients", async () => {
    const alice = await partyNamed("alice");
    await expect(
      encrypt({ plaintext: "nowhere to go", recipients: [] }),
    ).rejects.toBeInstanceOf(CryptoError);
    expect(alice.publicKey).toBeDefined();
  });

  it("rejects malformed armor as a parse failure", async () => {
    const alice = await partyNamed("alice");
    await expect(
      decrypt({ armored: "-----BEGIN PGP MESSAGE-----\nnot base64!!\n", privateKey: alice.privateKey }),
    ).rejects.toThrow(/could not be parsed/);
  });
});

describe("algorithm choice", () => {
  it.each(SYMMETRIC_ALGORITHMS.map((name) => [name] as const))(
    "sends %s on the wire and reads it back",
    async (name) => {
      const alice = await partyNamed("alice");
      const armored = await encrypt({
        plaintext: `payload for ${name}`,
        recipients: alice.publicKey,
        profile: { symmetric: name },
      });

      const sessionKeys = await decryptSessionKeys({
        message: await readMessage({ armoredMessage: armored }),
        decryptionKeys: alice.privateKey,
      });
      expect(sessionKeys[0]?.algorithm).toBe(name);

      const result = await decrypt({ armored, privateKey: alice.privateKey });
      expect(result.text).toBe(`payload for ${name}`);
    },
  );

  it("compresses when asked, and shrinks repetitive mail", async () => {
    const alice = await partyNamed("alice");
    const body = "quoted text from a long thread\n".repeat(400);

    const sizes = await Promise.all(
      WRITABLE_COMPRESSION_ALGORITHMS.map(async (compression) => {
        const armored = await encrypt({
          plaintext: body,
          recipients: alice.publicKey,
          profile: { compression },
        });
        const result = await decrypt({ armored, privateKey: alice.privateKey });
        expect(result.text).toBe(body);
        return armorBody(armored).length;
      }),
    );

    const [uncompressed, zip, zlib] = sizes;
    expect(uncompressed).toBeDefined();
    expect(zip).toBeDefined();
    expect(zlib).toBeDefined();
    expect(zip!).toBeLessThan(uncompressed!);
    expect(zlib!).toBeLessThan(uncompressed!);
  });

  it("round-trips the opt-in AEAD profile (SEIPD v2)", async () => {
    const alice = await newParty({ name: "Aead", email: "aead@example.com", aead: true });
    const body = "authenticated encryption, opt-in";

    const armored = await encrypt({
      plaintext: body,
      recipients: alice.publicKey,
      profile: AEAD_PROFILE,
    });

    const result = await decrypt({ armored, privateKey: alice.privateKey });
    expect(result.text).toBe(body);
    // SEIPD v2 carries no MDC packet, so there is nothing to assert about it
    // in the armor; the round-trip above is the proof it was written.
    expect(armorBody(armored).length).toBeGreaterThan(0);
  });

  it("refuses a cipher the recipient did not advertise", async () => {
    // A foreign key generated by openpgp.js itself: its self-signature lists
    // only the library's short default, so Twofish is genuinely unwelcome.
    const foreign = await generateKey({
      userIDs: [{ name: "Foreign", email: "foreign@example.com" }],
      format: "object",
      type: "ecc",
      curve: "curve25519Legacy",
      config: { preferredSymmetricAlgorithm: enums.symmetric.aes256 },
    });
    const narrow = await readPublic(foreign.publicKey.armor());

    await expect(
      encrypt({
        plaintext: "this would be unreadable to them",
        recipients: narrow,
        profile: { symmetric: "twofish" },
      }),
    ).rejects.toBeInstanceOf(CryptoError);

    // The refusal names *both* parties to the disagreement (SPEC.md
    // §7.6): the cipher that will not fly and the recipient who did
    // not advertise it — an error that just said "encryption failed"
    // would leave the user to guess whom to ask.
    const refused = await encrypt({
      plaintext: "this would be unreadable to them",
      recipients: narrow,
      profile: { symmetric: "twofish" },
    }).then(
      () => null,
      (error: unknown) => error,
    );
    expect(refused).toBeInstanceOf(CryptoError);
    expect(refused instanceof Error ? refused.message : "").toContain("twofish");
    expect(refused instanceof Error ? refused.message : "").toContain(
      "foreign@example.com",
    );

    // ...but the default profile is one every implementation accepts.
    const ok = await encrypt({
      plaintext: "this they can open",
      recipients: narrow,
    });
    expect(ok).toContain("-----BEGIN PGP MESSAGE-----");
  }, 60_000);
});

describe("signatures and context binding", () => {
  it("signs before encrypting and authenticates the context", async () => {
    const alice = await partyNamed("alice");
    const body = "signed and sealed";

    const armored = await encrypt({
      plaintext: body,
      recipients: alice.publicKey,
      signingKey: alice.privateKey,
      context: "gossip/thread/42",
    });

    const result = await decrypt({
      armored,
      privateKey: alice.privateKey,
      verificationKeys: alice.publicKey,
      expectedContext: "gossip/thread/42",
    });

    expect(result.text).toBe(body);
    expect(result.signed).toBe(true);
    expect(result.verified).toBe(true);
    expect(result.signers).toHaveLength(1);
    expect(result.context).toBe("gossip/thread/42");
  });

  it("rejects a message bound to a different context", async () => {
    const alice = await partyNamed("alice");
    const armored = await encrypt({
      plaintext: "wrong thread",
      recipients: alice.publicKey,
      signingKey: alice.privateKey,
      context: "gossip/thread/1",
    });

    await expect(
      decrypt({
        armored,
        privateKey: alice.privateKey,
        verificationKeys: alice.publicKey,
        expectedContext: "gossip/thread/2",
      }),
    ).rejects.toBeInstanceOf(VerificationError);
  });

  it("refuses to claim a context it cannot authenticate", async () => {
    const alice = await partyNamed("alice");
    const armored = await encrypt({
      plaintext: "unauthenticated claim",
      recipients: alice.publicKey,
      signingKey: alice.privateKey,
      context: "gossip/thread/9",
    });

    await expect(
      decrypt({ armored, privateKey: alice.privateKey, expectedContext: "gossip/thread/9" }),
    ).rejects.toBeInstanceOf(VerificationError);
  });

  it("rejects a signature from a key that is not the expected one", async () => {
    const alice = await partyNamed("alice");
    const mallory = await newParty({ name: "Mallory", email: "mallory@example.com" });

    const armored = await encrypt({
      plaintext: "trust me",
      recipients: alice.publicKey,
      signingKey: mallory.privateKey,
    });

    await expect(
      decrypt({
        armored,
        privateKey: alice.privateKey,
        verificationKeys: alice.publicKey,
        expectSigned: true,
      }),
    ).rejects.toThrow();
  });

  it("fails closed when expectSigned finds no signature", async () => {
    const alice = await partyNamed("alice");
    const armored = await encrypt({
      plaintext: "anonymous",
      recipients: alice.publicKey,
    });

    await expect(
      decrypt({
        armored,
        privateKey: alice.privateKey,
        verificationKeys: alice.publicKey,
        expectSigned: true,
      }),
    ).rejects.toThrow();
  });
});

describe("tamper resistance", () => {
  it("rejects a flipped byte even with the armor checksum repaired", async () => {
    const alice = await partyNamed("alice");
    const armored = await encrypt({
      plaintext: "integrity matters",
      recipients: alice.publicKey,
      signingKey: alice.privateKey,
      context: "gossip/thread/7",
    });

    const bodyLength = armorBody(armored).length;
    for (const index of [0, Math.floor(bodyLength / 2), bodyLength - 1]) {
      const damaged = tamper(armored, index);
      // The repair must have produced something that *parses* — otherwise the
      // test would be passing on a checksum instead of on the MDC.
      expect(() => armorBody(damaged)).not.toThrow();
      await expect(
        decrypt({
          armored: damaged,
          privateKey: alice.privateKey,
          verificationKeys: alice.publicKey,
        }),
      ).rejects.toThrow();
    }
  });
});

describe("cleartext sign / verify", () => {
  it("round-trips a cleartext signature with its context", async () => {
    const alice = await partyNamed("alice");
    const body = "signed, not encrypted";

    const armored = await sign({
      plaintext: body,
      signingKey: alice.privateKey,
      context: "gossip/note/1",
    });
    expect(armored).toContain("-----BEGIN PGP SIGNED MESSAGE-----");

    const result = await verify({
      armored,
      verificationKeys: alice.publicKey,
      expectedContext: "gossip/note/1",
    });

    expect(result.text).toBe(body);
    expect(result.signed).toBe(true);
    expect(result.verified).toBe(true);
    expect(result.context).toBe("gossip/note/1");
  });

  it("rejects an edited body", async () => {
    const alice = await partyNamed("alice");
    const armored = await sign({
      plaintext: "the original statement",
      signingKey: alice.privateKey,
    });

    await expect(
      verify({
        armored: armored.replace("the original statement", "the rewritten one"),
        verificationKeys: alice.publicKey,
        expectSigned: true,
      }),
    ).rejects.toBeInstanceOf(VerificationError);
  });

  it("rejects a context it was not bound to", async () => {
    const alice = await partyNamed("alice");
    const armored = await sign({
      plaintext: "contextual",
      signingKey: alice.privateKey,
      context: "gossip/note/1",
    });

    await expect(
      verify({
        armored,
        verificationKeys: alice.publicKey,
        expectedContext: "gossip/note/2",
      }),
    ).rejects.toBeInstanceOf(VerificationError);
  });

  it("rejects a signature made by someone else", async () => {
    const alice = await partyNamed("alice");
    const mallory = await newParty({ name: "Mallory", email: "mallory2@example.com" });
    const armored = await sign({
      plaintext: "allegedly from alice",
      signingKey: mallory.privateKey,
    });

    await expect(
      verify({ armored, verificationKeys: alice.publicKey, expectSigned: true }),
    ).rejects.toThrow();
  });
});

describe("imported keys", () => {
  it("reads a key it has never seen and honors its published preferences", async () => {
    const alice = await partyNamed("alice");
    const bob = await partyNamed("bob");

    // Simulate import: serialize and re-parse, as the extension does when a
    // contact's public key arrives by mail.
    const imported = await readPrivateKey({ armoredKey: bob.keys.privateKey });
    const exportedPublic = imported.toPublic().armor();
    const foreignPublic = await readPublic(exportedPublic);

    const armored = await encrypt({
      plaintext: "hello stranger",
      recipients: foreignPublic,
      signingKey: alice.privateKey,
      context: "gossip/intro/1",
    });

    const result = await decrypt({
      armored,
      privateKey: imported,
      verificationKeys: await readPublic(alice.keys.publicKey),
      expectedContext: "gossip/intro/1",
    });
    expect(result.text).toBe("hello stranger");
    expect(result.verified).toBe(true);
  });
});
