/**
 * Reading armored keys (SPEC.md §4.4, §4.5; the bridge between vault
 * storage and the message API).
 *
 * The readers exist so production code can do what the test helpers
 * have always done — turn armor into the parsed keys `encrypt`/
 * `decrypt` take — under the package's fail-closed error contract.
 * The tests hold both halves: a read key must be *API-ready* (a full
 * encrypt/decrypt round trip through keys that went through the
 * readers, not around them), and a block that is not the kind of key
 * asked for must be `ParseError`, never an openpgp.js error or a
 * nullable the caller could assert past.
 */

import { describe, expect, it } from "vitest";

import { ParseError } from "@gossip/core";

import { decrypt, encrypt, readPrivate, readPublic } from "../src/index";
import { partyNamed } from "./helpers";

describe("readPublic", () => {
  it("reads a generated public key and keeps it public", async () => {
    const { keys } = await partyNamed("reader-public");
    const publicKey = await readPublic(keys.publicKey);
    expect(publicKey.isPrivate()).toBe(false);
    expect(publicKey.getFingerprint()).toBe(keys.fingerprint);
  });

  it("narrows a private block to its public half, never the secret", async () => {
    const { keys } = await partyNamed("reader-public");
    const fromPrivate = await readPublic(keys.privateKey);
    expect(fromPrivate.isPrivate()).toBe(false);
    expect(fromPrivate.getFingerprint()).toBe(keys.fingerprint);
  });

  it("refuses anything that is not a key, with ParseError", async () => {
    await expect(readPublic("not a key at all")).rejects.toThrow(ParseError);
    await expect(readPublic("-----BEGIN PGP MESSAGE-----\nAQoQ\n-----END PGP MESSAGE-----")).rejects.toThrow(
      ParseError,
    );
    await expect(readPublic("" )).rejects.toThrow(ParseError);
    await expect(readPublic(42 as never)).rejects.toThrow(ParseError);
  });
});

describe("readPrivate", () => {
  it("reads a generated private key, still private", async () => {
    const { keys } = await partyNamed("reader-private");
    const privateKey = await readPrivate(keys.privateKey);
    expect(privateKey.isPrivate()).toBe(true);
    expect(privateKey.getFingerprint()).toBe(keys.fingerprint);
    // Reading is not unlocking (§5.1): a block stored with a
    // passphrase comes back still encrypted — here the fixture has
    // none, so it decrypts trivially, but nothing in this module
    // ever holds a passphrase.
    expect(await privateKey.isDecrypted()).toBe(true);
  });

  it("refuses a public block by name — the half that cannot unlock", async () => {
    const { keys } = await partyNamed("reader-private");
    await expect(readPrivate(keys.publicKey)).rejects.toThrow(/private key/);
    await expect(readPrivate(keys.publicKey)).rejects.toThrow(ParseError);
  });

  it("refuses anything that is not a private key, with ParseError", async () => {
    await expect(readPrivate("garbage")).rejects.toThrow(ParseError);
    await expect(readPrivate("")).rejects.toThrow(ParseError);
    await expect(readPrivate(null as never)).rejects.toThrow(ParseError);
  });
});

describe("keys that went through the readers are API-ready", () => {
  it("encrypts and decrypts a message using only reader outputs", async () => {
    // The point of the bridge: armor in, round trip through the
    // message API, plaintext out — with the keys parsed *by these
    // readers*, not by a helper that bypasses them.
    const alice = await partyNamed("reader-alice");
    const bob = await partyNamed("reader-bob");

    const recipient = await readPublic(bob.keys.publicKey);
    const signer = await readPrivate(alice.keys.privateKey);
    const verifier = await readPublic(alice.keys.publicKey);

    const armored = await encrypt({
      plaintext: "through the readers",
      recipients: recipient,
      signingKey: signer,
    });

    const result = await decrypt({
      armored,
      privateKey: await readPrivate(bob.keys.privateKey),
      verificationKeys: verifier,
      expectSigned: true,
    });
    expect(result.text).toBe("through the readers");
    expect(result.signed).toBe(true);
    expect(result.verified).toBe(true);
  });
});
