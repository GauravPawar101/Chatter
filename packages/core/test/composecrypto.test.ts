/**
 * The compose payload and the group seal (SPEC.md §7.6).
 *
 * Deliverable 4's proof lives here: one envelope, N recipient rows
 * *including self*, and every one of them opens it with their own key
 * — asserted by looping the actual decrypt, not by counting key
 * wraps. Around that, the payload's strictness (a payload this build
 * cannot read exactly is `ParseError`, never a partial read) and the
 * refusal matrix: wrong decision shape, the OpenPGP decision sealed
 * through the wrong path (naming the right one), and a key count
 * that does not match the rows — the mismatch that would otherwise
 * be a recipient who silently cannot read the mail.
 *
 * The deliverable-5 invariant is checked by string: the armored
 * ciphertext contains neither the body nor the subject.
 */

import { describe, expect, it } from "vitest";

import {
  CryptoError,
  ParseError,
  VerificationError,
  armor,
  composeDecision,
  decodeComposePayload,
  dearmor,
  encodeComposePayload,
  generateIdentity,
  generateKemKeyPair,
  openCompose,
  sealCompose,
  type ComposeDecision,
  type ComposeInput,
  type ComposePayload,
  type Contact,
} from "../src/index";

const SENDER = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x11));
const ALICE = generateKemKeyPair(1);
const BOB = generateKemKeyPair(1);
const CAROL = generateKemKeyPair(1);
const SELF = generateKemKeyPair(1);
const STRANGER = generateKemKeyPair(1);

function pinned(address: string): Contact {
  return {
    address,
    bundle: {
      identityAlgorithm: "ml-dsa-65",
      identityPublicKey: generateIdentity(
        "ml-dsa-65",
        new Uint8Array(32).fill(address.length),
      ).publicKey,
      kemId: 1,
      kemPublicKey: new Uint8Array(32).fill(address.length),
    },
    pgpPublicKey: null,
    verified: true,
    source: "invite",
  };
}

function recipient(address: string) {
  return { address, contact: pinned(address) };
}

function sendInput(overrides: Partial<ComposeInput> = {}): ComposeInput {
  return {
    recipients: [
      recipient("alice@example.com"),
      recipient("bob@example.com"),
      recipient("carol@example.com"),
    ],
    self: { address: "me@example.com", contact: pinned("me@example.com") },
    settings: {
      encryptSubject: true,
      signature: true,
      encryptByDefault: true,
      blockUnpinned: true,
    },
    contactSettings: {
      autoAcceptSignedRotations: true,
      warnOnUnverified: true,
      requireVerificationBeforeSend: false,
      classicalFallback: false,
    },
    encrypt: true,
    ...overrides,
  };
}

function send(overrides: Partial<ComposeInput> = {}): ComposeDecision {
  const decision = composeDecision(sendInput(overrides));
  if (decision.action !== "send") {
    throw new Error(`expected send, got ${decision.action}`);
  }
  return decision;
}

/** The four KEM keys, in the decision's row order (self last). */
const KEYS = [ALICE.publicKey, BOB.publicKey, CAROL.publicKey, SELF.publicKey];

const SECRET = {
  alice: ALICE.secretKey,
  bob: BOB.secretKey,
  carol: CAROL.secretKey,
  self: SELF.secretKey,
  stranger: STRANGER.secretKey,
};

const PAYLOAD: ComposePayload = {
  subject: "Lunch — bring the mustard",
  body: "Noon at the usual place. It's a secret this time.",
};

function seal(payload: ComposePayload = PAYLOAD, encryptSubject = true): string {
  const encoded = encodeComposePayload(payload, encryptSubject);
  return sealCompose({
    decision: send(),
    payload: encoded.bytes,
    kemPublicKeys: KEYS,
    signingSecretKey: SENDER.secretKey,
  });
}

describe("the compose payload — versioned and strict (§7.6)", () => {
  it("round-trips subject and body, unicode intact", () => {
    const encoded = encodeComposePayload(PAYLOAD, true);
    expect(encoded.subjectInPayload).toBe(true);
    expect(decodeComposePayload(encoded.bytes)).toEqual(PAYLOAD);
    const emoji: ComposePayload = { subject: "héllo → 🎉", body: "naïve café" };
    expect(decodeComposePayload(encodeComposePayload(emoji, true).bytes)).toEqual(
      emoji,
    );
  });

  it("omits the subject from the bytes when the toggle is off", () => {
    const encoded = encodeComposePayload(PAYLOAD, false);
    expect(encoded.subjectInPayload).toBe(false);
    const text = new TextDecoder().decode(encoded.bytes);
    expect(text).not.toContain("mustard");
    expect(text).not.toContain("subject");
    // The body still round-trips; the subject is genuinely outside —
    // it will travel as plaintext by the user's explicit choice.
    expect(decodeComposePayload(encoded.bytes)).toEqual({
      subject: null,
      body: PAYLOAD.body,
    });
  });

  it("refuses every payload it cannot read exactly (§7.2)", () => {
    const bytes = (value: unknown): Uint8Array =>
      new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value));

    expect(() => decodeComposePayload(bytes("not json at all"))).toThrow(ParseError);
    expect(() => decodeComposePayload(bytes(null))).toThrow(ParseError);
    expect(() => decodeComposePayload(bytes([1, 2]))).toThrow(ParseError);
    expect(() => decodeComposePayload(bytes({ v: 2, body: "x" }))).toThrow(
      /unsupported compose payload version/,
    );
    expect(() => decodeComposePayload(bytes({ v: 1 }))).toThrow(/body must be a string/);
    expect(() => decodeComposePayload(bytes({ v: 1, body: 42 }))).toThrow(ParseError);
    expect(() =>
      decodeComposePayload(bytes({ v: 1, body: "x", subject: 7 })),
    ).toThrow(/subject must be a string/);
    // An unknown property is refused, not read past (§7.2).
    expect(() =>
      decodeComposePayload(bytes({ v: 1, body: "x", extra: true })),
    ).toThrow(/unknown compose payload property "extra"/);
    // Not UTF-8: refused as exactly that, not as "bad JSON".
    expect(() => decodeComposePayload(new Uint8Array([0xff, 0xfe, 0x00]))).toThrow(
      /UTF-8/,
    );
    expect(() => decodeComposePayload("bytes" as never)).toThrow(ParseError);
  });

  it("refuses an encryptSubject that is not a boolean", () => {
    expect(() => encodeComposePayload(PAYLOAD, "on" as never)).toThrow(CryptoError);
    expect(() => encodeComposePayload(PAYLOAD, undefined as never)).toThrow(CryptoError);
    expect(() => encodeComposePayload(null as never, true)).toThrow(ParseError);
    expect(() => encodeComposePayload({ subject: 1, body: "x" } as never, true)).toThrow(
      ParseError,
    );
    expect(() => encodeComposePayload({ subject: null, body: 4 } as never, true)).toThrow(
      ParseError,
    );
  });
});

describe("sealCompose — every recipient gets a working ciphertext (§7.6)", () => {
  it("opens with each recipient's key and with self's", () => {
    const armored = seal();
    const opened = [
      openCompose(armored, {
        recipientSecretKey: SECRET.alice,
        senderPublicKey: SENDER.publicKey,
      }),
      openCompose(armored, {
        recipientSecretKey: SECRET.bob,
        senderPublicKey: SENDER.publicKey,
      }),
      openCompose(armored, {
        recipientSecretKey: SECRET.carol,
        senderPublicKey: SENDER.publicKey,
      }),
      openCompose(armored, {
        recipientSecretKey: SECRET.self,
        senderPublicKey: SENDER.publicKey,
      }),
    ];
    // One ciphertext, four independent opens, all four payloads the
    // composed one — self included (deliverable 4).
    for (const payload of opened) {
      expect(payload).toEqual(PAYLOAD);
    }
  });

  it("puts no body and no subject on the wire (deliverable 5)", () => {
    const armored = seal();
    expect(armored).toContain("-----BEGIN");
    // Space-bearing phrases: base64 body lines can never contain a
    // space, so these checks cannot flake on random key material.
    expect(armored).not.toContain("bring the mustard");
    expect(armored).not.toContain("Noon at the usual");
    expect(armored).not.toContain("a secret this time");
    // And the decoded payload is the only place they reappear.
    const payload = openCompose(armored, {
      recipientSecretKey: SECRET.alice,
      senderPublicKey: SENDER.publicKey,
    });
    expect(payload.body).toContain("Noon at the usual");
  });

  it("refuses a recipient who is not on the message", () => {
    const armored = seal();
    // Stranger's key wraps nothing here: the envelope names four
    // recipients and theirs is not one of them (§2.2 commitment).
    expect(() =>
      openCompose(armored, {
        recipientSecretKey: SECRET.stranger,
        senderPublicKey: SENDER.publicKey,
      }),
    ).toThrow(VerificationError);
    expect(() =>
      openCompose(armored, {
        recipientSecretKey: SECRET.stranger,
        senderPublicKey: SENDER.publicKey,
      }),
    ).toThrow(/no key wrap addressed to this key/);
  });

  it("refuses the wrong sender key before deriving anything (§2.2)", () => {
    const armored = seal();
    const impostor = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x99));
    expect(() =>
      openCompose(armored, {
        recipientSecretKey: SECRET.alice,
        senderPublicKey: impostor.publicKey,
      }),
    ).toThrow(VerificationError);
  });

  it("refuses a tampered ciphertext", () => {
    const armored = seal();
    const bytes = dearmor(armored);
    // The envelope carries its own crc24 over every byte (§2.2), so
    // a flip anywhere — ciphertext region, key wraps, header — is
    // caught at parse time before a single key is derived.
    const target = bytes.length - 1000;
    bytes[target] = (bytes[target] ?? 0) ^ 0xff;
    expect(() =>
      openCompose(armor(bytes), {
        recipientSecretKey: SECRET.alice,
        senderPublicKey: SENDER.publicKey,
      }),
    ).toThrow(/envelope checksum mismatch/);
    expect(() =>
      openCompose(armor(bytes), {
        recipientSecretKey: SECRET.alice,
        senderPublicKey: SENDER.publicKey,
      }),
    ).toThrow(ParseError);
  });

  it("folds a null subject in as the empty subject", () => {
    const encoded = encodeComposePayload({ subject: null, body: "x" }, true);
    expect(decodeComposePayload(encoded.bytes)).toEqual({
      subject: "",
      body: "x",
    });
  });
});

describe("sealCompose — the refusal matrix (§7.6)", () => {
  const encoded = encodeComposePayload(PAYLOAD, true);

  const sealWith = (decision: ComposeDecision, kemPublicKeys = KEYS): string =>
    sealCompose({
      decision,
      payload: encoded.bytes,
      kemPublicKeys,
      signingSecretKey: SENDER.secretKey,
    });

  it("refuses anything that is not a send decision", () => {
    const declined = composeDecision(sendInput({ encrypt: false }));
    expect(() => sealWith(declined)).toThrow(/needs a send decision, got decline/);
    const refused = composeDecision(
      sendInput({ recipients: [{ address: "stranger@example.com", contact: null }] }),
    );
    expect(() => sealWith(refused)).toThrow(/got refuse \(unpinned-recipient\)/);
    expect(() => sealWith(null as never)).toThrow(ParseError);
    expect(() =>
      sealCompose({
        decision: send(),
        payload: "bytes" as never,
        kemPublicKeys: KEYS,
        signingSecretKey: SENDER.secretKey,
      }),
    ).toThrow(ParseError);
    expect(() =>
      sealCompose({
        decision: send(),
        payload: encoded.bytes,
        kemPublicKeys: null as never,
        signingSecretKey: SENDER.secretKey,
      }),
    ).toThrow(ParseError);
    expect(() =>
      sealCompose({
        decision: send(),
        payload: encoded.bytes,
        kemPublicKeys: KEYS,
        signingSecretKey: "key" as never,
      }),
    ).toThrow(ParseError);
  });

  it("refuses to seal an OpenPGP decision through the Gossip path, naming the right one", () => {
    // The decision chose OpenPGP (a classical-only group): sealing
    // gossip anyway would be the substitution §7.6 forbids.
    const classical = send({
      recipients: [
        { address: "alice@example.com", contact: { ...pinned("alice@example.com"), bundle: null, pgpPublicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\naGk=\n-----END PGP PUBLIC KEY BLOCK-----\n", source: "pgp" } },
      ],
      self: { address: "me@example.com", contact: pinned("me@example.com") },
    });
    expect(classical.action).toBe("send");
    if (classical.action !== "send") {
      throw new Error("unreachable");
    }
    expect(classical.format).toBe("openpgp");
    expect(() => sealWith(classical)).toThrow(CryptoError);
    expect(() => sealWith(classical)).toThrow(/@gossip\/openpgp/);
  });

  it("refuses a key count that does not match the recipient rows", () => {
    const decision = send();
    // One row short: some recipient would silently get no wrap.
    expect(() => sealWith(decision, KEYS.slice(0, 3))).toThrow(
      /4 recipient rows but 3 KEM public keys/,
    );
    // One key too many: an address that is not on the message.
    expect(() => sealWith(decision, [...KEYS, STRANGER.publicKey])).toThrow(
      /5 KEM public keys/,
    );
    expect(() => sealWith(decision, [])).toThrow(/0 KEM public keys/);
  });
});
