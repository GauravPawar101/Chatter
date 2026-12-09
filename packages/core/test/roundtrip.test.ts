/**
 * Round-trip, tamper, and fail-closed behaviour of the wire format.
 *
 * The tamper tests repair the CRC-24 after flipping a byte. Leaving it broken
 * would only prove that a corruption check catches corruption; repairing it
 * forces the failure down into the layers that actually matter — the key
 * commitment, the wrap AEAD, the body AEAD, and the signature.
 */

import { describe, expect, it } from "vitest";

import {
  CRC_LENGTH,
  CryptoError,
  DEFAULT_SUITE,
  GossipError,
  ParseError,
  SUITES,
  VerificationError,
  armor,
  crc24Bytes,
  decrypt,
  dearmor,
  encrypt,
  generateCosignKeyPair,
  generateKemKeyPair,
  generateSigningKeyPair,
  keyIdFor,
  senderIdFor,
  type Suite,
} from "../src/index";

const utf8 = new TextEncoder();
const decode = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

function signingKeyPair(suite: Suite): {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
} {
  return generateSigningKeyPair(suite.sig);
}

function recipientKeyPair(suite: Suite): {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
} {
  return generateKemKeyPair(suite.kem);
}

/** Flip one bit and rewrite the trailing CRC-24 so the parser looks deeper. */
function flipAndRepair(envelope: Uint8Array, index: number): Uint8Array {
  const out = Uint8Array.from(envelope);
  out[index] = out[index]! ^ 0x01;
  const bodyEnd = out.length - CRC_LENGTH;
  out.set(crc24Bytes(out.subarray(0, bodyEnd)), bodyEnd);
  return out;
}

/** Flip one bit and leave the CRC stale, which is what a typo in armor does. */
function flipOnly(envelope: Uint8Array, index: number): Uint8Array {
  const out = Uint8Array.from(envelope);
  out[index] = out[index]! ^ 0x01;
  return out;
}

function expectFailsClosed(
  run: () => unknown,
): void {
  let thrown: unknown;
  try {
    run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(GossipError);
}

describe("encrypt/decrypt round trip", () => {
  it.each(SUITES.map((s) => [s.name, s] as const))(
    "%s recovers the message",
    (_name, suite) => {
      const sender = signingKeyPair(suite);
      const recipient = recipientKeyPair(suite);
      const message = utf8.encode(`hello from ${suite.name}`);

      const envelope = encrypt(message, [recipient.publicKey], {
        signingSecretKey: sender.secretKey,
        suite,
      });

      const opened = decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      });
      expect(decode(opened)).toBe(decode(message));
    },
  );

  it("lets every recipient open the same envelope", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const recipients = [1, 2, 3].map(() => recipientKeyPair(suite));
    const message = utf8.encode("three recipients, one message key");

    const envelope = encrypt(
      message,
      recipients.map((r) => r.publicKey),
      { signingSecretKey: sender.secretKey, suite },
    );

    for (const recipient of recipients) {
      expect(
        decode(
          decrypt(envelope, {
            recipientSecretKey: recipient.secretKey,
            senderPublicKey: sender.publicKey,
          }),
        ),
      ).toBe(decode(message));
    }
  });

  it("handles messages at every padding boundary", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const recipient = recipientKeyPair(suite);

    for (const length of [0, 1, 4095, 4096, 4097, 8192]) {
      const message = new Uint8Array(length).fill(length & 0xff);
      const envelope = encrypt(message, [recipient.publicKey], {
        signingSecretKey: sender.secretKey,
        suite,
      });
      const opened = decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      });
      expect(opened.length).toBe(length);
      expect(opened).toEqual(message);
    }
  });

  it("round-trips through armor", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const recipient = recipientKeyPair(suite);
    const message = utf8.encode("armored");

    const envelope = encrypt(message, [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite,
    });
    const text = armor(envelope, suite.name);
    const restored = dearmor(text);

    expect(restored).toEqual(envelope);
    expect(
      decode(
        decrypt(restored, {
          recipientSecretKey: recipient.secretKey,
          senderPublicKey: sender.publicKey,
        }),
      ),
    ).toBe("armored");
  });

  it("carries an optional Ed25519 co-signature", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const cosigner = generateCosignKeyPair();
    const recipient = recipientKeyPair(suite);
    const message = utf8.encode("double signed");

    const envelope = encrypt(message, [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      cosignSecretKey: cosigner.secretKey,
      suite,
    });

    const opened = decrypt(envelope, {
      recipientSecretKey: recipient.secretKey,
      senderPublicKey: sender.publicKey,
      senderCosignKey: cosigner.publicKey,
    });
    expect(decode(opened)).toBe("double signed");

    // Without the co-signing key the message must not open at all.
    expectFailsClosed(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
  });
});

describe("context binding", () => {
  it("rejects an envelope opened under a different context", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const recipient = recipientKeyPair(suite);
    const message = utf8.encode("thread 42");
    const context = utf8.encode("thread/42");

    const envelope = encrypt(message, [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite,
      context,
    });

    expect(
      decode(
        decrypt(envelope, {
          recipientSecretKey: recipient.secretKey,
          senderPublicKey: sender.publicKey,
          context,
        }),
      ),
    ).toBe("thread 42");

    expectFailsClosed(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
        context: utf8.encode("thread/43"),
      }),
    );
    expectFailsClosed(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
  });
});

describe("fail-closed decryption", () => {
  it("refuses a message addressed to a different sender key", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const other = signingKeyPair(suite);
    const recipient = recipientKeyPair(suite);

    const envelope = encrypt(utf8.encode("hi"), [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite,
    });

    expectFailsClosed(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: other.publicKey,
      }),
    );
    // The sender id is a stable hash of the identity key, so it must agree
    // with the key that was actually used to sign.
    expect(senderIdFor(sender.publicKey)).not.toEqual(
      senderIdFor(other.publicKey),
    );
  });

  it("refuses an envelope with no wrap for this key", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const addressed = recipientKeyPair(suite);
    const stranger = recipientKeyPair(suite);

    const envelope = encrypt(utf8.encode("hi"), [addressed.publicKey], {
      signingSecretKey: sender.secretKey,
      suite,
    });

    expect(keyIdFor(stranger.publicKey)).not.toEqual(
      keyIdFor(addressed.publicKey),
    );
    expectFailsClosed(() =>
      decrypt(envelope, {
        recipientSecretKey: stranger.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
  });

  it("rejects a structurally impossible envelope", () => {
    const opts = {
      recipientSecretKey: new Uint8Array(32),
      senderPublicKey: new Uint8Array(32),
    };
    expectFailsClosed(() => decrypt(new Uint8Array(0), opts));
    expectFailsClosed(() => decrypt(new Uint8Array(4), opts));
    expectFailsClosed(() => decrypt(new Uint8Array(44), opts));
  });
});

describe("tamper detection", () => {
  const suite = DEFAULT_SUITE;
  const sender = signingKeyPair(suite);
  const recipient = recipientKeyPair(suite);
  const envelope = encrypt(utf8.encode("a message worth protecting"), [
    recipient.publicKey,
  ], { signingSecretKey: sender.secretKey, suite });

  const decryptWith = (bytes: Uint8Array): Uint8Array =>
    decrypt(bytes, {
      recipientSecretKey: recipient.secretKey,
      senderPublicKey: sender.publicKey,
    });

  it("rejects a flipped bit anywhere once the checksum is repaired", () => {
    const bodyEnd = envelope.length - CRC_LENGTH;
    const offsets = new Set<number>();
    for (let i = 0; i < 44; i++) offsets.add(i); // the whole header
    for (let i = 1; i < 40; i++) {
      offsets.add(Math.floor((i * bodyEnd) / 40));
    }

    for (const index of offsets) {
      expectFailsClosed(() => decryptWith(flipAndRepair(envelope, index)));
    }
  });

  it("rejects a stale checksum", () => {
    expectFailsClosed(() => decryptWith(flipOnly(envelope, 0)));
    expectFailsClosed(() =>
      decryptWith(flipOnly(envelope, envelope.length - 1)),
    );
  });

  it("rejects truncation and appended bytes", () => {
    expectFailsClosed(() => decryptWith(envelope.subarray(0, envelope.length - 1)));
    expectFailsClosed(() => decryptWith(envelope.subarray(0, 10)));
    const extended = new Uint8Array(envelope.length + 1);
    extended.set(envelope);
    expectFailsClosed(() => decryptWith(extended));
  });

  it("reports each failure as a deliberate Gossip error", () => {
    // A sanity check on the harness above: the untampered envelope must work,
    // so the failures are caused by the tampering and not by bad test setup.
    expect(decode(decryptWith(envelope))).toBe("a message worth protecting");
  });
});

describe("error types stay distinguishable", () => {
  it("uses ParseError for malformed input and VerificationError for identity", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const other = signingKeyPair(suite);
    const recipient = recipientKeyPair(suite);
    const envelope = encrypt(utf8.encode("hi"), [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite,
    });

    expect(() => decrypt(new Uint8Array(4), {
      recipientSecretKey: recipient.secretKey,
      senderPublicKey: sender.publicKey,
    })).toThrow(ParseError);

    expect(() =>
      decrypt(envelope, {
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: other.publicKey,
      }),
    ).toThrow(VerificationError);
  });

  it("never reports a wrong key as a parse failure", () => {
    const suite = DEFAULT_SUITE;
    const sender = signingKeyPair(suite);
    const addressed = recipientKeyPair(suite);
    const stranger = recipientKeyPair(suite);
    const envelope = encrypt(utf8.encode("hi"), [addressed.publicKey], {
      signingSecretKey: sender.secretKey,
      suite,
    });

    expect(() =>
      decrypt(envelope, {
        recipientSecretKey: stranger.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    ).toThrow(VerificationError);
    expect(() =>
      decrypt(envelope, {
        recipientSecretKey: addressed.secretKey,
        senderPublicKey: sender.publicKey,
        context: utf8.encode("wrong"),
      }),
    ).toThrow(CryptoError);
  });
});
