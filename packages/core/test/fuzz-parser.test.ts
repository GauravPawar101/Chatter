/**
 * Fuzzing for the two parsers.
 *
 * `parseEnvelope` runs on bytes that arrived from the network, so the contract
 * is: it throws {@link ParseError} or it returns a structurally valid envelope,
 * and nothing else ever escapes. `parseInner` runs *after* the AEAD tag has
 * been checked, where a stray exception would be a bug in code that has
 * already been told the bytes are authentic — so it gets the same treatment.
 *
 * fast-check is seeded from vitest's `--seed`, so a failure is reproducible.
 */

import { describe, expect, it } from "vitest";
import fc from "fast-check";

import {
  GossipError,
  MAX_RECIPIENTS,
  ParseError,
  SUITES,
  base64Decode,
  dearmor,
  decrypt,
  encrypt,
  generateKemKeyPair,
  generateSigningKeyPair,
  parseEnvelope,
  parseInner,
  type Suite,
} from "../src/index";
import { ARMOR_BEGIN, ARMOR_END } from "../src/armor";

/** Fail unless `run` throws, and throws exactly a {@link ParseError}. */
function mustThrowParseError(run: () => unknown): void {
  let thrown: unknown = null;
  try {
    run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(ParseError);
}

/** Fail if `run` throws anything other than a {@link ParseError}. */
function onlyParseErrors(run: () => unknown): void {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(ParseError);
  }
}

describe("parseEnvelope fuzzing", () => {
  it("rejects arbitrary byte strings with ParseError only", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 600 }), (bytes) => {
        mustThrowParseError(() => parseEnvelope(bytes));
      }),
      { numRuns: 400 },
    );
  });

  it("rejects buffers that start with a plausible header", () => {
    // Getting past the magic and the version check is the interesting case:
    // it exercises the component-id allowlist, the suite registry, the
    // recipient-count bounds, and the length arithmetic.
    const header = new Uint8Array([
      0x47, 0x53, 0x50, 0x31, // "GSP1"
      1, // version
    ]);
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 39, maxLength: 400 }),
        (rest) => {
          const bytes = new Uint8Array(header.length + rest.length);
          bytes.set(header);
          bytes.set(rest, header.length);
          mustThrowParseError(() => parseEnvelope(bytes));
        },
      ),
      { numRuns: 400 },
    );
  });

  it("returns views into its input rather than copies", () => {
    const suite: Suite = SUITES[0]!;
    const sender = generateSigningKeyPair(suite.sig);
    const recipient = generateKemKeyPair(suite.kem);
    const envelope = encrypt(new Uint8Array([1, 2, 3]), [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite,
    });

    const parsed = parseEnvelope(envelope);
    expect(parsed.header.buffer).toBe(envelope.buffer);
    expect(parsed.ciphertext.buffer).toBe(envelope.buffer);
    expect(parsed.recipients[0]!.cipherText.buffer).toBe(envelope.buffer);
  });
});

describe("parseInner fuzzing", () => {
  it("rejects arbitrary bodies with ParseError only, for every suite", () => {
    for (const suite of SUITES) {
      fc.assert(
        fc.property(
          fc.uint8Array({ maxLength: 400 }),
          fc.integer({ min: 0, max: 3 }),
          (bytes, flags) => {
            onlyParseErrors(() => parseInner(bytes, suite, flags));
          },
        ),
        { numRuns: 300 },
      );
    }
  });

  it("never accepts a body whose declared lengths do not fit", () => {
    const suite = SUITES[0]!;
    // A huge declared message length with a tiny buffer is the classic way to
    // turn a parser bug into an out-of-bounds read.
    const bytes = new Uint8Array([
      0x7f, 0xff, 0xff, 0xff, // message length = 2^31 - 1
      0, 0, 0, 0,
    ]);
    mustThrowParseError(() => parseInner(bytes, suite, 0));
  });
});

describe("armor and base64 fuzzing", () => {
  it("dearmor only ever throws ParseError", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 120 }), (body) => {
        const text = `${ARMOR_BEGIN}\nVersion: 1\n\n${body}\n${ARMOR_END}\n`;
        onlyParseErrors(() => dearmor(text));
      }),
      { numRuns: 400 },
    );
  });

  it("base64Decode only ever throws ParseError", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 120 }), (text) => {
        onlyParseErrors(() => base64Decode(text));
      }),
      { numRuns: 400 },
    );
  });
});

describe("encrypt/decrypt properties", () => {
  const suite: Suite = SUITES[0]!;
  const sender = generateSigningKeyPair(suite.sig);
  const recipient = generateKemKeyPair(suite.kem);

  it("round-trips any message", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 1500 }), (message) => {
        const envelope = encrypt(message, [recipient.publicKey], {
          signingSecretKey: sender.secretKey,
          suite,
        });
        const opened = decrypt(envelope, {
          recipientSecretKey: recipient.secretKey,
          senderPublicKey: sender.publicKey,
        });
        expect(opened).toEqual(message);
      }),
      { numRuns: 40 },
    );
  });

  it("never returns plaintext from a tampered envelope", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 300 }),
        fc.nat({ max: 2000 }),
        (message, rawIndex) => {
          const envelope = encrypt(message, [recipient.publicKey], {
            signingSecretKey: sender.secretKey,
            suite,
          });
          const index = rawIndex % envelope.length;
          const tampered = Uint8Array.from(envelope);
          tampered[index] = tampered[index]! ^ 0x01;

          let opened: Uint8Array | null = null;
          let thrown: unknown = null;
          try {
            opened = decrypt(tampered, {
              recipientSecretKey: recipient.secretKey,
              senderPublicKey: sender.publicKey,
            });
          } catch (error) {
            thrown = error;
          }
          expect(opened).toBeNull();
          expect(thrown).toBeInstanceOf(GossipError);
        },
      ),
      { numRuns: 60 },
    );
  });

  it("rejects an empty recipient list and an oversized one", () => {
    expect(() =>
      encrypt(new Uint8Array(1), [], { signingSecretKey: sender.secretKey }),
    ).toThrow();

    const tooMany = Array.from({ length: MAX_RECIPIENTS + 1 }, () => recipient.publicKey);
    expect(() =>
      encrypt(new Uint8Array(1), tooMany, {
        signingSecretKey: sender.secretKey,
      }),
    ).toThrow();
  });
});
