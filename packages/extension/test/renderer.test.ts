/**
 * The frame-side renderer, with real crypto in both formats
 * (SPEC.md §3, issue #6 done-when: "encrypted mail decrypts in
 * place").
 *
 * These tests run the actual protocol end to end inside a jsdom
 * window standing in for the opaque frame: a ciphertext request goes
 * in through the `message` event, the decryptor (core's envelope for
 * Gossip, `@gossip/openpgp` for the default format) opens it, the
 * plaintext appears in the frame's own document, and a status — a
 * verdict, never the text — comes back out.
 *
 * What is asserted hardest is what must *not* happen: a failed
 * decrypt renders nothing (and clears anything a previous attempt
 * left), a status payload never contains the plaintext, and messages
 * from any other source or of any other type are dropped.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_SUITE,
  armor,
  encodeComposePayload,
  encrypt,
  generateKemKeyPair,
  generateSigningKeyPair,
  sealCompose,
  type ComposeDecision,
} from "@gossip/core";
import {
  encrypt as pgpEncrypt,
  generateIdentityKey,
  readPrivate,
  readPublic,
} from "@gossip/openpgp";

import {
  DECRYPT_REQUEST,
  DECRYPT_STATUS,
  type DecryptStatus,
} from "../src/gmail/frame";
import {
  gossipDecryptor,
  pgpDecryptor,
  startRenderer,
  type MessageDecryptor,
} from "../src/gmail/renderer";

const PAGE_ORIGIN = "https://mail.google.com";
const utf8 = new TextEncoder();

interface Harness {
  readonly window: Window;
  readonly document: Document;
  readonly statuses: DecryptStatus[];
  readonly targets: string[];
  start(decryptor: MessageDecryptor): ReturnType<typeof startRenderer>;
  request(payload: unknown, origin?: string): void;
  bodyText(): string;
}

function harness(): Harness {
  const dom = new JSDOM("<!doctype html><html><body></body></html>", {
    url: "chrome-extension://gossip/render.html",
  });
  const window = dom.window as unknown as Window;
  const statuses: DecryptStatus[] = [];
  const targets: string[] = [];
  return {
    window,
    document: dom.window.document,
    statuses,
    targets,
    start: (decryptor) =>
      startRenderer({
        window,
        decryptor,
        postStatus: (status, targetOrigin) => {
          statuses.push(status);
          targets.push(targetOrigin);
        },
      }),
    request: (payload, origin = PAGE_ORIGIN) => {
      const MessageEventCtor = (
        dom.window as unknown as {
          MessageEvent: new (type: string, init?: MessageEventInit) => MessageEvent;
        }
      ).MessageEvent;
      const event = new MessageEventCtor("message", { data: payload, origin });
      // The embedding page's window: in a top-level jsdom window the
      // parent is the window itself, which is what the renderer's
      // source check compares against.
      Object.defineProperty(event, "source", { value: dom.window });
      dom.window.dispatchEvent(event);
    },
    bodyText: () => dom.window.document.body.textContent ?? "",
  };
}

function request(messageId: string, ciphertext: string, format: "openpgp" | "gossip") {
  return { type: DECRYPT_REQUEST, messageId, ciphertext, format };
}

describe("the renderer opens a Gossip envelope in place", () => {
  it("renders the plaintext in the frame and posts a valid verdict", async () => {
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const plaintext = "Lunch at noon? Bring the good mustard.";
    const envelope = encrypt(utf8.encode(plaintext), [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite: DEFAULT_SUITE,
    });
    const armored = armor(envelope, DEFAULT_SUITE.name);

    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
    frame.request(request("msg-1", armored, "gossip"));
    await handle.idle();

    // In place: the frame's own document holds the plaintext.
    expect(frame.bodyText()).toBe(plaintext);
    expect(frame.document.querySelector("p")?.textContent).toBe(plaintext);

    // Out: a status with the verdict — and nothing else. The payload
    // must not contain a byte of what it is a verdict about.
    expect(frame.statuses).toEqual([
      { type: DECRYPT_STATUS, messageId: "msg-1", status: "rendered", signature: "valid" },
    ]);
    expect(frame.targets).toEqual([PAGE_ORIGIN]);
    expect(JSON.stringify(frame.statuses)).not.toContain("mustard");
    expect(JSON.stringify(frame.statuses)).not.toContain("Lunch");
    handle.dispose();
  });

  it("fails closed for a message from the wrong sender", async () => {
    const realSender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const impostor = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const envelope = encrypt(utf8.encode("not for you"), [recipient.publicKey], {
      signingSecretKey: realSender.secretKey,
      suite: DEFAULT_SUITE,
    });

    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        // The pin says someone else — core checks the sender id
        // before deriving any key material (§2.2).
        senderPublicKey: impostor.publicKey,
      }),
    );
    frame.request(request("msg-1", armor(envelope, DEFAULT_SUITE.name), "gossip"));
    await handle.idle();

    expect(frame.bodyText()).toBe("");
    expect(frame.statuses).toEqual([
      {
        type: DECRYPT_STATUS,
        messageId: "msg-1",
        status: "failed",
        reason: expect.stringContaining("sender") as unknown as string,
        // A verification failure is exactly what may claim
        // `invalid` (§7.5) — nothing else is.
        signature: "invalid",
      },
    ]);
    handle.dispose();
  });

  it("renders nothing for malformed ciphertext and carries no verdict", async () => {
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );

    const garbage = armor(new Uint8Array([1, 2, 3, 4]), DEFAULT_SUITE.name);
    frame.request(request("msg-1", garbage, "gossip"));
    await handle.idle();

    expect(frame.bodyText()).toBe("");
    expect(frame.statuses).toHaveLength(1);
    const status = frame.statuses[0];
    expect(status?.status).toBe("failed");
    // A parse failure proves nothing about signatures — the status
    // must not carry a verdict the badge would then repeat.
    expect(status?.signature).toBeUndefined();
    expect(typeof status?.reason).toBe("string");
    handle.dispose();
  });

  it("refuses a format its decryptor does not own", async () => {
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
    frame.request(request("msg-1", "-----BEGIN PGP MESSAGE-----", "openpgp"));
    await handle.idle();

    expect(frame.bodyText()).toBe("");
    expect(frame.statuses[0]?.status).toBe("failed");
    expect(frame.statuses[0]?.signature).toBeUndefined();
    handle.dispose();
  });

  it("clears a failed stage before a later attempt succeeds", async () => {
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const envelope = encrypt(utf8.encode("second try"), [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite: DEFAULT_SUITE,
    });

    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
    frame.request(request("msg-1", "not even armor", "gossip"));
    await handle.idle();
    expect(frame.bodyText()).toBe("");

    frame.request(
      request("msg-2", armor(envelope, DEFAULT_SUITE.name), "gossip"),
    );
    await handle.idle();
    expect(frame.bodyText()).toBe("second try");
    expect(frame.statuses.map((s) => s.status)).toEqual(["failed", "rendered"]);
    handle.dispose();
  });
});

describe("the renderer opens an OpenPGP message in place", () => {
  it("renders a signed message and posts a valid verdict", async () => {
    const alice = await generateIdentityKey({
      name: "Alice",
      email: "alice@example.com",
    });
    const bob = await generateIdentityKey({ name: "Bob", email: "bob@example.com" });
    const armored = await pgpEncrypt({
      plaintext: "the default format, decrypted in place",
      recipients: await readPublic(bob.publicKey),
      signingKey: await readPrivate(alice.privateKey),
    });

    const frame = harness();
    const handle = frame.start(
      pgpDecryptor({
        privateKey: await readPrivate(bob.privateKey),
        verificationKeys: await readPublic(alice.publicKey),
      }),
    );
    frame.request(request("msg-1", armored, "openpgp"));
    await handle.idle();

    expect(frame.bodyText()).toBe("the default format, decrypted in place");
    expect(frame.statuses).toEqual([
      { type: DECRYPT_STATUS, messageId: "msg-1", status: "rendered", signature: "valid" },
    ]);
    expect(JSON.stringify(frame.statuses)).not.toContain("default format");
    handle.dispose();
  });

  it("renders an unsigned message with no verdict at all", async () => {
    const bob = await generateIdentityKey({ name: "Bob", email: "bob@example.com" });
    const armored = await pgpEncrypt({
      plaintext: "no signature on this one",
      recipients: await readPublic(bob.publicKey),
    });

    const frame = harness();
    const handle = frame.start(
      pgpDecryptor({ privateKey: await readPrivate(bob.privateKey) }),
    );
    frame.request(request("msg-1", armored, "openpgp"));
    await handle.idle();

    expect(frame.bodyText()).toBe("no signature on this one");
    const status = frame.statuses[0];
    expect(status?.status).toBe("rendered");
    // No signature was checked, so none is claimed (§7.5).
    expect(status?.signature).toBeUndefined();
    handle.dispose();
  });
});

describe("the renderer's intake filter", () => {
  it("ignores anything that is not a well-formed request from the parent", async () => {
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );

    const good = request("msg-1", "whatever", "gossip");
    frame.request({ ...good, type: "gossip-plaintext" });
    frame.request({ ...good, ciphertext: 42 });
    frame.request({ ...good, format: "rot13" });
    frame.request({ ...good, messageId: 7 });
    frame.request(null);
    frame.request("gossip-decrypt-request");

    // Wrong source: not the embedding page's window.
    const MessageEventCtor = (
      frame.window as unknown as {
        MessageEvent: new (type: string, init?: MessageEventInit) => MessageEvent;
      }
    ).MessageEvent;
    const foreign = new MessageEventCtor("message", {
      data: good,
      origin: PAGE_ORIGIN,
    });
    Object.defineProperty(foreign, "source", { value: {} });
    frame.window.dispatchEvent(foreign);

    await handle.idle();
    expect(frame.statuses).toEqual([]);
    expect(frame.bodyText()).toBe("");
    handle.dispose();

    // And after dispose, even a good request is not handled.
    const after = harness();
    const stopped = after.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
    stopped.dispose();
    after.request(request("msg-1", "x", "gossip"));
    await stopped.idle();
    expect(after.statuses).toEqual([]);
  });
});

describe("the frame renders the compose payload as the message (§7.6)", () => {
  it("shows the subject and body Gossip composed; the status stays clean", async () => {
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const subject = "Budget numbers — internal only";
    const body = "The Q4 forecast says 12%. Do not forward this.";
    const payload = encodeComposePayload({ subject, body }, true);
    const decision: Extract<ComposeDecision, { action: "send" }> = {
      action: "send",
      format: "gossip",
      recipients: [
        {
          address: "carol@example.com",
          mode: "post-quantum",
          badge: null,
          verified: true,
        },
      ],
      downgraded: false,
      warnUnverified: false,
    };
    // What the compose side seals (§7.6) is what the read side shows:
    // one `sealCompose` → one frame render, payload decoded back to
    // the subject and body the sender typed.
    const armored = sealCompose({
      decision,
      payload: payload.bytes,
      kemPublicKeys: [recipient.publicKey],
      signingSecretKey: sender.secretKey,
    });

    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
    frame.request(request("msg-1", armored, "gossip"));
    await handle.idle();

    expect(frame.bodyText()).toBe(`${subject}\n\n${body}`);
    // Line breaks survive HTML's whitespace rules (§7.6) — set
    // through the CSSOM, with no parsing surface added.
    expect(frame.document.querySelector("p")?.style.whiteSpace).toBe(
      "pre-wrap",
    );
    // The verdict travels, the message does not (§3): no status may
    // contain what it is a verdict about.
    expect(frame.statuses).toEqual([
      {
        type: DECRYPT_STATUS,
        messageId: "msg-1",
        status: "rendered",
        signature: "valid",
      },
    ]);
    expect(JSON.stringify(frame.statuses)).not.toContain("Budget numbers");
    expect(JSON.stringify(frame.statuses)).not.toContain("12%");
    handle.dispose();
  });

  it("shows only the body when the subject stayed out of the payload", async () => {
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const body = "Subject left in the clear by explicit choice.";
    const payload = encodeComposePayload({ subject: null, body }, false);
    const envelope = encrypt(payload.bytes, [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite: DEFAULT_SUITE,
    });
    const armored = armor(envelope, DEFAULT_SUITE.name);

    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
    frame.request(request("msg-1", armored, "gossip"));
    await handle.idle();

    // Body only — no stray blank lines where the subject would be.
    expect(frame.bodyText()).toBe(body);
    handle.dispose();
  });

  it("renders other clients' mail raw, line breaks intact", async () => {
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    // Not a payload: no version, no shape — this is what another
    // OpenPGP client sent, and it must arrive exactly as written.
    const plaintext = "Dear Carol,\n\nThe invoice is attached.\n— Bob";
    const envelope = encrypt(utf8.encode(plaintext), [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite: DEFAULT_SUITE,
    });
    const armored = armor(envelope, DEFAULT_SUITE.name);

    const frame = harness();
    const handle = frame.start(
      gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    );
    frame.request(request("msg-1", armored, "gossip"));
    await handle.idle();

    expect(frame.bodyText()).toBe(plaintext);
    expect(frame.document.querySelector("p")?.style.whiteSpace).toBe(
      "pre-wrap",
    );
    handle.dispose();
  });
});
