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
  openIndexEntry,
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
  type IndexSealConfig,
  type MessageDecryptor,
} from "../src/gmail/renderer";

const PAGE_ORIGIN = "https://mail.google.com";
const utf8 = new TextEncoder();

interface Harness {
  readonly window: Window;
  readonly document: Document;
  readonly statuses: DecryptStatus[];
  readonly targets: string[];
  start(
    decryptor: MessageDecryptor,
    index?: IndexSealConfig,
  ): ReturnType<typeof startRenderer>;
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
    start: (decryptor, index) =>
      startRenderer({
        window,
        decryptor,
        ...(index !== undefined ? { index } : {}),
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

function request(
  messageId: string,
  ciphertext: string,
  format: "openpgp" | "gossip",
  identity: {
    readonly threadId: string | null;
    readonly subject: string | null;
  } = { threadId: null, subject: null },
) {
  return { type: DECRYPT_REQUEST, messageId, ciphertext, format, ...identity };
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
    // A message that never decrypted has nothing to index: no sealed
    // entry may ride back on a failure (§8).
    expect(frame.statuses[0]).not.toHaveProperty("indexed");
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
    // The §8 identity fields must be present and nullable — a
    // number, or a key present with an undefined value, is a
    // malformed request, not "no thread".
    frame.request({ ...good, threadId: 42 });
    frame.request({ ...good, subject: 7 });
    frame.request({ ...good, threadId: undefined });
    frame.request({ ...good, subject: undefined });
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

describe("the renderer builds and seals the §8 index entry in the frame", () => {
  // A fixed key and salt stand in for the background's derived pair —
  // not secret material, just shapes the seal requires (32 and 16
  // bytes), so the test can open what the frame sealed through the
  // same public API the store reads with.
  const indexKey = new Uint8Array(32).fill(7);
  const indexSalt = new Uint8Array(16).fill(9);

  function gossipMessage(plaintext: Uint8Array): {
    armored: string;
    decryptor: MessageDecryptor;
  } {
    const sender = generateSigningKeyPair(DEFAULT_SUITE.sig);
    const recipient = generateKemKeyPair(DEFAULT_SUITE.kem);
    const envelope = encrypt(plaintext, [recipient.publicKey], {
      signingSecretKey: sender.secretKey,
      suite: DEFAULT_SUITE,
    });
    return {
      armored: armor(envelope, DEFAULT_SUITE.name),
      decryptor: gossipDecryptor({
        recipientSecretKey: recipient.secretKey,
        senderPublicKey: sender.publicKey,
      }),
    };
  }

  it("seals the §7.6 split of the message and rides it back as ciphertext", async () => {
    const subject = "Budget numbers — internal only";
    const body = "The Q4 forecast says 12%. Do not forward this.";
    const { armored, decryptor } = gossipMessage(
      encodeComposePayload({ subject, body }, true).bytes,
    );

    const frame = harness();
    const handle = frame.start(decryptor, {
      key: indexKey,
      salt: indexSalt,
      level: "full",
    });
    const before = Date.now();
    frame.request(
      request("msg-1", armored, "gossip", {
        threadId: "thread-42",
        subject: "Gmail's own subject",
      }),
    );
    await handle.idle();

    // Rendering is unchanged: the index is an addition to what the
    // frame does, not a change to what the user sees.
    expect(frame.bodyText()).toBe(`${subject}\n\n${body}`);

    const status = frame.statuses[0];
    expect(status?.status).toBe("rendered");
    const sealed = status?.indexed;
    expect(sealed).toBeInstanceOf(Uint8Array);

    // The bytes are the entry this store's key opens, split by the
    // §7.6 rule: the payload's own subject and body win over the
    // Gmail header beside it (the payload carries the real subject).
    const entry = openIndexEntry(indexKey, indexSalt, sealed as Uint8Array);
    expect(entry.v).toBe(1);
    expect(entry.threadId).toBe("thread-42");
    expect(entry.subject).toBe(subject);
    expect(entry.body).toBe(body);
    expect(entry.indexedAt).toBeGreaterThanOrEqual(before);
    expect(entry.indexedAt).toBeLessThanOrEqual(Date.now());

    // What crossed the boundary is the ciphertext above; the status
    // itself contains no plaintext (§3).
    expect(JSON.stringify(frame.statuses)).not.toContain("12%");
    expect(JSON.stringify(frame.statuses)).not.toContain("Budget numbers");
    handle.dispose();
  });

  it("stores no body at the subjects-only level — physically absent", async () => {
    const subject = "Quarterly numbers";
    const body = "The body must never reach the store at this level.";
    const { armored, decryptor } = gossipMessage(
      encodeComposePayload({ subject, body }, true).bytes,
    );

    const frame = harness();
    const handle = frame.start(decryptor, {
      key: indexKey,
      salt: indexSalt,
      level: "subjects",
    });
    frame.request(
      request("msg-1", armored, "gossip", {
        threadId: "thread-42",
        subject: null,
      }),
    );
    await handle.idle();

    const entry = openIndexEntry(
      indexKey,
      indexSalt,
      frame.statuses[0]?.indexed as Uint8Array,
    );
    // The subject stays searchable; the body is not written and then
    // merely skipped — it never enters the ciphertext (§8).
    expect(entry.subject).toBe(subject);
    expect(entry.body).toBeNull();
    handle.dispose();
  });

  it("builds no entry at all when the level is off", async () => {
    const { armored, decryptor } = gossipMessage(
      utf8.encode("off means nothing is written"),
    );
    const frame = harness();
    const handle = frame.start(decryptor, {
      key: indexKey,
      salt: indexSalt,
      level: "off",
    });
    frame.request(
      request("msg-1", armored, "gossip", {
        threadId: "thread-42",
        subject: "Still rendered",
      }),
    );
    await handle.idle();

    // Off disables the index, not decryption — and no sealed bytes
    // exist anywhere for a later bug to find (§8).
    expect(frame.bodyText()).toBe("off means nothing is written");
    expect(frame.statuses[0]).not.toHaveProperty("indexed");
    handle.dispose();
  });

  it("builds no entry when the background armed no index key", async () => {
    const { armored, decryptor } = gossipMessage(utf8.encode("read while locked"));
    const frame = harness();
    const handle = frame.start(decryptor);
    frame.request(
      request("msg-1", armored, "gossip", {
        threadId: "thread-42",
        subject: "Subject",
      }),
    );
    await handle.idle();

    // A message read while the index is off or locked is rendered
    // and not indexed: there is no key to seal under, and plaintext
    // is never kept anywhere to seal later (§8).
    expect(frame.bodyText()).toBe("read while locked");
    expect(frame.statuses[0]).not.toHaveProperty("indexed");
    handle.dispose();
  });

  it("indexes nothing when the message has no thread id to link back to", async () => {
    const { armored, decryptor } = gossipMessage(utf8.encode("no thread, no hit"));
    const frame = harness();
    const handle = frame.start(decryptor, {
      key: indexKey,
      salt: indexSalt,
      level: "full",
    });

    frame.request(
      request("msg-1", armored, "gossip", { threadId: null, subject: null }),
    );
    await handle.idle();
    frame.request(
      request("msg-2", armored, "gossip", { threadId: "", subject: "" }),
    );
    await handle.idle();

    // §8: a hit must link back to a thread a user can open. Both
    // messages render; neither can produce an entry.
    expect(frame.statuses).toHaveLength(2);
    for (const status of frame.statuses) {
      expect(status.status).toBe("rendered");
      expect(status).not.toHaveProperty("indexed");
    }
    handle.dispose();
  });

  it("uses Gmail's subject for mail that carries no payload", async () => {
    const alice = await generateIdentityKey({
      name: "Alice",
      email: "alice@example.com",
    });
    const bob = await generateIdentityKey({ name: "Bob", email: "bob@example.com" });
    const plaintext = "Plain OpenPGP mail — no Gossip payload inside.";
    const armored = await pgpEncrypt({
      plaintext,
      recipients: await readPublic(bob.publicKey),
      signingKey: await readPrivate(alice.privateKey),
    });

    const frame = harness();
    const handle = frame.start(
      pgpDecryptor({
        privateKey: await readPrivate(bob.privateKey),
        verificationKeys: await readPublic(alice.publicKey),
      }),
      { key: indexKey, salt: indexSalt, level: "full" },
    );
    frame.request(
      request("msg-1", armored, "openpgp", {
        threadId: "thread-9",
        subject: "From the header",
      }),
    );
    await handle.idle();

    const entry = openIndexEntry(
      indexKey,
      indexSalt,
      frame.statuses[0]?.indexed as Uint8Array,
    );
    // No payload: the whole text is the body, and Gmail's own
    // Subject header — plaintext in the page anyway — is what the
    // entry carries (fill.ts's fallback rule, run here in the frame).
    expect(entry.subject).toBe("From the header");
    expect(entry.body).toBe(plaintext);
    handle.dispose();
  });

  it("fails the message loudly when the injected key cannot seal", async () => {
    const { armored, decryptor } = gossipMessage(
      utf8.encode("must not render as if all was well"),
    );
    const frame = harness();
    const handle = frame.start(decryptor, {
      // 31 bytes: a broken wiring, not a default to fall back to.
      key: new Uint8Array(31).fill(7),
      salt: indexSalt,
      level: "full",
    });
    frame.request(
      request("msg-1", armored, "gossip", {
        threadId: "thread-42",
        subject: "Subject",
      }),
    );
    await handle.idle();

    // Fail loudly (§8): a message the index cannot see must not be
    // shown as if all was well — and the reason names the real
    // problem instead of pretending the decryption failed.
    const status = frame.statuses[0];
    expect(status?.status).toBe("failed");
    expect(status?.reason).toContain("index key");
    expect(status).not.toHaveProperty("indexed");
    expect(frame.bodyText()).toBe("");
    handle.dispose();
  });
});
