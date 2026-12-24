/**
 * The reading pipeline against the Gmail snapshot (SPEC.md §7.5,
 * issue #6 done-when: "encrypted mail decrypts in place, signature
 * badge is correct").
 *
 * This is the layer where detection (§2.5), the reading decision
 * (§7.5), the badge (§7.5), the banner, and the thread memory meet
 * Gmail-shaped markup. Each test drives a message root from the
 * checked-in fixture through `readMessage` and asserts what the user
 * would see: a banner with the right badge, a decrypt that lands in
 * the callback carrying the exact block, a remembered choice that
 * changes the next decision, or nothing at all.
 *
 * The plaintext boundary is asserted from this side too: the pipeline
 * hands out ciphertext (which it read off the page) and never handles
 * plaintext — there is no parameter, return field, or DOM node in
 * which it could.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  applySignatureVerdict,
  badgeFor,
  memoryThreadStore,
  mountDecryptionFrame,
  readMessage,
  type ReadingPorts,
} from "../src/gmail/reader";
import { findBanner } from "../src/gmail/banner";
import { DECRYPT_REQUEST } from "../src/gmail/frame";
import { GMAIL_SELECTORS } from "../src/gmail/selectors";

const FIXTURES = import.meta.glob("./fixtures/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FIXTURE_PATH = "./fixtures/gmail-conversation.html";

/** The renderer page URL; production builds it with `chrome.runtime.getURL`. */
const RENDER_URL = "chrome-extension://test-extension-id/render.html";

function page(): Document {
  const html = FIXTURES[FIXTURE_PATH];
  if (typeof html !== "string") {
    throw new Error(`canary fixture ${FIXTURE_PATH} is missing`);
  }
  return new JSDOM(html).window.document;
}

function messageRoots(doc: Document): Element[] {
  return [...doc.querySelectorAll(GMAIL_SELECTORS.messageRoot)];
}

function ports(overrides: Partial<ReadingPorts> = {}): ReadingPorts {
  return {
    mode: "banner",
    threads: memoryThreadStore(),
    contact: () => null,
    ...overrides,
  };
}

interface DecryptCall {
  readonly text: string;
  readonly format: "openpgp" | "gossip";
  readonly threadId: string | null;
}

function collector(): {
  readonly calls: DecryptCall[];
  readonly onDecrypt: (
    block: { text: string; format: "openpgp" | "gossip" },
    threadId: string | null,
  ) => void;
} {
  const calls: DecryptCall[] = [];
  return {
    calls,
    onDecrypt: (block, threadId) => {
      calls.push({ ...block, threadId });
    },
  };
}

describe("readMessage — one pass over one message", () => {
  it("shows the banner for an OpenPGP message under the default mode", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const sink = collector();

    const outcome = readMessage(first, ports(), sink.onDecrypt);

    expect(outcome).toEqual({
      state: "encrypted",
      format: "openpgp",
      action: "show-banner",
      reason: "mode-banner",
      // Unknown sender: no pin, no bundle → the honest capability
      // answer is classical-only, not a guess at trust (§4.6).
      badge: "classical-only",
      threadId: "synthetic-msg-0001",
    });
    const banner = findBanner(first);
    expect(banner?.querySelector("[data-gossip-action='decrypt']")).not.toBeNull();
    // Nothing decrypted yet: the pipeline only *offers*.
    expect(sink.calls).toEqual([]);
  });

  it("shows the banner for a Gossip envelope message too", () => {
    const doc = page();
    const [, second] = messageRoots(doc);
    if (second === undefined) {
      throw new Error("fixture lost its messages");
    }
    const outcome = readMessage(second, ports(), collector().onDecrypt);
    expect(outcome.state).toBe("encrypted");
    if (outcome.state !== "encrypted") {
      throw new Error("unreachable");
    }
    expect(outcome.format).toBe("gossip");
    expect(outcome.threadId).toBe("synthetic-msg-0002");
    expect(findBanner(second)).not.toBeNull();
  });

  it("decrypts in place when the banner's Decrypt is clicked", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const threads = memoryThreadStore();
    const sink = collector();
    const store = ports({ threads });

    readMessage(first, store, sink.onDecrypt);
    const button = findBanner(first)?.querySelector<HTMLButtonElement>(
      "[data-gossip-action='decrypt']",
    );
    if (button === null || button === undefined) {
      throw new Error("banner lost its Decrypt button");
    }
    button.click();

    // The choice is remembered for the thread (§7.5)…
    expect(threads.get("synthetic-msg-0001")).toBe("decrypt");
    // …and the block handed to the decrypt path is the message's own
    // ciphertext, byte for byte, in the format detection reported.
    expect(sink.calls).toHaveLength(1);
    expect(sink.calls[0]?.format).toBe("openpgp");
    expect(sink.calls[0]?.text).toContain("-----BEGIN PGP MESSAGE-----");
    expect(sink.calls[0]?.text).toContain("-----END PGP MESSAGE-----");
    expect(sink.calls[0]?.threadId).toBe("synthetic-msg-0001");
  });

  it("remembers Leave plain per thread and stops offering", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const threads = memoryThreadStore();
    const sink = collector();
    const store = ports({ threads });

    readMessage(first, store, sink.onDecrypt);
    const button = findBanner(first)?.querySelector<HTMLButtonElement>(
      "[data-gossip-action='leave-plain']",
    );
    if (button === null || button === undefined) {
      throw new Error("banner lost its Leave plain button");
    }
    button.click();
    expect(threads.get("synthetic-msg-0001")).toBe("plain");
    expect(findBanner(first)).toBeNull();
    expect(sink.calls).toEqual([]);

    // Next pass over the same thread: no banner, no decrypt — the
    // memory wins over the mode (§7.5).
    const again = readMessage(first, store, sink.onDecrypt);
    expect(again.state).toBe("encrypted");
    if (again.state !== "encrypted") {
      throw new Error("unreachable");
    }
    expect(again.action).toBe("leave-plain");
    expect(again.reason).toBe("thread-choice");
    expect(findBanner(first)).toBeNull();
    expect(sink.calls).toEqual([]);
  });

  it("auto-decrypts a verified contact under auto-verified, no banner", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const sink = collector();
    const store = ports({
      mode: "auto-verified",
      contact: (address) =>
        address === "alice@example.com"
          ? { verified: true, hasGossipBundle: true }
          : null,
    });

    const outcome = readMessage(first, store, sink.onDecrypt);
    expect(outcome).toMatchObject({
      action: "auto-decrypt",
      reason: "verified-contact",
      // Pre-decryption the signature has not been checked, so the
      // honest badge from the §7.5 table is unverified — identity-
      // signed is only ever claimed once a check comes back valid
      // (badgeFor, post-decrypt).
      badge: "unverified",
    });
    expect(findBanner(first)).toBeNull();
    expect(sink.calls).toHaveLength(1);
    expect(sink.calls[0]?.format).toBe("openpgp");
  });

  it("banners the unverified sender under auto-verified — the TOFU gap", () => {
    const doc = page();
    const [, second] = messageRoots(doc);
    if (second === undefined) {
      throw new Error("fixture lost its messages");
    }
    const sink = collector();
    const store = ports({
      mode: "auto-verified",
      // Pinned and bundle-bearing, but the user has not compared
      // words yet (§7.3): signature state at banner time is none, so
      // the badge must say unverified, never identity-signed.
      contact: () => ({ verified: false, hasGossipBundle: true }),
    });

    const outcome = readMessage(second, store, sink.onDecrypt);
    expect(outcome).toMatchObject({
      action: "show-banner",
      reason: "unverified-contact",
      badge: "unverified",
    });
    expect(findBanner(second)).not.toBeNull();
    expect(sink.calls).toEqual([]);
  });

  it("never mode leaves the message exactly as Gmail rendered it", () => {
    const doc = page();
    const roots = messageRoots(doc);
    const sink = collector();
    const threads = memoryThreadStore({ "synthetic-msg-0001": "decrypt" });
    const store = ports({ mode: "never", threads });

    for (const root of roots) {
      const outcome = readMessage(root, store, sink.onDecrypt);
      expect(outcome).toMatchObject({ action: "leave-plain", reason: "mode-never" });
      expect(findBanner(root)).toBeNull();
    }
    // The kill switch even beats the remembered choice — and the
    // memory itself is left untouched for when the switch is off.
    expect(threads.get("synthetic-msg-0001")).toBe("decrypt");
    expect(sink.calls).toEqual([]);
    expect(doc.querySelectorAll("[data-gossip-frame]").length).toBe(0);
  });

  it("marks a truncated block instead of offering to decrypt it", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    // Cut the ciphertext off mid-block: what a mail client that
    // mangled the message produces (§2.5's truncated case).
    const body = first.querySelector(GMAIL_SELECTORS.messageBody);
    if (body === null) {
      throw new Error("fixture lost a body");
    }
    body.textContent = "-----BEGIN PGP MESSAGE-----\nhQIMAbroken halfway";

    const sink = collector();
    const outcome = readMessage(first, ports(), sink.onDecrypt);
    expect(outcome).toEqual({ state: "truncated", format: "openpgp" });
    expect(first.getAttribute("data-gossip-truncated")).toBe("openpgp");
    // No Decrypt button for ciphertext that cannot be decrypted.
    expect(findBanner(first)).toBeNull();
    expect(sink.calls).toEqual([]);
  });

  it("leaves a plain message entirely alone", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const body = first.querySelector(GMAIL_SELECTORS.messageBody);
    if (body === null) {
      throw new Error("fixture lost a body");
    }
    body.textContent = "Lunch at noon?";

    const sink = collector();
    expect(readMessage(first, ports(), sink.onDecrypt)).toEqual({ state: "none" });
    expect(findBanner(first)).toBeNull();
    expect(first.hasAttribute("data-gossip-truncated")).toBe(false);
    expect(sink.calls).toEqual([]);
  });

  it("fails loudly, naming the selector, when the body is gone", () => {
    const doc = page();
    const orphan = doc.createElement("div");
    orphan.setAttribute("data-legacy-message-id", "msg-x");
    doc.body.appendChild(orphan);

    expect(() => readMessage(orphan, ports(), collector().onDecrypt)).toThrow(
      new RegExp(GMAIL_SELECTORS.messageBody),
    );
  });

  it("carries no plaintext anywhere — ciphertext out, nothing else", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const sink = collector();
    readMessage(first, ports(), sink.onDecrypt);
    // Click Decrypt: the pipeline must hand the decrypt path the
    // *ciphertext block*, never a decrypted form of it.
    findBanner(first)?.querySelector<HTMLButtonElement>(
      "[data-gossip-action='decrypt']",
    )?.click();

    const block = sink.calls[0]?.text ?? "";
    expect(block).toContain("-----BEGIN PGP MESSAGE-----");
    expect(block).not.toContain("Lunch");
  });
});

describe("applySignatureVerdict — identity-signed only after a check", () => {
  function bannerPage(): {
    root: Element;
    ports: ReadingPorts;
    sink: ReturnType<typeof collector>;
  } {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const store = ports({
      contact: (address) =>
        address === "alice@example.com"
          ? { verified: true, hasGossipBundle: true }
          : null,
    });
    const sink = collector();
    readMessage(first, store, sink.onDecrypt);
    return { root: first, ports: store, sink };
  }

  it("upgrades the banner badge when the ack reports a valid signature", () => {
    const { root, ports: store } = bannerPage();
    const badge = applySignatureVerdict(root, store, {
      type: "gossip-decrypt-status",
      messageId: "synthetic-msg-0001",
      status: "rendered",
      signature: "valid",
    });
    // Verified contact + valid signature: the one combination that
    // may claim identity-signed (§7.5) — and only now, after the
    // check, never at banner time.
    expect(badge).toBe("identity-signed");
    const span = findBanner(root)?.querySelector("[data-gossip-badge]");
    expect(span?.getAttribute("data-gossip-badge")).toBe("identity-signed");
    expect(span?.textContent).toBe("Identity-signed");
  });

  it("keeps unverified when the signature failed, even for a verified contact", () => {
    const { root, ports: store } = bannerPage();
    const badge = applySignatureVerdict(root, store, {
      type: "gossip-decrypt-status",
      messageId: "synthetic-msg-0001",
      status: "failed",
      signature: "invalid",
    });
    expect(badge).toBe("unverified");
    const span = findBanner(root)?.querySelector("[data-gossip-badge]");
    expect(span?.getAttribute("data-gossip-badge")).toBe("unverified");
  });

  it("changes nothing when the ack carries no verdict", () => {
    const { root, ports: store } = bannerPage();
    const before = findBanner(root)?.querySelector("[data-gossip-badge]")
      ?.getAttribute("data-gossip-badge");
    const badge = applySignatureVerdict(root, store, {
      type: "gossip-decrypt-status",
      messageId: "synthetic-msg-0001",
      status: "rendered",
    });
    expect(badge).toBeNull();
    const after = findBanner(root)?.querySelector("[data-gossip-badge]")
      ?.getAttribute("data-gossip-badge");
    expect(after).toBe(before);
  });
});

describe("badgeFor — one computation for banner and post-decrypt", () => {
  it("answers the §7.5 table from contact state and signature", () => {
    const verifiedBundle = ports({
      contact: () => ({ verified: true, hasGossipBundle: true }),
    });
    const unverifiedBundle = ports({
      contact: () => ({ verified: false, hasGossipBundle: true }),
    });
    const pgpOnly = ports({
      contact: () => ({ verified: true, hasGossipBundle: false }),
    });
    const unknown = ports();

    expect(badgeFor(verifiedBundle, "a@b.c", "valid")).toBe("identity-signed");
    expect(badgeFor(verifiedBundle, "a@b.c", "invalid")).toBe("unverified");
    expect(badgeFor(verifiedBundle, "a@b.c", "none")).toBe("unverified");
    // TOFU: valid signature, words not compared yet.
    expect(badgeFor(unverifiedBundle, "a@b.c", "valid")).toBe("unverified");
    // Capability is permanent (§4.6).
    expect(badgeFor(pgpOnly, "a@b.c", "valid")).toBe("classical-only");
    // Unknown sender: no pin, no bundle.
    expect(badgeFor(unknown, "a@b.c", "valid")).toBe("classical-only");
    expect(badgeFor(unknown, "", "none")).toBe("classical-only");
  });
});

describe("mountDecryptionFrame — ciphertext into the opaque frame", () => {
  it("appends a sandboxed frame and passes the block, not a plaintext", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const frame = mountDecryptionFrame(
      first,
      { text: "-----BEGIN PGP MESSAGE-----\nfake\n-----END PGP MESSAGE-----\n", format: "openpgp" },
      "synthetic-msg-0001",
      RENDER_URL,
    );

    expect(frame.parentElement).toBe(first);
    // No allow-same-origin: opaque origin, so the content script
    // cannot read back whatever the renderer writes (§3).
    expect(frame.getAttribute("sandbox")).toBe("allow-scripts");
    expect(frame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(frame.src).toContain("/render.html");
    expect(frame.getAttribute("data-gossip-frame")).toBe("1");
  });

  it("sends the thread id and subject the frame needs to build the §8 entry", () => {
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    // Capture the real payload through the real call path: the frame
    // is built by the code under test, so its `contentWindow` is
    // swapped for a recorder *before* the mount runs and restored
    // after (frame.test pins what `requestDecryption` puts on the
    // wire; this pins that the mount fills those fields in from the
    // message root).
    const posted: unknown[] = [];
    const view = doc.defaultView;
    if (view === null) {
      throw new Error("fixture document has no window");
    }
    const proto = view.HTMLIFrameElement.prototype;
    const original = Object.getOwnPropertyDescriptor(proto, "contentWindow");
    Object.defineProperty(proto, "contentWindow", {
      configurable: true,
      get: () => ({
        postMessage: (data: unknown) => {
          posted.push(data);
        },
      }),
    });
    try {
      mountDecryptionFrame(
        first,
        {
          text: "-----BEGIN PGP MESSAGE-----\nfake\n-----END PGP MESSAGE-----\n",
          format: "openpgp",
        },
        "msg-0",
        RENDER_URL,
      );
    } finally {
      if (original !== undefined) {
        Object.defineProperty(proto, "contentWindow", original);
      }
    }

    // The message id and the thread id are distinct fields; Gmail's
    // subject heading lives inside the message root, so both facts
    // come from the root the frame was mounted into (§8 fill).
    expect(posted).toEqual([
      {
        type: DECRYPT_REQUEST,
        messageId: "msg-0",
        ciphertext: "-----BEGIN PGP MESSAGE-----\nfake\n-----END PGP MESSAGE-----\n",
        format: "openpgp",
        threadId: "synthetic-msg-0001",
        subject: "Lunch on Thursday",
      },
    ]);
  });

  it("re-sends the request once when the frame finishes loading", () => {
    // A fresh iframe starts at about:blank, where no listener exists:
    // the immediate post can be lost to the frame's own navigation.
    // The load-time resend is what guarantees delivery, and it must
    // be bounded — one resend, not one per event.
    const doc = page();
    const [first] = messageRoots(doc);
    if (first === undefined) {
      throw new Error("fixture lost its messages");
    }
    const posted: unknown[] = [];
    const view = doc.defaultView;
    if (view === null) {
      throw new Error("fixture document has no window");
    }
    const proto = view.HTMLIFrameElement.prototype;
    const original = Object.getOwnPropertyDescriptor(proto, "contentWindow");
    Object.defineProperty(proto, "contentWindow", {
      configurable: true,
      get: () => ({
        postMessage: (data: unknown) => {
          posted.push(data);
        },
      }),
    });
    try {
      const frame = mountDecryptionFrame(
        first,
        { text: "-----BEGIN PGP MESSAGE-----\nfake\n-----END PGP MESSAGE-----\n", format: "openpgp" },
        "msg-1",
        RENDER_URL,
      );
      expect(posted).toHaveLength(1);
      frame.dispatchEvent(new view.Event("load"));
      frame.dispatchEvent(new view.Event("load"));
    } finally {
      if (original !== undefined) {
        Object.defineProperty(proto, "contentWindow", original);
      }
    }
    // Exactly two sends: the immediate one and the first load. The
    // duplicate is safe by construction — the renderer empties its
    // stage before every attempt and the §8 entry overwrites itself.
    expect(posted).toHaveLength(2);
    expect(posted[1]).toEqual(posted[0]);
  });
});
