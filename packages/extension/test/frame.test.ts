/**
 * The frame message protocol (SPEC.md §3, issue #6 deliverable 3:
 * "content scripts never see key material or plaintext").
 *
 * The frame is the only place plaintext exists, so the boundary is
 * tested from the content-script side: what goes *in* is the
 * ciphertext the page already showed everyone, and what comes *out*
 * is a status ack — never a message carrying text. Every other
 * message shape (wrong origin, wrong source, wrong type, a status
 * missing its fields) must be dropped before it can reach a handler.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it, vi } from "vitest";

import {
  DECRYPT_REQUEST,
  DECRYPT_STATUS,
  OPAQUE_ORIGIN,
  createSecureFrame,
  listenForFrameEvents,
  requestDecryption,
  type DecryptStatus,
} from "../src/gmail/frame";

/** The renderer page URL a production content script builds with
 * `chrome.runtime.getURL("render.html")` — injected per install. */
const RENDER_URL = "chrome-extension://test-extension-id/render.html";

function page(): { document: Document; window: Window } {
  const dom = new JSDOM("<!doctype html><html><body></body></html>", {
    url: "about:blank",
  });
  return { document: dom.window.document, window: dom.window as unknown as Window };
}

function stubFrame(overrides: Partial<{ contentWindow: Window | null }> = {}): HTMLIFrameElement {
  return {
    contentWindow: "contentWindow" in overrides ? overrides.contentWindow : null,
  } as unknown as HTMLIFrameElement;
}

describe("createSecureFrame", () => {
  it("builds an opaque-origin frame pointed at the extension renderer", () => {
    const { document } = page();
    const frame = createSecureFrame(document, RENDER_URL);

    expect(frame.getAttribute("sandbox")).toBe("allow-scripts");
    expect(frame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(frame.getAttribute("data-gossip-frame")).toBe("1");
    expect(frame.getAttribute("title")).toBe("Gossip decrypted message");
    // The URL is injected, never hardcoded: the extension id differs
    // per install, so a constant could only ever be a placeholder.
    expect(frame.src).toBe(RENDER_URL);
    // Built as an element, never from a markup string — the same
    // rule the banner follows: nothing is ever parsed as HTML.
    expect(frame.tagName).toBe("IFRAME");
  });

  it("refuses to build a frame without a document", () => {
    expect(() => createSecureFrame(null as never, RENDER_URL)).toThrow(
      /needs a document/,
    );
  });

  it("refuses to build a frame without a renderer URL", () => {
    const { document } = page();
    expect(() => createSecureFrame(document, "")).toThrow(/renderer page URL/);
  });
});

describe("requestDecryption", () => {
  it("posts the ciphertext block to the opaque frame, addressable at all", () => {
    const postMessage = vi.fn();
    const frame = stubFrame({
      contentWindow: { postMessage } as unknown as Window,
    });

    const reached = requestDecryption(
      frame,
      "msg-0",
      "-----BEGIN PGP MESSAGE-----\nbytes\n-----END PGP MESSAGE-----\n",
      "openpgp",
      "synthetic-msg-0001",
      "Lunch on Thursday",
    );

    expect(reached).toBe(true);
    expect(postMessage).toHaveBeenCalledTimes(1);
    const [payload, origin] = postMessage.mock.calls[0] as [unknown, string];
    // "*" because the target is an opaque origin (§3): it serializes
    // as "null" and matches no targetOrigin string. The frame
    // authenticates by window identity, not by this value.
    expect(origin).toBe("*");
    expect(payload).toEqual({
      type: DECRYPT_REQUEST,
      messageId: "msg-0",
      ciphertext: "-----BEGIN PGP MESSAGE-----\nbytes\n-----END PGP MESSAGE-----\n",
      format: "openpgp",
      threadId: "synthetic-msg-0001",
      subject: "Lunch on Thursday",
    });
    // The wire payload carries ciphertext and the two page facts the
    // frame needs to build the §8 index entry — and nothing else: no
    // keys, no contact data, no plaintext. The message id and the
    // thread id are separate fields that happen to be equal in
    // Gmail's markup, so the test pins them as distinct values.
    expect(Object.keys(payload as object).sort()).toEqual([
      "ciphertext",
      "format",
      "messageId",
      "subject",
      "threadId",
      "type",
    ]);
  });

  it("carries null identity when the page exposed no thread or subject", () => {
    const postMessage = vi.fn();
    const frame = stubFrame({
      contentWindow: { postMessage } as unknown as Window,
    });

    requestDecryption(frame, "msg-0", "ciphertext", "gossip", null, null);

    const [payload] = postMessage.mock.calls[0] as [Record<string, unknown>];
    // Null, not absent: the frame's intake filter must be able to
    // tell "the page has no thread" (render, don't index, §8) from
    // "a malformed request" (drop).
    expect(payload).toHaveProperty("threadId", null);
    expect(payload).toHaveProperty("subject", null);
  });

  it("reports false when the frame is not reachable yet", () => {
    expect(requestDecryption(stubFrame(), "m", "c", "gossip", null, null)).toBe(
      false,
    );
  });
});

describe("listenForFrameEvents", () => {
  function harness(): {
    window: Window;
    frame: HTMLIFrameElement;
    received: DecryptStatus[];
    detach: () => void;
    dispatch: (init: { data: unknown; origin?: string; source?: unknown }) => void;
  } {
    const { window } = page();
    const received: DecryptStatus[] = [];
    // The frame whose contentWindow is *this* window, so events the
    // test dispatches with that source look like real frame traffic.
    const frame = stubFrame({ contentWindow: window });
    const detach = listenForFrameEvents(window, frame, (status) => {
      received.push(status);
    });
    const dispatch = (init: { data: unknown; origin?: string; source?: unknown }) => {
      // The jsdom window's own MessageEvent constructor — the global
      // one in Node is a different class and jsdom rejects foreign
      // event objects.
      const MessageEventCtor = (
        window as unknown as {
          MessageEvent: new (type: string, init?: MessageEventInit) => MessageEvent;
        }
      ).MessageEvent;
      const event = new MessageEventCtor("message", {
        data: init.data,
        // Our frame is sandboxed (§3): its messages carry the opaque
        // origin — the string "null" — unless a test says otherwise.
        origin: init.origin ?? OPAQUE_ORIGIN,
      });
      // jsdom does not take `source` from the init dict for window
      // sources; set it the way the browser would have.
      Object.defineProperty(event, "source", { value: init.source ?? window });
      window.dispatchEvent(event);
    };
    return { window, frame, received, detach, dispatch };
  }

  it("accepts a status from our frame's sandboxed origin", () => {
    const { received, dispatch } = harness();
    const status: DecryptStatus = {
      type: DECRYPT_STATUS,
      messageId: "synthetic-msg-0001",
      status: "rendered",
    };
    dispatch({ data: status });
    expect(received).toEqual([status]);
  });

  it("passes sealed index bytes through, and drops anything not bytes", () => {
    const { received, dispatch } = harness();
    const sealed = Uint8Array.of(0x47, 0x53, 0x49, 0x58, 1, 2, 3);
    const withIndex: DecryptStatus = {
      type: DECRYPT_STATUS,
      messageId: "synthetic-msg-0001",
      status: "rendered",
      indexed: sealed,
    };
    dispatch({ data: withIndex });
    expect(received).toEqual([withIndex]);
    expect(received[0]?.indexed).toBeInstanceOf(Uint8Array);

    // `indexed` is the one non-scalar field a status may carry, and
    // only as what it claims to be — ciphertext the frame sealed.
    // A stand-in of any other shape is a malformed status: dropped
    // at the boundary, never handed to a caller that would store it.
    dispatch({ data: { ...withIndex, indexed: "GSIX-not-bytes" } });
    dispatch({ data: { ...withIndex, indexed: [0x47, 0x53] } });
    dispatch({ data: { ...withIndex, indexed: { 0: 0x47 } } });
    dispatch({ data: { ...withIndex, indexed: null } });
    expect(received).toEqual([withIndex]);
  });

  it("drops messages from any other source, origin, or type", () => {
    const { received, dispatch, frame } = harness();
    const status: DecryptStatus = {
      type: DECRYPT_STATUS,
      messageId: "synthetic-msg-0001",
      status: "rendered",
    };

    // Wrong source (another frame / the page itself).
    dispatch({ data: status, source: {} });
    // Wrong origin: anything but the sandbox's opaque origin —
    // gmail.com would mean the frame is not sandboxed, and a
    // chrome-extension:// origin would mean the sandbox attribute
    // regressed (§3's opaque origin is the property being asserted).
    dispatch({ data: status, origin: "https://mail.google.com" });
    dispatch({ data: status, origin: "chrome-extension://test-extension-id" });
    // Wrong type — including a hypothetical plaintext-bearing
    // message: the protocol has one outbound type and it is status.
    dispatch({ data: { type: "gossip-plaintext", text: "secret" } });
    dispatch({ data: { type: DECRYPT_REQUEST, ciphertext: "x" } });
    dispatch({ data: "gossip-decrypt-status" });
    dispatch({ data: null });
    // Right type, but missing the identifying fields.
    dispatch({ data: { type: DECRYPT_STATUS, status: "rendered" } });
    dispatch({ data: { type: DECRYPT_STATUS, messageId: "synthetic-msg-0001" } });

    expect(received).toEqual([]);
    // Sanity: the harness's own frame really is the source that
    // *would* be accepted, so the emptiness above is the filters.
    expect(frame.contentWindow).not.toBeNull();
    dispatch({ data: status });
    expect(received).toEqual([status]);
  });

  it("stops delivering after detach", () => {
    const { received, dispatch, detach } = harness();
    const status: DecryptStatus = {
      type: DECRYPT_STATUS,
      messageId: "synthetic-msg-0001",
      status: "failed",
      reason: "wrong passphrase",
    };
    dispatch({ data: status });
    expect(received).toHaveLength(1);
    detach();
    dispatch({ data: status });
    expect(received).toHaveLength(1);
  });
});
