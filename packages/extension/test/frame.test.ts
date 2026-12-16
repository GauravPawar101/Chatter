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
  FRAME_ORIGIN,
  createSecureFrame,
  listenForFrameEvents,
  requestDecryption,
  type DecryptStatus,
} from "../src/gmail/frame";

function page(): { document: Document; window: Window } {
  const dom = new JSDOM("<!doctype html><html><body></body></html>", {
    url: `${FRAME_ORIGIN}/render.html`,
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
    const frame = createSecureFrame(document);

    expect(frame.getAttribute("sandbox")).toBe("allow-scripts");
    expect(frame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(frame.getAttribute("data-gossip-frame")).toBe("1");
    expect(frame.getAttribute("title")).toBe("Gossip decrypted message");
    expect(frame.src).toBe(`${FRAME_ORIGIN}/render.html`);
    // Built as an element, never from a markup string — the same
    // rule the banner follows: nothing is ever parsed as HTML.
    expect(frame.tagName).toBe("IFRAME");
  });

  it("refuses to build a frame without a document", () => {
    expect(() => createSecureFrame(null as never)).toThrow(/needs a document/);
  });
});

describe("requestDecryption", () => {
  it("posts the ciphertext block to the frame's own origin", () => {
    const postMessage = vi.fn();
    const frame = stubFrame({
      contentWindow: { postMessage } as unknown as Window,
    });

    const reached = requestDecryption(
      frame,
      "synthetic-msg-0001",
      "-----BEGIN PGP MESSAGE-----\nbytes\n-----END PGP MESSAGE-----\n",
      "openpgp",
    );

    expect(reached).toBe(true);
    expect(postMessage).toHaveBeenCalledTimes(1);
    const [payload, origin] = postMessage.mock.calls[0] as [unknown, string];
    expect(origin).toBe(FRAME_ORIGIN);
    expect(payload).toEqual({
      type: DECRYPT_REQUEST,
      messageId: "synthetic-msg-0001",
      ciphertext: "-----BEGIN PGP MESSAGE-----\nbytes\n-----END PGP MESSAGE-----\n",
      format: "openpgp",
    });
    // The wire payload carries ciphertext — what the page already
    // displayed — and nothing else: no keys, no contact data.
    expect(Object.keys(payload as object).sort()).toEqual([
      "ciphertext",
      "format",
      "messageId",
      "type",
    ]);
  });

  it("reports false when the frame is not reachable yet", () => {
    expect(requestDecryption(stubFrame(), "m", "c", "gossip")).toBe(false);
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
        origin: init.origin ?? FRAME_ORIGIN,
      });
      // jsdom does not take `source` from the init dict for window
      // sources; set it the way the browser would have.
      Object.defineProperty(event, "source", { value: init.source ?? window });
      window.dispatchEvent(event);
    };
    return { window, frame, received, detach, dispatch };
  }

  it("accepts a status from our frame at our origin", () => {
    const { received, dispatch } = harness();
    const status: DecryptStatus = {
      type: DECRYPT_STATUS,
      messageId: "synthetic-msg-0001",
      status: "rendered",
    };
    dispatch({ data: status });
    expect(received).toEqual([status]);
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
    // Wrong origin (gmail.com or anything else).
    dispatch({ data: status, origin: "https://mail.google.com" });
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
