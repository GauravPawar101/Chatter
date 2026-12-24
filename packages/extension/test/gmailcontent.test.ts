/**
 * The Gmail content script's wiring against a live page (SPEC.md
 * §3, §7.5; issue #10).
 *
 * This is the assembly test: the pure pieces (`scanConversation`,
 * `createSecureFrame`, `listenForFrameEvents`) each have their own
 * tests — what none of them can see is the loop around them:
 *
 * - **Boot** scans once, loudly, before any observer exists.
 * - **A remembered thread decrypts on sight**; a stranger gets the
 *   banner, and one message never gets two frames no matter how
 *   often it is rescanned (the rescan loop cannot feed itself into
 *   stacking plaintext renders of one ciphertext).
 * - **The SPA observer** fires only for added message roots, and
 *   stops when disposed — a Gmail page never reloads, so without it
 *   a thread opened after boot would stay undecrypted.
 * - **Statuses relay** to the background over a port that
 *   reconnects when the MV3 worker has been shut down underneath it.
 *
 * The fixture is the same conversation the reader tests use; the
 * status events are dispatched the way the sandboxed frame's are —
 * opaque origin, frame window as source.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  CONTENT_MESSAGE,
  CONTENT_PORT,
} from "../src/background/protocol";
import { DECRYPT_STATUS, OPAQUE_ORIGIN } from "../src/gmail/frame";
import { GMAIL_SELECTORS } from "../src/gmail/selectors";
import { startGmailContent } from "../src/gmail/start";

import { fakePortHarness, fakeStorage, flush, type FakePortHarness } from "./fakebrowser";

const FIXTURES = import.meta.glob("./fixtures/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FIXTURE_PATH = "./fixtures/gmail-conversation.html";

/** The renderer page URL a production content script injects. */
const RENDER_URL = "chrome-extension://test-extension-id/render.html";

interface Booted {
  readonly content: Awaited<ReturnType<typeof startGmailContent>>;
  readonly document: Document;
  readonly window: Window;
  readonly harness: FakePortHarness;
  readonly reports: unknown[];
  roots(): readonly Element[];
  frames(): readonly Element[];
}

async function boot(
  initial: Record<string, unknown> = {},
  storageOverrides: Partial<{ set: (items: Record<string, unknown>) => Promise<void> }> = {},
): Promise<Booted> {
  const html = FIXTURES[FIXTURE_PATH];
  if (typeof html !== "string") {
    throw new Error(`canary fixture ${FIXTURE_PATH} is missing`);
  }
  const dom = new JSDOM(html, { url: "https://mail.google.com/" });
  const window = dom.window as unknown as Window;
  const document = dom.window.document;
  const harness = fakePortHarness();
  const reports: unknown[] = [];
  const storage = { ...fakeStorage(initial), ...storageOverrides };

  const content = await startGmailContent({
    document,
    window,
    storage,
    connect: harness.factory,
    frameUrl: RENDER_URL,
    mutationObserver: (
      dom.window as unknown as { MutationObserver: typeof MutationObserver }
    ).MutationObserver,
    report: (error) => {
      reports.push(error);
    },
  });

  return {
    content,
    document,
    window,
    harness,
    reports,
    roots: () => [...document.querySelectorAll(GMAIL_SELECTORS.messageRoot)],
    frames: () => [...document.querySelectorAll("[data-gossip-frame]")],
  };
}

/** Dispatch a frame status the way the sandboxed frame's postMessage lands. */
function dispatchStatus(
  window: Window,
  frame: Element,
  data: Record<string, unknown>,
): void {
  const MessageEventCtor = (
    window as unknown as {
      MessageEvent: new (type: string, init?: MessageEventInit) => MessageEvent;
    }
  ).MessageEvent;
  window.dispatchEvent(
    new MessageEventCtor("message", {
      data,
      origin: OPAQUE_ORIGIN,
      source: (frame as HTMLIFrameElement).contentWindow,
    }),
  );
}

describe("startGmailContent — boot and the remembered thread", () => {
  it("mounts a frame for a remembered thread and a banner for a stranger", async () => {
    const booted = await boot({
      "gossip.thread.synthetic-msg-0001": "decrypt",
    });

    const [first, second] = booted.roots();
    if (first === undefined || second === undefined) {
      throw new Error("fixture must have two message roots");
    }
    // The remembered choice decrypts on sight — no click, no prompt.
    expect(first.querySelector("[data-gossip-frame]")).not.toBeNull();
    // The unknown thread keeps its banner: the fail-closed default
    // asks instead of rendering plaintext nobody chose.
    expect(second.querySelector("[data-gossip-frame]")).toBeNull();
    expect(second.querySelector("[data-gossip-banner]")).not.toBeNull();
    // Nothing failed during boot: no frame, no scan, no write went
    // to the sink.
    expect(booted.reports).toEqual([]);
    expect(booted.harness.ports).toEqual([]);
  });

  it("gives one message one frame, even when rescanned", async () => {
    const booted = await boot({
      "gossip.thread.synthetic-msg-0001": "decrypt",
    });
    const [, second] = booted.roots();
    if (second === undefined) {
      throw new Error("fixture must have a second message root");
    }

    // The other message chooses decrypt by click — its choice is
    // remembered, so the next scan would auto-decrypt it again.
    second
      .querySelector<HTMLButtonElement>('[data-gossip-action="decrypt"]')
      ?.click();
    expect(booted.frames()).toHaveLength(2);

    // Rescan twice: without the per-root guard this stacks a second
    // frame (and a second plaintext render) on each message.
    booted.content.scan();
    booted.content.scan();
    expect(booted.frames()).toHaveLength(2);
    expect(second.querySelectorAll("[data-gossip-frame]")).toHaveLength(1);
  });
});

describe("startGmailContent — the relay to the background", () => {
  it("posts a rendered status as JSON-safe wire bytes on the content port", async () => {
    const booted = await boot({
      "gossip.thread.synthetic-msg-0001": "decrypt",
    });
    const frame = booted.frames()[0];
    if (frame === undefined) {
      throw new Error("the remembered thread should have mounted a frame");
    }

    dispatchStatus(booted.window, frame, {
      type: DECRYPT_STATUS,
      messageId: "gossip-1",
      status: "rendered",
      indexed: Uint8Array.of(71, 83, 73, 88, 1),
    });

    const port = booted.harness.latest(CONTENT_PORT);
    expect(port.sent).toEqual([
      {
        type: CONTENT_MESSAGE,
        threadId: "synthetic-msg-0001",
        status: {
          type: DECRYPT_STATUS,
          messageId: "gossip-1",
          status: "rendered",
          indexed: [71, 83, 73, 88, 1],
        },
      },
    ]);
    expect(booted.reports).toEqual([]);
  });

  it("relays a failed verdict with its reason and no bytes", async () => {
    const booted = await boot({
      "gossip.thread.synthetic-msg-0001": "decrypt",
    });
    const frame = booted.frames()[0];
    if (frame === undefined) {
      throw new Error("the remembered thread should have mounted a frame");
    }

    dispatchStatus(booted.window, frame, {
      type: DECRYPT_STATUS,
      messageId: "gossip-1",
      status: "failed",
      signature: "invalid",
      reason: "no key",
    });

    expect(booted.harness.latest(CONTENT_PORT).sent).toEqual([
      {
        type: CONTENT_MESSAGE,
        threadId: "synthetic-msg-0001",
        status: {
          type: DECRYPT_STATUS,
          messageId: "gossip-1",
          status: "failed",
          signature: "invalid",
          reason: "no key",
        },
      },
    ]);
  });

  it("reconnects when the background worker has been shut down", async () => {
    const booted = await boot({
      "gossip.thread.synthetic-msg-0001": "decrypt",
    });
    const frame = booted.frames()[0];
    if (frame === undefined) {
      throw new Error("the remembered thread should have mounted a frame");
    }
    const status = {
      type: DECRYPT_STATUS,
      messageId: "gossip-1",
      status: "rendered",
      indexed: Uint8Array.of(1),
    };

    dispatchStatus(booted.window, frame, status);
    const first = booted.harness.latest(CONTENT_PORT);
    expect(first.sent).toHaveLength(1);

    // MV3 stops the worker whenever it idles: the port dies, and the
    // next status must find or make a live one instead of vanishing.
    first.drop();
    dispatchStatus(booted.window, frame, status);

    expect(booted.harness.ports).toHaveLength(2);
    expect(booted.harness.ports[1]?.sent).toHaveLength(1);
    expect(booted.reports).toEqual([]);
  });

  it("reports a thread-choice write it could not persist", async () => {
    const booted = await boot({}, {
      set: async () => {
        throw new Error("storage quota exceeded");
      },
    });
    const [, second] = booted.roots();
    if (second === undefined) {
      throw new Error("fixture must have a second message root");
    }

    // The choice still holds in memory for this page load (the
    // reader's contract) — but the lost write must not be silent.
    second
      .querySelector<HTMLButtonElement>('[data-gossip-action="decrypt"]')
      ?.click();
    await flush();

    expect(booted.reports).toHaveLength(1);
    expect(String(booted.reports[0])).toContain("quota exceeded");
    // The choice held in memory and the decrypt happened anyway —
    // a lost *persist* must not cost the user their click, and the
    // frame lands in the message that was clicked.
    expect(second.querySelectorAll("[data-gossip-frame]")).toHaveLength(1);
  });
});

describe("startGmailContent — the SPA observer", () => {
  it("scans a message root Gmail adds after boot", async () => {
    const booted = await boot({
      "gossip.thread.synthetic-msg-0001": "decrypt",
    });
    const [, second] = booted.roots();
    if (second === undefined) {
      throw new Error("fixture must have a second message root");
    }

    // A message root arriving the way Gmail's SPA adds one — with
    // its banner stripped, so only a *rescan* can put one back.
    const added = second.cloneNode(true) as Element;
    added.querySelector("[data-gossip-banner]")?.remove();
    expect(added.querySelector("[data-gossip-banner]")).toBeNull();

    booted.document.body.appendChild(added);
    await flush();

    expect(added.querySelector("[data-gossip-banner]")).not.toBeNull();
    // One banner per message: the rescan did not stack a second on
    // the message it revisited.
    expect(second.querySelectorAll("[data-gossip-banner]")).toHaveLength(1);
  });

  it("stops scanning after dispose", async () => {
    const booted = await boot({
      "gossip.thread.synthetic-msg-0001": "decrypt",
    });
    const [, second] = booted.roots();
    if (second === undefined) {
      throw new Error("fixture must have a second message root");
    }
    booted.content.dispose();

    const added = second.cloneNode(true) as Element;
    added.querySelector("[data-gossip-banner]")?.remove();
    booted.document.body.appendChild(added);
    await flush();

    expect(added.querySelector("[data-gossip-banner]")).toBeNull();

    // And the frame listeners are gone too: a status arriving after
    // dispose reaches nothing (no port is even opened).
    const frame = booted.frames()[0];
    if (frame === undefined) {
      throw new Error("the remembered thread should have mounted a frame");
    }
    dispatchStatus(booted.window, frame, {
      type: DECRYPT_STATUS,
      messageId: "gossip-1",
      status: "rendered",
      indexed: [1],
    });
    expect(booted.harness.ports).toEqual([]);
  });
});
