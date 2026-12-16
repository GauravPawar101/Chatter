/**
 * The decryption banner, rendered against the Gmail snapshot (SPEC.md
 * §7.5, issue #6 deliverables 2 and 5).
 *
 * The banner is the reading path's only content-script-visible surface,
 * so the tests care about three things: it lands where the canary's
 * selectors say Gmail renders notices (immediately before the body,
 * inside the right message), it carries exactly the badge and the two
 * actions and *nothing from the message* — plaintext belongs in the
 * sandboxed iframe (SPEC.md §3), never in a node this script builds —
 * and it fails loudly, naming the selector, when Gmail's DOM no longer
 * has an anchor to hang from.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import { ParseError, type SignatureBadge } from "@gossip/core";

import { renderBanner, findBanner, removeBanner, updateBannerBadge } from "../src/gmail/banner";
import { GMAIL_SELECTORS } from "../src/gmail/selectors";

const FIXTURES = import.meta.glob("./fixtures/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FIXTURE_PATH = "./fixtures/gmail-conversation.html";

function document(): Document {
  const html = FIXTURES[FIXTURE_PATH];
  if (typeof html !== "string") {
    throw new Error(`canary fixture ${FIXTURE_PATH} is missing`);
  }
  return new JSDOM(html).window.document;
}

function messageRoots(doc: Document): Element[] {
  return [...doc.querySelectorAll(GMAIL_SELECTORS.messageRoot)];
}

const handlers = () => ({
  onDecrypt: () => {},
  onLeavePlain: () => {},
});

describe("renderBanner", () => {
  it("inserts immediately before the body, inside the right message", () => {
    const doc = document();
    const [first, second] = messageRoots(doc);
    if (first === undefined || second === undefined) {
      throw new Error("fixture lost its messages");
    }

    const banner = renderBanner(second, {
      badge: "unverified",
      ...handlers(),
    });

    // Where Gmail puts its own notices: between header and body.
    const body = second.querySelector(GMAIL_SELECTORS.messageBody);
    expect(body).not.toBeNull();
    expect(body?.previousElementSibling).toBe(banner);
    expect(banner.parentElement).toBe(second);

    // Only the message it was rendered for is touched.
    expect(findBanner(first)).toBeNull();
    expect(findBanner(second)).toBe(banner);
  });

  it("carries the badge and exactly the two §7.5 actions", () => {
    const doc = document();
    const root = messageRoots(doc)[0];
    if (root === undefined) {
      throw new Error("fixture lost its messages");
    }

    const banner = renderBanner(root, {
      badge: "identity-signed",
      ...handlers(),
    });

    expect(banner.getAttribute("data-gossip-badge")).toBeNull();
    const badge = banner.querySelector(".gossip-badge");
    expect(badge?.getAttribute("data-gossip-badge")).toBe("identity-signed");
    expect(badge?.textContent).toBe("Identity-signed");

    const buttons = [...banner.querySelectorAll("button")];
    expect(buttons.map((button) => button.textContent)).toEqual([
      "Decrypt",
      "Leave plain",
    ]);
    expect(buttons.map((button) => button.getAttribute("data-gossip-action"))).toEqual([
      "decrypt",
      "leave-plain",
    ]);
    // Nothing else in the control strip: no message text, no links.
    expect(banner.children.length).toBe(3);
  });

  it("labels all three §7.5 badges", () => {
    const labels: Record<SignatureBadge, string> = {
      "identity-signed": "Identity-signed",
      unverified: "Unverified sender",
      "classical-only": "Classical only",
    };
    for (const [badge, label] of Object.entries(labels) as [SignatureBadge, string][]) {
      const doc = document();
      const root = messageRoots(doc)[0];
      if (root === undefined) {
        throw new Error("fixture lost its messages");
      }
      const banner = renderBanner(root, { badge, ...handlers() });
      const span = banner.querySelector(".gossip-badge");
      expect(span?.getAttribute("data-gossip-badge")).toBe(badge);
      expect(span?.textContent).toBe(label);
    }
  });

  it("never carries message text — plaintext belongs in the iframe", () => {
    const doc = document();
    const root = messageRoots(doc)[0];
    if (root === undefined) {
      throw new Error("fixture lost its messages");
    }
    const banner = renderBanner(root, { badge: "unverified", ...handlers() });

    // The banner is built from buttons and a badge only; if message
    // content ever appears in it, something started copying text into
    // the content script's DOM (SPEC §3 forbids it).
    const text = banner.textContent ?? "";
    expect(text).not.toContain("BEGIN");
    expect(text).not.toContain("PGP");
    expect(text).not.toContain("GOSSIP MESSAGE");
    expect(text).not.toContain("details attached");
    expect(text).not.toContain("Lunch");
    // No element that could render remote or message-supplied content.
    expect(banner.querySelector("img, iframe, a, [src]")).toBeNull();
  });

  it("wires each button to its own action", () => {
    const doc = document();
    const root = messageRoots(doc)[0];
    if (root === undefined) {
      throw new Error("fixture lost its messages");
    }
    let decrypted = 0;
    let leftPlain = 0;
    const banner = renderBanner(root, {
      badge: "unverified",
      onDecrypt: () => {
        decrypted += 1;
      },
      onLeavePlain: () => {
        leftPlain += 1;
      },
    });

    const [decrypt, leavePlain] = [...banner.querySelectorAll("button")];
    if (decrypt === undefined || leavePlain === undefined) {
      throw new Error("banner lost its buttons");
    }
    decrypt.dispatchEvent(new doc.defaultView!.Event("click"));
    expect(decrypted).toBe(1);
    expect(leftPlain).toBe(0);

    leavePlain.dispatchEvent(new doc.defaultView!.Event("click"));
    expect(decrypted).toBe(1);
    expect(leftPlain).toBe(1);

    decrypt.click();
    expect(decrypted).toBe(2);
    expect(leftPlain).toBe(1);
  });

  it("updates the badge in place and reports when there is nothing to update", () => {
    const doc = document();
    const root = messageRoots(doc)[0];
    if (root === undefined) {
      throw new Error("fixture lost its messages");
    }
    // No banner yet: nothing to update, and the caller must be able
    // to tell (it re-renders instead of silently doing nothing).
    expect(updateBannerBadge(root, "unverified")).toBe(false);

    renderBanner(root, { badge: "unverified", ...handlers() });
    // The post-decryption path: a valid verdict upgrades the badge
    // (§7.5 — identity-signed only after a check).
    expect(updateBannerBadge(root, "identity-signed")).toBe(true);
    const span = root.querySelector(".gossip-badge");
    expect(span?.getAttribute("data-gossip-badge")).toBe("identity-signed");
    expect(span?.textContent).toBe("Identity-signed");
    // Exactly one banner, badge updated rather than re-created.
    expect(root.querySelectorAll(".gossip-banner").length).toBe(1);

    expect(() => updateBannerBadge(root, "trusted" as never)).toThrow(ParseError);
    expect(() => updateBannerBadge(null as never, "unverified")).toThrow(ParseError);
  });

  it("replaces rather than stacks, and removes cleanly", () => {
    const doc = document();
    const root = messageRoots(doc)[0];
    if (root === undefined) {
      throw new Error("fixture lost its messages");
    }

    renderBanner(root, { badge: "unverified", ...handlers() });
    const second = renderBanner(root, {
      badge: "classical-only",
      ...handlers(),
    });
    const banners = root.querySelectorAll(".gossip-banner");
    expect(banners.length).toBe(1);
    expect(banners[0]).toBe(second);
    expect(second.querySelector(".gossip-badge")?.textContent).toBe(
      "Classical only",
    );

    expect(removeBanner(root)).toBe(true);
    expect(findBanner(root)).toBeNull();
    // Removing again reports that there was nothing to remove — the
    // caller can tell "was there" from "was not" without an exception.
    expect(removeBanner(root)).toBe(false);
  });

  it("fails loudly, naming the selector, when the anchor is gone", () => {
    // A message root with no body: what Gmail's DOM looks like after a
    // drift the canary's fixture has not caught up with yet.
    const doc = document();
    const orphan = doc.createElement("div");
    doc.body.appendChild(orphan);

    expect(() => renderBanner(orphan, { badge: "unverified", ...handlers() })).toThrow(
      ParseError,
    );
    expect(() => renderBanner(orphan, { badge: "unverified", ...handlers() })).toThrow(
      new RegExp(GMAIL_SELECTORS.bannerAnchor),
    );
  });

  it("refuses shapes it cannot render, with ParseError", () => {
    const doc = document();
    const root = messageRoots(doc)[0];
    if (root === undefined) {
      throw new Error("fixture lost its messages");
    }

    expect(() => renderBanner(null as never, { badge: "unverified", ...handlers() })).toThrow(
      ParseError,
    );
    expect(() => renderBanner(root, null as never)).toThrow(ParseError);
    expect(() =>
      renderBanner(root, { badge: "trusted" as never, ...handlers() }),
    ).toThrow(/identity-signed/);
    expect(() =>
      renderBanner(root, {
        badge: "unverified",
        onDecrypt: "click" as never,
        onLeavePlain: () => {},
      }),
    ).toThrow(ParseError);
    expect(() =>
      renderBanner(root, {
        badge: undefined as never,
        onDecrypt: () => {},
        onLeavePlain: () => {},
      }),
    ).toThrow(ParseError);
    expect(() => findBanner(null as never)).toThrow(ParseError);
    expect(() => removeBanner(undefined as never)).toThrow(ParseError);
  });
});
