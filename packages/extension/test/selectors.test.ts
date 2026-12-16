/**
 * The Gmail DOM canary (THREAT_MODEL.md risk #1, SPEC.md §3).
 *
 * Gmail's obfuscated class names change without notice, and every
 * reading-path feature is built on top of them. This suite is the
 * early warning, in three layers:
 *
 * 1. **Every selector matches the checked-in snapshot.** The snapshot
 *    (`fixtures/gmail-conversation.html`) is the contract: when a
 *    refreshed snapshot stops matching, the canary fails loudly and
 *    the selectors must be re-derived before anything ships on them.
 * 2. **The snapshot is synthetic.** It carries a marker, and a real
 *    Gmail page pasted in by accident has none — so real user mail can
 *    never quietly become a fixture (AGENTS.md §1.1).
 * 3. **Selectors live in one file.** Every other source file is read
 *    as raw text and must contain none of the selector tokens: when
 *    Gmail's DOM shifts, the fix happens in `selectors.ts` and
 *    nowhere else.
 *
 * The layers are deliberately independent: a selector that drifts fails
 * (1), a fixture that gets replaced fails (2), and a class name that
 * escapes into feature code fails (3) — each with its own message.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  GMAIL_SELECTOR_NAMES,
  GMAIL_SELECTORS,
  selectorTokens,
} from "../src/gmail/selectors";

/** Every fixture, loaded as raw text (declared in `globals.d.ts`). */
const FIXTURES = import.meta.glob("./fixtures/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

/** Every source file, loaded as raw text — including `selectors.ts`. */
const SOURCES = import.meta.glob("../src/**/*.ts", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FIXTURE_PATH = "./fixtures/gmail-conversation.html";
const SYNTHETIC_MARKER = "SYNTHETIC GMAIL SNAPSHOT";

/**
 * How the isolation check matches a Gmail token in a source file:
 * whole words only, so `readingDecision` does not read as a leak of
 * the class `gD` while `querySelector(".gD")` still does.
 */
function tokenPattern(token: string): RegExp {
  return new RegExp(`\\b${token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`);
}

function fixtureHtml(): string {
  const html = FIXTURES[FIXTURE_PATH];
  if (typeof html !== "string") {
    throw new Error(
      `canary fixture ${FIXTURE_PATH} is missing — the reading path has no ` +
        `contract to test against`,
    );
  }
  return html;
}

function fixtureDocument(): Document {
  return new JSDOM(fixtureHtml()).window.document;
}

describe("the Gmail selector canary", () => {
  it("matches every selector against the checked-in snapshot", () => {
    const document = fixtureDocument();
    const missed = GMAIL_SELECTOR_NAMES.filter(
      (name) => document.querySelector(GMAIL_SELECTORS[name]) === null,
    );
    // One assertion over the whole table, reporting *which* selectors
    // broke: a per-selector `expect` would stop at the first miss and
    // hide the rest.
    expect(missed).toEqual([]);
    expect(GMAIL_SELECTOR_NAMES.length).toBeGreaterThanOrEqual(5);
  });

  it("finds both messages and both ciphertext formats in the snapshot", () => {
    const document = fixtureDocument();
    // The snapshot must stay a *conversation* with one message of each
    // format: if someone empties it, every selector could match a
    // trivial page and the canary would pass while proving nothing.
    const roots = document.querySelectorAll(GMAIL_SELECTORS.messageRoot);
    expect(roots.length).toBe(2);

    const bodies = [...document.querySelectorAll(GMAIL_SELECTORS.messageBody)];
    expect(bodies.length).toBe(2);
    const text = bodies.map((body) => body.textContent ?? "");
    expect(text[0]).toContain("-----BEGIN PGP MESSAGE-----");
    expect(text[1]).toContain("-----BEGIN GOSSIP MESSAGE-----");
  });

  it("carries subject and sender landmarks for the banner and lookup", () => {
    const document = fixtureDocument();
    expect(document.querySelectorAll(GMAIL_SELECTORS.subject).length).toBe(2);
    const senders = [
      ...document.querySelectorAll(GMAIL_SELECTORS.senderAddress),
    ];
    expect(senders.length).toBe(2);
    // The sender chips carry the addresses the per-contact lookup keys
    // on — the fixture must model them, or the lookup would be tested
    // against nothing.
    const addresses = senders.map((chip) => chip.getAttribute("data-hovercard-id"));
    expect(addresses).toContain("alice@example.com");
    expect(addresses).toContain("bob@example.com");
  });

  it("keeps the snapshot synthetic — no real mail can pass as a fixture", () => {
    // A real Gmail page has no marker comment: pasting one in fails
    // this test instead of silently committing user mail.
    expect(fixtureHtml()).toContain(SYNTHETIC_MARKER);
    expect(fixtureHtml()).toContain("SYNTHETIC");
  });

  it("keeps every selector token inside selectors.ts (the one-file rule)", () => {
    const tokens = new Set<string>();
    for (const name of GMAIL_SELECTOR_NAMES) {
      for (const token of selectorTokens(GMAIL_SELECTORS[name])) {
        tokens.add(token);
      }
    }
    // A guard that checks nothing must not pass: if the derivation ever
    // returns nothing, the isolation test below would be vacuous.
    expect(tokens.size).toBeGreaterThan(0);
    expect(tokens).toContain("adn");
    expect(tokens).toContain("data-legacy-message-id");

    const offenders: string[] = [];
    for (const [path, content] of Object.entries(SOURCES)) {
      if (path.endsWith("gmail/selectors.ts")) {
        continue;
      }
      for (const token of tokens) {
        if (tokenPattern(token).test(content)) {
          offenders.push(`${path} contains ${JSON.stringify(token)}`);
        }
      }
    }
    expect(offenders).toEqual([]);
    // And the guard really did look at the sources it was meant to.
    expect(Object.keys(SOURCES).length).toBeGreaterThan(1);
  });

  it("derives tokens the way the isolation check depends on", () => {
    expect(selectorTokens("div.adn[data-legacy-message-id]")).toEqual([
      "adn",
      "data-legacy-message-id",
    ]);
    expect(selectorTokens("div.a3s.aiL")).toEqual(["a3s", "aiL"]);
    expect(selectorTokens("h3.h7")).toEqual(["h7"]);
    // No classes, no attributes → no tokens; a plain element selector
    // is not something the one-file rule can meaningfully police.
    expect(selectorTokens("div")).toEqual([]);
    // A pseudo-class is not a Gmail class name.
    expect(selectorTokens("div.a3s:hover")).toEqual(["a3s"]);
  });

  it("matches a real leak and nothing that merely looks like one", () => {
    // The isolation check's own canary: weakening it until it passes
    // would defeat the one-file rule, so both directions are pinned
    // here. `readingDecision` contains the substring `gD` (this exact
    // false positive is why the check uses word boundaries), while a
    // selector written into feature code must still be caught.
    expect(tokenPattern("gD").test("readingDecision")).toBe(false);
    expect(tokenPattern("gD").test("document.querySelector('.gD')")).toBe(true);
    expect(tokenPattern("gD").test('element.classList.contains("gD")')).toBe(true);
    expect(tokenPattern("a3s").test("const gossipBannerClass = 'a3s';")).toBe(true);
    expect(tokenPattern("data-legacy-message-id").test("x.getAttribute('data-legacy-message-id')")).toBe(
      true,
    );
    expect(tokenPattern("adn").test("anDmore")).toBe(false);
  });
});
