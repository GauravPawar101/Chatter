/**
 * The Gmail DOM canary (THREAT_MODEL.md risk #1, SPEC.md §3).
 *
 * Gmail's obfuscated class names change without notice, and every
 * reading- and composing-path feature is built on top of them. This
 * suite is the early warning, in three layers:
 *
 * 1. **Every selector matches the checked-in snapshot.** The snapshot
 *    (`fixtures/*.html` — conversation *and* compose markup) is the
 *    contract: when a refreshed snapshot stops matching, the canary
 *    fails loudly and the selectors must be re-derived before
 *    anything ships on them.
 * 2. **The snapshot is synthetic.** It carries a marker, and a real
 *    Gmail page pasted in by accident has none — so real user mail can
 *    never quietly become a fixture (AGENTS.md §1.1).
 * 3. **Selectors live in one file.** Every other source file is read
 *    as raw text and must contain none of the selector tokens: when
 *    Gmail's DOM shifts, the fix happens in `selectors.ts` and
 *    nowhere else.
 *
 * The layers are deliberately independent: a selector that drifts fails
 * (1), a fixture that gets replaced fails (2), and a class name or
 * attribute clause that escapes into feature code fails (3) — each
 * with its own message.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  GMAIL_SELECTOR_NAMES,
  GMAIL_SELECTORS,
  selectorTokens,
  subjectOf,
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
 * the class `gD` while `querySelector(".gD")` still does. Attribute
 * clauses (`role="dialog"`) end in a quote, where a trailing `\b`
 * would never match — boundaries are applied only at ends that are
 * word characters, so quoted clauses degrade to exact substrings
 * (still precise: the value is the distinctive half).
 */
function tokenPattern(token: string): RegExp {
  const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const lead = /^\w/.test(token) ? "\\b" : "";
  const trail = /\w$/.test(token) ? "\\b" : "";
  return new RegExp(`${lead}${escaped}${trail}`);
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
    expect(GMAIL_SELECTOR_NAMES.length).toBeGreaterThanOrEqual(11);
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

  it("finds the compose window's landmarks inside the dialog", () => {
    const document = fixtureDocument();
    const dialog = document.querySelector(GMAIL_SELECTORS.composeRoot);
    expect(dialog).not.toBeNull();
    if (dialog === null) {
      return;
    }
    // Every landmark the overlay reads is inside the dialog — the
    // selectors are unscoped (§3), so *this* scoping is the contract
    // the compose code must copy.
    expect(dialog.querySelector(GMAIL_SELECTORS.composeTo)).not.toBeNull();
    expect(dialog.querySelector(GMAIL_SELECTORS.composeSubject)).not.toBeNull();
    expect(dialog.querySelector(GMAIL_SELECTORS.composeBody)).not.toBeNull();
    expect(dialog.querySelector(GMAIL_SELECTORS.composeSend)).not.toBeNull();
    const chips = dialog.querySelectorAll(GMAIL_SELECTORS.composeRecipient);
    expect(chips.length).toBe(2);
    const chipAddresses = [...chips].map(
      (chip) => chip.getAttribute("data-hovercard-id"),
    );
    expect(chipAddresses).toEqual(["carol@example.com", "me@example.com"]);

    // The converse, and the bug this pins: no conversation landmark
    // is reachable through the dialog, and no conversation selector
    // matches compose markup. A To-field chip must never read as a
    // message sender (it carries the attribute but not `gD`), and the
    // reading path must never banner the compose body.
    expect(dialog.querySelector(GMAIL_SELECTORS.messageRoot)).toBeNull();
    expect(dialog.querySelector(GMAIL_SELECTORS.subject)).toBeNull();
    expect(dialog.querySelector(GMAIL_SELECTORS.messageBody)).toBeNull();
    expect(dialog.querySelector(GMAIL_SELECTORS.senderAddress)).toBeNull();
    const body = document.querySelector(GMAIL_SELECTORS.composeBody);
    expect(body?.closest(GMAIL_SELECTORS.messageRoot)).toBeNull();
    expect(body?.classList.contains("a3s")).toBe(false);
    // And the conversation side stays clean: the send button and the
    // subject input are not message subjects or bodies.
    const send = document.querySelector(GMAIL_SELECTORS.composeSend);
    expect(send?.closest(GMAIL_SELECTORS.messageRoot)).toBeNull();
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
    // Compose landmarks flow through the same derivation — a valued
    // attribute keeps its whole clause, value included.
    expect(tokens).toContain("role=\"dialog\"");
    expect(tokens).toContain("name=\"subjectbox\"");
    expect(tokens).toContain("aria-label=\"Message Body\"");
    expect(tokens).toContain("aria-label^=\"Send\"");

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
    // A valued attribute keeps its whole clause — the value is the
    // Gmail-specific half (`subjectbox`, `Message Body`), while the
    // bare name alone would flag web vocabulary every file may use.
    expect(selectorTokens('div[role="dialog"]')).toEqual(['role="dialog"']);
    expect(selectorTokens('input[name="subjectbox"]')).toEqual([
      'name="subjectbox"',
    ]);
    expect(selectorTokens('[aria-label^="Send"]')).toEqual([
      'aria-label^="Send"',
    ]);
    expect(selectorTokens('[data-hovercard-id]')).toEqual(["data-hovercard-id"]);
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

    // Attribute clauses: an exact copy of the selector is caught —
    // even though the token ends in a quote, where a trailing `\b`
    // would never fire — while the same attributes used generically
    // (a different value, or `setAttribute`'s two-argument form) are
    // not Gmail knowledge and must not trip the check.
    expect(
      tokenPattern('role="dialog"').test("root.querySelector('[role=\"dialog\"]')"),
    ).toBe(true);
    expect(tokenPattern('role="dialog"').test('div role="main"')).toBe(false);
    expect(
      tokenPattern('aria-label="Message Body"').test(
        "root.querySelector('[aria-label=\"Message Body\"]')",
      ),
    ).toBe(true);
    expect(
      tokenPattern('aria-label="Message Body"').test(
        'banner.setAttribute("aria-label", "Gossip message controls")',
      ),
    ).toBe(false);
    expect(
      tokenPattern('role="button"').test('banner.setAttribute("role", "button")'),
    ).toBe(false);
  });
});

describe("subjectOf — the subject an §8 index entry carries", () => {
  it("reads each message's own subject from the snapshot", () => {
    const document = fixtureDocument();
    const roots = [...document.querySelectorAll(GMAIL_SELECTORS.messageRoot)];
    const [first, second] = roots;
    if (first === undefined || second === undefined) {
      throw new Error("fixture lost its messages");
    }
    expect(subjectOf(first)).toBe("Lunch on Thursday");
    // Each message carries its own heading, so an entry indexes what
    // the user saw on that message — not a conversation-level value
    // invented elsewhere.
    expect(subjectOf(second)).toBe("Re: Lunch on Thursday");
  });

  it("returns null when there is no heading, no text, or no element", () => {
    const document = fixtureDocument();
    // The compose dialog has no conversation heading inside it —
    // a wrong element gets "no subject", never an exception a caller
    // might swallow into a wrong-but-plausible value.
    const dialog = document.querySelector(GMAIL_SELECTORS.composeRoot);
    expect(dialog).not.toBeNull();
    expect(subjectOf(dialog as Element)).toBeNull();

    // A blank heading is "no subject", never the empty string a
    // stored entry could be keyed by.
    const blank = new JSDOM(
      '<div id="root"><h3 class="h7">   </h3></div>',
    ).window.document;
    const blankRoot = blank.querySelector("#root");
    expect(blankRoot).not.toBeNull();
    expect(subjectOf(blankRoot as Element)).toBeNull();

    expect(subjectOf(null as never)).toBeNull();
  });

  it("trims the heading the way the entry stores it", () => {
    const padded = new JSDOM(
      '<div id="root"><h3 class="h7">  Padded subject  </h3></div>',
    ).window.document;
    const root = padded.querySelector("#root");
    expect(root).not.toBeNull();
    expect(subjectOf(root as Element)).toBe("Padded subject");
  });
});
