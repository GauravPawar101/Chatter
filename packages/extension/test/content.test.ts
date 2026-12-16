/**
 * The content-script entry: prepare ports from storage, scan the
 * conversation (SPEC.md §3, §7.5; issue #6).
 *
 * The suite runs the full boot-to-banner loop against the Gmail
 * snapshot with a fake storage port: read the §5 mode, load the
 * remembered thread choices, scan both messages, click a choice, and
 * scan *again* to prove the memory took — including through the
 * storage write. The `chrome.*` surface itself is covered by its
 * one adapter, tested structurally so nothing here needs a browser.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import { CryptoError } from "@gossip/core";

import {
  chromeSettingsPort,
  prepareReadingPorts,
  scanConversation,
  type StorageLocal,
} from "../src/gmail/content";
import { findBanner } from "../src/gmail/banner";
import { GMAIL_SELECTORS } from "../src/gmail/selectors";
import { READING_MODE_KEY, THREAD_CHOICE_PREFIX } from "../src/gmail/settings";

const FIXTURES = import.meta.glob("./fixtures/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FIXTURE_PATH = "./fixtures/gmail-conversation.html";

function page(): Document {
  const html = FIXTURES[FIXTURE_PATH];
  if (typeof html !== "string") {
    throw new Error(`canary fixture ${FIXTURE_PATH} is missing`);
  }
  return new JSDOM(html).window.document;
}

interface FakeStorage extends StorageLocal {
  readonly data: Map<string, unknown>;
}

function fakeStorage(initial: Record<string, unknown> = {}): FakeStorage {
  const data = new Map<string, unknown>(Object.entries(initial));
  return {
    data,
    get: async (key) => (data.has(key) ? { [key]: data.get(key) } : {}),
    set: async (items) => {
      for (const [key, value] of Object.entries(items)) {
        data.set(key, value);
      }
    },
  };
}

const noOne = (): null => null;

describe("chromeSettingsPort", () => {
  it("maps Chrome's keyed object onto the port shape", async () => {
    const storage = fakeStorage({ [READING_MODE_KEY]: "never" });
    const port = chromeSettingsPort(storage);

    expect(await port.get(READING_MODE_KEY)).toBe("never");
    // An absent key comes back undefined — the "fresh profile"
    // signal loadReadingMode expects, not null and not a throw.
    expect(await port.get("gossip.nothing")).toBeUndefined();

    await port.set("gossip.thread.t1", "plain");
    expect(storage.data.get("gossip.thread.t1")).toBe("plain");
    // The write went through Chrome's object form, key included.
    expect(await port.get("gossip.thread.t1")).toBe("plain");
  });
});

describe("prepareReadingPorts + scanConversation — the boot loop", () => {
  it("scans both fixture messages into banner decisions", async () => {
    const doc = page();
    const storage = fakeStorage();
    const ports = await prepareReadingPorts(doc, chromeSettingsPort(storage), noOne);

    expect(ports.mode).toBe("banner");
    const outcomes = scanConversation(doc, ports, () => {});
    expect(outcomes).toHaveLength(2);
    expect(outcomes.map((o) => (o.state === "encrypted" ? o.format : o.state))).toEqual([
      "openpgp",
      "gossip",
    ]);
    // Both messages got their banner — one per message, §7.5.
    expect(doc.querySelectorAll(".gossip-banner").length).toBe(2);
  });

  it("remembers a Leave plain click across a full re-prepare", async () => {
    const storage = fakeStorage();
    const port = chromeSettingsPort(storage);

    // First boot: click Leave plain on message 1.
    const first = page();
    const ports1 = await prepareReadingPorts(first, port, noOne);
    const outcomes1 = scanConversation(first, ports1, () => {});
    // Fresh storage: both messages ask (banner mode, no memory yet).
    expect(
      outcomes1.map((o) => (o.state === "encrypted" ? o.action : null)),
    ).toEqual(["show-banner", "show-banner"]);
    const firstRoot = first.querySelectorAll(GMAIL_SELECTORS.messageRoot)[0];
    if (firstRoot === undefined) {
      throw new Error("fixture lost its messages");
    }
    const button = findBanner(firstRoot)?.querySelector<HTMLButtonElement>(
      "[data-gossip-action='leave-plain']",
    );
    button?.click();
    await ports1.threads.persist();
    expect(storage.data.get(THREAD_CHOICE_PREFIX + "synthetic-msg-0001")).toBe("plain");

    // Second boot — fresh page, same storage: the choice is loaded,
    // not re-asked (§7.5 "remember choice per thread").
    const second = page();
    const ports2 = await prepareReadingPorts(second, port, noOne);
    const outcomes2 = scanConversation(second, ports2, () => {});
    const [one, two] = outcomes2;
    expect(one).toMatchObject({ action: "leave-plain", reason: "thread-choice" });
    // The memory is per thread: message 2 still asks.
    expect(two).toMatchObject({ action: "show-banner", reason: "mode-banner" });
    const secondRoot = second.querySelectorAll(GMAIL_SELECTORS.messageRoot)[1];
    expect(findBanner(secondRoot as Element)).not.toBeNull();
  });

  it("auto-decrypts the verified sender when storage says so", async () => {
    const storage = fakeStorage({ [READING_MODE_KEY]: "auto-verified" });
    const doc = page();
    const ports = await prepareReadingPorts(
      doc,
      chromeSettingsPort(storage),
      (address) =>
        address === "alice@example.com"
          ? { verified: true, hasGossipBundle: true }
          : null,
    );

    const decrypted: string[] = [];
    const outcomes = scanConversation(doc, ports, (block, threadId) => {
      decrypted.push(`${threadId}:${block.format}`);
    });

    // Alice (message 1, PGP) decrypts without being asked; Bob
    // (message 2) gets the banner — the §7.5 auto-verified row.
    expect(outcomes[0]).toMatchObject({
      action: "auto-decrypt",
      reason: "verified-contact",
      format: "openpgp",
    });
    expect(outcomes[1]).toMatchObject({
      action: "show-banner",
      reason: "unverified-contact",
    });
    expect(decrypted).toEqual(["synthetic-msg-0001:openpgp"]);
    // The auto-decrypted message has no banner — the frame is what
    // the user looks at (§3); the bannered one does.
    const roots = doc.querySelectorAll(GMAIL_SELECTORS.messageRoot);
    expect(findBanner(roots[0] as Element)).toBeNull();
    expect(findBanner(roots[1] as Element)).not.toBeNull();
  });

  it("refuses to boot on a corrupt stored mode", async () => {
    const doc = page();
    const storage = fakeStorage({ [READING_MODE_KEY]: "auto-decrypt" });
    // Nothing is scanned, nothing is rendered: a gate that cannot
    // read its own settings does not open (§7.2).
    await expect(
      prepareReadingPorts(doc, chromeSettingsPort(storage), noOne),
    ).rejects.toThrow(CryptoError);
    expect(doc.querySelectorAll(".gossip-banner").length).toBe(0);
  });
});
