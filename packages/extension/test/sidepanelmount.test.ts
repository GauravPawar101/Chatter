/**
 * The side panel's wiring (SPEC.md §8; issue #10).
 *
 * The panel owns the box and the hit list but no storage, no ports,
 * and no clock — this file supplies them and pins the two rules that
 * make its output honest:
 *
 * - **A refusal reads as *failed*, never as "no matches."** An empty
 *   result list and a locked index are different answers, and the
 *   mount turns `ok: false` (and an unreadable profile) into the
 *   rejection panel.ts renders as `Search failed: …`.
 * - **The §5 expiry rides every query.** The profile is re-read per
 *   search, so an expiry change takes effect on the next keystroke,
 *   with the caller's clock injected (tests never read the wall).
 *
 * Navigation is the panel's one browser dependency: a side panel
 * document cannot move the Gmail tab itself, so the `chrome.tabs`
 * slice is injected and filtered to mail.google.com by URL.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it, vi } from "vitest";

import { UI_PORT } from "../src/background/protocol";
import { chromeSettingsPort } from "../src/gmail/content";
import { saveSettings } from "../src/gmail/settings";
import { mountSidePanel, type TabsPort } from "../src/search/panelmount";
import { DEFAULT_SETTINGS } from "../src/settings/model";

import { fakePortHarness, fakeStorage, flush, type FakeStorage } from "./fakebrowser";

const NOW = 1_700_000_000_000;

interface Panel {
  readonly input: HTMLInputElement;
  readonly status: HTMLElement;
  readonly results: HTMLElement;
  readonly reports: unknown[];
  readonly harness: ReturnType<typeof fakePortHarness>;
  readonly tabs: {
    readonly query: ReturnType<typeof vi.fn>;
    readonly update: ReturnType<typeof vi.fn>;
    readonly create: ReturnType<typeof vi.fn>;
  };
  type(query: string): Promise<void>;
}

function mount(
  options: {
    storage?: FakeStorage;
    tabs?: Partial<TabsPort>;
    now?: () => number;
  } = {},
): Panel {
  const dom = new JSDOM(
    "<!doctype html><html><body><div id='gossip-search'></div></body></html>",
  );
  const container = dom.window.document.querySelector<HTMLElement>("#gossip-search");
  if (container === null) {
    throw new Error("harness: no #gossip-search element");
  }
  const harness = fakePortHarness();
  const reports: unknown[] = [];
  const tabs = {
    query: vi.fn<TabsPort["query"]>(options.tabs?.query ?? (async () => [])),
    update: vi.fn<TabsPort["update"]>(
      options.tabs?.update ?? (async () => undefined),
    ),
    create: vi.fn<TabsPort["create"]>(
      options.tabs?.create ?? (async () => undefined),
    ),
  };

  mountSidePanel({
    container,
    storage: options.storage ?? fakeStorage(),
    connect: harness.factory,
    tabs,
    report: (error) => {
      reports.push(error);
    },
    ...(options.now !== undefined ? { now: options.now } : {}),
  });

  const input = container.querySelector<HTMLInputElement>("[data-gossip-search-input]");
  const status = container.querySelector<HTMLElement>("[data-gossip-search-status]");
  const results = container.querySelector<HTMLElement>("[data-gossip-search-results]");
  if (input === null || status === null || results === null) {
    throw new Error("panel lost its input, status, or results node");
  }

  return {
    input,
    status,
    results,
    reports,
    harness,
    tabs,
    async type(query: string): Promise<void> {
      input.value = query;
      input.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
      // The keystroke's request travels asynchronously; one turn of
      // the loop lets the port see it (and the response, once sent).
      await flush();
    },
  };
}

/** The hit a test hands back for "Lunch". */
const HIT = {
  threadId: "thread-1",
  subject: "Lunch",
  body: "noon at the usual",
  indexedAt: NOW,
};

describe("mountSidePanel — the query over the UI port", () => {
  it("sends the trimmed query with the caller's clock and stored expiry", async () => {
    const panel = mount({ now: () => NOW }); // fresh storage: 30-day default

    await panel.type("  lunch  ");

    expect(panel.harness.latest(UI_PORT).sent).toEqual([
      {
        id: 1,
        kind: "search",
        query: "lunch", // trimmed: whitespace is not part of the query
        now: NOW,
        autoExpireDays: 30,
      },
    ]);

    panel.harness.latest(UI_PORT).emit({ id: 1, ok: true, results: [HIT] });
    await flush();

    const links = panel.results.querySelectorAll("li a");
    expect(links).toHaveLength(1);
    expect(links[0]?.textContent).toBe("Lunch");
    expect(panel.status.textContent).toBe("");
    expect(panel.reports).toEqual([]);
  });

  it("rides the stored expiry, not the one from mount time", async () => {
    const storage = fakeStorage();
    await saveSettings(chromeSettingsPort(storage), {
      ...DEFAULT_SETTINGS,
      search: { ...DEFAULT_SETTINGS.search, autoExpireDays: null },
    });
    const panel = mount({ storage, now: () => NOW });

    await panel.type("lunch");

    expect(panel.harness.latest(UI_PORT).sent).toEqual([
      {
        id: 1,
        kind: "search",
        query: "lunch",
        now: NOW,
        autoExpireDays: null, // never expires, as §5 stores it
      },
    ]);
  });

  it("renders a refusal as a failed search, not as no matches", async () => {
    const panel = mount({ now: () => NOW });

    await panel.type("lunch");
    panel.harness.latest(UI_PORT).emit({
      id: 1,
      ok: false,
      error: "gossip: search index is locked",
    });
    await flush();

    // The two states must never read alike: an empty list would say
    // "no matches" for an index that was never consulted.
    expect(panel.status.textContent).toBe(
      "Search failed: gossip: search index is locked",
    );
    expect(panel.results.querySelectorAll("li")).toHaveLength(0);
    expect(panel.reports).toEqual([]); // an answer, not a wiring failure
  });

  it("fails visibly when the stored profile is unreadable", async () => {
    const panel = mount({
      storage: fakeStorage({ "gossip.settings.profile": 42 }),
      now: () => NOW,
    });

    await panel.type("lunch");

    expect(panel.status.textContent).toContain("Search failed:");
    expect(panel.harness.ports).toEqual([]); // never reached the background
    expect(panel.reports).toEqual([]); // the panel showed it
  });

  it("clears the box without asking the background for an empty query", async () => {
    const panel = mount({ now: () => NOW });
    await panel.type("lunch");
    panel.harness.latest(UI_PORT).emit({ id: 1, ok: true, results: [HIT] });
    await flush();
    expect(panel.results.querySelectorAll("li")).toHaveLength(1);

    await panel.type("   ");

    expect(panel.results.querySelectorAll("li")).toHaveLength(0);
    expect(panel.status.textContent).toBe("");
    expect(panel.harness.latest(UI_PORT).sent).toHaveLength(1); // only "lunch"
  });
});

describe("mountSidePanel — opening a hit", () => {
  it("navigates the existing Gmail tab to the thread fragment", async () => {
    const panel = mount({
      now: () => NOW,
      tabs: {
        query: async () => [
          { id: 5, url: "https://mail.google.com/#inbox/elsewhere" },
        ],
      },
    });
    await panel.type("lunch");
    panel.harness.latest(UI_PORT).emit({ id: 1, ok: true, results: [HIT] });
    await flush();

    panel.results.querySelector<HTMLAnchorElement>("li a")?.click();
    await flush();

    // Host-filtered query (the permission covers it — no `tabs`
    // permission), then the fragment Gmail itself uses.
    expect(panel.tabs.query).toHaveBeenCalledWith({
      url: ["https://mail.google.com/*"],
    });
    expect(panel.tabs.update).toHaveBeenCalledWith(5, {
      url: "https://mail.google.com/#inbox/thread-1",
    });
    expect(panel.tabs.create).not.toHaveBeenCalled();
    expect(panel.reports).toEqual([]);
  });

  it("opens a new tab when Gmail is not open", async () => {
    const panel = mount({ now: () => NOW, tabs: { query: async () => [] } });
    await panel.type("lunch");
    panel.harness.latest(UI_PORT).emit({ id: 1, ok: true, results: [HIT] });
    await flush();

    panel.results.querySelector<HTMLAnchorElement>("li a")?.click();
    await flush();

    expect(panel.tabs.create).toHaveBeenCalledWith({
      url: "https://mail.google.com/#inbox/thread-1",
    });
    expect(panel.tabs.update).not.toHaveBeenCalled();
  });

  it("encodes an odd thread id instead of letting it alter the URL", async () => {
    const odd = { ...HIT, threadId: "a/b?c#d" };
    const panel = mount({ now: () => NOW, tabs: { query: async () => [] } });
    await panel.type("lunch");
    panel.harness.latest(UI_PORT).emit({ id: 1, ok: true, results: [odd] });
    await flush();

    panel.results.querySelector<HTMLAnchorElement>("li a")?.click();
    await flush();

    expect(panel.tabs.create).toHaveBeenCalledWith({
      url: "https://mail.google.com/#inbox/a%2Fb%3Fc%23d",
    });
  });

  it("reports a navigation failure instead of throwing into the click", async () => {
    const panel = mount({
      now: () => NOW,
      tabs: { query: async () => [] },
    });
    // Fail the navigation itself (create), after a successful search.
    panel.tabs.create.mockRejectedValueOnce(new Error("tabs are unavailable"));
    await panel.type("lunch");
    panel.harness.latest(UI_PORT).emit({ id: 1, ok: true, results: [HIT] });
    await flush();

    panel.results.querySelector<HTMLAnchorElement>("li a")?.click();
    await flush();

    expect(panel.reports).toHaveLength(1);
    expect(String(panel.reports[0])).toContain("tabs are unavailable");
  });
});
