/**
 * The side panel search UI (SPEC.md §8; issue #9 deliverable 4).
 *
 * What is asserted hardest:
 *
 * - **Mail-controlled text stays text.** A subject line can contain
 *   anything — the panel builds hits with `createElement` and
 *   `textContent` only, so a subject can never become an element
 *   (no `img`, no `script`, no side effect in the window).
 * - **A failure never reads as "no matches".** A locked or corrupt
 *   index rejects; that must show as a failure with its reason, and
 *   must clear the previous query's hits rather than leave them
 *   looking like the current answer.
 * - **The newest keystroke owns the UI.** In-flight responses can
 *   arrive in any order; a stale success and a stale failure are
 *   both dropped.
 * - **Hits link back.** One anchor per hit with Gmail's own
 *   `#inbox/<threadId>` fragment, routed through the injected
 *   `openThread` (a side panel cannot navigate the Gmail tab
 *   itself).
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import { mountSearchPanel, type SearchPanelPorts } from "../src/search/panel";
import type { SearchIndexResult } from "../src/search/store";

interface PendingSearch {
  readonly query: string;
  resolve(hits: readonly SearchIndexResult[]): void;
  reject(error: unknown): void;
}

interface Harness {
  readonly document: Document;
  readonly panel: ReturnType<typeof mountSearchPanel>;
  readonly queries: readonly string[];
  readonly opened: readonly string[];
  readonly pending: readonly PendingSearch[];
  q(selector: string): HTMLElement;
  type(text: string): void;
  answer(hits: readonly SearchIndexResult[]): void;
  fail(error: unknown): void;
}

function hit(
  threadId: string,
  subject: string,
  body: string | null,
  indexedAt = 1,
): SearchIndexResult {
  return { threadId, subject, body, indexedAt };
}

function harness(): Harness {
  const dom = new JSDOM("<!doctype html><html><body></body></html>", {
    url: "chrome-extension://gossip/sidepanel.html",
  });
  const document = dom.window.document;
  const queries: string[] = [];
  const opened: string[] = [];
  const pending: PendingSearch[] = [];
  const ports: SearchPanelPorts = {
    search: (query) =>
      new Promise((resolve, reject) => {
        queries.push(query);
        pending.push({ query, resolve, reject });
      }),
    openThread: (threadId) => {
      opened.push(threadId);
    },
  };
  const panel = mountSearchPanel(document.body, ports);
  return {
    document,
    panel,
    queries,
    opened,
    pending,
    q: (selector) => {
      const found = document.querySelector<HTMLElement>(selector);
      if (found === null) throw new Error(`no element for ${selector}`);
      return found;
    },
    type: (text) => {
      const input = panel.root.querySelector<HTMLInputElement>("input");
      if (input === null) throw new Error("panel mounted no input");
      input.value = text;
      // The panel's own listener runs synchronously up to its await,
      // so `queries` reflects the keystroke by the time this returns.
      input.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
    },
    answer: (hits) => {
      const oldest = pending.shift();
      if (oldest === undefined) throw new Error("no search in flight");
      oldest.resolve(hits);
    },
    fail: (error) => {
      const oldest = pending.shift();
      if (oldest === undefined) throw new Error("no search in flight");
      oldest.reject(error);
    },
  };
}

/** Let the panel's awaited continuation run. */
async function flush(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

describe("the panel mounts a search box, nothing more (§8)", () => {
  it("starts empty and a blank query searches nothing", async () => {
    const frame = harness();
    expect(frame.q("[data-gossip-search-input]").tagName).toBe("INPUT");
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(0);
    expect(frame.q("[data-gossip-search-status]").textContent).toBe("");

    await frame.panel.search("   ");
    expect(frame.queries).toEqual([]);
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(0);
  });

  it("a keystroke in the box runs the search with the trimmed query", async () => {
    const frame = harness();
    frame.type("  budget  ");
    expect(frame.queries).toEqual(["budget"]);

    frame.answer([hit("thread-42", "Budget numbers", "Q4 forecast.")]);
    await flush();
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(1);
  });
});

describe("hits link back to their Gmail thread (§8, deliverable 4)", () => {
  it("renders one anchor per hit with the #inbox fragment", async () => {
    const frame = harness();
    const search = frame.panel.search("budget");
    frame.answer([
      hit("thread-42", "Budget numbers", "The Q4 forecast says 12%."),
      hit("thread-7", "Re: budget", null),
    ]);
    await search;

    const links = frame.q("[data-gossip-search-results]").querySelectorAll("a");
    expect(links).toHaveLength(2);
    expect(links[0]?.getAttribute("href")).toBe("#inbox/thread-42");
    expect(links[0]?.textContent).toBe("Budget numbers");
    expect(links[1]?.getAttribute("href")).toBe("#inbox/thread-7");
    // The body rides under the subject — and a subjects-only hit
    // (body: null) has no snippet to show, not an empty one.
    expect(links[0]?.parentElement?.querySelector("span")?.textContent).toBe(
      "The Q4 forecast says 12%.",
    );
    expect(links[1]?.parentElement?.querySelector("span")).toBeNull();
  });

  it("a click opens the thread through the port, not the panel's own location", async () => {
    const frame = harness();
    const search = frame.panel.search("budget");
    frame.answer([hit("thread-42", "Budget numbers", null)]);
    await search;

    const link = frame.q("[data-gossip-search-results]").querySelector("a");
    if (link === null) throw new Error("no hit rendered");
    const view = frame.document.defaultView;
    if (view === null) throw new Error("harness: no window");
    const clicked = link.dispatchEvent(
      new view.Event("click", { bubbles: true, cancelable: true }),
    );
    // preventDefault ran: the panel's own navigation is suppressed
    // and the injected port decides where the thread opens.
    expect(clicked).toBe(false);
    expect(frame.opened).toEqual(["thread-42"]);
  });
});

describe("answers, no answers, and failures read as three things (§8)", () => {
  it("zero hits says so — an answer, not an error", async () => {
    const frame = harness();
    const search = frame.panel.search("budget");
    frame.answer([]);
    await search;
    expect(frame.q("[data-gossip-search-status]").textContent).toBe(
      'No matches for "budget".',
    );
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(0);
  });

  it("a failing search shows its reason and clears the old hits", async () => {
    const frame = harness();
    const first = frame.panel.search("budget");
    frame.answer([hit("thread-42", "Budget numbers", null)]);
    await first;
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(1);

    // Locked (or corrupt): the reason must be on screen — "locked"
    // must never read as "no matches" — and the previous query's
    // hits must not stay up looking like the current answer.
    const second = frame.panel.search("budget again");
    frame.fail(new Error("gossip: search index is locked"));
    await second;
    const status = frame.q("[data-gossip-search-status]").textContent ?? "";
    expect(status).toContain("Search failed");
    expect(status).toContain("locked");
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(0);
  });
});

describe("the newest keystroke owns the UI", () => {
  it("a stale success is dropped, even if it resolves last", async () => {
    const frame = harness();
    const first = frame.panel.search("bud");
    const second = frame.panel.search("budget");
    expect(frame.pending).toHaveLength(2);

    // The newer query answers first…
    frame.pending[1]?.resolve([hit("thread-2", "Budget", "b")]);
    await second;
    // …and the older one, arriving later, must not replace it.
    frame.pending[0]?.resolve([hit("thread-1", "Stale subject", "s")]);
    await first;

    const links = frame.q("[data-gossip-search-results]").querySelectorAll("a");
    expect(links).toHaveLength(1);
    expect(links[0]?.textContent).toBe("Budget");
  });

  it("a stale failure is dropped — a late error clears nothing", async () => {
    const frame = harness();
    const first = frame.panel.search("a");
    const second = frame.panel.search("ab");

    frame.pending[0]?.reject(new Error("gossip: too slow"));
    await first;
    frame.pending[1]?.resolve([hit("thread-9", "Answer", null)]);
    await second;

    expect(frame.q("[data-gossip-search-status]").textContent).toBe("");
    const links = frame.q("[data-gossip-search-results]").querySelectorAll("a");
    expect(links).toHaveLength(1);
    expect(links[0]?.textContent).toBe("Answer");
  });
});

describe("mail-controlled text stays text (§3 trust boundary)", () => {
  it("a subject cannot become an element", async () => {
    const frame = harness();
    const evilSubject =
      '<img src=x onerror="window.__pwned = 1">not an element';
    const evilBody = "<script>window.__pwned = 2</script>still text";
    const search = frame.panel.search("pwn");
    frame.answer([hit("thread-x", evilSubject, evilBody)]);
    await search;

    const results = frame.q("[data-gossip-search-results]");
    expect(results.querySelector("img")).toBeNull();
    expect(results.querySelector("script")).toBeNull();
    // The whole payload is present as *text* — nothing dropped,
    // nothing interpreted.
    expect(results.textContent).toContain(evilSubject);
    expect(results.textContent).toContain(evilBody);
    const win = frame.document.defaultView as
      | (Window & { __pwned?: number })
      | null;
    expect(win?.__pwned).toBeUndefined();
  });
});

describe("clear drops everything on screen", () => {
  it("removes results and status together", async () => {
    const frame = harness();
    const search = frame.panel.search("budget");
    frame.answer([hit("thread-42", "Budget numbers", null)]);
    await search;
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(1);

    frame.panel.clear();
    expect(frame.q("[data-gossip-search-results]").children).toHaveLength(0);
    expect(frame.q("[data-gossip-search-status]").textContent).toBe("");
  });
});
