/**
 * The side panel's search UI (SPEC.md §8; issue #9 deliverable 4).
 *
 * A search box over the background's index service, and one link per
 * hit back to the Gmail thread it was filed under — the fragment is
 * `#inbox/<threadId>`, the one Gmail itself uses; the wiring behind
 * {@link SearchPanelPorts} turns a click into navigating the Gmail
 * tab, because a side panel document cannot navigate another
 * document by itself.
 *
 * What this module refuses to do:
 *
 * - **No markup, ever.** A subject line is mail-controlled text —
 *   potentially attacker-controlled — so every hit is built with
 *   `createElement` and written with `textContent`. There is no code
 *   path that could turn a subject into an element.
 * - **No keys, no store, no `chrome.*`.** Results arrive from the
 *   background already opened under the store's key; a locked index
 *   makes the injected `search` reject, and that is rendered as a
 *   *failure* — an empty result list and a failed search must never
 *   look alike, or "locked" reads as "no matches".
 * - **The newest keystroke owns the UI.** Responses come back in
 *   whatever order the store answers; a stale one is dropped, never
 *   rendered over a newer query's results.
 */

import type { SearchIndexResult } from "./store.js";

/** What the panel needs from the background: one query, one navigation. */
export interface SearchPanelPorts {
  /**
   * Run one trimmed query. The injected wiring owns the service, the
   * §5 settings, and the clock — this side only ever sees results.
   */
  search(query: string): Promise<readonly SearchIndexResult[]>;
  /** Open a hit's Gmail thread (the wiring navigates the Gmail tab). */
  openThread(threadId: string): void;
}

/** The mounted panel. */
export interface SearchPanel {
  readonly root: HTMLElement;
  /** Run a search programmatically — what the input handler calls. */
  search(query: string): Promise<void>;
  /** Drop results and status (e.g. when the index locks). */
  clear(): void;
}

/** Body characters shown under a hit before the ellipsis. */
const SNIPPET_LENGTH = 140;

/**
 * Build the panel inside a container (the #10 shell's mount point,
 * or a test's document body).
 *
 * @param container - where the panel's root element is appended.
 * @param ports - the injected search and navigation.
 */
export function mountSearchPanel(
  container: HTMLElement,
  ports: SearchPanelPorts,
): SearchPanel {
  const doc = container.ownerDocument;

  const root = doc.createElement("div");
  root.setAttribute("data-gossip-search", "");

  const input = doc.createElement("input");
  input.type = "search";
  input.setAttribute("data-gossip-search-input", "");
  input.setAttribute("aria-label", "Search encrypted mail");
  input.placeholder = "Search encrypted mail";
  root.append(input);

  const status = doc.createElement("div");
  status.setAttribute("data-gossip-search-status", "");
  root.append(status);

  const results = doc.createElement("ul");
  results.setAttribute("data-gossip-search-results", "");
  root.append(results);

  container.append(root);

  // One number: the latest search owns the UI. Every call bumps it,
  // so a response from an older keystroke finds itself outdated and
  // drops out instead of rendering over newer results.
  let generation = 0;

  function clear(): void {
    results.replaceChildren();
    status.replaceChildren();
  }

  function render(hits: readonly SearchIndexResult[], query: string): void {
    clear();
    if (hits.length === 0) {
      // "No matches" is an answer; a rejection is rendered separately
      // — the two must never read alike.
      status.textContent = `No matches for "${query}".`;
      return;
    }
    for (const hit of hits) {
      const item = doc.createElement("li");
      const link = doc.createElement("a");
      // The fragment Gmail uses for a thread; encoded so an odd id
      // cannot break out of it. The click is routed through the
      // injected port — a side panel cannot navigate the Gmail tab
      // with a fragment of its own.
      link.href = `#inbox/${encodeURIComponent(hit.threadId)}`;
      link.textContent = hit.subject;
      link.addEventListener("click", (event) => {
        event.preventDefault();
        ports.openThread(hit.threadId);
      });
      item.append(link);
      if (hit.body !== null && hit.body !== "") {
        const snippet = doc.createElement("span");
        snippet.textContent =
          hit.body.length > SNIPPET_LENGTH
            ? `${hit.body.slice(0, SNIPPET_LENGTH)}…`
            : hit.body;
        item.append(snippet);
      }
      results.append(item);
    }
  }

  function renderFailure(error: unknown): void {
    // Clear first: hits from the previous query are not answers to
    // this one, and leaving them up while a failure shows would let
    // the two read as one state.
    clear();
    const message = error instanceof Error ? error.message : String(error);
    status.textContent = `Search failed: ${message}`;
  }

  async function search(query: string): Promise<void> {
    generation += 1;
    const mine = generation;
    const trimmed = query.trim();
    if (trimmed === "") {
      // Nothing to search for: no call, no stale hits on screen.
      clear();
      return;
    }
    try {
      const hits = await ports.search(trimmed);
      if (mine !== generation) return; // a newer keystroke owns the UI
      render(hits, trimmed);
    } catch (error) {
      if (mine !== generation) return;
      renderFailure(error);
    }
  }

  input.addEventListener("input", () => {
    void search(input.value);
  });

  return { root, search, clear };
}
