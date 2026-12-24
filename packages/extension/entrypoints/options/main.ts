/**
 * The options page entry (SPEC.md §5; issue #10). DOM lookup, then
 * the mount module owns everything — this file adds no behavior of
 * its own beyond failing loudly if the page's own markup is gone.
 */

import { browser } from "wxt/browser";

import { mountOptionsPage } from "../../src/settings/mount.js";

const container = document.querySelector<HTMLElement>("#gossip-settings");
if (container === null) {
  throw new Error("gossip: options page is missing #gossip-settings");
}

void mountOptionsPage({
  container,
  storage: browser.storage.local,
  connect: (options) => browser.runtime.connect(options),
  report: (error) => {
    console.error("gossip:", error);
  },
}).catch((error) => {
  // mountOptionsPage renders the unreadable-profile refusal itself;
  // this catch is the boundary for anything else a mount can hit
  // (storage exploding mid-read), shown rather than left blank.
  console.error("gossip:", error);
  const message = error instanceof Error ? error.message : String(error);
  container.textContent = `Gossip settings failed to load: ${message}`;
});
