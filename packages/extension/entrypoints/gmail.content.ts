/**
 * The Gmail content script (SPEC.md §3, §7.5; issue #10).
 *
 * Runs at `document_idle` on mail.google.com only — the one host
 * permission the product asks for. The wiring itself (boot scan,
 * live rescan, frame relay) is `startGmailContent`, tested against
 * fixtures; this file is the adapter that hands it the browser.
 */

import { browser } from "wxt/browser";
import { defineContentScript } from "wxt/utils/define-content-script";

import { startGmailContent } from "../src/gmail/start.js";

export default defineContentScript({
  matches: ["https://mail.google.com/*"],
  runAt: "document_idle",
  async main() {
    await startGmailContent({
      document,
      window,
      storage: browser.storage.local,
      connect: (options) => browser.runtime.connect(options),
      // Per install: the extension id is not a constant this build
      // may hardcode (frame.ts takes the URL, never builds one).
      frameUrl: browser.runtime.getURL("/render.html"),
      mutationObserver: MutationObserver,
      report: (error) => {
        console.error("gossip:", error);
      },
    });
  },
});
