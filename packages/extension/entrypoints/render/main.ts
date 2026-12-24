/**
 * The sandboxed renderer page (SPEC.md §3; issue #10).
 *
 * This document is the only place plaintext exists: the content
 * script iframes it from Gmail with `sandbox="allow-scripts"` (no
 * `allow-same-origin`), so it runs at an opaque origin and the page
 * can never read what it renders. It is an *unlisted page* in WXT's
 * terms — listed in `web_accessible_resources` for mail.google.com
 * in `wxt.config.ts` — deliberately not a manifest `sandbox.pages`
 * entry: those are Chrome-only (WXT drops them from the Firefox
 * build) and would give the page a relaxed CSP it has no need for.
 *
 * The decryptor is the locked stub until the key handoff (c3): every
 * attempt fails typed and visible instead of silently rendering
 * nothing.
 */

import { startRenderer } from "../../src/gmail/renderer.js";
import { lockedDecryptor } from "../../src/gmail/stubdecryptor.js";

startRenderer({
  window,
  decryptor: lockedDecryptor,
});
