/**
 * The renderer's decryptor until the key handoff lands (SPEC.md §3;
 * issue #10, c3).
 *
 * The renderer page is built and mounted now so the frame boundary
 * ships complete — but the vault that will hand it key material does
 * not exist yet, and a renderer with no key must not behave like a
 * renderer with an empty one: every decrypt attempt fails with a
 * typed reason the frame turns into a failed status, so the content
 * script shows "decryption failed: no key…" instead of hanging or,
 * worse, rendering nothing that explains itself.
 *
 * When the vault lands (c3), this constant is replaced by the real
 * decryptor built from the handed-over keys — the interface is the
 * seam, and it does not move.
 */

import { CryptoError } from "@gossip/core";

import type { MessageDecryptor } from "./renderer.js";

/** The decryptor the sandboxed renderer runs with before key handoff. */
export const lockedDecryptor: MessageDecryptor = {
  async decrypt(): Promise<never> {
    throw new CryptoError(
      "gossip: no decryption key has been handed to the renderer yet",
    );
  },
};
