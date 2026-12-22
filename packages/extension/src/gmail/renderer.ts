/**
 * The renderer that runs *inside* the sandboxed frame (SPEC.md §3,
 * issue #6 done-when: "encrypted mail decrypts in place").
 *
 * The content script posts ciphertext in (`gossip-decrypt-request`,
 * §3); this module, running at the frame's opaque origin where
 * plaintext is allowed to exist, decrypts it, writes the plaintext
 * into **its own** document, and posts back a `gossip-decrypt-status`
 * — a verdict, never the text it is a verdict about.
 *
 * Properties the tests hold it to:
 *
 * - **Plaintext lands here and nowhere else.** It is written with
 *   `textContent` into the frame document — never `innerHTML`, never
 *   a node the content script can reach (the frame has no
 *   `allow-same-origin`, §3).
 * - **What is rendered is the message.** A plaintext that is the
 *   §7.6 versioned payload shows as subject line and body; anything
 *   else — other OpenPGP clients' mail, a payload shape this build
 *   does not know — shows raw, exactly as it arrived (§7.6).
 * - **A failed decrypt renders nothing and clears the stage.** The
 *   body is emptied before every attempt, so a retry after a failure
 *   cannot leave a half-rendered message, and an error posts
 *   `status: "failed"` with a reason and, when the failure was a
 *   signature/sender check, `signature: "invalid"` — the badge
 *   (§7.5) can then say `unverified` honestly.
 * - **The index entry is built here, and leaves only as ciphertext.**
 *   When the background has armed the index (§8), a successful
 *   decrypt is split by the §7.6 rule, leveled, and sealed *in this
 *   frame*; the status carries those sealed bytes — never the text
 *   they index. With no key injected the renderer simply renders,
 *   and a message with no thread id gets no entry (§8: a hit must
 *   link back to a thread).
 * - **Only the parent may talk to it.** Messages from any other
 *   source, of any other type, or with a malformed payload are
 *   dropped before they can trigger a decrypt.
 *
 * The decryptors and the index seal key are injected ({@link
 * gossipDecryptor}, {@link pgpDecryptor}, {@link RendererOptions.index})
 * so the protocol, rendering, sealing, and failure behaviour are
 * testable without key material in this file — the keys live in the
 * vault and arrive wired up by the background worker.
 */

import {
  INDEX_VERSION,
  ParseError,
  VerificationError,
  bodyForLevel,
  decodeComposePayload,
  dearmor,
  decrypt as decryptEnvelope,
  sealIndexEntry,
} from "@gossip/core";
import type {
  IndexEntry,
  MessageFormat,
  SearchIndexMode,
} from "@gossip/core";
import { decrypt as decryptPgpMessage } from "@gossip/openpgp";
import type { PrivateKey, PublicKey } from "@gossip/openpgp";

import { splitIndexable } from "../search/fill.js";
import {
  DECRYPT_REQUEST,
  DECRYPT_STATUS,
  type DecryptRequest,
  type DecryptStatus,
} from "./frame.js";

/** What a decryptor proved, alongside the plaintext. */
export interface DecryptOutcome {
  readonly plaintext: string;
  /**
   * `valid` — a signature checked out; `none` — the message carried
   * none; `invalid` — only ever produced by a *thrown* verification
   * failure, mapped by the renderer into a failed status.
   */
  readonly signature: "valid" | "invalid" | "none";
}

/** The decryptor the renderer runs with (keys injected by the caller). */
export interface MessageDecryptor {
  decrypt(ciphertext: string, format: MessageFormat): Promise<DecryptOutcome>;
}

/**
 * Decryptor for Gossip envelopes (SPEC.md §2.2) using `@gossip/core`.
 *
 * Core's `decrypt` is fail-closed: the sender id is checked against
 * the supplied key before any key material is derived, so a message
 * from anyone else fails with `VerificationError` — which the
 * renderer maps to a failed status carrying `signature: "invalid"`.
 */
export function gossipDecryptor(keys: {
  readonly recipientSecretKey: Uint8Array;
  readonly senderPublicKey: Uint8Array;
}): MessageDecryptor {
  return {
    async decrypt(ciphertext, format) {
      if (format !== "gossip") {
        throw new ParseError(
          `gossip: the envelope decryptor cannot open ${format} messages`,
        );
      }
      const envelope = dearmor(ciphertext);
      const opened = decryptEnvelope(envelope, keys);
      return {
        plaintext: new TextDecoder().decode(opened),
        signature: "valid",
      };
    },
  };
}

/**
 * Decryptor for the OpenPGP default (SPEC.md §2.1) using
 * `@gossip/openpgp`. A message that carries no signature decrypts
 * with `signature: "none"`; a bad one fails closed in the package
 * (`VerificationError`).
 */
export function pgpDecryptor(keys: {
  readonly privateKey: PrivateKey;
  readonly verificationKeys?: PublicKey | readonly PublicKey[];
}): MessageDecryptor {
  return {
    async decrypt(ciphertext, format) {
      if (format !== "openpgp") {
        throw new ParseError(
          `gossip: the OpenPGP decryptor cannot open ${format} messages`,
        );
      }
      const result = await decryptPgpMessage({
        armored: ciphertext,
        privateKey: keys.privateKey,
        ...(keys.verificationKeys !== undefined
          ? { verificationKeys: keys.verificationKeys }
          : {}),
      });
      return {
        plaintext: result.text,
        signature: result.signed ? (result.verified ? "valid" : "invalid") : "none",
      };
    },
  };
}

/** The injected status channel — defaults to posting at the parent. */
export type StatusPoster = (status: DecryptStatus, targetOrigin: string) => void;

/**
 * What the frame needs to seal a §8 index entry: the store's derived
 * key and salt — the background worker's to hold, injected here the
 * same way the decryptors are — and the §5 level that decides what
 * the entry may contain. Without this option the renderer decrypts
 * and renders but builds no index entry.
 */
export interface IndexSealConfig {
  readonly key: Uint8Array;
  readonly salt: Uint8Array;
  /** `off` seals nothing; `subjects` stores `body: null` (§8). */
  readonly level: SearchIndexMode;
}

export interface RendererOptions {
  /** The frame's own window (its document is where plaintext goes). */
  readonly window: Window;
  /** How to decrypt; injected so this file never holds keys. */
  readonly decryptor: MessageDecryptor;
  /** §8 fill: seal an index entry after a successful decrypt. */
  readonly index?: IndexSealConfig;
  /** Override for tests; defaults to `window.parent.postMessage`. */
  readonly postStatus?: StatusPoster;
}

export interface RendererHandle {
  /** Stop listening. */
  dispose(): void;
  /** Resolves when every in-flight decrypt has settled (tests await this). */
  idle(): Promise<void>;
}

function isRequest(data: unknown): data is DecryptRequest {
  if (data === null || typeof data !== "object") {
    return false;
  }
  const candidate = data as Record<string, unknown>;
  return (
    candidate.type === DECRYPT_REQUEST &&
    typeof candidate.messageId === "string" &&
    typeof candidate.ciphertext === "string" &&
    (candidate.format === "openpgp" || candidate.format === "gossip") &&
    (candidate.threadId === null || typeof candidate.threadId === "string") &&
    (candidate.subject === null || typeof candidate.subject === "string")
  );
}

function reasonOf(error: unknown): string {
  if (error instanceof Error && error.message !== "") {
    return error.message.slice(0, 300);
  }
  return "decryption failed";
}

/**
 * What the frame shows for a decrypted message.
 *
 * A message Gossip composed carries the versioned payload (§7.6):
 * decoding it turns the ciphertext back into the subject and body
 * the sender typed — a subject line, a blank line, and the body.
 * Mail written by other OpenPGP clients carries no payload, and
 * neither does a payload shape this build does not know (§7.2
 * refuses anything it cannot read *exactly*, including a future
 * version): those decode attempts fail by construction and the
 * plaintext is rendered raw, exactly as it arrived. The fallback is
 * the whole message either way — never a partial read, never a
 * default.
 */
function renderableText(plaintext: string): string {
  try {
    const payload = decodeComposePayload(new TextEncoder().encode(plaintext));
    return payload.subject === null || payload.subject === ""
      ? payload.body
      : `${payload.subject}\n\n${payload.body}`;
  } catch {
    return plaintext;
  }
}

/**
 * Build and seal this message's §8 index entry — the frame is where
 * plaintext exists, so this is the only place the entry can be built
 * (§8). The split follows the same §7.6 rule the renderer displays
 * by, and the level is applied *before* sealing: at `subjects` no
 * body ever enters the ciphertext, at `off` nothing is built at all.
 *
 * @returns the sealed bytes to ride back on the status, or undefined
 *   when there is nothing to index: no key was injected (the index
 *   is off or locked), the level is `off`, or the message has no
 *   thread id for a hit to link back to.
 * @throws Whatever `sealIndexEntry` throws for a key or salt of the
 *   wrong shape — a broken configuration must fail the attempt
 *   loudly (§8) rather than render a message the index silently
 *   never sees. The caller's catch turns it into a failed status.
 */
function sealIndexEntryFor(
  config: IndexSealConfig | undefined,
  threadId: string | null,
  gmailSubject: string | null,
  plaintext: string,
): Uint8Array | undefined {
  if (config === undefined || config.level === "off") {
    return undefined;
  }
  if (threadId === null || threadId === "") {
    return undefined;
  }
  const { subject, body } = splitIndexable(plaintext, gmailSubject);
  const entry: IndexEntry = {
    v: INDEX_VERSION,
    threadId,
    subject,
    body: bodyForLevel(config.level, body),
    indexedAt: Date.now(),
  };
  return sealIndexEntry(config.key, config.salt, entry);
}

/**
 * Start the frame-side protocol listener.
 *
 * @returns a handle whose `idle()` settles once all decrypts finish —
 *   the listener itself is fire-and-forget, as a `message` handler
 *   must be.
 */
export function startRenderer(options: RendererOptions): RendererHandle {
  const { window, decryptor } = options;
  const postStatus: StatusPoster =
    options.postStatus ??
    ((status, targetOrigin) => {
      window.parent.postMessage(status, targetOrigin);
    });

  const inFlight = new Set<Promise<void>>();

  const handle = async (
    request: DecryptRequest,
    targetOrigin: string,
  ): Promise<void> => {
    const { messageId, ciphertext, format, threadId, subject } = request;
    const document = window.document;
    // Empty the stage first: a retry after a failure, or a second
    // message in the same frame, can never show stale plaintext.
    document.body.replaceChildren();

    try {
      const outcome = await decryptor.decrypt(ciphertext, format);
      // §8: the entry is built here, where plaintext exists, and is
      // sealed before anything crosses back — a seal failure fails
      // the attempt loudly rather than rendering a message the index
      // silently never sees.
      const indexed = sealIndexEntryFor(
        options.index,
        threadId,
        subject,
        outcome.plaintext,
      );
      const paragraph = document.createElement("p");
      // Text, not markup — a decrypted message can contain anything.
      // The whitespace rule is set through the CSSOM (`style`), not
      // through an attribute string or innerHTML: it keeps the
      // payload's subject/body line breaks — and any other message's
      // own line breaks — visible in the frame, with no parsing
      // surface added.
      paragraph.style.whiteSpace = "pre-wrap";
      paragraph.textContent = renderableText(outcome.plaintext);
      document.body.appendChild(paragraph);
      postStatus(
        {
          type: DECRYPT_STATUS,
          messageId,
          status: "rendered",
          ...(outcome.signature !== "none"
            ? { signature: outcome.signature }
            : {}),
          ...(indexed !== undefined ? { indexed } : {}),
        },
        targetOrigin,
      );
    } catch (error) {
      document.body.replaceChildren();
      // Only a *verification* failure proves anything about the
      // signature — and only "it did not check out" (§7.5: the badge
      // never claims more than was proven). A parse error or an AEAD
      // tag failure carries no signature verdict at all.
      const signature =
        error instanceof VerificationError ? ("invalid" as const) : undefined;
      postStatus(
        {
          type: DECRYPT_STATUS,
          messageId,
          status: "failed",
          reason: reasonOf(error),
          ...(signature !== undefined ? { signature } : {}),
        },
        targetOrigin,
      );
    }
  };

  const listener = (event: MessageEvent<unknown>): void => {
    // Only the embedding page (where our content script listens) may
    // address the frame — and only with a well-formed request.
    if (event.source !== window.parent) {
      return;
    }
    if (!isRequest(event.data)) {
      return;
    }
    const request = event.data;
    const pending = handle(request, event.origin).finally(() => {
      inFlight.delete(pending);
    });
    inFlight.add(pending);
  };

  window.addEventListener("message", listener);
  return {
    dispose: () => {
      window.removeEventListener("message", listener);
    },
    idle: async () => {
      while (inFlight.size > 0) {
        await Promise.all([...inFlight]);
      }
    },
  };
}
