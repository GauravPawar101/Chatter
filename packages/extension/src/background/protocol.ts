/**
 * The message protocol between Gossip's contexts (SPEC.md §3, §8;
 * issue #10).
 *
 * Three contexts talk over runtime ports: the Gmail content script
 * (frame statuses carrying sealed §8 entries), and the side panel
 * and options pages (search, unlock, lock, wipe). Everything that
 * crosses is parsed here first — a port message is input from
 * another context, and this parser is where "the other side sent
 * nonsense" becomes a typed refusal instead of a crash inside the
 * background worker.
 *
 * One shape is dictated by the browser rather than by us: Chrome
 * serializes port messages as JSON, so `DecryptStatus.indexed` — a
 * `Uint8Array` in memory — crosses as a plain array of numbers and
 * is rebuilt into bytes at the far end. Firefox's `structuredClone`
 * would carry the typed array as-is; the JSON shape is the wire
 * shape on both browsers, and the tests push every message through
 * both crossings before asserting what came out.
 *
 * The parsers throw only `ParseError` (AGENTS.md §1.2): a fuzz
 * target in the test suite proves nothing else escapes, so a caller
 * can catch one type and know it saw malformed input and nothing
 * worse.
 */

import { ParseError } from "@gossip/core";

import { DECRYPT_STATUS, type DecryptStatus } from "../gmail/frame.js";
import type { SearchIndexResult } from "../search/store.js";

/** The port the side panel and options pages talk on. */
export const UI_PORT = "gossip:ui" as const;
/** The port Gmail content scripts relay frame statuses on. */
export const CONTENT_PORT = "gossip:content" as const;
/** The one content-script message: a frame status with its thread. */
export const CONTENT_MESSAGE = "gossip:content-status" as const;

/**
 * A {@link DecryptStatus} as it crosses a port: the sealed §8 bytes
 * travel as a plain array of numbers so the same message survives
 * JSON serialization (Chrome) and `structuredClone` (Firefox)
 * unchanged.
 */
export interface WireStatus {
  readonly type: typeof DECRYPT_STATUS;
  /** Which message the status is about (index within the page). */
  readonly messageId: string;
  readonly status: "rendered" | "failed";
  readonly signature?: "valid" | "invalid";
  /** Why it failed — a reason string, never message content. */
  readonly reason?: string;
  /** The sealed §8 entry as plain numbers (0–255), absent when there is none. */
  readonly indexed?: number[];
}

/**
 * Convert a frame status to its wire shape.
 *
 * @param status - as {@link listenForFrameEvents} delivered it: a
 *   validated status whose `indexed` field, when present, is bytes.
 * @returns a JSON-safe copy; the optional fields are omitted when
 *   absent, never set to `undefined` (the wire is explicit).
 */
export function toWireStatus(status: DecryptStatus): WireStatus {
  return {
    type: status.type,
    messageId: status.messageId,
    status: status.status,
    ...(status.signature !== undefined ? { signature: status.signature } : {}),
    ...(status.reason !== undefined ? { reason: status.reason } : {}),
    ...(status.indexed !== undefined ? { indexed: [...status.indexed] } : {}),
  };
}

/**
 * A content script's relay: one frame status plus the thread id the
 * status itself does not carry — the fact the background needs to
 * file a §8 entry against (§8: a hit links back to a thread).
 */
export interface ContentMessage {
  readonly type: typeof CONTENT_MESSAGE;
  /** Gmail's thread id; `null` when the page exposed none — not indexed. */
  readonly threadId: string | null;
  /** The status, already parsed back into its in-memory shape. */
  readonly status: DecryptStatus;
}

/** What a client may ask of the background — the request, no id yet. */
export type UiRequest =
  | {
      readonly kind: "search";
      readonly query: string;
      /** The caller's clock at request time (§8 expiry is computed against it). */
      readonly now: number;
      /** §5 Search `autoExpireDays`; null = never expire. */
      readonly autoExpireDays: number | null;
    }
  | { readonly kind: "unlock"; readonly passphrase: string }
  | { readonly kind: "lock" }
  | { readonly kind: "wipe" };

/** A request carrying the id its response will echo. */
export type IdentifiedUiRequest = UiRequest & { readonly id: number };

/**
 * The background's answer. `ok: false` is not an exception — a
 * refusal (locked index, wrong passphrase, storage failure) is the
 * UI's business to display, so it travels back as data with the
 * reason attached.
 */
export type UiResponse =
  | {
      readonly id: number;
      readonly ok: true;
      /** Present only for `search`. */
      readonly results?: readonly SearchIndexResult[];
    }
  | { readonly id: number; readonly ok: false; readonly error: string };

// ---------------------------------------------------------------------------
// Parsing — the only way a port message becomes a typed value
// ---------------------------------------------------------------------------

/** A short, allocation-safe preview of a value for an error message. */
function preview(value: unknown): string {
  if (typeof value === "bigint") {
    return `${value}n`;
  }
  if (typeof value === "function") {
    return "a function";
  }
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    // Circular or otherwise unserializable: the message still has to
    // name what arrived, so fall back to String (never throws on
    // plain values).
    return String(value);
  }
}

function asObject(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ParseError(`gossip: ${what} must be an object, got ${preview(value)}`);
  }
  return value as Record<string, unknown>;
}

function requireId(object: Record<string, unknown>): number {
  const id = object.id;
  if (typeof id !== "number" || !Number.isSafeInteger(id)) {
    throw new ParseError(
      `gossip: message id must be a safe integer, got ${preview(id)}`,
    );
  }
  return id;
}

function requireString(value: unknown, what: string): string {
  if (typeof value !== "string") {
    throw new ParseError(`gossip: ${what} must be a string, got ${preview(value)}`);
  }
  return value;
}

function optionalString(value: unknown, what: string): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  return requireString(value, what);
}

function isSignature(value: unknown): value is "valid" | "invalid" {
  return value === "valid" || value === "invalid";
}

function isStatusOutcome(value: unknown): value is "rendered" | "failed" {
  return value === "rendered" || value === "failed";
}

/** Parse the wire form of a frame status; throws only ParseError. */
function parseWireStatus(value: unknown): DecryptStatus {
  const object = asObject(value, "frame status");
  if (object.type !== DECRYPT_STATUS) {
    throw new ParseError(
      `gossip: frame status must be of type ${DECRYPT_STATUS}, got ${preview(object.type)}`,
    );
  }
  const messageId = requireString(object.messageId, "frame status messageId");
  if (!isStatusOutcome(object.status)) {
    throw new ParseError(
      `gossip: frame status outcome must be rendered or failed, got ${preview(object.status)}`,
    );
  }
  const signature = object.signature;
  if (signature !== undefined && !isSignature(signature)) {
    throw new ParseError(
      `gossip: frame status signature must be valid or invalid, got ${preview(signature)}`,
    );
  }
  const reason = optionalString(object.reason, "frame status reason");
  const indexed = object.indexed;
  let bytes: Uint8Array | undefined;
  if (indexed !== undefined) {
    if (!Array.isArray(indexed)) {
      throw new ParseError(
        `gossip: frame status indexed entry must be an array of bytes, got ${preview(indexed)}`,
      );
    }
    const collected: number[] = [];
    for (const byte of indexed) {
      // Bytes, or nothing: a sealed §8 entry that is not octets is
      // rejected here, before anything could try to store it.
      if (typeof byte !== "number" || !Number.isInteger(byte) || byte < 0 || byte > 255) {
        throw new ParseError(
          `gossip: frame status indexed entry must hold bytes (0-255), got ${preview(byte)}`,
        );
      }
      collected.push(byte);
    }
    bytes = Uint8Array.from(collected);
  }
  return {
    type: DECRYPT_STATUS,
    messageId,
    status: object.status,
    ...(signature !== undefined ? { signature } : {}),
    ...(reason !== undefined ? { reason } : {}),
    ...(bytes !== undefined ? { indexed: bytes } : {}),
  };
}

/**
 * Parse a content script's relay message.
 *
 * @returns the message with its status already rebuilt into memory
 *   form (`indexed` is a `Uint8Array` again).
 * @throws {ParseError} On anything that is not a well-formed relay —
 *   the background stores nothing it could not read.
 */
export function parseContentMessage(value: unknown): ContentMessage {
  const object = asObject(value, "content message");
  if (object.type !== CONTENT_MESSAGE) {
    throw new ParseError(
      `gossip: content message must be of type ${CONTENT_MESSAGE}, got ${preview(object.type)}`,
    );
  }
  const threadId = object.threadId;
  if (threadId !== null && typeof threadId !== "string") {
    throw new ParseError(
      `gossip: content message threadId must be a string or null, got ${preview(threadId)}`,
    );
  }
  return {
    type: CONTENT_MESSAGE,
    threadId,
    status: parseWireStatus(object.status),
  };
}

/**
 * Parse a request from the panel or options page.
 *
 * @throws {ParseError} On a malformed request — including a missing
 *   or non-integer id, without which no answer could be routed back.
 */
export function parseUiRequest(value: unknown): IdentifiedUiRequest {
  const object = asObject(value, "UI request");
  const id = requireId(object);
  switch (object.kind) {
    case "search": {
      const query = requireString(object.query, "search query");
      const now = object.now;
      if (typeof now !== "number" || !Number.isFinite(now) || now < 0) {
        throw new ParseError(
          `gossip: search now must be a finite epoch milliseconds value, got ${preview(now)}`,
        );
      }
      const autoExpireDays = object.autoExpireDays;
      const expiryOk =
        autoExpireDays === null ||
        (typeof autoExpireDays === "number" &&
          Number.isFinite(autoExpireDays) &&
          autoExpireDays >= 0);
      if (!expiryOk) {
        throw new ParseError(
          `gossip: search autoExpireDays must be null or a finite non-negative number, ` +
            `got ${preview(autoExpireDays)}`,
        );
      }
      return { id, kind: "search", query, now, autoExpireDays };
    }
    case "unlock": {
      const passphrase = requireString(object.passphrase, "unlock passphrase");
      return { id, kind: "unlock", passphrase };
    }
    case "lock":
      return { id, kind: "lock" };
    case "wipe":
      return { id, kind: "wipe" };
    default:
      throw new ParseError(
        `gossip: unknown UI request kind ${preview(object.kind)}`,
      );
  }
}

function parseSearchResult(value: unknown): SearchIndexResult {
  const object = asObject(value, "search result");
  const body = object.body;
  if (body !== null && typeof body !== "string") {
    throw new ParseError(
      `gossip: search result body must be a string or null, got ${preview(body)}`,
    );
  }
  const indexedAt = object.indexedAt;
  if (typeof indexedAt !== "number" || !Number.isFinite(indexedAt)) {
    throw new ParseError(
      `gossip: search result indexedAt must be a finite number, got ${preview(indexedAt)}`,
    );
  }
  return {
    threadId: requireString(object.threadId, "search result threadId"),
    subject: requireString(object.subject, "search result subject"),
    body,
    indexedAt,
  };
}

/**
 * Parse the background's answer on the client side.
 *
 * @throws {ParseError} On a malformed response — the client refuses
 *   to hand a caller results that do not have the shape of results.
 */
export function parseUiResponse(value: unknown): UiResponse {
  const object = asObject(value, "UI response");
  const id = requireId(object);
  if (object.ok === true) {
    const results = object.results;
    if (results === undefined) {
      return { id, ok: true };
    }
    if (!Array.isArray(results)) {
      throw new ParseError(
        `gossip: UI response results must be an array, got ${preview(results)}`,
      );
    }
    return { id, ok: true, results: results.map(parseSearchResult) };
  }
  if (object.ok === false) {
    return { id, ok: false, error: requireString(object.error, "UI response error") };
  }
  throw new ParseError(
    `gossip: UI response ok must be true or false, got ${preview(object.ok)}`,
  );
}

/**
 * The id of a message too malformed to parse — used only to decide
 * whether a refusal can be answered (id present) or must be dropped
 * and reported (no id to answer on).
 *
 * @returns the id when the value is an object carrying a safe
 *   integer id, `null` otherwise.
 */
export function messageIdOf(value: unknown): number | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  const id = (value as Record<string, unknown>).id;
  if (typeof id === "number" && Number.isSafeInteger(id)) {
    return id;
  }
  return null;
}
