/**
 * Reading settings and per-thread memory, persisted (SPEC.md §5,
 * §7.5; issue #6 deliverable 4).
 *
 * `readingDecision` (§7.5) is a pure function of the mode and the
 * remembered thread choice; this module is where those two values
 * come *from* — an async key/value port (the extension's
 * `chrome.storage` in production, a fake in tests) behind a small
 * synchronous cache, because the content script must answer "what do
 * I do with this message?" synchronously while the page renders.
 *
 * Both readers fail in the safe direction:
 *
 * - **A missing mode is the default** (`banner`, §5) — a fresh
 *   profile has no stored preference, and asking every message is the
 *   conservative reading of none.
 * - **A present-but-garbage mode is `CryptoError`, never clamped to
 *   the default** (§7.2). Absence and corruption are different facts:
 *   absence means "no preference", corruption means "something wrote
 *   a value this build must not act on", and silently treating the
 *   second as the first would hide tampering behind a lucky default.
 * - **A lost write fails toward re-asking.** The cache serves reads
 *   synchronously and writes through; if the write fails, the choice
 *   still holds *for this page load* (memory, not storage) and the
 *   reported error goes to the caller's handler — the worst case for
 *   a lost "decrypt" write is the banner reappearing next load, never
 *   an automatic decrypt nobody chose.
 */

import { CryptoError, DEFAULT_READING_MODE, type ReadingMode, type ThreadChoice } from "@gossip/core";

/** The async key/value port both readers sit on. */
export interface SettingsPort {
  /** Read a key; absent keys come back as undefined. */
  get(key: string): Promise<unknown>;
  /** Write a key. */
  set(key: string, value: unknown): Promise<void>;
}

/** Storage keys, named once. */
export const READING_MODE_KEY = "gossip.reading.mode" as const;
export const THREAD_CHOICE_PREFIX = "gossip.thread." as const;

const READING_MODES: readonly ReadingMode[] = Object.freeze([
  "banner",
  "auto-verified",
  "never",
]);

function isReadingMode(value: unknown): value is ReadingMode {
  return (
    typeof value === "string" &&
    (READING_MODES as readonly string[]).includes(value)
  );
}

/**
 * Read the §5 Reading mode from storage.
 *
 * @param port - the storage port.
 * @returns the stored mode, or {@link DEFAULT_READING_MODE} when the
 *   key is absent (a fresh profile has no preference).
 * @throws {CryptoError} When the key holds a value this build does
 *   not recognize — never clamped, never defaulted (§7.2).
 */
export async function loadReadingMode(port: SettingsPort): Promise<ReadingMode> {
  const stored = await port.get(READING_MODE_KEY);
  // Absent = no preference (a fresh profile): the §5 default.
  if (stored === undefined) {
    return DEFAULT_READING_MODE;
  }
  // Anything present and unrecognized — including null — is
  // corruption, not absence, and is refused rather than defaulted
  // into what happens to be the safe-looking answer (§7.2).
  if (!isReadingMode(stored)) {
    throw new CryptoError(
      `gossip: stored reading mode must be one of ${READING_MODES.join(", ")}, ` +
        `got ${JSON.stringify(stored)}`,
    );
  }
  return stored;
}

/** Write the §5 Reading mode (settings UI path, issue #8). */
export async function saveReadingMode(
  port: SettingsPort,
  mode: ReadingMode,
): Promise<void> {
  if (!isReadingMode(mode)) {
    throw new CryptoError(
      `gossip: reading mode must be one of ${READING_MODES.join(", ")}, ` +
        `got ${JSON.stringify(mode)}`,
    );
  }
  await port.set(READING_MODE_KEY, mode);
}

/** What a failed persistence write reports to. */
export type PersistErrorHandler = (error: unknown, key: string) => void;

/**
 * A synchronous thread-choice store over the async port: reads are
 * served from a cache loaded up front, writes go to memory *and*
 * through to storage.
 *
 * @param port - the storage port.
 * @param initial - the cache, pre-loaded by the caller with one scan
 *   of the thread keys (the content script does this at startup).
 * @param onPersistError - called when a write-through fails; the
 *   in-memory value still holds for this page load.
 */
export function cachedThreadStore(
  port: SettingsPort,
  initial: Readonly<Record<string, ThreadChoice>> = {},
  onPersistError: PersistErrorHandler = () => {},
): {
  get(threadId: string): ThreadChoice | undefined;
  set(threadId: string, choice: ThreadChoice): void;
  /** Flush pending writes; resolves once storage has them (or failed). */
  persist(): Promise<void>;
} {
  const cache = new Map<string, ThreadChoice>(Object.entries(initial));
  const pending: Promise<void>[] = [];

  const flush = (key: string, value: unknown): void => {
    pending.push(
      port.set(key, value).catch((error: unknown) => {
        onPersistError(error, key);
      }),
    );
  };

  return {
    get: (threadId) => cache.get(threadId),
    set: (threadId, choice) => {
      // Memory first: even if the write below fails, this page load
      // remembers the user's click.
      cache.set(threadId, choice);
      flush(THREAD_CHOICE_PREFIX + threadId, choice);
    },
    persist: async () => {
      while (pending.length > 0) {
        const batch = pending.splice(0, pending.length);
        await Promise.all(batch);
      }
    },
  };
}

/**
 * Load every stored thread choice into a plain record for the cache —
 * one scan at startup, so the synchronous `get` never blocks on
 * storage.
 *
 * Only the two known choice names are loaded; a stored value with any
 * other name is dropped (§7.5: corrupt memory is *no* memory, never
 * `decrypt`).
 */
export async function loadThreadChoices(
  port: SettingsPort,
  threadIds: readonly string[],
): Promise<Record<string, ThreadChoice>> {
  const choices: Record<string, ThreadChoice> = {};
  for (const threadId of threadIds) {
    const stored = await port.get(THREAD_CHOICE_PREFIX + threadId);
    if (stored === "decrypt" || stored === "plain") {
      choices[threadId] = stored;
    }
  }
  return choices;
}
