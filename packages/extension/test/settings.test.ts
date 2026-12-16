/**
 * Reading settings and thread memory over a storage port (SPEC.md §5,
 * §7.5; issue #6 deliverable 4: "banner per message / auto-decrypt
 * verified contacts / never auto; remember choice per thread").
 *
 * The properties under test are the failure directions: a fresh
 * profile falls back to the conservative default, a *corrupt* stored
 * mode is refused rather than defaulted (§7.2 — absence and
 * corruption are different facts), a lost write still remembers the
 * user's click for this page load, and a corrupt stored thread choice
 * is dropped rather than read as `decrypt` (§7.5).
 */

import { describe, expect, it } from "vitest";

import { CryptoError, DEFAULT_READING_MODE, type ThreadChoice } from "@gossip/core";

import {
  READING_MODE_KEY,
  THREAD_CHOICE_PREFIX,
  cachedThreadStore,
  loadReadingMode,
  loadThreadChoices,
  saveReadingMode,
  type SettingsPort,
} from "../src/gmail/settings";

interface FakePort extends SettingsPort {
  readonly data: Map<string, unknown>;
  readonly writes: string[];
  failSets: boolean;
}

function fakePort(initial: Record<string, unknown> = {}): FakePort {
  const data = new Map<string, unknown>(Object.entries(initial));
  const writes: string[] = [];
  const state = { failSets: false };
  return {
    data,
    writes,
    get failSets() {
      return state.failSets;
    },
    set failSets(value: boolean) {
      state.failSets = value;
    },
    get: async (key) => data.get(key),
    set: async (key, value) => {
      if (state.failSets) {
        throw new Error("storage unavailable");
      }
      data.set(key, value);
      writes.push(key);
    },
  };
}

describe("loadReadingMode — the §5 setting", () => {
  it("returns the default banner for a fresh profile", async () => {
    expect(await loadReadingMode(fakePort())).toBe(DEFAULT_READING_MODE);
    expect(DEFAULT_READING_MODE).toBe("banner");
    // An explicitly null value is not "fresh" — see below — so only
    // a truly absent key counts as no preference.
    expect(await loadReadingMode(fakePort({ [READING_MODE_KEY]: undefined }))).toBe(
      "banner",
    );
  });

  it("returns each stored mode verbatim", async () => {
    for (const mode of ["banner", "auto-verified", "never"] as const) {
      expect(await loadReadingMode(fakePort({ [READING_MODE_KEY]: mode }))).toBe(mode);
    }
  });

  it("refuses a corrupt stored mode with CryptoError, never a default", async () => {
    // Absence and corruption are different facts: clamping garbage
    // to `banner` would hide a tampered settings store behind the
    // safe-looking answer (§7.2).
    const garbage: unknown[] = ["auto", "NEVER", "banner ", "", 42, true, null, {}];
    for (const stored of garbage) {
      const port = fakePort({ [READING_MODE_KEY]: stored });
      await expect(loadReadingMode(port)).rejects.toThrow(CryptoError);
      // And nothing about the refusal touches storage.
      expect(port.writes).toEqual([]);
    }
  });
});

describe("saveReadingMode — the settings UI path", () => {
  it("persists each valid mode", async () => {
    for (const mode of ["banner", "auto-verified", "never"] as const) {
      const port = fakePort();
      await saveReadingMode(port, mode);
      expect(port.data.get(READING_MODE_KEY)).toBe(mode);
    }
  });

  it("refuses an invalid mode without writing anything", async () => {
    const port = fakePort();
    await expect(saveReadingMode(port, "auto" as never)).rejects.toThrow(CryptoError);
    await expect(saveReadingMode(port, undefined as never)).rejects.toThrow(CryptoError);
    expect(port.data.size).toBe(0);
    expect(port.writes).toEqual([]);
  });
});

describe("cachedThreadStore — remember choice per thread (§7.5)", () => {
  it("serves the pre-loaded cache synchronously", () => {
    const port = fakePort();
    const store = cachedThreadStore(port, { "thread-a": "decrypt" });
    expect(store.get("thread-a")).toBe("decrypt");
    expect(store.get("thread-b")).toBeUndefined();
  });

  it("remembers a click in memory immediately and writes through", async () => {
    const port = fakePort();
    const store = cachedThreadStore(port);

    store.set("thread-a", "plain");
    // Synchronous: the very next read over the same message sees the
    // choice, before any storage round trip.
    expect(store.get("thread-a")).toBe("plain");

    await store.persist();
    expect(port.data.get(THREAD_CHOICE_PREFIX + "thread-a")).toBe("plain");
    expect(port.writes).toEqual([THREAD_CHOICE_PREFIX + "thread-a"]);
  });

  it("keeps the click in memory when the write fails, and reports it", async () => {
    const port = fakePort();
    port.failSets = true;
    const errors: { error: unknown; key: string }[] = [];
    const store = cachedThreadStore(port, {}, (error, key) => {
      errors.push({ error, key });
    });

    store.set("thread-a", "decrypt");
    // Memory first: this page load still honors the click…
    expect(store.get("thread-a")).toBe("decrypt");
    // …the failed write is reported, not swallowed (AGENTS §1.2)…
    await store.persist();
    expect(errors).toHaveLength(1);
    expect(errors[0]?.key).toBe(THREAD_CHOICE_PREFIX + "thread-a");
    expect(errors[0]?.error).toBeInstanceOf(Error);
    // …and storage has nothing: a lost write fails toward the banner
    // reappearing next load, never toward an automatic decrypt.
    expect(port.data.has(THREAD_CHOICE_PREFIX + "thread-a")).toBe(false);
    // The reported failure does not reject persist() — the caller's
    // page must not crash over a memory that still holds.
    await expect(store.persist()).resolves.toBeUndefined();
  });

  it("later writes win in memory and on the wire", async () => {
    const port = fakePort();
    const store = cachedThreadStore(port);
    store.set("thread-a", "decrypt");
    store.set("thread-a", "plain");
    expect(store.get("thread-a")).toBe("plain");
    await store.persist();
    expect(port.data.get(THREAD_CHOICE_PREFIX + "thread-a")).toBe("plain");
  });
});

describe("loadThreadChoices — corrupt memory is no memory", () => {
  it("loads only the two known choice names", async () => {
    const port = fakePort({
      [THREAD_CHOICE_PREFIX + "thread-a"]: "decrypt",
      [THREAD_CHOICE_PREFIX + "thread-b"]: "plain",
      [THREAD_CHOICE_PREFIX + "thread-c"]: "DECRYPT",
      [THREAD_CHOICE_PREFIX + "thread-d"]: 42,
      [THREAD_CHOICE_PREFIX + "thread-e"]: null,
      [THREAD_CHOICE_PREFIX + "thread-f"]: { choice: "decrypt" },
    });

    const choices = await loadThreadChoices(port, [
      "thread-a",
      "thread-b",
      "thread-c",
      "thread-d",
      "thread-e",
      "thread-f",
      "thread-never-stored",
    ]);

    // Every garbage shape is dropped: no memory, so the banner
    // reappears — never an automatic decrypt (§7.5).
    expect(choices).toEqual({
      "thread-a": "decrypt",
      "thread-b": "plain",
    } satisfies Record<string, ThreadChoice>);
  });
});
