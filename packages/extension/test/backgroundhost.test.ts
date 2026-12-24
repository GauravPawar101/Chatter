/**
 * The background host — where the two port protocols meet the index
 * service (SPEC.md §3, §8; issue #10).
 *
 * The behaviors that matter are the refusals:
 *
 * - **A content status never fails silently.** On the direct path a
 *   refusal (unreadable profile, storage failure) throws; on the
 *   port path the same refusal lands in the report sink. Locked and
 *   `off` are *skips* — the spec's answer for those races — and the
 *   test pins which outcomes skip and which throw, because confusing
 *   the two would either drop entries or spam failures for races
 *   that are supposed to happen.
 * - **A UI refusal is data.** `ok: false` with the reason travels
 *   back to the page; only a message with no id to answer on has
 *   nowhere to go, and that one is reported.
 * - **The port routing is by name.** Two ports get listeners; a
 *   stranger gets none.
 *
 * The store and storage are in-memory fakes; the sealed entries are
 * real §8 bytes produced by the same `sealIndexEntry` the frame
 * uses, so the search assertions open what production would open.
 */

import { argon2idPreset, CryptoError, ParseError } from "@gossip/core";
import { describe, expect, it } from "vitest";

import { startBackgroundHost, type BackgroundHost } from "../src/background/host";
import {
  CONTENT_MESSAGE,
  CONTENT_PORT,
  UI_PORT,
} from "../src/background/protocol";
import { chromeSettingsPort } from "../src/gmail/content";
import { DECRYPT_STATUS } from "../src/gmail/frame";
import { SETTINGS_PROFILE_KEY, saveSettings } from "../src/gmail/settings";
import {
  ENTRY_KEY_PREFIX,
  INDEX_HEADER_KEY,
  INDEX_PROBE_KEY,
  type IndexStorePort,
} from "../src/search/store";
import { DEFAULT_SETTINGS } from "../src/settings/model";

import { fakePort, fakeStorage, flush, type FakeStorage } from "./fakebrowser";
import { sealerFor } from "./searchseal";

const PASSPHRASE = "correct horse battery staple";
const NOW = 1_700_000_000_000;

/** An in-memory extension-origin store, like the IndexedDB slice. */
function memoryStore(): IndexStorePort {
  const map = new Map<string, unknown>();
  return {
    async get(key: string): Promise<unknown> {
      return map.get(key);
    },
    async set(key: string, value: unknown): Promise<void> {
      map.set(key, value);
    },
    async remove(key: string): Promise<void> {
      map.delete(key);
    },
    async keys(): Promise<readonly string[]> {
      return [...map.keys()];
    },
  };
}

interface Harness {
  readonly host: BackgroundHost;
  readonly reports: unknown[];
  readonly store: IndexStorePort;
  readonly settings: FakeStorage;
}

function harness(
  options: { storage?: FakeStorage; store?: IndexStorePort } = {},
): Harness {
  const settings = options.storage ?? fakeStorage();
  const store = options.store ?? memoryStore();
  const reports: unknown[] = [];
  const host = startBackgroundHost({
    store,
    settings: chromeSettingsPort(settings),
    report: (error) => {
      reports.push(error);
    },
  });
  return { host, reports, store, settings };
}

/** Seed a profile whose §5 index level is `level` (default: `off`). */
async function seedLevel(
  settings: FakeStorage,
  level: "off" | "subjects" | "full",
): Promise<void> {
  await saveSettings(chromeSettingsPort(settings), {
    ...DEFAULT_SETTINGS,
    search: { ...DEFAULT_SETTINGS.search, index: level },
  });
}

/**
 * Create the store the way production does — first unlock, with the
 * fast Argon2id cost so the test derives in milliseconds — then lock
 * again, leaving a real header for `sealerFor` and the UI unlock.
 */
async function createLockedStore(host: BackgroundHost): Promise<void> {
  await host.service.unlock(PASSPHRASE, { params: argon2idPreset("fast") });
  host.service.lock();
}

/** A rendered frame status carrying `sealed` §8 bytes. */
function renderedStatus(sealed: Uint8Array): unknown {
  return {
    type: CONTENT_MESSAGE,
    threadId: "thread-1",
    status: {
      type: DECRYPT_STATUS,
      messageId: "gossip-1",
      status: "rendered",
      indexed: [...sealed],
    },
  };
}

describe("startBackgroundHost — content statuses into the store", () => {
  it("indexes a rendered status and answers a search from the UI port", async () => {
    const h = harness();
    await seedLevel(h.settings, "full");
    await createLockedStore(h.host);
    const sealed = (
      await sealerFor(h.store, PASSPHRASE)
    ).seal({
      threadId: "thread-1",
      subject: "Lunch",
      body: "noon at the usual",
      indexedAt: NOW,
    });

    // The UI unlocks over its port's request shape (no params: an
    // existing store derives with its own stored cost).
    await expect(
      h.host.handleUiRequest({ id: 1, kind: "unlock", passphrase: PASSPHRASE }),
    ).resolves.toEqual({ id: 1, ok: true });

    await expect(h.host.handleContentMessage(renderedStatus(sealed))).resolves.toBeUndefined();

    await expect(
      h.host.handleUiRequest({
        id: 2,
        kind: "search",
        query: "Lunch",
        now: NOW,
        autoExpireDays: null,
      }),
    ).resolves.toEqual({
      id: 2,
      ok: true,
      results: [
        {
          threadId: "thread-1",
          subject: "Lunch",
          body: "noon at the usual",
          indexedAt: NOW,
        },
      ],
    });
    expect(h.reports).toEqual([]);
  });

  it("does not write anything while the §5 level is off", async () => {
    const h = harness(); // fresh storage: the default level is off
    await createLockedStore(h.host);
    const sealed = (
      await sealerFor(h.store, PASSPHRASE)
    ).seal({
      threadId: "thread-1",
      subject: "Lunch",
      body: "noon",
      indexedAt: NOW,
    });
    await h.host.handleUiRequest({
      id: 1,
      kind: "unlock",
      passphrase: PASSPHRASE,
    });

    const before = await h.store.keys();
    await h.host.handleContentMessage(renderedStatus(sealed));

    expect(await h.store.keys()).toEqual(before);
    expect(h.reports).toEqual([]);
  });

  it("skips a status while the index is locked — no throw, no write", async () => {
    const h = harness();
    await seedLevel(h.settings, "full"); // on, so the lock is the only reason
    await createLockedStore(h.host); // store exists, service locked

    const before = await h.store.keys();
    await expect(h.host.handleContentMessage(renderedStatus(Uint8Array.of(1, 2, 3)))).resolves.toBeUndefined();
    expect(await h.store.keys()).toEqual(before);
    expect(h.reports).toEqual([]);
  });

  it("skips a status with no sealed bytes and a non-rendered verdict", async () => {
    const h = harness();
    await seedLevel(h.settings, "full");
    await createLockedStore(h.host);
    await h.host.handleUiRequest({
      id: 1,
      kind: "unlock",
      passphrase: PASSPHRASE,
    });
    const before = await h.store.keys();

    await h.host.handleContentMessage({
      type: CONTENT_MESSAGE,
      threadId: "thread-1",
      status: { type: DECRYPT_STATUS, messageId: "gossip-1", status: "failed", reason: "no key" },
    });
    await h.host.handleContentMessage({
      type: CONTENT_MESSAGE,
      threadId: null, // no thread to link back to
      status: {
        type: DECRYPT_STATUS,
        messageId: "gossip-2",
        status: "rendered",
        indexed: [1, 2, 3],
      },
    });

    expect(await h.store.keys()).toEqual(before);
  });

  it("surfaces an unreadable profile as a throw on the direct path", async () => {
    const h = harness({
      storage: fakeStorage({ [SETTINGS_PROFILE_KEY]: 42 }),
    });

    await expect(h.host.handleContentMessage(renderedStatus(Uint8Array.of(1)))).rejects.toThrow(CryptoError);
    // Nothing was written: the profile refusal happens before the
    // store is consulted at all.
    expect(await h.store.keys()).toEqual([]);
  });

  it("routes the same refusal to the report sink over the content port", async () => {
    const h = harness({
      storage: fakeStorage({ [SETTINGS_PROFILE_KEY]: "not a document" }),
    });
    const port = fakePort(CONTENT_PORT);
    h.host.handlePort(port);
    expect(port.listenerCount()).toBe(1);

    port.emit(renderedStatus(Uint8Array.of(1)));
    await flush();

    // A refusal that reaches the port is reported, never dropped —
    // and the port path posts nothing back: statuses are one-way.
    expect(port.sent).toEqual([]);
    expect(h.reports).toHaveLength(1);
    expect(h.reports[0]).toBeInstanceOf(ParseError);
  });

  it("refuses a malformed content message with a ParseError", async () => {
    const h = harness();
    await expect(
      h.host.handleContentMessage({
        type: CONTENT_MESSAGE,
        threadId: 7,
        status: { type: DECRYPT_STATUS, messageId: "m", status: "rendered" },
      }),
    ).rejects.toThrow(ParseError);
    expect(h.reports).toEqual([]);
  });
});

describe("startBackgroundHost — UI requests", () => {
  it("answers lock, then refuses a search with the locked reason", async () => {
    const h = harness();
    await createLockedStore(h.host);
    await h.host.handleUiRequest({
      id: 1,
      kind: "unlock",
      passphrase: PASSPHRASE,
    });

    await expect(h.host.handleUiRequest({ id: 2, kind: "lock" })).resolves.toEqual({
      id: 2,
      ok: true,
    });

    const refused = await h.host.handleUiRequest({
      id: 3,
      kind: "search",
      query: "Lunch",
      now: NOW,
      autoExpireDays: null,
    });
    expect(refused).toMatchObject({
      id: 3,
      ok: false,
      error: expect.stringMatching(/locked/),
    });
    expect(h.reports).toEqual([]); // an answer, not a failure
  });

  it("comes back as ok:false for a wrong passphrase", async () => {
    const h = harness();
    await createLockedStore(h.host);

    const refused = await h.host.handleUiRequest({
      id: 9,
      kind: "unlock",
      passphrase: "not the passphrase",
    });
    expect(refused).toMatchObject({
      id: 9,
      ok: false,
      error: expect.stringMatching(/.+/),
    });
    expect(h.host.service.unlocked).toBe(false);
    expect(h.reports).toEqual([]);
  });

  it("wipes every indexed entry while the KDF header stays", async () => {
    const h = harness();
    await seedLevel(h.settings, "full");
    await createLockedStore(h.host);
    const sealed = (
      await sealerFor(h.store, PASSPHRASE)
    ).seal({
      threadId: "thread-1",
      subject: "Lunch",
      body: "noon at the usual",
      indexedAt: NOW,
    });
    await h.host.handleUiRequest({
      id: 1,
      kind: "unlock",
      passphrase: PASSPHRASE,
    });
    await h.host.handleContentMessage(renderedStatus(sealed));
    const entriesBefore = (await h.store.keys()).filter((key) =>
      key.startsWith(ENTRY_KEY_PREFIX),
    );
    expect(entriesBefore).toHaveLength(1);

    await expect(h.host.handleUiRequest({ id: 3, kind: "wipe" })).resolves.toEqual({
      id: 3,
      ok: true,
    });

    // §5's wipe: every entry the index held is gone — a search
    // finds nothing, which is the property the button promises.
    const entriesAfter = (await h.store.keys()).filter((key) =>
      key.startsWith(ENTRY_KEY_PREFIX),
    );
    expect(entriesAfter).toEqual([]);
    await expect(
      h.host.handleUiRequest({
        id: 4,
        kind: "search",
        query: "Lunch",
        now: NOW,
        autoExpireDays: null,
      }),
    ).resolves.toEqual({ id: 4, ok: true, results: [] });

    // The header and probe are the KDF input, not indexed data
    // (store.ts): they stay, so the same passphrase still governs
    // whatever the user indexes next.
    const remaining = await h.store.keys();
    expect(remaining).toContain(INDEX_HEADER_KEY);
    expect(remaining).toContain(INDEX_PROBE_KEY);
  });

  it("refuses a wipe while locked, with the reason for the page", async () => {
    const h = harness();

    const refused = await h.host.handleUiRequest({ id: 4, kind: "wipe" });
    expect(refused).toMatchObject({
      id: 4,
      ok: false,
      error: expect.stringMatching(/locked/),
    });
    expect(h.reports).toEqual([]);
  });

  it("reports a request with no id to answer on and returns null", async () => {
    const h = harness();

    const response = await h.host.handleUiRequest({ kind: "lock" });
    expect(response).toBeNull();
    expect(h.reports).toHaveLength(1);
    expect(h.reports[0]).toBeInstanceOf(ParseError);
  });

  it("answers a malformed request that does have an id with ok:false", async () => {
    const h = harness();

    const response = await h.host.handleUiRequest({ id: 5, kind: "self-destruct" });
    expect(response).toMatchObject({
      id: 5,
      ok: false,
      error: expect.stringMatching(/.+/),
    });
    expect(h.reports).toEqual([]); // answered — nothing to report
  });
});

describe("startBackgroundHost — port routing", () => {
  it("posts a UI answer back on the same port", async () => {
    const h = harness();
    const port = fakePort(UI_PORT);
    h.host.handlePort(port);
    expect(port.listenerCount()).toBe(1);

    port.emit({ id: 7, kind: "lock" });
    await flush();

    expect(port.sent).toEqual([{ id: 7, ok: true }]);
  });

  it("gives an unknown port name no listeners at all", () => {
    const h = harness();
    const stranger = fakePort("gossip:stranger");
    h.host.handlePort(stranger);
    expect(stranger.listenerCount()).toBe(0);
  });

  it("attaches one listener to each of its two ports", () => {
    const h = harness();
    const ui = fakePort(UI_PORT);
    const content = fakePort(CONTENT_PORT);
    h.host.handlePort(ui);
    h.host.handlePort(content);
    expect(ui.listenerCount()).toBe(1);
    expect(content.listenerCount()).toBe(1);
  });
});
