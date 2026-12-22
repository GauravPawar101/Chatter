/**
 * The background's fold of a frame status into the index (SPEC.md
 * §3, §8; issue #9).
 *
 * The frame seals where plaintext exists; this suite is the other
 * end of that boundary — sealed bytes crossing into the store, and
 * every "there is nothing to store" case decided without plaintext
 * ever being involved: failed messages, messages with no thread to
 * link back to (§8), and messages whose status arrives after the
 * service was locked (the key and the plaintext are both gone —
 * §8's honest "rendered but not indexed").
 *
 * The refusal cases must *propagate*: swallowing a verification or
 * storage failure here would leave the user believing a message is
 * indexed that never landed.
 */

import { describe, expect, it } from "vitest";

import {
  CryptoError,
  VerificationError,
  argon2idPreset,
  type Argon2idParams,
} from "@gossip/core";

import { DECRYPT_STATUS, type DecryptStatus } from "../src/gmail/frame";
import {
  indexFrameStatus,
  type IndexStatusContext,
} from "../src/search/indexstatus";
import {
  createIndexService,
  type IndexService,
} from "../src/search/service";
import {
  ENTRY_KEY_PREFIX,
  type IndexStorePort,
} from "../src/search/store";
import { sealerFor, type FrameSealer } from "./searchseal";

const PASSPHRASE = "correct horse battery staple";
const FAST: Argon2idParams = argon2idPreset("fast");

function fakePort(): {
  port: IndexStorePort;
  read(key: string): unknown;
  keys(): readonly string[];
} {
  const store = new Map<string, unknown>();
  return {
    port: {
      get: async (key) => store.get(key),
      set: async (key, value) => {
        store.set(key, value);
      },
      remove: async (key) => {
        store.delete(key);
      },
      keys: async () => [...store.keys()],
    },
    read: (key) => store.get(key),
    keys: () => [...store.keys()],
  };
}

function entryKeys(storage: ReturnType<typeof fakePort>): readonly string[] {
  return storage.keys().filter((key) => key.startsWith(ENTRY_KEY_PREFIX));
}

/** A status from our frame; sealed bytes only when the frame built one. */
function rendered(indexed?: Uint8Array): DecryptStatus {
  return {
    type: DECRYPT_STATUS,
    messageId: "msg-1",
    status: "rendered",
    ...(indexed !== undefined ? { indexed } : {}),
  };
}

interface Armed {
  readonly service: IndexService;
  readonly seal: FrameSealer["seal"];
  readonly storage: ReturnType<typeof fakePort>;
  context(overrides?: Partial<IndexStatusContext>): IndexStatusContext;
}

/** An unlocked service with its frame-side sealer, as #10's wiring will hold it. */
async function armed(): Promise<Armed> {
  const storage = fakePort();
  const service = createIndexService(storage.port);
  await service.unlock(PASSPHRASE, { params: FAST });
  const { seal } = await sealerFor(storage.port, PASSPHRASE);
  return {
    service,
    seal,
    storage,
    context: (overrides = {}) => ({
      service,
      threadId: "thread-42",
      level: "full",
      ...overrides,
    }),
  };
}

describe("a rendered message's sealed entry reaches the store (§8)", () => {
  it("is stored byte-for-byte under its thread and comes back from search", async () => {
    const { service, seal, storage, context } = await armed();
    const sealed = seal({
      threadId: "thread-42",
      subject: "Budget numbers — internal only",
      body: "The Q4 forecast says 12%.",
      indexedAt: 1_766_000_000_000,
    });

    expect(await indexFrameStatus(rendered(sealed), context())).toBe(true);

    // Filed under the thread a hit links back to (§8) — and written
    // exactly as the frame sealed it: this fold re-encrypts nothing,
    // it only decides whether the bytes belong.
    const entryKey = ENTRY_KEY_PREFIX + "thread-42";
    expect(entryKeys(storage)).toEqual([entryKey]);
    expect(storage.read(entryKey)).toEqual(sealed);

    const hits = await service.search({
      query: "forecast",
      now: 1_766_000_000_001,
      autoExpireDays: null,
    });
    expect(hits).toEqual([
      {
        threadId: "thread-42",
        subject: "Budget numbers — internal only",
        body: "The Q4 forecast says 12%.",
        indexedAt: 1_766_000_000_000,
      },
    ]);
  });

  it("level off hands the bytes on but writes nothing — the service decides", async () => {
    const { seal, storage, context } = await armed();
    const sealed = seal({
      threadId: "thread-42",
      subject: "S",
      body: "B",
      indexedAt: 1,
    });
    // The frame only seals what it was armed with, but the setting
    // can change in flight: the later setting wins, and `off` means
    // no write at all (§8).
    expect(await indexFrameStatus(rendered(sealed), context({ level: "off" }))).toBe(
      true,
    );
    expect(entryKeys(storage)).toEqual([]);
  });
});

describe("every case with nothing to store writes nothing (§8)", () => {
  it("a status carrying no sealed entry wrote nothing to carry", async () => {
    const { storage, context } = await armed();
    expect(await indexFrameStatus(rendered(), context())).toBe(false);
    expect(entryKeys(storage)).toEqual([]);
  });

  it("a failed message is never indexed, even when bytes ride along", async () => {
    const { seal, storage, context } = await armed();
    const failed: DecryptStatus = {
      type: DECRYPT_STATUS,
      messageId: "msg-1",
      status: "failed",
      reason: "verification failed",
      // Protocol anomaly: a failure has no entry (the renderer
      // builds one only after a successful decrypt). The safe
      // direction is to store nothing — never an entry for a
      // message the user never saw.
      indexed: seal({ threadId: "thread-42", subject: "S", body: "B", indexedAt: 1 }),
    };
    expect(await indexFrameStatus(failed, context())).toBe(false);
    expect(entryKeys(storage)).toEqual([]);
  });

  it("a status arriving after lock stores nothing — rendered but not indexed", async () => {
    const { service, seal, storage, context } = await armed();
    const sealed = seal({
      threadId: "thread-42",
      subject: "S",
      body: "B",
      indexedAt: 1,
    });
    // The race §8 names: the message decrypted while armed, then
    // the user locked. The key is gone, the plaintext died with the
    // frame, and there is nothing left to seal under.
    service.lock();
    expect(await indexFrameStatus(rendered(sealed), context())).toBe(false);
    expect(entryKeys(storage)).toEqual([]);
  });

  it("no thread id to link back to writes nothing — a hit must open (§8)", async () => {
    const { seal, storage, context } = await armed();
    const sealed = seal({
      threadId: "__no_thread__",
      subject: "S",
      body: "B",
      indexedAt: 1,
    });
    expect(await indexFrameStatus(rendered(sealed), context({ threadId: null }))).toBe(
      false,
    );
    expect(await indexFrameStatus(rendered(sealed), context({ threadId: "" }))).toBe(
      false,
    );
    expect(entryKeys(storage)).toEqual([]);
  });
});

describe("refusals propagate — never a silent skip", () => {
  it("bytes this store cannot open reject with CryptoError, nothing written", async () => {
    const { storage, context } = await armed();
    // Right shape, wrong key: what a foreign or tampered record
    // looks like — one answer for all of them (§8).
    const foreign = await sealerFor(storage.port, "not the passphrase");
    const sealed = foreign.seal({
      threadId: "thread-42",
      subject: "S",
      body: "B",
      indexedAt: 1,
    });
    await expect(indexFrameStatus(rendered(sealed), context())).rejects.toThrow(
      CryptoError,
    );
    expect(entryKeys(storage)).toEqual([]);
  });

  it("bytes sealed for another thread reject with VerificationError, nothing written", async () => {
    const { seal, storage, context } = await armed();
    const sealed = seal({
      threadId: "someone-elses-thread",
      subject: "S",
      body: "B",
      indexedAt: 1,
    });
    await expect(indexFrameStatus(rendered(sealed), context())).rejects.toThrow(
      VerificationError,
    );
    expect(entryKeys(storage)).toEqual([]);
  });
});
