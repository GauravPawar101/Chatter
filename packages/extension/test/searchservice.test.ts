/**
 * The fill split and the background index service (SPEC.md §8;
 * issue #9 deliverable 2).
 *
 * The split mirrors the renderer's reading rule (§7.5): §7.6
 * payload first — it carries the real subject — raw text otherwise,
 * with Gmail's own (already-plaintext) Subject header as the
 * fallback. In production the split runs *inside the frame* and the
 * service only ever receives sealed bytes; these tests build those
 * bytes through core's public API against the store's own header
 * (searchseal.ts) — what a frame armed with the store's key would
 * hand over. The service is the fail-closed half: locked by default,
 * an all-or-nothing unlock (a wrong passphrase leaves it *locked*,
 * never holding a key that cannot read what it writes), a message
 * with no thread id never written — §8 hits link back to a thread,
 * so a hit that cannot link is not a hit — and every blob re-opened
 * under the service's own key before the port sees it.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  VerificationError,
  argon2idPreset,
  type Argon2idParams,
  type SearchIndexMode,
} from "@gossip/core";

import { splitIndexable } from "../src/search/fill";
import { createIndexService, type IndexService } from "../src/search/service";
import {
  ENTRY_KEY_PREFIX,
  INDEX_HEADER_KEY,
  type IndexStorePort,
} from "../src/search/store";
import { sealerFor, type FrameSealer } from "./searchseal";

const PASSPHRASE = "correct horse battery staple";
const FAST: Argon2idParams = argon2idPreset("fast");

/** A §7.6 payload, as the compose layer produces it. */
function payload(subject: string | null, body: string): string {
  return JSON.stringify({
    v: 1,
    ...(subject === null ? {} : { subject }),
    body,
  });
}

function fakePort(): {
  port: IndexStorePort;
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
    keys: () => [...store.keys()],
  };
}

function entryKeys(port: ReturnType<typeof fakePort>): readonly string[] {
  return port.keys().filter((key) => key.startsWith(ENTRY_KEY_PREFIX));
}

/** One message as the frame hands it over: split output plus level. */
interface FillInput {
  readonly threadId: string | null;
  readonly subject: string;
  readonly body: string;
  readonly indexedAt: number;
  readonly level: SearchIndexMode;
}

/**
 * An unlocked service plus the fill that feeds it: seal the entry
 * the way the frame does (level applied before the seal), then hand
 * the bytes to `service.index` — the §8 fill path in its two halves.
 */
async function unlockedService(
  port: IndexStorePort,
  passphrase = PASSPHRASE,
): Promise<{
  readonly service: IndexService;
  readonly seal: FrameSealer["seal"];
  readonly fill: (input: FillInput) => Promise<void>;
}> {
  const service = createIndexService(port);
  await service.unlock(passphrase, { params: FAST });
  const { seal } = await sealerFor(port, passphrase);
  const fill = (input: FillInput): Promise<void> =>
    service.index({
      sealed: seal(
        {
          // The frame never seals without a thread (§8), so a null
          // or empty thread gets placeholder bytes: the service's
          // own guard must fire before it ever opens them.
          threadId:
            input.threadId === null || input.threadId === ""
              ? "__no_thread__"
              : input.threadId,
          subject: input.subject,
          body: input.body,
          indexedAt: input.indexedAt,
        },
        input.level,
      ),
      threadId: input.threadId,
      level: input.level,
    });
  return { service, seal, fill };
}

describe("splitIndexable (§8, §7.6)", () => {
  it("takes subject and body from a §7.6 payload — the payload's subject wins", () => {
    expect(
      splitIndexable(payload("Payload subject", "Payload body"), "Gmail subject"),
    ).toEqual({ subject: "Payload subject", body: "Payload body" });
  });

  it("falls back to Gmail's subject when the payload folded none in", () => {
    expect(splitIndexable(payload(null, "Body only"), "  From the header  ")).toEqual({
      subject: "From the header",
      body: "Body only",
    });
    expect(splitIndexable(payload("", "Empty subject"), "Header")).toEqual({
      subject: "Header",
      body: "Empty subject",
    });
  });

  it("raw OpenPGP text becomes the body with Gmail's subject beside it", () => {
    const raw = "Just a plain OpenPGP message\nwith two lines.";
    expect(splitIndexable(raw, "Real subject")).toEqual({
      subject: "Real subject",
      body: raw,
    });
  });

  it("no payload and no header means an empty subject and the whole body", () => {
    expect(splitIndexable("raw text", null)).toEqual({
      subject: "",
      body: "raw text",
    });
  });

  it("a payload this build does not recognize falls back to raw — never a partial read", () => {
    // Wrong version: ParseError from core, so the whole JSON source
    // is indexed as body (more data, never less) — same fallback the
    // renderer uses (§7.5).
    const future = JSON.stringify({ v: 2, subject: "S", body: "B" });
    expect(splitIndexable(future, "Header")).toEqual({
      subject: "Header",
      body: future,
    });
  });
});

describe("the service refuses while locked (§8)", () => {
  it("is locked by default — every operation refuses", async () => {
    const storage = fakePort();
    const service = createIndexService(storage.port);
    expect(service.unlocked).toBe(false);
    await expect(
      service.index({
        // Bytes the store would refuse if they were ever opened:
        // locked must refuse before the store exists at all.
        sealed: Uint8Array.of(0x47, 0x53),
        threadId: "t",
        level: "full",
      }),
    ).rejects.toThrow(/locked/);
    await expect(
      service.search({ query: "x", now: 1, autoExpireDays: null }),
    ).rejects.toThrow(/locked/);
    await expect(service.expire(1, null)).rejects.toThrow(/locked/);
    await expect(service.wipe()).rejects.toThrow(/locked/);
    // Refusing wrote nothing.
    expect(storage.keys()).toHaveLength(0);
  });

  it("a fresh store adopts whichever passphrase first opens it (creation semantics)", async () => {
    // Nothing to verify against on creation: the first passphrase
    // *becomes* the store's — and from then on the probe holds the
    // line. This is the semantic the failed-unlock test below
    // depends on (it needs an existing store to refuse against).
    const storage = fakePort();
    const service = createIndexService(storage.port);
    await service.unlock("the very first passphrase", { params: FAST });
    expect(service.unlocked).toBe(true);
    service.lock();

    await service.unlock("the very first passphrase", { params: FAST });
    expect(service.unlocked).toBe(true);
    service.lock();

    await expect(
      service.unlock("a different passphrase", { params: FAST }),
    ).rejects.toThrow(CryptoError);
    expect(service.unlocked).toBe(false);
  });

  it("a failed unlock leaves the service locked — never half-open", async () => {
    const storage = fakePort();
    // The store exists under the real passphrase (a *fresh* store
    // would accept any passphrase — nothing to verify against yet).
    const created = (await unlockedService(storage.port)).service;
    created.lock();

    const service = createIndexService(storage.port);
    await expect(
      service.unlock("wrong passphrase", { params: FAST }),
    ).rejects.toThrow(CryptoError);
    // The probe refused, so no key is held and no half-open state
    // exists to write a mis-sealed record with.
    expect(service.unlocked).toBe(false);
    await expect(
      service.search({ query: "x", now: 1, autoExpireDays: null }),
    ).rejects.toThrow(/locked/);
    // The refusal wrote nothing new: header + probe, exactly.
    expect(storage.keys()).toHaveLength(2);
  });

  it("unlocking over an open index with a bad passphrase relocks it", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fill({
      threadId: "t1",
      subject: "Keep me",
      body: "body",
      indexedAt: 1,
      level: "full",
    });
    // A deliberate re-unlock with the wrong passphrase: the old key
    // must not survive the attempt (it is closed first), and the
    // service ends locked with the data untouched.
    await expect(
      service.unlock("not the passphrase", { params: FAST }),
    ).rejects.toThrow(CryptoError);
    expect(service.unlocked).toBe(false);
    expect(entryKeys(storage)).toHaveLength(1);

    // The real passphrase still opens the data.
    await service.unlock(PASSPHRASE, { params: FAST });
    const hits = await service.search({
      query: "keep",
      now: 2,
      autoExpireDays: null,
    });
    expect(hits).toHaveLength(1);
  });
});

describe("fill → search through the service (§8)", () => {
  it("stores a frame-sealed entry and finds it by subject", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fill({
      threadId: "thread-42",
      subject: "Quarterly layoff plan",
      body: "Budget numbers attached.",
      indexedAt: 1_766_000_000_000,
      level: "full",
    });
    const hits = await service.search({
      query: "LAYOFF",
      now: 1_766_000_000_001,
      autoExpireDays: null,
    });
    expect(hits).toEqual([
      {
        threadId: "thread-42",
        subject: "Quarterly layoff plan",
        body: "Budget numbers attached.",
        indexedAt: 1_766_000_000_000,
      },
    ]);
  });

  it("stores raw OpenPGP mail's whole text with Gmail's subject", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fill({
      threadId: "thread-9",
      subject: "Meeting notes",
      body: "the actual message",
      indexedAt: 10,
      level: "full",
    });
    const hits = await service.search({
      query: "meeting",
      now: 11,
      autoExpireDays: null,
    });
    expect(hits[0]?.subject).toBe("Meeting notes");
    expect(hits[0]?.body).toBe("the actual message");
  });

  it("never writes a message without a thread id — no link back, no hit (§8)", async () => {
    const storage = fakePort();
    const { fill } = await unlockedService(storage.port);
    await fill({
      threadId: null,
      subject: "Subject",
      body: "body",
      indexedAt: 1,
      level: "full",
    });
    await fill({
      threadId: "",
      subject: "Subject",
      body: "body",
      indexedAt: 1,
      level: "full",
    });
    expect(entryKeys(storage)).toEqual([]);
  });

  it("refuses bytes sealed for a different thread — nothing written", async () => {
    const storage = fakePort();
    const { service, seal } = await unlockedService(storage.port);
    // The frame seals under the thread it was mounted for; bytes for
    // another thread would file a hit under the wrong link (§8 hits
    // link back to the thread the record is filed under).
    const sealed = seal(
      { threadId: "someone-elses-thread", subject: "S", body: "B", indexedAt: 1 },
      "full",
    );
    await expect(
      service.index({ sealed, threadId: "t1", level: "full" }),
    ).rejects.toThrow(VerificationError);
    expect(entryKeys(storage)).toEqual([]);
  });

  it("propagates a refusal for bytes this store cannot open — never a silent skip", async () => {
    const storage = fakePort();
    const { service } = await unlockedService(storage.port);
    // Sealed under a different passphrase's key: right shape, wrong
    // key. The service must surface it — swallowing it would leave
    // the user believing a message is indexed that never landed.
    const foreign = await sealerFor(storage.port, "not the passphrase");
    const sealed = foreign.seal({
      threadId: "t1",
      subject: "S",
      body: "B",
      indexedAt: 1,
    });
    await expect(
      service.index({ sealed, threadId: "t1", level: "full" }),
    ).rejects.toThrow(CryptoError);
    expect(entryKeys(storage)).toEqual([]);
  });

  it("honors the level: off writes nothing, subjects stores no body", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fill({
      threadId: "off-thread",
      subject: "Sub",
      body: "secret body text",
      indexedAt: 1,
      level: "off",
    });
    expect(entryKeys(storage)).toEqual([]);

    await fill({
      threadId: "subj-thread",
      subject: "Sub",
      body: "secret body text",
      indexedAt: 2,
      level: "subjects",
    });
    const hits = await service.search({
      query: "sub",
      now: 3,
      autoExpireDays: null,
    });
    expect(hits).toHaveLength(1);
    expect(hits[0]?.body).toBeNull();
    expect(
      await service.search({ query: "secret body", now: 3, autoExpireDays: null }),
    ).toEqual([]);
  });

  it("lock zeroes access; re-unlock finds what was stored", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fill({
      threadId: "t1",
      subject: "Persisted",
      body: "b",
      indexedAt: 1,
      level: "full",
    });
    service.lock();
    expect(service.unlocked).toBe(false);
    await expect(
      service.search({ query: "persisted", now: 2, autoExpireDays: null }),
    ).rejects.toThrow(/locked/);

    await service.unlock(PASSPHRASE, { params: FAST });
    const hits = await service.search({
      query: "persisted",
      now: 2,
      autoExpireDays: null,
    });
    expect(hits).toHaveLength(1);
  });

  it("wipe empties entries through the service; the store still unlocks", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fill({
      threadId: "t1",
      subject: "Gone soon",
      body: "b",
      indexedAt: 1,
      level: "full",
    });
    await service.wipe();
    expect(entryKeys(storage)).toEqual([]);
    // The header (the KDF input) survives — same passphrase governs.
    expect(storage.keys()).toContain(INDEX_HEADER_KEY);
    expect(
      await service.search({ query: "gone", now: 2, autoExpireDays: null }),
    ).toEqual([]);
  });

  it("expire passes through to the store", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fill({
      threadId: "old",
      subject: "Old",
      body: "b",
      indexedAt: 1_000,
      level: "full",
    });
    await fill({
      threadId: "new",
      subject: "New",
      body: "b",
      indexedAt: 1_766_000_000_000,
      level: "full",
    });
    const removed = await service.expire(1_766_000_000_001, 7);
    expect(removed).toBe(1);
    expect(entryKeys(storage)).toEqual([ENTRY_KEY_PREFIX + "new"]);
  });
});

describe("properties (fast-check)", () => {
  it("arbitrary raw texts round-trip: split → seal → index → search finds the body", async () => {
    const storage = fakePort();
    const { service, fill } = await unlockedService(storage.port);
    await fc.assert(
      fc.asyncProperty(
        fc.string({ maxLength: 200 }),
        fc.string({ maxLength: 40 }),
        async (rawText, subject) => {
          // The frame's job in two lines: split the plaintext the
          // way §7.6 says, then seal what the split produced.
          const split = splitIndexable(rawText, subject);
          await fill({
            threadId: "thread-x",
            subject: split.subject,
            body: split.body,
            indexedAt: 5,
            level: "full",
          });
          // Raw text that is not a §7.6 payload is indexed whole, so
          // its own head must be findable. (A generated payload is
          // guarded out: its *decoded* body is what got stored.)
          const trimmed = rawText.trim();
          const looksLikePayload = trimmed.startsWith('{"v":');
          if (!looksLikePayload && trimmed !== "") {
            const hits = await service.search({
              query: trimmed.slice(0, 20),
              now: 6,
              autoExpireDays: null,
            });
            expect(hits.some((hit) => hit.threadId === "thread-x")).toBe(true);
          }
        },
      ),
      { numRuns: 20 },
    );
    service.lock();
  });
});
