/**
 * The fill split and the background index service (SPEC.md §8;
 * issue #9 deliverable 2).
 *
 * The split mirrors the renderer's reading rule (§7.5): §7.6
 * payload first — it carries the real subject — raw text otherwise,
 * with Gmail's own (already-plaintext) Subject header as the
 * fallback. The service is the fail-closed half: locked by default,
 * an all-or-nothing unlock (a wrong passphrase leaves it *locked*,
 * never holding a key that cannot read what it writes), and a
 * message with no thread id never written — §8 hits link back to a
 * thread, so a hit that cannot link is not a hit.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  argon2idPreset,
  type Argon2idParams,
} from "@gossip/core";

import { splitIndexable } from "../src/search/fill";
import { createIndexService, type IndexService } from "../src/search/service";
import {
  ENTRY_KEY_PREFIX,
  INDEX_HEADER_KEY,
  type IndexStorePort,
} from "../src/search/store";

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

async function unlockedService(
  port: IndexStorePort,
  passphrase = PASSPHRASE,
): Promise<IndexService> {
  const service = createIndexService(port);
  await service.unlock(passphrase, { params: FAST });
  return service;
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
        plaintext: "x",
        threadId: "t",
        gmailSubject: null,
        level: "full",
        now: 1,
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
    const created = await unlockedService(storage.port);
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
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: payload("Keep me", "body"),
      threadId: "t1",
      gmailSubject: null,
      level: "full",
      now: 1,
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
  it("indexes a payload message and finds it by payload subject", async () => {
    const storage = fakePort();
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: payload("Quarterly layoff plan", "Budget numbers attached."),
      threadId: "thread-42",
      gmailSubject: "Re: ignored",
      level: "full",
      now: 1_766_000_000_000,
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

  it("indexes raw OpenPGP mail with Gmail's subject", async () => {
    const storage = fakePort();
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: "the actual message",
      threadId: "thread-9",
      gmailSubject: "Meeting notes",
      level: "full",
      now: 10,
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
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: payload("Subject", "body"),
      threadId: null,
      gmailSubject: null,
      level: "full",
      now: 1,
    });
    await service.index({
      plaintext: payload("Subject", "body"),
      threadId: "",
      gmailSubject: null,
      level: "full",
      now: 1,
    });
    expect(entryKeys(storage)).toEqual([]);
  });

  it("honors the level: off writes nothing, subjects stores no body", async () => {
    const storage = fakePort();
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: payload("Sub", "secret body text"),
      threadId: "off-thread",
      gmailSubject: null,
      level: "off",
      now: 1,
    });
    expect(entryKeys(storage)).toEqual([]);

    await service.index({
      plaintext: payload("Sub", "secret body text"),
      threadId: "subj-thread",
      gmailSubject: null,
      level: "subjects",
      now: 2,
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
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: payload("Persisted", "b"),
      threadId: "t1",
      gmailSubject: null,
      level: "full",
      now: 1,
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
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: payload("Gone soon", "b"),
      threadId: "t1",
      gmailSubject: null,
      level: "full",
      now: 1,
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
    const service = await unlockedService(storage.port);
    await service.index({
      plaintext: payload("Old", "b"),
      threadId: "old",
      gmailSubject: null,
      level: "full",
      now: 1_000,
    });
    await service.index({
      plaintext: payload("New", "b"),
      threadId: "new",
      gmailSubject: null,
      level: "full",
      now: 1_766_000_000_000,
    });
    const removed = await service.expire(1_766_000_000_001, 7);
    expect(removed).toBe(1);
    expect(entryKeys(storage)).toEqual([ENTRY_KEY_PREFIX + "new"]);
  });
});

describe("properties (fast-check)", () => {
  it("arbitrary raw texts round-trip: split → index → search finds the body", async () => {
    const storage = fakePort();
    const service = await unlockedService(storage.port);
    await fc.assert(
      fc.asyncProperty(
        fc.string({ maxLength: 200 }),
        fc.string({ maxLength: 40 }),
        async (rawText, subject) => {
          await service.index({
            plaintext: rawText,
            threadId: "thread-x",
            gmailSubject: subject,
            level: "full",
            now: 5,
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
