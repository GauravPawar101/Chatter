/**
 * The IndexedDB adapter (SPEC.md §8; issue #9 deliverable 1) —
 * including the milestone's judging test at the real store:
 * **open the IDB object store raw and there is no plaintext in it**.
 *
 * The adapter is thin on purpose (see `idb.ts`): these tests prove
 * the plumbing transforms nothing — structured clone carries the
 * sealed bytes and the header text through exactly as written —
 * that failures reject with the `gossip:`-prefixed wrap rather than
 * leaking a bare DOMException, and that the port's contract
 * (absent → undefined, string keys only) holds on real IDB.
 *
 * `fake-indexeddb` is a dev-only dependency: a pure-JS, scriptless
 * implementation of the IDB API, used here because it is the only
 * way to exercise the production storage path in CI. The tests
 * reset the global factory per test, so every case runs against a
 * clean database.
 */

import { IDBFactory } from "fake-indexeddb";
import { beforeEach, describe, expect, it } from "vitest";

import { indexedDbIndexStorePort, SEARCH_DB_NAME } from "../src/search/idb";
import {
  ENTRY_KEY_PREFIX,
  INDEX_HEADER_KEY,
  INDEX_PROBE_KEY,
  openSearchIndex,
} from "../src/search/store";
import { sealerFor } from "./searchseal";

const PASSPHRASE = "correct horse battery staple";

/** The phrases that must never appear in the raw store. */
const PHRASES = [
  "Quarterly layoff plan",
  "do not forward",
  "Budget numbers",
  "12%",
  "thread-layoff-42",
  "Lunch tomorrow",
  "usual place",
];

function rawFactory(): IDBFactory {
  return new IDBFactory();
}

/** Read every record straight out of the object store — no store module. */
async function rawRecords(
  factory: IDBFactory,
  dbName: string,
): Promise<readonly unknown[]> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = factory.open(dbName);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    return await new Promise<readonly unknown[]>((resolve, reject) => {
      const transaction = db.transaction("records", "readonly");
      const request = transaction.objectStore("records").getAll();
      request.onsuccess = () => resolve(request.result as readonly unknown[]);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

let factory: IDBFactory;
let dbName: string;
let counter = 0;

beforeEach(() => {
  // A clean database per test: fake-indexeddb's factory is stateful,
  // and tests assert on raw record counts.
  factory = rawFactory();
  counter += 1;
  dbName = `gossip-search-test-${counter}`;
});

describe("the port's plumbing (§8)", () => {
  it("round-trips a value through the real object store", async () => {
    const port = indexedDbIndexStorePort({ dbName, factory });
    await port.set("a", "hello");
    expect(await port.get("a")).toBe("hello");
    expect(await port.keys()).toEqual(["a"]);
    await port.remove("a");
    expect(await port.get("a")).toBeUndefined();
    expect(await port.keys()).toEqual([]);
  });

  it("carries Uint8Array values byte-for-byte (structured clone)", async () => {
    const port = indexedDbIndexStorePort({ dbName, factory });
    const bytes = Uint8Array.of(0, 1, 2, 253, 254, 255);
    await port.set("blob", bytes);
    const read = await port.get("blob");
    expect(read).toBeInstanceOf(Uint8Array);
    expect(read).toEqual(bytes);
  });

  it("absent keys come back as undefined — the port contract", async () => {
    const port = indexedDbIndexStorePort({ dbName, factory });
    expect(await port.get("never-written")).toBeUndefined();
  });

  it("defaults to the product database name", async () => {
    // No dbName: the adapter's default, verified against the raw
    // store under exactly that name.
    const port = indexedDbIndexStorePort({ factory });
    await port.set("marker", 42);
    expect(await port.get("marker")).toBe(42);
    expect(await rawRecords(factory, SEARCH_DB_NAME)).toEqual([42]);
  });

  it("an open failure rejects with the gossip: wrap, cause preserved", async () => {
    // A factory whose open() request fails asynchronously — handlers
    // are attached by the adapter after open() returns, so the
    // failure must fire on a later turn (test double for the
    // documented IDB boundary; the cast is the boundary).
    let openCalls = 0;
    const failing = {
      open: () => {
        openCalls += 1;
        const request: {
          onsuccess: ((event?: Event) => void) | null;
          onerror: ((event?: Event) => void) | null;
          onupgradeneeded: ((event?: Event) => void) | null;
          error: Error;
        } = {
          onsuccess: null,
          onerror: null,
          onupgradeneeded: null,
          error: new Error("simulated quota failure"),
        };
        queueMicrotask(() => {
          request.onerror?.(new Event("error"));
        });
        return request;
      },
    } as unknown as IDBFactory;

    const port = indexedDbIndexStorePort({ dbName, factory: failing });
    await expect(port.get("anything")).rejects.toThrow(
      /gossip: index storage failed/,
    );
    // A failed open is not cached as final: the next operation
    // attempts a fresh open (a transient failure must not poison
    // the port forever).
    await expect(port.keys()).rejects.toThrow(/gossip: index storage failed/);
    expect(openCalls).toBe(2);
  });

  it("no indexedDB at all refuses with a clear message", () => {
    const saved = globalThis.indexedDB;
    try {
      // Deliberately absent: the fail-closed direction for a
      // browser without storage, not a silent in-memory fallback
      // that would look like a working index.
      delete (globalThis as { indexedDB?: IDBFactory }).indexedDB;
      expect(() => indexedDbIndexStorePort()).toThrow(/no indexedDB available/);
    } finally {
      globalThis.indexedDB = saved;
    }
  });
});

describe("the judging test: raw IDB holds no plaintext (§8, §9 M8)", () => {
  it("after real adds through the adapter, the object store is opaque", async () => {
    const port = indexedDbIndexStorePort({ dbName, factory });
    const index = await openSearchIndex(port, PASSPHRASE);
    // Sealed the way the frame seals it (core's public API, the
    // store's own header) and written the way production writes it:
    // `addSealed` re-opens the bytes before the port sees them.
    const { seal } = await sealerFor(port, PASSPHRASE);
    await index.addSealed({
      threadId: "thread-layoff-42",
      sealed: seal(
        {
          threadId: "thread-layoff-42",
          subject: "Quarterly layoff plan — do not forward",
          body: "The merge closes Friday at 12%. Budget numbers attached.",
          indexedAt: 1_766_000_000_000,
        },
        "full",
      ),
      level: "full",
    });
    await index.addSealed({
      threadId: "thread-lunch",
      sealed: seal(
        {
          threadId: "thread-lunch",
          subject: "Lunch tomorrow?",
          body: "Meet at the usual place",
          indexedAt: 1_766_000_000_001,
        },
        "subjects",
      ),
      level: "subjects",
    });
    index.close();

    // Read the store raw — a second connection, straight to the
    // object store, no Gossip code between the bytes and the assert.
    const records = await rawRecords(factory, dbName);
    // Header (text), probe (bytes), two entries (bytes).
    expect(records).toHaveLength(4);

    const encoder = new TextEncoder();
    const hex = (bytes: Uint8Array): string =>
      [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    for (const record of records) {
      if (typeof record === "string") {
        for (const phrase of PHRASES) {
          expect(record).not.toContain(phrase);
        }
      } else if (record instanceof Uint8Array) {
        for (const phrase of PHRASES) {
          const phraseHex = hex(encoder.encode(phrase));
          expect(hex(record)).not.toContain(phraseHex);
        }
      } else {
        throw new Error(`raw record of unexpected type ${typeof record}`);
      }
    }

    // And the entries really are bytes, not objects that happened to
    // serialize without the phrases above.
    const blobs = records.filter((r) => r instanceof Uint8Array);
    expect(blobs).toHaveLength(3);
  });

  it("wipe empties the raw store down to header and probe", async () => {
    const port = indexedDbIndexStorePort({ dbName, factory });
    const index = await openSearchIndex(port, PASSPHRASE);
    const { seal } = await sealerFor(port, PASSPHRASE);
    await index.addSealed({
      threadId: "t1",
      sealed: seal(
        { threadId: "t1", subject: "Secret subject", body: "Secret body", indexedAt: 1 },
        "full",
      ),
      level: "full",
    });
    await index.wipe();
    index.close();

    const records = await rawRecords(factory, dbName);
    expect(records).toHaveLength(2); // header + probe, no entries
    for (const record of records) {
      if (typeof record === "string") {
        expect(record).not.toContain("Secret");
      } else if (record instanceof Uint8Array) {
        const asHex = [...record]
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        const secretHex = [...new TextEncoder().encode("Secret")]
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        expect(asHex).not.toContain(secretHex);
      }
    }

    // The store still works after a wipe, under the same passphrase.
    const reopened = await openSearchIndex(port, PASSPHRASE);
    const hits = await reopened.search({
      query: "secret",
      now: 2,
      autoExpireDays: null,
    });
    expect(hits).toEqual([]);
    reopened.close();
  });
});

describe("full flow through the adapter (§8)", () => {
  it("open → add → search → reopen persists across connections", async () => {
    const port = indexedDbIndexStorePort({ dbName, factory });
    const first = await openSearchIndex(port, PASSPHRASE);
    const { seal } = await sealerFor(port, PASSPHRASE);
    await first.addSealed({
      threadId: "persist-1",
      sealed: seal(
        {
          threadId: "persist-1",
          subject: "Persistence check",
          body: "still here",
          indexedAt: 100,
        },
        "full",
      ),
      level: "full",
    });
    first.close();

    // A brand-new port object over the same database — the data
    // lives in IDB, not in the first port's closure.
    const second = indexedDbIndexStorePort({ dbName, factory });
    const reopened = await openSearchIndex(second, PASSPHRASE);
    const hits = await reopened.search({
      query: "persistence",
      now: 200,
      autoExpireDays: null,
    });
    expect(hits).toHaveLength(1);
    expect(hits[0]?.threadId).toBe("persist-1");
    reopened.close();
  });

  it("the store's key layout survives the adapter unchanged", async () => {
    const port = indexedDbIndexStorePort({ dbName, factory });
    const index = await openSearchIndex(port, PASSPHRASE);
    const { seal } = await sealerFor(port, PASSPHRASE);
    await index.addSealed({
      threadId: "layout",
      sealed: seal(
        { threadId: "layout", subject: "Layout", body: "b", indexedAt: 1 },
        "full",
      ),
      level: "full",
    });
    const keys = await port.keys();
    expect(keys).toContain(INDEX_HEADER_KEY);
    expect(keys).toContain(INDEX_PROBE_KEY);
    expect(keys).toContain(ENTRY_KEY_PREFIX + "layout");
    index.close();
  });
});
