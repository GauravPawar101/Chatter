/**
 * The IndexedDB implementation of {@link IndexStorePort} (SPEC.md
 * §8; issue #9 deliverable 1).
 *
 * One database, one object store, plain key/value records: the
 * header document (text) and the sealed entry blobs (Uint8Array),
 * exactly as the store module writes them. This file is the only
 * place the extension touches the `indexedDB` global, and it is
 * deliberately thin — every security rule (seal before write, refuse
 * unreadable records, probe-verified open) lives in `store.ts`
 * where it is testable without a browser; what needs proving here
 * is that the plumbing does not transform the values on the way in
 * or out (structured clone preserves bytes), plus the milestone's
 * judging test at the real store: **read the object store raw and
 * there is no plaintext in it**.
 *
 * Failures reject with a plain `Error` carrying the `gossip:`
 * prefix and the original DOMException as `cause`: an IO failure is
 * not one of the contract's three classes (ParseError = malformed
 * input, CryptoError = a cryptographic operation failed,
 * VerificationError = a check failed) — none of them means "the
 * disk said no", and mislabeling a full quota as a crypto failure
 * would send the caller looking for tampering.
 */

import type { IndexStorePort } from "./store.js";

/** The database's name — one per profile. */
export const SEARCH_DB_NAME = "gossip-search" as const;

/** Object store holding every record (header, probe, entries). */
const RECORD_STORE = "records" as const;

/** Schema version; bump only with a migration. */
const DB_VERSION = 1;

/** Options for {@link indexedDbIndexStorePort}. */
export interface IndexedDbOptions {
  /** Database name; defaults to {@link SEARCH_DB_NAME}. Tests isolate per test. */
  readonly dbName?: string;
  /**
   * The factory to open with; defaults to the global `indexedDB`.
   * Injectable so a test can simulate an open failure without
   * patching the global.
   */
  readonly factory?: IDBFactory;
}

/** Promise wrapper around an IDBRequest. */
function requested<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => {
      reject(
        new Error(`gossip: index storage failed: ${String(request.error)}`, {
          cause: request.error,
        }),
      );
    };
  });
}

/** Promise wrapper for a transaction that finishes after its requests. */
function completed(transaction: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => {
      reject(
        new Error(`gossip: index storage failed: ${String(transaction.error)}`, {
          cause: transaction.error,
        }),
      );
    };
    transaction.onabort = () => {
      reject(
        new Error(`gossip: index storage aborted: ${String(transaction.error)}`, {
          cause: transaction.error,
        }),
      );
    };
  });
}

/**
 * Adapt IndexedDB to the store's port shape.
 *
 * The database opens lazily on first use and is kept open for the
 * page's lifetime — IndexedDB connections are cheap and the store
 * module already decides *when* work happens.
 */
export function indexedDbIndexStorePort(
  options: IndexedDbOptions = {},
): IndexStorePort {
  const dbName = options.dbName ?? SEARCH_DB_NAME;
  const factory = options.factory ?? globalThis.indexedDB;
  if (factory === undefined || factory === null) {
    throw new Error(
      "gossip: no indexedDB available — the search index needs a browser storage backend",
    );
  }

  let opened: Promise<IDBDatabase> | null = null;
  const database = (): Promise<IDBDatabase> => {
    opened ??= new Promise<IDBDatabase>((resolve, reject) => {
      const request = factory.open(dbName, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(RECORD_STORE)) {
          db.createObjectStore(RECORD_STORE);
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => {
        // Do not cache a failed open: the next call may succeed
        // (a transient failure must not poison the port forever).
        opened = null;
        reject(
          new Error(`gossip: index storage failed: ${String(request.error)}`, {
            cause: request.error,
          }),
        );
      };
    });
    return opened;
  };

  const store = async (
    mode: IDBTransactionMode,
  ): Promise<{ transaction: IDBTransaction; records: IDBObjectStore }> => {
    const db = await database();
    const transaction = db.transaction(RECORD_STORE, mode);
    return { transaction, records: transaction.objectStore(RECORD_STORE) };
  };

  return {
    get: async (key) => {
      const { transaction, records } = await store("readonly");
      const [value] = await Promise.all([
        requested(records.get(key)),
        completed(transaction),
      ]);
      // Absent keys come back as undefined — the port's contract;
      // IDB returns undefined naturally, this keeps it explicit.
      return value === undefined ? undefined : value;
    },

    set: async (key, value) => {
      const { transaction, records } = await store("readwrite");
      await Promise.all([
        requested(records.put(value, key)),
        completed(transaction),
      ]);
    },

    remove: async (key) => {
      const { transaction, records } = await store("readwrite");
      await Promise.all([
        requested(records.delete(key)),
        completed(transaction),
      ]);
    },

    keys: async () => {
      const { transaction, records } = await store("readonly");
      const [all] = await Promise.all([
        requested(records.getAllKeys()),
        completed(transaction),
      ]);
      // Keys this module writes are always strings; a foreign key
      // type means something else owns this database — refuse rather
      // than pass a mystery to the store's prefix filter.
      return all.map((key) => {
        if (typeof key !== "string") {
          throw new Error(
            `gossip: index storage holds a non-string key (${typeof key})`,
          );
        }
        return key;
      });
    },
  };
}
