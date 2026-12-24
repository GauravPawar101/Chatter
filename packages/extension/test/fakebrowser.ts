/**
 * Browser stand-ins for the #10 wiring tests (SPEC.md §3, §8).
 *
 * Everything here is structural: the fakes implement exactly the
 * slices the glue modules accept (`RuntimePort`, `PortFactory`,
 * `StorageLocal`), so the production code under test never sees a
 * `chrome.*` global — the same rule the package has followed since
 * `chromeSettingsPort`. The port fake is *scriptable*: a test
 * decides when the background disconnects, when a write fails, and
 * what comes back, which is how MV3's restart-the-worker behavior
 * gets tested without a browser.
 */

import type { PortFactory, RuntimePort } from "../src/background/ports";
import type { StorageLocal } from "../src/gmail/content";

/** A runtime port a test drives by hand. */
export interface FakePort extends RuntimePort {
  /** Everything posted out, in order. */
  readonly sent: unknown[];
  /** Deliver a message as the other side would send it. */
  emit(message: unknown): void;
  /** Mark dead *and* fire onDisconnect — a worker shutdown. */
  drop(): void;
  /** Mark dead without firing — the check-then-write race. */
  kill(): void;
  /** How many message listeners the production code attached. */
  listenerCount(): number;
}

/**
 * Build a fake port.
 *
 * @param name - the port name the host will route on.
 */
export function fakePort(name: string): FakePort {
  let dead = false;
  const messageListeners: ((message: unknown) => void)[] = [];
  const disconnectListeners: (() => void)[] = [];
  const sent: unknown[] = [];
  return {
    name,
    sent,
    postMessage(message: unknown): void {
      if (dead) {
        throw new Error("gossip fake: posting on a disconnected port");
      }
      sent.push(message);
    },
    onMessage: {
      addListener(listener: (message: unknown) => void): void {
        messageListeners.push(listener);
      },
    },
    onDisconnect: {
      addListener(listener: () => void): void {
        disconnectListeners.push(listener);
      },
    },
    emit(message: unknown): void {
      for (const listener of [...messageListeners]) {
        listener(message);
      }
    },
    drop(): void {
      dead = true;
      for (const listener of [...disconnectListeners]) {
        listener();
      }
    },
    kill(): void {
      dead = true;
    },
    listenerCount(): number {
      return messageListeners.length;
    },
  };
}

/** A factory that hands out (and remembers) fake ports. */
export interface FakePortHarness {
  readonly factory: PortFactory;
  /** Every port handed out, in creation order. */
  readonly ports: readonly FakePort[];
  /** The newest port created with `name`; throws when none exists. */
  latest(name: string): FakePort;
  /** When true, ports come out already dead (born-disconnected). */
  bornDead: boolean;
}

/**
 * Build a port factory a production module can connect through.
 *
 * @returns the factory plus the handles a test needs to script it.
 */
export function fakePortHarness(): FakePortHarness {
  const ports: FakePort[] = [];
  let bornDead = false;
  return {
    ports,
    get bornDead(): boolean {
      return bornDead;
    },
    set bornDead(value: boolean) {
      bornDead = value;
    },
    factory: ({ name }) => {
      const port = fakePort(name);
      if (bornDead) {
        port.kill();
      }
      ports.push(port);
      return port;
    },
    latest(name: string): FakePort {
      for (let index = ports.length - 1; index >= 0; index -= 1) {
        const port = ports[index];
        if (port !== undefined && port.name === name) {
          return port;
        }
      }
      throw new Error(`gossip fake: no port named ${name} was ever opened`);
    },
  };
}

/** A storage slice with the map a test can read back. */
export interface FakeStorage extends StorageLocal {
  readonly store: Map<string, unknown>;
}

/**
 * Build a `chrome.storage.local` stand-in.
 *
 * Like the real thing, absent keys are absent from a `get` result —
 * that is the "fresh profile" signal `loadReadingMode` reads.
 *
 * @param initial - keys to pre-seed (e.g. a stored export document).
 */
export function fakeStorage(initial: Record<string, unknown> = {}): FakeStorage {
  const store = new Map(Object.entries(initial));
  return {
    store,
    async get(key: string): Promise<Record<string, unknown>> {
      if (!store.has(key)) {
        return {};
      }
      return { [key]: store.get(key) };
    },
    async set(items: Record<string, unknown>): Promise<void> {
      for (const [key, value] of Object.entries(items)) {
        store.set(key, value);
      }
    },
  };
}

/**
 * Let queued microtasks and zero-delay timers run — the port
 * handlers and DOM observers under test settle their promises
 * inside one turn of the event loop.
 */
export function flush(): Promise<void> {
  return new Promise<void>((resolve) => {
    setTimeout(resolve, 0);
  });
}
