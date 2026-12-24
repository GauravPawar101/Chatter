/**
 * The runtime-port plumbing between contexts (SPEC.md §3, §8;
 * issue #10).
 *
 * MV3 service workers stop; content scripts and pages outlive them.
 * Everything here is written around that fact:
 *
 * - **{@link RuntimePort} is structural** — the shape of a
 *   `chrome.runtime.Port` minus everything a test does not need, so
 *   the wiring is testable against a fake port and the `chrome.`
 *   surface stays in the entrypoints (the package's existing rule,
 *   `chromeSettingsPort`'s comment).
 * - **The content sender reconnects.** A status that finds its port
 *   dead (the worker shut down between ticks) drops that port and
 *   writes once more on a fresh connection; if the fresh connection
 *   dies too, the failure goes to the injected `report` sink — a
 *   lost §8 entry is a real loss and is never silently eaten.
 * - **{@link UiClient} fails visibly.** Every request carries an id;
 *   a response must echo it, a malformed response is refused with a
 *   `ParseError` rather than rendered, and a port that disconnects
 *   with requests in flight rejects them — an answer that cannot
 *   arrive must not leave a UI promise hanging forever.
 */

import {
  UI_PORT,
  messageIdOf,
  parseUiResponse,
  type IdentifiedUiRequest,
  type UiRequest,
  type UiResponse,
} from "./protocol.js";

/**
 * The slice of `chrome.runtime.Port` this codebase uses, declared
 * structurally so tests pass a fake and nothing here imports
 * `chrome.*`. The listener shapes are method-compatible with the
 * browser's event objects (`addListener` is bivariant, and a
 * listener that ignores the extra `port` argument is a subtype of
 * one that takes it).
 */
export interface RuntimePort {
  readonly name: string;
  postMessage(message: unknown): void;
  readonly onMessage: { addListener(listener: (message: unknown) => void): void };
  readonly onDisconnect: { addListener(listener: () => void): void };
}

/** How a context obtains a port — injected so tests never need a browser. */
export type PortFactory = (options: { readonly name: string }) => RuntimePort;

/** Where a failure that must not be silent goes. */
export type Report = (error: unknown) => void;

/** A one-way message sender that survives the service worker restarting. */
export interface MessageSender {
  send(message: unknown): void;
}

/**
 * A sender over a port that reconnects on demand.
 *
 * @param factory - opens a fresh port (production: `browser.runtime.connect`).
 * @param name - the port name to connect with.
 * @param report - where a send that failed twice ends up.
 * @returns the sender; each `send` finds or makes a live port.
 */
export function createReconnectingSender(
  factory: PortFactory,
  name: string,
  report: Report,
): MessageSender {
  let port: RuntimePort | null = null;

  const connect = (): RuntimePort => {
    const created = factory({ name });
    created.onDisconnect.addListener(() => {
      // Only the current port going away clears the slot; a late
      // event from an older generation must not drop the new one.
      if (port === created) {
        port = null;
      }
    });
    port = created;
    return created;
  };

  return {
    send(message: unknown): void {
      try {
        (port ?? connect()).postMessage(message);
        return;
      } catch {
        // The port died between the check and the write — the
        // classic MV3 shutdown race. Fall through and try once more
        // on a fresh connection; only a second failure is an error.
      }
      port = null;
      try {
        connect().postMessage(message);
      } catch (error) {
        // Two dead connections: this message is lost, and losing it
        // loudly (to the injected sink) beats pretending it landed.
        report(error);
      }
    },
  };
}

/** A pending request awaiting its response. */
interface Pending {
  resolve(response: UiResponse): void;
  reject(error: unknown): void;
}

/** Options for {@link createUiClient}. */
export interface UiClientOptions {
  /**
   * Where a response too malformed to attribute to a request goes.
   * Optional: without a sink it is dropped, because it addressed no
   * request this client can identify (and no request hangs on it —
   * those are rejected by their own parse failure below).
   */
  readonly report?: Report;
}

/** The client side of the UI port: request/response with ids. */
export interface UiClient {
  /**
   * Send one request and await its response.
   *
   * @returns the parsed response — `ok: false` is data, not a throw;
   *   the caller decides how a refusal reads to the user.
   * @rejects when the port disconnects before answering, when the
   *   response is malformed, or when the port cannot be opened —
   *   visibly, never by hanging.
   */
  request(body: UiRequest): Promise<UiResponse>;
}

/**
 * A client over the UI port.
 *
 * @param factory - opens a fresh port (production: `browser.runtime.connect`).
 * @param options - optional failure sink for unattributable responses.
 */
export function createUiClient(factory: PortFactory, options: UiClientOptions = {}): UiClient {
  let nextId = 0;
  let port: RuntimePort | null = null;
  const pending = new Map<number, Pending>();

  const rejectAll = (error: Error): void => {
    for (const [, entry] of pending) {
      entry.reject(error);
    }
    pending.clear();
  };

  const ensurePort = (): RuntimePort => {
    if (port !== null) {
      return port;
    }
    const created = factory({ name: UI_PORT });
    created.onMessage.addListener((message) => {
      let response: UiResponse;
      try {
        response = parseUiResponse(message);
      } catch (error) {
        // A response we cannot read: if it still names a request
        // waiting on it, that request fails with this exact error
        // instead of hanging; otherwise there is nothing to route
        // and the sink (when one was injected) hears about it.
        const id = messageIdOf(message);
        const orphan = id === null ? undefined : pending.get(id);
        if (orphan !== undefined && id !== null) {
          pending.delete(id);
          orphan.reject(error);
        } else {
          options.report?.(error);
        }
        return;
      }
      const entry = pending.get(response.id);
      if (entry === undefined) {
        // A response to no request this client is waiting on: stale
        // or foreign. Dropping it disturbs nothing — every request
        // this client made is still matched by its own id.
        return;
      }
      pending.delete(response.id);
      entry.resolve(response);
    });
    created.onDisconnect.addListener(() => {
      if (port !== created) {
        return; // a late event from a previous generation
      }
      port = null;
      // No response can arrive on a port that is gone: every request
      // in flight fails now, visibly, rather than hanging the UI.
      rejectAll(new Error("gossip: background port closed before answering"));
    });
    port = created;
    return created;
  };

  return {
    request(body: UiRequest): Promise<UiResponse> {
      nextId += 1;
      const id = nextId;
      const identified: IdentifiedUiRequest = { ...body, id };
      return new Promise<UiResponse>((resolve, reject) => {
        pending.set(id, { resolve, reject });
        try {
          ensurePort().postMessage(identified);
        } catch (error) {
          // The port refused the write (never opened / already
          // dead): this request fails now, on its own id.
          pending.delete(id);
          reject(error);
        }
      });
    },
  };
}
