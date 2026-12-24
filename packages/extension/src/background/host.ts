/**
 * The background worker's host (SPEC.md §3, §8; issue #10).
 *
 * The MV3 worker owns the things no other context may hold: the
 * extension-origin IndexedDB (a content script's IndexedDB would be
 * gmail.com's — exactly where the raw store must never live, §8) and
 * the single {@link IndexService} that is locked until the user
 * unlocks it. This module is where the two port protocols meet that
 * service:
 *
 * - **Content statuses** are parsed, the §5 Search level is re-read
 *   from storage for each one (the level can change between the
 *   frame sealing an entry and this write — the later setting wins,
 *   `service.index`'s own rule), and the sealed bytes are handed to
 *   the fold in `indexstatus.ts`. A refusal there — wrong key,
 *   storage failure — propagates: on the direct path it throws, on
 *   the port path it lands in the injected `report` sink. Never a
 *   silent skip.
 * - **UI requests** are parsed and answered. A refusal (locked
 *   index, wrong passphrase, unreadable profile) comes back as
 *   `ok: false` with its reason — data the UI must display, not an
 *   exception to lose. A message with no id to answer on is
 *   reported and dropped.
 *
 * Nothing here touches `chrome.*`: the port shape is structural
 * (`RuntimePort`), so every behavior below is tested against a fake
 * port, and the entrypoint is a thin adapter.
 */

import { loadSettings, type SettingsPort } from "../gmail/settings.js";
import { indexFrameStatus } from "../search/indexstatus.js";
import { createIndexService, type IndexService } from "../search/service.js";
import type { IndexStorePort } from "../search/store.js";
import {
  CONTENT_PORT,
  UI_PORT,
  messageIdOf,
  parseContentMessage,
  parseUiRequest,
  type UiResponse,
} from "./protocol.js";
import type { Report, RuntimePort } from "./ports.js";

/** What the host is built from: storage, settings, and a failure sink. */
export interface BackgroundHostDeps {
  /** The extension-origin index store (IndexedDB in production). */
  readonly store: IndexStorePort;
  /** The §5 settings storage (the same `storage.local` slice the readers use). */
  readonly settings: SettingsPort;
  /**
   * Where every refusal that cannot be answered goes — the seed of
   * the logging facade. Required, not optional: an error with
   * nowhere to go is an error someone decided to swallow.
   */
  readonly report: Report;
}

/** The worker's handle on its two port protocols. */
export interface BackgroundHost {
  /** The index the UI unlocks, searches, and wipes. */
  readonly service: IndexService;
  /**
   * Handle one content-script message (already a port payload).
   *
   * @throws {ParseError} On a malformed message, and whatever
   *   `service.index` / `loadSettings` throw on a refusal — this
   *   direct path surfaces failures; only {@link handlePort} routes
   *   them to the sink.
   */
  handleContentMessage(value: unknown): Promise<void>;
  /**
   * Answer one UI request.
   *
   * @returns the response to post back, or `null` when the message
   *   carried no id to answer on (already reported). Never rejects:
   *   refusals become `ok: false` with their reason.
   */
  handleUiRequest(value: unknown): Promise<UiResponse | null>;
  /** Attach listeners for a connecting port; unknown names get none. */
  handlePort(port: RuntimePort): void;
}

/** The reason a refusal reads as, for the UI (never message content). */
function reasonOf(error: unknown): string {
  if (error instanceof Error && error.message !== "") {
    return error.message.slice(0, 300);
  }
  return "the background refused the request";
}

/**
 * Build the host: one index service plus the routing for the two
 * named ports.
 *
 * @param deps - the store, the settings port, and the failure sink.
 */
export function startBackgroundHost(deps: BackgroundHostDeps): BackgroundHost {
  const service = createIndexService(deps.store);

  async function handleContentMessage(value: unknown): Promise<void> {
    // Parse first: a malformed message must not reach storage at
    // all, and the ParseError it throws is the caller's to route.
    const message = parseContentMessage(value);
    // Re-read the profile per status: §8's level is the level as it
    // stands now, not as it stood when the frame sealed the entry.
    const profile = await loadSettings(deps.settings);
    await indexFrameStatus(message.status, {
      service,
      threadId: message.threadId,
      level: profile.search.index,
    });
  }

  async function handleUiRequest(value: unknown): Promise<UiResponse | null> {
    // The lenient id is only for routing a refusal: parsing below
    // is what decides whether the request itself is acceptable.
    const id = messageIdOf(value);
    try {
      const request = parseUiRequest(value);
      switch (request.kind) {
        case "search": {
          const results = await service.search({
            query: request.query,
            now: request.now,
            autoExpireDays: request.autoExpireDays,
          });
          return { id: request.id, ok: true, results };
        }
        case "unlock": {
          await service.unlock(request.passphrase);
          return { id: request.id, ok: true };
        }
        case "lock": {
          service.lock();
          return { id: request.id, ok: true };
        }
        case "wipe": {
          await service.wipe();
          return { id: request.id, ok: true };
        }
      }
    } catch (error) {
      // Locked index, wrong passphrase, unreadable profile: all of
      // them are answers the UI exists to display, so they travel
      // back as data with the reason attached. Only a message with
      // no id to answer on has nowhere to go — and that is reported.
      if (id === null) {
        deps.report(error);
        return null;
      }
      return { id, ok: false, error: reasonOf(error) };
    }
  }

  function handlePort(port: RuntimePort): void {
    if (port.name === UI_PORT) {
      port.onMessage.addListener((message) => {
        void handleUiRequest(message)
          .then((response) => {
            if (response === null) {
              return; // no id to answer on — already reported
            }
            port.postMessage(response);
          })
          .catch(deps.report); // last resort: the write itself failing
      });
      return;
    }
    if (port.name === CONTENT_PORT) {
      port.onMessage.addListener((message) => {
        // A refusal here — unreadable profile, storage failure —
        // propagates to the sink instead of vanishing: the entry is
        // lost, and losing it silently is the one thing §8 forbids.
        void handleContentMessage(message).catch(deps.report);
      });
      return;
    }
    // Any other port name gets no listeners: this worker answers on
    // exactly two ports, and a stranger's messages reach nothing.
  }

  return { service, handleContentMessage, handleUiRequest, handlePort };
}
