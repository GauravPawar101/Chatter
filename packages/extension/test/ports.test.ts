/**
 * The port plumbing between contexts (SPEC.md §3, §8; issue #10).
 *
 * The two behaviors under test are the ones MV3 forces:
 *
 * - **The content sender reconnects.** The background service worker
 *   stops whenever it idles; a status arriving after that must find
 *   or make a live port, retry exactly once when a port dies between
 *   the check and the write, and report — never drop — a message it
 *   could not deliver on either attempt.
 * - **The UI client fails visibly.** A response must echo its
 *   request's id; a malformed response that still names its request
 *   rejects that request with a `ParseError`; a disconnect rejects
 *   everything in flight; and no response — well-formed or not —
 *   can resolve a request it does not belong to.
 */

import { describe, expect, it, vi } from "vitest";

import { ParseError } from "@gossip/core";

import {
  createReconnectingSender,
  createUiClient,
} from "../src/background/ports";
import { UI_PORT } from "../src/background/protocol";

import { fakePortHarness } from "./fakebrowser";

describe("createReconnectingSender — statuses that outlive the worker", () => {
  it("connects lazily and posts on the first live port", () => {
    const harness = fakePortHarness();
    const sender = createReconnectingSender(harness.factory, "gossip:content", vi.fn());

    sender.send({ type: "gossip:content-status" });

    expect(harness.ports).toHaveLength(1);
    expect(harness.ports[0]?.name).toBe("gossip:content");
    expect(harness.ports[0]?.sent).toEqual([{ type: "gossip:content-status" }]);
  });

  it("reconnects after the background disconnects", () => {
    const harness = fakePortHarness();
    const sender = createReconnectingSender(harness.factory, "gossip:content", vi.fn());

    sender.send("first");
    harness.latest("gossip:content").drop();
    sender.send("second");

    expect(harness.ports).toHaveLength(2);
    expect(harness.ports[0]?.sent).toEqual(["first"]);
    expect(harness.ports[1]?.sent).toEqual(["second"]);
  });

  it("retries once on a port that died between the check and the write", () => {
    const harness = fakePortHarness();
    const report = vi.fn();
    const sender = createReconnectingSender(harness.factory, "gossip:content", report);

    sender.send("first");
    // Dead without a disconnect event: the sender's cached port
    // still looks live until the write itself throws — the MV3
    // shutdown race exactly.
    harness.latest("gossip:content").kill();
    sender.send("second");

    expect(harness.ports).toHaveLength(2);
    expect(harness.ports[1]?.sent).toEqual(["second"]);
    // The retry succeeded: nothing was lost, so nothing is reported.
    expect(report).not.toHaveBeenCalled();
  });

  it("reports a message it could not deliver on either attempt", () => {
    const harness = fakePortHarness();
    harness.bornDead = true; // every connection comes out dead
    const report = vi.fn();
    const sender = createReconnectingSender(harness.factory, "gossip:content", report);

    expect(() => sender.send("lost")).not.toThrow();

    expect(harness.ports).toHaveLength(2); // one retry, then give up
    expect(report).toHaveBeenCalledTimes(1);
    expect(report.mock.calls[0]?.[0]).toBeInstanceOf(Error);
  });

  it("ignores a late disconnect from a port it has already replaced", () => {
    const harness = fakePortHarness();
    const sender = createReconnectingSender(harness.factory, "gossip:content", vi.fn());

    // First generation: connect, then the worker goes away.
    sender.send("one");
    const first = harness.ports[0];
    if (first === undefined) {
      throw new Error("expected a first port");
    }
    first.drop();
    sender.send("two");
    const current = harness.ports[1];
    if (current === undefined) {
      throw new Error("expected a second port");
    }

    // The old port's disconnect event arrives *again*, after the
    // replacement exists: it must not evict the live connection.
    first.drop();

    sender.send("three");

    expect(harness.ports).toHaveLength(2);
    expect(current.sent).toEqual(["two", "three"]);
  });
});

describe("createUiClient — request/response with ids", () => {
  it("tags requests with increasing ids and resolves the matching response", async () => {
    const harness = fakePortHarness();
    const client = createUiClient(harness.factory);

    const first = client.request({ kind: "lock" });
    const second = client.request({ kind: "wipe" });

    const port = harness.latest(UI_PORT);
    expect(port.sent).toEqual([
      { kind: "lock", id: 1 },
      { kind: "wipe", id: 2 },
    ]);

    // Answer out of order: each response must find its own request.
    port.emit({ id: 2, ok: true });
    port.emit({ id: 1, ok: true });
    await expect(first).resolves.toEqual({ id: 1, ok: true });
    await expect(second).resolves.toEqual({ id: 2, ok: true });
  });

  it("carries ok:false through as data, not as a throw", async () => {
    const harness = fakePortHarness();
    const client = createUiClient(harness.factory);

    const pending = client.request({ kind: "unlock", passphrase: "wrong" });
    harness.latest(UI_PORT).emit({ id: 1, ok: false, error: "gossip: search index is locked" });

    await expect(pending).resolves.toEqual({
      id: 1,
      ok: false,
      error: "gossip: search index is locked",
    });
  });

  it("rejects everything in flight when the port disconnects", async () => {
    const harness = fakePortHarness();
    const client = createUiClient(harness.factory);

    const first = client.request({ kind: "lock" });
    const second = client.request({ kind: "wipe" });
    harness.latest(UI_PORT).drop();

    await expect(first).rejects.toThrow(/port closed before answering/);
    await expect(second).rejects.toThrow(/port closed before answering/);
  });

  it("rejects the named request when a response is malformed", async () => {
    const harness = fakePortHarness();
    const client = createUiClient(harness.factory);

    const pending = client.request({ kind: "search", query: "x", now: 1, autoExpireDays: null });
    // Has our id, fails validation: the request fails with the
    // parse error rather than hanging forever.
    harness.latest(UI_PORT).emit({ id: 1, ok: "maybe" });

    await expect(pending).rejects.toBeInstanceOf(ParseError);
  });

  it("sends an unattributable malformed response to the report sink", () => {
    const harness = fakePortHarness();
    const report = vi.fn();
    const client = createUiClient(harness.factory, { report });

    // Connect (the client opens its port on the first request), then
    // deliver garbage: no id at all, so there is no request this
    // could be an answer to — it goes to the sink, and the pending
    // request keeps waiting for its own response.
    const pending = client.request({ kind: "lock" });
    void pending.catch(() => undefined);
    harness.latest(UI_PORT).emit("garbage");

    expect(report).toHaveBeenCalledTimes(1);
    expect(report.mock.calls[0]?.[0]).toBeInstanceOf(ParseError);
  });

  it("drops a response for an id it is not waiting on", async () => {
    const harness = fakePortHarness();
    const client = createUiClient(harness.factory);

    let settled = false;
    const pending = client.request({ kind: "lock" });
    void pending.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );

    harness.latest(UI_PORT).emit({ id: 99, ok: true });
    await Promise.resolve();
    expect(settled).toBe(false);

    harness.latest(UI_PORT).emit({ id: 1, ok: true });
    await expect(pending).resolves.toEqual({ id: 1, ok: true });
  });

  it("rejects a request whose port cannot be opened", async () => {
    const client = createUiClient(() => {
      throw new Error("gossip: runtime is not available");
    });

    await expect(client.request({ kind: "lock" })).rejects.toThrow(
      /runtime is not available/,
    );
  });

  it("opens a fresh port for the next request after a disconnect", async () => {
    const harness = fakePortHarness();
    const client = createUiClient(harness.factory);

    const doomed = client.request({ kind: "lock" });
    harness.latest(UI_PORT).drop();
    await expect(doomed).rejects.toThrow();

    const after = client.request({ kind: "lock" });
    expect(harness.ports).toHaveLength(2);
    harness.ports[1]?.emit({ id: 2, ok: true });
    await expect(after).resolves.toEqual({ id: 2, ok: true });
  });
});
