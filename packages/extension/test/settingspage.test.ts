/**
 * The settings page (SPEC.md §5; issue #8), driven through jsdom
 * exactly as a user would: clicks, selects, checkboxes, typing.
 *
 * What is asserted hardest:
 *
 * - **Format first**: each Cryptography group exists only when its
 *   format is selected, and the registry's own labels carry the
 *   gpg caveats (labelled, not hidden).
 * - **Weakening is under Advanced** and opens itself once it
 *   actually differs from the default — a changed weakening setting
 *   is never folded out of sight.
 * - **Issue #11's UI**: the retired-keys mode says plainly what it
 *   is, the burn timer refuses below the grace period with the
 *   control reverting, and no preset can turn burning on.
 * - **The page never emits a profile that does not validate**: every
 *   change handed to `onChange` is re-validated here independently.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_SETTINGS,
  PARANOID_SETTINGS,
  exportSettings,
  presetOf,
  validateSettings,
  type GossipSettings,
} from "../src/settings/model";
import {
  SETTINGS_CATEGORIES,
  renderSettingsPage,
  type SettingsPageHandle,
} from "../src/settings/page";

interface Harness {
  readonly container: HTMLElement;
  readonly changes: readonly GossipSettings[];
  readonly handle: SettingsPageHandle;
  q(selector: string): HTMLElement;
  qa(selector: string): readonly HTMLElement[];
  setSelect(selector: string, value: string): void;
  setCheck(selector: string, checked: boolean): void;
  setType(selector: string, value: string): void;
  typeText(selector: string, value: string): void;
  click(selector: string): void;
}

interface MountExtras {
  /** The page's injected manual-wipe handler (§5; issue #9). */
  readonly wipeIndex?: () => Promise<void>;
}

function mount(
  settings: GossipSettings = DEFAULT_SETTINGS,
  extras: MountExtras = {},
): Harness {
  const dom = new JSDOM(
    "<!doctype html><html><body><div id='page'></div></body></html>",
  );
  const container = dom.window.document.getElementById("page");
  if (container === null) throw new Error("harness: no #page element");
  const changes: GossipSettings[] = [];
  const handle = renderSettingsPage({
    container,
    settings,
    onChange: (next) => changes.push(next),
    // `exactOptionalPropertyTypes`: absent must stay absent.
    ...(extras.wipeIndex !== undefined ? { wipeIndex: extras.wipeIndex } : {}),
  });
  const fire = (element: Element, type: string): void => {
    element.dispatchEvent(new dom.window.Event(type, { bubbles: true }));
  };
  return {
    container,
    changes,
    handle,
    q: (selector) => {
      const found = container.querySelector<HTMLElement>(selector);
      if (found === null) throw new Error(`no element for ${selector}`);
      return found;
    },
    qa: (selector) => Array.from(container.querySelectorAll<HTMLElement>(selector)),
    setSelect: (selector, value) => {
      const select = container.querySelector<HTMLSelectElement>(selector);
      if (select === null) throw new Error(`no select for ${selector}`);
      select.value = value;
      fire(select, "change");
    },
    setCheck: (selector, checked) => {
      const input = container.querySelector<HTMLInputElement>(selector);
      if (input === null) throw new Error(`no checkbox for ${selector}`);
      input.checked = checked;
      fire(input, "change");
    },
    setType: (selector, value) => {
      const input = container.querySelector<HTMLInputElement>(selector);
      if (input === null) throw new Error(`no input for ${selector}`);
      input.value = value;
      fire(input, "change");
    },
    typeText: (selector, value) => {
      const input = container.querySelector<HTMLInputElement>(selector);
      if (input === null) throw new Error(`no input for ${selector}`);
      input.value = value;
      fire(input, "input");
    },
    click: (selector) => {
      const button = container.querySelector<HTMLButtonElement>(selector);
      if (button === null) throw new Error(`no button for ${selector}`);
      button.click();
    },
  };
}

describe("the page's shape (§5)", () => {
  it("renders all eleven categories, in the spec table's order", () => {
    const page = mount();
    const ids = page
      .qa("[data-gossip-category]")
      .map((section) => section.getAttribute("data-gossip-category"));
    expect(ids).toEqual(SETTINGS_CATEGORIES.map((category) => category.id));
    expect(ids).toEqual([
      "cryptography",
      "keys",
      "retired",
      "contacts",
      "reading",
      "composing",
      "rendering",
      "lock",
      "search",
      "appearance",
      "privacy",
    ]);
    const headings = page.qa("[data-gossip-category] h2").map((h2) => h2.textContent);
    expect(headings).toContain("Retired keys");
    expect(headings).toContain("Search index");
    page.handle.dispose();
  });

  it("shows Balanced pressed on a default profile, Custom as a disabled classification", () => {
    const page = mount();
    expect(page.q('[data-gossip-preset="balanced"]').getAttribute("aria-pressed")).toBe(
      "true",
    );
    expect(page.q('[data-gossip-preset="paranoid"]').getAttribute("aria-pressed")).toBe(
      "false",
    );
    expect(page.q('[data-gossip-preset="custom"]')).toHaveProperty("disabled", true);
    page.handle.dispose();
  });

  it("renders the three fixed statements — facts, not knobs (§5)", () => {
    const page = mount();
    const fixed = page.qa("[data-gossip-fixed]").map((node) => node.textContent);
    expect(fixed).toEqual([
      "Remote content: never loaded (fixed).",
      "Lock on browser close: always (fixed).",
      "Language: English — the only bundled locale (fixed).",
    ]);
    page.handle.dispose();
  });
});

describe("presets (§5)", () => {
  it("applying Paranoid emits Paranoid and moves the indicator", () => {
    const page = mount();
    page.click('[data-gossip-preset="paranoid"]');
    expect(page.changes).toEqual([PARANOID_SETTINGS]);
    expect(page.q('[data-gossip-preset="paranoid"]').getAttribute("aria-pressed")).toBe(
      "true",
    );
    expect(page.q('[data-gossip-preset="balanced"]').getAttribute("aria-pressed")).toBe(
      "false",
    );
    page.handle.dispose();
  });

  it("Custom cannot be applied — it is what the values say", () => {
    const page = mount();
    page.click('[data-gossip-preset="custom"]');
    expect(page.changes).toEqual([]);
    page.handle.dispose();
  });

  it("one changed value turns the indicator to Custom, structurally", () => {
    const page = mount();
    page.setCheck('[data-gossip-setting="compose.blockUnpinned"]', false);
    expect(page.changes).toHaveLength(1);
    expect(presetOf(page.changes[0]!)).toBe("custom");
    expect(page.q('[data-gossip-preset="custom"]').getAttribute("aria-pressed")).toBe(
      "true",
    );
    page.handle.dispose();
  });

  it("every emitted profile validates independently of the page", () => {
    const page = mount();
    page.setCheck('[data-gossip-setting="rotation.expiryReminder"]', false);
    page.setSelect('[data-gossip-setting="reading"]', "never");
    page.setSelect('[data-gossip-setting="format"]', "gossip");
    for (const change of page.changes) {
      expect(() => validateSettings(change)).not.toThrow();
    }
    expect(page.changes).toHaveLength(3);
    page.handle.dispose();
  });
});

describe("search (§5: a searchable settings page)", () => {
  it("narrows to the categories that match and back again", () => {
    const page = mount();
    page.typeText("[data-gossip-search]", "rotation");

    const visible = () =>
      page
        .qa("[data-gossip-category]")
        .filter((section) => !section.hasAttribute("hidden"))
        .map((section) => section.getAttribute("data-gossip-category"));
    // Keys — and contacts, whose "accept rotations signed by my
    // pinned key" row *is* a rotation setting: the search narrows to
    // what genuinely matches, across categories.
    expect(visible()).toEqual(["keys", "contacts"]);
    expect(visible()).not.toContain("privacy");
    // The rotation interval row itself is not hidden inside it.
    expect(
      page.q('[data-gossip-entry="rotation.interval"]').hasAttribute("hidden"),
    ).toBe(false);

    // Clearing restores everything.
    page.typeText("[data-gossip-search]", "");
    expect(visible()).toHaveLength(11);
    page.handle.dispose();
  });

  it("matches entry labels, not just category names", () => {
    const page = mount();
    page.typeText("[data-gossip-search]", "cipher");
    const visible = page
      .qa("[data-gossip-category]")
      .filter((section) => !section.hasAttribute("hidden"))
      .map((section) => section.getAttribute("data-gossip-category"));
    expect(visible).toEqual(["cryptography"]);
    expect(page.q('[data-gossip-entry="openpgp.cipher"]').hasAttribute("hidden")).toBe(
      false,
    );
    page.handle.dispose();
  });

  it("keeps the caret where the user was typing", () => {
    const page = mount();
    const search = page.q("[data-gossip-search]") as HTMLInputElement;
    search.focus();
    page.typeText("[data-gossip-search]", "lock");
    const active = search.ownerDocument.activeElement as HTMLInputElement | null;
    expect(active?.getAttribute("data-gossip-search")).not.toBeNull();
    page.handle.dispose();
  });
});

describe("Cryptography is format-first (§5)", () => {
  it("offers the format before the algorithms, groups only for the chosen one", () => {
    const page = mount();
    const section = page.q('[data-gossip-category="cryptography"]');
    const children = Array.from(section.children);
    // h2, then the format row, then the groups.
    expect(children[1]?.getAttribute("data-gossip-entry")).toBe("format");
    expect(page.q('[data-gossip-group="openpgp"]').hasAttribute("hidden")).toBe(false);
    expect(page.q('[data-gossip-group="envelope"]').hasAttribute("hidden")).toBe(true);

    page.setSelect('[data-gossip-setting="format"]', "gossip");
    expect(page.q('[data-gossip-group="openpgp"]').hasAttribute("hidden")).toBe(true);
    expect(page.q('[data-gossip-group="envelope"]').hasAttribute("hidden")).toBe(false);
    page.handle.dispose();
  });

  it("shows the envelope suite's own components as its properties (§2)", () => {
    const page = mount(PARANOID_SETTINGS);
    const hint = page.q("[data-gossip-suite-hint]").textContent ?? "";
    expect(hint).toContain("ML-KEM-1024 + X25519");
    expect(hint).toContain("ML-DSA-87");
    expect(hint).toContain("HKDF-SHA-512");
    expect(hint).toContain("padding 4 KiB");
    page.handle.dispose();
  });

  it("labels non-interoperable key types with the gpg caveat, in the option itself", () => {
    const page = mount();
    const options = Array.from(
      page.q('[data-gossip-setting="openpgp.keyType"]').querySelectorAll("option"),
    );
    const legacy = options.find((option) => option.getAttribute("value") === "curve25519Legacy");
    const modern = options.find((option) => option.getAttribute("value") === "curve25519");
    const rsa = options.find((option) => option.getAttribute("value") === "rsa2048");
    expect(legacy?.textContent).toBe("Ed25519 + Curve25519 (gpg-compatible)");
    expect(modern?.textContent).toContain("not readable by gpg 2.4");
    expect(rsa?.textContent).not.toContain("not readable");
    page.handle.dispose();
  });

  it("labels AEAD with its caveat and only offers the AEAD algorithm when it is on", () => {
    const page = mount();
    const caveat = page.q("[data-gossip-aead-caveat]").textContent ?? "";
    expect(caveat).toContain("gpg 2.4 cannot read AEAD messages");
    // Off by default: the algorithm row does not exist at all.
    expect(page.container.querySelector('[data-gossip-entry="openpgp.aeadAlgorithm"]')).toBeNull();

    page.setCheck('[data-gossip-setting="openpgp.aead"]', true);
    expect(
      page.container
        .querySelector('[data-gossip-entry="openpgp.aeadAlgorithm"]')
        ?.hasAttribute("hidden"),
    ).toBe(false);
    expect(page.changes[0]?.openpgp.aead).toBe(true);
    page.handle.dispose();
  });

  it("offers only the registry's ciphers, hashes, and suites", () => {
    const page = mount();
    const values = (path: string) =>
      Array.from(page.q(`[data-gossip-setting="${path}"]`).querySelectorAll("option")).map(
        (option) => option.getAttribute("value"),
      );
    expect(values("openpgp.cipher")).toContain("aes256");
    expect(values("openpgp.cipher")).not.toContain("rot13");
    expect(values("openpgp.hash")).toContain("sha512");
    expect(values("envelope.suite")).toEqual([
      "gossip-default",
      "gossip-paranoid",
      "gossip-aes",
      "gossip-aes-siv",
      "gossip-sha3",
      "gossip-nopad",
    ]);
    page.handle.dispose();
  });
});

describe("weakening settings live under Advanced, with a warning (§5)", () => {
  it("holds the four compose toggles, closed while they match the default", () => {
    const page = mount();
    const details = page.q('[data-gossip-advanced="composing"]');
    expect(details.hasAttribute("open")).toBe(false);
    expect(details.querySelector("[data-gossip-advanced-warning]")?.textContent).toContain(
      "weaken Gossip's defaults",
    );
    const inside = Array.from(details.querySelectorAll("[data-gossip-entry]")).map((entry) =>
      entry.getAttribute("data-gossip-entry"),
    );
    expect(inside).toEqual([
      "compose.encryptSubject",
      "compose.signature",
      "compose.encryptByDefault",
      "compose.blockUnpinned",
    ]);
    // And not anywhere else in the category.
    const section = page.q('[data-gossip-category="composing"]');
    expect(section.querySelectorAll(":scope > [data-gossip-entry]")).toHaveLength(0);
    page.handle.dispose();
  });

  it("holds classical fallback and debug logging — and not their neighbours", () => {
    const page = mount();
    const contactsAdvanced = page.q('[data-gossip-advanced="contacts"]');
    expect(
      contactsAdvanced.querySelector('[data-gossip-entry="contacts.classicalFallback"]'),
    ).not.toBeNull();
    const section = page.q('[data-gossip-category="contacts"]');
    expect(
      section.querySelector(':scope > [data-gossip-entry="contacts.warnOnUnverified"]'),
    ).not.toBeNull();
    const privacyAdvanced = page.q('[data-gossip-advanced="privacy"]');
    expect(
      privacyAdvanced.querySelector('[data-gossip-entry="privacy.logging"]'),
    ).not.toBeNull();
    page.handle.dispose();
  });

  it("opens itself once a weakening value actually differs from the default", () => {
    const page = mount();
    page.setCheck('[data-gossip-setting="compose.blockUnpinned"]', false);
    const details = page.q('[data-gossip-advanced="composing"]');
    expect(details.hasAttribute("open")).toBe(true);
    expect(page.changes[0]?.compose.blockUnpinned).toBe(false);
    page.handle.dispose();
  });
});

describe("Retired keys say what they are, and burn only on purpose (§11, issue #11)", () => {
  it("says kept by default, plainly", () => {
    const page = mount();
    expect(page.q("[data-gossip-retired-status]").textContent).toBe(
      "Retired keys: kept (default)",
    );
    expect(page.q('[data-gossip-group="auto-burn"]').hasAttribute("hidden")).toBe(true);
    page.handle.dispose();
  });

  it("switching to auto-burn is an explicit act that emits a timer", () => {
    const page = mount();
    page.setSelect('[data-gossip-setting="retired.mode"]', "autoBurn");
    expect(page.changes[0]?.retired).toEqual({ mode: "autoBurn", afterDays: 30 });
    expect(page.q("[data-gossip-retired-status]").textContent).toBe(
      "Retired keys: auto-burn after 30 days",
    );
    const timer = page.q('[data-gossip-setting="retired.afterDays"]') as HTMLInputElement;
    expect(timer.value).toBe("30");
    expect(timer.getAttribute("min")).toBe("14");
    page.handle.dispose();
  });

  it("refuses a timer below the grace period — status tells, control reverts", () => {
    const page = mount();
    page.setSelect('[data-gossip-setting="retired.mode"]', "autoBurn");
    page.setType('[data-gossip-setting="retired.afterDays"]', "60");
    expect(page.changes[1]?.retired).toEqual({ mode: "autoBurn", afterDays: 60 });

    page.setType('[data-gossip-setting="retired.afterDays"]', "5");
    expect(page.changes).toHaveLength(2); // the refusal emitted nothing
    const status = page.q("[data-gossip-status]").textContent ?? "";
    expect(status).toContain("Refused");
    expect(status).toContain("14");
    const timer = page.q('[data-gossip-setting="retired.afterDays"]') as HTMLInputElement;
    expect(timer.value).toBe("60"); // reverted to the last good value
    page.handle.dispose();
  });

  it("switching back to keep emits keep — and drops the timer", () => {
    const page = mount();
    page.setSelect('[data-gossip-setting="retired.mode"]', "autoBurn");
    page.setSelect('[data-gossip-setting="retired.mode"]', "keep");
    expect(page.changes[1]?.retired).toEqual({ mode: "keep" });
    expect(page.q("[data-gossip-retired-status]").textContent).toBe(
      "Retired keys: kept (default)",
    );
    page.handle.dispose();
  });

  it("no preset turns burning on — Paranoid keeps retired keys", () => {
    const page = mount();
    page.click('[data-gossip-preset="paranoid"]');
    expect(page.changes[0]?.retired).toEqual({ mode: "keep" });
    page.handle.dispose();
  });
});

describe("the index/burn conflict warning (#11, §5)", () => {
  it("appears only when both a full-body index and auto-burn are configured", () => {
    const page = mount();
    const warning = () => page.container.querySelector("[data-gossip-burn-index-warning]");

    expect(warning()).toBeNull(); // keep + off
    page.setSelect('[data-gossip-setting="search.index"]', "full");
    expect(warning()).toBeNull(); // keep + full
    page.setSelect('[data-gossip-setting="retired.mode"]', "autoBurn");
    expect(warning()).not.toBeNull(); // burning + full
    expect(warning()?.textContent).toContain("does not make already-indexed mail unreadable");
    page.setSelect('[data-gossip-setting="search.index"]', "off");
    expect(warning()).toBeNull(); // burning + off
    page.handle.dispose();
  });
});

describe("lock speaks the user's units (§5)", () => {
  it("takes minutes and emits milliseconds", () => {
    const page = mount();
    page.setType('[data-gossip-setting="lock.idleTimeoutMs"]', "5");
    expect(page.changes[0]?.lock.idleTimeoutMs).toBe(5 * 60_000);
    page.handle.dispose();
  });
});

describe("export / import (§5)", () => {
  it("exports the current profile as the versioned document", () => {
    const page = mount(PARANOID_SETTINGS);
    page.click('[data-gossip-action="export"]');
    const area = page.q("[data-gossip-export]") as HTMLTextAreaElement;
    const document = JSON.parse(area.value) as { v: number; settings: object };
    expect(document.v).toBe(1);
    expect(document.settings).toEqual(PARANOID_SETTINGS);
    expect(page.q("[data-gossip-status]").textContent).toContain("exported");
    page.handle.dispose();
  });

  it("imports a pasted export and emits it", () => {
    const page = mount();
    page.typeText("[data-gossip-import]", exportSettings(PARANOID_SETTINGS));
    page.click('[data-gossip-action="import"]');
    expect(page.changes).toEqual([PARANOID_SETTINGS]);
    expect(page.q("[data-gossip-status]").textContent).toContain("imported");
    page.handle.dispose();
  });

  it("refuses a file this build cannot read as input (ParseError, no change)", () => {
    const page = mount();
    page.typeText("[data-gossip-import]", "{not json");
    page.click('[data-gossip-action="import"]');
    expect(page.changes).toEqual([]);
    const status = page.q("[data-gossip-status]").textContent ?? "";
    // The "wrong file" answer — a different sentence from the
    // "wrong settings" answer pinned just below.
    expect(status).toContain("Not a Gossip settings export");
    page.handle.dispose();
  });

  it("refuses values it must not act on as configuration (CryptoError, no change)", () => {
    const page = mount();
    page.typeText(
      "[data-gossip-import]",
      JSON.stringify({ v: 1, settings: { ...DEFAULT_SETTINGS, reading: "always" } }),
    );
    page.click('[data-gossip-action="import"]');
    expect(page.changes).toEqual([]);
    expect(page.q("[data-gossip-status]").textContent).toContain("Refused");
    page.handle.dispose();
  });

  it("demands a pasted export before importing", () => {
    const page = mount();
    page.click('[data-gossip-action="import"]');
    expect(page.changes).toEqual([]);
    expect(page.q("[data-gossip-status]").textContent).toContain("Paste a settings export");
    page.handle.dispose();
  });
});

describe("dispose", () => {
  it("removes the listeners and clears the page", () => {
    const page = mount();
    page.handle.dispose();
    expect(page.container.children).toHaveLength(0);
    // A stale event after dispose reaches nothing: no listener, no
    // change, no throw.
    const orphan = page.container.ownerDocument.createElement("button");
    orphan.setAttribute("data-gossip-preset", "paranoid");
    page.container.appendChild(orphan);
    orphan.click();
    expect(page.changes).toEqual([]);
    page.handle.dispose();
  });
});

describe("the manual wipe control (§5, §8; issue #9 deliverables 3 and 5)", () => {
  /** Let an awaited wipe (or its refusal) finish. */
  const flush = async (): Promise<void> => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  };

  it("is not offered at all when no handler is wired", () => {
    // A control that cannot act is worse than no control: without an
    // injected callback the page renders nothing to click.
    const page = mount();
    expect(page.qa("[data-gossip-wipe-index]")).toHaveLength(0);
    expect(page.qa('[data-gossip-action="wipe-index"]')).toHaveLength(0);
  });

  it("lives in the Search category whenever it is wired", () => {
    const page = mount(DEFAULT_SETTINGS, { wipeIndex: async () => {} });
    const search = page.q('[data-gossip-category="search"]');
    const button = search.querySelector('[data-gossip-action="wipe-index"]');
    expect(button).not.toBeNull();
    expect(button?.textContent).toBe("Wipe search index");
    // Default settings keep retired keys, so the retired category
    // has no burn conflict to offer the control beside.
    const retired = page.q('[data-gossip-category="retired"]');
    expect(retired.querySelector('[data-gossip-action="wipe-index"]')).toBeNull();
  });

  it("sits beside the burn controls once auto-burn is armed", () => {
    const page = mount(
      { ...DEFAULT_SETTINGS, retired: { mode: "autoBurn", afterDays: 30 } },
      { wipeIndex: async () => {} },
    );
    const retired = page.q('[data-gossip-category="retired"]');
    expect(retired.querySelector('[data-gossip-action="wipe-index"]')).not.toBeNull();
    // The same control is in Search too — entries written before the
    // mode changed still need wiping.
    const search = page.q('[data-gossip-category="search"]');
    expect(search.querySelector('[data-gossip-action="wipe-index"]')).not.toBeNull();
  });

  it("runs one wipe, says so while it runs, and reports the outcome", async () => {
    let calls = 0;
    const page = mount(DEFAULT_SETTINGS, {
      wipeIndex: async () => {
        calls += 1;
      },
    });
    page.click('[data-gossip-action="wipe-index"]');
    // In flight: disabled (a real browser will not even dispatch a
    // second click) and the status line says the wipe is running —
    // a wipe that looks idle invites a second one.
    expect(
      page.q('[data-gossip-action="wipe-index"]').hasAttribute("disabled"),
    ).toBe(true);
    expect(page.q("[data-gossip-status]").textContent).toBe(
      "Wiping the search index…",
    );
    await flush();
    expect(calls).toBe(1);
    expect(page.q("[data-gossip-status]").textContent).toBe(
      "Search index wiped.",
    );
    expect(
      page.q('[data-gossip-action="wipe-index"]').hasAttribute("disabled"),
    ).toBe(false);
  });

  it("a second wipe never starts while one is running", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let calls = 0;
    const page = mount(DEFAULT_SETTINGS, {
      wipeIndex: async () => {
        calls += 1;
        await gate;
      },
    });
    page.click('[data-gossip-action="wipe-index"]');
    page.click('[data-gossip-action="wipe-index"]');
    page.click('[data-gossip-action="wipe-index"]');
    // Whether the disabled attribute swallowed the later clicks or the
    // in-flight guard did, exactly one wipe runs.
    expect(calls).toBe(1);
    release();
    await flush();
    expect(page.q("[data-gossip-status]").textContent).toBe(
      "Search index wiped.",
    );
    expect(calls).toBe(1);
  });

  it("reports a refusal and never claims the wipe happened", async () => {
    const page = mount(DEFAULT_SETTINGS, {
      wipeIndex: async () => {
        throw new Error("gossip: search index is locked");
      },
    });
    page.click('[data-gossip-action="wipe-index"]');
    await flush();
    const status = page.q("[data-gossip-status]").textContent ?? "";
    expect(status).toContain("Index not wiped");
    expect(status).toContain("locked");
    // The control comes back — a failed wipe must not wedge the page.
    expect(
      page.q('[data-gossip-action="wipe-index"]').hasAttribute("disabled"),
    ).toBe(false);
  });
});
