/**
 * The compose overlay (SPEC.md §7.6, issue #7).
 *
 * The properties under test are the deliverables made mechanical:
 *
 * - **No plaintext in Gmail's drafts**: Gmail's native body and
 *   subject are locked at mount, plaintext is typed only into
 *   overlay-owned inputs, and after send the *only* thing in Gmail's
 *   fields is ciphertext — asserted by decrypting the field's
 *   contents back to what was typed (real `sealCompose`, real keys,
 *   not a marker string).
 * - **Fail-closed send**: an unpinned recipient, unreadable settings,
 *   an unreadable chip, a signature conflict, or an encryptor
 *   failure each block with a reason — and in every case the
 *   encryptor, Gmail's fields, and the Gmail send are untouched,
 *   checked by counter, not by hope.
 * - **The decision is rendered, not re-invented**: format, algorithm
 *   picks, the classical-only badge, the downgrade notice, and the
 *   unverified warning all come out of `composeDecision`'s answer.
 *
 * The Gmail send and the encryptor are injected; the encryptor here
 * is the real one (`sealCompose` through `encodeComposePayload`), so
 * chips → decision → ciphertext → decryptable field is one
 * uninterrupted run of production code.
 */

import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";

import {
  CryptoError,
  DEFAULT_COMPOSE_SETTINGS,
  DEFAULT_CONTACT_SETTINGS,
  ParseError,
  decodeComposePayload,
  encodeComposePayload,
  generateIdentity,
  generateKemKeyPair,
  openCompose,
  sealCompose,
  type ComposeSettings,
  type Contact,
} from "@gossip/core";
import {
  decrypt as decryptPgpMessage,
  generateIdentityKey,
  readPrivate,
  readPublic,
} from "@gossip/openpgp";

import { createComposeEncryptor } from "../src/gmail/composeencrypt";
import {
  createComposeOverlay,
  type ComposeOverlay,
  type ComposeOverlayOptions,
  type ComposeResolve,
  type EncryptCompose,
  type EncryptComposeRequest,
} from "../src/gmail/overlay";
import { GMAIL_SELECTORS } from "../src/gmail/selectors";

const FIXTURES = import.meta.glob("./fixtures/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FIXTURE_PATH = "./fixtures/gmail-conversation.html";

const SENDER = generateIdentity("ml-dsa-65", new Uint8Array(32).fill(0x21));
const KEM_CAROL = generateKemKeyPair(1);
const KEM_ME = generateKemKeyPair(1);

const KEYS = new Map<string, Uint8Array>([
  ["carol@example.com", KEM_CAROL.publicKey],
  ["me@example.com", KEM_ME.publicKey],
]);

const PGP_ARMOR =
  "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\naGVsbG8s\n-----END PGP PUBLIC KEY BLOCK-----\n";

const PICKS = {
  gossip: "ML-KEM-768 · ML-DSA-65 · AES-256-GCM",
  openpgp: "OpenPGP defaults (AES-256, Ed25519)",
} as const;

const PLAIN_SUBJECT = "Budget numbers — internal only";
const PLAIN_BODY = "The Q4 forecast says 12%. Do not forward this.";

function pinnedContact(address: string): Contact {
  return {
    address,
    bundle: {
      identityAlgorithm: "ml-dsa-65",
      identityPublicKey: SENDER.publicKey,
      kemId: 1,
      kemPublicKey: KEYS.get(address) ?? new Uint8Array(32).fill(7),
    },
    pgpPublicKey: null,
    verified: true,
    source: "invite",
  };
}

function pgpOnlyContact(address: string): Contact {
  return {
    address,
    bundle: null,
    pgpPublicKey: PGP_ARMOR,
    verified: false,
    source: "pgp",
  };
}

/** Everyone pinned and verified — the all-post-quantum group. */
const pinnedResolve = (address: string): ComposeResolve => ({
  contact: pinnedContact(address),
});

/** Carol is PGP-only and unverified; self stays pinned (§4.6, §7.3). */
const carolPgpResolve = (address: string): ComposeResolve =>
  address === "carol@example.com"
    ? { contact: pgpOnlyContact(address) }
    : { contact: pinnedContact(address) };

/** The real encryptor: chips → decision → `sealCompose` (§7.6). */
function realSeal(): EncryptCompose {
  return (request: EncryptComposeRequest) => {
    const publicKeys: Uint8Array[] = [];
    for (const row of request.decision.recipients) {
      const key = KEYS.get(row.address);
      if (key === undefined) {
        throw new CryptoError(`gossip: no key material for ${row.address}`);
      }
      publicKeys.push(key);
    }
    const encoded = encodeComposePayload(
      { subject: request.payloadSubject, body: request.body },
      request.payloadSubject !== null,
    );
    return sealCompose({
      decision: request.decision,
      payload: encoded.bytes,
      kemPublicKeys: publicKeys,
      signingSecretKey: SENDER.secretKey,
    });
  };
}

interface Harness {
  readonly document: Document;
  readonly dialog: Element;
  readonly overlay: ComposeOverlay;
  readonly calls: {
    encrypt: EncryptComposeRequest[];
    gmailSend: number;
    fieldsAtSend: readonly { body: string; subject: string }[];
  };
  typeMessage(subject: string, body: string): void;
  nativeBody(): Element;
  nativeSubject(): HTMLInputElement;
  statusRegion(): Element;
  setting(key: "encryptSubject" | "signature" | "blockUnpinned"): HTMLInputElement;
}

function harness(overrides: Partial<ComposeOverlayOptions> = {}): Harness {
  const html = FIXTURES[FIXTURE_PATH];
  if (typeof html !== "string") {
    throw new Error(`fixture ${FIXTURE_PATH} is missing`);
  }
  const document = new JSDOM(html).window.document;
  const dialog = document.querySelector(GMAIL_SELECTORS.composeRoot);
  if (dialog === null) {
    throw new Error("fixture lost its compose dialog");
  }
  const calls = {
    encrypt: [] as EncryptComposeRequest[],
    gmailSend: 0,
    fieldsAtSend: [] as { body: string; subject: string }[],
  };
  const nativeBody = (): Element => {
    const body = dialog.querySelector(GMAIL_SELECTORS.composeBody);
    if (body === null) {
      throw new Error("native body missing");
    }
    return body;
  };
  const nativeSubject = (): HTMLInputElement => {
    const subject = dialog.querySelector<HTMLInputElement>(
      GMAIL_SELECTORS.composeSubject,
    );
    if (subject === null) {
      throw new Error("native subject missing");
    }
    return subject;
  };

  const baseEncrypt = overrides.encrypt ?? realSeal();
  const overlay = createComposeOverlay({
    dialog,
    settings: { ...DEFAULT_COMPOSE_SETTINGS },
    contactSettings: { ...DEFAULT_CONTACT_SETTINGS },
    self: { address: "me@example.com", contact: pinnedContact("me@example.com") },
    resolve: pinnedResolve,
    gmailSend: () => {
      calls.gmailSend += 1;
      // Captured at the moment Gmail would hand the window off: the
      // fields must already hold ciphertext, never plaintext.
      calls.fieldsAtSend.push({
        body: nativeBody().textContent ?? "",
        subject: nativeSubject().value,
      });
    },
    picks: PICKS,
    ...overrides,
    encrypt: (request) => {
      calls.encrypt.push(request);
      return baseEncrypt(request);
    },
  });

  return {
    document,
    dialog,
    overlay,
    calls,
    typeMessage(subject, body) {
      const subjectInput = overlay.root.querySelector<HTMLInputElement>(
        "[data-gossip-subject]",
      );
      const bodyInput = overlay.root.querySelector<HTMLTextAreaElement>(
        "[data-gossip-body]",
      );
      if (subjectInput === null || bodyInput === null) {
        throw new Error("overlay inputs missing");
      }
      subjectInput.value = subject;
      bodyInput.value = body;
    },
    nativeBody,
    nativeSubject,
    statusRegion: () => {
      const region = overlay.root.querySelector("[data-gossip-status]");
      if (region === null) {
        throw new Error("status region missing");
      }
      return region;
    },
    setting(key) {
      const input = overlay.root.querySelector<HTMLInputElement>(
        `[data-gossip-setting="${key}"]`,
      );
      if (input === null) {
        throw new Error(`setting ${key} missing`);
      }
      return input;
    },
  };
}

describe("the overlay owns the plaintext — Gmail's fields do not", () => {
  it("locks Gmail's native fields and inserts itself before the body", () => {
    const h = harness();
    // Locked: plaintext cannot be typed into anything Gmail would
    // autosave as a draft (§7.6).
    expect(h.nativeBody().getAttribute("contenteditable")).toBe("false");
    expect(h.nativeSubject().readOnly).toBe(true);
    // Empty: nothing has been written to Gmail yet.
    expect(h.nativeBody().textContent ?? "").toBe("");
    expect(h.nativeSubject().value).toBe("");
    // Inserted adjacent to the body it replaces as the text surface.
    const root = h.overlay.root;
    expect(root.isConnected).toBe(true);
    expect(root.nextElementSibling).toBe(h.nativeBody());
    expect(
      root.querySelector("[data-gossip-subject]") !== null &&
        root.querySelector("[data-gossip-body]") !== null &&
        root.querySelector("[data-gossip-send]") !== null,
    ).toBe(true);
    // Mounting rendered a decision (both chips pinned → a format).
    expect(h.statusRegion().querySelector("[data-gossip-format]")).not.toBeNull();
  });

  it("reads committed recipients from chips inside the dialog only", () => {
    const h = harness();
    const rows = [...h.statusRegion().querySelectorAll("[data-gossip-row]")].map(
      (row) => row.textContent ?? "",
    );
    expect(rows.join("\n")).toContain("carol@example.com");
    expect(rows.join("\n")).toContain("me@example.com");
    // The conversation's senders live outside the dialog and must
    // never become compose recipients — scoping is the contract.
    expect(rows.join("\n")).not.toContain("alice@example.com");
    expect(rows.join("\n")).not.toContain("bob@example.com");
  });

  it("sends ciphertext: real seal through chips → decision → Gmail field", async () => {
    const h = harness();
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);

    const outcome = await h.overlay.send();
    expect(outcome.kind).toBe("sent");

    // One encryption, with the subject folded in (§7.6 default on).
    expect(h.calls.encrypt).toHaveLength(1);
    expect(h.calls.encrypt[0]?.payloadSubject).toBe(PLAIN_SUBJECT);

    // The wire, read back out: Gmail's body field holds armor that
    // decrypts to exactly what was typed — through the recipient's
    // own key, over the sender's pin (§2.2).
    const fieldText = h.nativeBody().textContent ?? "";
    expect(fieldText).toContain("-----BEGIN");
    const opened = openForTest(fieldText, KEM_CAROL.secretKey);
    expect(opened).toEqual({ subject: PLAIN_SUBJECT, body: PLAIN_BODY });
    // The self-copy opens too (deliverable 4): same ciphertext,
    // second key.
    expect(openForTest(fieldText, KEM_ME.secretKey)).toEqual({
      subject: PLAIN_SUBJECT,
      body: PLAIN_BODY,
    });

    // The subject line stays empty — Gmail never holds it (§7.6).
    expect(h.nativeSubject().value).toBe("");

    // Gmail's send ran only after the fields held ciphertext.
    expect(h.calls.gmailSend).toBe(1);
    expect(h.calls.fieldsAtSend[0]?.body).toContain("-----BEGIN");
    expect(h.calls.fieldsAtSend[0]?.subject).toBe("");

    // Our inputs dropped the plaintext; the rendered UI never saw it
    // (the encryptor's request obviously carries the plaintext — it
    // is the one place besides our inputs it is allowed to be).
    const subjectInput = h.overlay.root.querySelector<HTMLInputElement>(
      "[data-gossip-subject]",
    );
    const bodyInput = h.overlay.root.querySelector<HTMLTextAreaElement>(
      "[data-gossip-body]",
    );
    expect(subjectInput?.value).toBe("");
    expect(bodyInput?.value).toBe("");
    const seen = h.overlay.root.textContent ?? "";
    expect(seen).not.toContain(PLAIN_SUBJECT);
    expect(seen).not.toContain("12%");
  });

  it("keeps the subject out of the payload only when the toggle is off", async () => {
    const h = harness();
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);
    const toggle = h.setting("encryptSubject");
    expect(toggle.checked).toBe(true);
    toggle.click();
    expect(toggle.checked).toBe(false);

    const outcome = await h.overlay.send();
    expect(outcome.kind).toBe("sent");
    // The explicit choice, honored end to end: the line is on the
    // wire in the clear (§7.6 says show it, never hide it)…
    expect(h.nativeSubject().value).toBe(PLAIN_SUBJECT);
    expect(h.calls.encrypt[0]?.payloadSubject).toBeNull();
    // …and the payload proves it — subject absent, body intact.
    const opened = openForTest(h.nativeBody().textContent ?? "", KEM_CAROL.secretKey);
    expect(opened.subject).toBeNull();
    expect(opened.body).toBe(PLAIN_BODY);
    expect(h.calls.fieldsAtSend[0]?.subject).toBe(PLAIN_SUBJECT);
  });

  it("drops the plaintext and restores Gmail's fields on dispose", () => {
    const h = harness();
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);
    h.overlay.dispose();

    expect(h.overlay.root.isConnected).toBe(false);
    expect(h.nativeBody().getAttribute("contenteditable")).toBe("true");
    expect(h.nativeSubject().readOnly).toBe(false);
    // Abandoned compose leaves nothing behind: the typed strings are
    // nowhere in the document.
    expect(h.document.documentElement.textContent).not.toContain(PLAIN_SUBJECT);
    expect(h.document.documentElement.textContent).not.toContain("12%");
  });

  it("wires the Send button to the same sequence", async () => {
    const h = harness();
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);
    const button = h.overlay.root.querySelector<HTMLButtonElement>(
      "[data-gossip-send]",
    );
    button?.click();
    // The handler fires send() without awaiting; one macrotask later
    // the whole (synchronously-encrypting) sequence has run.
    await new Promise((done) => setTimeout(done, 0));
    expect(h.calls.gmailSend).toBe(1);
    expect(h.nativeBody().textContent ?? "").toContain("-----BEGIN");
    expect(h.calls.encrypt).toHaveLength(1);
  });
});

describe("fail-closed send — nothing leaves, nothing is typed for Gmail", () => {
  it("blocks an unpinned recipient before any encryption", async () => {
    const h = harness({ resolve: (address) =>
      address === "carol@example.com" ? { contact: null } : { contact: pinnedContact(address) },
    });
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);

    const error = h.statusRegion().querySelector("[data-gossip-error]");
    expect(error?.textContent).toContain("carol@example.com");
    expect(error?.textContent).toContain("no pinned key");

    const outcome = await h.overlay.send();
    expect(outcome).toMatchObject({ kind: "blocked" });
    // The counters: encryptor untouched, Gmail send untouched, and
    // Gmail's fields still empty — no partial write, ever.
    expect(h.calls.encrypt).toHaveLength(0);
    expect(h.calls.gmailSend).toBe(0);
    expect(h.nativeBody().textContent ?? "").toBe("");
    expect(h.nativeSubject().value).toBe("");
    // The user's text stays in the overlay so they can fix the
    // recipient list — blocked is not the same as discarded.
    const bodyInput = h.overlay.root.querySelector<HTMLTextAreaElement>(
      "[data-gossip-body]",
    );
    expect(bodyInput?.value).toBe(PLAIN_BODY);
  });

  it("turns the block into a warning when the setting is switched off", () => {
    const h = harness({ resolve: (address) =>
      address === "carol@example.com" ? { contact: null } : { contact: pinnedContact(address) },
    });
    expect(h.statusRegion().querySelector("[data-gossip-error]")).not.toBeNull();

    const toggle = h.setting("blockUnpinned");
    toggle.click();
    expect(toggle.checked).toBe(false);

    // Allowed now — but an unpinned recipient is unverified by
    // definition, so the §7.4 warning replaces the wall (§7.6).
    expect(h.statusRegion().querySelector("[data-gossip-error]")).toBeNull();
    expect(h.statusRegion().querySelector("[data-gossip-warn]")).not.toBeNull();
    const row = [...h.statusRegion().querySelectorAll("[data-gossip-row]")].find(
      (line) => (line.textContent ?? "").includes("carol@example.com"),
    );
    expect(row?.textContent).toContain("unverified");
  });

  it("refuses an encrypted message with the signature off, naming the rule", async () => {
    const h = harness();
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);
    const toggle = h.setting("signature");
    toggle.click();

    const error = h.statusRegion().querySelector("[data-gossip-error]");
    expect(error?.textContent).toContain("sign-then-encrypt");

    const outcome = await h.overlay.send();
    expect(outcome).toMatchObject({ kind: "blocked" });
    expect(h.calls.encrypt).toHaveLength(0);
    expect(h.calls.gmailSend).toBe(0);
    expect(h.nativeBody().textContent ?? "").toBe("");
  });

  it("blocks when the encryptor fails and leaves the fields empty", async () => {
    const h = harness({
      encrypt: () => {
        throw new CryptoError("gossip: keystore is locked");
      },
    });
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);

    const outcome = await h.overlay.send();
    expect(outcome).toEqual({ kind: "blocked", detail: "gossip: keystore is locked" });
    expect(h.statusRegion().querySelector("[data-gossip-error]")?.textContent).toContain(
      "keystore is locked",
    );
    expect(h.calls.gmailSend).toBe(0);
    expect(h.nativeBody().textContent ?? "").toBe("");
    expect(h.nativeSubject().value).toBe("");
    // Plaintext kept for a retry — the failure did not discard it.
    const subjectInput = h.overlay.root.querySelector<HTMLInputElement>(
      "[data-gossip-subject]",
    );
    expect(subjectInput?.value).toBe(PLAIN_SUBJECT);
  });

  it("declines when encryption is off — no encryption, no field writes", async () => {
    const h = harness();
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);
    const toggle = h.overlay.root.querySelector<HTMLInputElement>(
      "[data-gossip-encrypt]",
    );
    if (toggle === null) {
      throw new Error("encrypt toggle missing");
    }
    toggle.click();

    expect(
      h.statusRegion().querySelector("[data-gossip-decline]")?.textContent,
    ).toContain("will not send");

    const outcome = await h.overlay.send();
    expect(outcome).toEqual({ kind: "declined" });
    expect(h.calls.encrypt).toHaveLength(0);
    expect(h.calls.gmailSend).toBe(0);
    expect(h.nativeBody().textContent ?? "").toBe("");
    expect(h.nativeSubject().value).toBe("");
  });

  it("shows unreadable settings as the reason, never a permissive default", async () => {
    const garbage = {
      ...DEFAULT_COMPOSE_SETTINGS,
      blockunpinned: false,
    } as unknown as ComposeSettings;
    const h = harness({ settings: garbage });

    // Mount does not throw and does not guess: the §7.2 refusal is
    // the status the user sees, and send stays blocked behind it.
    expect(h.statusRegion().querySelector("[data-gossip-error]")?.textContent).toContain(
      "unknown compose setting",
    );
    const outcome = await h.overlay.send();
    expect(outcome).toMatchObject({ kind: "blocked" });
    expect(h.calls.encrypt).toHaveLength(0);
    expect(h.calls.gmailSend).toBe(0);
  });

  it("blocks a recipient chip with no readable address", async () => {
    const h = harness();
    const chip = h.document.createElement("span");
    chip.setAttribute("data-hovercard-id", "");
    h.dialog.append(chip);
    // Recipients are re-read on demand — the content script wires a
    // MutationObserver in production; tests ask directly.
    h.overlay.refresh();

    expect(
      h.statusRegion().querySelector("[data-gossip-error]")?.textContent,
    ).toContain("no readable address");
    const outcome = await h.overlay.send();
    expect(outcome).toMatchObject({ kind: "blocked" });
    expect(h.calls.encrypt).toHaveLength(0);
    expect(h.calls.gmailSend).toBe(0);
  });

  it("fails loudly when the compose landmarks are gone (canary contract)", () => {
    const bare = new JSDOM('<div role="dialog"></div>').window.document;
    const dialog = bare.querySelector(GMAIL_SELECTORS.composeRoot);
    expect(dialog).not.toBeNull();
    if (dialog === null) {
      return;
    }
    const create = () =>
      createComposeOverlay({
        dialog,
        settings: { ...DEFAULT_COMPOSE_SETTINGS },
        contactSettings: { ...DEFAULT_CONTACT_SETTINGS },
        self: null,
        resolve: () => ({ contact: null }),
        encrypt: () => "",
        gmailSend: () => {},
        picks: PICKS,
      });
    expect(create).toThrow(ParseError);
    // The message names the selector that went missing — that is the
    // whole point of failing here instead of rendering nothing.
    expect(create).toThrow(GMAIL_SELECTORS.composeBody);
  });
});

describe("the overlay renders the decision — format, badges, warnings (§7.6)", () => {
  it("goes OpenPGP with the classical-only badge for a PGP-only contact", () => {
    const h = harness({ resolve: carolPgpResolve });
    const text = h.statusRegion().textContent ?? "";

    // Deliverable 6: a contact with only a PGP key gets OpenPGP
    // format and the permanent capability badge — and nobody's
    // envelope was silently dropped, so no downgrade notice.
    expect(text).toContain("Format: OpenPGP");
    expect(text).toContain(PICKS.openpgp);
    expect(
      h.statusRegion().querySelector("[data-gossip-row]")?.textContent,
    ).toContain("carol@example.com");
    const carolRow = [...h.statusRegion().querySelectorAll("[data-gossip-row]")].find(
      (row) => (row.textContent ?? "").includes("carol@example.com"),
    );
    expect(carolRow?.textContent).toContain("classical");
    expect(carolRow?.textContent).toContain("classical only");
    // Unverified (§7.3): the badge and the trust gap are both shown.
    expect(carolRow?.textContent).toContain("unverified");
    expect(h.statusRegion().querySelector("[data-gossip-warn]")).not.toBeNull();
    expect(h.statusRegion().querySelector("[data-gossip-downgraded]")).toBeNull();
    expect(h.statusRegion().querySelector("[data-gossip-error]")).toBeNull();
  });

  it("takes the Gossip envelope and its picks when everyone can have it", () => {
    const h = harness({ resolve: pinnedResolve });
    const text = h.statusRegion().textContent ?? "";
    expect(text).toContain("Format: Gossip envelope");
    expect(text).toContain(PICKS.gossip);
    // All pinned and verified: no warning, no downgrade, no error.
    expect(h.statusRegion().querySelector("[data-gossip-warn]")).toBeNull();
    expect(h.statusRegion().querySelector("[data-gossip-downgraded]")).toBeNull();
    expect(h.statusRegion().querySelector("[data-gossip-error]")).toBeNull();
    const meRow = [...h.statusRegion().querySelectorAll("[data-gossip-row]")].find(
      (row) => (row.textContent ?? "").includes("me@example.com"),
    );
    // Self is trusted by construction (§7.3) and shown as post-quantum.
    expect(meRow?.textContent).toContain("post-quantum");
    expect(meRow?.textContent).not.toContain("unverified");
  });
});

/** Open a sealed field through the production wrappers (§2.2). */
function openForTest(
  armored: string,
  secretKey: Uint8Array,
): { subject: string | null; body: string } {
  return openCompose(armored, {
    recipientSecretKey: secretKey,
    senderPublicKey: SENDER.publicKey,
  });
}

describe("the production encryptor runs the whole overlay path (§7.6)", () => {
  it("seals the overlay's request through the Gossip envelope", async () => {
    const h = harness({
      encrypt: createComposeEncryptor({
        resolve: pinnedResolve,
        self: {
          address: "me@example.com",
          contact: pinnedContact("me@example.com"),
        },
        identitySecretKey: SENDER.secretKey,
      }),
    });
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);

    const outcome = await h.overlay.send();
    expect(outcome.kind).toBe("sent");

    // The field holds armor that both rows open — chips → decision →
    // production encryptor → Gmail field → production openers.
    const fieldText = h.nativeBody().textContent ?? "";
    expect(fieldText).toContain("-----BEGIN");
    expect(openForTest(fieldText, KEM_CAROL.secretKey)).toEqual({
      subject: PLAIN_SUBJECT,
      body: PLAIN_BODY,
    });
    expect(openForTest(fieldText, KEM_ME.secretKey)).toEqual({
      subject: PLAIN_SUBJECT,
      body: PLAIN_BODY,
    });
    expect(h.nativeSubject().value).toBe("");
    expect(h.calls.fieldsAtSend[0]?.subject).toBe("");
    expect(h.calls.fieldsAtSend[0]?.body).not.toContain("Do not forward");
  });

  it("seals the overlay's request through the OpenPGP default", async () => {
    const senderPgp = await generateIdentityKey({
      name: "Me",
      email: "me@example.com",
    });
    const carolPgp = await generateIdentityKey({
      name: "Carol",
      email: "carol@example.com",
    });
    const contacts = new Map<string, Contact>([
      [
        "carol@example.com",
        {
          address: "carol@example.com",
          bundle: null,
          pgpPublicKey: carolPgp.publicKey,
          verified: true,
          source: "pgp",
        },
      ],
      [
        "me@example.com",
        {
          address: "me@example.com",
          bundle: null,
          pgpPublicKey: senderPgp.publicKey,
          verified: true,
          source: "pgp",
        },
      ],
    ]);
    const resolve = (address: string): ComposeResolve => ({
      contact: contacts.get(address) ?? null,
    });
    const self = {
      address: "me@example.com",
      contact: contacts.get("me@example.com") ?? null,
    };
    const h = harness({
      resolve,
      self,
      encrypt: createComposeEncryptor({
        resolve,
        self,
        pgpSigningKey: await readPrivate(senderPgp.privateKey),
      }),
    });
    h.typeMessage(PLAIN_SUBJECT, PLAIN_BODY);

    const outcome = await h.overlay.send();
    expect(outcome.kind).toBe("sent");
    if (outcome.kind !== "sent") {
      return;
    }
    // Nobody in the group has a Gossip bundle: the vote picked the
    // default format, and the overlay said so (§7.6).
    expect(outcome.format).toBe("openpgp");
    expect(h.statusRegion().textContent).toContain("Format: OpenPGP");

    const fieldText = h.nativeBody().textContent ?? "";
    expect(h.calls.fieldsAtSend[0]?.body).toContain("-----BEGIN PGP MESSAGE");
    expect(h.calls.fieldsAtSend[0]?.body).not.toContain("Do not forward");
    const opened = await decryptPgpMessage({
      armored: fieldText,
      privateKey: await readPrivate(carolPgp.privateKey),
      verificationKeys: await readPublic(senderPgp.publicKey),
    });
    expect(opened.signed).toBe(true);
    expect(opened.verified).toBe(true);
    expect(
      decodeComposePayload(new TextEncoder().encode(opened.text)),
    ).toEqual({ subject: PLAIN_SUBJECT, body: PLAIN_BODY });
  });
});
