/**
 * The compose overlay (SPEC.md §7.6, issue #7).
 *
 * The overlay's job is one sentence long and every line of this file
 * exists to keep it: **Gmail's fields receive ciphertext or nothing,
 * and plaintext lives only in elements Gossip owns.**
 *
 * How that is enforced, in order:
 *
 * 1. **The native fields are locked at mount.** Gmail's body editor
 *    is set non-editable and its subject input read-only, so typing
 *    plaintext into a Gmail-owned field — which Gmail would
 *    autosave into a draft — is physically impossible while the
 *    overlay is engaged. `dispose()` restores both (handing the
 *    compose window back to Gmail, §7.6 decline), and removing the
 *    overlay's own subtree drops every plaintext it held: an
 *    abandoned compose leaves nothing behind.
 * 2. **Recipients come from committed chips only**, scoped to the
 *    compose dialog — the free-text field is not a recipient list,
 *    and a chip without a readable address blocks the send rather
 *    than silently dropping a person Gmail will still mail.
 * 3. **Every decision is `composeDecision`'s** (§7.6): fail-closed
 *    gates, the format vote, the verification gate, self-copy. This
 *    module renders whatever it says and never second-guesses it; a
 *    settings object it cannot read shows as a blocked status, not
 *    as a permissive default.
 * 4. **The send order is encrypt → write → send.** Gmail's fields
 *    are touched only after the encryptor returned ciphertext; if it
 *    throws, the fields stay empty and the failure is shown. The
 *    `gmailSend` callback runs after the fields hold ciphertext —
 *    tests assert exactly that from inside the callback, which is
 *    the "network sees no plaintext" property made checkable.
 * 5. **The status region never sees plaintext.** It is rendered from
 *    the decision (addresses, modes, badges, refusals) and the
 *    algorithm picks alone; subject and body text never enter it.
 *
 * The encryptor and the Gmail send are injected: the background
 * worker wires the vault's keys (and the OpenPGP path) in later, and
 * tests drive the real `sealCompose` through here without a browser.
 */

import {
  ParseError,
  composeDecision,
  type ComposeDecision,
  type ComposeInput,
  type ComposeRecipient,
  type ComposeSettings,
  type Contact,
  type ContactSettings,
  type MessageFormat,
} from "@gossip/core";

import { GMAIL_SELECTORS, hovercardAddressOf } from "./selectors.js";

/** What the overlay knows about one address (§4.6, §7.6). */
export interface ComposeResolve {
  /** The pin, or null when there is none — the unpinned fact. */
  readonly contact: Contact | null;
  /** The per-contact offer-post-quantum toggle, when the store has one. */
  readonly offerPostQuantum?: boolean;
}

/** What the injected encryptor is given (§7.6). */
export interface EncryptComposeRequest {
  /** The full send decision — rows, format, flags (§7.6). */
  readonly decision: Extract<ComposeDecision, { action: "send" }>;
  readonly format: MessageFormat;
  /**
   * The subject to fold into the payload, or null when
   * `encryptSubject` is off — then the subject travels (if at all)
   * as the plaintext line the user explicitly chose to leave plain.
   */
  readonly payloadSubject: string | null;
  readonly body: string;
}

/** Produce the ciphertext for Gmail's body field. */
export type EncryptCompose = (request: EncryptComposeRequest) => string | Promise<string>;

/** Inputs to {@link createComposeOverlay}. */
export interface ComposeOverlayOptions {
  /** The compose dialog (`GMAIL_SELECTORS.composeRoot`). */
  readonly dialog: Element;
  /** The §7.6 compose settings — validated by `composeDecision`. */
  readonly settings: ComposeSettings;
  /** The §5 contact settings (verification gate, fallback). */
  readonly contactSettings: ContactSettings;
  /** The sender, for the self-copy (§7.6); null when not pinned yet. */
  readonly self: ComposeRecipient | null;
  /** Pin lookup per address — the unpinned/bundle facts (§4.6). */
  readonly resolve: (address: string) => ComposeResolve;
  /** Ciphertext for the body field — fails closed on any error. */
  readonly encrypt: EncryptCompose;
  /** Actually hand the filled window to Gmail (clicks its Send). */
  readonly gmailSend: () => void;
  /** The §2 algorithm picks to display, per format (§7.6). */
  readonly picks: Readonly<Record<MessageFormat, string>>;
}

/** One recipient row, as the overlay renders it (§4.6, §7.6). */
export interface ComposeRecipientRow {
  readonly address: string;
  readonly mode: "post-quantum" | "classical";
  readonly badge: "classical-only" | null;
  readonly verified: boolean;
}

/** The rendered decision — plaintext-free by construction (§7.6). */
export interface ComposeStatus {
  readonly encrypt: boolean;
  /** null when the message is not a Gossip send (declined/refused). */
  readonly format: MessageFormat | null;
  readonly picks: string | null;
  readonly rows: readonly ComposeRecipientRow[];
  readonly downgraded: boolean;
  readonly warnUnverified: boolean;
  /** A refusal or failure sentence — the reason nothing will go out. */
  readonly blocked: string | null;
}

/** What one send attempt did (§7.6). */
export type SendOutcome =
  | { readonly kind: "sent"; readonly format: MessageFormat; readonly ciphertext: string }
  | { readonly kind: "blocked"; readonly detail: string }
  | { readonly kind: "declined" };

/** The mounted overlay. */
export interface ComposeOverlay {
  /** The overlay's own root, inside the dialog. */
  readonly root: HTMLElement;
  /** Re-read the chips and re-render; returns the fresh status. */
  refresh(): ComposeStatus;
  /** The last rendered status. */
  status(): ComposeStatus;
  /** Run the encrypt → write → send sequence. */
  send(): Promise<SendOutcome>;
  /** Remove the overlay, restore Gmail's fields, drop plaintext. */
  dispose(): void;
}

const LIVE_SETTINGS = ["encryptSubject", "signature", "blockUnpinned"] as const;

type LiveSetting = (typeof LIVE_SETTINGS)[number];

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Write an input's value through its prototype setter — Gmail
 * installs instance-level value hooks (controlled inputs), and the
 * prototype setter is the one that bypasses them so Gmail's own
 * model sees the write (documented Gmail-automation practice).
 */
function setNativeValue(input: HTMLInputElement, value: string): void {
  const proto = Object.getPrototypeOf(input) as object;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  if (setter !== undefined) {
    setter.call(input, value);
  } else {
    input.value = value;
  }
}

function control(
  document: Document,
  type: "checkbox",
  labelText: string,
  attrs: Readonly<Record<string, string>>,
): { readonly element: HTMLInputElement; readonly label: HTMLLabelElement } {
  const label = document.createElement("label");
  const input = document.createElement("input");
  input.type = type;
  for (const [name, value] of Object.entries(attrs)) {
    input.setAttribute(name, value);
  }
  label.append(input, document.createTextNode(labelText));
  return { element: input, label };
}

function statusLine(
  document: Document,
  attr: string,
  text: string,
): HTMLElement {
  const line = document.createElement("div");
  line.setAttribute(attr, "");
  line.textContent = text;
  return line;
}

function requireElement<T extends Element>(found: T | null, selector: string): T {
  if (found === null) {
    // Anchored through the canary's selectors: a miss means Gmail's
    // DOM moved and the fixture is stale — fail loud (§3, risk #1).
    throw new ParseError(
      `gossip: Gmail DOM shifted — no element matches ${selector}`,
    );
  }
  return found;
}

/**
 * Mount the overlay into a compose dialog (SPEC.md §7.6).
 *
 * @param options - dialog, settings, pins, encryptor, Gmail send.
 * @returns the mounted overlay.
 * @throws {ParseError} If the dialog lacks the native body or
 *   subject landmark — Gmail's DOM shifted, and the canary's
 *   fixture is stale (the loud failure risk #1 asks for), or if a
 *   required callback is missing.
 */
export function createComposeOverlay(options: ComposeOverlayOptions): ComposeOverlay {
  if (options === null || typeof options !== "object") {
    throw new ParseError("gossip: createComposeOverlay needs options");
  }
  const { dialog, settings, contactSettings, self, resolve, encrypt, gmailSend, picks } =
    options;
  if (dialog === null || typeof dialog !== "object") {
    throw new ParseError("gossip: createComposeOverlay needs a compose dialog");
  }
  for (const [name, fn] of [
    ["resolve", resolve],
    ["encrypt", encrypt],
    ["gmailSend", gmailSend],
  ] as const) {
    if (typeof fn !== "function") {
      throw new ParseError(`gossip: compose overlay ${name} must be a function`);
    }
  }
  if (picks === null || typeof picks !== "object") {
    throw new ParseError("gossip: compose overlay needs the algorithm picks");
  }

  // Anchored through the canary's selectors: a miss here means
  // Gmail's DOM moved and the fixture is stale — fail loud (§3).
  const nativeBody = requireElement(
    dialog.querySelector(GMAIL_SELECTORS.composeBody),
    GMAIL_SELECTORS.composeBody,
  );
  const nativeSubject = requireElement(
    dialog.querySelector<HTMLInputElement>(GMAIL_SELECTORS.composeSubject),
    GMAIL_SELECTORS.composeSubject,
  );
  const parent = nativeBody.parentNode;
  if (parent === null) {
    throw new ParseError("gossip: the compose body is detached from the dialog");
  }

  const document = nativeBody.ownerDocument;

  // (1) Lock Gmail's own fields: plaintext must not be typable into
  // anything Gmail would autosave as a draft (§7.6). Originals are
  // kept for dispose()'s hand-back.
  const originalEditable = nativeBody.getAttribute("contenteditable");
  const originalReadOnly = nativeSubject.readOnly;
  nativeBody.setAttribute("contenteditable", "false");
  nativeSubject.readOnly = true;

  // --- Our own controls (plaintext lives only below this line) ---
  const root = document.createElement("div");
  root.className = "gossip-overlay";
  root.setAttribute("data-gossip-overlay", "");

  const controls = document.createElement("div");
  controls.setAttribute("data-gossip-controls", "");

  let composeSettings: ComposeSettings = settings;
  const settingInputs = new Map<LiveSetting, HTMLInputElement>();
  const settingLabels: Readonly<Record<LiveSetting, string>> = {
    encryptSubject: "Encrypt subject",
    signature: "Sign",
    blockUnpinned: "Block unpinned recipients",
  };
  for (const key of LIVE_SETTINGS) {
    const { element, label } = control(document, "checkbox", settingLabels[key], {
      "data-gossip-setting": key,
    });
    element.checked = settings[key];
    settingInputs.set(key, element);
    controls.append(label);
  }
  const { element: encryptInput, label: encryptLabel } = control(
    document,
    "checkbox",
    "Encrypt this message",
    { "data-gossip-encrypt": "" },
  );
  encryptInput.checked = settings.encryptByDefault;
  controls.append(encryptLabel);
  root.append(controls);

  const picksLine = document.createElement("div");
  picksLine.setAttribute("data-gossip-picks", "");
  root.append(picksLine);

  const statusRegion = document.createElement("div");
  statusRegion.setAttribute("data-gossip-status", "");
  root.append(statusRegion);

  const subjectInput = document.createElement("input");
  subjectInput.setAttribute("data-gossip-subject", "");
  subjectInput.placeholder = "Subject (kept out of Gmail's draft)";
  root.append(subjectInput);

  const bodyInput = document.createElement("textarea");
  bodyInput.setAttribute("data-gossip-body", "");
  bodyInput.placeholder = "Message (ciphertext reaches Gmail only at send)";
  root.append(bodyInput);

  const sendButton = document.createElement("button");
  sendButton.type = "button";
  sendButton.setAttribute("data-gossip-send", "");
  sendButton.textContent = "Send encrypted";
  root.append(sendButton);

  parent.insertBefore(root, nativeBody);

  // --- Decision + rendering ---
  let currentStatus: ComposeStatus = {
    encrypt: settings.encryptByDefault,
    format: null,
    picks: null,
    rows: [],
    downgraded: false,
    warnUnverified: false,
    blocked: null,
  };
  let currentDecision: Extract<ComposeDecision, { action: "send" }> | null = null;

  function readRecipients(): { readonly recipients: ComposeRecipient[]; readonly unreadable: boolean } {
    const recipients: ComposeRecipient[] = [];
    const seen = new Set<string>();
    for (const chip of dialog.querySelectorAll(GMAIL_SELECTORS.composeRecipient)) {
      const address = hovercardAddressOf(chip);
      // A chip Gmail will mail but Gossip cannot name is a recipient
      // nobody can vouch for: block, do not silently skip (§7.6).
      if (address === null) {
        return { recipients: [], unreadable: true };
      }
      if (seen.has(address)) {
        continue;
      }
      seen.add(address);
      const resolved = resolve(address);
      recipients.push({
        address,
        contact: resolved.contact,
        ...(resolved.offerPostQuantum !== undefined
          ? { offerPostQuantum: resolved.offerPostQuantum }
          : {}),
      });
    }
    return { recipients, unreadable: false };
  }

  function render(status: ComposeStatus): void {
    picksLine.textContent = status.picks ?? "";
    statusRegion.replaceChildren();

    if (status.blocked !== null) {
      statusRegion.append(
        statusLine(document, "data-gossip-error", status.blocked),
      );
    } else if (!status.encrypt) {
      statusRegion.append(
        statusLine(
          document,
          "data-gossip-decline",
          "Encryption is off — Gossip will not send this message.",
        ),
      );
    } else {
      statusRegion.append(
        statusLine(
          document,
          "data-gossip-format",
          `Format: ${status.format === "gossip" ? "Gossip envelope" : "OpenPGP"} — ${status.picks ?? ""}`,
        ),
      );
      for (const row of status.rows) {
        const badge = row.badge === "classical-only" ? " (classical only)" : "";
        const trust = row.verified ? "" : " — unverified";
        statusRegion.append(
          statusLine(
            document,
            "data-gossip-row",
            `${row.address} — ${row.mode}${badge}${trust}`,
          ),
        );
      }
      if (status.downgraded) {
        statusRegion.append(
          statusLine(
            document,
            "data-gossip-downgraded",
            "Some recipients cannot use the Gossip envelope — this message goes out as OpenPGP.",
          ),
        );
      }
      if (status.warnUnverified) {
        statusRegion.append(
          statusLine(
            document,
            "data-gossip-warn",
            "Unverified recipients — verify fingerprints out of band (§7.3).",
          ),
        );
      }
    }
  }

  function blockedStatus(detail: string): ComposeStatus {
    return {
      ...currentStatus,
      format: null,
      picks: null,
      rows: [],
      downgraded: false,
      warnUnverified: false,
      blocked: detail,
    };
  }

  function refresh(): ComposeStatus {
    try {
      const read = readRecipients();
      if (read.unreadable) {
        currentDecision = null;
        currentStatus = blockedStatus(
          "gossip: a recipient in this compose window has no readable address — " +
            "nothing is sent until every recipient is known",
        );
        render(currentStatus);
        return currentStatus;
      }
      const input: ComposeInput = {
        recipients: read.recipients,
        self,
        settings: composeSettings,
        contactSettings,
        encrypt: encryptInput.checked,
      };
      const decision = composeDecision(input);
      if (decision.action === "send") {
        currentDecision = decision;
        currentStatus = {
          encrypt: true,
          format: decision.format,
          picks: decision.format === "gossip" ? picks.gossip : picks.openpgp,
          rows: decision.recipients.map((row) => ({
            address: row.address,
            mode: row.mode,
            badge: row.badge,
            verified: row.verified,
          })),
          downgraded: decision.downgraded,
          warnUnverified: decision.warnUnverified,
          blocked: null,
        };
      } else {
        currentDecision = null;
        currentStatus = {
          encrypt: decision.action === "decline" ? false : true,
          format: null,
          picks: null,
          rows: [],
          downgraded: false,
          warnUnverified: false,
          blocked: decision.action === "refuse" ? decision.detail : null,
        };
      }
    } catch (error) {
      // A decision that cannot be computed (§7.2 garbage settings,
      // §2 signature conflict) is shown as the reason nothing will
      // go out — never resolved into a permissive answer.
      currentDecision = null;
      currentStatus = blockedStatus(messageOf(error));
    }
    render(currentStatus);
    return currentStatus;
  }

  async function send(): Promise<SendOutcome> {
    const status = refresh();
    if (status.blocked !== null) {
      return { kind: "blocked", detail: status.blocked };
    }
    if (!status.encrypt || currentDecision === null || status.format === null) {
      // Not a Gossip send (§7.6): no encryption, no field writes, no
      // Gmail hand-off through this path. The caller disposes and the
      // user is back in Gmail's own compose.
      return { kind: "declined" };
    }

    const decision = currentDecision;
    const format = status.format;
    const subject = subjectInput.value;
    const body = bodyInput.value;
    const payloadSubject = composeSettings.encryptSubject ? subject : null;

    let ciphertext: string;
    try {
      ciphertext = await encrypt({ decision, format, payloadSubject, body });
    } catch (error) {
      // Fail closed: the fields were not touched and nothing sends;
      // the reason is shown where the user can act on it.
      const detail = messageOf(error);
      currentStatus = blockedStatus(detail);
      render(currentStatus);
      return { kind: "blocked", detail };
    }

    // (4) Only now do Gmail's fields see anything — ciphertext, or
    // the subject line the user explicitly chose to leave plain.
    nativeBody.textContent = ciphertext;
    setNativeValue(
      nativeSubject,
      composeSettings.encryptSubject ? "" : subject,
    );
    gmailSend();

    // Plaintext leaves our state; the ciphertext in Gmail's fields is
    // what goes out, and what a draft would keep is ciphertext too.
    subjectInput.value = "";
    bodyInput.value = "";
    return { kind: "sent", format, ciphertext };
  }

  // --- Wiring ---
  for (const [key, input] of settingInputs) {
    input.addEventListener("change", () => {
      composeSettings = { ...composeSettings, [key]: input.checked };
      refresh();
    });
  }
  encryptInput.addEventListener("change", () => {
    refresh();
  });
  sendButton.addEventListener("click", () => {
    void send();
  });

  refresh();

  return {
    root,
    refresh,
    status: () => currentStatus,
    send,
    dispose(): void {
      root.remove();
      if (originalEditable === null) {
        nativeBody.removeAttribute("contenteditable");
      } else {
        nativeBody.setAttribute("contenteditable", originalEditable);
      }
      nativeSubject.readOnly = originalReadOnly;
    },
  };
}
