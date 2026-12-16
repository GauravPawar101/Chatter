/**
 * Reading armored keys into the parsed shapes the message API takes
 * (SPEC.md §4.4, §4.5).
 *
 * `decrypt()` wants a parsed `PrivateKey`; everything that *stores*
 * keys — the vault, backups, imports — has them as armored text. The
 * test helpers have always bridged the two, but production code
 * (the renderer, the background worker) needs the same bridge, and it
 * must fail closed: an armored block that is not the kind of key
 * asked for, or not a key at all, is a `ParseError` naming the
 * mismatch — never an openpgp.js error leaking past the package's
 * error contract, and never a `Key | null` the caller might
 * non-null-assert.
 *
 * Reading is not unlocking: a passphrase-protected private key comes
 * back still encrypted, and the caller must unlock it before use
 * (§5.1). Nothing here ever sees or stores a passphrase.
 */

import { readKey, readPrivateKey, type PrivateKey, type PublicKey } from "openpgp";

import { ParseError } from "@gossip/core";

/**
 * Read an armored block as a **public** key.
 *
 * A private key block is accepted and narrowed to its public half —
 * publishing the private half would be the caller's mistake to make,
 * and this function never returns it.
 *
 * @param armored - the armored key block.
 * @returns the public key, ready for `encrypt`/verification.
 * @throws {ParseError} If the block is not a readable key.
 */
export async function readPublic(armored: string): Promise<PublicKey> {
  if (typeof armored !== "string") {
    throw new ParseError("gossip/openpgp: readPublic needs armored text");
  }
  let key;
  try {
    key = await readKey({ armoredKey: armored });
  } catch (cause) {
    throw new ParseError(
      `gossip/openpgp: could not read a public key: ${errorMessage(cause)}`,
    );
  }
  return key.isPrivate() ? key.toPublic() : (key as PublicKey);
}

/**
 * Read an armored block as a **private** key.
 *
 * @param armored - the armored private key block.
 * @returns the private key — still passphrase-encrypted if it was
 *   stored that way (reading is not unlocking, §5.1).
 * @throws {ParseError} If the block is not a readable *private* key.
 *   A public block is refused by name: the caller asked to unlock
 *   mail and was handed the half that cannot.
 */
export async function readPrivate(armored: string): Promise<PrivateKey> {
  if (typeof armored !== "string") {
    throw new ParseError("gossip/openpgp: readPrivate needs armored text");
  }
  let key;
  try {
    key = await readPrivateKey({ armoredKey: armored });
  } catch (cause) {
    throw new ParseError(
      `gossip/openpgp: could not read a private key: ${errorMessage(cause)}`,
    );
  }
  return key;
}

/** An upstream error's message, bounded so a parser cannot flood the log. */
function errorMessage(cause: unknown): string {
  if (cause instanceof Error && cause.message !== "") {
    return cause.message.slice(0, 200);
  }
  return "malformed key block";
}
