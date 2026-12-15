/**
 * The fingerprint word list (SPEC.md §7.3).
 *
 * 256 words, one per byte of a contact fingerprint: word *i* encodes
 * the byte *i*, so rendering a fingerprint is 16 lookups and reading it
 * back is 16 reverse lookups — no bit-packing to get wrong, and a
 * reader comparing two fingerprints compares words they can pronounce.
 *
 * **This list is stable forever.** Every word's position is part of the
 * wire-level rendering of every fingerprint that has ever been shown or
 * scanned: inserting, removing, renaming, or reordering a word would
 * silently change what an existing user's fingerprint words say, and a
 * verification that used to match would stop matching for reasons that
 * have nothing to do with keys. The constraints below are enforced by
 * `test/fingerprint.test.ts` on every run:
 *
 * - exactly 256 entries;
 * - strictly sorted, hence unique (binary-search-free decoding through
 *   the index map is still checked against the list itself);
 * - lowercase `a`–`z` only, so a word read aloud and typed back is the
 *   same word;
 * - no word that is a prefix of another is banned, but none needed to
 *   be — comparison happens on whole words.
 *
 * The words are ordinary, short, phonetically distinct English nouns —
 * chosen to be recognizable across accents, not to be secret. The
 * fingerprint they render is public data (SPEC.md §7.3).
 */

/** The list, sorted ascending; index is the byte it encodes. */
export const FINGERPRINT_WORDS: readonly string[] = Object.freeze([
  // a
  "acid",
  "acre",
  "album",
  "alley",
  "amber",
  "anchor",
  "apple",
  "arctic",
  "arrow",
  "atlas",
  // b
  "badge",
  "bamboo",
  "banner",
  "barn",
  "basket",
  "beach",
  "beacon",
  "berry",
  "birch",
  "bluff",
  "bridge",
  // c
  "cabin",
  "cable",
  "camel",
  "canal",
  "candle",
  "canvas",
  "canyon",
  "carbon",
  "castle",
  "cedar",
  "chess",
  "cider",
  "cloak",
  "coral",
  // d
  "daisy",
  "dawn",
  "denim",
  "desert",
  "diamond",
  "dock",
  "dolphin",
  "dragon",
  "drift",
  "drum",
  "dune",
  "dusk",
  // e
  "eagle",
  "earth",
  "edge",
  "elm",
  "ember",
  "engine",
  "epoch",
  "ether",
  "event",
  "exile",
  // f
  "fable",
  "feather",
  "fence",
  "ferry",
  "field",
  "finch",
  "flame",
  "flint",
  "float",
  "flour",
  "forest",
  "frost",
  // g
  "galaxy",
  "garden",
  "gate",
  "gem",
  "giant",
  "ginger",
  "glacier",
  "glass",
  "goat",
  "grain",
  "grape",
  "grove",
  // h
  "hammer",
  "harbor",
  "hawk",
  "hazel",
  "heart",
  "helmet",
  "heron",
  "hollow",
  "honey",
  "hook",
  "horse",
  "hotel",
  // i
  "igloo",
  "image",
  "indigo",
  "ink",
  "iris",
  "iron",
  "island",
  "ivory",
  // j
  "jacket",
  "jade",
  "jaguar",
  "jelly",
  "jet",
  "jigsaw",
  "juice",
  "jungle",
  // k
  "kayak",
  "kernel",
  "kettle",
  "key",
  "kiwi",
  "kneel",
  "knob",
  "koala",
  // l
  "label",
  "ladder",
  "lake",
  "lamb",
  "lantern",
  "lentil",
  "lime",
  "lion",
  "lobby",
  "log",
  "lotus",
  "lumber",
  "lunar",
  "lynx",
  // m
  "magnet",
  "mango",
  "marble",
  "margin",
  "marsh",
  "meadow",
  "melon",
  "mesa",
  "metal",
  "meteor",
  "milk",
  "mimic",
  "mint",
  "mist",
  "moon",
  "moss",
  // n
  "napkin",
  "needle",
  "neon",
  "nest",
  "nickel",
  "night",
  "noble",
  "north",
  // o
  "oasis",
  "ocean",
  "octopus",
  "olive",
  "onion",
  "onyx",
  "orange",
  "orbit",
  "otter",
  "owl",
  // p
  "paddle",
  "paint",
  "palm",
  "paper",
  "pearl",
  "pebble",
  "pecan",
  "pencil",
  "piano",
  "pine",
  // q
  "quarry",
  "quartz",
  "queen",
  "quill",
  "quiver",
  "quiz",
  // r
  "rabbit",
  "raft",
  "rain",
  "ranch",
  "reef",
  "river",
  "road",
  "robin",
  "rose",
  "ruby",
  // s
  "saddle",
  "salt",
  "sand",
  "seed",
  "shadow",
  "shark",
  "shell",
  "shore",
  "silk",
  "silver",
  "sky",
  "snow",
  "spark",
  "stone",
  "stream",
  "surf",
  // t
  "table",
  "tail",
  "talon",
  "tea",
  "tent",
  "thorn",
  "tiger",
  "timber",
  "toast",
  "tower",
  "trail",
  "tunnel",
  "turtle",
  "twig",
  "twin",
  // u
  "umbrella",
  "unicorn",
  "uniform",
  "union",
  "urchin",
  "utility",
  // v
  "valley",
  "velvet",
  "vessel",
  "vine",
  "violet",
  "voyage",
  // w
  "wagon",
  "walnut",
  "waterfall",
  "well",
  "whale",
  "wheat",
  "wheel",
  "willow",
  "wind",
  "wolf",
  // x
  "xenon",
  "xylophone",
  // y
  "yacht",
  "yard",
  "yeast",
  "yellow",
  "yolk",
  "young",
  // z
  "zebra",
  "zenith",
  "zigzag",
  "zone",
]);

/** Byte → word, built once from {@link FINGERPRINT_WORDS}. */
const WORD_BY_BYTE: ReadonlyMap<number, string> = new Map(
  FINGERPRINT_WORDS.map((word, index) => [index, word]),
);

/** Word → byte, built once from {@link FINGERPRINT_WORDS}. */
const BYTE_BY_WORD: ReadonlyMap<string, number> = new Map(
  FINGERPRINT_WORDS.map((word, index) => [word, index]),
);

/**
 * The word encoding one fingerprint byte.
 *
 * @throws {RangeError} If the byte is out of range — a caller passing
 *   something that is not a byte has a bug, and a lookup miss must not
 *   silently become `undefined` (SPEC.md §7.3).
 */
export function wordForByte(byte: number): string {
  if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
    throw new RangeError(`fingerprint byte out of range: ${byte}`);
  }
  const word = WORD_BY_BYTE.get(byte);
  if (word === undefined) {
    // Unreachable while the list has 256 entries — the test that
    // enforces the list's shape is what keeps this honest.
    throw new RangeError(`no word registered for byte ${byte}`);
  }
  return word;
}

/**
 * The byte a word encodes.
 *
 * @returns `-1` when the word is not in the list. Not an error: a
 *   scanned or typed word from a different word list is a *mismatch*,
 *   and the caller decides whether that is `ParseError` (structural
 *   context) or simply "not equal" (comparison).
 */
export function byteForWord(word: unknown): number {
  if (typeof word !== "string") {
    return -1;
  }
  return BYTE_BY_WORD.get(word) ?? -1;
}
