import {
  MAX_DOCUMENTS_PER_ROTATION,
  MAX_FOLDERS_PER_USER,
  MAX_ITEMS_PER_USER,
  PASSWORD_HISTORY_MAX,
} from '@hvault/shared';

/**
 * How dense a JSON text may be, judged BEFORE it is parsed.
 *
 * `JSON.parse` costs heap by STRUCTURE, not by size: a megabyte inside one string is
 * a megabyte, and a megabyte of `[],[],[]` is hundreds of thousands of objects. 2 MB
 * of brackets was once enough to end the process, inside the parse, so a check on
 * the parsed value comes too late. This one reads the raw text once, allocates
 * nothing, and stops at the first limit passed.
 *
 * The text is judged exactly as the parser will read it. Brackets, braces and commas
 * INSIDE a string are characters of that string and count for nothing, which is not
 * a detail: a restore carries a whole backup file as ONE string, full of them.
 *
 * A FIELD NAMED BY A NUMBER is refused outright, because no count can price it. The
 * engine keeps such a field in an array, so `{"1023":0}` costs little when parsed and
 * 12 KB in every copy made of it afterwards, by the sanitizer or by a loose schema:
 * 1.5 MB of those ended the process. No request and no backup file has such a field.
 */
export interface JsonStructureLimits {
  /** Objects and arrays in all. */
  readonly containers: number;
  /** Commas in all: one fewer than the members of each object and array. */
  readonly commas: number;
}

/** Why a text was refused: nested past {@link MAX_JSON_DEPTH}, past a count, or a numbered field. */
export type JsonStructureProblem = 'too-deep' | 'too-dense' | 'numbered-field';

/**
 * The deepest a request may nest, in object and array levels, the body itself being
 * the first. The deepest body any request schema accepts today is six levels (an
 * import: body → operations → inserts[] → item → passwordHistory[] → entry), so 32
 * leaves wide room for schemas to grow. The body sanitizer walks the parsed value
 * recursively and holds the query, which this scan never sees, to the same number.
 */
export const MAX_JSON_DEPTH = 32;

/**
 * The default parsers, which run before sign-in. The largest body any of their
 * routes accepts holds 2 objects and 100 commas (`tests/default-body-limit.test.ts`
 * computes both from the schemas); the counts keep each admitted body under a
 * megabyte of heap.
 */
export const DEFAULT_JSON_LIMITS: JsonStructureLimits = { containers: 2_000, commas: 5_000 };

/**
 * The four routes of `middleware/accountBodyAdmission.ts`. Twice the largest legal
 * bodies: a purge naming a whole vault holds 10,503 objects, and the densest import
 * batch the client was measured to send holds 63,310 commas.
 */
export const ACCOUNT_JSON_LIMITS: JsonStructureLimits = { containers: 21_000, commas: 145_000 };

/**
 * The two 30 MB routes, and the backup file inside a restore.
 *
 * The largest legal body has every row an account may own, each item with a full
 * password history: an object per row, an array and an object per history entry, and
 * for a restored item its tags as well. The spare thousand is for the envelope. In
 * commas, a full rotation holds about 515,000 and a full restore about 700,000.
 */
export const LARGE_JSON_LIMITS: JsonStructureLimits = {
  containers:
    MAX_ITEMS_PER_USER * (PASSWORD_HISTORY_MAX + 3) +
    MAX_FOLDERS_PER_USER +
    MAX_DOCUMENTS_PER_ROTATION +
    1_000,
  commas: 1_000_000,
};

const QUOTE = 0x22;
const COMMA = 0x2c;
const COLON = 0x3a;
const OPEN_BRACKET = 0x5b;
const BACKSLASH = 0x5c;
const CLOSE_BRACKET = 0x5d;
const LOWER_U = 0x75;
const OPEN_BRACE = 0x7b;
const CLOSE_BRACE = 0x7d;

/** How much of a string is encoded at a time. */
const PIECE_CHARACTERS = 64 * 1024;
/** UTF-8 spends at most three bytes on one UTF-16 code unit. */
const BYTES_PER_CHARACTER = 3;

const encoder = new TextEncoder();

const DIGITS: ReadonlySet<number | undefined> = new Set(encoder.encode('0123456789'));

/**
 * The UTF-8 bytes of `text` in pieces, so that the scan below is ONE loop over one
 * kind of value. Bytes are a single piece, viewed and not copied. A string is
 * encoded a piece at a time into one small buffer, so 25 MB of it is never copied
 * whole; a surrogate pair cut by a piece's edge encodes as two replacement
 * characters, which changes nothing here: neither holds an ASCII byte.
 */
function* utf8Pieces(text: string | Uint8Array): Generator<Uint8Array> {
  if (typeof text !== 'string') {
    // A plain view of the same memory: the engine reads a `Buffer` more slowly.
    yield new Uint8Array(text.buffer, text.byteOffset, text.byteLength);
    return;
  }
  const buffer = new Uint8Array(Math.min(text.length, PIECE_CHARACTERS) * BYTES_PER_CHARACTER);
  for (let start = 0; start < text.length; start += PIECE_CHARACTERS) {
    const { written } = encoder.encodeInto(text.slice(start, start + PIECE_CHARACTERS), buffer);
    yield buffer.subarray(0, written);
  }
}

/**
 * The first limit `text` passes, or `null`.
 *
 * `text` is a JavaScript string, or the raw bytes of a UTF-8 one. Bytes need no
 * decoding: every character looked for is ASCII, and in UTF-8 no byte of a longer
 * character is ever an ASCII byte. That holds for UTF-8 ONLY, so a caller with bytes
 * must have refused every other charset first.
 *
 * Text that is not valid JSON may be let through or refused here. The parser reads
 * it next, and up to its first error the two agree on what is inside a string.
 */
export function findJsonStructureProblem(
  text: string | Uint8Array,
  limits: JsonStructureLimits,
): JsonStructureProblem | null {
  let depth = 0;
  let containers = 0;
  let commas = 0;
  let inString = false;
  /** The character before this one was a backslash that escapes it. */
  let escaped = false;
  /**
   * The digits of the string being read, or -1 once it holds anything else. The digits of
   * a unicode escape count as digits: `"\u0031"` is the field `1`. That also refuses a
   * field whose whole name is escapes of other characters (`"\u0430"`), as some writers
   * spell a name that is not ASCII; every field this server reads has an ASCII name.
   */
  let digits = 0;
  /** The last string read was a number; before a colon, that string was a field's name. */
  let numbered = false;

  for (const bytes of utf8Pieces(text)) {
    const { length } = bytes;
    for (let index = 0; index < length; index += 1) {
      const byte = bytes[index];
      if (inString) {
        if (escaped) {
          escaped = false;
          if (byte !== LOWER_U) digits = -1;
        } else if (byte === BACKSLASH) {
          escaped = true;
        } else if (byte === QUOTE) {
          inString = false;
          numbered = digits > 0;
        } else if (digits >= 0) {
          digits = DIGITS.has(byte) ? digits + 1 : -1;
        }
      } else if (byte === QUOTE) {
        inString = true;
        digits = 0;
      } else if (byte === COLON) {
        if (numbered) return 'numbered-field';
      } else if (byte === COMMA) {
        commas += 1;
        if (commas > limits.commas) return 'too-dense';
      } else if (byte === OPEN_BRACE || byte === OPEN_BRACKET) {
        depth += 1;
        containers += 1;
        if (depth > MAX_JSON_DEPTH) return 'too-deep';
        if (containers > limits.containers) return 'too-dense';
      } else if (byte === CLOSE_BRACE || byte === CLOSE_BRACKET) {
        depth -= 1;
      }
    }
  }
  return null;
}
