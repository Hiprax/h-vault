/**
 * How much work a stored file may ask of the viewer.
 *
 * The frame has ONE thread, and a file decides what it is spent on: colouring
 * source costs time with the square of its length for several languages, Markdown
 * can be written to cost the same, and a few kilobytes of markup can describe a
 * million elements. The isolation keeps that harmless to the vault, not to the
 * page: a frame that never answers is a preview that never ends.
 *
 * So there are three steps, and every number of them is here. A SMALL file is
 * coloured or formatted unasked. A larger one is shown as text at once, with a
 * button whose label says what it can cost. Past {@link ON_REQUEST_MAX_BYTES} there
 * is no button. And because size does not bound what markup becomes, the parse
 * itself is counted and stopped (`parseLimits.ts`), whoever asked for it.
 *
 * This module imports nothing, so a renderer that only needs a number does not pull
 * a parser into its chunk.
 */

/** Source coloured unasked: one file, or all the code blocks of one document. */
export const HIGHLIGHT_AUTO_MAX_BYTES = 10 * 1024;

/** Markdown formatted unasked. */
export const MARKDOWN_AUTO_MAX_BYTES = 5 * 1024;

/** The largest text a button will colour or format. */
export const ON_REQUEST_MAX_BYTES = 200 * 1024;

/** A line longer than this is not coloured in a code block, nor on request. */
const HIGHLIGHT_MAX_LINE_LENGTH = 1_000;

/** Elements one document may become. An ordinary page of 5,000 paragraphs has 5,000. */
export const HTML_PREVIEW_MAX_ELEMENTS = 100_000;

/**
 * Elements a Markdown document may become when nobody asked for it to be formatted.
 *
 * Half the bound, because size says nothing here: a table of 1.8 KB just under the full
 * bound took 1.0 s to lay out in Chromium, 1.2 s in Firefox and 1.9 s in WebKit.
 */
export const MARKDOWN_AUTO_MAX_ELEMENTS = HTML_PREVIEW_MAX_ELEMENTS / 2;

/** Elements, comments and texts together: a comment costs a node and no element. */
export const HTML_PREVIEW_MAX_NODES = 500_000;

/**
 * Levels of elements inside one another. Chromium's own parser goes no deeper, and a
 * page that is put together past it can end the tab: 2,000 levels around one checkbox,
 * a file of 10 KB, did.
 */
export const HTML_PREVIEW_MAX_DEPTH = 512;

/**
 * What laying out all tables of a document may cost, in the unit of `tables.ts`. Grids of
 * every shape just under it took 2.5 s at most (Firefox). A table of 100 columns reaches it
 * after 250,000 rows, one whose title spans 1,000 after 2,500.
 */
export const HTML_PREVIEW_MAX_TABLE_WORK = 2_500_000_000;

/** Attributes of all elements together: a repeated tag repeats every one of them. */
export const HTML_PREVIEW_MAX_ATTRIBUTES = 1_000_000;

/**
 * Characters that attribute names and values may hold together, for a text of
 * `length` characters.
 *
 * A file writes each of them once, so an honest page stays under its own length,
 * pictures carried in it included; only repetition passes this.
 */
export const maxAttributeCharacters = (length: number): number => 1_000_000 + 2 * length;

/** Levels of a JSON document that are indented. */
export const JSON_MAX_DEPTH = 100;

/** Characters of indentation alone: 2 MB of numbers 99 levels deep would need 200 MB. */
export const JSON_MAX_INDENTATION = 5 * 1024 * 1024;

/** Thrown when a document would grow past what the viewer holds. */
export class MarkupLimitError extends Error {}

/** The size a text has in UTF-8, which is what the byte limits above are about. */
export function utf8Length(text: string): number {
  return new TextEncoder().encode(text).byteLength;
}

/** Whether any line of `text` is too long to be coloured. */
export function hasLongLine(text: string): boolean {
  let start = 0;
  while (text.length - start > HIGHLIGHT_MAX_LINE_LENGTH) {
    const end = text.indexOf('\n', start);
    if (end === -1 || end - start > HIGHLIGHT_MAX_LINE_LENGTH) return true;
    start = end + 1;
  }
  return false;
}
