import { MAX_PREVIEW_TEXT_LINES, extensionTable } from '@hvault/shared';
import { decodeDocumentText } from '../decode';
import { documentShell, el, notice } from '../dom';
import {
  hasLongLine,
  HIGHLIGHT_AUTO_MAX_BYTES,
  JSON_MAX_DEPTH,
  JSON_MAX_INDENTATION,
  ON_REQUEST_MAX_BYTES,
  utf8Length,
} from './limits';
import {
  describeBytes,
  plainView,
  SLOW_FILE,
  textBlock,
  togglePair,
  toLines,
  truncate,
} from './plain';
import { delimiterFor, describeTableTruncation, parseDelimited, renderTable } from './table';

/**
 * The renderer for the `text` and `code` modes: plain text, source code,
 * delimited data and the JSON family.
 *
 * ---------------------------------------------------------------------------
 * THE ONE RULE EVERY RENDERER IN THIS DIRECTORY FOLLOWS
 * ---------------------------------------------------------------------------
 *
 * It returns DOM NODES, and a document's own bytes only ever arrive as TEXT
 * NODES. Nothing here builds a markup string, and nothing here is ever assigned
 * to `innerHTML`. That is not caution about these particular formats — a `.txt`
 * file cannot be "malicious markup" until something parses it as markup, and the
 * point is that nothing ever does. Serialising a tree back to a string and
 * re-parsing it is the mutation-XSS shape, and the way not to have it is to
 * never produce the string in the first place.
 *
 * The isolation around this document is defence in depth for the renderers that
 * genuinely must parse. This one earns its safety structurally.
 *
 * ---------------------------------------------------------------------------
 * WHY THE HIGHLIGHTER IS A DYNAMIC IMPORT
 * ---------------------------------------------------------------------------
 *
 * `lowlight` carries highlight.js's whole common language set, which is by a
 * wide margin the largest thing this document can download. A `.txt`, a `.log`
 * and a `.csv` need none of it, and the extension-to-language table below is
 * what lets that be decided WITHOUT loading it: the table names only languages
 * the common set actually registers, an extension absent from it renders as
 * plain text, and the import happens only on the branch that will use it.
 *
 * `packages/client/tests/sandbox-renderers.test.ts` asserts every value in the
 * table is really registered, so the table cannot drift into promising a
 * language the bundle does not carry — which would degrade silently to plain
 * text and look like a styling bug.
 */

/**
 * Extension to highlight.js language, for the languages `lowlight`'s COMMON set
 * registers.
 *
 * Deliberately incomplete. `powershell` is not in the common set, so `.ps1`,
 * `.bat` and `.cmd` render as plain text, and `fish` has no grammar there
 * either. That is the intended graceful degradation rather than a gap: an
 * unhighlighted preview is a small loss, while registering an extra language
 * enlarges the highlighter chunk that `scripts/ci/lib/bundle-budgets.mjs`
 * bounds — so adding one means re-measuring that budget, not assuming it still
 * holds.
 */
export const HIGHLIGHT_LANGUAGES: Readonly<Record<string, string>> = extensionTable({
  sh: 'bash',
  bash: 'bash',
  zsh: 'bash',
  py: 'python',
  rb: 'ruby',
  pl: 'perl',
  lua: 'lua',
  sql: 'sql',
  r: 'r',
  js: 'javascript',
  mjs: 'javascript',
  cjs: 'javascript',
  jsx: 'javascript',
  ts: 'typescript',
  tsx: 'typescript',
  c: 'c',
  h: 'c',
  cpp: 'cpp',
  hpp: 'cpp',
  cs: 'csharp',
  java: 'java',
  kt: 'kotlin',
  go: 'go',
  rs: 'rust',
  php: 'php',
  swift: 'swift',
  diff: 'diff',
  patch: 'diff',
  // systemd units, `.env` files and Java properties are all key/value with `#`
  // comments, which is what highlight.js's `ini` grammar is.
  ini: 'ini',
  conf: 'ini',
  cfg: 'ini',
  properties: 'ini',
  env: 'ini',
  service: 'ini',
  toml: 'ini',
  json: 'json',
  jsonc: 'json',
  json5: 'json',
  jsonl: 'json',
  ndjson: 'json',
  yaml: 'yaml',
  yml: 'yaml',
  xml: 'xml',
});

/** The extensions whose contents are worth pretty-printing as JSON. */
const JSON_EXTENSIONS = new Set(['json', 'jsonc', 'json5']);
/** One JSON document per line. */
const JSON_LINES_EXTENSIONS = new Set(['jsonl', 'ndjson']);

/** How many spaces a pretty-printed JSON document is indented by. */
const JSON_INDENT = 2;

/**
 * The gutter, as ONE text node rather than one element per line.
 *
 * 50,000 lines is 50,000 `<span>`s under the obvious implementation, and it is
 * the node count rather than the byte count that stops a tab responding — which
 * is the whole reason `MAX_PREVIEW_TEXT_LINES` exists. A second `<pre>` beside
 * the source, laid out as a flex row with identical line metrics, costs exactly
 * two text nodes for any file.
 *
 * `aria-hidden`, because line numbers are a visual affordance: a screen reader
 * announcing "one two three four" between every line of a shell script makes the
 * script unreadable.
 */
function gutter(doc: Document, lineCount: number): HTMLPreElement {
  const node = el(doc, 'pre', 'hv-gutter');
  node.setAttribute('aria-hidden', 'true');
  const numbers: string[] = [];
  for (let line = 1; line <= lineCount; line += 1) numbers.push(String(line));
  node.textContent = numbers.join('\n');
  return node;
}

/** `content` beside the numbers of its lines. */
function numbered(doc: Document, text: string, content: HTMLPreElement): HTMLElement {
  const wrapper = el(doc, 'div', 'hv-source');
  wrapper.append(gutter(doc, toLines(text).length), content);
  return wrapper;
}

/**
 * Source text with line numbers, coloured when the language is one the bundle
 * carries and the text is small enough.
 *
 * Several grammars cost time with the SQUARE of the text's length, so past
 * {@link HIGHLIGHT_AUTO_MAX_BYTES} the text is shown plain and coloured only when the
 * reader asks, and past {@link ON_REQUEST_MAX_BYTES}, or with a line no grammar gets
 * through, not at all.
 *
 * Colouring unasked is best-effort in the strongest sense: any failure leaves the
 * plain text. A highlighter that threw on a pathological file would otherwise take
 * the whole preview with it, and reporting it would turn a cosmetic outcome into a
 * failed preview.
 */
async function sourceView(doc: Document, text: string, ext: string): Promise<HTMLElement> {
  const plain = numbered(doc, text, textBlock(doc, text));
  const language = HIGHLIGHT_LANGUAGES[ext];
  if (language === undefined) return plain;

  const bytes = utf8Length(text);
  if (bytes <= HIGHLIGHT_AUTO_MAX_BYTES) {
    try {
      return await colouredSource(doc, text, language);
    } catch {
      return plain;
    }
  }
  if (bytes > ON_REQUEST_MAX_BYTES || hasLongLine(text)) return plain;

  const { toolbar, body } = togglePair(
    doc,
    ['Show plain text', `Colour this text ${SLOW_FILE}`],
    plain,
    () => colouredSource(doc, text, language),
  );
  const view = el(doc, 'div');
  view.append(toolbar, body);
  return view;
}

/** Source text with line numbers, in the colours of `language`. */
async function colouredSource(doc: Document, text: string, language: string): Promise<HTMLElement> {
  const [{ createLowlight, common }, { toDom }] = await Promise.all([
    import('lowlight'),
    import('hast-util-to-dom'),
  ]);
  const tree = createLowlight(common).highlight(language, text);
  const highlighted = toDom(tree, { fragment: true, document: doc });
  // `fragment: true` is a REQUEST, not a guarantee. `hast-util-to-dom` decides
  // the root's shape from the TREE, and for a root with NO CHILDREN it builds
  // a `Document`, which `replaceChildren` refuses with
  // `HierarchyRequestError`.
  //
  // An empty file is the whole of the reachable case: lowlight returns a
  // childless root for `''` and for nothing else (measured — a single space
  // returns one child). Until this, an empty `.js` quietly lost its code
  // styling, recorded as a highlighter failure when the highlighter had worked
  // perfectly.
  //
  // Spreading the CHILDREN rather than handing over the root is the one form
  // correct for both shapes, and it needs no branch — so there is no arm a
  // test could miss. It is exactly equivalent for a fragment, which
  // `replaceChildren` empties into the target either way. `childNodes` is
  // live, and the spread reads it before anything moves.
  const code = el(doc, 'code', 'hljs');
  code.replaceChildren(...highlighted.childNodes);
  const pre = el(doc, 'pre', 'hv-lines');
  pre.append(code);
  return numbered(doc, text, pre);
}

/**
 * How many spaces indenting this JSON would add, or `Infinity` when it is nested
 * deeper than {@link JSON_MAX_DEPTH}.
 *
 * Counted on the text, BEFORE it is parsed: a document nested a hundred thousand
 * levels deep ends the parser itself, and one 99 levels deep turns 2 MB of numbers
 * into 200 MB of spaces. Formatting starts a line, `JSON_INDENT` spaces per level in,
 * after an opening bracket, after a comma, and before the bracket that closes a list
 * or object with something in it. A text that is not JSON gets some number; the parser
 * refuses it next.
 */
function jsonIndentation(text: string): number {
  let depth = 0;
  let lines = 0;
  let afterOpening = false;
  for (let i = 0; i < text.length; i += 1) {
    const character = text.charAt(i);
    if (character <= ' ') continue;
    const closing = character === ']' || character === '}';
    if (closing) depth -= 1;
    // Unequal: the first thing inside a bracket, or the end of one that is not empty.
    if (afterOpening !== closing || character === ',') lines += depth;
    afterOpening = character === '[' || character === '{';
    if (afterOpening) {
      depth += 1;
      if (depth > JSON_MAX_DEPTH) return Number.POSITIVE_INFINITY;
    }
    if (character === '"') i = endOfString(text, i);
  }
  return lines * JSON_INDENT;
}

/** The index of the quote that closes the string opened at `start`. */
function endOfString(text: string, start: number): number {
  let i = start + 1;
  while (i < text.length && text.charAt(i) !== '"') i += text.charAt(i) === '\\' ? 2 : 1;
  return i;
}

/** Whether these JSON documents, formatted together, stay within the viewer's limits. */
function canIndent(documents: readonly string[]): boolean {
  let total = 0;
  for (const json of documents) {
    total += jsonIndentation(json);
    if (total > JSON_MAX_INDENTATION) return false;
  }
  return true;
}

/**
 * Pretty-print, or `null` when the text is not JSON this can re-serialise, or would
 * grow past the viewer's limits: then it is shown as it was written.
 */
function prettyJson(text: string, ext: string): string | null {
  try {
    if (JSON_LINES_EXTENSIONS.has(ext)) {
      const lines = toLines(text).filter((line) => line.trim() !== '');
      if (lines.length === 0 || !canIndent(lines)) return null;
      return lines.map((line) => JSON.stringify(JSON.parse(line), null, JSON_INDENT)).join('\n\n');
    }
    if (!JSON_EXTENSIONS.has(ext) || !canIndent([text])) return null;
    return JSON.stringify(JSON.parse(text), null, JSON_INDENT);
  } catch {
    // `.json5` and `.jsonc` are the expected failures here — comments and
    // trailing commas are not JSON — and a file that simply is not valid JSON
    // is the other. Both fall back to the source view, which is the honest
    // rendering of a document that does not parse. Repairing it belongs to the
    // UPLOAD path (`DocumentUploadPanel`'s repair transform), with the user's
    // confirmation — never to a viewer, which must show what is stored.
    return null;
  }
}

/**
 * Render a `text` or `code` document.
 *
 * One entry point for both modes because the difference between them is which
 * extensions each carries, not how a file is put on screen: every branch below
 * ends in text nodes, and the mode only decides whether a language grammar is
 * consulted on the way.
 */
export async function renderText(
  doc: Document,
  bytes: ArrayBuffer,
  ext: string,
): Promise<HTMLElement> {
  const decoded = decodeDocumentText(bytes);
  const shell = documentShell(doc, 'text');
  if (decoded.warning !== null) shell.append(notice(doc, decoded.warning));

  const delimiter = delimiterFor(ext);
  if (delimiter !== null) {
    const parsed = parseDelimited(decoded.text, delimiter);
    // Rows AND columns, from the parse rather than from the row cap: a table is
    // budgeted on its cell count, so a wide file is cut in a dimension the row
    // cap cannot describe, and a file cut by the cell budget keeps fewer rows
    // than the row cap names.
    const cut = describeTableTruncation(parsed);
    if (cut !== null) {
      shell.append(
        notice(
          doc,
          `${cut} (${describeBytes(bytes.byteLength)}). Download the file to see all of it.`,
        ),
      );
    }
    const { toolbar, body } = togglePair(
      doc,
      ['Show table', 'Show raw text'],
      renderTable(doc, parsed),
      () => plainView(doc, decoded.text, bytes.byteLength),
    );
    shell.append(toolbar, body);
    return shell;
  }

  const pretty = prettyJson(decoded.text, ext);
  if (pretty !== null) {
    // The FORMATTED text is what the cap is applied to, and it is the longer of
    // the two: pretty-printing a one-line JSON document is exactly what turns a
    // file that fits into one that does not. Its notice therefore has to be
    // raised here rather than borrowed from the raw view behind the toggle,
    // which measures a different string — without this a 60,000-line
    // pretty-printed document was silently cut while the view one click away
    // said nothing was missing.
    const formatted = truncate(pretty);
    if (formatted.truncated) {
      shell.append(
        notice(
          doc,
          `Showing the first ${String(MAX_PREVIEW_TEXT_LINES)} of ${String(formatted.totalLines)} formatted lines (${describeBytes(bytes.byteLength)}). Download the file to see all of it.`,
        ),
      );
    }
    const { toolbar, body } = togglePair(
      doc,
      ['Show formatted', 'Show original'],
      await sourceView(doc, formatted.text, ext),
      () => plainView(doc, decoded.text, bytes.byteLength),
    );
    shell.append(toolbar, body);
    return shell;
  }

  const kept = truncate(decoded.text);
  if (kept.truncated) {
    shell.append(
      notice(
        doc,
        `Showing the first ${String(MAX_PREVIEW_TEXT_LINES)} of ${String(kept.totalLines)} lines (${describeBytes(bytes.byteLength)}). Download the file to see all of it.`,
      ),
    );
  }
  shell.append(await sourceView(doc, kept.text, ext));
  return shell;
}
