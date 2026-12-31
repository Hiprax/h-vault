import { MAX_PREVIEW_TEXT_LINES } from '@hvault/shared';
import { el, notice, viewToggle } from '../dom';
import { MarkupLimitError } from './limits';

/**
 * A document as the text it is, and the switch between that and another view of it.
 *
 * What every renderer falls back to: the view that parses nothing, colours nothing
 * and draws nothing, so no file can make it expensive. It is its own module because
 * the image and markup renderers need it without the tables and the language list of
 * `text.ts`.
 */

/** The reader asked for a view, and the document will not be shown that way. */
const MARKUP_LIMIT_NOTICE =
  'This document is too large or too complex to format here, so its source is shown. Download it to open it with something else.';

/** The reader asked for a view, and it failed for a reason that says nothing about the file. */
const VIEW_FAILED_NOTICE = 'That view could not be shown, so the text is shown instead.';

/** What a button says about pressing it, as part of its own label. */
export const SLOW_FILE = '(a large file can make the page slow)';

/**
 * Did building a view fail because of what the document asks for?
 *
 * Besides this viewer's own limits there is the engine's, reached by markup nested
 * thousands of levels deep, because the parsers and the DOM builder recurse once per
 * level. Chromium and WebKit throw a `RangeError` for it; Firefox throws an
 * `InternalError`, a class the others do not have, so it is known by its name.
 */
export function isTooComplex(error: unknown): boolean {
  return (
    error instanceof MarkupLimitError ||
    error instanceof RangeError ||
    (error instanceof Error && error.name === 'InternalError')
  );
}

/** Byte counts in a notice, in the units a person reads. */
export function describeBytes(bytes: number): string {
  if (bytes < 1024) return `${String(bytes)} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/** Split into lines without a trailing empty one for a file ending in a newline. */
export function toLines(text: string): string[] {
  const lines = text.split('\n');
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

/** Keep at most {@link MAX_PREVIEW_TEXT_LINES} lines, and say how many there were. */
export function truncate(text: string): { text: string; truncated: boolean; totalLines: number } {
  const lines = toLines(text);
  if (lines.length <= MAX_PREVIEW_TEXT_LINES) {
    return { text, truncated: false, totalLines: lines.length };
  }
  return {
    text: lines.slice(0, MAX_PREVIEW_TEXT_LINES).join('\n'),
    truncated: true,
    totalLines: lines.length,
  };
}

/** `text` in the one element every text view keeps it in. */
export function textBlock(doc: Document, text: string): HTMLPreElement {
  const code = el(doc, 'code');
  code.textContent = text;
  const pre = el(doc, 'pre', 'hv-lines');
  pre.append(code);
  return pre;
}

/**
 * A plain, unhighlighted view of some text, with a truncation notice when the
 * file has more lines than the cap.
 *
 * A reader who asks to see a CSV as text, a JSON document as it was actually
 * stored, or the source of a page or a drawing, is asking for the bytes rather
 * than for an interpretation of them, so no grammar is consulted here.
 */
export function plainView(doc: Document, text: string, byteLength: number): HTMLElement {
  const view = el(doc, 'div', 'hv-plain');
  const kept = truncate(text);
  if (kept.truncated) {
    view.append(
      notice(
        doc,
        `Showing the first ${String(MAX_PREVIEW_TEXT_LINES)} of ${String(kept.totalLines)} lines (${describeBytes(byteLength)}). Download the file to see all of it.`,
      ),
    );
  }
  view.append(textBlock(doc, kept.text));
  return view;
}

/** The source of a document that will not be formatted, and the sentence saying so. */
export function refusedView(doc: Document, text: string, byteLength: number): HTMLElement[] {
  return [notice(doc, MARKUP_LIMIT_NOTICE), plainView(doc, text, byteLength)];
}

/**
 * Two renderings of one document, with a toggle between them.
 *
 * The second rendering is built LAZILY and then cached, so a table of ten
 * thousand rows is not built for a reader who never presses the button and is
 * not rebuilt for one who presses it twice.
 *
 * Building it may take a while (a parser to download, a large file to colour) and
 * may fail. The first view stays until the second exists; a reader who has gone back
 * to the first meanwhile keeps it; and a failure leaves the first view with a
 * sentence in place of the button. It happens after the render was answered for, so
 * nothing outside this function would ever report it.
 */
export function togglePair(
  doc: Document,
  labels: readonly [string, string],
  first: HTMLElement,
  buildSecond: () => HTMLElement | Promise<HTMLElement>,
): { toolbar: HTMLElement; body: HTMLElement } {
  const body = el(doc, 'div', 'hv-body');
  body.append(first);
  let second: HTMLElement | null = null;
  let started = false;
  let wantsSecond = false;

  const show = (built: HTMLElement): void => {
    second = built;
    if (wantsSecond) body.replaceChildren(built);
  };
  const fail = (error: unknown): void => {
    body.replaceChildren(first);
    toolbar.replaceWith(
      notice(doc, isTooComplex(error) ? MARKUP_LIMIT_NOTICE : VIEW_FAILED_NOTICE),
    );
  };

  const toolbar = viewToggle(doc, labels, (showingSecond) => {
    wantsSecond = showingSecond;
    if (!showingSecond) {
      body.replaceChildren(first);
      return;
    }
    if (second) {
      body.replaceChildren(second);
      return;
    }
    if (started) return;
    started = true;
    try {
      const built = buildSecond();
      if (built instanceof Promise) built.then(show).catch(fail);
      else show(built);
    } catch (error) {
      fail(error);
    }
  });
  return { toolbar, body };
}
