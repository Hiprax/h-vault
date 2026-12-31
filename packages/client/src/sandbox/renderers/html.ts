import type { Root } from 'hast';
import { fromParse5 } from 'hast-util-from-parse5';
import { parse } from 'parse5';
import { decodeDocumentText } from '../decode';
import { documentShell, el, notice } from '../dom';
import { withParseLimits } from './parseLimits';
import { DRAWINGS_REMOVED_NOTICE, type MarkupRender, renderSanitizedMarkup } from './pipeline';
import { isTooComplex, refusedView } from './plain';

/**
 * A stored HTML file, through the SAME sanitizer as markdown.
 *
 * The HTML parser is what makes this a separate renderer at all, and it is not
 * optional: without it a `.html` file would be handed to the markdown parser,
 * which would treat its tags as inline HTML inside paragraphs and mangle the
 * document's structure. From the parsed tree onwards the two formats are one
 * code path, because the security properties belong to that half.
 *
 * The banner is PERSISTENT rather than conditional. A stored web page is the
 * format most likely to look subtly wrong — no stylesheet, no scripts, no
 * images from the network — and a reader who is not told assumes the viewer is
 * broken and, worse, may assume they are seeing everything the page contains.
 * Saying it once, always, is cheaper than a per-document guess about whether the
 * absence is noticeable.
 *
 * parse5 is called here and not through `rehype-parse`, for what that adds: a line and a
 * column for every node, which nothing here reads. It finds the lines of the whole page
 * once for the page and once more for every `<template>` in it, and each search for a
 * carriage return that the page does not have runs to its end, so 100 KB of blank lines and
 * 100 empty templates took 6 to 14 s.
 *
 * There is no size above which a page needs a button: ordinary saved pages are large,
 * and what they cost grows only with their size. What is bounded is what a page may
 * BECOME (`parseLimits.ts`); one that grows past it is shown as its source.
 */

/** What is missing from every HTML preview, said plainly and always. */
export const HTML_PREVIEW_NOTICE =
  'This is a stored web page, shown with its scripts, styles and remote content disabled. It will not look the way it did on the site it came from, and parts of it may be missing.';

/**
 * Render a stored HTML document.
 *
 * The whole document is parsed, including its `<head>`, and then `<head>`,
 * `<style>` and `<title>` are removed with their contents before sanitising —
 * see `pipeline.ts`, where that step lives and where the measured reason for it
 * is written down.
 *
 * A page that grows past the viewer's limits, or is nested deeper than the engine can
 * follow, is shown as its source instead, with a sentence saying so.
 */
export async function renderHtml(doc: Document, bytes: ArrayBuffer): Promise<HTMLElement> {
  const decoded = decodeDocumentText(bytes);
  const shell = documentShell(doc, 'html');
  if (decoded.warning !== null) shell.append(notice(doc, decoded.warning));
  let page: MarkupRender;
  try {
    const tree = withParseLimits(
      decoded.text.length,
      // `scriptingEnabled: false`: what a page says inside `<noscript>` is markup here.
      () => fromParse5(parse(decoded.text, { scriptingEnabled: false })) as Root,
    );
    page = await renderSanitizedMarkup(doc, tree);
  } catch (error) {
    if (!isTooComplex(error)) throw error;
    shell.append(...refusedView(doc, decoded.text, bytes.byteLength));
    return shell;
  }

  shell.append(notice(doc, HTML_PREVIEW_NOTICE));
  if (page.drawingsRemoved) shell.append(notice(doc, DRAWINGS_REMOVED_NOTICE));
  // `remoteContent` is deliberately NOT consulted here, unlike in the markdown
  // renderer. The banner above already tells the reader that remote content is
  // disabled, unconditionally, for every stored page — so raising a second,
  // conditional notice saying the same thing would be noise, and its absence on
  // a page that happens to reference no image would read as a contradiction of
  // the banner rather than as extra precision.
  const article = el(doc, 'article', 'hv-markdown');
  article.append(page.fragment);
  shell.append(article);
  return shell;
}
