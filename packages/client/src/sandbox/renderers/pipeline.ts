import { unified } from 'unified';
import rehypeSanitize from 'rehype-sanitize';
import { toDom } from 'hast-util-to-dom';
import type { Element, Root, RootContent } from 'hast';
import {
  hasLongLine,
  HIGHLIGHT_AUTO_MAX_BYTES,
  HTML_PREVIEW_MAX_DEPTH,
  MarkupLimitError,
  utf8Length,
} from './limits';
import { boundTables } from './tables';

/**
 * The tail every markup renderer shares: sanitize, highlight, become DOM.
 *
 * `markdown.ts` and `html.ts` differ only in how they PARSE — remark plus
 * `rehype-raw` for one, parse5 itself for the other — and from the moment there
 * is a hast tree they must be identical, because the security properties belong
 * to this half. One definition, so a change to the sanitizer or the DOM
 * conversion cannot reach one format and miss the other.
 *
 * ---------------------------------------------------------------------------
 * THE ORDER, AND WHY EACH STEP IS WHERE IT IS
 * ---------------------------------------------------------------------------
 *
 * 1. **Drop the raw-text elements.** See {@link RAW_TEXT_ELEMENTS}: this is a
 *    strictly SUBTRACTIVE step that runs before the sanitizer, and the reason it
 *    has to exist is measured rather than theoretical.
 * 2. **Sanitize, with `rehype-sanitize`'s DEFAULT schema, before anything else
 *    touches the tree.** The default schema follows GitHub's own sanitation
 *    rules, which is exactly why a README rendered through it looks like a
 *    README: tables, task lists, strikethrough, autolinks and footnotes survive,
 *    while `<script>`, `on*` handlers, `javascript:` URLs and `style` attributes
 *    do not. Sanitising and rendering-like-GitHub are the same pipeline here,
 *    not two goals in tension.
 * 3. **Highlight AFTER sanitising, and only when there is something to
 *    highlight.** `rehype-highlight` adds `hljs-*` classes, and the default
 *    schema would strip most of them, so running it second is what makes fenced
 *    code colour survive. It is safe in that order because it only ever splits
 *    existing TEXT into spans — it introduces no attribute a document controls.
 *    What it is given is bounded for the document as a whole, and it is loaded
 *    by a DYNAMIC import only when a block is left for it (see
 *    {@link boundHighlighting}), because it pulls the whole highlight.js common language set — measured at
 *    ~890 KiB, by a wide margin the largest thing this document can download —
 *    and the commonest preview of all, a README with no fenced code, needs none
 *    of it.
 * 4. **Name every checkbox.** GFM renders a task list as a disabled
 *    `<input type="checkbox">` with the item's text beside it as a SIBLING, and
 *    the sanitizer rewrites every other surviving `<input>` into one of the same
 *    shape. Neither carries an accessible name, which axe grades `critical`
 *    ("Form elements must have labels") — measured, on a plain README's task
 *    list. See {@link nameCheckboxes}.
 * 5. **Become DOM NODES, never a string.** There is deliberately no
 *    `rehype-stringify` anywhere in this feature. Serialising the sanitized tree
 *    and assigning it to `innerHTML` re-parses it, and the second parse is where
 *    mutation XSS lives: the parser recovers something the sanitizer's first pass
 *    believed it had removed. Building the DOM directly removes that class of
 *    bug rather than defending against it.
 */

/**
 * Elements whose children are RAW TEXT rather than markup, and which the
 * sanitizer therefore cannot simply unwrap.
 *
 * `hast-util-sanitize` drops a disallowed ELEMENT but KEEPS its children, which
 * is right for `<div>` and wrong for these: measured on a parsed page, a
 * `<style>body{color:red}</style>` in a stored `.html` file becomes the literal
 * text `body{color:red}` at the top of the rendered page, and `<title>` does the
 * same. Nothing is executed — the isolation and the policy both hold — but the
 * reader is shown a stylesheet as if it were the document's first paragraph.
 *
 * Removing the element AND its subtree before sanitising fixes that. It cannot
 * weaken anything: the step only deletes nodes, so every node the sanitizer sees
 * is a node it would have seen anyway, and it never runs on a tree the sanitizer
 * has already approved.
 *
 * `script` is listed for completeness rather than necessity (its text is already
 * dropped, measured), because a set that is obviously "the raw-text elements"
 * is easier to keep right than one with a documented exception in it.
 */
const RAW_TEXT_ELEMENTS: ReadonlySet<string> = new Set([
  'head',
  'script',
  'style',
  'title',
  'noscript',
  'template',
]);

/** Is this child an element that must be removed whole? */
function isRawTextElement(node: RootContent): boolean {
  return node.type === 'element' && RAW_TEXT_ELEMENTS.has(node.tagName);
}

/** Remove every raw-text element, at every depth. */
function dropRawTextElements(parent: Root | Element): void {
  parent.children = parent.children.filter((child) => !isRawTextElement(child));
  for (const child of parent.children) {
    if (child.type === 'element') dropRawTextElements(child);
  }
}

/** What a markup render produced, and what the reader has to be told about it. */
export interface MarkupRender {
  readonly fragment: DocumentFragment;
  /**
   * True when the document asks for an image by address rather than carrying it.
   *
   * The policy this document is served under admits only `blob:` and `data:` for
   * `img-src`, so the request never happens — which is INTENDED: a remote fetch
   * from a preview is a read receipt for a private file, sent to whoever wrote
   * the document, and one to this server reached its API. It is reported rather
   * than repaired: a reader who is not told sees only a broken image and blames
   * the viewer.
   */
  readonly remoteContent: boolean;
  /** True when a drawing, or another file that is no photo, was taken out of a `srcset`. */
  readonly drawingsRemoved: boolean;
}

/** Is this a code block that declares its language, as `rehype-highlight` reads it? */
function isHighlightable(node: Element, parent: Root | Element): boolean {
  const classes = node.properties.className;
  return (
    node.tagName === 'code' &&
    parent.type === 'element' &&
    parent.tagName === 'pre' &&
    Array.isArray(classes) &&
    classes.some((name) => typeof name === 'string' && name.startsWith('language-'))
  );
}

/**
 * What the highlighter would be given for this block, in bytes, or `Infinity` when it
 * is more than `available` or has a line no grammar gets through.
 *
 * Two bytes for every element inside: the highlighter reads a block by walking it, and
 * thousands of empty elements around no text would otherwise cost nothing here. The walk
 * ends where the budget does, so a long document of large blocks is not read for nothing.
 */
function highlightCost(block: Element, available: number): number {
  let cost = 0;
  let text = '';
  const waiting: RootContent[] = [block];
  for (let node = waiting.pop(); node; node = waiting.pop()) {
    if (node.type === 'text') {
      if (node.value.length > available) return Number.POSITIVE_INFINITY;
      cost += utf8Length(node.value);
      text += node.value;
    } else if (node.type === 'element') {
      if (node !== block) cost += 2;
      // Before they are copied: blocks inside one another would each copy the rest.
      if (node.children.length > available) return Number.POSITIVE_INFINITY;
      for (const child of [...node.children].reverse()) waiting.push(child);
    }
    if (cost > available) return Number.POSITIVE_INFINITY;
  }
  return hasLongLine(text) ? Number.POSITIVE_INFINITY : cost;
}

/**
 * Leaves the highlighter at most {@link HIGHLIGHT_AUTO_MAX_BYTES} of this document, and
 * says whether that is anything at all.
 *
 * One bound for the code blocks TOGETHER, taken in document order. A bound for each
 * would bound nothing: a stored page may be 25 MiB, and a hundred blocks just under it
 * hold the page for a minute. A block that does not fit is marked `no-highlight`, which
 * is the class `rehype-highlight` passes over, and stays plain text.
 *
 * The answer decides whether the highlighter is downloaded: with `detect: false` it acts
 * only on a `<code>` in a `<pre>` carrying a `language-*` class, so for a document
 * without one, which is most of them, ~890 KiB of grammars stay off the wire. The class
 * survives sanitising: the default schema allows `className` on `code` restricted to
 * `language-*`, the same allowance that makes GitHub's fenced blocks work.
 */
function boundHighlighting(tree: Root): boolean {
  let available = HIGHLIGHT_AUTO_MAX_BYTES;
  const visit = (parent: Root | Element): void => {
    for (const child of parent.children) {
      if (child.type !== 'element') continue;
      if (isHighlightable(child, parent)) {
        const cost = highlightCost(child, available);
        if (cost <= available) {
          available -= cost;
          found = true;
          // Its children are about to be replaced by coloured text.
          continue;
        }
        child.properties.className = ['no-highlight'];
      }
      visit(child);
    }
  };
  let found = false;
  visit(tree);
  return found;
}

/**
 * A reference the frame's policy refuses: anything a browser would FETCH.
 *
 * F-10 made this the whole rule. `img-src` (`server/src/config/sandboxCsp.ts`)
 * is `blob:` and `data:` and nothing else, so every other address a rendered
 * document names is withheld — a third party's, this server's own, and a
 * relative path alike. The predicate used to report a DIFFERENT origin only,
 * because `img-src 'self'` once fetched the rest; inside a sandboxed document
 * `'self'` names this server, which is how `![](/api/v1/…)` reached the API.
 * A stored file has no files beside it, so a relative image was a broken one
 * then too; now it is refused, and the reader is told.
 *
 * RESOLVED rather than prefix-matched, because a prefix list is not the grammar
 * the URL parser implements: after a special scheme's colon ANY two characters
 * drawn from `/` and `\` enter the authority (`https:\\host/x` is
 * `https://host/x`), and `hast-util-sanitize` passes those spellings, because its
 * protocol check reads only as far as the colon (measured against the installed
 * library). Resolving needs no regular expression either, which the obvious
 * pattern would (flagged by `eslint-plugin-security` as potentially
 * super-linear).
 *
 * Three values make no request and are NOT reported. An empty value fetches
 * nothing (HTML's image update steps stop there) although it would resolve to
 * this document's own address. A value `URL` refuses (`http://`) is not a
 * request. And `data:` and `blob:` are what the policy admits — though which
 * mechanism spares them depends on the attribute: on `src`, the default sanitize
 * schema pins `protocols.src = ['http','https']`, so such a value is STRIPPED
 * before any DOM exists; on `srcSet` that schema names no protocols, so the
 * candidate survives whole and RENDERS, and announcing it as withheld would be a
 * lie.
 */
function isWithheldReference(value: string, base: URL): boolean {
  if (value === '') return false;
  let resolved: URL;
  try {
    resolved = new URL(value, base);
  } catch {
    return false;
  }
  return resolved.protocol !== 'blob:' && resolved.protocol !== 'data:';
}

/** HTML's ASCII whitespace: tab, line feed, form feed, carriage return, space. */
function isAsciiWhitespace(character: string): boolean {
  return (
    character === ' ' ||
    character === '\t' ||
    character === '\n' ||
    character === '\f' ||
    character === '\r'
  );
}

/** One candidate of a `srcset`: its URL, and that URL with its descriptors as written. */
interface SrcsetCandidate {
  readonly url: string;
  readonly text: string;
}

/**
 * Every candidate in a `srcset` value, found the way HTML's own "parse a srcset
 * attribute" algorithm finds them.
 *
 * The parse matters more now that EVERY non-inline reference is reported: a
 * DESCRIPTOR (`2x`, `640w`) mistaken for a URL resolves as a relative path, and
 * the banner would sit beside every responsive image there is. So, exactly as a
 * browser does: skip whitespace and commas; take the run of non-whitespace
 * characters as the URL (a `data:` URL keeps its commas); if that run ends in
 * commas they end the candidate and are dropped from it, with no descriptors;
 * otherwise skip the
 * descriptors up to the next comma that is not inside parentheses. Linear, one
 * pass, and no regular expression.
 */
function srcsetCandidates(value: string): SrcsetCandidate[] {
  const candidates: SrcsetCandidate[] = [];
  let position = 0;
  while (position < value.length) {
    while (
      position < value.length &&
      (isAsciiWhitespace(value.charAt(position)) || value.charAt(position) === ',')
    ) {
      position += 1;
    }
    if (position >= value.length) break;

    const start = position;
    while (position < value.length && !isAsciiWhitespace(value.charAt(position))) position += 1;
    let end = position;
    if (value.charAt(end - 1) === ',') {
      // Trailing commas end the candidate, with no descriptors, and are NOT part
      // of the URL: kept, they would make `https://host:8443,` or `http://[::1],`
      // unparseable, and an image the browser does request would go unreported.
      // The run cannot be ALL commas: the skip above stopped on a character that
      // is neither a comma nor a space.
      while (value.charAt(end - 1) === ',') end -= 1;
      const url = value.slice(start, end);
      candidates.push({ url, text: url });
      continue;
    }

    let inParentheses = false;
    while (position < value.length) {
      const character = value.charAt(position);
      if (inParentheses) {
        if (character === ')') inParentheses = false;
      } else if (character === '(') {
        inParentheses = true;
      } else if (character === ',') {
        break;
      }
      position += 1;
    }
    // `trim` would take more than HTML's white space: behind a no-break space an address is
    // relative, and it was judged as that. Written back without it, it would be another.
    let textEnd = position;
    while (isAsciiWhitespace(value.charAt(textEnd - 1))) textEnd -= 1;
    candidates.push({ url: value.slice(start, end), text: value.slice(start, textEnd) });
  }
  return candidates;
}

/**
 * The `data:` pictures a document may carry in a `srcset`: the formats that are only
 * pixels. The URL is matched as the browser resolves it, in any case.
 */
const INLINE_PICTURE = /^data:image\/(?:png|jpeg|gif|webp|avif|bmp)[;,]/i;

/** Would a browser take this candidate from the document itself, as anything but pixels? */
function isInlineDrawing(url: string, base: URL): boolean {
  let resolved: URL;
  try {
    resolved = new URL(url, base);
  } catch {
    return false;
  }
  return resolved.protocol === 'data:' && !INLINE_PICTURE.test(resolved.href);
}

/**
 * Takes every inline drawing out of the document's `srcset` attributes, and says
 * whether there was one.
 *
 * `srcset` is the one attribute through which a document can hand the browser a `data:`
 * URL: on `src` the sanitizer drops the scheme, and it names no schemes for `srcSet`. A
 * drawing that comes in this way is drawn unasked, and `image.ts` tells why a stored SVG
 * is not. Remote, relative and `blob:` candidates are left for the policy to refuse and
 * the reader to be told about; a value with nothing to take out is left as written.
 *
 * On the TREE and not on the DOM: an element given a `srcset` starts loading it at once.
 */
function dropInlineDrawings(parent: Root | Element, base: URL): boolean {
  let removed = false;
  for (const child of parent.children) {
    if (child.type !== 'element') continue;
    const { srcSet } = child.properties;
    if (typeof srcSet === 'string') {
      const candidates = srcsetCandidates(srcSet);
      const kept = candidates.filter(({ url }) => !isInlineDrawing(url, base));
      if (kept.length < candidates.length) {
        removed = true;
        child.properties.srcSet = kept.map(({ text }) => text).join(', ');
      }
    }
    if (dropInlineDrawings(child, base)) removed = true;
  }
  return removed;
}

/**
 * Does this element ask the browser for something the policy will refuse?
 *
 * Both attributes on every element, rather than one attribute per tag name,
 * because the pairing is what a per-tag rule keeps getting wrong: `srcset` is a
 * LIST, and its fetched candidate is very often not the first one, so testing the
 * whole attribute value finds nothing for `srcset="inline 1x, https://… 2x"`. An
 * ABSENT attribute is no reference; `getAttribute` says so with `null`.
 *
 * It can over-report one shape: a `<picture>` whose `<source>` the browser
 * selects, beside an `<img src>` fallback that is therefore never fetched. Which
 * candidate a browser picks depends on media queries and formats the frame
 * cannot evaluate here, and the fallback IS an image this document refers to and
 * that is not loaded, so the sentence stays true.
 *
 * `HTMLElement` and not `Element`: this module imports `Element` FROM HAST, so
 * the bare name means a syntax tree node here — the same trap
 * {@link itemLabel} carries the note for, and one `tsc` catches while the
 * vitest suite never could.
 */
function referencesRemoteContent(element: HTMLElement, base: URL): boolean {
  const src = element.getAttribute('src');
  if (src !== null && isWithheldReference(src, base)) return true;
  return srcsetCandidates(element.getAttribute('srcset') ?? '').some(({ url }) =>
    isWithheldReference(url, base),
  );
}

/**
 * The longest accessible name a task item may contribute, in characters.
 *
 * A list item can be a paragraph, and an accessible name is read out in full
 * before anything else about the control — so an unbounded one turns a checkbox
 * into a minute of speech. Cut with an ellipsis rather than at a word boundary:
 * the item's own text follows immediately and carries the rest.
 */
const MAX_CHECKBOX_LABEL_LENGTH = 120;

/** The name for a checkbox that has no list item to take one from. */
const UNNAMED_CHECKBOX_LABEL = 'Checkbox in this document';

/** List elements whose text belongs to a NESTED item rather than to this one. */
const NESTED_LIST_TAGS: ReadonlySet<string> = new Set(['ul', 'ol']);

/**
 * The accessible name for the checkboxes of one list item: the item's own text.
 *
 * Read no further than a name may be long, and never into another item, wherever it
 * stands: items can be nested by the hundred, and each would read all that is below it.
 *
 * Nested lists are skipped too, because a task with sub-tasks under it would
 * otherwise take the whole subtree as its name — the deeper the list, the longer
 * the name, and the outermost item would recite the entire branch.
 *
 * The parameter is an `HTMLElement` rather than a DOM `Element`, and that is not
 * a preference: this module imports `Element` FROM HAST, so the bare name means
 * a syntax tree node here and a DOM element three lines later would compile
 * against the wrong type entirely — measured, as two type errors that the vitest
 * suite could never have shown, because it does not type-check.
 */
function itemLabel(item: HTMLElement): string {
  const texts = item.ownerDocument.createTreeWalker(
    item,
    NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT,
    (node) => {
      if (node.nodeType === Node.TEXT_NODE) return NodeFilter.FILTER_ACCEPT;
      const tag = (node as HTMLElement).tagName.toLowerCase();
      const nested = tag === 'li' || (node.parentNode === item && NESTED_LIST_TAGS.has(tag));
      return nested ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_SKIP;
    },
  );
  let label = '';
  // Measured as it will be shown, white space collapsed: a cut made on the raw text
  // would lose a name that stands behind a page of blank lines.
  while (label.trimEnd().length <= MAX_CHECKBOX_LABEL_LENGTH) {
    const next = texts.nextNode();
    if (next === null) return label.trimEnd() || UNNAMED_CHECKBOX_LABEL;
    label = `${label}${next.nodeValue ?? ''}`.replace(/\s+/g, ' ').trimStart();
  }
  return `${label.slice(0, MAX_CHECKBOX_LABEL_LENGTH)}\u2026`;
}

/**
 * Give every rendered checkbox an accessible name.
 *
 * A REAL defect, found by the accessibility gate scanning inside the preview
 * frame and fixed here rather than excluded there. Two kinds of checkbox reach
 * this point and both arrive unnamed:
 *
 *   * GFM's task-list marker. `remark-gfm` emits
 *     `<input type="checkbox" disabled>` and puts the task's text NEXT TO it, as
 *     a sibling of the input rather than as a label — so a screen reader
 *     announces "checkbox, checked" with nothing saying what is checked. axe
 *     grades that `critical`, and it fires on the plainest README there is.
 *   * A form field the sanitizer neutralised. The default schema rewrites every
 *     surviving `<input>` into a disabled checkbox, which is how a stored HTML
 *     document's form is defused; those have no list item to take a name from
 *     and get {@link UNNAMED_CHECKBOX_LABEL}.
 *
 * `aria-label` rather than a wrapping `<label>`: the announcement is the same,
 * and restructuring the sanitized tree to move nodes inside a new element is a
 * far larger change to make on markup a document controls. The state is left
 * alone — `checked` and `disabled` are what a reader needs after the name, and
 * neither `role="presentation"` nor `aria-hidden` could keep them.
 *
 * Runs on the DOM rather than on the hast tree, beside the `rel` pass below, for
 * one reason: the text it reads is the item's RENDERED text, and computing that
 * from a tree would be a second, divergent implementation of `textContent`.
 */
function nameCheckboxes(fragment: DocumentFragment): void {
  // Each item is read ONCE, however many checkboxes it holds: the sanitizer turns every
  // `<input>` of a stored page into one, and an item of 2,000 was read 2,000 times.
  const labels = new Map<HTMLElement, string>();
  for (const checkbox of fragment.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')) {
    const item = checkbox.closest('li');
    let label = item ? labels.get(item) : UNNAMED_CHECKBOX_LABEL;
    if (item && label === undefined) {
      label = itemLabel(item);
      labels.set(item, label);
    }
    checkbox.setAttribute('aria-label', label ?? UNNAMED_CHECKBOX_LABEL);
  }
}

/**
 * Turns the children of `node` into DOM nodes inside `parent`.
 *
 * `toDom` makes one element at a time, childless, and each is put into its parent
 * BEFORE its own children are. Given the whole tree it works from the inside out, and
 * the browser visits all of a subtree each time that is inserted: 20,000 checkboxes 400
 * levels deep, a file of 140 KB, held Chromium for 4 s and WebKit for 10. This way every
 * node is inserted once, whatever the depth.
 *
 * Text that only a comment divided is put back together. The sanitizer drops the
 * comments, and WebKit laid out 240,000 neighbouring pieces for over 40 s.
 *
 * A document may come to nothing here (a file that is one comment, or a page with an
 * empty body): the parent then stays empty, which is the truth about the file.
 *
 * @throws {MarkupLimitError} past {@link HTML_PREVIEW_MAX_DEPTH} levels.
 */
function appendChildren(doc: Document, parent: ParentNode, node: Root | Element, level = 1): void {
  let text = '';
  const endText = (): void => {
    if (text !== '') parent.append(text);
    text = '';
  };
  for (const child of node.children) {
    if (child.type === 'text') {
      text += child.value;
    } else if (child.type === 'element') {
      endText();
      if (level > HTML_PREVIEW_MAX_DEPTH) throw new MarkupLimitError();
      const element = toDom({ ...child, children: [] }, { document: doc }) as HTMLElement;
      parent.append(element);
      appendChildren(doc, element, child, level + 1);
    }
  }
  endText();
}

/**
 * Sanitize a hast tree, highlight it, and turn it into DOM nodes.
 *
 * The one entry point both markup renderers use. Anything added here reaches
 * both; anything added to only one of them is a divergence in the half where the
 * security properties live, which is why this function takes the parsed tree
 * rather than the text.
 */
export async function renderSanitizedMarkup(doc: Document, tree: Root): Promise<MarkupRender> {
  dropRawTextElements(tree);

  let sanitized = unified().use(rehypeSanitize).runSync(tree);
  boundTables(sanitized);

  // Parsed once. Every image candidate of the document is resolved against it.
  const base = new URL(doc.baseURI);
  const drawingsRemoved = dropInlineDrawings(sanitized, base);

  if (boundHighlighting(sanitized)) {
    const { default: rehypeHighlight } = await import('rehype-highlight');
    // `detect: false`: highlight a fenced block only when the document SAYS what
    // language it is. Automatic detection guesses, and a guess that is wrong
    // colours a shell script as Perl — which reads as a broken viewer rather
    // than as an absent feature. An unknown language degrades to no
    // highlighting, with no error, which is the intended graceful path.
    // Narrowed back to `Root`: a bare `unified()` carries no parser, so its
    // `runSync` is typed as returning `Node`. `rehype-highlight` is a
    // hast-to-hast transform over the tree just handed to it, so this states the
    // pipeline's own contract rather than an assumption about someone's data.
    sanitized = unified().use(rehypeHighlight, { detect: false }).runSync(sanitized) as Root;
  }

  const fragment = doc.createDocumentFragment();
  appendChildren(doc, fragment, sanitized);

  // Every link is opened by the APPLICATION, after the user confirms, and this
  // frame is granted neither `allow-popups` nor `allow-top-navigation`, so it
  // could not follow one itself. `rel` is still set, because the day a link is
  // opened by anything else, these are the three tokens that should already be
  // on it: no opener handle, no referrer, and no endorsement of a document
  // nobody in this project wrote.
  for (const anchor of fragment.querySelectorAll('a')) {
    anchor.setAttribute('rel', 'noopener noreferrer nofollow');
  }

  nameCheckboxes(fragment);

  // Every element carrying either attribute, not `img[src]` alone. The default
  // sanitize schema allows `<picture>` and `<source>`, allows `source: ['srcSet']`,
  // and applies NO protocol filter to `srcSet` (its `protocols` map names `src`,
  // `href`, `cite` and `longDesc` only) — so a remote `<picture><source srcset>`
  // survives whole, is refused by `img-src`, and used to leave the reader a
  // broken image and no sentence explaining it, which is the exact outcome the
  // notice below exists to prevent.
  //
  // An ATTRIBUTE selector rather than a list of tag names, because the schema is
  // the thing that decides which elements can carry these and it is not ours: it
  // allows `source[srcSet]` today and admits nothing else, but a version that
  // also allowed `source[src]`, or `img[srcSet]`, would silently reopen this. The
  // sweep costs one pass. `blob:`, `data:`, an empty value and one `URL` refuses
  // all fail {@link isWithheldReference}, so a document carrying its pictures
  // inline raises nothing; every address it would have to FETCH raises the
  // notice, this server's own included.
  //
  // Telling the reader is the ENTIRE fix here. `img-src` in
  // `packages/server/src/config/sandboxCsp.ts` names no host and no `'self'`, and
  // must not gain either; the request is already blocked, and what was missing
  // was the sentence.
  const remoteContent = [...fragment.querySelectorAll<HTMLElement>('[src], [srcset]')].some(
    (element) => referencesRemoteContent(element, base),
  );

  return { fragment, remoteContent, drawingsRemoved };
}

/** The sentence a reader sees when a document refers to images it does not carry. */
export const REMOTE_CONTENT_NOTICE =
  'This document refers to images that are not stored inside it. They are not loaded: a preview fetches no image from the network, so nobody, including whoever wrote the document, learns that you opened your copy.';

/** The sentence a reader sees when {@link MarkupRender.drawingsRemoved} is true. */
export const DRAWINGS_REMOVED_NOTICE =
  'This document carries a drawing, or another kind of file, in the place of a picture. It is not shown, because a drawing can make the page slow.';
