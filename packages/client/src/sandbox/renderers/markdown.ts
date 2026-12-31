import { unified } from 'unified';
import remarkParse from 'remark-parse';
import remarkGfm from 'remark-gfm';
import remarkRehype from 'remark-rehype';
import rehypeRaw from 'rehype-raw';
import { decodeDocumentText } from '../decode';
import { documentShell, el, notice } from '../dom';
import {
  HTML_PREVIEW_MAX_ELEMENTS,
  MARKDOWN_AUTO_MAX_BYTES,
  MARKDOWN_AUTO_MAX_ELEMENTS,
  MarkupLimitError,
  maxAttributeCharacters,
  ON_REQUEST_MAX_BYTES,
  utf8Length,
} from './limits';
import { withParseLimits } from './parseLimits';
import { DRAWINGS_REMOVED_NOTICE, REMOTE_CONTENT_NOTICE, renderSanitizedMarkup } from './pipeline';
import { isTooComplex, plainView, refusedView, SLOW_FILE, togglePair } from './plain';

/**
 * Markdown, rendered the way GitHub renders it.
 *
 * That is a security statement as much as a typographic one. The sanitizer this
 * pipeline ends in — `rehype-sanitize` with its DEFAULT schema — is modelled on
 * GitHub's own `SanitizationFilter`, so "make a README look like a README" and
 * "let nothing hostile through" are the same configuration rather than two
 * settings pulling against each other. Tables, task lists, strikethrough,
 * autolinks and footnotes survive because GitHub allows them; `<script>`, `on*`
 * handlers, `javascript:` URLs and `style` attributes do not, because GitHub does
 * not.
 *
 * ---------------------------------------------------------------------------
 * WHY `rehype-raw`, AND WHY IT IS SAFE HERE
 * ---------------------------------------------------------------------------
 *
 * Markdown may contain literal HTML, and a README that says `<img src="badge">`
 * means it. `remark-rehype` with `allowDangerousHtml` carries that HTML through
 * as RAW nodes, and `rehype-raw` re-parses them into real elements — which is
 * exactly what makes them reachable by the sanitizer that runs next. Without
 * `rehype-raw` the raw HTML would either be dropped (a README that renders wrong)
 * or emitted unparsed (a README that renders as an injection). Parsing it and
 * then sanitising it is the only ordering that is both correct and safe, and it
 * is the ordering `renderSanitizedMarkup` enforces for both markup formats.
 *
 * A markdown-NATIVE `[text](javascript:alert(1))` never touches `rehype-raw` at
 * all — it arrives through `remark-rehype` as an ordinary link node — and is
 * stripped by the same sanitizer. That is the likelier real-world vector of the
 * two, and it is covered by the same single step rather than by a second check.
 */

/** What the count below reads of a Markdown syntax tree, whichever node it is at. */
interface MarkdownNode {
  readonly type: string;
  readonly children?: readonly MarkdownNode[];
  readonly identifier?: string;
  readonly url?: string;
  readonly title?: string | null | undefined;
}

/** Every node of the tree, in document order, without recursion. */
function* everyNode(tree: MarkdownNode): Generator<MarkdownNode> {
  const waiting = [tree];
  for (let node = waiting.pop(); node; node = waiting.pop()) {
    yield node;
    for (const child of [...(node.children ?? [])].reverse()) waiting.push(child);
  }
}

/**
 * Refuses a Markdown document whose tree would multiply on its way to HTML.
 *
 * Two constructs do, before the parser that is counted ever sees them. A table is
 * padded to its header's width in every row, so 5 KB can describe 800,000 cells. And a
 * reference (`[text][a]`) is given the whole address and title of its definition, each
 * time. Both are known from the tree alone, so they are added up here first.
 */
function assertConvertible(tree: MarkdownNode, length: number, maxElements: number): void {
  const definitions = new Map<string, number>();
  for (const { type, identifier, url = '', title } of everyNode(tree)) {
    // The first definition of a name is the one the conversion uses.
    if (type === 'definition' && identifier !== undefined && !definitions.has(identifier)) {
      definitions.set(identifier, url.length + (title ?? '').length);
    }
  }
  let nodes = 0;
  let characters = 0;
  for (const { type, identifier, children = [] } of everyNode(tree)) {
    nodes += 1;
    if (type === 'table') nodes += children.length * (children[0]?.children?.length ?? 0);
    if (type === 'linkReference' || type === 'imageReference') {
      characters += definitions.get(identifier ?? '') ?? 0;
    }
  }
  if (nodes > maxElements || characters > maxAttributeCharacters(length)) {
    throw new MarkupLimitError();
  }
}

/** The formatted document, with what the reader has to be told about it above it. */
async function formatted(doc: Document, text: string, maxElements: number): Promise<HTMLElement[]> {
  const processor = unified()
    .use(remarkParse)
    .use(remarkGfm)
    .use(remarkRehype, { allowDangerousHtml: true })
    .use(rehypeRaw);
  const source = processor.parse(text);
  assertConvertible(source, text.length, maxElements);
  // `rehype-raw` runs every element through the HTML parser, those Markdown wrote too.
  const tree = withParseLimits(text.length, () => processor.runSync(source), maxElements);

  const { fragment, remoteContent, drawingsRemoved } = await renderSanitizedMarkup(doc, tree);
  const nodes: HTMLElement[] = [];
  if (remoteContent) nodes.push(notice(doc, REMOTE_CONTENT_NOTICE));
  if (drawingsRemoved) nodes.push(notice(doc, DRAWINGS_REMOVED_NOTICE));
  const article = el(doc, 'article', 'hv-markdown');
  article.append(fragment);
  nodes.push(article);
  return nodes;
}

/**
 * Render a markdown document: formatted when it is small, its source with a button
 * when it is larger, and its source alone past every limit.
 *
 * Asynchronous for exactly one reason: the syntax highlighter is loaded on
 * demand, and only for a document that actually contains a fenced block with a
 * declared language. A README without code — the commonest preview there is —
 * therefore never fetches the ~890 KiB of language grammars.
 */
export async function renderMarkdown(doc: Document, bytes: ArrayBuffer): Promise<HTMLElement> {
  const decoded = decodeDocumentText(bytes);
  const { text } = decoded;
  const shell = documentShell(doc, 'markdown');
  if (decoded.warning !== null) shell.append(notice(doc, decoded.warning));

  const size = utf8Length(text);
  if (size > ON_REQUEST_MAX_BYTES) {
    shell.append(...refusedView(doc, text, bytes.byteLength));
    return shell;
  }
  if (size > MARKDOWN_AUTO_MAX_BYTES) {
    const { toolbar, body } = togglePair(
      doc,
      ['Show the source', `Format this text ${SLOW_FILE}`],
      plainView(doc, text, bytes.byteLength),
      async () => {
        const view = el(doc, 'div');
        view.append(...(await formatted(doc, text, HTML_PREVIEW_MAX_ELEMENTS)));
        return view;
      },
    );
    shell.append(toolbar, body);
    return shell;
  }
  try {
    shell.append(...(await formatted(doc, text, MARKDOWN_AUTO_MAX_ELEMENTS)));
  } catch (error) {
    if (!isTooComplex(error)) throw error;
    shell.append(...refusedView(doc, text, bytes.byteLength));
  }
  return shell;
}
