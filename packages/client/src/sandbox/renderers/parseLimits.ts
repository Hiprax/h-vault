import { defaultTreeAdapter } from 'parse5';
import {
  HTML_PREVIEW_MAX_ATTRIBUTES,
  HTML_PREVIEW_MAX_ELEMENTS,
  HTML_PREVIEW_MAX_NODES,
  MarkupLimitError,
  maxAttributeCharacters,
} from './limits';

/**
 * Runs an HTML parse and stops it when it grows past what the viewer holds.
 *
 * ---------------------------------------------------------------------------
 * WHY THE COUNT IS TAKEN INSIDE THE PARSER
 * ---------------------------------------------------------------------------
 *
 * HTML repeats a formatting tag that was never closed in every later paragraph, with
 * all its attributes. Five kilobytes become 130,000 elements that way, eighty become
 * a million. No limit on the file's size separates that from an ordinary saved page,
 * and a count made on a copy of the text can be fooled: it would have to be a second
 * parser that agrees with the first about everything. The parser itself knows, one
 * node at a time.
 *
 * `html.ts` and `rehype-raw` both build their tree through parse5's shared
 * `defaultTreeAdapter`, an ordinary object read anew for each node, so replacing three
 * of its functions counts every node of either. That holds only while there is ONE
 * copy of parse5 in the bundle (`vendor-parse5`, and this package's own dependency on
 * it): with two, this would count nothing, and `sandbox-viewer-limits.test.ts`, which
 * goes through the real renderers, would say so.
 *
 * `run` must be SYNCHRONOUS: the originals are back before this returns, whatever
 * happened, so nothing else can parse under these counters.
 *
 * @param length The length of the document's text, for the limit on attributes.
 * @param maxElements The elements the document may become.
 * @throws {MarkupLimitError} as soon as one limit is passed.
 */
export function withParseLimits<T>(
  length: number,
  run: () => T,
  maxElements = HTML_PREVIEW_MAX_ELEMENTS,
): T {
  const original = { ...defaultTreeAdapter };
  const maxCharacters = maxAttributeCharacters(length);
  let nodes = 0;
  let elements = 0;
  let attributes = 0;
  let characters = 0;

  const countNode = (): void => {
    nodes += 1;
    if (nodes > HTML_PREVIEW_MAX_NODES) throw new MarkupLimitError();
  };

  defaultTreeAdapter.createElement = (tagName, namespace, attrs) => {
    countNode();
    elements += 1;
    attributes += attrs.length;
    for (const { name, value } of attrs) characters += name.length + value.length;
    if (
      elements > maxElements ||
      attributes > HTML_PREVIEW_MAX_ATTRIBUTES ||
      characters > maxCharacters
    ) {
      throw new MarkupLimitError();
    }
    return original.createElement(tagName, namespace, attrs);
  };
  defaultTreeAdapter.createCommentNode = (data) => {
    countNode();
    return original.createCommentNode(data);
  };
  defaultTreeAdapter.createTextNode = (value) => {
    countNode();
    return original.createTextNode(value);
  };

  try {
    return run();
  } finally {
    Object.assign(defaultTreeAdapter, original);
  }
}
