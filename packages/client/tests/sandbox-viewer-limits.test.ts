/**
 * What the document viewer refuses to do by itself (SEC-17).
 *
 * The frame has one thread, and a stored file decides how much work it asks of
 * it. Colouring source costs time with the square of its length, a formatting
 * tag that is never closed is repeated in every later paragraph, a table pads
 * every row to its header, and a drawing of one kilobyte can describe a billion
 * shapes. So the viewer colours and formats only small files unasked, offers a
 * button for larger ones, has a bound no button passes, and stops a parse that
 * grows past what a page may hold.
 *
 * Nothing here measures time. Every case asks for STRUCTURE: which view is
 * shown, whether a button is offered, what the highlighter was given, and how
 * often a text was read.
 */

import { defaultTreeAdapter } from 'parse5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/** What each expensive step was given, recorded by the watched real modules. */
const seen = vi.hoisted(() => ({
  highlighted: [] as string[],
  highlighterFails: false,
  markupHighlighterRuns: 0,
  markdownConversions: 0,
  conversionFails: null as Error | null,
}));

vi.mock('lowlight', async (importOriginal) => {
  const actual = await importOriginal<typeof import('lowlight')>();
  return {
    ...actual,
    createLowlight: (...args: Parameters<typeof actual.createLowlight>) => {
      const lowlight = actual.createLowlight(...args);
      return {
        ...lowlight,
        highlight: (...call: Parameters<typeof lowlight.highlight>) => {
          seen.highlighted.push(call[1]);
          if (seen.highlighterFails) throw new Error('the highlighter gave up');
          return lowlight.highlight(...call);
        },
      };
    },
  };
});

vi.mock('rehype-highlight', async (importOriginal) => {
  const actual = await importOriginal<typeof import('rehype-highlight')>();
  return {
    ...actual,
    default: (...args: Parameters<typeof actual.default>) => {
      seen.markupHighlighterRuns += 1;
      return actual.default(...args);
    },
  };
});

vi.mock('remark-rehype', async (importOriginal) => {
  const actual = await importOriginal<typeof import('remark-rehype')>();
  type Attach = (...args: unknown[]) => (...call: unknown[]) => unknown;
  return {
    ...actual,
    default: function (this: unknown, ...args: unknown[]) {
      const convert = (actual.default as unknown as Attach).apply(this, args);
      return (...call: unknown[]) => {
        seen.markdownConversions += 1;
        if (seen.conversionFails) throw seen.conversionFails;
        return convert(...call);
      };
    },
  };
});

import { renderHtml, HTML_PREVIEW_NOTICE } from '../src/sandbox/renderers/html';
import { renderImage } from '../src/sandbox/renderers/image';
import { HTML_PREVIEW_MAX_NODES, MarkupLimitError } from '../src/sandbox/renderers/limits';
import { renderMarkdown } from '../src/sandbox/renderers/markdown';
import { withParseLimits } from '../src/sandbox/renderers/parseLimits';
import { REMOTE_CONTENT_NOTICE } from '../src/sandbox/renderers/pipeline';
import { renderText } from '../src/sandbox/renderers/text';

/** Long enough for a busy machine; no case asserts how long anything took. */
const HANG_GUARD_MS = 120_000;
vi.setConfig({ testTimeout: HANG_GUARD_MS });

const KB = 1024;

function bytesOf(text: string): ArrayBuffer {
  const encoded = new TextEncoder().encode(text);
  const buffer = new ArrayBuffer(encoded.byteLength);
  new Uint8Array(buffer).set(encoded);
  return buffer;
}
const sizeOf = (text: string): number => new TextEncoder().encode(text).byteLength;

const html = (text: string) => renderHtml(document, bytesOf(text));
const markdown = (text: string) => renderMarkdown(document, bytesOf(text));
const code = (text: string, ext: string) => renderText(document, bytesOf(text), ext);

const buttonNames = (view: HTMLElement): string[] =>
  [...view.querySelectorAll('button')].map((button) => button.textContent);
const notices = (view: HTMLElement): string =>
  [...view.querySelectorAll('.hv-notice')].map((node) => node.textContent).join('\n');
const isFormatted = (view: HTMLElement): boolean => view.querySelector('.hv-markdown') !== null;
/** The document's text, when what is on screen is that text and nothing else. */
const shownSource = (view: HTMLElement): string | undefined =>
  view.querySelector('.hv-lines code')?.textContent;

function press(view: HTMLElement, name: RegExp): void {
  const button = [...view.querySelectorAll('button')].find((node) => name.test(node.textContent));
  if (!button) throw new Error(`no button matches ${String(name)}`);
  button.click();
}
const until = (check: () => void) => vi.waitFor(check, { timeout: HANG_GUARD_MS / 2 });

const COLOUR = /^Colour this text .*large file can make the page slow/;
const FORMAT = /^Format this text .*large file can make the page slow/;
const DRAW = /^Show the drawing .*drawing can make the page slow/;
/** The sentence for a document the viewer will not format, whoever asks. */
const REFUSED = /too large or too complex .*source is shown/;

/** Shown as its own source with the notice, and with nothing left to press. */
function expectRefused(view: HTMLElement, text: string): void {
  expect(notices(view)).toMatch(REFUSED);
  expect(buttonNames(view)).toEqual([]);
  expect(isFormatted(view)).toBe(false);
  // A long file's source is cut to the line cap; these all fit it.
  expect(shownSource(view) === text, 'the source is shown whole').toBe(true);
}

function expectFormatted(view: HTMLElement): void {
  expect(notices(view)).not.toMatch(REFUSED);
  expect(isFormatted(view)).toBe(true);
}

/** Source of exactly `bytes` bytes, in short lines that hold a keyword each. */
function sourceOf(bytes: number): string {
  const line = 'const a = 1; // x\n';
  return line.repeat(Math.ceil(bytes / line.length)).slice(0, bytes);
}

beforeEach(() => {
  seen.highlighted.length = 0;
  seen.highlighterFails = false;
  seen.markupHighlighterRuns = 0;
  seen.markdownConversions = 0;
  seen.conversionFails = null;
});

afterEach(() => {
  document.body.replaceChildren();
});

// ---------------------------------------------------------------------------
// Source files
// ---------------------------------------------------------------------------

describe('a source file', () => {
  it('is coloured unasked up to 10 KB, with no button', async () => {
    const text = sourceOf(10 * KB);
    const view = await code(text, 'js');
    expect(seen.highlighted).toEqual([text]);
    expect(view.querySelector('.hljs-keyword')).not.toBeNull();
    expect(buttonNames(view)).toEqual([]);
  });

  it('past 10 KB is plain text until its button is pressed, and plain again on request', async () => {
    const text = sourceOf(10 * KB + 1);
    const view = await code(text, 'js');
    expect(seen.highlighted).toEqual([]);
    expect(shownSource(view)).toBe(text);
    expect(view.querySelector('[class^="hljs"]')).toBeNull();
    expect(buttonNames(view)).toEqual([expect.stringMatching(COLOUR)]);
    expect(view.querySelector('.hv-gutter')).not.toBeNull();

    press(view, COLOUR);
    await until(() => expect(view.querySelector('.hljs-keyword')).not.toBeNull());
    expect(seen.highlighted).toEqual([text]);
    expect(shownSource(view)).toBe(text);

    press(view, /^Show plain text$/);
    expect(view.querySelector('.hljs-keyword')).toBeNull();
    press(view, COLOUR);
    await until(() => expect(view.querySelector('.hljs-keyword')).not.toBeNull());
    expect(seen.highlighted, 'coloured once, then kept').toEqual([text]);
  });

  it('counts bytes, not characters', async () => {
    const text = `// ${'é'.repeat(100)}\n`.repeat(51);
    expect(text.length).toBeLessThan(10 * KB);
    expect(sizeOf(text)).toBeGreaterThan(10 * KB);
    const view = await code(text, 'js');
    expect(seen.highlighted).toEqual([]);
    expect(buttonNames(view)).toEqual([expect.stringMatching(COLOUR)]);
  });

  it('offers the button up to 200 KB and nothing past it', async () => {
    const largest = await code(sourceOf(200 * KB), 'js');
    expect(buttonNames(largest)).toEqual([expect.stringMatching(COLOUR)]);

    const text = sourceOf(200 * KB + 1);
    const past = await code(text, 'js');
    expect(buttonNames(past)).toEqual([]);
    expect(shownSource(past)).toBe(text);
    expect(seen.highlighted).toEqual([]);
  });

  it('offers no button for a line over 1,000 characters', async () => {
    const lines = sourceOf(11 * KB);
    const at = await code(`${lines}\n${'x'.repeat(1_000)}\n`, 'js');
    expect(buttonNames(at)).toEqual([expect.stringMatching(COLOUR)]);
    const past = await code(`${lines}\n${'x'.repeat(1_001)}\n`, 'js');
    expect(buttonNames(past)).toEqual([]);
    expect(seen.highlighted).toEqual([]);
  });

  it('offers no button where there is no colour to give', async () => {
    const view = await code(sourceOf(20 * KB), 'txt');
    expect(buttonNames(view)).toEqual([]);
  });

  it('keeps the text, and says so, when colouring it on request fails', async () => {
    const text = sourceOf(11 * KB);
    const view = await code(text, 'js');
    seen.highlighterFails = true;
    press(view, COLOUR);
    await until(() => expect(notices(view)).toMatch(/could not be shown/));
    expect(shownSource(view)).toBe(text);
  });

  it('that cannot be coloured unasked is plain text, and nothing is said about it', async () => {
    seen.highlighterFails = true;
    const text = sourceOf(KB);
    const view = await code(text, 'js');
    expect(seen.highlighted).toHaveLength(1);
    expect(shownSource(view)).toBe(text);
    expect(view.querySelector('.hljs-keyword')).toBeNull();
    expect(notices(view)).toBe('');
    expect(buttonNames(view)).toEqual([]);
  });

  it('does not bring the colours back over the plain text the reader returned to', async () => {
    const text = sourceOf(11 * KB);
    const view = await code(text, 'js');
    press(view, COLOUR);
    press(view, /^Show plain text$/);
    await until(() => expect(seen.highlighted).toHaveLength(1));
    // The view that was asked for and then left is built; it must not appear.
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(view.querySelector('.hljs-keyword')).toBeNull();
    expect(buttonNames(view)).toEqual([expect.stringMatching(COLOUR)]);
  });
});

describe('a JSON file', () => {
  const nested = (depth: number, inside = '1') =>
    `${'['.repeat(depth)}${inside}${']'.repeat(depth)}`;
  /** One array 99 levels deep holding `count` numbers: 198 spaces before each. */
  const indented = (count: number) => nested(99, Array(count).fill('1').join(','));

  it('is indented down to 100 levels and shown as written past them', async () => {
    const at = await code(nested(100), 'json');
    expect(buttonNames(at)).toContain('Show original');
    expect(shownSource(at)).toContain('\n');

    const text = nested(101);
    const past = await code(text, 'json');
    expect(buttonNames(past)).toEqual([]);
    expect(shownSource(past)).toBe(text);
  });

  it('counts brackets, not the ones inside a string', async () => {
    const text = `{"a":"${'['.repeat(500)}\\"${'{'.repeat(500)}","b":1}`;
    const view = await code(text, 'json');
    expect(buttonNames(view)).toEqual(['Show original']);
    expect(shownSource(view)).toBe(JSON.stringify(JSON.parse(text), null, 2));
  });

  it('goes on counting after a string has ended', async () => {
    const at = await code(`["a \\" b",${nested(99)}]`, 'json');
    expect(buttonNames(at)).toContain('Show original');

    const text = `["a \\" b",${nested(100)}]`;
    const past = await code(text, 'json');
    expect(buttonNames(past)).toEqual([]);
    expect(shownSource(past)).toBe(text);
  });

  it('counts the levels of siblings once, however many there are', async () => {
    const view = await code(`[${Array(300).fill('[[1]]').join(',')}]`, 'json');
    expect(buttonNames(view)).toContain('Show original');
  });

  it('is shown as written when its indentation alone would pass 5 MB', async () => {
    const small = await code(indented(20_000), 'json');
    expect(buttonNames(small)).toContain('Show original');

    const text = indented(30_000);
    const past = await code(text, 'json');
    expect(buttonNames(past)).toEqual([]);
    expect(shownSource(past)).toBe(text);
  });

  it('counts the lines that brackets start as well as those that commas do', async () => {
    // Each inner list of 99 levels starts 198 lines and holds no comma: about 20 KB of spaces.
    const lists = (count: number) => `[${Array(count).fill(nested(99)).join(',')}]`;
    const small = await code(lists(200), 'json');
    expect(buttonNames(small)).toContain('Show original');

    const text = lists(300);
    const past = await code(text, 'json');
    expect(buttonNames(past)).toEqual([]);
    expect(shownSource(past)).toBe(text);
  });

  it('counts a value once, however many characters it has', async () => {
    const view = await code(nested(99, Array(5_000).fill('1234567890').join(',')), 'json');
    expect(buttonNames(view)).toContain('Show original');
  });

  it('adds up the indentation of every line of a JSON-lines file', async () => {
    const fits = await code(Array(100).fill(indented(100)).join('\n'), 'jsonl');
    expect(buttonNames(fits)).toContain('Show original');

    const text = Array(100).fill(indented(300)).join('\n');
    const past = await code(text, 'jsonl');
    expect(buttonNames(past)).not.toContain('Show original');
    expect(shownSource(past)).toBe(text);

    const deep = `{"a":1}\n${nested(101)}`;
    const oneDeepLine = await code(deep, 'ndjson');
    expect(buttonNames(oneDeepLine)).toEqual([]);
    expect(shownSource(oneDeepLine)).toBe(deep);
  });
});

// ---------------------------------------------------------------------------
// Markdown and stored web pages
// ---------------------------------------------------------------------------

/** `count` unclosed tags, each with an attribute that keeps it distinct. */
const unclosed = (count: number) =>
  Array.from({ length: count }, (_, i) => `<b a=${String(i)}>`).join('');
const paragraphs = (count: number) => '<p>x'.repeat(count);
/** One tag with a thousand attributes, repeated by the parser in every paragraph. */
const manyAttributes = (count: number) =>
  `<p><b ${Array.from({ length: 1_000 }, (_, i) => `a${String(i)}`).join(' ')}>${paragraphs(count)}`;

const README = [
  '# Project',
  '',
  '<p align="center"><img src="logo.png" alt="logo"><br><b>Fast</b> and <i>small</i></p>',
  '',
  '- [x] done',
  '- [ ] <kbd>Ctrl</kbd> next',
  '',
  '```js',
  'const a = 1;',
  '```',
  '',
  '| a | b |',
  '| - | - |',
  '| 1 | 2 |',
  '',
].join('\n');

describe('a Markdown file', () => {
  const words = (bytes: number) => 'word word word\n'.repeat(bytes).slice(0, bytes);

  it('is formatted unasked up to 5 KB, with no button', async () => {
    const view = await markdown(words(5 * KB));
    expectFormatted(view);
    expect(buttonNames(view)).toEqual([]);
  });

  it('past 5 KB is its source until its button is pressed, and the source again on request', async () => {
    const text = `${README}\n${words(5 * KB)}`;
    const view = await markdown(text);
    expect(isFormatted(view)).toBe(false);
    expect(shownSource(view)).toBe(text);
    expect(seen.markdownConversions).toBe(0);
    expect(notices(view)).toBe('');
    expect(buttonNames(view)).toEqual([expect.stringMatching(FORMAT)]);

    press(view, FORMAT);
    await until(() => expect(isFormatted(view)).toBe(true));
    expect(view.querySelector('h1')?.textContent).toBe('Project');
    // What a formatted document says about itself comes with the formatted view.
    expect(notices(view)).toBe(REMOTE_CONTENT_NOTICE);

    press(view, /^Show the source$/);
    expect(isFormatted(view)).toBe(false);
    expect(shownSource(view)).toBe(text);
    expect(notices(view)).toBe('');
  });

  it('offers the button up to 200 KB and nothing past it', async () => {
    expect(buttonNames(await markdown(words(5 * KB + 1)))).toHaveLength(1);
    expect(buttonNames(await markdown(words(200 * KB)))).toEqual([expect.stringMatching(FORMAT)]);
    const text = words(200 * KB + 1);
    expectRefused(await markdown(text), text);
    expect(seen.markdownConversions).toBe(0);
  });

  it('that is a README with HTML in it is formatted', async () => {
    const view = await markdown(README);
    expectFormatted(view);
    expect(view.querySelector('p[align="center"] b')?.textContent).toBe('Fast');
    expect(view.querySelectorAll('input[type="checkbox"]')).toHaveLength(2);
    expect(view.querySelector('code.hljs .hljs-keyword')?.textContent).toBe('const');
  });

  /** `a `, two hundred tags never closed, then paragraphs: ONE line of inline HTML. */
  const inline = (count: number) => `a ${unclosed(200)}${'<p>y '.repeat(count)}`;

  it.each([
    ['as one block of raw HTML', `<p>${unclosed(230)}${paragraphs(520)}`],
    ['as inline HTML of one paragraph', inline(660)],
  ])('whose unclosed tags multiply %s is shown as source', async (_label, text) => {
    expect(sizeOf(text)).toBeLessThanOrEqual(5 * KB);
    expectRefused(await markdown(text), text);
  });

  it.each([
    ['raw HTML', `<p>${unclosed(230)}${paragraphs(4_500)}`],
    ['inline HTML', inline(3_700)],
    ['a tag of a thousand attributes', manyAttributes(15_000)],
  ])('whose %s multiplies is its source again after the button too', async (_label, text) => {
    const view = await markdown(text);
    expect(notices(view)).toBe('');
    press(view, FORMAT);
    await until(() => expect(notices(view)).toMatch(REFUSED));
    expectRefused(view, text);
  });

  describe('with a table as wide as it is long', () => {
    const table = (columns: number, rows: number) =>
      `${'a|'.repeat(columns)}\n${'-|'.repeat(columns)}\n${'a\n'.repeat(rows)}`;

    it('is not converted at all, small enough to be formatted unasked or not', async () => {
      const small = table(625, 1_250);
      expect(sizeOf(small)).toBeLessThanOrEqual(5 * KB);
      expectRefused(await markdown(small), small);

      const large = table(625, 8_000);
      const view = await markdown(large);
      press(view, FORMAT);
      await until(() => expect(notices(view)).toMatch(REFUSED));
      expectRefused(view, large);
      expect(seen.markdownConversions).toBe(0);
    });

    it('may hold half as many cells unasked as on request', async () => {
      const cells = table(300, 200);
      expectRefused(await markdown(cells), cells);
      expectFormatted(await markdown(table(300, 150)));

      const padded = `${cells}\n${'word '.repeat(KB)}`;
      const view = await markdown(padded);
      press(view, FORMAT);
      await until(() => expect(isFormatted(view)).toBe(true));
      expect(view.querySelectorAll('td')).toHaveLength(300 * 200);
    });

    it('is still formatted at an ordinary size', async () => {
      const view = await markdown(table(10, 100));
      expectFormatted(view);
      expect(view.querySelectorAll('td')).toHaveLength(1_000);
    });
  });

  it('may become half as many elements unasked as on request', async () => {
    // 200 tags in each of 300 paragraphs: 60,000 elements.
    const text = `<p>${unclosed(200)}${paragraphs(300)}`;
    expectRefused(await markdown(text), text);

    const view = await markdown(`${text}\n\n${'word '.repeat(KB)}`);
    press(view, FORMAT);
    await until(() => expect(isFormatted(view)).toBe(true));
  });

  it.each([
    ['Chromium and WebKit', new RangeError('Maximum call stack size exceeded')],
    ['Firefox', Object.assign(new Error('too much recursion'), { name: 'InternalError' })],
  ])('nested deeper than the engine follows is shown as source: %s', async (_label, error) => {
    seen.conversionFails = error;
    expectRefused(await markdown('> deep'), '> deep');
  });

  it('that fails for another reason fails, instead of blaming the document', async () => {
    seen.conversionFails = new Error('a defect');
    await expect(markdown('# text')).rejects.toThrow('a defect');

    // After the button nothing else would report it: the source stays, and says so.
    const text = 'word '.repeat(2 * KB);
    const view = await markdown(text);
    press(view, FORMAT);
    await until(() => expect(notices(view)).toMatch(/could not be shown/));
    expect(notices(view)).not.toMatch(REFUSED);
    expect(shownSource(view)).toBe(text);
    expect(buttonNames(view)).toEqual([]);
  });

  it('that points ten thousand times at one long address is not converted', async () => {
    // Every reference is given the whole address and title again.
    const text = `[a]: https://example.org/${'x'.repeat(100 * KB)}\n\n${'[a]\n'.repeat(10_000)}`;
    const view = await markdown(text);
    press(view, FORMAT);
    await until(() => expect(notices(view)).toMatch(REFUSED));
    expect(seen.markdownConversions).toBe(0);
  });

  it('is measured by the first definition of a name, which is the one that is used', async () => {
    const long = `https://example.org/${'x'.repeat(100 * KB)}`;
    const uses = '[a]\n'.repeat(10_000);
    const view = await markdown(`[a]: ${long}\n\n${uses}\n[A]: y\n`);
    press(view, FORMAT);
    await until(() => expect(notices(view)).toMatch(REFUSED));
    expect(seen.markdownConversions).toBe(0);

    const harmless = await markdown(`[a]: y\n\n${uses}\n[A]: ${long}\n`);
    press(harmless, FORMAT);
    await until(() => expect(isFormatted(harmless)).toBe(true));
    expect(harmless.querySelectorAll('a[href="y"]')).toHaveLength(10_000);
  });

  it('of more parts than the viewer holds is not converted', async () => {
    // 150,000 of them: a paragraph of 50,000 words, each with an emphasis around it.
    const text = '*a* '.repeat(50_000);
    const view = await markdown(text);
    press(view, FORMAT);
    await until(() => expect(notices(view)).toMatch(REFUSED));
    expect(seen.markdownConversions).toBe(0);
    expect(shownSource(view)).toBe(text);
  });
});

describe('a stored web page', () => {
  it.each([
    ['unclosed tags in every later paragraph', `<p>${unclosed(230)}${paragraphs(520)}`],
    ['one tag of a thousand attributes', manyAttributes(49_000)],
    // A long file is allowed more characters, so here only the count of attributes stops it.
    [
      'a thousand attributes in a long file',
      `<!--${'x'.repeat(1_800_000)}-->${manyAttributes(1_100)}`,
    ],
    [
      'one very long attribute value',
      `<p><b title="${'t'.repeat(200 * KB)}">${paragraphs(90_000)}`,
    ],
    // Its paragraphs stay under the elements allowed: only the length of the value stops it.
    [
      'one very long attribute value in fewer paragraphs',
      `<p><b title="${'t'.repeat(200 * KB)}">${paragraphs(49_000)}`,
    ],
    ['one very long list attribute', `<p><b headers="${'a '.repeat(100 * KB)}">${paragraphs(120)}`],
    ['one very long attribute name', `<p><b data${'-a'.repeat(100 * KB)}>${paragraphs(2_000)}`],
    ['text and comments beyond counting', `<div>${'a<!>'.repeat(400_000)}`],
  ])('that grows past the limits is shown as source: %s', async (_label, text) => {
    const view = await html(text);
    expectRefused(view, text);
    // Nothing was formatted, so nothing is said about a formatted page.
    expect(notices(view)).not.toContain(HTML_PREVIEW_NOTICE);
  });

  it.each([
    ['5,000 paragraphs', '<p>An ordinary paragraph of text.</p>\n'.repeat(5_000), 'p', 5_000],
    [
      '40,000 elements with long class values',
      `<div class="${'layout-column '.repeat(8)}">x</div>\n`.repeat(40_000),
      'div',
      40_000,
    ],
    [
      '3,000 badly closed tags of an old page',
      '<p><font size=2 color=red><b>x</font></b> y\n'.repeat(1_500),
      'p',
      1_500,
    ],
    [
      '25 MB of pictures carried inside it',
      `<p><img src="data:image/png;base64,${'A'.repeat(256 * KB)}"></p>\n`.repeat(100),
      'img',
      100,
    ],
  ])('of %s is formatted', async (_label, text, selector, count) => {
    const view = await html(text);
    expectFormatted(view);
    expect(notices(view)).toContain(HTML_PREVIEW_NOTICE);
    expect(view.querySelectorAll(`.hv-markdown ${selector}`)).toHaveLength(count);
  });

  it.each([
    ['web page', html],
    ['Markdown file', markdown],
  ])('is formatted 512 levels deep and shown as source past them: a %s', async (_kind, render) => {
    const nested = (depth: number) => `${'<i>'.repeat(depth - 1)}x`;
    const at = await render(`<p>${nested(512)}`);
    expectFormatted(at);
    expect(at.querySelectorAll('.hv-markdown i')).toHaveLength(511);

    const past = `<p>${nested(513)}`;
    expectRefused(await render(past), past);
  });

  it('is put together from the outside in, so that depth does not multiply its parts', async () => {
    // Every insertion of a subtree makes the browser visit all of it, so what counts is
    // how many nodes are inserted WITH what is below them, not how many there are.
    let visited = 0;
    const count = (nodes: readonly unknown[]): void => {
      for (const node of nodes) {
        if (node instanceof Element || node instanceof DocumentFragment) {
          visited += 1 + node.querySelectorAll('*').length;
        }
      }
    };
    const append = Element.prototype.append;
    const appendChild = Node.prototype.appendChild;
    const spies = [
      vi.spyOn(Element.prototype, 'append').mockImplementation(function (this: Element, ...nodes) {
        count(nodes);
        append.apply(this, nodes);
      }),
      vi.spyOn(Node.prototype, 'appendChild').mockImplementation(function (this: Node, node) {
        count([node]);
        return appendChild.call(this, node);
      }),
    ];
    const depth = 100;
    const wide = 1_000;
    let view: HTMLElement;
    try {
      view = await html(`${'<div>'.repeat(depth)}${'<br>'.repeat(wide)}`);
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    expect(view.querySelectorAll('.hv-markdown *')).toHaveLength(depth + wide);
    // From the inside out it is over 100,000.
    expect(visited).toBeLessThan(10 * (depth + wide));
  });

  it.each([
    ['of blank lines', `<p>x${'\n'.repeat(3_000)}`],
    [
      'of blank lines and templates',
      `<p>x${'<template></template>'.repeat(30)}${'\n'.repeat(3_000)}`,
    ],
  ])('is not searched from every line to its end: a page %s', async (_kind, text) => {
    // A search for a line ending that is not there reads the rest of the page, so one
    // for each line costs the lines times the size.
    let searches = 0;
    const indexOf = String.prototype.indexOf;
    const spy = vi.spyOn(String.prototype, 'indexOf').mockImplementation(function (
      this: string,
      ...args
    ) {
      if (this.length >= text.length) searches += 1;
      return indexOf.apply(this, args);
    });
    let view: HTMLElement;
    try {
      view = await html(text);
    } finally {
      spy.mockRestore();
    }
    expectFormatted(view);
    expect(view.querySelector('.hv-markdown p')?.textContent.trim()).toBe('x');
    expect(searches).toBeLessThan(100);
  });

  it('shows what a page says to a browser without scripts as markup', async () => {
    const view = await html('<noscript><b>plain</b></noscript>');
    expect(view.querySelector('.hv-markdown b')?.textContent).toBe('plain');
  });

  it('keeps text that only a comment divided in one piece', async () => {
    const view = await html(`<div>${'a<!>'.repeat(1_000)}<b>c</b>${'d<!---->'.repeat(3)}</div>`);
    const division = view.querySelector('.hv-markdown div');
    expect([...(division?.childNodes ?? [])].map((node) => node.textContent)).toEqual([
      'a'.repeat(1_000),
      'c',
      'ddd',
    ]);
  });

  it('leaves the parser as it found it, after a refusal and after a page', async () => {
    const hostile = `<p>${unclosed(230)}${paragraphs(520)}`;
    expectRefused(await html(hostile), hostile);
    // Counters that outlived one file would refuse one of these.
    for (let i = 0; i < 3; i += 1) {
      expectFormatted(await html('<p>x</p>'.repeat(40_000)));
    }
  });
});

describe('the limit on the nodes of one parse', () => {
  const makeNodes = (count: number) => () => {
    for (let made = 0; made < count; made += 1) defaultTreeAdapter.createCommentNode('');
    return 'parsed';
  };

  it('admits exactly the limit and stops at one more, leaving the parser as it was', () => {
    const { createCommentNode } = defaultTreeAdapter;
    expect(withParseLimits(0, makeNodes(HTML_PREVIEW_MAX_NODES))).toBe('parsed');
    expect(() => withParseLimits(0, makeNodes(HTML_PREVIEW_MAX_NODES + 1))).toThrow(
      MarkupLimitError,
    );
    expect(defaultTreeAdapter.createCommentNode).toBe(createCommentNode);
  });
});

// ---------------------------------------------------------------------------
// Tables: a few cells can claim a grid of any size
// ---------------------------------------------------------------------------

describe('a table in a document', () => {
  const both = [
    ['web page', html],
    ['Markdown file', markdown],
  ] as const;
  const rows = (count: number, row: string) => `<table>${`<tr>${row}</tr>`.repeat(count)}</table>`;
  const spans = (view: HTMLElement, name: string) =>
    [...view.querySelectorAll(`.hv-markdown [${name}]`)].map((cell) => cell.getAttribute(name));

  describe.each(both)('of a %s', (_kind, render) => {
    it.each([
      // Each held one browser or more for 10 to over 40 seconds.
      ['rows of cells that claim everything', rows(60, '<td colspan=1000 rowspan=65534>a</td>')],
      ['one row far wider than any page', rows(1, '<td colspan=1000>a</td>'.repeat(100))],
      ['rows as wide as many', rows(30, '<td colspan=1000 rowspan=30>a</td>')],
    ])('is refused with %s', async (_label, text) => {
      expect(sizeOf(text)).toBeLessThan(5 * KB);
      expectRefused(await render(text), text);
    });

    it('is shown with the spans an ordinary one has', async () => {
      const text = `<table><tr><th colspan="100">Title</th></tr>${'<tr><td rowspan="2">a</td><td>b</td></tr><tr><td>c</td></tr>'.repeat(40)}</table>`;
      const view = await render(text);
      expectFormatted(view);
      expect(spans(view, 'colspan')).toEqual(['100']);
      expect(spans(view, 'rowspan')).toEqual(Array.from({ length: 40 }, () => '2'));
    });

    it('spans no more rows than there are, which looks the same', async () => {
      const text =
        '<table><tr><td rowspan="65534">a</td><td rowspan="0">b</td><td rowspan="2">c</td></tr>' +
        '<tr><td rowspan="9">d</td></tr><tr><td rowspan="1">e</td></tr></table>';
      const view = await render(text);
      expectFormatted(view);
      expect(
        [...view.querySelectorAll('.hv-markdown td')].map((cell) => [
          cell.textContent,
          cell.getAttribute('rowspan'),
        ]),
      ).toEqual([
        ['a', '3'],
        ['b', '3'],
        ['c', '2'],
        ['d', '2'],
        ['e', '1'],
      ]);
    });
  });

  it('is refused when many rows are spanned at once, each by a cell of its own', async () => {
    // 1,000 cells one column wide, all open in the last row: WebKit took 13 seconds.
    const text = rows(1_000, '<td rowspan=1000>a</td><td>b</td>');
    expectRefused(await html(text), text);
    expectFormatted(await html(rows(100, '<td rowspan=100>a</td><td>b</td>')));
  });

  it('is refused when one long row makes thousands of short ones as wide', async () => {
    const text = `<table><tr>${'<td>a'.repeat(3_000)}${'<tr><td>a'.repeat(3_000)}</table>`;
    expectRefused(await html(text), text);
  });

  it('counts together with the others of its document, and by itself', async () => {
    const one = rows(1, '<td colspan=1000>a</td>'.repeat(20));
    expectFormatted(await html(one));
    expectRefused(await html(one.repeat(10)), one.repeat(10));
    // The same cells in tables of an ordinary width are an ordinary page.
    expectFormatted(await html(rows(1, '<td colspan=10>a</td>'.repeat(20)).repeat(200)));
    // A table inside a cell is a table of its own: its rows are not those around it.
    const inner = rows(50, '<td>b</td>');
    expectFormatted(await html(rows(1, `<td colspan=1000>${inner}</td>`.repeat(20))));
  });

  it('of an ordinary large page is shown', async () => {
    const text = `<table><tr><th colspan=100>T</th></tr>${`<tr>${'<td>abc</td>'.repeat(10)}</tr>`.repeat(4_000)}</table>`;
    const view = await html(text);
    expectFormatted(view);
    expect(view.querySelectorAll('.hv-markdown tr')).toHaveLength(4_001);
  });

  it('is shown when a long one is grouped by twos from top to bottom', async () => {
    // Each group ends before the next begins: thousands of spans, one open at a time.
    const text = `<table>${'<tr><td rowspan="2">a</td><td>b</td></tr><tr><td>c</td></tr>'.repeat(3_000)}</table>`;
    const view = await html(text);
    expectFormatted(view);
    expect(view.querySelectorAll('.hv-markdown tr')).toHaveLength(6_000);
  });

  describe.each(both)('that a %s puts together wrongly', (_kind, render) => {
    // Inside `<math>` the parser leaves the parts of a table wherever they stand, and the
    // sanitizer takes the `<math>` away and keeps them. The browser then makes the rows
    // and cells that are missing, and those cost what written ones do.
    it.each([
      [
        'by cells between row groups',
        `<table><tr>${'<td colspan=1000>'.repeat(30)}<caption><math>${'<td/><tbody/>'.repeat(300)}`,
      ],
      [
        'by rows inside its cells',
        `<table>${`<tr><td colspan=1000 rowspan=26><math>${'<tr/>'.repeat(25)}</math>`.repeat(26)}`,
      ],
    ])('is refused, made too large %s', async (_label, text) => {
      expect(sizeOf(text)).toBeLessThan(5 * KB);
      expectRefused(await render(text), text);
    });
  });

  it('takes a field between two rows for a row', async () => {
    const text = (field: string) =>
      `<table><tr>${'<td>a</td>'.repeat(1_500)}</tr>${`<tr><td>b</td></tr>${field}`.repeat(1_000)}</table>`;
    const withFields = text('<input type=hidden>');
    expectRefused(await html(withFields), withFields);
    expectFormatted(await html(text('')));
  });

  it('takes a no-break space between two rows for a row, and white space for nothing', async () => {
    const text = (between: string) =>
      `<table><tr>${'<td>a</td>'.repeat(1_500)}</tr><caption><math>${`<tr><td>b</td></tr>${between}`.repeat(1_000)}</math></caption></table>`;
    expectRefused(await html(text('&nbsp;')), text('&nbsp;'));
    expectFormatted(await html(text(' \n\t')));
  });

  it('is refused with thousands of row groups that hold nothing', async () => {
    // Firefox makes every group as wide as the table: 90,000 of them took over 40 seconds.
    const groups = (count: number) =>
      `<table><tr>${'<td colspan=1000>a</td>'.repeat(20)}</tr>${'<tbody></tbody>'.repeat(count)}</table>`;
    expectRefused(await html(groups(1_000)), groups(1_000));
    // Each counts as exactly one row: seven rows are past the limit, six are not.
    expectRefused(await html(groups(6)), groups(6));
    expectFormatted(await html(groups(5)));
  });

  it('counts a field between two cells as one more column', async () => {
    const text = (field: string) =>
      `<table><tr>${`<td>a</td>${field}`.repeat(1_100)}</tr>${'<tr><td>b</td></tr>'.repeat(1_100)}</table>`;
    expectFormatted(await html(text('')));
    const twiceAsWide = text('<input type=hidden>');
    expectRefused(await html(twiceAsWide), twiceAsWide);
  });

  it('keeps only the parts that stand where a table has them; others are plain blocks', async () => {
    const view = await html(
      '<table><caption><math><td>loose</td><tbody><td>no row</td></tbody></math></caption>' +
        '<tr><td>cell<math><tr>row<td>inner</td></tr></math></td></tr></table>',
    );
    expectFormatted(view);
    const cells = [...view.querySelectorAll('.hv-markdown td')].map((cell) => cell.textContent);
    expect(cells).toEqual(['cellrowinner']);
    expect(view.querySelectorAll('.hv-markdown tr')).toHaveLength(1);
    expect(view.querySelector('.hv-markdown')?.textContent).toContain('loose');
    expect(view.querySelector('.hv-markdown')?.textContent).toContain('no row');
  });

  it('spans no further than its row group, as in the browser', async () => {
    const group = '<tbody><tr><td rowspan="0">a</td><td>b</td></tr><tr><td>c</td></tr></tbody>';
    const text = `<table>${group.repeat(1_000)}</table>`;
    const view = await html(text);
    // Spans that ran on to the end of the table would add up past the limit.
    expectFormatted(view);
    expect(new Set(spans(view, 'rowspan'))).toEqual(new Set(['2']));
  });

  it('takes a colspan past 1,000 for 1,000, as the browser does', async () => {
    expectFormatted(await html(rows(2_400, '<td colspan="99999999999">a</td>')));
    const past = rows(2_600, '<td colspan="99999999999">a</td>');
    expectRefused(await html(past), past);
  });

  it.each(['-5', 'abc', '0', ''])('takes a colspan of "%s" for one column', async (value) => {
    // Read as the browser reads it; taken for more, a harmless table would be refused.
    const text = rows(1_500, `<td colspan="${value}">a</td><td>b</td>`);
    expectFormatted(await html(text));
  });
});

// ---------------------------------------------------------------------------
// Code blocks inside Markdown and stored pages: one bound for the document
// ---------------------------------------------------------------------------

describe('the code blocks of one document', () => {
  const block = (bytes: number) => `<pre><code class="language-js">${sourceOf(bytes)}</code></pre>`;
  const coloured = (view: HTMLElement) => [...view.querySelectorAll('code.hljs')];

  it('share one bound: of a hundred 9 KB blocks the first is coloured', async () => {
    const view = await html(block(9 * KB).repeat(100));
    const blocks = [...view.querySelectorAll('pre > code')];
    expect(blocks).toHaveLength(100);
    expect(coloured(view)).toEqual([blocks[0]]);
    expect(blocks[99]?.textContent).toBe(sourceOf(9 * KB));
  });

  it('are coloured up to exactly 10 KB', async () => {
    expect(coloured(await html(block(10 * KB)))).toHaveLength(1);
    expect(coloured(await html(block(10 * KB + 1)))).toEqual([]);
  });

  it('are marked for the highlighter to pass over when they do not fit', async () => {
    const view = await html(`${block(9 * KB)}${block(9 * KB)}`);
    expect([...view.querySelectorAll('code')].map((node) => node.className)).toEqual([
      expect.stringContaining('hljs'),
      'no-highlight',
    ]);
  });

  it('take nothing from the bound with code that is in no block or names no language', async () => {
    const view = await html(
      `<p><code class="language-js">${sourceOf(9 * KB)}</code></p>` +
        `<pre><code>${sourceOf(9 * KB)}</code></pre>${block(9 * KB)}`,
    );
    const blocks = [...view.querySelectorAll('code')];
    expect(blocks).toHaveLength(3);
    expect(coloured(view)).toEqual([blocks[2]]);
  });

  it('are measured with the text inside their elements', async () => {
    const view = await html(
      `<pre><code class="language-js"><b><i>${sourceOf(11 * KB)}</i></b></code></pre>`,
    );
    expect(coloured(view)).toEqual([]);
  });

  it('are taken in document order, and one that does not fit leaves room for the next', async () => {
    const view = await html(`${block(4 * KB)}${block(8 * KB)}${block(4 * KB)}${block(4 * KB)}`);
    const blocks = [...view.querySelectorAll('pre > code')];
    expect(coloured(view)).toEqual([blocks[0], blocks[2]]);
  });

  it('stay plain when they are too large, and then no highlighter is loaded', async () => {
    const page = await html(block(11 * KB));
    expect(page.querySelector('pre > code')?.textContent).toBe(sourceOf(11 * KB));
    expect(coloured(page)).toEqual([]);

    const file = await markdown(`\`\`\`js\n${sourceOf(11 * KB)}\n\`\`\`\n`);
    press(file, FORMAT);
    await until(() => expect(isFormatted(file)).toBe(true));
    expect(coloured(file)).toEqual([]);
    expect(seen.markupHighlighterRuns).toBe(0);
  });

  it('stay plain with a line over 1,000 characters', async () => {
    const view = await html(
      `<pre><code class="language-js">const a = "${'x'.repeat(1_000)}";</code></pre>${block(100)}`,
    );
    expect(coloured(view)).toHaveLength(1);
    expect(coloured(view)[0]?.textContent).toBe(sourceOf(100));
  });

  it('count their elements too, which the highlighter walks one by one', async () => {
    // 6,000 empty elements around almost no text.
    const view = await html(
      `<pre><code class="language-js">${'<i></i>'.repeat(6_000)}const a = 1;</code></pre>`,
    );
    expect(coloured(view)).toEqual([]);
  });

  it('are coloured as before in a document that has only small ones', async () => {
    const view = await markdown('```js\nconst a = 1;\n```\n\n```\nplain\n```\n');
    expect(coloured(view)).toHaveLength(1);
    expect(view.querySelector('.hljs-keyword')?.textContent).toBe('const');
  });
});

// ---------------------------------------------------------------------------
// Checkboxes
// ---------------------------------------------------------------------------

describe('the names of checkboxes', () => {
  /** How much text was read from the page while `run` ran: one for each time, and its length. */
  async function textReads(run: () => Promise<unknown>): Promise<number> {
    let reads = 0;
    const spies = (
      [
        [Node.prototype, 'textContent'],
        [Node.prototype, 'nodeValue'],
        [CharacterData.prototype, 'data'],
      ] as const
    ).map(([owner, name]) => {
      const original = Object.getOwnPropertyDescriptor(owner, name);
      if (!original?.get) throw new Error(`${name} is not an accessor`);
      const read = original.get;
      Object.defineProperty(owner, name, {
        ...original,
        get(this: Node) {
          const text = read.call(this) as string | null;
          reads += 1 + (text?.length ?? 0);
          return text;
        },
      });
      return () => Object.defineProperty(owner, name, original);
    });
    try {
      await run();
    } finally {
      for (const restore of spies) restore();
    }
    return reads;
  }

  it('are read once for a list item that holds 2,000 of them', async () => {
    let view!: HTMLElement;
    const reads = await textReads(async () => {
      view = await html(`<ul><li>${'<input type="checkbox"> x '.repeat(2_000)}</li></ul>`);
    });
    const names = [...view.querySelectorAll('input')].map((box) => box.getAttribute('aria-label'));
    expect(names).toHaveLength(2_000);
    expect(new Set(names)).toEqual(new Set([`${'x '.repeat(60)}\u2026`]));
    // One item's text, not one item's text per checkbox (over 4,000,000 reads).
    expect(reads).toBeLessThan(20_000);
  });

  it('are read once from items nested in one another, however deep', async () => {
    // A `section` lets the next `<li>` open INSIDE the item instead of closing it.
    const depth = 200;
    const tail = 5_000;
    let view!: HTMLElement;
    const reads = await textReads(async () => {
      view = await html(
        `${'<li><input type="checkbox"><section>'.repeat(depth)}${' <br>'.repeat(tail)}`,
      );
    });
    const items = [...view.querySelectorAll('li')];
    expect(items).toHaveLength(depth);
    expect(items[0]?.contains(items[depth - 1] ?? null)).toBe(true);
    // Each item reading all that is below it would be over 1,000,000.
    expect(reads).toBeLessThan(4 * tail);
  });

  it('are cut past 120 characters, white space around them not counted', async () => {
    const view = await html(
      `<ul><li><input type="checkbox">${'x'.repeat(120)} <br> </li>` +
        `<li><input type="checkbox">${'y'.repeat(121)}</li></ul>`,
    );
    expect(
      [...view.querySelectorAll('input')].map((box) => box.getAttribute('aria-label')),
    ).toEqual(['x'.repeat(120), `${'y'.repeat(120)}\u2026`]);
  });

  it('are read no further than a name may be long', async () => {
    const reads = await textReads(() =>
      html(`<ul><li><input type="checkbox">${'word<br>'.repeat(20_000)}</li></ul>`),
    );
    expect(reads).toBeLessThan(5_000);
  });

  it('come from each item alone, without the items nested under it', async () => {
    const view = await markdown('- [ ] outer *part*\n  - [x] inner\n- [ ] last\n');
    expect(
      [...view.querySelectorAll('input')].map((box) => box.getAttribute('aria-label')),
    ).toEqual(['outer part', 'inner', 'last']);
  });

  it('do not end early on white space that is not shown', async () => {
    const view = await html(
      `<ul><li><input type="checkbox">${' \n'.repeat(500)}<b>after</b> the gap</li></ul>`,
    );
    expect(view.querySelector('input')?.getAttribute('aria-label')).toBe('after the gap');
  });
});

// ---------------------------------------------------------------------------
// Drawings
// ---------------------------------------------------------------------------

describe('a stored drawing', () => {
  const urls = globalThis.URL as unknown as { createObjectURL?: (blob: Blob) => string };
  let created: Blob[];

  beforeEach(() => {
    created = [];
    urls.createObjectURL = (blob) => {
      created.push(blob);
      return `blob:test/${String(created.length)}`;
    };
  });
  afterEach(() => {
    delete urls.createObjectURL;
  });

  const DRAWING = '<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>';

  it('is shown as its source, with no image made, until the drawing is asked for', async () => {
    const view = renderImage(document, bytesOf(DRAWING), 'svg');
    document.body.append(view);
    expect(view.classList.contains('hv-doc-image')).toBe(true);
    expect(view.querySelector('img')).toBeNull();
    expect(created).toEqual([]);
    expect(shownSource(view)).toBe(DRAWING);
    expect(view.querySelectorAll('.hv-notice')).toHaveLength(0);
    expect(buttonNames(view)).toEqual([expect.stringMatching(DRAW)]);

    press(view, DRAW);
    await until(() => expect(view.querySelector('img')).not.toBeNull());
    expect(view.querySelector('img')?.getAttribute('src')).toBe('blob:test/1');
    expect(created[0]?.type).toBe('image/svg+xml');
    expect(created[0]?.size).toBe(sizeOf(DRAWING));
    // It REPLACES the source, and the source can be had back.
    expect(view.querySelector('.hv-lines')).toBeNull();
    press(view, /^Show the source$/);
    expect(view.querySelector('img')).toBeNull();
    expect(shownSource(view)).toBe(DRAWING);
  });

  it('whose bytes are mostly not text says so above its source, and can still be drawn', async () => {
    const view = renderImage(document, new Uint8Array(64).fill(0xff).buffer, 'svg');
    expect(view.querySelectorAll('.hv-notice')).toHaveLength(1);
    expect(view.firstElementChild?.textContent).toMatch(/much of it is not valid UTF-8/);
    expect(shownSource(view)).toBe('\uFFFD'.repeat(64));
    expect(view.querySelector('img')).toBeNull();

    press(view, DRAW);
    await until(() => expect(view.querySelector('img')).not.toBeNull());
    expect(created[0]?.size).toBe(64);
    expect(notices(view)).toMatch(/much of it is not valid UTF-8/);
  });

  it('that cannot be drawn says so and still gives its source back', async () => {
    const view = renderImage(document, bytesOf('<svg'), 'svg');
    press(view, DRAW);
    await until(() => expect(view.querySelector('img')).not.toBeNull());
    view.querySelector('img')?.dispatchEvent(new Event('error'));
    expect(view.querySelector('img')).toBeNull();
    expect(notices(view)).toMatch(/could not be displayed as an image/);
    press(view, /^Show the source$/);
    expect(shownSource(view)).toBe('<svg');
  });

  it('that cannot even be handed to an image says so and keeps its source', () => {
    urls.createObjectURL = () => {
      throw new Error('out of memory');
    };
    const view = renderImage(document, bytesOf(DRAWING), 'svg');
    press(view, DRAW);
    expect(notices(view)).toMatch(/could not be shown/);
    expect(shownSource(view)).toBe(DRAWING);
    expect(view.querySelector('img')).toBeNull();
    expect(buttonNames(view)).toEqual([]);
  });

  it('leaves every other picture as it was: shown at once, with no button', () => {
    const view = renderImage(document, bytesOf('not really a png'), 'png');
    expect(view.querySelector('img')?.getAttribute('src')).toBe('blob:test/1');
    expect(buttonNames(view)).toEqual([]);
  });
});

describe('a drawing carried inside a document', () => {
  const srcsets = (view: HTMLElement) =>
    [...view.querySelectorAll('[srcset]')].map((node) => node.getAttribute('srcset'));
  const picture = (srcset: string) => `<picture><source srcset="${srcset}"><img alt="p"></picture>`;
  const WITHHELD = /drawing.* not shown/;

  it.each([
    ['plainly', 'data:image/svg+xml,%3Csvg%3E'],
    ['in capitals', 'DATA:Image/SVG+XML;base64,PHN2Zz4='],
    ['behind a control character', '\u0001data:image/svg+xml,%3Csvg%3E'],
    ['as another kind of file', 'data:text/html,x'],
    ['with no type at all', 'data:,x'],
    ['as a type that only begins like a picture', 'data:image/pngx,x'],
  ])('is not handed to an image, written %s', async (_label, url) => {
    for (const view of [await html(picture(url)), await markdown(picture(url))]) {
      expect(srcsets(view).join('')).not.toMatch(/data:/i);
      expect(notices(view)).toMatch(WITHHELD);
      expectFormatted(view);
    }
  });

  it.each([
    ['a no-break space', '&nbsp;'],
    ['a byte order mark', '&#xFEFF;'],
    ['an ideographic space', '&#x3000;'],
  ])('does not come alive behind %s when another is taken out', async (_label, space) => {
    // To the browser such an address is relative, and harmless, as long as nobody
    // tidies the space away; HTML knows only five kinds of white space.
    const srcset = `data:image/svg+xml,A 1x, ${space}data:image/svg+xml,B 2x`;
    for (const view of [await html(picture(srcset)), await markdown(picture(srcset))]) {
      const [kept] = srcsets(view);
      expect(srcsets(view)).toHaveLength(1);
      expect(kept?.slice(1)).toBe('data:image/svg+xml,B 2x');
      expect(kept).not.toMatch(/^data:/);
      expect(notices(view)).toMatch(WITHHELD);
    }
  });

  it.each(['png', 'jpeg', 'gif', 'webp', 'avif', 'bmp', 'PNG'])(
    'does not take a data: %s with it',
    async (type) => {
      const srcset = `data:image/${type};base64,AAAA 1x, data:image/${type},BB 2x`;
      const view = await html(picture(srcset));
      expect(srcsets(view)).toEqual([srcset]);
      expect(notices(view)).toBe(HTML_PREVIEW_NOTICE);
    },
  );

  it('is taken out beside an address that is none, which stays as written', async () => {
    const view = await html(picture('https://[ 1x, data:image/svg+xml,B 2x'));
    expect(srcsets(view)).toEqual(['https://[ 1x']);
    expect(notices(view)).toMatch(WITHHELD);
  });

  it('is taken out alone: the other candidates keep their descriptors', async () => {
    const view = await markdown(
      picture('data:image/png,A 1x, data:image/svg+xml,B 2x, https://example.org/c.png 3x'),
    );
    expect(srcsets(view)).toEqual(['data:image/png,A 1x, https://example.org/c.png 3x']);
    expect(notices(view)).toMatch(WITHHELD);
    expect(notices(view)).toContain(REMOTE_CONTENT_NOTICE);

    const spaced = await html(picture('data:image/png,A 1x , data:image/svg+xml,B 2x , c.png 3x '));
    expect(srcsets(spaced)).toEqual(['data:image/png,A 1x, c.png 3x']);
  });
});
