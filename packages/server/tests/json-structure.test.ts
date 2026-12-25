/**
 * The scan that judges a JSON text before it is parsed (`utils/jsonStructure.ts`).
 *
 * It is right when it agrees with the parser on what is INSIDE a string and counts
 * everything outside one. Both halves matter: miss a bracket and a dense body reaches
 * `JSON.parse`; count one in a string and a restore, which carries a whole backup file
 * as a string, is refused. So the counts are checked against an oracle that walks the
 * PARSED value, on arbitrary JSON, as well as at each boundary.
 */
import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import {
  ACCOUNT_JSON_LIMITS,
  DEFAULT_JSON_LIMITS,
  LARGE_JSON_LIMITS,
  MAX_JSON_DEPTH,
  findJsonStructureProblem,
  type JsonStructureLimits,
  type JsonStructureProblem,
} from '../src/utils/jsonStructure.js';

/** The scan reads a string 64K characters at a time. */
const PIECE = 64 * 1024;

/** The verdict on `text`, given both ways it can arrive, which must agree. */
function judge(text: string, limits: JsonStructureLimits): JsonStructureProblem | null {
  const asText = findJsonStructureProblem(text, limits);
  expect(findJsonStructureProblem(Buffer.from(text), limits), 'bytes and text disagree').toBe(
    asText,
  );
  return asText;
}

/** Asserts `text` holds exactly these counts: admitted at them, refused one below either. */
function expectCounts(text: string, containers: number, commas: number): void {
  expect(judge(text, { containers, commas })).toBeNull();
  if (containers > 0) {
    expect(judge(text, { containers: containers - 1, commas })).toBe('too-dense');
  }
  if (commas > 0) expect(judge(text, { containers, commas: commas - 1 })).toBe('too-dense');
}

/** The same counts taken from the parsed value. */
function countParsed(value: unknown): { containers: number; commas: number; depth: number } {
  if (typeof value !== 'object' || value === null) return { containers: 0, commas: 0, depth: 0 };
  const members = Object.values(value).map(countParsed);
  return {
    containers: 1 + members.reduce((sum, member) => sum + member.containers, 0),
    commas: Math.max(0, members.length - 1) + members.reduce((sum, m) => sum + m.commas, 0),
    depth: 1 + Math.max(0, ...members.map((member) => member.depth)),
  };
}

/** Whether any object of the parsed value has a field of digits only. */
function hasNumberedField(value: unknown): boolean {
  if (typeof value !== 'object' || value === null) return false;
  if (!Array.isArray(value) && Object.keys(value).some((key) => /^\d+$/.test(key))) return true;
  return Object.values(value).some(hasNumberedField);
}

const ROOMY: JsonStructureLimits = { containers: 1_000_000, commas: 1_000_000 };

describe('what counts', () => {
  it.each([
    ['an empty text', '', 0, 0],
    ['a bare value', '42', 0, 0],
    ['one empty object', '{}', 1, 0],
    ['one empty array', '[]', 1, 0],
    ['two members', '{"a":1,"b":2}', 1, 1],
    ['objects in an array', '[{},{},{}]', 4, 2],
    ['white space between everything', ' [ { } ,\n\t[ ] , 1 ] ', 3, 2],
  ])('counts %s', (_label, text, containers, commas) => {
    expectCounts(text, containers, commas);
  });

  it.each([
    ['brackets, braces and commas in a value', '["[[[,,,{{{"]'],
    ['brackets, braces and commas in a key', '{"[{,":1}'],
    ['an escaped quote before them', String.raw`["\"[[,,"]`],
    ['an escaped backslash, then the end of the string', String.raw`["\\"]`],
    ['an escaped backslash, then an escaped quote', String.raw`["\\\"[[,,"]`],
    ['a unicode escape for a quote', String.raw`["\u0022[[,,"]`],
    ['characters of two, three and four bytes', '["é[漢,😀{"]'],
  ])('counts only the one container around a string with %s', (_label, text) => {
    expect(countParsed(JSON.parse(text)).containers).toBe(1);
    expectCounts(text, 1, 0);
  });

  it('counts again once a string that ends in an escaped backslash has closed', () => {
    expectCounts(String.raw`["\\",[],[]]`, 3, 2);
  });

  it('counts a whole backup file inside a string as nothing', () => {
    const file = JSON.stringify({ items: Array.from({ length: 500 }, (_, id) => ({ id, a: [] })) });
    expectCounts(JSON.stringify({ conflictStrategy: 'skip', data: file }), 1, 1);
  });

  it('agrees with the parsed value on any JSON', () => {
    fc.assert(
      fc.property(fc.jsonValue({ maxDepth: 6 }), fc.constantFrom(undefined, 2), (value, indent) => {
        const text = JSON.stringify(value, null, indent);
        // Parsed back: a duplicate or a `__proto__` key counts as the parser keeps it.
        const parsed: unknown = JSON.parse(text);
        const { containers, commas, depth } = countParsed(parsed);
        fc.pre(depth <= MAX_JSON_DEPTH);
        if (hasNumberedField(parsed)) expect(judge(text, ROOMY)).toBe('numbered-field');
        else expectCounts(text, containers, commas);
      }),
      { numRuns: 500, seed: 20261225 },
    );
  });
});

describe('a field named by a number', () => {
  it.each([
    ['one digit', '{"0":1}'],
    ['many', '{"99999999999999999999":1}'],
    ['a leading zero', '{"007":1}'],
    ['after other fields', '{"a":"5","b":[],"12":1}'],
    ['white space before its colon', '{"12" \n:1}'],
    ['one digit escaped', String.raw`{"1\u00323":1}`],
    ['every digit escaped', String.raw`{"\u0031\u0032":1}`],
  ])('is found: %s', (_label, text) => {
    expect(hasNumberedField(JSON.parse(text))).toBe(true);
    expect(judge(text, ROOMY)).toBe('numbered-field');
  });

  it.each([
    ['a value of digits', '{"a":"12","b":["34"]}'],
    ['a value of digits, then a field', '["12",{"a":1}]'],
    ['an empty name', '{"":1}'],
    ['a letter before, inside or after', '{"a12":1,"1b2":1,"12c":1}'],
    ['a sign, a point or a space', '{"-1":1,"1.5":1," 1":1}'],
    ['an escape that is no digit', String.raw`{"1\n":1,"1\\":1,"1\"":1,"\u00e9":1}`],
    ['digits and a colon inside a string', '{"a":"12:"}'],
  ])('is not seen in %s', (_label, text) => {
    expect(hasNumberedField(JSON.parse(text))).toBe(false);
    expect(judge(text, ROOMY)).toBeNull();
  });

  it('agrees with the parsed value on names made of these characters', () => {
    const name = fc.string({ unit: fc.constantFrom('1', '9', 'a', 'u', ':', '"', '\\', '\n') });
    fc.assert(
      fc.property(fc.array(fc.tuple(name, name), { maxLength: 4 }), (fields) => {
        const text = JSON.stringify(fields.map(([key, value]) => ({ [key]: value })));
        const expected = hasNumberedField(JSON.parse(text)) ? 'numbered-field' : null;
        expect(judge(text, ROOMY)).toBe(expected);
      }),
      { numRuns: 500, seed: 20261225 },
    );
  });
});

const nest = (levels: number): string => '['.repeat(levels) + ']'.repeat(levels);

describe('the depth', () => {
  it('admits 32 levels, the text itself being the first, and refuses 33', () => {
    expect(MAX_JSON_DEPTH).toBe(32);
    expect(judge(nest(MAX_JSON_DEPTH - 1), ROOMY)).toBeNull();
    expect(judge(nest(MAX_JSON_DEPTH), ROOMY)).toBeNull();
    expect(judge(nest(MAX_JSON_DEPTH + 1), ROOMY)).toBe('too-deep');
  });

  it('counts objects and arrays alike', () => {
    const pairs = MAX_JSON_DEPTH / 2;
    const mixed = (inner: string): string => '{"a":['.repeat(pairs) + inner + ']}'.repeat(pairs);
    expect(judge(mixed('1'), ROOMY)).toBeNull();
    expect(judge(mixed('{}'), ROOMY)).toBe('too-deep');
  });

  it('comes back down: many siblings at the deepest level are not deeper', () => {
    const deepest = Array.from({ length: 1_000 }, () => '{}').join(',');
    const around = MAX_JSON_DEPTH - 1;
    expect(judge('['.repeat(around) + deepest + ']'.repeat(around), ROOMY)).toBeNull();
  });

  it('is named even when the counts are passed further on', () => {
    expect(judge(nest(10_000), { containers: 50, commas: 0 })).toBe('too-deep');
  });
});

describe('a text longer than one piece', () => {
  /** A string whose opening quote is character 0, so `length` places what follows. */
  const filler = (length: number): string => `"${'x'.repeat(length - 2)}"`;

  it.each([-2, -1, 0, 1, 2])('keeps its place when a string ends %i from the edge', (offset) => {
    // `[` + filler: the closing quote falls on either side of the edge.
    expectCounts(`[${filler(PIECE - 1 + offset)},[],"[[,,"]`, 2, 2);
  });

  it.each([-2, -1, 0, 1, 2])('keeps an escape whole when it falls %i from the edge', (offset) => {
    const lead = 'x'.repeat(PIECE - 2 + offset);
    expectCounts(`["${lead}\\"[[,,",[]]`, 2, 1);
    expectCounts(`["${lead}\\\\",[],[]]`, 3, 2);
  });

  it.each([-1, 0, 1])('is not misled by a character pair cut %i from the edge', (offset) => {
    expectCounts(`["${'x'.repeat(PIECE - 3 + offset)}😀[[,,",[]]`, 2, 1);
  });

  it.each([-3, -2, -1, 0, 1])('knows a numbered field that starts %i from the edge', (offset) => {
    const lead = `[${filler(PIECE - 2 + offset)},`;
    expect(judge(`${lead}{"1023":0}]`, ROOMY)).toBe('numbered-field');
    expect(judge(`${lead}{"1a23":0}]`, ROOMY)).toBeNull();
  });

  it('counts across many pieces', () => {
    const rows = Array.from({ length: 40_000 }, () => '{"漢":[]}');
    const text = `[${rows.join(',')}]`;
    expect(text.length).toBeGreaterThan(4 * PIECE);
    expectCounts(text, 80_001, 39_999);
  });

  it('carries the depth over many pieces', () => {
    const around = 20;
    const inside = (levels: number): string =>
      `${'['.repeat(around)}${filler(3 * PIECE)},${nest(levels)}${']'.repeat(around)}`;
    expect(judge(inside(MAX_JSON_DEPTH - around), ROOMY)).toBeNull();
    expect(judge(inside(MAX_JSON_DEPTH - around + 1), ROOMY)).toBe('too-deep');
  });

  it('reads only the bytes a Buffer covers, not the memory it is a view of', () => {
    const memory = Buffer.from('[[[[ {} ]]]]');
    expect(
      findJsonStructureProblem(memory.subarray(5, 7), { containers: 1, commas: 0 }),
    ).toBeNull();
  });
});

describe('the limits', () => {
  it('are these', () => {
    expect(DEFAULT_JSON_LIMITS).toEqual({ containers: 2_000, commas: 5_000 });
    expect(ACCOUNT_JSON_LIMITS).toEqual({ containers: 21_000, commas: 145_000 });
    expect(LARGE_JSON_LIMITS).toEqual({ containers: 136_503, commas: 1_000_000 });
  });
});
