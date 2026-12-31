/**
 * How large a CSV an import reads (SEC-16).
 *
 * Every record of a CSV is given every column of the header, so what an import
 * builds is the header's width times the number of rows, whatever the file's own
 * size: a header of a thousand names over ten thousand rows of one letter is
 * 25 KB and ten million cells. The three limits (1,000 columns, 10,000 rows,
 * 1,000,000 cells) are therefore checked on the raw rows, before one record
 * exists, and the format sniffer, which runs on every uploaded file, reads the
 * header and nothing else.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

// Real module, watched: "no record was built" is a claim about `rowsToRecords`.
vi.mock('../../src/services/import/csv', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/services/import/csv')>();
  return {
    ...actual,
    rowsToRecords: vi.fn(actual.rowsToRecords),
    parseCsv: vi.fn(actual.parseCsv),
  };
});

import { parseCsv, rowsToRecords } from '../../src/services/import/csv';
import {
  detectCsvFormat,
  ImportParseError,
  parseImportData,
  type CsvFieldMapping,
  type ImportSourceFormat,
} from '../../src/services/import';

type CsvSource = Exclude<ImportSourceFormat, 'json'>;

/** A header each source's own parser recognises, with a value for one row. */
const SOURCES: Record<CsvSource, { headers: string[]; mapping?: CsvFieldMapping }> = {
  bitwarden: { headers: ['type', 'name', 'login_uri', 'login_username', 'login_password'] },
  chrome: { headers: ['name', 'url', 'username', 'password'] },
  firefox: { headers: ['url', 'username', 'password', 'guid'] },
  keepass: { headers: ['Group', 'Title', 'Username', 'Password', 'URL'] },
  lastpass: { headers: ['url', 'username', 'password', 'extra', 'name', 'grouping'] },
  onepassword: { headers: ['title', 'website', 'username', 'password'] },
  csv: { headers: ['name', 'username'], mapping: { name: 'name', username: 'username' } },
};
const FORMATS = Object.keys(SOURCES) as CsvSource[];

/** `rows` data rows under the source's header, widened to `columns` columns. */
function csvFile(format: CsvSource, rows: number, columns = 0): string {
  const { headers } = SOURCES[format];
  const extra = Array.from(
    { length: Math.max(0, columns - headers.length) },
    (_, i) => `extra ${String(i)}`,
  );
  const line = headers.map((header) => (header === 'type' ? 'login' : 'v')).join(',');
  return `${[...headers, ...extra].join(',')}\n${`${line}\n`.repeat(rows)}`;
}

function read(format: CsvSource, text: string) {
  return parseImportData(format, text, SOURCES[format].mapping).items;
}

/** The refusal, whole: the class the page shows verbatim, and what it says. */
function refusal(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(ImportParseError);
    expect((error as Error).name).toBe('ImportParseError');
    return (error as Error).message;
  }
  throw new Error('the file was accepted');
}

beforeEach(() => {
  vi.mocked(rowsToRecords).mockClear();
  vi.mocked(parseCsv).mockClear();
});

describe.each(FORMATS)('%s: the size of the file', (format) => {
  it('keeps every one of 10,000 rows and refuses 10,001, naming the limit', () => {
    expect(read(format, csvFile(format, 10_000))).toHaveLength(10_000);
    expect(refusal(() => read(format, csvFile(format, 10_001)))).toMatch(/10,000 rows/);
  });

  it('reads 1,000 columns and refuses 1,001, naming the limit', () => {
    expect(read(format, csvFile(format, 2, 1_000))).toHaveLength(2);
    expect(refusal(() => read(format, csvFile(format, 2, 1_001)))).toMatch(/1,000 columns/);
  });

  it('refuses 1,000 columns over 10,000 one-cell rows, naming the limit on cells', () => {
    const [first = ''] = csvFile(format, 0, 1_000).split('\n');
    expect(refusal(() => read(format, `${first}\n${'v\n'.repeat(10_000)}`))).toMatch(
      /1,000,000 cells/,
    );
  });
});

describe('the limit on cells', () => {
  it('admits exactly 1,000,000 (1,000 columns, 1,000 rows) and refuses one row more', () => {
    expect(read('csv', csvFile('csv', 1_000, 1_000))).toHaveLength(1_000);
    expect(refusal(() => read('csv', csvFile('csv', 1_001, 1_000)))).toMatch(/1,000,000 cells/);
  });

  it('counts neither the header nor a blank line as a row', () => {
    const text = csvFile('csv', 10_000).replaceAll('\n', '\n\n');
    expect(read('csv', text)).toHaveLength(10_000);
  });
});

describe('recognising the source of an uploaded file', () => {
  it('answers from the first record alone, without building one', () => {
    const wideAndLong = `${csvFile('lastpass', 0, 3_000).trim()}\n${'v,v,v\n'.repeat(20_000)}`;
    expect(detectCsvFormat(wideAndLong)).toBe('lastpass');
    expect(rowsToRecords).not.toHaveBeenCalled();
    // Nor were the other 20,000 rows read: every uploaded file comes through here.
    expect(
      vi.mocked(parseCsv).mock.results.map(({ value }) => (value as unknown[]).length),
    ).toEqual([1]);
  });

  it('looks past a byte order mark and blank first lines', () => {
    expect(detectCsvFormat(`\uFEFF\n\r\n\n${csvFile('firefox', 1)}`)).toBe('firefox');
  });

  it('reads a header that holds a quoted comma and a quoted line break', () => {
    expect(detectCsvFormat('"a,b","c\nd",otpauth\n1,2,3')).toBe('onepassword');
  });

  it.each([
    ['nothing', ''],
    ['blank lines', '\n\r\n\n'],
    ['one quote that never closes', '"'],
    ['a header past the column limit', csvFile('csv', 1, 1_001)],
    ['more rows than an import may hold', csvFile('csv', 10_001)],
  ])('answers with the generic format, never an error, for %s', (_label, text) => {
    expect(detectCsvFormat(text)).toBe('csv');
  });
});
