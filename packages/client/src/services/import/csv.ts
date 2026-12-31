import { MAX_ITEMS_PER_USER } from '@hvault/shared';
import { ImportParseError } from './errors';

/** The most columns a CSV's header may name. A real export has a few dozen. */
const MAX_CSV_COLUMNS = 1_000;
/** The most cells an import may build: header columns times data rows. */
const MAX_CSV_CELLS = 1_000_000;

/**
 * A correct RFC-4180 CSV tokenizer.
 *
 * Unlike a naive `text.split('\n').map(line => line.split(','))`, this handles
 * fields that are quoted and themselves contain commas, embedded newlines, and
 * escaped quotes (`""`). It also strips a leading UTF-8 BOM, tolerates both LF
 * and CRLF line endings, and drops blank lines.
 *
 * Field values are returned VERBATIM (no trimming) so passwords that legitimately
 * contain leading/trailing whitespace survive the round-trip. Header matching
 * trims separately (see {@link rowsToRecords}).
 *
 * It reads no further than `maxRows` rows, for a caller that needs only the first
 * ones. It judges no size: a file to import goes through {@link readCsvTable}.
 */
export function parseCsv(text: string, maxRows = Number.POSITIVE_INFINITY): string[][] {
  // Strip a leading UTF-8 BOM if present.
  const input = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;

  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let sawAnyChar = false;

  const endField = (): void => {
    row.push(field);
    field = '';
  };
  const endRow = (): void => {
    endField();
    // Drop blank lines: a row that is a single empty field with no other content.
    if (!(row.length === 1 && row[0] === '')) {
      rows.push(row);
    }
    row = [];
  };

  for (let i = 0; i < input.length && rows.length < maxRows; i++) {
    const ch = input[i] ?? '';
    sawAnyChar = true;

    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      endField();
    } else if (ch === '\r') {
      // Swallow the paired \n of a CRLF sequence.
      if (input[i + 1] === '\n') i++;
      endRow();
    } else if (ch === '\n') {
      endRow();
    } else {
      field += ch;
    }
  }

  // Flush the final field/row if the input did not end with a newline.
  if (sawAnyChar && (field !== '' || row.length > 0)) {
    endRow();
  }

  return rows;
}

/**
 * The rows of a CSV that is about to be imported, its header first, checked against
 * the limits BEFORE anything is built from them.
 *
 * Cells are counted as header columns times data rows, not as the cells the file
 * holds: every record is given every column of the header, so a header of a thousand
 * names over ten thousand rows of one letter is 25 KB of text and ten million cells.
 * The one definition of the limits, for the parsers ({@link rowsToRecords}) and for
 * the column mapping of the Settings page.
 *
 * @throws {ImportParseError} naming the limit the file is over.
 */
export function readCsvTable(text: string): string[][] {
  // One row past the limit is enough to know that the file is over it.
  const rows = parseCsv(text, MAX_ITEMS_PER_USER + 2);
  const columns = rows[0]?.length ?? 0;
  const dataRows = rows.length - 1;
  if (columns > MAX_CSV_COLUMNS) throw tooLarge(MAX_CSV_COLUMNS, 'columns');
  if (dataRows > MAX_ITEMS_PER_USER) throw tooLarge(MAX_ITEMS_PER_USER, 'rows');
  if (columns * dataRows > MAX_CSV_CELLS) {
    throw tooLarge(MAX_CSV_CELLS, 'cells (columns times rows)');
  }
  return rows;
}

function tooLarge(limit: number, unit: string): ImportParseError {
  return new ImportParseError(
    `This CSV file is too large to import: the maximum is ${limit.toLocaleString('en-US')} ${unit}.`,
  );
}

/**
 * Parse CSV into header-keyed records.
 *
 * Headers are trimmed for stable matching. Ragged rows are tolerated: missing
 * trailing cells become `''`; cells beyond the header count are ignored.
 * Returns the (trimmed) header list alongside the records.
 *
 * @throws {ImportParseError} for a file over the limits of {@link readCsvTable}.
 */
export function rowsToRecords(text: string): {
  headers: string[];
  records: Record<string, string>[];
} {
  const rows = readCsvTable(text);
  if (rows.length === 0) return { headers: [], records: [] };

  const headers = (rows[0] ?? []).map((h) => h.trim());
  const records: Record<string, string>[] = [];

  for (let r = 1; r < rows.length; r++) {
    const cells = rows[r] ?? [];
    const record: Record<string, string> = {};
    for (let c = 0; c < headers.length; c++) {
      const key = headers[c] ?? '';
      if (key === '') continue;
      record[key] = cells[c] ?? '';
    }
    records.push(record);
  }

  return { headers, records };
}

/** Return a copy of a record with all keys lower-cased, for case-insensitive lookup. */
export function toLowerKeyed(record: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(record)) out[k.toLowerCase()] = v;
  return out;
}

/**
 * First non-blank value among the given (case-insensitive) column names: a cell
 * holding only white space counts as absent. For names, URLs, notes, TOTP seeds and
 * metadata; a username or password goes through {@link pickCredential}.
 * `lc` must be a lower-keyed record (see {@link toLowerKeyed}); `names` are
 * matched lower-cased.
 */
export function pick(lc: Record<string, string>, ...names: string[]): string {
  return firstCell(lc, names, (cell) => cell.trim() !== '');
}

/**
 * {@link pick} for a username or password: the first cell that is not EMPTY,
 * returned exactly as it is. White space is part of a credential, so a password of
 * three spaces is a password; treating it as absent imported an empty one.
 */
export function pickCredential(lc: Record<string, string>, ...names: string[]): string {
  return firstCell(lc, names, (cell) => cell !== '');
}

/** The first of the named cells that is `present`, verbatim, or `''`. */
function firstCell(
  lc: Record<string, string>,
  names: readonly string[],
  present: (cell: string) => boolean,
): string {
  for (const name of names) {
    // A column named like an `Object.prototype` member reads back as that member.
    const cell: unknown = lc[name.toLowerCase()];
    if (typeof cell === 'string' && present(cell)) return cell;
  }
  return '';
}
