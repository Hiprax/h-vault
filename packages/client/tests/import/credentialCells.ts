import { describe, it, expect } from 'vitest';
import { parseImportData } from '../../src/services/import';
import type { ImportSourceFormat } from '../../src/services/import';
import { toCsv } from '../../src/services/export/csvWriter';

/**
 * The contract every CSV adapter owes a username or password cell: a cell that is
 * not empty is imported exactly as it is, white space included, because a password
 * of three spaces is a password. Only the credential columns: a blank name, URL,
 * TOTP or note cell still counts as absent.
 *
 * One table drives every adapter, so no format can be left out of a case.
 */
export interface CredentialAdapter {
  format: Exclude<ImportSourceFormat, 'json'>;
  /** The source's header row, in its own spelling. */
  headers: readonly string[];
  username: string;
  password: string;
  /** Values for the other columns of an ordinary row, by header. */
  cells: Readonly<Record<string, string>>;
  /** The display name of that row when its username is `username`. */
  nameFor: (username: string) => string;
}

/** The one URL every fixture row carries. */
export const FIXTURE_URL = 'https://x.example/login';

const EXACT_VALUES = ['   ', '\t', ' pw ', 'a, "b"\nc'] as const;

export function describeExactCredentialCells(adapter: CredentialAdapter): void {
  const { format, headers, username, password, cells, nameFor } = adapter;
  // The real RFC 4180 writer, so every value reaches the parser intact.
  const parse = (...rows: Readonly<Record<string, string>>[]) =>
    parseImportData(
      format,
      toCsv(
        headers,
        rows.map((row) => headers.map((header) => row[header] ?? '')),
      ),
    ).items;

  describe(`${format} (${username}, ${password}): credential cells are imported exactly`, () => {
    it.each(EXACT_VALUES)('keeps the username %j', (value) => {
      const items = parse({ ...cells, [username]: value, [password]: 'secret' });

      expect(items).toHaveLength(1);
      expect(items[0]?.name).toBe(nameFor(value));
      // The whole of the data: nothing was copied into notes, and no blank TOTP.
      expect(items[0]?.data).toEqual({
        username: value,
        password: 'secret',
        uris: [{ uri: FIXTURE_URL, match: 'domain' }],
      });
    });

    it.each(EXACT_VALUES)('keeps the password %j', (value) => {
      const items = parse({ ...cells, [username]: 'bob', [password]: value });

      expect(items).toHaveLength(1);
      expect(items[0]?.name).toBe(nameFor('bob'));
      expect(items[0]?.data).toEqual({
        username: 'bob',
        password: value,
        uris: [{ uri: FIXTURE_URL, match: 'domain' }],
      });
    });

    it('imports a row whose only content is a white-space credential, and no blanker one', () => {
      const blankElsewhere = Object.fromEntries(
        headers.filter((h) => h !== username && h !== password).map((h) => [h, '   ']),
      );
      const items = parse(
        { [password]: '   ' },
        { [username]: '\t' },
        {}, // every cell empty
        blankElsewhere, // every cell but the credentials blank, those empty
      );

      expect(items.map((item) => item.data)).toEqual([
        { username: '', password: '   ', uris: [] },
        { username: '\t', password: '', uris: [] },
      ]);
      expect(items.map((item) => item.name)).toEqual(['Untitled login', 'Untitled login']);
    });
  });
}
