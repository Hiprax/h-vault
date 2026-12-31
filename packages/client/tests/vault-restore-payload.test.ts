/**
 * SEC-12: what a restore takes out of the file the user picked.
 *
 * `coverage-backup-settings.test.tsx` pins what the page does with the answers; here
 * are the answers themselves, for the shapes a file can have.
 */
import { describe, expect, it } from 'vitest';
import {
  RESTORED_FOLDER_FIELDS,
  RESTORED_HISTORY_FIELDS,
  RESTORED_ITEM_FIELDS,
  backupPayloadSchema,
} from '@hvault/shared';
import {
  buildRestorePayload,
  isVaultBackup,
  type VaultBackupContents,
} from '../src/services/backup/vaultRestorePayload';

type Row = Record<string, unknown>;

const send = (
  file: Row,
  rows: { items?: Row[]; folders?: Row[] } = {},
): { items?: Row[]; folders?: Row[] } & Row =>
  JSON.parse(
    buildRestorePayload(file as VaultBackupContents, {
      items: rows.items,
      folders: rows.folders,
    }),
  ) as Row;

/** A record of `fields`, each holding its own name, beside two the server has no use for. */
const filled = (fields: readonly string[]): Row => ({
  ...Object.fromEntries(fields.map((field) => [field, `the ${field}`])),
  userId: 'SENTINEL',
  password: 'SENTINEL',
});

describe('a file is a vault backup', () => {
  it.each([
    [{ items: [], folders: [] }],
    [{ items: [] }],
    [{ folders: [] }],
    [{ version: 1, items: [{}], anything: 'else' }],
  ])('when it holds one of the two lists: %j', (file) => {
    expect(isVaultBackup(file)).toBe(true);
    expect(backupPayloadSchema.safeParse(file).success).toBe(true);
  });

  it.each([
    [{}],
    [{ version: 1 }],
    [{ Items: [] }],
    [{ items: {} }],
    [{ items: null, folders: null }],
    // One list, and beside it something the restore would have to leave out silently.
    [{ items: [], folders: null }],
    [{ items: 'text', folders: [] }],
    [[]],
    [[{ items: [] }]],
    ['items'],
    [7],
    [true],
    [null],
    [undefined],
  ])('and not otherwise: %j', (file) => {
    expect(isVaultBackup(file)).toBe(false);
  });
});

describe('the restore request', () => {
  it('names every field a restore reads, of an item, its previous passwords and a folder', () => {
    const history = filled(RESTORED_HISTORY_FIELDS);
    const item = { ...filled(['_id', ...RESTORED_ITEM_FIELDS]), passwordHistory: [history] };
    const folder = filled(['_id', ...RESTORED_FOLDER_FIELDS]);

    const sent = send({ version: 1 }, { items: [item], folders: [folder] });

    expect(JSON.stringify(sent)).not.toContain('SENTINEL');
    const [sentItem] = sent.items!;
    expect(Object.keys(sentItem!).sort()).toEqual(['_id', ...RESTORED_ITEM_FIELDS].sort());
    expect(sentItem!.passwordHistory).toEqual([
      {
        encryptedPassword: 'the encryptedPassword',
        iv: 'the iv',
        tag: 'the tag',
        changedAt: 'the changedAt',
      },
    ]);
    const { userId: _userId, password: _password, ...named } = folder;
    expect(sent.folders).toEqual([named]);
    // What the page holds is its own: a second attempt starts from the same rows.
    expect(item.passwordHistory).toEqual([history]);
  });

  it('leaves an absent field absent, and passes a value on as it is', () => {
    const items = [
      { _id: 'a', encryptedName: 'n' },
      { _id: 'b', folderId: null, favorite: false, tags: [] },
    ];
    expect(send({}, { items })).toEqual({ items });
  });

  it.each([null, 'text', 3, { 0: 'x' }])(
    'leaves out a history that is no list (%j), so the server keeps the one it has',
    (passwordHistory) => {
      expect(send({}, { items: [{ _id: 'a', passwordHistory }] })).toEqual({
        items: [{ _id: 'a' }],
      });
    },
  );

  it('leaves out a history entry that is no record, and keeps an empty history', () => {
    const entry = { encryptedPassword: 'p', iv: 'i', tag: 't' };
    const items = [
      { _id: 'a', passwordHistory: ['SENTINEL', null, ['SENTINEL'], entry, 5] },
      { _id: 'b', passwordHistory: [] },
    ];
    expect(send({}, { items })).toEqual({
      items: [
        { _id: 'a', passwordHistory: [entry] },
        { _id: 'b', passwordHistory: [] },
      ],
    });
  });

  it('takes no name from the prototype of a row', () => {
    const item = Object.create({ encryptedName: 'inherited' }) as Row;
    item._id = 'a';
    expect(send({}, { items: [item] })).toEqual({ items: [{ _id: 'a' }] });
  });

  it.each([
    [
      { version: 1, exportDate: '2026-01-02' },
      { version: 1, exportDate: '2026-01-02' },
    ],
    [{ version: '1.0' }, { version: '1.0' }],
    [{ version: { note: 'SENTINEL' }, exportDate: ['SENTINEL'] }, {}],
    [{ version: null, exportDate: 5, documentSummary: { count: 1 }, integrity: 'x' }, {}],
  ])('takes the version and the date only as what they are: %j', (file, expected) => {
    // The rows are the ones handed over, never the file's own.
    expect(send({ ...file, items: [{ _id: 'unopened' }] }, { items: [] })).toEqual({
      ...expected,
      items: [],
    });
  });
});
