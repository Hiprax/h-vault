/**
 * What a restored row may hold, before the database layer sees it.
 *
 * A restore's rows are the one input no request schema checks field by field: one bad
 * row must cost that row and not the backup, so they arrive as loose objects and are
 * judged one at a time. The model refuses a list that is too long or a value of the
 * wrong type as well, but only after it has built and validated every entry of the
 * list, and printed the value into its error. So the shape is judged first
 * (`utils/restoreRow.ts`), and these tests tell the two refusals apart by the sentence
 * that reaches the log. What the difference is worth is measured on the built server,
 * by the `hostile-restore-*` probes of the smoke gate.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Types } from 'mongoose';
import request from 'supertest';
import { MAX_TAGS_PER_ITEM, PASSWORD_HISTORY_MAX } from '@hvault/shared';
import app from '../src/app.js';
import { Folder } from '../src/models/Folder.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { createModuleLogger } from '../src/utils/logger.js';
import { authHeader, createTestUser, getCsrf, sampleFolder, sampleVaultItem } from './helpers.js';
import type { TestUser } from './helpers.js';

const REFUSED = 'A list is longer than its limit, or a single value is a list or an object';

const historyEntry = { encryptedPassword: 'old', iv: 'iv', tag: 'tag' };
const history = (length: number) => Array.from({ length }, () => historyEntry);
const tags = (length: number) => Array.from({ length }, (_, index) => `tag-${String(index)}`);

let user: TestUser;
const spyOnWarnings = () => vi.spyOn(createModuleLogger('backup-controller'), 'warn');
let warn: ReturnType<typeof spyOnWarnings>;

beforeEach(async () => {
  user = await createTestUser();
  warn = spyOnWarnings();
});
afterEach(() => {
  warn.mockRestore();
});

async function restore(
  rows: { items?: unknown[]; folders?: unknown[] },
  conflictStrategy: 'skip' | 'overwrite' | 'keep_both' = 'skip',
) {
  const { token, cookie } = await getCsrf(request(app));
  const res = await request(app)
    .post('/api/v1/backup/restore')
    .set('Authorization', authHeader(user.accessToken))
    .set('x-csrf-token', token)
    .set('Cookie', cookie)
    .send({ data: JSON.stringify({ items: [], folders: [], ...rows }), conflictStrategy });
  expect(res.status).toBe(200);
  return res.body.data as Record<string, unknown>;
}

/** The reasons the skipped rows were logged with. */
const logged = () =>
  warn.mock.calls.map((call: unknown[]) => (call[1] as { error?: string } | undefined)?.error);

/** The names Mongoose has learned for a stored history entry. It never forgets one. */
const learnedNames = () => {
  const { schema } = VaultItem.schema.path('passwordHistory') as unknown as {
    schema: { subpaths: Record<string, unknown> };
  };
  return Object.keys(schema.subpaths);
};

describe('a restored item', () => {
  it.each<[string, Record<string, unknown>]>([
    ['more tags than an item holds', { tags: tags(MAX_TAGS_PER_ITEM + 1) }],
    ['a list among its tags', { tags: ['ok', ['nested']] }],
    ['an object for its tags', { tags: { a: 1 } }],
    [
      'more old passwords than an item keeps',
      { passwordHistory: history(PASSWORD_HISTORY_MAX + 1) },
    ],
    ['a list among its old passwords', { passwordHistory: [[historyEntry]] }],
    ['an object inside an old password', { passwordHistory: [{ ...historyEntry, tag: { a: 1 } }] }],
    ['an object for its old passwords', { passwordHistory: { a: 1 } }],
    ['an object for a single value', { favorite: { a: 1 } }],
    ['a list for a single value', { favorite: [1] }],
  ])('with %s is skipped unread, and the rest of the backup restored', async (_label, bad) => {
    const itemId = new Types.ObjectId().toString();
    const outcome = await restore({
      items: [
        { _id: itemId, ...sampleVaultItem({ encryptedName: 'bad' }), ...bad },
        { _id: new Types.ObjectId().toString(), ...sampleVaultItem({ encryptedName: 'good' }) },
      ],
    });

    expect(outcome).toMatchObject({
      itemsRestored: 1,
      itemsSkipped: 1,
      itemSkipReasons: [{ itemId, reason: 'invalid_item_data' }],
    });
    expect(logged()).toEqual([REFUSED]);
    const stored = await VaultItem.find({ userId: user.id }).lean();
    expect(stored.map((row) => row.encryptedName)).toEqual(['good']);
  });

  it('with its lists exactly full is restored whole', async () => {
    const outcome = await restore({
      items: [
        {
          _id: new Types.ObjectId().toString(),
          ...sampleVaultItem({}),
          tags: tags(MAX_TAGS_PER_ITEM),
          passwordHistory: history(PASSWORD_HISTORY_MAX),
        },
      ],
    });

    expect(outcome).toMatchObject({ itemsRestored: 1, itemsSkipped: 0 });
    const stored = await VaultItem.findOne({ userId: user.id }).lean();
    expect(stored?.tags).toEqual(tags(MAX_TAGS_PER_ITEM));
    expect(stored?.passwordHistory).toHaveLength(PASSWORD_HISTORY_MAX);
    expect(stored?.passwordHistory?.[0]).toMatchObject(historyEntry);
    expect(warn).not.toHaveBeenCalled();
  });

  it.each([
    ['a new one', 'skip', undefined],
    ['one that overwrites', 'overwrite', {}],
    ['one kept beside another', 'keep_both', {}],
    ['one back from the trash', 'skip', { deletedAt: new Date(0) }],
  ] as const)(
    'as %s keeps the four fields of an old password, and no other name reaches the model',
    async (label, strategy, matched) => {
      // A dotted name is a PATH to Mongoose, which resolves it before finding that no
      // such field exists, and remembers the ones that look like a place in a list.
      const extra = `iv.1.${label.replaceAll(' ', '-')}`;
      const _id = new Types.ObjectId().toString();
      if (matched) {
        await VaultItem.create({ _id, userId: user.id, ...sampleVaultItem({}), ...matched });
      }
      const known = learnedNames();

      const changedAt = '2026-01-02T03:04:05.000Z';
      const outcome = await restore(
        {
          items: [
            {
              _id,
              ...sampleVaultItem({ encryptedName: 'backup' }),
              passwordHistory: [
                { ...historyEntry, changedAt, [extra]: 'x', note: 'x' },
                { ...historyEntry, note: 'x' },
              ],
            },
          ],
        },
        strategy,
      );

      expect(learnedNames()).toEqual(known);
      expect(outcome).toMatchObject({ itemsRestored: 1, itemsSkipped: 0 });
      const restored = { userId: user.id, encryptedName: 'backup' };
      const [stored, ...others] = await VaultItem.find(restored).lean();
      expect(others).toEqual([]);
      // The second carried no date: the model still fills in its default.
      expect(stored?.passwordHistory).toEqual([
        { ...historyEntry, changedAt: new Date(changedAt) },
        { ...historyEntry, changedAt: expect.any(Date) },
      ]);
    },
  );

  it('that a unique index refuses costs that row alone', async () => {
    // No index of the model can do this today; the guard is for one that could.
    const unique = await VaultItem.collection.createIndex(
      { userId: 1, encryptedName: 1 },
      { unique: true, name: 'restore_row_shape_unique' },
    );
    try {
      const row = () => ({ _id: new Types.ObjectId().toString(), ...sampleVaultItem({}) });
      const [first, twin, last] = [row(), row(), { ...row(), encryptedName: 'last' }];

      const outcome = await restore({ items: [first, twin, last] });

      expect(outcome).toMatchObject({
        itemsRestored: 2,
        itemSkipReasons: [{ itemId: twin._id, reason: 'invalid_item_data' }],
      });
      expect(await VaultItem.countDocuments({ userId: user.id })).toBe(2);
    } finally {
      await VaultItem.collection.dropIndex(unique);
    }
  });

  it('with null for a single value is judged by the model, which takes it', async () => {
    const outcome = await restore({ items: [{ ...sampleVaultItem({}), favorite: null }] });

    expect(outcome).toMatchObject({ itemsRestored: 1, itemsSkipped: 0 });
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(1);
  });

  const tooLong = { passwordHistory: history(PASSWORD_HISTORY_MAX + 1) };
  it.each([
    ['overwrites a stored one', 'overwrite', undefined],
    ['is kept beside a stored one', 'keep_both', undefined],
    ['brings one back from the trash', 'skip', new Date(0)],
  ] as const)(
    'is judged when it %s, which stays as it was',
    async (_label, strategy, deletedAt) => {
      const stored = await VaultItem.create({
        userId: user.id,
        ...sampleVaultItem({ encryptedName: 'stored' }),
        ...(deletedAt === undefined ? {} : { deletedAt }),
      });
      const itemId = String(stored._id);

      const outcome = await restore(
        { items: [{ _id: itemId, ...sampleVaultItem({ encryptedName: 'backup' }), ...tooLong }] },
        strategy,
      );

      expect(outcome).toMatchObject({
        itemsRestored: 0,
        itemsSkipped: 1,
        itemSkipReasons: [{ itemId, reason: 'invalid_item_data' }],
      });
      expect(logged()).toEqual([REFUSED]);
      const [after, ...others] = await VaultItem.find({ userId: user.id }).lean();
      expect(others).toEqual([]);
      expect(after?.encryptedName).toBe('stored');
      expect(after?.deletedAt).toEqual(deletedAt);
    },
  );

  it('that matches a stored one under `skip` is still reported as a conflict', async () => {
    // Nothing of it would have been written, so what it holds does not matter.
    const stored = await VaultItem.create({ userId: user.id, ...sampleVaultItem({}) });
    const itemId = String(stored._id);

    const outcome = await restore({ items: [{ _id: itemId, ...sampleVaultItem({}), ...tooLong }] });

    expect(outcome).toMatchObject({ itemSkipReasons: [{ itemId, reason: 'conflict_skipped' }] });
    expect(warn).not.toHaveBeenCalled();
  });
});

describe('a restored folder', () => {
  it.each<[string, Record<string, unknown>]>([
    ['an object for its icon', { icon: { a: 1 } }],
    ['an object for its position', { sortOrder: { a: 1 } }],
    ['a list for its name', { encryptedName: ['a'] }],
  ])('with %s is skipped unread, and the rest of the backup restored', async (_label, bad) => {
    const folderId = new Types.ObjectId().toString();
    const outcome = await restore({
      folders: [
        { _id: folderId, ...sampleFolder({ encryptedName: 'bad' }), ...bad },
        { _id: new Types.ObjectId().toString(), ...sampleFolder({ encryptedName: 'good' }) },
      ],
    });

    expect(outcome).toMatchObject({
      foldersRestored: 1,
      foldersSkipped: 1,
      folderSkipReasons: [{ folderId, reason: 'invalid_folder_data' }],
    });
    expect(logged()).toEqual([REFUSED]);
    const stored = await Folder.find({ userId: user.id }).lean();
    expect(stored.map((row) => row.encryptedName)).toEqual(['good']);
  });

  it('that matches a stored one under `skip` is still reported as a conflict', async () => {
    const stored = await Folder.create({ userId: user.id, ...sampleFolder({}) });
    const folderId = String(stored._id);

    const outcome = await restore({
      folders: [{ _id: folderId, ...sampleFolder({}), icon: { a: 1 } }],
    });

    expect(outcome).toMatchObject({
      folderSkipReasons: [{ folderId, reason: 'conflict_skipped' }],
    });
    expect(warn).not.toHaveBeenCalled();
  });
});
