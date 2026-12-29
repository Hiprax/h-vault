/**
 * SEC-34 and SEC-04: a list page reads its own rows and nothing else.
 *
 * No index carried a list's sort, so one page of a full vault read EVERY row of it
 * from disk to return a few, and the document lists did the same. A page is now read
 * in two steps: the ids alone, which an index holding every field a list filters or
 * sorts by answers without touching a row, then the rows, four at a time, each query
 * repeating the list's own filter.
 *
 * What a query read is taken from the database's own profiler (`docsExamined`), over
 * every sort, direction and filter the routes accept, because an index that misses
 * one field silently goes back to reading everything for exactly that combination.
 * What must NOT change is held beside it: the rows, their order (ties included) and
 * the pagination the client's walk trusts.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import mongoose from 'mongoose';
import request from 'supertest';
import {
  ITEM_TYPES,
  listDocumentsSchema,
  listDocumentTrashSchema,
  listTrashSchema,
  listVaultItemsSchema,
} from '@hvault/shared';

vi.mock('../src/config/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/config/index.js')>();
  return { ...actual, storageConfigured: true };
});

import app from '../src/app.js';
import { Document } from '../src/models/Document.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { authHeader, createTestUser, type TestUser } from './helpers.js';

const ROWS = 1_000;
const LIMIT = 5;
/** The most ids one query for rows may name. */
const ROWS_PER_QUERY = 4;
const BASE = Date.parse('2026-09-01T00:00:00.000Z');

type SortField = 'createdAt' | 'updatedAt' | 'deletedAt' | 'itemType' | 'favorite';

interface Row {
  _id: mongoose.Types.ObjectId;
  userId: mongoose.Types.ObjectId;
  itemType: string;
  folderId?: mongoose.Types.ObjectId;
  favorite: boolean;
  deletedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

const FOLDERS = [new mongoose.Types.ObjectId(), new mongoose.Types.ObjectId()];

/** A fixed, well-mixed number for row `index`, so no two columns move together. */
function mixed(index: number, salt: number): number {
  return Math.imul(index + 1, 2_654_435_761 + salt * 40_503) >>> 7;
}

/** The columns the lists filter and sort by; ties on every date, some null `deletedAt`. */
function columns(owner: string, index: number): Row {
  const folder = FOLDERS[mixed(index, 1) % 3];
  const placement = mixed(index, 2) % 8;
  return {
    _id: new mongoose.Types.ObjectId(),
    userId: new mongoose.Types.ObjectId(owner),
    itemType: ITEM_TYPES[mixed(index, 3) % ITEM_TYPES.length]!,
    favorite: mixed(index, 4) % 3 === 0,
    ...(folder === undefined ? {} : { folderId: folder }),
    ...(placement < 4
      ? { deletedAt: new Date(BASE + (mixed(index, 5) % 40)) }
      : placement === 4
        ? { deletedAt: null }
        : {}),
    createdAt: new Date(BASE + (mixed(index, 6) % 60)),
    updatedAt: new Date(BASE + (mixed(index, 7) % 60)),
  };
}

const sealed = (index: number) => ({ encryptedData: `data-${String(index)}`, encryptedName: 'n' });

interface ListKind {
  model: mongoose.Model<never>;
  collection: string;
  path: string;
  /** Which rows the route lists. */
  trash: boolean;
  sorts: SortField[];
  filters: Record<string, string>[];
}

/** Every combination of the optional filters, absent included. */
function combinations(options: Record<string, string[]>): Record<string, string>[] {
  return Object.entries(options).reduce<Record<string, string>[]>(
    (all, [name, values]) =>
      all.flatMap((chosen) => [chosen, ...values.map((value) => ({ ...chosen, [name]: value }))]),
    [{}],
  );
}

const vault = VaultItem as unknown as mongoose.Model<never>;
const documents = Document as unknown as mongoose.Model<never>;
const FOLDER = String(FOLDERS[0]);
const VAULT_FILTERS = combinations({
  itemType: [ITEM_TYPES[0]],
  folderId: [FOLDER],
  favorite: ['true', 'false'],
});

const LISTS: [string, ListKind][] = [
  [
    'GET /vault/items',
    {
      model: vault,
      collection: 'vault_items',
      path: '/api/v1/vault/items',
      trash: false,
      sorts: ['createdAt', 'updatedAt', 'itemType', 'favorite'],
      filters: VAULT_FILTERS,
    },
  ],
  [
    'GET /vault/items?trash=true',
    {
      model: vault,
      collection: 'vault_items',
      path: '/api/v1/vault/items?trash=true',
      trash: true,
      sorts: ['createdAt', 'updatedAt', 'itemType', 'favorite'],
      filters: VAULT_FILTERS,
    },
  ],
  [
    'GET /vault/items/trash',
    {
      model: vault,
      collection: 'vault_items',
      path: '/api/v1/vault/items/trash',
      trash: true,
      sorts: ['deletedAt', 'createdAt', 'updatedAt', 'itemType'],
      filters: [{}],
    },
  ],
  [
    'GET /documents',
    {
      model: documents,
      collection: 'documents',
      path: '/api/v1/documents',
      trash: false,
      sorts: ['createdAt', 'updatedAt', 'favorite'],
      filters: combinations({ folderId: [FOLDER], favorite: ['true', 'false'] }),
    },
  ],
  [
    'GET /documents/trash',
    {
      model: documents,
      collection: 'documents',
      path: '/api/v1/documents/trash',
      trash: true,
      sorts: ['deletedAt', 'createdAt', 'updatedAt'],
      filters: [{}],
    },
  ],
];

let user: TestUser;
let rows: Row[];

beforeEach(async () => {
  user = await createTestUser();
  // Indexes outlive a test (only documents are cleaned up), and a build still running
  // would send a page down the path a server without the index takes.
  await VaultItem.createIndexes();
  await Document.createIndexes();
  const stranger = await createTestUser();
  rows = Array.from({ length: ROWS }, (_, index) => columns(user.id, index));
  const foreign = Array.from({ length: 40 }, (_, index) => columns(stranger.id, index));
  const stored = [...rows, ...foreign].map((row, index) => ({ ...row, ...sealed(index) }));
  await VaultItem.collection.insertMany(stored as never);
  await Document.collection.insertMany(
    // `objectKey` is unique, so each row needs one of its own.
    stored.map((row) => ({ ...row, objectKey: `u/x/d/${String(row._id)}` })) as never,
  );
}, 120_000);

afterEach(() => {
  vi.restoreAllMocks();
});

/** What the route must return, worked out here from the seeded rows. */
function expectedRows(
  list: ListKind,
  sortBy: SortField,
  direction: 1 | -1,
  filter: Record<string, string>,
): string[] {
  const rank = (row: Row): number | string => {
    const value = row[sortBy];
    return value instanceof Date
      ? value.getTime()
      : typeof value === 'boolean'
        ? Number(value)
        : value!;
  };
  return rows
    .filter((row) => row.deletedAt instanceof Date === list.trash)
    .filter((row) => filter.itemType === undefined || row.itemType === filter.itemType)
    .filter((row) => filter.folderId === undefined || String(row.folderId) === filter.folderId)
    .filter((row) => filter.favorite === undefined || String(row.favorite) === filter.favorite)
    .sort((a, b) => {
      const [left, right] = [rank(a), rank(b)];
      const order =
        left === right ? (String(a._id) < String(b._id) ? -1 : 1) : left < right ? -1 : 1;
      return order * direction;
    })
    .map((row) => String(row._id));
}

function get(path: string, query: Record<string, string>): request.Test {
  return request(app).get(path).query(query).set('Authorization', authHeader(user.accessToken));
}

const idsOf = (res: request.Response): string[] =>
  (res.body.data as { _id: string }[]).map((row) => row._id);

interface ProfileEntry {
  op?: string;
  docsExamined?: number;
  planSummary?: string;
  command?: { filter?: { _id?: { $in?: unknown[] } }; hint?: unknown };
}

/**
 * Runs `run` with the database profiler on. Its argument returns what the database did
 * to `collection` since it was last asked (every find, getMore and count).
 */
async function profiled(
  collection: string,
  run: (since: () => Promise<ProfileEntry[]>) => Promise<void>,
): Promise<void> {
  const db = mongoose.connection.db!;
  const drop = () =>
    db
      .collection('system.profile')
      .drop()
      .catch(() => undefined);
  await db.command({ profile: 0 });
  await drop();
  // The default capped size drops the earliest entries of a run this long.
  await db.createCollection('system.profile', { capped: true, size: 64 * 1024 * 1024 });
  await db.command({ profile: 2 });
  let seen = 0;
  try {
    await run(async () => {
      const entries = (await db
        .collection('system.profile')
        .find({ ns: `${db.databaseName}.${collection}` })
        .project({ docsExamined: 1, planSummary: 1, 'command.filter': 1, 'command.hint': 1 })
        .sort({ $natural: 1 })
        .toArray()) as ProfileEntry[];
      const fresh = entries.slice(seen);
      seen = entries.length;
      return fresh;
    });
  } finally {
    await db.command({ profile: 0 });
    await drop();
  }
}

const examined = (entries: ProfileEntry[]): number =>
  entries.reduce((sum, entry) => sum + (entry.docsExamined ?? 0), 0);

/** The request fields that choose neither the rows of a list nor their order. */
const PAGING = ['page', 'limit', 'sortOrder', 'trash'];

describe('a list page reads only its own rows', () => {
  it.each([
    ['GET /vault/items', listVaultItemsSchema],
    ['GET /vault/items?trash=true', listVaultItemsSchema],
    ['GET /vault/items/trash', listTrashSchema],
    ['GET /documents', listDocumentsSchema],
    ['GET /documents/trash', listDocumentTrashSchema],
  ] as const)('%s: the cases below cover every sort and filter it accepts', (name, schema) => {
    const [, list] = LISTS.find(([listName]) => listName === name)!;
    expect([...list.sorts].sort()).toEqual([...schema.shape.sortBy.unwrap().options].sort());
    const accepted = Object.keys(schema.shape).filter(
      (field) => field !== 'sortBy' && !PAGING.includes(field),
    );
    const covered = new Set(list.filters.flatMap((filter) => Object.keys(filter)));
    expect([...covered].sort()).toEqual(accepted.sort());
  });

  it.each(LISTS)(
    '%s: the first and the last page, for every sort, direction and filter',
    async (_name, list) => {
      const readTooMuch: string[] = [];
      const wrongPages: string[] = [];
      let requests = 0;
      await profiled(list.collection, async (since) => {
        for (const sortBy of list.sorts) {
          for (const sortOrder of ['asc', 'desc'] as const) {
            for (const filter of list.filters) {
              const expected = expectedRows(list, sortBy, sortOrder === 'asc' ? 1 : -1, filter);
              const totalPages = Math.ceil(expected.length / LIMIT);
              expect(totalPages, 'a combination with a single page proves little').toBeGreaterThan(
                1,
              );
              for (const page of [1, totalPages]) {
                const query = {
                  ...filter,
                  sortBy,
                  sortOrder,
                  page: String(page),
                  limit: String(LIMIT),
                };
                const res = await get(list.path, query);
                const label = JSON.stringify(query);
                expect(res.status, label).toBe(200);
                requests += 1;
                const entries = await since();
                // The count and the page together: vacuous if neither was seen.
                expect(entries.length, label).toBeGreaterThanOrEqual(2);
                if (examined(entries) > LIMIT) {
                  readTooMuch.push(`${label}: ${String(examined(entries))} rows read`);
                }
                const pageRows = expected.slice((page - 1) * LIMIT, page * LIMIT);
                const pagination = { page, limit: LIMIT, total: expected.length, totalPages };
                if (
                  JSON.stringify(idsOf(res)) !== JSON.stringify(pageRows) ||
                  JSON.stringify(res.body.pagination) !== JSON.stringify(pagination)
                ) {
                  wrongPages.push(label);
                }
              }
            }
          }
        }
      });
      expect(requests).toBe(list.sorts.length * 2 * list.filters.length * 2);
      expect(wrongPages).toEqual([]);
      expect(readTooMuch).toEqual([]);
    },
    180_000,
  );

  it.each(LISTS)('%s: no query for rows names more than four of them', async (_name, list) => {
    const expected = expectedRows(list, 'createdAt', 1, {});
    await profiled(list.collection, async (since) => {
      const res = await get(list.path, { sortBy: 'createdAt', sortOrder: 'asc', limit: '200' });
      expect(idsOf(res)).toEqual(expected.slice(0, 200));
      const rowQueries = (await since()).filter((entry) => (entry.docsExamined ?? 0) > 0);
      expect(rowQueries.map((entry) => entry.command?.filter?._id?.$in?.length)).toEqual(
        Array.from({ length: 200 / ROWS_PER_QUERY }, () => ROWS_PER_QUERY),
      );
      // Found by id, and told to: not left to what the planner prefers for these rows.
      expect(rowQueries.map((entry) => entry.command?.hint)).toEqual(
        rowQueries.map(() => ({ _id: 1 })),
      );
      expect([...new Set(rowQueries.map((entry) => entry.planSummary))]).toEqual([
        'IXSCAN { _id: 1 }',
      ]);
    });
  });
});

/**
 * Runs `before` ahead of the first query of `model` that `matches`, by delaying that one
 * query's execution; everything runs for real. Returns the filters every query was given.
 */
function beforeFirstFind(
  model: mongoose.Model<never>,
  matches: (filter: Record<string, unknown>) => boolean,
  before: () => Promise<void>,
): Record<string, unknown>[] {
  const real = model.find.bind(model) as (...args: unknown[]) => mongoose.Query<unknown, unknown>;
  const filters: Record<string, unknown>[] = [];
  let pending = true;
  vi.spyOn(model, 'find').mockImplementation(((...args: unknown[]) => {
    const query = real(...args);
    const filter = args[0] as Record<string, unknown>;
    filters.push(filter);
    if (pending && matches(filter)) {
      pending = false;
      const exec = query.exec.bind(query);
      query.exec = async () => {
        await before();
        return exec();
      };
    }
    return query;
  }) as never);
  return filters;
}

const namesRows = (filter: Record<string, unknown>): boolean => '_id' in filter;

describe('a page whose rows change between its two reads', () => {
  it.each(LISTS)(
    '%s: a row that left the list in between is not in the answer',
    async (_name, list) => {
      const expected = expectedRows(list, 'updatedAt', -1, {}).slice(0, LIMIT);
      const moved = new mongoose.Types.ObjectId(expected[1]!);
      let ran = 0;
      beforeFirstFind(list.model, namesRows, async () => {
        ran += 1;
        await list.model.collection.updateOne(
          { _id: moved },
          list.trash ? { $unset: { deletedAt: '' } } : { $set: { deletedAt: new Date() } },
        );
      });

      const res = await get(list.path, {
        sortBy: 'updatedAt',
        sortOrder: 'desc',
        limit: String(LIMIT),
      });

      expect(ran).toBe(1);
      expect(res.status).toBe(200);
      expect(idsOf(res)).toEqual(expected.filter((id) => id !== String(moved)));
      // The totals are the count's, taken before: the walk pages on by them.
      expect(res.body.pagination.total).toBe(expectedRows(list, 'updatedAt', -1, {}).length);
    },
  );

  it.each(LISTS.filter(([, list]) => list.filters.some((filter) => 'folderId' in filter)))(
    '%s: nor is a row moved to another folder than the one asked for',
    async (_name, list) => {
      const inFolder = { folderId: FOLDER };
      const expected = expectedRows(list, 'updatedAt', -1, inFolder).slice(0, LIMIT);
      const moved = new mongoose.Types.ObjectId(expected[1]!);
      let ran = 0;
      beforeFirstFind(list.model, namesRows, async () => {
        ran += 1;
        await list.model.collection.updateOne(
          { _id: moved },
          { $set: { folderId: new mongoose.Types.ObjectId() } },
        );
      });

      const res = await get(list.path, {
        ...inFolder,
        sortBy: 'updatedAt',
        sortOrder: 'desc',
        limit: String(LIMIT),
      });

      expect(ran).toBe(1);
      expect(res.status).toBe(200);
      expect(idsOf(res)).toEqual(expected.filter((id) => id !== String(moved)));
    },
  );
});

/** The list index of `model`: the one that carries the sort's `_id`. */
async function dropListIndex(model: mongoose.Model<never>): Promise<number> {
  let dropped = 0;
  for (const index of await model.collection.indexes()) {
    const keys = Object.keys(index.key as Record<string, unknown>);
    if (keys.length > 1 && keys.includes('_id')) {
      await model.collection.dropIndex(index.name!);
      dropped += 1;
    }
  }
  return dropped;
}

describe('a server whose list index is not built yet', () => {
  it.each(LISTS)('%s: answers the same rows in the same order', async (_name, list) => {
    expect(await dropListIndex(list.model)).toBe(1);
    const expected = expectedRows(list, 'updatedAt', -1, {});

    const res = await get(list.path, {
      sortBy: 'updatedAt',
      sortOrder: 'desc',
      limit: String(LIMIT),
    });

    expect(res.status).toBe(200);
    expect(idsOf(res)).toEqual(expected.slice(0, LIMIT));
    expect(res.body.pagination.total).toBe(expected.length);
  });

  it.each(LISTS)(
    '%s: any other database failure is reported, and nothing is asked twice',
    async (_name, list) => {
      const refused = new mongoose.mongo.MongoServerError({
        message: 'interrupted at shutdown',
        code: 11_600,
      });
      const filters = beforeFirstFind(
        list.model,
        () => true,
        () => Promise.reject(refused),
      );
      const ids = await get(list.path, {});
      expect(ids.status).toBe(500);
      expect(ids.body.success).toBe(false);
      expect(filters).toHaveLength(1);

      const count = vi.spyOn(list.model, 'countDocuments').mockImplementation(((
        ...args: unknown[]
      ) => {
        const query = (
          mongoose.Model.countDocuments as (...a: unknown[]) => mongoose.Query<number, unknown>
        ).apply(list.model, args);
        query.exec = () => Promise.reject(refused);
        return query;
      }) as never);
      const counted = await get(list.path, {});
      expect(counted.status).toBe(500);
      expect(count).toHaveBeenCalledTimes(1);
      // No rows were asked for once the count had failed.
      expect(filters).toHaveLength(1);
    },
  );
});
