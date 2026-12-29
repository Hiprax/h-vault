/**
 * Migration v8 builds the two indexes the list pages are read by (SEC-34) on a
 * deployment that predates them: production runs with `autoIndex` off, and until the
 * index is there every page is answered the old way, by reading the whole vault.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import mongoose from 'mongoose';
import { runMigrations } from '../src/utils/migrations.js';
import { Document } from '../src/models/Document.js';
import { JobLock } from '../src/models/JobLock.js';
import { Migration } from '../src/models/Migration.js';
import { VaultItem } from '../src/models/VaultItem.js';

const VAULT_KEYS = {
  userId: 1,
  deletedAt: 1,
  updatedAt: -1,
  _id: -1,
  createdAt: 1,
  itemType: 1,
  favorite: 1,
  folderId: 1,
} as const;
const DOCUMENT_KEYS = {
  userId: 1,
  deletedAt: 1,
  updatedAt: -1,
  _id: -1,
  createdAt: 1,
  favorite: 1,
  folderId: 1,
} as const;
const TARGETS: [string, Record<string, 1 | -1>][] = [
  ['vault_items', VAULT_KEYS],
  ['documents', DOCUMENT_KEYS],
];

const collection = (name: string): mongoose.mongo.Collection =>
  mongoose.connection.collection(name);
const keysOf = async (name: string): Promise<string[]> =>
  (await collection(name).indexes()).map((index) => JSON.stringify(index.key));

async function dropByKey(name: string, key: Record<string, unknown>): Promise<void> {
  for (const index of await collection(name).indexes()) {
    if (JSON.stringify(index.key) === JSON.stringify(key)) {
      await collection(name).dropIndex(index.name!);
    }
  }
}

const recorded = async () => (await Migration.findOne({ version: 8 }).lean())?.name;

describe('migration v8 (list-page-indexes)', () => {
  beforeEach(async () => {
    await JobLock.ensureIndexes();
    await Migration.ensureIndexes();
    // Indexes outlive a test, so each starts from what the models declare.
    for (const [name, key] of TARGETS) await dropByKey(name, key);
    await VaultItem.createIndexes();
    await Document.createIndexes();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('builds both indexes, leaves every other one alone, and is recorded', async () => {
    const before = new Map<string, string[]>();
    for (const [name, key] of TARGETS) {
      await dropByKey(name, key);
      before.set(name, await keysOf(name));
      expect(before.get(name)).not.toContain(JSON.stringify(key));
    }

    await runMigrations();

    expect(await recorded()).toBe('list-page-indexes');
    for (const [name, key] of TARGETS) {
      expect((await keysOf(name)).sort()).toEqual(
        [...before.get(name)!, JSON.stringify(key)].sort(),
      );
    }
    // Exactly the ones the models declare: `create-indexes` has nothing to add or refuse.
    await expect(VaultItem.createIndexes()).resolves.toBeUndefined();
    await expect(Document.createIndexes()).resolves.toBeUndefined();
    for (const [name] of TARGETS) {
      expect(await keysOf(name)).toHaveLength(before.get(name)!.length + 1);
    }
  });

  it('changes nothing on a database that already has them', async () => {
    const before = await Promise.all(TARGETS.map(([name]) => collection(name).indexes()));

    await runMigrations();

    expect(await recorded()).toBe('list-page-indexes');
    expect(await Promise.all(TARGETS.map(([name]) => collection(name).indexes()))).toEqual(before);
  });

  it.each(TARGETS)('tolerates the %s index built under another name', async (name, key) => {
    await dropByKey(name, key);
    await collection(name).createIndex(key, { name: 'operator-built' });
    try {
      await runMigrations();

      expect(await recorded()).toBe('list-page-indexes');
      const same = (await collection(name).indexes()).filter(
        (index) => JSON.stringify(index.key) === JSON.stringify(key),
      );
      expect(same.map((index) => index.name)).toEqual(['operator-built']);
      // The other index was not skipped because of it.
      for (const [other, otherKey] of TARGETS) {
        expect(await keysOf(other)).toContain(JSON.stringify(otherKey));
      }
    } finally {
      await collection(name).dropIndex('operator-built');
    }
  });

  it.each(TARGETS)(
    'tolerates another index holding the %s index’s name (86)',
    async (name, key) => {
      const build = mongoose.mongo.Collection.prototype.createIndex;
      let refused = 0;
      vi.spyOn(mongoose.mongo.Collection.prototype, 'createIndex').mockImplementation(function (
        this: mongoose.mongo.Collection,
        ...args: Parameters<typeof build>
      ) {
        if (this.collectionName === name && JSON.stringify(args[0]) === JSON.stringify(key)) {
          refused += 1;
          return Promise.reject(Object.assign(new Error('same name'), { code: 86 }));
        }
        return build.apply(this, args);
      });

      await runMigrations();

      expect(refused).toBe(1);
      expect(await recorded()).toBe('list-page-indexes');
    },
  );

  it.each(TARGETS)('fails, unrecorded, when %s cannot be indexed', async (name, key) => {
    const build = mongoose.mongo.Collection.prototype.createIndex;
    vi.spyOn(mongoose.mongo.Collection.prototype, 'createIndex').mockImplementation(function (
      this: mongoose.mongo.Collection,
      ...args: Parameters<typeof build>
    ) {
      if (this.collectionName === name && JSON.stringify(args[0]) === JSON.stringify(key)) {
        return Promise.reject(Object.assign(new Error('not primary'), { code: 10107 }));
      }
      return build.apply(this, args);
    });

    await expect(runMigrations()).rejects.toThrow('not primary');

    expect(await recorded()).toBeUndefined();
    // The one before it is untouched.
    expect(await Migration.findOne({ version: 7 }).lean()).not.toBeNull();
  });
});
