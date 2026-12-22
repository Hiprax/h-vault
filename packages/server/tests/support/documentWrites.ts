/**
 * What a document suite needs to stand between a completion and its insert: an
 * insert whose ANSWER is lost, one that is still running when its error arrives, and
 * a refusal the database really made.
 *
 * `mongodb-memory-server` offers no `failCommand` failpoint, so an ambiguous insert
 * is produced the honest way round: the insert is the REAL one, run before the
 * driver's own error is thrown or, for one still running, when the test lands it.
 */
import { vi } from 'vitest';
import mongoose from 'mongoose';
import { Document } from '../../src/models/Document.js';

const { MongoNetworkTimeoutError, MongoServerSelectionError, MongoWriteConcernError } =
  mongoose.mongo;

/**
 * The errors after which an insert may well have been applied, by name.
 *
 * The first two are a reply that never came, and a retry that found no server to
 * run on after a first attempt that landed. The third is the primary saying it DID
 * apply the write and could not confirm its replication in time.
 */
export const UNKNOWN_OUTCOMES: readonly (readonly [string, () => Error])[] = [
  [
    'MongoNetworkTimeoutError',
    () => new MongoNetworkTimeoutError('connection 7 to 127.0.0.1:27017 timed out'),
  ],
  [
    'MongoServerSelectionError',
    () => new MongoServerSelectionError('Server selection timed out after 5000 ms', {} as never),
  ],
  [
    'MongoWriteConcernError',
    () =>
      new MongoWriteConcernError({
        ok: 1,
        writeConcernError: { code: 64, errmsg: 'waiting for replication timed out' },
      } as never),
  ],
];

/** Replaces the NEXT `Document.create`, handing `behave` its argument and the real one. */
export function onNextInsert(
  behave: (doc: never, insert: (doc: never) => Promise<unknown>) => Promise<unknown>,
): ReturnType<typeof vi.spyOn> {
  const insert = Document.create.bind(Document) as unknown as (doc: never) => Promise<unknown>;
  return vi
    .spyOn(Document, 'create')
    .mockImplementationOnce(((doc: never) => behave(doc, insert)) as never);
}

/** The next document insert LANDS, and the caller is told `error` instead. */
export function loseNextInsertReply(error: Error): ReturnType<typeof vi.spyOn> {
  return onNextInsert(async (doc, insert) => {
    await insert(doc);
    throw error;
  });
}

/**
 * The next document insert fails with `error` while the database is STILL running
 * it: nothing is there yet, and it lands only when the returned function is called.
 */
export function failNextInsertBeforeItLands(error: Error): () => Promise<void> {
  let land: (() => Promise<unknown>) | undefined;
  onNextInsert((doc, insert) => {
    land = () => insert(doc);
    return Promise.reject(error);
  });
  return async () => {
    if (land === undefined) throw new Error('no document insert was attempted');
    await land();
  };
}

/** The next document insert is refused by Mongoose's own validation, before it is sent. */
export function invalidateNextInsert(): ReturnType<typeof vi.spyOn> {
  return onNextInsert((doc, insert) =>
    insert({ ...(doc as Record<string, unknown>), encryptedMeta: undefined } as never),
  );
}

/**
 * Runs `work` while the DATABASE refuses every document row (code 121), then lifts
 * the rule: indexes and validators outlive a test, documents do not.
 */
export async function whileDatabaseRefusesDocuments<T>(work: () => Promise<T>): Promise<T> {
  const db = mongoose.connection.db!;
  await Document.createCollection();
  const collMod = Document.collection.collectionName;
  await db.command({ collMod, validator: { _id: { $exists: false } }, validationLevel: 'strict' });
  try {
    return await work();
  } finally {
    await db.command({ collMod, validator: {}, validationLevel: 'strict' });
  }
}
