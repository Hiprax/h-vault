/**
 * SEC-26: a request that raced an account's erasure leaves nothing behind.
 *
 * A request is authenticated once, at its start. One whose write lands after the account
 * was erased stores rows nobody owns and nothing looks at again: the erasure has already
 * swept. Two controls, tested apart, because either one alone would hide the loss of the
 * other:
 *
 *   - an import reads the account again after its writes, and takes them back;
 *   - the hourly maintenance run deletes what any other request left, for the accounts
 *     the erasure records of the last day name, and never for one that still exists.
 *
 * Timing does not reproduce the race. The import's own insert is held here while the REAL
 * erasure runs to its end, on both topologies.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import mongoose from 'mongoose';
import request from 'supertest';
import app from '../src/app.js';
import { runMaintenance } from '../src/jobs/maintenance.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { BackupLog } from '../src/models/BackupLog.js';
import { Challenge } from '../src/models/Challenge.js';
import { DeviceProof } from '../src/models/DeviceProof.js';
import { Document } from '../src/models/Document.js';
import { DocumentUpload } from '../src/models/DocumentUpload.js';
import { DocumentUploadAbort } from '../src/models/DocumentUploadAbort.js';
import { Folder } from '../src/models/Folder.js';
import { Invitation } from '../src/models/Invitation.js';
import { JobLock } from '../src/models/JobLock.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { TrustedDevice } from '../src/models/TrustedDevice.js';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { cascadeDeleteUser, sweepErasedAccounts } from '../src/utils/cascadeDelete.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import {
  authHeader,
  createTestUser,
  getCsrf,
  sampleVaultItem,
  seedItem,
  type TestUser,
} from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';

const HOUR_MS = 60 * 60 * 1000;

afterEach(() => {
  vi.restoreAllMocks();
});

async function erase(user: TestUser): Promise<void> {
  const erased = await cascadeDeleteUser({
    userId: user.id,
    userEmail: user.email,
    ip: '203.0.113.7',
    userAgent: 'erasure-race',
    auditAction: 'account_delete',
  });
  expect(erased).toBe(true);
  expect(await User.exists({ _id: user.id })).toBeNull();
}

async function importInto(
  user: TestUser,
  { inserts = 3, updates = [] as string[] } = {},
): Promise<request.Response> {
  const agent = request.agent(app);
  const csrf = await getCsrf(agent);
  const content = (name: string) => sampleVaultItem({ encryptedName: name });
  return agent
    .post('/api/v1/tools/import')
    .set('Authorization', authHeader(user.accessToken))
    .set('x-csrf-token', csrf.token)
    .set('Cookie', csrf.cookie)
    .send({
      format: 'json',
      operations: {
        inserts: Array.from({ length: inserts }, (_, i) => content(`raced-${String(i)}`)),
        updates: updates.map((id) => {
          const {
            itemType: _itemType,
            tags: _tags,
            favorite: _favorite,
            ...row
          } = content('updated');
          return { id, ...row };
        }),
      },
    });
}

/** Runs `meanwhile` around the import's one insert: before it is sent, or before it commits. */
function holdInsert(meanwhile: () => Promise<void>, when: 'before' | 'after'): void {
  const original = VaultItem.insertMany.bind(VaultItem) as (...args: unknown[]) => Promise<unknown>;
  vi.spyOn(VaultItem, 'insertMany').mockImplementationOnce((async (...args: unknown[]) => {
    if (when === 'before') await meanwhile();
    const created = await original(...args);
    if (when === 'after') await meanwhile();
    return created;
  }) as never);
}

/** Nothing of the import is left: no row, no record that it happened, no lock. */
async function expectNoTrace(userId: string): Promise<void> {
  expect(await VaultItem.countDocuments({ userId })).toBe(0);
  expect(await AuditLog.countDocuments({ userId })).toBe(0);
  expect(await JobLock.countDocuments({ jobName: new RegExp(userId) })).toBe(0);
}

describe('an import whose account is erased while it writes (standalone)', () => {
  let user: TestUser;

  beforeEach(async () => {
    expect(supportsTransactions(mongoose.connection)).toBe(false);
    user = await createTestUser();
  });

  it('takes back every row it stored after the erasure, answers 401 and records no import', async () => {
    const bystander = await createTestUser();
    await seedItem(bystander.id);
    holdInsert(() => erase(user), 'before');

    const res = await importInto(user);

    expect(res.status, JSON.stringify(res.body)).toBe(401);
    await expectNoTrace(user.id);
    expect(await VaultItem.countDocuments({ userId: bystander.id })).toBe(1);
  });

  it('does the same while the erasure is only under way', async () => {
    holdInsert(async () => {
      await User.updateOne({ _id: user.id }, { $set: { deletionPending: true } });
    }, 'after');

    const res = await importInto(user);

    expect(res.status, JSON.stringify(res.body)).toBe(401);
    await expectNoTrace(user.id);
  });

  it('takes back what it stored when one of its updates then finds its entry erased', async () => {
    const target = await seedItem(user.id);
    holdInsert(() => erase(user), 'before');

    const res = await importInto(user, { updates: [String(target._id)] });

    expect(res.status, JSON.stringify(res.body)).toBe(401);
    await expectNoTrace(user.id);
  });

  it('answers 401 all the same when its rows cannot be taken back, and leaves them to the hourly run', async () => {
    holdInsert(() => erase(user), 'before');
    vi.spyOn(VaultItem, 'deleteMany')
      // The erasure's own last sweep, which finds nothing.
      .mockImplementationOnce((() => Promise.resolve({ deletedCount: 0 })) as never)
      .mockImplementationOnce((() => Promise.reject(new Error('refused'))) as never);

    const res = await importInto(user);

    expect(res.status, JSON.stringify(res.body)).toBe(401);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(3);
    expect(await AuditLog.countDocuments({ userId: user.id })).toBe(0);

    await runMaintenance();

    await expectNoTrace(user.id);
  });

  it('answers 201 for stored rows when only the second look at the account fails', async () => {
    // Told that it failed, a client may send the same rows again.
    let secondLook: { mock: { results: { type: string }[] } } | undefined;
    const original = VaultItem.insertMany.bind(VaultItem) as (
      ...args: unknown[]
    ) => Promise<unknown>;
    vi.spyOn(VaultItem, 'insertMany').mockImplementationOnce((async (...args: unknown[]) => {
      const created = await original(...args);
      secondLook = vi.spyOn(User, 'findById').mockImplementationOnce(() => {
        throw new Error('no primary');
      });
      return created;
    }) as never);

    const res = await importInto(user);

    expect(secondLook?.mock.results[0]?.type).toBe('throw');
    expect(res.status, JSON.stringify(res.body)).toBe(201);
    expect(res.body.data.insertedCount).toBe(3);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(3);
    expect(await AuditLog.countDocuments({ userId: user.id, action: 'import' })).toBe(1);
  });
});

describe('an import whose account is erased around its commit (replica set)', () => {
  useReplicaSetConnection();

  beforeAll(() => {
    // Without this the case would test the fallback for a standalone server.
    expect(supportsTransactions(mongoose.connection)).toBe(true);
  });

  it('takes back every row, which the erasure could not see, answers 401 and records no import', async () => {
    const user = await createTestUser();
    holdInsert(() => erase(user), 'after');

    const res = await importInto(user);

    expect(res.status, JSON.stringify(res.body)).toBe(401);
    await expectNoTrace(user.id);
  });

  it('takes back a whole commit whose answer was lost', async () => {
    const user = await createTestUser();
    const withTransaction = mongoose.mongo.ClientSession.prototype.withTransaction as (
      ...args: unknown[]
    ) => Promise<unknown>;
    vi.spyOn(mongoose.mongo.ClientSession.prototype, 'withTransaction').mockImplementationOnce(
      async function (this: mongoose.mongo.ClientSession, ...args: unknown[]) {
        await withTransaction.apply(this, args);
        expect(await VaultItem.countDocuments({ userId: user.id })).toBe(3);
        await User.deleteOne({ _id: user.id });
        throw new mongoose.mongo.MongoServerError({
          message: 'commit outcome unknown',
          code: 50,
          errorLabels: ['UnknownTransactionCommitResult'],
        });
      } as never,
    );

    const res = await importInto(user);

    expect(res.status, JSON.stringify(res.body)).toBe(401);
    await expectNoTrace(user.id);
  });
});

// ── The hourly sweep ────────────────────────────────────────────────────────

/** Every collection that holds rows by `userId`. */
const TENANT_MODELS = {
  AuditLog,
  VaultItem,
  Folder,
  Document,
  DocumentUpload,
  DocumentUploadAbort,
  RefreshToken,
  BackupLog,
  Invitation,
  Challenge,
  DeviceProof,
  TrustedDevice,
} as const;

/** One row of `owner` in every tenant collection, written past the application. */
async function plantRows(owner: mongoose.Types.ObjectId | null): Promise<void> {
  const later = new Date(Date.now() + 24 * HOUR_MS);
  for (const [name, model] of Object.entries(TENANT_MODELS)) {
    const unique = new mongoose.Types.ObjectId().toString();
    await model.collection.insertOne({
      userId: owner,
      action: 'export',
      timestamp: new Date(),
      // The unique indexes of these collections, each given a value of its own.
      tokenHash: `${name}-${unique}`,
      jti: `${name}-${unique}`,
      objectKey: `${name}-${unique}`,
      expiresAt: later,
    });
  }
}

/** How many rows of `owner` each tenant collection holds. */
async function rowsOf(owner: mongoose.Types.ObjectId | null): Promise<Record<string, number>> {
  const counts: Record<string, number> = {};
  for (const [name, model] of Object.entries(TENANT_MODELS)) {
    counts[name] = await model.collection.countDocuments({ userId: owner });
  }
  return counts;
}

const each = (count: number): Record<string, number> =>
  Object.fromEntries(Object.keys(TENANT_MODELS).map((name) => [name, count]));

async function recordErasure(
  metadata: Record<string, unknown> | undefined,
  { action = 'account_delete', ageMs = 0, userId = null as unknown } = {},
): Promise<void> {
  await AuditLog.collection.insertOne({
    userId: userId as null,
    action,
    ...(metadata ? { metadata } : {}),
    ipAddress: 'system',
    userAgent: 'erasure-race',
    timestamp: new Date(Date.now() - ageMs),
    count: 1,
  });
}

describe('the hourly sweep of rows left by a request that raced an erasure', () => {
  it.each(['account_delete', 'deletion_cleanup', 'unverified_account_reaped'])(
    'empties every collection of an account whose %s record is recent, and no other account',
    async (action) => {
      const erased = new mongoose.Types.ObjectId();
      const stranger = new mongoose.Types.ObjectId();
      await plantRows(erased);
      // No `users` row and no record: missing for a reason nobody wrote down.
      await plantRows(stranger);
      await recordErasure({ deletedUserId: erased.toString() }, { action });

      await runMaintenance();

      expect(await rowsOf(erased)).toEqual(each(0));
      expect(await rowsOf(stranger)).toEqual(each(1));
    },
  );

  it('deletes nothing of an account that exists, whatever a record says about it', async () => {
    const back = await createTestUser();
    const id = new mongoose.Types.ObjectId(back.id);
    await plantRows(id);
    const before = await rowsOf(id);
    await recordErasure({ deletedUserId: back.id });

    await runMaintenance();

    // The session the account signed in with is among them.
    expect(before).toEqual({ ...each(1), RefreshToken: 2 });
    expect(await rowsOf(id)).toEqual(before);
    expect(await User.exists({ _id: id })).not.toBeNull();
  });

  it('leaves an erasure that is still running to itself, though a record names the account', async () => {
    const pending = await createTestUser();
    await seedItem(pending.id);
    await User.updateOne({ _id: pending.id }, { $set: { deletionPending: true } });
    await recordErasure({ deletedUserId: pending.id });

    await runMaintenance();

    expect(await VaultItem.countDocuments({ userId: pending.id })).toBe(1);
  });

  it('knows an account by its id however a record spells it', async () => {
    const live = await createTestUser();
    await seedItem(live.id);
    await recordErasure({ deletedUserId: live.id.toUpperCase() });

    await runMaintenance();

    expect(await VaultItem.countDocuments({ userId: live.id })).toBe(1);
  });

  it('passes over a record that names no account, and still sweeps for the next one', async () => {
    const erased = new mongoose.Types.ObjectId();
    await plantRows(erased);
    // System rows and invitations minted by the operator's command have no owner.
    await plantRows(null);
    const unnamed: (Record<string, unknown> | undefined)[] = [
      undefined,
      {},
      { deletedUserId: null },
      { deletedUserId: '' },
      { deletedUserId: 'not-an-id' },
      // Twelve characters: an ObjectId to the driver, never one this server wrote.
      { deletedUserId: 'twelve-chars' },
      { deletedUserId: { $ne: null } },
    ];
    for (const metadata of unnamed) await recordErasure(metadata);
    await recordErasure({ deletedUserId: erased.toString() }, { ageMs: HOUR_MS });
    for (const metadata of unnamed) await recordErasure(metadata, { ageMs: 2 * HOUR_MS });

    await runMaintenance();

    expect(await rowsOf(erased)).toEqual(each(0));
    expect(await rowsOf(null)).toEqual({
      ...each(1),
      AuditLog: 1 + 2 * unnamed.length + 1,
    });
  });

  it('looks back a day: 23 hours is swept, 25 hours is not', async () => {
    const recent = new mongoose.Types.ObjectId();
    const old = new mongoose.Types.ObjectId();
    await plantRows(recent);
    await plantRows(old);
    await recordErasure({ deletedUserId: recent.toString() }, { ageMs: 23 * HOUR_MS });
    await recordErasure({ deletedUserId: old.toString() }, { ageMs: 25 * HOUR_MS });

    await runMaintenance();

    expect(await rowsOf(recent)).toEqual(each(0));
    expect(await rowsOf(old)).toEqual(each(1));
  });

  it('takes the word of the server only: neither another action nor an account’s own row counts', async () => {
    const victim = new mongoose.Types.ObjectId();
    const other = new mongoose.Types.ObjectId();
    await plantRows(victim);
    await recordErasure({ deletedUserId: victim.toString() }, { action: 'logout' });
    await recordErasure({ deletedUserId: victim.toString() }, { userId: other });

    await runMaintenance();

    expect(await rowsOf(victim)).toEqual(each(1));
  });

  it('goes through more records than one page holds, and stops between pages at its budget', async () => {
    // 250 accounts, the newest first: pages of 100, 100 and 50.
    const erased = Array.from({ length: 250 }, () => new mongoose.Types.ObjectId());
    await VaultItem.collection.insertMany(erased.map((userId) => ({ userId })));
    await AuditLog.collection.insertMany(
      erased.map((id, age) => ({
        userId: null,
        action: 'account_delete' as const,
        metadata: { deletedUserId: id.toString() },
        timestamp: new Date(Date.now() - (age + 1) * 1000),
      })) as never[],
    );
    const left = async (): Promise<string[]> =>
      (await VaultItem.collection.find({}).toArray()).map((row) => String(row.userId));

    await sweepErasedAccounts(0);
    expect((await left()).sort()).toEqual(erased.slice(100).map(String).sort());

    await sweepErasedAccounts();
    expect(await left()).toEqual([]);
  });

  it('asks for the account again for each page, right before that page’s deletes', async () => {
    // One account per page. The second is there again by the time its page is reached.
    const [first, second] = [new mongoose.Types.ObjectId(), await createTestUser()];
    await plantRows(first);
    await recordErasure({ deletedUserId: first.toString() });
    for (let i = 0; i < 99; i += 1) await recordErasure({}, { ageMs: HOUR_MS });
    await recordErasure({ deletedUserId: second.id }, { ageMs: 2 * HOUR_MS });
    const account = await User.collection.findOne({
      _id: new mongoose.Types.ObjectId(second.id),
    });
    await seedItem(second.id);
    await User.collection.deleteOne({ _id: account!._id });
    const original = VaultItem.deleteMany.bind(VaultItem) as (...args: unknown[]) => unknown;
    vi.spyOn(VaultItem, 'deleteMany').mockImplementationOnce((async (...args: unknown[]) => {
      await User.collection.insertOne(account!);
      return original(...args);
    }) as never);

    await runMaintenance();

    expect(await rowsOf(first)).toEqual(each(0));
    expect(await VaultItem.countDocuments({ userId: second.id })).toBe(1);
  });
});
