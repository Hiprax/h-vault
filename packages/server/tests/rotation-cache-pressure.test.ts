/**
 * A rotation the database cannot hold is answered quickly, readably, and changes
 * nothing (SEC-25).
 *
 * A rotation (and a re-seal) is ONE transaction over every row of the account, and it
 * has to fit in the storage engine's cache. When it does not, mongod rolls it back and
 * labels the failure as worth repeating, so the driver repeated it for two minutes with
 * the account's write fence up, and the answer was a 500 whose text production removes.
 * Measured on the shipped database image: 17 runs in 122 s.
 *
 * What a failed transaction means for the account is decided by HOW it failed, so the
 * failures here are produced three ways:
 *
 *  - `failCommand` failpoints on a real mongod, for the codes without a label;
 *  - stubs for the labelled 112 whose TEXT says the cache was the reason, because a
 *    failpoint ignores an error text. They throw a fixed number of times and then stop,
 *    so a missing limit shows as a wrong answer and a wrong count, not as a timeout;
 *  - a failpoint on the commit whose outcome nobody can know, where the answer must not
 *    claim that nothing changed.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import mongoose from 'mongoose';
import type { CommandStartedEvent } from 'mongodb';
import { Folder } from '../src/models/Folder.js';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { createTestUser, sampleFolder, type TestUser } from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import { apiCall, createQuotaItem, expectCounterExact } from './support/vaultQuotaApi.js';

const { ClientSession, MongoServerError } = mongoose.mongo;

/** What the page shows in full: `MAX_ERROR_MESSAGE_LENGTH` in the client. */
const SHOWN_CHARACTERS = 200;

/** The real texts of a transaction mongod rolled back to free its cache (8.0, then 8.2). */
const EVICTION_TEXTS = [
  'Caused by :: -31800: oldest pinned transaction ID rolled back for eviction :: Please retry your operation or multi-document transaction.',
  'Caused by :: -31800: transaction rolled back because of cache overflow :: Please retry your operation or multi-document transaction.',
  'Caused by :: -31800: Transaction has the oldest pinned transaction ID :: Please retry your operation or multi-document transaction.',
  'Caused by :: -31800: Cache capacity has overflown :: Please retry your operation or multi-document transaction.',
] as const;

/** An ordinary write conflict, which a repeat resolves. */
const CONFLICT_TEXT =
  'Caused by :: Write conflict during plan execution and yielding is disabled. :: Please retry your operation or multi-document transaction.';

type Mode = 'rotation' | 're-seal';

interface Vault {
  user: TestUser;
  itemIds: string[];
  folderId: string;
}

function serverError(code: number, message: string, labels: string[] = []): Error {
  return new MongoServerError({ message, code, errorLabels: labels });
}

const transient = (code: number, message: string): Error =>
  serverError(code, message, ['TransientTransactionError']);

async function seedVault(): Promise<Vault> {
  const user = await createTestUser();
  const itemIds = [await createQuotaItem(user, 100), await createQuotaItem(user, 100)];
  const folder = await apiCall(user, 'post', '/folders', sampleFolder({ vaultKeyVersion: 0 }));
  expect(folder.status).toBe(201);
  return { user, itemIds, folderId: String(folder.body.data._id) };
}

/** A rotation, or a re-seal naming the stored wrapper, over every row of the vault. */
async function bodyFor(vault: Vault, mode: Mode): Promise<Record<string, unknown>> {
  const stored = await User.findById(vault.user.id).lean();
  return {
    authHash: vault.user.rawPassword,
    idempotencyKey: crypto.randomUUID(),
    items: vault.itemIds.map((id) => ({
      id,
      encryptedName: 'rotated-name',
      nameIv: `v2:name-iv-${id.slice(-4)}`,
      nameTag: 'rotated-name-tag',
      encryptedData: 'rotated-data',
      dataIv: `v2:data-iv-${id.slice(-4)}`,
      dataTag: 'rotated-data-tag',
    })),
    folders: [
      {
        id: vault.folderId,
        encryptedName: 'rotated-folder',
        nameIv: 'v2:folder-iv',
        nameTag: 'rotated-folder-tag',
      },
    ],
    documents: [],
    vaultKeyVersion: 0,
    vaultFieldFormat: 2,
    ...(mode === 're-seal'
      ? {
          reseal: true,
          newEncryptedVaultKey: stored?.encryptedVaultKey,
          newVaultKeyIv: stored?.vaultKeyIv,
          newVaultKeyTag: stored?.vaultKeyTag,
        }
      : {
          newEncryptedVaultKey: 'rotated-wrapper',
          newVaultKeyIv: 'rotated-wrapper-iv',
          newVaultKeyTag: 'rotated-wrapper-tag',
        }),
  };
}

/** Everything about the account that a rotation could have changed. */
async function accountState(userId: string): Promise<unknown> {
  return {
    user: await User.findById(userId)
      .select(
        'encryptedVaultKey vaultKeyIv vaultKeyTag vaultKeyVersion lastRotationKey pendingEncryptedVaultKey',
      )
      .lean(),
    items: await VaultItem.find({ userId }).select('+__v').sort({ _id: 1 }).lean(),
    folders: await Folder.find({ userId }).select('+__v').sort({ _id: 1 }).lean(),
    rotationsRecorded: await AuditLog.countDocuments({ userId, action: 'password_change' }),
  };
}

async function failpoint(times: number, data: Record<string, unknown>): Promise<void> {
  await mongoose.connection
    .getClient()
    .db('admin')
    .command({ configureFailPoint: 'failCommand', mode: { times }, data });
}

/** The commands that opened a transaction: one for each run that reached the database. */
let transactionsStarted = 0;
const countTransactions = (event: CommandStartedEvent): void => {
  if (event.command.startTransaction === true) transactionsStarted += 1;
};

/** Sends the request with production's error answers, the ones a person gets. */
async function send(vault: Vault, mode: Mode): ReturnType<typeof apiCall> {
  const body = await bodyFor(vault, mode);
  transactionsStarted = 0;
  vi.stubEnv('NODE_ENV', 'production');
  try {
    return await apiCall(vault.user, 'post', '/vault/items/bulk-reencrypt', body);
  } finally {
    vi.unstubAllEnvs();
  }
}

/** The whole contract of a refusal: readable, true, and nothing left behind. */
async function expectRefusedUnchanged(
  res: Awaited<ReturnType<typeof apiCall>>,
  vault: Vault,
  before: unknown,
): Promise<void> {
  const body = res.body as Record<string, unknown>;
  expect({ status: res.status, success: body.success }).toEqual({ status: 409, success: false });
  // `data` on a 409 means "your vault key is stale" to every client.
  expect(body).not.toHaveProperty('data');
  const message = String(body.message);
  expect(message).toMatch(/^Try again/);
  expect(message).toMatch(/Your vault is unchanged\.$/);
  expect(message.length).toBeLessThan(SHOWN_CHARACTERS);

  expect(await accountState(vault.user.id)).toEqual(before);
  await expectCounterExact(vault.user);
  const user = await User.findById(vault.user.id).lean();
  expect(user?.rotationInProgress).toBe(false);

  // The lock and the fence are free: a rotation goes through at once.
  vi.restoreAllMocks();
  const retry = await send(vault, 'rotation');
  expect(retry.status).toBe(200);
  expect((await User.findById(vault.user.id).lean())?.encryptedVaultKey).toBe('rotated-wrapper');
}

/** Has the first item write of the next `times` runs throw what `make` builds. */
function failItemWrites(times: number, make: () => Error): void {
  const write = VaultItem.updateOne.bind(VaultItem);
  let left = times;
  vi.spyOn(VaultItem, 'updateOne').mockImplementation(((...args: Parameters<typeof write>) => {
    if (left > 0) {
      left -= 1;
      throw make();
    }
    return write(...args);
  }) as unknown as typeof VaultItem.updateOne);
}

/** Has the next `times` commits throw it, each after rolling the real transaction back. */
function failCommits(times: number, make: () => Error): void {
  const commit = ClientSession.prototype.commitTransaction;
  let left = times;
  vi.spyOn(ClientSession.prototype, 'commitTransaction').mockImplementation(async function (
    this: mongoose.ClientSession,
  ) {
    if (left > 0) {
      left -= 1;
      await this.abortTransaction();
      throw make();
    }
    await commit.call(this);
  });
}

describe('a rotation the database cannot commit', () => {
  useReplicaSetConnection({
    connectOptions: { monitorCommands: true },
    // Failpoints exist only on a mongod started with test commands. The transaction
    // lifetime is short because a failpoint on the commit leaves the real transaction
    // open, and the write that lowers the fence waits for it to expire.
    args: [
      '--setParameter',
      'enableTestCommands=1',
      '--setParameter',
      'transactionLifetimeLimitSeconds=5',
    ],
  });

  let vault: Vault;
  let before: unknown;

  beforeAll(() => {
    expect(supportsTransactions(mongoose.connection)).toBe(true);
  });

  beforeEach(async () => {
    vault = await seedVault();
    before = await accountState(vault.user.id);
    mongoose.connection.getClient().on('commandStarted', countTransactions);
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    mongoose.connection.getClient().off('commandStarted', countTransactions);
    await mongoose.connection
      .getClient()
      .db('admin')
      .command({ configureFailPoint: 'failCommand', mode: 'off' });
  });

  it.each([112, 251, 290, 365, 388])(
    'answers a readable 409 when a row write fails with %i, and changes nothing',
    async (errorCode) => {
      await failpoint(1, {
        errorCode,
        failCommands: ['update'],
        namespace: `${mongoose.connection.name}.${VaultItem.collection.collectionName}`,
        errorLabels: [],
      });

      const res = await send(vault, 'rotation');

      await expectRefusedUnchanged(res, vault, before);
    },
  );

  it('answers the same when the commit itself fails with 365', async () => {
    await failpoint(1, { errorCode: 365, failCommands: ['commitTransaction'], errorLabels: [] });

    const res = await send(vault, 'rotation');

    await expectRefusedUnchanged(res, vault, before);
  });

  it.each([251, 290])('answers the same when the commit fails with %i', async (code) => {
    failCommits(1, () => serverError(code, 'the transaction is gone'));

    const res = await send(vault, 'rotation');

    await expectRefusedUnchanged(res, vault, before);
  });

  it('does not claim an unchanged vault when nobody can know whether the commit landed', async () => {
    await failpoint(1, { errorCode: 50, failCommands: ['commitTransaction'], errorLabels: [] });

    const res = await send(vault, 'rotation');

    expect(res.status).toBe(500);
    expect(JSON.stringify(res.body)).not.toMatch(/unchanged/i);
    // Not repeated either: a second run could apply a committed rotation twice.
    expect(transactionsStarted).toBe(1);
    expect((await User.findById(vault.user.id).lean())?.rotationInProgress).toBe(false);
  });

  it('does not claim it either when a missing transaction comes with a write concern error', async () => {
    failCommits(
      1,
      () =>
        new MongoServerError({
          message: 'Transaction was aborted or never existed',
          code: 251,
          writeConcernError: { code: 64, errmsg: 'waiting for replication timed out' },
        }),
    );

    const res = await send(vault, 'rotation');

    expect(res.status).toBe(500);
    expect(JSON.stringify(res.body)).not.toMatch(/unchanged/i);
  });

  it('does not claim it when the commit landed and its repeat found no transaction', async () => {
    const withTransaction = ClientSession.prototype.withTransaction;
    vi.spyOn(ClientSession.prototype, 'withTransaction').mockImplementation(async function (
      this: mongoose.ClientSession,
      ...args
    ) {
      await withTransaction.apply(this, args);
      throw serverError(251, 'the transaction is gone', ['UnknownTransactionCommitResult']);
    });

    const res = await send(vault, 'rotation');

    expect(res.status).toBe(500);
    expect(JSON.stringify(res.body)).not.toMatch(/unchanged/i);
    // It is not: the rotation is stored, and nothing takes it back.
    const user = await User.findById(vault.user.id).lean();
    expect({ key: user?.encryptedVaultKey, version: user?.vaultKeyVersion }).toEqual({
      key: 'rotated-wrapper',
      version: 1,
    });
    expect((await VaultItem.findById(vault.itemIds[0]).lean())?.encryptedData).toBe('rotated-data');
  });

  it('answers the same 409 when the driver gives up on a failure it had been told to repeat', async () => {
    vi.spyOn(ClientSession.prototype, 'withTransaction').mockImplementation(async function (
      this: mongoose.ClientSession,
    ) {
      throw transient(24, 'Unable to acquire lock within the time limit');
    });

    const res = await send(vault, 'rotation');

    await expectRefusedUnchanged(res, vault, before);
  });

  it('passes on an error that is no rolled-back transaction as it is', async () => {
    failItemWrites(1, () => serverError(8000, 'something else entirely'));

    const res = await send(vault, 'rotation');

    expect(res.status).toBe(500);
    expect(JSON.stringify(res.body)).not.toMatch(/unchanged|Try again/i);
    expect(await accountState(vault.user.id)).toEqual(before);
  });

  describe.each(['rotation', 're-seal'] as const)('under cache pressure, for a %s', (mode) => {
    it.each(EVICTION_TEXTS)(
      'stops after three runs when row writes fail with "%s"',
      async (text) => {
        failItemWrites(6, () => transient(112, text));

        const res = await send(vault, mode);

        expect(transactionsStarted).toBe(3);
        await expectRefusedUnchanged(res, vault, before);
      },
    );

    it('stops after three runs when it is the commit that fails', async () => {
      failCommits(6, () => transient(112, EVICTION_TEXTS[0]));

      const res = await send(vault, mode);

      expect(transactionsStarted).toBe(3);
      await expectRefusedUnchanged(res, vault, before);
    });

    it('counts failed writes and failed commits together', async () => {
      failItemWrites(2, () => transient(112, EVICTION_TEXTS[0]));
      failCommits(6, () => transient(112, EVICTION_TEXTS[0]));

      const res = await send(vault, mode);

      expect(transactionsStarted).toBe(3);
      await expectRefusedUnchanged(res, vault, before);
    });

    it('still commits when the third run goes through', async () => {
      failItemWrites(2, () => transient(112, EVICTION_TEXTS[0]));

      const res = await send(vault, mode);

      expect(res.status).toBe(200);
      expect(transactionsStarted).toBe(3);
      expect((await VaultItem.findById(vault.itemIds[0]).lean())?.encryptedData).toBe(
        'rotated-data',
      );
      await expectCounterExact(vault.user);
    });
  });

  it.each([365, 388])('counts a labelled %i as cache pressure too', async (code) => {
    failItemWrites(6, () => transient(code, 'no text to go by'));

    const res = await send(vault, 'rotation');

    expect(transactionsStarted).toBe(3);
    await expectRefusedUnchanged(res, vault, before);
  });

  it('keeps repeating an ordinary write conflict, which a repeat resolves', async () => {
    failItemWrites(5, () => transient(112, CONFLICT_TEXT));

    const res = await send(vault, 'rotation');

    expect(res.status).toBe(200);
    expect(transactionsStarted).toBe(6);
    const user = await User.findById(vault.user.id).lean();
    expect({ key: user?.encryptedVaultKey, version: user?.vaultKeyVersion }).toEqual({
      key: 'rotated-wrapper',
      version: 1,
    });
    await expectCounterExact(vault.user);
  });
});
