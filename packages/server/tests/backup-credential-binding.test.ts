/**
 * The two writes that store the backup key take effect only while the master password
 * they were allowed by is still the account's (SEC-29).
 *
 * `POST /backup/setup` and `PUT /backup/change-password` check the password and then
 * write. The write named the vault-key generation, which a password change does not
 * move: a request that proved the OLD password could replace the backup key after the
 * password had been changed to lock its sender out. The write is now conditioned on
 * the credential that was proven, and a miss says why: a dead session, a credential
 * that moved, or (as before) a vault key that was rotated meanwhile.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type request from 'supertest';
import { MASTER_PASSWORD_PROOF_REFUSED_MESSAGE } from '@hvault/shared';
import { SESSION_INVALID_MESSAGE } from '../src/constants/index.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { User } from '../src/models/User.js';
import { createTestUser, type TestUser } from './helpers.js';
import { expectReadFromPrimary, recordReads } from './support/primaryReads.js';
import { changePassword, sendAs } from './support/sessionRevocation.js';

/** Word for word what a password change that lost the same race is told. */
const MOVED_MESSAGE =
  'Your master password was changed or reset elsewhere while this change was being saved, so ' +
  'this change was not applied. Sign in with the newer password.';

const STORED_KEYS = {
  encryptedBWK: 'stored-bwk',
  bwkIv: 'stored-iv',
  bwkTag: 'stored-tag',
  bwkSalt: 'stored-salt',
  bwkEncryptedVaultKey: 'stored-vault-key-copy',
  bwkVaultKeyIv: 'stored-copy-iv',
  bwkVaultKeyTag: 'stored-copy-tag',
};

const SETUP_COPY = {
  bwkEncryptedVaultKey: 'offered-vault-key-copy',
  bwkVaultKeyIv: 'offered-copy-iv',
  bwkVaultKeyTag: 'offered-copy-tag',
};
const CHANGE_COPY = {
  newBwkEncryptedVaultKey: 'offered-vault-key-copy',
  newBwkVaultKeyIv: 'offered-copy-iv',
  newBwkVaultKeyTag: 'offered-copy-tag',
};

let owner: TestUser;

function setUp(copy: object): Promise<request.Response> {
  return sendAs(owner, {
    method: 'post',
    path: '/backup/setup',
    cookie: undefined,
    body: {
      authHash: owner.rawPassword,
      vaultKeyVersion: 0,
      encryptedBWK: 'offered-bwk',
      bwkIv: 'offered-iv',
      bwkTag: 'offered-tag',
      bwkSalt: 'offered-salt',
      ...copy,
    },
  });
}

function changeBackupPassword(copy: object): Promise<request.Response> {
  return sendAs(owner, {
    method: 'put',
    path: '/backup/change-password',
    cookie: undefined,
    body: {
      password: owner.rawPassword,
      vaultKeyVersion: 0,
      newEncryptedBWK: 'offered-bwk',
      newBwkIv: 'offered-iv',
      newBwkTag: 'offered-tag',
      newBwkSalt: 'offered-salt',
      ...copy,
    },
  });
}

const WRITES = [
  {
    what: 'setting up backups, with the vault-key copy',
    action: 'backup_setup',
    write: () => setUp(SETUP_COPY),
  },
  {
    what: 'setting up backups, without the copy',
    action: 'backup_setup',
    write: () => setUp({}),
  },
  {
    what: 'changing the backup password, with the vault-key copy',
    action: 'backup_password_changed',
    write: () => changeBackupPassword(CHANGE_COPY),
  },
  {
    what: 'changing the backup password, without the copy',
    action: 'backup_password_changed',
    write: () => changeBackupPassword({}),
  },
] as const;

/**
 * Runs `meanwhile` once, after the password and the vault key were checked and right
 * before the request's own write.
 */
function beforeTheWrite(meanwhile: () => Promise<unknown>): { ran: () => boolean } {
  const realWrite = User.findOneAndUpdate.bind(User) as (...args: unknown[]) => unknown;
  let ran = false;
  vi.spyOn(User, 'findOneAndUpdate').mockImplementation(((
    filter: unknown,
    update: { $set?: Record<string, unknown> },
    ...rest: unknown[]
  ) => {
    if (ran || update.$set?.['settings.backup.encryptedBWK'] === undefined) {
      return realWrite(filter, update, ...rest);
    }
    ran = true;
    // The handler chains `.select().lean()` on the query before awaiting it.
    const query = realWrite(filter, update, ...rest) as {
      select: (fields: string) => unknown;
      lean: () => Promise<unknown>;
    };
    return {
      select(fields: string) {
        query.select(fields);
        return this;
      },
      lean: () => meanwhile().then(() => query.lean()),
    };
  }) as never);
  return { ran: () => ran };
}

const setRaw = (fields: Record<string, unknown>) => () =>
  User.collection.updateOne({ email: owner.email }, { $set: fields });

async function storedKeys(): Promise<Record<string, unknown>> {
  const row = await User.findById(owner.id)
    .select(Object.keys(STORED_KEYS).map((key) => `+settings.backup.${key}`))
    .lean();
  const backup = row!.settings.backup as unknown as Record<string, unknown>;
  return Object.fromEntries(Object.keys(STORED_KEYS).map((key) => [key, backup[key]]));
}

const answerOf = (res: request.Response) => ({
  status: res.status,
  message: res.body.message as unknown,
  data: res.body.data as unknown,
});

describe.each(WRITES)('$what', ({ action, write }) => {
  beforeEach(async () => {
    owner = await createTestUser();
    await setRaw({
      'settings.backup': { isConfigured: true, enabled: false, ...STORED_KEYS },
      vaultKeyVersion: 0,
    })();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function expectNothingStored(): Promise<void> {
    expect(await storedKeys()).toEqual(STORED_KEYS);
    expect(await AuditLog.countDocuments({ userId: owner.id, action })).toBe(0);
  }

  it('stores the new keys while the proven password is still the current one', async () => {
    const reads = recordReads();
    const res = await write();

    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect((await storedKeys())['encryptedBWK']).toBe('offered-bwk');
    expect(await AuditLog.countDocuments({ userId: owner.id, action })).toBe(1);
    // The credential the write names is the current one, not a lagging copy of it.
    expectReadFromPrimary(reads, 'User', '+authHash');
  });

  it('stores nothing when the master password was changed after it was checked', async () => {
    let changed = 0;
    const race = beforeTheWrite(async () => {
      changed = (await changePassword(owner, undefined)).status;
    });
    const reads = recordReads();

    const res = await write();

    expect(race.ran()).toBe(true);
    expect(changed).toBe(200);
    expect(answerOf(res)).toEqual({ status: 401, message: MOVED_MESSAGE, data: undefined });
    // The browser reads that sentence as a typo and would go on with a dead session.
    expect(res.body.message).not.toBe(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
    expectReadFromPrimary(reads, 'User', 'authHash deletionPending vaultKeyVersion');
    await expectNothingStored();
  });

  it('names the credential when the vault key was rotated as well', async () => {
    beforeTheWrite(setRaw({ authHash: 'moved', vaultKeyVersion: 1 }));

    const res = await write();

    expect(answerOf(res)).toEqual({ status: 401, message: MOVED_MESSAGE, data: undefined });
    await expectNothingStored();
  });

  it('still answers a rotated vault key with the generation to use', async () => {
    beforeTheWrite(setRaw({ vaultKeyVersion: 1 }));

    const res = await write();

    expect(res.status).toBe(409);
    expect(res.body.data).toEqual({ vaultKeyVersion: 1 });
    await expectNothingStored();
  });

  it.each([
    ['its deletion began', () => setRaw({ deletionPending: true })()],
    [
      'its deletion began and the credential moved too',
      () => setRaw({ deletionPending: true, authHash: 'moved' })(),
    ],
  ])('answers a dead session when %s meanwhile', async (_what, meanwhile) => {
    beforeTheWrite(meanwhile);

    const res = await write();

    expect(answerOf(res)).toEqual({
      status: 401,
      message: SESSION_INVALID_MESSAGE,
      data: undefined,
    });
    await expectNothingStored();
  });

  it('answers a dead session when the account is gone meanwhile', async () => {
    beforeTheWrite(() => User.collection.deleteOne({ email: owner.email }));

    const res = await write();

    expect(answerOf(res)).toEqual({
      status: 401,
      message: SESSION_INVALID_MESSAGE,
      data: undefined,
    });
    expect(await User.countDocuments({ email: owner.email })).toBe(0);
    expect(await AuditLog.countDocuments({ userId: owner.id, action })).toBe(0);
  });
});
