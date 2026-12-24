/**
 * F11: a committed rotation leaves no copy of the REPLACED vault key behind.
 *
 * `settings.backup.bwkEncryptedVaultKey` (with its IV and tag) is the vault key
 * sealed under the backup key: what a restore into another account opens. A rotation
 * used to leave it as it was and rely on the browser to send a new one; when that
 * request failed, every later backup carried a copy of a key that opens none of its
 * rows, and nothing said so until such a restore. The commit now drops the copy in
 * the same write that stores the new key, so a rotation leaves a right copy or none.
 *
 * A re-seal keeps the key, and a password reset leaves the old copy on purpose (it is
 * the only way back to the old rows), so neither may touch it. Every case runs in
 * both topologies, because each has its own commit write.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import request from 'supertest';
import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { Folder } from '../src/models/Folder.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { authHeader, deriveTestPurposeKey, generateStateHash } from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import {
  createCryptoAccount,
  expectOpensWithItsOwnKeys,
  post,
  resealRows,
  rewrapBackupCopy,
  rotate,
  storedBackupCopy,
  type BackupFile,
} from './support/backupCoherence.js';

const ABSENT = {
  bwkEncryptedVaultKey: undefined,
  bwkVaultKeyIv: undefined,
  bwkVaultKeyTag: undefined,
};

afterEach(() => {
  vi.restoreAllMocks();
});

async function downloadedFile(token: string): Promise<BackupFile> {
  const res = await request(app)
    .get('/api/v1/backup/download')
    .set('Authorization', authHeader(token));
  expect(res.status).toBe(200);
  return (typeof res.text === 'string' ? JSON.parse(res.text) : res.body) as BackupFile;
}

function copyCases(transactional: boolean): void {
  it('runs on the commit write it is here for', () => {
    expect(supportsTransactions(mongoose.connection)).toBe(transactional);
  });

  it('a committed rotation drops the copy and nothing else of the backup settings', async () => {
    const account = await createCryptoAccount();
    const before = (await User.findById(account.user.id).lean())!;

    expect((await rotate(account)).status).toBe(200);

    const after = (await User.findById(account.user.id).lean())!;
    expect(await storedBackupCopy(account)).toEqual(ABSENT);
    expect({ ...after.settings.backup, ...ABSENT }).toEqual({
      ...before.settings.backup,
      ...ABSENT,
    });
    expect(after.vaultKeyVersion).toBe((before.vaultKeyVersion ?? 0) + 1);
    expect(after.pendingEncryptedVaultKey).toBeUndefined();
  });

  it('a backup made before the copy is written again carries none, and opens with the master key', async () => {
    const account = await createCryptoAccount();
    expect((await rotate(account)).status).toBe(200);
    await expectOpensWithItsOwnKeys(account, await downloadedFile(account.user.accessToken), {
      copy: 'absent',
    });
  });

  it('a backup made after the browser wrote the copy again opens with the backup key alone', async () => {
    const account = await createCryptoAccount();
    expect((await rotate(account)).status).toBe(200);
    expect((await rewrapBackupCopy(account)).status).toBe(200);
    await expectOpensWithItsOwnKeys(account, await downloadedFile(account.user.accessToken), {
      copy: 'present',
    });
  });

  it('a rotation that fails keeps the copy: the key it opens is still the live one', async () => {
    const account = await createCryptoAccount();
    const copy = await storedBackupCopy(account);
    vi.spyOn(Folder, 'updateOne').mockRejectedValueOnce(new Error('the disk is full'));

    expect((await rotate(account)).status).toBeGreaterThanOrEqual(400);

    expect(copy.bwkEncryptedVaultKey).toEqual(expect.any(String));
    expect(await storedBackupCopy(account)).toEqual(copy);
  });

  it('a re-seal keeps the copy: the key did not change', async () => {
    const account = await createCryptoAccount();
    const copy = await storedBackupCopy(account);

    const res = await resealRows(account);

    expect({ status: res.status, message: res.body.message as unknown }).toEqual({
      status: 200,
      message: 'Vault entries re-sealed successfully',
    });
    expect(await storedBackupCopy(account)).toEqual(copy);
    await expectOpensWithItsOwnKeys(account, await downloadedFile(account.user.accessToken), {
      copy: 'present',
    });
  });

  it('a password reset keeps the copy: it is the only way back to the old rows', async () => {
    const account = await createCryptoAccount();
    const copy = await storedBackupCopy(account);
    const stored = await User.findById(account.user.id).select('+authHash');
    const token = jwt.sign(
      {
        userId: account.user.id,
        purpose: 'password_reset',
        stateHash: generateStateHash(stored!.authHash),
      },
      deriveTestPurposeKey('password_reset'),
      { expiresIn: '1h' },
    );

    const res = await post(account.user, '/api/v1/auth/reset-password', {
      token,
      email: account.user.email,
      newAuthHash: 'a-brand-new-auth-hash',
      newEncryptedVaultKey: 'a-brand-new-wrapper',
      newVaultKeyIv: 'a-brand-new-iv',
      newVaultKeyTag: 'a-brand-new-tag',
    });

    expect(res.status).toBe(200);
    expect((await User.findById(account.user.id).lean())!.encryptedVaultKey).toBe(
      'a-brand-new-wrapper',
    );
    expect(await storedBackupCopy(account)).toEqual(copy);
  });
}

describe('the backup copy of the vault key, on a standalone server', () => {
  copyCases(false);
});

describe('the backup copy of the vault key, with transactions', () => {
  useReplicaSetConnection();
  copyCases(true);
});
