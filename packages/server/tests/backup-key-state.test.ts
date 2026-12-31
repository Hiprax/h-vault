/**
 * The one read a backup's keys come from, and the comparison that closes it (F11).
 * The producers' behaviour is `backup-coherence.test.ts`; here is what the capture
 * accepts, refuses and compares, field by field.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { Types } from 'mongoose';
import { User } from '../src/models/User.js';
import {
  BACKUP_KEY_REFUSAL_TEXT,
  BackupKeyStateError,
  assertBackupKeyStateUnchanged,
  captureBackupKeyState,
  type BackupKeyRefusal,
} from '../src/utils/backupKeyState.js';
import { WRAPPER_BINDING_FIELDS } from '../src/utils/vaultKeyWrapper.js';
import { createCryptoAccount } from './support/backupCoherence.js';
import { expectReadFromPrimary, recordReads } from './support/primaryReads.js';

const FIELDS =
  `encryptedVaultKey vaultKeyTag ${WRAPPER_BINDING_FIELDS} vaultKeyVersion rotationInProgress ` +
  'pendingEncryptedVaultKey deletionPending settings.backup.isConfigured ' +
  'settings.backup.encryptedBWK settings.backup.bwkIv settings.backup.bwkTag ' +
  'settings.backup.bwkSalt settings.backup.bwkEncryptedVaultKey ' +
  'settings.backup.bwkVaultKeyIv settings.backup.bwkVaultKeyTag';

afterEach(() => {
  vi.restoreAllMocks();
});

async function account(set: Record<string, unknown> = {}, unset: string[] = []): Promise<string> {
  const { user } = await createCryptoAccount({ items: 0, folders: 0 });
  await User.updateOne(
    { _id: user.id },
    { $set: { emailVerified: true, ...set }, $unset: Object.fromEntries(unset.map((f) => [f, 1])) },
  );
  return user.id;
}

const refusal = async (run: Promise<unknown>): Promise<BackupKeyRefusal | 'none'> => {
  try {
    await run;
    return 'none';
  } catch (error) {
    if (!(error instanceof BackupKeyStateError)) throw error;
    return error.reason;
  }
};

describe('captureBackupKeyState', () => {
  it('returns the wrapper, the seven backup fields and the version, read from the primary', async () => {
    const id = await account({ vaultKeyVersion: 4 });
    const stored = await User.findById(id).lean();
    const reads = recordReads();

    const state = await captureBackupKeyState(id);

    expect(state).toEqual({
      userId: id,
      isConfigured: true,
      vaultKeyVersion: 4,
      keys: {
        encryptedVaultKey: stored!.encryptedVaultKey,
        vaultKeyIv: stored!.vaultKeyIv,
        vaultKeyTag: stored!.vaultKeyTag,
        backupEncryption: {
          encryptedBWK: stored!.settings.backup.encryptedBWK,
          bwkIv: stored!.settings.backup.bwkIv,
          bwkTag: stored!.settings.backup.bwkTag,
          bwkSalt: stored!.settings.backup.bwkSalt,
          bwkEncryptedVaultKey: stored!.settings.backup.bwkEncryptedVaultKey,
          bwkVaultKeyIv: stored!.settings.backup.bwkVaultKeyIv,
          bwkVaultKeyTag: stored!.settings.backup.bwkVaultKeyTag,
        },
      },
    });
    expect(reads).toHaveLength(1);
    expectReadFromPrimary(reads, 'User', FIELDS);
  });

  it.each<[string, Record<string, unknown>, string[], BackupKeyRefusal]>([
    ['an account being erased', { deletionPending: true }, [], 'account_gone'],
    [
      'no backup encryption at all',
      {},
      ['settings.backup.encryptedBWK', 'settings.backup.isConfigured'],
      'not_configured',
    ],
    ['a raised fence', { rotationInProgress: true }, [], 'rotation_running'],
    [
      'a raised fence with the pending key of a running sequential rotation',
      { rotationInProgress: true, pendingEncryptedVaultKey: 'p' },
      [],
      'rotation_running',
    ],
    [
      'a pending key nobody is writing any more',
      { pendingEncryptedVaultKey: 'p' },
      [],
      'rotation_unfinished',
    ],
  ])('refuses %s', async (_name, set, unset, reason) => {
    expect(await refusal(captureBackupKeyState(await account(set, unset)))).toBe(reason);
  });

  it('refuses an account that does not exist', async () => {
    expect(await refusal(captureBackupKeyState(String(new Types.ObjectId())))).toBe('account_gone');
  });

  it('accepts what is merely absent: a generation, a fence, the backup copy, the configured flag', async () => {
    const id = await account({}, [
      'vaultKeyVersion',
      'rotationInProgress',
      'settings.backup.isConfigured',
      'settings.backup.bwkEncryptedVaultKey',
      'settings.backup.bwkVaultKeyIv',
      'settings.backup.bwkVaultKeyTag',
    ]);
    const state = await captureBackupKeyState(id);
    expect(state.vaultKeyVersion).toBe(0);
    expect(state.isConfigured).toBeUndefined();
    expect(state.keys.backupEncryption.bwkEncryptedVaultKey).toBeUndefined();
    // An aborted rotation writes `false` where the field was absent: no change.
    await User.updateOne({ _id: id }, { $set: { rotationInProgress: false, vaultKeyVersion: 0 } });
    await expect(assertBackupKeyStateUnchanged(state)).resolves.toBeUndefined();
  });
});

describe('assertBackupKeyStateUnchanged', () => {
  it.each([
    'encryptedVaultKey',
    'vaultKeyIv',
    'vaultKeyTag',
    'settings.backup.encryptedBWK',
    'settings.backup.bwkIv',
    'settings.backup.bwkTag',
    'settings.backup.bwkSalt',
    'settings.backup.bwkEncryptedVaultKey',
    'settings.backup.bwkVaultKeyIv',
    'settings.backup.bwkVaultKeyTag',
  ])('refuses when only %s moved', async (field) => {
    const id = await account();
    const state = await captureBackupKeyState(id);
    await User.updateOne({ _id: id }, { $set: { [field]: 'moved' } });
    expect(await refusal(assertBackupKeyStateUnchanged(state))).toBe('keys_changed');
  });

  it('refuses when only the generation moved, or the copy disappeared', async () => {
    const id = await account();
    const state = await captureBackupKeyState(id);
    await User.updateOne({ _id: id }, { $inc: { vaultKeyVersion: 1 } });
    expect(await refusal(assertBackupKeyStateUnchanged(state))).toBe('keys_changed');
    const second = await captureBackupKeyState(id);
    await User.updateOne({ _id: id }, { $unset: { 'settings.backup.bwkEncryptedVaultKey': 1 } });
    expect(await refusal(assertBackupKeyStateUnchanged(second))).toBe('keys_changed');
  });

  it.each<[string, Record<string, unknown>, BackupKeyRefusal]>([
    ['a rotation has started', { rotationInProgress: true }, 'rotation_running'],
    ['a rotation has failed', { pendingEncryptedVaultKey: 'p' }, 'rotation_unfinished'],
    ['the account is being erased', { deletionPending: true }, 'account_gone'],
  ])('says why when %s since the capture', async (_name, set, reason) => {
    const id = await account();
    const state = await captureBackupKeyState(id);
    await User.updateOne({ _id: id }, { $set: set });
    expect(await refusal(assertBackupKeyStateUnchanged(state))).toBe(reason);
  });

  it('accepts what a backup does not bundle: a rename, a schedule, a recipient', async () => {
    const id = await account();
    const state = await captureBackupKeyState(id);
    await User.updateOne(
      { _id: id },
      { $set: { 'settings.backup.scheduleHour': 3, 'settings.theme': 'dark' } },
    );
    await expect(assertBackupKeyStateUnchanged(state)).resolves.toBeUndefined();
  });
});

it.each(Object.entries(BACKUP_KEY_REFUSAL_TEXT))(
  'the text for %s is a whole sentence the client shows uncut',
  (_reason, text) => {
    // `MAX_ERROR_MESSAGE_LENGTH` in the client's `lib/utils.ts`.
    expect(text.length).toBeLessThanOrEqual(200);
    expect(text.length).toBeGreaterThan(0);
  },
);
