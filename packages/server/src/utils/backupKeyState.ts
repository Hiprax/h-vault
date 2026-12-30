import { isDeepStrictEqual } from 'node:util';
import type { VaultKeyBinding } from '@hvault/shared';
import { User } from '../models/User.js';
import { vaultKeyVersionOf } from './controllerHelpers.js';
import { WRAPPER_BINDING_FIELDS, liveWrapperAnswer } from './vaultKeyWrapper.js';

/**
 * The keys a backup file carries, read ONCE, and the proof that they did not move
 * while its rows were being read (F11).
 *
 * A backup bundles the account's wrapped vault key, and the copy of it under the
 * backup key, with rows sealed under that vault key. The keys and the rows are read
 * at different moments, and the row cursors are not a snapshot, so a vault-key
 * rotation in between gives a file whose own keys cannot open some of its rows.
 * Every producer (download, manual trigger, scheduler) therefore takes its key
 * material from {@link captureBackupKeyState} and nowhere else, reads its rows, and
 * calls {@link assertBackupKeyStateUnchanged} before the file is finished, recorded
 * or mailed.
 *
 * ## Why two reads are enough
 *
 * They lean on how a rotation writes (`vaultController.bulkReEncrypt`; pinned in
 * `backup-coherence.test.ts`). A SEQUENTIAL rotation stores the key it is moving to
 * (the pending wrapper) before its first row write, and no abort removes it. Its commit
 * does, which moves the wrapper and the version, and so does a password reset, which
 * moves the wrapper. A TRANSACTIONAL one shows no
 * row before its commit, which moves both too. So a capture that finds no fence and no
 * pending wrapper, and a second one after the last row that finds the same keys and
 * version, had no rewritten row between them. A re-seal keeps the key, so its rows open
 * either way.
 *
 * What it proves is that no key CHANGED during the walk. It does not prove that every
 * row opens: entries a password reset left unreadable are backed up as they are. That
 * includes the ones a sequential rotation goes on rewriting after a reset took its
 * pending wrapper away: a backup started then finds nothing outstanding.
 */

/** Why no backup may be built (or finished) on what the account holds. */
export type BackupKeyRefusal =
  /** The account is gone, or its erasure has begun. */
  | 'account_gone'
  | 'not_configured'
  /** The rotation fence is up, whether or not a pending wrapper stands beside it. */
  | 'rotation_running'
  /** The fence is down and a pending wrapper is left: a rotation failed or crashed. */
  | 'rotation_unfinished'
  /** The bundled keys moved between the capture and the re-check. */
  | 'keys_changed';

/**
 * What the owner is told, in a 409 and in the backup history: the remedy first, and
 * under 200 characters, because the client cuts a refusal there.
 */
export const BACKUP_KEY_REFUSAL_TEXT: Record<BackupKeyRefusal, string> = {
  account_gone: 'User not found',
  not_configured:
    'Set up a backup password on the Backup page: without one there is no key to protect a ' +
    'backup with, so none was made.',
  // Signing in is what lowers a fence a crash left up, once the rotation lock lapsed.
  rotation_running:
    'Wait a few minutes and try again: a vault key rotation is running or was cut off. If this ' +
    'persists, sign out and in again, then finish the rotation in Settings if it is offered.',
  rotation_unfinished:
    'Finish the interrupted vault key rotation in Settings, then try again: until then a backup ' +
    'could hold entries its own keys cannot open.',
  keys_changed:
    'Try again, or run a backup now from the Backup page: your vault key, master password or ' +
    'backup password changed while the backup was being made.',
};

export class BackupKeyStateError extends Error {
  constructor(readonly reason: BackupKeyRefusal) {
    super(BACKUP_KEY_REFUSAL_TEXT[reason]);
    this.name = 'BackupKeyStateError';
  }
}

/** The members of a backup file that hold key material, in the file's own order. */
export interface BackupFileKeys {
  encryptedVaultKey: string;
  vaultKeyIv: string;
  vaultKeyTag: string;
  /** Without it a bound wrapper in the file opens for nobody. Absent for an unbound one. */
  vaultKeyBinding?: VaultKeyBinding;
  backupEncryption: {
    encryptedBWK: string | undefined;
    bwkIv: string | undefined;
    bwkTag: string | undefined;
    bwkSalt: string | undefined;
    /** The vault key under the backup key. Absent after a rotation nobody re-wrapped. */
    bwkEncryptedVaultKey: string | undefined;
    bwkVaultKeyIv: string | undefined;
    bwkVaultKeyTag: string | undefined;
  };
}

export interface BackupKeyState {
  userId: string;
  /** The stored flag the two request paths refuse without (the scheduler does not ask). */
  isConfigured: boolean | undefined;
  /** Absent is generation 0, as everywhere else. */
  vaultKeyVersion: number;
  keys: BackupFileKeys;
}

/**
 * Reads the account's key state from the PRIMARY, or refuses with a
 * {@link BackupKeyStateError}. Call it after admission and before any row cursor
 * opens: a state read while waiting for a slot is already old.
 */
export async function captureBackupKeyState(userId: string): Promise<BackupKeyState> {
  const user = await User.findById(userId)
    .read('primary')
    .select(
      `encryptedVaultKey vaultKeyTag ${WRAPPER_BINDING_FIELDS} vaultKeyVersion ` +
        'rotationInProgress ' +
        'pendingEncryptedVaultKey deletionPending settings.backup.isConfigured ' +
        'settings.backup.encryptedBWK settings.backup.bwkIv settings.backup.bwkTag ' +
        'settings.backup.bwkSalt settings.backup.bwkEncryptedVaultKey ' +
        'settings.backup.bwkVaultKeyIv settings.backup.bwkVaultKeyTag',
    )
    .lean();
  if (!user || user.deletionPending === true) throw new BackupKeyStateError('account_gone');
  const backup = user.settings.backup;
  if (!backup.isConfigured && !backup.encryptedBWK) throw new BackupKeyStateError('not_configured');
  // The fence first: a sequential rotation that is still running has a pending wrapper
  // as well, and its owner must not be told to finish it.
  if (user.rotationInProgress) throw new BackupKeyStateError('rotation_running');
  if (user.pendingEncryptedVaultKey) throw new BackupKeyStateError('rotation_unfinished');
  return {
    userId,
    isConfigured: backup.isConfigured,
    vaultKeyVersion: vaultKeyVersionOf(user),
    keys: {
      ...liveWrapperAnswer(user),
      backupEncryption: {
        encryptedBWK: backup.encryptedBWK,
        bwkIv: backup.bwkIv,
        bwkTag: backup.bwkTag,
        bwkSalt: backup.bwkSalt,
        bwkEncryptedVaultKey: backup.bwkEncryptedVaultKey,
        bwkVaultKeyIv: backup.bwkVaultKeyIv,
        bwkVaultKeyTag: backup.bwkVaultKeyTag,
      },
    },
  };
}

/**
 * Refuses when anything `captured` holds has moved. A second capture, because a
 * capture only succeeds with the fence down and no pending wrapper: succeeding again
 * with equal keys IS the equality of every field, and failing says why.
 */
export async function assertBackupKeyStateUnchanged(captured: BackupKeyState): Promise<void> {
  const current = await captureBackupKeyState(captured.userId);
  if (
    current.vaultKeyVersion !== captured.vaultKeyVersion ||
    !isDeepStrictEqual(current.keys, captured.keys)
  ) {
    throw new BackupKeyStateError('keys_changed');
  }
}
