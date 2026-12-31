/**
 * Whether a vault backup the server just built may be signed and saved.
 *
 * A backup is a file someone opens months later, so the browser signs one only after
 * it has checked two things about the keys the file carries, and re-read the account
 * once more. ONE definition for the two producers (the Backup page's `.enc` download
 * and the full backup's vault part), so neither can save a file the other would refuse:
 *
 *   - {@link checkFileKeys}: the wrapped vault key in the file opens, under this
 *     session's master key, to exactly the vault key this session holds; and the backup
 *     key the file names is the one the signature is about to be made with. The signer
 *     is derived from a wrapper read BEFORE the server built the file, so a backup
 *     password changed in between gives a file naming the new key under the old key's
 *     signature, which a restore refuses under either password.
 *   - {@link checkAccountKeys}: the account still stores that same wrapped key, at the
 *     same generation, once everything else has been read.
 *
 * The backup key is compared by its own four fields and never by the copy of the vault
 * key beside it: a rotation re-wraps that copy under the SAME backup key, and the
 * signature is as good after it. For the same reason a password changed after the file
 * was built is no refusal: the file and its signature still name one key, like any
 * backup taken just before a change.
 *
 * Imports no other backup module, so the Backup page does not pull the full backup's
 * lazily loaded code in through it.
 */
import type { ApiResponse, IUserProfile, VaultKeyBinding } from '@hvault/shared';
import { loadVaultKeyFloor } from '../../lib/lazyVaultKeyFloor.js';
import { getProfileApi } from '../api/userApi.js';
import { VaultKeyRollbackError, isVaultKeyRefusal } from '../auth/unlockFailures.js';
import { liveWrapperOf, type WrappedVaultKey } from '../crypto/accountVaultKey.js';
import { completeBwkWrapper, sameBwkWrapper, type BwkWrapper } from '../crypto/backupKeyCopy.js';

/** Why a backup is not saved: the reason as a value, and as the sentence that says it. */
export interface BackupKeyRefusal {
  stop: 'key-changed' | 'backup-password-changed';
  message: string;
}

/** The session a backup is made in: its keys, and the account they are of. */
export interface BackupSession {
  mek: CryptoKey | null;
  vaultKey: CryptoKey | null;
  email: string | undefined;
}

/**
 * Whether the wrapped vault key in `file` opens, under the session's master key, to
 * exactly its vault key.
 *
 * One older than this device has accepted is, first, a file built just before another tab
 * rotated, which is `false` like any changed key. Only when the account itself, read
 * again, presents an older one too does this throw a {@link VaultKeyRollbackError}.
 */
async function holdsSessionKey(
  file: Record<string, unknown>,
  { mek, vaultKey, email }: BackupSession,
): Promise<boolean> {
  const { encryptedVaultKey: encrypted, vaultKeyIv: iv, vaultKeyTag: tag } = file;
  if (typeof encrypted !== 'string' || typeof iv !== 'string' || typeof tag !== 'string') {
    return false;
  }
  if (mek === null || vaultKey === null || email === undefined) return false;
  const floor = await loadVaultKeyFloor();
  const holds = async (wrapper: WrappedVaultKey): Promise<boolean> => {
    try {
      return await floor.holdsCurrentVaultKey(vaultKey, wrapper, mek, email);
    } catch (error) {
      if (isVaultKeyRefusal(error)) throw error;
      return false;
    }
  };
  // Absent means unbound; anything else is judged when the wrapper is opened, and one that
  // is no binding opens nothing.
  const binding = file.vaultKeyBinding as VaultKeyBinding | undefined;
  try {
    return await holds({ encrypted, iv, tag, binding });
  } catch (error) {
    if (!(error instanceof VaultKeyRollbackError)) throw error;
  }
  let account: ApiResponse<IUserProfile>;
  try {
    account = (await getProfileApi()).data;
  } catch {
    return false;
  }
  if (account.success) await holds(liveWrapperOf(account.data));
  return false;
}

/**
 * Check the keys `file` carries against the session that asked for it and against
 * `signer`, the backup-key wrapper its signature will be made under. `null` when both
 * agree. THROWS what {@link isVaultKeyRefusal} knows: that is about the server, not the file.
 */
export async function checkFileKeys(
  file: Record<string, unknown>,
  session: BackupSession,
  signer: BwkWrapper,
): Promise<BackupKeyRefusal | null> {
  if (!(await holdsSessionKey(file, session))) {
    return {
      stop: 'key-changed',
      message: 'Your vault key changed. Reload the page and start again.',
    };
  }
  const named = completeBwkWrapper(file.backupEncryption as Partial<BwkWrapper> | undefined);
  if (named === null || !sameBwkWrapper(named, signer)) {
    return {
      stop: 'backup-password-changed',
      message:
        'Your backup password changed after you entered it. Enter the current one and start again.',
    };
  }
  return null;
}

/**
 * Check, last, that the account still stores the wrapped key `file` carries, at the
 * generation this session holds: a rotation or a master password change since the file
 * was built is never saved.
 */
export function checkAccountKeys(
  profile: ApiResponse<IUserProfile>,
  file: Record<string, unknown>,
  vaultKeyVersion: number,
): BackupKeyRefusal | null {
  if (
    profile.success &&
    profile.data.encryptedVaultKey === file.encryptedVaultKey &&
    (profile.data.vaultKeyVersion ?? 0) === vaultKeyVersion
  ) {
    return null;
  }
  return {
    stop: 'key-changed',
    message:
      'Your vault key or master password changed during the backup. Reload the page and start again.',
  };
}
