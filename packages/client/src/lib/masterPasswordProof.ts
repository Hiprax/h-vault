import type { IUserProfile } from '@hvault/shared';
import { cryptoService } from '../services/crypto/cryptoService';
import { liveWrapperOf, type WrappedVaultKey } from '../services/crypto/accountVaultKey';
import { isVaultKeyRefusal } from '../services/auth/unlockFailures';
import { loadVaultKeyFloor } from './lazyVaultKeyFloor';

/**
 * The proof of the master password a sensitive request carries: the auth hash,
 * derived in the browser from the password and the account's address (the salt).
 * The auth key is zeroed once the hash is taken (never before: the hash is read
 * from those bytes), and the master-encryption key is released; it is
 * non-extractable, so `clearCryptoKey` has no raw copy of it to zero. The one place a settings
 * card turns a typed master password into that proof; the password itself never
 * leaves the browser.
 */
export async function proveMasterPassword(password: string, email: string): Promise<string> {
  const { masterEncryptionKey, authKey } = await cryptoService.deriveKeys(password, email);
  const authHash = cryptoService.getAuthHash(authKey);
  cryptoService.clearKey(authKey);
  await cryptoService.clearCryptoKey(masterEncryptionKey);
  return authHash;
}

/**
 * {@link proveMasterPassword}, checked in the browser first: the proof only when
 * the key derived from `password` opens `wrapper` onto `heldKey`, the vault key this
 * session holds, and `null` when it does not.
 *
 * A typo is therefore refused here, before any request: it spends none of the
 * account's master-password budget (a few attempts per quarter hour, shared by every
 * re-authenticating request) and does not meet the 401 handler, which would refresh
 * the session and send the same wrong proof a second time. The derived keys are
 * released on every way out.
 *
 * THROWS what {@link isVaultKeyRefusal} knows when `wrapper` opens and is older than this
 * device has accepted, or that could not be checked: neither is a wrong password.
 */
export async function proveMasterPasswordForHeldKey(
  password: string,
  email: string,
  heldKey: CryptoKey,
  wrapper: WrappedVaultKey,
): Promise<string | null> {
  const floor = await loadVaultKeyFloor();
  const { masterEncryptionKey, authKey } = await cryptoService.deriveKeys(password, email);
  try {
    let opens: boolean;
    try {
      opens = await floor.holdsCurrentVaultKey(heldKey, wrapper, masterEncryptionKey, email);
    } catch (error) {
      if (isVaultKeyRefusal(error)) throw error;
      opens = false;
    }
    return opens ? cryptoService.getAuthHash(authKey) : null;
  } finally {
    cryptoService.clearKey(authKey);
    await cryptoService.clearCryptoKey(masterEncryptionKey);
  }
}

/**
 * Whether `heldKey` is still the account's vault key, opened with `mek` from `account`
 * as it was just read: `current`, `replaced` by another key, or `unopened`, when `mek`
 * does not open the account's wrapper at all.
 *
 * Asked before a request that stores a wrapper, for what the server cannot see: a
 * password reset replaces the vault key, and a password change the master key, and
 * neither moves the version the request names. `rotated` is the case an honest server does
 * see: a rotation moved the version, and it refuses the request by number. Only the
 * backup's copy of the key is left to that; a rotation stops at every answer but
 * `current`, because its key would be trusted from then on.
 *
 * THROWS what {@link isVaultKeyRefusal} knows when the account presents an older key than
 * this device has accepted, whatever version it names: a restored server's differs too.
 */
export async function judgeHeldKey(
  heldKey: CryptoKey,
  heldVersion: number,
  account: IUserProfile,
  mek: CryptoKey,
  email: string,
): Promise<'current' | 'replaced' | 'unopened' | 'rotated'> {
  const floor = await loadVaultKeyFloor();
  let held: 'current' | 'replaced' | 'unopened';
  try {
    const holds = await floor.holdsCurrentVaultKey(heldKey, liveWrapperOf(account), mek, email);
    held = holds ? 'current' : 'replaced';
  } catch (error) {
    if (isVaultKeyRefusal(error)) throw error;
    held = 'unopened';
  }
  return (account.vaultKeyVersion ?? 0) === heldVersion ? held : 'rotated';
}
