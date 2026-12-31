/**
 * Lazy loader for the check that a vault key is not an older one
 * (`services/crypto/vaultKeyFloor.ts`).
 *
 * The auth store is in the initial payload, which has no room for that code, so it is
 * fetched when someone signs in or unlocks. Every such caller awaits this BEFORE its
 * request: afterwards the one-time code is spent, and a chunk that does not load would
 * cost another one each time.
 *
 * One load is shared and kept; a failed one is forgotten, so the next attempt asks again.
 */
import { VaultKeyCheckError } from '../services/auth/unlockFailures.js';
import type { WrappedVaultKey } from '../services/crypto/accountVaultKey.js';
import { logger } from './logger.js';

type VaultKeyFloorModule = typeof import('../services/crypto/vaultKeyFloor.js');

/** After an update the chunk of a tab that was open is gone for good, hence "reload". */
export const VAULT_KEY_CHECK_UNAVAILABLE_MESSAGE =
  'Part of H-Vault that checks your vault key did not load. Reload the app and try again.';

let inFlight: Promise<VaultKeyFloorModule> | null = null;

/** Rejects with a {@link VaultKeyCheckError} that says to reload. */
export function loadVaultKeyFloor(): Promise<VaultKeyFloorModule> {
  inFlight ??= import('../services/crypto/vaultKeyFloor.js').catch((error: unknown) => {
    inFlight = null;
    throw new VaultKeyCheckError(VAULT_KEY_CHECK_UNAVAILABLE_MESSAGE, { cause: error });
  });
  return inFlight;
}

const raising = new Set<Promise<void>>();

/**
 * Remembers, in the background, that this device's own rotation made `wrapper` the
 * account's key. Never throws: the rotation is committed whatever becomes of this.
 */
export function rememberRotatedKey(wrapper: WrappedVaultKey, email: string): void {
  const raise = loadVaultKeyFloor()
    .then((floor) => floor.rememberVaultKey(wrapper, email))
    .catch((error: unknown) => {
      logger.warn('Could not remember the rotated vault key', error);
    })
    .finally(() => {
      raising.delete(raise);
    });
  raising.add(raise);
}

/** Waits for every {@link rememberRotatedKey} still running. For tests. */
export async function settleRememberedKeys(): Promise<void> {
  while (raising.size > 0) await Promise.all(raising);
}
