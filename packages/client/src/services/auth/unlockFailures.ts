/**
 * The ways an unlock, or a sign-in, can fail although the master password is right.
 *
 * None is a wrong password, so the screens report each in its own words
 * and charges no attempt against the local lockout: the proof succeeded, and a
 * counter fed by failures the user did not cause locks them out of their own vault
 * for nothing.
 *
 * A module of their own rather than exports of `authStore`, because the screen
 * tests replace that module wholesale, and a class the mock does not provide would
 * turn every `instanceof` below into a TypeError.
 */

/**
 * The account's CURRENT wrapped vault key, as `verify-unlock` (or the profile)
 * answered with it, will not open under the master key derived from a password the
 * server has just accepted.
 *
 * Never answered by retrying the copy the browser cached at sign-in: that is
 * exactly the superseded key the live wrapper exists to replace.
 */
export class StoredVaultKeyUnreadableError extends Error {
  constructor() {
    super('The vault key this account stores could not be opened. Sign out and sign in again.');
    this.name = 'StoredVaultKeyUnreadableError';
  }
}

/**
 * The session an unlock began for was gone by the time the key had been opened
 * (another tab signed out, which clears the store). Nothing was written, and the
 * keys the unlock derived were cleared.
 */
export class UnlockSessionChangedError extends Error {
  constructor() {
    super('This session ended while the vault was being unlocked. Sign in again.');
    this.name = 'UnlockSessionChangedError';
  }
}

/**
 * The account's vault key opens, and is older than one this device has already accepted:
 * the server went back in time, or presents what it kept. Nothing of it is used.
 */
export class VaultKeyRollbackError extends Error {
  /**
   * Takes the presented key for the newest one, once the person at this device has said
   * that the server was restored from a backup. Absent where nobody is asked. It holds no
   * key: only what the wrapper says of itself.
   */
  readonly accept: (() => Promise<void>) | undefined;

  constructor(message: string, accept?: () => Promise<void>) {
    super(message);
    this.name = 'VaultKeyRollbackError';
    this.accept = accept;
  }
}

/** Whether the vault key is an older one could not be found out. Trying again can help. */
export class VaultKeyCheckError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'VaultKeyCheckError';
  }
}

/** Whether `error` is one of the two above, which every caller shows in its own words. */
export const isVaultKeyRefusal = (
  error: unknown,
): error is VaultKeyRollbackError | VaultKeyCheckError =>
  error instanceof VaultKeyRollbackError || error instanceof VaultKeyCheckError;
