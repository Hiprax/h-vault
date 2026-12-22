/**
 * What the two restore suites need to end a session, or replace it, in the middle of a
 * restore: a boundary held open on demand, and a sign-out followed by a sign-in through
 * the REAL auth store, so the teardown a restore has to notice is the one production
 * runs (the documents store cleared first, the vault key dropped after the request).
 */
import { act } from '@testing-library/react';
import { useAuthStore } from '../../src/stores/authStore';

export interface Held<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (error: unknown) => void;
}

/** A promise the test settles when it is ready. */
export function held<T>(): Held<T> {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** The second account's key: its own handle, under the same generation as the first. */
export const OTHER_VAULT_KEY = { kind: 'other-account-vault-key' } as unknown as CryptoKey;

/** Sign the current account out for real, then sign another one in. */
export async function switchAccount(): Promise<void> {
  const { vaultKeyVersion } = useAuthStore.getState();
  await act(async () => {
    await useAuthStore.getState().logout();
    useAuthStore.setState({
      accessToken: 'other-token',
      user: { userId: 'u2', email: 'other@example.com' },
      isAuthenticated: true,
      isLocked: false,
      vaultKey: OTHER_VAULT_KEY,
      mek: { kind: 'other-mek' } as unknown as CryptoKey,
      vaultKeyVersion,
    });
  });
}
