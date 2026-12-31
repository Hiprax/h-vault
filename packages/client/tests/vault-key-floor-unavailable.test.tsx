/**
 * The code that checks for an older vault key does not load: the network dropped, or an
 * update removed the chunk an open tab was built with.
 *
 * That says nothing about the password or the key. So nothing is sent, because a request
 * would spend the one-time code or an unlock attempt for an answer nobody can judge; the
 * page says to reload; no attempt is counted; and a vault that is open stays open.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';

const chunk = vi.hoisted(() => ({
  gone: true,
  asked: 0,
  /** What each load waits for first. */
  arrives: Promise.resolve(),
}));
vi.mock('../src/lib/lazyVaultKeyFloor', async (importOriginal) => {
  const real = await importOriginal<typeof import('../src/lib/lazyVaultKeyFloor')>();
  const { VaultKeyCheckError } = await import('../src/services/auth/unlockFailures');
  return {
    ...real,
    loadVaultKeyFloor: async () => {
      chunk.asked += 1;
      await chunk.arrives;
      return chunk.gone
        ? Promise.reject(new VaultKeyCheckError(real.VAULT_KEY_CHECK_UNAVAILABLE_MESSAGE))
        : real.loadVaultKeyFloor();
    },
  };
});
vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));

import type { IUserProfile } from '@hvault/shared';
import { judgeHeldKey, proveMasterPasswordForHeldKey } from '../src/lib/masterPasswordProof';
import { loadVaultKeyFloor } from '../src/lib/lazyVaultKeyFloor';
import { useAuthStore } from '../src/stores/authStore';
import { checkHeldVaultKey, settleHeldVaultKeyChecks } from '../src/stores/heldVaultKey';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { accessTokenFor } from './support/accessTokens';
import {
  PASSWORD,
  USER,
  account,
  installVaultKeyApp,
  makeVault,
  masterKey,
  openApp,
  removeVaultKeyApp,
  requests,
  signIn,
  unlock,
  type Vault,
} from './support/vaultKeyApp';

const RELOAD = /did not load\. Reload the app and try again/;
let vault: Vault;

beforeEach(async () => {
  installVaultKeyApp();
  chunk.gone = true;
  chunk.asked = 0;
  chunk.arrives = Promise.resolve();
  vault = await makeVault('mine');
  account.vault = vault;
});
afterEach(removeVaultKeyApp);

/** The session of a tab that has been open since before the chunk went away. */
async function openSession(): Promise<void> {
  useAuthStore.setState({
    accessToken: accessTokenFor(USER.userId),
    user: USER,
    isAuthenticated: true,
    isLocked: false,
    vaultKey: vault.key,
    mek: await masterKey(),
    encryptedVaultKeyData: vault.wrapper,
    vaultKeyVersion: 0,
  });
}

describe('the check for an older vault key does not load', () => {
  it('sends no sign-in, says to reload, and signs in once it loads', async () => {
    openApp();

    expect(await signIn()).toBe('refused');

    expect(screen.getByRole('alert')).toHaveTextContent(RELOAD);
    expect(screen.queryByText(/unlock link/)).toBeNull();
    expect(requests.filter((url) => url.startsWith('/auth'))).toEqual([]);

    chunk.gone = false;
    expect(await signIn()).toBe('open');
  });

  it('spends no second-factor code, and keeps the attempt to try again with', async () => {
    const mek = await masterKey();
    useAuthStore.setState({
      twoFactorRequired: true,
      tempToken: 'temp',
      mek,
      user: { userId: '', email: USER.email },
    });

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toMatchObject({
      name: 'VaultKeyCheckError',
    });

    expect(requests).toEqual([]);
    expect(useAuthStore.getState()).toMatchObject({
      twoFactorRequired: true,
      tempToken: 'temp',
      isLoading: false,
    });
    expect(useAuthStore.getState().mek).toBe(mek);

    chunk.gone = false;
    await useAuthStore.getState().verify2fa('123456');
    expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true, tempToken: null });
  });

  it('sends no unlock, not even a refresh, and counts no attempt', async () => {
    await openSession();
    // A tab that has slept: the unlock would refresh first.
    useAuthStore.setState({ accessToken: null, isLocked: true, vaultKey: null, mek: null });
    openApp();

    expect(await unlock()).toBe('refused');

    expect(screen.getByRole('alert')).toHaveTextContent(RELOAD);
    expect(requests.filter((url) => url.startsWith('/auth'))).toEqual([]);
    expect(localStorage.getItem('__hv_unlock_failed_attempts')).toBeNull();
    expect(screen.queryByText(/remaining before/)).toBeNull();
    expect(useAuthStore.getState()).toMatchObject({ isLocked: true, vaultKey: null, mek: null });
  });

  it('goes no further when another session took over while the check was loading', async () => {
    await openSession();
    useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });
    chunk.gone = false;
    let arrive = (): void => undefined;
    chunk.arrives = new Promise((resolve) => {
      arrive = resolve;
    });
    openApp();
    fireEvent.change(await screen.findByLabelText('Master Password'), {
      target: { value: PASSWORD },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Unlock Vault' }));
    await waitFor(() => expect(chunk.asked).toBe(1));

    await act(async () => {
      await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
      await openSession();
      arrive();
    });
    await waitFor(() => expect(requests).toContain('/vault/items'));
    // The check has arrived, and the unlock that waited for it has gone on, or not.
    await loadVaultKeyFloor();
    await act(() => new Promise((done) => setTimeout(done, 0)));

    // The password typed for the session that is over is not even stretched.
    expect(vi.mocked(cryptoService.deriveKeys)).not.toHaveBeenCalled();
    expect(requests.filter((url) => url.startsWith('/auth'))).toEqual([]);
    expect(localStorage.getItem('__hv_unlock_failed_attempts')).toBeNull();
  });

  it('leaves an open vault open when rows did not decrypt', async () => {
    await openSession();
    // Another key by now: with the check at hand this is what locks the tab.
    account.vault = await makeVault('rotated elsewhere');

    checkHeldVaultKey(vault.key);
    await settleHeldVaultKeyChecks();

    expect(chunk.asked).toBe(1);
    expect(useAuthStore.getState()).toMatchObject({ isLocked: false, vaultKey: vault.key });

    // No answer was reached, so the next failure asks again.
    chunk.gone = false;
    checkHeldVaultKey(vault.key);
    await settleHeldVaultKeyChecks();
    expect(useAuthStore.getState().isLocked).toBe(true);
  });

  it('is not a wrong password, nor a changed key, to a page that asks', async () => {
    const mek = await masterKey();
    const profile = {
      encryptedVaultKey: vault.wrapper.encrypted,
      vaultKeyIv: vault.wrapper.iv,
      vaultKeyTag: vault.wrapper.tag,
      vaultKeyVersion: 0,
    } as IUserProfile;
    const refused = {
      name: 'VaultKeyCheckError',
      message: expect.stringMatching(RELOAD) as string,
    };

    await expect(judgeHeldKey(vault.key, 0, profile, mek, USER.email)).rejects.toMatchObject(
      refused,
    );
    await expect(
      proveMasterPasswordForHeldKey(PASSWORD, USER.email, vault.key, vault.wrapper),
    ).rejects.toMatchObject(refused);
  });
});
