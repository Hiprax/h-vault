/**
 * The sign-in page, the unlock screen and the vault page as the app routes them, over a
 * server that answers from one `account`: for tests of which vault key a browser accepts.
 *
 * The stores, the crypto, the interceptors and the screens are real. An adapter is the
 * server, and only the password stretch is a plain digest. A test decides what the server
 * presents next by changing `account`; `localStorage` is the device's memory.
 */
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import axios, { AxiosError, type AxiosAdapter, type AxiosResponse } from 'axios';
import { vi } from 'vitest';
import type { VaultKeyBinding } from '@hvault/shared';
import { LoginPage } from '../../src/components/auth/LoginPage';
import { ProtectedRoute } from '../../src/components/layout/ProtectedRoute';
import { PublicOnlyRoute } from '../../src/components/layout/PublicOnlyRoute';
import { ToastProvider } from '../../src/components/ui/Toast';
import VaultPage from '../../src/pages/VaultPage';
import { api, clearCsrfToken } from '../../src/services/api/client';
import { cryptoService } from '../../src/services/crypto/cryptoService';
import { encryptVaultField } from '../../src/services/crypto/vaultField';
import { useAuthStore } from '../../src/stores/authStore';
import { resetHeldVaultKeyChecks, settleHeldVaultKeyChecks } from '../../src/stores/heldVaultKey';
import { useVaultStore } from '../../src/stores/vaultStore';
import { accessTokenFor } from './accessTokens';
import { bindKey, type Binding } from './boundWrapper';
import { WORK_END_LIMIT_MS } from './settlePage';

export const USER = { userId: '65a1b2c3d4e5f60718293a4b', email: 'owner@example.com' };
export const PASSWORD = 'MasterPassword1!';
const BACKUP_CODE = 'abcdef1234567890';
const ITEM_ID = '66c0f1a2b3c4d5e6f7a8b9c0';

/** One state of the account: its live wrapper, what the wrapper holds, and its rows. */
export interface Vault {
  key: CryptoKey;
  wrapper: { encrypted: string; iv: string; tag: string; binding: VaultKeyBinding | undefined };
  version: number;
  item: Record<string, unknown>;
}

export interface Account {
  vault: Vault;
  twoFactor: boolean;
  /** Whether the unlock check answers with the live wrapper, as every current server does. */
  unlockCarriesWrapper: boolean;
  /** What a profile read presents: `vault` unless a test says otherwise, or `null` to fail. */
  onProfile: () => Vault | null;
  /** Asked first, by a test with a server of its own (`accountServer.ts`). */
  answer?: ((config: AxiosResponse['config']) => Promise<AxiosResponse> | undefined) | undefined;
}

export const account = {} as Account;
/** Every request, in order, by its path. */
export const requests: string[] = [];

const digestKey = async (text: string): Promise<CryptoKey> =>
  crypto.subtle.importKey(
    'raw',
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)),
    'AES-GCM',
    true,
    ['encrypt', 'decrypt'],
  );

export const masterKey = (password = PASSWORD): Promise<CryptoKey> => digestKey(`mek:${password}`);

/** A stored note called `name`, sealed under `vaultKey`. */
export async function makeNote(
  name: string,
  vaultKey: CryptoKey,
  rowId = ITEM_ID,
): Promise<Record<string, unknown>> {
  const sealedName = await encryptVaultField(name, { role: 'item.name', rowId }, vaultKey);
  const sealedData = await encryptVaultField(
    JSON.stringify({ content: 'x', format: 'text' }),
    { role: 'item.data', rowId, itemType: 'note' },
    vaultKey,
  );
  return {
    _id: rowId,
    itemType: 'note',
    tags: [],
    favorite: false,
    encryptedName: sealedName.encrypted,
    nameIv: sealedName.iv,
    nameTag: sealedName.tag,
    encryptedData: sealedData.encrypted,
    dataIv: sealedData.iv,
    dataTag: sealedData.tag,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };
}

/**
 * A vault with a key of its own (or `key`) and one entry called `name`, wrapped under
 * `binding`, or unbound without one.
 */
export async function makeVault(name: string, binding?: Binding, key?: CryptoKey): Promise<Vault> {
  const vaultKey = key ?? (await cryptoService.importVaultKey(cryptoService.generateVaultKey()));
  const mek = await masterKey();
  const wrapper = binding
    ? await bindKey(vaultKey, mek, binding)
    : { ...(await cryptoService.encryptVaultKey(vaultKey, mek)), binding: undefined };
  return {
    key: vaultKey,
    wrapper,
    version: binding?.generation ?? 0,
    item: await makeNote(name, vaultKey),
  };
}

const wrapperFields = ({ wrapper, version }: Vault) => ({
  encryptedVaultKey: wrapper.encrypted,
  vaultKeyIv: wrapper.iv,
  vaultKeyTag: wrapper.tag,
  ...(wrapper.binding ? { vaultKeyBinding: wrapper.binding } : {}),
  vaultKeyVersion: version,
});

const signedIn = () => ({
  accessToken: accessTokenFor(USER.userId),
  ...wrapperFields(account.vault),
  kdfIterations: 600_000,
  kdfAlgorithm: 'PBKDF2-SHA256',
});

function dataFor(url: string): unknown {
  if (url.includes('csrf-token')) return { csrfToken: 'csrf' };
  if (url === '/auth/login') {
    return account.twoFactor ? { twoFactorRequired: true, tempToken: 'temp' } : signedIn();
  }
  if (url === '/auth/login/2fa') return signedIn();
  if (url === '/auth/verify-unlock') {
    return account.unlockCarriesWrapper ? wrapperFields(account.vault) : { verified: true };
  }
  if (url === '/user/profile') {
    const vault = account.onProfile();
    if (vault === null) return undefined;
    return {
      _id: USER.userId,
      email: USER.email,
      ...wrapperFields(vault),
      interruptedRotation: false,
      kdfIterations: 600_000,
      settings: { backup: {} },
    };
  }
  if (url === '/vault/items') return [account.vault.item];
  if (url === '/config')
    return { fileEncryption: { maxSizeMB: 50 }, documents: { enabled: false } };
  return [];
}

const server: AxiosAdapter = (config) => {
  const url = config.url ?? '';
  requests.push(url);
  const own = account.answer?.(config);
  if (own) return own;
  const data = dataFor(url);
  if (data === undefined) {
    return Promise.reject(new AxiosError('Network Error', 'ERR_NETWORK', config));
  }
  return Promise.resolve({
    data: { success: true, data, pagination: { page: 1, limit: 100, total: 1, totalPages: 1 } },
    status: 200,
    statusText: 'OK',
    headers: {},
    config,
  } as AxiosResponse);
};

const originalApiAdapter = api.defaults.adapter;
const originalAxiosAdapter = axios.defaults.adapter;

/** Installs the server and an empty device. Call in `beforeEach`. */
export function installVaultKeyApp(): void {
  vi.spyOn(cryptoService, 'deriveKeys').mockImplementation(async (password) => ({
    masterEncryptionKey: await digestKey(`mek:${password}`),
    authKey: new TextEncoder().encode(password).buffer as ArrayBuffer,
  }));
  Object.assign(account, {
    twoFactor: false,
    unlockCarriesWrapper: true,
    onProfile: () => account.vault,
    answer: undefined,
  });
  requests.length = 0;
  resetHeldVaultKeyChecks();
  clearCsrfToken();
  localStorage.clear();
  api.defaults.adapter = server;
  axios.defaults.adapter = server;
}

/** Ends the session and puts the browser's own adapters back. Call in `afterEach`. */
export async function removeVaultKeyApp(): Promise<void> {
  cleanup();
  await settleHeldVaultKeyChecks();
  await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
  if (originalApiAdapter !== undefined) api.defaults.adapter = originalApiAdapter;
  if (originalAxiosAdapter !== undefined) axios.defaults.adapter = originalAxiosAdapter;
  clearCsrfToken();
  vi.restoreAllMocks();
}

/** Requests that read the vault's rows. */
export const listRequests = (): string[] =>
  requests.filter((url) => /^\/(vault\/items|folders|documents)/.test(url));

/** Opens the app where it starts: the sign-in page, or the unlock screen of a locked session. */
export function openApp(): void {
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route element={<PublicOnlyRoute />}>
            <Route path="/login" element={<LoginPage />} />
          </Route>
          <Route element={<ProtectedRoute />}>
            <Route path="/vault" element={<VaultPage />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </ToastProvider>,
  );
}

/** What the screen says once it has an answer: the vault, a further step, or a refusal. */
export type Outcome = 'open' | 'second-factor' | 'refused';

/**
 * Presses `button` and waits until the screen has settled on one of the outcomes. Outside
 * `act`, which would hold back the page that follows a sign-in.
 */
async function press(button: string): Promise<Outcome> {
  const asked = useAuthStore.getState().twoFactorRequired;
  // Still showing from the attempt before; this one's is a node of its own.
  const earlier = screen.queryByRole('alert');
  const sentBefore = requests.length;
  fireEvent.click(screen.getByRole('button', { name: button }));
  const outcome = await waitFor(
    () => {
      const { isLoading, vaultKey, isLocked, twoFactorRequired } = useAuthStore.getState();
      if (isLoading) throw new Error('still signing in');
      if (vaultKey && !isLocked) {
        const listed = requests.indexOf('/vault/items', sentBefore) !== -1;
        if (!listed || useVaultStore.getState().loading) throw new Error('no list yet');
        return 'open';
      }
      if (!asked && twoFactorRequired && screen.queryByText('Two-Factor Authentication')) {
        return 'second-factor';
      }
      // The button is back: the handler has ended, and what it says is on the screen.
      const alert = screen.queryByRole('alert');
      if (
        alert === null ||
        alert === earlier ||
        document.querySelector('button[type=submit]:disabled')
      ) {
        throw new Error('no outcome yet');
      }
      return 'refused';
    },
    { timeout: WORK_END_LIMIT_MS },
  );
  await settle();
  return outcome;
}

/** Lets what the page does after an answer reach the screen before the test goes on. */
async function settle(): Promise<void> {
  await act(async () => {
    for (let turn = 0; turn < 3; turn += 1) await new Promise((done) => setTimeout(done, 0));
  });
}

/** Types the address and the password and signs in, through the second factor if asked. */
export async function signIn(email = USER.email, password = PASSWORD): Promise<Outcome> {
  fireEvent.change(await screen.findByLabelText('Email'), { target: { value: email } });
  fireEvent.change(screen.getByLabelText('Master Password'), { target: { value: password } });
  const outcome = await press('Sign In');
  if (outcome !== 'second-factor') return outcome;
  // The page remembers the choice from an earlier attempt.
  const choose = screen.queryByRole('button', { name: 'Use a backup code' });
  if (choose) fireEvent.click(choose);
  fireEvent.change(await screen.findByLabelText('Backup Code'), { target: { value: BACKUP_CODE } });
  return press('Verify');
}

/** Types the password on the unlock screen and unlocks. */
export async function unlock(): Promise<Outcome> {
  fireEvent.change(await screen.findByLabelText('Master Password'), {
    target: { value: PASSWORD },
  });
  return press('Unlock Vault');
}

/** Locks the open vault, as a person or the idle timer does. */
export async function lock(): Promise<void> {
  await act(async () => {
    await useAuthStore.getState().lock();
  });
  requests.length = 0;
}

/** Signs out of the open vault, which leaves the device's memory of the account alone. */
export async function signOut(): Promise<void> {
  await act(async () => {
    await useAuthStore.getState().logout();
  });
  await screen.findByRole('heading', { name: 'Welcome Back' });
  requests.length = 0;
}

/** The names of the entries the vault page now holds. */
export const openedEntries = (): string[] =>
  useVaultStore.getState().items.map((item) => item.name);
