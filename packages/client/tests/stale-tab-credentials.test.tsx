/**
 * Changing the master password, rotating the vault key, or storing the backup's copy of
 * it, from a tab the account has moved on from.
 *
 * Another tab or browser can reset or change the password while this one is open.
 * Neither moves the vault key's version, so the server cannot tell that this tab holds
 * the vault key, or the master key, from before. A change sent from it would store the
 * old vault key over the new one; a rotation would seal the new vault key under a
 * password that is gone. Both leave a vault nothing opens; a backup copy of the old key
 * leaves backups that another account cannot restore. So the tab has to notice.
 * And when the server refuses a change and ends the session, the reason shown is a
 * sentence, not `TOKEN_INVALID`.
 *
 * The `api` instance, its interceptors, the auth store and the crypto are real; an
 * adapter stands in for the server and only the password stretches are plain digests.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { ReactElement } from 'react';
import { MemoryRouter } from 'react-router';
import axios, { AxiosError, type AxiosAdapter, type AxiosResponse } from 'axios';
import { MASTER_PASSWORD_PROOF_REFUSED_MESSAGE } from '@hvault/shared';
import { loadSettingsLazyModules } from './settingsLazyModules';
import { loadBeforeTests } from './support/loadBeforeTests';
import { accessTokenFor } from './support/accessTokens';
import { LIVE, PENDING, bindKey, inAnAnswer, openKey, type Binding } from './support/boundWrapper';
import { settleBusyPage } from './support/settlePage';

const mocks = vi.hoisted(() => ({ toast: vi.fn() }));

vi.mock('../src/components/ui/Toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));
vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    clear: vi.fn().mockResolvedValue(undefined),
    setUser: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    getCachedFolders: vi.fn().mockResolvedValue([]),
  },
}));
// It reads the whole vault in the background; not what is under test here.
vi.mock('../src/components/settings/UnreadableEntriesCard', () => ({
  UnreadableEntriesCard: () => null,
}));

import { useAuthStore } from '../src/stores/authStore';
import { useUIStore } from '../src/stores/uiStore';
import { api, clearCsrfToken } from '../src/services/api/client';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { rememberVaultKey } from '../src/services/crypto/vaultKeyFloor';
import { advanceSessionEpoch } from '../src/lib/sessionEpoch';
import { SESSION_ENDED_MESSAGE } from '../src/lib/sessionOwnership';
import { getZxcvbn } from '../src/lib/lazyZxcvbn';

const USER = { userId: '65a1b2c3d4e5f60718293a4b', email: 'owner@example.com' };
const CURRENT = 'CurrentMasterPassword1!';
const NEXT = 'Qw7!nBv4$Zx8#Lp2&Mt6';
const CHANGE = '/user/change-password';
const REFRESH = '/auth/refresh';
const ROTATE = '/vault/items/bulk-reencrypt';
const BACKUP_SETUP = '/backup/setup';
const BACKUP_CHANGE = '/backup/change-password';
const BACKUP_DOWNLOAD = '/backup/download';
const VERSION = 4;

const CREDENTIAL_MOVED =
  'Your master password was changed or reset elsewhere while this change was being saved, so ' +
  'this change was not applied. Sign in with the newer password.';
const SESSION_ENDED =
  'This session has ended, so this change was not applied. Sign in with your newest master password.';
const OLD_KEY =
  'This tab still holds the vault key from before a password reset, so nothing was changed. Sign out, sign in again, then change your master password.';
const STALE_TAB =
  'Rotation aborted: this page holds a vault key that is no longer the account’s. Reload the app and try again.';
const ABANDON = 'Rotate with a new key instead, abandoning the interrupted one';
const ROTATED = 'Vault key rotated successfully';
const FINISHED = 'Interrupted vault key rotation finished';
const CHANGED = 'Password changed. Please log in again with your new password.';

interface Wrapper {
  encrypted: string;
  iv: string;
  tag: string;
  /** What the wrapper was sealed with, when it is bound; see `support/boundWrapper.ts`. */
  binding?: Binding;
}
type Answer = (config: AxiosResponse['config']) => Promise<AxiosResponse>;

/** The account as the server holds it, and how it answers the requests under test. */
let stored: { wrapper: Wrapper; vaultKeyVersion: number; pending?: Wrapper };
let onProfile: Answer;
let onChange: Answer;
let onRefresh: Answer;
let onRotate: Answer;
/** Every request sent, in order, and the bodies of the password changes. */
let seen: string[];
let changes: Record<string, unknown>[];
let rotations: Record<string, unknown>[];
/** Whether the account has backup encryption, and what was sent to store its keys. */
let backupConfigured: boolean;
let onBackupKeys: Answer;
let backupKeys: Record<string, unknown>[];
/** The backup key as the account stores it, wrapped, and the file the server builds. */
let backupWrapper: Record<string, string>;
let onDownload: Answer;

const answer = (data: unknown): Answer => {
  return (config) =>
    Promise.resolve({ data, status: 200, statusText: 'OK', headers: {}, config } as AxiosResponse);
};
const refuse = (status: number, message: string): Answer => {
  return (config) =>
    Promise.reject(
      new AxiosError(`Request failed: ${String(status)}`, 'ERR_BAD_REQUEST', config, undefined, {
        status,
        statusText: '',
        data: { success: false, message, statusCode: status, statusText: '' },
        headers: {},
        config,
      }),
    );
};
const count = (url: string): number => seen.filter((entry) => entry === url).length;

const server: AxiosAdapter = (config) => {
  const url = config.url ?? '';
  seen.push(url);
  if (url.includes('csrf-token')) return answer({ data: { csrfToken: 'test-csrf' } })(config);
  if (url === '/user/profile') return onProfile(config);
  if (url === REFRESH) return onRefresh(config);
  if (url === CHANGE) {
    changes.push(JSON.parse(config.data as string) as Record<string, unknown>);
    return onChange(config);
  }
  if (url === ROTATE) {
    rotations.push(JSON.parse(config.data as string) as Record<string, unknown>);
    return onRotate(config);
  }
  if (url === BACKUP_SETUP || url === BACKUP_CHANGE) {
    backupKeys.push(JSON.parse(config.data as string) as Record<string, unknown>);
    return onBackupKeys(config);
  }
  if (url === BACKUP_DOWNLOAD) return onDownload(config);
  if (url === '/config') {
    return answer({
      success: true,
      data: { fileEncryption: { maxSizeMB: 50 }, documents: { enabled: false } },
    })(config);
  }
  // An empty vault: what matters here is the key, not the entries.
  if (
    url === '/vault/items' ||
    url === '/vault/items/trash' ||
    url === '/folders' ||
    url === '/backup/history'
  ) {
    return answer({ success: true, data: [], pagination: { totalPages: 1 } })(config);
  }
  if (url === '/auth/logout') return answer({ success: true })(config);
  return refuse(404, 'Not found')(config);
};

const digestKey = async (text: string): Promise<CryptoKey> =>
  crypto.subtle.importKey(
    'raw',
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)),
    'AES-GCM',
    true,
    ['encrypt', 'decrypt'],
  );

const profile: Answer = (config) =>
  answer({
    success: true,
    data: {
      email: USER.email,
      emailVerified: true,
      twoFactorEnabled: false,
      encryptedVaultKey: stored.wrapper.encrypted,
      vaultKeyIv: stored.wrapper.iv,
      vaultKeyTag: stored.wrapper.tag,
      vaultKeyBinding: stored.wrapper.binding,
      vaultKeyVersion: stored.vaultKeyVersion,
      interruptedRotation: stored.pending !== undefined,
      ...(stored.pending === undefined
        ? {}
        : {
            pendingEncryptedVaultKey: stored.pending.encrypted,
            pendingVaultKeyIv: stored.pending.iv,
            pendingVaultKeyTag: stored.pending.tag,
            pendingVaultKeyBinding: stored.pending.binding,
          }),
      kdfIterations: 600_000,
      settings: {
        autoLockTimeout: 15,
        lockOnHidden: false,
        lockOnHiddenDelay: 1,
        clipboardClearTimeout: 30,
        theme: 'system',
        backup: {
          enabled: false,
          scheduleHour: 3,
          isConfigured: backupConfigured,
          ...backupWrapper,
        },
      },
    },
  })(config);

/** A vault key nobody else has, and the wrapper that opens to it under `password`. */
async function newVaultKey(password: string): Promise<{ key: CryptoKey; wrapper: Wrapper }> {
  const key = await cryptoService.importVaultKey(cryptoService.generateVaultKey());
  const mek = await digestKey(`mek:${password}`);
  return { key, wrapper: await cryptoService.encryptVaultKey(key, mek) };
}

const originalApiAdapter = api.defaults.adapter;
const originalAxiosAdapter = axios.defaults.adapter;

beforeAll(loadSettingsLazyModules);
loadBeforeTests(
  () => import('../src/pages/SettingsPage'),
  () => import('../src/pages/BackupSettingsPage'),
  getZxcvbn,
);

beforeEach(async () => {
  vi.spyOn(cryptoService, 'deriveKeys').mockImplementation(async (password) => ({
    masterEncryptionKey: await digestKey(`mek:${password}`),
    authKey: new TextEncoder().encode(password).buffer as ArrayBuffer,
  }));
  vi.spyOn(cryptoService, 'deriveBEK').mockImplementation((password) =>
    digestKey(`bek:${password}`),
  );
  const held = await newVaultKey(CURRENT);
  stored = { wrapper: held.wrapper, vaultKeyVersion: VERSION };
  onProfile = profile;
  onChange = answer({ success: true, data: null });
  onRotate = answer({ success: true, data: { updatedCount: 0 } });
  onRefresh = (config) =>
    answer({ success: true, data: { accessToken: accessTokenFor(USER.userId, 2) } })(config);
  seen = [];
  changes = [];
  rotations = [];
  backupConfigured = false;
  onBackupKeys = answer({ success: true, message: 'Stored' });
  backupKeys = [];
  backupWrapper = {};
  onDownload = refuse(404, 'Not found');
  useUIStore.setState({ staleVaultKeyVersion: null });
  clearCsrfToken();
  localStorage.clear();
  api.defaults.adapter = server;
  // The CSRF token is asked for outside the `api` instance.
  axios.defaults.adapter = server;
  useAuthStore.setState({
    accessToken: accessTokenFor(USER.userId),
    user: USER,
    isAuthenticated: true,
    isLocked: false,
    vaultKey: held.key,
    mek: await digestKey(`mek:${CURRENT}`),
    vaultKeyVersion: VERSION,
  });
});

afterEach(() => {
  // Before the store is emptied: the page is subscribed to it.
  cleanup();
  if (originalApiAdapter !== undefined) api.defaults.adapter = originalApiAdapter;
  if (originalAxiosAdapter !== undefined) axios.defaults.adapter = originalAxiosAdapter;
  clearCsrfToken();
  vi.restoreAllMocks();
  mocks.toast.mockReset();
  useAuthStore.setState({
    accessToken: null,
    vaultKey: null,
    mek: null,
    user: null,
    isAuthenticated: false,
  });
});

const titles = (): string[] =>
  mocks.toast.mock.calls.map(([toast]) => (toast as { title: string }).title);

async function open(page: ReactElement): Promise<void> {
  await act(async () => {
    render(<MemoryRouter>{page}</MemoryRouter>);
  });
}

async function openSettings(): Promise<void> {
  const { default: SettingsPage } = await import('../src/pages/SettingsPage');
  await open(<SettingsPage />);
}

/** Presses `button` and returns everything the page then said. */
async function submit(button: string): Promise<string[]> {
  seen = [];
  mocks.toast.mockClear();
  // Real Web Crypto settles outside React's view, so the work runs inside one `act`.
  await act(async () => {
    fireEvent.click(screen.getByText(button));
    // A guard against work that never reports, not an expectation about its speed.
    await vi.waitFor(() => expect(titles()).not.toHaveLength(0), { timeout: 20_000 });
  });
  await settleBusyPage();
  return titles();
}

/** Rotates the vault key from the page and returns everything it then said. */
async function rotate(open: string, confirm: string, password = CURRENT): Promise<string[]> {
  await openSettings();
  fireEvent.click(await screen.findByText(open));
  fireEvent.change(await screen.findByPlaceholderText('Master password'), {
    target: { value: password },
  });
  return submit(confirm);
}

/** Changes the password from the page and returns everything it then said. */
async function changePassword(current = CURRENT): Promise<string[]> {
  await openSettings();
  fireEvent.click(await screen.findByText('Change'));
  for (const [field, value] of [
    ['Current master password', current],
    ['New master password', NEXT],
    ['Confirm new password', NEXT],
  ] as const) {
    fireEvent.change(screen.getByPlaceholderText(field), { target: { value } });
  }
  return submit('Change Password');
}

/** Whether the key in `body`, or the interrupted rotation's in it, opens to `key`. */
async function opensTo(
  body: Record<string, unknown> | undefined,
  key: CryptoKey,
  which: 'new' | 'newPending' = 'new',
): Promise<boolean> {
  expect(body).toHaveProperty(`${which}VaultKeyBinding`);
  const { iv, ...binding } = body?.[`${which}VaultKeyBinding`] as Binding & { iv: string };
  const wrapper = {
    encrypted: body?.[`${which}EncryptedVaultKey`] as string,
    tag: body?.[`${which}VaultKeyTag`] as string,
    iv,
    binding,
  };
  const opened = await openKey(wrapper, await digestKey(`mek:${NEXT}`));
  return cryptoService.vaultKeyEqualsRaw(key, await crypto.subtle.exportKey('raw', opened));
}

/** The answer to a request that names a superseded version of the vault key. */
const rotatedElsewhere = (config: AxiosResponse['config']): Promise<AxiosResponse> =>
  Promise.reject(
    new AxiosError('conflict', 'ERR_BAD_REQUEST', config, undefined, {
      status: 409,
      statusText: 'Conflict',
      data: { success: false, message: 'rotated', data: { vaultKeyVersion: VERSION + 1 } },
      headers: {},
      config,
    }),
  );

describe('a password change from a tab that holds the vault key from before a reset', () => {
  it('sends nothing, says how to go on, and keeps the session', async () => {
    // The reset gave the account a new vault key and left its version where it was.
    stored.wrapper = (await newVaultKey(CURRENT)).wrapper;

    expect(await changePassword()).toEqual([OLD_KEY]);

    expect(count(CHANGE)).toBe(0);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
  });

  it('releases both keys derived from the passwords when it refuses', async () => {
    stored.wrapper = (await newVaultKey(CURRENT)).wrapper;
    const derived: CryptoKey[] = [];
    vi.mocked(cryptoService.deriveKeys).mockImplementation(async (password) => {
      const masterEncryptionKey = await digestKey(`mek:${password}`);
      derived.push(masterEncryptionKey);
      return {
        masterEncryptionKey,
        authKey: new TextEncoder().encode(password).buffer as ArrayBuffer,
      };
    });
    const released = vi.spyOn(cryptoService, 'clearCryptoKey');

    await changePassword();

    expect(derived).toHaveLength(2);
    for (const key of derived) expect(released.mock.calls.map(([k]) => k)).toContain(key);
  });

  it('sends nothing when the account cannot be read first', async () => {
    const key = useAuthStore.getState().vaultKey;
    let reads = 0;
    onProfile = (config) => {
      reads += 1;
      // The page's own read on opening is answered; the one before the change is not.
      return reads === 1 ? profile(config) : refuse(503, 'Service Unavailable')(config);
    };

    expect(await changePassword()).toEqual(['Failed to change password']);

    expect(count(CHANGE)).toBe(0);
    expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true, vaultKey: key });
  });

  it('says the session ended when it did while the account was read', async () => {
    // What came back can be the next account's, whose key this tab never held.
    const theirs = await newVaultKey(CURRENT);
    let reads = 0;
    onProfile = (config) => {
      reads += 1;
      if (reads > 1) {
        stored.wrapper = theirs.wrapper;
        advanceSessionEpoch();
      }
      return profile(config);
    };

    expect(await changePassword()).toEqual([SESSION_ENDED_MESSAGE]);

    expect(count(CHANGE)).toBe(0);
  });

  it('sends the change when the key it holds is the account’s', async () => {
    const key = useAuthStore.getState().vaultKey!;

    expect(await changePassword()).toEqual([CHANGED]);

    expect(changes).toHaveLength(1);
    expect(changes[0]).toMatchObject({ vaultKeyVersion: VERSION });
    expect(await opensTo(changes[0], key)).toBe(true);
  });

  it.each([
    ['sends the change when the key is current', false, CHANGED, 1],
    ['sends nothing when a reset replaced the key', true, OLD_KEY, 0],
  ])('on an account that has never rotated, %s', async (_what, reset, said, sent) => {
    // Such an account stores no version, which stands for the 0 this tab holds.
    useAuthStore.setState({ vaultKeyVersion: 0 });
    if (reset) stored.wrapper = (await newVaultKey(CURRENT)).wrapper;
    onProfile = async (config) => {
      const response = await profile(config);
      delete (response.data as { data: Record<string, unknown> }).data.vaultKeyVersion;
      return response;
    };

    expect(await changePassword()).toEqual([said]);
    expect(changes).toHaveLength(sent);
  });

  it('carries the interrupted rotation’s key as it is now, not as the page first read it', async () => {
    // Elsewhere, the first interrupted rotation was given up for a second one, which was
    // interrupted too. Its key is the one the change has to carry.
    stored.pending = (await newVaultKey(CURRENT)).wrapper;
    const second = await newVaultKey(CURRENT);
    let reads = 0;
    onProfile = (config) => {
      reads += 1;
      if (reads > 1) stored.pending = second.wrapper;
      return profile(config);
    };

    expect(await changePassword()).toEqual([CHANGED]);

    expect(await opensTo(changes[0], second.key, 'newPending')).toBe(true);
  });

  it('carries the interrupted rotation’s key after the password was changed elsewhere', async () => {
    // Same vault key, newer master key: this tab's own no longer opens either wrapper.
    const key = useAuthStore.getState().vaultKey!;
    const pending = await newVaultKey(CURRENT);
    stored.pending = pending.wrapper;
    useAuthStore.setState({ mek: await digestKey('mek:TheMasterPasswordBefore1!') });

    expect(await changePassword()).toEqual([CHANGED]);

    expect(await opensTo(changes[0], key)).toBe(true);
    expect(await opensTo(changes[0], pending.key, 'newPending')).toBe(true);
  });

  it('says that a wrong current password is wrong, and sends nothing', async () => {
    // It opens nothing, so there is no telling whether the key this tab holds is the
    // account's; sealed under the new password it would replace the one that is.
    expect(await changePassword('NotTheMasterPassword1!')).toEqual([
      MASTER_PASSWORD_PROOF_REFUSED_MESSAGE,
    ]);

    expect(count(CHANGE)).toBe(0);
    expect(count(REFRESH)).toBe(0);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
  });

  it('seals the account’s key, not the one it holds, after a rotation made elsewhere', async () => {
    const live = await newVaultKey(CURRENT);
    stored = { wrapper: live.wrapper, vaultKeyVersion: VERSION + 1 };

    expect(await changePassword()).toEqual([CHANGED]);

    expect(changes.map((body) => body.vaultKeyVersion)).toEqual([VERSION + 1]);
    expect(await opensTo(changes[0], live.key)).toBe(true);
  });

  it('does so with the password just typed, when that was changed elsewhere as well', async () => {
    const live = await newVaultKey(CURRENT);
    const pending = await newVaultKey(CURRENT);
    stored = { wrapper: live.wrapper, vaultKeyVersion: VERSION + 1, pending: pending.wrapper };
    useAuthStore.setState({ mek: await digestKey('mek:TheMasterPasswordBefore1!') });

    expect(await changePassword()).toEqual([CHANGED]);

    expect(await opensTo(changes[0], live.key)).toBe(true);
    expect(await opensTo(changes[0], pending.key, 'newPending')).toBe(true);
  });

  it('still recovers from a rotation that lands while the change is on its way', async () => {
    const live = await newVaultKey(CURRENT);
    onChange = (config) => {
      onChange = answer({ success: true, data: null });
      stored = { wrapper: live.wrapper, vaultKeyVersion: VERSION + 1 };
      return rotatedElsewhere(config);
    };

    expect(await changePassword()).toEqual([CHANGED]);

    expect(changes.map((body) => body.vaultKeyVersion)).toEqual([VERSION, VERSION + 1]);
    expect(await opensTo(changes[1], live.key)).toBe(true);
  });
});

describe('a password change the server refuses because the password moved elsewhere', () => {
  it('says the session ended, never the refresh code, when it has', async () => {
    onChange = refuse(401, CREDENTIAL_MOVED);
    onRefresh = refuse(401, 'TOKEN_INVALID');

    expect(await changePassword()).toEqual([SESSION_ENDED]);

    expect(count(CHANGE)).toBe(1);
    expect(count(REFRESH)).toBe(1);
    expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: false, vaultKey: null });
  });

  it('says so too when the session had ended before the change was sent', async () => {
    let reads = 0;
    onProfile = (config) => {
      reads += 1;
      return reads === 1 ? profile(config) : refuse(401, 'Invalid or expired token')(config);
    };
    onRefresh = refuse(401, 'TOKEN_INVALID');

    expect(await changePassword()).toEqual([SESSION_ENDED]);

    expect(count(CHANGE)).toBe(0);
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('shows the server’s own sentence when the session is still good', async () => {
    // Signed in again in another tab: the refresh works, and the change is asked once more.
    onChange = refuse(401, CREDENTIAL_MOVED);

    expect(await changePassword()).toEqual([CREDENTIAL_MOVED]);

    expect(count(CHANGE)).toBe(2);
    expect(count(REFRESH)).toBe(1);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
  });

  it.each([
    [
      429,
      'Too many requests, please try again later.',
      'Too many requests, please try again later.',
    ],
    [503, 'Service Unavailable', 'Failed to change password'],
  ])('keeps the session when the refresh only failed with a %i', async (status, message, said) => {
    onChange = refuse(401, CREDENTIAL_MOVED);
    onRefresh = refuse(status, message);

    expect(await changePassword()).toEqual([said]);

    expect(count(CHANGE)).toBe(1);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
  });
});

describe('a vault key rotation from a tab the account has moved on from', () => {
  it.each([
    ['another vault key under the same password', CURRENT, CURRENT],
    ['another vault key under a new password', NEXT, NEXT],
  ])('sends nothing after a reset gave the account %s', async (_what, sealedBy, typed) => {
    stored.wrapper = (await newVaultKey(sealedBy)).wrapper;

    expect(await rotate('Rotate Key', 'Confirm Rotation', typed)).toEqual([STALE_TAB]);

    expect(rotations).toHaveLength(0);
    expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true });
  });

  it('sends nothing after the password was changed elsewhere, though the vault key is the same', async () => {
    // Every entry still opens here, so nothing else would stop it; but the new key would
    // be sealed under the master key of the password that is gone.
    const key = useAuthStore.getState().vaultKey!;
    stored.wrapper = await cryptoService.encryptVaultKey(key, await digestKey(`mek:${NEXT}`));

    expect(await rotate('Rotate Key', 'Confirm Rotation', NEXT)).toEqual([STALE_TAB]);

    expect(rotations).toHaveLength(0);
    expect(useAuthStore.getState().vaultKey).toBe(key);
  });

  it('does not abandon an interrupted rotation for a new key', async () => {
    const mek = await digestKey(`mek:${NEXT}`);
    stored.wrapper = await cryptoService.encryptVaultKey(useAuthStore.getState().vaultKey!, mek);
    stored.pending = (await newVaultKey(NEXT)).wrapper;

    expect(await rotate(ABANDON, 'Confirm Rotation', NEXT)).toEqual([STALE_TAB]);

    expect(rotations).toHaveLength(0);
  });

  // The server refuses such a request by its version. One that lied could take it, with old
  // rows sealed under a key above every generation this account has had.
  it.each(['Rotate Key', 'Finish Rotation', ABANDON])(
    'sends nothing after a rotation made elsewhere, and asks for a reload: %s',
    async (control) => {
      const mek = await digestKey(`mek:${CURRENT}`);
      stored = {
        wrapper: await bindKey((await newVaultKey(CURRENT)).key, mek, LIVE),
        vaultKeyVersion: VERSION + 1,
      };
      if (control !== 'Rotate Key') {
        stored.pending = await bindKey((await newVaultKey(CURRENT)).key, mek, PENDING);
      }

      expect(await rotate(control, 'Confirm Rotation')).toEqual([STALE_TAB]);

      expect(rotations).toHaveLength(0);
      // Not even the rows it was shown were read.
      expect(seen).not.toContain('/vault/items');
      expect(useUIStore.getState().staleVaultKeyVersion).toBe(VERSION + 1);
    },
  );

  it('does not finish an interrupted rotation, nor say its entries are lost', async () => {
    const key = useAuthStore.getState().vaultKey!;
    const mek = await digestKey(`mek:${NEXT}`);
    stored.wrapper = await cryptoService.encryptVaultKey(key, mek);
    stored.pending = (await newVaultKey(NEXT)).wrapper;

    expect(await rotate('Finish Rotation', 'Confirm Rotation', NEXT)).toEqual([STALE_TAB]);

    expect(rotations).toHaveLength(0);
  });

  it('sends nothing when the account cannot be read first', async () => {
    let reads = 0;
    onProfile = (config) => {
      reads += 1;
      return reads === 1 ? profile(config) : refuse(503, 'Service Unavailable')(config);
    };

    expect(await rotate('Rotate Key', 'Confirm Rotation')).toHaveLength(1);

    expect(titles()).not.toContain(ROTATED);
    expect(rotations).toHaveLength(0);
  });

  it('rotates when both keys are still the account’s', async () => {
    expect(await rotate('Rotate Key', 'Confirm Rotation')).toContain(ROTATED);

    expect(rotations).toHaveLength(1);
    expect(rotations[0]).toMatchObject({ vaultKeyVersion: VERSION });
  });

  it('finishes an interrupted rotation when both keys are still the account’s', async () => {
    stored.pending = (await newVaultKey(CURRENT)).wrapper;

    expect(await rotate('Finish Rotation', 'Confirm Rotation')).toContain(FINISHED);

    expect(rotations).toHaveLength(1);
    expect(rotations[0]).toMatchObject({ newEncryptedVaultKey: stored.pending.encrypted });
  });
});

describe('an account whose vault key is bound to its epoch and generation', () => {
  // The IV travels only inside the binding: a server that would drop the binding
  // refuses the request for the missing IV instead of storing half a wrapper.
  const BOUND = ['newEncryptedVaultKey', 'newVaultKeyBinding', 'newVaultKeyTag'];
  const BOUND_PENDING = [
    'newPendingEncryptedVaultKey',
    'newPendingVaultKeyBinding',
    'newPendingVaultKeyTag',
  ];
  const keyFields = (body: Record<string, unknown> | undefined): string[] =>
    Object.keys(body ?? {}).filter((name) => /VaultKey/.test(name) && /^new/.test(name));

  const currentMek = (): Promise<CryptoKey> => digestKey(`mek:${CURRENT}`);

  beforeEach(async () => {
    stored.wrapper = await bindKey(useAuthStore.getState().vaultKey!, await currentMek(), LIVE);
  });

  it('finishes an interrupted rotation with the stored wrapper verbatim, binding included', async () => {
    const pending = await newVaultKey(CURRENT);
    const wrapper = await bindKey(pending.key, await currentMek(), PENDING);
    stored.pending = wrapper;

    expect(await rotate('Finish Rotation', 'Confirm Rotation')).toContain(FINISHED);

    expect(rotations).toHaveLength(1);
    const [body] = rotations;
    expect(keyFields(body).sort()).toEqual(BOUND);
    expect(body).toMatchObject({
      newEncryptedVaultKey: wrapper.encrypted,
      newVaultKeyTag: wrapper.tag,
    });
    expect(body?.newVaultKeyBinding).toEqual({ ...PENDING, iv: wrapper.iv });
    // And this session goes on with that key and that binding.
    expect(useAuthStore.getState().encryptedVaultKeyData).toEqual(wrapper);
    const raw = await crypto.subtle.exportKey('raw', pending.key);
    expect(await cryptoService.vaultKeyEqualsRaw(useAuthStore.getState().vaultKey!, raw)).toBe(
      true,
    );
  });

  it('takes a Finish whose answer was lost for committed only when the binding is the one it sent', async () => {
    const pending = await newVaultKey(CURRENT);
    const wrapper = await bindKey(pending.key, await currentMek(), PENDING);
    stored.pending = wrapper;
    const before = useAuthStore.getState().vaultKey;
    onRotate = (config) => {
      // The very bytes, under a binding that is not theirs: nothing opens that.
      stored = { wrapper: { ...wrapper, binding: LIVE }, vaultKeyVersion: VERSION + 1 };
      return refuse(502, 'Bad Gateway')(config);
    };

    expect(await rotate('Finish Rotation', 'Confirm Rotation')).not.toContain(FINISHED);

    expect(rotations).toHaveLength(1);
    expect(useAuthStore.getState().vaultKey).toBe(before);
  });

  it('opens it before a rotation, a Discard and a password change, which each bind the next', async () => {
    const key = useAuthStore.getState().vaultKey!;
    const next = (generation: number) => expect.objectContaining({ ...LIVE, generation }) as object;
    expect(await rotate('Rotate Key', 'Confirm Rotation')).toContain(ROTATED);
    expect(keyFields(rotations[0]).sort()).toEqual(BOUND);
    expect(rotations[0]?.newVaultKeyBinding).toEqual(next(4));
    // The key it sealed is the one the session is on now, bound as it was sent.
    const { iv, ...binding } = rotations[0]?.newVaultKeyBinding as Binding & { iv: string };
    expect(useAuthStore.getState().encryptedVaultKeyData).toEqual({
      encrypted: rotations[0]?.newEncryptedVaultKey,
      iv,
      tag: rotations[0]?.newVaultKeyTag,
      binding,
    });
    cleanup();

    const again = async (generation: number) => {
      stored.wrapper = await bindKey(key, await currentMek(), { ...LIVE, generation });
      useAuthStore.setState({ vaultKey: key, mek: await currentMek(), vaultKeyVersion: VERSION });
    };
    // This device has accepted generation 4 by now, so the account is on 5.
    await again(5);
    stored.pending = await bindKey((await newVaultKey(CURRENT)).key, await currentMek(), {
      ...LIVE,
      generation: 6,
    });
    expect(await rotate(ABANDON, 'Confirm Rotation')).toContain(ROTATED);
    expect(rotations[1]).toMatchObject({ discardPendingVaultKey: true });
    expect(keyFields(rotations[1]).sort()).toEqual(BOUND);
    expect(rotations[1]?.newVaultKeyBinding).toEqual(next(7));
    cleanup();

    await again(8);
    stored.pending = await bindKey((await newVaultKey(CURRENT)).key, await currentMek(), {
      ...LIVE,
      generation: 9,
    });
    expect(await changePassword()).toEqual([CHANGED]);
    expect(keyFields(changes[0]).sort()).toEqual([...BOUND, ...BOUND_PENDING].sort());
    expect(changes[0]?.newVaultKeyBinding).toEqual(next(10));
    expect(changes[0]?.newPendingVaultKeyBinding).toEqual(next(11));
    expect(await opensTo(changes[0], key)).toBe(true);
  });

  it('names it in the plain form in a re-seal, which stores no key and so says nothing of the binding', async () => {
    const live = stored.wrapper;

    expect(await rotate('Re-seal', 'Confirm Re-seal')).toContain('Vault entries re-sealed');

    expect(rotations).toHaveLength(1);
    expect(rotations[0]).toMatchObject({
      reseal: true,
      newEncryptedVaultKey: live.encrypted,
      newVaultKeyIv: live.iv,
      newVaultKeyTag: live.tag,
    });
    expect(keyFields(rotations[0]).sort()).toEqual([
      'newEncryptedVaultKey',
      'newVaultKeyIv',
      'newVaultKeyTag',
    ]);
  });

  it('opens it again for the one retry after a rotation made elsewhere', async () => {
    const theirs = await newVaultKey(CURRENT);
    onChange = async (config) => {
      onChange = answer({ success: true, data: null });
      stored = {
        wrapper: await bindKey(theirs.key, await currentMek(), PENDING),
        vaultKeyVersion: VERSION + 1,
      };
      return rotatedElsewhere(config);
    };

    expect(await changePassword()).toEqual([CHANGED]);

    expect(changes).toHaveLength(2);
    expect(await opensTo(changes[1], theirs.key)).toBe(true);
    expect(keyFields(changes[1]).sort()).toEqual(BOUND);
  });
});

describe('a page whose server presents an older vault key than this device accepted', () => {
  const OLDER = /^This server sent an older vault key than this device has already used/;
  const NOT_ITS_OWN = /interrupted rotation/;
  const EPOCH = LIVE.epochId;
  const mek = (): Promise<CryptoKey> => digestKey(`mek:${CURRENT}`);
  const at = (generation: number, epochId = EPOCH): Binding => ({ epochId, generation });

  /** The key the session holds: what the account is on when the test begins. */
  let held: CryptoKey;

  beforeEach(async () => {
    // Accepted as any device accepts one: by an unlock.
    held = useAuthStore.getState().vaultKey!;
    stored.wrapper = await bindKey(held, await mek(), at(6));
    useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });
    await useAuthStore.getState().unlock(CURRENT, undefined, {
      encryptedVaultKey: stored.wrapper.encrypted,
      vaultKeyIv: stored.wrapper.iv,
      vaultKeyTag: stored.wrapper.tag,
      vaultKeyBinding: stored.wrapper.binding,
      vaultKeyVersion: VERSION,
    });
    useAuthStore.setState({ isLocked: false });
    held = useAuthStore.getState().vaultKey!;
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  /** One sentence, its own, with what to do about it; and the session goes on as it was. */
  const expectRefused = (said: string[], sentence = OLDER): void => {
    expect(said).toHaveLength(1);
    expect(said[0]).toMatch(sentence);
    // No row was read to be sealed under anything.
    expect(seen).not.toContain('/vault/items');
    expect(said[0]?.length).toBeLessThanOrEqual(200);
    expect(useAuthStore.getState()).toMatchObject({ isLocked: false, isAuthenticated: true });
    expect(useAuthStore.getState().vaultKey).toBe(held);
  };

  it('does not seal the retired key under the new password after a refused change', async () => {
    const retired = await newVaultKey(CURRENT);
    onChange = async (config) => {
      onChange = answer({ success: true, data: null });
      stored = {
        wrapper: await bindKey(retired.key, await mek(), at(5)),
        vaultKeyVersion: VERSION + 1,
      };
      return rotatedElsewhere(config);
    };

    const said = await changePassword();

    expectRefused(said);
    expect(said[0]).toMatch(/Lock the vault and unlock it/);
    // One read for the first try, and two for the retry before it says so.
    expect(count('/user/profile')).toBe(3);
    expect(changes).toHaveLength(1);
  });

  it('sends nothing more when the key after a refused change does not open', async () => {
    onChange = (config) => {
      onChange = answer({ success: true, data: null });
      return newVaultKey('nobody’s password').then(({ wrapper }) => {
        stored = { wrapper, vaultKeyVersion: VERSION + 1 };
        return rotatedElsewhere(config);
      });
    };

    expect(await changePassword()).toEqual(['Failed to change password']);

    expect(changes).toHaveLength(1);
    expect(useAuthStore.getState().vaultKey).toBe(held);
  });

  it.each([
    ['at the version this tab knows', VERSION],
    ['at an earlier version, as after a restore', VERSION - 1],
  ])('sends neither a password change nor a rotation, %s', async (_name, vaultKeyVersion) => {
    stored = { wrapper: await bindKey(held, await mek(), at(5)), vaultKeyVersion };

    expectRefused(await changePassword());
    cleanup();
    expectRefused(await rotate('Rotate Key', 'Confirm Rotation'));
    cleanup();
    expectRefused(await rotate('Re-seal', 'Confirm Re-seal'));

    expect(changes).toEqual([]);
    expect(rotations).toEqual([]);
  });

  it('neither finishes, abandons nor carries an interrupted rotation from an older vault', async () => {
    stored = {
      wrapper: await bindKey(held, await mek(), at(4)),
      vaultKeyVersion: VERSION,
      pending: await bindKey((await newVaultKey(CURRENT)).key, await mek(), at(5)),
    };

    expectRefused(await rotate('Finish Rotation', 'Confirm Rotation'));
    cleanup();
    expectRefused(await rotate(ABANDON, 'Confirm Rotation'));
    cleanup();
    expectRefused(await changePassword());

    expect(rotations).toEqual([]);
    expect(changes).toEqual([]);
  });

  it('judges the vault a Finish reads for itself, not the one the page showed', async () => {
    const present = stored;
    const pending = await bindKey((await newVaultKey(CURRENT)).key, await mek(), at(5));
    stored = {
      ...present,
      pending: await bindKey((await newVaultKey(CURRENT)).key, await mek(), at(7)),
    };
    await openSettings();
    stored = {
      wrapper: await bindKey(held, await mek(), at(4)),
      vaultKeyVersion: VERSION,
      pending,
    };
    fireEvent.click(await screen.findByText('Finish Rotation'));
    fireEvent.change(await screen.findByPlaceholderText('Master password'), {
      target: { value: CURRENT },
    });

    expectRefused(await submit('Confirm Rotation'));

    expect(rotations).toEqual([]);
  });

  it.each([
    ['another epoch', at(9, 'Zz-yXwVuTsRqPoNm_lKjIh')],
    ['the epoch of unbound keys', at(9, 'legacy')],
    ['the generation of the live key', at(6)],
    ['no binding at all', undefined],
  ])('uses no interrupted rotation’s key of %s', async (_name, binding) => {
    const { key, wrapper } = await newVaultKey(CURRENT);
    stored.pending = binding ? await bindKey(key, await mek(), binding) : wrapper;

    expectRefused(await rotate('Finish Rotation', 'Confirm Rotation'), NOT_ITS_OWN);
    cleanup();
    expectRefused(await changePassword(), NOT_ITS_OWN);

    expect(rotations).toEqual([]);
    expect(changes).toEqual([]);
  });

  // The epoch and generation beside a wrapper prove nothing until it has opened. A server
  // that shows a live one nothing opens could otherwise have a retired key taken for the
  // key of an interrupted rotation, and the whole vault sealed under it again.
  it.each([
    ['bound', at(0), at(3), VERSION],
    ['bound, at another version', at(0), at(3), VERSION + 1],
    ['unbound', undefined, undefined, VERSION],
    ['unbound, at another version', undefined, undefined, VERSION + 1],
  ])(
    'uses no retired key beside a live one that does not open: %s',
    async (_name, claimed, retired, vaultKeyVersion) => {
      const wrapped = async (under: string, binding: Binding | undefined): Promise<Wrapper> => {
        const { key, wrapper } = await newVaultKey(under);
        return binding ? bindKey(key, await digestKey(`mek:${under}`), binding) : wrapper;
      };
      stored = {
        wrapper: await wrapped('nobody’s password', claimed),
        vaultKeyVersion,
        pending: await wrapped(CURRENT, retired),
      };

      expect(await rotate('Finish Rotation', 'Confirm Rotation')).toHaveLength(1);
      expect(rotations).toEqual([]);
      cleanup();
      // The typed password opens no key of the account's, which is all this can tell.
      expect(await changePassword()).toEqual([MASTER_PASSWORD_PROOF_REFUSED_MESSAGE]);
      expect(changes).toEqual([]);
    },
  );

  it('abandons an interrupted rotation it refused to finish, as the refusal says to', async () => {
    const { key } = await newVaultKey(CURRENT);
    stored.pending = await bindKey(key, await mek(), at(9, 'Zz-yXwVuTsRqPoNm_lKjIh'));
    expectRefused(await rotate('Finish Rotation', 'Confirm Rotation'), NOT_ITS_OWN);
    cleanup();

    await rotate(ABANDON, 'Confirm Rotation');

    expect(rotations).toHaveLength(1);
    expect(rotations[0]).toMatchObject({ discardPendingVaultKey: true });
  });

  it('remembers the key of a rotation it finished, and not of one that failed', async () => {
    const pending = await newVaultKey(CURRENT);
    stored.pending = await bindKey(pending.key, await mek(), at(7));
    const live = stored.wrapper;
    onRotate = refuse(400, 'Not now');
    await rotate('Finish Rotation', 'Confirm Rotation');
    cleanup();
    // Nothing was committed, so the live key is still the newest there is.
    const opens = (wrapper: Wrapper): Promise<unknown> => {
      useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });
      return useAuthStore
        .getState()
        .unlock(CURRENT, undefined, {
          encryptedVaultKey: wrapper.encrypted,
          vaultKeyIv: wrapper.iv,
          vaultKeyTag: wrapper.tag,
          vaultKeyBinding: wrapper.binding,
          vaultKeyVersion: VERSION,
        })
        .then(
          () => {
            useAuthStore.setState({ isLocked: false });
            return 'opened';
          },
          (error: unknown) => error,
        );
    };
    expect(await opens(live)).toBe('opened');

    onRotate = answer({ success: true, data: { updatedCount: 0 } });
    expect(await rotate('Finish Rotation', 'Confirm Rotation')).toContain(FINISHED);
    cleanup();

    stored.wrapper = live;
    delete stored.pending;
    expect(await opens(live)).toMatchObject({ name: 'VaultKeyRollbackError' });
  });

  describe('looks at the account a second time before it says so', () => {
    const NOT_CHECKED =
      'Your vault key could not be checked with the server, so nothing was changed. Check your connection and try again.';
    const RESEAL_STALE = STALE_TAB.replace('Rotation', 'Re-seal');
    /** What is pressed, and whether the page must show an interrupted rotation for it. */
    const EVERY = [
      { name: 'a password change', act: () => changePassword(), pending: true },
      { name: 'a rotation', act: () => rotate('Rotate Key', 'Confirm Rotation'), pending: false },
      {
        name: 'an abandoned rotation',
        act: () => rotate(ABANDON, 'Confirm Rotation'),
        pending: true,
      },
      {
        name: 'a finished rotation',
        act: () => rotate('Finish Rotation', 'Confirm Rotation'),
        pending: true,
      },
      { name: 'a re-seal', act: () => rotate('Re-seal', 'Confirm Re-seal'), pending: false },
    ];
    const interrupted = async (generation: number): Promise<Wrapper> =>
      bindKey((await newVaultKey(CURRENT)).key, await mek(), at(generation));

    /**
     * Another tab rotates while this one's read is on its way back: this device accepts
     * the new key, and the answer this tab gets still shows the old one. `then` is how
     * every later read is answered. The page's own read on opening comes first.
     */
    async function overtaken(
      then: Answer,
      pending = true,
    ): Promise<Awaited<ReturnType<typeof newVaultKey>>> {
      const theirs = await newVaultKey(CURRENT);
      const newer = await bindKey(theirs.key, await mek(), at(8));
      if (pending) stored.pending = await interrupted(7);
      let reads = 0;
      onProfile = async (config) => {
        reads += 1;
        if (reads > 2) return then(config);
        const answered = await profile(config);
        if (reads === 2) {
          await rememberVaultKey(newer, USER.email);
          stored = { wrapper: newer, vaultKeyVersion: VERSION + 1 };
        }
        return answered;
      };
      return { ...theirs, wrapper: newer };
    }

    /**
     * The change is refused by number. The retry's first read shows the old key, and
     * the new one arrives while it is on its way back; `then` answers its second read.
     */
    async function overtakenRetry(then: Answer): Promise<CryptoKey> {
      const theirs = await newVaultKey(CURRENT);
      const newer = await bindKey(theirs.key, await mek(), at(8));
      onChange = (config) => {
        onChange = answer({ success: true, data: null });
        onProfile = async (asked) => {
          const answered = await profile(asked);
          await rememberVaultKey(newer, USER.email);
          stored = { wrapper: newer, vaultKeyVersion: VERSION + 1 };
          onProfile = then;
          return answered;
        };
        return rotatedElsewhere(config);
      };
      return theirs.key;
    }

    it('and a password change goes on with what it then finds, whole', async () => {
      const theirs = await overtaken(profile);

      expect(await changePassword()).toEqual([CHANGED]);

      expect(count('/user/profile')).toBe(2);
      expect(changes).toHaveLength(1);
      expect(changes[0]).toMatchObject({ vaultKeyVersion: VERSION + 1 });
      expect(changes[0]?.newVaultKeyBinding).toMatchObject(at(9));
      expect(await opensTo(changes[0], theirs.key)).toBe(true);
      // The interrupted rotation was in the first answer only.
      expect(changes[0]).not.toHaveProperty('newPendingVaultKeyBinding');
    });

    describe('for the one retry of a password change', () => {
      it('and it goes on with what it then finds', async () => {
        const theirs = await overtakenRetry(profile);

        expect(await changePassword()).toEqual([CHANGED]);

        // One read for the first try, two for the retry.
        expect(count('/user/profile')).toBe(3);
        expect(changes.map((body) => body.vaultKeyVersion)).toEqual([VERSION, VERSION + 1]);
        expect(changes[1]?.newVaultKeyBinding).toMatchObject(at(9));
        expect(await opensTo(changes[1], theirs)).toBe(true);
      });

      it.each<[string, Answer]>([
        ['the account cannot be read again', refuse(503, 'Service Unavailable')],
        [
          'the vault was locked meanwhile',
          (config) => {
            useAuthStore.setState({ mek: null });
            return profile(config);
          },
        ],
      ])('and shows what the server answered when %s', async (_why, then) => {
        await overtakenRetry(then);

        expect(await changePassword()).toEqual(['rotated']);

        expect(count('/user/profile')).toBe(3);
        expect(changes).toHaveLength(1);
        expect(useUIStore.getState().staleVaultKeyVersion).toBe(VERSION + 1);
      });
    });

    it.each(EVERY.slice(1))(
      'and says that this tab is out of date, not that the server is: $name',
      async ({ name, act: press, pending }) => {
        await overtaken(profile, pending);

        expect(await press()).toEqual([name === 'a re-seal' ? RESEAL_STALE : STALE_TAB]);

        expect(count('/user/profile')).toBe(2);
        expect(rotations).toEqual([]);
        expect(useUIStore.getState().staleVaultKeyVersion).toBe(VERSION + 1);
      },
    );

    it.each(EVERY)(
      'and refuses after exactly two when both are older: $name',
      async ({ act: press, pending }) => {
        stored = {
          wrapper: await bindKey(held, await mek(), at(4)),
          vaultKeyVersion: VERSION,
          ...(pending && { pending: await interrupted(5) }),
        };

        expectRefused(await press());

        expect(count('/user/profile')).toBe(2);
        expect([changes, rotations]).toEqual([[], []]);
      },
    );

    it.each(EVERY)(
      'and says to try again when it cannot: $name',
      async ({ act: press, pending }) => {
        await overtaken(refuse(503, 'Service Unavailable'), pending);

        expect(await press()).toEqual([NOT_CHECKED]);

        expect(count('/user/profile')).toBe(2);
        expect([changes, rotations]).toEqual([[], []]);
        expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true, vaultKey: held });
      },
    );

    it.each([
      ['the first try', (then: Answer) => overtaken(then), 0],
      ['the retry', (then: Answer) => overtakenRetry(then), 1],
    ] as const)(
      'and says that the session has ended when that is why it cannot: %s',
      async (_when, race, sent) => {
        onRefresh = refuse(401, 'TOKEN_INVALID');
        await race(refuse(401, 'Invalid or expired token'));

        expect(await changePassword()).toEqual([SESSION_ENDED]);

        expect(changes).toHaveLength(sent);
        expect(useAuthStore.getState().isAuthenticated).toBe(false);
      },
    );

    it('and changes nothing for a session that ended meanwhile', async () => {
      await overtaken((config) => {
        advanceSessionEpoch();
        return profile(config);
      });

      expect(await changePassword()).toEqual([SESSION_ENDED_MESSAGE]);

      expect(changes).toEqual([]);
    });
  });

  it('downloads no backup, and says why', async () => {
    const raw = crypto.getRandomValues(new Uint8Array(32)).buffer;
    const sealed = await cryptoService.encryptBWK(raw, await digestKey(`bek:${NEXT}`));
    backupConfigured = true;
    backupWrapper = {
      encryptedBWK: sealed.encrypted,
      bwkIv: sealed.iv,
      bwkTag: sealed.tag,
      bwkSalt: btoa('sixteen byte slt'),
    };
    const older = await bindKey(held, await mek(), at(5));
    stored.wrapper = older;
    // Text, as the server sends it: the page signs those bytes.
    onDownload = (config) =>
      answer(
        JSON.stringify({
          ...inAnAnswer(older),
          backupEncryption: backupWrapper,
          items: [],
          folders: [],
        }),
      )(config);
    // jsdom has neither; what is saved goes through the first.
    const saved = vi.fn(() => 'blob:backup');
    vi.stubGlobal(
      'URL',
      class extends URL {
        static override createObjectURL = saved;
        static override revokeObjectURL = (): void => undefined;
      },
    );
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockReturnValue(undefined);
    const { default: BackupSettingsPage } = await import('../src/pages/BackupSettingsPage');
    await open(<BackupSettingsPage />);
    fireEvent.click(await screen.findByText('Download Latest'));
    fireEvent.change(await screen.findByPlaceholderText('Backup password'), {
      target: { value: NEXT },
    });

    await submit('Download');

    const [toast] = mocks.toast.mock.calls.at(-1) as [{ title: string; description: string }];
    expect(toast.title).toBe('Failed to download backup');
    expect(count(BACKUP_DOWNLOAD)).toBe(1);
    expect(saved).not.toHaveBeenCalled();
    expect(toast.description).toMatch(OLDER);
    expect(toast.description).toMatch(/Lock the vault and unlock it/);
  });
});

/** The two requests that store the backup's copy of the vault key, and how each is made. */
const BACKUP_KEY_REQUESTS = [
  {
    what: 'setting up backup encryption',
    url: BACKUP_SETUP,
    configured: false,
    button: 'Setup Encryption',
    done: 'Backup encryption configured',
    failed: 'Failed to setup backup encryption',
    typedInto: ['Backup encryption password', 'Confirm backup password'],
    /** The names this request gives the wrapped keys. */
    fields: {
      encryptedBWK: 'encryptedBWK',
      bwkIv: 'bwkIv',
      bwkTag: 'bwkTag',
      copy: 'bwkEncryptedVaultKey',
      copyIv: 'bwkVaultKeyIv',
      copyTag: 'bwkVaultKeyTag',
    },
  },
  {
    what: 'changing the backup password',
    url: BACKUP_CHANGE,
    configured: true,
    button: 'Change Password',
    done: 'Backup password changed',
    failed: 'Failed to change backup password',
    typedInto: ['New backup password'],
    fields: {
      encryptedBWK: 'newEncryptedBWK',
      bwkIv: 'newBwkIv',
      bwkTag: 'newBwkTag',
      copy: 'newBwkEncryptedVaultKey',
      copyIv: 'newBwkVaultKeyIv',
      copyTag: 'newBwkVaultKeyTag',
    },
  },
] as const;

describe.each(BACKUP_KEY_REQUESTS)(
  '$what from a tab the account has moved on from',
  ({ url, configured, button, done, failed, typedInto, fields }) => {
    const BACKUP_PASSWORD = NEXT;
    const OLD_KEY_FOR_BACKUP =
      'This tab still holds the vault key from before a password reset, so nothing was changed. Sign out, sign in again, then try again.';

    /** Sends the form with `master` as the master password; what the page then said. */
    async function store(master = CURRENT): Promise<{ title: string; description?: string }[]> {
      backupConfigured = configured;
      const { default: BackupSettingsPage } = await import('../src/pages/BackupSettingsPage');
      await open(<BackupSettingsPage />);
      if (configured) fireEvent.click(await screen.findByText('Change backup encryption password'));
      for (const field of typedInto) {
        fireEvent.change(await screen.findByPlaceholderText(field), {
          target: { value: BACKUP_PASSWORD },
        });
      }
      fireEvent.change(screen.getByPlaceholderText('Current master password'), {
        target: { value: master },
      });
      await submit(button);
      return mocks.toast.mock.calls.map(
        ([toast]) => toast as { title: string; description?: string },
      );
    }

    /** Whether the copy in `body` opens, with the new backup password, to `key`. */
    async function copyOpensTo(body: Record<string, unknown>, key: CryptoKey): Promise<boolean> {
      const read = (field: keyof typeof fields): string => body[fields[field]] as string;
      const bwk = await cryptoService.decryptBWK(
        read('encryptedBWK'),
        read('bwkIv'),
        read('bwkTag'),
        await digestKey(`bek:${BACKUP_PASSWORD}`),
      );
      const raw = await cryptoService.decryptVaultKeyWithBWK(
        read('copy'),
        read('copyIv'),
        read('copyTag'),
        bwk,
      );
      return cryptoService.vaultKeyEqualsRaw(key, raw);
    }

    it.each([
      ['under the same password', CURRENT, VERSION],
      ['under a new password', NEXT, VERSION],
      ['on an account that has never rotated', NEXT, undefined],
    ])('stores nothing after a reset %s', async (_what, password, version) => {
      stored.wrapper = (await newVaultKey(password)).wrapper;
      if (version === undefined) {
        useAuthStore.setState({ vaultKeyVersion: 0 });
        onProfile = async (config) => {
          const response = await profile(config);
          delete (response.data as { data: Record<string, unknown> }).data.vaultKeyVersion;
          return response;
        };
      }

      expect(await store(password)).toEqual([
        { title: failed, description: OLD_KEY_FOR_BACKUP, type: 'error' },
      ]);

      expect(count(url)).toBe(0);
      expect(useAuthStore.getState().isAuthenticated).toBe(true);
      // The form is left as it was typed.
      expect(screen.getByPlaceholderText('Current master password')).toHaveValue(password);
    });

    it('stores nothing when the account shows an older vault key than this device accepted', async () => {
      const held = useAuthStore.getState().vaultKey!;
      const wrapped = async (generation: number) =>
        bindKey(held, await digestKey(`mek:${CURRENT}`), { epochId: LIVE.epochId, generation });
      await rememberVaultKey(await wrapped(6), USER.email);
      stored.wrapper = await wrapped(5);

      const said = await store();

      expect(said).toEqual([
        {
          title: failed,
          description: expect.stringMatching(/^This server sent an older vault key/) as string,
          type: 'error',
        },
      ]);
      expect(count(url)).toBe(0);
      expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true, vaultKey: held });
    });

    it('releases the master key derived from the password, whether it stores or refuses', async () => {
      const derived: CryptoKey[] = [];
      vi.mocked(cryptoService.deriveKeys).mockImplementation(async (password) => {
        const masterEncryptionKey = await digestKey(`mek:${password}`);
        derived.push(masterEncryptionKey);
        return {
          masterEncryptionKey,
          authKey: new TextEncoder().encode(password).buffer as ArrayBuffer,
        };
      });
      const released = vi.spyOn(cryptoService, 'clearCryptoKey');

      await store();
      cleanup();
      stored.wrapper = (await newVaultKey(CURRENT)).wrapper;
      await store();

      expect(count(url)).toBe(0);
      expect(backupKeys).toHaveLength(1);
      expect(derived).toHaveLength(2);
      for (const key of derived) expect(released.mock.calls.map(([k]) => k)).toContain(key);
    });

    it('stores a copy of the key it holds when that key is the account’s', async () => {
      const key = useAuthStore.getState().vaultKey!;

      expect(await store()).toEqual([{ title: done, type: 'success' }]);

      expect(backupKeys).toHaveLength(1);
      expect(backupKeys[0]).toMatchObject({ vaultKeyVersion: VERSION });
      expect(await copyOpensTo(backupKeys[0]!, key)).toBe(true);
    });

    it('still stores it after the password was changed elsewhere, which keeps the vault key', async () => {
      // This tab's own master key no longer opens the account; the typed password's does.
      const key = useAuthStore.getState().vaultKey!;
      stored.wrapper = await cryptoService.encryptVaultKey(key, await digestKey(`mek:${NEXT}`));

      expect(await store(NEXT)).toEqual([{ title: done, type: 'success' }]);

      expect(await copyOpensTo(backupKeys[0]!, key)).toBe(true);
    });

    it('leaves a wrong master password to the server, which answers it once', async () => {
      onBackupKeys = refuse(401, MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);

      expect(await store('NotTheMasterPassword1!')).toEqual([
        { title: failed, description: MASTER_PASSWORD_PROOF_REFUSED_MESSAGE, type: 'error' },
      ]);

      expect(count(url)).toBe(1);
      expect(count(REFRESH)).toBe(0);
      expect(useAuthStore.getState().isAuthenticated).toBe(true);
    });

    it('leaves a rotation made elsewhere to the server, and raises the reload notice', async () => {
      const message = 'The vault key was rotated elsewhere.';
      stored = { wrapper: (await newVaultKey(CURRENT)).wrapper, vaultKeyVersion: VERSION + 1 };
      onBackupKeys = (config) =>
        Promise.reject(
          new AxiosError('Request failed: 409', 'ERR_BAD_REQUEST', config, undefined, {
            status: 409,
            statusText: '',
            data: { success: false, message, data: { vaultKeyVersion: VERSION + 1 } },
            headers: {},
            config,
          }),
        );

      expect(await store()).toEqual([{ title: failed, description: message, type: 'error' }]);

      // The version of the key it holds, never the one just read.
      expect(backupKeys.map((body) => body.vaultKeyVersion)).toEqual([VERSION]);
      expect(useUIStore.getState().staleVaultKeyVersion).toBe(VERSION + 1);
    });

    it.each<[string, boolean, string, number]>([
      [
        'does the same, and accuses no server, when the rotation lands while the account is read',
        true,
        'The vault key was rotated elsewhere.',
        1,
      ],
      [
        'stores nothing, and says to try again, when the account cannot be read a second time',
        false,
        'Your vault key could not be checked with the server, so nothing was changed. Check your connection and try again.',
        0,
      ],
    ])('%s', async (_what, readable, description, sent) => {
      const held = useAuthStore.getState().vaultKey!;
      const wrapped = async (key: CryptoKey, generation: number) =>
        bindKey(key, await digestKey(`mek:${CURRENT}`), { epochId: LIVE.epochId, generation });
      const newer = await wrapped((await newVaultKey(CURRENT)).key, 6);
      stored.wrapper = await wrapped(held, 5);
      let reads = 0;
      onProfile = async (config) => {
        reads += 1;
        if (reads > 2 && !readable) return refuse(503, 'Service Unavailable')(config);
        const answered = await profile(config);
        if (reads === 2) {
          await rememberVaultKey(newer, USER.email);
          stored = { wrapper: newer, vaultKeyVersion: VERSION + 1 };
        }
        return answered;
      };
      onBackupKeys = refuse(409, 'The vault key was rotated elsewhere.');

      expect(await store()).toEqual([{ title: failed, description, type: 'error' }]);

      expect(reads).toBe(3);
      expect(count(url)).toBe(sent);
      // The version of the key it holds, never the one just read.
      expect(backupKeys.every((body) => body.vaultKeyVersion === VERSION)).toBe(true);
    });

    it.each([
      ['is refused', refuse(503, 'Service Unavailable'), 'Service Unavailable'],
      ['carries no account', answer({ success: false }), 'The account could not be read'],
    ])('stores nothing when the read of the account %s', async (_what, unreadable, said) => {
      let reads = 0;
      onProfile = (config) => {
        reads += 1;
        // The page's own read on opening is answered; the one before the request is not.
        return reads === 1 ? profile(config) : unreadable(config);
      };

      expect(await store()).toEqual([{ title: failed, description: said, type: 'error' }]);

      expect(count(url)).toBe(0);
    });

    it('stores nothing, and keeps the copy the account has, once the vault is locked', async () => {
      // A lock that lands while the password is being stretched: a request without a copy
      // would have the server remove the stored one.
      vi.mocked(cryptoService.deriveBEK).mockImplementation((password) => {
        useAuthStore.setState({ vaultKey: null });
        return digestKey(`bek:${password}`);
      });

      expect(await store()).toEqual([
        { title: failed, description: 'Vault is locked', type: 'error' },
      ]);

      expect(count(url)).toBe(0);
    });
  },
);
