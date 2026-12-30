/**
 * After a vault key rotation, a backup copy that could not be written again is SAID.
 *
 * The account's backups keep a copy of the vault key under the backup key; it is what
 * a restore into another account, or a recovery after a password reset, opens. The
 * server drops it when a rotation commits and this page writes the new one. When that
 * write failed the page said nothing, so the owner learned of it from the restore that
 * did not work.
 *
 * The crypto is real, so "the copy was written" means it opens to the new vault key;
 * only the two password stretches (PBKDF2, 600,000 rounds) are replaced by a digest.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import type { BulkReEncryptInput, VaultKeyBinding } from '@hvault/shared';
import { loadSettingsLazyModules } from './settingsLazyModules';
import { loadBeforeTests } from './support/loadBeforeTests';
import { settleBusyPage, WORK_END_LIMIT_MS } from './support/settlePage';

const mocks = vi.hoisted(() => ({
  toast: vi.fn(),
  getProfile: vi.fn(),
  bulkReEncrypt: vi.fn(),
  post: vi.fn(),
}));

vi.mock('../src/components/ui/Toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('../src/stores/heldVaultKey', () => ({
  beginOwnRotation: vi.fn(),
  endOwnRotation: vi.fn(),
  checkHeldVaultKey: vi.fn(),
  resetHeldVaultKeyChecks: vi.fn(),
}));
vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));
// Its check reads the whole vault in the background; not what is under test here.
vi.mock('../src/components/settings/UnreadableEntriesCard', () => ({
  UnreadableEntriesCard: () => null,
}));
vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  api: { get: vi.fn(), post: mocks.post, put: vi.fn(), delete: vi.fn() },
}));
vi.mock('../src/services/api/userApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/api/userApi')>()),
  getProfileApi: mocks.getProfile,
}));
vi.mock('../src/services/api/configApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/api/configApi')>()),
  readDocumentsConfigFresh: () => Promise.resolve({ enabled: false }),
  readCustomFieldsLimitFresh: () => Promise.resolve(30),
}));
vi.mock('../src/services/api/vaultApi', () => {
  const empty = () =>
    Promise.resolve({ data: { success: true, data: [], pagination: { totalPages: 1 } } });
  return {
    listItemsApi: vi.fn(empty),
    listTrashApi: vi.fn(empty),
    listFoldersApi: vi.fn(empty),
    bulkReEncryptApi: mocks.bulkReEncrypt,
  };
});
vi.mock('../src/hooks/useUserSettings', () => ({
  useUserSettings: () => ({ autoLockTimeout: 15, clipboardClearTimeout: 30, theme: 'system' }),
  clearSettingsCache: vi.fn(),
}));

import { useAuthStore } from '../src/stores/authStore';
import { cryptoService } from '../src/services/crypto/cryptoService';

const BACKUP_PASSWORD = 'BackupPassword1!';
const ROTATED = 'Vault key rotated successfully';
const NOT_WRITTEN = 'Your backups do not hold a copy of the new vault key';
const NOT_GIVEN =
  'Vault key rotated. To restore backups on a different account, please update your backup password.';

interface Wrapper {
  encrypted: string;
  iv: string;
  tag: string;
  binding?: VaultKeyBinding;
}
interface Toast {
  title: string;
  description?: string;
  type: string;
}

/** What the server holds: moved by a committed rotation, exactly as the real one does. */
let stored: {
  wrapper: Wrapper;
  vaultKeyVersion: number;
  backup: Record<string, unknown>;
};
let rawBwk: ArrayBuffer;
let mek: CryptoKey;

const digestKey = async (text: string): Promise<CryptoKey> =>
  crypto.subtle.importKey(
    'raw',
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)),
    'AES-GCM',
    true,
    ['encrypt', 'decrypt'],
  );

const profile = () => ({
  data: {
    success: true,
    data: {
      email: 'owner@example.com',
      emailVerified: true,
      twoFactorEnabled: false,
      encryptedVaultKey: stored.wrapper.encrypted,
      vaultKeyIv: stored.wrapper.iv,
      vaultKeyTag: stored.wrapper.tag,
      vaultKeyBinding: stored.wrapper.binding,
      vaultKeyVersion: stored.vaultKeyVersion,
      interruptedRotation: false,
      kdfIterations: 600_000,
      settings: {
        autoLockTimeout: 15,
        lockOnHidden: false,
        lockOnHiddenDelay: 1,
        clipboardClearTimeout: 30,
        theme: 'system',
        backup: stored.backup,
      },
    },
  },
});

/** Commits the rotation a request names; the copy goes with the key it was made of. */
function commit(body: BulkReEncryptInput): void {
  const { iv, ...binding } = body.newVaultKeyBinding!;
  stored.wrapper = {
    encrypted: body.newEncryptedVaultKey,
    iv,
    tag: body.newVaultKeyTag,
    binding,
  };
  stored.vaultKeyVersion += 1;
  const {
    bwkEncryptedVaultKey: _k,
    bwkVaultKeyIv: _i,
    bwkVaultKeyTag: _t,
    ...rest
  } = stored.backup;
  stored.backup = rest;
}

beforeAll(loadSettingsLazyModules);
loadBeforeTests(() => import('../src/pages/SettingsPage'));

beforeEach(async () => {
  // Every test starts on an account of its own; this device must not remember the last one.
  localStorage.clear();
  vi.spyOn(cryptoService, 'deriveKeys').mockImplementation(async (password) => ({
    masterEncryptionKey: await digestKey(`mek:${password}`),
    authKey: new TextEncoder().encode(password).buffer as ArrayBuffer,
  }));
  vi.spyOn(cryptoService, 'deriveBEK').mockImplementation((password) =>
    digestKey(`bek:${password}`),
  );

  mek = await digestKey('mek:MasterPassword1!');
  const vaultKey = await cryptoService.importVaultKey(cryptoService.generateVaultKey());
  rawBwk = cryptoService.generateBWK();
  const bwk = await cryptoService.encryptBWK(rawBwk, await digestKey(`bek:${BACKUP_PASSWORD}`));
  const copy = await cryptoService.encryptVaultKeyWithBWK(vaultKey, rawBwk);
  stored = {
    wrapper: await cryptoService.encryptVaultKey(vaultKey, mek),
    vaultKeyVersion: 4,
    backup: {
      enabled: true,
      scheduleHour: 3,
      backupEmails: [],
      isConfigured: true,
      encryptedBWK: bwk.encrypted,
      bwkIv: bwk.iv,
      bwkTag: bwk.tag,
      bwkSalt: 'c2FsdHNhbHRzYWx0c2FsdA==',
      bwkEncryptedVaultKey: copy.encrypted,
      bwkVaultKeyIv: copy.iv,
      bwkVaultKeyTag: copy.tag,
    },
  };
  mocks.getProfile.mockImplementation(() => Promise.resolve(profile()));
  mocks.bulkReEncrypt.mockImplementation((body: BulkReEncryptInput) => {
    commit(body);
    return Promise.resolve({ data: { success: true, data: { updatedCount: 0 } } });
  });
  mocks.post.mockResolvedValue({ data: { success: true } });
  useAuthStore.setState({
    isAuthenticated: true,
    isLocked: false,
    user: { id: '65a1b2c3d4e5f60718293a4b', email: 'owner@example.com' } as never,
    vaultKey,
    mek,
    vaultKeyVersion: 4,
  });
});

afterEach(() => {
  // Before the store is emptied: the page is subscribed to it.
  cleanup();
  vi.restoreAllMocks();
  for (const mock of Object.values(mocks)) (mock as Mock).mockReset();
  useAuthStore.setState({ vaultKey: null, mek: null, user: null, isAuthenticated: false });
});

/** Rotates from the page, with or without the backup password, and returns every toast. */
async function rotate(options: { backupPassword?: string } = {}): Promise<Toast[]> {
  const { default: SettingsPage } = await import('../src/pages/SettingsPage');
  await act(async () => {
    render(
      <MemoryRouter>
        <SettingsPage />
      </MemoryRouter>,
    );
  });
  fireEvent.click(await screen.findByText('Rotate Key'));
  fireEvent.change(await screen.findByPlaceholderText('Master password'), {
    target: { value: 'MasterPassword1!' },
  });
  if (options.backupPassword !== undefined) {
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: options.backupPassword },
    });
  }
  // Real Web Crypto settles outside React's view, so the whole rotation runs inside one
  // `act`. Its own report is the last thing it says; how long that takes depends on the
  // machine, so the limit only guards against a hang.
  await act(async () => {
    fireEvent.click(screen.getByText('Confirm Rotation'));
    await vi.waitFor(
      () => {
        expect(toasts().map(({ title }) => title)).toContain(ROTATED);
      },
      { timeout: WORK_END_LIMIT_MS },
    );
  });
  // A committed rotation remembers its key in the background. Left running, that would land
  // in the next test, whose account has the same address, and make its key an older one.
  await settleBusyPage();
  return toasts();
}
const toasts = (): Toast[] => mocks.toast.mock.calls.map(([toast]) => toast as Toast);
const setupCalls = (): Record<string, unknown>[] =>
  mocks.post.mock.calls
    .filter(([url]) => url === '/backup/setup')
    .map(([, body]) => body as Record<string, unknown>);

/** The one warning, with what is missing, what still works and the control that fixes it. */
function expectNotWrittenWarning(shown: Toast[]): void {
  const warning = shown.find(({ title }) => title === NOT_WRITTEN);
  expect(warning).toMatchObject({ type: 'warning' });
  expect(warning!.description).toMatch(/Change Backup Password on the Backup page/);
  expect(warning!.description).toMatch(/same password/);
  expect(warning!.description).toMatch(/failed, or could not be confirmed/);
  expect(warning!.description).toMatch(
    /still restore to this account with your current master password, but not to another one/,
  );
  // The rotation itself is reported as the success it was, and never as a failure.
  expect(shown).toContainEqual(expect.objectContaining({ title: ROTATED, type: 'success' }));
  expect(shown.filter(({ type }) => type === 'error')).toEqual([]);
  expect(shown.map(({ title }) => title)).not.toContain(NOT_GIVEN);
}

describe('a rotation whose backup copy could not be written again', () => {
  it('warns, with the remedy, when the server refuses the new copy', async () => {
    mocks.post.mockRejectedValue(new Error('503'));
    const shown = await rotate({ backupPassword: BACKUP_PASSWORD });
    expect(setupCalls()).toHaveLength(1);
    expectNotWrittenWarning(shown);
    expect(useAuthStore.getState().vaultKeyVersion).toBe(5);
  });

  it('warns when the backup password was replaced elsewhere during the rotation', async () => {
    mocks.bulkReEncrypt.mockImplementation(async (body: BulkReEncryptInput) => {
      commit(body);
      const other = await cryptoService.encryptBWK(
        cryptoService.generateBWK(),
        await digestKey('bek:another password'),
      );
      Object.assign(stored.backup, {
        encryptedBWK: other.encrypted,
        bwkIv: other.iv,
        bwkTag: other.tag,
      });
      return { data: { success: true } };
    });
    const shown = await rotate({ backupPassword: BACKUP_PASSWORD });
    expect(setupCalls()).toEqual([]);
    expectNotWrittenWarning(shown);
  });

  it.each([
    ['fails', () => Promise.reject(new Error('offline'))],
    ['is not a success', () => Promise.resolve({ data: { success: false } })],
  ])('warns when the account read after the commit %s', async (_case, answer) => {
    mocks.bulkReEncrypt.mockImplementation((body: BulkReEncryptInput) => {
      commit(body);
      mocks.getProfile.mockImplementation(answer);
      return Promise.resolve({ data: { success: true } });
    });
    const shown = await rotate({ backupPassword: BACKUP_PASSWORD });
    expect(setupCalls()).toEqual([]);
    expectNotWrittenWarning(shown);
  });

  it('warns after a rotation whose reply was lost, too', async () => {
    mocks.bulkReEncrypt.mockImplementation((body: BulkReEncryptInput) => {
      commit(body);
      return Promise.reject(
        Object.assign(new Error('Network Error'), { isAxiosError: true, code: 'ERR_NETWORK' }),
      );
    });
    mocks.post.mockRejectedValue(new Error('503'));
    expectNotWrittenWarning(await rotate({ backupPassword: BACKUP_PASSWORD }));
  });
});

describe('a rotation that another browser follows with its own before the account is read again', () => {
  // The account then stores the other rotation's key under a newer generation, and
  // perhaps its copy for the backups. This page's key is the one that was replaced.
  let theirs: { wrapper: Wrapper; copy: Record<string, string> };

  beforeEach(async () => {
    const key = await cryptoService.importVaultKey(cryptoService.generateVaultKey());
    const copy = await cryptoService.encryptVaultKeyWithBWK(key, rawBwk);
    theirs = {
      wrapper: await cryptoService.encryptVaultKey(key, mek),
      copy: {
        bwkEncryptedVaultKey: copy.encrypted,
        bwkVaultKeyIv: copy.iv,
        bwkVaultKeyTag: copy.tag,
      },
    };
  });

  /** The other browser's rotation, committed right after this page's own. */
  function followWith(part: Partial<Wrapper>): void {
    mocks.bulkReEncrypt.mockImplementation((body: BulkReEncryptInput) => {
      commit(body);
      stored.wrapper = { ...stored.wrapper, ...part };
      stored.vaultKeyVersion += 1;
      stored.backup = { ...stored.backup, ...theirs.copy };
      return Promise.resolve({ data: { success: true } });
    });
  }

  it('stores no copy of its replaced key over the newer one, and warns', async () => {
    followWith(theirs.wrapper);
    const shown = await rotate({ backupPassword: BACKUP_PASSWORD });
    // The server would take it: it names the generation the account has now.
    expect(setupCalls()).toEqual([]);
    expectNotWrittenWarning(shown);
  });

  it('does not clear the copy the other rotation stored, when no backup password was given', async () => {
    followWith(theirs.wrapper);
    const shown = await rotate();
    expect(setupCalls()).toEqual([]);
    expect(shown.map(({ title }) => title)).toEqual([NOT_GIVEN, ROTATED]);
  });

  it.each(['encrypted', 'iv', 'tag'] as const)(
    'takes the account for another key’s when only %s differs from what it sent',
    async (field) => {
      followWith({ [field]: theirs.wrapper[field] });
      const shown = await rotate({ backupPassword: BACKUP_PASSWORD });
      expect(setupCalls()).toEqual([]);
      expectNotWrittenWarning(shown);
    },
  );
});

describe('a rotation without the backup password', () => {
  it.each([
    ['answers', () => Promise.resolve({ data: { success: true } })],
    ['fails', () => Promise.reject(new Error('503'))],
  ])('asks for a backup password update when the clearing request %s', async (_case, answer) => {
    mocks.post.mockImplementation(answer);
    const shown = await rotate();
    expect(shown.map(({ title, type }) => ({ title, type }))).toEqual([
      { title: NOT_GIVEN, type: 'warning' },
      { title: ROTATED, type: 'success' },
    ]);
    // It carries no copy: none can be made without the backup password.
    expect(setupCalls()).toHaveLength(1);
    expect(setupCalls()[0]).not.toHaveProperty('bwkEncryptedVaultKey');
  });

  it('asks for it when the account read after the commit fails', async () => {
    mocks.bulkReEncrypt.mockImplementation((body: BulkReEncryptInput) => {
      commit(body);
      mocks.getProfile.mockRejectedValue(new Error('offline'));
      return Promise.resolve({ data: { success: true } });
    });
    expect((await rotate()).map(({ title }) => title)).toEqual([NOT_GIVEN, ROTATED]);
  });
});

describe('a rotation with nothing to warn about', () => {
  it('says only that it succeeded, and the copy it wrote opens to the new vault key', async () => {
    const shown = await rotate({ backupPassword: BACKUP_PASSWORD });
    expect(shown).toEqual([{ title: ROTATED, type: 'success' }]);
    const [body] = setupCalls();
    expect(body).toMatchObject({ vaultKeyVersion: 5 });
    const opened = await cryptoService.decryptVaultKeyWithBWK(
      body!.bwkEncryptedVaultKey as string,
      body!.bwkVaultKeyIv as string,
      body!.bwkVaultKeyTag as string,
      rawBwk,
    );
    const live = await crypto.subtle.exportKey('raw', useAuthStore.getState().vaultKey!);
    expect(new Uint8Array(opened)).toEqual(new Uint8Array(live));
  });

  it.each([
    ['read normally', false],
    ['that cannot be read after the commit', true],
  ])('says nothing about backups to an account without them, %s', async (_case, unreadable) => {
    stored.backup = { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false };
    mocks.bulkReEncrypt.mockImplementation((body: BulkReEncryptInput) => {
      commit(body);
      if (unreadable) mocks.getProfile.mockRejectedValue(new Error('offline'));
      return Promise.resolve({ data: { success: true } });
    });
    expect(await rotate()).toEqual([{ title: ROTATED, type: 'success' }]);
    expect(setupCalls()).toEqual([]);
  });
});
