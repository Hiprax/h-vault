/**
 * Comprehensive tests for SettingsPage and BackupSettingsPage.
 *
 * SettingsPage (~1171 lines, ~38% coverage):
 *  - Profile section (email, verified status)
 *  - Security section (change password, 2FA enable/disable)
 *  - Vault section (auto-lock, clipboard clear, vault key rotation)
 *  - Appearance section (theme selector)
 *  - Data section (export, import with JSON/CSV)
 *  - Account section (backup link)
 *  - Save Settings button
 *
 * BackupSettingsPage (~611 lines, ~35% coverage):
 *  - Loading state
 *  - Backup encryption setup (when not configured)
 *  - Backup configuration (auto-backup toggle, schedule, email)
 *  - Action buttons (save, trigger, download)
 *  - Restore from backup flow
 *  - Change backup password flow
 *  - Backup history display
 */

import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from 'vitest';
import { render, screen, fireEvent, waitFor, act, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import React from 'react';
import { deriveRowId } from '@hvault/shared';
import { firstSkippedHeadingLevel, headingLevels } from './support/documentOutline';
import { loadSettingsLazyModules } from './settingsLazyModules';

// ---------------------------------------------------------------------------
// Polyfill matchMedia for jsdom
// ---------------------------------------------------------------------------

vi.hoisted(() => {
  if (typeof globalThis.window !== 'undefined') {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
});

// ---------------------------------------------------------------------------
// Mock variables (hoisted so they can be referenced in vi.mock factories)
// ---------------------------------------------------------------------------

const {
  mockGetProfileApi,
  mockUpdateSettingsApi,
  mockChangePasswordApi,
  mockSetup2faApi,
  mockVerify2faApi,
  mockDisable2faApi,
  mockRegenerateBackupCodesApi,
  mockExportVaultApi,
  mockImportVaultApi,
  mockLoadNativeExport,
  mockToast,
  mockSetTheme,
  mockApiGet,
  mockApiPost,
  mockApiPut,
} = vi.hoisted(() => ({
  mockGetProfileApi: vi.fn(),
  mockUpdateSettingsApi: vi.fn(),
  mockChangePasswordApi: vi.fn(),
  mockSetup2faApi: vi.fn(),
  mockVerify2faApi: vi.fn(),
  mockDisable2faApi: vi.fn(),
  mockRegenerateBackupCodesApi: vi.fn(),
  mockExportVaultApi: vi.fn(),
  mockImportVaultApi: vi.fn(),
  mockLoadNativeExport: vi.fn(),
  mockToast: vi.fn(),
  mockSetTheme: vi.fn(),
  mockApiGet: vi.fn(),
  mockApiPost: vi.fn(),
  mockApiPut: vi.fn(),
}));

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));

/**
 * The cryptoService stub's defaults, in ONE place: the factory arms each stub with
 * them once, and `resetCryptoServiceStub()` resets and re-arms every stub before
 * each test. `vi.clearAllMocks()` alone clears calls but KEEPS an implementation a
 * test installed, and this file runs shuffled, so a test's `decryptData` or
 * `vaultKeyEqualsRaw` override used to decide what whichever test the seed ran
 * next saw (measured under `test:flake`: seeds 1338, 1344 and 1346 failed "seals
 * a native item again..." on the previous test's decryptor).
 */
const cryptoServiceDefaults = vi.hoisted(() => ({
  deriveKeys: (fn: Mock) =>
    fn.mockResolvedValue({
      masterEncryptionKey: new Uint8Array(32),
      authKey: new Uint8Array(32),
    }),
  getAuthHash: (fn: Mock) => fn.mockReturnValue('mock-auth-hash'),
  generateVaultKey: (fn: Mock) => fn,
  encryptVaultKey: (fn: Mock) =>
    fn.mockResolvedValue({
      encrypted: 'enc',
      iv: 'iv',
      tag: 'tag',
    }),
  decryptVaultKey: (fn: Mock) => fn,
  importVaultKey: (fn: Mock) => fn.mockResolvedValue(new Uint8Array(32)),
  vaultKeyEqualsRaw: (fn: Mock) => fn.mockResolvedValue(true),
  encryptData: (fn: Mock) =>
    fn.mockResolvedValue({
      encrypted: 'enc',
      iv: 'iv',
      tag: 'tag',
    }),
  decryptData: (fn: Mock) => fn.mockResolvedValue('decrypted'),
  encryptDataWithAad: (fn: Mock) =>
    fn.mockResolvedValue({
      encrypted: 'bound',
      iv: 'iv',
      tag: 'tag',
    }),
  clearKey: (fn: Mock) => fn,
  clearCryptoKey: (fn: Mock) => fn.mockResolvedValue(undefined),
  rotateVaultKey: (fn: Mock) =>
    fn.mockResolvedValue({
      newVaultKey: new Uint8Array(32),
      encrypted: 'newEnc',
      iv: 'newIv',
      tag: 'newTag',
    }),
  generateSalt: (fn: Mock) => fn.mockReturnValue(new Uint8Array(16)),
  deriveBEK: (fn: Mock) => fn.mockResolvedValue(new Uint8Array(32)),
  generateBWK: (fn: Mock) => fn.mockReturnValue(new Uint8Array(32)),
  encryptBWK: (fn: Mock) =>
    fn.mockResolvedValue({
      encrypted: 'encBWK',
      iv: 'bwkIv',
      tag: 'bwkTag',
    }),
  encryptVaultKeyWithBWK: (fn: Mock) =>
    fn.mockResolvedValue({
      encrypted: 'bwkEncVK',
      iv: 'bwkVKIv',
      tag: 'bwkVKTag',
    }),
  decryptVaultKeyWithBWK: (fn: Mock) => fn.mockResolvedValue(new Uint8Array(32)),
  decryptBWK: (fn: Mock) => fn.mockResolvedValue(new Uint8Array(32)),
  computeBackupHmac: (fn: Mock) => fn.mockResolvedValue('mock-integrity-hmac'),
  base64ToArrayBuffer: (fn: Mock) => fn.mockReturnValue(new Uint8Array(16)),
  arrayBufferToBase64: (fn: Mock) => fn.mockReturnValue('base64salt'),
}));

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: Object.fromEntries(
    Object.entries(cryptoServiceDefaults).map(([name, arm]) => [name, arm(vi.fn())]),
  ),
}));

vi.mock('../src/services/api/authApi', () => ({
  registerApi: vi.fn(),
  loginApi: vi.fn(),
  login2faApi: vi.fn(),
  logoutApi: vi.fn(),
  lockApi: vi.fn().mockResolvedValue({ data: { success: true } }),
}));

vi.mock('../src/services/api/vaultApi', () => ({
  listItemsApi: vi.fn(),
  createItemApi: vi.fn(),
  updateItemApi: vi.fn(),
  deleteItemApi: vi.fn(),
  permanentDeleteApi: vi.fn(),
  emptyTrashApi: vi.fn(),
  restoreItemApi: vi.fn(),
  listFoldersApi: vi.fn(),
  createFolderApi: vi.fn(),
  updateFolderApi: vi.fn(),
  deleteFolderApi: vi.fn(),
  listTrashApi: vi.fn(),
  reorderFolderApi: vi.fn(),
  bulkDeleteApi: vi.fn(),
  bulkMoveApi: vi.fn(),
  bulkReEncryptApi: vi.fn(),
}));

vi.mock('../src/services/api/userApi', () => ({
  getProfileApi: (...args: unknown[]) => mockGetProfileApi(...args),
  updateSettingsApi: (...args: unknown[]) => mockUpdateSettingsApi(...args),
  changePasswordApi: (...args: unknown[]) => mockChangePasswordApi(...args),
  setup2faApi: (...args: unknown[]) => mockSetup2faApi(...args),
  verify2faApi: (...args: unknown[]) => mockVerify2faApi(...args),
  disable2faApi: (...args: unknown[]) => mockDisable2faApi(...args),
  regenerateBackupCodesApi: (...args: unknown[]) => mockRegenerateBackupCodesApi(...args),
  exportVaultApi: (...args: unknown[]) => mockExportVaultApi(...args),
  importVaultApi: (...args: unknown[]) => mockImportVaultApi(...args),
}));

// The REAL file builder, behind a stub only so one test can refuse the chunk.
vi.mock('../src/services/export/loadNativeExport', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/services/export/loadNativeExport')>();
  mockLoadNativeExport.mockImplementation(actual.loadNativeExport);
  return { loadNativeExport: () => mockLoadNativeExport() };
});

vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  // Spread the real module so exports it grows (the error class, the
  // classifier) stay real; only the IndexedDB-backed singleton is faked.
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    // `setUser` is not optional plumbing and the double must carry it. `authStore`
    // awaits it as the FIRST statement of the try/catch that scopes the offline
    // database to the account signing in — the control that stops one account
    // reading another's cached ciphertext — so a double without it calls
    // `undefined(...)`, throws synchronously, and takes the catch branch before
    // `clear()` is reached either. Nothing here asserts that branch; what it cost
    // was a `TypeError` in the run's output and a login path quietly exercising its
    // failure arm. The real scoping behaviour is tested against the unmocked module
    // in `offlineCache.test.ts`.
    setUser: vi.fn().mockResolvedValue(undefined),
    cacheItems: vi.fn().mockResolvedValue(undefined),
    cacheFolders: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    getCachedFolders: vi.fn().mockResolvedValue([]),
    clear: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  api: {
    get: (...args: unknown[]) => mockApiGet(...args),
    post: (...args: unknown[]) => mockApiPost(...args),
    put: (...args: unknown[]) => mockApiPut(...args),
    delete: vi.fn(),
    interceptors: {
      request: { use: vi.fn() },
      response: { use: vi.fn() },
    },
    defaults: { headers: { common: {} } },
  },
}));

vi.mock('../src/hooks/useUserSettings', () => ({
  useUserSettings: vi.fn().mockReturnValue({
    autoLockTimeout: 15,
    clipboardClearTimeout: 30,
    theme: 'system',
  }),
  clearSettingsCache: vi.fn(),
}));

vi.mock('../src/hooks/useAutoLock', () => ({
  useAutoLock: vi.fn(),
}));

vi.mock('../src/hooks/useKeyboardShortcuts', () => ({
  useKeyboardShortcuts: vi.fn(),
}));

vi.mock('../src/hooks/useClipboardCountdown', () => ({
  useClipboardCountdown: vi.fn().mockReturnValue({
    startCountdown: vi.fn(),
    stopCountdown: vi.fn(),
  }),
}));

vi.mock('../src/components/ui/Toast', () => ({
  useToast: vi.fn().mockReturnValue({
    toast: (...args: unknown[]) => mockToast(...args),
    dismiss: vi.fn(),
    update: vi.fn(),
  }),
  ToastProvider: ({ children }: { children: React.ReactNode }) =>
    React.createElement(React.Fragment, null, children),
  Toaster: () => null,
}));

vi.mock('@hvault/shared', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('@hvault/shared');
  return {
    ...actual,
    KDF_ITERATIONS: 600_000,
    KDF_ALGORITHM: 'PBKDF2',
    ENCRYPTION_VERSION: 1,
  };
});

vi.mock('qrcode', () => ({
  default: {
    toDataURL: vi.fn().mockResolvedValue('data:image/png;base64,mockqr'),
  },
}));

// Mock the LAZY LOADER as well as the library, delegating to whatever this file
// mocked `zxcvbn` to be. `lazyZxcvbn` caches the resolved library in a
// module-level binding, and the pages that gate on strength call `getZxcvbn()`
// from both a mount effect and a submit handler — two concurrent cold dynamic
// imports racing for one cache slot, where a win by the unmocked module makes
// every later assertion in the file score against the REAL zxcvbn. Order used to
// hide it; `sequence.shuffle` does not.
vi.mock('../src/lib/lazyZxcvbn', async () => {
  const zxcvbn = await import('zxcvbn');
  return { getZxcvbn: () => Promise.resolve(zxcvbn.default) };
});

vi.mock('zxcvbn', () => ({
  default: (password?: string) => {
    if (!password) return { score: 0, feedback: { warning: '', suggestions: [] } };
    if (password.length <= 5)
      return { score: 0, feedback: { warning: 'Very weak', suggestions: [] } };
    if (password.length <= 8) return { score: 2, feedback: { warning: 'Fair', suggestions: [] } };
    if (password.length <= 12) return { score: 3, feedback: { warning: '', suggestions: [] } };
    return { score: 4, feedback: { warning: '', suggestions: [] } };
  },
}));

// ---------------------------------------------------------------------------
// Store imports (after mocks)
// ---------------------------------------------------------------------------

import { useAuthStore } from '../src/stores/authStore';
import { useUIStore } from '../src/stores/uiStore';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { clearSettingsCache } from '../src/hooks/useUserSettings';
import { settleImportFlow } from './support/settleImport';
import { settleBusyPage } from './support/settlePage';
import { accessTokenFor } from './support/accessTokens.js';
import { loadBeforeTests } from './support/loadBeforeTests';

/** Resets every cryptoService stub and re-arms its default (see `cryptoServiceDefaults`). */
function resetCryptoServiceStub(): void {
  const stubs = cryptoService as unknown as Record<string, Mock>;
  for (const [name, arm] of Object.entries(cryptoServiceDefaults)) {
    const stub = stubs[name];
    if (stub === undefined) throw new Error(`cryptoService has no stub named ${name}`);
    arm(stub.mockReset());
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function renderWithRouter(ui: React.ReactElement) {
  return render(<MemoryRouter>{ui}</MemoryRouter>);
}

const defaultProfile = {
  email: 'test@example.com',
  emailVerified: true,
  twoFactorEnabled: false,
  // The version this session holds: the account was not rotated anywhere else.
  vaultKeyVersion: 2,
  settings: {
    autoLockTimeout: 15,
    clipboardClearTimeout: 30,
    theme: 'system' as const,
    backup: {
      enabled: false,
      scheduleHour: 3,
      backupEmails: [],
      isConfigured: false,
    },
  },
};

/**
 * What the account stores once a rotation of this page has committed: the wrapper it
 * sent (`rotateVaultKey` above). The page writes the backup's copy only while it does.
 */
const COMMITTED_WRAPPER = {
  encryptedVaultKey: 'newEnc',
  vaultKeyIv: 'newIv',
  vaultKeyTag: 'newTag',
  // The first generation above an account that has stored no binding.
  vaultKeyBinding: { epochId: 'legacy', generation: 1 },
};

function setupDefaultProfileMock(overrides: Record<string, unknown> = {}) {
  mockGetProfileApi.mockResolvedValue({
    data: {
      success: true,
      data: { ...defaultProfile, ...overrides },
    },
  });
}

// ==========================================================================
// 1 - SettingsPage
// ==========================================================================

/** This session's own account: every imported row's id is derived from it. */
const USER_ID = '65a1b2c3d4e5f60718293a4b';

/**
 * A server that stores every insert where its nonce says, answering with the ids
 * `deriveRowId` gives them, in insert order, exactly as the real one does. The
 * page refuses an import whose answer names any other id.
 */
function acceptImport(counts: { insertedCount: number; updatedCount: number }) {
  return async (body: { operations: { inserts: { idNonce?: string }[] } }) => ({
    data: {
      success: true,
      data: {
        ...counts,
        insertedIds: await Promise.all(
          body.operations.inserts.map((insert) => deriveRowId(USER_ID, insert.idNonce ?? '')),
        ),
      },
    },
  });
}

/** An empty, well-formed first page — enough for `fetchItems()` to complete. */
const EMPTY_ITEMS_PAGE = {
  data: {
    success: true,
    data: [],
    pagination: { page: 1, limit: 200, total: 0, totalPages: 1 },
  },
};

/**
 * Answer `GET /config` for a server that stores no documents.
 *
 * The rotation asks `readDocumentsConfigFresh` whether this server has a document
 * store, and refuses to go on when the answer cannot be determined: an empty
 * documents leg is a CLAIM that the account holds none, and only a server that
 * actually said so licenses it. Without an answer here the rotation aborts before
 * the backup-key step these tests are about — correctly, which is why the fix is to
 * answer rather than to loosen anything.
 *
 * `{ enabled: false }` because these tests hold no documents. The document leg
 * itself is covered in `coverage-settings-page.test.tsx`, which stubs the reader
 * per test.
 */
function answerConfigWithoutDocuments(): void {
  mockApiGet.mockImplementation((url: string) =>
    url === '/config'
      ? Promise.resolve({
          data: {
            success: true,
            data: { fileEncryption: { maxSizeMB: 100 }, documents: { enabled: false } },
          },
        })
      : Promise.resolve({ data: {} }),
  );
}

loadBeforeTests(
  loadSettingsLazyModules,
  () => import('../src/pages/SettingsPage'),
  () => import('../src/pages/BackupSettingsPage'),
);

describe('SettingsPage', () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    // What this device remembers of the account numbers the keys it seals.
    localStorage.clear();
    resetCryptoServiceStub();
    setupDefaultProfileMock();
    // Import resolves conflicts client-side against the WHOLE vault, so it loads
    // the item list before deciding anything. Without a well-formed page here the
    // load fails and the import aborts before sending — by design.
    const { listItemsApi } = await import('../src/services/api/vaultApi');
    vi.mocked(listItemsApi).mockResolvedValue(EMPTY_ITEMS_PAGE as never);
    mockRegenerateBackupCodesApi.mockResolvedValue({
      data: { success: true, data: { backupCodes: [] } },
    });

    useAuthStore.setState({
      accessToken: accessTokenFor(USER_ID),
      user: { userId: USER_ID, email: 'test@example.com' },
      isAuthenticated: true,
      isLocked: false,
      vaultKey: new Uint8Array(32) as unknown as CryptoKey,
      mek: new Uint8Array(32) as unknown as CryptoKey,
      encryptedVaultKeyData: null,
      // Deliberately NOT zero: the generation a write claims has to be the one
      // this session recorded with its key, and a base of 0 would let a
      // hard-coded or defaulted number pass as correct.
      vaultKeyVersion: 2,
      twoFactorRequired: false,
      tempToken: null,
    });

    // Store setTheme mock - do not delegate to real implementation to avoid recursion
    useUIStore.setState({ theme: 'system', setTheme: mockSetTheme });
  });

  // An import's tail (summary toast, `fetchItems()`) must run inside the test that
  // started it, never inside the next one: see `settleImportFlow`. So must the end of a
  // password change or a rotation.
  afterEach(settleImportFlow);
  afterEach(settleBusyPage);

  async function renderSettings() {
    const { default: SettingsPage } = await import('../src/pages/SettingsPage');
    let result: ReturnType<typeof render>;
    await act(async () => {
      result = renderWithRouter(<SettingsPage />);
    });
    return result!;
  }

  // ---- Rendering / Smoke Tests ----

  it('renders the Settings heading after loading', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Settings')).toBeInTheDocument();
    });
  });

  it('shows loading spinner while profile is being fetched', async () => {
    mockGetProfileApi.mockReturnValue(new Promise(() => {}));
    const { default: SettingsPage } = await import('../src/pages/SettingsPage');

    const { container } = render(
      <MemoryRouter>
        <SettingsPage />
      </MemoryRouter>,
    );

    // The profile request above is held pending, and it is what keeps the spinner
    // on screen. The page fires OTHER work on mount, though, and each of those
    // applies itself in a `.then` that in a synchronous case lands after the body
    // has finished and outside `act(...)`. Settled here: the held request means
    // the spinner cannot go away, so the assertion below is unchanged.
    await act(async () => {
      await Promise.resolve();
    });

    const spinner = container.querySelector('.animate-spin');
    expect(spinner).toBeTruthy();
  });

  it('shows error toast when profile fetch fails', async () => {
    mockGetProfileApi.mockRejectedValue(new Error('Network error'));
    await renderSettings();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to load profile', type: 'error' }),
      );
    });
  });

  // ---- Profile Section ----

  it('displays profile email after loading', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('test@example.com')).toBeInTheDocument();
    });
  });

  it('displays "Verified" when email is verified', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Verified')).toBeInTheDocument();
    });
  });

  it('displays "Not verified" when email is not verified', async () => {
    setupDefaultProfileMock({ emailVerified: false });
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Not verified')).toBeInTheDocument();
    });
  });

  // ---- Invitations ----

  it('offers to invite someone only to an account the server lists as an inviter', async () => {
    setupDefaultProfileMock({ canInvite: true });
    await renderSettings();
    expect(await screen.findByText('Invite someone')).toBeInTheDocument();
    expect(screen.getByLabelText('Invitee email')).toBeInTheDocument();
  });

  it.each([
    ['false', { canInvite: false }],
    ['absent (an older server)', {}],
  ])('shows no invitation card when canInvite is %s', async (_label, overrides) => {
    setupDefaultProfileMock(overrides);
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('test@example.com')).toBeInTheDocument();
    });
    expect(screen.queryByText('Invite someone')).toBeNull();
  });

  // ---- The address the account cards derive with (CRY-3) ----

  describe('the account cards derive with the address typed at sign-in', () => {
    // The address is the salt of the master password. One a profile reply could
    // choose would have the password hashed under a salt the server picked.
    beforeEach(() => {
      useAuthStore.setState({ user: { userId: USER_ID, email: 'typed@example.com' } });
      setupDefaultProfileMock({ canInvite: true, email: 'profile@example.com' });
    });

    it('when minting an invitation', async () => {
      await renderSettings();
      fireEvent.change(await screen.findByLabelText('Invitee email'), {
        target: { value: 'friend@example.org' },
      });
      fireEvent.change(screen.getByLabelText('Your master password'), {
        target: { value: 'my master password' },
      });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Create invitation' }));
      });

      expect(vi.mocked(cryptoService.deriveKeys).mock.calls).toEqual([
        ['my master password', 'typed@example.com'],
      ]);
    });

    it('when turning off a critical security email', async () => {
      setupDefaultProfileMock({ email: 'profile@example.com' });
      await renderSettings();
      fireEvent.click(await screen.findByRole('checkbox', { name: /^Master password changed/ }));
      fireEvent.change(screen.getByLabelText(/Your master password/), {
        target: { value: 'my master password' },
      });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Turn off/ }));
      });

      expect(vi.mocked(cryptoService.deriveKeys).mock.calls).toEqual([
        ['my master password', 'typed@example.com'],
      ]);
    });

    it('and are not shown at all without a signed-in user, rather than fall back to the reply', async () => {
      useAuthStore.setState({ user: null });
      await renderSettings();
      await waitFor(() => screen.getByText('Master Password'));

      expect(screen.queryByText('Invite someone')).toBeNull();
      expect(screen.queryByRole('checkbox', { name: /^Master password changed/ })).toBeNull();
    });
  });

  // ---- Security Section: Change Password ----

  it('reveals the change password form when Change is clicked', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));

    expect(screen.getByPlaceholderText('Current master password')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('New master password')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('Confirm new password')).toBeInTheDocument();
  });

  it('shows password strength indicator when new password is typed', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));
    fireEvent.change(screen.getByPlaceholderText('New master password'), {
      target: { value: 'StrongPassword1!' },
    });

    await waitFor(() => {
      expect(screen.getByText('Very strong')).toBeInTheDocument();
    });
  });

  it('calls changePasswordApi with the correctly-derived payload on successful password change', async () => {
    mockChangePasswordApi.mockResolvedValue({ data: { success: true } });
    setupDefaultProfileMock({ vaultKeyVersion: 5 });

    // Make key derivation password/MEK-dependent (the shared mock otherwise
    // returns identical fixed values for every call, so current vs new authHash
    // and old vs new MEK would be indistinguishable). `Once` variants auto-revert
    // to the default impl afterward, so no other test is contaminated.
    // Call order in handleChangePassword: deriveKeys(current) → deriveKeys(new);
    // getAuthHash(currentAuthKey) → getAuthHash(newAuthKey);
    // encryptVaultKey(vaultKey, newMek).
    vi.mocked(cryptoService.deriveKeys)
      .mockResolvedValueOnce({
        masterEncryptionKey: 'mek-old' as unknown as CryptoKey,
        authKey: 'ak-old' as unknown as ArrayBuffer,
      })
      .mockResolvedValueOnce({
        masterEncryptionKey: 'mek-new' as unknown as CryptoKey,
        authKey: 'ak-new' as unknown as ArrayBuffer,
      });
    vi.mocked(cryptoService.getAuthHash)
      .mockReturnValueOnce('hash-old')
      .mockReturnValueOnce('hash-new');
    vi.mocked(cryptoService.encryptVaultKey).mockImplementationOnce(
      async (_vaultKey: CryptoKey, mek: CryptoKey) => ({
        encrypted: `enc-${String(mek)}`,
        iv: 'new-iv',
        tag: 'new-tag',
      }),
    );

    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'OldPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New master password'), {
      target: { value: 'NewStrongPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm new password'), {
      target: { value: 'NewStrongPass1!' },
    });

    fireEvent.click(screen.getByText('Change Password'));

    await waitFor(() => {
      expect(mockChangePasswordApi).toHaveBeenCalledTimes(1);
    });

    // currentAuthHash MUST come from the OLD password, newAuthHash from the NEW,
    // and the vault key MUST be re-wrapped with the NEW MEK. Swapping the auth
    // hashes, or wrapping with the old MEK, now fails here.
    expect(mockChangePasswordApi).toHaveBeenCalledWith({
      currentAuthHash: 'hash-old',
      newAuthHash: 'hash-new',
      newEncryptedVaultKey: 'enc-mek-new',
      newVaultKeyBinding: { epochId: 'legacy', generation: 1, iv: 'new-iv' },
      newVaultKeyTag: 'new-tag',
      // And it MUST say which vault key that wrapper was built from. Without it
      // the server cannot tell a wrapper for the live key from one for a key a
      // rotation elsewhere has already replaced, and storing the latter destroys
      // the only copy of the live one. The account's number, from the same answer as the
      // wrapper that was just checked, and not this session's (2).
      vaultKeyVersion: 5,
    });
  });

  it('shows error toast when passwords do not match', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'OldPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New master password'), {
      target: { value: 'NewStrongPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm new password'), {
      target: { value: 'DifferentPass1!' },
    });

    fireEvent.click(screen.getByText('Change Password'));

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Passwords do not match', type: 'error' }),
      );
    });
  });

  it('shows error toast when new password is too weak', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'old' },
    });
    fireEvent.change(screen.getByPlaceholderText('New master password'), {
      target: { value: 'short' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm new password'), {
      target: { value: 'short' },
    });

    fireEvent.click(screen.getByText('Change Password'));

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: expect.stringContaining('too weak') as string }),
      );
    });
  });

  it('hides change password form when Cancel is clicked', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));
    expect(screen.getByPlaceholderText('Current master password')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Cancel'));
    expect(screen.queryByPlaceholderText('Current master password')).not.toBeInTheDocument();
  });

  it('shows error toast when changePasswordApi fails', async () => {
    mockChangePasswordApi.mockRejectedValue(new Error('Server error'));
    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'OldPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New master password'), {
      target: { value: 'NewStrongPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm new password'), {
      target: { value: 'NewStrongPass1!' },
    });
    fireEvent.click(screen.getByText('Change Password'));

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to change password', type: 'error' }),
      );
    });
  });

  // ---- Security Section: 2FA ----

  it('shows 2FA as Disabled when twoFactorEnabled is false', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Disabled')).toBeInTheDocument();
    });
  });

  it('shows Enable button when 2FA is disabled', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Enable')).toBeInTheDocument();
    });
  });

  it('shows 2FA as Enabled and Disable button when twoFactorEnabled is true', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Enabled')).toBeInTheDocument();
      expect(screen.getByText('Disable')).toBeInTheDocument();
    });
  });

  it('opens 2FA setup dialog when Enable is clicked', async () => {
    mockSetup2faApi.mockResolvedValue({
      data: {
        success: true,
        data: { secret: 'JBSWY3DPEHPK3PXP', qrCodeDataUrl: 'otpauth://totp/test' },
      },
    });
    await renderSettings();
    await waitFor(() => screen.getByText('Enable'));

    // Click Enable — now shows password prompt first (Task 1.3)
    await act(async () => {
      fireEvent.click(screen.getByText('Enable'));
    });

    // Enter master password and click Continue
    await waitFor(() => screen.getByPlaceholderText('Master password'));
    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'test-password' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Continue'));
    });

    await waitFor(() => {
      expect(screen.getByText(/Scan the QR code/)).toBeInTheDocument();
      expect(screen.getByPlaceholderText('6-digit code')).toBeInTheDocument();
    });
  });

  it('shows error toast when 2FA setup fails', async () => {
    mockSetup2faApi.mockRejectedValue(new Error('Setup failed'));
    await renderSettings();
    await waitFor(() => screen.getByText('Enable'));

    // Click Enable — now shows password prompt first (Task 1.3)
    await act(async () => {
      fireEvent.click(screen.getByText('Enable'));
    });

    // Enter master password and click Continue
    await waitFor(() => screen.getByPlaceholderText('Master password'));
    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'test-password' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Continue'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Incorrect password or failed to start 2FA setup',
          type: 'error',
        }),
      );
    });
  });

  const issuedCodes = [
    'code1111',
    'code2222',
    'code3333',
    'code4444',
    'code5555',
    'code6666',
    'code7777',
    'code8888',
  ];

  /** Turns 2FA on through the page, up to the server's `answer` to the code. */
  async function turnOn2fa(answer: Record<string, unknown>): Promise<void> {
    mockSetup2faApi.mockResolvedValue({
      data: {
        success: true,
        data: { secret: 'JBSWY3DPEHPK3PXP', qrCodeDataUrl: 'otpauth://totp/test' },
      },
    });
    mockVerify2faApi.mockResolvedValue({ data: { success: true, ...answer } });
    // After verification, profile is reloaded with 2FA enabled
    const reloadProfile = { ...defaultProfile, twoFactorEnabled: true };
    mockGetProfileApi
      .mockResolvedValueOnce({ data: { success: true, data: defaultProfile } })
      .mockResolvedValueOnce({ data: { success: true, data: reloadProfile } });

    await renderSettings();
    await waitFor(() => screen.getByText('Enable'));

    // Click Enable — now shows password prompt first (Task 1.3)
    await act(async () => {
      fireEvent.click(screen.getByText('Enable'));
    });

    // Enter master password and click Continue
    await waitFor(() => screen.getByPlaceholderText('Master password'));
    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'test-password' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Continue'));
    });

    await waitFor(() => screen.getByPlaceholderText('6-digit code'));
    // Said before the code is sent, not after the other devices are out.
    expect(screen.getByText(/This signs out your other devices\./)).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText('6-digit code'), {
      target: { value: '123456' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Verify'));
    });
  }

  async function expectCodesShown(): Promise<void> {
    await waitFor(() => {
      expect(screen.getByText('Save Your Backup Codes')).toBeInTheDocument();
      expect(screen.getByText('code1111')).toBeInTheDocument();
      expect(screen.getByText('code8888')).toBeInTheDocument();
    });
  }

  it('verifies 2FA code successfully', async () => {
    await turnOn2fa({ data: { backupCodes: issuedCodes } });

    await waitFor(() => {
      expect(mockVerify2faApi).toHaveBeenCalledWith({ code: '123456' });
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: '2FA enabled successfully', type: 'success' }),
      );
    });

    // Backup codes dialog should be displayed
    await expectCodesShown();
    expect(mockToast).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'warning' }));
  });

  it('shows the backup codes and a warning when the other devices could not be signed out', async () => {
    await turnOn2fa({
      message: 'Two-factor authentication enabled, but your other devices could not be signed out',
      data: { backupCodes: issuedCodes, otherSessionsEnded: false },
    });

    await expectCodesShown();
    expect(mockToast).toHaveBeenCalledWith({
      title: '2FA enabled, but your other devices could not be signed out',
      description: 'End their sessions on the Active Sessions page.',
      type: 'warning',
      duration: 15_000,
    });
    // Never both: the plain success is what used to hide it.
    expect(mockToast).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'success' }));
  });

  it('shows disable 2FA form when Disable is clicked', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();
    await waitFor(() => screen.getByText('Disable'));

    fireEvent.click(screen.getByText('Disable'));

    expect(
      screen.getByText(/Enter your master password and a 2FA code to disable/),
    ).toBeInTheDocument();
  });

  it('calls disable2faApi with entered code and password', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');
    setupDefaultProfileMock({ twoFactorEnabled: true });
    mockDisable2faApi.mockResolvedValue({ data: { success: true } });
    mockGetProfileApi
      .mockResolvedValueOnce({
        data: { success: true, data: { ...defaultProfile, twoFactorEnabled: true } },
      })
      .mockResolvedValueOnce({ data: { success: true, data: defaultProfile } });

    await renderSettings();
    await waitFor(() => screen.getByText('Disable'));

    fireEvent.click(screen.getByText('Disable'));

    const passwordInput = screen.getByPlaceholderText('Master password');
    fireEvent.change(passwordInput, { target: { value: 'mypassword' } });

    const codeInputs = screen.getAllByPlaceholderText('6-digit code');
    fireEvent.change(codeInputs[0]!, { target: { value: '654321' } });

    await act(async () => {
      fireEvent.click(screen.getByText('Disable 2FA'));
    });

    await waitFor(() => {
      expect(mockDisable2faApi).toHaveBeenCalledWith({
        code: '654321',
        password: 'mock-auth-hash',
      });
    });

    // The derived auth key must be zeroed after the hash is computed
    // (parity with every other key-deriving handler).
    expect(cryptoService.clearKey).toHaveBeenCalled();
  });

  it('hides disable 2FA form when Cancel is clicked', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();
    await waitFor(() => screen.getByText('Disable'));

    fireEvent.click(screen.getByText('Disable'));
    expect(
      screen.getByText(/Enter your master password and a 2FA code to disable/),
    ).toBeInTheDocument();

    // There may be multiple Cancel buttons, pick the one in the 2FA section
    const cancelButtons = screen.getAllByText('Cancel');
    fireEvent.click(cancelButtons[cancelButtons.length - 1]!);

    expect(
      screen.queryByText(/Enter your master password and a 2FA code to disable/),
    ).not.toBeInTheDocument();
  });

  // ---- Security Section: Links ----

  it('renders Active Sessions link', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Active Sessions')).toBeInTheDocument();
    });
  });

  it('renders Audit Log link', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Audit Log')).toBeInTheDocument();
    });
  });

  // ---- Vault Section ----

  it('renders auto-lock timeout input', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Auto-lock timeout (minutes)')).toBeInTheDocument();
    });
  });

  it('renders clipboard clear timeout input', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Clipboard clear (seconds)')).toBeInTheDocument();
    });
  });

  it.each([
    [
      'Help: what rotating the vault key does',
      'Vault key rotation, explained',
      'What happens when you rotate',
    ],
    [
      'Help: sealing entries to their place',
      'Entry sealing, explained',
      'What it protects against',
    ],
    [
      'Help: locking when the tab is hidden',
      'Locking a hidden tab, explained',
      'What counts as hidden',
    ],
  ])('opens the explanation behind "%s" next to its row', async (label, title, firstSection) => {
    await renderSettings();
    const trigger = await screen.findByRole('button', { name: label });
    expect(trigger).toHaveAttribute('aria-expanded', 'false');

    fireEvent.click(trigger);

    const panel = await screen.findByRole('dialog', { name: title });
    expect(trigger).toHaveAttribute('aria-expanded', 'true');
    // The lazy body arrives inside the panel.
    expect(
      await within(panel).findByRole('heading', { level: 3, name: firstSection }),
    ).toBeInTheDocument();
    // The row's own exact texts are untouched by the button beside them.
    expect(screen.getByLabelText('Lock when the tab is hidden')).toHaveAttribute(
      'id',
      'lock-on-hidden',
    );
  });

  it('renders Rotate Vault Key button', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Rotate Key')).toBeInTheDocument();
    });
  });

  it('opens vault key rotation confirmation dialog', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Rotate Key'));

    fireEvent.click(screen.getByText('Rotate Key'));

    await waitFor(() => {
      // "Rotate Vault Key" appears both in the page section heading and in the dialog title
      const matches = screen.getAllByText('Rotate Vault Key');
      expect(matches.length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText(/This will generate a new vault key/)).toBeInTheDocument();
      expect(screen.getByPlaceholderText('Master password')).toBeInTheDocument();
    });
  });

  it('shows backup password field in rotation dialog when backup is configured', async () => {
    setupDefaultProfileMock({
      settings: {
        autoLockTimeout: 15,
        clipboardClearTimeout: 30,
        theme: 'system',
        backup: {
          enabled: true,
          scheduleHour: 3,
          backupEmails: [],
          isConfigured: true,
          encryptedBWK: 'bwk',
          bwkIv: 'iv',
          bwkTag: 'tag',
          bwkSalt: 'salt',
        },
      },
    });
    await renderSettings();
    await waitFor(() => screen.getByText('Rotate Key'));

    fireEvent.click(screen.getByText('Rotate Key'));

    await waitFor(() => {
      expect(screen.getByPlaceholderText('Backup password')).toBeInTheDocument();
      expect(
        screen.getByText(/Enter your backup password to maintain cross-account restore/),
      ).toBeInTheDocument();
    });
  });

  it('does not show backup password field when backup is not configured', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Rotate Key'));

    fireEvent.click(screen.getByText('Rotate Key'));

    await waitFor(() => {
      expect(screen.getByPlaceholderText('Master password')).toBeInTheDocument();
    });
    expect(screen.queryByPlaceholderText('Backup password')).not.toBeInTheDocument();
  });

  it('vault key rotation includes authHash in backup setup call', async () => {
    const { listItemsApi, listTrashApi, listFoldersApi, bulkReEncryptApi } =
      await import('../src/services/api/vaultApi');

    (listItemsApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [], pagination: { totalPages: 1 } },
    });
    (listTrashApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [], pagination: { totalPages: 1 } },
    });
    (listFoldersApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [] },
    });
    (bulkReEncryptApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true },
    });

    // Profile with backup configured (returned when rotation checks backup state)
    const backupProfile = {
      success: true,
      data: {
        ...defaultProfile,
        settings: {
          ...defaultProfile.settings,
          backup: {
            enabled: true,
            scheduleHour: 3,
            backupEmails: [],
            isConfigured: true,
            encryptedBWK: 'bwk',
            bwkIv: 'iv',
            bwkTag: 'tag',
            bwkSalt: 'salt',
          },
        },
      },
    };

    // Page load, then the read before the rotation, then the one in its step 5.
    mockGetProfileApi
      .mockResolvedValueOnce({ data: { success: true, data: defaultProfile } })
      .mockResolvedValueOnce({ data: { success: true, data: defaultProfile } })
      .mockResolvedValueOnce({
        data: { ...backupProfile, data: { ...backupProfile.data, ...COMMITTED_WRAPPER } },
      });

    answerConfigWithoutDocuments();
    mockApiPost.mockResolvedValue({ data: { success: true } });

    await renderSettings();
    await waitFor(() => screen.getByText('Rotate Key'));

    fireEvent.click(screen.getByText('Rotate Key'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'TestPassword123!' },
    });
    fireEvent.click(screen.getByText('Confirm Rotation'));

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith(
        '/backup/setup',
        expect.objectContaining({ authHash: 'mock-auth-hash' }),
      );
    });
  });

  it('vault key rotation re-encrypts vault key with BWK when backup password provided', async () => {
    const { listItemsApi, listTrashApi, listFoldersApi, bulkReEncryptApi } =
      await import('../src/services/api/vaultApi');
    const { cryptoService } = await import('../src/services/crypto/cryptoService');

    (listItemsApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [], pagination: { totalPages: 1 } },
    });
    (listTrashApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [], pagination: { totalPages: 1 } },
    });
    (listFoldersApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [] },
    });
    (bulkReEncryptApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true },
    });

    const backupProfile = {
      success: true,
      data: {
        ...defaultProfile,
        settings: {
          ...defaultProfile.settings,
          backup: {
            enabled: true,
            scheduleHour: 3,
            backupEmails: [],
            isConfigured: true,
            encryptedBWK: 'bwk',
            bwkIv: 'iv',
            bwkTag: 'tag',
            bwkSalt: 'salt',
          },
        },
      },
    };

    // The THIRD read is the one the rotation takes after it commits (the first is
    // the page's, the second the one before the rotation, which also serves a typed
    // backup password to open the backup's copy of a key), and it reports a generation
    // that is neither the store's (2) nor absent. That makes
    // the send site below discriminable three ways: the profile's number is 3,
    // `useAuthStore.getState().vaultKeyVersion` is 2, and a deleted line sends
    // nothing at all. Without that spread this assertion would pass against the
    // wrong source — which matters, because the whole block is wrapped in a
    // `catch` that treats a failure as non-critical, so the server's 409 would be
    // swallowed and the stale BWK-wrapped vault key would simply never be updated.
    mockGetProfileApi
      .mockResolvedValueOnce({ data: backupProfile })
      .mockResolvedValueOnce({ data: backupProfile })
      .mockResolvedValueOnce({
        data: {
          ...backupProfile,
          data: { ...backupProfile.data, ...COMMITTED_WRAPPER, vaultKeyVersion: 3 },
        },
      });

    answerConfigWithoutDocuments();
    mockApiPost.mockResolvedValue({ data: { success: true } });

    await renderSettings();
    await waitFor(() => screen.getByText('Rotate Key'));

    fireEvent.click(screen.getByText('Rotate Key'));
    await waitFor(() => screen.getByPlaceholderText('Backup password'));

    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'TestPassword123!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass123!' },
    });
    fireEvent.click(screen.getByText('Confirm Rotation'));

    await waitFor(() => {
      expect(cryptoService.deriveBEK).toHaveBeenCalled();
      expect(cryptoService.decryptBWK).toHaveBeenCalled();
      expect(cryptoService.encryptVaultKeyWithBWK).toHaveBeenCalled();
      expect(mockApiPost).toHaveBeenCalledWith(
        '/backup/setup',
        expect.objectContaining({
          authHash: 'mock-auth-hash',
          bwkEncryptedVaultKey: 'bwkEncVK',
          bwkVaultKeyIv: 'bwkVKIv',
          bwkVaultKeyTag: 'bwkVKTag',
          // FROM THE PROFILE re-read after the rotation committed, never from
          // `authStore` — whose own number does not move until the step AFTER
          // this call, so it still names the generation the rotation replaced and
          // the server would refuse the write.
          vaultKeyVersion: 3,
        }),
      );
    });
  });

  it('vault key rotation without backup password clears bwkEncryptedVaultKey and warns', async () => {
    const { listItemsApi, listTrashApi, listFoldersApi, bulkReEncryptApi } =
      await import('../src/services/api/vaultApi');

    (listItemsApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [], pagination: { totalPages: 1 } },
    });
    (listTrashApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [], pagination: { totalPages: 1 } },
    });
    (listFoldersApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true, data: [] },
    });
    (bulkReEncryptApi as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: { success: true },
    });

    const backupProfile = {
      success: true,
      data: {
        ...defaultProfile,
        settings: {
          ...defaultProfile.settings,
          backup: {
            enabled: true,
            scheduleHour: 3,
            backupEmails: [],
            isConfigured: true,
            encryptedBWK: 'bwk',
            bwkIv: 'iv',
            bwkTag: 'tag',
            bwkSalt: 'salt',
          },
        },
      },
    };

    // The page load, the read before the rotation, and then the THIRD read, which is
    // the one the rotation takes after it commits, and it reports a generation that is
    // neither the store's (2) nor absent. That makes
    // the send site below discriminable three ways: the profile's number is 3,
    // `useAuthStore.getState().vaultKeyVersion` is 2, and a deleted line sends
    // nothing at all. Without that spread this assertion would pass against the
    // wrong source — which matters, because the whole block is wrapped in a
    // `catch` that treats a failure as non-critical, so the server's 409 would be
    // swallowed and the stale BWK-wrapped vault key would simply never be updated.
    mockGetProfileApi
      .mockResolvedValueOnce({ data: backupProfile })
      .mockResolvedValueOnce({ data: backupProfile })
      .mockResolvedValueOnce({
        data: {
          ...backupProfile,
          data: { ...backupProfile.data, ...COMMITTED_WRAPPER, vaultKeyVersion: 3 },
        },
      });

    answerConfigWithoutDocuments();
    mockApiPost.mockResolvedValue({ data: { success: true } });

    await renderSettings();
    await waitFor(() => screen.getByText('Rotate Key'));

    fireEvent.click(screen.getByText('Rotate Key'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'TestPassword123!' },
    });
    // Do NOT fill backup password
    fireEvent.click(screen.getByText('Confirm Rotation'));

    await waitFor(() => {
      // Should send without bwkEncryptedVaultKey fields — but WITH the
      // generation, because this branch CLEARS the stored wrapper and clearing is
      // as guarded as writing: the check belongs to the address, not to which
      // fields the body happens to carry.
      expect(mockApiPost).toHaveBeenCalledWith(
        '/backup/setup',
        expect.objectContaining({ authHash: 'mock-auth-hash', vaultKeyVersion: 3 }),
      );
      // Verify bwkEncryptedVaultKey is NOT in the call
      const setupCall = mockApiPost.mock.calls.find((c: unknown[]) => c[0] === '/backup/setup');
      expect(setupCall?.[1]).not.toHaveProperty('bwkEncryptedVaultKey');
    });

    // Should show warning toast about needing to update backup password
    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: expect.stringContaining('update your backup password') as unknown,
          type: 'warning',
        }),
      );
    });
  });

  // ---- Appearance Section ----

  it('renders theme options (Light, Dark, System)', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Appearance')).toBeInTheDocument();
      expect(screen.getByText('Light')).toBeInTheDocument();
      expect(screen.getByText('Dark')).toBeInTheDocument();
      expect(screen.getByText('System')).toBeInTheDocument();
    });
  });

  it('calls setTheme when a theme button is clicked', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Dark'));

    fireEvent.click(screen.getByText('Dark'));

    expect(mockSetTheme).toHaveBeenCalledWith('dark');
  });

  // ---- Data Section ----

  it('renders Export Vault and Import Vault buttons', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Export Vault')).toBeInTheDocument();
      expect(screen.getByText('Import Vault')).toBeInTheDocument();
    });
  });

  it('shows export warning dialog when Export Vault is clicked', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(screen.getByText('Export Vault'));

    await waitFor(() => {
      expect(screen.getByText('Important: Export Limitations')).toBeInTheDocument();
      expect(screen.getByText('I Understand, Export')).toBeInTheDocument();
      expect(screen.getByText(/Rotate your vault key/)).toBeInTheDocument();
      expect(screen.getByText(/Create a new account/)).toBeInTheDocument();
    });
  });

  it('calls exportVaultApi after confirming export warning', async () => {
    mockExportVaultApi.mockResolvedValue({
      data: {
        success: true,
        data: { items: [], folders: [], metadata: { exportDate: 'x', version: 'y', itemCount: 0 } },
      },
    });
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    // Mock URL.createObjectURL and the download anchor's click for download.
    // Without the click stub, jsdom treats the <a href="blob:..."> click as a
    // real navigation and prints "Not implemented: navigation to another
    // Document" to the console.
    const mockUrl = 'blob:mock';
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn().mockReturnValue(mockUrl);
    URL.revokeObjectURL = vi.fn();
    const anchorClick = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    fireEvent.click(screen.getByText('Export Vault'));
    await waitFor(() => screen.getByText('I Understand, Export'));

    // Fill in master password for re-authentication
    const exportPasswordInput = screen.getByPlaceholderText('Enter your master password');
    fireEvent.change(exportPasswordInput, { target: { value: 'test-password' } });

    await act(async () => {
      fireEvent.click(screen.getByText('I Understand, Export'));
    });

    await waitFor(() => {
      expect(mockExportVaultApi).toHaveBeenCalled();
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Vault exported', type: 'success' }),
      );
    });

    // The export flow actually triggered the file download.
    expect(anchorClick).toHaveBeenCalled();

    anchorClick.mockRestore();
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it('dismisses export warning when Cancel is clicked', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(screen.getByText('Export Vault'));
    await waitFor(() => screen.getByText('Important: Export Limitations'));

    // Find Cancel button in the export warning section
    const cancelButtons = screen.getAllByText('Cancel');
    fireEvent.click(cancelButtons[0]!);

    await waitFor(() => {
      expect(screen.queryByText('Important: Export Limitations')).not.toBeInTheDocument();
    });
  });

  it('shows error toast when export fails', async () => {
    mockExportVaultApi.mockRejectedValue(new Error('Export failed'));
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(screen.getByText('Export Vault'));
    await waitFor(() => screen.getByText('I Understand, Export'));

    // Fill in master password for re-authentication
    const exportPasswordInput = screen.getByPlaceholderText('Enter your master password');
    fireEvent.change(exportPasswordInput, { target: { value: 'test-password' } });

    await act(async () => {
      fireEvent.click(screen.getByText('I Understand, Export'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Failed to export vault. Check your password.',
          type: 'error',
        }),
      );
    });
  });

  it('disables export button while export is in progress', async () => {
    // Make the export API hang indefinitely to test disabled state
    mockExportVaultApi.mockReturnValue(new Promise(() => {}));
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(screen.getByText('Export Vault'));
    await waitFor(() => screen.getByText('I Understand, Export'));

    const exportPasswordInput = screen.getByPlaceholderText('Enter your master password');
    fireEvent.change(exportPasswordInput, { target: { value: 'test-password' } });

    const exportBtn = screen.getByText('I Understand, Export').closest('button')!;
    expect(exportBtn).not.toBeDisabled();

    await act(async () => {
      fireEvent.click(exportBtn);
    });

    // The dialog is dismissed but the handler is now running;
    // clicking Export Vault again should show a disabled button
    fireEvent.click(screen.getByText('Export Vault'));
    await waitFor(() => {
      expect(screen.getByText('Exporting...')).toBeInTheDocument();
    });
  });

  // ---- The Data card's two panels: toggles, one open at a time ----

  /** Export Vault and Import Vault, by their exact visible text. */
  function dataButton(label: 'Export Vault' | 'Import Vault'): HTMLElement {
    return screen.getByText(label).closest('button')!;
  }

  const EXPORT_PANEL_TEXT = 'Important: Export Limitations';
  const IMPORT_PANEL_PLACEHOLDER = 'Paste exported data here...';

  it('closes the export panel when Export Vault is pressed a second time', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(dataButton('Export Vault'));
    expect(screen.getByText(EXPORT_PANEL_TEXT)).toBeInTheDocument();

    fireEvent.click(dataButton('Export Vault'));
    expect(screen.queryByText(EXPORT_PANEL_TEXT)).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText(IMPORT_PANEL_PLACEHOLDER)).not.toBeInTheDocument();
  });

  it('keeps at most one Data panel open: each button closes the other panel', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(dataButton('Import Vault'));
    expect(screen.getByPlaceholderText(IMPORT_PANEL_PLACEHOLDER)).toBeInTheDocument();

    fireEvent.click(dataButton('Export Vault'));
    expect(screen.getByText(EXPORT_PANEL_TEXT)).toBeInTheDocument();
    expect(screen.queryByPlaceholderText(IMPORT_PANEL_PLACEHOLDER)).not.toBeInTheDocument();

    fireEvent.click(dataButton('Import Vault'));
    expect(screen.getByPlaceholderText(IMPORT_PANEL_PLACEHOLDER)).toBeInTheDocument();
    expect(screen.queryByText(EXPORT_PANEL_TEXT)).not.toBeInTheDocument();
  });

  it('marks each Data button expanded only while its own panel is open, pointing at that panel', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));
    const exportButton = dataButton('Export Vault');
    const importButton = dataButton('Import Vault');

    expect(exportButton).toHaveAttribute('aria-expanded', 'false');
    expect(exportButton).not.toHaveAttribute('aria-controls');
    expect(importButton).toHaveAttribute('aria-expanded', 'false');
    expect(importButton).not.toHaveAttribute('aria-controls');

    fireEvent.click(exportButton);
    expect(exportButton).toHaveAttribute('aria-expanded', 'true');
    const exportPanel = document.getElementById(exportButton.getAttribute('aria-controls')!);
    expect(exportPanel).not.toBeNull();
    expect(exportPanel).toContainElement(screen.getByText(EXPORT_PANEL_TEXT));
    expect(importButton).toHaveAttribute('aria-expanded', 'false');
    expect(importButton).not.toHaveAttribute('aria-controls');

    fireEvent.click(importButton);
    expect(importButton).toHaveAttribute('aria-expanded', 'true');
    const importPanel = document.getElementById(importButton.getAttribute('aria-controls')!);
    expect(importPanel).toContainElement(screen.getByPlaceholderText(IMPORT_PANEL_PLACEHOLDER));
    expect(exportButton).toHaveAttribute('aria-expanded', 'false');
    expect(exportButton).not.toHaveAttribute('aria-controls');
  });

  it('labels the export master password field', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));
    fireEvent.click(dataButton('Export Vault'));

    expect(screen.getByLabelText('Confirm Master Password')).toBe(
      screen.getByPlaceholderText('Enter your master password'),
    );
  });

  it('forgets the typed master password whenever the export panel closes, whichever way', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));
    const typePassword = () => {
      fireEvent.change(screen.getByPlaceholderText('Enter your master password'), {
        target: { value: 'typed-secret' },
      });
    };

    // Closed by its own toggle.
    fireEvent.click(dataButton('Export Vault'));
    typePassword();
    fireEvent.click(dataButton('Export Vault'));
    fireEvent.click(dataButton('Export Vault'));
    expect(screen.getByPlaceholderText('Enter your master password')).toHaveValue('');

    // Closed by opening the import panel.
    typePassword();
    fireEvent.click(dataButton('Import Vault'));
    fireEvent.click(dataButton('Export Vault'));
    expect(screen.getByPlaceholderText('Enter your master password')).toHaveValue('');
    expect(screen.queryByDisplayValue('typed-secret')).not.toBeInTheDocument();
  });

  it('forgets the master password once an export has started, even when that export fails', async () => {
    mockExportVaultApi.mockRejectedValue(new Error('Export failed'));
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(dataButton('Export Vault'));
    fireEvent.change(screen.getByPlaceholderText('Enter your master password'), {
      target: { value: 'typed-secret' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('I Understand, Export'));
    });
    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to export vault. Check your password.' }),
      );
    });
    // The derivation still received the password the click captured...
    expect(cryptoService.deriveKeys).toHaveBeenCalledWith('typed-secret', 'test@example.com');

    // ...and reopening the panel shows an empty field, not the old value.
    fireEvent.click(dataButton('Export Vault'));
    expect(screen.getByPlaceholderText('Enter your master password')).toHaveValue('');
  });

  it('writes the export file without account id, version counter or timestamps, keeping each row id', async () => {
    mockExportVaultApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          items: [
            {
              _id: '66c0f1a2b3c4d5e6f7a8b9c0',
              userId: '66c0f1a2b3c4d5e6f7a8b9ff',
              __v: 2,
              itemType: 'login',
              tags: [],
              favorite: false,
              encryptedName: 'n',
              nameIv: 'v2:i',
              nameTag: 't',
              encryptedData: 'd',
              dataIv: 'v2:i',
              dataTag: 't',
              createdAt: '2026-01-01T00:00:00.000Z',
              updatedAt: '2026-01-02T00:00:00.000Z',
            },
          ],
          folders: [
            {
              _id: '66c0f1a2b3c4d5e6f7a8b9c1',
              userId: '66c0f1a2b3c4d5e6f7a8b9ff',
              __v: 0,
              encryptedName: 'f',
              nameIv: 'v2:i',
              nameTag: 't',
              sortOrder: 0,
              createdAt: '2026-01-01T00:00:00.000Z',
              updatedAt: '2026-01-02T00:00:00.000Z',
            },
          ],
          metadata: { exportDate: '2026-10-23T00:00:00.000Z', version: '0.21.0', itemCount: 1 },
        },
      },
    });
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    const createObjectURL = vi.fn().mockReturnValue('blob:mock');
    URL.createObjectURL = createObjectURL;
    URL.revokeObjectURL = vi.fn();
    const anchorClick = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    try {
      fireEvent.click(dataButton('Export Vault'));
      fireEvent.change(screen.getByPlaceholderText('Enter your master password'), {
        target: { value: 'test-password' },
      });
      await act(async () => {
        fireEvent.click(screen.getByText('I Understand, Export'));
      });
      await waitFor(() => {
        expect(mockToast).toHaveBeenCalledWith(
          expect.objectContaining({ title: 'Vault exported', type: 'success' }),
        );
      });

      expect(createObjectURL).toHaveBeenCalledTimes(1);
      const blob = createObjectURL.mock.calls[0]![0] as Blob;
      const file = JSON.parse(await blob.text()) as {
        items: Record<string, unknown>[];
        folders: Record<string, unknown>[];
      };
      expect(file.items.map((row) => row._id)).toEqual(['66c0f1a2b3c4d5e6f7a8b9c0']);
      expect(file.folders.map((row) => row._id)).toEqual(['66c0f1a2b3c4d5e6f7a8b9c1']);
      for (const row of [...file.items, ...file.folders]) {
        for (const key of ['userId', '__v', 'createdAt', 'updatedAt']) {
          expect(row).not.toHaveProperty(key);
        }
      }
      expect(anchorClick).toHaveBeenCalledTimes(1);
    } finally {
      anchorClick.mockRestore();
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    }
  });

  it('sends nothing when the code that builds the export file does not load', async () => {
    mockLoadNativeExport.mockRejectedValueOnce(
      new Error('Failed to fetch dynamically imported module'),
    );
    await renderSettings();
    await waitFor(() => screen.getByText('Export Vault'));

    fireEvent.click(dataButton('Export Vault'));
    fireEvent.change(screen.getByPlaceholderText('Enter your master password'), {
      target: { value: 'test-password' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('I Understand, Export'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title:
          'Part of H-Vault needed to export did not load, so nothing was exported. Try again; if it keeps failing, reload the page.',
        type: 'error',
      });
    });
    expect(mockLoadNativeExport).toHaveBeenCalledTimes(1);
    // Refused before the derivation and before anything reached the server.
    expect(cryptoService.deriveKeys).not.toHaveBeenCalled();
    expect(mockExportVaultApi).not.toHaveBeenCalled();
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Vault exported' }),
    );
  });

  it('opens import panel when Import Vault is clicked', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    expect(screen.getByDisplayValue('H-Vault (.enc / JSON)')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('Paste exported data here...')).toBeInTheDocument();
  });

  it('shows format options in the import panel', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const select = screen.getByDisplayValue('H-Vault (.enc / JSON)');
    expect(select).toBeInTheDocument();
    // json, bitwarden, lastpass, keepass, chrome, firefox, onepassword, csv.
    expect(select.querySelectorAll('option')).toHaveLength(8);
  });

  it('seals a native item again to the NEW row it is inserted as, never re-sending its ciphertext', async () => {
    // Premise changed: a native row's file ciphertext is bound to the row it was
    // exported from (or to nothing), so it is no longer forwarded verbatim; it is
    // opened and sealed again (format v2) to the id the insert's nonce derives.
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));
    // A native item carrying all six ciphertext fields (mocked decrypt never throws).
    const nativeItem = {
      itemType: 'login',
      encryptedData: 'ed',
      dataIv: 'di',
      dataTag: 'dt',
      encryptedName: 'en',
      nameIv: 'ni',
      nameTag: 'nt',
    };
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: [nativeItem] }) },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Import'));
    });

    await waitFor(() => {
      expect(mockImportVaultApi).toHaveBeenCalledWith(
        expect.objectContaining({ format: 'json', conflictStrategy: 'skip' }),
      );
    });
    const payload = mockImportVaultApi.mock.calls[0]?.[0] as {
      operations: { inserts: Record<string, string>[]; updates: unknown[] };
    };
    expect(payload.operations.inserts).toHaveLength(1);
    expect(payload.operations.updates).toEqual([]);
    const insert = payload.operations.inserts[0] ?? {};
    // Sealed again and marked v2; none of the file's ciphertext is on the wire.
    expect(insert).toMatchObject({
      itemType: 'login',
      encryptedName: 'bound',
      nameIv: 'v2:iv',
      nameTag: 'tag',
      encryptedData: 'bound',
      dataIv: 'v2:iv',
      dataTag: 'tag',
    });
    const wire = JSON.stringify(payload);
    for (const fileValue of ['"ed"', '"di"', '"dt"', '"en"', '"ni"', '"nt"']) {
      expect(wire).not.toContain(fileValue);
    }
    // Bound to the row the server will store: the id this insert's nonce derives.
    expect(insert.idNonce).toMatch(/^[0-9a-f]{40}$/);
    // The page's post-import tail settles first, so nothing of it runs
    // outside act() while this test does its own asynchronous work.
    await settleImportFlow();
    const rowId = await deriveRowId(USER_ID, insert.idNonce ?? '');
    const { vaultKey } = useAuthStore.getState();
    const sealed = vi
      .mocked(cryptoService.encryptDataWithAad)
      .mock.calls.map(([plain, key, aad]) => [plain, key, new TextDecoder().decode(aad)]);
    expect(sealed).toEqual([
      ['decrypted', vaultKey, `hvault/vault-field/v2|item.name|${rowId}`],
      ['decrypted', vaultKey, `hvault/vault-field/v2|item.data|login|${rowId}`],
    ]);
    // Nothing is sealed unbound (v1).
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
    // F-12: no name hash is computed or sent.
    expect(insert).not.toHaveProperty('searchHash');
  });

  it('shows CSV field mapping UI when CSV format is selected', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    // Switch to CSV
    fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
      target: { value: 'csv' },
    });

    // Enter CSV data
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: 'Name,Username,Password\nTest,user1,pass1' },
    });

    await waitFor(() => {
      expect(screen.getByText('Map CSV Columns')).toBeInTheDocument();
    });
  });

  it('keeps the CSV mapping panel inside the page outline: its headings sit one level below the card', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
      target: { value: 'csv' },
    });
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: 'Name,Username,Password\nTest,user1,pass1' },
    });
    await waitFor(() => screen.getByText('Map CSV Columns'));

    // The page names itself once, each card is a section of it, and the two
    // panels inside the Data card are sub-sections of THAT card.
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(screen.getByRole('heading', { level: 2, name: /Data/ })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 3, name: 'Map CSV Columns' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 3, name: /^Preview/ })).toBeInTheDocument();
    // …and no heading anywhere on the page skips a level to get there.
    expect(firstSkippedHeadingLevel(headingLevels())).toBeNull();
  });

  it('shows an error when a generic CSV maps no identifying column', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
      target: { value: 'csv' },
    });

    // CSV data with columns that won't auto-map to name/url/username
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: 'Foo,Bar\nval1,val2' },
    });

    await waitFor(() => screen.getByText('Map CSV Columns'));

    await act(async () => {
      fireEvent.click(screen.getByText('Import'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: expect.stringContaining('Map at least one of Name, URL, or Username') as string,
        }),
      );
    });
  });

  it('hides import panel when Cancel is clicked', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));
    expect(screen.getByPlaceholderText('Paste exported data here...')).toBeInTheDocument();

    // Find the Cancel button in the import section
    const cancelButtons = screen.getAllByText('Cancel');
    fireEvent.click(cancelButtons[cancelButtons.length - 1]!);

    expect(screen.queryByPlaceholderText('Paste exported data here...')).not.toBeInTheDocument();
  });

  // ---- File Upload Import ----

  it('shows Upload File button and helper text when import panel is open', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    expect(screen.getByText('Upload File')).toBeInTheDocument();
    expect(screen.getByText(/H-Vault \(\.enc\), JSON, or CSV \(max\s*8MB\)/)).toBeInTheDocument();
    expect(screen.getByText('Or paste data below:')).toBeInTheDocument();
  });

  it('renders a hidden file input that accepts .enc, .json and .csv', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    expect(fileInput).toBeInTheDocument();
    expect(fileInput.accept).toBe('.enc,.json,.csv');
    expect(fileInput.className).toContain('hidden');
  });

  it('populates textarea when a JSON file is uploaded', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    const jsonContent = '{"items":[{"name":"test"}]}';
    const file = new File([jsonContent], 'vault.json', { type: 'application/json' });

    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [file] } });
    });

    // Wait on the OBSERVABLE result (the FileReader-populated textarea) rather
    // than a fixed wall-clock sleep, which is both flaky under load and masks a
    // slowed-down read.
    await waitFor(() => {
      const textarea = screen.getByPlaceholderText(
        'Paste exported data here...',
      ) as HTMLTextAreaElement;
      expect(textarea.value).toBe(jsonContent);
    });
  });

  it('populates textarea when a CSV file is uploaded and switches format to csv', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    const csvContent = 'Name,Username,Password\nTest,user1,pass1';
    const file = new File([csvContent], 'export.csv', { type: 'text/csv' });

    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [file] } });
    });

    await waitFor(() => {
      const textarea = screen.getByPlaceholderText(
        'Paste exported data here...',
      ) as HTMLTextAreaElement;
      expect(textarea.value).toBe(csvContent);
    });

    // Format should have switched to the generic CSV option (no signature match).
    const select = screen.getByDisplayValue('Generic CSV (map columns)') as HTMLSelectElement;
    expect(select).toBeInTheDocument();
  });

  it('shows error toast for unsupported file types', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    const file = new File(['data'], 'vault.txt', { type: 'text/plain' });

    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [file] } });
    });

    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Only H-Vault (.enc), JSON, and CSV files are supported',
        type: 'error',
      }),
    );
  });

  it('shows error toast for files exceeding the size cap', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    // Create a file that exceeds the 8MB cap. `File.size` reflects the byte length.
    const largeContent = 'x'.repeat(8_388_609);
    const file = new File([largeContent], 'big.json', { type: 'application/json' });

    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [file] } });
    });

    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'File too large (max 8MB)', type: 'error' }),
    );
  });

  it('auto-detects Bitwarden format from JSON file content', async () => {
    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    const bitwardenContent = JSON.stringify({
      folders: [{ id: '1', name: 'test' }],
      items: [{ type: 1, login: { username: 'u', password: 'p' } }],
    });
    const file = new File([bitwardenContent], 'bitwarden.json', { type: 'application/json' });

    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [file] } });
    });

    // Format auto-detection runs after the FileReader resolves; wait on that
    // observable rather than a fixed sleep.
    await waitFor(() => {
      const select = screen.getByDisplayValue('Bitwarden (JSON or CSV)') as HTMLSelectElement;
      expect(select).toBeInTheDocument();
    });
  });

  // ---- Account Section ----

  it('renders Backup Settings link', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Backup Settings')).toBeInTheDocument();
    });
  });

  // ---- Save Settings ----

  it('renders Save Settings button', async () => {
    await renderSettings();
    await waitFor(() => {
      expect(screen.getByText('Save Settings')).toBeInTheDocument();
    });
  });

  it('calls updateSettingsApi with the full settings payload and invalidates the cache', async () => {
    mockUpdateSettingsApi.mockResolvedValue({ data: { success: true } });
    // The profile mock provides autoLockTimeout:15, clipboardClearTimeout:30 —
    // the form initializes from these.
    await renderSettings();
    await waitFor(() => screen.getByText('Save Settings'));

    await act(async () => {
      fireEvent.click(screen.getByText('Save Settings'));
    });

    await waitFor(() => {
      expect(mockUpdateSettingsApi).toHaveBeenCalledTimes(1);
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Settings saved', type: 'success' }),
      );
    });

    // Assert the actual payload — dropping any of these fields (a regression the
    // old bare toHaveBeenCalled() would miss) fails here because objectContaining
    // requires each key to be present with the loaded value.
    expect(mockUpdateSettingsApi).toHaveBeenCalledWith(
      expect.objectContaining({
        autoLockTimeout: 15,
        clipboardClearTimeout: 30,
        theme: expect.any(String) as unknown as string,
      }),
    );
    // The settings cache MUST be invalidated so consumers (useAutoLock, CopyField)
    // pick up the new values without a reload.
    expect(vi.mocked(clearSettingsCache)).toHaveBeenCalled();
  });

  it('shows error toast when saving settings fails', async () => {
    mockUpdateSettingsApi.mockRejectedValue(new Error('Save failed'));
    await renderSettings();
    await waitFor(() => screen.getByText('Save Settings'));

    await act(async () => {
      fireEvent.click(screen.getByText('Save Settings'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to save settings', type: 'error' }),
      );
    });
  });

  it('shows "Saving..." text while settings are being saved', async () => {
    mockUpdateSettingsApi.mockReturnValue(new Promise(() => {}));
    await renderSettings();
    await waitFor(() => screen.getByText('Save Settings'));

    await act(async () => {
      fireEvent.click(screen.getByText('Save Settings'));
    });

    expect(screen.getByText('Saving...')).toBeInTheDocument();
  });

  it('shows error toast when user email not available for password change', async () => {
    useAuthStore.setState({
      user: null,
    });

    await renderSettings();
    await waitFor(() => screen.getByText('Master Password'));

    fireEvent.click(screen.getByText('Change'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'OldPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New master password'), {
      target: { value: 'StrongNewPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm new password'), {
      target: { value: 'StrongNewPass1!' },
    });

    fireEvent.click(screen.getByText('Change Password'));

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'User email not available', type: 'error' }),
      );
    });
  });

  // ---- Security Section: Regenerate Backup Codes ----

  it('shows Regenerate Codes button when 2FA is enabled', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();

    await waitFor(() => {
      expect(screen.getByText('Regenerate Codes')).toBeInTheDocument();
    });
  });

  it('does not show Regenerate Codes button when 2FA is disabled', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: false });
    await renderSettings();

    await waitFor(() => screen.getByText('Enable'));

    expect(screen.queryByText('Regenerate Codes')).not.toBeInTheDocument();
  });

  it('shows password prompt when Regenerate Codes is clicked', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();

    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));

    expect(screen.getByPlaceholderText('Master password')).toBeInTheDocument();
    expect(
      screen.getByText(/Enter your master password.*to regenerate backup codes/),
    ).toBeInTheDocument();
  });

  it('calls regenerateBackupCodesApi with derived authHash and 2FA code on successful regeneration', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    mockRegenerateBackupCodesApi.mockResolvedValue({
      data: {
        success: true,
        data: { backupCodes: ['newcode1', 'newcode2', 'newcode3', 'newcode4'] },
      },
    });

    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));

    await waitFor(() => screen.getByPlaceholderText('Master password'));

    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'my-master-password' },
    });

    fireEvent.change(screen.getByPlaceholderText('6-digit 2FA code'), {
      target: { value: '123456' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Regenerate'));
    });

    await waitFor(() => {
      expect(mockRegenerateBackupCodesApi).toHaveBeenCalledWith({
        password: 'mock-auth-hash',
        code: '123456',
      });
    });
  });

  it('shows backup codes dialog after successful regeneration', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    mockRegenerateBackupCodesApi.mockResolvedValue({
      data: {
        success: true,
        data: { backupCodes: ['regen1111', 'regen2222', 'regen3333', 'regen4444'] },
      },
    });

    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'my-master-password' },
    });
    fireEvent.change(screen.getByPlaceholderText('6-digit 2FA code'), {
      target: { value: '654321' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Regenerate'));
    });

    await waitFor(() => {
      expect(screen.getByText('Save Your Backup Codes')).toBeInTheDocument();
      expect(screen.getByText('regen1111')).toBeInTheDocument();
      expect(screen.getByText('regen4444')).toBeInTheDocument();
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Backup codes regenerated', type: 'success' }),
      );
    });
  });

  it('shows error toast when regeneration fails', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    mockRegenerateBackupCodesApi.mockRejectedValue(new Error('Wrong password'));

    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'wrong-password' },
    });
    fireEvent.change(screen.getByPlaceholderText('6-digit 2FA code'), {
      target: { value: '123456' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Regenerate'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Failed to regenerate backup codes. Check your password.',
          type: 'error',
        }),
      );
    });
  });

  it('disables Regenerate button when password is empty', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    const regenerateBtn = screen.getByText('Regenerate');
    expect(regenerateBtn).toBeDisabled();
  });

  it('disables Regenerate button when 2FA is enabled but code is missing', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    // Enter password but no 2FA code
    fireEvent.change(screen.getByPlaceholderText('Master password'), {
      target: { value: 'my-password' },
    });

    const regenerateBtn = screen.getByText('Regenerate');
    expect(regenerateBtn).toBeDisabled();
  });

  it('hides regenerate form when Cancel is clicked', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));
    expect(screen.getByText(/Enter your master password.*to regenerate/)).toBeInTheDocument();

    const cancelButtons = screen.getAllByText('Cancel');
    fireEvent.click(cancelButtons[cancelButtons.length - 1]!);

    expect(screen.queryByText(/Enter your master password.*to regenerate/)).not.toBeInTheDocument();
  });

  it('triggers regeneration on Enter key in password field', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    mockRegenerateBackupCodesApi.mockResolvedValue({
      data: {
        success: true,
        data: { backupCodes: ['enter1111', 'enter2222'] },
      },
    });

    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    const passwordInput = screen.getByPlaceholderText('Master password');
    fireEvent.change(passwordInput, { target: { value: 'my-password' } });
    fireEvent.change(screen.getByPlaceholderText('6-digit 2FA code'), {
      target: { value: '123456' },
    });

    await act(async () => {
      fireEvent.keyDown(passwordInput, { key: 'Enter' });
    });

    await waitFor(() => {
      expect(mockRegenerateBackupCodesApi).toHaveBeenCalled();
    });
  });

  it('shows 2FA code input in regenerate dialog when 2FA is enabled', async () => {
    setupDefaultProfileMock({ twoFactorEnabled: true });
    await renderSettings();
    await waitFor(() => screen.getByText('Regenerate Codes'));

    fireEvent.click(screen.getByText('Regenerate Codes'));
    await waitFor(() => screen.getByPlaceholderText('Master password'));

    expect(screen.getByPlaceholderText('6-digit 2FA code')).toBeInTheDocument();
    expect(screen.getByText(/and 2FA code/)).toBeInTheDocument();
  });

  // NOTE: a second copy of 'does not show Regenerate Codes button when 2FA is
  // disabled' lived here. It duplicated the identically-named test in the
  // "Security Section: Regenerate Backup Codes" block (which asserts the same
  // thing) and only differed by waiting on the 'Disabled' status label first.
  // Removed as a redundant duplicate.

  // ---- Import Validation: Undecryptable Items ----

  it('shows warning toast when some JSON items are undecryptable', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');

    // First call succeeds (data), second call succeeds (name),
    // Third call fails (data for second item)
    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('decrypted-data') // item 1 data
      .mockResolvedValueOnce('decrypted-name') // item 1 name
      .mockRejectedValueOnce(new Error('Decryption failed')); // item 2 data fails

    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));

    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const importData = JSON.stringify({
      items: [
        {
          itemType: 'login',
          encryptedData: 'enc1',
          dataIv: 'iv1',
          dataTag: 'tag1',
          encryptedName: 'encN1',
          nameIv: 'niv1',
          nameTag: 'ntag1',
        },
        {
          itemType: 'login',
          encryptedData: 'enc2',
          dataIv: 'iv2',
          dataTag: 'tag2',
          encryptedName: 'encN2',
          nameIv: 'niv2',
          nameTag: 'ntag2',
        },
      ],
    });

    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: importData },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Import'));
    });

    await waitFor(() => {
      expect(mockImportVaultApi).toHaveBeenCalled();
      // Should show warning type because some items were filtered
      expect(mockToast).toHaveBeenCalledWith(expect.objectContaining({ type: 'warning' }));
    });
  });

  it('shows error and prevents import when all JSON items are undecryptable', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');

    // All decryption attempts fail
    vi.mocked(cryptoService.decryptData)
      .mockRejectedValueOnce(new Error('Decryption failed')) // item 1 data fails
      .mockRejectedValueOnce(new Error('Decryption failed')); // item 2 data fails

    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const importData = JSON.stringify({
      items: [
        {
          itemType: 'login',
          encryptedData: 'enc1',
          dataIv: 'iv1',
          dataTag: 'tag1',
          encryptedName: 'encN1',
          nameIv: 'niv1',
          nameTag: 'ntag1',
        },
        {
          itemType: 'login',
          encryptedData: 'enc2',
          dataIv: 'iv2',
          dataTag: 'tag2',
          encryptedName: 'encN2',
          nameIv: 'niv2',
          nameTag: 'ntag2',
        },
      ],
    });

    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: importData },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Import'));
    });

    await waitFor(() => {
      // The title counts the rejected rows; the per-row reasons name the cause,
      // rather than blaming decryption for every kind of rejection.
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'All 2 items were rejected and nothing was imported.',
          description: expect.stringContaining('could not be decrypted') as string,
          type: 'error',
        }),
      );
      // Import API should NOT have been called
      expect(mockImportVaultApi).not.toHaveBeenCalled();
    });
  });

  it('filters items missing required encryption fields from JSON import', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');

    // The valid item will pass decryption
    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('decrypted-data')
      .mockResolvedValueOnce('decrypted-name');

    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));

    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    const importData = JSON.stringify({
      items: [
        // Valid item with all fields
        {
          itemType: 'login',
          encryptedData: 'enc1',
          dataIv: 'iv1',
          dataTag: 'tag1',
          encryptedName: 'encN1',
          nameIv: 'niv1',
          nameTag: 'ntag1',
        },
        // Missing dataIv
        {
          itemType: 'login',
          encryptedData: 'enc2',
          dataTag: 'tag2',
          encryptedName: 'encN2',
          nameIv: 'niv2',
          nameTag: 'ntag2',
        },
        // Missing encryptedName
        {
          itemType: 'login',
          encryptedData: 'enc3',
          dataIv: 'iv3',
          dataTag: 'tag3',
          nameIv: 'niv3',
          nameTag: 'ntag3',
        },
      ],
    });

    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: importData },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Import'));
    });

    await waitFor(() => {
      expect(mockImportVaultApi).toHaveBeenCalled();
      // Should be warning due to filtered items
      expect(mockToast).toHaveBeenCalledWith(expect.objectContaining({ type: 'warning' }));
    });
  });

  it('imports all valid JSON items with success toast when all pass decryption', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');
    // Distinguishable plaintext per row: two rows that decrypt to the SAME
    // content are exact duplicates and collapse to one operation, which would
    // make a two-row assertion pass for the wrong reason.
    vi.mocked(cryptoService.decryptData).mockImplementation((encrypted: string) =>
      Promise.resolve(`plain:${encrypted}`),
    );

    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 2, updatedCount: 0 }));

    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));
    fireEvent.click(screen.getByText('Import Vault'));

    const importData = JSON.stringify({
      items: [
        {
          itemType: 'login',
          encryptedData: 'e1',
          dataIv: 'i1',
          dataTag: 't1',
          encryptedName: 'n1',
          nameIv: 'ni1',
          nameTag: 'nt1',
        },
        {
          itemType: 'login',
          encryptedData: 'e2',
          dataIv: 'i2',
          dataTag: 't2',
          encryptedName: 'n2',
          nameIv: 'ni2',
          nameTag: 'nt2',
        },
      ],
    });
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: importData },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Import'));
    });

    await waitFor(() => {
      expect(mockImportVaultApi).toHaveBeenCalled();
      expect(mockToast).toHaveBeenCalledWith({ title: 'Imported 2 items', type: 'success' });
    });
    const payload = mockImportVaultApi.mock.calls[0]?.[0] as {
      operations: { inserts: unknown[] };
    };
    expect(payload.operations.inserts).toHaveLength(2);
  });

  it('skips validation for non-JSON import formats', async () => {
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));

    await renderSettings();
    await waitFor(() => screen.getByText('Import Vault'));

    fireEvent.click(screen.getByText('Import Vault'));

    // Switch to bitwarden format
    fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
      target: { value: 'bitwarden' },
    });

    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: '{"items":[{"type":1,"login":{"username":"u","password":"p"}}]}' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Import'));
    });

    await waitFor(() => {
      expect(mockImportVaultApi).toHaveBeenCalledWith(
        expect.objectContaining({ format: 'bitwarden' }),
      );
      expect(mockToast).toHaveBeenCalledWith(expect.objectContaining({ type: 'success' }));
    });
  });
});

// ==========================================================================
// 2 - BackupSettingsPage
// ==========================================================================

describe('BackupSettingsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetCryptoServiceStub();

    useAuthStore.setState({
      accessToken: accessTokenFor('u1'),
      user: { userId: 'u1', email: 'test@example.com' },
      isAuthenticated: true,
      isLocked: false,
      vaultKey: new Uint8Array(32) as unknown as CryptoKey,
      mek: new Uint8Array(32) as unknown as CryptoKey,
      encryptedVaultKeyData: null,
      twoFactorRequired: false,
      tempToken: null,
    });

    // Default: backup configured
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: {
              enabled: true,
              scheduleHour: 3,
              backupEmails: ['backup@example.com'],
              isConfigured: true,
            },
          },
        },
      },
    });

    // History endpoint
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history') {
        return Promise.resolve({
          data: {
            success: true,
            pagination: { page: 1, limit: 10, total: 2, totalPages: 1 },
            data: [
              {
                _id: 'h1',
                status: 'success',
                timestamp: '2026-02-20T03:00:00Z',
                itemCount: 42,
                fileSizeBytes: 10240,
                sentTo: ['backup@example.com'],
              },
              {
                _id: 'h2',
                status: 'failed',
                timestamp: '2026-02-19T03:00:00Z',
                errorMessage: 'SMTP timeout',
                sentTo: ['backup@example.com'],
              },
            ],
          },
        });
      }
      if (url === '/backup/download') {
        return Promise.resolve({ data: new Blob(['backup-data']) });
      }
      return Promise.resolve({ data: {} });
    });
  });

  async function renderBackup() {
    const { default: BackupSettingsPage } = await import('../src/pages/BackupSettingsPage');
    let result: ReturnType<typeof render>;
    await act(async () => {
      result = renderWithRouter(<BackupSettingsPage />);
    });
    return result!;
  }

  // ---- Loading State ----

  it('shows loading spinner while data is being fetched', async () => {
    mockGetProfileApi.mockReturnValue(new Promise(() => {}));
    const { default: BackupSettingsPage } = await import('../src/pages/BackupSettingsPage');

    const { container } = render(
      <MemoryRouter>
        <BackupSettingsPage />
      </MemoryRouter>,
    );

    // The profile request above is held pending, and it is what keeps the spinner
    // on screen. The page fires OTHER work on mount, though, and each of those
    // applies itself in a `.then` that in a synchronous case lands after the body
    // has finished and outside `act(...)`. Settled here: the held request means
    // the spinner cannot go away, so the assertion below is unchanged.
    await act(async () => {
      await Promise.resolve();
    });

    const spinner = container.querySelector('.animate-spin');
    expect(spinner).toBeTruthy();
  });

  it('shows error toast when profile load fails', async () => {
    mockGetProfileApi.mockRejectedValue(new Error('Network error'));
    await renderBackup();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to load backup settings', type: 'error' }),
      );
    });
  });

  // ---- Heading ----

  it('renders the Backup Settings heading', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Backup Settings')).toBeInTheDocument();
    });
  });

  it('renders Back to settings button', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByLabelText('Back to settings')).toBeInTheDocument();
    });
  });

  // ---- Backup Configuration ----

  it('renders Backup Configuration section', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Backup Configuration')).toBeInTheDocument();
    });
  });

  it('renders auto-backup toggle', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Auto-backup')).toBeInTheDocument();
      expect(screen.getByRole('switch')).toBeInTheDocument();
    });
  });

  it('toggles auto-backup on click', async () => {
    await renderBackup();
    await waitFor(() => screen.getByRole('switch'));

    const toggle = screen.getByRole('switch');
    expect(toggle).toHaveAttribute('aria-checked', 'true');

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-checked', 'false');
  });

  it('renders schedule hour input', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Schedule (UTC hour)')).toBeInTheDocument();
    });
  });

  it('renders backup email input', async () => {
    await renderBackup();
    await waitFor(() => {
      // F-05: the list is "Backup Recipients" (each address shows whether it has confirmed).
      expect(screen.getByText('Backup Recipients')).toBeInTheDocument();
      expect(screen.getByPlaceholderText('Add backup email')).toBeInTheDocument();
    });
  });

  // ---- Action Buttons ----

  it('renders Save Settings, Backup Now, and Download Latest buttons', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Save Settings')).toBeInTheDocument();
      expect(screen.getByText('Backup Now')).toBeInTheDocument();
      expect(screen.getByText('Download Latest')).toBeInTheDocument();
    });
  });

  it('calls save settings API when Save Settings is clicked', async () => {
    mockApiPut.mockResolvedValue({ data: { success: true } });
    await renderBackup();
    await waitFor(() => screen.getByText('Save Settings'));

    await act(async () => {
      fireEvent.click(screen.getByText('Save Settings'));
    });

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith('/backup/settings', expect.any(Object));
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Backup settings saved', type: 'success' }),
      );
    });
  });

  it('shows error toast when save settings fails', async () => {
    mockApiPut.mockRejectedValue(new Error('Save failed'));
    await renderBackup();
    await waitFor(() => screen.getByText('Save Settings'));

    await act(async () => {
      fireEvent.click(screen.getByText('Save Settings'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to save backup settings', type: 'error' }),
      );
    });
  });

  it('triggers backup when Backup Now is clicked', async () => {
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        message: 'Backup created and sent successfully',
        data: { emailSent: true },
      },
    });
    await renderBackup();
    await waitFor(() => screen.getByText('Backup Now'));

    await act(async () => {
      fireEvent.click(screen.getByText('Backup Now'));
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/trigger');
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Backup triggered successfully', type: 'success' }),
      );
    });
  });

  it('shows warning toast when backup email was not sent', async () => {
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        message: 'Backup created successfully (email not configured)',
        data: { emailSent: false },
      },
    });
    await renderBackup();
    await waitFor(() => screen.getByText('Backup Now'));

    await act(async () => {
      fireEvent.click(screen.getByText('Backup Now'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Backup created successfully (email not configured)',
          type: 'warning',
        }),
      );
    });
  });

  it('shows error toast when trigger backup fails', async () => {
    mockApiPost.mockRejectedValue(new Error('Trigger failed'));
    await renderBackup();
    await waitFor(() => screen.getByText('Backup Now'));

    await act(async () => {
      fireEvent.click(screen.getByText('Backup Now'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to trigger backup', type: 'error' }),
      );
    });
  });

  it('downloads a signed backup (HMAC integrity) when Download Latest is submitted', async () => {
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn().mockReturnValue('blob:mock');
    URL.revokeObjectURL = vi.fn();
    const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const accountKey = { encryptedVaultKey: 'evk', vaultKeyIv: 'vki', vaultKeyTag: 'vkt' };
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    // FULL backup-encryption metadata so handleDownload proceeds PAST the
    // "Backup encryption is not configured" guard and runs the real download +
    // BWK decrypt + HMAC-sign + blob path. Without bwkSalt/encryptedBWK/bwkIv/
    // bwkTag the flow short-circuits at the guard and this test would assert
    // nothing about the download (the original bug).
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          // The file is signed only when it carries the key this session holds, at the
          // generation the account still reports.
          ...accountKey,
          vaultKeyVersion: useAuthStore.getState().vaultKeyVersion,
          settings: {
            ...defaultProfile.settings,
            backup: {
              enabled: true,
              scheduleHour: 3,
              backupEmails: ['backup@example.com'],
              isConfigured: true,
              bwkSalt: 'salt',
              encryptedBWK: 'ebwk',
              bwkIv: 'biv',
              bwkTag: 'btag',
            },
          },
        },
      },
    });
    // The server returns the backup document as text; handleDownload parses,
    // canonicalizes, HMAC-signs, and re-serializes it.
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history')
        return Promise.resolve({
          data: {
            success: true,
            data: [],
            pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          },
        });
      if (url === '/backup/download')
        return Promise.resolve({
          data: JSON.stringify({
            items: [],
            folders: [],
            ...accountKey,
            backupEncryption: {
              bwkSalt: 'salt',
              encryptedBWK: 'ebwk',
              bwkIv: 'biv',
              bwkTag: 'btag',
            },
          }),
        });
      return Promise.resolve({ data: {} });
    });

    await renderBackup();
    await waitFor(() => screen.getByText('Download Latest'));

    await act(async () => {
      fireEvent.click(screen.getByText('Download Latest'));
    });
    await waitFor(() => {
      expect(screen.getByPlaceholderText('Backup password')).toBeInTheDocument();
    });
    await act(async () => {
      fireEvent.change(screen.getByPlaceholderText('Backup password'), {
        target: { value: 'test-backup-password' },
      });
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    // The success toast is only emitted at the very END of the real path.
    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Backup downloaded with integrity signature',
          type: 'success',
        }),
      );
    });

    // The whole download contract actually ran: server fetch, BWK decrypt, HMAC
    // signing, and a Blob → anchor download. Any of these being broken now fails.
    expect(mockApiGet).toHaveBeenCalledWith(
      '/backup/download',
      expect.objectContaining({ responseType: 'text' }),
    );
    expect(cryptoService.decryptBWK).toHaveBeenCalled();
    expect(cryptoService.computeBackupHmac).toHaveBeenCalled();
    expect(URL.createObjectURL).toHaveBeenCalled();
    expect(anchorClick).toHaveBeenCalled();

    // The downloaded blob carries the integrity signature field.
    const blobArg = (URL.createObjectURL as ReturnType<typeof vi.fn>).mock.calls[0]![0] as Blob;
    const blobText = await blobArg.text();
    expect(JSON.parse(blobText)).toHaveProperty('integrity', 'mock-integrity-hmac');

    anchorClick.mockRestore();
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it('shows the download-failed error toast when the server download request rejects', async () => {
    // Full BWK metadata so the flow reaches api.get('/backup/download') — the
    // point of failure under test — instead of short-circuiting at the config
    // guard (whose 'Backup encryption is not configured' error toast the old
    // loose `type: 'error'` matcher accepted, masking a broken download path).
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: {
              enabled: true,
              scheduleHour: 3,
              backupEmails: ['backup@example.com'],
              isConfigured: true,
              bwkSalt: 'salt',
              encryptedBWK: 'ebwk',
              bwkIv: 'biv',
              bwkTag: 'btag',
            },
          },
        },
      },
    });
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/download') {
        return Promise.reject(new Error('Download failed'));
      }
      if (url === '/backup/history') {
        return Promise.resolve({
          data: {
            success: true,
            data: [],
            pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          },
        });
      }
      return Promise.resolve({ data: {} });
    });

    await renderBackup();
    await waitFor(() => screen.getByText('Download Latest'));

    // Click Download Latest — shows password prompt
    await act(async () => {
      fireEvent.click(screen.getByText('Download Latest'));
    });

    await waitFor(() => {
      expect(screen.getByPlaceholderText('Backup password')).toBeInTheDocument();
    });

    // Enter password and submit
    await act(async () => {
      fireEvent.change(screen.getByPlaceholderText('Backup password'), {
        target: { value: 'test-backup-password' },
      });
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    // The EXACT catch-block toast — not just "some error toast" — so the config
    // guard's error cannot satisfy it and deleting the catch would fail here.
    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to download backup', type: 'error' }),
      );
    });
    // The download really was attempted (proves we passed the config guard).
    expect(mockApiGet).toHaveBeenCalledWith(
      '/backup/download',
      expect.objectContaining({ responseType: 'text' }),
    );
  });

  // ---- Restore from Backup ----

  it('renders Restore from Backup section', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Restore from Backup')).toBeInTheDocument();
    });
  });

  it('shows Restore from File button initially', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Restore from File')).toBeInTheDocument();
    });
  });

  it('opens restore form when Restore from File is clicked', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));

    expect(screen.getByText('Backup File')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('Backup encryption password')).toBeInTheDocument();
    expect(screen.getByText('Restore')).toBeInTheDocument();
  });

  it('hides restore form when Cancel is clicked', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));
    expect(screen.getByText('Backup File')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Cancel'));
    expect(screen.queryByText('Backup File')).not.toBeInTheDocument();
  });

  it('shows Restore button as disabled when no file or password provided', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));

    const restoreBtn = screen.getByText('Restore');
    expect(restoreBtn).toBeDisabled();
  });

  it('shows conflict strategy selector in restore form', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));

    expect(screen.getByText('Conflict Strategy')).toBeInTheDocument();
    expect(screen.getByText('Skip')).toBeInTheDocument();
    expect(screen.getByText('Overwrite')).toBeInTheDocument();
    expect(screen.getByText('Keep Both')).toBeInTheDocument();
  });

  it('defaults to skip conflict strategy', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));

    const skipRadio = screen.getByDisplayValue('skip') as HTMLInputElement;
    expect(skipRadio.checked).toBe(true);
  });

  it('allows changing conflict strategy', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));

    const overwriteRadio = screen.getByDisplayValue('overwrite') as HTMLInputElement;
    fireEvent.click(overwriteRadio);
    expect(overwriteRadio.checked).toBe(true);

    const skipRadio = screen.getByDisplayValue('skip') as HTMLInputElement;
    expect(skipRadio.checked).toBe(false);
  });

  it('shows description text for each conflict strategy option', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));

    // Each strategy also decides what a full backup does with its documents (0.22.0).
    expect(
      screen.getByText('Keep existing items and documents, skip duplicates'),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        'Replace existing items, and the details of existing documents, with backup data',
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Keep existing items and documents, and add copies from the backup'),
    ).toBeInTheDocument();
  });

  // ---- Restore: re-encrypt (never adopt) the backup's rows ----

  // A H-Vault-produced backup always carries the vault-key fields. When the
  // backup's vault key differs from the current in-memory key the client
  // RE-ENCRYPTS the rows to the current key (never replaces the account key and
  // never requires a master password); when they match the rows are sent as-is.
  const backupFileWithVaultKey = {
    items: [],
    folders: [],
    encryptedVaultKey: 'evk',
    vaultKeyIv: 'vkiv',
    vaultKeyTag: 'vktag',
    backupEncryption: {
      encryptedBWK: 'ebwk',
      bwkIv: 'biv',
      bwkTag: 'btag',
      bwkSalt: 'bsalt',
      bwkEncryptedVaultKey: 'bevk',
      bwkVaultKeyIv: 'bvkiv',
      bwkVaultKeyTag: 'bvktag',
    },
  };

  // A backup carrying one item + one folder, used to prove re-encryption and
  // verbatim _id forwarding.
  const backupFileWithRows = {
    items: [
      {
        _id: 'aaaaaaaaaaaaaaaaaaaaaaaa',
        encryptedData: 'd',
        dataIv: 'di',
        dataTag: 'dt',
        encryptedName: 'n',
        nameIv: 'ni',
        nameTag: 'nt',
      },
    ],
    folders: [
      {
        _id: 'bbbbbbbbbbbbbbbbbbbbbbbb',
        encryptedName: 'fn',
        nameIv: 'fi',
        nameTag: 'ft',
      },
    ],
    encryptedVaultKey: 'evk',
    vaultKeyIv: 'vkiv',
    vaultKeyTag: 'vktag',
    backupEncryption: backupFileWithVaultKey.backupEncryption,
  };

  /**
   * These fixtures carry no `integrity` signature, so each one stops at the
   * unverified-restore prompt before anything is sent. The prompt is answered
   * here rather than in each case: what this block is about is re-encryption,
   * verbatim `_id` forwarding and the server's error surfacing, none of which the
   * gate changes. The gate itself is pinned in
   * `coverage-backup-settings.test.tsx`, which asserts the negative — that
   * nothing is sent while the prompt stands.
   */
  async function performRestore(fileData: Record<string, unknown> = backupFileWithVaultKey) {
    const { container } = await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));
    fireEvent.click(screen.getByText('Restore from File'));

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const backupFile = new File([JSON.stringify(fileData)], 'backup.json', {
      type: 'application/json',
    });
    fireEvent.change(fileInput, { target: { files: [backupFile] } });
    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Restore'));
    });

    const confirmUnverified = screen.queryByText('Restore Unverified Backup');
    if (confirmUnverified) {
      await act(async () => {
        fireEvent.click(confirmUnverified);
      });
    }
  }

  function restoreBody() {
    const call = mockApiPost.mock.calls.find((c) => c[0] === '/backup/restore');
    return (call?.[1] ?? {}) as Record<string, unknown>;
  }

  it('same-account un-rotated restore sends no adoptVaultKey/authHash and does not re-encrypt', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    // Backup vault key matches the current key -> rows already under it.
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(true);
    vi.mocked(cryptoService.encryptData).mockClear();
    mockApiPost.mockResolvedValue({
      data: {
        data: { itemsRestored: 1, itemsSkipped: 0, foldersRestored: 1, foldersSkipped: 0 },
      },
    });

    await performRestore(backupFileWithRows);

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    const body = restoreBody();
    expect(body).not.toHaveProperty('adoptVaultKey');
    expect(body).not.toHaveProperty('authHash');
    // Rows are already under the current key -> not re-encrypted, not re-authed.
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
    expect(cryptoService.getAuthHash).not.toHaveBeenCalled();
    const parsed = JSON.parse(body.data as string) as { items: Record<string, unknown>[] };
    expect(parsed.items[0]!.encryptedData).toBe('d');
  });

  it('cross-account/rotated restore re-encrypts rows to the current key and sends no adoptVaultKey/authHash', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    // Backup vault key DIFFERS -> re-encrypt to the current key, never adopt.
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);
    vi.mocked(cryptoService.encryptData).mockClear();
    mockApiPost.mockResolvedValue({
      data: {
        data: { itemsRestored: 1, itemsSkipped: 0, foldersRestored: 1, foldersSkipped: 0 },
      },
    });

    await performRestore(backupFileWithRows);

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    const body = restoreBody();
    // The account's vault key is never replaced; no master-password re-auth.
    expect(body).not.toHaveProperty('adoptVaultKey');
    expect(body).not.toHaveProperty('authHash');
    expect(cryptoService.getAuthHash).not.toHaveBeenCalled();
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Master password required' }),
    );
    // Rows were re-encrypted with the current key (mock returns 'enc').
    expect(cryptoService.encryptData).toHaveBeenCalled();
    const parsed = JSON.parse(body.data as string) as {
      items: Record<string, unknown>[];
      folders: Record<string, unknown>[];
    };
    expect(parsed.items[0]!.encryptedData).toBe('enc');
    expect(parsed.folders[0]!.encryptedName).toBe('enc');
  });

  it('drops only a single undecryptable passwordHistory entry, not the whole item', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);
    // One history entry fails to decrypt; data/name and the other entry succeed.
    vi.mocked(cryptoService.decryptData).mockImplementation((enc: string) =>
      enc === 'bad-pw' ? Promise.reject(new Error('corrupt')) : Promise.resolve('decrypted'),
    );
    mockApiPost.mockResolvedValue({
      data: {
        data: { itemsRestored: 1, itemsSkipped: 0, foldersRestored: 0, foldersSkipped: 0 },
      },
    });

    const fixture = {
      items: [
        {
          _id: 'cccccccccccccccccccccccc',
          encryptedData: 'd',
          dataIv: 'di',
          dataTag: 'dt',
          encryptedName: 'n',
          nameIv: 'ni',
          nameTag: 'nt',
          passwordHistory: [
            {
              encryptedPassword: 'bad-pw',
              iv: 'i1',
              tag: 't1',
              changedAt: '2026-01-01T00:00:00.000Z',
            },
            {
              encryptedPassword: 'good-pw',
              iv: 'i2',
              tag: 't2',
              changedAt: '2026-01-02T00:00:00.000Z',
            },
          ],
        },
      ],
      folders: [],
      encryptedVaultKey: 'evk',
      vaultKeyIv: 'vkiv',
      vaultKeyTag: 'vktag',
      backupEncryption: backupFileWithVaultKey.backupEncryption,
    };

    await performRestore(fixture);

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    const parsed = JSON.parse(restoreBody().data as string) as {
      items: { passwordHistory?: unknown[] }[];
    };
    // The item survived (not dropped) and only the good history entry remains.
    expect(parsed.items).toHaveLength(1);
    expect(parsed.items[0]!.passwordHistory).toHaveLength(1);
  });

  it('forwards item and folder _id values verbatim (client never strips ids)', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(true);
    mockApiPost.mockResolvedValue({
      data: {
        data: { itemsRestored: 1, itemsSkipped: 0, foldersRestored: 1, foldersSkipped: 0 },
      },
    });

    await performRestore(backupFileWithRows);

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    const parsed = JSON.parse(restoreBody().data as string) as {
      items: Record<string, unknown>[];
      folders: Record<string, unknown>[];
    };
    expect(parsed.items[0]!._id).toBe('aaaaaaaaaaaaaaaaaaaaaaaa');
    expect(parsed.folders[0]!._id).toBe('bbbbbbbbbbbbbbbbbbbbbbbb');
  });

  it('surfaces the server error message when a restore is rejected', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);
    mockApiPost.mockRejectedValue(new Error('Restore failed on server'));

    await performRestore(backupFileWithRows);

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Failed to restore backup',
          description: 'Restore failed on server',
          type: 'error',
        }),
      );
    });
  });

  // ---- Setup Encryption (when not configured) ----

  it('shows Setup Backup Encryption card when not configured', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: {
              enabled: false,
              scheduleHour: 3,
              backupEmails: [],
              isConfigured: false,
            },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });

    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Setup Backup Encryption')).toBeInTheDocument();
    });
  });

  it('does not show Setup Backup Encryption card when already configured', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Backup Configuration'));

    expect(screen.queryByText('Setup Backup Encryption')).not.toBeInTheDocument();
  });

  it('shows password strength indicator when backup password is entered', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });

    await renderBackup();
    await waitFor(() => screen.getByText('Setup Backup Encryption'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'SuperStrongPass!' },
    });

    await waitFor(() => {
      expect(screen.getByText('Very strong')).toBeInTheDocument();
    });
  });

  it('shows error toast when backup passwords do not match', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });

    await renderBackup();
    await waitFor(() => screen.getByText('Setup Backup Encryption'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'SuperStrongPass!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'DifferentPass!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'TestMasterPw!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Passwords do not match', type: 'error' }),
      );
    });
  });

  it('calls setup API when encryption is configured correctly', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });
    mockApiPost.mockResolvedValue({ data: { success: true } });

    await renderBackup();
    await waitFor(() => screen.getByText('Setup Backup Encryption'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'SuperStrongPass!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'SuperStrongPass!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'TestMasterPw!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith(
        '/backup/setup',
        expect.objectContaining({ authHash: 'mock-auth-hash' }),
      );
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Backup encryption configured', type: 'success' }),
      );
    });
  });

  it('shows error toast when setup encryption fails', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });
    mockApiPost.mockRejectedValue(new Error('Setup failed'));

    await renderBackup();
    await waitFor(() => screen.getByText('Setup Backup Encryption'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'SuperStrongPass!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'SuperStrongPass!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'TestMasterPw!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to setup backup encryption', type: 'error' }),
      );
    });
  });

  it('shows Setup Encryption button as disabled when password is too weak', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });

    await renderBackup();
    await waitFor(() => screen.getByText('Setup Backup Encryption'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'weak' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'weak' },
    });

    const setupBtn = screen.getByText('Setup Encryption');
    expect(setupBtn).toBeDisabled();
  });

  // ---- Change Backup Password (when configured) ----

  it('shows Change Backup Password section when configured', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Change Backup Password')).toBeInTheDocument();
    });
  });

  it('shows "Change backup encryption password" link', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Change backup encryption password')).toBeInTheDocument();
    });
  });

  it('opens change password form when link is clicked', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));

    expect(screen.getByPlaceholderText('New backup password')).toBeInTheDocument();
    expect(screen.getByText('Change Password')).toBeInTheDocument();
  });

  it('hides change password form when Cancel is clicked', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));
    expect(screen.getByPlaceholderText('New backup password')).toBeInTheDocument();

    // Find the Cancel buttons, pick the one from change password section
    const cancelButtons = screen.getAllByText('Cancel');
    fireEvent.click(cancelButtons[cancelButtons.length - 1]!);

    expect(screen.queryByPlaceholderText('New backup password')).not.toBeInTheDocument();
  });

  it('shows password strength for new backup password', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));

    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'AnotherStrongPw!' },
    });

    await waitFor(() => {
      expect(screen.getByText('Very strong')).toBeInTheDocument();
    });
  });

  it('calls change password API with new backup password', async () => {
    mockApiPut.mockResolvedValue({ data: { success: true } });
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MyMasterPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'NewStrongBackup!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Change Password'));
    });

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith('/backup/change-password', expect.any(Object));
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Backup password changed', type: 'success' }),
      );
    });
  });

  it('derives authHash from master password before sending change backup password request', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');
    mockApiPut.mockResolvedValue({ data: { success: true } });
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MyMasterPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'NewStrongBackup!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Change Password'));
    });

    await waitFor(() => {
      // Verify deriveKeys was called with the master password and user email
      expect(cryptoService.deriveKeys).toHaveBeenCalledWith(
        'MyMasterPassword1!',
        'test@example.com',
      );
      // Verify getAuthHash was called with the derived authKey
      expect(cryptoService.getAuthHash).toHaveBeenCalled();
      // Verify the API receives the derived authHash, not the raw password
      expect(mockApiPut).toHaveBeenCalledWith(
        '/backup/change-password',
        expect.objectContaining({ password: 'mock-auth-hash' }),
      );
      // Verify authKey was cleaned up
      expect(cryptoService.clearKey).toHaveBeenCalled();
    });
  });

  it('shows error toast when change backup password fails', async () => {
    mockApiPut.mockRejectedValue(new Error('Change failed'));
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MyMasterPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'NewStrongBackup!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Change Password'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to change backup password', type: 'error' }),
      );
    });
  });

  it('shows error when new backup password is too weak', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'weak' },
    });

    // Button should be disabled
    const changeBtn = screen.getByText('Change Password');
    expect(changeBtn).toBeDisabled();
  });

  // ---- Backup History ----

  /** A history page as the server really sends one. */
  function historyPage(page: number, totalPages: number, total: number) {
    return {
      success: true,
      data: Array.from({ length: Math.min(10, total) }, (_, i) => ({
        _id: `p${String(page)}-${String(i)}`,
        status: 'success' as const,
        timestamp: '2026-02-20T03:00:00Z',
        itemCount: i,
        sentTo: ['backup@example.com'],
      })),
      pagination: { page, limit: 10, total, totalPages },
    };
  }

  it('asks the server for one page and reads the envelope it answers with', async () => {
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history') return Promise.resolve({ data: historyPage(1, 4, 37) });
      return Promise.resolve({ data: {} });
    });

    await renderBackup();

    // The original defect in one assertion: the request was sent with no params
    // at all and the response was typed so that `pagination` did not exist, so
    // everything past the first page was unreachable and nothing could say so.
    await waitFor(() => {
      expect(mockApiGet).toHaveBeenCalledWith('/backup/history', {
        params: { page: 1, limit: 10 },
      });
    });
    expect(await screen.findByText('37 entries, newest first')).toBeInTheDocument();
    expect(screen.getByText(/Page 1 of 4/)).toBeInTheDocument();
    // Ten rows at most, because the SERVER decided the page size.
    expect(screen.getAllByText('success')).toHaveLength(10);
  });

  it('walks forward and back, and stops at both ends', async () => {
    let served = 1;
    mockApiGet.mockImplementation((url: string, config?: { params?: { page?: number } }) => {
      if (url === '/backup/history') {
        served = config?.params?.page ?? 1;
        return Promise.resolve({ data: historyPage(served, 3, 25) });
      }
      return Promise.resolve({ data: {} });
    });

    await renderBackup();
    await screen.findByText(/Page 1 of 3/);
    expect(screen.getByRole('button', { name: /previous page/i })).toHaveAttribute(
      'aria-disabled',
      'true',
    );

    fireEvent.click(screen.getByRole('button', { name: /next page/i }));
    await waitFor(() => {
      expect(served).toBe(2);
    });

    fireEvent.click(screen.getByRole('button', { name: /previous page/i }));
    await waitFor(() => {
      expect(served).toBe(1);
    });
  });

  it('draws no pagination at all when everything fits on one page', async () => {
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history') return Promise.resolve({ data: historyPage(1, 1, 3) });
      return Promise.resolve({ data: {} });
    });

    await renderBackup();
    await screen.findByText('3 entries, newest first');
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument();
  });

  it('re-reads page one exactly once after a backup is triggered', async () => {
    let historyCalls = 0;
    let lastPage = 0;
    mockApiGet.mockImplementation((url: string, config?: { params?: { page?: number } }) => {
      if (url === '/backup/history') {
        historyCalls += 1;
        lastPage = config?.params?.page ?? 1;
        return Promise.resolve({ data: historyPage(lastPage, 3, 25) });
      }
      return Promise.resolve({ data: {} });
    });
    mockApiPost.mockResolvedValue({ data: { success: true, message: 'ok', data: {} } });

    await renderBackup();
    await screen.findByText(/Page 1 of 3/);

    // FROM PAGE ONE, which is the case with teeth. `setHistoryPage(1)` alone is a
    // no-op here — the state does not change, so the effect does not re-run and
    // the row the server just wrote is never read back. Only the reload token
    // makes this a request.
    const beforeFirst = historyCalls;
    fireEvent.click(screen.getByRole('button', { name: /Backup Now/ }));
    await waitFor(() => {
      expect(historyCalls).toBe(beforeFirst + 1);
    });

    // AND FROM PAGE TWO, which is the other half: it must land back on page one,
    // and it must do so with ONE request rather than two.
    fireEvent.click(screen.getByRole('button', { name: /next page/i }));
    await waitFor(() => {
      expect(lastPage).toBe(2);
    });
    const beforeSecond = historyCalls;

    fireEvent.click(screen.getByRole('button', { name: /Backup Now/ }));

    await waitFor(() => {
      expect(lastPage).toBe(1);
    });
    expect(historyCalls).toBe(beforeSecond + 1);
  });

  it('renders Backup History section', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('Backup History')).toBeInTheDocument();
      expect(screen.getByText(/entries, newest first/)).toBeInTheDocument();
    });
  });

  it('displays backup history entries with success and failed statuses', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('success')).toBeInTheDocument();
      expect(screen.getByText('failed')).toBeInTheDocument();
    });
  });

  it('displays error message for failed backup entries', async () => {
    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('SMTP timeout')).toBeInTheDocument();
    });
  });

  it('displays sent-to email in history entries', async () => {
    await renderBackup();
    await waitFor(() => {
      const emails = screen.getAllByText('backup@example.com');
      // At least in the history entries
      expect(emails.length).toBeGreaterThanOrEqual(1);
    });
  });

  it('shows "No backup history" when history is empty', async () => {
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history') {
        return Promise.resolve({
          data: {
            success: true,
            data: [],
            pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          },
        });
      }
      return Promise.resolve({ data: {} });
    });

    await renderBackup();
    await waitFor(() => {
      expect(screen.getByText('No backup history')).toBeInTheDocument();
    });
  });

  it('reports a failed history load instead of showing an empty one', async () => {
    // This case used to assert the OPPOSITE — that a rejected request rendered
    // "No backup history" — which is the defect rather than the behaviour: it
    // makes a broken endpoint indistinguishable from an account that has never
    // run a backup. The same rule is already written down one directory over, on
    // the document list: a failure is a state of the section, not a silence.
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history') {
        return Promise.reject(new Error('History not available'));
      }
      return Promise.resolve({ data: {} });
    });

    await renderBackup();

    // The rest of the page still works — the failure is contained to its card.
    await waitFor(() => {
      expect(screen.getByText('Backup Settings')).toBeInTheDocument();
      expect(screen.getByRole('alert')).toHaveTextContent('Backup history could not be loaded.');
    });
    expect(screen.queryByText('No backup history')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('shows restore button even when backup is not configured (for restoring from backup file with embedded metadata)', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });

    await renderBackup();
    await waitFor(() => screen.getByText('Backup Settings'));

    // Restore should be available even without backup configuration
    expect(screen.getByText('Restore from File')).toBeInTheDocument();
  });

  it('disables download button when not configured', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });

    await renderBackup();
    await waitFor(() => screen.getByText('Download Latest'));

    const downloadBtn = screen.getByText('Download Latest').closest('button');
    expect(downloadBtn).toBeDisabled();
  });

  it('does not show Change Backup Password section when not configured', async () => {
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });

    await renderBackup();
    await waitFor(() => screen.getByText('Backup Settings'));

    expect(screen.queryByText('Change Backup Password')).not.toBeInTheDocument();
  });

  it('encrypts vault key with BWK during backup setup', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          ...defaultProfile,
          settings: {
            ...defaultProfile.settings,
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockApiGet.mockResolvedValue({ data: { data: [] } });
    mockApiPost.mockResolvedValue({ data: { success: true } });

    await renderBackup();
    await waitFor(() => screen.getByText('Setup Encryption'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'StrongBackupPw1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'StrongBackupPw1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'TestMasterPw!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(cryptoService.encryptVaultKeyWithBWK).toHaveBeenCalled();
      expect(mockApiPost).toHaveBeenCalledWith(
        '/backup/setup',
        expect.objectContaining({ authHash: 'mock-auth-hash', bwkEncryptedVaultKey: 'bwkEncVK' }),
      );
    });
  });

  it('includes BWK vault key data in backup password change', async () => {
    const { cryptoService } = await import('../src/services/crypto/cryptoService');
    mockApiPut.mockResolvedValue({ data: { success: true } });

    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MyMasterPassword1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'NewStrongBackup!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Change Password'));
    });

    await waitFor(() => {
      expect(cryptoService.encryptVaultKeyWithBWK).toHaveBeenCalled();
      expect(mockApiPut).toHaveBeenCalledWith(
        '/backup/change-password',
        expect.objectContaining({ newBwkEncryptedVaultKey: 'bwkEncVK' }),
      );
    });
  });

  // ---- Restore no longer needs a master password (re-encrypt, not adopt) ----

  it('does not render a master password field in the restore form', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));

    fireEvent.click(screen.getByText('Restore from File'));

    await waitFor(() => screen.getByPlaceholderText('Backup encryption password'));
    // The vault key is never replaced, so no master-password re-auth is needed.
    expect(screen.queryByPlaceholderText('Your current master password')).toBeNull();
    expect(screen.queryByLabelText(/Master Password/)).toBeNull();
  });
});
