/**
 * BackupSettingsPage — branch/error-path coverage.
 *
 * Complements tests/settings-pages.test.tsx (which covers the happy-path
 * rendering, the save/trigger basics, the setup form and the same-account vs
 * cross-account re-encryption decision). This file targets the behaviors that
 * suite leaves untested:
 *
 *  - the backup-email editor (add / duplicate / remove / Enter key / cap)
 *  - trigger partial-email-failure reporting (emailsFailed + failedEmails)
 *  - the real DOWNLOAD path: BEK derivation, BWK decryption, the HMAC
 *    integrity signature embedded in the downloaded file, wrong-password
 *  - RESTORE: profile fallback when the file carries no encryption metadata,
 *    integrity verification (valid + TAMPERED), cross-account vault-key
 *    recovery via the BWK-wrapped copy, undecryptable-row filtering, the
 *    all-rows-failed abort, and the trashed-auto-restored notice
 *  - the "no user in store" guards on setup and change-password
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AxiosError } from 'axios';
import { render, screen, fireEvent, waitFor, act, cleanup } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';
import React from 'react';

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

const { mockGetProfileApi, mockToast, mockApiGet, mockApiPost, mockApiPut } = vi.hoisted(() => ({
  mockGetProfileApi: vi.fn(),
  mockToast: vi.fn(),
  mockApiGet: vi.fn(),
  mockApiPost: vi.fn(),
  mockApiPut: vi.fn(),
}));

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    deriveKeys: vi.fn().mockResolvedValue({
      masterEncryptionKey: new Uint8Array(32),
      authKey: new Uint8Array(32),
    }),
    getAuthHash: vi.fn().mockReturnValue('mock-auth-hash'),
    importVaultKey: vi.fn().mockResolvedValue(new Uint8Array(32)),
    decryptVaultKey: vi.fn(),
    vaultKeyEqualsRaw: vi.fn(),
    encryptData: vi.fn(),
    decryptData: vi.fn(),
    decryptDataWithAad: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
    generateSalt: vi.fn().mockReturnValue(new Uint8Array(16)),
    deriveBEK: vi.fn(),
    generateBWK: vi.fn().mockReturnValue(new Uint8Array(32)),
    encryptBWK: vi.fn().mockResolvedValue({ encrypted: 'encBWK', iv: 'bwkIv', tag: 'bwkTag' }),
    encryptVaultKeyWithBWK: vi
      .fn()
      .mockResolvedValue({ encrypted: 'bwkEncVK', iv: 'bwkVKIv', tag: 'bwkVKTag' }),
    decryptVaultKeyWithBWK: vi.fn(),
    decryptBWK: vi.fn(),
    computeBackupHmac: vi.fn(),
    verifyBackupHmac: vi.fn(),
    base64ToArrayBuffer: vi.fn().mockReturnValue(new Uint8Array(16)),
    arrayBufferToBase64: vi.fn().mockReturnValue('base64salt'),
  },
}));

vi.mock('../src/services/api/userApi', () => ({
  getProfileApi: (...args: unknown[]) => mockGetProfileApi(...args),
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  api: {
    get: (...args: unknown[]) => mockApiGet(...args),
    post: (...args: unknown[]) => mockApiPost(...args),
    put: (...args: unknown[]) => mockApiPut(...args),
    delete: vi.fn(),
    interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    defaults: { headers: { common: {} } },
  },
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
    if (password.length <= 8) return { score: 1, feedback: { warning: 'Weak', suggestions: [] } };
    return { score: 4, feedback: { warning: '', suggestions: [] } };
  },
}));

import { useAuthStore } from '../src/stores/authStore';
import { useUIStore } from '../src/stores/uiStore';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { SessionOwnershipError } from '../src/lib/sessionOwnership';
import { MAX_BACKUP_EMAILS } from '@hvault/shared';
import { OTHER_VAULT_KEY, held, switchAccount, type Held } from './support/restoringSession';
import { settleBusyPage } from './support/settlePage';
import { accessTokenFor } from './support/accessTokens.js';
import { loadBeforeTests } from './support/loadBeforeTests';

// ---------------------------------------------------------------------------
// Fixtures / helpers
// ---------------------------------------------------------------------------

type BackupSettings = Record<string, unknown>;

/** A recipient as the server reports it (F-05): address, state, confirmation, owner approval. */
function recipient(
  email: string,
  state: 'pending' | 'confirmed' | 'suspended' = 'confirmed',
  approved = true,
): Record<string, unknown> {
  return {
    email,
    state,
    confirmedAt: state === 'confirmed' ? '2026-09-01T00:00:00.000Z' : null,
    approved,
  };
}

const CONFIGURED_BACKUP: BackupSettings = {
  enabled: true,
  scheduleHour: 3,
  backupEmails: [],
  backupRecipients: [recipient('backup@example.com')],
  isConfigured: true,
  encryptedBWK: 'server-ebwk',
  bwkIv: 'server-biv',
  bwkTag: 'server-btag',
  bwkSalt: 'server-bsalt',
};

/** The account's vault key sealed under its master key, as the profile and a backup carry it. */
const ACCOUNT_KEY = {
  encryptedVaultKey: 'account-evk',
  vaultKeyIv: 'account-vki',
  vaultKeyTag: 'account-vkt',
};

function profileWith(backup: BackupSettings, account: Record<string, unknown> = {}) {
  return {
    data: {
      success: true,
      data: {
        ...ACCOUNT_KEY,
        // The generation the session below holds.
        vaultKeyVersion: 7,
        email: 'test@example.com',
        emailVerified: true,
        twoFactorEnabled: false,
        settings: {
          autoLockTimeout: 15,
          clipboardClearTimeout: 30,
          theme: 'system' as const,
          backup,
        },
        ...account,
      },
    },
  };
}

/** The four fields that name the account's backup key, as a downloaded backup carries them. */
const ACCOUNT_BWK_WRAPPER = {
  encryptedBWK: 'server-ebwk',
  bwkIv: 'server-biv',
  bwkTag: 'server-btag',
  bwkSalt: 'server-bsalt',
};

/** A backup as the server builds it for this account. */
function serverBackup(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    items: [SAMPLE_ITEM],
    folders: [],
    version: 1,
    ...ACCOUNT_KEY,
    backupEncryption: { ...ACCOUNT_BWK_WRAPPER },
    ...overrides,
  };
}

/** A backup file that carries its own encryption metadata + BWK-wrapped VK. */
const FILE_ENCRYPTION_META = {
  encryptedBWK: 'file-ebwk',
  bwkIv: 'file-biv',
  bwkTag: 'file-btag',
  bwkSalt: 'file-bsalt',
  bwkEncryptedVaultKey: 'file-bevk',
  bwkVaultKeyIv: 'file-bvkiv',
  bwkVaultKeyTag: 'file-bvktag',
};

const SAMPLE_ITEM = {
  _id: 'aaaaaaaaaaaaaaaaaaaaaaaa',
  encryptedData: 'd',
  dataIv: 'di',
  dataTag: 'dt',
  encryptedName: 'n',
  nameIv: 'ni',
  nameTag: 'nt',
};

const SAMPLE_FOLDER = {
  _id: 'bbbbbbbbbbbbbbbbbbbbbbbb',
  encryptedName: 'fn',
  nameIv: 'fi',
  nameTag: 'ft',
};

/**
 * DISTINGUISHABLE stand-ins for the two unwrapped backup wrapping keys, keyed on
 * the wrapper ciphertext — the only field that differs between the account's
 * block and the file's.
 *
 * Load-bearing, and the reason is a defect this suite could not previously see.
 * Restore unwraps BOTH wrappers and hands them to different consumers: the
 * account's decides the integrity verdict, the file's opens the file's own
 * BWK-wrapped vault key. A `decryptBWK` that resolved one buffer for every input
 * — which is what this file used to mock — passes whichever key the page plumbs
 * wherever, so the cross-account plumbing could be wrong and still green.
 *
 * ASSERT ON THESE BY IDENTITY (`toBe`), NEVER WITH `toHaveBeenCalledWith` OR
 * `toEqual`. Measured: Vitest's structural equality reports two same-length
 * `ArrayBuffer`s as equal whatever bytes they hold, so
 * `toHaveBeenCalledWith(…, ACCOUNT_BWK)` passes when the FILE's key was used —
 * which is precisely the defect these two constants exist to catch. Read the key
 * out of `mock.calls` and compare it with `toBe`.
 */
const ACCOUNT_BWK = new Uint8Array([0xa0, 0xa1]).buffer;
const FILE_BWK = new Uint8Array([0xf0, 0xf1]).buffer;

/**
 * Every buffer handed to `cryptoService.clearKey`, BY REFERENCE.
 *
 * Returned as a raw array rather than asserted with `toHaveBeenCalledWith`, for
 * the reason in the note above: `ArrayBuffer`s compare equal to each other under
 * Vitest's structural equality, so only `toContain`/`toBe` — which use identity
 * — can say WHICH key was zeroed. The mocked salt goes through here too, which
 * is exactly why counting calls would prove nothing.
 */
function zeroedKeys(): unknown[] {
  return vi.mocked(cryptoService.clearKey).mock.calls.map(([buffer]) => buffer);
}

function bwkFor(encryptedBWK: unknown): ArrayBuffer {
  if (encryptedBWK === CONFIGURED_BACKUP.encryptedBWK) return ACCOUNT_BWK;
  if (encryptedBWK === FILE_ENCRYPTION_META.encryptedBWK) return FILE_BWK;
  // A wrapper this file did not name: still its own buffer, so an unexpected
  // third key cannot be mistaken for either of the two above.
  return new Uint8Array([0x99]).buffer;
}

async function renderBackup() {
  const { default: BackupSettingsPage } = await import('../src/pages/BackupSettingsPage');
  let result: ReturnType<typeof render>;
  await act(async () => {
    result = render(
      <MemoryRouter initialEntries={['/settings/backup']}>
        <Routes>
          <Route path="/settings" element={<div>Settings Home</div>} />
          <Route path="/settings/backup" element={<BackupSettingsPage />} />
        </Routes>
      </MemoryRouter>,
    );
  });
  return result!;
}

function restoreBody(): Record<string, unknown> {
  const call = mockApiPost.mock.calls.find((c) => c[0] === '/backup/restore');
  return (call?.[1] ?? {}) as Record<string, unknown>;
}

function restoredPayload(): {
  items?: Record<string, unknown>[];
  folders?: Record<string, unknown>[];
} {
  return JSON.parse(String(restoreBody().data)) as {
    items?: Record<string, unknown>[];
    folders?: Record<string, unknown>[];
  };
}

/** The label of the control that carries an unverifiable restore past the prompt. */
const CONFIRM_UNVERIFIED = 'Restore Unverified Backup';
const CANCEL_UNVERIFIED = 'Cancel Restore';

/**
 * Opens the restore form, attaches `fileData` as the backup file and submits.
 *
 * A file whose signature this account cannot verify — which, since the policy
 * changed, is every unsigned file and every foreign one — stops at a prompt, and
 * this helper ANSWERS IT AFFIRMATIVELY by default. That is deliberate: the cases
 * below are about re-encryption, row filtering and the notices, not about the
 * gate, and a gate answered in the helper keeps them saying what they were
 * written to say. The gate itself is pinned by its own cases further down, which
 * pass `unverified: 'cancel'` or `'leave'` and assert the negative, so a
 * regression that stopped raising the prompt at all still fails there.
 */
async function performRestore(
  fileData: unknown,
  opts: { sizeOverride?: number; unverified?: 'confirm' | 'cancel' | 'leave' } = {},
) {
  const { container } = await renderBackup();
  await waitFor(() => screen.getByText('Restore from File'));
  fireEvent.click(screen.getByText('Restore from File'));

  const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
  const file = new File([JSON.stringify(fileData)], 'backup.enc', { type: 'application/json' });
  if (opts.sizeOverride !== undefined) {
    Object.defineProperty(file, 'size', { value: opts.sizeOverride });
  }
  fireEvent.change(fileInput, { target: { files: [file] } });
  // Scoped by id: the (unconfigured) setup card uses the same placeholder.
  const passwordInput = container.querySelector('#restore-password') as HTMLInputElement;
  fireEvent.change(passwordInput, { target: { value: 'BackupPass!' } });
  await act(async () => {
    fireEvent.click(screen.getByText('Restore'));
  });

  const answer = opts.unverified ?? 'confirm';
  if (answer === 'leave') return;
  const control = screen.queryByText(answer === 'confirm' ? CONFIRM_UNVERIFIED : CANCEL_UNVERIFIED);
  if (control) {
    await act(async () => {
      fireEvent.click(control);
    });
  }
}

/**
 * The recoverable refusal the two vault-key-sealing backup writes answer with:
 * a 409 whose `data` carries the account's CURRENT generation. Discriminated on
 * the presence of that number and never on the message, which is what
 * `staleVaultKeyVersion` does.
 */
function staleVaultKeyRejection(): AxiosError {
  // A REAL `AxiosError`, because `staleVaultKeyVersion` gates on `isAxiosError`
  // before it looks at anything else — a hand-rolled `{ response: … }` would be
  // ignored and this case would assert that the notice stays silent while
  // believing it asserts the opposite.
  return new AxiosError('conflict', 'ERR_BAD_REQUEST', undefined, undefined, {
    status: 409,
    statusText: 'Conflict',
    headers: {},
    config: { headers: {} } as never,
    data: {
      success: false,
      message: 'The vault key was rotated elsewhere. Reload to pick up vault key version 9.',
      data: { vaultKeyVersion: 9 },
    },
  });
}

// ---------------------------------------------------------------------------

loadBeforeTests(() => import('../src/pages/BackupSettingsPage'));

describe('BackupSettingsPage — emails, download, restore branches', () => {
  beforeEach(() => {
    vi.clearAllMocks();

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
      // Deliberately NOT zero: every restored row is re-encrypted to THIS key,
      // and the request names the generation that goes with it. A base of zero
      // would let a hardcoded default pass as the real number.
      vaultKeyVersion: 7,
    });
    // The notice is app-wide state that no mock reset clears, so it is reset
    // here: a case that leaves it set would decide the next case's assertion.
    useUIStore.setState({ staleVaultKeyVersion: null });

    mockGetProfileApi.mockResolvedValue(profileWith(CONFIGURED_BACKUP));
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history')
        return Promise.resolve({
          data: {
            success: true,
            data: [],
            pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          },
        });
      return Promise.resolve({ data: {} });
    });
    mockApiPut.mockResolvedValue({ data: { success: true } });
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        message: 'ok',
        data: { itemsRestored: 1, itemsSkipped: 0, foldersRestored: 0, foldersSkipped: 0 },
      },
    });

    // Crypto defaults: correct password, valid integrity, same-account key.
    vi.mocked(cryptoService.deriveBEK).mockResolvedValue(
      new Uint8Array(32) as unknown as CryptoKey,
    );
    vi.mocked(cryptoService.decryptBWK).mockImplementation((encryptedBWK: string) =>
      Promise.resolve(bwkFor(encryptedBWK)),
    );
    vi.mocked(cryptoService.verifyBackupHmac).mockResolvedValue(true);
    vi.mocked(cryptoService.computeBackupHmac).mockResolvedValue('hmac-signature');
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new Uint8Array(32).buffer);
    vi.mocked(cryptoService.decryptVaultKeyWithBWK).mockResolvedValue(new Uint8Array(32).buffer);
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(true);
    vi.mocked(cryptoService.decryptData).mockResolvedValue('plaintext');
    vi.mocked(cryptoService.encryptData).mockResolvedValue({
      encrypted: 'reenc',
      iv: 'reiv',
      tag: 'retag',
    });
  });

  // =========================================================================
  // Load
  // =========================================================================

  it('surfaces a load failure when the profile response is not successful', async () => {
    mockGetProfileApi.mockResolvedValue({ data: { success: false } });
    await renderBackup();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to load backup settings', type: 'error' }),
      );
    });
  });

  it('navigates back to /settings from the back button', async () => {
    await renderBackup();
    await waitFor(() => screen.getByLabelText('Back to settings'));

    fireEvent.click(screen.getByLabelText('Back to settings'));

    await waitFor(() => {
      expect(screen.getByText('Settings Home')).toBeInTheDocument();
    });
  });

  // =========================================================================
  // Backup email editor
  // =========================================================================

  /** Types the master password into the recipients' field and saves the list. */
  async function saveRecipients(password = 'master-pw'): Promise<void> {
    fireEvent.change(screen.getByLabelText('Master password (required to change recipients)'), {
      target: { value: password },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Save Recipients'));
    });
  }

  function recipientsReply(recipients: Record<string, unknown>[], sent = 0, pending = 0) {
    return {
      data: {
        success: true,
        data: { recipients, confirmationsSent: sent, confirmationsPending: pending },
      },
    };
  }

  it('adds a backup email, lowercasing and trimming it, and saves the list with the master-password proof', async () => {
    mockApiPut.mockResolvedValue(
      recipientsReply(
        [recipient('backup@example.com'), recipient('second@example.com', 'pending')],
        1,
      ),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));

    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: '  Second@Example.COM  ' },
    });
    fireEvent.click(screen.getByText('Add'));

    // Normalized in the list, marked unsaved, and the input reset.
    expect(screen.getByText('second@example.com')).toBeInTheDocument();
    expect(screen.getByText('Not saved yet')).toBeInTheDocument();
    expect((screen.getByPlaceholderText('Add backup email') as HTMLInputElement).value).toBe('');

    await saveRecipients();

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith('/backup/recipients', {
        authHash: 'mock-auth-hash',
        backupEmails: ['backup@example.com', 'second@example.com'],
      });
    });
    expect(vi.mocked(cryptoService.deriveKeys)).toHaveBeenCalledWith(
      'master-pw',
      'test@example.com',
    );
    // The server's answer replaces the list: the new address now waits to confirm.
    expect(await screen.findByText('Waiting for confirmation')).toBeInTheDocument();
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Backup recipients saved. Confirmation email sent to 1 address.',
        type: 'success',
      }),
    );
    // The derived proof key is zeroed, and the password field is cleared.
    expect(zeroedKeys().length).toBeGreaterThan(0);
    expect(
      (screen.getByLabelText('Master password (required to change recipients)') as HTMLInputElement)
        .value,
    ).toBe('');
  });

  it('never sends recipients with the schedule: Save Settings carries only the switch and the hour', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Save Settings'));

    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'sneaky@example.com' },
    });
    fireEvent.click(screen.getByText('Add'));
    await act(async () => {
      fireEvent.click(screen.getByText('Save Settings'));
    });

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith('/backup/settings', {
        enabled: true,
        scheduleHour: 3,
      });
    });
    expect(mockApiPut.mock.calls.some(([url]) => url === '/backup/recipients')).toBe(false);
  });

  it('adds the email on Enter without submitting the form', async () => {
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));

    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'enter@example.com' },
    });
    fireEvent.keyDown(screen.getByPlaceholderText('Add backup email'), { key: 'Enter' });

    expect(screen.getByText('enter@example.com')).toBeInTheDocument();
  });

  it('rejects a duplicate backup email and leaves the list unchanged', async () => {
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));

    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'BACKUP@example.com' },
    });
    fireEvent.click(screen.getByText('Add'));

    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Email already added', type: 'error' }),
    );
    expect(screen.getAllByText('backup@example.com')).toHaveLength(1);
    // Still 1 of MAX in the counter.
    expect(screen.getByText(`(1/${String(MAX_BACKUP_EMAILS)})`)).toBeInTheDocument();
  });

  it('hides the add-email input once MAX_BACKUP_EMAILS are configured', async () => {
    const recipients = Array.from({ length: MAX_BACKUP_EMAILS }, (_, i) =>
      recipient(`u${String(i)}@example.com`),
    );
    mockGetProfileApi.mockResolvedValue(
      profileWith({ ...CONFIGURED_BACKUP, backupRecipients: recipients }),
    );

    await renderBackup();
    await waitFor(() =>
      screen.getByText(`(${String(MAX_BACKUP_EMAILS)}/${String(MAX_BACKUP_EMAILS)})`),
    );

    expect(screen.queryByPlaceholderText('Add backup email')).not.toBeInTheDocument();
  });

  it('removes a backup email and saves the shortened list', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({
        ...CONFIGURED_BACKUP,
        backupRecipients: [recipient('a@example.com'), recipient('b@example.com')],
      }),
    );
    mockApiPut.mockResolvedValue(recipientsReply([recipient('b@example.com')]));
    await renderBackup();
    await waitFor(() => screen.getByLabelText('Remove a@example.com'));

    fireEvent.click(screen.getByLabelText('Remove a@example.com'));
    expect(screen.queryByText('a@example.com')).not.toBeInTheDocument();

    await saveRecipients();

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith('/backup/recipients', {
        authHash: 'mock-auth-hash',
        backupEmails: ['b@example.com'],
      });
    });
  });

  it('labels every recipient state the server reports', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({
        ...CONFIGURED_BACKUP,
        backupRecipients: [
          recipient('ok@example.com', 'confirmed'),
          recipient('wait@example.com', 'pending', true),
          recipient('old@example.com', 'pending', false),
          recipient('held@example.com', 'suspended', false),
        ],
      }),
    );

    await renderBackup();

    expect(await screen.findByText('Confirmed')).toHaveClass('text-green-700');
    expect(screen.getByText('Waiting for confirmation')).toHaveClass('text-amber-700');
    expect(screen.getByText('Needs your approval')).toHaveClass('text-amber-700');
    expect(screen.getByText('Suspended')).toHaveClass('text-red-700');
  });

  it('offers to approve an address carried over from an older version without any edit', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({
        ...CONFIGURED_BACKUP,
        backupRecipients: [recipient('old@example.com', 'pending', false)],
      }),
    );
    mockApiPut.mockResolvedValue(recipientsReply([recipient('old@example.com', 'pending')], 0, 1));
    await renderBackup();
    const save = await screen.findByText('Save Recipients');
    fireEvent.change(screen.getByLabelText('Master password (required to change recipients)'), {
      target: { value: 'master-pw' },
    });
    expect(save).not.toBeDisabled();

    await saveRecipients();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Backup recipients saved. 1 more will be sent later.',
          type: 'success',
        }),
      );
    });
    // The save finished: the button is back to its label, not left "Saving...".
    expect(screen.getByText('Save Recipients')).toBeInTheDocument();
    expect(screen.queryByText('Saving...')).not.toBeInTheDocument();
  });

  it('keeps Save Recipients disabled for a list of confirmed and waiting addresses the owner already approved', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({
        ...CONFIGURED_BACKUP,
        backupRecipients: [
          recipient('ok@example.com'),
          recipient('wait@example.com', 'pending', true),
          // Confirmed without a stored owner approval (data from an older version): a
          // confirmed address never waits for the owner.
          recipient('old-confirmed@example.com', 'confirmed', false),
        ],
      }),
    );
    await renderBackup();
    const save = await screen.findByText('Save Recipients');
    fireEvent.change(screen.getByLabelText('Master password (required to change recipients)'), {
      target: { value: 'master-pw' },
    });

    expect(save).toBeDisabled();
  });

  it('keeps Save Recipients disabled until something needs saving AND the master password is typed', async () => {
    await renderBackup();
    const save = await screen.findByText('Save Recipients');

    // Nothing edited, nothing waiting for the owner: disabled even with a password.
    fireEvent.change(screen.getByLabelText('Master password (required to change recipients)'), {
      target: { value: 'master-pw' },
    });
    expect(save).toBeDisabled();

    // Edited but no password: disabled.
    fireEvent.change(screen.getByLabelText('Master password (required to change recipients)'), {
      target: { value: '' },
    });
    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'new@example.com' },
    });
    fireEvent.click(screen.getByText('Add'));
    expect(save).toBeDisabled();

    // Edited and the password typed: enabled.
    fireEvent.change(screen.getByLabelText('Master password (required to change recipients)'), {
      target: { value: 'master-pw' },
    });
    expect(save).not.toBeDisabled();
  });

  it('offers to re-approve suspended recipients without any edit', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({
        ...CONFIGURED_BACKUP,
        backupRecipients: [recipient('held@example.com', 'suspended', false)],
      }),
    );
    mockApiPut.mockResolvedValue(recipientsReply([recipient('held@example.com', 'confirmed')]));
    await renderBackup();
    await screen.findByText('Suspended');

    await saveRecipients();

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith('/backup/recipients', {
        authHash: 'mock-auth-hash',
        backupEmails: ['held@example.com'],
      });
    });
    expect(await screen.findByText('Confirmed')).toBeInTheDocument();
  });

  it("shows the server's sentence when saving the recipients is refused, and keeps the edit", async () => {
    mockApiPut.mockRejectedValue(
      Object.assign(new Error('Request failed with status code 401'), {
        isAxiosError: true,
        response: {
          status: 401,
          data: { success: false, message: 'Current password is incorrect' },
        },
      }),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));
    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'new@example.com' },
    });
    fireEvent.click(screen.getByText('Add'));

    await saveRecipients('wrong-pw');

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to save backup recipients', type: 'error' }),
      );
    });
    expect(screen.getByText('new@example.com')).toBeInTheDocument();
    expect(screen.getByText('Not saved yet')).toBeInTheDocument();
  });

  it('names every confirmation sent and every one still owed in the saved toast', async () => {
    mockApiPut.mockResolvedValue(
      recipientsReply(
        [
          recipient('backup@example.com'),
          recipient('x@example.com', 'pending'),
          recipient('y@example.com', 'pending'),
          recipient('z@example.com', 'pending'),
        ],
        2,
        1,
      ),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));
    for (const email of ['x@example.com', 'y@example.com', 'z@example.com']) {
      fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
        target: { value: email },
      });
      fireEvent.click(screen.getByText('Add'));
    }

    await saveRecipients();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title:
            'Backup recipients saved. Confirmation email sent to 2 addresses. 1 more will be sent later.',
          type: 'success',
        }),
      );
    });
  });

  it('reports a failure, and keeps the list as edited, when the server answers success: false', async () => {
    mockApiPut.mockResolvedValue({ data: { success: false, message: 'nope' } });
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));
    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'new@example.com' },
    });
    fireEvent.click(screen.getByText('Add'));

    await saveRecipients();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to save backup recipients', type: 'error' }),
      );
    });
    expect(screen.getByText('Not saved yet')).toBeInTheDocument();
  });

  it('sends nothing and zeroes nothing it never derived when deriving the proof fails', async () => {
    vi.mocked(cryptoService.deriveKeys).mockRejectedValueOnce(new Error('derivation failed'));
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));
    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'new@example.com' },
    });
    fireEvent.click(screen.getByText('Add'));
    vi.mocked(cryptoService.clearKey).mockClear();

    await saveRecipients();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to save backup recipients', type: 'error' }),
      );
    });
    expect(mockApiPut.mock.calls.some(([url]) => url === '/backup/recipients')).toBe(false);
    expect(vi.mocked(cryptoService.clearKey)).not.toHaveBeenCalled();
  });

  it('refuses to save the recipients when no user is loaded, and sends nothing', async () => {
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Add backup email'));
    fireEvent.change(screen.getByPlaceholderText('Add backup email'), {
      target: { value: 'new@example.com' },
    });
    fireEvent.click(screen.getByText('Add'));
    useAuthStore.setState({ user: null });

    await saveRecipients();

    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Master password is required to change backup recipients',
        type: 'error',
      }),
    );
    expect(mockApiPut.mock.calls.some(([url]) => url === '/backup/recipients')).toBe(false);
  });

  it('saves the edited schedule hour', async () => {
    const { container } = await renderBackup();
    await waitFor(() => screen.getByText('Save Settings'));

    const hourInput = container.querySelector('input[type="number"]') as HTMLInputElement;
    fireEvent.change(hourInput, { target: { value: '17' } });

    await act(async () => {
      fireEvent.click(screen.getByText('Save Settings'));
    });

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith(
        '/backup/settings',
        expect.objectContaining({ scheduleHour: 17 }),
      );
    });
  });

  // =========================================================================
  // Trigger — partial email failure
  // =========================================================================

  it('warns with the failed recipients when some backup emails could not be sent', async () => {
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        message: 'Backup sent to 1 of 3 recipients',
        data: { emailsSent: 1, emailsFailed: 2, failedEmails: ['a@x.com', 'b@x.com'] },
      },
    });

    await renderBackup();
    await waitFor(() => screen.getByText('Backup Now'));

    await act(async () => {
      fireEvent.click(screen.getByText('Backup Now'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Backup sent to 1 of 3 recipients. Failed: a@x.com, b@x.com',
        type: 'warning',
      });
    });
  });

  it('reports "unknown" recipients when the server omits failedEmails', async () => {
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        message: 'Partial delivery',
        data: { emailsSent: 0, emailsFailed: 1 },
      },
    });

    await renderBackup();
    await waitFor(() => screen.getByText('Backup Now'));

    await act(async () => {
      fireEvent.click(screen.getByText('Backup Now'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Partial delivery. Failed: unknown',
        type: 'warning',
      });
    });
  });

  // =========================================================================
  // Download
  // =========================================================================

  async function openDownloadPrompt() {
    await renderBackup();
    await waitFor(() => screen.getByText('Download Latest'));
    await act(async () => {
      fireEvent.click(screen.getByText('Download Latest'));
    });
    await waitFor(() => screen.getByPlaceholderText('Backup password'));
  }

  it('signs the downloaded backup with an HMAC integrity field computed over the unsigned payload', async () => {
    const built = serverBackup();
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history')
        return Promise.resolve({
          data: {
            success: true,
            data: [],
            pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          },
        });
      if (url === '/backup/download') return Promise.resolve({ data: JSON.stringify(built) });
      return Promise.resolve({ data: {} });
    });

    const blobs: Blob[] = [];
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn((b: Blob) => {
      blobs.push(b);
      return 'blob:mock';
    }) as unknown as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn();
    const anchorClick = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    await openDownloadPrompt();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Backup downloaded with integrity signature',
        type: 'success',
      });
    });

    // The HMAC is computed over the canonical payload WITHOUT the integrity field...
    expect(cryptoService.computeBackupHmac).toHaveBeenCalledWith(
      JSON.stringify(built),
      expect.anything(),
    );
    // ...and the downloaded file is that payload plus the signature.
    expect(blobs).toHaveLength(1);
    const written = JSON.parse(await blobs[0]!.text()) as Record<string, unknown>;
    expect(written.integrity).toBe('hmac-signature');
    expect(written.items).toEqual([SAMPLE_ITEM]);
    expect(anchorClick).toHaveBeenCalled();

    // The prompt is dismissed and the password cleared on success.
    expect(screen.queryByPlaceholderText('Backup password')).not.toBeInTheDocument();

    anchorClick.mockRestore();
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
  });

  it('reports an incorrect backup password and never requests the backup when BWK decryption fails', async () => {
    vi.mocked(cryptoService.decryptBWK).mockRejectedValue(new Error('GCM tag mismatch'));

    await openDownloadPrompt();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'WrongPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Incorrect backup password',
        type: 'error',
      });
    });
    expect(mockApiGet).not.toHaveBeenCalledWith('/backup/download', expect.anything());
  });

  it('refuses to download when backup encryption metadata is missing from the profile', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({
        enabled: true,
        scheduleHour: 3,
        backupEmails: [],
        isConfigured: true,
        // bwk* fields intentionally absent
      }),
    );

    await openDownloadPrompt();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Backup encryption is not configured',
        type: 'error',
      });
    });
    expect(cryptoService.deriveBEK).not.toHaveBeenCalled();
  });

  it('triggers the download from the Enter key in the password prompt', async () => {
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
        return Promise.resolve({ data: JSON.stringify(serverBackup()) });
      return Promise.resolve({ data: {} });
    });
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn().mockReturnValue('blob:mock');
    URL.revokeObjectURL = vi.fn();
    const anchorClick = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    await openDownloadPrompt();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.keyDown(screen.getByPlaceholderText('Backup password'), { key: 'Enter' });
    });

    await waitFor(() => {
      expect(mockApiGet).toHaveBeenCalledWith('/backup/download', { responseType: 'text' });
    });
    // To its end, or its toast lands in the next test.
    await settleBusyPage();

    anchorClick.mockRestore();
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
  });

  it('reports a download failure when the backup endpoint rejects', async () => {
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history')
        return Promise.resolve({
          data: {
            success: true,
            data: [],
            pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          },
        });
      if (url === '/backup/download') return Promise.reject(new Error('500'));
      return Promise.resolve({ data: {} });
    });

    await openDownloadPrompt();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({ title: 'Failed to download backup', type: 'error' });
    });
    // The prompt stays open so the user can retry.
    expect(screen.getByPlaceholderText('Backup password')).toBeInTheDocument();
  });

  it('says why the server refused a download, and reads the history again', async () => {
    const sentence = 'Finish the interrupted vault key rotation in Settings, then try again.';
    const historyReads = () =>
      mockApiGet.mock.calls.filter(([url]) => url === '/backup/history').length;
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
        // A text download's refusal: the JSON body arrives as an unparsed string.
        return Promise.reject(
          Object.assign(new Error('Request failed with status code 409'), {
            isAxiosError: true,
            response: { status: 409, data: JSON.stringify({ success: false, message: sentence }) },
          }),
        );
      return Promise.resolve({ data: {} });
    });

    await openDownloadPrompt();
    const readsBefore = historyReads();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Failed to download backup',
        description: sentence,
        type: 'error',
      });
    });
    // A download cut off part-way leaves a failed row: the list is read again.
    await waitFor(() => {
      expect(historyReads()).toBe(readsBefore + 1);
    });
    expect(screen.getByPlaceholderText('Backup password')).toBeInTheDocument();
  });

  it('reports a download failure when the profile response is unsuccessful', async () => {
    mockGetProfileApi
      .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
      .mockResolvedValueOnce({ data: { success: false } });

    await openDownloadPrompt();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({ title: 'Failed to download backup', type: 'error' });
    });
    expect(cryptoService.deriveBEK).not.toHaveBeenCalled();
  });

  // -------------------------------------------------------------------------
  // The file is checked before it is signed
  // -------------------------------------------------------------------------

  describe('the downloaded backup is checked before it is signed', () => {
    const KEY_CHANGED = 'Your vault key changed. Reload the page and start again.';
    const ACCOUNT_CHANGED =
      'Your vault key or master password changed during the backup. Reload the page and start again.';
    const PASSWORD_CHANGED =
      'Your backup password changed after you entered it. Enter the current one and start again.';
    const CHANGED_WRAPPER = {
      encryptedBWK: 'changed-ebwk',
      bwkIv: 'changed-biv',
      bwkTag: 'changed-btag',
      bwkSalt: 'changed-bsalt',
    };

    let saved: Blob[];
    let restoreDom: () => void;

    beforeEach(() => {
      saved = [];
      const { createObjectURL, revokeObjectURL } = URL;
      URL.createObjectURL = (blob: Blob) => {
        saved.push(blob);
        return 'blob:mock';
      };
      URL.revokeObjectURL = vi.fn();
      const click = vi
        .spyOn(HTMLAnchorElement.prototype, 'click')
        .mockImplementation(() => undefined);
      restoreDom = () => {
        click.mockRestore();
        URL.createObjectURL = createObjectURL;
        URL.revokeObjectURL = revokeObjectURL;
      };
      serve(() => Promise.resolve({ data: JSON.stringify(serverBackup()) }));
    });

    afterEach(() => {
      restoreDom();
    });

    /** Answer the download with `answer`, and the history with an empty page. */
    function serve(answer: () => Promise<unknown>): void {
      mockApiGet.mockImplementation((url: string) =>
        url === '/backup/download'
          ? answer()
          : Promise.resolve({
              data: {
                success: true,
                data: [],
                pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
              },
            }),
      );
    }

    const downloads = (): number =>
      mockApiGet.mock.calls.filter(([url]) => url === '/backup/download').length;

    async function startDownload(): Promise<void> {
      await openDownloadPrompt();
      fireEvent.change(screen.getByPlaceholderText('Backup password'), {
        target: { value: 'BackupPass!' },
      });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /^Download$/ }));
      });
    }

    /** Downloads, and waits for the end of it, which the toast is not. */
    async function download(): Promise<void> {
      await startDownload();
      await settleBusyPage();
    }

    /** Refused: no file, no signature, no success, and exactly this said. */
    function expectRefused(description: string): void {
      expect(saved).toEqual([]);
      expect(cryptoService.computeBackupHmac).not.toHaveBeenCalled();
      expect(mockToast.mock.calls).toEqual([
        [
          {
            title: 'Failed to download backup',
            description: `${description} Nothing was saved.`,
            type: 'error',
          },
        ],
      ]);
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
      // The prompt stays for another try.
      expect(screen.getByPlaceholderText('Backup password')).toBeInTheDocument();
    }

    it('saves nothing when the file’s own wrapped vault key is not the key this session holds', async () => {
      // A rotation committed between the profile read and the download: the wrapper
      // opens, to another key.
      vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);
      await download();
      expectRefused(KEY_CHANGED);
      expect(vi.mocked(cryptoService.decryptVaultKey).mock.calls[0]?.slice(0, 3)).toEqual([
        'account-evk',
        'account-vki',
        'account-vkt',
      ]);
    });

    it('saves nothing when the file’s wrapped vault key does not open at all', async () => {
      vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('GCM tag mismatch'));
      await download();
      expectRefused(KEY_CHANGED);
    });

    it.each(['encryptedVaultKey', 'vaultKeyIv', 'vaultKeyTag'])(
      'saves nothing when the file carries no %s',
      async (field) => {
        serve(() =>
          Promise.resolve({ data: JSON.stringify(serverBackup({ [field]: undefined })) }),
        );
        await download();
        expectRefused(KEY_CHANGED);
      },
    );

    it.each(['mek', 'vaultKey'])('saves nothing when this session holds no %s', async (held) => {
      useAuthStore.setState({ [held]: null });
      await download();
      expectRefused(KEY_CHANGED);
    });

    it('saves nothing when the backup password changed after the signing key was derived', async () => {
      // The file names the new backup key; the signature would be the old one's, so a
      // restore would refuse it under either password.
      serve(() =>
        Promise.resolve({
          data: JSON.stringify(serverBackup({ backupEncryption: CHANGED_WRAPPER })),
        }),
      );
      await download();
      expectRefused(PASSWORD_CHANGED);
    });

    it('saves nothing when the file names no backup key', async () => {
      serve(() =>
        Promise.resolve({ data: JSON.stringify(serverBackup({ backupEncryption: undefined })) }),
      );
      await download();
      expectRefused(PASSWORD_CHANGED);
    });

    it.each([
      ['the wrapped vault key', { encryptedVaultKey: 'rewrapped-evk' }],
      ['the vault key’s generation', { vaultKeyVersion: 8 }],
      ['the vault key’s generation, no longer reported', { vaultKeyVersion: undefined }],
    ])('saves nothing when %s moved while the file was being downloaded', async (_name, moved) => {
      mockGetProfileApi
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockResolvedValue(profileWith(CONFIGURED_BACKUP, moved));
      await download();
      expect(mockGetProfileApi).toHaveBeenCalledTimes(3);
      expectRefused(ACCOUNT_CHANGED);
    });

    it('saves nothing when the account cannot be read again before signing', async () => {
      mockGetProfileApi
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockResolvedValue({ data: { success: false } });
      await download();
      expectRefused(ACCOUNT_CHANGED);
    });

    it('saves a file whose copy of the vault key was wrapped again under the same backup key', async () => {
      serve(() =>
        Promise.resolve({
          data: JSON.stringify(
            serverBackup({
              backupEncryption: {
                ...ACCOUNT_BWK_WRAPPER,
                bwkEncryptedVaultKey: 'fresh-copy',
                bwkVaultKeyIv: 'fresh-iv',
                bwkVaultKeyTag: 'fresh-tag',
              },
            }),
          ),
        }),
      );
      await download();
      expect(saved).toHaveLength(1);
      expect(mockToast.mock.calls).toEqual([
        [{ title: 'Backup downloaded with integrity signature', type: 'success' }],
      ]);
    });

    it('saves a file made just before a password change, signed by the key it names', async () => {
      mockGetProfileApi
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockResolvedValue(profileWith({ ...CONFIGURED_BACKUP, ...CHANGED_WRAPPER }));
      await download();
      expect(saved).toHaveLength(1);
      expect(JSON.parse(await saved[0]!.text())).toMatchObject({
        backupEncryption: ACCOUNT_BWK_WRAPPER,
        integrity: 'hmac-signature',
      });
      expect(vi.mocked(cryptoService.computeBackupHmac).mock.calls[0]?.[1]).toBe(ACCOUNT_BWK);
    });

    // --- a download belongs to the session that asked for it ---

    async function settleTurn(release: () => void): Promise<void> {
      await act(async () => {
        release();
        await new Promise((resolve) => setTimeout(resolve, 0));
      });
      await settleBusyPage();
    }

    it('asks for no backup once another account signed in while the password was checked', async () => {
      const unwrap = held<ArrayBuffer>();
      vi.mocked(cryptoService.decryptBWK).mockReturnValueOnce(unwrap.promise);
      await startDownload();
      await switchAccount();
      await settleTurn(() => unwrap.resolve(ACCOUNT_BWK));

      expect(downloads()).toBe(0);
      expect(saved).toEqual([]);
      expect(mockToast).not.toHaveBeenCalled();
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });

    it('says nothing about a wrong password to the account that signed in meanwhile', async () => {
      const unwrap = held<ArrayBuffer>();
      vi.mocked(cryptoService.decryptBWK).mockReturnValueOnce(unwrap.promise);
      await startDownload();
      await switchAccount();
      await settleTurn(() => unwrap.reject(new Error('GCM tag mismatch')));

      expect(downloads()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('says nothing about unconfigured backups to the account that signed in meanwhile', async () => {
      const read = held<unknown>();
      mockGetProfileApi
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockReturnValueOnce(read.promise);
      await startDownload();
      await switchAccount();
      await settleTurn(() => read.resolve(profileWith({ isConfigured: false })));

      expect(downloads()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('says nothing about a failure to the account that signed in meanwhile', async () => {
      const answer = held<unknown>();
      serve(() => answer.promise);
      await startDownload();
      expect(downloads()).toBe(1);
      await switchAccount();
      await settleTurn(() => answer.reject(new Error('network')));

      expect(saved).toEqual([]);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('says nothing about a file it refused to the account that signed in meanwhile', async () => {
      const answer = held<unknown>();
      serve(() => answer.promise);
      await startDownload();
      await switchAccount();
      await settleTurn(() =>
        answer.resolve({
          data: JSON.stringify(serverBackup({ backupEncryption: CHANGED_WRAPPER })),
        }),
      );

      expect(saved).toEqual([]);
      expect(cryptoService.computeBackupHmac).not.toHaveBeenCalled();
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('saves nothing, and says nothing, when the vault locked while the file was being signed', async () => {
      const signature = held<string>();
      vi.mocked(cryptoService.computeBackupHmac).mockReturnValueOnce(signature.promise);
      await startDownload();
      await waitFor(() => expect(cryptoService.computeBackupHmac).toHaveBeenCalledTimes(1));
      await act(async () => {
        await useAuthStore.getState().lock();
      });
      await settleTurn(() => signature.resolve('hmac-signature'));

      expect(saved).toEqual([]);
      expect(mockToast).not.toHaveBeenCalled();
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });
  });

  it('clears the entered password when the download prompt is cancelled', async () => {
    await openDownloadPrompt();
    fireEvent.change(screen.getByPlaceholderText('Backup password'), {
      target: { value: 'BackupPass!' },
    });

    fireEvent.click(screen.getByText('Cancel'));
    expect(screen.queryByPlaceholderText('Backup password')).not.toBeInTheDocument();

    // Re-opening shows an empty field — the previous password was not retained.
    await act(async () => {
      fireEvent.click(screen.getByText('Download Latest'));
    });
    expect((screen.getByPlaceholderText('Backup password') as HTMLInputElement).value).toBe('');
    expect(cryptoService.deriveBEK).not.toHaveBeenCalled();
  });

  // =========================================================================
  // Restore
  // =========================================================================

  it('rejects a backup file larger than 25 MB before reading it', async () => {
    await performRestore({ items: [], folders: [] }, { sizeOverride: 26 * 1024 * 1024 });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Backup file too large',
        description: 'Maximum file size is 25 MB. Selected file is 26 MB.',
        type: 'error',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  /** Everything that left the page in a request body, as text. */
  const everythingSent = (): string =>
    JSON.stringify([...mockApiPost.mock.calls, ...mockApiPut.mock.calls]);

  it.each([
    ['another program’s export', { vaults: { bank: { password: 'SENTINEL-PLAINTEXT' } } }],
    ['a version alone', { version: 1, note: 'SENTINEL-PLAINTEXT' }],
    ['lists that are not lists', { items: 'SENTINEL-PLAINTEXT', folders: {} }],
    ['one list, and something else where the other belongs', { items: [], folders: 'x' }],
    ['a list at the top', [{ password: 'SENTINEL-PLAINTEXT' }]],
    ['text', 'SENTINEL-PLAINTEXT'],
    ['nothing', null],
    // A backup's own key block does not make it one.
    ['a key block without rows', { backupEncryption: FILE_ENCRYPTION_META }],
  ])('refuses %s: nothing is sent, derived or reported as restored', async (_label, file) => {
    await performRestore(file, { unverified: 'leave' });

    await waitFor(() => {
      expect(mockToast.mock.calls).toEqual([
        [
          {
            title: 'This file is not an H-Vault backup',
            description:
              'A backup holds a list of items, of folders, or both. Nothing was restored.',
            type: 'error',
          },
        ],
      ]);
    });
    expect(mockApiPost).not.toHaveBeenCalled();
    expect(everythingSent()).not.toContain('SENTINEL');
    // Only the read the page itself makes when it opens; no key is derived for the file.
    expect(mockGetProfileApi).toHaveBeenCalledTimes(1);
    expect(cryptoService.deriveBEK).not.toHaveBeenCalled();
    expect(screen.queryByText(CONFIRM_UNVERIFIED)).toBeNull();
    // The form is still open, for the right file.
    expect(screen.getByText('Restore')).toBeEnabled();
  });

  it.each([
    ['both lists empty', { items: [], folders: [] }],
    ['no folders', { items: [SAMPLE_ITEM] }],
    ['no items', { folders: [SAMPLE_FOLDER] }],
  ])('accepts a backup with %s, and sends the lists it has', async (_label, file) => {
    await performRestore({ ...serverBackup(), items: undefined, folders: undefined, ...file });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Backup restored successfully',
        type: 'success',
      });
    });
    expect(restoredPayload()).toEqual({ version: 1, ...file });
  });

  it.each([
    ['items', { items: [SAMPLE_ITEM] }],
    ['folders', { folders: [SAMPLE_FOLDER] }],
  ])('sends nothing for a backup with only %s when no key opens any of them', async (_l, file) => {
    vi.mocked(cryptoService.decryptData).mockRejectedValue(new Error('wrong key'));

    await performRestore({ ...serverBackup(), items: undefined, folders: undefined, ...file });

    await waitFor(() => {
      expect(mockToast.mock.calls).toEqual([
        [
          {
            title:
              'All items and folders failed decryption. The backup may use a different encryption key.',
            type: 'error',
          },
        ],
      ]);
    });
    expect(mockApiPost).not.toHaveBeenCalled();
  });

  it('sends the fields a restore reads and nothing else the file holds', async () => {
    const item = {
      ...SAMPLE_ITEM,
      itemType: 'login',
      tags: ['work'],
      favorite: true,
      folderId: SAMPLE_FOLDER._id,
      passwordHistory: [
        { encryptedPassword: 'hp', iv: 'hi', tag: 'ht', changedAt: '2026-01-02T00:00:00.000Z' },
      ],
    };
    const folder = {
      ...SAMPLE_FOLDER,
      parentId: 'cccccccccccccccccccccccc',
      icon: 'star',
      color: '#112233',
      sortOrder: 4,
    };
    await performRestore(
      serverBackup({
        exportDate: '2026-12-01T00:00:00.000Z',
        // The page shows this count; the server has no use for it.
        documentSummary: { count: 2, totalBytes: 10 },
        plaintextNotes: 'SENTINEL-TOP',
        items: [
          {
            ...item,
            password: 'SENTINEL-ROW',
            passwordHistory: [
              { ...item.passwordHistory[0], password: 'SENTINEL-HISTORY' },
              'SENTINEL-ENTRY',
            ],
          },
        ],
        folders: [{ ...folder, note: 'SENTINEL-FOLDER' }],
      }),
    );

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(everythingSent()).not.toContain('SENTINEL');
    // The ids and the parents are among them: without the ids every row would be
    // restored as a second copy, without the parents the tree would be flat.
    expect(restoredPayload()).toEqual({
      version: 1,
      exportDate: '2026-12-01T00:00:00.000Z',
      items: [item],
      folders: [folder],
    });
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: expect.stringContaining('holding 2 document(s)') as string,
      }),
    );
  });

  it('names the generation every restored row was re-encrypted to', async () => {
    // A restore never replaces the account's vault key: the client re-encrypts
    // every backup row to the key it currently holds. Which is exactly why the
    // generation matters here as much as on a create — a rotation that commits
    // between that re-encryption and this request strands every row it sends.
    await performRestore({ items: [SAMPLE_ITEM], folders: [] });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(restoreBody()).toMatchObject({ vaultKeyVersion: 7 });
    // The negative this endpoint has always carried: no vault-key adoption and
    // no master-password re-auth ride along with it.
    expect(restoreBody()).not.toHaveProperty('adoptVaultKey');
    expect(restoreBody()).not.toHaveProperty('authHash');
  });

  it('raises the reload notice when the restore is refused for a superseded key', async () => {
    mockApiPost.mockRejectedValue({
      isAxiosError: true,
      response: {
        status: 409,
        data: {
          success: false,
          message: 'The vault key was rotated elsewhere.',
          data: { vaultKeyVersion: 11 },
        },
      },
    });

    await performRestore({ items: [SAMPLE_ITEM], folders: [] });

    await waitFor(() => {
      expect(useUIStore.getState().staleVaultKeyVersion).toBe(11);
    });
    // The negatives: the failure is reported rather than swallowed, nothing is
    // retried, and this session's generation is untouched — adopting the number
    // the server named would move the whole session onto a key it chose.
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Failed to restore backup' }),
    );
    expect(mockApiPost.mock.calls.filter((c) => c[0] === '/backup/restore')).toHaveLength(1);
    expect(useAuthStore.getState().vaultKeyVersion).toBe(7);
  });

  it('falls back to the account profile encryption metadata when the file carries none', async () => {
    await performRestore({ items: [SAMPLE_ITEM], folders: [] });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    // The account's stored BWK ciphertext (not a file-embedded one) was unwrapped.
    expect(cryptoService.decryptBWK).toHaveBeenCalledWith(
      'server-ebwk',
      'server-biv',
      'server-btag',
      expect.anything(),
    );
  });

  it('treats a wrapper missing any one of its four fields as no wrapper at all', async () => {
    // A partial block is not a usable key, and the completeness test has to be
    // all-or-nothing on every field individually — a wrapper accepted without
    // its tag or its salt would be carried to a derivation that cannot work.
    // Driven one dropped field at a time, so no single field can stop being
    // checked without this failing.
    for (const dropped of ['encryptedBWK', 'bwkIv', 'bwkTag', 'bwkSalt'] as const) {
      vi.clearAllMocks();
      mockGetProfileApi.mockResolvedValue(
        profileWith({ enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false }),
      );
      // Rebuilt without the field rather than deleted from a copy: a dynamic
      // `delete` is a lint error here, and omission is what a real partial
      // block looks like anyway.
      const partial = Object.fromEntries(
        Object.entries(FILE_ENCRYPTION_META).filter(([field]) => field !== dropped),
      );

      await performRestore({ items: [SAMPLE_ITEM], folders: [], backupEncryption: partial });

      await waitFor(() => {
        expect(mockToast, `dropped ${dropped}`).toHaveBeenCalledWith({
          title: 'Backup encryption is not configured and backup file has no encryption metadata',
          type: 'error',
        });
      });
      // Never carried to a derivation, and never sent.
      expect(cryptoService.deriveBEK, `dropped ${dropped}`).not.toHaveBeenCalled();
      expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
      cleanup();
    }
  });

  it('aborts the restore when neither the file nor the account has encryption metadata', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({ enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false }),
    );

    await performRestore({ items: [SAMPLE_ITEM], folders: [] });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Backup encryption is not configured and backup file has no encryption metadata',
        type: 'error',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('rejects an incorrect backup password on restore without sending anything', async () => {
    vi.mocked(cryptoService.decryptBWK).mockRejectedValue(new Error('GCM tag mismatch'));

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Incorrect backup password',
        type: 'error',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('verifies a signed backup against the payload with the integrity field stripped', async () => {
    const fileData = {
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
      integrity: 'sig-from-download',
    };

    await performRestore(fileData);

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });

    const { integrity: _omit, ...unsigned } = fileData;
    expect(cryptoService.verifyBackupHmac).toHaveBeenCalledWith(
      JSON.stringify(unsigned),
      'sig-from-download',
      expect.anything(),
    );
    // A signed backup does NOT get the "older backup" warning.
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: expect.stringContaining('no integrity signature') }),
    );
  });

  it('rejects a tampered backup whose integrity signature does not verify', async () => {
    vi.mocked(cryptoService.verifyBackupHmac).mockResolvedValue(false);

    // `unverified: 'leave'` so the helper does not answer a prompt on the way
    // out: without it, "the prompt is absent" below could equally mean "the
    // prompt appeared for a misclassified verdict and the helper clicked it
    // away", which is the one thing this case must be able to tell apart.
    await performRestore(
      {
        items: [SAMPLE_ITEM],
        folders: [],
        backupEncryption: FILE_ENCRYPTION_META,
        integrity: 'forged',
      },
      { unverified: 'leave' },
    );

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'This backup’s integrity signature does not match its contents.',
          type: 'error',
        }),
      );
    });
    // BOTH available keys were asked, so the refusal means "nothing here agrees
    // with it" rather than "the first key I tried disagreed".
    expect(cryptoService.verifyBackupHmac).toHaveBeenCalledTimes(2);
    // A refusal is not a question: the prompt must not be offered as a way past it.
    expect(screen.queryByText(CONFIRM_UNVERIFIED)).toBeNull();
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('does not accuse a signature no key agrees with of being tampered with', async () => {
    // The old copy asserted tampering as fact. It cannot be known here: a file
    // signed under a backup password other than the one entered fails in exactly
    // the same way, and telling a user their own file was tampered with is a lie
    // they have no way to check.
    vi.mocked(cryptoService.verifyBackupHmac).mockResolvedValue(false);

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
      integrity: 'signed-under-another-password',
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          description: expect.stringContaining(
            'signed under a different backup password',
          ) as string,
        }),
      );
    });
    const refusal = mockToast.mock.calls.find(
      (call) =>
        (call[0] as { title?: string }).title ===
        'This backup’s integrity signature does not match its contents.',
    );
    // Case-INSENSITIVE, and on the stem rather than one inflection: "Tampered"
    // at the start of a sentence, or "tampering", is the same accusation and a
    // `toContain('tampered')` would let either through.
    expect(String((refusal?.[0] as { description?: string }).description)).not.toMatch(/tamper/i);
  });

  // ---- The restore-signature gate -----------------------------------------
  //
  // These cases replace one that asserted the opposite: an unsigned backup used
  // to raise a warning toast and RESTORE ANYWAY, and that test pinned the
  // fall-through as intended behaviour. `SECURITY.md` documented the opposite,
  // and a notice the reader does not have to answer is not a control, so the
  // expectation is what changed rather than the code being bent to fit it.

  it('does not restore an unsigned backup while the prompt is still unanswered', async () => {
    await performRestore(
      { items: [SAMPLE_ITEM], folders: [], backupEncryption: FILE_ENCRYPTION_META },
      { unverified: 'leave' },
    );

    // The prompt is up, and names the reason it is up.
    expect(screen.getByText(CONFIRM_UNVERIFIED)).toBeInTheDocument();
    expect(screen.getByText(/carries no integrity signature at all/)).toBeInTheDocument();
    // Nothing was verified, because there was nothing to verify...
    expect(cryptoService.verifyBackupHmac).not.toHaveBeenCalled();
    // ...and, the whole point, nothing was sent.
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
    // The passive notice this replaced is gone; one event, one notice.
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: expect.stringContaining('no integrity signature') }),
    );
  });

  it('sends nothing when an unsigned restore is cancelled, and says nothing was changed', async () => {
    await performRestore(
      { items: [SAMPLE_ITEM], folders: [], backupEncryption: FILE_ENCRYPTION_META },
      { unverified: 'cancel' },
    );

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Restore cancelled. Nothing was changed.',
        type: 'info',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
    expect(screen.queryByText(CONFIRM_UNVERIFIED)).toBeNull();
  });

  it('restores an unsigned backup once the prompt is answered, and only then', async () => {
    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(screen.queryByText(CONFIRM_UNVERIFIED)).toBeNull();
  });

  it('dismissing the prompt with Escape cancels the restore', async () => {
    await performRestore(
      { items: [SAMPLE_ITEM], folders: [], backupEncryption: FILE_ENCRYPTION_META },
      { unverified: 'leave' },
    );

    await act(async () => {
      fireEvent.keyDown(document, { key: 'Escape' });
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Restore cancelled. Nothing was changed.',
        type: 'info',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it("dismissing the prompt with the dialog's own close control cancels the restore", async () => {
    // The third way out of this prompt, and each way is its OWN function:
    // Escape and the overlay go through `onOpenChange`, `Cancel Restore` has its
    // own inline handler, and the corner control is `DialogContent`'s `onClose`
    // — a prop the component renders NOTHING for when it is absent. Only this
    // case reaches the third, so a prompt that silently lost its close control,
    // or gained one wired to something that does not answer, is visible here
    // and nowhere else.
    //
    // And the assertion that carries the weight is not "no request was sent" —
    // a promise nobody settles sends nothing either, so that passes on the
    // broken version. It is that the awaiting `handleRestore` REACHED ITS
    // `finally` and released both wrapping keys.
    await performRestore(
      { items: [SAMPLE_ITEM], folders: [], backupEncryption: FILE_ENCRYPTION_META },
      { unverified: 'leave' },
    );
    expect(zeroedKeys()).not.toContain(FILE_BWK);

    await act(async () => {
      fireEvent.click(screen.getByLabelText('Close'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Restore cancelled. Nothing was changed.',
        type: 'info',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
    expect(screen.queryByText(CONFIRM_UNVERIFIED)).toBeNull();
    expect(zeroedKeys()).toContain(FILE_BWK);
    expect(zeroedKeys()).toContain(ACCOUNT_BWK);
  });

  it('zeroes the wrapping keys when the page is unmounted with the prompt still open', async () => {
    // An auto-lock unmounts this route. The assertion that matters is NOT "no
    // request was sent" — that passes whether or not the resolver exists, since
    // a promise nobody settles sends nothing either. What the resolver actually
    // buys is that `handleRestore` REACHES ITS `finally`, so the unwrapped
    // wrapping keys are zeroed instead of being held for the life of the tab.
    await performRestore(
      { items: [SAMPLE_ITEM], folders: [], backupEncryption: FILE_ENCRYPTION_META },
      { unverified: 'leave' },
    );
    expect(screen.getByText(CONFIRM_UNVERIFIED)).toBeInTheDocument();
    // Still held while the question stands.
    expect(zeroedKeys()).not.toContain(FILE_BWK);

    await act(async () => {
      cleanup();
    });

    expect(zeroedKeys()).toContain(FILE_BWK);
    expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('zeroes the wrapping keys when the page is unmounted BEFORE the prompt is raised', async () => {
    // The window the resolver ref cannot see. Registration happens late — after
    // a profile read and up to two 600k-iteration derivations — so an auto-lock
    // landing inside it unmounts the page while the ref is still null. The
    // cleanup then has nothing to settle, and a resolver registered a moment
    // later is one nothing can ever reach: the promise never settles, the
    // `finally` never runs, and both wrapping keys stay in memory with no
    // outcome reported. Held open here by stalling the profile read, then
    // unmounting, then letting it through.
    let releaseProfile: (() => void) | undefined;
    mockGetProfileApi.mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP)).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          releaseProfile = () => resolve(profileWith(CONFIGURED_BACKUP));
        }),
    );

    const { container } = await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));
    fireEvent.click(screen.getByText('Restore from File'));
    fireEvent.change(container.querySelector('input[type="file"]') as HTMLInputElement, {
      target: {
        files: [
          new File(
            [
              JSON.stringify({
                items: [SAMPLE_ITEM],
                folders: [],
                backupEncryption: FILE_ENCRYPTION_META,
              }),
            ],
            'backup.enc',
            { type: 'application/json' },
          ),
        ],
      },
    });
    fireEvent.change(container.querySelector('#restore-password') as HTMLInputElement, {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Restore'));
    });

    // Unmounted while the restore is still inside the profile read.
    await act(async () => {
      cleanup();
    });
    await act(async () => {
      releaseProfile?.();
      await Promise.resolve();
    });

    // No prompt was ever raised, and the restore still finished and cleaned up.
    expect(screen.queryByText(CONFIRM_UNVERIFIED)).toBeNull();
    await waitFor(() => expect(zeroedKeys()).toContain(FILE_BWK));
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('restores a backup signed under the ACCOUNT’s key with no prompt at all', async () => {
    // What a same-account restore looks like: the server copies the account's own
    // block into every download, so the file's wrapper and the account's are the
    // same wrapper and the signature verifies under key material the file did not
    // supply. This is the only arrangement that restores unremarked.
    await performRestore(
      {
        items: [SAMPLE_ITEM],
        folders: [],
        backupEncryption: {
          encryptedBWK: CONFIGURED_BACKUP.encryptedBWK,
          bwkIv: CONFIGURED_BACKUP.bwkIv,
          bwkTag: CONFIGURED_BACKUP.bwkTag,
          bwkSalt: CONFIGURED_BACKUP.bwkSalt,
        },
        integrity: 'sig-from-download',
      },
      { unverified: 'leave' },
    );

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(screen.queryByText(CONFIRM_UNVERIFIED)).toBeNull();
    // Identical wrappers are one key, derived once: the common path did not pay
    // for a second 600k-iteration derivation.
    expect(cryptoService.deriveBEK).toHaveBeenCalledTimes(1);
    expect(cryptoService.verifyBackupHmac).toHaveBeenCalledTimes(1);
    const [signedPayload, signature, keyUsed] = vi.mocked(cryptoService.verifyBackupHmac).mock
      .calls[0]!;
    expect(signature).toBe('sig-from-download');
    expect(signedPayload).not.toContain('integrity');
    expect(keyUsed).toBe(ACCOUNT_BWK);
  });

  it('checks a signature against the ACCOUNT’s key before the file’s own, never after', async () => {
    // The finding: preferring the file's own block let anyone handing you a file
    // plus "its" backup password supply the message AND the key that
    // authenticates it. The order is the control, so it is asserted directly.
    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
      integrity: 'sig',
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    const firstKeyTried = vi.mocked(cryptoService.verifyBackupHmac).mock.calls[0]?.[2];
    expect(firstKeyTried).toBe(ACCOUNT_BWK);
    expect(firstKeyTried).not.toBe(FILE_BWK);
  });

  it('asks before restoring a file whose signature only its OWN key could check', async () => {
    // A foreign backup: the account's key disagrees, the file's own agrees. The
    // signature is real and proves only that the file agrees with itself, so the
    // restore is offered rather than refused — and offered, not performed.
    vi.mocked(cryptoService.verifyBackupHmac).mockImplementation((_data, _hmac, bwk) =>
      Promise.resolve(bwk === FILE_BWK),
    );

    await performRestore(
      {
        items: [SAMPLE_ITEM],
        folders: [],
        backupEncryption: FILE_ENCRYPTION_META,
        integrity: 'signed-by-the-other-account',
      },
      { unverified: 'leave' },
    );

    expect(screen.getByText(CONFIRM_UNVERIFIED)).toBeInTheDocument();
    expect(
      screen.getByText(/could only be checked against key material the file itself/),
    ).toBeInTheDocument();
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('opens the file’s own wrapped vault key with the FILE’s key, not the account’s', async () => {
    // The two unwrapped keys have different jobs. `bwkEncryptedVaultKey` lives in
    // the file and is sealed under the FILE's key by construction, so plumbing
    // the account's key here would fail to recover the backup's vault key and
    // drop every row of a legitimate cross-account restore behind a warning.
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('MEK mismatch'));
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      encryptedVaultKey: 'evk',
      vaultKeyIv: 'vkiv',
      vaultKeyTag: 'vktag',
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(cryptoService.decryptVaultKeyWithBWK).toHaveBeenCalledTimes(1);
    const [wrapped, wrappedIv, wrappedTag, keyUsed] = vi.mocked(
      cryptoService.decryptVaultKeyWithBWK,
    ).mock.calls[0]!;
    expect([wrapped, wrappedIv, wrappedTag]).toEqual(['file-bevk', 'file-bvkiv', 'file-bvktag']);
    // Identity, not equality: the two stand-ins are the same length and Vitest
    // would call them equal. See the note beside their declarations.
    expect(keyUsed).toBe(FILE_BWK);
    expect(keyUsed).not.toBe(ACCOUNT_BWK);
    // ...and the rows survived, which is what the wrong key would have cost.
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: expect.stringContaining('Could not recover') }),
    );
  });

  it('still offers the restore when the profile cannot be read but the file carries a wrapper', async () => {
    // The profile read is the TRUST ANCHOR and is unconditional now. A profile
    // that will not load costs the restore its anchor — answered by the prompt —
    // and must not cost it the restore itself, which it did not before.
    mockGetProfileApi
      .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
      .mockRejectedValueOnce(new Error('network down'));

    await performRestore(
      { items: [SAMPLE_ITEM], folders: [], backupEncryption: FILE_ENCRYPTION_META },
      { unverified: 'leave' },
    );

    expect(screen.getByText(CONFIRM_UNVERIFIED)).toBeInTheDocument();
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Failed to restore backup' }),
    );
  });

  it('reports a key-derivation failure as a failure, never as a wrong backup password', async () => {
    // `deriveBEK` throwing is Web Crypto refusing, or a hostile file's
    // unparseable salt. Only a wrapper that will not OPEN means a wrong password,
    // and conflating the two would tell a user to retype a correct password.
    vi.mocked(cryptoService.deriveBEK).mockRejectedValue(new Error('SubtleCrypto unavailable'));

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to restore backup' }),
      );
    });
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Incorrect backup password' }),
    );
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('abandons a confirmed restore whose vault key changed while the prompt was open', async () => {
    // The answer has no time limit. A rotation in another tab does not unmount
    // this page, and every row below would be re-encrypted to the key captured
    // AFTER the answer — so the key is re-read rather than assumed.
    const rotatedKey = new Uint8Array(32) as unknown as CryptoKey;
    const { container } = await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));
    fireEvent.click(screen.getByText('Restore from File'));
    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    fireEvent.change(fileInput, {
      target: {
        files: [
          new File(
            [
              JSON.stringify({
                items: [SAMPLE_ITEM],
                folders: [],
                backupEncryption: FILE_ENCRYPTION_META,
              }),
            ],
            'backup.enc',
            { type: 'application/json' },
          ),
        ],
      },
    });
    fireEvent.change(container.querySelector('#restore-password') as HTMLInputElement, {
      target: { value: 'BackupPass!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Restore'));
    });

    useAuthStore.setState({ vaultKey: rotatedKey });
    await act(async () => {
      fireEvent.click(screen.getByText(CONFIRM_UNVERIFIED));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Your vault key changed while the restore was waiting to be confirmed.',
        }),
      );
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  // =========================================================================
  // A restore belongs to the session that started it
  // =========================================================================

  describe('a restore belongs to the session that started it', () => {
    /**
     * Signed under the ACCOUNT's own block, so no prompt interrupts it, and sealed under
     * another vault key, so every row is re-encrypted: the long step a session can end in.
     */
    const SIGNED_FILE = {
      items: [SAMPLE_ITEM],
      folders: [SAMPLE_FOLDER],
      encryptedVaultKey: 'evk',
      vaultKeyIv: 'vkiv',
      vaultKeyTag: 'vktag',
      backupEncryption: {
        encryptedBWK: CONFIGURED_BACKUP.encryptedBWK,
        bwkIv: CONFIGURED_BACKUP.bwkIv,
        bwkTag: CONFIGURED_BACKUP.bwkTag,
        bwkSalt: CONFIGURED_BACKUP.bwkSalt,
      },
      integrity: 'sig-from-download',
    };
    const RESEALED = { encrypted: 'reenc', iv: 'reiv', tag: 'retag' };
    const RESTORED = {
      data: {
        success: true,
        data: { itemsRestored: 1, itemsSkipped: 0, foldersRestored: 1, foldersSkipped: 0 },
      },
    };
    const CANCELLED = { title: 'Restore cancelled. Nothing was changed.', type: 'info' };

    /** This account's key: an object, so every comparison below is by identity. */
    let ownerKey: CryptoKey;

    beforeEach(() => {
      ownerKey = { kind: 'owner-vault-key' } as unknown as CryptoKey;
      useAuthStore.setState({ vaultKey: ownerKey });
      vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);
    });

    const restoresSent = (): number =>
      mockApiPost.mock.calls.filter(([url]) => url === '/backup/restore').length;
    const resealKeys = (): unknown[] =>
      vi.mocked(cryptoService.encryptData).mock.calls.map(([, key]) => key);

    /** Start a restore and leave it in the re-encryption of its first row. */
    async function holdAtReencryption(): Promise<Held<typeof RESEALED>> {
      const seal = held<typeof RESEALED>();
      vi.mocked(cryptoService.encryptData).mockReturnValueOnce(seal.promise);
      await performRestore(SIGNED_FILE, { unverified: 'leave' });
      expect(resealKeys()).toEqual([ownerKey]);
      expect(restoresSent()).toBe(0);
      return seal;
    }

    /** Start a restore and leave its request on the wire. */
    async function holdAtRequest(): Promise<Held<unknown>> {
      const answer = held<unknown>();
      mockApiPost.mockImplementation((url: string) =>
        url === '/backup/restore'
          ? answer.promise
          : Promise.resolve({ data: { success: true, data: null } }),
      );
      await performRestore(SIGNED_FILE, { unverified: 'leave' });
      expect(restoresSent()).toBe(1);
      return answer;
    }

    async function settle(release: () => void): Promise<void> {
      await act(async () => {
        release();
        await new Promise((resolve) => setTimeout(resolve, 0));
      });
      await settleBusyPage();
    }

    it('sends nothing when another account signed in while the rows were being re-encrypted', async () => {
      const seal = await holdAtReencryption();
      await switchAccount();
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(0);
      // Said to nobody: the session on screen never asked for it. In particular it is
      // not reported as a row that would not decrypt.
      expect(mockToast).not.toHaveBeenCalled();
      expect(resealKeys()).not.toContain(OTHER_VAULT_KEY);
      // The restore still reached its `finally`.
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
      expect(cryptoService.clearCryptoKey).toHaveBeenCalled();
    });

    it('never touches the new session’s key when the account changed while the profile was read', async () => {
      const read = held<unknown>();
      mockGetProfileApi
        .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
        .mockReturnValueOnce(read.promise);
      await performRestore(SIGNED_FILE, { unverified: 'leave' });
      expect(mockGetProfileApi).toHaveBeenCalledTimes(2);

      await switchAccount();
      await settle(() => read.resolve(profileWith(CONFIGURED_BACKUP)));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
      // Stopped at the key capture: no key was opened, compared or sealed under.
      expect(cryptoService.decryptVaultKey).not.toHaveBeenCalled();
      expect(cryptoService.vaultKeyEqualsRaw).not.toHaveBeenCalled();
      expect(resealKeys()).toEqual([]);
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });

    it('never touches the new session’s key when the account changed while the backup key was opened', async () => {
      const unwrap = held<ArrayBuffer>();
      vi.mocked(cryptoService.decryptBWK).mockReturnValueOnce(unwrap.promise);
      await performRestore(SIGNED_FILE, { unverified: 'leave' });
      expect(cryptoService.decryptBWK).toHaveBeenCalledTimes(1);

      await switchAccount();
      await settle(() => unwrap.resolve(ACCOUNT_BWK));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
      expect(cryptoService.decryptVaultKey).not.toHaveBeenCalled();
      expect(cryptoService.vaultKeyEqualsRaw).not.toHaveBeenCalled();
      expect(resealKeys()).toEqual([]);
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });

    it('sends nothing once sign-out has started, while the key and the account are still in place', async () => {
      // `logout()` waits for the server before it drops the vault key, so for that
      // whole round trip only the cleared documents store says the session is ending.
      const signedOut = held<unknown>();
      mockApiPost.mockImplementation((url: string) =>
        url === '/auth/logout' ? signedOut.promise : Promise.resolve(RESTORED),
      );
      const seal = await holdAtReencryption();
      const leaving = useAuthStore.getState().logout();
      expect(useAuthStore.getState()).toMatchObject({
        vaultKey: ownerKey,
        user: { userId: 'u1' },
      });
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
      await act(async () => {
        signedOut.resolve({ data: { success: true, data: null } });
        await leaving;
      });
    });

    it('sends nothing, and says nothing, when the vault locked and was unlocked again meanwhile', async () => {
      const seal = await holdAtReencryption();
      await act(async () => {
        await useAuthStore.getState().lock();
        useAuthStore.setState({
          isLocked: false,
          vaultKey: { kind: 'reopened-vault-key' } as unknown as CryptoKey,
        });
      });
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('sends nothing for another user id, whatever else matches', async () => {
      const seal = await holdAtReencryption();
      await act(async () => {
        useAuthStore.setState({ user: { userId: 'u2', email: 'other@example.com' } });
      });
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('cancels, saying so once, when this session’s own key was replaced before the request', async () => {
      const seal = await holdAtReencryption();
      await act(async () => {
        useAuthStore.setState({
          vaultKey: { kind: 'rotated-vault-key' } as unknown as CryptoKey,
          vaultKeyVersion: 8,
        });
      });
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(0);
      expect(mockToast.mock.calls).toEqual([[CANCELLED]]);
      expect(useUIStore.getState().staleVaultKeyVersion).toBeNull();
    });

    it('cancels, saying so once, when the page was left before the request', async () => {
      const seal = await holdAtReencryption();
      await act(async () => {
        cleanup();
      });
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(0);
      expect(mockToast.mock.calls).toEqual([[CANCELLED]]);
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });

    it('reports no success to the account that signed in while the request was out', async () => {
      const answer = await holdAtRequest();
      await switchAccount();
      await settle(() =>
        answer.resolve({
          data: {
            success: true,
            data: {
              ...RESTORED.data.data,
              itemSkipReasons: [{ id: SAMPLE_ITEM._id, reason: 'storage_limit' }],
            },
          },
        }),
      );

      expect(restoresSent()).toBe(1);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('raises neither a failure nor the reload notice over the account that signed in meanwhile', async () => {
      // The refusal carries the FIRST account's key generation. Recorded, it would put a
      // "reload to continue" banner nobody can dismiss over a session that saves fine.
      const answer = await holdAtRequest();
      await switchAccount();
      await settle(() => answer.reject(staleVaultKeyRejection()));

      expect(mockToast).not.toHaveBeenCalled();
      expect(useUIStore.getState().staleVaultKeyVersion).toBeNull();
    });

    it('still reports a request already sent when the page was left: a refusal', async () => {
      const answer = await holdAtRequest();
      await act(async () => {
        cleanup();
      });
      await settle(() => answer.reject(staleVaultKeyRejection()));
      expect(mockToast.mock.calls).toEqual([
        [expect.objectContaining({ title: 'Failed to restore backup', type: 'error' })],
      ]);
      expect(useUIStore.getState().staleVaultKeyVersion).toBe(9);
    });

    it('still reports a request already sent when the page was left: a success', async () => {
      const answer = await holdAtRequest();
      await act(async () => {
        cleanup();
      });
      await settle(() => answer.resolve(RESTORED));
      expect(mockToast.mock.calls).toEqual([
        [{ title: 'Backup restored successfully', type: 'success' }],
      ]);
    });

    it('says nothing about a backup key that would not open once another account signed in', async () => {
      const unwrap = held<ArrayBuffer>();
      vi.mocked(cryptoService.decryptBWK).mockReturnValueOnce(unwrap.promise);
      await performRestore(SIGNED_FILE, { unverified: 'leave' });

      await switchAccount();
      await settle(() =>
        unwrap.reject(Object.assign(new Error('refused'), { name: 'OperationError' })),
      );

      expect(restoresSent()).toBe(0);
      // Not "Incorrect backup password", which the new session would read as its own.
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('sends and says nothing when a restore waiting for an answer is declined by a sign-out', async () => {
      const unsigned = { ...SIGNED_FILE, integrity: undefined };
      await performRestore(unsigned, { unverified: 'leave' });
      expect(screen.getByText(CONFIRM_UNVERIFIED)).toBeInTheDocument();

      await switchAccount();
      // The signed-out route is unmounted, which answers the prompt with a no.
      await settle(() => cleanup());

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });

    it('says nothing about a signature that did not match once another account signed in', async () => {
      const check = held<boolean>();
      vi.mocked(cryptoService.verifyBackupHmac).mockReturnValueOnce(check.promise);
      await performRestore(SIGNED_FILE, { unverified: 'leave' });

      await switchAccount();
      await settle(() => check.resolve(false));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });

    it('says nothing when a lock answers the prompt for the user, and still zeroes the keys', async () => {
      await performRestore({ ...SIGNED_FILE, integrity: undefined }, { unverified: 'leave' });
      expect(screen.getByText(CONFIRM_UNVERIFIED)).toBeInTheDocument();
      expect(zeroedKeys()).not.toContain(ACCOUNT_BWK);

      await act(async () => {
        await useAuthStore.getState().lock();
      });
      await settle(() => cleanup());

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
      expect(zeroedKeys()).toContain(ACCOUNT_BWK);
    });

    it('says the restore was cancelled when the page was left with the prompt open', async () => {
      await performRestore({ ...SIGNED_FILE, integrity: undefined }, { unverified: 'leave' });
      await settle(() => cleanup());

      expect(restoresSent()).toBe(0);
      expect(mockToast.mock.calls).toEqual([[CANCELLED]]);
    });

    it('raises no key-recovery warning over the account that signed in meanwhile', async () => {
      const recovery = held<ArrayBuffer>();
      vi.mocked(cryptoService.decryptVaultKey).mockReturnValueOnce(recovery.promise);
      await performRestore(SIGNED_FILE, { unverified: 'leave' });
      expect(cryptoService.decryptVaultKey).toHaveBeenCalledTimes(1);

      await switchAccount();
      await settle(() => recovery.reject(new Error('MEK mismatch')));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('says nothing about rows that would not decrypt once another account signed in', async () => {
      const row = held<string>();
      vi.mocked(cryptoService.decryptData).mockReturnValueOnce(row.promise);
      await performRestore({ ...SIGNED_FILE, folders: [] }, { unverified: 'leave' });
      expect(cryptoService.decryptData).toHaveBeenCalledTimes(1);

      await switchAccount();
      await settle(() => row.reject(new Error('refused')));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('sends nothing when the account changed while a folder was being re-encrypted', async () => {
      const seal = held<typeof RESEALED>();
      vi.mocked(cryptoService.encryptData)
        .mockResolvedValueOnce(RESEALED)
        .mockResolvedValueOnce(RESEALED)
        .mockReturnValueOnce(seal.promise);
      await performRestore(SIGNED_FILE, { unverified: 'leave' });
      // The item's two fields, then the folder's name.
      expect(cryptoService.encryptData).toHaveBeenCalledTimes(3);

      await switchAccount();
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(0);
      expect(mockToast).not.toHaveBeenCalled();
    });

    it('never claims nothing was changed for a cancellation raised after the request was sent', async () => {
      const answer = await holdAtRequest();
      await settle(() => answer.reject(new SessionOwnershipError('stale')));
      expect(mockToast.mock.calls).toEqual([
        [expect.objectContaining({ title: 'Failed to restore backup', type: 'error' })],
      ]);
    });

    it('still reports a restore that committed before this session replaced its own key', async () => {
      const answer = await holdAtRequest();
      await act(async () => {
        useAuthStore.setState({
          vaultKey: { kind: 'rotated-vault-key' } as unknown as CryptoKey,
          vaultKeyVersion: 8,
        });
      });
      await settle(() => answer.resolve(RESTORED));
      expect(mockToast.mock.calls).toEqual([
        [{ title: 'Backup restored successfully', type: 'success' }],
      ]);
    });

    it('goes on when only the access token was refreshed meanwhile', async () => {
      const seal = await holdAtReencryption();
      await act(async () => {
        useAuthStore.setState({ accessToken: accessTokenFor('u1', 2) });
      });
      await settle(() => seal.resolve(RESEALED));

      expect(restoresSent()).toBe(1);
      expect(restoreBody()).toMatchObject({ vaultKeyVersion: 7 });
      expect(restoredPayload().items?.[0]).toMatchObject({ encryptedData: 'reenc' });
      // Every row sealed under the key of the session that started it.
      expect(new Set(resealKeys())).toEqual(new Set([ownerKey]));
      expect(mockToast.mock.calls).toEqual([
        [{ title: 'Backup restored successfully', type: 'success' }],
      ]);
    });
  });

  // =========================================================================
  // Every key the file and the session provide
  // =========================================================================

  describe('a restore opens each row with whichever key fits', () => {
    const MASTER_RAW = new Uint8Array([0x01, 0x01]).buffer;
    const COPY_RAW = new Uint8Array([0x02, 0x02]).buffer;
    const LIVE = { kind: 'live' } as unknown as CryptoKey;
    const MASTER = { kind: 'master-wrapper' } as unknown as CryptoKey;
    const COPY = { kind: 'backup-copy' } as unknown as CryptoKey;
    const WRAPPED = { encryptedVaultKey: 'evk', vaultKeyIv: 'vkiv', vaultKeyTag: 'vktag' };

    /** Which key each ciphertext is under; anything else opens with none. */
    let sealedUnder: Record<string, CryptoKey>;
    /** Which raw keys are the live key. */
    let liveRaw: ArrayBuffer[];

    beforeEach(() => {
      useAuthStore.setState({ vaultKey: LIVE });
      sealedUnder = {};
      liveRaw = [];
      vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(MASTER_RAW);
      vi.mocked(cryptoService.decryptVaultKeyWithBWK).mockResolvedValue(COPY_RAW);
      vi.mocked(cryptoService.importVaultKey).mockImplementation((raw) =>
        Promise.resolve(raw === MASTER_RAW ? MASTER : COPY),
      );
      vi.mocked(cryptoService.vaultKeyEqualsRaw).mockImplementation((_key, raw) =>
        Promise.resolve(liveRaw.includes(raw)),
      );
      vi.mocked(cryptoService.decryptData).mockImplementation((text, _iv, _tag, key) =>
        sealedUnder[text] === key
          ? Promise.resolve(`plain ${text}`)
          : Promise.reject(new Error('GCM tag mismatch')),
      );
    });

    function itemUnder(key: CryptoKey, n: number, extra: Record<string, unknown> = {}) {
      const [data, name] = [`d${String(n)}`, `n${String(n)}`];
      sealedUnder[data] = key;
      sealedUnder[name] = key;
      return {
        ...SAMPLE_ITEM,
        _id: String(n).repeat(24),
        encryptedData: data,
        encryptedName: name,
        ...extra,
      };
    }

    const file = (rows: Record<string, unknown>, keys: Record<string, unknown> = WRAPPED) => ({
      items: [],
      folders: [],
      ...keys,
      backupEncryption: FILE_ENCRYPTION_META,
      ...rows,
    });
    const titles = (): unknown[] =>
      mockToast.mock.calls.map(([message]) => (message as { title: string }).title);
    const keysTriedOn = (text: string): unknown[] =>
      vi
        .mocked(cryptoService.decryptData)
        .mock.calls.filter(([encrypted]) => encrypted === text)
        .map(([, , , key]) => key);

    it('tries the wrapper’s key, then the copy’s, then the live one, and seals again only what is not live', async () => {
      const liveRow = itemUnder(LIVE, 3);
      await performRestore(file({ items: [itemUnder(MASTER, 1), itemUnder(COPY, 2), liveRow] }));
      expect(restoredPayload().items).toEqual([
        expect.objectContaining({ _id: '1'.repeat(24), encryptedData: 'reenc' }),
        expect.objectContaining({ _id: '2'.repeat(24), encryptedData: 'reenc' }),
        liveRow,
      ]);
      expect(keysTriedOn('d3')).toEqual([MASTER, COPY, LIVE]);
      expect(vi.mocked(cryptoService.encryptData).mock.calls).toEqual([
        ['plain d1', LIVE],
        ['plain n1', LIVE],
        ['plain d2', LIVE],
        ['plain n2', LIVE],
      ]);
      expect(titles()).toEqual(['Backup restored successfully']);
    });

    it('sends verbatim a row the wrapper’s key opens when that key IS the live one, trying it once', async () => {
      liveRaw = [MASTER_RAW, COPY_RAW];
      const row = itemUnder(MASTER, 1);
      await performRestore(
        file({ items: [row, itemUnder({ kind: 'lost' } as unknown as CryptoKey, 2)] }),
      );
      expect(restoredPayload().items).toEqual([row]);
      expect(cryptoService.encryptData).not.toHaveBeenCalled();
      // One key under three names is one key: neither the copy nor the live handle is
      // tried after it.
      expect(keysTriedOn('d2')).toEqual([MASTER]);
    });

    it('opens the copy with the file’s backup key even when the wrapper opened, and lets every key go', async () => {
      await performRestore(file({ items: [itemUnder(COPY, 1)] }));
      expect(vi.mocked(cryptoService.decryptVaultKeyWithBWK).mock.calls[0]?.[3]).toBe(FILE_BWK);
      expect(zeroedKeys()).toContain(MASTER_RAW);
      expect(zeroedKeys().filter((key) => key === COPY_RAW)).toHaveLength(1);
      const cleared = vi.mocked(cryptoService.clearCryptoKey).mock.calls.map(([key]) => key);
      expect(cleared).toContain(MASTER);
      expect(cleared).toContain(COPY);
      expect(cleared).not.toContain(LIVE);
    });

    it('says nothing about a copy that does not open when the wrapper did', async () => {
      vi.mocked(cryptoService.decryptVaultKeyWithBWK).mockRejectedValue(new Error('corrupt'));
      await performRestore(file({ items: [itemUnder(MASTER, 1)] }));
      expect(titles()).toEqual(['Backup restored successfully']);
    });

    it('zeroes a raw key it could not import, and goes on with the others', async () => {
      vi.mocked(cryptoService.importVaultKey).mockRejectedValueOnce(new Error('not a key'));
      await performRestore(file({ items: [itemUnder(COPY, 1)] }));
      expect(zeroedKeys()).toContain(MASTER_RAW);
      expect(restoredPayload().items).toHaveLength(1);
    });

    it('uses the copy of a file that carries no usable wrapper', async () => {
      await performRestore(file({ items: [itemUnder(COPY, 1)] }, { encryptedVaultKey: 'evk' }));
      expect(cryptoService.decryptVaultKey).not.toHaveBeenCalled();
      expect(restoredPayload().items).toHaveLength(1);
      // An incomplete wrapper is key material all the same: none of it is sent.
      expect(String(restoreBody().data)).not.toContain('encryptedVaultKey');
      expect(titles()).toEqual(['Backup restored successfully']);
    });

    it('sends nothing from a session that holds no vault key to seal under', async () => {
      useAuthStore.setState({ vaultKey: null });
      await performRestore(file({ items: [itemUnder(MASTER, 1)] }));
      expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
      expect(titles()).toEqual(['Restore cancelled. Nothing was changed.']);
    });

    it('never adds a list of previous passwords to a row that carried none', async () => {
      // Sent with an overwrite, an empty list would erase the ones the account has.
      await performRestore(
        file({ items: [itemUnder(COPY, 1), itemUnder(COPY, 2, { passwordHistory: [] })] }),
      );
      const [without, empty] = restoredPayload().items ?? [];
      expect(without).toMatchObject({ encryptedData: 'reenc' });
      expect(without).not.toHaveProperty('passwordHistory');
      expect(empty).toMatchObject({ passwordHistory: [] });
    });

    it('drops only the row, or the previous password, that cannot be sealed again', async () => {
      const refuse = new Set(['plain n1', 'plain fn-bad', 'plain h-bad']);
      vi.mocked(cryptoService.encryptData).mockImplementation((plaintext) =>
        refuse.has(plaintext)
          ? Promise.reject(new Error('seal failed'))
          : Promise.resolve({ encrypted: `sealed ${plaintext}`, iv: 'reiv', tag: 'retag' }),
      );
      for (const text of ['h-bad', 'h-good', 'fn-bad', 'fn-good']) sealedUnder[text] = COPY;
      const entry = (encryptedPassword: string) => ({
        encryptedPassword,
        iv: 'hi',
        tag: 'ht',
        changedAt: '2026-01-01T00:00:00.000Z',
      });
      await performRestore(
        file({
          items: [
            itemUnder(COPY, 1),
            itemUnder(COPY, 2, { passwordHistory: [entry('h-bad'), entry('h-good')] }),
          ],
          folders: [
            { ...SAMPLE_FOLDER, encryptedName: 'fn-bad' },
            { ...SAMPLE_FOLDER, _id: 'c'.repeat(24), encryptedName: 'fn-good' },
          ],
        }),
      );
      const { items, folders } = restoredPayload();
      expect(items).toEqual([
        expect.objectContaining({
          _id: '2'.repeat(24),
          encryptedData: 'sealed plain d2',
          encryptedName: 'sealed plain n2',
          passwordHistory: [{ ...entry('sealed plain h-good'), iv: 'reiv', tag: 'retag' }],
        }),
      ]);
      expect(folders).toEqual([
        expect.objectContaining({ _id: 'c'.repeat(24), encryptedName: 'sealed plain fn-good' }),
      ]);
      expect(titles()).toEqual([
        'Backup restored. 2 undecryptable item(s)/folder(s) were skipped.',
      ]);
    });
  });

  it('recovers a cross-account vault key from the BWK-wrapped copy and re-encrypts the rows', async () => {
    // The current MEK cannot decrypt a foreign backup's vault key...
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('MEK mismatch'));
    // ...so the BWK-wrapped copy in the file is used, and it differs from ours.
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [SAMPLE_FOLDER],
      encryptedVaultKey: 'evk',
      vaultKeyIv: 'vkiv',
      vaultKeyTag: 'vktag',
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(cryptoService.decryptVaultKeyWithBWK).toHaveBeenCalledWith(
      'file-bevk',
      'file-bvkiv',
      'file-bvktag',
      expect.anything(),
    );

    const payload = restoredPayload();
    expect(payload.items?.[0]!.encryptedData).toBe('reenc');
    expect(payload.folders?.[0]!.encryptedName).toBe('reenc');
    // Server-only key material is never forwarded.
    const raw = restoreBody().data as string;
    expect(raw).not.toContain('encryptedVaultKey');
    expect(raw).not.toContain('backupEncryption');
  });

  it('re-seals every format-v2 field of a same-key restore, and leaves v1 rows verbatim', async () => {
    // Same account, same key: v1 rows travel verbatim, as they always have. A
    // bound field cannot, because the server decides the restored row's id (a row
    // this account no longer owns, or a `keep_both` copy, gets a fresh one) and
    // the field would be stored under an id it can never open under. So it is
    // opened against the row it was backed up from and re-sealed first.
    const ITEM_ID = 'cccccccccccccccccccccccc';
    const FOLDER_ID = 'dddddddddddddddddddddddd';
    const boundItem = {
      _id: ITEM_ID,
      itemType: 'login',
      encryptedData: 'bd',
      dataIv: 'v2:bdi',
      dataTag: 'bdt',
      encryptedName: 'bn',
      nameIv: 'v2:bni',
      nameTag: 'bnt',
      passwordHistory: [
        {
          encryptedPassword: 'bp',
          iv: 'v2:bpi',
          tag: 'bpt',
          changedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
    };
    // v1 name and data, with ONE bound history entry: that alone makes it bound.
    const historyOnlyItem = {
      ...SAMPLE_ITEM,
      _id: 'eeeeeeeeeeeeeeeeeeeeeeee',
      itemType: 'note',
      passwordHistory: [
        {
          encryptedPassword: 'hp',
          iv: 'v2:hpi',
          tag: 'hpt',
          changedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
    };
    const boundFolder = { _id: FOLDER_ID, encryptedName: 'bfn', nameIv: 'v2:bfi', nameTag: 'bft' };
    vi.mocked(cryptoService.decryptDataWithAad).mockResolvedValue('bound-plaintext');

    await performRestore({
      items: [boundItem, SAMPLE_ITEM, historyOnlyItem],
      folders: [boundFolder, SAMPLE_FOLDER],
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    const payload = restoredPayload();
    expect(payload.items?.[0]).toMatchObject({
      _id: ITEM_ID,
      encryptedData: 'reenc',
      dataIv: 'reiv',
      encryptedName: 'reenc',
      nameIv: 'reiv',
      passwordHistory: [{ encryptedPassword: 'reenc', iv: 'reiv', tag: 'retag' }],
    });
    // The v1 row is untouched, byte for byte.
    expect(payload.items?.[1]).toEqual(SAMPLE_ITEM);
    expect(payload.items?.[2]).toMatchObject({
      _id: 'eeeeeeeeeeeeeeeeeeeeeeee',
      dataIv: 'reiv',
      passwordHistory: [{ encryptedPassword: 'reenc', iv: 'reiv' }],
    });
    expect(payload.folders?.[0]).toMatchObject({
      _id: FOLDER_ID,
      encryptedName: 'reenc',
      nameIv: 'reiv',
    });
    expect(payload.folders?.[1]).toEqual(SAMPLE_FOLDER);
    // Nothing bound reaches the server.
    expect(String(restoreBody().data)).not.toContain('v2:');

    // Each bound field was opened against the ROW it was backed up from.
    const bindings = vi
      .mocked(cryptoService.decryptDataWithAad)
      .mock.calls.map(([enc, iv, , , aad]) => [enc, iv, new TextDecoder().decode(aad)]);
    expect(bindings).toEqual([
      ['bd', 'bdi', `hvault/vault-field/v2|item.data|login|${ITEM_ID}`],
      ['bn', 'bni', `hvault/vault-field/v2|item.name|${ITEM_ID}`],
      ['bp', 'bpi', `hvault/vault-field/v2|item.password-history|${ITEM_ID}`],
      ['hp', 'hpi', 'hvault/vault-field/v2|item.password-history|eeeeeeeeeeeeeeeeeeeeeeee'],
      ['bfn', 'bfi', `hvault/vault-field/v2|folder.name|${FOLDER_ID}`],
    ]);
  });

  it('drops only the restored row whose format-v2 field will not open', async () => {
    // A server that moved a bound field between two rows of a backup gets the
    // same answer the live vault gives: that row does not restore.
    vi.mocked(cryptoService.decryptDataWithAad).mockRejectedValue(
      Object.assign(new Error('The operation failed'), { name: 'OperationError' }),
    );

    await performRestore({
      items: [
        { ...SAMPLE_ITEM, itemType: 'login', dataIv: 'v2:di' },
        { ...SAMPLE_ITEM, _id: 'ffffffffffffffffffffffff' },
      ],
      folders: [],
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(restoredPayload().items?.map((item) => item._id)).toEqual(['ffffffffffffffffffffffff']);
  });

  it('re-encrypts a restored row without altering one byte of its plaintext', async () => {
    // The cross-key restore loop is the ONE restore path that touches the decrypted
    // blob at all: it decrypts every row and re-encrypts it under this account's key.
    // The assertion is on the EXACT argument handed to `encryptData`, so a future
    // "helpful" reshape (re-parse, re-serialize, strip unknown keys) fails here rather
    // than silently dropping whichever field that build does not know about. The
    // payload names the two new address fields to make the intent concrete.
    const PLAINTEXT = JSON.stringify({
      firstName: 'Ada',
      address: {
        street: '1 Main St',
        street2: 'Flat 2',
        city: 'London',
        state: '',
        zip: 'E1',
        country: 'UK',
        deliveryNotes: 'Ring twice',
      },
    });
    // The same arrangement as the cross-account case above, which is what actually
    // puts the restore on its re-encrypting path.
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('MEK mismatch'));
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);
    vi.mocked(cryptoService.decryptData).mockResolvedValue(PLAINTEXT);

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      encryptedVaultKey: 'evk',
      vaultKeyIv: 'vkiv',
      vaultKeyTag: 'vktag',
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });
    expect(cryptoService.encryptData).toHaveBeenCalledWith(PLAINTEXT, expect.anything());
  });

  it('warns when the backup carries no BWK-wrapped vault key to recover', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('MEK mismatch'));
    const {
      bwkEncryptedVaultKey: _a,
      bwkVaultKeyIv: _b,
      bwkVaultKeyTag: _c,
      ...noWrappedVk
    } = FILE_ENCRYPTION_META;

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      encryptedVaultKey: 'evk',
      vaultKeyIv: 'vkiv',
      vaultKeyTag: 'vktag',
      backupEncryption: noWrappedVk,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: expect.stringContaining('Could not recover the backup') as string,
          type: 'warning',
        }),
      );
    });
    expect(cryptoService.decryptVaultKeyWithBWK).not.toHaveBeenCalled();
  });

  it('warns when unwrapping the BWK-wrapped vault key itself fails', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('MEK mismatch'));
    vi.mocked(cryptoService.decryptVaultKeyWithBWK).mockRejectedValue(new Error('corrupt'));

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      encryptedVaultKey: 'evk',
      vaultKeyIv: 'vkiv',
      vaultKeyTag: 'vktag',
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: expect.stringContaining('Items may fail to decrypt') as string,
          type: 'warning',
        }),
      );
    });
  });

  it('fails the restore when the profile fallback lookup is unsuccessful', async () => {
    mockGetProfileApi
      .mockResolvedValueOnce(profileWith(CONFIGURED_BACKUP))
      .mockResolvedValueOnce({ data: { success: false } });

    // No file-embedded metadata -> the profile is consulted, and it fails.
    await performRestore({ items: [SAMPLE_ITEM], folders: [] });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to restore backup', type: 'error' }),
      );
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('drops a malformed passwordHistory entry while keeping the item', async () => {
    vi.mocked(cryptoService.vaultKeyEqualsRaw).mockResolvedValue(false);

    await performRestore({
      items: [
        {
          ...SAMPLE_ITEM,
          passwordHistory: [
            { iv: 'i1', tag: 't1', changedAt: '2026-01-01T00:00:00.000Z' }, // no encryptedPassword
            {
              encryptedPassword: 'p2',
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
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });

    const items = restoredPayload().items ?? [];
    expect(items).toHaveLength(1);
    const history = items[0]!.passwordHistory as Record<string, unknown>[];
    expect(history).toHaveLength(1);
    expect(history[0]!.changedAt).toBe('2026-01-02T00:00:00.000Z');
    expect(history[0]!.encryptedPassword).toBe('reenc');
  });

  it('drops rows missing encryption fields and reports how many were skipped', async () => {
    await performRestore({
      items: [SAMPLE_ITEM, { _id: 'dddddddddddddddddddddddd', encryptedData: 'only-data' }],
      folders: [SAMPLE_FOLDER, { _id: 'eeeeeeeeeeeeeeeeeeeeeeee' }],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
    });

    const payload = restoredPayload();
    expect(payload.items).toHaveLength(1);
    expect(payload.folders).toHaveLength(1);
    expect(mockToast).toHaveBeenCalledWith({
      title: 'Backup restored. 2 undecryptable item(s)/folder(s) were skipped.',
      type: 'warning',
    });
  });

  it('aborts when every item and folder fails to decrypt', async () => {
    vi.mocked(cryptoService.decryptData).mockRejectedValue(new Error('GCM tag mismatch'));

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [SAMPLE_FOLDER],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title:
          'All items and folders failed decryption. The backup may use a different encryption key.',
        type: 'error',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('tells the user that trashed items were auto-restored despite the skip strategy', async () => {
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        data: {
          itemsRestored: 1,
          itemsSkipped: 1,
          foldersRestored: 0,
          foldersSkipped: 0,
          itemSkipReasons: [
            { itemId: 'i1', reason: 'trashed_auto_restored' },
            { itemId: 'i2', reason: 'conflict_skipped' },
          ],
        },
      },
    });

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title:
          'Backup restored. 1 trashed item(s) were auto-restored regardless of the conflict strategy.',
        type: 'warning',
      });
    });
    // The restore form closes on success.
    expect(screen.queryByPlaceholderText('Backup encryption password')).not.toBeInTheDocument();
  });

  // A restore the account's storage quota had no room for, in part: the server
  // skips each row that does not fit as `storage_limit` and restores the rest,
  // so the account holds PART of the backup. That is said in its own notice,
  // never as a success, and the notice names the counts and the keep-both trap.
  const STORAGE_LIMIT_DESCRIPTION =
    'Everything else in the backup was restored. Items filed in a folder you already have went into that folder; items filed in a new folder that could not be added were restored without a folder. Delete items or folders, or empty the trash, to make room before restoring again; with "keep both", a second restore adds another copy of everything already restored.';

  it('says a restore the storage quota cut short is partial, with the counts, and never calls it a success', async () => {
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        data: {
          itemsRestored: 1,
          itemsSkipped: 2,
          foldersRestored: 0,
          foldersSkipped: 1,
          itemSkipReasons: [
            { itemId: 'i1', reason: 'storage_limit' },
            { itemId: 'i2', reason: 'storage_limit' },
          ],
          folderSkipReasons: [{ folderId: 'f1', reason: 'storage_limit' }],
        },
      },
    });

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Storage limit reached: 2 item(s) and 1 folder(s) were not restored.',
        description: STORAGE_LIMIT_DESCRIPTION,
        type: 'warning',
      });
    });
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Backup restored successfully' }),
    );
    expect(mockToast).toHaveBeenCalledTimes(1);
  });

  it('raises the storage-limit notice beside another result notice, counting only storage_limit skips', async () => {
    mockApiPost.mockResolvedValue({
      data: {
        success: true,
        data: {
          itemsRestored: 1,
          itemsSkipped: 2,
          foldersRestored: 0,
          foldersSkipped: 0,
          itemSkipReasons: [
            { itemId: 'i1', reason: 'trashed_auto_restored' },
            { itemId: 'i2', reason: 'storage_limit' },
            { itemId: 'i3', reason: 'conflict_skipped' },
          ],
        },
      },
    });

    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Storage limit reached: 1 item(s) and 0 folder(s) were not restored.',
        description: STORAGE_LIMIT_DESCRIPTION,
        type: 'warning',
      });
    });
    expect(mockToast).toHaveBeenCalledWith({
      title:
        'Backup restored. 1 trashed item(s) were auto-restored regardless of the conflict strategy.',
      type: 'warning',
    });
    expect(mockToast).toHaveBeenCalledTimes(2);
  });

  it('reports a plain success when nothing was skipped or auto-restored', async () => {
    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Backup restored successfully',
        type: 'success',
      });
    });
  });

  // =========================================================================
  // The backup boundary: documents are not in a backup, and the user is told
  // =========================================================================
  //
  // A restore that returns every item and folder looks complete. If the account
  // it was taken from held documents, it is not — their bytes were never in the
  // file, and no amount of restoring will bring them back. The server writes a
  // `documentSummary` breadcrumb into the payload for exactly this moment, and
  // these cases pin that the notice is raised from it, that it is raised
  // ALONGSIDE the ordinary result rather than instead of it, and that it stays
  // silent when there is nothing to say.

  it('warns that the backup account held documents, alongside the ordinary success notice', async () => {
    await performRestore({
      items: [SAMPLE_ITEM],
      folders: [],
      backupEncryption: FILE_ENCRYPTION_META,
      documentSummary: { count: 3, totalBytes: 4096 },
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title:
          'This backup was taken from an account holding 3 document(s); documents are not part of a backup.',
        description: 'Re-upload them from the Documents page to restore them.',
        type: 'warning',
      });
    });
    // ALONGSIDE, not instead of: the restore itself still reports its outcome,
    // so a user does not have to infer success from the absence of an error.
    expect(mockToast).toHaveBeenCalledWith({
      title: 'Backup restored successfully',
      type: 'success',
    });
    // …and LAST, so it is the notice sitting on top of the stack rather than the
    // one buried under a green success message.
    const titles = mockToast.mock.calls.map((call) =>
      String((call[0] as { title?: unknown }).title),
    );
    expect(titles.at(-1)).toContain('documents are not part of a backup');
    // And the restore really happened.
    expect(mockApiPost).toHaveBeenCalledWith('/backup/restore', expect.anything());
  });

  it('says nothing about documents when the summary is zero or absent', async () => {
    // The two payload shapes that must stay quiet: a server that has the feature
    // reporting an account with no documents, and a pre-0.10.0 server that has no
    // field at all. Interrupting either would train users to dismiss the notice
    // that matters.
    for (const extra of [{ documentSummary: { count: 0, totalBytes: 0 } }, {}]) {
      vi.clearAllMocks();
      await performRestore({
        items: [SAMPLE_ITEM],
        folders: [],
        backupEncryption: FILE_ENCRYPTION_META,
        ...extra,
      });

      await waitFor(() => {
        expect(mockToast).toHaveBeenCalledWith({
          title: 'Backup restored successfully',
          type: 'success',
        });
      });
      expect(
        mockToast.mock.calls.some((call) =>
          String((call[0] as { title?: unknown }).title).includes('documents are not part of a'),
        ),
      ).toBe(false);
      cleanup();
    }
  });

  // =========================================================================
  // Guards that depend on the auth store
  // =========================================================================

  it('refuses to set up backup encryption when no user is loaded', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({ enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false }),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Backup encryption password'));

    useAuthStore.setState({ user: null });

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Master password is required',
        type: 'error',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/setup', expect.anything());
  });

  it('errors when the backup setup passwords do not match and sends nothing', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({ enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false }),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Backup encryption password'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'DifferentPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({ title: 'Passwords do not match', type: 'error' });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/setup', expect.anything());
  });

  /**
   * Both of these endpoints store the account's VAULT KEY, wrapped under the
   * backup key — the copy a cross-account restore unwraps. The server refuses
   * either unless the request says which vault key it sealed, so a session on a
   * superseded generation cannot silently replace the re-wrap a rotation
   * performed. The number must come from the SAME `getState()` read as the key.
   */
  it('names the vault-key generation when it configures backup encryption', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({ enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false }),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Backup encryption password'));

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(mockApiPost).toHaveBeenCalledWith(
        '/backup/setup',
        expect.objectContaining({ vaultKeyVersion: 7 }),
      );
    });
    // And the wrapper it guards really is in the same body, so this is not a
    // number attached to a request that seals nothing.
    const body = mockApiPost.mock.calls.find((call) => call[0] === '/backup/setup')?.[1] as Record<
      string,
      unknown
    >;
    expect(body.bwkEncryptedVaultKey).toBeDefined();
  });

  it('warns that a backup-password change replaces the stored copy of the vault key, only when one is stored', async () => {
    const NOTE = /This replaces the copy of your vault key your backup holds/;
    mockGetProfileApi.mockResolvedValue(
      profileWith({
        ...CONFIGURED_BACKUP,
        bwkEncryptedVaultKey: 'copy',
        bwkVaultKeyIv: 'copy-iv',
        bwkVaultKeyTag: 'copy-tag',
      }),
    );
    const view = await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));
    fireEvent.click(screen.getByText('Change backup encryption password'));
    expect(screen.getByText(NOTE)).toBeInTheDocument();
    view.unmount();

    mockGetProfileApi.mockResolvedValue(profileWith(CONFIGURED_BACKUP));
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));
    fireEvent.click(screen.getByText('Change backup encryption password'));
    expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
  });

  it('names the vault-key generation when it re-keys backup encryption', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));

    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'BrandNewBackupPass1!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Change Password'));
    });

    await waitFor(() => {
      expect(mockApiPut).toHaveBeenCalledWith(
        '/backup/change-password',
        expect.objectContaining({ vaultKeyVersion: 7 }),
      );
    });
    const body = mockApiPut.mock.calls.find(
      (call) => call[0] === '/backup/change-password',
    )?.[1] as Record<string, unknown> | undefined;
    expect(body?.newBwkEncryptedVaultKey).toBeDefined();
  });

  it('configures nothing when this session holds no key to make the backup copy from', async () => {
    // A body without the copy makes the server remove the stored one. Only a rotation
    // has a reason to ask for that (`settings-pages.test.tsx` pins its request); from
    // here it would report success over a backup no other account can restore.
    mockGetProfileApi.mockResolvedValue(
      profileWith({ enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false }),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Backup encryption password'));

    useAuthStore.setState({ vaultKey: null });

    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Failed to setup backup encryption',
        description: 'Vault is locked',
        type: 'error',
      });
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/backup/setup', expect.anything());
    expect(mockToast).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'success' }));
  });

  /**
   * The refusal has to REACH the user, and on this page nothing else can tell
   * them: `authStore.vaultKeyVersion` is never refreshed here, so a naive retry
   * resends the same stale number for ever. The restore driver on this same page
   * already raises the app-wide notice; these two now do too.
   */
  it('raises the reload notice when backup setup is refused for a superseded key', async () => {
    mockGetProfileApi.mockResolvedValue(
      profileWith({ enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false }),
    );
    await renderBackup();
    await waitFor(() => screen.getByPlaceholderText('Backup encryption password'));
    expect(useUIStore.getState().staleVaultKeyVersion).toBeNull();

    mockApiPost.mockRejectedValueOnce(staleVaultKeyRejection());
    fireEvent.change(screen.getByPlaceholderText('Backup encryption password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Confirm backup password'), {
      target: { value: 'StrongBackupPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Setup Encryption'));
    });

    await waitFor(() => {
      // The NUMBER the server reported, not a boolean: the banner is DERIVED by
      // comparing it against this session's own generation, so a re-login or a
      // rotation driven here clears it with nothing to remember.
      expect(useUIStore.getState().staleVaultKeyVersion).toBe(9);
    });
    // And the server's own sentence reaches the user rather than a generic one.
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Failed to setup backup encryption',
        description: expect.stringMatching(/rotated elsewhere/i) as unknown as string,
        type: 'error',
      }),
    );
  });

  it('raises the reload notice when a backup re-key is refused for a superseded key', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));
    expect(useUIStore.getState().staleVaultKeyVersion).toBeNull();

    mockApiPut.mockRejectedValueOnce(staleVaultKeyRejection());
    fireEvent.click(screen.getByText('Change backup encryption password'));
    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'BrandNewBackupPass1!' },
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Change Password'));
    });

    await waitFor(() => {
      expect(useUIStore.getState().staleVaultKeyVersion).toBe(9);
    });
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Failed to change backup password',
        description: expect.stringMatching(/rotated elsewhere/i) as unknown as string,
        type: 'error',
      }),
    );
  });

  it('refuses to change the backup password when no user is loaded', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Change backup encryption password'));

    fireEvent.click(screen.getByText('Change backup encryption password'));

    useAuthStore.setState({ user: null });

    fireEvent.change(screen.getByPlaceholderText('Current master password'), {
      target: { value: 'MasterPass1!' },
    });
    fireEvent.change(screen.getByPlaceholderText('New backup password'), {
      target: { value: 'BrandNewBackupPass1!' },
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Change Password'));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({ title: 'User not found', type: 'error' });
    });
    expect(mockApiPut).not.toHaveBeenCalledWith('/backup/change-password', expect.anything());
  });
});

/**
 * The three controls on this page that reached a screen reader unnamed.
 *
 * All three are `test:a11y`'s `backup-settings` view now, which is what found
 * them — but that gate needs a container, a dev server and two 600k-iteration
 * key derivations, so the accessible names are pinned here as well, where they
 * cost milliseconds. The queries below are by ROLE AND NAME, which is the point:
 * `getByRole('switch', { name: 'Auto-backup' })` cannot pass unless the browser's
 * accessible-name computation produces that string, so deleting the
 * `aria-labelledby`, dropping the `id` it points at, or replacing the `<label
 * htmlFor>` with the `<span>` that used to sit there each turns one of them red.
 */
describe('BackupSettingsPage — every control has an accessible name', () => {
  beforeEach(() => {
    vi.clearAllMocks();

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

    mockGetProfileApi.mockResolvedValue(profileWith(CONFIGURED_BACKUP));
    mockApiGet.mockImplementation((url: string) => {
      if (url === '/backup/history')
        return Promise.resolve({
          data: {
            success: true,
            data: [],
            pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          },
        });
      return Promise.resolve({ data: {} });
    });
  });

  it('names the auto-backup switch from the words already on screen', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Auto-backup'));

    const toggle = screen.getByRole('switch', { name: 'Auto-backup' });
    // Its content is a sliding knob, so there is nothing else the name could
    // come from — and the description must reach the reader too, because the
    // words "daily via email" are the only place the schedule is explained.
    expect(toggle).toHaveAccessibleDescription('Send encrypted backup daily via email');
    // The state, which is the other half of a switch's contract: a control that
    // is named but never reports on/off is no more usable than an unnamed one.
    expect(toggle).toHaveAttribute('aria-checked', 'true');
  });

  it('names the schedule-hour field, which has no placeholder to fall back on', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Backup Configuration'));

    // `getByLabelText`, not a `container.querySelector`: this is the one field
    // on the page with neither a label nor a placeholder, so before the fix
    // there was no accessible name for any query to match.
    const hour = screen.getByLabelText('Schedule (UTC hour)');
    expect(hour).toHaveAttribute('type', 'number');
    // The profile's `scheduleHour`, so the label is proved to be attached to the
    // field that actually carries the setting rather than to some other spinner.
    // `CONFIGURED_BACKUP` is a `Record<string, unknown>` by design, so the value
    // is narrowed here rather than the fixture being retyped for one assertion.
    expect(hour).toHaveValue(Number(CONFIGURED_BACKUP['scheduleHour']));
  });

  it('names the restore file picker, whose label used to be a mere sibling', async () => {
    await renderBackup();
    await waitFor(() => screen.getByText('Restore from File'));
    fireEvent.click(screen.getByText('Restore from File'));

    const picker = screen.getByLabelText('Backup File');
    expect(picker).toHaveAttribute('type', 'file');
    // Either kind of file restores here: a vault backup or a full backup (0.22.0).
    expect(picker).toHaveAttribute('accept', '.enc,.hvbackup');
  });
});
