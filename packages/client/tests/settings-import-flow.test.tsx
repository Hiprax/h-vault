/**
 * The import flow end-to-end through the Settings page: parse → load the whole
 * vault → resolve → confirm → send → account for every row.
 *
 * These are the guarantees the flow exists to provide, so they are asserted on
 * observable behaviour (what reaches `importVaultApi`, what the toast says)
 * rather than on internals:
 *
 *  - an import that would MODIFY existing items sends nothing until the user
 *    confirms a summary, and cancelling sends nothing at all;
 *  - the reported outcome counts sum to the number of rows the file held;
 *  - the request body carries `operations` and NO plaintext;
 *  - an overwrite keeps the previous password in the item's history;
 *  - a vault that is locked, or that could not be fully loaded, refuses rather
 *    than resolving against an incomplete list.
 */
import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act, cleanup, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { createHash } from 'node:crypto';
import {
  MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH,
  PASSWORD_HISTORY_MAX,
  deriveRowId,
  importInsertItemSchema,
  importUpdateItemSchema,
} from '@hvault/shared';
import { loadSettingsLazyModules } from './settingsLazyModules';

const mockToast = vi.fn();
const mockGetProfileApi = vi.fn();
const mockImportVaultApi = vi.fn();
const mockListItemsApi = vi.fn();

/**
 * Reversible stand-ins for AES-GCM. Base64 rather than a `plain:` prefix on
 * purpose: the ciphertext must not literally contain the plaintext, or the
 * "no plaintext on the wire" assertion below would pass vacuously.
 */
const seal = (plain: string): string => `enc:${Buffer.from(plain, 'utf8').toString('base64')}`;
const open = (encrypted: string): string =>
  Buffer.from(encrypted.replace(/^enc:/, ''), 'base64').toString('utf8');

/**
 * The same reversible stand-in for a format-v2 field. Its TAG is a digest of the
 * additional data it was sealed with, so the mocked open below REFUSES a field
 * presented under any other binding (the one property of AES-GCM these cases
 * depend on), and, like real AES-GCM, the ciphertext is exactly as long as a v1
 * seal of the same plaintext, so the size bounds the flow enforces mean the same.
 */
const aadTag = (aad: string): string =>
  createHash('sha256').update(aad, 'utf8').digest('hex').slice(0, 32);
const sealBound = (plain: string, aad: string): { encrypted: string; tag: string } => ({
  encrypted: seal(plain),
  tag: aadTag(aad),
});
const openBound = (encrypted: string, tag: string, aad: Uint8Array): Promise<string> =>
  tag === aadTag(new TextDecoder().decode(aad))
    ? Promise.resolve(open(encrypted))
    : Promise.reject(new Error('OperationError'));

/** The exact additional data a v2 field of `rowId` is sealed with. */
const AAD_PREFIX = 'hvault/vault-field/v2|';
const nameAad = (rowId: string): string => `${AAD_PREFIX}item.name|${rowId}`;
const dataAad = (itemType: string, rowId: string): string =>
  `${AAD_PREFIX}item.data|${itemType}|${rowId}`;
const historyAad = (rowId: string): string => `${AAD_PREFIX}item.password-history|${rowId}`;

/**
 * Opens a field the flow put on the wire, asserting it is format v2 (the `v2:`
 * IV marker) AND sealed to exactly `aad`: a field sealed to any other row, role
 * or type fails here rather than decoding.
 */
function openBoundField(
  field: { encrypted: string; iv: string; tag: string } | undefined,
  aad: string,
): string {
  expect(field?.iv).toBe('v2:iv');
  expect(field?.tag).toBe(aadTag(aad));
  return open(field?.encrypted ?? '');
}

interface SentHistoryEntry {
  encryptedPassword: string;
  iv: string;
  tag: string;
  changedAt: string;
}

/** {@link openBoundField} for one retained password, bound to `rowId`'s history. */
function openHistoryEntry(entry: SentHistoryEntry | undefined, rowId: string): string {
  return openBoundField(
    entry && { encrypted: entry.encryptedPassword, iv: entry.iv, tag: entry.tag },
    historyAad(rowId),
  );
}

/** {@link openBoundField} for a row's name or data triple, as the wire names them. */
function openSentField(row: Record<string, unknown>, field: 'name' | 'data', aad: string): string {
  const cap = field === 'name' ? 'Name' : 'Data';
  return openBoundField(
    {
      encrypted: row[`encrypted${cap}`] as string,
      iv: row[`${field}Iv`] as string,
      tag: row[`${field}Tag`] as string,
    },
    aad,
  );
}

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    encryptData: vi.fn((plain: string) =>
      Promise.resolve({ encrypted: seal(plain), iv: 'iv', tag: 'tag' }),
    ),
    decryptData: vi.fn((encrypted: string) => Promise.resolve(open(encrypted))),
    decryptDataWithAad: vi.fn(
      (encrypted: string, _iv: string, tag: string, _key: CryptoKey, aad: Uint8Array) =>
        openBound(encrypted, tag, aad),
    ),
    encryptDataWithAad: vi.fn((plain: string, _key: CryptoKey, aad: Uint8Array) =>
      Promise.resolve({ ...sealBound(plain, new TextDecoder().decode(aad)), iv: 'iv' }),
    ),
    deriveKeys: vi.fn(),
    getAuthHash: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
    encryptVaultKey: vi.fn(),
    rotateVaultKey: vi.fn(),
    deriveBEK: vi.fn(),
    decryptBWK: vi.fn(),
    encryptVaultKeyWithBWK: vi.fn(),
    base64ToArrayBuffer: vi.fn(),
  },
}));

vi.mock('../src/services/api/userApi', () => ({
  getProfileApi: (...args: unknown[]) => mockGetProfileApi(...args),
  importVaultApi: (...args: unknown[]) => mockImportVaultApi(...args),
  updateSettingsApi: vi.fn(),
  changePasswordApi: vi.fn(),
  setup2faApi: vi.fn(),
  verify2faApi: vi.fn(),
  disable2faApi: vi.fn(),
  regenerateBackupCodesApi: vi.fn(),
  exportVaultApi: vi.fn(),
}));

vi.mock('../src/services/api/vaultApi', () => ({
  listItemsApi: (...args: unknown[]) => mockListItemsApi(...args),
  listTrashApi: vi.fn(),
  listFoldersApi: vi.fn(),
  createItemApi: vi.fn(),
  updateItemApi: vi.fn(),
  deleteItemApi: vi.fn(),
  permanentDeleteApi: vi.fn(),
  emptyTrashApi: vi.fn(),
  restoreItemApi: vi.fn(),
  createFolderApi: vi.fn(),
  updateFolderApi: vi.fn(),
  deleteFolderApi: vi.fn(),
  reorderFolderApi: vi.fn(),
  bulkDeleteApi: vi.fn(),
  bulkMoveApi: vi.fn(),
  bulkReEncryptApi: vi.fn(),
}));

vi.mock('../src/services/api/authApi', () => ({
  registerApi: vi.fn(),
  loginApi: vi.fn(),
  login2faApi: vi.fn(),
  logoutApi: vi.fn(),
  lockApi: vi.fn().mockResolvedValue({ data: { success: true } }),
}));

/**
 * The custom-field limit every import reads before anything else, fresh. A test
 * turns this knob (a number, or `null` for "the server did not say"); the rest of
 * the config module is the real one.
 */
const { mockReadCustomFieldsLimitFresh } = vi.hoisted(() => ({
  mockReadCustomFieldsLimitFresh: vi.fn<() => Promise<number | null>>(),
}));

vi.mock('../src/services/api/configApi', async () => {
  const actual = await vi.importActual<typeof import('../src/services/api/configApi')>(
    '../src/services/api/configApi',
  );
  return {
    ...actual,
    readCustomFieldsLimitFresh: () => mockReadCustomFieldsLimitFresh(),
  };
});

/**
 * The fetch of the code that applies the limit (a lazy chunk in the app): real by
 * default, held open by the test that locks the vault while it is under way.
 */
const { mockLoadCustomFieldsLimit } = vi.hoisted(() => ({
  mockLoadCustomFieldsLimit:
    vi.fn<() => Promise<typeof import('../src/services/import/customFieldsLimit')>>(),
}));

vi.mock('../src/services/import/loadCustomFieldsLimit', () => ({
  loadCustomFieldsLimit: () => mockLoadCustomFieldsLimit(),
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    defaults: { headers: { common: {} } },
  },
}));

vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  // Spread the real module so exports it grows (the error class, the
  // classifier) stay real; only the IndexedDB-backed singleton is faked.
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    cacheItems: vi.fn().mockResolvedValue(undefined),
    cacheFolders: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    getCachedFolders: vi.fn().mockResolvedValue([]),
    clear: vi.fn().mockResolvedValue(undefined),
    // A real sign-out resets the cache's scope.
    setUser: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/components/ui/Toast', () => ({
  useToast: vi.fn().mockReturnValue({ toast: (...a: unknown[]) => mockToast(...a) }),
  ToastProvider: ({ children }: { children: React.ReactNode }) =>
    React.createElement(React.Fragment, null, children),
  Toaster: () => null,
}));

vi.mock('../src/hooks/useUserSettings', () => ({
  useUserSettings: vi.fn().mockReturnValue({ autoLockTimeout: 15, clipboardClearTimeout: 30 }),
  clearSettingsCache: vi.fn(),
}));

vi.mock('qrcode', () => ({ default: { toDataURL: vi.fn().mockResolvedValue('data:image/png') } }));

vi.mock('../src/lib/lazyZxcvbn', () => ({
  getZxcvbn: vi.fn().mockResolvedValue(() => ({ score: 4, feedback: {} })),
}));

import { AxiosError, AxiosHeaders } from 'axios';
import { logoutApi } from '../src/services/api/authApi';
import { useAuthStore } from '../src/stores/authStore';
import { useDocumentsStore } from '../src/stores/documentsStore';
import { useUIStore } from '../src/stores/uiStore';
import { useVaultStore } from '../src/stores/vaultStore';
import { OTHER_VAULT_KEY, held, switchAccount, type Held } from './support/restoringSession';
import { settleImportFlow } from './support/settleImport';
import { WORK_END_LIMIT_MS } from './support/settlePage';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { accessTokenFor } from './support/accessTokens.js';
import { loadBeforeTests } from './support/loadBeforeTests';

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const EXISTING_ID = '507f1f77bcf86cd799439011';
/** This session's own account: every insert's id is derived from it. */
const USER_ID = '507f1f77bcf86cd799439000';

/** The id an insert is stored under: the one its nonce derives for this account. */
function insertRowId(insert: Record<string, unknown>): Promise<string> {
  expect(typeof insert.idNonce).toBe('string');
  return deriveRowId(USER_ID, insert.idNonce as string);
}

/**
 * A server that stores every insert where its nonce says, answering with the ids
 * `deriveRowId` gives them, in insert order, exactly as the real one does.
 */
function acceptImport(counts: { insertedCount: number; updatedCount: number }) {
  return async (body: { operations: { inserts: Record<string, unknown>[] } }) => ({
    data: {
      success: true,
      data: { ...counts, insertedIds: await Promise.all(body.operations.inserts.map(insertRowId)) },
    },
  });
}
const OLD_PASSWORD = 'old-github-password';

/** The vault already holds this GitHub login for `octocat`. */
function existingGithubItem({ name = 'Work GitHub', password = OLD_PASSWORD } = {}) {
  return {
    _id: EXISTING_ID,
    userId: USER_ID,
    itemType: 'login',
    tags: [],
    favorite: false,
    encryptedName: seal(name),
    nameIv: 'iv',
    nameTag: 'tag',
    encryptedData: seal(
      JSON.stringify({
        username: 'octocat',
        password,
        uris: [{ uri: 'https://github.com', match: 'domain' }],
      }),
    ),
    dataIv: 'iv',
    dataTag: 'tag',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };
}

function itemsPage(items: unknown[]) {
  return {
    data: {
      success: true,
      data: items,
      pagination: { page: 1, limit: 200, total: items.length, totalPages: 1 },
    },
  };
}

/**
 * Three Firefox rows: one is the GitHub account the vault already holds with a
 * NEW password, and the other two are the same brand-new GitLab account listed
 * twice. Every outcome bucket the flow can report is therefore exercised at once.
 */
const FIREFOX_CSV = [
  'url,username,password',
  'https://github.com,octocat,brand-new-secret',
  'https://gitlab.com,newuser,gitlab-secret',
  'https://gitlab.com,newuser,gitlab-secret',
].join('\n');

async function renderSettings() {
  const { default: SettingsPage } = await import('../src/pages/SettingsPage');
  await act(async () => {
    render(
      <MemoryRouter>
        <SettingsPage />
      </MemoryRouter>,
    );
  });
  await waitFor(() => expect(screen.getByText('Settings')).toBeInTheDocument());
}

/**
 * The import's summary toast, once it has been raised. Waited for rather than
 * read the instant the request is sent: the server answer is awaited (and the
 * insert ids checked against it) before the summary is written.
 */
async function importSummary(): Promise<{ title: string } | undefined> {
  const find = () =>
    mockToast.mock.calls
      .map(([arg]) => arg as { title: string })
      .find((arg) => arg.title.startsWith('Imported'));
  await waitFor(() => expect(find()).toBeDefined());
  return find();
}

/** Open the import panel, pick Firefox, and paste the CSV. */
function startFirefoxImport(csv: string = FIREFOX_CSV, strategy = 'overwrite') {
  fireEvent.click(screen.getByText('Import Vault'));
  fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
    target: { value: 'firefox' },
  });
  fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
    target: { value: csv },
  });
  fireEvent.change(screen.getByDisplayValue('Skip duplicates'), { target: { value: strategy } });
}

function lastImportBody() {
  return mockImportVaultApi.mock.calls[0]?.[0] as {
    format: string;
    conflictStrategy: string;
    operations: {
      inserts: Record<string, unknown>[];
      updates: Record<string, unknown>[];
    };
  };
}

loadBeforeTests(loadSettingsLazyModules, () => import('../src/pages/SettingsPage'));

describe('SettingsPage import flow', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockReadCustomFieldsLimitFresh.mockResolvedValue(30);
    mockLoadCustomFieldsLimit.mockImplementation(
      () => import('../src/services/import/customFieldsLimit'),
    );
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          email: 'test@example.com',
          emailVerified: true,
          twoFactorEnabled: false,
          settings: {
            autoLockTimeout: 15,
            clipboardClearTimeout: 30,
            theme: 'system',
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockListItemsApi.mockResolvedValue(itemsPage([existingGithubItem()]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 1 }));

    useAuthStore.setState({
      accessToken: accessTokenFor(USER_ID),
      user: { userId: USER_ID, email: 'test@example.com' },
      isAuthenticated: true,
      isLocked: false,
      vaultKey: { name: 'vault-key' } as unknown as CryptoKey,
      mek: null,
      encryptedVaultKeyData: null,
    } as never);
    useVaultStore.setState({ items: [] });
  });

  // An import's tail (summary toast, `fetchItems()`) must run inside the test that
  // started it, never inside the next one: see `settleImportFlow`.
  afterEach(settleImportFlow);

  it('sends nothing until an import that modifies existing items is confirmed', async () => {
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    // The dialog is up and NOTHING has been sent.
    await waitFor(() => expect(screen.getByText('Confirm import changes')).toBeInTheDocument());
    expect(mockImportVaultApi).not.toHaveBeenCalled();

    // It states what will change, including that names are replaced too.
    expect(screen.getByText(/will modify 1 existing item\b/)).toBeInTheDocument();
    expect(screen.getByText(/1 password.* will change/)).toBeInTheDocument();
    expect(screen.getByText(/name is replaced/)).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });
    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalledTimes(1));
  });

  it('cancelling the confirmation sends nothing and says so', async () => {
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await waitFor(() => expect(screen.getByText('Confirm import changes')).toBeInTheDocument());

    await act(async () => {
      fireEvent.click(screen.getByText('Cancel Import'));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Import cancelled. Nothing was changed.' }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('reports an outcome when the page is unmounted BEFORE the confirmation is raised', async () => {
    // The window a resolver ref cannot see. The confirmation is registered LATE
    // — after the whole vault has been loaded and resolved — so an auto-lock
    // landing inside that load unmounts the page while the ref is still null.
    // The unmount cleanup then has nothing to settle, and a resolver registered
    // a moment later is one nothing can ever reach: the promise never settles,
    // the accounting below it never runs, and the user is told NOTHING about an
    // import they started. Held open here by stalling the vault load, then
    // unmounting, then letting it through.
    let releaseVault: (() => void) | undefined;
    mockListItemsApi.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          releaseVault = () => resolve(itemsPage([existingGithubItem()]));
        }),
    );

    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    // Unmounted while the import is still inside the vault load.
    await act(async () => {
      cleanup();
    });
    await act(async () => {
      releaseVault?.();
      await Promise.resolve();
    });

    // No summary was ever shown, and the import still said what happened.
    expect(screen.queryByText('Confirm import changes')).toBeNull();
    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Import cancelled. Nothing was changed.' }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('sends nothing if the vault was locked while the confirmation was open', async () => {
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await waitFor(() => screen.getByText('Confirm import changes'));

    // The prompt has no time limit; a key that changed under it invalidates the
    // answer, however long ago the user gave it.
    useAuthStore.setState({ vaultKey: null } as never);
    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Your vault was locked while the import was waiting to be confirmed.',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('reports every row exactly once, in counts that sum to the rows parsed', async () => {
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await waitFor(() => screen.getByText('Confirm import changes'));
    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());
    const summary = await importSummary();
    expect(summary?.title).toBe('Imported 1 items, 1 updated, 1 duplicate rows in file (3 rows)');

    // The stated buckets account for the file exactly: 1 + 1 + 1 = 3 rows.
    const counts = [...(summary?.title.matchAll(/(\d+)\s(?:items|updated|duplicate)/g) ?? [])].map(
      (m) => Number(m[1]),
    );
    expect(counts.reduce((a, b) => a + b, 0)).toBe(3);
  });

  it('puts operations — and no plaintext — on the wire', async () => {
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await waitFor(() => screen.getByText('Confirm import changes'));
    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });
    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());

    const body = lastImportBody();
    expect(body.format).toBe('firefox');
    expect(body.conflictStrategy).toBe('overwrite');
    expect(body).not.toHaveProperty('data');
    expect(body.operations.inserts).toHaveLength(1);
    expect(body.operations.updates).toHaveLength(1);

    // Every operation satisfies the server's schema, so a 400 cannot come from
    // a payload the client itself built.
    expect(importInsertItemSchema.safeParse(body.operations.inserts[0]).success).toBe(true);
    expect(importUpdateItemSchema.safeParse(body.operations.updates[0]).success).toBe(true);

    // Every field is sealed (format v2) to the row it will be stored as: the insert
    // to the id its nonce derives for this account, the update to the matched row.
    const insert = body.operations.inserts[0] ?? {};
    // The page's post-import tail settles first, so nothing of it runs
    // outside act() while this test does its own asynchronous work.
    await settleImportFlow();
    const insertId = await insertRowId(insert);
    expect(openSentField(insert, 'name', nameAad(insertId))).toBe('gitlab.com (newuser)');
    expect(JSON.parse(openSentField(insert, 'data', dataAad('login', insertId)))).toMatchObject({
      username: 'newuser',
      password: 'gitlab-secret',
    });
    const update = body.operations.updates[0] ?? {};
    expect(update.id).toBe(EXISTING_ID);
    expect(update).not.toHaveProperty('idNonce');
    expect(openSentField(update, 'name', nameAad(EXISTING_ID))).toBe('github.com (octocat)');
    // The AAD reaches the cipher as bytes spelling exactly that binding, and no
    // row field is sealed unbound (v1).
    const aadsSealed = vi
      .mocked(cryptoService.encryptDataWithAad)
      .mock.calls.map(([, , aad]) => new TextDecoder().decode(aad));
    expect(aadsSealed).toEqual(
      expect.arrayContaining([
        nameAad(insertId),
        dataAad('login', insertId),
        nameAad(EXISTING_ID),
        dataAad('login', EXISTING_ID),
        historyAad(EXISTING_ID),
      ]),
    );
    expect(cryptoService.encryptData).not.toHaveBeenCalled();

    // No credential, username, URL or item name appears anywhere in the body.
    const serialized = JSON.stringify(body);
    for (const secret of [
      'brand-new-secret',
      'gitlab-secret',
      OLD_PASSWORD,
      'octocat',
      'newuser',
      'github.com',
      'gitlab.com',
    ]) {
      expect(serialized).not.toContain(secret);
    }
  });

  it('renders nothing more once the Importing label has cleared, so no update lands after a test stops waiting', async () => {
    // `settleImportFlow` treats the label's disappearance as the end of the import.
    // Clearing the pasted text after a finished import used to re-run the CSV
    // preview effect, which reset four values that were already empty: three as
    // new empty arrays and objects, which React never treats as unchanged, and an
    // equal 0, which it does not skip right after a render either. That committed
    // one more render. React runs that effect on its own scheduler: on a slow machine it
    // fired after the wait had ended, outside act(), and failed the release
    // workflow's run of this file. Counted here from React's own commit callback,
    // so the verdict does not depend on which side of the wait the effect lands.
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    let sawImporting = false;
    let commitsAfterLabelCleared = -1;
    const onRender: React.ProfilerOnRenderCallback = () => {
      if (screen.queryByText(/^Importing/) !== null) {
        sawImporting = true;
        return;
      }
      if (sawImporting) commitsAfterLabelCleared += 1;
    };
    const { default: SettingsPage } = await import('../src/pages/SettingsPage');
    await act(async () => {
      render(
        <React.Profiler id="settings" onRender={onRender}>
          <MemoryRouter>
            <SettingsPage />
          </MemoryRouter>
        </React.Profiler>,
      );
    });
    await waitFor(() => expect(screen.getByText('Settings')).toBeInTheDocument());
    startFirefoxImport(FIREFOX_CSV, 'skip');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await importSummary();
    await settleImportFlow();
    // Whatever the finished import left scheduled runs now, inside act().
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });

    expect(sawImporting).toBe(true);
    // The commit that removed the label is the import's last one.
    expect(commitsAfterLabelCleared).toBe(0);
    expect(screen.queryByPlaceholderText('Paste exported data here...')).toBeNull();
  });

  it('renders nothing more once the Importing label has cleared after a generic CSV import', async () => {
    // The column mapping is reset after a generic CSV import, and that reset
    // belongs to the import's last render, inside the wait that ends the flow.
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    let sawImporting = false;
    let commitsAfterLabelCleared = -1;
    const onRender: React.ProfilerOnRenderCallback = () => {
      if (screen.queryByText(/^Importing/) !== null) {
        sawImporting = true;
        return;
      }
      if (sawImporting) commitsAfterLabelCleared += 1;
    };
    const { default: SettingsPage } = await import('../src/pages/SettingsPage');
    await act(async () => {
      render(
        <React.Profiler id="settings" onRender={onRender}>
          <MemoryRouter>
            <SettingsPage />
          </MemoryRouter>
        </React.Profiler>,
      );
    });
    await waitFor(() => expect(screen.getByText('Settings')).toBeInTheDocument());
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
      target: { value: 'csv' },
    });
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: 'Title,Website\nNew site,https://new.example' },
    });
    await waitFor(() => expect(screen.getByText('Map CSV Columns')).toBeInTheDocument());

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await importSummary();
    await settleImportFlow();
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });

    expect(sawImporting).toBe(true);
    expect(commitsAfterLabelCleared).toBe(0);
    // Reopened, the panel shows nothing of the imported file.
    fireEvent.click(screen.getByText('Import Vault'));
    expect(screen.queryByText('Map CSV Columns')).toBeNull();
  });

  it('clears the CSV column mapping when the pasted CSV is removed', async () => {
    // The other side of the guard above: a parse that was shown is still reset.
    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
      target: { value: 'csv' },
    });
    const textarea = screen.getByPlaceholderText('Paste exported data here...');
    fireEvent.change(textarea, { target: { value: 'Name,Secret\na,1\nb,2' } });
    await waitFor(() => expect(screen.getByText('Preview (2 of 2 rows)')).toBeInTheDocument());

    fireEvent.change(textarea, { target: { value: '' } });

    await waitFor(() => expect(screen.queryByText('Map CSV Columns')).toBeNull());
    expect(screen.queryByText(/^Preview \(/)).toBeNull();
    // Pasting again parses afresh rather than showing the earlier file.
    fireEvent.change(textarea, { target: { value: 'Title\nx' } });
    await waitFor(() => expect(screen.getByText('Preview (1 of 1 rows)')).toBeInTheDocument());
    expect(screen.queryByText('Secret')).toBeNull();
  });

  it('overwrites the matched item in place and keeps its previous password', async () => {
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await waitFor(() => screen.getByText('Confirm import changes'));
    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });
    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());

    const update = lastImportBody().operations.updates[0] ?? {};
    const history = update.passwordHistory as SentHistoryEntry[] | undefined;
    // It targets the matched item, not a new row.
    expect(update.id).toBe(EXISTING_ID);
    // The new content is what lands, sealed to the matched row and its STORED type…
    expect(JSON.parse(openSentField(update, 'data', dataAad('login', EXISTING_ID)))).toMatchObject({
      username: 'octocat',
      password: 'brand-new-secret',
    });
    // …and the password it replaced is recoverable from history, bound to that row.
    expect(history).toHaveLength(1);
    expect(openHistoryEntry(history?.[0], EXISTING_ID)).toBe(OLD_PASSWORD);
  });

  describe('a password that differs from the stored one only in Unicode composition', () => {
    // Drawn identically, different strings: precomposed, and "e" + combining acute.
    const COMPOSED = 'caf\u00E9';
    const DECOMPOSED = 'cafe\u0301';
    const csv = (password: string): string =>
      `url,username,password\nhttps://github.com,octocat,${password}`;

    beforeEach(() => {
      // Named as the Firefox parser names the row, so the password is the ONLY
      // difference: any other one would make this an update whatever the key does.
      mockListItemsApi.mockResolvedValue(
        itemsPage([existingGithubItem({ name: 'github.com (octocat)', password: COMPOSED })]),
      );
    });

    it('is confirmed as one password change and sent as one update', async () => {
      mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 0, updatedCount: 1 }));
      await renderSettings();
      startFirefoxImport(csv(DECOMPOSED));

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Import' }));
      });
      await waitFor(() => expect(screen.getByText('Confirm import changes')).toBeInTheDocument());
      expect(screen.getByText(/will modify 1 existing item\b/)).toBeInTheDocument();
      expect(screen.getByText(/1 password.* will change/)).toBeInTheDocument();
      expect(mockImportVaultApi).not.toHaveBeenCalled();

      await act(async () => {
        fireEvent.click(screen.getByText('Apply Changes'));
      });
      const summary = await importSummary();
      // Not "already up to date".
      expect(summary?.title).toBe('Imported 0 items, 1 updated (1 rows)');

      const { inserts, updates } = lastImportBody().operations;
      expect(inserts).toEqual([]);
      expect(updates.map((update) => update.id)).toEqual([EXISTING_ID]);
      const update = updates[0] ?? {};
      const sent = JSON.parse(openSentField(update, 'data', dataAad('login', EXISTING_ID))) as {
        password: string;
      };
      expect(sent.password).toBe(DECOMPOSED);
      const history = update.passwordHistory as SentHistoryEntry[] | undefined;
      expect(history).toHaveLength(1);
      expect(openHistoryEntry(history?.[0], EXISTING_ID)).toBe(COMPOSED);
    });

    it('is already up to date, unasked and unsent, when the string is the same', async () => {
      await renderSettings();
      startFirefoxImport(csv(COMPOSED));

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Import' }));
      });
      const summary = await importSummary();
      expect(summary?.title).toBe('Imported 0 items, 1 already up to date (1 rows)');
      expect(screen.queryByText('Confirm import changes')).not.toBeInTheDocument();
      expect(mockImportVaultApi).not.toHaveBeenCalled();
    });
  });

  it('sends a password of three spaces exactly, from the last cell of the pasted text', async () => {
    // Nothing between the text box and the parser may trim the file either.
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    await renderSettings();
    startFirefoxImport('url,username,password\nhttps://door.example,bob,   ', 'skip');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await importSummary();
    await settleImportFlow();

    const { inserts, updates } = lastImportBody().operations;
    expect(updates).toEqual([]);
    expect(inserts).toHaveLength(1);
    const insert = inserts[0] ?? {};
    const rowId = await insertRowId(insert);
    expect(JSON.parse(openSentField(insert, 'data', dataAad('login', rowId)))).toMatchObject({
      username: 'bob',
      password: '   ',
    });
  });

  it('never asks for confirmation when nothing existing would be modified', async () => {
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    await renderSettings();
    // `skip` never updates: the matching row is reported instead.
    startFirefoxImport(FIREFOX_CSV, 'skip');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());
    expect(screen.queryByText('Confirm import changes')).not.toBeInTheDocument();
    const body = lastImportBody();
    expect(body.operations.updates).toEqual([]);
    expect(body.operations.inserts).toHaveLength(1);
    const summary = await importSummary();
    expect(summary?.title).toBe(
      'Imported 1 items, 1 duplicates skipped, 1 duplicate rows in file (3 rows)',
    );
  });

  it('leaves the Export panel open when an import finishes after the user switched to it', async () => {
    // The import's request is held open, so the panel switch lands mid-import.
    let releaseImport!: () => void;
    mockImportVaultApi.mockImplementation(
      (body: { operations: { inserts: Record<string, unknown>[] } }) =>
        new Promise((resolve) => {
          releaseImport = () => {
            resolve(acceptImport({ insertedCount: 1, updatedCount: 0 })(body));
          };
        }),
    );
    await renderSettings();
    startFirefoxImport(FIREFOX_CSV, 'skip');
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalledTimes(1));

    // Switching panels mid-import closes the import panel and opens Export.
    fireEvent.click(screen.getByText('Export Vault'));
    expect(screen.getByText('Important: Export Limitations')).toBeInTheDocument();
    expect(screen.queryByPlaceholderText('Paste exported data here...')).not.toBeInTheDocument();

    await act(async () => {
      releaseImport();
    });
    const summary = await importSummary();
    expect(summary?.title).toMatch(/^Imported 1 items/);

    // The import finishing closed only ITS panel: the one the user opened stays.
    expect(screen.getByText('Important: Export Limitations')).toBeInTheDocument();
    expect(screen.getByText('Export Vault').closest('button')).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    expect(screen.queryByPlaceholderText('Paste exported data here...')).not.toBeInTheDocument();
  });

  /**
   * Whether the vault list was read again AFTER the import's summary was raised:
   * the refresh that makes the imported rows appear. Judged by the global call
   * order of the two mocks, so the reads the import itself made while resolving
   * against the vault never count.
   */
  function vaultReadAfterSummary(): boolean {
    const index = mockToast.mock.calls.findIndex(([arg]) =>
      (arg as { title: string }).title.startsWith('Imported'),
    );
    const raisedAt = mockToast.mock.invocationCallOrder[index] ?? Number.POSITIVE_INFINITY;
    return mockListItemsApi.mock.invocationCallOrder.some((order) => order > raisedAt);
  }

  it('re-reads the vault once an import has inserted rows, so they appear', async () => {
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    await renderSettings();
    startFirefoxImport(['url,username,password', 'https://gitlab.com,newuser,s3cret'].join('\n'));

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    expect((await importSummary())?.title).toBe('Imported 1 items');
    expect(lastImportBody().operations.updates).toEqual([]);
    await waitFor(() => expect(vaultReadAfterSummary()).toBe(true));
  });

  it('re-reads the vault once an import has only updated rows, so the changes appear', async () => {
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 0, updatedCount: 1 }));
    await renderSettings();
    startFirefoxImport(['url,username,password', 'https://github.com,octocat,newer'].join('\n'));

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
    await waitFor(() => screen.getByText('Confirm import changes'));
    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });

    expect((await importSummary())?.title).toBe('Imported 0 items, 1 updated (1 rows)');
    expect(lastImportBody().operations.inserts).toEqual([]);
    await waitFor(() => expect(vaultReadAfterSummary()).toBe(true));
  });

  it('does not re-read the vault when an import changed nothing', async () => {
    await renderSettings();
    // The one row is the item the vault already holds, and `skip` never updates.
    startFirefoxImport(
      ['url,username,password', 'https://github.com,octocat,newer'].join('\n'),
      'skip',
    );

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    expect((await importSummary())?.title).toBe('Imported 0 items, 1 duplicates skipped (1 rows)');
    await settleImportFlow();
    await act(async () => {});
    expect(vaultReadAfterSummary()).toBe(false);
  });

  it('carries a native export’s password history, tags and folder back onto the item', async () => {
    // Re-importing your own H-Vault export must not quietly strip the item down
    // to its ciphertext. `packages/shared/src/schemas/user.ts` states the
    // guarantee — "re-importing a native H-Vault export must not erase the
    // history of an item it restores" — and this is the only test that drives
    // the code which extracts those fields from the file. Every other native
    // fixture in the suite is a bare six-ciphertext-field row, so without this
    // the whole extraction block could be deleted and the suite would stay green.
    const FOLDER_ID = '507f1f77bcf86cd799439013';
    const entry = (encryptedPassword: string, changedAt: string) => ({
      encryptedPassword,
      iv: 'iv',
      tag: 'tag',
      changedAt,
    });
    const nativeRow = {
      itemType: 'login',
      encryptedName: seal('Work GitHub'),
      nameIv: 'iv',
      nameTag: 'tag',
      encryptedData: seal(JSON.stringify({ username: 'octocat', password: 'p', uris: [] })),
      dataIv: 'iv',
      dataTag: 'tag',
      folderId: FOLDER_ID,
      // Two survive; the rest are each rejected by a DIFFERENT arm of the
      // validation chain, so no single arm can be deleted unnoticed.
      tags: ['  Work  ', '', 42, 'x'.repeat(200)],
      passwordHistory: [
        entry(seal('older'), '2026-01-02T03:04:05.000Z'),
        entry(seal('non-iso-but-parseable'), 'Tue, 02 Jan 2026 03:04:05 GMT'),
        { encryptedPassword: seal('no-changedAt'), iv: 'iv', tag: 'tag' },
        entry(seal('bad-date'), 'not-a-date'),
        entry('', '2026-01-02T03:04:05.000Z'),
        'not-an-object',
      ],
    };
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));

    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: [nativeRow] }) },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());
    const insert = lastImportBody().operations.inserts[0] ?? {};
    const history = insert.passwordHistory as SentHistoryEntry[] | undefined;
    // The page's post-import tail settles first, so nothing of it runs
    // outside act() while this test does its own asynchronous work.
    await settleImportFlow();
    const insertId = await insertRowId(insert);

    expect(insert.folderId).toBe(FOLDER_ID);
    // Trimmed, and the empty / non-string / over-long entries dropped.
    expect(insert.tags).toEqual(['Work']);

    // Only the two well-formed entries survive, in file order, each sealed to the
    // NEW row (its history is read as that row's from now on), and the non-ISO
    // timestamp is re-serialized so the wire schema accepts it.
    expect(history).toHaveLength(2);
    expect(openHistoryEntry(history?.[0], insertId)).toBe('older');
    expect(openHistoryEntry(history?.[1], insertId)).toBe('non-iso-but-parseable');
    expect(history?.[1]?.changedAt).toBe('2026-01-02T03:04:05.000Z');

    // And the whole row still satisfies the contract the server enforces.
    expect(importInsertItemSchema.safeParse(insert).success).toBe(true);
  });

  it('re-seals a native row’s fields to the NEW row it is inserted as, never re-sending them', async () => {
    // Premise changed: imports now write format v2, so a native row is no longer
    // re-sealed as v1 (nor a v1 field sent verbatim); every field is sealed to the
    // id the insert's nonce derives.
    // A bound field is sealed to the row it was exported from. An import sends
    // the row as an INSERT under a fresh id, so a field sent verbatim would be
    // stored where it can never open again. Each one is opened against the row's
    // OWN recorded id and sealed again to the new row; a v1 field is opened and
    // sealed again the same way; a field bound to another row is refused like any
    // other field that will not open.
    const ROW_ID = '66c0f1a2b3c4d5e6f7a8b9c0';
    const OTHER_ID = '66c0f1a2b3c4d5e6f7a8b9c1';
    const data = JSON.stringify({ username: 'octocat', password: 'current', uris: [] });
    const boundName = sealBound('Bound GitHub', nameAad(ROW_ID));
    const boundData = sealBound(data, dataAad('login', ROW_ID));
    const boundOlder = sealBound('bound-older', historyAad(ROW_ID));
    const movedHere = sealBound('moved-here', historyAad(OTHER_ID));
    const boundRow = {
      _id: ROW_ID,
      itemType: 'login',
      encryptedName: boundName.encrypted,
      nameIv: 'v2:iv',
      nameTag: boundName.tag,
      encryptedData: boundData.encrypted,
      dataIv: 'v2:iv',
      dataTag: boundData.tag,
      passwordHistory: [
        {
          encryptedPassword: boundOlder.encrypted,
          iv: 'v2:iv',
          tag: boundOlder.tag,
          changedAt: '2026-01-02T03:04:05.000Z',
        },
        {
          encryptedPassword: movedHere.encrypted,
          iv: 'v2:iv',
          tag: movedHere.tag,
          changedAt: '2026-01-03T03:04:05.000Z',
        },
        {
          encryptedPassword: seal('legacy-older'),
          iv: 'iv',
          tag: 'tag',
          changedAt: '2026-01-04T03:04:05.000Z',
        },
      ],
    };
    // Its data triple was bound to ANOTHER row: it must not import at all.
    const movedData = sealBound(data, dataAad('login', OTHER_ID));
    const movedRow = {
      _id: ROW_ID,
      itemType: 'login',
      encryptedName: seal('Moved'),
      nameIv: 'iv',
      nameTag: 'tag',
      encryptedData: movedData.encrypted,
      dataIv: 'v2:iv',
      dataTag: movedData.tag,
    };
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));

    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: [boundRow, movedRow] }) },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());
    const inserts = lastImportBody().operations.inserts;

    expect(inserts).toHaveLength(1);
    const insert = inserts[0] ?? {};
    // The page's post-import tail settles first, so nothing of it runs
    // outside act() while this test does its own asynchronous work.
    await settleImportFlow();
    const insertId = await insertRowId(insert);
    // Not the exported row's id: the insert is a new row.
    expect(insertId).not.toBe(ROW_ID);
    // Sealed to the new row, of exactly the plaintext the vault stored.
    expect(openSentField(insert, 'name', nameAad(insertId))).toBe('Bound GitHub');
    expect(openSentField(insert, 'data', dataAad('login', insertId))).toBe(data);
    // A field still bound to the exported row would fail the new row's binding.
    expect(insert.nameTag).not.toBe(boundName.tag);
    expect(insert.dataTag).not.toBe(boundData.tag);
    // The bound entry and the v1 entry both sealed to the new row, in file order;
    // the foreign one dropped.
    const history = insert.passwordHistory as SentHistoryEntry[] | undefined;
    expect(history?.map((e) => e.changedAt)).toEqual([
      '2026-01-02T03:04:05.000Z',
      '2026-01-04T03:04:05.000Z',
    ]);
    expect(openHistoryEntry(history?.[0], insertId)).toBe('bound-older');
    expect(openHistoryEntry(history?.[1], insertId)).toBe('legacy-older');
    // Nothing is sealed unbound, and nothing of the moved row reaches the wire.
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
    const wire = JSON.stringify(lastImportBody());
    expect(wire).not.toContain(seal('Moved'));
    expect(wire).not.toContain(movedData.tag);
    expect(wire).not.toContain(movedHere.tag);
    expect(importInsertItemSchema.safeParse(insert).success).toBe(true);
  });

  it('keeps at most PASSWORD_HISTORY_MAX entries from a native export', async () => {
    const nativeRow = {
      itemType: 'login',
      encryptedName: seal('Overfull'),
      nameIv: 'iv',
      nameTag: 'tag',
      encryptedData: seal(JSON.stringify({ username: 'u', password: 'p', uris: [] })),
      dataIv: 'iv',
      dataTag: 'tag',
      passwordHistory: Array.from({ length: PASSWORD_HISTORY_MAX + 5 }, (_, i) => ({
        encryptedPassword: seal(`pw-${String(i)}`),
        iv: 'iv',
        tag: 'tag',
        changedAt: '2026-01-02T03:04:05.000Z',
      })),
    };
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));

    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: [nativeRow] }) },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());
    const insert = lastImportBody().operations.inserts[0] as {
      passwordHistory?: unknown[];
    };
    // Truncated to the cap the wire schema enforces, so an over-full export
    // cannot 400 the whole batch it rides in.
    expect(insert.passwordHistory).toHaveLength(PASSWORD_HISTORY_MAX);
    expect(importInsertItemSchema.safeParse(insert).success).toBe(true);
  });

  it('keeps a native history entry exactly at the stored bound and drops one past it', async () => {
    // The bound is what the server stores for one retained password; an entry
    // past it would 400 the whole batch, so extraction drops that ENTRY alone.
    // The kept entry is now opened and sealed again to the new row, so it is a
    // real (stand-in) ciphertext of exactly the bound's length: `seal` of 29,997
    // bytes is `enc:` plus 39,996 base64 characters. Sealing again keeps the
    // length, as AES-GCM does, so the re-sealed entry still sits exactly on it.
    const atBound = 'p'.repeat(((MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH - 4) / 4) * 3);
    expect(seal(atBound)).toHaveLength(MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH);
    const entry = (encryptedPassword: string, changedAt: string) => ({
      encryptedPassword,
      iv: 'iv',
      tag: 'tag',
      changedAt,
    });
    const nativeRow = {
      itemType: 'login',
      encryptedName: seal('Long history'),
      nameIv: 'iv',
      nameTag: 'tag',
      encryptedData: seal(JSON.stringify({ username: 'u', password: 'p', uris: [] })),
      dataIv: 'iv',
      dataTag: 'tag',
      passwordHistory: [
        entry(seal(atBound), '2026-01-02T03:04:05.000Z'),
        entry(`${seal(atBound)}=`, '2026-01-03T03:04:05.000Z'),
      ],
    };
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));

    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: [nativeRow] }) },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalled());
    const insert = lastImportBody().operations.inserts[0] ?? {};
    const history = insert.passwordHistory as SentHistoryEntry[] | undefined;
    expect(history?.map((e) => [e.encryptedPassword.length, e.changedAt])).toEqual([
      [MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH, '2026-01-02T03:04:05.000Z'],
    ]);
    // The page's post-import tail settles first, so nothing of it runs
    // outside act() while this test does its own asynchronous work.
    await settleImportFlow();
    expect(openHistoryEntry(history?.[0], await insertRowId(insert))).toBe(atBound);
    expect(importInsertItemSchema.safeParse(insert).success).toBe(true);
  });

  it('surfaces the parse error for a native file that is not usable JSON', async () => {
    // `handleImport`'s outer catch is the only thing that turns an
    // ImportParseError into a message a user can act on; without it a malformed
    // paste produces a generic failure, or none at all.
    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: '{not json' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Invalid H-Vault export: the file is not valid JSON.',
          type: 'error',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  describe('a CSV past the import limits', () => {
    /** Pastes `csv` as the generic format, whose columns the person maps by hand. */
    async function pasteGenericCsv(csv: string) {
      await renderSettings();
      fireEvent.click(screen.getByText('Import Vault'));
      fireEvent.change(screen.getByDisplayValue('H-Vault (.enc / JSON)'), {
        target: { value: 'csv' },
      });
      pasteCsv(csv);
    }
    function pasteCsv(csv: string) {
      fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
        target: { value: csv },
      });
    }
    const headers = (count: number) =>
      ['name', ...Array.from({ length: count - 1 }, (_, i) => `c${String(i)}`)].join(',');
    /** The selects of the column mapping: the ones offering a "Skip" choice. */
    const mappingSelects = () =>
      [...document.querySelectorAll('select')].filter((select) =>
        [...select.options].some((option) => option.value === 'backupCodes'),
      );

    it.each([
      ['1,001 columns', `${headers(1_001)}\nv\n`, /1,000 columns/],
      ['10,001 rows', `name,username\n${'v,v\n'.repeat(10_001)}`, /10,000 rows/],
      [
        '1,000 columns over 10,000 one-cell rows',
        `${headers(1_000)}\n${'v\n'.repeat(10_000)}`,
        /1,000,000 cells/,
      ],
    ])('says so instead of offering a mapping, for %s', async (_label, csv, limit) => {
      await pasteGenericCsv(csv);

      expect(screen.getByText(limit)).toBeInTheDocument();
      expect(screen.queryByText('Map CSV Columns')).not.toBeInTheDocument();
      expect(mappingSelects()).toHaveLength(0);

      // Pressing Import anyway names the same limit, never the missing mapping.
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Import' }));
      });
      const titles = mockToast.mock.calls.map(([arg]) => (arg as { title: string }).title);
      expect(titles).toHaveLength(1);
      expect(titles[0]).toMatch(limit);
      expect(mockImportVaultApi).not.toHaveBeenCalled();
    });

    it('offers a mapping for each of 1,000 columns', async () => {
      await pasteGenericCsv(`${headers(1_000)}\nv\n`);

      expect(screen.getByText('Map CSV Columns')).toBeInTheDocument();
      expect(mappingSelects()).toHaveLength(1_000);
      expect(screen.queryByText(/the maximum is/)).not.toBeInTheDocument();
    });

    it('drops the mapping of the last file for the message, and the message for the next file', async () => {
      await pasteGenericCsv('name,username\nv,v\n');
      expect(mappingSelects()).toHaveLength(2);

      pasteCsv(`${headers(1_001)}\nv\n`);
      expect(mappingSelects()).toHaveLength(0);
      expect(screen.getByText(/1,000 columns/)).toBeInTheDocument();

      pasteCsv('name,username,password\nv,v,v\n');
      expect(mappingSelects()).toHaveLength(3);
      expect(screen.queryByText(/1,000 columns/)).not.toBeInTheDocument();

      // Clearing the box takes the message with it, as it does the mapping.
      pasteCsv(`${headers(1_001)}\nv\n`);
      pasteCsv('');
      expect(screen.queryByText(/1,000 columns/)).not.toBeInTheDocument();
    });

    it('previews no more cells of a row than the header has columns', async () => {
      await pasteGenericCsv(`name,username\n${'v,'.repeat(5_000)}v\n`);

      const table = screen.getByText('Preview (1 of 1 rows)').parentElement?.querySelector('table');
      expect(table?.querySelectorAll('tbody td')).toHaveLength(2);
    });
  });

  it('surfaces the parse error for a native file with no items array', async () => {
    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: 3 }) },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Invalid H-Vault export: expected an object with an "items" array.',
          type: 'error',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('reports what committed when a later batch fails, and says a re-run is safe', async () => {
    // A whole-vault import is split into several requests. If one fails, the
    // earlier ones are already committed: the user must be told what landed
    // rather than left with a bare error, and re-running must be safe (it
    // re-resolves against the now-updated vault).
    //
    // Two batches are forced by SIZE, the way a real migration hits the limit:
    // a native row is sealed again at the size it was stored at (~100 KB each
    // here), so a dozen large rows exceed the per-request byte budget without
    // needing thousands of items.
    const bigRows = Array.from({ length: 12 }, (_, i) => ({
      itemType: 'login',
      encryptedData: seal(`${'ABCDEF'.repeat(12_500)}${String(i)}`),
      dataIv: 'iv',
      dataTag: 'tag',
      encryptedName: seal(`Item ${String(i)}`),
      nameIv: 'iv',
      nameTag: 'tag',
    }));
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi
      .mockImplementationOnce(acceptImport({ insertedCount: 9, updatedCount: 0 }))
      .mockRejectedValueOnce(new Error('server said no'));

    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: bigRows }) },
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalledTimes(2));
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: expect.stringContaining('Imported 9 and updated 0 items, then stopped') as string,
        description: 'Nothing else was changed. Running the import again is safe.',
        type: 'error',
      }),
    );
    // The committed rows are pulled back in so they appear in the vault.
    await waitFor(() => expect(mockListItemsApi.mock.calls.length).toBeGreaterThan(1));
    // The panel stays open so the user can retry without re-pasting.
    expect(screen.getByPlaceholderText('Paste exported data here...')).toBeInTheDocument();
  });

  it('does not call a re-run safe after a partial "keep both" import', async () => {
    // `keep_both` never matches anything, so a re-run re-inserts whatever the
    // failed run already committed. Advising "running the import again is safe"
    // there would talk the user into duplicating every landed row.
    const bigRows = Array.from({ length: 12 }, (_, i) => ({
      itemType: 'login',
      encryptedData: seal(`${'ABCDEF'.repeat(12_500)}${String(i)}`),
      dataIv: 'iv',
      dataTag: 'tag',
      encryptedName: seal(`Item ${String(i)}`),
      nameIv: 'iv',
      nameTag: 'tag',
    }));
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi
      .mockImplementationOnce(acceptImport({ insertedCount: 9, updatedCount: 0 }))
      .mockRejectedValueOnce(new Error('server said no'));

    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByDisplayValue('Skip duplicates'), {
      target: { value: 'keep_both' },
    });
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items: bigRows }) },
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalledTimes(2));
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        description: expect.stringContaining('re-run with "skip"') as string,
        type: 'error',
      }),
    );
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({
        description: 'Nothing else was changed. Running the import again is safe.',
      }),
    );
  });

  it('refuses to import while the vault is locked', async () => {
    await renderSettings();
    useAuthStore.setState({ vaultKey: null } as never);
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    expect(mockToast).toHaveBeenCalledWith({
      title: 'Unlock your vault before importing',
      type: 'error',
    });
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('aborts rather than resolving against a vault it could not load', async () => {
    mockListItemsApi.mockRejectedValue(new Error('network down'));
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Could not load your vault to check for duplicates. Nothing was imported.',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('aborts when a lock empties the vault while the item list is still loading', async () => {
    // `clearStore()` empties `items` and bumps the fetch generation; the awaited
    // fetch then RESOLVES rather than rejecting. Resolving the import against
    // that empty list would classify the whole file as new and duplicate the
    // vault, so the flow must notice and refuse.
    mockListItemsApi.mockImplementation(
      () =>
        new Promise((resolve) => {
          setTimeout(() => {
            useVaultStore.getState().clearStore();
            resolve(itemsPage([]));
          }, 0);
        }),
    );
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Your vault was locked or reloaded while the import was preparing.',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('aborts when the vault key is dropped while the item list is loading', async () => {
    // The belt to the generation check's braces: a key that changed under us
    // means the list we just read is not this vault's.
    mockListItemsApi.mockImplementation(
      () =>
        new Promise((resolve) => {
          setTimeout(() => {
            useAuthStore.setState({ vaultKey: null } as never);
            resolve(itemsPage([]));
          }, 0);
        }),
    );
    await renderSettings();
    startFirefoxImport();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Your vault was locked or reloaded while the import was preparing.',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('refuses to resolve against the offline cache', async () => {
    // Offline, `fetchItems` falls back to IndexedDB, which is cleared on lock and
    // may be empty or stale — not a vault to decide duplicates against.
    const onLine = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
    try {
      await renderSettings();
      startFirefoxImport();

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Import' }));
      });

      await waitFor(() =>
        expect(mockToast).toHaveBeenCalledWith(
          expect.objectContaining({
            title: 'You appear to be offline, so your vault list could not be verified.',
          }),
        ),
      );
      expect(mockImportVaultApi).not.toHaveBeenCalled();
    } finally {
      onLine.mockRestore();
    }
  });

  // -------------------------------------------------------------------------
  // The custom-field limit (CUSTOM_FIELDS_LIMIT): read fresh, applied before
  // matching, disclosed BEFORE anything is sent and reported after.
  // -------------------------------------------------------------------------

  /** A Bitwarden JSON login carrying `textCount` text fields, then two hidden ones. */
  function bitwardenLoginWithFields(textCount: number, name = 'Many fields') {
    const fields = [
      ...Array.from({ length: textCount }, (_, i) => ({
        name: `Text ${String(i + 1)}`,
        value: `text value ${String(i + 1)}`,
        type: 0,
      })),
      { name: 'Hidden A', value: 'HIDDEN-SENTINEL-ALPHA', type: 1 },
      { name: 'Hidden B', value: 'HIDDEN-SENTINEL-BRAVO', type: 1 },
    ];
    return JSON.stringify({
      items: [
        {
          type: 1,
          name,
          login: { username: 'many', password: 'many-pass', uris: [] },
          fields,
        },
      ],
    });
  }

  function startBitwardenImport(json: string, strategy = 'skip') {
    fireEvent.click(screen.getByText('Import Vault'));
    // Found by its options rather than its current label: a second import in the
    // same test opens the panel with the format the first one chose.
    const format = screen
      .getAllByRole('combobox')
      .find((select) => select.querySelector('option[value="bitwarden"]') !== null)!;
    fireEvent.change(format, { target: { value: 'bitwarden' } });
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: json },
    });
    const conflict = screen
      .getAllByRole('combobox')
      .find((select) => select.querySelector('option[value="overwrite"]') !== null)!;
    fireEvent.change(conflict, { target: { value: strategy } });
  }

  async function clickImport() {
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
  }

  /**
   * The list of cut fields, or the report, once the import has got as far as showing it.
   *
   * Two things have to happen first: the import reaches its question or its end, and the
   * list, a lazily loaded chunk, is fetched and shown. They are waited for one after the
   * other, so that a slow machine is not asked to do both in the time meant for a label.
   * The limit is the shared hang guard, not an expectation about speed.
   */
  async function importRegion(name: string) {
    await settleImportFlow();
    return screen.findByRole('region', { name }, { timeout: WORK_END_LIMIT_MS });
  }

  it('stops before anything is read or sent when the limit cannot be read', async () => {
    mockReadCustomFieldsLimitFresh.mockResolvedValue(null);
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    await renderSettings();
    startBitwardenImport(bitwardenLoginWithFields(1));

    await clickImport();

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Could not read this server's custom-field limit. Nothing was imported.",
          type: 'error',
        }),
      ),
    );
    expect(mockListItemsApi).not.toHaveBeenCalled();
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('imports nothing when the vault locks while the limit is being read', async () => {
    mockReadCustomFieldsLimitFresh.mockImplementation(async () => {
      useAuthStore.setState({ vaultKey: null } as never);
      return 30;
    });
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    await renderSettings();
    startBitwardenImport(bitwardenLoginWithFields(1));

    await clickImport();

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          // A locked vault cannot be read, so the duplicate check stops the import.
          title: 'Could not load your vault to check for duplicates. Nothing was imported.',
          type: 'error',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('reads nothing from the vault until the limit code has loaded, so a lock then imports nothing', async () => {
    // The vault already holds the entry the file holds. Had the vault been read
    // BEFORE this wait, a lock during it would have emptied the list the import
    // resolves against, and the file's entry would have been added a second time.
    let releaseLoad!: () => void;
    const loadHeld = new Promise<void>((resolve) => {
      releaseLoad = resolve;
    });
    mockLoadCustomFieldsLimit.mockImplementation(async () => {
      await loadHeld;
      return import('../src/services/import/customFieldsLimit');
    });
    mockListItemsApi.mockResolvedValue(itemsPage([existingGithubItem()]));
    await renderSettings();
    startFirefoxImport();

    await clickImport();
    await waitFor(() => expect(mockLoadCustomFieldsLimit).toHaveBeenCalledTimes(1));
    expect(mockListItemsApi).not.toHaveBeenCalled();

    // The vault locks while the code is still loading.
    act(() => {
      useVaultStore.getState().clearStore();
      useAuthStore.setState({ vaultKey: null } as never);
    });
    await act(async () => {
      releaseLoad();
      await loadHeld;
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({
          // A locked vault cannot be read, so the duplicate check stops the import.
          title: 'Could not load your vault to check for duplicates. Nothing was imported.',
          type: 'error',
        }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('shows what the limit will cut BEFORE sending, then imports it cut and reports it', async () => {
    mockReadCustomFieldsLimitFresh.mockResolvedValue(3);
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    await renderSettings();
    startBitwardenImport(bitwardenLoginWithFields(4));

    await clickImport();

    // The cut-only layout: nothing about overwrites, everything about the cut.
    await waitFor(() => expect(screen.getByText('Confirm import changes')).toBeInTheDocument());
    expect(mockImportVaultApi).not.toHaveBeenCalled();
    expect(
      screen.getByText(
        'This import will move some custom fields into notes, or leave them out, before anything is saved.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/name is replaced/)).not.toBeInTheDocument();
    // The list arrives with its own small chunk, fetched when an import runs.
    const region = await importRegion('Custom fields this import will move or leave out');
    expect(region).toHaveTextContent(
      'In 1 entry, some custom fields are moved or left out. The limit is 3 custom fields per entry.',
    );
    expect(region).toHaveTextContent('moved to its notes: Text 4');
    expect(region).toHaveTextContent('hidden, not imported: Hidden A, Hidden B');
    // Names only: no hidden value is ever put in the confirmation.
    expect(screen.getByRole('dialog').textContent).not.toContain('HIDDEN-SENTINEL');

    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });
    await waitFor(() => expect(mockImportVaultApi).toHaveBeenCalledTimes(1));

    // On the wire: three fields kept, the fourth moved into the notes as text,
    // and neither hidden value anywhere. The page's post-import tail settles
    // first, as in every other case here, so none of it lands outside act()
    // while this test decodes with the real Web Crypto: without it, about one
    // run of this file in four failed on the completion's state updates.
    const insert = lastImportBody().operations.inserts[0]!;
    await settleImportFlow();
    const insertId = await insertRowId(insert);
    const data = JSON.parse(openSentField(insert, 'data', dataAad('login', insertId))) as {
      customFields: { name: string }[];
      notes: string;
    };
    expect(data.customFields.map((field) => field.name)).toEqual(['Text 1', 'Text 2', 'Text 3']);
    expect(data.notes).toContain('Text 4: text value 4');
    expect(JSON.stringify(data)).not.toContain('HIDDEN-SENTINEL');

    // After: a warning that stays, and the report on the page.
    const summary = await importSummary();
    expect(summary).toMatchObject({ type: 'warning', duration: 15_000 });
    const report = await importRegion('Import report');
    expect(report).toHaveTextContent('hidden, not imported: Hidden A, Hidden B');
    expect(report.textContent).not.toContain('HIDDEN-SENTINEL');

    // Closing it removes it.
    fireEvent.click(within(report).getByRole('button', { name: 'Close import report' }));
    expect(screen.queryByRole('region', { name: 'Import report' })).not.toBeInTheDocument();
  });

  it('sends nothing when a cut-only import is cancelled', async () => {
    mockReadCustomFieldsLimitFresh.mockResolvedValue(3);
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    await renderSettings();
    startBitwardenImport(bitwardenLoginWithFields(4));

    await clickImport();
    await waitFor(() => expect(screen.getByText('Confirm import changes')).toBeInTheDocument());
    await act(async () => {
      fireEvent.click(screen.getByText('Cancel Import'));
    });

    await waitFor(() =>
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Import cancelled. Nothing was changed.' }),
      ),
    );
    expect(mockImportVaultApi).not.toHaveBeenCalled();
    expect(screen.queryByRole('region', { name: 'Import report' })).not.toBeInTheDocument();
  });

  it('asks for no confirmation and leaves no report when the limit cuts nothing', async () => {
    mockReadCustomFieldsLimitFresh.mockResolvedValue(30);
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    await renderSettings();
    startBitwardenImport(bitwardenLoginWithFields(2));

    await clickImport();

    const summary = await importSummary();
    expect(summary).toMatchObject({ type: 'success' });
    expect(screen.queryByText('Confirm import changes')).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Import report' })).not.toBeInTheDocument();
  });

  it('clears a previous report the moment the next import starts', async () => {
    mockReadCustomFieldsLimitFresh.mockResolvedValue(3);
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 1, updatedCount: 0 }));
    await renderSettings();
    startBitwardenImport(bitwardenLoginWithFields(4));
    await clickImport();
    await waitFor(() => expect(screen.getByText('Confirm import changes')).toBeInTheDocument());
    await act(async () => {
      fireEvent.click(screen.getByText('Apply Changes'));
    });
    await importRegion('Import report');

    // A second import that cannot even start (the limit cannot be read) still
    // takes the old report down first.
    mockReadCustomFieldsLimitFresh.mockResolvedValue(null);
    startBitwardenImport(bitwardenLoginWithFields(1, 'Another'));
    await clickImport();

    await waitFor(() =>
      expect(screen.queryByRole('region', { name: 'Import report' })).not.toBeInTheDocument(),
    );
  });

  /** Two GitHub logins that differ only in a hidden field the limit of 1 cuts. */
  function twinsDifferingInACutHiddenField() {
    const twin = (secret: string) => ({
      type: 1,
      name: 'Work GitHub',
      login: { username: 'octocat', password: OLD_PASSWORD, uris: [{ uri: 'https://github.com' }] },
      fields: [
        { name: 'One', value: '1', type: 0 },
        { name: 'Recovery', value: secret, type: 1 },
      ],
    });
    return JSON.stringify({
      items: [twin('HIDDEN-SENTINEL-ALPHA'), twin('HIDDEN-SENTINEL-BRAVO')],
    });
  }

  it('names a row the cut folded into another when that other row is imported', async () => {
    mockReadCustomFieldsLimitFresh.mockResolvedValue(1);
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    await renderSettings();
    startBitwardenImport(twinsDifferingInACutHiddenField());

    await clickImport();

    const region = await importRegion('Custom fields this import will move or leave out');
    expect(region).toHaveTextContent(
      'Work GitHub became identical to Work GitHub once its extra fields were cut, so it is imported once',
    );
    expect(screen.getByRole('dialog').textContent).not.toContain('HIDDEN-SENTINEL');
    expect(mockImportVaultApi).not.toHaveBeenCalled();
  });

  it('asks nothing about a fold when the row it folded into is skipped, since nothing is written', async () => {
    // The vault already holds this login: under `skip` the kept twin is skipped,
    // so neither twin is imported and there is nothing to confirm.
    mockReadCustomFieldsLimitFresh.mockResolvedValue(1);
    mockListItemsApi.mockResolvedValue(itemsPage([existingGithubItem()]));
    await renderSettings();
    startBitwardenImport(twinsDifferingInACutHiddenField(), 'skip');

    await clickImport();

    await waitFor(() => expect(mockToast).toHaveBeenCalled());
    expect(screen.queryByText('Confirm import changes')).not.toBeInTheDocument();
    expect(mockImportVaultApi).not.toHaveBeenCalled();
    expect(screen.queryByRole('region', { name: 'Import report' })).not.toBeInTheDocument();
  });

  it('lists the cut beside the overwrite when an import does both', async () => {
    mockReadCustomFieldsLimitFresh.mockResolvedValue(1);
    mockListItemsApi.mockResolvedValue(itemsPage([existingGithubItem()]));
    mockImportVaultApi.mockImplementation(acceptImport({ insertedCount: 0, updatedCount: 1 }));
    await renderSettings();
    startBitwardenImport(
      JSON.stringify({
        items: [
          {
            type: 1,
            name: 'Work GitHub',
            login: {
              username: 'octocat',
              password: 'brand-new-secret',
              uris: [{ uri: 'https://github.com' }],
            },
            fields: [
              { name: 'One', value: '1', type: 0 },
              { name: 'Two', value: '2', type: 0 },
            ],
          },
        ],
      }),
      'overwrite',
    );

    await clickImport();

    await waitFor(() => expect(screen.getByText('Confirm import changes')).toBeInTheDocument());
    expect(screen.getByText(/will modify 1 existing item\b/)).toBeInTheDocument();
    expect(screen.getByText(/name is replaced/)).toBeInTheDocument();
    expect(
      await importRegion('Custom fields this import will move or leave out'),
    ).toHaveTextContent('moved to its notes: Two');
  });
});

/**
 * An import is sent only by the session that prepared it.
 *
 * Sealing a large file takes a while and is sent in several requests, and each carries
 * whatever session the store holds when it leaves. So who the import belongs to is
 * checked before every one of them. The crypto and the requests are stood in for; the
 * auth, vault and documents stores, the sign-out among them, are the real ones.
 */
describe('an import whose session changes while it runs', () => {
  const CANCELLED = { title: 'Import cancelled. Nothing was changed.', type: 'info' };
  /** What a session that is over is told about the rows it did add. */
  const endedReport = (inserted: number) => ({
    title: `Your session ended during the import. It added ${String(inserted)} and updated 0 items.`,
    type: 'info',
    duration: 15_000,
  });

  beforeEach(() => {
    vi.clearAllMocks();
    mockReadCustomFieldsLimitFresh.mockResolvedValue(30);
    mockLoadCustomFieldsLimit.mockImplementation(
      () => import('../src/services/import/customFieldsLimit'),
    );
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          email: 'test@example.com',
          emailVerified: true,
          twoFactorEnabled: false,
          settings: {
            autoLockTimeout: 15,
            clipboardClearTimeout: 30,
            theme: 'system',
            backup: { enabled: false, scheduleHour: 3, backupEmails: [], isConfigured: false },
          },
        },
      },
    });
    mockListItemsApi.mockResolvedValue(itemsPage([]));
    vi.mocked(logoutApi).mockResolvedValue({ data: { success: true } } as never);
    useUIStore.getState().setStaleVaultKeyVersion(null);
    useAuthStore.setState({
      accessToken: accessTokenFor(USER_ID),
      user: { userId: USER_ID, email: 'test@example.com' },
      isAuthenticated: true,
      isLocked: false,
      vaultKey: { name: 'vault-key' } as unknown as CryptoKey,
      vaultKeyVersion: 0,
      mek: null,
      encryptedVaultKeyData: null,
    } as never);
    useVaultStore.setState({ items: [] });
  });

  afterEach(settleImportFlow);

  /**
   * Native rows of about 100 KB each: twelve of them exceed one request's byte budget
   * and travel in two, and one travels alone. All are new, so nothing asks to confirm.
   */
  async function startNativeImport(rows: number, strategy = 'skip'): Promise<void> {
    const items = Array.from({ length: rows }, (_, i) => ({
      itemType: 'login',
      encryptedData: seal(`${'ABCDEF'.repeat(12_500)}${String(i)}`),
      dataIv: 'iv',
      dataTag: 'tag',
      encryptedName: seal(`Item ${String(i)}`),
      nameIv: 'iv',
      nameTag: 'tag',
    }));
    await renderSettings();
    fireEvent.click(screen.getByText('Import Vault'));
    fireEvent.change(screen.getByDisplayValue('Skip duplicates'), { target: { value: strategy } });
    fireEvent.change(screen.getByPlaceholderText('Paste exported data here...'), {
      target: { value: JSON.stringify({ items }) },
    });
    mockToast.mockClear();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    });
  }

  /** Hold the first field the import seals; the list has been read once by then. */
  function holdSealing(): { reached: () => Promise<void>; release: () => Promise<void> } {
    const reached: Held<void> = held();
    const gate: Held<void> = held();
    vi.mocked(cryptoService.encryptDataWithAad).mockImplementationOnce(async (plain, _key, aad) => {
      reached.resolve();
      await gate.promise;
      return { ...sealBound(plain, new TextDecoder().decode(aad)), iv: 'iv' };
    });
    return {
      reached: () => act(() => reached.promise),
      release: () => act(async () => gate.resolve()),
    };
  }

  /** Answer every request with what it asked for, holding request `nth` until released. */
  function holdAnswer(nth: number): { reached: () => Promise<void>; release: () => Promise<void> } {
    const reached: Held<void> = held();
    const gate: Held<void> = held();
    let requests = 0;
    mockImportVaultApi.mockImplementation(async (body: ReturnType<typeof lastImportBody>) => {
      requests += 1;
      if (requests === nth) {
        reached.resolve();
        await gate.promise;
      }
      const { inserts } = body.operations;
      return acceptImport({ insertedCount: inserts.length, updatedCount: 0 })(body);
    });
    return {
      reached: () => act(() => reached.promise),
      release: () => act(async () => gate.resolve()),
    };
  }

  const sentInserts = (request: number): number =>
    (mockImportVaultApi.mock.calls[request]?.[0] as ReturnType<typeof lastImportBody>).operations
      .inserts.length;

  /**
   * Waits for the released import to END, then lets anything it should not have left
   * behind show itself. The end is waited for and never counted in turns: each row it
   * sent costs a real WebCrypto digest, which takes as long as the machine needs.
   */
  const settled = async () => {
    if (screen.queryByText('Settings') === null) {
      // A page that was left has no label to watch, but in a session that goes on its
      // import ends by saying what became of it.
      await waitFor(() => expect(mockToast).toHaveBeenCalled(), { timeout: WORK_END_LIMIT_MS });
    } else {
      await settleImportFlow();
    }
    await act(async () => {
      for (let turn = 0; turn < 20; turn++) await new Promise((r) => setTimeout(r, 0));
    });
  };

  const lock = () =>
    act(async () => {
      await useAuthStore.getState().lock();
    });
  const replaceKey = () => act(async () => useAuthStore.setState({ vaultKey: OTHER_VAULT_KEY }));
  const leaveSettings = async () => cleanup();

  it.each([
    ['another account signed in', switchAccount],
    ['the vault locked', lock],
    [
      'only the documents store has been cleared, as while a sign-out waits for its answer',
      () => act(async () => useDocumentsStore.getState().clearStore()),
    ],
    [
      'only the user is a different one',
      () =>
        act(async () =>
          useAuthStore.setState({ user: { userId: 'u2', email: 'other@example.com' } }),
        ),
    ],
  ])('sends nothing and says nothing when %s while it was being sealed', async (_what, change) => {
    holdAnswer(0);
    const sealing = holdSealing();
    await startNativeImport(1);
    await sealing.reached();
    const listReads = mockListItemsApi.mock.calls.length;

    await change();
    await sealing.release();
    await settled();

    expect(mockImportVaultApi).not.toHaveBeenCalled();
    expect(mockToast).not.toHaveBeenCalled();
    // The session on screen now is left alone: nothing read for it, nothing put in it.
    expect(mockListItemsApi).toHaveBeenCalledTimes(listReads);
    expect(useVaultStore.getState().items).toEqual([]);
  });

  it('sends nothing while a sign-out is still waiting for the server', async () => {
    holdAnswer(0);
    const signOut: Held<unknown> = held();
    vi.mocked(logoutApi).mockReturnValueOnce(signOut.promise as never);
    const sealing = holdSealing();
    await startNativeImport(1);
    await sealing.reached();

    const loggedOut = useAuthStore.getState().logout();
    try {
      // The key and the user are still here; only the documents store says it is ending.
      expect(useAuthStore.getState().vaultKey).not.toBeNull();
      await sealing.release();
      await settled();
      expect(mockImportVaultApi).not.toHaveBeenCalled();
    } finally {
      await act(async () => {
        signOut.resolve({ data: { success: true } });
        await loggedOut;
      });
    }
    expect(mockToast).not.toHaveBeenCalled();
  });

  it.each([
    ['this tab replaced the vault key', replaceKey],
    ['Settings was left', leaveSettings],
  ])(
    'sends nothing and says it was cancelled when %s while it was being sealed',
    async (_w, go) => {
      holdAnswer(0);
      const sealing = holdSealing();
      await startNativeImport(1);
      await sealing.reached();

      await go();
      await sealing.release();
      await settled();

      expect(mockImportVaultApi).not.toHaveBeenCalled();
      expect(mockToast.mock.calls).toEqual([[CANCELLED]]);
    },
  );

  it('says nothing when sealing fails after the session ended', async () => {
    holdAnswer(0);
    const gate: Held<void> = held();
    mockListItemsApi.mockResolvedValue(itemsPage([existingGithubItem()]));
    await renderSettings();
    startFirefoxImport();
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Import' })));
    await waitFor(() => screen.getByText('Confirm import changes'));
    // An overwrite seals the previous password outside the per-row failure count.
    const reached: Held<void> = held();
    vi.mocked(cryptoService.encryptDataWithAad).mockImplementation(async () => {
      reached.resolve();
      await gate.promise;
      throw new Error('the key is gone');
    });
    try {
      mockToast.mockClear();
      await act(async () => fireEvent.click(screen.getByText('Apply Changes')));
      await act(() => reached.promise);
      await lock();
      await act(async () => gate.resolve());
      await settled();
    } finally {
      vi.mocked(cryptoService.encryptDataWithAad).mockImplementation((plain, _key, aad) =>
        Promise.resolve({ ...sealBound(plain, new TextDecoder().decode(aad)), iv: 'iv' }),
      );
    }
    expect(mockImportVaultApi).not.toHaveBeenCalled();
    expect(mockToast).not.toHaveBeenCalled();
  });

  it.each([
    ['skip', 'It did not finish. Import the same file again to finish it.'],
    [
      'keep_both',
      'It did not finish. Importing the same file again with "keep both" would add those items a second time; use "skip" to add only what is left.',
    ],
  ])(
    'sends no second request after a lock, and reports only what was added (%s)',
    async (strategy, description) => {
      const answer = holdAnswer(1);
      await startNativeImport(12, strategy);
      await answer.reached();
      const listReads = mockListItemsApi.mock.calls.length;

      await lock();
      await answer.release();
      await settled();

      expect(mockImportVaultApi).toHaveBeenCalledTimes(1);
      const added = sentInserts(0);
      expect(added).toBeGreaterThan(0);
      expect(added).toBeLessThan(12);
      expect(mockToast.mock.calls).toEqual([[{ ...endedReport(added), description }]]);
      expect(mockListItemsApi).toHaveBeenCalledTimes(listReads);
    },
  );

  it('tells the person who signed out what was added, on the signed-out page', async () => {
    const answer = holdAnswer(1);
    await startNativeImport(12);
    await answer.reached();

    await act(async () => useAuthStore.getState().logout());
    expect(useAuthStore.getState().user).toBeNull();
    await answer.release();
    await settled();

    expect(mockImportVaultApi).toHaveBeenCalledTimes(1);
    expect(mockToast.mock.calls).toEqual([[expect.objectContaining(endedReport(sentInserts(0)))]]);
  });

  it.each([
    ['another one signed in', switchAccount],
    [
      'another one is at its second-factor step, where the user has no id yet',
      async () => {
        await switchAccount();
        await act(async () =>
          useAuthStore.setState({ user: { userId: '', email: 'other@example.com' } }),
        );
      },
    ],
  ])('sends no second request, and tells the next account nothing, once %s', async (_w, next) => {
    const answer = holdAnswer(1);
    await startNativeImport(12);
    await answer.reached();
    const listReads = mockListItemsApi.mock.calls.length;

    await next();
    await answer.release();
    await settled();

    expect(mockImportVaultApi).toHaveBeenCalledTimes(1);
    expect(mockToast).not.toHaveBeenCalled();
    expect(mockListItemsApi).toHaveBeenCalledTimes(listReads);
    expect(useVaultStore.getState().items).toEqual([]);
  });

  it('does not call an import unfinished when the lock came before its last answer', async () => {
    const answer = holdAnswer(1);
    await startNativeImport(1);
    await answer.reached();
    const listReads = mockListItemsApi.mock.calls.length;

    await lock();
    await answer.release();
    await settled();

    // Counts only: no success claim for a session that is over, and no advice to rerun.
    expect(mockToast.mock.calls).toEqual([[endedReport(1)]]);
    expect(mockListItemsApi).toHaveBeenCalledTimes(listReads);
  });

  it('raises neither an error nor the replaced-key banner for a refusal that arrives after the session ended', async () => {
    const reached: Held<void> = held();
    const answer: Held<unknown> = held();
    mockImportVaultApi.mockImplementation(() => {
      reached.resolve();
      return answer.promise;
    });
    await startNativeImport(1);
    await act(() => reached.promise);

    await switchAccount();
    await act(async () =>
      answer.reject(
        new AxiosError('stale key', 'ERR_BAD_REQUEST', undefined, undefined, {
          status: 409,
          statusText: 'Conflict',
          headers: {},
          config: { headers: new AxiosHeaders() },
          data: { success: false, message: 'stale key', data: { vaultKeyVersion: 7 } },
        }),
      ),
    );
    await settled();

    expect(mockToast).not.toHaveBeenCalled();
    expect(useUIStore.getState().staleVaultKeyVersion).toBeNull();
  });

  it.each([
    ['You left Settings.', leaveSettings],
    ['Your vault key was replaced.', replaceKey],
  ])(
    'stops between requests in the same session, says why, and lists what was added: %s',
    async (reason, go) => {
      const answer = holdAnswer(1);
      await startNativeImport(12);
      await answer.reached();
      const listReads = mockListItemsApi.mock.calls.length;

      await go();
      await answer.release();
      await settled();

      expect(mockImportVaultApi).toHaveBeenCalledTimes(1);
      expect(mockToast.mock.calls).toEqual([
        [
          {
            title: `Imported ${String(sentInserts(0))} and updated 0 items, then stopped: ${reason}`,
            description: 'Nothing else was changed. Running the import again is safe.',
            type: 'warning',
          },
        ],
      ]);
      // The added rows are read back into the list of the session that is still open.
      expect(mockListItemsApi.mock.calls.length).toBeGreaterThan(listReads);
    },
  );

  it('reports a finished import as finished when Settings was left before its last answer', async () => {
    const answer = holdAnswer(1);
    await startNativeImport(1);
    await answer.reached();
    const listReads = mockListItemsApi.mock.calls.length;

    await leaveSettings();
    await answer.release();
    await settled();

    expect(mockToast.mock.calls).toEqual([[{ title: 'Imported 1 items', type: 'success' }]]);
    expect(mockListItemsApi.mock.calls.length).toBeGreaterThan(listReads);
  });

  it('sends every request as always when only the access token was refreshed meanwhile', async () => {
    const answer = holdAnswer(1);
    await startNativeImport(12);
    await answer.reached();

    await act(async () => useAuthStore.getState().setAccessToken(accessTokenFor(USER_ID, 2)));
    await answer.release();
    await settled();

    expect(mockImportVaultApi).toHaveBeenCalledTimes(2);
    expect(sentInserts(0) + sentInserts(1)).toBe(12);
    expect(mockToast.mock.calls).toEqual([[{ title: 'Imported 12 items', type: 'success' }]]);
  });

  it('still refuses a batch the server stored under other ids than it was sealed to', async () => {
    mockImportVaultApi.mockResolvedValue({
      data: {
        success: true,
        data: { insertedCount: 1, updatedCount: 0, insertedIds: [EXISTING_ID] },
      },
    });
    await startNativeImport(1);
    await settled();

    expect(mockToast).toHaveBeenCalledTimes(1);
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: expect.stringContaining('under unexpected ids') as string,
        type: 'error',
      }),
    );
  });
});
