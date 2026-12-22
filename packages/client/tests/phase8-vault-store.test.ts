/**
 * Phase 8 tests: Client-side improvements
 *
 * 8.1 - Decryption error recovery (reportDecryptionFailures helper,
 *       lastDecryptionError diagnostic field, event emission for all fetch
 *       methods)
 * 8.2 - Pre-flight encrypted field size validation
 *       (EncryptedFieldTooLargeError on createItem/updateItem)
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

// ---------------------------------------------------------------------------
// Polyfill matchMedia (stores reference it at module load)
// ---------------------------------------------------------------------------

vi.hoisted(() => {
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
});

// ---------------------------------------------------------------------------
// Mocks (must come before importing the stores)
// ---------------------------------------------------------------------------

// The superseded-key check a decryption failure starts. Its own behaviour is
// `held-vault-key-check.test.ts`; here only that the stores START it, with the key
// that failed, and never when nothing failed.
const mockCheckHeldVaultKey = vi.fn();
vi.mock('../src/stores/heldVaultKey', () => ({
  checkHeldVaultKey: (...args: unknown[]) => mockCheckHeldVaultKey(...args) as unknown,
  resetHeldVaultKeyChecks: vi.fn(),
}));

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: () => false,
}));

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    deriveKeys: vi.fn(),
    getAuthHash: vi.fn().mockReturnValue('mock-auth-hash'),
    generateVaultKey: vi.fn(),
    encryptVaultKey: vi.fn(),
    decryptVaultKey: vi.fn(),
    encryptData: vi.fn(),
    encryptDataWithAad: vi.fn(),
    decryptData: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/api/vaultApi', () => ({
  listItemsApi: vi.fn(),
  getItemApi: vi.fn(),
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
  },
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
}));

vi.mock('../src/lib/logger', () => ({
  logger: {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
  },
}));

// ---------------------------------------------------------------------------
// Imports (after mocks)
// ---------------------------------------------------------------------------

import { useAuthStore } from '../src/stores/authStore';
import {
  useVaultStore,
  reportDecryptionFailures,
  decryptExportResponse,
  EncryptedFieldTooLargeError,
  DECRYPTION_FAILURE_THRESHOLD,
  DECRYPTION_CONCURRENCY,
  mapWithConcurrency,
} from '../src/stores/vaultStore';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { logger } from '../src/lib/logger';
import { isUndecodableData } from '../src/lib/vaultData';
import { offlineCache } from '../src/services/offlineCache';
import {
  listItemsApi,
  listTrashApi,
  listFoldersApi,
  getItemApi,
  createItemApi,
  updateItemApi,
  deleteItemApi,
  permanentDeleteApi,
  emptyTrashApi,
  restoreItemApi,
  deleteFolderApi,
} from '../src/services/api/vaultApi';
import { MAX_ENCRYPTED_NAME_LENGTH, MAX_ENCRYPTED_DATA_LENGTH, deriveRowId } from '@hvault/shared';
import type { ItemType } from '@hvault/shared';
import type { DecryptedVaultItem } from '../src/stores/vaultStore';

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const mockVaultKey = {} as CryptoKey;

/**
 * Row and account ids are ObjectIds in production, and a v2 field is bound to
 * its row id (a create derives that id from the session's user id), so every id
 * that reaches a binding here is a realistic lower-case ObjectId.
 */
const USER_ID = '64b7f0c2a1d3e4f5a6b7c8d9';
const ITEM_ID = '65a1b2c3d4e5f60718293a4b';

function setupUnlockedVault(): void {
  useAuthStore.setState({
    vaultKey: mockVaultKey,
    user: { userId: USER_ID, email: 'user@example.com' },
  });
}

/**
 * The additional data one `encryptDataWithAad` call sealed with, as text.
 *
 * Checked by its tag, not `instanceof`: `TextEncoder` under jsdom returns a
 * Uint8Array from Node's realm, which fails `instanceof` against jsdom's.
 */
function aadText(call: readonly unknown[] | undefined): string {
  const aad = call?.[2];
  if (Object.prototype.toString.call(aad) !== '[object Uint8Array]') {
    throw new Error('encryptDataWithAad was not given a Uint8Array of additional data');
  }
  return new TextDecoder().decode(aad as Uint8Array);
}

/** A decrypted row of `itemType` stored under {@link ITEM_ID}. */
function storedRow(itemType: ItemType): DecryptedVaultItem {
  return {
    id: ITEM_ID,
    itemType,
    tags: [],
    favorite: false,
    name: 'Old',
    data: {},
    createdAt: '2024-01-01T00:00:00Z',
    updatedAt: '2024-01-01T00:00:00Z',
    _raw: makeRawItemResponse({ _id: ITEM_ID, itemType }) as never,
  };
}

function resetVault(): void {
  useVaultStore.setState({
    items: [],
    trashItems: [],
    folders: [],
    loading: false,
    itemsLoading: false,
    trashLoading: false,
    itemsLoaded: 0,
    itemsTotal: null,
    decryptionFailures: 0,
    lastDecryptionError: null,
    searchQuery: '',
    selectedFolder: null,
    selectedType: null,
    showFavorites: false,
    showTrash: false,
    sortBy: 'dateModified' as const,
    sortOrder: 'desc' as const,
    filteredItemCount: null,
  });
  useAuthStore.setState({ vaultKey: null, user: null });
}

function makeRawItemResponse(overrides: Record<string, unknown> = {}) {
  return {
    _id: '507f1f77bcf86cd799439011',
    userId: '507f1f77bcf86cd799439012',
    itemType: 'login' as const,
    encryptedName: 'enc-name',
    nameIv: 'n-iv',
    nameTag: 'n-tag',
    encryptedData: 'enc-data',
    dataIv: 'd-iv',
    dataTag: 'd-tag',
    tags: [] as string[],
    favorite: false,
    createdAt: '2024-01-01T00:00:00Z',
    updatedAt: '2024-01-01T00:00:00Z',
    ...overrides,
  };
}

function makeRawFolderResponse(overrides: Record<string, unknown> = {}) {
  return {
    _id: '507f1f77bcf86cd799439011',
    userId: '507f1f77bcf86cd799439012',
    encryptedName: 'enc-folder-name',
    nameIv: 'fn-iv',
    nameTag: 'fn-tag',
    sortOrder: 0,
    createdAt: '2024-01-01T00:00:00Z',
    updatedAt: '2024-01-01T00:00:00Z',
    ...overrides,
  };
}

// =========================================================================
// 8.1 — reportDecryptionFailures helper (pure function)
// =========================================================================

describe('8.1 — reportDecryptionFailures helper', () => {
  let capturedEvents: CustomEvent<{ count: number }>[] = [];
  const eventHandler = (e: Event) => {
    capturedEvents.push(e as CustomEvent<{ count: number }>);
  };

  beforeEach(() => {
    capturedEvents = [];
    window.addEventListener('vault-decryption-failures', eventHandler);
  });

  afterEach(() => {
    window.removeEventListener('vault-decryption-failures', eventHandler);
  });

  it('returns zero count and null message when all promises fulfilled', () => {
    const results: PromiseSettledResult<unknown>[] = [
      { status: 'fulfilled', value: 'a' },
      { status: 'fulfilled', value: 'b' },
    ];

    const report = reportDecryptionFailures(results, 'vault items');

    expect(report.failedCount).toBe(0);
    expect(report.errorMessage).toBeNull();
    expect(capturedEvents).toHaveLength(0);
  });

  it('reports failure count, captures error message, and dispatches event', () => {
    const results: PromiseSettledResult<unknown>[] = [
      { status: 'fulfilled', value: 'ok' },
      { status: 'rejected', reason: new Error('bad tag') },
      { status: 'rejected', reason: new Error('invalid iv') },
    ];

    const report = reportDecryptionFailures(results, 'vault items');

    expect(report.failedCount).toBe(2);
    expect(report.errorMessage).toBe('vault items: bad tag');
    expect(capturedEvents).toHaveLength(1);
    expect(capturedEvents[0]!.detail).toEqual({ count: 2 });
  });

  it('prefixes the error message with the context (folders)', () => {
    const results: PromiseSettledResult<unknown>[] = [
      { status: 'rejected', reason: new Error('key mismatch') },
    ];

    const report = reportDecryptionFailures(results, 'folders');

    expect(report.errorMessage).toBe('folders: key mismatch');
  });

  it('prefixes the error message with the context (trash items)', () => {
    const results: PromiseSettledResult<unknown>[] = [
      { status: 'rejected', reason: new Error('auth tag invalid') },
    ];

    const report = reportDecryptionFailures(results, 'trash items');

    expect(report.errorMessage).toBe('trash items: auth tag invalid');
  });

  it('handles non-Error rejection reasons by stringifying them', () => {
    const results: PromiseSettledResult<unknown>[] = [
      { status: 'rejected', reason: 'raw string reason' },
    ];

    const report = reportDecryptionFailures(results, 'vault items');

    expect(report.failedCount).toBe(1);
    expect(report.errorMessage).toBe('vault items: raw string reason');
  });

  it('does not dispatch an event when failures are below the threshold', () => {
    // Threshold is 1 — zero failures should never emit.
    expect(DECRYPTION_FAILURE_THRESHOLD).toBeGreaterThanOrEqual(1);
    const results: PromiseSettledResult<unknown>[] = [{ status: 'fulfilled', value: 'ok' }];
    reportDecryptionFailures(results, 'vault items');
    expect(capturedEvents).toHaveLength(0);
  });
});

// =========================================================================
// 8.1 — vaultStore fetch methods track lastDecryptionError
// =========================================================================

describe('8.1 — vaultStore fetch methods track lastDecryptionError', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
  });

  it('initializes lastDecryptionError to null', () => {
    expect(useVaultStore.getState().lastDecryptionError).toBeNull();
  });

  it('clearStore resets lastDecryptionError to null', () => {
    useVaultStore.setState({
      decryptionFailures: 3,
      lastDecryptionError: 'vault items: something went wrong',
    });
    useVaultStore.getState().clearStore();
    expect(useVaultStore.getState().lastDecryptionError).toBeNull();
    expect(useVaultStore.getState().decryptionFailures).toBe(0);
  });

  it('fetchItems captures lastDecryptionError on decrypt failure', async () => {
    setupUnlockedVault();

    vi.mocked(listItemsApi).mockResolvedValue({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: '507f1f77bcf86cd799439011' })],
        pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
      },
    } as unknown as Awaited<ReturnType<typeof listItemsApi>>);

    // First call is for name, second for data — make name fail.
    vi.mocked(cryptoService.decryptData).mockRejectedValueOnce(new Error('GCM tag mismatch'));

    const events: number[] = [];
    const handler = (e: Event) => {
      events.push((e as CustomEvent<{ count: number }>).detail.count);
    };
    window.addEventListener('vault-decryption-failures', handler);

    try {
      await useVaultStore.getState().fetchItems();
    } finally {
      window.removeEventListener('vault-decryption-failures', handler);
    }

    const state = useVaultStore.getState();
    expect(state.decryptionFailures).toBe(1);
    expect(state.lastDecryptionError).toContain('vault items');
    expect(state.lastDecryptionError).toContain('GCM tag mismatch');
    expect(events).toEqual([1]);
    // A row this key cannot open starts the check of whether the key was replaced.
    expect(mockCheckHeldVaultKey).toHaveBeenCalledTimes(1);
    expect(mockCheckHeldVaultKey).toHaveBeenCalledWith(mockVaultKey);
  });

  it('fetchItems clears decryptionFailures on a clean re-fetch', async () => {
    setupUnlockedVault();
    useVaultStore.setState({
      decryptionFailures: 4,
      lastDecryptionError: 'vault items: previous run',
    });

    vi.mocked(listItemsApi).mockResolvedValue({
      data: {
        success: true,
        data: [makeRawItemResponse()],
        pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
      },
    } as unknown as Awaited<ReturnType<typeof listItemsApi>>);

    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('Clean Item Name')
      .mockResolvedValueOnce(JSON.stringify({ username: 'u' }));

    await useVaultStore.getState().fetchItems();

    const state = useVaultStore.getState();
    expect(state.decryptionFailures).toBe(0);
    // lastDecryptionError is preserved across successful fetches to keep
    // the diagnostic trail — it is cleared only by clearStore.
    expect(state.lastDecryptionError).toBe('vault items: previous run');
    // Nothing failed, so nothing is asked of the server.
    expect(mockCheckHeldVaultKey).not.toHaveBeenCalled();
  });

  it('fetchTrashItems starts no superseded-key check when every trashed row opens', async () => {
    setupUnlockedVault();
    vi.mocked(listTrashApi).mockResolvedValue({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: '507f1f77bcf86cd799439099' })],
        pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
      },
    } as unknown as Awaited<ReturnType<typeof listTrashApi>>);
    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('Trashed Item')
      .mockResolvedValueOnce(JSON.stringify({ username: 'u' }));

    await useVaultStore.getState().fetchTrashItems();

    expect(useVaultStore.getState().trashItems).toHaveLength(1);
    expect(mockCheckHeldVaultKey).not.toHaveBeenCalled();
  });

  it('fetchTrashItems emits event and captures lastDecryptionError on failure', async () => {
    setupUnlockedVault();

    vi.mocked(listTrashApi).mockResolvedValue({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: '507f1f77bcf86cd799439099' })],
        pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
      },
    } as unknown as Awaited<ReturnType<typeof listTrashApi>>);

    vi.mocked(cryptoService.decryptData).mockRejectedValueOnce(new Error('trash corruption'));

    const events: number[] = [];
    const handler = (e: Event) => {
      events.push((e as CustomEvent<{ count: number }>).detail.count);
    };
    window.addEventListener('vault-decryption-failures', handler);

    try {
      await useVaultStore.getState().fetchTrashItems();
    } finally {
      window.removeEventListener('vault-decryption-failures', handler);
    }

    expect(events).toEqual([1]);
    expect(useVaultStore.getState().lastDecryptionError).toContain('trash items');
    expect(useVaultStore.getState().lastDecryptionError).toContain('trash corruption');
    expect(mockCheckHeldVaultKey).toHaveBeenCalledTimes(1);
    expect(mockCheckHeldVaultKey).toHaveBeenCalledWith(mockVaultKey);
  });

  it('fetchFolders emits event and captures lastDecryptionError on failure', async () => {
    setupUnlockedVault();

    vi.mocked(listFoldersApi).mockResolvedValue({
      data: {
        success: true,
        data: [makeRawFolderResponse()],
      },
    } as unknown as Awaited<ReturnType<typeof listFoldersApi>>);

    vi.mocked(cryptoService.decryptData).mockRejectedValueOnce(new Error('folder cipher invalid'));

    const events: number[] = [];
    const handler = (e: Event) => {
      events.push((e as CustomEvent<{ count: number }>).detail.count);
    };
    window.addEventListener('vault-decryption-failures', handler);

    try {
      await useVaultStore.getState().fetchFolders();
    } finally {
      window.removeEventListener('vault-decryption-failures', handler);
    }

    expect(events).toEqual([1]);
    expect(useVaultStore.getState().lastDecryptionError).toContain('folders');
    expect(useVaultStore.getState().lastDecryptionError).toContain('folder cipher invalid');
    expect(mockCheckHeldVaultKey).toHaveBeenCalledTimes(1);
    expect(mockCheckHeldVaultKey).toHaveBeenCalledWith(mockVaultKey);
  });

  it('fetchItems no longer changes state on success when all decrypt fine (sanity)', async () => {
    setupUnlockedVault();

    vi.mocked(listItemsApi).mockResolvedValue({
      data: {
        success: true,
        data: [makeRawItemResponse()],
        pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
      },
    } as unknown as Awaited<ReturnType<typeof listItemsApi>>);

    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('Name')
      .mockResolvedValueOnce(JSON.stringify({ username: 'u' }));

    await useVaultStore.getState().fetchItems();

    expect(useVaultStore.getState().decryptionFailures).toBe(0);
    expect(useVaultStore.getState().items).toHaveLength(1);
  });
});

// =========================================================================
// 8.2 — EncryptedFieldTooLargeError class
// =========================================================================

describe('8.2 — EncryptedFieldTooLargeError', () => {
  it('surfaces name-specific message for the "name" field', () => {
    const err = new EncryptedFieldTooLargeError('name', 2000, 1000);
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('EncryptedFieldTooLargeError');
    expect(err.field).toBe('name');
    expect(err.actualLength).toBe(2000);
    expect(err.maxLength).toBe(1000);
    expect(err.message).toContain('name');
    expect(err.message).toContain('shorten');
  });

  it('surfaces data-specific message for the "data" field', () => {
    const err = new EncryptedFieldTooLargeError('data', 1_000_000, 500_000);
    expect(err.field).toBe('data');
    expect(err.message).toContain('data is too large');
    // Actionable hint in the message
    expect(err.message).toMatch(/notes|custom fields|history/);
  });
});

// =========================================================================
// 8.2 — createItem / updateItem pre-flight size checks
// =========================================================================

describe('8.2 — createItem / updateItem pre-flight size checks', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
    setupUnlockedVault();
  });

  // Row fields are sealed through the bound (v2) path, `encryptDataWithAad`, so
  // that is the call these size checks feed an oversized ciphertext through.

  it('createItem rejects when encrypted name exceeds MAX_ENCRYPTED_NAME_LENGTH', async () => {
    const tooLongName = 'n'.repeat(MAX_ENCRYPTED_NAME_LENGTH + 1);
    // Use mockImplementation so each call returns the same oversized name.
    // The first call in createItem encrypts the name, the second the data.
    let callIndex = 0;
    vi.mocked(cryptoService.encryptDataWithAad).mockImplementation(() => {
      callIndex += 1;
      // Odd calls → name, even calls → data
      return Promise.resolve(
        callIndex % 2 === 1
          ? { encrypted: tooLongName, iv: 'iv', tag: 'tag' }
          : { encrypted: 'ok-data', iv: 'iv', tag: 'tag' },
      );
    });

    await expect(
      useVaultStore.getState().createItem('login', 'x', { username: 'u' }),
    ).rejects.toThrow(EncryptedFieldTooLargeError);

    // Error.field and lengths are accurate
    try {
      await useVaultStore.getState().createItem('login', 'x', { username: 'u' });
    } catch (err) {
      expect(err).toBeInstanceOf(EncryptedFieldTooLargeError);
      const e = err as EncryptedFieldTooLargeError;
      expect(e.field).toBe('name');
      expect(e.actualLength).toBe(MAX_ENCRYPTED_NAME_LENGTH + 1);
      expect(e.maxLength).toBe(MAX_ENCRYPTED_NAME_LENGTH);
    }

    // API must not be called when pre-flight fails
    expect(createItemApi).not.toHaveBeenCalled();
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
  });

  it('createItem rejects when encrypted data exceeds MAX_ENCRYPTED_DATA_LENGTH', async () => {
    const tooLongData = 'd'.repeat(MAX_ENCRYPTED_DATA_LENGTH + 1);
    let callIndex = 0;
    vi.mocked(cryptoService.encryptDataWithAad).mockImplementation(() => {
      callIndex += 1;
      return Promise.resolve(
        callIndex % 2 === 1
          ? { encrypted: 'name-ok', iv: 'iv', tag: 'tag' }
          : { encrypted: tooLongData, iv: 'iv', tag: 'tag' },
      );
    });

    await expect(
      useVaultStore.getState().createItem('note', 'n', { content: 'x' }),
    ).rejects.toThrow(EncryptedFieldTooLargeError);

    try {
      await useVaultStore.getState().createItem('note', 'n', { content: 'x' });
    } catch (err) {
      expect(err).toBeInstanceOf(EncryptedFieldTooLargeError);
      const e = err as EncryptedFieldTooLargeError;
      expect(e.field).toBe('data');
      expect(e.actualLength).toBe(MAX_ENCRYPTED_DATA_LENGTH + 1);
    }

    expect(createItemApi).not.toHaveBeenCalled();
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
  });

  it('createItem still works when encrypted sizes are within limits', async () => {
    vi.mocked(cryptoService.encryptDataWithAad)
      .mockResolvedValueOnce({ encrypted: 'ok-name', iv: 'name-iv', tag: 'name-tag' })
      .mockResolvedValueOnce({ encrypted: 'ok-data', iv: 'data-iv', tag: 'data-tag' });

    // The server stores the row under the id the request's nonce derives, which
    // is the id the client sealed both fields to before sending.
    vi.mocked(createItemApi).mockImplementation(async (body) => {
      if (body.idNonce === undefined) throw new Error('the create carried no idNonce');
      return {
        data: {
          success: true,
          data: makeRawItemResponse({ _id: await deriveRowId(USER_ID, body.idNonce) }),
        },
      } as unknown as Awaited<ReturnType<typeof createItemApi>>;
    });

    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('My Login')
      .mockResolvedValueOnce(JSON.stringify({ username: 'u' }));

    await useVaultStore.getState().createItem('login', 'My Login', { username: 'u' });

    expect(createItemApi).toHaveBeenCalledTimes(1);
    const body = vi.mocked(createItemApi).mock.calls[0]![0];
    const rowId = await deriveRowId(USER_ID, body.idNonce!);
    expect(body).toMatchObject({
      encryptedName: 'ok-name',
      nameIv: 'v2:name-iv',
      encryptedData: 'ok-data',
      dataIv: 'v2:data-iv',
    });
    const sealCalls = vi.mocked(cryptoService.encryptDataWithAad).mock.calls;
    expect(sealCalls).toHaveLength(2);
    expect(sealCalls[0]![0]).toBe('My Login');
    expect(sealCalls[0]![1]).toBe(mockVaultKey);
    expect(aadText(sealCalls[0])).toBe(`hvault/vault-field/v2|item.name|${rowId}`);
    expect(sealCalls[1]![0]).toBe(JSON.stringify({ username: 'u' }));
    expect(sealCalls[1]![1]).toBe(mockVaultKey);
    expect(aadText(sealCalls[1])).toBe(`hvault/vault-field/v2|item.data|login|${rowId}`);
    // No row field goes through the unbound (v1) seal any more.
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
    expect(useVaultStore.getState().items).toHaveLength(1);
    expect(useVaultStore.getState().items[0]!.id).toBe(rowId);
  });

  it('updateItem rejects when encrypted name exceeds MAX_ENCRYPTED_NAME_LENGTH', async () => {
    // The row is in the store, so its stored type is known without a request.
    useVaultStore.setState({ items: [storedRow('login')] });
    const tooLongName = 'n'.repeat(MAX_ENCRYPTED_NAME_LENGTH + 1);
    vi.mocked(cryptoService.encryptDataWithAad)
      .mockResolvedValueOnce({ encrypted: tooLongName, iv: 'iv', tag: 'tag' })
      .mockResolvedValueOnce({ encrypted: 'ok', iv: 'iv', tag: 'tag' });

    await expect(
      useVaultStore.getState().updateItem(ITEM_ID, 'login', 'x', { username: 'u' }),
    ).rejects.toThrow(EncryptedFieldTooLargeError);

    expect(updateItemApi).not.toHaveBeenCalled();
    expect(getItemApi).not.toHaveBeenCalled();
  });

  it('updateItem rejects when encrypted data exceeds MAX_ENCRYPTED_DATA_LENGTH', async () => {
    useVaultStore.setState({ items: [storedRow('note')] });
    const tooLongData = 'd'.repeat(MAX_ENCRYPTED_DATA_LENGTH + 1);
    vi.mocked(cryptoService.encryptDataWithAad)
      .mockResolvedValueOnce({ encrypted: 'name-ok', iv: 'iv', tag: 'tag' })
      .mockResolvedValueOnce({ encrypted: tooLongData, iv: 'iv', tag: 'tag' });

    await expect(
      useVaultStore.getState().updateItem(ITEM_ID, 'note', 'n', { content: 'x' }),
    ).rejects.toThrow(/Item data is too large/);

    expect(updateItemApi).not.toHaveBeenCalled();
    expect(getItemApi).not.toHaveBeenCalled();
  });

  it('updateItem succeeds when sizes are within limits', async () => {
    // Pre-populate an existing item so updateItem's password-history lookup
    // and stored-type check both find it.
    useVaultStore.setState({ items: [storedRow('login')] });

    vi.mocked(cryptoService.encryptDataWithAad)
      .mockResolvedValueOnce({ encrypted: 'name', iv: 'name-iv', tag: 'tag' })
      .mockResolvedValueOnce({ encrypted: 'data', iv: 'data-iv', tag: 'tag' });

    vi.mocked(updateItemApi).mockResolvedValue({
      data: { success: true, data: makeRawItemResponse({ _id: ITEM_ID }) },
    } as unknown as Awaited<ReturnType<typeof updateItemApi>>);

    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('Updated')
      .mockResolvedValueOnce(JSON.stringify({ username: 'u2' }));

    await useVaultStore.getState().updateItem(ITEM_ID, 'login', 'Updated', { username: 'u2' });

    expect(updateItemApi).toHaveBeenCalledTimes(1);
    expect(vi.mocked(updateItemApi).mock.calls[0]![0]).toBe(ITEM_ID);
    expect(vi.mocked(updateItemApi).mock.calls[0]![1]).toMatchObject({
      nameIv: 'v2:name-iv',
      dataIv: 'v2:data-iv',
    });
    // An edit binds both fields to the row's OWN id, never to a derived one.
    const sealCalls = vi.mocked(cryptoService.encryptDataWithAad).mock.calls;
    expect(aadText(sealCalls[0])).toBe(`hvault/vault-field/v2|item.name|${ITEM_ID}`);
    expect(aadText(sealCalls[1])).toBe(`hvault/vault-field/v2|item.data|login|${ITEM_ID}`);
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
    expect(getItemApi).not.toHaveBeenCalled();
  });
});

// =========================================================================
// updateItem — the item type must be the row's stored type
// =========================================================================

describe('updateItem refuses an item type other than the row’s stored type', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
    setupUnlockedVault();
    vi.mocked(cryptoService.encryptDataWithAad).mockResolvedValue({
      encrypted: 'sealed',
      iv: 'sealed-iv',
      tag: 'sealed-tag',
    });
  });

  /** The refusal leaves nothing behind: no request, no seal of any kind. */
  function expectNothingSealedOrSent(): void {
    expect(updateItemApi).not.toHaveBeenCalled();
    expect(cryptoService.encryptDataWithAad).not.toHaveBeenCalled();
    expect(cryptoService.encryptData).not.toHaveBeenCalled();
  }

  function getItemResponse(data: unknown, success = true): Awaited<ReturnType<typeof getItemApi>> {
    return { data: { success, data } } as unknown as Awaited<ReturnType<typeof getItemApi>>;
  }

  it('refuses when the row found in `items` is stored as another type', async () => {
    useVaultStore.setState({ items: [storedRow('login')] });

    await expect(
      useVaultStore.getState().updateItem(ITEM_ID, 'note', 'n', { content: 'x' }),
    ).rejects.toThrow('This entry is stored as a login, so it cannot be saved as a note.');

    expectNothingSealedOrSent();
    // The store answered, so the server was not asked.
    expect(getItemApi).not.toHaveBeenCalled();
    expect(useVaultStore.getState().items[0]!.itemType).toBe('login');
  });

  it('refuses when the row found only in `trashItems` is stored as another type', async () => {
    useVaultStore.setState({ items: [], trashItems: [storedRow('note')] });

    await expect(
      useVaultStore.getState().updateItem(ITEM_ID, 'login', 'n', { username: 'u' }),
    ).rejects.toThrow('This entry is stored as a note, so it cannot be saved as a login.');

    expectNothingSealedOrSent();
    expect(getItemApi).not.toHaveBeenCalled();
  });

  it('refuses when the row, found only via getItemApi, is stored as another type', async () => {
    vi.mocked(getItemApi).mockResolvedValue(
      getItemResponse(makeRawItemResponse({ _id: ITEM_ID, itemType: 'card' })),
    );

    await expect(
      useVaultStore.getState().updateItem(ITEM_ID, 'login', 'n', { username: 'u' }),
    ).rejects.toThrow('This entry is stored as a card, so it cannot be saved as a login.');

    expect(getItemApi).toHaveBeenCalledTimes(1);
    expect(getItemApi).toHaveBeenCalledWith(ITEM_ID);
    expectNothingSealedOrSent();
  });

  it('refuses when the server cannot say what type the row is stored as', async () => {
    vi.mocked(getItemApi).mockResolvedValue(getItemResponse(undefined, false));

    await expect(
      useVaultStore.getState().updateItem(ITEM_ID, 'login', 'n', { username: 'u' }),
    ).rejects.toThrow('This entry is stored as an unknown type, so it cannot be saved as a login.');

    expect(getItemApi).toHaveBeenCalledTimes(1);
    expectNothingSealedOrSent();
  });

  it.each([
    ['items', 'login', { username: 'u' }],
    ['trashItems', 'note', { content: 'x' }],
    ['getItemApi', 'login', { username: 'u' }],
  ] as const)(
    'proceeds when the type agrees with the row found via %s',
    async (source, itemType, data) => {
      if (source === 'items') useVaultStore.setState({ items: [storedRow(itemType)] });
      if (source === 'trashItems') useVaultStore.setState({ trashItems: [storedRow(itemType)] });
      if (source === 'getItemApi') {
        vi.mocked(getItemApi).mockResolvedValue(
          getItemResponse(makeRawItemResponse({ _id: ITEM_ID, itemType })),
        );
      }
      vi.mocked(updateItemApi).mockResolvedValue({
        data: { success: true, data: makeRawItemResponse({ _id: ITEM_ID, itemType }) },
      } as unknown as Awaited<ReturnType<typeof updateItemApi>>);
      vi.mocked(cryptoService.decryptData)
        .mockResolvedValueOnce('n')
        .mockResolvedValueOnce(JSON.stringify(data));

      await useVaultStore.getState().updateItem(ITEM_ID, itemType, 'n', { ...data });

      expect(getItemApi).toHaveBeenCalledTimes(source === 'getItemApi' ? 1 : 0);
      expect(updateItemApi).toHaveBeenCalledTimes(1);
      expect(vi.mocked(updateItemApi).mock.calls[0]![0]).toBe(ITEM_ID);
      const sealCalls = vi.mocked(cryptoService.encryptDataWithAad).mock.calls;
      expect(sealCalls).toHaveLength(2);
      expect(aadText(sealCalls[1])).toBe(`hvault/vault-field/v2|item.data|${itemType}|${ITEM_ID}`);
    },
  );
});

// =========================================================================
// 3.4 — Bounded-concurrency decryption (mapWithConcurrency)
// =========================================================================

describe('3.4 — mapWithConcurrency helper', () => {
  it('exports DECRYPTION_CONCURRENCY at a reasonable value (>=4, <=64)', () => {
    expect(DECRYPTION_CONCURRENCY).toBeGreaterThanOrEqual(4);
    expect(DECRYPTION_CONCURRENCY).toBeLessThanOrEqual(64);
  });

  it('preserves input order in the result array', async () => {
    const inputs = [10, 20, 30, 40, 50];
    const results = await mapWithConcurrency(inputs, 3, (n) => Promise.resolve(n * 2));
    const values = results.map((r) => (r.status === 'fulfilled' ? r.value : null));
    expect(values).toEqual([20, 40, 60, 80, 100]);
  });

  it('caps in-flight tasks at the requested concurrency', async () => {
    let inFlight = 0;
    let peak = 0;
    const inputs = Array.from({ length: 32 }, (_, i) => i);

    await mapWithConcurrency(inputs, 4, async () => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 1));
      inFlight -= 1;
    });

    expect(peak).toBeLessThanOrEqual(4);
    expect(peak).toBeGreaterThan(0);
  });

  it('captures failures as rejected results without aborting the batch', async () => {
    const results = await mapWithConcurrency([1, 2, 3], 2, (n) =>
      n === 2 ? Promise.reject(new Error('boom')) : Promise.resolve(n),
    );

    expect(results[0]).toEqual({ status: 'fulfilled', value: 1 });
    expect(results[1]?.status).toBe('rejected');
    expect(results[2]).toEqual({ status: 'fulfilled', value: 3 });
  });

  it('handles empty input arrays without throwing', async () => {
    const results = await mapWithConcurrency([], 8, () => Promise.resolve(1));
    expect(results).toEqual([]);
  });
});

// =========================================================================
// 3.4 — fetchItems progressive streaming
// =========================================================================

describe('3.4 — fetchItems progressive streaming', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
  });

  it('appends pages incrementally and tracks itemsLoaded / itemsTotal', async () => {
    setupUnlockedVault();

    // Simulate 3 pages of 2 items each — total = 6.
    const page1 = [
      makeRawItemResponse({ _id: '507f1f77bcf86cd799439001' }),
      makeRawItemResponse({ _id: '507f1f77bcf86cd799439002' }),
    ];
    const page2 = [
      makeRawItemResponse({ _id: '507f1f77bcf86cd799439003' }),
      makeRawItemResponse({ _id: '507f1f77bcf86cd799439004' }),
    ];
    const page3 = [
      makeRawItemResponse({ _id: '507f1f77bcf86cd799439005' }),
      makeRawItemResponse({ _id: '507f1f77bcf86cd799439006' }),
    ];

    vi.mocked(listItemsApi)
      .mockResolvedValueOnce({
        data: {
          success: true,
          data: page1,
          pagination: { page: 1, limit: 200, total: 6, totalPages: 3 },
        },
      } as unknown as Awaited<ReturnType<typeof listItemsApi>>)
      .mockResolvedValueOnce({
        data: {
          success: true,
          data: page2,
          pagination: { page: 2, limit: 200, total: 6, totalPages: 3 },
        },
      } as unknown as Awaited<ReturnType<typeof listItemsApi>>)
      .mockResolvedValueOnce({
        data: {
          success: true,
          data: page3,
          pagination: { page: 3, limit: 200, total: 6, totalPages: 3 },
        },
      } as unknown as Awaited<ReturnType<typeof listItemsApi>>);

    // 12 decryptData calls total (2 per item × 6 items).
    vi.mocked(cryptoService.decryptData).mockImplementation((enc) => {
      // Alternate name / data so each item produces a valid login record.
      if (typeof enc === 'string' && enc.includes('name')) {
        return Promise.resolve(`item-name`);
      }
      return Promise.resolve(JSON.stringify({ username: 'u' }));
    });

    await useVaultStore.getState().fetchItems();

    const state = useVaultStore.getState();
    expect(state.items).toHaveLength(6);
    expect(state.itemsLoaded).toBe(6);
    expect(state.itemsTotal).toBe(6);
    expect(state.itemsLoading).toBe(false);

    // The pages must be appended in order — IDs from page1 should come before page2/3.
    expect(state.items[0]?.id).toBe('507f1f77bcf86cd799439001');
    expect(state.items[2]?.id).toBe('507f1f77bcf86cd799439003');
    expect(state.items[5]?.id).toBe('507f1f77bcf86cd799439006');
  });

  it('resets items and itemsLoaded at the start of a fresh fetch', async () => {
    setupUnlockedVault();

    // Pre-populate stale state from a previous session.
    useVaultStore.setState({
      items: [
        {
          id: 'stale',
          itemType: 'login',
          tags: [],
          favorite: false,
          name: 'stale',
          data: {},
          createdAt: '2024-01-01T00:00:00Z',
          updatedAt: '2024-01-01T00:00:00Z',
          _raw: makeRawItemResponse({ _id: 'stale' }) as never,
        },
      ],
      itemsLoaded: 1,
      itemsTotal: 1,
    });

    vi.mocked(listItemsApi).mockResolvedValueOnce({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: '507f1f77bcf86cd799439111' })],
        pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
      },
    } as unknown as Awaited<ReturnType<typeof listItemsApi>>);

    vi.mocked(cryptoService.decryptData)
      .mockResolvedValueOnce('Fresh')
      .mockResolvedValueOnce(JSON.stringify({ username: 'u' }));

    await useVaultStore.getState().fetchItems();

    const state = useVaultStore.getState();
    // Stale item replaced; fresh item present.
    expect(state.items).toHaveLength(1);
    expect(state.items[0]?.id).toBe('507f1f77bcf86cd799439111');
    expect(state.itemsLoaded).toBe(1);
    expect(state.itemsTotal).toBe(1);
  });
});

// =========================================================================
// 4.6 — fetchItems / fetchTrashItems pagination cap (MAX_PAGES)
// =========================================================================

describe('4.6 — pagination cap', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
  });

  it('fetchItems stops at MAX_PAGES (50) when totalPages keeps inflating', async () => {
    setupUnlockedVault();

    // Single item per page; pretend the server reports 1000 totalPages.
    // Without the cap, the loop would request all 1000 pages.
    let pagesRequested = 0;
    vi.mocked(listItemsApi).mockImplementation((params) => {
      pagesRequested += 1;
      const page = params?.page ?? 1;
      return Promise.resolve({
        data: {
          success: true,
          data: [makeRawItemResponse({ _id: `id-${String(page).padStart(20, '0')}` })],
          pagination: { page, limit: 200, total: 1000 * 200, totalPages: 1000 },
        },
      } as unknown as Awaited<ReturnType<typeof listItemsApi>>);
    });

    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );

    await useVaultStore.getState().fetchItems();

    // Cap is 50; we should never request more than that.
    expect(pagesRequested).toBe(50);

    const state = useVaultStore.getState();
    expect(state.items).toHaveLength(50);
    expect(state.lastDecryptionError).toBe(
      'Vault item count exceeds expected limit; some items may be missing',
    );
  });

  it('fetchTrashItems stops at MAX_PAGES (50) when totalPages keeps inflating', async () => {
    setupUnlockedVault();

    let pagesRequested = 0;
    vi.mocked(listTrashApi).mockImplementation((params) => {
      pagesRequested += 1;
      const page = params?.page ?? 1;
      return Promise.resolve({
        data: {
          success: true,
          data: [
            makeRawItemResponse({
              _id: `trash-${String(page).padStart(15, '0')}`,
              deletedAt: '2024-01-02T00:00:00Z',
            }),
          ],
          pagination: { page, limit: 200, total: 9999, totalPages: 9999 },
        },
      } as unknown as Awaited<ReturnType<typeof listTrashApi>>);
    });

    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );

    const warn = vi.spyOn(logger, 'warn');
    await useVaultStore.getState().fetchTrashItems();

    expect(pagesRequested).toBe(50);
    expect(warn).toHaveBeenCalledWith(
      'fetchTrashItems: page cap (50) reached; some items may be missing',
    );

    const state = useVaultStore.getState();
    expect(state.trashItems).toHaveLength(50);
    expect(state.lastDecryptionError).toBe(
      'Trash item count exceeds expected limit; some items may be missing',
    );
  });

  it('fetchItems does not trip the cap when totalPages is below MAX_PAGES', async () => {
    setupUnlockedVault();

    let pagesRequested = 0;
    vi.mocked(listItemsApi).mockImplementation((params) => {
      pagesRequested += 1;
      const page = params?.page ?? 1;
      return Promise.resolve({
        data: {
          success: true,
          data: [makeRawItemResponse({ _id: `id-${String(page)}` })],
          pagination: { page, limit: 200, total: 3, totalPages: 3 },
        },
      } as unknown as Awaited<ReturnType<typeof listItemsApi>>);
    });

    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );

    await useVaultStore.getState().fetchItems();

    expect(pagesRequested).toBe(3);

    const state = useVaultStore.getState();
    // No cap-triggered diagnostic should be set.
    if (state.lastDecryptionError !== null) {
      expect(state.lastDecryptionError).not.toContain('exceeds expected limit');
    } else {
      expect(state.lastDecryptionError).toBeNull();
    }
  });
});

// =========================================================================
// fetchItems / deleteItem race (progressive append filtering)
// =========================================================================

describe('fetchItems / deleteItem race', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
    setupUnlockedVault();
  });

  it('does not reintroduce a deleted item when deleteItem races a streaming page', async () => {
    // Two pages with a known _id on page 2 that the user deletes between
    // fetching page 1 and page 2. Without the in-flight delete tracker the
    // append would resurrect the deleted item.
    const racingId = '507f1f77bcf86cd799440099';

    // Use a deferred promise for page 2 so the test can intercept it after
    // page 1 has already appended.
    let resolvePage2: (value: unknown) => void = () => {};
    const page2Promise = new Promise<unknown>((resolve) => {
      resolvePage2 = resolve;
    });

    vi.mocked(listItemsApi).mockImplementation((params) => {
      const page = params?.page ?? 1;
      if (page === 1) {
        return Promise.resolve({
          data: {
            success: true,
            data: [makeRawItemResponse({ _id: '507f1f77bcf86cd799440011' })],
            pagination: { page: 1, limit: 200, total: 2, totalPages: 2 },
          },
        } as unknown as Awaited<ReturnType<typeof listItemsApi>>);
      }
      // page 2 — gated by the test
      return page2Promise as Promise<Awaited<ReturnType<typeof listItemsApi>>>;
    });

    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );

    vi.mocked(deleteItemApi).mockResolvedValue({
      data: { success: true },
    } as unknown as Awaited<ReturnType<typeof deleteItemApi>>);

    // Kick off the fetch; let page 1 land.
    const fetchPromise = useVaultStore.getState().fetchItems();
    // Yield two full task ticks so the page 1 await chain (api → decrypt → set)
    // settles before the delete fires.
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    await new Promise<void>((resolve) => setTimeout(resolve, 0));

    // Now delete the id that is about to arrive on page 2.
    await useVaultStore.getState().deleteItem(racingId);

    // Resolve page 2 with the racing item.
    resolvePage2({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: racingId })],
        pagination: { page: 2, limit: 200, total: 2, totalPages: 2 },
      },
    });

    await fetchPromise;

    // The deleted id must not be present in items, despite arriving on page 2.
    const state = useVaultStore.getState();
    expect(state.items.some((i) => i.id === racingId)).toBe(false);
  });

  it('drops stale page results when a newer fetchItems supersedes the old one', async () => {
    // First fetch will hang on page 1; before it resolves, a second fetch
    // starts and completes. The hung first fetch must not trample the
    // freshly-populated state when its page eventually resolves.
    let resolveFirstPage1: (value: unknown) => void = () => {};
    const firstPage1 = new Promise<unknown>((resolve) => {
      resolveFirstPage1 = resolve;
    });

    let listCallIndex = 0;
    vi.mocked(listItemsApi).mockImplementation(() => {
      listCallIndex += 1;
      if (listCallIndex === 1) {
        return firstPage1 as Promise<Awaited<ReturnType<typeof listItemsApi>>>;
      }
      // Subsequent calls (the second fetch) resolve normally.
      return Promise.resolve({
        data: {
          success: true,
          data: [makeRawItemResponse({ _id: '507f1f77bcf86cd799440022' })],
          pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
        },
      } as unknown as Awaited<ReturnType<typeof listItemsApi>>);
    });

    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );

    const firstFetch = useVaultStore.getState().fetchItems();
    // Let microtasks settle so the in-flight guard is registered.
    await Promise.resolve();

    // Forcibly clear the in-flight pointer so a second fetch can start
    // (simulating the lock/unlock or clearStore reset path that would
    // happen between two distinct fetches in the wild).
    useVaultStore.getState().clearStore();
    setupUnlockedVault();

    // Second fetch supersedes the first.
    await useVaultStore.getState().fetchItems();

    expect(useVaultStore.getState().items).toHaveLength(1);
    expect(useVaultStore.getState().items[0]!.id).toBe('507f1f77bcf86cd799440022');

    // Now resolve the first fetch's page. The store must NOT regress to the
    // first fetch's data because that fetch was superseded.
    resolveFirstPage1({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: '507f1f77bcf86cd799440011' })],
        pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
      },
    });

    await firstFetch;

    const state = useVaultStore.getState();
    expect(state.items).toHaveLength(1);
    expect(state.items[0]!.id).toBe('507f1f77bcf86cd799440022');
    expect(state.items.some((i) => i.id === '507f1f77bcf86cd799440011')).toBe(false);
  });

  it('permanentDeleteItem records the id so a streaming trash page does not reintroduce it', async () => {
    const racingId = '507f1f77bcf86cd799440055';

    let resolvePage2: (value: unknown) => void = () => {};
    const page2Promise = new Promise<unknown>((resolve) => {
      resolvePage2 = resolve;
    });

    vi.mocked(listTrashApi).mockImplementation((params) => {
      const page = params?.page ?? 1;
      if (page === 1) {
        return Promise.resolve({
          data: {
            success: true,
            data: [
              makeRawItemResponse({
                _id: '507f1f77bcf86cd799440044',
                deletedAt: '2024-01-02T00:00:00Z',
              }),
            ],
            pagination: { page: 1, limit: 200, total: 2, totalPages: 2 },
          },
        } as unknown as Awaited<ReturnType<typeof listTrashApi>>);
      }
      return page2Promise as Promise<Awaited<ReturnType<typeof listTrashApi>>>;
    });

    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );

    vi.mocked(permanentDeleteApi).mockResolvedValue({
      data: { success: true },
    } as unknown as Awaited<ReturnType<typeof permanentDeleteApi>>);

    const fetchPromise = useVaultStore.getState().fetchTrashItems();
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    await new Promise<void>((resolve) => setTimeout(resolve, 0));

    await useVaultStore.getState().permanentDeleteItem(racingId);

    resolvePage2({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: racingId, deletedAt: '2024-01-02T00:00:00Z' })],
        pagination: { page: 2, limit: 200, total: 2, totalPages: 2 },
      },
    });

    await fetchPromise;

    expect(useVaultStore.getState().trashItems.some((i) => i.id === racingId)).toBe(false);
  });

  it('emptyTrash mid-stream prevents page 2 from resurrecting an already-rendered row', async () => {
    // Multi-page fetchTrashItems: page 1 lands and renders one row, the
    // user clicks "empty trash" — page 2 is still in flight and must NOT
    // re-append the row that was visible when empty was clicked.

    const page1Id = 'trash-page1';

    let resolvePage2: (value: unknown) => void = () => {};
    const page2Promise = new Promise<unknown>((resolve) => {
      resolvePage2 = resolve;
    });

    vi.mocked(listTrashApi).mockImplementation((params) => {
      const page = params?.page ?? 1;
      if (page === 1) {
        return Promise.resolve({
          data: {
            success: true,
            data: [makeRawItemResponse({ _id: page1Id, deletedAt: '2024-01-02T00:00:00Z' })],
            pagination: { page: 1, limit: 200, total: 2, totalPages: 2 },
          },
        } as unknown as Awaited<ReturnType<typeof listTrashApi>>);
      }
      return page2Promise as Promise<Awaited<ReturnType<typeof listTrashApi>>>;
    });

    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );

    vi.mocked(emptyTrashApi).mockResolvedValue({
      data: { success: true },
    } as unknown as Awaited<ReturnType<typeof emptyTrashApi>>);

    // Start the fetch. Page 1 lands almost immediately because the mock
    // returns synchronously; flush microtasks until the page-1 append has
    // settled (`await new Promise(setTimeout)` yields one full task tick).
    const fetchPromise = useVaultStore.getState().fetchTrashItems();
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    await new Promise<void>((resolve) => setTimeout(resolve, 0));

    // Page 1 is now in state; user clicks empty.
    expect(useVaultStore.getState().trashItems.some((i) => i.id === page1Id)).toBe(true);
    await useVaultStore.getState().emptyTrash();

    // Resolve page 2; it re-includes page1Id (e.g. server pagination
    // hadn't yet observed the empty). The filter must drop it.
    resolvePage2({
      data: {
        success: true,
        data: [makeRawItemResponse({ _id: page1Id, deletedAt: '2024-01-02T00:00:00Z' })],
        pagination: { page: 2, limit: 200, total: 2, totalPages: 2 },
      },
    });

    await fetchPromise;

    expect(useVaultStore.getState().trashItems.some((i) => i.id === page1Id)).toBe(false);
  });
});

// =========================================================================
// T22 — generation guards on offline decryption & cache writes
// (+ a folders generation counter)
// =========================================================================

describe('T22 — generation guards on offline decryption & cache writes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
    // Default: decrypt name → 'name', data → valid JSON login record.
    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );
  });

  const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

  describe('offline paths', () => {
    beforeEach(() => {
      Object.defineProperty(navigator, 'onLine', { configurable: true, value: false });
    });
    afterEach(() => {
      Object.defineProperty(navigator, 'onLine', { configurable: true, value: true });
    });

    it('fetchItems offline: a lock/clearStore before the cached decrypt resolves does NOT repopulate items', async () => {
      setupUnlockedVault();
      vi.mocked(listItemsApi).mockRejectedValue(new Error('offline'));

      // Cached read resolves only when the test allows it, so we can clear the
      // store mid-flight (simulating a lock/logout during a slow offline decrypt).
      let resolveCached: (v: unknown) => void = () => {};
      const cachedPromise = new Promise<unknown>((resolve) => {
        resolveCached = resolve;
      });
      vi.mocked(offlineCache.getCachedItems).mockReturnValue(
        cachedPromise as unknown as ReturnType<typeof offlineCache.getCachedItems>,
      );

      const fetchPromise = useVaultStore.getState().fetchItems();
      await tick(); // let the fetch reach the offline getCachedItems await

      // Lock/logout would call clearStore() — it bumps the generation counter.
      useVaultStore.getState().clearStore();

      resolveCached([makeRawItemResponse()]);
      await fetchPromise;

      // The stale offline decrypt must NOT write plaintext back into the
      // just-cleared store.
      expect(useVaultStore.getState().items).toEqual([]);
    });

    it('fetchItems offline: without supersession, cached items ARE decrypted and shown', async () => {
      setupUnlockedVault();
      vi.mocked(listItemsApi).mockRejectedValue(new Error('offline'));
      vi.mocked(offlineCache.getCachedItems).mockResolvedValue([
        makeRawItemResponse({ _id: '507f1f77bcf86cd799439021' }),
      ] as never);

      await useVaultStore.getState().fetchItems();

      expect(useVaultStore.getState().items).toHaveLength(1);
      expect(useVaultStore.getState().items[0]?.id).toBe('507f1f77bcf86cd799439021');
    });

    it('fetchFolders offline: a clearStore before the cached decrypt resolves does NOT repopulate folders', async () => {
      setupUnlockedVault();
      vi.mocked(listFoldersApi).mockRejectedValue(new Error('offline'));

      let resolveCached: (v: unknown) => void = () => {};
      const cachedPromise = new Promise<unknown>((resolve) => {
        resolveCached = resolve;
      });
      vi.mocked(offlineCache.getCachedFolders).mockReturnValue(
        cachedPromise as unknown as ReturnType<typeof offlineCache.getCachedFolders>,
      );

      const fetchPromise = useVaultStore.getState().fetchFolders();
      await tick();

      useVaultStore.getState().clearStore();

      resolveCached([makeRawFolderResponse()]);
      await fetchPromise;

      expect(useVaultStore.getState().folders).toEqual([]);
    });

    it('fetchFolders offline: without supersession, cached folders ARE decrypted and shown', async () => {
      setupUnlockedVault();
      vi.mocked(listFoldersApi).mockRejectedValue(new Error('offline'));
      vi.mocked(offlineCache.getCachedFolders).mockResolvedValue([
        makeRawFolderResponse({ _id: '507f1f77bcf86cd799439031' }),
      ] as never);

      await useVaultStore.getState().fetchFolders();

      expect(useVaultStore.getState().folders).toHaveLength(1);
      expect(useVaultStore.getState().folders[0]?.id).toBe('507f1f77bcf86cd799439031');
    });
  });

  describe('online paths', () => {
    it('fetchFolders online: a clearStore before the response resolves does NOT repopulate folders or write the cache', async () => {
      setupUnlockedVault();

      let resolveFolders: (v: unknown) => void = () => {};
      const foldersPromise = new Promise<unknown>((resolve) => {
        resolveFolders = resolve;
      });
      vi.mocked(listFoldersApi).mockReturnValue(
        foldersPromise as unknown as ReturnType<typeof listFoldersApi>,
      );

      const fetchPromise = useVaultStore.getState().fetchFolders();
      await tick(); // reach the listFoldersApi await

      useVaultStore.getState().clearStore();

      resolveFolders({
        data: { success: true, data: [makeRawFolderResponse()] },
      });
      await fetchPromise;

      expect(useVaultStore.getState().folders).toEqual([]);
      // F10: the fire-and-forget cache write must not run after clearStore,
      // otherwise ciphertext would be re-persisted after offlineCache.clear().
      expect(vi.mocked(offlineCache.cacheFolders)).not.toHaveBeenCalled();
    });

    it('fetchFolders online: normal flow populates folders and writes the offline cache', async () => {
      setupUnlockedVault();
      vi.mocked(listFoldersApi).mockResolvedValue({
        data: { success: true, data: [makeRawFolderResponse()] },
      } as unknown as Awaited<ReturnType<typeof listFoldersApi>>);

      await useVaultStore.getState().fetchFolders();

      expect(useVaultStore.getState().folders).toHaveLength(1);
      expect(vi.mocked(offlineCache.cacheFolders)).toHaveBeenCalledTimes(1);
    });

    it('fetchItems online: a clearStore before the page resolves does NOT write the items cache', async () => {
      setupUnlockedVault();

      let resolvePage: (v: unknown) => void = () => {};
      const pagePromise = new Promise<unknown>((resolve) => {
        resolvePage = resolve;
      });
      vi.mocked(listItemsApi).mockReturnValue(
        pagePromise as unknown as ReturnType<typeof listItemsApi>,
      );

      const fetchPromise = useVaultStore.getState().fetchItems();
      await tick();

      useVaultStore.getState().clearStore();

      resolvePage({
        data: {
          success: true,
          data: [makeRawItemResponse()],
          pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
        },
      });
      await fetchPromise;

      expect(useVaultStore.getState().items).toEqual([]);
      expect(vi.mocked(offlineCache.cacheItems)).not.toHaveBeenCalled();
    });
  });
});

// =========================================================================
// decryptExportResponse — the plaintext-export decryption bridge (Phase 10)
// =========================================================================

describe('decryptExportResponse', () => {
  const vaultKey = {} as CryptoKey;

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('decrypts items and folders from the authoritative export response', async () => {
    vi.mocked(cryptoService.decryptData)
      // item: name then data
      .mockResolvedValueOnce('My Login')
      .mockResolvedValueOnce(
        JSON.stringify({ username: 'alice', password: 'pw', uris: [], customFields: [] }),
      )
      // folder: name
      .mockResolvedValueOnce('Work');

    const response = {
      items: [makeRawItemResponse()],
      folders: [makeRawFolderResponse()],
      metadata: { exportDate: '2024-01-01T00:00:00Z', version: '0.4.0', itemCount: 1 },
    };

    const { items, folders } = await decryptExportResponse(
      response as unknown as import('@hvault/shared').ExportResponse,
      vaultKey,
    );

    expect(items).toHaveLength(1);
    expect(items[0]!.name).toBe('My Login');
    expect(isUndecodableData(items[0]!.data)).toBe(false);
    expect(folders).toHaveLength(1);
    expect(folders[0]!.name).toBe('Work');
  });

  it('turns an item that cannot be decrypted into an undecodable placeholder (never dropping it)', async () => {
    // The single decryptData call (item name) rejects, so decryptItem throws.
    vi.mocked(cryptoService.decryptData).mockRejectedValueOnce(new Error('GCM tag mismatch'));

    const raw = makeRawItemResponse({ _id: 'aabbccddeeff001122334455' });
    const response = {
      items: [raw],
      folders: [],
      metadata: { exportDate: '2024-01-01T00:00:00Z', version: '0.4.0', itemCount: 1 },
    };

    const { items } = await decryptExportResponse(
      response as unknown as import('@hvault/shared').ExportResponse,
      vaultKey,
    );

    // Reported (present), not silently dropped — and flagged undecodable so
    // toPortableItems reports it in `skipped`.
    expect(items).toHaveLength(1);
    expect(items[0]!.id).toBe('aabbccddeeff001122334455');
    expect(items[0]!.name).toBe('');
    expect(isUndecodableData(items[0]!.data)).toBe(true);
  });

  it('drops an undecryptable folder from the path set and logs it', async () => {
    vi.mocked(cryptoService.decryptData).mockRejectedValueOnce(new Error('folder cipher invalid'));

    const response = {
      items: [],
      folders: [makeRawFolderResponse()],
      metadata: { exportDate: '2024-01-01T00:00:00Z', version: '0.4.0', itemCount: 0 },
    };

    const { items, folders } = await decryptExportResponse(
      response as unknown as import('@hvault/shared').ExportResponse,
      vaultKey,
    );

    expect(items).toHaveLength(0);
    expect(folders).toHaveLength(0);
    expect(vi.mocked(logger.warn)).toHaveBeenCalled();
  });
});

describe('a vault-list walk ends where the vault does, and a failed refresh keeps the list', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
    setupUnlockedVault();
    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );
  });

  /** A server whose vault is `totalPages` pages of one item each. */
  function pages(totalPages: number, prefix: string) {
    return (params?: { page?: number }) => {
      const page = params?.page ?? 1;
      return Promise.resolve({
        data: {
          success: true,
          data: [
            makeRawItemResponse({
              _id: `${prefix}${String(page).padStart(24 - prefix.length, '0')}`,
              ...(prefix === 't' ? { deletedAt: '2024-01-02T00:00:00Z' } : {}),
            }),
          ],
          pagination: { page, limit: 200, total: totalPages, totalPages },
        },
      } as unknown);
    };
  }

  const refused = () =>
    Object.assign(new Error('Request failed with status code 429'), {
      isAxiosError: true,
      response: { status: 429, headers: { 'retry-after': '600' }, data: { message: 'Too many' } },
    });

  it('a vault of exactly MAX_PAGES pages loads whole, with no "may be missing" warning', async () => {
    vi.mocked(listItemsApi).mockImplementation(pages(50, 'i') as never);
    vi.mocked(listTrashApi).mockImplementation(pages(50, 't') as never);

    await useVaultStore.getState().fetchItems();
    await useVaultStore.getState().fetchTrashItems();

    const state = useVaultStore.getState();
    expect(vi.mocked(listItemsApi)).toHaveBeenCalledTimes(50);
    expect(state.items).toHaveLength(50);
    expect(state.trashItems).toHaveLength(50);
    expect(state.lastDecryptionError).toBeNull();
  });

  it('a refresh refused on its first page leaves the list the user was looking at', async () => {
    vi.mocked(listItemsApi).mockImplementation(pages(2, 'i') as never);
    await useVaultStore.getState().fetchItems();
    const before = useVaultStore.getState();
    expect(before.items).toHaveLength(2);

    vi.mocked(listItemsApi).mockRejectedValueOnce(refused() as never);
    await expect(useVaultStore.getState().fetchItems()).rejects.toThrow(/429/);

    const after = useVaultStore.getState();
    expect(after.items.map((item) => item.id)).toEqual(before.items.map((item) => item.id));
    expect(after.itemsTotal).toBe(before.itemsTotal);
    expect(after.itemsLoading).toBe(false);
  });

  it('a refresh that fails part-way leaves the previous list, never a truncated one', async () => {
    vi.mocked(listItemsApi).mockImplementation(pages(3, 'i') as never);
    await useVaultStore.getState().fetchItems();
    const before = useVaultStore.getState().items.map((item) => item.id);
    expect(before).toHaveLength(3);

    const second = pages(3, 'n');
    vi.mocked(listItemsApi).mockImplementation(((params?: { page?: number }) =>
      (params?.page ?? 1) === 1 ? second(params) : Promise.reject(refused())) as never);
    await expect(useVaultStore.getState().fetchItems()).rejects.toThrow(/429/);

    // Every row the user was looking at is still there (none truncated away), and
    // so is the row the failed walk did load (fresher than anything kept).
    const after = useVaultStore.getState().items.map((item) => item.id);
    expect(after).toEqual(expect.arrayContaining(before));
    expect(after).toContain('n00000000000000000000001');
    expect(after).toHaveLength(before.length + 1);
  });

  it('the trash keeps its list the same way', async () => {
    vi.mocked(listTrashApi).mockImplementation(pages(2, 't') as never);
    await useVaultStore.getState().fetchTrashItems();
    const before = useVaultStore.getState().trashItems.map((item) => item.id);
    expect(before).toHaveLength(2);

    vi.mocked(listTrashApi).mockRejectedValueOnce(refused() as never);
    await expect(useVaultStore.getState().fetchTrashItems()).rejects.toThrow(/429/);

    expect(useVaultStore.getState().trashItems.map((item) => item.id)).toEqual(before);
  });

  it('a trash refresh that fails part-way keeps the previous rows, except one purged meanwhile', async () => {
    vi.mocked(listTrashApi).mockImplementation(pages(3, 't') as never);
    await useVaultStore.getState().fetchTrashItems();
    expect(useVaultStore.getState().trashItems).toHaveLength(3);

    // Page 1 of the refresh answers with a fresh row; page 2 waits, then fails.
    let fail!: () => void;
    const secondPage = new Promise<never>((_resolve, reject) => {
      fail = () => reject(refused());
    });
    const fresh = pages(3, 'u');
    let asked = 0;
    vi.mocked(listTrashApi).mockImplementation(((params?: { page?: number }) => {
      asked += 1;
      return (params?.page ?? 1) === 1 ? fresh(params) : secondPage;
    }) as never);
    const run = useVaultStore.getState().fetchTrashItems();
    await vi.waitFor(() => {
      expect(asked).toBeGreaterThanOrEqual(2);
    });
    // While page 2 is outstanding, a previous trash row is purged for good.
    vi.mocked(permanentDeleteApi).mockResolvedValueOnce({ data: { success: true } } as never);
    await useVaultStore.getState().permanentDeleteItem('t00000000000000000000002');
    fail();
    await expect(run).rejects.toThrow(/429/);

    expect(useVaultStore.getState().trashItems.map((item) => item.id)).toEqual([
      'u00000000000000000000001',
      't00000000000000000000001',
      't00000000000000000000003',
    ]);
  });

  it('a lock while a trash page is in flight leaves the trash empty when it lands', async () => {
    let answer!: () => void;
    const page = pages(2, 't');
    vi.mocked(listTrashApi).mockImplementation(
      ((params?: { page?: number }) =>
        new Promise((resolve) => {
          answer = () => resolve(page(params) as never);
        })) as never,
    );
    const run = useVaultStore.getState().fetchTrashItems();
    await vi.waitFor(() => {
      expect(vi.mocked(listTrashApi)).toHaveBeenCalledTimes(1);
    });

    useVaultStore.getState().clearStore();
    answer();
    await run.catch(() => undefined);

    expect(useVaultStore.getState().trashItems).toEqual([]);
    expect(vi.mocked(listTrashApi)).toHaveBeenCalledTimes(1);
    // Nothing a lock has closed is decrypted afterwards with the key it held.
    expect(vi.mocked(cryptoService.decryptData)).not.toHaveBeenCalled();
  });

  it('a lock while a trash page is being decrypted leaves the trash empty when it finishes', async () => {
    vi.mocked(listTrashApi).mockImplementation(pages(2, 't') as never);
    let decrypted!: () => void;
    const gate = new Promise<void>((resolve) => {
      decrypted = resolve;
    });
    vi.mocked(cryptoService.decryptData).mockImplementation(async (enc) => {
      await gate;
      return typeof enc === 'string' && enc.includes('name')
        ? 'name'
        : JSON.stringify({ username: 'u' });
    });
    const run = useVaultStore.getState().fetchTrashItems();
    await vi.waitFor(() => {
      expect(vi.mocked(cryptoService.decryptData)).toHaveBeenCalled();
    });

    useVaultStore.getState().clearStore();
    decrypted();
    await run.catch(() => undefined);

    expect(useVaultStore.getState().trashItems).toEqual([]);
    expect(vi.mocked(listTrashApi)).toHaveBeenCalledTimes(1);
  });

  it('a FIRST load that fails shows what it got (there is no previous list to keep)', async () => {
    const first = pages(2, 'i');
    vi.mocked(listItemsApi).mockImplementation(((params?: { page?: number }) =>
      (params?.page ?? 1) === 1 ? first(params) : Promise.reject(refused())) as never);

    await expect(useVaultStore.getState().fetchItems()).rejects.toThrow(/429/);

    expect(useVaultStore.getState().items).toHaveLength(1);
  });
});

describe('a refresh loses no change made while it ran, whether it completes or fails part-way', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
    setupUnlockedVault();
    vi.mocked(cryptoService.decryptData).mockImplementation((enc) =>
      Promise.resolve(
        typeof enc === 'string' && enc.includes('name')
          ? 'name'
          : JSON.stringify({ username: 'u' }),
      ),
    );
  });

  const ID = (n: number) => `0000000000000000000000${String(n).padStart(2, '0')}`;
  const FOLDER = 'f00000000000000000000001';
  const OTHER_FOLDER = 'f00000000000000000000002';

  const refused = () =>
    Object.assign(new Error('Request failed with status code 429'), {
      isAxiosError: true,
      response: { status: 429, headers: { 'retry-after': '600' }, data: { message: 'Too many' } },
    });

  /** A page of one stored row, as the list route answers it. */
  function page(n: number, totalPages: number, row: Record<string, unknown>) {
    return Promise.resolve({
      data: {
        success: true,
        data: [makeRawItemResponse(row)],
        pagination: { page: n, limit: 200, total: totalPages, totalPages },
      },
    } as unknown as Awaited<ReturnType<typeof listItemsApi>>);
  }

  async function loadPreviousList(): Promise<void> {
    const rows = [{ _id: ID(1) }, { _id: ID(2) }, { _id: ID(3) }, { _id: ID(4), folderId: FOLDER }];
    vi.mocked(listItemsApi).mockImplementation((params) =>
      page(params?.page ?? 1, rows.length, rows[(params?.page ?? 1) - 1]!),
    );
    vi.mocked(listTrashApi).mockImplementation(() =>
      Promise.resolve({
        data: {
          success: true,
          data: [makeRawItemResponse({ _id: ID(9), deletedAt: '2024-01-02T00:00:00Z' })],
          pagination: { page: 1, limit: 200, total: 1, totalPages: 1 },
        },
      } as unknown as Awaited<ReturnType<typeof listTrashApi>>),
    );
    await useVaultStore.getState().fetchItems();
    await useVaultStore.getState().fetchTrashItems();
    expect(useVaultStore.getState().items.map((item) => item.id)).toEqual([
      ID(1),
      ID(2),
      ID(3),
      ID(4),
    ]);
  }

  /** Starts a refresh whose first page answers and whose second waits for `fail()`. */
  function refreshFailingOnPage2() {
    let fail!: () => void;
    const secondPage = new Promise<never>((_resolve, reject) => {
      fail = () => reject(refused());
    });
    let asked = 0;
    vi.mocked(listItemsApi).mockImplementation((params) => {
      asked += 1;
      return (params?.page ?? 1) === 1
        ? page(1, 4, { _id: ID(1), favorite: true })
        : (secondPage as never);
    });
    const run = useVaultStore.getState().fetchItems();
    return { run, fail, pageTwoAsked: () => asked >= 2 };
  }

  it('keeps every create, edit, restore, delete and folder delete made during the failed walk', async () => {
    await loadPreviousList();
    const walk = refreshFailingOnPage2();
    await vi.waitFor(() => {
      expect(walk.pageTwoAsked()).toBe(true);
    });

    // While page 2 is outstanding: an edit of a row the walk has not reloaded...
    vi.mocked(updateItemApi).mockResolvedValueOnce({
      data: { success: true, data: { updatedAt: '2025-01-01T00:00:00Z' } },
    } as never);
    await useVaultStore.getState().updateItemMeta(ID(2), { tags: ['edited'] });
    // ...a delete of another...
    vi.mocked(deleteItemApi).mockResolvedValueOnce({ data: { success: true } } as never);
    await useVaultStore.getState().deleteItem(ID(3));
    // ...a folder deleted with its members...
    vi.mocked(deleteFolderApi).mockResolvedValueOnce({ data: { success: true } } as never);
    await useVaultStore.getState().deleteFolder(FOLDER, 'delete');
    // ...a row restored from the trash, and a row created.
    vi.mocked(restoreItemApi).mockResolvedValueOnce({
      data: { success: true, data: makeRawItemResponse({ _id: ID(9) }) },
    } as never);
    await useVaultStore.getState().restoreItem(ID(9));
    const created = { ...useVaultStore.getState().items[0]!, id: ID(7) };
    useVaultStore.setState((state) => ({ items: [created, ...state.items] }));

    walk.fail();
    await expect(walk.run).rejects.toThrow(/429/);

    const items = useVaultStore.getState().items;
    expect(new Set(items.map((item) => item.id))).toEqual(new Set([ID(1), ID(2), ID(7), ID(9)]));
    // The reloaded row is the fresh one, and the edit of the not-yet-reloaded row stands.
    expect(items.find((item) => item.id === ID(1))?.favorite).toBe(true);
    expect(items.find((item) => item.id === ID(2))?.tags).toEqual(['edited']);
    // Negative: the deleted row and the deleted folder's member do not come back.
    expect(items.some((item) => item.id === ID(3))).toBe(false);
    expect(items.some((item) => item.id === ID(4))).toBe(false);
    expect(useVaultStore.getState().itemsTotal).toBe(items.length);
  });

  it('a full edit and a rename of rows the failed walk had not reloaded both stand', async () => {
    await loadPreviousList();
    const walk = refreshFailingOnPage2();
    await vi.waitFor(() => {
      expect(walk.pageTwoAsked()).toBe(true);
    });
    vi.mocked(cryptoService.encryptDataWithAad).mockResolvedValue({
      encrypted: 'sealed',
      iv: 'sealed-iv',
      tag: 'sealed-tag',
    });

    // A full edit (a password change, say) of a row not yet reloaded: the store
    // reads its stored type from the server, and the server answers the new row.
    vi.mocked(getItemApi).mockResolvedValueOnce({
      data: { success: true, data: makeRawItemResponse({ _id: ID(2) }) },
    } as never);
    vi.mocked(updateItemApi).mockResolvedValueOnce({
      data: {
        success: true,
        data: makeRawItemResponse({ _id: ID(2), updatedAt: '2025-02-02T00:00:00Z' }),
      },
    } as never);
    await useVaultStore.getState().updateItem(ID(2), 'login', 'name', { username: 'u2' });
    // A rename of another.
    vi.mocked(updateItemApi).mockResolvedValueOnce({
      data: { success: true, data: { updatedAt: '2025-03-03T00:00:00Z' } },
    } as never);
    await useVaultStore.getState().renameItem(ID(3), 'Renamed');

    walk.fail();
    await expect(walk.run).rejects.toThrow(/429/);

    const items = useVaultStore.getState().items;
    expect(items.find((item) => item.id === ID(2))?.updatedAt).toBe('2025-02-02T00:00:00Z');
    expect(items.find((item) => item.id === ID(3))?.name).toBe('Renamed');
    // Negative: the untouched carried row is the previous one, unchanged.
    expect(items.find((item) => item.id === ID(4))?.name).toBe('name');
  });

  it('a folder deleted with "move" during the failed walk re-parents the rows it had not reloaded', async () => {
    await loadPreviousList();
    const walk = refreshFailingOnPage2();
    await vi.waitFor(() => {
      expect(walk.pageTwoAsked()).toBe(true);
    });
    vi.mocked(deleteFolderApi).mockResolvedValueOnce({ data: { success: true } } as never);
    await useVaultStore.getState().deleteFolder(FOLDER, 'move');

    walk.fail();
    await expect(walk.run).rejects.toThrow(/429/);

    const moved = useVaultStore.getState().items.find((item) => item.id === ID(4));
    expect(moved).toBeDefined();
    expect(moved?.folderId).toBeUndefined();
  });

  it('two edits of one row during the failed walk both stand, applied in order', async () => {
    await loadPreviousList();
    const walk = refreshFailingOnPage2();
    await vi.waitFor(() => {
      expect(walk.pageTwoAsked()).toBe(true);
    });

    vi.mocked(updateItemApi).mockResolvedValueOnce({
      data: { success: true, data: { updatedAt: '2025-04-01T00:00:00Z' } },
    } as never);
    await useVaultStore.getState().updateItemMeta(ID(2), { tags: ['first'] });
    vi.mocked(updateItemApi).mockResolvedValueOnce({
      data: { success: true, data: { updatedAt: '2025-04-02T00:00:00Z' } },
    } as never);
    await useVaultStore.getState().updateItemMeta(ID(2), { favorite: true });

    walk.fail();
    await expect(walk.run).rejects.toThrow(/429/);

    const row = useVaultStore.getState().items.find((item) => item.id === ID(2));
    // Neither edit replaced the other: the second is applied on top of the first.
    expect(row?.tags).toEqual(['first']);
    expect(row?.favorite).toBe(true);
    expect(row?.updatedAt).toBe('2025-04-02T00:00:00Z');
  });

  it('a row moved out of a folder that is then deleted stays, in the folder it was moved to', async () => {
    await loadPreviousList();
    const walk = refreshFailingOnPage2();
    await vi.waitFor(() => {
      expect(walk.pageTwoAsked()).toBe(true);
    });
    await moveOutThenDeleteFolder();

    walk.fail();
    await expect(walk.run).rejects.toThrow(/429/);

    const kept = useVaultStore.getState().items.find((item) => item.id === ID(4));
    expect(kept?.folderId).toBe(OTHER_FOLDER);
  });

  /** A refresh whose only page was read before whatever happens until `answer()`. */
  function refreshReadEarly(rows: Record<string, unknown>[]) {
    let answer!: () => void;
    vi.mocked(listItemsApi).mockImplementation(
      () =>
        new Promise((resolve) => {
          answer = () => {
            resolve({
              data: {
                success: true,
                data: rows.map((row) => makeRawItemResponse(row)),
                pagination: { page: 1, limit: 200, total: rows.length, totalPages: 1 },
              },
            } as unknown as Awaited<ReturnType<typeof listItemsApi>>);
          };
        }),
    );
    const run = useVaultStore.getState().fetchItems();
    return async () => {
      answer();
      await run;
      return useVaultStore.getState().items;
    };
  }

  const changed = (updatedAt: string, row: Record<string, unknown> = {}) => {
    vi.mocked(updateItemApi).mockResolvedValueOnce({
      data: { success: true, data: { ...row, updatedAt } },
    } as never);
  };

  async function moveOutThenDeleteFolder(): Promise<void> {
    changed('2025-05-01T00:00:00Z');
    await useVaultStore.getState().updateItemMeta(ID(4), { folderId: OTHER_FOLDER });
    vi.mocked(deleteFolderApi).mockResolvedValueOnce({ data: { success: true } } as never);
    await useVaultStore.getState().deleteFolder(FOLDER, 'delete');
  }

  it('a page read before an edit, a rename or a favourite does not bring the old row back', async () => {
    const finish = refreshReadEarly([
      { _id: ID(1) },
      { _id: ID(2) },
      { _id: ID(3) },
      { _id: ID(4) },
    ]);
    vi.mocked(cryptoService.encryptDataWithAad).mockResolvedValue({
      encrypted: 'sealed',
      iv: 'sealed-iv',
      tag: 'sealed-tag',
    });
    vi.mocked(getItemApi).mockResolvedValueOnce({
      data: { success: true, data: makeRawItemResponse({ _id: ID(1) }) },
    } as never);
    changed('2025-02-02T00:00:00Z', makeRawItemResponse({ _id: ID(1), dataIv: 'edited-iv' }));
    await useVaultStore.getState().updateItem(ID(1), 'login', 'name', { username: 'u' });
    changed('2025-02-03T00:00:00Z');
    await useVaultStore.getState().renameItem(ID(2), 'Renamed');
    changed('2025-02-04T00:00:00Z');
    await useVaultStore.getState().updateItemMeta(ID(3), { favorite: true, tags: ['mine'] });

    const items = await finish();

    expect(items.map((item) => item.id)).toEqual([ID(1), ID(2), ID(3), ID(4)]);
    // The next edit of the first row starts from what was stored, history included.
    expect(items[0]?._raw.dataIv).toBe('edited-iv');
    expect(items[1]?.name).toBe('Renamed');
    expect(items[2]).toMatchObject({ favorite: true, tags: ['mine'] });
    // Negative: a row nobody touched is exactly the one that was read.
    expect(items[3]).toMatchObject({ name: 'name', favorite: false, tags: [] });
    expect(items[3]?.updatedAt).toBe('2024-01-01T00:00:00Z');
  });

  it('a page read before a folder was deleted follows what happened to its members', async () => {
    const trashed = refreshReadEarly([{ _id: ID(1) }, { _id: ID(4), folderId: FOLDER }]);
    vi.mocked(deleteFolderApi).mockResolvedValue({ data: { success: true } } as never);
    await useVaultStore.getState().deleteFolder(FOLDER, 'delete');
    expect((await trashed()).map((item) => item.id)).toEqual([ID(1)]);

    const moved = refreshReadEarly([{ _id: ID(1) }, { _id: ID(4), folderId: FOLDER }]);
    await useVaultStore.getState().deleteFolder(FOLDER, 'move');
    const items = await moved();
    expect(items.map((item) => item.id)).toEqual([ID(1), ID(4)]);
    expect(items[1]?.folderId).toBeUndefined();

    const leftFirst = refreshReadEarly([{ _id: ID(4), folderId: FOLDER }]);
    await moveOutThenDeleteFolder();
    expect((await leftFirst())[0]?.folderId).toBe(OTHER_FOLDER);
  });

  it.each([
    { when: 'changed again elsewhere since', updatedAt: '2025-06-02T00:00:00Z' },
    // The answer to the change says nothing about a third party's change just before it.
    { when: 'which already includes it', updatedAt: '2025-06-01T00:00:00Z' },
  ])('a row read after the change, $when, is shown as it was read', async ({ updatedAt }) => {
    const finish = refreshReadEarly([
      { _id: ID(1), favorite: false, tags: ['elsewhere'], updatedAt },
    ]);
    changed('2025-06-01T00:00:00Z');
    await useVaultStore.getState().updateItemMeta(ID(1), { favorite: true });

    expect((await finish())[0]).toMatchObject({ favorite: false, tags: ['elsewhere'], updatedAt });
  });

  it('a refresh that ends on the offline copy keeps the changes made while it ran', async () => {
    let drop!: () => void;
    vi.mocked(listItemsApi).mockImplementation(
      () =>
        new Promise((_resolve, reject) => {
          drop = () => {
            reject(new Error('Network Error'));
          };
        }),
    );
    vi.mocked(offlineCache.getCachedItems).mockResolvedValueOnce([
      makeRawItemResponse({ _id: ID(1) }),
      makeRawItemResponse({ _id: ID(2) }),
      makeRawItemResponse({ _id: ID(3) }),
    ]);
    const run = useVaultStore.getState().fetchItems();
    changed('2025-07-01T00:00:00Z');
    await useVaultStore.getState().updateItemMeta(ID(1), { favorite: true });
    vi.mocked(deleteItemApi).mockResolvedValueOnce({ data: { success: true } } as never);
    await useVaultStore.getState().deleteItem(ID(2));

    const onLine = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
    try {
      drop();
      await run;
    } finally {
      onLine.mockRestore();
    }

    const { items, itemsTotal } = useVaultStore.getState();
    expect(items.map((item) => item.id)).toEqual([ID(1), ID(3)]);
    expect(items[0]?.favorite).toBe(true);
    expect(items[1]?.favorite).toBe(false);
    expect(itemsTotal).toBe(2);
  });

  it('a lock during a failing refresh leaves the list empty: nothing is restored into a cleared store', async () => {
    await loadPreviousList();
    const walk = refreshFailingOnPage2();
    await vi.waitFor(() => {
      expect(walk.pageTwoAsked()).toBe(true);
    });

    useVaultStore.getState().clearStore();
    walk.fail();
    await walk.run.catch(() => undefined);

    expect(useVaultStore.getState().items).toEqual([]);
  });
});

describe('deleting a folder with "move" re-parents its rows locally as the server does', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetVault();
    setupUnlockedVault();
  });

  it("members go to the deleted folder's own parent, not to the root", async () => {
    const parent = 'f00000000000000000000001';
    const child = 'f00000000000000000000002';
    useVaultStore.setState({
      folders: [
        { id: parent, name: 'Parent' },
        { id: child, name: 'Child', parentId: parent },
      ] as never,
      items: [
        { id: 'a', folderId: child, name: 'A' },
        { id: 'b', folderId: undefined, name: 'B' },
      ] as never,
    });
    vi.mocked(deleteFolderApi).mockResolvedValueOnce({ data: { success: true } } as never);

    await useVaultStore.getState().deleteFolder(child, 'move');

    const items = useVaultStore.getState().items;
    expect(items.find((item) => item.id === 'a')?.folderId).toBe(parent);
    // Negative: a row that was in no folder stays there.
    expect(items.find((item) => item.id === 'b')?.folderId).toBeUndefined();
  });
});
