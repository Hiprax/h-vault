/**
 * Which database a lock and a sign-out clear once the page has been reloaded.
 *
 * The browser keeps a copy of the encrypted entries in a database named after the
 * account. A sign-in names that account to `offlineCache`; a reload throws the
 * module's state away and keeps the session, so whatever follows (an unlock, a lock,
 * a sign-out from the lock screen) has to name the account again, or it clears another
 * database and leaves the copy behind.
 *
 * The auth store and `offlineCache` are real, on the `fake-indexeddb` engine, which
 * survives the "reload" as a browser's storage does. Mocked are the network, the key
 * derivation and the encrypted `localStorage`, whose content is handed over by hand.
 */

import 'fake-indexeddb/auto';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { openRawDatabase, withIndexedDB } from './indexeddbFailures.js';
import { accessTokenFor } from './support/accessTokens.js';
import { loadBeforeTests } from './support/loadBeforeTests.js';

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
      masterEncryptionKey: {} as CryptoKey,
      authKey: new ArrayBuffer(32),
    }),
    getAuthHash: vi.fn().mockReturnValue('mock-auth-hash'),
    decryptVaultKey: vi.fn().mockResolvedValue(new ArrayBuffer(32)),
    importVaultKey: vi.fn().mockResolvedValue({} as CryptoKey),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/api/authApi', () => ({
  registerApi: vi.fn(),
  loginApi: vi.fn(),
  login2faApi: vi.fn(),
  logoutApi: vi.fn().mockResolvedValue(undefined),
  lockApi: vi.fn().mockResolvedValue({ data: { success: true } }),
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  performTokenRefresh: vi.fn().mockResolvedValue('renewed-token'),
}));
vi.mock('../src/hooks/useUserSettings', () => ({ clearSettingsCache: vi.fn() }));

/** The database every session without a name used, which older versions also wrote to. */
const UNNAMED_DB = 'hvault-offline';
const STORES = [
  { name: 'items', keyPath: '_id' },
  { name: 'folders', keyPath: '_id' },
  { name: 'meta', keyPath: 'key' },
] as const;

const ITEMS = [{ _id: 'item-1', itemType: 'login', tags: ['bank'], encryptedData: 'sealed' }];
const FOLDERS = [{ _id: 'folder-1', encryptedName: 'sealed' }];

/** One page load: fresh module state over the storage earlier loads left. */
async function loadPage() {
  vi.resetModules();
  const { useAuthStore } = await import('../src/stores/authStore');
  const { UnlockSessionChangedError } = await import('../src/services/auth/unlockFailures');
  const { offlineCache, deriveUserHash } = await import('../src/services/offlineCache');
  const { loginApi } = await import('../src/services/api/authApi');
  const { cryptoService } = await import('../src/services/crypto/cryptoService');
  return {
    useAuthStore,
    UnlockSessionChangedError,
    offlineCache,
    deriveUserHash,
    loginApi,
    cryptoService,
  };
}
type Page = Awaited<ReturnType<typeof loadPage>>;

loadBeforeTests(loadPage, () => import('../src/services/crypto/vaultKeyFloor'));

let userSeq = 0;
let userId = '';
let accountDb = '';

/** Every row a database holds, read past the module under test. */
async function rowsIn(name: string): Promise<unknown[]> {
  const db = await openRawDatabase(name, 1, STORES);
  try {
    const rows = await Promise.all(
      STORES.map(
        (store) =>
          new Promise<unknown[]>((resolve, reject) => {
            const request = db.transaction(store.name).objectStore(store.name).getAll();
            request.onsuccess = () => resolve(request.result as unknown[]);
            request.onerror = () => reject(request.error ?? new Error('read failed'));
          }),
      ),
    );
    return rows.flat();
  } finally {
    db.close();
  }
}

async function plant(name: string, row: { _id: string }): Promise<void> {
  const db = await openRawDatabase(name, 1, STORES);
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction('items', 'readwrite');
    tx.objectStore('items').put(row);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('write failed'));
  });
  db.close();
}

/** Signs in for real and stores the offline copy, as opening the vault does. */
async function signInAndCache(): Promise<Page> {
  const page = await loadPage();
  vi.mocked(page.loginApi).mockResolvedValue({
    data: {
      success: true,
      data: {
        accessToken: accessTokenFor(userId),
        encryptedVaultKey: 'enc-vk',
        vaultKeyIv: 'vk-iv',
        vaultKeyTag: 'vk-tag',
        kdfIterations: 600_000,
        kdfAlgorithm: 'PBKDF2-SHA256',
      },
    },
  } as never);
  await page.useAuthStore.getState().login(`${userId}@example.com`, 'Master123!');
  await page.offlineCache.cacheItems(ITEMS);
  await page.offlineCache.cacheFolders(FOLDERS);
  // The copy is where the cases below look for it, or "empty" would prove nothing.
  expect(await rowsIn(accountDb)).toEqual(expect.arrayContaining([...ITEMS, ...FOLDERS]));
  return page;
}

/** Reloads: only what the store persists comes back, and the vault is locked. */
async function reload(from: Page): Promise<Page> {
  const { user, isAuthenticated, encryptedVaultKeyData, vaultKeyVersion, kdfIterations } =
    from.useAuthStore.getState();
  const page = await loadPage();
  page.useAuthStore.setState({
    user,
    isAuthenticated,
    encryptedVaultKeyData,
    vaultKeyVersion,
    kdfIterations,
    isLocked: true,
  });
  return page;
}

beforeEach(async () => {
  localStorage.clear();
  userSeq += 1;
  userId = `scope-user-${String(userSeq)}`;
  const { deriveUserHash } = await loadPage();
  accountDb = `${UNNAMED_DB}-${await deriveUserHash(userId)}`;
});

describe('the offline copy after a page reload', () => {
  it('an unlock reads the copy of the account again, and a lock then erases it', async () => {
    const page = await reload(await signInAndCache());

    await page.useAuthStore.getState().unlock('Master123!');
    expect(await page.offlineCache.getCachedItems()).toEqual(ITEMS);

    await page.useAuthStore.getState().lock();
    expect(await rowsIn(accountDb)).toEqual([]);
    expect(page.useAuthStore.getState().user?.userId).toBe(userId);
  });

  it('what an unlocked page stores goes to the database of the account, not to the unnamed one', async () => {
    const page = await reload(await signInAndCache());
    await page.useAuthStore.getState().unlock('Master123!');

    await page.offlineCache.cacheItems([{ _id: 'item-2' }]);

    expect(await page.offlineCache.getCachedItems()).toEqual([{ _id: 'item-2' }]);
    expect(await rowsIn(accountDb)).toContainEqual({ _id: 'item-2' });
    expect(await rowsIn(UNNAMED_DB)).toEqual([]);
  });

  it('a sign-out after an unlock erases it', async () => {
    const page = await reload(await signInAndCache());
    await page.useAuthStore.getState().unlock('Master123!');

    await page.useAuthStore.getState().logout();

    expect(await rowsIn(accountDb)).toEqual([]);
    expect(page.useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('a sign-out from the lock screen, with no unlock before it, erases it', async () => {
    const page = await reload(await signInAndCache());

    await page.useAuthStore.getState().logout();

    expect(await rowsIn(accountDb)).toEqual([]);
  });

  it.each([
    ['a lock that no unlock came before', (page: Page) => page.useAuthStore.getState().lock()],
    [
      'the end of the session that follows a sign-out in another tab',
      (page: Page) => page.useAuthStore.getState().endLocalSession('signed-out-elsewhere'),
    ],
  ])('%s erases it', async (_what, end) => {
    const page = await reload(await signInAndCache());

    await end(page);

    expect(await rowsIn(accountDb)).toEqual([]);
  });

  it('a sign-out also empties the unnamed database, and leaves another account alone', async () => {
    const page = await reload(await signInAndCache());
    const otherDb = `${UNNAMED_DB}-${await page.deriveUserHash('somebody-else')}`;
    await plant(UNNAMED_DB, { _id: 'left-by-an-older-version' });
    await plant(otherDb, { _id: 'not-mine' });

    await page.useAuthStore.getState().logout();

    expect(await rowsIn(UNNAMED_DB)).toEqual([]);
    expect(await rowsIn(otherDb)).toEqual([{ _id: 'not-mine' }]);
  });

  it('an unlock that ends after its session did leaves the cache on the account signed in since', async () => {
    const page = await reload(await signInAndCache());
    const otherDb = `${UNNAMED_DB}-${await page.deriveUserHash('signed-in-since')}`;
    // Opening the key takes a while; a sign-out and another sign-in fit into it.
    vi.mocked(page.cryptoService.decryptVaultKey).mockImplementationOnce(async () => {
      await page.useAuthStore.getState().logout();
      await page.offlineCache.setUser('signed-in-since');
      return new ArrayBuffer(32);
    });

    await expect(page.useAuthStore.getState().unlock('Master123!')).rejects.toBeInstanceOf(
      page.UnlockSessionChangedError,
    );
    await page.offlineCache.cacheItems([{ _id: 'of-the-other-account' }]);

    expect(await rowsIn(otherDb)).toContainEqual({ _id: 'of-the-other-account' });
    expect(await rowsIn(accountDb)).toEqual([]);
  });

  it.each([
    ['the account', () => accountDb, () => UNNAMED_DB],
    ['no account', () => UNNAMED_DB, () => accountDb],
  ])(
    'a refusal of the database of %s is reported, and the other is emptied',
    async (_whose, refused, other) => {
      const { offlineCache } = await loadPage();
      await plant(accountDb, { _id: 'a' });
      await plant(UNNAMED_DB, { _id: 'b' });
      const engine = indexedDB;
      const refusing = {
        open: (name: string, version?: number) => {
          if (name === refused()) throw new DOMException('Denied.', 'SecurityError');
          return engine.open(name, version);
        },
      };

      await withIndexedDB(refusing, async () => {
        await expect(offlineCache.clear(userId)).rejects.toMatchObject({
          type: 'permission_denied',
        });
      });

      expect(await rowsIn(other())).toEqual([]);
      expect(await rowsIn(refused())).toHaveLength(1);
    },
  );
});
