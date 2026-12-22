/**
 * A new item or folder is sent only by the session that sealed it.
 *
 * Sealing takes time, and the vault can lock, or another account can sign in on the
 * same tab, before it is done. The server derives the row's id from whoever sends the
 * request, so a row sealed for one account and stored under another opens for nobody,
 * and both accounts can be on vault-key generation 0, so no version check catches it.
 *
 * The crypto, the row ids, the vault store and the auth store are real; only the HTTP
 * calls and browser storage are stood in for. Each case holds the LAST seal before the
 * request, which is the last moment at which the session can still move.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  deriveRowId,
  type CreateFolderInput,
  type CreateVaultItemInput,
  type IFolderResponse,
  type IVaultItemResponse,
} from '@hvault/shared';

vi.hoisted(() => {
  // jsdom has no matchMedia and `uiStore` reads it at module scope.
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    value: (media: string) => ({
      matches: false,
      media,
      addEventListener: () => {},
      removeEventListener: () => {},
    }),
  });
});

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: () => false,
}));

vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    setUser: vi.fn().mockResolvedValue(undefined),
    clear: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/api/authApi', () => ({
  registerApi: vi.fn(),
  loginApi: vi.fn(),
  login2faApi: vi.fn(),
  logoutApi: vi.fn().mockResolvedValue({ data: { success: true } }),
  lockApi: vi.fn().mockResolvedValue({ data: { success: true } }),
}));

const { mockCreateItemApi, mockCreateFolderApi } = vi.hoisted(() => ({
  mockCreateItemApi: vi.fn(),
  mockCreateFolderApi: vi.fn(),
}));

vi.mock('../src/services/api/vaultApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/api/vaultApi')>()),
  createItemApi: mockCreateItemApi,
  createFolderApi: mockCreateFolderApi,
}));

import { SessionOwnershipError } from '../src/lib/sessionOwnership';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { decryptVaultField } from '../src/services/crypto/vaultField';
import { useAuthStore } from '../src/stores/authStore';
import { useUIStore } from '../src/stores/uiStore';
import { useVaultStore } from '../src/stores/vaultStore';
import { held, type Held } from './support/restoringSession';
import { freshVaultKey } from './support/vaultFieldSealer';
import { accessTokenFor } from './support/accessTokens.js';

const USER_A = '66c0f1a2b3c4d5e6f7a8b9a0';
const USER_B = '66c0f1a2b3c4d5e6f7a8b9b0';
const AT = '2026-12-22T10:00:00.000Z';
const LOGIN = { username: 'alice', password: 'correct horse' };

let keyA: CryptoKey;
let keyB: CryptoKey;

/** Unlock the vault as `userId`, on vault-key generation 0 like every new account. */
function signIn(userId: string, vaultKey: CryptoKey): void {
  useAuthStore.setState({
    accessToken: accessTokenFor(userId),
    user: { userId, email: `${userId}@example.com` },
    isAuthenticated: true,
    isLocked: false,
    vaultKey,
    mek: null,
    vaultKeyVersion: 0,
  });
}

/** The two rows this store creates, driven through one set of cases. */
const kinds = [
  {
    kind: 'item',
    seals: 2,
    api: mockCreateItemApi,
    create: () => useVaultStore.getState().createItem('login', 'Bank', LOGIN),
    listed: () => useVaultStore.getState().items.map((item) => item.name),
  },
  {
    kind: 'folder',
    seals: 1,
    api: mockCreateFolderApi,
    create: () => useVaultStore.getState().createFolder('Bank'),
    listed: () => useVaultStore.getState().folders.map((folder) => folder.name),
  },
] as const;

/**
 * Hold the `nth` seal once its ciphertext exists. `reached` settles when the write is
 * waiting there, so no case can pass because the session ended before it began.
 */
function holdSeal(nth: number): { reached: Promise<void>; release: () => void } {
  const real = cryptoService.encryptDataWithAad.bind(cryptoService);
  const reached: Held<void> = held();
  const gate: Held<void> = held();
  let seals = 0;
  vi.spyOn(cryptoService, 'encryptDataWithAad').mockImplementation(async (...args) => {
    const sealed = await real(...args);
    seals += 1;
    if (seals === nth) {
      reached.resolve();
      await gate.promise;
    }
    return sealed;
  });
  return { reached: reached.promise, release: () => gate.resolve() };
}

/** Answer a create as the server does: under the id it derives for the caller. */
function answerCreates(callerId: string): void {
  mockCreateItemApi.mockImplementation(async (body: CreateVaultItemInput) => ({
    data: {
      success: true,
      data: {
        ...body,
        _id: await deriveRowId(callerId, body.idNonce ?? ''),
        createdAt: AT,
        updatedAt: AT,
      } as unknown as IVaultItemResponse,
    },
  }));
  mockCreateFolderApi.mockImplementation(async (body: CreateFolderInput) => ({
    data: {
      success: true,
      data: {
        ...body,
        _id: await deriveRowId(callerId, body.idNonce ?? ''),
        createdAt: AT,
        updatedAt: AT,
      } as unknown as IFolderResponse,
    },
  }));
}

/** What a create settles with, so a held one can be asserted after its release. */
const outcomeOf = (work: Promise<void>): Promise<unknown> =>
  work.then(
    () => 'created',
    (error: unknown) => error,
  );

beforeEach(async () => {
  [keyA, keyB] = await Promise.all([freshVaultKey(), freshVaultKey()]);
  signIn(USER_A, keyA);
  answerCreates(USER_A);
});

afterEach(() => {
  vi.restoreAllMocks();
  mockCreateItemApi.mockReset();
  mockCreateFolderApi.mockReset();
  useVaultStore.getState().clearStore();
  useUIStore.getState().setStaleVaultKeyVersion(null);
});

describe.each(kinds)('creating a $kind', ({ seals, api, create, listed }) => {
  /** Nothing was sent, nothing was listed, and the caller got the one cancellation. */
  function expectNeverSent(outcome: unknown): void {
    expect(outcome).toBeInstanceOf(SessionOwnershipError);
    expect(outcome).toMatchObject({ kind: 'stale' });
    expect(api).not.toHaveBeenCalled();
    expect(listed()).toEqual([]);
    expect(useUIStore.getState().staleVaultKeyVersion).toBeNull();
  }

  it('sends nothing when another account signed in while it was being sealed', async () => {
    const seal = holdSeal(seals);
    const outcome = outcomeOf(create());
    await seal.reached;

    await useAuthStore.getState().logout();
    signIn(USER_B, keyB);
    seal.release();

    expectNeverSent(await outcome);
    // The next session is untouched by it.
    expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true, isLocked: false });
    expect(useAuthStore.getState().vaultKey).toBe(keyB);
  });

  it('sends nothing when a lock cleared the store, whatever key is held by then', async () => {
    const seal = holdSeal(seals);
    const outcome = outcomeOf(create());
    await seal.reached;

    // The part of a lock this store sees. The key handle is left alone, so only the
    // generation can say that a lock came between.
    useVaultStore.getState().clearStore();
    seal.release();

    expectNeverSent(await outcome);
  });

  it('sends nothing when the vault key was replaced in the same session', async () => {
    const seal = holdSeal(seals);
    const outcome = outcomeOf(create());
    await seal.reached;

    // A rotation finishing in this tab swaps the key and clears no store.
    useAuthStore.setState({ vaultKey: keyB });
    seal.release();

    expectNeverSent(await outcome);
  });

  it('is sent once, sealed to the id the server will give it, when only the access token was refreshed', async () => {
    const seal = holdSeal(seals);
    const outcome = outcomeOf(create());
    await seal.reached;

    useAuthStore.getState().setAccessToken(accessTokenFor(USER_A, 2));
    seal.release();

    expect(await outcome).toBe('created');
    expect(api).toHaveBeenCalledTimes(1);
    const body = api.mock.calls[0]?.[0] as CreateVaultItemInput;
    expect(body.vaultKeyVersion).toBe(0);
    const rowId = await deriveRowId(USER_A, body.idNonce ?? '');
    const name = { encrypted: body.encryptedName, iv: body.nameIv, tag: body.nameTag };
    const role = seals === 2 ? 'item.name' : 'folder.name';
    await expect(decryptVaultField(name, { role, rowId }, keyA)).resolves.toBe('Bank');
    // And it opens for nobody else, which is why sending it as anyone else is a loss.
    const foreignId = await deriveRowId(USER_B, body.idNonce ?? '');
    await expect(decryptVaultField(name, { role, rowId: foreignId }, keyA)).rejects.toThrow();
    expect(listed()).toEqual(['Bank']);
  });

  it('lists nothing, and reports no failure, when the session ended after it was sent', async () => {
    const sent: Held<void> = held();
    const answer: Held<void> = held();
    const respond = api.getMockImplementation()!;
    api.mockImplementation(async (body: never) => {
      sent.resolve();
      await answer.promise;
      return respond(body) as unknown;
    });
    const outcome = outcomeOf(create());
    await sent.promise;

    useVaultStore.getState().clearStore();
    answer.resolve();

    expect(await outcome).toBe('created');
    expect(api).toHaveBeenCalledTimes(1);
    expect(listed()).toEqual([]);
  });
});

describe('creating an item that is also too large to store', () => {
  it('says nothing about its size to a session that did not write it', async () => {
    const seal = holdSeal(2);
    const outcome = outcomeOf(
      // The name has no limit of its own; only its ciphertext does.
      useVaultStore.getState().createItem('login', 'n'.repeat(20_000), LOGIN),
    );
    await seal.reached;

    useVaultStore.getState().clearStore();
    seal.release();

    expect(await outcome).toBeInstanceOf(SessionOwnershipError);
    expect(mockCreateItemApi).not.toHaveBeenCalled();
  });
});
