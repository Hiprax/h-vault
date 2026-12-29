/**
 * A page of a list the server had no room to send (SEC-04).
 *
 * The server sends only so many list pages at once and answers one too many with a
 * 503, which the shipped proxy turns into a 502. The condition clears as soon as a
 * page finishes, so every walker waits a second and asks ONCE more, instead of
 * failing a whole walk over one refused page.
 *
 * What the wait must not do is outlive its session. A request made after it carries
 * whichever sign-in this tab holds THEN: after a lock, a sign-out and another
 * sign-in it would read another account's rows into work begun for the first. So the
 * walk is asked, after the wait and before the request, whether it is still wanted.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AxiosError,
  AxiosHeaders,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios';
import {
  DOCUMENT_PLAINTEXT_CHUNK_BYTES,
  DOCUMENT_TAG_BYTES,
  type DocumentResponse,
  type IVaultItemResponse,
} from '@hvault/shared';

const listItems = vi.fn();
const listTrash = vi.fn();
const listDocuments = vi.fn();
const listDocumentTrash = vi.fn();

vi.mock('../src/stores/heldVaultKey', () => ({
  checkHeldVaultKey: vi.fn(),
  resetHeldVaultKeyChecks: vi.fn(),
}));
vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));
vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    cacheItems: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    clear: vi.fn().mockResolvedValue(undefined),
    setUser: vi.fn(),
  },
}));

import { SessionOwnershipError } from '../src/lib/sessionOwnership';
import { api } from '../src/services/api/client';
import { cryptoService } from '../src/services/crypto/cryptoService';
import {
  deriveMetaKey,
  deriveWrapKey,
  encryptMeta,
  generateDek,
  wrapDek,
} from '../src/services/crypto/documentCryptoService';
import { encryptVaultField } from '../src/services/crypto/vaultField';
import { enumerateAllDocumentRows, enumerateItemRows } from '../src/services/vault/vaultRows';
import { useAuthStore } from '../src/stores/authStore';
import { useDocumentsStore } from '../src/stores/documentsStore';
import { useVaultStore } from '../src/stores/vaultStore';
import { MAX_WAIT_MS, realTurn } from './support/realTurns';

const FIRST = '66c0f1a2b3c4d5e6f7a8b9c0';
const SECOND = '66c0f1a2b3c4d5e6f7a8b9c1';
const STAMP = '2026-01-01T00:00:00.000Z';

let vaultKey: CryptoKey;

async function itemRow(id: string): Promise<IVaultItemResponse> {
  const name = await encryptVaultField(`name ${id}`, { role: 'item.name', rowId: id }, vaultKey);
  const data = await encryptVaultField(
    '{"username":"ada"}',
    { role: 'item.data', rowId: id, itemType: 'login' },
    vaultKey,
  );
  return {
    _id: id,
    itemType: 'login',
    tags: [],
    favorite: false,
    encryptedName: name.encrypted,
    nameIv: name.iv,
    nameTag: name.tag,
    encryptedData: data.encrypted,
    dataIv: data.iv,
    dataTag: data.tag,
    createdAt: STAMP,
    updatedAt: STAMP,
  };
}

async function documentRow(id: string): Promise<DocumentResponse> {
  const dek = generateDek();
  const salt = crypto.getRandomValues(new Uint8Array(32));
  return {
    _id: id,
    favorite: false,
    ...(await wrapDek(dek, await deriveWrapKey(vaultKey, id))),
    streamSalt: cryptoService.arrayBufferToBase64(salt.buffer),
    noncePrefix: cryptoService.arrayBufferToBase64(
      crypto.getRandomValues(new Uint8Array(7)).buffer,
    ),
    ...(await encryptMeta(await deriveMetaKey(dek, salt, id), {
      name: `${id}.txt`,
      mime: 'text/plain',
      ext: 'txt',
      plaintextBytes: 5,
      sha256: 'a'.repeat(64),
      chunkPlaintextBytes: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
      chunkCount: 1,
      tags: [],
      capturedAt: STAMP,
    })),
    chunkPlaintextBytes: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
    chunkCount: 1,
    ciphertextBytes: 5 + DOCUMENT_TAG_BYTES,
    plaintextBytes: 5,
    createdAt: STAMP,
    updatedAt: STAMP,
  };
}

function page(rows: unknown[], number: number, totalPages: number) {
  return {
    data: {
      success: true,
      data: rows,
      pagination: { page: number, limit: 200, total: totalPages, totalPages },
    },
  };
}

function refused(status: number): AxiosError {
  const config = { headers: new AxiosHeaders() };
  return new AxiosError('refused', 'ERR_BAD_RESPONSE', config, null, {
    status,
    data: {},
    statusText: '',
    headers: {},
    config,
  } as AxiosResponse);
}

const pagesAsked = (list: typeof listItems): number[] =>
  (list.mock.calls as [{ page: number }][]).map(([params]) => params.page);

interface Walker {
  name: string;
  list: typeof listItems;
  row: (id: string) => Promise<unknown>;
  /** Runs the walk; resolves with the ids it ended with. */
  walk: () => Promise<string[]>;
  /** What the session ending under the walk means for it. */
  endSession: () => void;
  /** Enumerations throw for a session that ended; the stores answer nothing. */
  throwsWhenStale: boolean;
}

const held = (): boolean => useAuthStore.getState().vaultKey === vaultKey;
const signOut = (): void => {
  useAuthStore.setState({ vaultKey: null });
  useVaultStore.getState().clearStore();
  useDocumentsStore.getState().clearStore();
};

const WALKERS: Walker[] = [
  {
    name: 'the vault list',
    list: listItems,
    row: itemRow,
    walk: async () => {
      await useVaultStore.getState().fetchItems();
      return useVaultStore.getState().items.map((item) => item.id);
    },
    endSession: signOut,
    throwsWhenStale: false,
  },
  {
    name: 'the vault trash',
    list: listTrash,
    row: itemRow,
    walk: async () => {
      await useVaultStore.getState().fetchTrashItems();
      return useVaultStore.getState().trashItems.map((item) => item.id);
    },
    endSession: signOut,
    throwsWhenStale: false,
  },
  {
    name: 'the documents list',
    list: listDocuments,
    row: documentRow,
    walk: async () => {
      await useDocumentsStore.getState().fetchDocuments();
      return useDocumentsStore.getState().documents.map((row) => row.id);
    },
    endSession: signOut,
    throwsWhenStale: false,
  },
  {
    name: 'the documents trash',
    list: listDocumentTrash,
    row: documentRow,
    walk: async () => {
      await useDocumentsStore.getState().fetchTrash();
      return useDocumentsStore.getState().trashDocuments.map((row) => row.id);
    },
    endSession: signOut,
    throwsWhenStale: false,
  },
  {
    name: 'the item enumeration of a rotation or a check',
    list: listItems,
    row: itemRow,
    walk: async () => (await enumerateItemRows(held)).map((row) => row._id),
    endSession: signOut,
    throwsWhenStale: true,
  },
  {
    name: 'the trash leg of the item enumeration',
    list: listTrash,
    row: itemRow,
    walk: async () => (await enumerateItemRows(held)).map((row) => row._id),
    endSession: signOut,
    throwsWhenStale: true,
  },
  {
    name: 'the trash leg of the document enumeration',
    list: listDocumentTrash,
    row: documentRow,
    walk: async () => (await enumerateAllDocumentRows(held)).map((row) => row._id),
    endSession: signOut,
    throwsWhenStale: true,
  },
  {
    name: 'the document enumeration of a rotation or a check',
    list: listDocuments,
    row: documentRow,
    walk: async () => (await enumerateAllDocumentRows(held)).map((row) => row._id),
    endSession: signOut,
    throwsWhenStale: true,
  },
];

const ROUTES: Record<string, typeof listItems> = {
  '/vault/items': listItems,
  '/vault/items/trash': listTrash,
  '/documents': listDocuments,
  '/documents/trash': listDocumentTrash,
};
const realAdapter = api.defaults.adapter;

/** The server, behind the app's real API client: each list answers from its own queue. */
async function adapter(config: InternalAxiosRequestConfig): Promise<AxiosResponse> {
  const list = ROUTES[config.url ?? ''];
  if (list === undefined) throw new Error(`unexpected request to ${String(config.url)}`);
  const answer = (await list(config.params)) as { data: unknown };
  return { data: answer.data, status: 200, statusText: 'OK', headers: {}, config };
}

beforeEach(async () => {
  api.defaults.adapter = adapter;
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  vaultKey = await cryptoService.importVaultKey(new Uint8Array(32).fill(3).buffer);
  for (const list of [listItems, listTrash, listDocuments, listDocumentTrash]) {
    list.mockReset();
    list.mockResolvedValue(page([], 1, 1));
  }
  useVaultStore.getState().clearStore();
  useDocumentsStore.getState().clearStore();
  useAuthStore.setState({ vaultKey, isAuthenticated: true, isLocked: false });
});

afterEach(() => {
  api.defaults.adapter = realAdapter!;
  vi.useRealTimers();
  useAuthStore.setState({ vaultKey: null, isAuthenticated: false });
});

/**
 * Waits until `list` has been asked `times` times and its refusal has armed the wait, and
 * fails at once if the walk ends first. On real turns, never `vi.waitUntil`: under fake
 * timers each of its polls moves the fake clock on, and the second measured below would
 * be a shorter one.
 */
async function waitingAfter(
  list: typeof listItems,
  times: number,
  walked: Promise<unknown>,
): Promise<void> {
  let ended = false;
  const end = (): void => {
    ended = true;
  };
  walked.then(end, end);
  const deadline = Date.now() + MAX_WAIT_MS;
  while (list.mock.calls.length < times || vi.getTimerCount() === 0) {
    if (ended) throw new Error('the walk ended without waiting to ask again');
    if (Date.now() > deadline) throw new Error('the walk neither waited nor ended');
    await realTurn();
  }
}

describe.each(WALKERS)('$name', ({ list, row, walk, endSession, throwsWhenStale }) => {
  it.each([502, 503])(
    'waits one second after a %i and asks once more for the same page',
    async (status) => {
      list
        .mockReset()
        .mockResolvedValueOnce(page([await row(FIRST)], 1, 2))
        .mockRejectedValueOnce(refused(status))
        .mockResolvedValueOnce(page([await row(SECOND)], 2, 2));

      const walked = walk();
      await waitingAfter(list, 2, walked);
      await vi.advanceTimersByTimeAsync(999);
      expect(pagesAsked(list)).toEqual([1, 2]);
      await vi.advanceTimersByTimeAsync(1);

      // Nothing lost and nothing read twice.
      expect(await walked).toEqual([FIRST, SECOND]);
      expect(pagesAsked(list)).toEqual([1, 2, 2]);
    },
  );

  it('fails with the server’s answer when the second try is refused too', async () => {
    const second = refused(503);
    list.mockReset().mockRejectedValueOnce(refused(503)).mockRejectedValue(second);

    const walked = walk().catch((error: unknown) => error);
    await waitingAfter(list, 1, walked);
    await vi.advanceTimersByTimeAsync(1_000);

    expect(await walked).toBe(second);
    expect(pagesAsked(list)).toEqual([1, 1]);
  });

  it.each([429, 500, 504])('does not ask again after a %i', async (status) => {
    const answer = refused(status);
    list.mockReset().mockRejectedValue(answer);

    const walked = walk().catch((error: unknown) => error);
    await expect(waitingAfter(list, 1, walked)).rejects.toThrow('ended without waiting');

    expect(await walked).toBe(answer);
    expect(pagesAsked(list)).toEqual([1]);
  });

  it('does not ask again when no answer came at all', async () => {
    const lost = new AxiosError('Network Error', 'ERR_NETWORK');
    list.mockReset().mockRejectedValue(lost);

    const walked = walk().catch((error: unknown) => error);
    await expect(waitingAfter(list, 1, walked)).rejects.toThrow('ended without waiting');

    expect(await walked).toBe(lost);
    expect(pagesAsked(list)).toEqual([1]);
  });

  it('asks nothing more once the session it was reading for has ended', async () => {
    list
      .mockReset()
      .mockRejectedValueOnce(refused(503))
      .mockResolvedValue(page([await row(FIRST)], 1, 1));

    const walked = walk().then(
      (ids) => ids,
      (error: unknown) => error,
    );
    await waitingAfter(list, 1, walked);
    endSession();
    // Another account signs in on this tab before the second is over.
    useAuthStore.setState({
      vaultKey: await cryptoService.importVaultKey(new Uint8Array(32).fill(8).buffer),
    });
    await vi.advanceTimersByTimeAsync(1_000);

    const outcome = await walked;
    expect(pagesAsked(list)).toEqual([1]);
    if (throwsWhenStale) {
      // Never a partial list: a rotation that took one for the whole would strand rows.
      expect(outcome).toBeInstanceOf(SessionOwnershipError);
      expect(outcome).toMatchObject({ kind: 'stale' });
    } else {
      expect(outcome).toEqual([]);
    }
  });
});
