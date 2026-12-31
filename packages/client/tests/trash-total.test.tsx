/**
 * How many items "Empty Trash" is about to delete (SEC-14).
 *
 * Emptying the trash deletes every trashed row on the server, whatever this
 * screen happens to show: a search narrows the list, a walk fills it page by
 * page, and a row that cannot be decrypted is never listed. The dialog therefore
 * states the SERVER's own count, kept beside the list and moved by every action
 * that moves a row into or out of the trash.
 *
 * The real store and the real list run here; only the network, the cipher and
 * the offline cache are faked.
 */

import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import React from 'react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));

const { mockDecrypt } = vi.hoisted(() => ({ mockDecrypt: vi.fn() }));

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    decryptData: (...args: unknown[]) => mockDecrypt(...args) as unknown,
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
  },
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
  deleteFolderApi: vi.fn(),
  listTrashApi: vi.fn(),
  bulkDeleteApi: vi.fn(),
  bulkMoveApi: vi.fn(),
}));

vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    cacheItems: vi.fn().mockResolvedValue(undefined),
    cacheFolders: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    getCachedFolders: vi.fn().mockResolvedValue([]),
    clear: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/components/ui/Toast', () => ({
  useToast: vi.fn().mockReturnValue({ toast: vi.fn(), dismiss: vi.fn(), update: vi.fn() }),
}));

/** The real `react-window` list renders its rows only once it has measured a box. */
class StubResizeObserver {
  constructor(private readonly callback: ResizeObserverCallback) {}
  observe(target: Element): void {
    this.callback(
      [
        {
          target,
          contentRect: { height: 600, width: 400 },
          borderBoxSize: [{ blockSize: 600, inlineSize: 400 }],
          contentBoxSize: [{ blockSize: 600, inlineSize: 400 }],
          devicePixelContentBoxSize: [{ blockSize: 600, inlineSize: 400 }],
        } as unknown as ResizeObserverEntry,
      ],
      this as unknown as ResizeObserver,
    );
  }
  unobserve(): void {
    /* nothing is watched */
  }
  disconnect(): void {
    /* nothing is watched */
  }
}
globalThis.ResizeObserver = StubResizeObserver as unknown as typeof ResizeObserver;

import { VaultList } from '../src/components/vault/VaultList';
import {
  bulkDeleteApi,
  deleteFolderApi,
  deleteItemApi,
  emptyTrashApi,
  listItemsApi,
  listTrashApi,
  permanentDeleteApi,
  restoreItemApi,
} from '../src/services/api/vaultApi';
import { useAuthStore } from '../src/stores/authStore';
import { useVaultStore } from '../src/stores/vaultStore';

const A = '64f1a2b3c4d5e6f700000001';
const B = '64f1a2b3c4d5e6f700000002';
const C = '64f1a2b3c4d5e6f700000003';
const D = '64f1a2b3c4d5e6f700000004';
const NAMES: Record<string, string> = { [A]: 'Alpha', [B]: 'Bravo', [C]: 'Charlie', [D]: 'Delta' };

/** A row as the server lists it; its ciphertext names the row, for the fake cipher. */
function row(id: string, trashed = true) {
  return {
    _id: id,
    userId: '64f1a2b3c4d5e6f708192a3b',
    itemType: 'login',
    encryptedName: `name:${id}`,
    nameIv: 'n-iv',
    nameTag: 'n-tag',
    encryptedData: `data:${id}`,
    dataIv: 'd-iv',
    dataTag: 'd-tag',
    tags: [],
    favorite: false,
    createdAt: '2024-01-01T00:00:00.000Z',
    updatedAt: '2024-01-01T00:00:00.000Z',
    ...(trashed ? { deletedAt: '2024-02-01T00:00:00.000Z' } : {}),
  };
}

function page(ids: string[], total: number, totalPages = 1, current = 1) {
  return {
    data: {
      success: true,
      data: ids.map((id) => row(id)),
      pagination: { page: current, limit: 200, total, totalPages },
    },
  } as never;
}

/** A promise the test settles by hand, so a walk can be held between two pages. */
function deferred() {
  let resolve!: (value: never) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<never>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

const store = () => useVaultStore.getState();
/** For a busy machine; nothing here asserts how long anything took. */
const HANG_GUARD = { timeout: 60_000 };

async function openTrash(ids: string[], total: number) {
  vi.mocked(listTrashApi).mockResolvedValueOnce(page(ids, total));
  await store().fetchTrashItems();
}

function renderTrash() {
  render(
    <MemoryRouter initialEntries={['/vault']}>
      <VaultList onCreateNew={vi.fn()} />
    </MemoryRouter>,
  );
}

function openDialog(): HTMLElement {
  fireEvent.click(screen.getByRole('button', { name: 'Empty Trash' }));
  return screen.getByRole('alertdialog', { name: 'Empty trash confirmation' });
}

/** What the dialog says it will delete, read as the person reads it. */
function announced(): string {
  return screen.getByRole('alertdialog', { name: 'Empty trash confirmation' }).textContent;
}

beforeEach(() => {
  vi.clearAllMocks();
  // Its queued pages too: one a failed test left behind would be the next test's page.
  vi.mocked(listTrashApi).mockReset();
  mockDecrypt.mockImplementation((encrypted: string) => {
    const [kind, id = ''] = encrypted.split(':');
    return Promise.resolve(
      kind === 'name' ? (NAMES[id] ?? '') : JSON.stringify({ username: 'u', password: 'p' }),
    );
  });
  vi.mocked(emptyTrashApi).mockResolvedValue({ data: { success: true } } as never);
  vi.mocked(permanentDeleteApi).mockResolvedValue({ data: { success: true } } as never);
  vi.mocked(deleteItemApi).mockResolvedValue({ data: { success: true } } as never);
  vi.mocked(deleteFolderApi).mockResolvedValue({ data: { success: true } } as never);
  vi.mocked(listItemsApi).mockResolvedValue(page([], 0));
  useAuthStore.setState({
    vaultKey: {} as CryptoKey,
    user: { userId: '64f1a2b3c4d5e6f708192a3b', email: 'u@example.com' },
  });
  store().clearStore();
  useVaultStore.setState({ showTrash: true });
});

afterEach(() => {
  // Unmounted first: clearing the store under a mounted list would render it again.
  cleanup();
  store().clearStore();
  useAuthStore.setState({ vaultKey: null, user: null });
});

describe('the Empty Trash dialog states how many items the server will delete', () => {
  it('says 3 when a search shows only 1 of the 3 trashed items', async () => {
    await openTrash([A, B, C], 3);
    useVaultStore.setState({ searchQuery: 'Alpha' });
    renderTrash();
    expect(screen.getByText('Alpha')).toBeInTheDocument();
    expect(screen.queryByText('Bravo')).not.toBeInTheDocument();

    openDialog();

    expect(announced()).toContain('permanently delete all 3 items');
  });

  it('says 3 when one of the 3 trashed items could not be decrypted', async () => {
    const readable = mockDecrypt.getMockImplementation();
    mockDecrypt.mockImplementation((encrypted: string) =>
      encrypted.endsWith(B)
        ? Promise.reject(new DOMException('bad', 'OperationError'))
        : (readable?.(encrypted) as Promise<string>),
    );
    await openTrash([A, B, C], 3);
    expect(store().trashItems.map((item) => item.id)).toEqual([A, C]);
    renderTrash();

    openDialog();

    expect(announced()).toContain('permanently delete all 3 items');
  });

  it('says 3 and refuses to delete while only 1 of the 3 has been loaded', async () => {
    await openTrash([A, B, C], 3);
    renderTrash();
    const dialog = openDialog();
    const confirm = () => within(dialog).getByRole('button', { name: 'Delete All Forever' });
    expect(confirm()).toBeEnabled();

    const second = deferred();
    vi.mocked(listTrashApi)
      .mockResolvedValueOnce(page([A], 3, 2, 1))
      .mockReturnValueOnce(second.promise);
    let walk!: Promise<void>;
    await act(async () => {
      walk = store().fetchTrashItems();
      await vi.waitFor(() => expect(listTrashApi).toHaveBeenCalledTimes(3), HANG_GUARD);
    });
    expect(store().trashItems.map((item) => item.id)).toEqual([A]);

    const duringWalk = screen.getByRole('alertdialog', { name: 'Empty trash confirmation' });
    expect(duringWalk.textContent).toContain('permanently delete all 3 items');
    const heldBack = within(duringWalk).getByRole('button', { name: 'Delete All Forever' });
    expect(heldBack).toBeDisabled();
    fireEvent.click(heldBack);
    expect(emptyTrashApi).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Empty Trash' })).toBeDisabled();

    await act(async () => {
      second.resolve(page([B, C], 3, 2, 2));
      await walk;
    });
    expect(screen.getByRole('button', { name: 'Empty Trash' })).toBeEnabled();
    expect(announced()).toContain('permanently delete all 3 items');
  });
});

describe('the count follows every change to the trash', () => {
  /** Opens the dialog over whatever the store holds now and reads its count. */
  function countShown(): string | undefined {
    renderTrash();
    openDialog();
    return /permanently delete all (\d+) items/.exec(announced())?.[1];
  }

  it('drops by one for a purge and by one for a restore', async () => {
    // 5 on the server, 3 of them readable here: a count taken from the list
    // would be wrong before and after.
    await openTrash([A, B, C], 5);
    await store().permanentDeleteItem(A);
    vi.mocked(restoreItemApi).mockResolvedValue({
      data: { success: true, data: row(B, false) },
    } as never);
    await store().restoreItem(B);

    expect(countShown()).toBe('3');
  });

  it('grows by one when an item is trashed, listed rows or not', async () => {
    await openTrash([], 2);
    useVaultStore.setState({ showTrash: false });
    useVaultStore.setState({ items: [await decrypted(A)] });
    await store().deleteItem(A);
    await openTrashFails();

    // The two the server counted (neither readable here) and the new one.
    useVaultStore.setState({ showTrash: true, trashItems: [await decrypted(A)] });
    expect(countShown()).toBe('3');
  });

  it('is nothing after the trash was emptied, so a later item counts as one', async () => {
    await openTrash([A, B], 4);
    await store().emptyTrash();
    expect(store().trashItems).toEqual([]);
    useVaultStore.setState({ trashItems: [await decrypted(C)] });

    expect(countShown()).toBe('1');
  });

  it('is forgotten with the session, so the next one starts from its own list', async () => {
    await openTrash([A, B], 9);
    store().clearStore();
    useVaultStore.setState({ showTrash: true, trashItems: [await decrypted(C)] });

    expect(countShown()).toBe('1');
  });

  it('keeps the previous count when a refresh fails before its first page', async () => {
    await openTrash([A, B, C], 5);
    await openTrashFails();
    expect(store().trashItems.map((item) => item.id)).toEqual([A, B, C]);

    expect(countShown()).toBe('5');
  });

  it('keeps the previous count, less a purge and a restore made meanwhile', async () => {
    await openTrash([A, B, C], 5);
    const first = deferred();
    vi.mocked(listTrashApi).mockReturnValueOnce(first.promise);
    const walk = store().fetchTrashItems();
    await store().permanentDeleteItem(A);
    vi.mocked(restoreItemApi).mockResolvedValue({
      data: { success: true, data: row(B, false) },
    } as never);
    await store().restoreItem(B);
    first.reject(new Error('down'));
    await expect(walk).rejects.toThrow('down');
    expect(store().trashItems.map((item) => item.id)).toEqual([C]);

    expect(countShown()).toBe('3');
  });

  it('keeps the previous count, plus what was trashed meanwhile', async () => {
    await openTrash([A, B, C], 5);
    useVaultStore.setState({ items: [await decrypted(D)] });
    const first = deferred();
    vi.mocked(listTrashApi).mockReturnValueOnce(first.promise);
    const walk = store().fetchTrashItems();
    await store().deleteItem(D);
    first.reject(new Error('down'));
    await expect(walk).rejects.toThrow('down');

    expect(countShown()).toBe('6');
  });

  it('does not count a purged row that a page read before the purge still lists', async () => {
    await openTrash([A, B, C], 3);
    const stale = deferred();
    vi.mocked(listTrashApi).mockReturnValueOnce(stale.promise);
    const walk = store().fetchTrashItems();
    await store().permanentDeleteItem(A);
    stale.resolve(page([A, B, C], 3));
    await walk;
    expect(store().trashItems.map((item) => item.id)).toEqual([B, C]);

    expect(countShown()).toBe('2');
  });

  it('keeps a purge made between two pages when the second page was read before it', async () => {
    const second = deferred();
    vi.mocked(listTrashApi)
      .mockResolvedValueOnce(page([A, B], 4, 2, 1))
      .mockReturnValueOnce(second.promise);
    const walk = store().fetchTrashItems();
    await vi.waitFor(() => expect(listTrashApi).toHaveBeenCalledTimes(2), HANG_GUARD);
    await store().permanentDeleteItem(A);
    second.resolve(page([C, D], 4, 2, 2));
    await walk;
    expect(store().trashItems.map((item) => item.id)).toEqual([B, C, D]);

    expect(countShown()).toBe('3');
  });
});

describe('a delete that does not say how many rows it moved', () => {
  const emptyTrashButton = () => screen.getByRole('button', { name: 'Empty Trash' });

  it('of several items holds Empty Trash back until the trash was read again', async () => {
    await openTrash([A], 1);
    useVaultStore.setState({
      showTrash: false,
      items: [await decrypted(B), await decrypted(C)],
    });
    vi.mocked(bulkDeleteApi).mockResolvedValue({ data: { success: true } } as never);
    renderTrash();
    for (const box of screen.getAllByLabelText('Select item')) fireEvent.click(box);
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    fireEvent.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Delete' }),
    );
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull(), HANG_GUARD);
    expect(vi.mocked(bulkDeleteApi).mock.calls.map(([ids]) => [...ids].sort())).toEqual([[B, C]]);

    // The refresh fails and the one old row is back: "all 1 items" would delete three.
    await act(async () => {
      await openTrashFails();
      useVaultStore.setState({ showTrash: true });
    });
    expect(screen.getByText('Alpha')).toBeInTheDocument();
    expect(emptyTrashButton()).toBeDisabled();

    await act(() => openTrash([A, B, C], 3));
    expect(emptyTrashButton()).toBeEnabled();
    openDialog();
    expect(announced()).toContain('permanently delete all 3 items');
  });

  it('of a folder does the same when the read that follows it fails', async () => {
    await openTrash([A], 1);
    vi.mocked(listTrashApi).mockRejectedValueOnce(new Error('down'));
    await store().deleteFolder('64f1a2b3c4d5e6f7000000ff', 'delete');
    await vi.waitFor(() => expect(store().trashLoading).toBe(false), HANG_GUARD);
    renderTrash();
    expect(screen.getByText('Alpha')).toBeInTheDocument();
    expect(emptyTrashButton()).toBeDisabled();

    await act(() => openTrash([A, B], 2));
    expect(emptyTrashButton()).toBeEnabled();
  });

  it('of a folder reads the trash again when a read from before it was running', async () => {
    const stale = deferred();
    vi.mocked(listTrashApi)
      .mockReturnValueOnce(stale.promise)
      .mockResolvedValueOnce(page([A, B, C], 3));
    const walk = store().fetchTrashItems();
    await store().deleteFolder('64f1a2b3c4d5e6f7000000ff', 'delete');
    stale.resolve(page([A], 1));
    await walk;
    expect(listTrashApi).toHaveBeenCalledTimes(2);
    expect(store().trashItems.map((item) => item.id)).toEqual([A, B, C]);

    renderTrash();
    openDialog();
    expect(announced()).toContain('permanently delete all 3 items');
  });

  it('that only moves the items of a folder leaves the trash alone', async () => {
    await openTrash([A], 1);
    await store().deleteFolder('64f1a2b3c4d5e6f7000000ff', 'move');
    expect(listTrashApi).toHaveBeenCalledTimes(1);
    renderTrash();
    expect(emptyTrashButton()).toBeEnabled();
  });

  it('of one item whose answer was lost holds Empty Trash back as well', async () => {
    await openTrash([A], 1);
    vi.mocked(deleteItemApi).mockRejectedValueOnce(new Error('connection lost'));
    await expect(store().deleteItem(B)).rejects.toThrow('connection lost');
    renderTrash();
    expect(emptyTrashButton()).toBeDisabled();
  });
});

describe('a page counted while the trash was changing', () => {
  it('is not believed when an item was trashed before the first count', async () => {
    const first = deferred();
    vi.mocked(listTrashApi)
      .mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce(page([A, B], 2));
    const walk = store().fetchTrashItems();
    await store().deleteItem(B);
    first.resolve(page([A], 1));
    await walk;
    expect(store().trashItems.map((item) => item.id)).toEqual([A, B]);
    expect(store().trashTotal).toBe(2);
  });

  it('is not believed when one item left and another came meanwhile', async () => {
    await openTrash([A, B], 7);
    const stale = deferred();
    vi.mocked(listTrashApi).mockReturnValueOnce(stale.promise);
    const walk = store().fetchTrashItems();
    await store().permanentDeleteItem(A);
    await store().deleteItem(C);
    // Counted between the two: one less than the trash now holds.
    stale.resolve(page([B], 6));
    await walk;
    expect(store().trashTotal).toBe(7);
  });

  it('does not take a purged row off twice when it lands before the purge is answered', async () => {
    await openTrash([A, B], 7);
    const purge = deferred();
    vi.mocked(permanentDeleteApi).mockReturnValueOnce(purge.promise);
    const purging = store().permanentDeleteItem(A);
    vi.mocked(listTrashApi).mockResolvedValueOnce(page([B], 6));
    await store().fetchTrashItems();
    purge.resolve({ data: { success: true } } as never);
    await purging;
    expect(store().trashTotal).toBe(6);
  });
});

describe('deleting a selection from the trash for good', () => {
  it('takes each purged row off the count, also when a later one fails', async () => {
    await openTrash([A, B], 9);
    vi.mocked(permanentDeleteApi).mockImplementation((id) =>
      id === A
        ? Promise.resolve({ data: { success: true } } as never)
        : Promise.reject(new Error('refused')),
    );
    renderTrash();
    for (const box of screen.getAllByLabelText('Select item')) fireEvent.click(box);
    fireEvent.click(screen.getByRole('button', { name: 'Delete Forever' }));
    fireEvent.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Delete Forever' }),
    );
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull(), HANG_GUARD);

    expect(store().trashItems.map((item) => item.id)).toEqual([B]);
    openDialog();
    expect(announced()).toContain('permanently delete all 8 items');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    // The one that was refused is still selected, and only that one: trying again asks for it.
    vi.mocked(permanentDeleteApi).mockClear();
    vi.mocked(permanentDeleteApi).mockResolvedValue({ data: { success: true } } as never);
    fireEvent.click(screen.getByRole('button', { name: 'Delete Forever' }));
    expect(screen.getByRole('alertdialog')).toHaveTextContent('permanently delete 1 item(s)');
    fireEvent.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Delete Forever' }),
    );
    await waitFor(() => expect(store().trashTotal).toBe(7), HANG_GUARD);
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull(), HANG_GUARD);
    expect(vi.mocked(permanentDeleteApi).mock.calls.map(([id]) => id)).toEqual([B]);
  });
});

/** The store's own shape of a listed row, for a test that plants one. */
async function decrypted(id: string) {
  return {
    id,
    itemType: 'login' as const,
    tags: [],
    favorite: false,
    name: NAMES[id] ?? '',
    data: JSON.parse(String(await mockDecrypt(`data:${id}`))) as Record<string, unknown>,
    createdAt: '2024-01-01T00:00:00.000Z',
    updatedAt: '2024-01-01T00:00:00.000Z',
    _raw: row(id) as never,
  };
}

async function openTrashFails() {
  vi.mocked(listTrashApi).mockRejectedValueOnce(new Error('down'));
  await expect(store().fetchTrashItems()).rejects.toThrow('down');
}
