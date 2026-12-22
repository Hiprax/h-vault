/**
 * The vault list can be read again while an item's editor is open: when the
 * connection comes back, when "Re-sync" is pressed, or when a save made on
 * another item finishes late. The re-read empties the list and fills it page by
 * page, so for a moment the item being edited is not in it. Nothing typed may be
 * lost for that, and nothing may be saved in that moment either: the store takes
 * the previous password for the history from the row in the list.
 *
 * The page, the editor, the store and the crypto are real. Only the network calls,
 * the offline copy and the toasts are replaced.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, act } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import type { IVaultItemResponse } from '@hvault/shared';

const harness = vi.hoisted(() => ({
  toast: vi.fn(),
  listItemsApi: vi.fn(),
  getItemApi: vi.fn(),
  updateItemApi: vi.fn(),
  cacheItems: vi.fn(() => Promise.resolve()),
}));

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));
vi.mock('../src/components/ui/Toast', () => ({
  useToast: () => ({ toast: harness.toast, dismiss: vi.fn(), update: vi.fn() }),
}));
vi.mock('../src/services/offlineCache', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/services/offlineCache')>();
  return { ...actual, offlineCache: { cacheItems: harness.cacheItems } };
});
vi.mock('../src/services/api/configApi', async (importOriginal) => {
  const { DEFAULT_CUSTOM_FIELDS_LIMIT } = await import('@hvault/shared');
  return {
    ...(await importOriginal<typeof import('../src/services/api/configApi')>()),
    getCustomFieldsLimit: vi.fn().mockResolvedValue(DEFAULT_CUSTOM_FIELDS_LIMIT),
  };
});
vi.mock('../src/services/api/vaultApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/api/vaultApi')>()),
  listItemsApi: harness.listItemsApi,
  getItemApi: harness.getItemApi,
  updateItemApi: harness.updateItemApi,
}));

import { decryptVaultField } from '../src/services/crypto/vaultField';
import { useAuthStore } from '../src/stores/authStore';
import { useVaultStore } from '../src/stores/vaultStore';
import VaultItemPage from '../src/pages/VaultItemPage';
import { freshVaultKey, sealV2, specAad } from './support/vaultFieldSealer';

const BANK = '66c0f1a2b3c4d5e6f7a8b9c0';
const FORUM = '66c0f1a2b3c4d5e6f7a8b9c1';

const pristineVault = useVaultStore.getState();
const pristineAuth = useAuthStore.getState();

let vaultKey: CryptoKey;
let bank: IVaultItemResponse;
let forum: IVaultItemResponse;

async function row(id: string, name: string, data: string): Promise<IVaultItemResponse> {
  const sealedName = await sealV2(vaultKey, name, specAad('item.name', id));
  const sealedData = await sealV2(vaultKey, data, specAad('item.data', id, 'login'));
  return {
    _id: id,
    itemType: 'login',
    tags: [],
    favorite: false,
    encryptedName: sealedName.encrypted,
    nameIv: sealedName.iv,
    nameTag: sealedName.tag,
    encryptedData: sealedData.encrypted,
    dataIv: sealedData.iv,
    dataTag: sealedData.tag,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-02-03T00:00:00.000Z',
  };
}

const login = (username: string, password: string) =>
  JSON.stringify({ username, password, uris: [], notes: '', customFields: [] });

/** A page request that waits for the test; `asked` settles once the store sends it. */
function holdPage() {
  let sent!: () => void;
  const asked = new Promise<void>((resolve) => {
    sent = resolve;
  });
  let answer!: (rows: IVaultItemResponse[], totalPages?: number) => void;
  let refuse!: () => void;
  const response = new Promise<unknown>((resolve, reject) => {
    answer = (rows, totalPages = 1) => {
      const pagination = { page: 1, limit: 200, total: 2, totalPages };
      resolve({ data: { success: true, data: rows, pagination } });
    };
    refuse = () => {
      reject(new Error('refused'));
    };
  });
  harness.listItemsApi.mockImplementationOnce(() => {
    sent();
    return response;
  });
  return { asked, answer, refuse };
}

/** Runs `action` and waits for `until`: an event the app reports, never a time. */
async function acting(action: () => void, until: () => Promise<unknown>): Promise<void> {
  await act(async () => {
    action();
    await until();
  });
}

/** Lets a form that is going to refuse a save finish checking its fields. */
async function dueWork(): Promise<void> {
  for (let turn = 0; turn < 20; turn += 1) {
    await new Promise<void>((resolve) => {
      setImmediate(resolve);
    });
  }
}

/** The walk that is running, or a new one; it settles when the store has finished. */
const walking = () =>
  useVaultStore
    .getState()
    .fetchItems()
    .catch(() => undefined);

/** Starts a re-read, as the connection coming back does, and leaves it running. */
async function startReread(page: { asked: Promise<void> }): Promise<{ ended: Promise<void> }> {
  const walk = { ended: Promise.resolve() };
  await acting(
    () => {
      walk.ended = walking();
    },
    () => page.asked,
  );
  expect(useVaultStore.getState()).toMatchObject({ items: [], loading: true });
  return walk;
}

/** A whole re-read answered with `rows`. */
async function reread(rows: IVaultItemResponse[]): Promise<void> {
  const page = holdPage();
  const walk = await startReread(page);
  await acting(
    () => {
      page.answer(rows);
    },
    () => walk.ended,
  );
}

/** Settles with the next message the app shows. */
const nextToast = () =>
  new Promise<void>((resolve) => {
    harness.toast.mockImplementationOnce(() => {
      resolve();
    });
  });

/** Presses "Update" and keeps the server's answer back until `land` is called. */
async function holdSave(): Promise<{ land: () => Promise<IVaultItemResponse> }> {
  const storeRow = harness.updateItemApi.getMockImplementation()!;
  let release!: () => void;
  const mayAnswer = new Promise<void>((resolve) => {
    release = resolve;
  });
  let sent!: () => void;
  const requested = new Promise<void>((resolve) => {
    sent = resolve;
  });
  harness.updateItemApi.mockImplementationOnce(async (...args: unknown[]) => {
    sent();
    await mayAnswer;
    return storeRow(...args) as unknown;
  });
  await acting(
    () => fireEvent.click(screen.getByRole('button', { name: 'Update' })),
    () => requested,
  );
  return {
    /** Lets the answer through; resolves with the stored row once the app has said so. */
    land: async () => {
      const reported = nextToast();
      await acting(release, () => reported);
      const reply = (await harness.updateItemApi.mock.results[0]!.value) as {
        data: { data: IVaultItemResponse };
      };
      return reply.data.data;
    },
  };
}

/** The rows last written for reading offline. */
const offlineCopy = () => (harness.cacheItems.mock.calls as unknown[][]).at(-1)?.[0];

/** One save went out, and the list ends on the row it stored, history included. */
function expectSavedOnce(): void {
  expect(harness.toast.mock.calls).toEqual([[{ title: 'Item updated', type: 'success' }]]);
  expect(harness.updateItemApi).toHaveBeenCalledTimes(1);
  expect(editor()).toBeNull();
  const saved = useVaultStore.getState().items.find((item) => item.id === BANK);
  expect(saved?.data).toMatchObject({ password: 'new password' });
  expect(saved?._raw.passwordHistory).toHaveLength(1);
}

const field = (name: string) => {
  const input = document.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  if (input === null) throw new Error(`no ${name} field on screen`);
  return input;
};
const type = (name: string, value: string) => {
  fireEvent.change(field(name), { target: { value } });
};
const editor = () => screen.queryByRole('heading', { level: 1, name: 'Edit Item' });

async function openEditor(): Promise<void> {
  const page = holdPage();
  render(
    <MemoryRouter initialEntries={[`/vault/${BANK}`]}>
      <Routes>
        <Route path="/vault/:id" element={<VaultItemPage />} />
      </Routes>
    </MemoryRouter>,
  );
  await acting(() => {
    page.answer([forum, bank]);
  }, walking);
  fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
  expect(field('username')).toHaveValue('alice');
}

beforeEach(async () => {
  vi.clearAllMocks();
  harness.listItemsApi.mockReset();
  vaultKey = await freshVaultKey();
  bank = await row(BANK, 'Bank', login('alice', 'old password'));
  forum = await row(FORUM, 'Forum', login('bob', 'forum password'));
  // The store asks for the row itself when the list does not hold it, so a save sent
  // too early would go all the way through, without the old password.
  harness.getItemApi.mockImplementation(() =>
    Promise.resolve({ data: { success: true, data: bank } }),
  );
  // The row as the server stores it: under a new date, a null folder means none, and
  // the key version is a precondition, not a field.
  harness.updateItemApi.mockImplementation((_id: string, body: Record<string, unknown>) => {
    const stored: Record<string, unknown> = {
      ...bank,
      ...body,
      updatedAt: '2026-03-04T00:00:00.000Z',
    };
    if (stored['folderId'] === null) delete stored['folderId'];
    delete stored['vaultKeyVersion'];
    return Promise.resolve({ data: { success: true, data: stored } });
  });
  useVaultStore.setState(pristineVault, true);
  useAuthStore.setState(pristineAuth, true);
  useVaultStore.setState({ fetchTrashItems: vi.fn().mockResolvedValue(undefined) });
  useAuthStore.setState({ vaultKey, vaultKeyVersion: 1, isLocked: false });
});

afterEach(() => {
  cleanup();
  // A walk a failed test left unanswered would be joined by the next test's.
  pristineVault.clearStore();
});

describe('an item editor that is open while the vault list is read again', () => {
  it('stays on screen with everything typed so far, during the re-read and after it', async () => {
    await openEditor();
    type('username', 'half-typed');
    const typedInto = field('username');
    const page = holdPage();

    const walk = await startReread(page);
    expect(field('username')).toBe(typedInto);
    expect(typedInto).toHaveValue('half-typed');

    await acting(
      () => {
        page.answer([forum, bank]);
      },
      () => walk.ended,
    );
    // The same control, not one mounted afresh: focus and undo survive as well.
    expect(field('username')).toBe(typedInto);
    expect(typedInto).toHaveValue('half-typed');
    expect(harness.updateItemApi).not.toHaveBeenCalled();
  });

  it('saves nothing until the item is back, then keeps the replaced password in the history', async () => {
    await openEditor();
    type('password', 'new password');
    const first = holdPage();
    const second = holdPage();
    const walk = await startReread(first);

    const form = field('password').form!;
    const trySaving = async () => {
      expect(screen.queryByRole('button', { name: 'Update' })).toBeNull();
      expect(screen.getByRole('button', { name: 'Syncing...' })).toBeDisabled();
      // Enter in a field submits the form without the button.
      await acting(() => fireEvent.submit(form), dueWork);
      expect(harness.updateItemApi).not.toHaveBeenCalled();
    };
    await trySaving();
    // A page without the item is not enough, whatever else the list holds by now.
    await acting(
      () => {
        first.answer([forum], 2);
      },
      () => second.asked,
    );
    expect(useVaultStore.getState().items.map((item) => item.id)).toEqual([FORUM]);
    await trySaving();

    await acting(
      () => {
        second.answer([bank], 2);
      },
      () => walk.ended,
    );
    // The save ends by reading the list again, so that request means it went through.
    const afterSave = holdPage();
    await acting(
      () => fireEvent.click(screen.getByRole('button', { name: 'Update' })),
      () => afterSave.asked,
    );

    expect(harness.updateItemApi).toHaveBeenCalledTimes(1);
    expect(harness.toast.mock.calls).toEqual([[{ title: 'Item updated', type: 'success' }]]);
    const [id, body] = harness.updateItemApi.mock.calls[0] as [
      string,
      {
        encryptedData: string;
        dataIv: string;
        dataTag: string;
        passwordHistory: { encryptedPassword: string; iv: string; tag: string }[];
      },
    ];
    expect(id).toBe(BANK);
    const data = await decryptVaultField(
      { encrypted: body.encryptedData, iv: body.dataIv, tag: body.dataTag },
      { role: 'item.data', rowId: BANK, itemType: 'login' },
      vaultKey,
    );
    expect(JSON.parse(data)).toMatchObject({ username: 'alice', password: 'new password' });
    expect(body.passwordHistory).toHaveLength(1);
    const [entry] = body.passwordHistory;
    const previous = await decryptVaultField(
      { encrypted: entry!.encryptedPassword, iv: entry!.iv, tag: entry!.tag },
      { role: 'item.password-history', rowId: BANK },
      vaultKey,
    );
    expect(previous).toBe('old password');
  });

  it('does not send a save pressed at the very moment the re-read starts', async () => {
    await openEditor();
    type('password', 'new password');
    const page = holdPage();

    // The form still checks its fields when the list empties under it.
    let walk = Promise.resolve();
    await acting(() => {
      fireEvent.click(screen.getByRole('button', { name: 'Update' }));
      walk = walking();
    }, dueWork);
    expect(harness.updateItemApi).not.toHaveBeenCalled();
    expect(harness.toast).not.toHaveBeenCalled();

    await acting(
      () => {
        page.answer([forum, bank]);
      },
      () => walk,
    );
    expect(field('password')).toHaveValue('new password');
    expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled();
    expect(harness.updateItemApi).not.toHaveBeenCalled();
  });

  it('can still be saved after a re-read that failed', async () => {
    await openEditor();
    type('username', 'half-typed');
    const page = holdPage();
    const walk = await startReread(page);

    await acting(
      () => {
        page.refuse();
      },
      () => walk.ended,
    );

    expect(field('username')).toHaveValue('half-typed');
    expect(screen.getByRole('button', { name: 'Update' })).toBeEnabled();
  });

  it('gives way to "Item Not Found" when the item is gone, and a later re-read does not bring it back', async () => {
    await openEditor();
    type('username', 'half-typed');
    const page = holdPage();
    const walk = await startReread(page);

    await acting(
      () => {
        page.answer([forum]);
      },
      () => walk.ended,
    );
    expect(screen.getByRole('heading', { level: 1, name: 'Item Not Found' })).toBeInTheDocument();
    expect(editor()).toBeNull();

    // Restored elsewhere: the item is shown again, not an editor nobody opened.
    const again = holdPage();
    const secondWalk = await startReread(again);
    expect(editor()).toBeNull();
    await acting(
      () => {
        again.answer([forum, bank]);
      },
      () => secondWalk.ended,
    );
    expect(screen.getByRole('heading', { level: 1, name: 'Bank' })).toBeInTheDocument();
    expect(editor()).toBeNull();
  });

  it('closes when the item turns out to be in the trash, and does not reopen once it is restored', async () => {
    await openEditor();
    type('username', 'half-typed');
    const trashed = useVaultStore.getState().items.find((item) => item.id === BANK)!;
    const page = holdPage();
    const walk = await startReread(page);

    // Trashed on another device: the trash list has it by the time the walk ends, and
    // it is not the first one there.
    const older = { ...trashed, id: '66c0f1a2b3c4d5e6f7a8b9ff', name: 'Trashed earlier' };
    await acting(
      () => {
        useVaultStore.setState({ trashItems: [older, trashed] });
        page.answer([forum]);
      },
      () => walk.ended,
    );
    expect(editor()).toBeNull();
    expect(screen.getByRole('heading', { level: 1, name: 'Bank' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();

    // Restored there: the list has the item again before the trash is read again.
    const again = holdPage();
    const secondWalk = await startReread(again);
    await acting(
      () => {
        again.answer([forum, bank]);
      },
      () => secondWalk.ended,
    );
    expect(editor()).toBeNull();
    act(() => {
      useVaultStore.setState({ trashItems: [] });
    });
    expect(screen.getByRole('button', { name: 'Edit' })).toBeEnabled();
    expect(editor()).toBeNull();
    expect(harness.updateItemApi).not.toHaveBeenCalled();
  });

  it('closes when the item comes back unreadable, so its contents cannot be overwritten', async () => {
    await openEditor();
    type('username', 'half-typed');
    const page = holdPage();
    const walk = await startReread(page);

    const unreadable = await row(BANK, 'Bank', 'not json {');
    await acting(
      () => {
        page.answer([forum, unreadable]);
      },
      () => walk.ended,
    );

    expect(editor()).toBeNull();
    expect(screen.getByRole('heading', { level: 1, name: 'Bank' })).toBeInTheDocument();

    // Repaired on another device: the next re-read must not reopen the editor on the
    // values it held before, which "Update" would write over the repaired ones.
    const again = holdPage();
    const secondWalk = await startReread(again);
    expect(editor()).toBeNull();
    const repaired = await row(BANK, 'Bank', login('alice', 'repaired password'));
    await acting(
      () => {
        again.answer([forum, repaired]);
      },
      () => secondWalk.ended,
    );
    expect(editor()).toBeNull();
    expect(screen.getByRole('button', { name: 'Edit' })).toBeEnabled();
    expect(harness.updateItemApi).not.toHaveBeenCalled();
  });

  it('finishes a save that was already on its way when the re-read started', async () => {
    await openEditor();
    type('password', 'new password');
    const save = await holdSave();
    const page = holdPage();
    const walk = await startReread(page);
    expect(screen.getByRole('button', { name: 'Saving...' })).toBeDisabled();
    const saved = await save.land();

    // The page was read before the save landed, so it still carries the old row, and so
    // would the offline copy written from it: the list has to be read once more.
    const fresh = holdPage();
    await acting(
      () => {
        page.answer([forum, bank]);
      },
      () => fresh.asked,
    );
    await acting(() => {
      fresh.answer([forum, saved]);
    }, walking);
    await walk.ended;

    expectSavedOnce();
    expect(offlineCopy()).toEqual([forum, saved]);
    // Opening the item, the re-read, and the one after the save: no more than that.
    expect(harness.listItemsApi).toHaveBeenCalledTimes(3);
  });

  it('reads the list once more after such a save when the re-read fails half-way too', async () => {
    await openEditor();
    type('password', 'new password');
    const save = await holdSave();
    const first = holdPage();
    const second = holdPage();
    const walk = await startReread(first);
    const saved = await save.land();

    // A walk that breaks off writes no offline copy at all, so the last one is older
    // than the save.
    await acting(
      () => {
        first.answer([bank], 2);
      },
      () => second.asked,
    );
    const fresh = holdPage();
    await acting(
      () => {
        second.refuse();
      },
      () => fresh.asked,
    );
    await acting(() => {
      fresh.answer([forum, saved]);
    }, walking);
    await walk.ended;

    expectSavedOnce();
    expect(offlineCopy()).toEqual([forum, saved]);
    expect(harness.listItemsApi).toHaveBeenCalledTimes(4);
  });

  it('shows the saved version even when that second read fails', async () => {
    await openEditor();
    type('password', 'new password');
    const save = await holdSave();
    const page = holdPage();
    const walk = await startReread(page);
    await save.land();
    const fresh = holdPage();
    await acting(
      () => {
        page.answer([forum, bank]);
      },
      () => fresh.asked,
    );
    await acting(() => {
      fresh.refuse();
    }, walking);
    await walk.ended;

    // Nobody asked for that read, so its failure is not reported and empties nothing;
    // the next edit starts from what was saved, not from the row read before it.
    expectSavedOnce();
    expect(screen.getByRole('heading', { level: 1, name: 'Bank' })).toBeInTheDocument();
    expect(useVaultStore.getState().items.map((item) => item.id)).toEqual([FORUM, BANK]);
    expect(harness.listItemsApi).toHaveBeenCalledTimes(3);
  });

  it.each([
    { part: 'contents', sealed: ['encryptedData', 'dataIv', 'dataTag'], shown: 'password' },
    { part: 'name', sealed: ['encryptedName', 'nameIv', 'nameTag'], shown: 'name' },
  ] as const)('does not write its old values over newer $part', async ({ sealed, shown }) => {
    await openEditor();
    type('username', 'half-typed');
    // Changed on another device: that part of the row alone was sealed again.
    const other = await row(BANK, 'changed elsewhere', login('alice', 'changed elsewhere'));
    await reread([
      forum,
      { ...bank, ...Object.fromEntries(sealed.map((key) => [key, other[key]])) },
    ]);
    expect(field('username')).toHaveValue('half-typed');

    const told = nextToast();
    await acting(
      () => fireEvent.click(screen.getByRole('button', { name: 'Update' })),
      () => told,
    );
    expect(harness.updateItemApi).not.toHaveBeenCalled();
    expect(harness.toast.mock.calls).toEqual([
      [
        {
          title: 'This item has changed since you opened it',
          description:
            'Nothing was saved. Copy what you need from here, then choose Cancel and edit the item again.',
          type: 'error',
        },
      ],
    ]);
    // The draft is still there to copy from, and the way out leads to the newer version.
    expect(field('username')).toHaveValue('half-typed');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    expect(field('username')).toHaveValue('alice');
    expect(field(shown)).toHaveValue('changed elsewhere');
  });

  it('still saves when only the placement of the item changed meanwhile', async () => {
    await openEditor();
    type('username', 'half-typed');
    // A favourite set on another device moves the date, not the sealed contents.
    await reread([forum, { ...bank, favorite: true, updatedAt: '2026-02-04T00:00:00.000Z' }]);

    const afterSave = holdPage();
    await acting(
      () => fireEvent.click(screen.getByRole('button', { name: 'Update' })),
      () => afterSave.asked,
    );
    expect(harness.updateItemApi).toHaveBeenCalledTimes(1);
    expect(harness.toast.mock.calls).toEqual([[{ title: 'Item updated', type: 'success' }]]);
  });

  it('keeps nothing of the item when the vault is locked during the re-read', async () => {
    await openEditor();
    type('password', 'half-typed secret');
    const page = holdPage();
    await startReread(page);

    // What locking does to the store, whatever the walk was doing.
    act(() => {
      useVaultStore.getState().clearStore();
    });
    expect(editor()).toBeNull();
    expect(document.querySelector('input')).toBeNull();

    const afterUnlock = holdPage();
    const walk = await startReread(afterUnlock);
    expect(editor()).toBeNull();
    await acting(
      () => {
        afterUnlock.answer([forum, bank]);
      },
      () => walk.ended,
    );
    expect(editor()).toBeNull();
    expect(screen.getByRole('heading', { level: 1, name: 'Bank' })).toBeInTheDocument();
  });
});
