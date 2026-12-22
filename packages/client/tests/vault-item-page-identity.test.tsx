/**
 * One route element serves every vault item id, so moving from one item to
 * another by a history jump must start the second one afresh: an editor opened
 * on the first would otherwise save its values into the second. A delete or
 * restore that finishes late must not move a reader who has already left.
 *
 * The page, the detail view, the editor and the store are real; the network
 * calls, the history decryption and the toasts are replaced, and so are the
 * store's save, restore and list-read actions, which the tests hold or observe.
 * Deletes always go through the store's own action, because removing the row is
 * what takes the detail view off the page before the handler that asked for it
 * has finished.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, act, within } from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router';

const harness = vi.hoisted(() => ({
  toast: vi.fn(),
  deleteItemApi: vi.fn(),
  permanentDeleteApi: vi.fn(),
  decryptVaultField: vi.fn(),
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

vi.mock('../src/services/api/configApi', async (importOriginal) => {
  const { DEFAULT_CUSTOM_FIELDS_LIMIT } = await import('@hvault/shared');
  return {
    ...(await importOriginal<typeof import('../src/services/api/configApi')>()),
    getCustomFieldsLimit: vi.fn().mockResolvedValue(DEFAULT_CUSTOM_FIELDS_LIMIT),
  };
});

vi.mock('../src/services/api/vaultApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/api/vaultApi')>()),
  deleteItemApi: harness.deleteItemApi,
  permanentDeleteApi: harness.permanentDeleteApi,
}));

vi.mock('../src/services/crypto/vaultField', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/crypto/vaultField')>()),
  decryptVaultField: harness.decryptVaultField,
}));

import { useAuthStore } from '../src/stores/authStore';
import { useVaultStore, type DecryptedVaultItem } from '../src/stores/vaultStore';
import VaultItemPage from '../src/pages/VaultItemPage';

const pristineVault = useVaultStore.getState();
const pristineAuth = useAuthStore.getState();

/** A login; `data` replaces the whole payload, for an item that will not decode. */
function makeLogin(name: string, data?: Record<string, unknown>): DecryptedVaultItem {
  const id = `item-${name}`;
  return {
    id,
    itemType: 'login',
    name,
    favorite: false,
    tags: [],
    data: data ?? {
      username: `${name}@example.com`,
      password: `pw of ${name}`,
      uris: [{ uri: `https://${name}.example.com`, match: 'domain' }],
      totp: '',
      notes: '',
      customFields: [],
    },
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-02-03T00:00:00.000Z',
    _raw: {
      _id: id,
      itemType: 'login',
      passwordHistory: [
        { encryptedPassword: 'enc', iv: 'iv', tag: 'tag', changedAt: '2026-01-02T00:00:00.000Z' },
      ],
    },
  } as unknown as DecryptedVaultItem;
}

/** Controls that live beside the routes, so they work from any screen. */
function Controls() {
  const navigate = useNavigate();
  const location = useLocation();
  return (
    <div>
      <button type="button" onClick={() => void navigate(-2)}>
        jump back two
      </button>
      <button type="button" onClick={() => void navigate('/vault')}>
        go to list
      </button>
      <button type="button" onClick={() => void navigate('/documents')}>
        go to documents
      </button>
      <output data-testid="path">{location.pathname}</output>
      <output data-testid="entry">{location.key}</output>
    </div>
  );
}

/** Open `alpha` with `bravo` two entries behind it, as a history jump needs. */
async function openAlpha(inStrictMode = false): Promise<void> {
  const tree = (
    <MemoryRouter
      initialEntries={['/vault/item-bravo', '/vault', '/vault/item-alpha']}
      initialIndex={2}
    >
      <Controls />
      <Routes>
        <Route path="/vault/:id" element={<VaultItemPage />} />
        <Route path="/vault" element={<div />} />
        <Route path="/documents" element={<div />} />
      </Routes>
    </MemoryRouter>
  );
  await act(async () => {
    render(inStrictMode ? <StrictMode>{tree}</StrictMode> : tree);
    await Promise.resolve();
  });
  expect(screen.getByRole('heading', { level: 1, name: 'alpha' })).toBeInTheDocument();
}

const path = () => screen.getByTestId('path').textContent;
const entry = () => screen.getByTestId('entry').textContent;

async function jumpToBravo(): Promise<void> {
  await act(async () => {
    fireEvent.click(screen.getByText('jump back two'));
    await Promise.resolve();
  });
  expect(path()).toBe('/vault/item-bravo');
}

function held() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

async function settle(action: () => void): Promise<void> {
  await act(async () => {
    action();
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

const openDelete = () => {
  fireEvent.click(screen.getByRole('button', { name: /delete/i }));
  return within(screen.getByRole('alertdialog'));
};

const username = () => screen.getByLabelText<HTMLInputElement>(/^username/i);

beforeEach(() => {
  vi.clearAllMocks();
  harness.deleteItemApi.mockResolvedValue(undefined);
  harness.permanentDeleteApi.mockResolvedValue(undefined);
  useVaultStore.setState(pristineVault, true);
  useAuthStore.setState(pristineAuth, true);
  useVaultStore.setState({
    items: [makeLogin('alpha'), makeLogin('bravo')],
    fetchItems: vi.fn().mockResolvedValue(undefined),
    fetchTrashItems: vi.fn().mockResolvedValue(undefined),
    updateItem: vi.fn().mockResolvedValue(undefined),
  });
});

afterEach(() => {
  cleanup();
});

describe('a history jump from one vault item to another', () => {
  it("closes the first item's editor, and the second's own editor saves its own values", async () => {
    const { updateItem, fetchItems, fetchTrashItems } = useVaultStore.getState();
    await openAlpha();
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(username(), { target: { value: 'draft of alpha' } });

    await jumpToBravo();

    expect(screen.getByRole('heading', { level: 1, name: 'bravo' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update' })).toBeNull();
    // The jump itself asks the server for nothing.
    expect(updateItem).not.toHaveBeenCalled();
    expect(fetchItems).not.toHaveBeenCalled();
    expect(fetchTrashItems).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    expect(username()).toHaveValue('bravo@example.com');
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => {
      expect(updateItem).toHaveBeenCalledTimes(1);
    });
    expect(vi.mocked(updateItem).mock.calls[0]).toMatchObject([
      'item-bravo',
      'login',
      'bravo',
      { username: 'bravo@example.com', password: 'pw of bravo' },
      {},
    ]);
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Update' })).toBeNull();
    });
  });

  it("keeps the second item's editor and its draft when the first item's save finishes", async () => {
    const request = held();
    const reRead = held();
    // The re-read after a save empties the list and fills it again, as the real
    // one does.
    const fetchItems = vi.fn(async () => {
      const { items } = useVaultStore.getState();
      useVaultStore.setState({ items: [], loading: true });
      await reRead.promise;
      useVaultStore.setState({ items, loading: false });
    });
    const updateItem = vi.fn(() => request.promise);
    useVaultStore.setState({ updateItem, fetchItems });
    await openAlpha();
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => {
      expect(updateItem).toHaveBeenCalledTimes(1);
    });
    await jumpToBravo();
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(username(), { target: { value: 'draft of bravo' } });

    await settle(request.release);
    expect(useVaultStore.getState().items).toEqual([]);
    expect(username()).toHaveValue('draft of bravo');
    await settle(reRead.release);

    expect(username()).toHaveValue('draft of bravo');
    // The saved row still refreshes the offline copy, wherever the reader is.
    expect(fetchItems).toHaveBeenCalledTimes(1);
  });

  it('drops an open delete confirmation and releases the page scroll', async () => {
    await openAlpha();
    openDelete();
    expect(document.body.style.overflow).toBe('hidden');

    await jumpToBravo();

    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.body.style.overflow).toBe('');
    expect(harness.deleteItemApi).not.toHaveBeenCalled();
  });

  it('drops an open rename dialog', async () => {
    const broken = { _raw: 'not-json' };
    useVaultStore.setState({ items: [makeLogin('alpha', broken), makeLogin('bravo', broken)] });
    await openAlpha();
    fireEvent.click(screen.getByRole('button', { name: /rename/i }));
    expect(screen.getByRole('dialog', { name: 'Rename item' })).toBeInTheDocument();

    await jumpToBravo();

    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it("does not show the first item's old passwords under the second", async () => {
    useAuthStore.setState({ vaultKey: {} as CryptoKey });
    harness.decryptVaultField.mockResolvedValue('old secret of alpha');
    await openAlpha();
    await settle(() => fireEvent.click(screen.getByRole('button', { name: /password history/i })));
    expect(screen.getByText(/^Previous password/)).toBeInTheDocument();

    await jumpToBravo();

    expect(screen.getByRole('button', { name: /password history/i })).toBeInTheDocument();
    expect(screen.queryByText(/^Previous password/)).toBeNull();
  });

  it('keeps the editor and its draft when the same item is replaced in the list', async () => {
    await openAlpha();
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(username(), { target: { value: 'draft of alpha' } });

    act(() => {
      useVaultStore.setState({
        items: [{ ...makeLogin('alpha'), favorite: true }, makeLogin('bravo')],
      });
    });

    expect(username()).toHaveValue('draft of alpha');
  });
});

describe('a delete or restore of a vault item the reader waits for', () => {
  // With other items in the trash the row moves there and the detail view stays;
  // with an empty one the row leaves both lists, and the view with it.
  it.each([
    { otherTrash: false, inStrictMode: false },
    { otherTrash: false, inStrictMode: true },
    { otherTrash: true, inStrictMode: false },
  ])('returns to the vault after a delete (%o)', async ({ otherTrash, inStrictMode }) => {
    if (otherTrash) useVaultStore.setState({ trashItems: [makeLogin('charlie')] });
    await openAlpha(inStrictMode);
    const dialog = openDelete();
    await settle(() => fireEvent.click(dialog.getByRole('button', { name: 'Delete' })));

    expect(useVaultStore.getState().items.map((item) => item.id)).toEqual(['item-bravo']);
    expect(path()).toBe('/vault');
  });

  it('returns to the vault after deleting the only item, while the empty vault is read again', async () => {
    const fetchItems = vi.fn(() => {
      useVaultStore.setState({ loading: true });
      return new Promise<void>(() => undefined);
    });
    useVaultStore.setState({ items: [makeLogin('alpha')], fetchItems });
    await openAlpha();
    const dialog = openDelete();
    await settle(() => fireEvent.click(dialog.getByRole('button', { name: 'Delete' })));

    expect(fetchItems).toHaveBeenCalledTimes(1);
    expect(path()).toBe('/vault');
  });

  it('returns to the vault after a permanent delete', async () => {
    useVaultStore.setState({ items: [makeLogin('bravo')], trashItems: [makeLogin('alpha')] });
    await openAlpha();
    const dialog = openDelete();
    await settle(() => fireEvent.click(dialog.getByRole('button', { name: 'Delete' })));

    expect(harness.permanentDeleteApi.mock.calls).toEqual([['item-alpha']]);
    expect(path()).toBe('/vault');
  });

  it('returns to the vault after a restore', async () => {
    useVaultStore.setState({
      items: [makeLogin('bravo')],
      trashItems: [makeLogin('alpha')],
      restoreItem: vi.fn().mockResolvedValue(undefined),
    });
    await openAlpha();
    await settle(() => fireEvent.click(screen.getByRole('button', { name: /restore/i })));

    expect(path()).toBe('/vault');
  });
});

describe('a delete or restore of a vault item that finishes after the reader has left', () => {
  it.each(['go to list', 'go to documents', 'jump back two'])(
    'does not navigate after a delete and "%s"',
    async (where) => {
      const request = held();
      harness.deleteItemApi.mockReturnValue(request.promise);
      await openAlpha();
      const dialog = openDelete();
      fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
      fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
      await settle(() => fireEvent.click(screen.getByText(where)));
      const arrived = { path: path(), entry: entry() };

      await settle(request.release);

      expect({ path: path(), entry: entry() }).toEqual(arrived);
      expect(harness.deleteItemApi.mock.calls).toEqual([['item-alpha']]);
      expect(harness.toast.mock.calls).toEqual([
        [{ title: 'Item moved to trash', type: 'success' }],
      ]);
    },
  );

  it('does not navigate after a permanent delete', async () => {
    const request = held();
    harness.permanentDeleteApi.mockReturnValue(request.promise);
    useVaultStore.setState({ items: [makeLogin('bravo')], trashItems: [makeLogin('alpha')] });
    await openAlpha();
    const dialog = openDelete();
    fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
    fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
    fireEvent.click(screen.getByText('go to list'));
    const arrived = entry();

    await settle(request.release);

    expect(entry()).toBe(arrived);
    expect(harness.toast.mock.calls).toEqual([
      [{ title: 'Item permanently deleted', type: 'success' }],
    ]);
  });

  it('does not navigate after a restore', async () => {
    const request = held();
    useVaultStore.setState({
      items: [makeLogin('bravo')],
      trashItems: [makeLogin('alpha')],
      restoreItem: vi.fn(() => request.promise),
    });
    await openAlpha();
    fireEvent.click(screen.getByRole('button', { name: /restore/i }));
    fireEvent.click(screen.getByText('go to list'));
    const arrived = entry();

    await settle(request.release);

    expect(entry()).toBe(arrived);
    expect(harness.toast.mock.calls).toEqual([[{ title: 'Item restored', type: 'success' }]]);
  });
});
