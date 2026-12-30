/**
 * The largest requests this client can legitimately make are admitted by the server.
 *
 * The server judges a JSON body by how many objects and commas it holds, before it
 * parses it (`server/src/utils/jsonStructure.ts`), and refuses one past its limits
 * with a 400 that says nothing about the vault. Were a limit below what this client
 * really sends, the owner of a FULL account, and nobody else, could no longer rotate
 * the vault key or restore a backup. So every builder is run here at the most an
 * account may hold, its body is taken where it leaves the client, and it is put
 * through the very scan and limits the server uses.
 *
 * Nothing is rebuilt by hand: the bodies come from the pages, the store and the import
 * pipeline. Two things are replaced. The API client, which is where the bodies are
 * caught. And AES, by a cipher that returns its input with a tag of the right length:
 * a full vault is a quarter of a million seals, the lengths are the same, and what the
 * bytes are plays no part in what is measured.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import {
  MAX_DOCUMENTS_PER_ROTATION,
  MAX_FOLDERS_PER_USER,
  MAX_ITEMS_PER_USER,
  MAX_LOGIN_PASSWORD_LENGTH,
  MAX_NOTE_CONTENT_LENGTH,
  MAX_RESTORE_DATA_LENGTH,
  MAX_TAGS_PER_ITEM,
  PASSWORD_HISTORY_MAX,
} from '@hvault/shared';
import {
  ACCOUNT_JSON_LIMITS,
  LARGE_JSON_LIMITS,
  findJsonStructureProblem,
  type JsonStructureLimits,
} from '../../server/src/utils/jsonStructure';
import { loadSettingsLazyModules } from './settingsLazyModules';
import { loadBeforeTests } from './support/loadBeforeTests';

const mocks = vi.hoisted(() => ({
  toast: vi.fn(),
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn(),
}));

vi.mock('../src/components/ui/Toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('../src/stores/heldVaultKey', () => ({
  beginOwnRotation: vi.fn(),
  endOwnRotation: vi.fn(),
  checkHeldVaultKey: vi.fn(),
  resetHeldVaultKeyChecks: vi.fn(),
}));
vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));
// Its check reads the whole vault in the background; not what is under test here.
vi.mock('../src/components/settings/UnreadableEntriesCard', () => ({
  UnreadableEntriesCard: () => null,
}));
vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  api: { get: mocks.get, post: mocks.post, put: mocks.put, delete: vi.fn() },
}));
vi.mock('../src/services/api/configApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/api/configApi')>()),
  readDocumentsConfigFresh: () => Promise.resolve({ enabled: true }),
  readCustomFieldsLimitFresh: () => Promise.resolve(30),
}));
vi.mock('../src/hooks/useUserSettings', () => ({
  useUserSettings: () => ({ autoLockTimeout: 15, clipboardClearTimeout: 30, theme: 'system' }),
  clearSettingsCache: vi.fn(),
}));

import { useAuthStore } from '../src/stores/authStore';
import { useVaultStore } from '../src/stores/vaultStore';
import {
  newEpoch,
  wrapVaultKey,
  type WrappedVaultKey,
} from '../src/services/crypto/accountVaultKey';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { encryptVaultField } from '../src/services/crypto/vaultField';
import { deriveWrapKey, wrapDek } from '../src/services/crypto/documentCryptoService';
import { buildImportOperations, chunkImportOperations } from '../src/services/import';
import type { ResolvableImportItem } from '../src/services/import';
import { buildPurgePayload } from '../src/services/vault/unreadableEntries';

const USER_ID = '65a1b2c3d4e5f60718293a4b';
const TAG_BYTES = 16;
const NOW = '2026-12-25T00:00:00.000Z';

const idOf = (kind: number, index: number): string =>
  kind.toString(16) + index.toString(16).padStart(23, '0');
const times = <T,>(count: number, make: (index: number) => T): T[] =>
  Array.from({ length: count }, (_, index) => make(index));
const ok = (data: unknown): Promise<unknown> => Promise.resolve({ data: { success: true, data } });

// ---------------------------------------------------------------------------
// What a body is measured by
// ---------------------------------------------------------------------------

/** What `text` holds, counted without the scan under test: from the parsed value. */
function measure(text: string): JsonStructureLimits & { bytes: number } {
  const total = { bytes: new TextEncoder().encode(text).length, containers: 0, commas: 0 };
  const walk = (value: unknown): void => {
    if (typeof value !== 'object' || value === null) return;
    const members = Object.values(value);
    total.containers += 1;
    total.commas += Math.max(0, members.length - 1);
    members.forEach(walk);
  };
  walk(JSON.parse(text));
  return total;
}

// ---------------------------------------------------------------------------
// A full account
// ---------------------------------------------------------------------------

let vaultKey: CryptoKey;
let mek: CryptoKey;
let wrapper: WrappedVaultKey;
/** Rows as the server returns them, at every cap an account has. */
let items: Record<string, unknown>[];
let folders: Record<string, unknown>[];
let documents: Record<string, unknown>[];

const digestKey = async (text: string): Promise<CryptoKey> =>
  crypto.subtle.importKey(
    'raw',
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)),
    'AES-GCM',
    true,
    ['encrypt', 'decrypt'],
  );

const bytesOf = (source: BufferSource): Uint8Array =>
  ArrayBuffer.isView(source)
    ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
    : new Uint8Array(source);

/** AES-GCM's shape without its work: the input, then sixteen bytes of tag. */
function replaceAes(): void {
  vi.spyOn(crypto.subtle, 'encrypt').mockImplementation((_algorithm, _key, data) => {
    const input = bytesOf(data);
    const sealed = new Uint8Array(input.length + TAG_BYTES);
    sealed.set(input);
    return Promise.resolve(sealed.buffer);
  });
  vi.spyOn(crypto.subtle, 'decrypt').mockImplementation((_algorithm, _key, data) => {
    const input = bytesOf(data);
    return Promise.resolve(input.slice(0, input.length - TAG_BYTES).buffer);
  });
}

async function fillAccount(): Promise<void> {
  // One of each is sealed by the client's own code; the rest differ only in their ids.
  const rowId = idOf(1, 0);
  const seal = (text: string, role: 'item.name' | 'item.password-history' | 'folder.name') =>
    encryptVaultField(text, { role, rowId }, vaultKey);
  const name = await seal('Example', 'item.name');
  const data = await encryptVaultField(
    JSON.stringify({ username: 'someone', password: 'secret', uris: [], notes: '' }),
    { role: 'item.data', rowId, itemType: 'login' },
    vaultKey,
  );
  const old = await seal('an old password', 'item.password-history');
  const folderName = await seal('Folder', 'folder.name');
  const dek = await wrapDek(
    crypto.getRandomValues(new Uint8Array(32)),
    await deriveWrapKey(vaultKey, rowId),
  );

  folders = times(MAX_FOLDERS_PER_USER, (index) => ({
    _id: idOf(2, index),
    encryptedName: folderName.encrypted,
    nameIv: folderName.iv,
    nameTag: folderName.tag,
    parentId: null,
    sortOrder: 0,
    createdAt: NOW,
    updatedAt: NOW,
  }));
  items = times(MAX_ITEMS_PER_USER, (index) => ({
    _id: idOf(1, index),
    itemType: 'login',
    folderId: idOf(2, index % MAX_FOLDERS_PER_USER),
    tags: times(MAX_TAGS_PER_ITEM, (tag) => `tag-${String(tag)}`),
    favorite: false,
    encryptedData: data.encrypted,
    dataIv: data.iv,
    dataTag: data.tag,
    encryptedName: name.encrypted,
    nameIv: name.iv,
    nameTag: name.tag,
    passwordHistory: times(PASSWORD_HISTORY_MAX, () => ({
      encryptedPassword: old.encrypted,
      iv: old.iv,
      tag: old.tag,
      changedAt: NOW,
    })),
    createdAt: NOW,
    updatedAt: NOW,
  }));
  documents = times(MAX_DOCUMENTS_PER_ROTATION, (index) => ({ _id: idOf(3, index), ...dek }));
}

/** One page of `rows`, as every list route answers. */
function page(rows: readonly unknown[], params: { page?: number; limit?: number } = {}) {
  const { page: number = 1, limit = 50 } = params;
  return Promise.resolve({
    data: {
      success: true,
      data: rows.slice((number - 1) * limit, number * limit),
      pagination: {
        page: number,
        limit,
        total: rows.length,
        totalPages: Math.max(1, Math.ceil(rows.length / limit)),
      },
    },
  });
}

const BACKUP_KEY = {
  encryptedBWK: 'QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=',
  bwkIv: 'QUFBQUFBQUFBQUFB',
  bwkTag: 'QUFBQUFBQUFBQUFBQUFBQQ==',
  bwkSalt: 'c2FsdHNhbHRzYWx0c2FsdA==',
};

const profile = () => ({
  email: 'owner@example.com',
  emailVerified: true,
  twoFactorEnabled: false,
  encryptedVaultKey: wrapper.encrypted,
  vaultKeyIv: wrapper.iv,
  vaultKeyTag: wrapper.tag,
  vaultKeyBinding: wrapper.binding,
  vaultKeyVersion: 4,
  interruptedRotation: false,
  kdfIterations: 600_000,
  settings: {
    autoLockTimeout: 15,
    lockOnHidden: false,
    lockOnHiddenDelay: 1,
    clipboardClearTimeout: 30,
    theme: 'system',
    backup: {
      enabled: true,
      scheduleHour: 3,
      backupEmails: [],
      backupRecipients: [],
      isConfigured: true,
      ...BACKUP_KEY,
    },
  },
});

function answerGet(url: string, options?: { params?: { page?: number; limit?: number } }) {
  switch (url) {
    case '/vault/items':
      return page(items, options?.params);
    case '/documents':
      return page(documents, options?.params);
    case '/folders':
      return ok(folders);
    case '/user/profile':
      return ok(profile());
    default:
      return page([], options?.params);
  }
}

/** The one body the client sent to `url`, as the text that goes on the wire. */
function sentTo(send: typeof mocks.post, url: string): string {
  const bodies = send.mock.calls.filter(([to]) => to === url).map(([, body]) => body as unknown);
  expect(bodies, `requests to ${url}`).toHaveLength(1);
  return JSON.stringify(bodies[0]);
}

beforeAll(loadSettingsLazyModules);
loadBeforeTests(
  () => import('../src/pages/SettingsPage'),
  () => import('../src/pages/BackupSettingsPage'),
);

beforeEach(async () => {
  replaceAes();
  vi.spyOn(cryptoService, 'deriveKeys').mockImplementation(async (password) => ({
    masterEncryptionKey: await digestKey(`mek:${password}`),
    authKey: new Uint8Array(32).buffer,
  }));
  vi.spyOn(cryptoService, 'deriveBEK').mockImplementation((password) =>
    digestKey(`bek:${password}`),
  );
  mek = await digestKey('mek:MasterPassword1!');
  vaultKey = await cryptoService.importVaultKey(cryptoService.generateVaultKey());
  wrapper = await wrapVaultKey(vaultKey, mek, newEpoch());
  mocks.get.mockImplementation(answerGet);
  mocks.post.mockResolvedValue({ data: { success: true, data: {} } });
  mocks.put.mockResolvedValue({ data: { success: false } });
  useAuthStore.setState({
    isAuthenticated: true,
    isLocked: false,
    user: { userId: USER_ID, email: 'owner@example.com' },
    vaultKey,
    mek,
    vaultKeyVersion: 4,
  });
});

afterEach(() => {
  // Before the store is emptied: the pages are subscribed to it.
  cleanup();
  vi.restoreAllMocks();
  for (const mock of Object.values(mocks)) mock.mockReset();
  useVaultStore.setState({ items: [] });
  useAuthStore.setState({ vaultKey: null, mek: null, user: null, isAuthenticated: false });
});

async function renderPage(load: () => Promise<{ default: React.ComponentType }>): Promise<void> {
  const { default: Page } = await load();
  await act(async () => {
    render(
      <MemoryRouter>
        <Page />
      </MemoryRouter>,
    );
  });
}

describe('a full account fits the limits of the two 30 MB routes', () => {
  beforeEach(fillAccount);

  it('when the vault key is rotated', async () => {
    await renderPage(() => import('../src/pages/SettingsPage'));
    fireEvent.click(await screen.findByText('Rotate Key', undefined, { timeout: 60_000 }));
    fireEvent.change(
      await screen.findByPlaceholderText('Master password', undefined, { timeout: 60_000 }),
      {
        target: { value: 'MasterPassword1!' },
      },
    );
    await act(async () => {
      fireEvent.click(screen.getByText('Confirm Rotation'));
      await vi.waitFor(
        () => {
          expect(mocks.post.mock.calls.map(([url]) => url as string)).toContain(
            '/vault/items/bulk-reencrypt',
          );
        },
        { timeout: 60_000 },
      );
    });

    const body = sentTo(mocks.post, '/vault/items/bulk-reencrypt');
    expect(findJsonStructureProblem(body, LARGE_JSON_LIMITS)).toBeNull();
    // The whole account is in it, every item with its full history: an object per row,
    // an array and ten objects per history, three arrays, what the new key is bound to
    // and the body itself.
    const { containers, commas } = measure(body);
    expect(containers).toBe(
      MAX_ITEMS_PER_USER * (2 + PASSWORD_HISTORY_MAX) +
        MAX_FOLDERS_PER_USER +
        MAX_DOCUMENTS_PER_ROTATION +
        5,
    );
    expect(commas).toBeGreaterThan(500_000);
  }, 240_000);

  it('when a backup is restored, in the request and in the file inside it', async () => {
    // A backup file holds at most this many rows in all.
    const backup = {
      version: 1,
      exportedAt: NOW,
      // The account's own wrapper: its key opens the rows, and every one is sealed again.
      encryptedVaultKey: wrapper.encrypted,
      vaultKeyIv: wrapper.iv,
      vaultKeyTag: wrapper.tag,
      backupEncryption: BACKUP_KEY,
      folders: folders.slice(0, 1),
      items: items.slice(1),
    };
    await renderPage(() => import('../src/pages/BackupSettingsPage'));
    fireEvent.click(await screen.findByText('Restore from File', undefined, { timeout: 60_000 }));
    fireEvent.change(document.querySelector('#restore-backup-file')!, {
      target: {
        files: [new File([JSON.stringify(backup)], 'backup.enc', { type: 'application/json' })],
      },
    });
    fireEvent.change(document.querySelector('#restore-password')!, {
      target: { value: 'BackupPassword1!' },
    });
    fireEvent.click(screen.getByText('Restore'));
    // The file carries no signature, so the page asks first.
    const confirm = await screen.findByText('Restore Unverified Backup', undefined, {
      timeout: 60_000,
    });
    await act(async () => {
      fireEvent.click(confirm);
      await vi.waitFor(
        () => {
          expect(mocks.post.mock.calls.map(([url]) => url as string)).toContain('/backup/restore');
        },
        { timeout: 60_000 },
      );
    });

    const body = sentTo(mocks.post, '/backup/restore');
    const { data } = JSON.parse(body) as { data: string };
    // Were it longer, the size limit and not the structure would be what refuses it.
    expect(data.length).toBeLessThan(MAX_RESTORE_DATA_LENGTH);
    expect(findJsonStructureProblem(body, LARGE_JSON_LIMITS)).toBeNull();
    expect(findJsonStructureProblem(data, LARGE_JSON_LIMITS)).toBeNull();
    const inside = measure(data);
    expect(inside.containers).toBe((items.length - 1) * (3 + PASSWORD_HISTORY_MAX) + 1 + 3);
    // Every field a restore reads and nothing else: 12 of an item, 4 of each of its
    // previous passwords, 6 of the folder, 3 of the file.
    const perItem =
      11 + (MAX_TAGS_PER_ITEM - 1) + (PASSWORD_HISTORY_MAX - 1 + PASSWORD_HISTORY_MAX * 3);
    expect(inside.commas).toBe((items.length - 1) * perItem + (items.length - 2) + 5 + 2);
    // The request around it holds one object: the file is a string.
    expect(measure(body).containers).toBe(1);
  }, 240_000);
});

describe('the largest bodies of the 2 MB routes fit their limits', () => {
  /** Asserts one body is admitted, by size and by structure. */
  function expectAdmitted(body: string): void {
    expect(new TextEncoder().encode(body).length).toBeLessThan(2 * 1024 * 1024);
    expect(findJsonStructureProblem(body, ACCOUNT_JSON_LIMITS)).toBeNull();
  }

  it('a purge that names a whole vault', () => {
    const iv = 'v2:QUFBQUFBQUFBQUFB';
    const body = JSON.stringify(
      buildPurgePayload(
        {
          wrapper,
          items: times(MAX_ITEMS_PER_USER, (index) => ({
            id: idOf(1, index),
            nameIv: iv,
            dataIv: iv,
          })) as never,
          folders: times(MAX_FOLDERS_PER_USER, (index) => ({
            id: idOf(2, index),
            nameIv: iv,
          })) as never,
          damaged: { items: 0, folders: 0 },
          documents: 0,
        },
        'a'.repeat(64),
      ),
    );
    expectAdmitted(body);
    expect(measure(body).containers).toBe(MAX_ITEMS_PER_USER + MAX_FOLDERS_PER_USER + 3);
  });

  it('every batch of an import whose rows are as dense as they come', async () => {
    const small = (index: number): ResolvableImportItem => ({
      itemType: 'note',
      name: String(index),
      data: { content: '' },
      tags: times(MAX_TAGS_PER_ITEM, (tag) => tag.toString(36)),
      favorite: false,
    });
    const inserts = times(MAX_ITEMS_PER_USER, small);
    // Overwrites of logins with a full history, which changing the password rewrites.
    const old = { encryptedPassword: 'QQ==', iv: 'v2:QUFBQUFBQUFBQUFB', tag: 'dGFn' };
    const updates = times(3_000, (index) => ({
      incoming: {
        itemType: 'login' as const,
        name: String(index),
        data: { username: '', password: 'b', uris: [], notes: '' },
        tags: [],
        favorite: false,
      },
      existing: {
        id: idOf(1, index),
        itemType: 'login' as const,
        name: String(index),
        data: { username: '', password: 'a', uris: [], notes: '' },
        _raw: {
          passwordHistory: times(PASSWORD_HISTORY_MAX, () => ({
            ...old,
            tag: 'QUFBQUFBQUFBQUFBQUFBQQ==',
            changedAt: NOW,
          })),
        },
      },
    }));
    const built = await buildImportOperations({
      inserts,
      updates: updates as never,
      userId: USER_ID,
      vaultKey,
    });
    expect(built.failedCount).toBe(0);

    const bodies = [
      ...chunkImportOperations(built.inserts, []),
      ...chunkImportOperations([], built.updates),
    ].map((operations) =>
      JSON.stringify({
        format: 'json',
        operations,
        conflictStrategy: 'overwrite',
        vaultKeyVersion: 4,
      }),
    );

    expect(bodies.length).toBeGreaterThan(3);
    for (const body of bodies) expectAdmitted(body);
    const largest = bodies.map(measure);
    // Not vacuous: these are thousands of rows a batch, over a tenth of each limit.
    expect(Math.max(...largest.map(({ containers }) => containers))).toBeGreaterThan(2_100);
    expect(Math.max(...largest.map(({ commas }) => commas))).toBeGreaterThan(14_500);
  }, 60_000);

  it('the largest entry, created and then updated with ten old passwords of the longest kind', async () => {
    const longest = 'p'.repeat(MAX_LOGIN_PASSWORD_LENGTH);
    const tags = times(MAX_TAGS_PER_ITEM, (tag) => String(tag).padStart(50, 'é'));
    const note = {
      content: 'n'.repeat(MAX_NOTE_CONTENT_LENGTH),
      customFields: times(32, (index) => ({
        name: `field ${String(index)}`,
        value: 'v'.repeat(10_000),
        type: 'text',
      })),
    };
    await useVaultStore
      .getState()
      .createItem('note', 'Large', note, { tags })
      // The stubbed answer names no row, which the store refuses once it is sent.
      .catch(() => undefined);
    const created = sentTo(mocks.post, '/vault/items');
    expectAdmitted(created);
    expect(created.length).toBeGreaterThan(490_000);

    const id = idOf(1, 1);
    const sealed = await encryptVaultField(
      longest,
      { role: 'item.password-history', rowId: id },
      vaultKey,
    );
    const login = { username: 'u', password: longest, uris: [], notes: 'n'.repeat(10_000) };
    useVaultStore.setState({
      items: [
        {
          id,
          itemType: 'login',
          name: 'Login',
          data: login,
          _raw: {
            _id: id,
            passwordHistory: times(PASSWORD_HISTORY_MAX, () => ({
              encryptedPassword: sealed.encrypted,
              iv: sealed.iv,
              tag: sealed.tag,
              changedAt: NOW,
            })),
          },
        } as never,
      ],
    });
    await useVaultStore
      .getState()
      .updateItem(id, 'login', 'Login', { ...login, password: `${longest.slice(1)}q` }, { tags });
    const updated = sentTo(mocks.put, `/vault/items/${id}`);
    expectAdmitted(updated);
    // The history went with it, and it is most of the body.
    expect(measure(updated).containers).toBe(3 + PASSWORD_HISTORY_MAX);
    expect(updated.length).toBeGreaterThan(130_000);
  });
});
