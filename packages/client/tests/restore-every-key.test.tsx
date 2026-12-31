/**
 * A restore through the page with REAL cryptography: the keys come out of the wrappers
 * in the file, under this session's master key and the typed backup password, and what
 * is sent is judged by whether this account can open it.
 *
 * `coverage-backup-settings.test.tsx` pins the page's decisions with a stand-in crypto
 * service, and `open-restore-rows.test.ts` the opening with real keys. Only here do both
 * meet, which is where a key recovered from the wrong wrapper would show. The transport
 * is the one thing replaced.
 */
import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { MemoryRouter } from 'react-router';

const { mockGetProfileApi, mockToast, mockApiGet, mockApiPost } = vi.hoisted(() => ({
  mockGetProfileApi: vi.fn(),
  mockToast: vi.fn(),
  mockApiGet: vi.fn(),
  mockApiPost: vi.fn(),
}));

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));
vi.mock('../src/services/api/userApi', () => ({
  getProfileApi: (...args: unknown[]) => mockGetProfileApi(...args),
}));
vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  api: {
    get: (...args: unknown[]) => mockApiGet(...args),
    post: (...args: unknown[]) => mockApiPost(...args),
    put: vi.fn(),
    delete: vi.fn(),
    interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    defaults: { headers: { common: {} } },
  },
}));
vi.mock('../src/hooks/useDocumentsConfig', () => ({ useDocumentsConfig: () => null }));
vi.mock('../src/components/ui/Toast', () => ({
  useToast: vi.fn().mockReturnValue({
    toast: (...args: unknown[]) => mockToast(...args),
    dismiss: vi.fn(),
    update: vi.fn(),
  }),
}));
vi.mock('../src/lib/lazyZxcvbn', () => ({
  getZxcvbn: () =>
    Promise.resolve(() => ({ score: 4, feedback: { warning: '', suggestions: [] } })),
}));

import { cryptoService } from '../src/services/crypto/cryptoService';
import { FLOOR_KEY_PREFIX, rememberVaultKey } from '../src/services/crypto/vaultKeyFloor';
import { useAuthStore } from '../src/stores/authStore';
import { accessTokenFor } from './support/accessTokens.js';
import { LIVE, bindKey, inAnAnswer } from './support/boundWrapper';
import { loadBeforeTests } from './support/loadBeforeTests';
import { WORK_END_LIMIT_MS } from './support/settlePage';
import { freshVaultKey, sealV2, specAad } from './support/vaultFieldSealer.js';

const BACKUP_PASSWORD = 'the backup password';
const EMAIL = 'test@example.com';

type Row = Record<string, unknown>;

let mek: CryptoKey;
let oldKey: CryptoKey;
let liveKey: CryptoKey;

/** A backup key and the wrapper of it that a file or a profile carries. */
interface BackupKey {
  bwk: ArrayBuffer;
  wrapper: { encryptedBWK: string; bwkIv: string; bwkTag: string; bwkSalt: string };
}
/** This account's own. */
let backupKey: BackupKey;

async function newBackupKey(password: string): Promise<BackupKey> {
  const bwk = cryptoService.generateBWK();
  const salt = cryptoService.generateSalt();
  const sealed = await cryptoService.encryptBWK(bwk, await cryptoService.deriveBEK(password, salt));
  return {
    bwk,
    wrapper: {
      encryptedBWK: sealed.encrypted,
      bwkIv: sealed.iv,
      bwkTag: sealed.tag,
      bwkSalt: cryptoService.arrayBufferToBase64(salt),
    },
  };
}

async function itemRow(id: string, text: string, key: CryptoKey, bound = false): Promise<Row> {
  const data = bound
    ? await sealV2(key, `data ${text}`, specAad('item.data', id, 'login'))
    : await cryptoService.encryptData(`data ${text}`, key);
  const name = bound
    ? await sealV2(key, `name ${text}`, specAad('item.name', id))
    : await cryptoService.encryptData(`name ${text}`, key);
  return {
    _id: id,
    itemType: 'login',
    encryptedData: data.encrypted,
    dataIv: data.iv,
    dataTag: data.tag,
    encryptedName: name.encrypted,
    nameIv: name.iv,
    nameTag: name.tag,
  };
}

/** A backup, signed with its backup key (this account's by default) as the page signs one. */
async function backupFile(
  contents: { items: Row[]; folders?: Row[] },
  keys: { wrapped: CryptoKey; under?: CryptoKey; copy: CryptoKey | null; wrapper?: Row },
  { bwk, wrapper: bwkWrapper }: BackupKey = backupKey,
): Promise<File> {
  const wrapper = await cryptoService.encryptVaultKey(keys.wrapped, keys.under ?? mek);
  const copy = keys.copy && (await cryptoService.encryptVaultKeyWithBWK(keys.copy, bwk));
  const body: Row = {
    folders: [],
    ...contents,
    encryptedVaultKey: wrapper.encrypted,
    vaultKeyIv: wrapper.iv,
    vaultKeyTag: wrapper.tag,
    ...keys.wrapper,
    backupEncryption: {
      ...bwkWrapper,
      ...(copy && {
        bwkEncryptedVaultKey: copy.encrypted,
        bwkVaultKeyIv: copy.iv,
        bwkVaultKeyTag: copy.tag,
      }),
    },
  };
  body.integrity = await cryptoService.computeBackupHmac(JSON.stringify(body), bwk);
  return new File([JSON.stringify(body)], 'backup.enc', { type: 'application/json' });
}

/** Restore `file` through the page's own form, and answer the rows it sent. */
async function restore(
  file: File,
  { unverified = false } = {},
): Promise<{ items: Row[]; folders: Row[] } & Row> {
  const { default: BackupSettingsPage } = await import('../src/pages/BackupSettingsPage');
  const { container } = render(
    <MemoryRouter>
      <BackupSettingsPage />
    </MemoryRouter>,
  );
  fireEvent.click(await screen.findByText('Restore from File'));
  fireEvent.change(container.querySelector('input[type="file"]')!, { target: { files: [file] } });
  fireEvent.change(container.querySelector('#restore-password')!, {
    target: { value: BACKUP_PASSWORD },
  });
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
  });
  if (unverified) {
    // Its signature agrees only with the key the file itself carries.
    const confirm = await screen.findByRole(
      'button',
      { name: 'Restore Unverified Backup' },
      { timeout: 30_000 },
    );
    expect(mockApiPost).not.toHaveBeenCalled();
    fireEvent.click(confirm);
  }
  await waitFor(() => expect(mockToast).toHaveBeenCalled(), { timeout: 30_000 });
  // The toast is not the end: the page wipes the file's keys after it. The form it has
  // closed says when: opened again, its button reads "Restoring..." until that is done.
  const guard = { timeout: WORK_END_LIMIT_MS };
  fireEvent.click(await screen.findByText('Restore from File', undefined, guard));
  await screen.findByRole('button', { name: 'Restore' }, guard);
  const sent = mockApiPost.mock.calls.filter(([url]) => url === '/backup/restore');
  expect(sent).toHaveLength(1);
  const body = sent[0]![1] as Row;
  // Only the rows, how to merge them and the key generation: nothing replaces a key.
  expect(Object.keys(body).sort()).toEqual(['conflictStrategy', 'data', 'vaultKeyVersion']);
  const payload = JSON.parse(String(body.data)) as { items: Row[]; folders: Row[] } & Row;
  for (const field of ['encryptedVaultKey', 'vaultKeyIv', 'vaultKeyTag', 'backupEncryption']) {
    expect(payload).not.toHaveProperty(field);
  }
  return payload;
}

/** What this account reads out of a restored item, opened as an unbound row. */
async function read(row: Row | undefined): Promise<string[]> {
  const text = (value: unknown): string => String(value);
  return Promise.all([
    cryptoService.decryptData(
      text(row?.encryptedData),
      text(row?.dataIv),
      text(row?.dataTag),
      liveKey,
    ),
    cryptoService.decryptData(
      text(row?.encryptedName),
      text(row?.nameIv),
      text(row?.nameTag),
      liveKey,
    ),
  ]);
}

const A = 'aaaaaaaaaaaaaaaaaaaaaaaa';
const B = 'bbbbbbbbbbbbbbbbbbbbbbbb';
const SUCCESS = [[{ title: 'Backup restored successfully', type: 'success' }]];

loadBeforeTests(() => import('../src/pages/BackupSettingsPage'));

async function masterKey(): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', cryptoService.generateVaultKey(), 'AES-GCM', false, [
    'encrypt',
    'decrypt',
  ]);
}

beforeEach(async () => {
  vi.clearAllMocks();
  mek = await masterKey();
  oldKey = await freshVaultKey();
  liveKey = await freshVaultKey();
  backupKey = await newBackupKey(BACKUP_PASSWORD);
  useAuthStore.setState({
    accessToken: accessTokenFor('u1'),
    user: { userId: 'u1', email: EMAIL },
    isAuthenticated: true,
    isLocked: false,
    vaultKey: liveKey,
    mek,
    vaultKeyVersion: 7,
  });
  mockGetProfileApi.mockResolvedValue({
    data: {
      success: true,
      data: {
        settings: {
          backup: {
            enabled: false,
            scheduleHour: 3,
            backupRecipients: [],
            isConfigured: true,
            ...backupKey.wrapper,
          },
        },
      },
    },
  });
  mockApiGet.mockResolvedValue({
    data: {
      success: true,
      data: [],
      pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
    },
  });
  mockApiPost.mockResolvedValue({
    data: {
      success: true,
      data: { itemsRestored: 2, itemsSkipped: 0, foldersRestored: 1, foldersSkipped: 0 },
    },
  });
});

describe('restoring a backup whose rows are under more than one key', () => {
  it('restores the entries from before and after a password reset, all readable by this account', async () => {
    const after = await itemRow(A, 'after the reset', liveKey);
    const before = await itemRow(B, 'before the reset', oldKey, true);
    const folderName = await cryptoService.encryptData('old folder', oldKey);
    const file = await backupFile(
      {
        items: [after, before],
        folders: [
          {
            _id: A,
            encryptedName: folderName.encrypted,
            nameIv: folderName.iv,
            nameTag: folderName.tag,
          },
        ],
      },
      { wrapped: liveKey, copy: oldKey },
    );
    const sent = await restore(file);

    // Under this account's key already: byte for byte as it was in the file.
    expect(sent.items[0]).toEqual(after);
    expect(sent.items[1]?._id).toBe(B);
    expect(await read(sent.items[1])).toEqual(['data before the reset', 'name before the reset']);
    const folder = sent.folders[0]!;
    expect(
      await cryptoService.decryptData(
        String(folder.encryptedName),
        String(folder.nameIv),
        String(folder.nameTag),
        liveKey,
      ),
    ).toBe('old folder');
    expect(mockToast.mock.calls).toEqual(SUCCESS);
    // The session's key is the one it had.
    expect(useAuthStore.getState().vaultKey).toBe(liveKey);
  });

  it('restores a backup whose only key is bound to its epoch and generation', async () => {
    // An account that stores no copy of its vault key puts none in the file: the
    // wrapper is then the only way in, and it opens only with the binding beside it.
    const wrapper = await bindKey(oldKey, mek, LIVE);
    const file = await backupFile(
      { items: [await itemRow(A, 'bound', oldKey, true)] },
      { wrapped: oldKey, copy: null, wrapper: inAnAnswer(wrapper) },
    );
    const sent = await restore(file);

    expect(sent.items).toHaveLength(1);
    expect(await read(sent.items[0])).toEqual(['data bound', 'name bound']);
    expect(mockToast.mock.calls).toEqual(SUCCESS);
    expect(useAuthStore.getState().vaultKey).toBe(liveKey);
  });

  it('restores a backup from before a rotation this device has seen', async () => {
    // The device accepted generation 9; the file's only key is of generation 3. A file is
    // as old as it is: refusing it would refuse every backup made before a rotation.
    await rememberVaultKey(await bindKey(liveKey, mek, { ...LIVE, generation: 9 }), EMAIL);
    const remembered = { ...localStorage };
    expect(Object.keys(remembered).filter((key) => key.startsWith(FLOOR_KEY_PREFIX))).toHaveLength(
      1,
    );
    const wrapper = await bindKey(oldKey, mek, { ...LIVE, generation: 3 });
    const file = await backupFile(
      { items: [await itemRow(A, 'before', oldKey, true)] },
      { wrapped: oldKey, copy: null, wrapper: inAnAnswer(wrapper) },
    );

    const sent = await restore(file);

    expect(await read(sent.items[0])).toEqual(['data before', 'name before']);
    expect(mockToast.mock.calls).toEqual(SUCCESS);
    // And it is no key this device now takes for the account's.
    expect({ ...localStorage }).toEqual(remembered);
  });

  it('restores, as it is, a backup whose wrapper no longer opens and whose copy is outdated', async () => {
    // Made before a master password change, by a version that left the copy of an older
    // key behind: neither key in the file opens the entry, and the live one does.
    const row = await itemRow(A, 'kept', liveKey);
    const sent = await restore(
      await backupFile(
        { items: [row] },
        { wrapped: liveKey, under: await masterKey(), copy: oldKey },
      ),
    );
    expect(sent.items).toEqual([row]);
    expect(mockToast.mock.calls).toEqual(SUCCESS);
  });

  it('restores another account’s backup from its copy, sealed again under this account’s key', async () => {
    const foreign = await freshVaultKey();
    const sent = await restore(
      await backupFile(
        { items: [await itemRow(A, 'theirs', foreign, true)] },
        { wrapped: foreign, under: await masterKey(), copy: foreign },
        // Their own backup key: only the wrapper in the FILE opens to it.
        await newBackupKey(BACKUP_PASSWORD),
      ),
      { unverified: true },
    );
    expect(await read(sent.items[0])).toEqual(['data theirs', 'name theirs']);
    expect(mockToast.mock.calls).toEqual(SUCCESS);
  });

  it('restores what opens and counts the entry no key opens', async () => {
    const readable = await itemRow(A, 'fine', oldKey);
    const sent = await restore(
      await backupFile(
        { items: [readable, await itemRow(B, 'lost', await freshVaultKey())] },
        { wrapped: liveKey, copy: oldKey },
      ),
    );
    expect(sent.items.map((row) => row._id)).toEqual([A]);
    expect(await read(sent.items[0])).toEqual(['data fine', 'name fine']);
    expect(mockToast.mock.calls).toEqual([
      [
        {
          title: 'Backup restored. 1 undecryptable item(s)/folder(s) were skipped.',
          type: 'warning',
        },
      ],
    ]);
  });

  it('keeps the ids and the folder tree of rows it seals again', async () => {
    // The server matches a row to the one the account already has by its id, and files it
    // by its parent's: a re-sealed row that lost either would come back as a duplicate, at
    // the top level.
    const C = 'cccccccccccccccccccccccc';
    const folder = async (id: string, text: string, parentId?: string): Promise<Row> => {
      const name = await cryptoService.encryptData(text, oldKey);
      return {
        _id: id,
        encryptedName: name.encrypted,
        nameIv: name.iv,
        nameTag: name.tag,
        ...(parentId ? { parentId } : {}),
        icon: 'star',
        color: '#112233',
        sortOrder: 3,
      };
    };
    const filed = {
      ...(await itemRow(A, 'filed', oldKey, true)),
      folderId: C,
      tags: ['work'],
      favorite: true,
    };
    const sent = await restore(
      await backupFile(
        { items: [filed], folders: [await folder(B, 'parent'), await folder(C, 'child', B)] },
        { wrapped: liveKey, copy: oldKey },
      ),
    );

    expect(sent.items).toHaveLength(1);
    expect(sent.items[0]).toMatchObject({
      _id: A,
      itemType: 'login',
      folderId: C,
      tags: ['work'],
      favorite: true,
    });
    expect(await read(sent.items[0])).toEqual(['data filed', 'name filed']);
    expect(sent.folders).toHaveLength(2);
    const look = { icon: 'star', color: '#112233', sortOrder: 3 };
    expect(sent.folders[0]).toMatchObject({ _id: B, ...look });
    expect(sent.folders[0]).not.toHaveProperty('parentId');
    expect(sent.folders[1]).toMatchObject({ _id: C, parentId: B, ...look });
  });
});
