// @vitest-environment node
/**
 * Which key opens each row of a backup (`services/backup/openRestoreRows.ts`), with real
 * Web Crypto and real wrappers.
 *
 * A backup can hold rows under two vault keys, and the restore used to try only one: a
 * backup made after a password reset lost everything from before it, and one carrying an
 * outdated copy lost everything. The keys here are taken out of wrappers built the way
 * the application builds them, so a row "opens" only when the whole chain holds, and
 * format-v2 rows come from an independent sealer (`support/vaultFieldSealer.ts`).
 */
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { cryptoService } from '../src/services/crypto/cryptoService.js';
import {
  openRestoreFolders,
  openRestoreItems,
  type RestoreKeyCandidate,
  type RestoreRow,
} from '../src/services/backup/openRestoreRows.js';
import { freshVaultKey, sealV2, specAad, type StoredTriple } from './support/vaultFieldSealer.js';

type Row = Record<string, unknown>;

const CHANGED_AT = '2026-01-01T00:00:00.000Z';

/** The key before a reset, the key after it, and one the backup knows nothing of. */
let oldKey: CryptoKey;
let newKey: CryptoKey;
let foreignKey: CryptoKey;
let mek: CryptoKey;
let bwk: ArrayBuffer;

beforeAll(async () => {
  [oldKey, newKey, foreignKey] = await Promise.all([
    freshVaultKey(),
    freshVaultKey(),
    freshVaultKey(),
  ]);
  mek = await crypto.subtle.importKey('raw', cryptoService.generateVaultKey(), 'AES-GCM', false, [
    'encrypt',
    'decrypt',
  ]);
  bwk = cryptoService.generateBWK();
});

const id = (n: number): string => n.toString(16).padStart(24, 'a');

async function v1(plaintext: string, key: CryptoKey): Promise<StoredTriple> {
  return cryptoService.encryptData(plaintext, key);
}

async function item(
  n: number,
  key: CryptoKey,
  extra: Row = {},
  seal: { data?: StoredTriple; name?: StoredTriple } = {},
): Promise<Row> {
  const data = seal.data ?? (await v1(`data-${String(n)}`, key));
  const name = seal.name ?? (await v1(`name-${String(n)}`, key));
  return {
    _id: id(n),
    itemType: 'login',
    encryptedData: data.encrypted,
    dataIv: data.iv,
    dataTag: data.tag,
    encryptedName: name.encrypted,
    nameIv: name.iv,
    nameTag: name.tag,
    ...extra,
  };
}

async function folder(n: number, key: CryptoKey, sealed?: StoredTriple): Promise<Row> {
  const name = sealed ?? (await v1(`folder-${String(n)}`, key));
  return { _id: id(n), encryptedName: name.encrypted, nameIv: name.iv, nameTag: name.tag };
}

async function previous(password: string, key: CryptoKey, changedAt: unknown = CHANGED_AT) {
  const sealed = await v1(password, key);
  return { encryptedPassword: sealed.encrypted, iv: sealed.iv, tag: sealed.tag, changedAt };
}

/** The key a file's master-key wrapper of `key` yields under the session's master key. */
async function fromMasterWrapper(key: CryptoKey, isLive: boolean): Promise<RestoreKeyCandidate> {
  const sealed = await cryptoService.encryptVaultKey(key, mek);
  const raw = await cryptoService.decryptVaultKey(sealed.encrypted, sealed.iv, sealed.tag, mek);
  return { source: 'master-wrapper', key: await cryptoService.importVaultKey(raw), isLive };
}

/** The key a file's backup copy of `key` yields under the file's backup key. */
async function fromCopy(key: CryptoKey, isLive = false): Promise<RestoreKeyCandidate> {
  const sealed = await cryptoService.encryptVaultKeyWithBWK(key, bwk);
  const raw = await cryptoService.decryptVaultKeyWithBWK(
    sealed.encrypted,
    sealed.iv,
    sealed.tag,
    bwk,
  );
  return { source: 'backup-copy', key: await cryptoService.importVaultKey(raw), isLive };
}

const live = (key: CryptoKey): RestoreKeyCandidate => ({ source: 'live', key, isLive: true });

async function all<Fields>(rows: AsyncIterable<RestoreRow<Fields>>): Promise<RestoreRow<Fields>[]> {
  const out: RestoreRow<Fields>[] = [];
  for await (const row of rows) out.push(row);
  return out;
}

const openItems = async (rows: Row[], candidates: RestoreKeyCandidate[]) =>
  (await all(openRestoreItems(rows, candidates))).map(({ opened }) => opened);
const openFolders = async (rows: Row[], candidates: RestoreKeyCandidate[]) =>
  (await all(openRestoreFolders(rows, candidates))).map(({ opened }) => opened);

describe('openRestoreRows — a backup holding two generations of keys', () => {
  it('opens the rows from before and after a password reset, naming the key that opened each', async () => {
    // The reset gave the account `newKey`; the copy the backup password opens is still
    // the old one, the only key to everything stored before.
    const candidates = [await fromMasterWrapper(newKey, true), await fromCopy(oldKey)];
    const rows = [
      await item(1, newKey),
      await item(2, oldKey, { passwordHistory: [await previous('older', oldKey)] }),
      await item(3, newKey),
    ];
    const before = structuredClone(rows);

    expect(await openItems(rows, candidates)).toEqual([
      { openedBy: 'master-wrapper', reseal: null },
      {
        openedBy: 'backup-copy',
        reseal: {
          data: 'data-2',
          name: 'name-2',
          history: [{ password: 'older', changedAt: CHANGED_AT }],
        },
      },
      { openedBy: 'master-wrapper', reseal: null },
    ]);
    expect(
      await openFolders([await folder(1, oldKey), await folder(2, newKey)], candidates),
    ).toEqual([
      { openedBy: 'backup-copy', reseal: 'folder-1' },
      { openedBy: 'master-wrapper', reseal: null },
    ]);
    // Opening changes nothing in the file's rows.
    expect(rows).toEqual(before);
  });

  it('opens with the live key what an outdated copy cannot', async () => {
    const candidates = [await fromCopy(oldKey), live(newKey)];
    expect(await openItems([await item(1, newKey)], candidates)).toEqual([
      { openedBy: 'live', reseal: null },
    ]);
    expect(await openFolders([await folder(1, newKey)], candidates)).toEqual([
      { openedBy: 'live', reseal: null },
    ]);
  });

  it('tries the candidates in the order given, and takes the first that opens the row', async () => {
    const sameKeyTwice = [
      { source: 'master-wrapper', key: newKey, isLive: false },
      { source: 'backup-copy', key: newKey, isLive: false },
    ] as const;
    expect(await openItems([await item(1, newKey)], [...sameKeyTwice])).toMatchObject([
      { openedBy: 'master-wrapper' },
    ]);
    expect(await openItems([await item(1, newKey)], [...sameKeyTwice].reverse())).toMatchObject([
      { openedBy: 'backup-copy' },
    ]);
  });

  it('reports a row no candidate opens, keeping its place between the ones that open', async () => {
    const candidates = [await fromMasterWrapper(newKey, true), await fromCopy(oldKey)];
    const rows = [await item(1, newKey), await item(2, foreignKey), await item(3, oldKey)];
    const opened = await all(openRestoreItems(rows, candidates));
    expect(opened.map(({ row }) => row._id)).toEqual([id(1), id(2), id(3)]);
    expect(opened.map((entry) => entry.opened?.openedBy ?? null)).toEqual([
      'master-wrapper',
      null,
      'backup-copy',
    ]);
    expect(await openFolders([await folder(1, foreignKey)], candidates)).toEqual([null]);
    expect(await openItems([await item(1, newKey)], [])).toEqual([null]);
  });

  it('never puts one row together from two keys', async () => {
    const rows = [await item(1, newKey, {}, { name: await v1('name', oldKey) })];
    expect(await openItems(rows, [await fromCopy(oldKey), live(newKey)])).toEqual([null]);
  });
});

describe('openRestoreRows — what must be sealed again', () => {
  const v2 = {
    data: (n: number, key: CryptoKey) =>
      sealV2(key, 'v2-data', specAad('item.data', id(n), 'login')),
    name: (n: number, key: CryptoKey) => sealV2(key, 'v2-name', specAad('item.name', id(n))),
  };

  it('hands back the plaintext of a live-key row with ANY bound field', async () => {
    const boundPassword = await sealV2(newKey, 'v2-old', specAad('item.password-history', id(3)));
    const rows = [
      await item(1, newKey, {}, { data: await v2.data(1, newKey) }),
      await item(2, newKey, {}, { name: await v2.name(2, newKey) }),
      await item(3, newKey, {
        passwordHistory: [
          await previous('v1-old', newKey),
          {
            encryptedPassword: boundPassword.encrypted,
            iv: boundPassword.iv,
            tag: boundPassword.tag,
            changedAt: CHANGED_AT,
          },
        ],
      }),
    ];
    expect(await openItems(rows, [live(newKey)])).toEqual([
      { openedBy: 'live', reseal: { data: 'v2-data', name: 'name-1', history: null } },
      { openedBy: 'live', reseal: { data: 'data-2', name: 'v2-name', history: null } },
      {
        openedBy: 'live',
        reseal: {
          data: 'data-3',
          name: 'name-3',
          history: [
            { password: 'v1-old', changedAt: CHANGED_AT },
            { password: 'v2-old', changedAt: CHANGED_AT },
          ],
        },
      },
    ]);
    const boundFolder = await folder(
      4,
      newKey,
      await sealV2(newKey, 'v2-f', specAad('folder.name', id(4))),
    );
    expect(await openFolders([boundFolder], [live(newKey)])).toEqual([
      { openedBy: 'live', reseal: 'v2-f' },
    ]);
  });

  it('refuses a bound field moved to another row, or a row that names no id', async () => {
    const moved = await item(1, newKey, {}, { data: await v2.data(2, newKey) });
    const nameless = await item(2, newKey, { _id: undefined }, { data: await v2.data(2, newKey) });
    expect(await openItems([moved, nameless], [live(newKey)])).toEqual([null, null]);
  });

  it('opens an unbound row that names no id, as it always did', async () => {
    expect(
      await openItems([await item(1, oldKey, { _id: 7 })], [await fromCopy(oldKey)]),
    ).toMatchObject([{ openedBy: 'backup-copy', reseal: { data: 'data-1' } }]);
  });

  it('never opens the previous passwords of a row that travels as it is', async () => {
    const decrypt = vi.spyOn(crypto.subtle, 'decrypt');
    try {
      const row = await item(1, newKey, { passwordHistory: [await previous('older', newKey)] });
      expect(await openItems([row], [live(newKey)])).toEqual([{ openedBy: 'live', reseal: null }]);
      expect(decrypt).toHaveBeenCalledTimes(2);
    } finally {
      decrypt.mockRestore();
    }
  });
});

describe('openRestoreRows — previous passwords and malformed rows', () => {
  it('leaves out only the previous password that is malformed or will not open', async () => {
    const row = await item(1, oldKey, {
      passwordHistory: [
        null,
        'text',
        { iv: 'i', tag: 't', changedAt: CHANGED_AT },
        await previous('under-another-key', foreignKey),
        await previous('kept', oldKey, '2026-02-02T00:00:00.000Z'),
      ],
    });
    expect(await openItems([row], [await fromCopy(oldKey)])).toMatchObject([
      { reseal: { history: [{ password: 'kept', changedAt: '2026-02-02T00:00:00.000Z' }] } },
    ]);
  });

  it.each([
    ['no list', undefined, null],
    ['something that is not a list', 'text', null],
    ['an empty list', [], []],
  ])(
    'tells a row with %s of previous passwords from the others',
    async (_name, stored, history) => {
      const row = await item(1, oldKey, { passwordHistory: stored });
      expect(await openItems([row], [await fromCopy(oldKey)])).toEqual([
        { openedBy: 'backup-copy', reseal: { data: 'data-1', name: 'name-1', history } },
      ]);
    },
  );

  it.each(['encryptedData', 'dataIv', 'dataTag', 'encryptedName', 'nameIv', 'nameTag'])(
    'reports an item without %s as unopened, whatever is in its place',
    async (field) => {
      const whole = await item(1, newKey);
      expect(
        await openItems(
          [
            { ...whole, [field]: undefined },
            { ...whole, [field]: '' },
            { ...whole, [field]: 7 },
          ],
          [live(newKey)],
        ),
      ).toEqual([null, null, null]);
    },
  );

  it('reports a folder without its name as unopened', async () => {
    expect(await openFolders([{ _id: id(1) }], [live(newKey)])).toEqual([null]);
  });
});
