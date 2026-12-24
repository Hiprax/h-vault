// @vitest-environment node
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import {
  deriveRowId,
  importInsertItemSchema,
  importUpdateItemSchema,
  vaultItemDataSchemas,
} from '@hvault/shared';
import type { IPasswordHistoryEntry, ItemType } from '@hvault/shared';
import {
  buildImportOperations,
  parseImportData,
  resolveImport,
  validateImportItems,
} from '../../src/services/import';
import type { ImportSourceFormat, ResolvableImportItem } from '../../src/services/import';
import type { ConflictStrategy, ImportResolution } from '../../src/services/import/resolve';
import { decryptVaultField } from '../../src/services/crypto/vaultField';
import { toBitwardenCsv } from '../../src/services/export/formats/bitwardenCsv';
import { toChromeCsv } from '../../src/services/export/formats/chromeCsv';
import { toPortableItems } from '../../src/services/export/portableItem';
import type { DecryptedVaultItem } from '../../src/stores/vaultStore';

/**
 * A credential's journey from a source file to the vault, with nothing mocked but
 * the clock and the random source: parse, validate, resolve, seal with real
 * AES-GCM, then open what would be stored. Each stage has its own suite; this one
 * pins what only the whole can show, that the string which comes back out is the
 * string the file held.
 */

const USER_ID = '64b7f0c2a1d3e4f5a6b7c8d9';
const NOW = '2026-12-22T10:00:00.000Z';

/** One password in its two Unicode forms: drawn identically, different strings. */
const COMPOSED = 'caf\u00E9'; // U+00E9, precomposed
const DECOMPOSED = 'cafe\u0301'; // "e" + U+0301 combining acute
const BLANK = '   ';

let vaultKey: CryptoKey;

beforeAll(async () => {
  vaultKey = await globalThis.crypto.subtle.importKey(
    'raw',
    Uint8Array.from({ length: 32 }, (_, i) => i + 1),
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt'],
  );
});

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: new Date(NOW) });
  // A counter, so every IV and row nonce is reproducible and still unique.
  let drawn = 0;
  vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((array) => {
    const bytes = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
    bytes.fill(0);
    new DataView(bytes.buffer, bytes.byteOffset).setUint32(0, ++drawn);
    return array;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

interface SealedRow {
  encryptedName: string;
  nameIv: string;
  nameTag: string;
  encryptedData: string;
  dataIv: string;
  dataTag: string;
  passwordHistory?: IPasswordHistoryEntry[] | undefined;
}

/** Opens a sealed row as the vault does when it loads one. */
async function openRow(
  id: string,
  itemType: ItemType,
  row: SealedRow,
): Promise<DecryptedVaultItem> {
  const name = await decryptVaultField(
    { encrypted: row.encryptedName, iv: row.nameIv, tag: row.nameTag },
    { role: 'item.name', rowId: id },
    vaultKey,
  );
  const json = await decryptVaultField(
    { encrypted: row.encryptedData, iv: row.dataIv, tag: row.dataTag },
    { role: 'item.data', rowId: id, itemType },
    vaultKey,
  );
  const placement = { itemType, tags: [], favorite: false, createdAt: NOW, updatedAt: NOW };
  return {
    ...placement,
    id,
    name,
    data: vaultItemDataSchemas[itemType].parse(JSON.parse(json)) as Record<string, unknown>,
    _raw: {
      ...placement,
      _id: id,
      encryptedName: row.encryptedName,
      nameIv: row.nameIv,
      nameTag: row.nameTag,
      encryptedData: row.encryptedData,
      dataIv: row.dataIv,
      dataTag: row.dataTag,
      ...(row.passwordHistory !== undefined ? { passwordHistory: row.passwordHistory } : {}),
    },
  };
}

type Resolution = ImportResolution<ResolvableImportItem, DecryptedVaultItem>;

/** Runs one file through the whole pipeline against `vault`, and stores the result. */
async function importFile(
  vault: readonly DecryptedVaultItem[],
  format: Exclude<ImportSourceFormat, 'json'>,
  text: string,
  strategy: ConflictStrategy,
) {
  const validated = validateImportItems(parseImportData(format, text).items);
  expect(validated.skipped).toBe(0);
  const resolution = await resolveImport({
    existing: vault,
    incoming: validated.items,
    strategy,
  });
  return { resolution, ...(await store(vault, resolution)) };
}

/** Seals the resolved rows and applies them to `vault` as the server would. */
async function store(
  vault: readonly DecryptedVaultItem[],
  { inserts, updates }: Pick<Resolution, 'inserts' | 'updates'>,
) {
  const operations = await buildImportOperations({ inserts, updates, userId: USER_ID, vaultKey });
  expect(operations.failedCount).toBe(0);

  const after = new Map(vault.map((item) => [item.id, item]));
  for (const update of operations.updates) {
    expect(importUpdateItemSchema.safeParse(update).success).toBe(true);
    const target = after.get(update.id);
    if (!target) throw new Error(`update names an unknown row ${update.id}`);
    after.set(update.id, await openRow(update.id, target.itemType, update));
  }
  for (const insert of operations.inserts) {
    expect(importInsertItemSchema.safeParse(insert).success).toBe(true);
    const id = await deriveRowId(USER_ID, insert.idNonce ?? '');
    after.set(id, await openRow(id, insert.itemType, insert));
  }
  return { operations, vault: [...after.values()] };
}

describe('a password that differs from the stored one only in Unicode composition', () => {
  const firefox = (password: string): string =>
    `url,username,password\nhttps://github.com,octocat,${password}`;

  it('is one update that stores the file’s exact string and keeps the old one in history', async () => {
    expect([COMPOSED.length, DECOMPOSED.length]).toEqual([4, 5]);
    const before = await importFile([], 'firefox', firefox(COMPOSED), 'overwrite');
    const stored = before.vault[0];
    expect(stored?.data.password).toBe(COMPOSED);

    const { operations, vault } = await importFile(
      before.vault,
      'firefox',
      firefox(DECOMPOSED),
      'overwrite',
    );

    expect(operations.inserts).toHaveLength(0);
    expect(operations.updates.map((update) => update.id)).toEqual([stored?.id]);
    expect(vault).toHaveLength(1);
    expect(vault[0]?.data.password).toBe(DECOMPOSED);
    expect(vault[0]?.data.username).toBe('octocat');

    const history = vault[0]?._raw.passwordHistory ?? [];
    expect(history).toHaveLength(1);
    expect(
      await decryptVaultField(
        {
          encrypted: history[0]?.encryptedPassword ?? '',
          iv: history[0]?.iv ?? '',
          tag: history[0]?.tag ?? '',
        },
        { role: 'item.password-history', rowId: vault[0]?.id ?? '' },
        vaultKey,
      ),
    ).toBe(COMPOSED);
    expect(history[0]?.changedAt).toBe(NOW);
  });

  it('settles: importing the same file again writes nothing', async () => {
    const first = await importFile([], 'firefox', firefox(DECOMPOSED), 'overwrite');
    const again = await importFile(first.vault, 'firefox', firefox(DECOMPOSED), 'overwrite');

    expect(again.resolution.unchanged).toHaveLength(1);
    expect(again.operations.updates).toEqual([]);
    expect(again.operations.inserts).toEqual([]);
  });
});

describe('a credential of white space only', () => {
  it('is stored exactly from a Chrome CSV', async () => {
    const { vault, operations } = await importFile(
      [],
      'chrome',
      `name,url,username,password,note\nDoor,https://door.example,bob,"${BLANK}",`,
      'skip',
    );

    expect(operations.updates).toEqual([]);
    expect(vault).toHaveLength(1);
    expect(vault[0]?.name).toBe('Door');
    expect(vault[0]?.data).toEqual({
      username: 'bob',
      password: BLANK,
      uris: [{ uri: 'https://door.example', match: 'domain' }],
      customFields: [], // the stored schema's default
    });
  });

  // H-Vault's own plaintext exports, written by the real converter and serializers.
  const EXPORTS = [
    { format: 'chrome', serialize: toChromeCsv },
    { format: 'bitwarden', serialize: toBitwardenCsv },
  ] as const;

  /**
   * One login with a blank password (matched by site and username) and one with a
   * blank username (matched by exact content), sealed directly rather than imported,
   * so what the vault holds does not depend on the parsers under test.
   */
  async function storedLogins(): Promise<DecryptedVaultItem[]> {
    const row = (
      name: string,
      username: string,
      password: string,
      uri: string,
    ): ResolvableImportItem => ({
      itemType: 'login',
      name,
      data: { username, password, uris: [{ uri, match: 'domain' }] },
      tags: [],
      favorite: false,
    });
    const { vault } = await store([], {
      inserts: [
        row('Blank password', 'bob', BLANK, 'https://door.example'),
        row('Blank username', BLANK, 'secret', 'https://gate.example'),
      ],
      updates: [],
    });
    return vault;
  }

  async function exportCsv(
    items: DecryptedVaultItem[],
    serialize: (typeof EXPORTS)[number]['serialize'],
  ): Promise<string> {
    const { portable, skipped } = await toPortableItems({ items, folders: [], vaultKey });
    expect(skipped).toEqual([]);
    const { content, omittedCount } = serialize(portable);
    expect(omittedCount).toBe(0);
    return content;
  }

  it.each(EXPORTS)(
    'survives an H-Vault $format CSV export and a re-import into an empty vault',
    async ({ format, serialize }) => {
      const stored = await storedLogins();
      const { vault } = await importFile([], format, await exportCsv(stored, serialize), 'skip');

      const content = (items: DecryptedVaultItem[]) =>
        items.map(({ name, data }) => ({ name, data }));
      expect(content(vault)).toEqual(content(stored));
    },
  );

  it.each(EXPORTS)(
    'is already up to date when its own $format CSV export is imported over it',
    async ({ format, serialize }) => {
      const stored = await storedLogins();
      const { resolution, operations } = await importFile(
        stored,
        format,
        await exportCsv(stored, serialize),
        'overwrite',
      );

      // Nothing to update is also what keeps the confirmation from being raised.
      expect(resolution.unchanged).toHaveLength(2);
      expect(operations.updates).toEqual([]);
      expect(operations.inserts).toEqual([]);
    },
  );
});
