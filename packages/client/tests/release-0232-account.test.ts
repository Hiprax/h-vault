/**
 * An account of release 0.23.2, opened by the client this release ships: both of its
 * vault-key wrappers, every row under the key it was sealed with, and its backup.
 *
 * Release 0.23.2 is the last one whose wrappers are all unbound (sealed without
 * additional data). Learning to open bound ones must not cost these: every existing
 * account has one until its next rotation, password change or reset. The recording is
 * never regenerated (`tests/support/release0232.ts`), so this cannot pass by moving
 * with the code.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { holdsAccountVaultKey } from '../src/services/crypto/accountVaultKey';
import { decryptVaultField } from '../src/services/crypto/vaultField';
import { release0232, type RecordedItem } from './support/release0232';

let mek: CryptoKey;
let liveKey: CryptoKey;
let pendingKey: CryptoKey;

const open = async (
  { encrypted, iv, tag }: { encrypted: string; iv: string; tag: string },
  key: CryptoKey,
): Promise<CryptoKey> =>
  cryptoService.importVaultKey(await cryptoService.decryptVaultKey(encrypted, iv, tag, key));

beforeAll(async () => {
  const derived = await cryptoService.deriveKeys(release0232.masterPassword, release0232.email);
  expect(cryptoService.getAuthHash(derived.authKey)).toBe(release0232.authHash);
  mek = derived.masterEncryptionKey;
  liveKey = await open(release0232.live, mek);
  pendingKey = await open(release0232.pending, mek);
}, 60_000);

async function read(item: RecordedItem, key: CryptoKey) {
  const name = { encrypted: item.encryptedName, iv: item.nameIv, tag: item.nameTag };
  const data = { encrypted: item.encryptedData, iv: item.dataIv, tag: item.dataTag };
  const { _id: rowId, itemType } = item;
  return {
    name: await decryptVaultField(name, { role: 'item.name', rowId }, key),
    data: JSON.parse(
      await decryptVaultField(data, { role: 'item.data', rowId, itemType }, key),
    ) as unknown,
    history: await Promise.all(
      (item.passwordHistory ?? []).map((entry) =>
        decryptVaultField(
          { encrypted: entry.encryptedPassword, iv: entry.iv, tag: entry.tag },
          { role: 'item.password-history', rowId },
          key,
        ),
      ),
    ),
  };
}

describe('an account recorded with release 0.23.2', () => {
  it('opens every item, folder and earlier password under its live key', async () => {
    const items = await Promise.all(
      release0232.items.map(async (item) => [item._id, await read(item, liveKey)] as const),
    );
    const folders = await Promise.all(
      release0232.folders.map(
        async ({ _id: rowId, encryptedName: encrypted, nameIv: iv, nameTag: tag }) =>
          [
            rowId,
            await decryptVaultField(
              { encrypted, iv, tag },
              { role: 'folder.name', rowId },
              liveKey,
            ),
          ] as const,
      ),
    );

    expect(Object.fromEntries(items)).toEqual(release0232.plaintext.items);
    expect(Object.fromEntries(folders)).toEqual(release0232.plaintext.folders);
    expect(items).toHaveLength(3);
    expect(folders).toHaveLength(1);
  });

  it('opens the row an interrupted rotation had moved under the outstanding key, and only there', async () => {
    const moved = release0232.rewrittenUnderPending;

    expect(await read(moved, pendingKey)).toEqual(release0232.plaintext.items[moved._id]);
    await expect(read(moved, liveKey)).rejects.toThrow();
    expect(
      await holdsAccountVaultKey(liveKey, { ...release0232.live, binding: undefined }, mek),
    ).toBe(true);
    expect(
      await holdsAccountVaultKey(liveKey, { ...release0232.pending, binding: undefined }, mek),
    ).toBe(false);
  });

  it('verifies its backup and opens both keys inside it', async () => {
    const { integrity, ...body } = release0232.backupFile;
    const block = release0232.backupFile.backupEncryption;
    const bek = await cryptoService.deriveBEK(
      release0232.backupPassword,
      cryptoService.base64ToArrayBuffer(block['bwkSalt']!),
    );
    const bwk = await cryptoService.decryptBWK(
      block['encryptedBWK']!,
      block['bwkIv']!,
      block['bwkTag']!,
      bek,
    );

    expect(await cryptoService.verifyBackupHmac(JSON.stringify(body), integrity, bwk)).toBe(true);
    const copy = await cryptoService.decryptVaultKeyWithBWK(
      block['bwkEncryptedVaultKey']!,
      block['bwkVaultKeyIv']!,
      block['bwkVaultKeyTag']!,
      bwk,
    );
    expect(await cryptoService.vaultKeyEqualsRaw(liveKey, copy)).toBe(true);
    expect(body['encryptedVaultKey']).toBe(release0232.live.encrypted);
  }, 60_000);
});
