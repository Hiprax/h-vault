/**
 * An account whose rows and keys are REAL ciphertext, a real vault-key rotation of
 * it over HTTP, and a way to run something at an exact point of a cursor walk.
 *
 * What a backup promises is that the keys inside the file open every row inside
 * the file. Placeholder strings cannot show that, so the rows here are sealed with
 * AES-GCM under random keys (`recovery/vaultFormat.ts`, the independent
 * implementation of the format): an open that succeeds has verified a tag.
 */
import { expect, vi } from 'vitest';
import crypto from 'node:crypto';
import request from 'supertest';
import mongoose from 'mongoose';
import type { webcrypto } from 'node:crypto';
import app from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { VaultItem } from '../../src/models/VaultItem.js';
import { Folder } from '../../src/models/Folder.js';
import { authHeader, createTestUser, getCsrf, type TestUser } from '../helpers.js';
import {
  generateKey,
  open,
  openText,
  randomBytes,
  seal,
  sealText,
  type Bytes,
  type Sealed,
} from '../recovery/vaultFormat.js';
import { openBoundKey, plant, sealBoundKey, type Binding } from './boundWrapper.js';

type Key = webcrypto.CryptoKey;

const importKey = (raw: Bytes): Promise<Key> =>
  globalThis.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);

export interface CryptoAccount {
  user: TestUser;
  /** The master encryption key: what opens the file's own wrapper on this account. */
  mek: Key;
  /** The backup wrapping key: what opens the file's copy on ANOTHER account. */
  bwk: Key;
  /** The vault key the stored rows are under now. Moved by {@link rotate}. */
  vaultKey: Key;
  /** Every plaintext name, by row id. */
  names: Map<string, string>;
}

const triple = (prefix: 'encryptedVaultKey' | 'bwkEncryptedVaultKey', sealed: Sealed) =>
  prefix === 'encryptedVaultKey'
    ? { encryptedVaultKey: sealed.encrypted, vaultKeyIv: sealed.iv, vaultKeyTag: sealed.tag }
    : {
        bwkEncryptedVaultKey: sealed.encrypted,
        bwkVaultKeyIv: sealed.iv,
        bwkVaultKeyTag: sealed.tag,
      };

/** Creates the account: `items` items, `folders` folders, encrypted backups on, this hour. */
export async function createCryptoAccount(
  options: { items?: number; folders?: number } = {},
): Promise<CryptoAccount> {
  const user = await createTestUser();
  const { key: mek } = await generateKey();
  const { key: bwk } = await generateKey();
  const { raw, key: vaultKey } = await generateKey();
  const bwkWrapper = await seal(randomBytes(32), mek);
  await User.updateOne(
    { _id: user.id },
    {
      $set: {
        ...triple('encryptedVaultKey', await seal(raw, mek)),
        'settings.backup.enabled': true,
        'settings.backup.isConfigured': true,
        'settings.backup.scheduleHour': new Date().getUTCHours(),
        'settings.backup.encryptedBWK': bwkWrapper.encrypted,
        'settings.backup.bwkIv': bwkWrapper.iv,
        'settings.backup.bwkTag': bwkWrapper.tag,
        'settings.backup.bwkSalt': Buffer.from(randomBytes(16)).toString('base64'),
        ...Object.fromEntries(
          Object.entries(triple('bwkEncryptedVaultKey', await seal(raw, bwk))).map(
            ([field, value]) => [`settings.backup.${field}`, value],
          ),
        ),
      },
    },
  );
  const names = new Map<string, string>();
  const nameFields = (sealed: Sealed) => ({
    encryptedName: sealed.encrypted,
    nameIv: sealed.iv,
    nameTag: sealed.tag,
  });
  for (let i = 0; i < (options.folders ?? 2); i += 1) {
    const name = `Folder ${String(i)}`;
    const row = await Folder.create({
      userId: user.id,
      ...nameFields(await sealText(name, vaultKey)),
    });
    names.set(String(row._id), name);
  }
  for (let i = 0; i < (options.items ?? 3); i += 1) {
    const name = `Item ${String(i)}`;
    const data = await sealText(JSON.stringify({ name }), vaultKey);
    const row = await VaultItem.create({
      userId: user.id,
      itemType: 'note',
      ...nameFields(await sealText(name, vaultKey)),
      encryptedData: data.encrypted,
      dataIv: data.iv,
      dataTag: data.tag,
    });
    names.set(String(row._id), name);
  }
  return { user, mek, bwk, vaultKey, names };
}

/** Every stored row of the account, opened under its current key and sealed under `to`. */
export async function rowsSealedUnder(
  account: CryptoAccount,
  to: Key,
): Promise<{ items: Record<string, string>[]; folders: Record<string, string>[] }> {
  const reseal = async (sealed: Sealed): Promise<Sealed> =>
    sealText(await openText(sealed, account.vaultKey), to);
  const nameOf = async (row: { encryptedName: string; nameIv: string; nameTag: string }) => {
    const name = await reseal({
      encrypted: row.encryptedName,
      iv: row.nameIv,
      tag: row.nameTag,
    });
    return { encryptedName: name.encrypted, nameIv: name.iv, nameTag: name.tag };
  };
  const items = [];
  for (const row of await VaultItem.find({ userId: account.user.id }).lean()) {
    const data = await reseal({ encrypted: row.encryptedData, iv: row.dataIv, tag: row.dataTag });
    items.push({
      id: String(row._id),
      ...(await nameOf(row)),
      encryptedData: data.encrypted,
      dataIv: data.iv,
      dataTag: data.tag,
    });
  }
  const folders = [];
  for (const row of await Folder.find({ userId: account.user.id }).lean()) {
    folders.push({ id: String(row._id), ...(await nameOf(row)) });
  }
  return { items, folders };
}

/** Sends one rotation request naming `rows` and `wrapper`, from the stored generation. */
async function sendRotation(
  account: CryptoAccount,
  rows: { items: unknown[]; folders: unknown[] },
  wrapper: Sealed,
  overrides: Record<string, unknown>,
): Promise<request.Response> {
  const stored = await User.findById(account.user.id).lean();
  return post(account.user, '/api/v1/vault/items/bulk-reencrypt', {
    authHash: account.user.rawPassword,
    idempotencyKey: crypto.randomUUID(),
    ...rows,
    newEncryptedVaultKey: wrapper.encrypted,
    newVaultKeyIv: wrapper.iv,
    newVaultKeyTag: wrapper.tag,
    vaultKeyVersion: stored?.vaultKeyVersion ?? 0,
    ...overrides,
  });
}

/**
 * Rotates the account's vault key through `POST /vault/items/bulk-reencrypt`: every
 * row opened under the current key and sealed under a new one. Resolves to the
 * response; `account.vaultKey` moves only when it committed.
 */
export async function rotate(
  account: CryptoAccount,
  overrides: Record<string, unknown> = {},
): Promise<request.Response> {
  const next = await generateKey();
  const response = await sendRotation(
    account,
    await rowsSealedUnder(account, next.key),
    await seal(next.raw, account.mek),
    overrides,
  );
  if (response.status === 200) account.vaultKey = next.key;
  return response;
}

/** Seals every row again under the SAME key (`reseal: true`), naming the stored wrapper. */
export async function resealRows(account: CryptoAccount): Promise<request.Response> {
  const stored = await User.findById(account.user.id).lean();
  return sendRotation(
    account,
    await rowsSealedUnder(account, account.vaultKey),
    { encrypted: stored!.encryptedVaultKey, iv: stored!.vaultKeyIv, tag: stored!.vaultKeyTag },
    { reseal: true, vaultFieldFormat: 2 },
  );
}

/** The stored copy of the vault key under the backup key, field by field. */
export async function storedBackupCopy(
  account: CryptoAccount,
): Promise<
  Record<'bwkEncryptedVaultKey' | 'bwkVaultKeyIv' | 'bwkVaultKeyTag', string | undefined>
> {
  const backup = (await User.findById(account.user.id).lean())!.settings.backup;
  return {
    bwkEncryptedVaultKey: backup.bwkEncryptedVaultKey,
    bwkVaultKeyIv: backup.bwkVaultKeyIv,
    bwkVaultKeyTag: backup.bwkVaultKeyTag,
  };
}

/** What the browser sends after a rotation: the current key sealed under the backup key. */
export async function rewrapBackupCopy(account: CryptoAccount): Promise<request.Response> {
  const stored = (await User.findById(account.user.id).lean())!;
  const raw = await open(
    { encrypted: stored.encryptedVaultKey, iv: stored.vaultKeyIv, tag: stored.vaultKeyTag },
    account.mek,
  );
  const { encryptedBWK, bwkIv, bwkTag, bwkSalt } = stored.settings.backup;
  return post(account.user, '/api/v1/backup/setup', {
    authHash: account.user.rawPassword,
    encryptedBWK,
    bwkIv,
    bwkTag,
    bwkSalt,
    ...triple('bwkEncryptedVaultKey', await seal(raw, account.bwk)),
    vaultKeyVersion: stored.vaultKeyVersion ?? 0,
  });
}

/** The account's vault key as a password change stores it: the SAME key under `mek`. */
export async function rewrapVaultKey(
  account: CryptoAccount,
  mek: Key,
): Promise<{ encryptedVaultKey: string; vaultKeyIv: string; vaultKeyTag: string }> {
  const stored = await User.findById(account.user.id).lean();
  const raw = await open(
    { encrypted: stored!.encryptedVaultKey, iv: stored!.vaultKeyIv, tag: stored!.vaultKeyTag },
    account.mek,
  );
  const sealed = await seal(raw, mek);
  return { encryptedVaultKey: sealed.encrypted, vaultKeyIv: sealed.iv, vaultKeyTag: sealed.tag };
}

/** One authenticated POST with its own CSRF pair. */
export async function post(
  user: TestUser,
  path: string,
  body: Record<string, unknown> = {},
): Promise<request.Response> {
  const agent = request.agent(app);
  const csrf = await getCsrf(agent);
  return agent
    .post(path)
    .set('Authorization', authHeader(user.accessToken))
    .set('Cookie', csrf.cookie)
    .set('x-csrf-token', csrf.token)
    .send(body);
}

/** The part of a backup file these suites read. */
export interface BackupFile {
  encryptedVaultKey: string;
  vaultKeyIv: string;
  vaultKeyTag: string;
  vaultKeyBinding?: Binding;
  backupEncryption: Partial<
    Record<'bwkEncryptedVaultKey' | 'bwkVaultKeyIv' | 'bwkVaultKeyTag', string>
  >;
  items: Record<string, string>[];
  folders: Record<string, string>[];
}

/** Binds the account's stored wrapper: the same vault key, sealed with `binding`. */
export async function bindVaultKey(account: CryptoAccount, binding: Binding): Promise<void> {
  const stored = (await User.findById(account.user.id).lean())!;
  const raw = await open(
    { encrypted: stored.encryptedVaultKey, iv: stored.vaultKeyIv, tag: stored.vaultKeyTag },
    account.mek,
  );
  await plant(account.user.id, 'live', await sealBoundKey(raw, account.mek, binding), binding);
}

/**
 * Asserts that `file` is coherent: its own wrapper opens under the master key (with
 * the binding the FILE names, when it names one), its copy under the backup key, both
 * to a key that opens EVERY row in it, and the rows are exactly the account's.
 */
export async function expectOpensWithItsOwnKeys(
  account: CryptoAccount,
  file: BackupFile,
  options: { copy: 'present' | 'absent' | 'any' } = { copy: 'present' },
): Promise<void> {
  const wrapper = {
    encrypted: file.encryptedVaultKey,
    iv: file.vaultKeyIv,
    tag: file.vaultKeyTag,
  };
  const keys = [
    await importKey(
      file.vaultKeyBinding
        ? await openBoundKey(wrapper, account.mek, file.vaultKeyBinding)
        : await open(wrapper, account.mek),
    ),
  ];
  const { bwkEncryptedVaultKey, bwkVaultKeyIv, bwkVaultKeyTag } = file.backupEncryption;
  if (options.copy === 'absent') {
    expect([bwkEncryptedVaultKey, bwkVaultKeyIv, bwkVaultKeyTag]).toEqual([
      undefined,
      undefined,
      undefined,
    ]);
  } else if (options.copy === 'present') {
    keys.push(
      await importKey(
        await open(
          { encrypted: bwkEncryptedVaultKey!, iv: bwkVaultKeyIv!, tag: bwkVaultKeyTag! },
          account.bwk,
        ),
      ),
    );
  }
  for (const key of keys) {
    const opened = new Map<string, string>();
    for (const row of [...file.items, ...file.folders]) {
      opened.set(
        row._id!,
        await openText({ encrypted: row.encryptedName!, iv: row.nameIv!, tag: row.nameTag! }, key),
      );
    }
    for (const row of file.items) {
      const data = await openText(
        { encrypted: row.encryptedData!, iv: row.dataIv!, tag: row.dataTag! },
        key,
      );
      expect(JSON.parse(data)).toEqual({ name: account.names.get(row._id!) });
    }
    expect(opened).toEqual(account.names);
  }
}

/**
 * Runs `action` once, immediately before a cursor on `collection` hands over its
 * row number `row` (from 0), on the `walk`-th cursor opened there (from 1), and
 * holds that walk until it has finished. The point is exact, so no test has to
 * stall a socket or guess a time. Cursors `action` itself opens are not counted.
 */
export function duringWalk(
  collection: 'vault_items' | 'folders',
  at: { walk: number; row: number },
  action: () => Promise<unknown>,
): { ran: () => boolean } {
  const real = mongoose.mongo.FindCursor.prototype.next;
  const rowsByCursor = new Map<unknown, number>();
  let state: 'armed' | 'running' | 'done' = 'armed';
  vi.spyOn(mongoose.mongo.FindCursor.prototype, 'next').mockImplementation(async function (
    this: mongoose.mongo.FindCursor,
  ) {
    if (state === 'armed' && this.namespace.collection === collection) {
      const seen = rowsByCursor.get(this) ?? 0;
      rowsByCursor.set(this, seen + 1);
      if (rowsByCursor.size === at.walk && seen === at.row) {
        state = 'running';
        await action();
        state = 'done';
      }
    }
    return real.call(this) as unknown;
  } as never);
  return { ran: () => state === 'done' };
}
