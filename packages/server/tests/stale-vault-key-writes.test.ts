/**
 * The four single-row ciphertext writes must refuse a body sealed under a
 * superseded vault key, and the metadata-only handlers beside them must not.
 *
 * ## The defect this file closes
 *
 * `assertVaultNotRotating` fences a rotation that is IN PROGRESS. It cannot see
 * one that has already COMMITTED, because the flag is lowered by then — and a
 * second session holding the superseded key is at its most dangerous precisely
 * then: it can still decrypt everything it loaded, it can still encrypt, and
 * nothing tells it the key moved. Every row it writes after that point is sealed
 * under a key the rotation has already replaced, so the row is stranded the
 * moment it lands: the rotation enumerated the account BEFORE it existed, and no
 * later rotation can decrypt it either. The row reads back as an undecodable
 * placeholder for ever.
 *
 * No race is required. The rotation may have finished days earlier; all it takes
 * is a second tab left open.
 *
 * `User.vaultKeyVersion` is `$inc`ed exactly once per completed rotation, so the
 * generation the client names in its request body is what closes the half of the
 * window the fence cannot see.
 *
 * ## Why the datastore is real, and why the rotation goes over HTTP
 *
 * The number the guard compares against is produced by the product's own `$inc`
 * inside `bulkReEncrypt`, not by a hand-written `$set`, so every rotation here is
 * driven through `POST /vault/items/bulk-reencrypt` against a real `mongod`. A
 * rotation must also NAME every row the account holds
 * (`assertRotationCoversEveryRow`), so the helper enumerates the account first;
 * a rotation that quietly stopped covering rows would otherwise make the whole
 * file vacuous, which is why its effect is asserted rather than assumed.
 *
 * ## The carve-out is pinned as a NEGATIVE, deliberately
 *
 * `controllerHelpers.ts` records which handlers are fenced and which are not:
 * `bulkMove`, `restoreItem`, the deletes, `reorderFolder` and `deleteFolder`
 * persist no vault-key ciphertext, so blocking them would be a pure availability
 * loss. Those are exercised here on a ROTATED account with no version at all and
 * must still succeed — otherwise a later "consistency" pass could fence them and
 * nothing would object.
 *
 * The converse is pinned too, and it is the case most likely to be "fixed" by
 * mistake: a metadata-only body sent to `PUT /vault/items/:id` IS refused,
 * because the guard belongs to the ENDPOINT and not to the shape of the body.
 * `updateItemMeta` on the client routes through that endpoint, so it carries the
 * generation like every other caller. Deciding it from the body instead would
 * put a security control behind a predicate the caller chooses.
 */
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { Types } from 'mongoose';
import request from 'supertest';
import { MAX_FOLDERS_PER_USER } from '@hvault/shared';
import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { Folder } from '../src/models/Folder.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { JobLock } from '../src/models/JobLock.js';
import {
  vaultKeyVersionOf,
  vaultImportLockName,
  vaultRotationLockName,
} from '../src/utils/controllerHelpers.js';
import { WRAPPER_BINDING_FIELDS } from '../src/utils/vaultKeyWrapper.js';
import {
  createTestUser,
  authHeader,
  getCsrf,
  sampleVaultItem,
  sampleFolder,
  seedItem,
  seedFolder,
  type TestUser,
} from './helpers.js';
import { expectReadFromPrimary, recordReads } from './support/primaryReads.js';

/** What a rotation leaves stored as the account's wrapped vault key. */
const ROTATED_VAULT_KEY = 'wrapper-minted-by-the-rotation';

/** Ciphertext a rotation rewrites every row with, so a stray write is visible. */
const ROTATED_CIPHERTEXT = 'ciphertext-under-the-ROTATED-key';

/** Ciphertext a stale session would send: sealed under the key it still holds. */
const STALE_CIPHERTEXT = 'ciphertext-under-the-SUPERSEDED-key';

let user: TestUser;

beforeEach(async () => {
  user = await createTestUser();
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** One authenticated, CSRF-bearing request. */
async function send(
  method: 'post' | 'put' | 'delete',
  path: string,
  body?: Record<string, unknown>,
): Promise<request.Response> {
  const agent = request.agent(app);
  const csrf = await getCsrf(agent);
  const req =
    method === 'post' ? agent.post(path) : method === 'put' ? agent.put(path) : agent.delete(path);
  const withHeaders = req
    .set('Authorization', authHeader(user.accessToken))
    .set('Cookie', csrf.cookie)
    .set('x-csrf-token', csrf.token);
  return body === undefined ? withHeaders : withHeaders.send(body);
}

/**
 * Rotates the account's vault key through the real endpoint, covering every row
 * it currently holds, and returns the generation it landed on.
 */
async function rotateVaultKey(): Promise<number> {
  const items = await VaultItem.find({ userId: user.id }).lean();
  const folders = await Folder.find({ userId: user.id }).lean();

  const res = await send('post', '/api/v1/vault/items/bulk-reencrypt', {
    authHash: user.rawPassword,
    // A rotation names the generation it rotates FROM, like every other write
    // sealed under the vault key: one naming none is refused once the account has
    // rotated, so a fixture that rotates twice must say where it stands.
    vaultKeyVersion: vaultKeyVersionOf(await User.findById(user.id).lean()),
    items: items.map((item) => ({
      id: String(item._id),
      encryptedName: ROTATED_CIPHERTEXT,
      nameIv: 'rotated-name-iv',
      nameTag: 'rotated-name-tag',
      encryptedData: ROTATED_CIPHERTEXT,
      dataIv: 'rotated-data-iv',
      dataTag: 'rotated-data-tag',
    })),
    folders: folders.map((folder) => ({
      id: String(folder._id),
      encryptedName: ROTATED_CIPHERTEXT,
      nameIv: 'rotated-name-iv',
      nameTag: 'rotated-name-tag',
    })),
    documents: [],
    newEncryptedVaultKey: ROTATED_VAULT_KEY,
    newVaultKeyIv: 'rotated-vault-key-iv',
    newVaultKeyTag: 'rotated-vault-key-tag',
  });
  expect(res.status).toBe(200);

  // The rotation is the fixture, so its effect is asserted rather than assumed.
  const rotated = await User.findById(user.id).lean();
  expect(rotated?.encryptedVaultKey).toBe(ROTATED_VAULT_KEY);
  expect(rotated?.rotationInProgress).toBe(false);
  return vaultKeyVersionOf(rotated);
}

/** The whole account, as a refusal must leave it. */
interface VaultSnapshot {
  items: Record<string, unknown>[];
  folders: Record<string, unknown>[];
  vaultKeyVersion: number;
  audits: number;
}

async function snapshot(): Promise<VaultSnapshot> {
  return {
    items: (await VaultItem.find({ userId: user.id }).sort({ _id: 1 }).lean()) as unknown as Record<
      string,
      unknown
    >[],
    folders: (await Folder.find({ userId: user.id }).sort({ _id: 1 }).lean()) as unknown as Record<
      string,
      unknown
    >[],
    vaultKeyVersion: vaultKeyVersionOf(await User.findById(user.id).lean()),
    audits: await AuditLog.countDocuments({
      userId: user.id,
      action: { $in: ['item_create', 'item_update', 'folder_create', 'folder_update'] },
    }),
  };
}

/**
 * THE NEGATIVE, in one place: the refusal wrote nothing at all.
 *
 * Compared against a snapshot the caller took BEFORE the request rather than
 * against literals, so every stored field — including the ciphertext the stale
 * session tried to plant — is covered without restating the fixture.
 */
async function expectNothingWritten(before: VaultSnapshot): Promise<void> {
  expect(await snapshot()).toEqual(before);
}

/** The recoverable 409 every refusal must answer with. */
function expectRecoverableConflict(
  res: request.Response,
  currentVersion: number,
  message: RegExp,
): void {
  expect(res.status).toBe(409);
  expect(res.body.success).toBe(false);
  // The NUMBER is what makes the refusal recoverable: with it the client can
  // re-read its key, re-seal and retry instead of guessing.
  expect(res.body.data).toEqual({ vaultKeyVersion: currentVersion });
  expect(res.body.message).toMatch(message);
}

// ── The four guarded writes ──────────────────────────────────────────────

describe('POST /vault/items refuses ciphertext sealed under a superseded vault key', () => {
  it('refuses a generation BEHIND the account and creates nothing', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send(
      'post',
      '/api/v1/vault/items',
      sampleVaultItem({ encryptedData: STALE_CIPHERTEXT, vaultKeyVersion: current - 1 }),
    );

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    await expectNothingWritten(before);
  });

  it('refuses a request naming NO generation once the account has rotated', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send(
      'post',
      '/api/v1/vault/items',
      sampleVaultItem({ encryptedData: STALE_CIPHERTEXT }),
    );

    expectRecoverableConflict(res, current, /did not say which vault key/i);
    await expectNothingWritten(before);
  });

  it('refuses a generation the account has never reached', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send(
      'post',
      '/api/v1/vault/items',
      sampleVaultItem({ encryptedData: STALE_CIPHERTEXT, vaultKeyVersion: current + 5 }),
    );

    expectRecoverableConflict(res, current, /never had/i);
    await expectNothingWritten(before);
  });

  it('accepts the current generation', async () => {
    const current = await rotateVaultKey();

    const res = await send(
      'post',
      '/api/v1/vault/items',
      sampleVaultItem({ encryptedData: 'fresh-ciphertext', vaultKeyVersion: current }),
    );

    expect(res.status).toBe(201);
    const stored = await VaultItem.findById(res.body.data._id).lean();
    expect(stored?.encryptedData).toBe('fresh-ciphertext');
    // The generation is a guard, never a stored field.
    expect(stored).not.toHaveProperty('vaultKeyVersion');
  });

  it('accepts a never-rotated account that names no generation', async () => {
    expect(vaultKeyVersionOf(await User.findById(user.id).lean())).toBe(0);

    const res = await send('post', '/api/v1/vault/items', sampleVaultItem());

    expect(res.status).toBe(201);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(1);
  });
});

describe('PUT /vault/items/:id refuses ciphertext sealed under a superseded vault key', () => {
  let itemId: string;

  beforeEach(async () => {
    itemId = String((await seedItem(user.id))._id);
  });

  it('refuses a generation BEHIND the account and changes nothing', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send('put', `/api/v1/vault/items/${itemId}`, {
      encryptedData: STALE_CIPHERTEXT,
      dataIv: 'stale-iv',
      dataTag: 'stale-tag',
      vaultKeyVersion: current - 1,
    });

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    await expectNothingWritten(before);
    // Named explicitly as well: this is the byte the rotation just wrote, and
    // overwriting it is the whole defect.
    expect((await VaultItem.findById(itemId).lean())?.encryptedData).toBe(ROTATED_CIPHERTEXT);
  });

  it('refuses a request naming NO generation once the account has rotated', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send('put', `/api/v1/vault/items/${itemId}`, {
      encryptedData: STALE_CIPHERTEXT,
      dataIv: 'stale-iv',
      dataTag: 'stale-tag',
    });

    expectRecoverableConflict(res, current, /did not say which vault key/i);
    await expectNothingWritten(before);
  });

  it('refuses a METADATA-ONLY body too: the guard belongs to the endpoint', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send('put', `/api/v1/vault/items/${itemId}`, { favorite: true });

    expectRecoverableConflict(res, current, /did not say which vault key/i);
    await expectNothingWritten(before);
  });

  it('accepts a metadata-only body that names the current generation', async () => {
    const current = await rotateVaultKey();

    const res = await send('put', `/api/v1/vault/items/${itemId}`, {
      favorite: true,
      vaultKeyVersion: current,
    });

    expect(res.status).toBe(200);
    const stored = await VaultItem.findById(itemId).lean();
    expect(stored?.favorite).toBe(true);
    // Metadata only: the rotation's ciphertext is still there byte for byte.
    expect(stored?.encryptedData).toBe(ROTATED_CIPHERTEXT);
  });

  it('accepts the current generation', async () => {
    const current = await rotateVaultKey();

    const res = await send('put', `/api/v1/vault/items/${itemId}`, {
      encryptedData: 'fresh-ciphertext',
      dataIv: 'fresh-iv',
      dataTag: 'fresh-tag',
      vaultKeyVersion: current,
    });

    expect(res.status).toBe(200);
    expect((await VaultItem.findById(itemId).lean())?.encryptedData).toBe('fresh-ciphertext');
  });

  it('accepts a never-rotated account that names no generation', async () => {
    const res = await send('put', `/api/v1/vault/items/${itemId}`, { favorite: true });

    expect(res.status).toBe(200);
    expect((await VaultItem.findById(itemId).lean())?.favorite).toBe(true);
  });
});

describe('POST /folders refuses a name sealed under a superseded vault key', () => {
  it('refuses a generation BEHIND the account and creates nothing', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send(
      'post',
      '/api/v1/folders',
      sampleFolder({ encryptedName: STALE_CIPHERTEXT, vaultKeyVersion: current - 1 }),
    );

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    await expectNothingWritten(before);
  });

  it('refuses a request naming NO generation once the account has rotated', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send(
      'post',
      '/api/v1/folders',
      sampleFolder({ encryptedName: STALE_CIPHERTEXT }),
    );

    expectRecoverableConflict(res, current, /did not say which vault key/i);
    await expectNothingWritten(before);
  });

  it('accepts the current generation', async () => {
    const current = await rotateVaultKey();

    const res = await send(
      'post',
      '/api/v1/folders',
      sampleFolder({ encryptedName: 'fresh-ciphertext', vaultKeyVersion: current }),
    );

    expect(res.status).toBe(201);
    expect((await Folder.findById(res.body.data._id).lean())?.encryptedName).toBe(
      'fresh-ciphertext',
    );
  });

  it('accepts a never-rotated account that names no generation', async () => {
    const res = await send('post', '/api/v1/folders', sampleFolder());

    expect(res.status).toBe(201);
    expect(await Folder.countDocuments({ userId: user.id })).toBe(1);
  });
});

describe('PUT /folders/:id refuses a name sealed under a superseded vault key', () => {
  let folderId: string;

  beforeEach(async () => {
    folderId = String((await seedFolder(user.id))._id);
  });

  it('refuses a generation BEHIND the account and changes nothing', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send('put', `/api/v1/folders/${folderId}`, {
      encryptedName: STALE_CIPHERTEXT,
      nameIv: 'stale-iv',
      nameTag: 'stale-tag',
      vaultKeyVersion: current - 1,
    });

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    await expectNothingWritten(before);
    expect((await Folder.findById(folderId).lean())?.encryptedName).toBe(ROTATED_CIPHERTEXT);
  });

  it('refuses a request naming NO generation once the account has rotated', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send('put', `/api/v1/folders/${folderId}`, {
      encryptedName: STALE_CIPHERTEXT,
      nameIv: 'stale-iv',
      nameTag: 'stale-tag',
    });

    expectRecoverableConflict(res, current, /did not say which vault key/i);
    await expectNothingWritten(before);
  });

  it('accepts the current generation', async () => {
    const current = await rotateVaultKey();

    const res = await send('put', `/api/v1/folders/${folderId}`, {
      encryptedName: 'fresh-ciphertext',
      nameIv: 'fresh-iv',
      nameTag: 'fresh-tag',
      vaultKeyVersion: current,
    });

    expect(res.status).toBe(200);
    expect((await Folder.findById(folderId).lean())?.encryptedName).toBe('fresh-ciphertext');
  });

  it('accepts a never-rotated account that names no generation', async () => {
    const res = await send('put', `/api/v1/folders/${folderId}`, { color: '#abcdef' });

    expect(res.status).toBe(200);
    expect((await Folder.findById(folderId).lean())?.color).toBe('#abcdef');
  });
});

// ── The two bulk writers ─────────────────────────────────────────────────

/**
 * `POST /tools/import` and `POST /backup/restore` take the same guard, but it
 * sits INSIDE the per-user span that ends at the first write rather than at the
 * top of the handler. The span is the point: between a top-of-handler check and
 * `insertMany` lie the field-length checks, the folder lookups, the
 * update-target lookups, `acquireJobLock` and the cap count, which is hundreds
 * of milliseconds in which a rotation can commit.
 *
 * The placement itself is pinned where the import's other ordering facts live,
 * in `import-operations.test.ts`; what this block pins is the contract every
 * guarded write shares.
 */
describe('POST /tools/import refuses operations sealed under a superseded vault key', () => {
  const INSERT_ROW = {
    ...sampleVaultItem({ encryptedName: STALE_CIPHERTEXT, encryptedData: STALE_CIPHERTEXT }),
    searchHash: 'a'.repeat(64),
  };

  async function importOperations(extra: Record<string, unknown> = {}): Promise<request.Response> {
    return send('post', '/api/v1/tools/import', {
      format: 'json',
      operations: { inserts: [INSERT_ROW] },
      ...extra,
    });
  }

  /** How many import audit rows this account has. */
  async function importAudits(): Promise<number> {
    return AuditLog.countDocuments({ userId: user.id, action: 'import' });
  }

  it('refuses a generation BEHIND the account and inserts nothing', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await importOperations({ vaultKeyVersion: current - 1 });

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    await expectNothingWritten(before);
    expect(await importAudits()).toBe(0);
  });

  it('refuses a request naming NO generation once the account has rotated', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await importOperations();

    expectRecoverableConflict(res, current, /did not say which vault key/i);
    await expectNothingWritten(before);
    expect(await importAudits()).toBe(0);
  });

  it('releases the per-user import lock when it refuses', async () => {
    const current = await rotateVaultKey();

    expectRecoverableConflict(
      await importOperations({ vaultKeyVersion: current - 1 }),
      current,
      /rotated elsewhere/i,
    );

    // The guard throws from inside the span the lock protects, so the release in
    // `finally` is what stops one stale batch wedging every later import for the
    // lock's whole TTL.
    expect(await JobLock.countDocuments({ jobName: vaultImportLockName(user.id) })).toBe(0);

    // Proved by running one: the next import succeeds immediately.
    const retried = await importOperations({ vaultKeyVersion: current });
    expect(retried.status).toBe(201);
  });

  it('accepts the current generation', async () => {
    const current = await rotateVaultKey();

    const res = await importOperations({ vaultKeyVersion: current });

    expect(res.status).toBe(201);
    expect(res.body.data).toEqual({
      insertedCount: 1,
      updatedCount: 0,
      insertedIds: expect.any(Array),
    });
    // One echoed id per insert, each naming a stored row (the exact ids are
    // pinned in vault-field-format.test.ts).
    expect(res.body.data.insertedIds).toHaveLength(1);
    for (const id of res.body.data.insertedIds as string[]) {
      expect(await VaultItem.exists({ _id: id, userId: user.id })).not.toBeNull();
    }
    expect(await importAudits()).toBe(1);
  });

  it('accepts a never-rotated account that names no generation', async () => {
    const res = await importOperations();

    expect(res.status).toBe(201);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(1);
  });
});

describe('POST /backup/restore refuses rows sealed under a superseded vault key', () => {
  async function restore(extra: Record<string, unknown> = {}): Promise<request.Response> {
    return send('post', '/api/v1/backup/restore', {
      conflictStrategy: 'skip',
      data: JSON.stringify({
        items: [sampleVaultItem({ encryptedName: STALE_CIPHERTEXT })],
        folders: [sampleFolder({ encryptedName: STALE_CIPHERTEXT })],
      }),
      ...extra,
    });
  }

  /** How many restore audit rows this account has. */
  async function restoreAudits(): Promise<number> {
    return AuditLog.countDocuments({ userId: user.id, action: 'backup_restored' });
  }

  it('refuses a generation BEHIND the account and restores nothing', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await restore({ vaultKeyVersion: current - 1 });

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    await expectNothingWritten(before);
    expect(await restoreAudits()).toBe(0);
  });

  it('refuses a request naming NO generation once the account has rotated', async () => {
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await restore();

    expectRecoverableConflict(res, current, /did not say which vault key/i);
    await expectNothingWritten(before);
    expect(await restoreAudits()).toBe(0);
  });

  it('lets the pre-guard body checks answer first, with 400 and not 409', async () => {
    // The placement, not the contract. What makes the guard's span short is
    // where the line sits: after the entry-count cap and the four net-new
    // collection scans, and immediately before the first write. Hoisted up beside
    // `assertVaultNotRotating` at the top of the locked span it would answer 409
    // here, and the contract cases above would not notice. (The refusal used is
    // the per-user folder cap, which needs the account's state and so is decided
    // INSIDE the span; a malformed or oversized file is refused before the span
    // altogether, F-14.)
    await Folder.insertMany(
      Array.from({ length: MAX_FOLDERS_PER_USER }, (_, i) => ({
        userId: user.id,
        ...sampleFolder({ encryptedName: `seed-${String(i)}` }),
      })),
    );
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send('post', '/api/v1/backup/restore', {
      conflictStrategy: 'keep_both',
      data: JSON.stringify({ items: [], folders: [sampleFolder({ encryptedName: 'one-more' })] }),
      vaultKeyVersion: current - 1,
    });

    expect(res.status).toBe(400);
    expect(res.body.message).toMatch(/per-user folder limit/i);
    expect(res.body.data).toBeUndefined();
    await expectNothingWritten(before);
  });

  it('accepts the current generation', async () => {
    const current = await rotateVaultKey();

    const res = await restore({ vaultKeyVersion: current });

    expect(res.status).toBe(200);
    expect(res.body.data.itemsRestored).toBe(1);
    expect(res.body.data.foldersRestored).toBe(1);
    expect(await restoreAudits()).toBe(1);
  });

  it('accepts a never-rotated account that names no generation', async () => {
    const res = await restore();

    expect(res.status).toBe(200);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(1);
    expect(await Folder.countDocuments({ userId: user.id })).toBe(1);
  });
});

/**
 * `POST /backup/setup` and `PUT /backup/change-password` both store the account's
 * VAULT KEY wrapped under the backup key, from a client-supplied body.
 *
 * ## Why they belong here and not with the backup suite
 *
 * `settings.backup.bwkEncryptedVaultKey` is the same secret `encryptedVaultKey`
 * is, sealed differently: it is what a CROSS-ACCOUNT restore unwraps to read the
 * backup's rows. A session holding a superseded vault key that configures or
 * re-keys backup encryption writes the OLD key there, silently replacing the
 * re-wrap the rotation itself performed. Nothing breaks at the time — the live
 * vault is untouched and a same-account restore goes through the MEK path
 * instead — and the failure surfaces only when somebody restores a later backup
 * into another account and every single row fails to decrypt. That is as far from
 * the mistake as a failure can get, which is why the refusal is worth having.
 *
 * ## The `$unset` branch is the case to be careful about
 *
 * A body that carries no wrapper triple CLEARS the stored one, and that is how a
 * client legitimately drops a wrapper a rotation made stale. It is a guarded
 * write like any other on these endpoints — the guard belongs to the address, not
 * to which fields the body happens to carry — so it too must name the current
 * generation, and it must still clear the wrapper when it does.
 */
describe('POST /vault/items/bulk-reencrypt in re-seal mode refuses a key rotated away underneath it', () => {
  /** A re-seal of every row the account holds, under the wrapper it now stores. */
  async function resealBody(vaultKeyVersion?: number): Promise<Record<string, unknown>> {
    const items = await VaultItem.find({ userId: user.id }).lean();
    const stored = await User.findById(user.id).lean();
    return {
      authHash: user.rawPassword,
      reseal: true,
      vaultFieldFormat: 2,
      idempotencyKey: crypto.randomUUID(),
      ...(vaultKeyVersion === undefined ? {} : { vaultKeyVersion }),
      items: items.map((item) => ({
        id: String(item._id),
        encryptedName: STALE_CIPHERTEXT,
        nameIv: 'v2:resealed-iv',
        nameTag: 'resealed-tag',
        encryptedData: STALE_CIPHERTEXT,
        dataIv: 'v2:resealed-iv',
        dataTag: 'resealed-tag',
      })),
      folders: [],
      documents: [],
      newEncryptedVaultKey: stored!.encryptedVaultKey,
      newVaultKeyIv: stored!.vaultKeyIv,
      newVaultKeyTag: stored!.vaultKeyTag,
    };
  }

  it('refuses a generation BEHIND the account and rewrites nothing', async () => {
    await seedItem(user.id);
    const current = await rotateVaultKey();
    const before = await snapshot();

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await resealBody(current - 1),
    );

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    await expectNothingWritten(before);
    expect((await User.findById(user.id).lean())?.rotationInProgress).toBe(false);
  });

  it('refuses a re-seal that names NO generation, at 400, before anything is read', async () => {
    await seedItem(user.id);
    const before = await snapshot();

    const res = await send('post', '/api/v1/vault/items/bulk-reencrypt', await resealBody());

    expect(res.status).toBe(400);
    await expectNothingWritten(before);
  });

  it('accepts the current generation and leaves it where it is', async () => {
    await seedItem(user.id);
    const current = await rotateVaultKey();

    const res = await send('post', '/api/v1/vault/items/bulk-reencrypt', await resealBody(current));

    expect(res.status).toBe(200);
    const after = await User.findById(user.id).lean();
    expect(vaultKeyVersionOf(after)).toBe(current);
    expect(after?.encryptedVaultKey).toBe(ROTATED_VAULT_KEY);
    const [row] = await VaultItem.find({ userId: user.id }).lean();
    expect(row?.nameIv).toBe('v2:resealed-iv');
  });

  it.each([
    ['newEncryptedVaultKey', 'a-different-wrapped-key'],
    ['newVaultKeyIv', 'a-different-iv'],
    ['newVaultKeyTag', 'a-different-tag'],
  ])(
    'refuses a re-seal whose %s alone differs from the stored wrapper, and rewrites nothing',
    async (field, value) => {
      // Each of the three must match on its own: a wrapper that agrees on two of
      // them is still another key's, and sealing under it is a vault nothing opens.
      await seedItem(user.id);
      const current = await rotateVaultKey();
      const before = await snapshot();

      const res = await send('post', '/api/v1/vault/items/bulk-reencrypt', {
        ...(await resealBody(current)),
        [field]: value,
      });

      expect(res.status).toBe(409);
      expect(res.body.message).toMatch(/^Reload the app, then re-seal again/);
      await expectNothingWritten(before);
    },
  );

  it('answers a re-seal for an account erased mid-request with its 409, not a crash', async () => {
    // The account row can vanish between the password proof and the stored-wrapper
    // read (an erasure finishing). That is the "key moved" refusal, never a 500.
    await seedItem(user.id);
    const current = await rotateVaultKey();
    const body = await resealBody(current);
    const realFindById = User.findById.bind(User);
    vi.spyOn(User, 'findById').mockImplementation(((...args: Parameters<typeof User.findById>) => {
      const query = realFindById(...args);
      const realSelect = query.select.bind(query);
      query.select = ((projection: unknown) =>
        projection === `encryptedVaultKey vaultKeyTag ${WRAPPER_BINDING_FIELDS}`
          ? { lean: () => Promise.resolve(null) }
          : realSelect(projection as never)) as never;
      return query;
    }) as never);

    const res = await send('post', '/api/v1/vault/items/bulk-reencrypt', body);

    expect(res.status).toBe(409);
    expect(res.body.message).toMatch(/^Reload the app, then re-seal again/);
    vi.restoreAllMocks();
    // The exclusion lock was released on the way out: the next request is not busy.
    expect(await JobLock.countDocuments({ jobName: vaultRotationLockName(user.id) })).toBe(0);
  });
});

/**
 * A ROTATION is a vault-key write too, and it is the one that can do the most
 * damage from a superseded key: it re-encrypts what it can open, passes through
 * unopened every row it cannot, and then replaces the account's key — so every
 * row it passed through is sealed under a key nothing stores any more.
 *
 * The client's own safety valve (abort when NO row opens) does not cover it. A page
 * holding K0 that presses Finish on an account at K1 with K2 pending (a crashed
 * sequential rotation) tries `[K0, K2]`, opens the K2 rows, does not abort, and
 * passes every K1 row through to its death. So the server checks the generation a
 * rotation names, under the lock, and fails CLOSED on one that names none once the
 * account has rotated — exactly as it does for every other write in this file.
 */
describe('POST /vault/items/bulk-reencrypt refuses a rotation from a superseded vault key', () => {
  const SUPERSEDED_WRAPPER = {
    newEncryptedVaultKey: 'wrapper-minted-by-a-superseded-session',
    newVaultKeyIv: 'superseded-session-iv',
    newVaultKeyTag: 'superseded-session-tag',
  };

  /** A rotation of every row the account holds, as a client would send it. */
  async function rotationBody(
    extra: Record<string, unknown> = {},
  ): Promise<Record<string, unknown>> {
    const items = await VaultItem.find({ userId: user.id }).lean();
    return {
      authHash: user.rawPassword,
      idempotencyKey: crypto.randomUUID(),
      vaultFieldFormat: 2,
      items: items.map((item) => ({
        id: String(item._id),
        encryptedName: STALE_CIPHERTEXT,
        nameIv: 'v2:superseded-name-iv',
        nameTag: 'superseded-name-tag',
        encryptedData: STALE_CIPHERTEXT,
        dataIv: 'v2:superseded-data-iv',
        dataTag: 'superseded-data-tag',
      })),
      folders: [],
      documents: [],
      ...SUPERSEDED_WRAPPER,
      ...extra,
    };
  }

  /** Everything a refused rotation must leave exactly as it found it. */
  async function accountState(): Promise<Record<string, unknown>> {
    const row = await User.findById(user.id).lean();
    return {
      wrapper: [row?.encryptedVaultKey, row?.vaultKeyIv, row?.vaultKeyTag],
      pending: [row?.pendingEncryptedVaultKey, row?.pendingVaultKeyIv, row?.pendingVaultKeyTag],
      vaultKeyVersion: vaultKeyVersionOf(row),
      rotationInProgress: row?.rotationInProgress,
      lastRotationKey: row?.lastRotationKey,
      vaultBytes: row?.vaultBytes,
      counters: row?.counters,
      items: await VaultItem.find({ userId: user.id }).sort({ _id: 1 }).lean(),
      audits: await AuditLog.countDocuments({ userId: user.id }),
    };
  }

  /** Puts the account on generation 1 WITHOUT a rotation, so no quota counter exists yet. */
  async function bumpGeneration(): Promise<void> {
    await User.updateOne({ _id: user.id }, { $inc: { vaultKeyVersion: 1 } });
  }

  /** The state a crashed SEQUENTIAL rotation leaves: its key stored as pending, fence lowered. */
  async function leaveInterruptedRotation(): Promise<void> {
    await User.updateOne(
      { _id: user.id },
      {
        $set: {
          pendingEncryptedVaultKey: 'wrapper-of-the-interrupted-rotation',
          pendingVaultKeyIv: 'interrupted-iv',
          pendingVaultKeyTag: 'interrupted-tag',
        },
      },
    );
  }

  it('refuses an ordinary rotation naming a generation BEHIND the account, and changes nothing', async () => {
    await seedItem(user.id);
    const current = await rotateVaultKey();
    const before = await accountState();

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await rotationBody({ vaultKeyVersion: current - 1 }),
    );

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    expect(await accountState()).toEqual(before);
  });

  it('refuses FINISHING an interrupted rotation from a superseded generation, and keeps its pending key', async () => {
    await seedItem(user.id);
    const current = await rotateVaultKey();
    await leaveInterruptedRotation();
    const before = await accountState();

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await rotationBody({
        vaultKeyVersion: current - 1,
        newEncryptedVaultKey: 'wrapper-of-the-interrupted-rotation',
        newVaultKeyIv: 'interrupted-iv',
        newVaultKeyTag: 'interrupted-tag',
      }),
    );

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    expect(await accountState()).toEqual(before);
  });

  it('refuses DISCARDING an interrupted rotation from a superseded generation', async () => {
    await seedItem(user.id);
    const current = await rotateVaultKey();
    await leaveInterruptedRotation();
    const before = await accountState();

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await rotationBody({ vaultKeyVersion: current - 1, discardPendingVaultKey: true }),
    );

    expectRecoverableConflict(res, current, /rotated elsewhere/i);
    expect(await accountState()).toEqual(before);
  });

  it('refuses a generation the account has never reached', async () => {
    await seedItem(user.id);
    const current = await rotateVaultKey();
    const before = await accountState();

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await rotationBody({ vaultKeyVersion: current + 1 }),
    );

    expectRecoverableConflict(res, current, /never had/i);
    expect(await accountState()).toEqual(before);
  });

  it('commits a rotation naming the current generation, and moves it on by one', async () => {
    await seedItem(user.id);
    const current = await rotateVaultKey();

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await rotationBody({ vaultKeyVersion: current }),
    );

    expect(res.status).toBe(200);
    const after = await User.findById(user.id).lean();
    expect(vaultKeyVersionOf(after)).toBe(current + 1);
    expect(after?.encryptedVaultKey).toBe(SUPERSEDED_WRAPPER.newEncryptedVaultKey);
  });

  it('commits a rotation naming NO generation on an account that has never rotated', async () => {
    // Generation 0 has no superseded key for anyone to hold, which is the same
    // reading every other guarded write gives it.
    await seedItem(user.id);

    const res = await send('post', '/api/v1/vault/items/bulk-reencrypt', await rotationBody());

    expect(res.status).toBe(200);
    expect(vaultKeyVersionOf(await User.findById(user.id).lean())).toBe(1);
  });

  it('refuses a rotation naming NO generation once the account has rotated, before the fence or the quota', async () => {
    await seedItem(user.id);
    await bumpGeneration();
    const before = await accountState();
    // The precondition the "no counter installed" half depends on: nothing has
    // installed the quota counter yet, so a refusal that reached it would show.
    expect(before.vaultBytes).toBeUndefined();

    const res = await send('post', '/api/v1/vault/items/bulk-reencrypt', await rotationBody());

    expectRecoverableConflict(res, 1, /did not say which vault key/i);
    expect(await accountState()).toEqual(before);
  });

  it('commits generation 0 on a legacy row that stores no generation at all', async () => {
    await seedItem(user.id);
    await User.collection.updateOne(
      { _id: new Types.ObjectId(user.id) },
      { $unset: { vaultKeyVersion: 1 } },
    );

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await rotationBody({ vaultKeyVersion: 0 }),
    );

    expect(res.status).toBe(200);
    expect(vaultKeyVersionOf(await User.findById(user.id).lean())).toBe(1);
  });

  it('answers a replay of a committed rotation with success, although the number it carries is now behind', async () => {
    // A retry of a rotation whose reply was lost carries the generation it was
    // sent with, which its own commit has just moved past. The idempotency answer
    // must win over the generation check, or the retry the API promises is a 409.
    await seedItem(user.id);
    const body = await rotationBody({ vaultKeyVersion: 0 });
    const first = await send('post', '/api/v1/vault/items/bulk-reencrypt', body);
    expect(first.status).toBe(200);

    const replay = await send('post', '/api/v1/vault/items/bulk-reencrypt', body);

    expect(replay.status).toBe(200);
    expect(vaultKeyVersionOf(await User.findById(user.id).lean())).toBe(1);
  });

  it('releases the exclusion lock BEFORE it answers the refusal', async () => {
    await seedItem(user.id);
    await bumpGeneration();
    const order: string[] = [];
    const realDeleteOne = JobLock.deleteOne.bind(JobLock);
    vi.spyOn(JobLock, 'deleteOne').mockImplementation(((filter: Record<string, unknown>) => {
      return (async () => {
        // Delayed so an answer-then-release ordering is caught, not raced.
        await new Promise((resolve) => setTimeout(resolve, 25));
        const result = await realDeleteOne(filter);
        if (String(filter.jobName) === vaultRotationLockName(user.id)) {
          order.push('exclusion-lock-released');
        }
        return result;
      })();
    }) as never);

    const res = await send(
      'post',
      '/api/v1/vault/items/bulk-reencrypt',
      await rotationBody({ vaultKeyVersion: 0 }),
    );
    order.push('response-received');

    expect(res.status).toBe(409);
    expect(order).toEqual(['exclusion-lock-released', 'response-received']);
  });
});

describe('the two backup writes that also seal the vault key', () => {
  const BWK_WRAPPER = {
    bwkEncryptedVaultKey: 'vault-key-wrapped-under-the-BACKUP-key',
    bwkVaultKeyIv: 'bwk-vault-key-iv',
    bwkVaultKeyTag: 'bwk-vault-key-tag',
  };

  const SETUP_BODY = {
    authHash: 'placeholder-replaced-per-request',
    encryptedBWK: 'encrypted-bwk',
    bwkIv: 'bwk-iv',
    bwkTag: 'bwk-tag',
    bwkSalt: 'bwk-salt',
  };

  const CHANGE_BODY = {
    password: 'placeholder-replaced-per-request',
    newEncryptedBWK: 'new-encrypted-bwk',
    newBwkIv: 'new-bwk-iv',
    newBwkTag: 'new-bwk-tag',
    newBwkSalt: 'new-bwk-salt',
  };

  /** The wrapper the account currently stores, or `undefined` when it stores none. */
  async function storedWrapper(): Promise<string | undefined> {
    const row = await User.findById(user.id).lean();
    return row?.settings.backup.bwkEncryptedVaultKey;
  }

  /**
   * Puts a wrapper on the account without going through a guarded endpoint. AFTER a
   * rotation, where there is one: its commit drops the copy of the key it replaces,
   * and what these cases protect is the one written since.
   */
  async function seedWrapper(value: string): Promise<void> {
    await User.updateOne(
      { _id: user.id },
      {
        $set: {
          'settings.backup.isConfigured': true,
          'settings.backup.encryptedBWK': 'seeded-bwk',
          'settings.backup.bwkIv': 'seeded-iv',
          'settings.backup.bwkTag': 'seeded-tag',
          'settings.backup.bwkSalt': 'seeded-salt',
          'settings.backup.bwkEncryptedVaultKey': value,
          'settings.backup.bwkVaultKeyIv': 'seeded-vk-iv',
          'settings.backup.bwkVaultKeyTag': 'seeded-vk-tag',
        },
      },
    );
  }

  async function setupBackup(extra: Record<string, unknown> = {}): Promise<request.Response> {
    return send('post', '/api/v1/backup/setup', {
      ...SETUP_BODY,
      authHash: user.rawPassword,
      ...BWK_WRAPPER,
      ...extra,
    });
  }

  async function changeBackupPassword(
    extra: Record<string, unknown> = {},
  ): Promise<request.Response> {
    return send('put', '/api/v1/backup/change-password', {
      ...CHANGE_BODY,
      password: user.rawPassword,
      newBwkEncryptedVaultKey: BWK_WRAPPER.bwkEncryptedVaultKey,
      newBwkVaultKeyIv: BWK_WRAPPER.bwkVaultKeyIv,
      newBwkVaultKeyTag: BWK_WRAPPER.bwkVaultKeyTag,
      ...extra,
    });
  }

  describe('POST /backup/setup', () => {
    it('refuses a generation BEHIND the account and leaves the stored wrapper alone', async () => {
      const current = await rotateVaultKey();
      await seedWrapper('wrapper-the-rotation-wrote');

      const res = await setupBackup({ vaultKeyVersion: current - 1 });

      expectRecoverableConflict(res, current, /rotated elsewhere/i);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });

    it('refuses a request naming NO generation once the account has rotated', async () => {
      const current = await rotateVaultKey();
      await seedWrapper('wrapper-the-rotation-wrote');

      const res = await setupBackup();

      expectRecoverableConflict(res, current, /did not say which vault key/i);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });

    it('refuses while a rotation is IN PROGRESS, which the generation alone cannot see', async () => {
      await seedWrapper('wrapper-the-rotation-wrote');
      await User.updateOne({ _id: user.id }, { $set: { rotationInProgress: true } });

      const res = await setupBackup({ vaultKeyVersion: 0 });

      expect(res.status, JSON.stringify(res.body)).toBe(409);
      expect(res.body.message).toMatch(/rotation is in progress/i);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });

    it('stores the wrapper when the request names the current generation', async () => {
      const current = await rotateVaultKey();

      const res = await setupBackup({ vaultKeyVersion: current });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedWrapper()).toBe(BWK_WRAPPER.bwkEncryptedVaultKey);
    });

    it('still CLEARS a stale wrapper when the body carries none and names the generation', async () => {
      const current = await rotateVaultKey();
      await seedWrapper('wrapper-made-stale-by-the-rotation');

      const res = await send('post', '/api/v1/backup/setup', {
        ...SETUP_BODY,
        authHash: user.rawPassword,
        vaultKeyVersion: current,
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      // The `$unset` branch is how a client legitimately drops a wrapper a
      // rotation superseded; guarding the endpoint must not break it.
      expect(await storedWrapper()).toBeUndefined();
    });

    it('accepts a never-rotated account that names no generation', async () => {
      const res = await setupBackup();

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedWrapper()).toBe(BWK_WRAPPER.bwkEncryptedVaultKey);
    });

    it('still answers a wrong master password with 401, not a conflict', async () => {
      await rotateVaultKey();
      await seedWrapper('wrapper-the-rotation-wrote');

      const res = await setupBackup({ authHash: 'not-the-password', vaultKeyVersion: 0 });

      // The password proof comes FIRST, exactly as on the master-password
      // change: a wrong credential must keep earning its 401 and its audit row
      // rather than being answered 409 for the duration of every rotation.
      expect(res.status, JSON.stringify(res.body)).toBe(401);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });
  });

  /**
   * The interleaving the guard's READ cannot see, on both endpoints: a rotation
   * that commits between it and the write.
   *
   * What makes these two safe against it is the FILTER on the write, not the read
   * before it, and producing the case needs a seam inside the handler's own span.
   * The wrapper write is the only one there: the spy performs the concurrent
   * increment through the ORIGINAL method — captured before the spy, so it cannot
   * re-enter — and then calls through unchanged.
   */
  function racingARotation(): void {
    // Landed on the GUARD'S OWN READ rather than beside the write, and AWAITED
    // there, because the ordering has to be a fact and not a likelihood. The
    // first draft fired the increment un-awaited from inside the write's mock and
    // relied on it winning the round trip; nothing orders two commands issued
    // that way, so a run in which the increment landed after the filtered write
    // evaluated its predicate would answer 200 and fail for a reason nobody
    // cares about. Hooking the read instead makes the sequence explicit: the
    // guard resolves generation 0, THEN the increment commits, THEN the write
    // filters on 0 and must miss.
    //
    // Fired ONCE. The refusal's own diagnosis re-reads the generation to
    // report the current number, and a second increment there would make it say
    // 2 for a rotation that happened once.
    let raced = false;
    const realFindById = User.findById.bind(User);
    vi.spyOn(User, 'findById').mockImplementation(((id: string) => {
      const query = realFindById(id);
      const realSelect = query.select.bind(query);
      query.select = ((fields: string) => {
        const selected = realSelect(fields) as unknown as { lean: () => Promise<unknown> };
        if (fields !== 'vaultKeyVersion deletionPending' || raced) return selected;
        raced = true;
        const realLean = selected.lean.bind(selected);
        return {
          lean: async () => {
            const value = await realLean();
            await User.updateOne({ _id: user.id }, { $inc: { vaultKeyVersion: 1 } });
            return value;
          },
        };
      }) as never;
      return query;
    }) as never);
  }

  it('refuses a setup whose generation moved between the guard and the write', async () => {
    await seedWrapper('wrapper-the-rotation-wrote');
    racingARotation();
    const reads = recordReads();

    const res = await setupBackup({ vaultKeyVersion: 0 });

    expect(res.status, JSON.stringify(res.body)).toBe(409);
    expect(res.body.data).toEqual({ vaultKeyVersion: 1 });
    // The diagnosis that supplies that number reads from the primary.
    expectReadFromPrimary(reads, 'User', 'authHash deletionPending vaultKeyVersion');
    expect(res.body.message).toMatch(/rotated elsewhere/i);
    vi.restoreAllMocks();
    expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
  });

  it('refuses a backup-password change whose generation moved between the guard and the write', async () => {
    await seedWrapper('wrapper-the-rotation-wrote');
    racingARotation();

    const res = await changeBackupPassword({ vaultKeyVersion: 0 });

    expect(res.status, JSON.stringify(res.body)).toBe(409);
    expect(res.body.data).toEqual({ vaultKeyVersion: 1 });
    expect(res.body.message).toMatch(/rotated elsewhere/i);
    vi.restoreAllMocks();
    expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
  });

  describe('PUT /backup/change-password', () => {
    it('refuses a generation BEHIND the account and leaves the stored wrapper alone', async () => {
      const current = await rotateVaultKey();
      await seedWrapper('wrapper-the-rotation-wrote');

      const res = await changeBackupPassword({ vaultKeyVersion: current - 1 });

      expectRecoverableConflict(res, current, /rotated elsewhere/i);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });

    it('refuses a request naming NO generation once the account has rotated', async () => {
      const current = await rotateVaultKey();
      await seedWrapper('wrapper-the-rotation-wrote');

      const res = await changeBackupPassword();

      expectRecoverableConflict(res, current, /did not say which vault key/i);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });

    it('refuses while a rotation is IN PROGRESS, which the generation alone cannot see', async () => {
      await seedWrapper('wrapper-the-rotation-wrote');
      await User.updateOne({ _id: user.id }, { $set: { rotationInProgress: true } });

      const res = await changeBackupPassword({ vaultKeyVersion: 0 });

      expect(res.status, JSON.stringify(res.body)).toBe(409);
      expect(res.body.message).toMatch(/rotation is in progress/i);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });

    it('stores the wrapper when the request names the current generation', async () => {
      const current = await rotateVaultKey();
      await seedWrapper('wrapper-the-rotation-wrote');

      const res = await changeBackupPassword({ vaultKeyVersion: current });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedWrapper()).toBe(BWK_WRAPPER.bwkEncryptedVaultKey);
    });

    it('still CLEARS a stale wrapper when the body carries none and names the generation', async () => {
      const current = await rotateVaultKey();
      await seedWrapper('wrapper-made-stale-by-the-rotation');

      const res = await send('put', '/api/v1/backup/change-password', {
        ...CHANGE_BODY,
        password: user.rawPassword,
        vaultKeyVersion: current,
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedWrapper()).toBeUndefined();
    });

    it('accepts a never-rotated account that names no generation', async () => {
      await seedWrapper('wrapper-from-before');

      const res = await changeBackupPassword();

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedWrapper()).toBe(BWK_WRAPPER.bwkEncryptedVaultKey);
    });

    it('still answers a wrong master password with 401, not a conflict', async () => {
      await rotateVaultKey();
      await seedWrapper('wrapper-the-rotation-wrote');

      const res = await changeBackupPassword({ password: 'not-the-password', vaultKeyVersion: 0 });

      expect(res.status, JSON.stringify(res.body)).toBe(401);
      expect(await storedWrapper()).toBe('wrapper-the-rotation-wrote');
    });
  });
});

// ── The carve-out: handlers that persist no vault-key ciphertext ─────────

describe('the deliberately unfenced handlers still work on a rotated account', () => {
  it('lets a rotated account move, trash, restore, reorder and delete with no generation', async () => {
    const itemId = String((await seedItem(user.id))._id);
    const folderId = String((await seedFolder(user.id))._id);
    const targetFolderId = String((await seedFolder(user.id, { sortOrder: 1 }))._id);
    await rotateVaultKey();

    // bulkMove: folder membership only.
    const moved = await send('post', '/api/v1/vault/items/bulk-move', {
      ids: [itemId],
      folderId: targetFolderId,
    });
    expect(moved.status).toBe(200);
    expect(String((await VaultItem.findById(itemId).lean())?.folderId)).toBe(targetFolderId);

    // reorderFolder: sortOrder only.
    const reordered = await send('put', `/api/v1/folders/${folderId}/sort`, { sortOrder: 7 });
    expect(reordered.status).toBe(200);
    expect((await Folder.findById(folderId).lean())?.sortOrder).toBe(7);

    // Soft delete, then restore.
    expect((await send('delete', `/api/v1/vault/items/${itemId}`)).status).toBe(200);
    expect(await VaultItem.findById(itemId).lean()).toHaveProperty('deletedAt');
    expect((await send('post', `/api/v1/vault/items/restore/${itemId}`)).status).toBe(200);
    expect((await VaultItem.findById(itemId).lean())?.deletedAt).toBeUndefined();

    // deleteFolder: removes a row, writes no ciphertext.
    expect((await send('delete', `/api/v1/folders/${folderId}`)).status).toBe(200);
    expect(await Folder.findById(folderId).lean()).toBeNull();

    // The ciphertext the rotation wrote is untouched by every one of them.
    expect((await VaultItem.findById(itemId).lean())?.encryptedData).toBe(ROTATED_CIPHERTEXT);
  });
});
