import type { Request, Response } from 'express';
import { catchAsync, httpErrors } from '@hiprax/errors';
import { createModuleLogger, errorMessage } from '../utils/logger.js';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import { VaultItem } from '../models/VaultItem.js';
import { Folder } from '../models/Folder.js';
import { Document } from '../models/Document.js';
import { User } from '../models/User.js';
import { createAuditLog } from '../services/auditService.js';
import {
  acquireVaultRotationLock,
  assertFolderOwned,
  assertMasterPasswordProof,
  assertVaultNotRotating,
  assertVaultWritable,
  buildFolderAwareUpdate,
  confirmCreatedRow,
  getRequestContext,
  getUserId,
  pickAllowedFields,
  orStaleVaultKey,
  releaseVaultRotationLock,
  resolveVaultKeyVersion,
  assertVaultKeyVersion,
  sendStaleVaultKey,
  StaleVaultKeyError,
  vaultKeyVersionFilter,
} from '../utils/controllerHelpers.js';
import { MASTER_PASSWORD_PROOF_REFUSED_MESSAGE } from '@hvault/shared';
import { carriesBoundField } from '../utils/vaultFieldFormat.js';
import { supportsTransactions } from '../utils/transactionSupport.js';
import {
  ROW_CURSOR_BATCH_SIZE,
  closingMembers,
  jsonArrayOf,
  sendJsonStream,
} from '../utils/jsonStream.js';
import { createdRowId, isDuplicateIdError, ROW_ID_TAKEN_MESSAGE } from '../utils/rowIds.js';
import {
  addVaultBytes,
  createCountedRow,
  deleteCountedItems,
  deleteCountedRow,
  deltaOfPinnedUpdate,
  isDefiniteWriteFailure,
  measureAfter,
  measureImage,
  measureStoredRows,
  reserveVaultWrite,
  sameIncarnation,
  settleVaultWrite,
  storedVaultBytes,
  updateCountedRow,
  versionPin,
  type RowMeasure,
} from '../utils/vaultQuota.js';
import type {
  ListVaultItemsInput,
  ListTrashInput,
  CreateVaultItemInput,
  UpdateVaultItemInput,
  BulkDeleteInput,
  BulkMoveInput,
  BulkReEncryptInput,
  PurgeUnreadableInput,
  PurgeUnreadableResult,
} from '@hvault/shared';
import { SESSION_INVALID_MESSAGE } from '../constants/index.js';
import { removeFolderIfUnchanged } from './folderController.js';

const logger = createModuleLogger('vault-controller');

// ── Helpers ──────────────────────────────────────────────────────────

const ALLOWED_SORT_FIELDS = ['createdAt', 'updatedAt', 'itemType', 'favorite'] as const;

/** The fields `GET /vault/items/trash` may be ordered by. */
const ALLOWED_TRASH_SORT_FIELDS = ['deletedAt', 'createdAt', 'updatedAt', 'itemType'] as const;

/**
 * The sort field a request asked for, taken FROM THE ALLOWLIST rather than from
 * the request.
 *
 * `allowed.includes(sortBy) ? sortBy : fallback` admits exactly the same four
 * strings, so this is not a stronger check — but the value it returns flows from
 * the constant array instead of from `req.query`, and that difference is worth
 * having twice over. It is what a reader can verify locally, without holding the
 * `includes` guard in their head while looking at the computed key three lines
 * down; and it is what static analysis can verify too, because a computed key
 * whose string came from a request is a NoSQL-injection finding however it was
 * guarded, while one that came from a literal array is not.
 */
function resolveSortField<const T extends readonly string[]>(
  allowed: T,
  requested: string,
  fallback: T[number],
): T[number] {
  return allowed.find((field) => field === requested) ?? fallback;
}

// Defense-in-depth field allowlists — even though Zod validates the request body,
// these ensure only expected fields are passed to Mongoose create/update operations.
const ALLOWED_CREATE_FIELDS = new Set([
  'itemType',
  'folderId',
  'tags',
  'favorite',
  'encryptedData',
  'dataIv',
  'dataTag',
  'encryptedName',
  'nameIv',
  'nameTag',
]);

const ALLOWED_UPDATE_FIELDS = new Set([
  'folderId',
  'tags',
  'favorite',
  'encryptedData',
  'dataIv',
  'dataTag',
  'encryptedName',
  'nameIv',
  'nameTag',
  'passwordHistory',
]);

/**
 * The update fields that carry ciphertext. An update
 * that sends none of them changed only an item's metadata — favourite, tags,
 * folder — and its audit row says so (`contentChanged: false`), which is what
 * lets `auditService` count a run of such edits into one row. An update that
 * sends any of them keeps a row of its own.
 */
const ITEM_CONTENT_FIELDS = [
  'encryptedData',
  'dataIv',
  'dataTag',
  'encryptedName',
  'nameIv',
  'nameTag',
  'passwordHistory',
] as const;

/**
 * What a re-seal is told when the vault key it sealed under is no longer the
 * account's: read before it starts, or found moved when it commits. Under 200
 * characters with the remedy first, because the client slices a 4xx there.
 */
const RESEAL_KEY_MOVED_MESSAGE =
  'Reload the app, then re-seal again: the vault key this page holds is no longer the ' +
  "account's current one.";

/**
 * The rotation's transaction reads at `snapshot`, so the two account totals it
 * takes (before its first write and after its last) see ONE snapshot plus its own
 * writes, and their difference is exactly the rotation's own change (F-24); at
 * `local` a transaction only "might" read from one snapshot. The write concern is
 * the deployment's default, deliberately: forcing `majority` without a time limit
 * could hold a degraded replica set's commit (and the raised fence) indefinitely.
 */
const ROTATION_TRANSACTION_OPTIONS = {
  readConcern: { level: 'snapshot' },
} as const;

/**
 * What a rotation (or re-seal, finish, discard) is told when a row it names was
 * rewritten after the page enumerated it. Under 200 characters, remedy first.
 */
const ROW_CHANGED_SINCE_READ_MESSAGE =
  'Re-read the vault and retry: an entry changed on another device or tab after this page ' +
  'read it, and continuing would undo that edit. No entry was changed.';

/** The IV preconditions of one rotation row write, as filter fragments. */
type ReadPin = Partial<Record<'nameIv' | 'dataIv', { $eq: string }>>;

/**
 * The precondition a rotation's write of one item carries when the client named
 * the IVs the item had when it was READ (`priorNameIv`, `priorDataIv`).
 *
 * Every ciphertext write mints fresh IVs, so stored IVs equal to those mean the
 * ciphertext this client opened and re-sealed is still the one stored. A row an
 * edit rewrote after the enumeration no longer matches, and the rotation is
 * refused rather than overwriting that edit with the older content. Moving,
 * favouriting, tagging and reordering never touch an IV, so they never refuse
 * one. An older page names no priors and gets no precondition, as before. The
 * values go through `$eq` so a request value can only ever be compared.
 */
function itemReadPin(item: {
  priorNameIv?: string | undefined;
  priorDataIv?: string | undefined;
}): ReadPin {
  return item.priorNameIv !== undefined && item.priorDataIv !== undefined
    ? { nameIv: { $eq: item.priorNameIv }, dataIv: { $eq: item.priorDataIv } }
    : {};
}

/** {@link itemReadPin} for a folder, whose one sealed field is its name. */
function folderReadPin(folder: { priorNameIv?: string | undefined }): ReadPin {
  return folder.priorNameIv !== undefined ? { nameIv: { $eq: folder.priorNameIv } } : {};
}

/** Whether a stored row still carries the IVs `pin` requires (an empty pin always does). */
function matchesReadPin(
  row: { nameIv?: unknown; dataIv?: unknown } | undefined,
  pin: ReadPin,
): boolean {
  return Object.entries(pin).every(
    ([field, condition]) => row?.[field as keyof ReadPin] === condition.$eq,
  );
}

/**
 * Lifts the rotation fence, and NOTHING ELSE.
 *
 * Every exit from a rotation that has already raised the fence must call this. A
 * rotation that dies before doing so leaves the flag set; `authController.login`'s
 * crash-recovery lowers it on the user's next sign-in, so the account can never be
 * permanently wedged.
 *
 * It deliberately does NOT drop the crash-recovery markers, and that is the whole
 * reason this function is one line long. `pendingEncryptedVaultKey` and its IV/tag
 * are the new vault key wrapped under the account's MEK, written by the sequential
 * path before its first row write so that a crash mid-rotation is recoverable:
 * rows the loop reached are sealed under that key and NOTHING ELSE ANYWHERE stores
 * it. This function runs on every ABORT — the coverage 409, the missing-id abort,
 * the unexpected-exception path — and an abort is precisely the case where a crash
 * may have happened first and left those rows behind. Clearing the wrapper here
 * destroyed them, silently, behind an error message that told the user to retry.
 *
 * The wrapper is dropped in exactly two places, both of them a COMMIT: the
 * transactional path's final `User.updateOne` and the sequential path's. A commit
 * is the only event that makes it redundant, because `bulkReEncrypt` refuses any
 * rotation that neither adopts the pending wrapper nor explicitly discards it.
 */
async function lowerRotationFence(userId: string): Promise<void> {
  await User.updateOne({ _id: userId }, { $set: { rotationInProgress: false } });
}

/**
 * What a rotation's COMMIT removes from the account, in the same write that stores
 * the new key. Both topologies' commits use it, and nothing else may.
 *
 * - The crash-recovery wrapper: committed, it is redundant (see
 *   {@link lowerRotationFence}).
 * - The backup's copy of the vault key (sealed under the backup key, for a restore
 *   into another account). It is a copy of the key being REPLACED, and the server
 *   cannot make one of the new key. Left in place, it went into every later backup
 *   beside rows it does not open, unless the browser's follow-up request replaced
 *   it. Now it is either right or absent: the browser writes a new one when it was
 *   given the backup password.
 *
 * Not for a re-seal, whose key does not change, and not for a password reset, after
 * which the old copy is the only way back to the old rows.
 */
const SUPERSEDED_BY_ROTATION = {
  pendingEncryptedVaultKey: '',
  pendingVaultKeyIv: '',
  pendingVaultKeyTag: '',
  'settings.backup.bwkEncryptedVaultKey': '',
  'settings.backup.bwkVaultKeyIv': '',
  'settings.backup.bwkVaultKeyTag': '',
} as const;

/**
 * Sends one page of vault items, serialized from the cursor a row at a time.
 *
 * A page is up to 200 rows of up to half a megabyte each, and building it as a lean
 * array, then a string, then a buffer held it three times over. The rows now go
 * from the cursor to the socket with backpressure (`utils/jsonStream.ts`). What does
 * NOT change is the contract the client's walk depends on: the same query (filter,
 * sort with its `_id` tiebreak, `skip`, `limit`), so the same rows in the same
 * order and never fewer per page, and the same `pagination` with `totalPages =
 * ceil(total / limit)`. The client requests page N and trusts `totalPages`, so a
 * short page would move its next `skip` past rows it never saw.
 *
 * The count is read first, so `pagination` is known before the first byte. A
 * failure after that point destroys the connection rather than appending an error
 * to a half-sent page.
 */
async function sendItemPage(
  res: Response,
  filter: Record<string, unknown>,
  sort: Record<string, 1 | -1>,
  page: number,
  limit: number,
): Promise<void> {
  const total = await VaultItem.countDocuments(filter);
  const rows = VaultItem.find(filter)
    .select('-userId -sourceRefId -searchHash')
    .sort(sort)
    .skip((page - 1) * limit)
    .limit(limit)
    // Small driver batches, or the cursor would hold the first 101 rows at once
    // (the server's default first batch): up to ~50 MB of half-megabyte rows before
    // the first byte is written.
    .batchSize(ROW_CURSOR_BATCH_SIZE)
    .lean()
    .cursor();

  res.status(200);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  await sendJsonStream(
    res,
    (async function* itemPage() {
      yield '{"success":true,"data":';
      yield* jsonArrayOf(rows);
      yield closingMembers({
        pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
      });
    })(),
    { label: 'Vault list page' },
  );
}

// ── Handlers ─────────────────────────────────────────────────────────

export const listItems = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const query = req.query as unknown as ListVaultItemsInput;

  const { page, limit, itemType, folderId, favorite, trash, sortBy, sortOrder } = query;

  const filter: Record<string, unknown> = { userId };

  if (itemType) {
    filter.itemType = itemType;
  }

  if (folderId) {
    filter.folderId = folderId;
  }

  if (favorite !== undefined) {
    filter.favorite = favorite;
  }

  if (trash) {
    filter.deletedAt = { $exists: true, $ne: null };
  } else {
    filter.deletedAt = null;
  }

  const sortDirection = sortOrder === 'asc' ? 1 : -1;
  const safeSortBy = resolveSortField(ALLOWED_SORT_FIELDS, sortBy, 'updatedAt');

  // `_id` as a TIEBREAK, so the sort is a TOTAL order rather than a partial one.
  // Without it, `updatedAt` ties — which an import's `insertMany` and a hundred-row
  // bulk move both produce by stamping one instant across every row they touch —
  // leave the order within the tie unspecified, and a `skip`/`limit` walk can then
  // return one row on two pages while never returning another. That is exactly the
  // `[A, A, B]` rotation payload `bulkReEncryptSchema`'s duplicate-id refusal and
  // `assertRotationCoversEveryRow` exist to catch, arriving from an ordinary client
  // rather than a hostile one. `documentController`'s own list has carried this
  // tiebreak from the start.
  //
  // Two things it is NOT. It does not make a `skip`-based walk safe under
  // concurrent INSERTS or DELETES — only keyset pagination (`_id > lastId`, which
  // this codebase uses where that matters) would — so the two refusals above stay
  // the backstop rather than becoming decoration.
  //
  // And it is NOT free, stated at its real size rather than as a shrug. None of
  // `VaultItem`'s COMPOUND indexes carries `_id` (every collection has the
  // automatic `_id_` index, which is no help to a compound sort), so
  // `{updatedAt: -1, _id: -1}` can no longer be served by
  // `{userId: 1, updatedAt: -1}` and the planner adds a blocking SORT. That SORT
  // sits ABOVE the FETCH, so a page no longer reads roughly `skip + limit` rows —
  // the old plan fetched at least that many, and more on an account with trash,
  // since `deletedAt` was a residual filter on the index rather than a bound in it
  // — it reads EVERY row the filter matches, bounded by `MAX_ITEMS_PER_USER`, and
  // sorts them, holding at most `skip + limit` of them in the sort buffer because
  // the `limit` bounds it. On the MongoDB this project pins (8.0; the behaviour
  // dates from 6.0) a sort past the 100 MB limit SPILLS TO TEMPORARY FILES rather
  // than failing, so the price is latency and IO and never an error the user sees.
  //
  // It is accepted rather than bought off with indexes because the cheaper fix is
  // not cheap here: `_id` would have to be appended to every sort-serving compound
  // index, and `scripts/create-indexes.ts` never removes an index the schema
  // stopped declaring, so each superseded prefix would linger until a drop migration
  // retired it. It is also the same cost the document list already pays
  // (`documentController`'s `sendDocumentPage`).
  await sendItemPage(res, filter, { [safeSortBy]: sortDirection, _id: sortDirection }, page, limit);
});

export const getItem = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { id } = req.params as { id: string };

  const item = await VaultItem.findOne({ _id: id, userId })
    .select('-userId -sourceRefId -searchHash')
    .lean();

  if (!item) {
    throw httpErrors.notFound('Vault item not found');
  }

  res.status(200).json({
    success: true,
    data: item,
  });
});

export const createItem = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const body = req.body as CreateVaultItemInput;

  // Ciphertext-creating write: reject it while a vault key rotation is running,
  // otherwise this row's ciphertext (under the OLD key) is stranded when the
  // rotation commits the new key.
  await assertVaultNotRotating(userId);

  // And reject it when the rotation has ALREADY committed. The fence above is
  // blind to that case — its flag is lowered by then — yet a session still
  // holding the superseded key can decrypt, can encrypt, and has no way to
  // notice: every row it creates from that moment is sealed under a key the
  // account has replaced, so it lands stranded and reads back as an undecodable
  // placeholder for ever. `null` means the recoverable 409 carrying the current
  // generation has already been answered.
  if ((await resolveVaultKeyVersion(res, userId, body.vaultKeyVersion)) === null) return;

  if (body.folderId) {
    const folderExists = await Folder.exists({ _id: body.folderId, userId });
    if (!folderExists) {
      throw httpErrors.notFound('Target folder not found');
    }
  }

  const sanitizedBody = pickAllowedFields(body, ALLOWED_CREATE_FIELDS);

  // The id this row's fields were sealed to, when the client derived one. It is
  // spread in by name because the allowlist above does not carry it; see
  // `createdRowId`.
  const rowId = await createdRowId(userId, body.idNonce);

  // Counted against the account's byte quota (F-24) AND the per-user item cap
  // (F-15) in ONE conditional reservation before the insert, refused with 400
  // when either has no room, settled with the stored size after. The cap is no
  // longer a `countDocuments` read here: N concurrent creates each read one below
  // the cap and all inserted, while the reservation admits exactly one.
  const rowData = { ...sanitizedBody, ...rowId, userId };
  let item;
  try {
    item = await createCountedRow('item', userId, rowData, () => VaultItem.create(rowData));
  } catch (err: unknown) {
    // Only a derived id can collide: its tail is bound to this account, so the row
    // holding it is this account's own, almost always the first delivery of a
    // create being retried. A 409, never the 500 an unmapped E11000 becomes.
    if (isDuplicateIdError(err)) throw httpErrors.conflict(ROW_ID_TAKEN_MESSAGE);
    throw err;
  }

  // Checked again now that the row exists. A rotation that raised its fence
  // after the checks above, and counted the account's rows before this insert,
  // would commit without it and leave it sealed under the key it retires; the
  // fence or the moved generation is visible here, and the row is withdrawn
  // before the refusal is answered (`assertVaultWritable`, `confirmCreatedRow`).
  if (!(await confirmCreatedRow(res, 'item', userId, item, body.vaultKeyVersion))) return;

  const createCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_create',
    { itemId: String(item._id), itemType: item.itemType },
    createCtx.ip,
    createCtx.userAgent,
  );

  logger.info('Vault item created', { userId, itemId: String(item._id) });

  res.status(201).json({
    success: true,
    data: item.toJSON(),
  });
});

export const updateItem = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { id } = req.params as { id: string };
  const body = req.body as UpdateVaultItemInput;

  // Ciphertext-creating write (see assertVaultNotRotating): an update issued
  // during a rotation would overwrite a just-rotated row with old-key ciphertext.
  await assertVaultNotRotating(userId);

  // The same write is just as destructive AFTER the rotation commits, and the
  // fence cannot see that — see `createItem`. The guard belongs to the ENDPOINT
  // and not to the shape of the body: a metadata-only update (the client's
  // `updateItemMeta`) is refused too, because deciding it from which fields the
  // caller happened to send would put the control behind a predicate the caller
  // chooses. That costs a rotated account nothing, since every caller already
  // holds the generation it was issued.
  if ((await resolveVaultKeyVersion(res, userId, body.vaultKeyVersion)) === null) return;

  await assertFolderOwned(body.folderId, userId);

  const sanitizedUpdate = pickAllowedFields(body, ALLOWED_UPDATE_FIELDS);

  // `folderId: null` becomes an `$unset` rather than a stored null — see
  // `buildFolderAwareUpdate`, which `documentController.updateDocument` shares so
  // the two cannot come to disagree about what an unfiled row looks like.
  const updateOp = buildFolderAwareUpdate(sanitizedUpdate);

  // Through the quota (F-24): a growing update is reserved and refused past the
  // quota, the write is pinned on the row it measured, and the change is settled.
  // The vault key is checked again after EVERY measure (`beforeWrite`): a rotation
  // that rewrote this row before the measure is visible to that check, and one
  // that rewrites it after misses the pin, so old-key ciphertext never lands on a
  // rotated row. A stale generation found there is answered with its number.
  const written = await orStaleVaultKey(res, () =>
    updateCountedRow({
      kind: 'item',
      userId,
      id,
      update: updateOp,
      beforeWrite: () => assertVaultWritable(userId, body.vaultKeyVersion),
    }),
  );
  if (written === null) return;
  const updated = written.value;

  if (!updated) {
    throw httpErrors.notFound('Vault item not found');
  }
  // The response's shape is what it always was: the row without its owner and its
  // restore provenance, and without a name hash a row an earlier release wrote may
  // still carry (F-12).
  const {
    userId: _owner,
    sourceRefId: _sourceRefId,
    searchHash: _searchHash,
    ...item
  } = updated as Record<string, unknown> & { _id: unknown; itemType: string };

  const updateCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_update',
    {
      // The stored id, not the route's spelling: `validateObjectId` accepts either
      // case, and the audit service coalesces a run of edits by this value.
      itemId: String(item._id),
      itemType: item.itemType,
      contentChanged: ITEM_CONTENT_FIELDS.some((field) => Object.hasOwn(sanitizedUpdate, field)),
    },
    updateCtx.ip,
    updateCtx.userAgent,
  );

  logger.info('Vault item updated', { userId, itemId: id });

  res.status(200).json({
    success: true,
    data: item,
  });
});

export const deleteItem = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { id } = req.params as { id: string };

  const item = await VaultItem.findOneAndUpdate(
    { _id: id, userId },
    { $set: { deletedAt: new Date() } },
    { returnDocument: 'after' },
  ).lean();

  if (!item) {
    throw httpErrors.notFound('Vault item not found');
  }

  const deleteCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_delete',
    { itemId: id, itemType: item.itemType },
    deleteCtx.ip,
    deleteCtx.userAgent,
  );

  logger.info('Vault item soft-deleted', { userId, itemId: id });

  res.status(200).json({
    success: true,
    message: 'Item moved to trash',
  });
});

export const permanentDelete = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { id } = req.params as { id: string };

  // Touch first (F-24): the zero reservation installs a missing counter and marks
  // the account busy BEFORE the row goes, so the removal is counted exactly once.
  const reservation = await reserveVaultWrite(userId, { bytes: 0 });
  const gone = mongoose.isObjectIdOrHexString(id)
    ? await deleteCountedRow('item', {
        _id: new mongoose.Types.ObjectId(id),
        userId: new mongoose.Types.ObjectId(userId),
        deletedAt: { $ne: null },
      })
    : null;

  if (!gone) {
    throw httpErrors.notFound('Vault item not found in trash');
  }
  // A hard delete: the row leaves the item cap's count too (F-15).
  await settleVaultWrite(reservation, -gone.counted, { items: -1 });
  const item = gone.row as { itemType?: string };

  const permanentDeleteCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_delete',
    { itemId: id, itemType: item.itemType, permanent: true },
    permanentDeleteCtx.ip,
    permanentDeleteCtx.userAgent,
  );

  logger.info('Vault item permanently deleted', { userId, itemId: id });

  res.status(200).json({
    success: true,
    message: 'Item permanently deleted',
  });
});

export const restoreItem = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { id } = req.params as { id: string };

  const item = await VaultItem.findOneAndUpdate(
    { _id: id, userId, deletedAt: { $exists: true, $ne: null } },
    { $unset: { deletedAt: 1 } },
    { returnDocument: 'after' },
  )
    .select('-userId -sourceRefId -searchHash')
    .lean();

  if (!item) {
    throw httpErrors.notFound('Vault item not found or not in trash');
  }

  const restoreCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_restore',
    { itemId: id, itemType: item.itemType },
    restoreCtx.ip,
    restoreCtx.userAgent,
  );

  logger.info('Vault item restored', { userId, itemId: id });

  res.status(200).json({
    success: true,
    data: item,
    message: 'Item restored from trash',
  });
});

export const bulkDelete = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { ids } = req.body as BulkDeleteInput;

  const result = await VaultItem.updateMany(
    { _id: { $in: ids }, userId },
    { $set: { deletedAt: new Date() } },
  );

  const bulkDeleteCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_delete',
    { action: 'bulk_delete', count: result.modifiedCount, requestedCount: ids.length },
    bulkDeleteCtx.ip,
    bulkDeleteCtx.userAgent,
  );

  logger.info('Vault items bulk soft-deleted', {
    userId,
    requestedCount: ids.length,
    modifiedCount: result.modifiedCount,
  });

  res.status(200).json({
    success: true,
    data: {
      modifiedCount: result.modifiedCount,
    },
    message: `${String(result.modifiedCount)} items moved to trash`,
  });
});

export const bulkMove = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { ids, folderId } = req.body as BulkMoveInput;

  // Validate target folder belongs to the authenticated user (IDOR prevention)
  if (folderId !== null) {
    const folderExists = await Folder.exists({ _id: folderId, userId });
    if (!folderExists) {
      throw httpErrors.notFound('Target folder not found');
    }
  }

  const update = folderId !== null ? { $set: { folderId } } : { $unset: { folderId: 1 } };

  const result = await VaultItem.updateMany({ _id: { $in: ids }, userId }, update);

  const bulkMoveCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_update',
    { action: 'bulk_move', count: result.modifiedCount, requestedCount: ids.length, folderId },
    bulkMoveCtx.ip,
    bulkMoveCtx.userAgent,
  );

  logger.info('Vault items bulk moved', {
    userId,
    folderId,
    requestedCount: ids.length,
    modifiedCount: result.modifiedCount,
  });

  res.status(200).json({
    success: true,
    data: {
      modifiedCount: result.modifiedCount,
    },
    message: `${String(result.modifiedCount)} items moved`,
  });
});

export const listTrash = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const query = req.query as unknown as ListTrashInput;

  const { page, limit, sortBy, sortOrder } = query;

  const filter = {
    userId,
    deletedAt: { $exists: true, $ne: null },
  };

  const sortDirection = sortOrder === 'asc' ? 1 : -1;
  const safeSortBy = resolveSortField(ALLOWED_TRASH_SORT_FIELDS, sortBy, 'deletedAt');

  // The same `_id` tiebreak `listItems` carries, and the tie is the NORMAL case
  // here rather than an unlucky one: a bulk delete stamps one `deletedAt` across
  // every row it touches. See the note above for what this does and does not buy.
  await sendItemPage(res, filter, { [safeSortBy]: sortDirection, _id: sortDirection }, page, limit);
});

export const emptyTrash = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);

  // Bound deletion to items trashed before the operation started so that
  // concurrent soft-deletes arriving mid-request are not swept up.
  const startTime = new Date();
  // Row by row through the quota (F-24): each row's bytes are subtracted by the one
  // call that removed it, so a concurrent permanent delete or a second empty-trash
  // can never have the same row subtracted twice. Touch first, settle what went
  // (in a `finally`: a failure part-way still settles the rows it removed).
  const reservation = await reserveVaultWrite(userId, { bytes: 0 });
  const purged = { deleted: 0, bytes: 0 };
  try {
    await deleteCountedItems(
      userId,
      { deletedAt: { $exists: true, $ne: null, $lte: startTime } },
      purged,
    );
  } finally {
    await settleVaultWrite(reservation, -purged.bytes, { items: -purged.deleted });
  }
  const totalDeleted = purged.deleted;

  const emptyTrashCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'item_delete',
    { action: 'empty_trash', count: totalDeleted },
    emptyTrashCtx.ip,
    emptyTrashCtx.userAgent,
  );

  logger.info('Trash emptied', { userId, deletedCount: totalDeleted });

  res.status(200).json({
    success: true,
    data: {
      deletedCount: totalDeleted,
    },
    message: `${String(totalDeleted)} items permanently deleted`,
  });
});

export const bulkReEncrypt = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const {
    authHash,
    idempotencyKey,
    items,
    folders,
    documents,
    newEncryptedVaultKey,
    newVaultKeyIv,
    newVaultKeyTag,
    discardPendingVaultKey,
    reseal,
    vaultFieldFormat,
    vaultKeyVersion,
  } = req.body as BulkReEncryptInput;

  /**
   * A RE-SEAL: every row rewritten under the SAME vault key, to move it to the
   * current field format. The whole machinery below runs for it — the password
   * check, the lock, the idempotency, the outstanding-rotation guard, the fence and
   * the completeness check — and exactly four things do not, because the key does
   * not change: no key is stored, no generation moves, no pending wrapper is
   * written, and a partial failure is not rolled back (every row is readable under
   * the unchanged key either way, so undoing the ones already rewritten would only
   * undo their binding). Each is marked `reseal` where it happens.
   */
  const resealing = reseal === true;

  // The old-client gate, before any work at all: it reads nothing but the payload.
  // A field sealed to its row (format v2) can only come back UNCHANGED from a
  // client that could not open it, and a rotation then leaves it under the key the
  // commit retires. See `carriesBoundField`. A client that states it understands
  // the format is trusted to have opened what it could and to have reported the
  // rest; one that does not state it and carries no bound field loses nothing.
  if (vaultFieldFormat !== 2 && carriesBoundField(items, folders)) {
    // Under 200 characters with the remedy first, for the reason the outstanding-
    // rotation refusal below gives.
    throw httpErrors.conflict(
      'Reload the app, then try again: this vault holds entries in a newer format than this ' +
        'page understands, and rotating from it would lose them.',
    );
  }

  // Verify the user's password before allowing vault key rotation
  // Every read of the account in this handler is from the PRIMARY: the hash here
  // becomes the commit's credential filter, and a lagging secondary would answer
  // the idempotency, wrapper, outstanding-rotation and rollback questions below
  // with a state a committed write has already moved past.
  const user = await User.findById(userId).read('primary').select('+authHash');
  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  const isMatch = await bcrypt.compare(authHash, user.authHash);
  if (!isMatch) {
    const failCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'password_verification_failed',
      { endpoint: 'bulk_reencrypt' },
      failCtx.ip,
      failCtx.userAgent,
    );
    throw httpErrors.unauthorized(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
  }

  /**
   * The answer a retry of an already-completed rotation gets.
   *
   * Written once because it is sent from two places — the cheap pre-lock check
   * and the authoritative one under the lock — and a client that retried cannot
   * be allowed to tell which of them answered it.
   */
  const sendAlreadyRotated = (): void => {
    logger.info('Duplicate vault key rotation request detected, returning success', {
      userId,
      idempotencyKey,
    });
    res.status(200).json({
      success: true,
      message: resealing
        ? 'Vault entries re-sealed successfully'
        : 'Vault key rotated successfully',
      data: { updatedCount: items.length + folders.length + documents.length },
    });
  };

  // The cheap pre-lock check: a retry that arrives after the original finished is
  // answered without taking a lock at all. It is a FAST PATH and not the
  // guarantee — `user` was read above, before the lock existed, so a retry that
  // read it while the original was still running gets a stale answer here. The
  // authoritative check is the re-read below, under the lock.
  if (idempotencyKey && user.lastRotationKey === idempotencyKey) {
    sendAlreadyRotated();
    return;
  }

  // Acquire the per-user vault-key exclusion lock. It prevents concurrent
  // rotations, it is what login crash-recovery probes (via
  // `isVaultRotationLockHeld`) to tell a live rotation from a crashed one, and it
  // is what every other write whose vault-key check cannot be folded into its own
  // filter holds across its check-to-commit span.
  //
  // Through the shared helper rather than an `acquireJobLock` spelled here, so
  // the TTL and the refusal cannot differ between this holder and the five
  // others. A per-site TTL is how one holder ends up holding the lock for longer
  // than another believes it can be held, which lets a rotation in mid-span and
  // breaks the exclusion silently; a per-site message is how a loser gets told
  // which holder won, which it cannot know.
  const lockId = await acquireVaultRotationLock(userId);

  // The idempotency check, again and authoritatively, now that the lock is held.
  //
  // `acquireJobLock` is an atomic conditional upsert, so two live holders are
  // impossible and a genuine double rotation is not what this closes. What it
  // closes is the SEQUENTIAL one: a retry whose `User.findById` above landed
  // while the original was still inside the lock reads a `lastRotationKey` the
  // original has not written yet, spends a bcrypt compare — hundreds of
  // milliseconds at the shipped cost — and reaches this lock AFTER the original
  // released it. The pre-lock check saw a stale value; this one cannot, because
  // `lastRotationKey` is only ever written under this lock, so a read taken under
  // it is authoritative and needs no compare-and-set.
  //
  // What a second rotation costs, in order: `vaultKeyVersion` is `$inc`'d again,
  // and that number is what a document upload's completion checks the client's
  // wrapped key against, so a spurious bump refuses an upload holding a key that
  // is genuinely current; and a second `vault_key_rotation` audit row is written
  // for a rotation the user asked for once.
  let alreadyRotated = false;
  try {
    if (idempotencyKey !== undefined) {
      const committed = await User.findById(userId)
        .read('primary')
        .select('lastRotationKey')
        .lean();
      alreadyRotated = committed?.lastRotationKey === idempotencyKey;
    }
  } catch (readError) {
    // The lock is ours and nothing else will free it before its TTL, so a failure
    // to answer this question must not leave it held for five minutes.
    await releaseVaultRotationLock(userId, lockId);
    throw readError;
  }
  if (alreadyRotated) {
    // Released BEFORE the response, exactly as the `finally` below does it: a
    // client that fires its next request the moment this one lands must not race
    // the release round trip and be told a finished rotation is still running.
    await releaseVaultRotationLock(userId, lockId);
    sendAlreadyRotated();
    return;
  }

  // ── Every rotation proves which key it rotates FROM ─────────────────────
  //
  // The GENERATION (the one optimistic-concurrency token every vault-key write
  // carries) is checked for EVERY request, under the lock and before the fence and
  // the quota touch. A rotation from a superseded key is the most destructive write
  // there is: it re-encrypts what that key opens, passes through unopened every row
  // it cannot, and then retires the account's key, so every row it passed through
  // is sealed under a key nothing stores any more. The client's own valve (abort
  // when NO row opens) does not cover it: a page holding K0 that finishes an
  // interrupted rotation (live K1, pending K2) opens the K2 rows with its second
  // candidate, does not abort, and passes every K1 row through. So this fails
  // CLOSED exactly as `assertVaultKeyVersion` does everywhere else: a rotation that
  // names no generation is refused once the account has rotated (an older page must
  // update first), and commits on an account that never has. A retransmission of a
  // rotation that already committed carries the number its own commit moved past;
  // it was answered by the idempotency read above, which is why this runs after it.
  //
  // A re-seal adds a second reading, the same-key proof. It stores no key, so
  // nothing in it would notice that the key it sealed under is no longer the
  // account's. The WRAPPER catches a key replaced without the generation moving,
  // which `resetPassword` does; it also refuses a re-seal from a tab that has not
  // seen a master-password change (which re-wraps the same key), and that costs the
  // tab a reload. The generation catches a rotation that committed after the client
  // enumerated: without it, every row would be rewritten under a retired key behind
  // a 200, and the completeness check would pass.
  //
  // Refused the way the idempotency read above is: the lock released first, then
  // the answer, so no response is written inside the span. The stale generation is
  // rendered with its number, which a thrown 409 cannot carry.
  {
    let refusal: Error | undefined;
    try {
      // Read for every request (one small projection) so the re-seal's proof keeps
      // its place; only a re-seal compares it.
      const stored = await User.findById(userId)
        .read('primary')
        .select('encryptedVaultKey vaultKeyIv vaultKeyTag')
        .lean();
      if (
        resealing &&
        (stored?.encryptedVaultKey !== newEncryptedVaultKey ||
          stored.vaultKeyIv !== newVaultKeyIv ||
          stored.vaultKeyTag !== newVaultKeyTag)
      ) {
        throw httpErrors.conflict(RESEAL_KEY_MOVED_MESSAGE);
      }
      await assertVaultKeyVersion(userId, vaultKeyVersion);
    } catch (error) {
      refusal = error instanceof Error ? error : new Error(String(error));
    }
    if (refusal !== undefined) {
      await releaseVaultRotationLock(userId, lockId);
      if (refusal instanceof StaleVaultKeyError) {
        sendStaleVaultKey(res, refusal);
        return;
      }
      throw refusal;
    }
  }

  /**
   * The filter BOTH branches put on the write that replaces the vault key, so a
   * master-password change committed since this request read the account cannot
   * be clobbered by it.
   *
   * `changePassword` re-wraps the vault key under a MEK derived from the NEW
   * password and stores that as the account's only copy. This handler stores the
   * NEW vault key wrapped under the MEK the rotating session holds — which is the
   * OLD one if the password changed since. Unconditional, the later of the two
   * writes wins and the account is left with a password that works and a wrapper
   * nothing can open: total, unrecoverable loss.
   *
   * The lock does not close it on its own, which is why this filter exists as
   * well. `user` was read BEFORE the lock was taken — it had to be, the bcrypt
   * compare above depends on it — so a password change that commits and releases
   * inside that gap is invisible here, and Passport does not catch it either: it
   * re-checks `iat` against `passwordChangedAt` per REQUEST, and this request is
   * already past it.
   *
   * `authHash` and not `passwordChangedAt`, and the difference matters: `authHash`
   * is `required` on the model, so every row has one and no legacy widening of the
   * kind `vaultKeyVersionFilter` needs applies here, while bcrypt salts every hash
   * afresh so a change always moves it — even a change back to the same password.
   */
  const unchangedCredentialFilter = { _id: userId, authHash: user.authHash };

  /**
   * What a rotation, or a re-seal, that lost that race is told. At most 200
   * characters, the remedy included: the client cuts a longer one there.
   */
  const credentialMovedMessage =
    'Vault key rotation failed: the master password for this account was changed while the ' +
    'request was running. The vault key was not changed. Sign in again and retry.';

  // Track errors from the non-transactional fallback path so that
  // partial failures can be reported in the response.
  const rotationItemErrors: { id: string; error: string }[] = [];
  const rotationFolderErrors: { id: string; error: string }[] = [];
  const rotationDocumentErrors: { id: string; error: string }[] = [];

  /**
   * The sequential path's abort message, written once because it is raised from
   * two places — the pre-write missing-id check and the post-loop failure check —
   * and a per-leg count that drifted between them would misreport which leg
   * failed.
   */
  const rotationFailureMessage = (): string =>
    `Vault key rotation failed: ${String(rotationItemErrors.length)} item(s), ` +
    `${String(rotationFolderErrors.length)} folder(s) and ` +
    `${String(rotationDocumentErrors.length)} document(s) could not be updated. ` +
    `The vault key was not changed. Please retry.`;

  // The byte quota's touch (F-24): installs a missing counter and marks the account
  // busy for the recount BEFORE any row is rewritten. A rotation is never refused
  // for size (its growth is bounded by one request body, which the completeness
  // check makes cover every row); its exact change is counted below.
  let quotaDelta = 0;
  try {
    await reserveVaultWrite(userId, { bytes: 0 });

    // ── The outstanding-rotation guard ───────────────────────────────
    //
    // While `pendingEncryptedVaultKey` is set, a crash has left rows sealed under
    // the key it wraps and nothing else anywhere stores that key. A rotation to
    // ANY OTHER key would therefore replace the vault key while leaving those rows
    // behind for ever — and behind a 200, because the server cannot tell which
    // rows the client could not read and the client reports them as "already
    // unreadable". So the only rotation accepted here is one that ADOPTS that
    // wrapper (finishing what the crash interrupted), unless the request says in
    // so many words that it is abandoning it.
    //
    // Read under the rotation lock, not from the `user` document loaded before it:
    // that read predates the lock and a rotation committing in between would make
    // this refuse a request that is now correct.
    //
    // Placed after the authoritative idempotency check so a retransmission of a
    // rotation that already committed is still answered as a success rather than
    // refused for a wrapper its own commit removed.
    const outstanding = await User.findById(userId)
      .read('primary')
      .select('pendingEncryptedVaultKey')
      .lean();
    const pendingWrapper = outstanding?.pendingEncryptedVaultKey;
    if (
      pendingWrapper !== undefined &&
      pendingWrapper !== newEncryptedVaultKey &&
      discardPendingVaultKey !== true
    ) {
      logger.warn('Vault key rotation refused: an interrupted rotation is still outstanding', {
        userId,
        reseal: resealing,
      });
      if (resealing) {
        // Its own sentence: the rotation one below tells the user to resend with
        // `discardPendingVaultKey`, which a re-seal refuses outright.
        throw httpErrors.conflict(
          'Finish the interrupted vault key rotation first: a re-seal keeps the current key, so ' +
            'it cannot carry the entries that rotation already re-encrypted.',
        );
      }
      // Under 200 characters, and that is a requirement rather than a style
      // preference: the client renders a 4xx through `getApiErrorMessage`, which
      // SLICES at `MAX_ERROR_MESSAGE_LENGTH` (200). The first draft of this
      // sentence ran to 397 and put the remedy at the end, so every word telling
      // the user what to do was cut — mid-word, in the middle of an explanation
      // of why they were stuck. The remedy leads; the reason follows it and is
      // the only part a cap could ever take.
      throw httpErrors.conflict(
        'An interrupted vault key rotation is still outstanding. Finish it, or resend with ' +
          '`discardPendingVaultKey` to abandon it: rotating to a different key would strand ' +
          'every entry it re-encrypted.',
      );
    }

    // Helper: build the $set for a vault item during rotation
    const buildItemSet = (item: (typeof items)[number]): Record<string, unknown> => ({
      encryptedName: item.encryptedName,
      nameIv: item.nameIv,
      nameTag: item.nameTag,
      encryptedData: item.encryptedData,
      dataIv: item.dataIv,
      dataTag: item.dataTag,
      ...(item.passwordHistory !== undefined ? { passwordHistory: item.passwordHistory } : {}),
    });

    // Helper: build the $set for a document during rotation.
    //
    // Three fields, and deliberately only three. A rotation rewraps the DEK; it
    // never reads, rewrites or even names the stored object, which is the whole
    // reason the store uses envelope encryption. Framing (`streamSalt`,
    // `noncePrefix`, `chunkPlaintextBytes`), sizes and `objectKey` are unreachable
    // from here, so a rotation cannot mis-frame a document it cannot open.
    const buildDocumentSet = (doc: (typeof documents)[number]): Record<string, unknown> => ({
      encryptedDek: doc.encryptedDek,
      dekIv: doc.dekIv,
      dekTag: doc.dekTag,
    });

    /**
     * Refuses a rotation whose payload does not name every row the account holds.
     *
     * The set of rows a rotation rewrites is chosen by the CLIENT, from an
     * enumeration it performed before the request was sent. The write fence
     * (`rotationInProgress`) only goes up when the request ARRIVES, so it cannot
     * see a row created in between — and that row is then left sealed under a
     * vault key that no longer exists, silently, behind a 200. This is the check
     * that closes that window, and it must run AFTER the fence is raised or the
     * same race simply moves to the gap between the count and the fence.
     *
     * DISTINCT ids, not array length. `bulkReEncryptSchema` also rejects repeats
     * outright, but the guarantee here must not lean on it: a payload of
     * `[A, A, B]` against an account holding `{A, B, C}` satisfies the missing-id
     * abort (every id it names exists and is owned) and a length comparison alike,
     * and would replace the vault key while leaving C unreadable forever.
     *
     * Combined with the missing-id abort — which already guarantees every supplied
     * id exists and belongs to this user — equal cardinality is equal SETS, so
     * counting is enough and a `$nin` over ten thousand ids is not needed.
     *
     * The counts are UNFILTERED: no `deletedAt` predicate. A trashed row is sealed
     * under the same vault key as an active one and the client enumerates both, so
     * a count that excluded the trash would refuse every rotation on any account
     * that has ever deleted anything.
     */
    const assertRotationCoversEveryRow = async (
      session?: mongoose.ClientSession,
    ): Promise<void> => {
      // Awaited one at a time rather than through `Promise.all`: a ClientSession
      // may not have two operations in flight at once, and these are three
      // counted index scans.
      const options = session === undefined ? {} : { session };
      const itemCount = await VaultItem.countDocuments({ userId }, options);
      const folderCount = await Folder.countDocuments({ userId }, options);
      const documentCount = await Document.countDocuments({ userId }, options);

      const suppliedItems = new Set(items.map((i) => i.id)).size;
      const suppliedFolders = new Set(folders.map((f) => f.id)).size;
      const suppliedDocuments = new Set(documents.map((d) => d.id)).size;

      const shortfalls: string[] = [];
      if (suppliedItems !== itemCount) {
        shortfalls.push(`items: ${String(suppliedItems)} supplied, ${String(itemCount)} stored`);
      }
      if (suppliedFolders !== folderCount) {
        shortfalls.push(
          `folders: ${String(suppliedFolders)} supplied, ${String(folderCount)} stored`,
        );
      }
      const documentsShort = suppliedDocuments !== documentCount;
      if (documentsShort) {
        shortfalls.push(
          `documents: ${String(suppliedDocuments)} supplied, ${String(documentCount)} stored`,
        );
      }
      if (shortfalls.length === 0) {
        return;
      }

      logger.warn('Vault key rotation aborted: payload does not cover every row', {
        userId,
        shortfalls,
      });
      throw httpErrors.conflict(
        `Vault key rotation failed: the request does not cover every row this account holds ` +
          `(${shortfalls.join('; ')}). A row was created, imported or restored after the vault ` +
          `was enumerated` +
          (documentsShort
            ? ', or a document is awaiting permanent deletion and stays counted until the hourly ' +
              'cleanup finishes it, or this server has no object storage configured, in which ' +
              'case its documents cannot be enumerated or re-keyed until it has'
            : '') +
          `. The vault key was not changed. Please re-read the vault and retry.`,
      );
    };

    // Check if the topology supports transactions (replica set or sharded cluster)
    // before attempting one, rather than relying on error string matching. Routed
    // through the shared, injectable helper so the transaction branch below can be
    // exercised against a real replica set in tests.
    if (supportsTransactions(mongoose.connection)) {
      // Raise the rotation fence for the whole server-side processing window so
      // a second session still holding the OLD vault key cannot land ciphertext
      // that this rotation's (client-enumerated) set does not cover — see
      // `assertVaultNotRotating`. This MUST be a committed write made OUTSIDE
      // the transaction: a write performed inside it is invisible to other
      // sessions until commit, which is precisely the window being fenced.
      await User.updateOne({ _id: userId }, { $set: { rotationInProgress: true } });

      // `startSession` sits INSIDE the try that owns the clear: the fence is
      // already up by this point, so a throw from the session acquisition itself
      // would otherwise leave it raised without a crash to blame.
      let session: mongoose.ClientSession | undefined;
      try {
        const txnSession = await mongoose.startSession();
        session = txnSession;
        await txnSession.withTransaction(async () => {
          // The account's counted bytes as this transaction's snapshot sees them,
          // before its first write: the difference to the total after its last
          // one is exactly this rotation's own change (F-24). Snapshot read
          // concern (below) is what makes the two totals one snapshot apart.
          const quotaBefore = await storedVaultBytes(userId, { session: txnSession });

          // Update all vault items with new encrypted data. Each write bumps the
          // row's `__v`, so an update elsewhere that measured the row before this
          // commit misses its pin and re-measures, instead of counting this
          // rotation's change a second time.
          for (const item of items) {
            const result = await VaultItem.updateOne(
              { _id: new mongoose.Types.ObjectId(item.id), userId, ...itemReadPin(item) },
              { $set: buildItemSet(item), $inc: { __v: 1 } },
              { session: txnSession },
            );

            if (result.matchedCount === 0) {
              // A row that is still there missed only the read pin: it changed
              // after the page read it.
              throw (await VaultItem.exists({
                _id: new mongoose.Types.ObjectId(item.id),
                userId,
              }).session(txnSession))
                ? httpErrors.conflict(ROW_CHANGED_SINCE_READ_MESSAGE)
                : httpErrors.notFound(`Vault item ${item.id} not found`);
            }
          }

          // Update all folders with new encrypted names
          for (const folder of folders) {
            const folderResult = await Folder.updateOne(
              { _id: new mongoose.Types.ObjectId(folder.id), userId, ...folderReadPin(folder) },
              {
                $set: {
                  encryptedName: folder.encryptedName,
                  nameIv: folder.nameIv,
                  nameTag: folder.nameTag,
                },
                $inc: { __v: 1 },
              },
              { session: txnSession },
            );

            if (folderResult.matchedCount === 0) {
              throw (await Folder.exists({
                _id: new mongoose.Types.ObjectId(folder.id),
                userId,
              }).session(txnSession))
                ? httpErrors.conflict(ROW_CHANGED_SINCE_READ_MESSAGE)
                : httpErrors.notFound(`Folder ${folder.id} not found`);
            }
          }

          // Rewrap every document's DEK under the new vault key. A full peer of
          // the two loops above: same ownership predicate, same treatment of a
          // miss. No object in the bucket is read or written.
          for (const doc of documents) {
            const documentResult = await Document.updateOne(
              { _id: doc.id, userId },
              { $set: buildDocumentSet(doc) },
              { session: txnSession },
            );

            if (documentResult.matchedCount === 0) {
              throw httpErrors.notFound(`Document ${doc.id} not found`);
            }
          }

          // Every supplied id now exists and is owned; this is what proves the
          // payload covered EVERY row. Inside the transaction and after the
          // loops, so a shortfall aborts the whole rotation rather than leaving
          // rewritten ciphertext behind, and so a bogus id still surfaces as the
          // 404 the loops above raise rather than as a coverage complaint.
          await assertRotationCoversEveryRow(txnSession);

          // The counter moves in this transaction, with the rows: committed or
          // aborted together. Guarded on an installed counter (the touch above
          // installed it), so a missing one is never installed as the delta.
          const rotationDelta =
            (await storedVaultBytes(userId, { session: txnSession })) - quotaBefore;
          // A counter that is not there (nothing removes one once the touch above
          // installed it) is not a failure: the next install measures the true
          // total, this rotation's rows included.
          await addVaultBytes(userId, rotationDelta, txnSession);

          if (resealing) {
            // No key, no generation, no markers: the key did not change. What is
            // still checked is that it did not change UNDER this transaction, and
            // it is checked with a conditional WRITE rather than a read. A read
            // inside the transaction sees its snapshot, so a key replaced by a
            // writer that holds no rotation lock (`resetPassword`) after that
            // snapshot would go unseen; a write to the same document is a write
            // conflict instead, which retries the transaction on fresh state,
            // where this filter misses. The idempotency key a re-seal must carry
            // (the schema requires it) is what makes this a real change to the
            // document every time. A miss aborts, and every rewritten row with it.
            const resealCommit = await User.updateOne(
              {
                _id: userId,
                encryptedVaultKey: newEncryptedVaultKey,
                vaultKeyVersion: vaultKeyVersionFilter(vaultKeyVersion ?? 0),
              },
              { $set: { lastRotationKey: idempotencyKey } },
              { session: txnSession },
            );
            if (resealCommit.matchedCount === 0) {
              throw httpErrors.conflict(RESEAL_KEY_MOVED_MESSAGE);
            }
            return;
          }

          // Update the encrypted vault key and idempotency key on the user
          const userUpdate: Record<string, unknown> = {
            encryptedVaultKey: newEncryptedVaultKey,
            vaultKeyIv: newVaultKeyIv,
            vaultKeyTag: newVaultKeyTag,
          };
          if (idempotencyKey) {
            userUpdate.lastRotationKey = idempotencyKey;
            userUpdate.lastRotationAt = new Date();
          }
          // `$inc` in the SAME update document that stores the key, never a value
          // computed from the `user` read above: that read happens before the
          // rotation lock is taken, so a computed `$set` would be racy. The
          // counter is what an in-flight document upload's completion checks
          // itself against, so it must move exactly when the key it names does.
          //
          // The crash-recovery markers are dropped HERE, in the commit, rather
          // than in the `finally` below — a commit is the only event that makes
          // them redundant, and the `finally` also runs on every abort. The
          // guard above has already established that a rotation reaching this
          // point either adopts the pending wrapper or was told to discard it.
          //
          // Conditioned on the credential this request authenticated against —
          // see `unchangedCredentialFilter`. A miss throws, which aborts the
          // whole transaction, so nothing this rotation wrote survives it.
          const keyWrite = await User.updateOne(
            unchangedCredentialFilter,
            {
              $set: userUpdate,
              $inc: { vaultKeyVersion: 1 },
              $unset: SUPERSEDED_BY_ROTATION,
            },
            { session: txnSession },
          );
          if (keyWrite.matchedCount === 0) {
            logger.warn('Vault key rotation aborted: the master password changed mid-rotation', {
              userId,
            });
            throw httpErrors.conflict(credentialMovedMessage);
          }
        }, ROTATION_TRANSACTION_OPTIONS);
      } finally {
        // Lower the fence on BOTH outcomes — a committed rotation and an aborted
        // one (e.g. a missing item id). `withTransaction` has already committed
        // or rolled back by the time we get here, so this write is safe outside
        // the session. Clearing before `endSession` guarantees it runs even if
        // ending the session throws; a failure to clear is logged rather than
        // masking the original error, and login crash-recovery is the backstop.
        try {
          await lowerRotationFence(userId);
        } catch (clearErr) {
          logger.error('Failed to lower the rotation fence after a transactional rotation', {
            userId,
            error: clearErr instanceof Error ? clearErr.message : String(clearErr),
          });
        }
        if (session) {
          await session.endSession();
        }
      }
    } else {
      logger.warn('Transactions not available, falling back to sequential vault key rotation', {
        userId,
      });

      // Snapshot every targeted item and folder BEFORE applying any updates so
      // that a partial failure can be rolled back to the original ciphertext.
      // Without this, a successful first update + a failed second update would
      // leave the database in a state where some items carry NEW ciphertext (only
      // decryptable with the new vault key) while the user's vault key is rolled
      // back to the OLD value — i.e. the user can no longer decrypt those items.
      const itemIds = items.map((i) => i.id);
      const folderIds = folders.map((f) => f.id);
      const documentIds = documents.map((d) => d.id);
      // Whole rows, from the primary: the rollback restores their ciphertext, and
      // the byte quota measures each against exactly this image (F-24).
      const itemSnapshots = await VaultItem.find({ _id: { $in: itemIds }, userId })
        .read('primary')
        .lean();
      const folderSnapshots = await Folder.find({ _id: { $in: folderIds }, userId })
        .read('primary')
        .lean();
      // Documents are snapshotted for the same reason, and the reason is sharper
      // here: a document whose DEK is rewrapped under a vault key that is then
      // rolled back is a FILE nobody can open again, and unlike an item there is
      // no second copy of its plaintext anywhere. Only the three wrap fields are
      // read, because only those three are ever written.
      const documentSnapshots = await Document.find({ _id: { $in: documentIds }, userId })
        .read('primary')
        .select('_id encryptedDek dekIv dekTag')
        .lean();

      // If any requested id is missing from the snapshot, abort BEFORE writing.
      // This catches `Vault item not found` errors up-front so we never partially
      // write before discovering the mismatch.
      const itemSnapshotIds = new Set(itemSnapshots.map((s) => String(s._id)));
      const folderSnapshotIds = new Set(folderSnapshots.map((s) => String(s._id)));
      const documentSnapshotIds = new Set(documentSnapshots.map((s) => String(s._id)));
      const missingItems = itemIds.filter((id) => !itemSnapshotIds.has(id));
      const missingFolders = folderIds.filter((id) => !folderSnapshotIds.has(id));
      const missingDocuments = documentIds.filter((id) => !documentSnapshotIds.has(id));
      if (missingItems.length > 0 || missingFolders.length > 0 || missingDocuments.length > 0) {
        for (const id of missingItems)
          rotationItemErrors.push({ id, error: 'Vault item not found' });
        for (const id of missingFolders)
          rotationFolderErrors.push({ id, error: 'Folder not found' });
        for (const id of missingDocuments)
          rotationDocumentErrors.push({ id, error: 'Document not found' });
        logger.warn('Vault key rotation aborted: requested ids missing before write', {
          userId,
          missingItems: missingItems.length,
          missingFolders: missingFolders.length,
          missingDocuments: missingDocuments.length,
        });
        throw httpErrors.conflict(rotationFailureMessage());
      }

      const itemSnapshotById = new Map(itemSnapshots.map((s) => [String(s._id), s]));
      const folderSnapshotById = new Map(folderSnapshots.map((s) => [String(s._id), s]));
      const documentSnapshotById = new Map(documentSnapshots.map((s) => [String(s._id), s]));

      // The read pins (`itemReadPin`), checked against the snapshot BEFORE the
      // fence goes up: a row an edit rewrote after the page enumerated it refuses
      // the rotation here, before anything is written. An edit landing between
      // this snapshot and a row's write misses that write's pin instead
      // (`writePinnedRow`), which aborts and rolls back as any failed write does.
      if (
        items.some((item) => !matchesReadPin(itemSnapshotById.get(item.id), itemReadPin(item))) ||
        folders.some(
          (folder) => !matchesReadPin(folderSnapshotById.get(folder.id), folderReadPin(folder)),
        )
      ) {
        logger.warn('Vault key rotation refused: a row changed after the page read it', { userId });
        throw httpErrors.conflict(ROW_CHANGED_SINCE_READ_MESSAGE);
      }

      // Track items and folders successfully written with NEW ciphertext so we
      // can roll them back to the snapshot if a later write fails.
      const writtenItemIds: string[] = [];
      const writtenFolderIds: string[] = [];
      const writtenDocumentIds: string[] = [];
      /** Whether the abort is a row's read pin missing, which has its own refusal. */
      let changedSinceRead = false;
      /**
       * The IVs this rotation wrote into each row (`item:<id>` / `folder:<id>`).
       * Every IV is fresh, so a row that still carries them still holds exactly
       * this rotation's ciphertext: the rollback restores such a row and leaves
       * one a writer that raced the fence has rewritten since.
       */
      const rotationIvs = new Map<string, Record<string, string>>();

      // Set rotation state marker before starting sequential updates so that a
      // crash mid-way can be detected on the next login. Store the pending new
      // vault key data so the rotation can be identified as incomplete.
      //
      // A re-seal raises the fence and writes NO pending wrapper. The wrapper
      // exists so that rows re-sealed under a NEW key survive a crash; a re-seal
      // has no new key, so a crash leaves every row, rewritten or not, under the
      // key the account still stores. Writing one anyway would offer "finish the
      // interrupted rotation" for a rotation that never happened, and refuse every
      // later rotation until somebody did.
      //
      // Conditioned on the credential like the commit below, and for the pending
      // wrapper's sake: this request proved its password before it took the lock, so a
      // password change may have committed in between, and a reset (which takes no
      // lock) at any moment until now. The wrapper is sealed under the MEK of the
      // password that was proved. Stored over a newer one it could never be opened,
      // and no abort removes it, so every later rotation and backup would be refused
      // until the owner discarded it. A miss stops here, with no row rewritten.
      const marked = await User.updateOne(unchangedCredentialFilter, {
        $set: resealing
          ? { rotationInProgress: true }
          : {
              rotationInProgress: true,
              pendingEncryptedVaultKey: newEncryptedVaultKey,
              pendingVaultKeyIv: newVaultKeyIv,
              pendingVaultKeyTag: newVaultKeyTag,
            },
      });
      if (marked.matchedCount === 0) {
        logger.warn('Vault key rotation refused: the master password changed before it began', {
          userId,
        });
        throw httpErrors.conflict(credentialMovedMessage);
      }

      // Helper to roll back successfully-written items and folders to their
      // pre-rotation ciphertext. Best-effort: rollback failures are logged but
      // do not throw, because the higher-level abort path needs to clear
      // rotation state regardless.
      //
      // Snapshot lookup uses Maps keyed by stringified _id so the rollback is
      // O(N) over the written-id list. The previous implementation used
      // `snapshots.find(...)` inside a loop, which degraded to O(N²) over the
      // (item, folder) cap of ~10k × 1k respectively — fine on success (rollback
      // never runs) but several seconds wall-time when an unlucky late failure
      // forced a large rollback.

      // ── The byte quota's view of each rewritten row (F-24) ──────────────
      //
      // Every row write below is pinned on the image it was measured from
      // (`__v` and `createdAt`) and bumps `__v`, so its change in counted bytes is
      // exact, and a rollback is pinned on the image the rotation wrote. The sum
      // is settled once, in the `finally` that releases the lock.
      const rotatedItemMeasures = new Map<string, RowMeasure>();
      const rotatedFolderMeasures = new Map<string, RowMeasure>();

      /** What restores a snapshot's ciphertext: absent fields are removed, so it is faithful. */
      const itemRollbackUpdate = (snap: (typeof itemSnapshots)[number]) => {
        const restoreSet: Record<string, unknown> = {
          encryptedName: snap.encryptedName,
          nameIv: snap.nameIv,
          nameTag: snap.nameTag,
          encryptedData: snap.encryptedData,
          dataIv: snap.dataIv,
          dataTag: snap.dataTag,
        };
        const restoreUnset: Record<string, ''> = {};
        if (snap.passwordHistory !== undefined) {
          restoreSet.passwordHistory = snap.passwordHistory;
        } else {
          restoreUnset.passwordHistory = '';
        }
        return Object.keys(restoreUnset).length > 0
          ? { $set: restoreSet, $unset: restoreUnset }
          : { $set: restoreSet };
      };

      /** A folder's three name fields, as both the rotation and its rollback write them. */
      const folderRotationUpdate = (row: {
        encryptedName: string;
        nameIv: string;
        nameTag: string;
      }) => ({
        $set: { encryptedName: row.encryptedName, nameIv: row.nameIv, nameTag: row.nameTag },
      });

      /**
       * The fields a rotation row is measured for: the ones its write sets AND the
       * ones its rollback would set or remove, so the image recorded after the
       * write can price the rollback too.
       */
      const measuredFields = (
        update: { $set: Record<string, unknown> },
        rollback: { $set: Record<string, unknown>; $unset?: Record<string, unknown> },
      ) => ({
        $set: { ...update.$set, ...rollback.$set },
        ...(rollback.$unset ? { $unset: rollback.$unset } : {}),
      });

      /**
       * One pinned row write of this rotation or of its rollback. A write whose
       * outcome is unknown (a dropped connection) may have applied: what it could
       * have added is kept in `quotaDelta`, an overcount the recount corrects
       * rather than an undercount, and the error goes on to the caller as before.
       */
      const pinnedRotationWrite = async (
        kind: 'item' | 'folder',
        filter: Record<string, unknown>,
        update: { $set: Record<string, unknown>; $unset?: Record<string, unknown> },
        measure: RowMeasure,
      ): Promise<{ matchedCount: number }> => {
        const change = { ...update, $inc: { __v: 1 } };
        try {
          return kind === 'item'
            ? await VaultItem.updateOne(filter, change)
            : await Folder.updateOne(filter, change);
        } catch (err: unknown) {
          if (!isDefiniteWriteFailure(err)) {
            quotaDelta += Math.max(0, deltaOfPinnedUpdate(kind, measure, update));
          }
          throw err;
        }
      };

      /**
       * One rotation write, pinned on `first`. A row another writer changed since
       * it was measured (a folder reorder, which no fence stops, bumps `__v`) is
       * measured again and retried, at most three times; a row that is gone, or
       * is ANOTHER incarnation of the id (a different `createdAt`: deleted and
       * created again), is `null`, the existing "not found" abort, because the
       * ciphertext this rotation carries belongs to the row that was enumerated.
       */
      const writePinnedRow = async (
        kind: 'item' | 'folder',
        id: string,
        update: { $set: Record<string, unknown> },
        first: RowMeasure,
        readPin: ReadPin,
      ): Promise<RowMeasure | 'changed' | null> => {
        let measure: RowMeasure | undefined = first;
        for (let attempt = 0; attempt < 3 && measure !== undefined; attempt += 1) {
          const filter = { _id: id, userId, ...versionPin(measure), ...readPin };
          const result = await pinnedRotationWrite(kind, filter, update, measure);
          if (result.matchedCount === 1) {
            quotaDelta += deltaOfPinnedUpdate(kind, measure, update);
            if (kind === 'item') {
              const snap = itemSnapshotById.get(id);
              if (snap) {
                rotatedItemMeasures.set(
                  id,
                  measureAfter(kind, measure, update, itemRollbackUpdate(snap)),
                );
              }
            } else {
              const snap = folderSnapshotById.get(id);
              if (snap) {
                rotatedFolderMeasures.set(
                  id,
                  measureAfter(kind, measure, update, folderRotationUpdate(snap)),
                );
              }
            }
            return measure;
          }
          const itemSnap = kind === 'item' ? itemSnapshotById.get(id) : undefined;
          const [again] = await measureStoredRows(
            kind,
            {
              _id: new mongoose.Types.ObjectId(id),
              userId: new mongoose.Types.ObjectId(userId),
              ...readPin,
            },
            itemSnap ? measuredFields(update, itemRollbackUpdate(itemSnap)) : update,
          );
          measure = sameIncarnation(again, first) ? again : undefined;
        }
        // Still there, but no longer carrying the IVs the page read: an edit
        // rewrote it between the snapshot and this write.
        if (Object.keys(readPin).length > 0) {
          const rowFilter = { _id: new mongoose.Types.ObjectId(id), userId };
          const present =
            kind === 'item' ? await VaultItem.exists(rowFilter) : await Folder.exists(rowFilter);
          if (present) return 'changed';
        }
        return null;
      };

      /**
       * One rollback write: `restoreOp` over a row this rotation wrote, pinned on
       * the image the rotation left (`rotated`) AND on the rotation's own IVs. A
       * row a writer no fence stops has changed since (a folder reorder bumps
       * `__v` and touches no ciphertext) is measured again and retried, at most
       * three times, so the reorder does not leave the folder's name sealed under
       * a key the account never adopted. A row that is gone, another incarnation,
       * or no longer carries this rotation's ciphertext (a writer that raced the
       * fence rewrote it) is left as it is: `false`.
       */
      const rollbackPinnedRow = async (
        kind: 'item' | 'folder',
        id: string,
        restoreOp: { $set: Record<string, unknown>; $unset?: Record<string, unknown> },
        rotated: RowMeasure,
      ): Promise<boolean> => {
        const ivs = rotationIvs.get(`${kind}:${id}`) ?? {};
        let measure: RowMeasure | undefined = rotated;
        for (let attempt = 0; attempt < 3 && measure !== undefined; attempt += 1) {
          const filter = { _id: id, userId, ...ivs, ...versionPin(measure) };
          const result = await pinnedRotationWrite(kind, filter, restoreOp, measure);
          if (result.matchedCount === 1) {
            quotaDelta += deltaOfPinnedUpdate(kind, measure, restoreOp);
            return true;
          }
          const [again] = await measureStoredRows(
            kind,
            {
              _id: new mongoose.Types.ObjectId(id),
              userId: new mongoose.Types.ObjectId(userId),
              ...ivs,
            },
            restoreOp,
          );
          measure = sameIncarnation(again, rotated) ? again : undefined;
        }
        return false;
      };

      /**
       * True when undoing the rewritten ciphertext would DESTROY the account
       * rather than save it.
       *
       * The final `User.updateOne` below is the one write in this branch whose
       * failure is ambiguous. A connection that drops after the server applied it
       * is indistinguishable, from this process, from one that dropped before —
       * and the two demand opposite responses. If it applied, every row already
       * carries ciphertext sealed under the new key, that key IS now the
       * account's key, and restoring the snapshots would leave every one of those
       * rows readable only with a key nothing anywhere holds. The rollback that
       * exists to prevent exactly that loss would be the thing that caused it, on
       * an account whose data was, at that instant, completely intact.
       *
       * `encryptedVaultKey` answers it definitively: nothing but that final write
       * puts the new wrapper there, and the wrapper is a fresh random key the
       * client minted for this attempt, so equality is proof rather than
       * coincidence.
       *
       * An unreadable answer is treated as "may have applied", which is the one
       * asymmetry worth stating. The two unknown outcomes are not equally bad:
       * skipping a rollback that was needed leaves rows under the pending wrapper
       * — which this same branch stored precisely so an interrupted rotation can
       * be finished, and which the client can still open — while performing one
       * that was not needed is irreversible and total. When the datastore will not
       * say, the non-destructive branch is the only defensible one.
       */
      const rollbackWouldDestroyACommittedRotation = async (): Promise<boolean> => {
        try {
          const committed = await User.findById(userId)
            .read('primary')
            .select('encryptedVaultKey')
            .lean();
          return committed?.encryptedVaultKey === newEncryptedVaultKey;
        } catch (readErr) {
          logger.error(
            'Could not determine whether the rotation committed; skipping the rollback rather ' +
              'than risk restoring ciphertext under a key that has already been replaced',
            {
              userId,
              error: readErr instanceof Error ? readErr.message : String(readErr),
            },
          );
          return true;
        }
      };

      const rollbackPartialWrites = async (): Promise<void> => {
        // Nothing written, or already rolled back (the lists are cleared below,
        // and the orderly abort reaches this twice): nothing to read or log.
        if (writtenItemIds.length + writtenFolderIds.length + writtenDocumentIds.length === 0) {
          return;
        }
        // Asked HERE rather than at either call site, so the rule covers both the
        // orderly abort above and the exception path below with one statement. On
        // the orderly abort the answer is always false — that path is reached
        // before the final write runs at all — so this costs it one indexed read
        // and changes nothing about it.
        if (await rollbackWouldDestroyACommittedRotation()) {
          logger.error(
            'Vault key rotation failed AFTER its final write landed — the rotation is committed, ' +
              'so the re-encrypted rows are left in place and NOT rolled back',
            {
              userId,
              itemsUpdated: writtenItemIds.length,
              foldersUpdated: writtenFolderIds.length,
              documentsUpdated: writtenDocumentIds.length,
            },
          );
          return;
        }

        let rolledBackItems = 0;
        let rolledBackFolders = 0;
        let rolledBackDocuments = 0;
        let rollbackFailures = 0;

        for (const id of writtenItemIds) {
          const snap = itemSnapshotById.get(id);
          const rotated = rotatedItemMeasures.get(id);
          if (!snap || !rotated) continue;
          try {
            // A row another writer rewrote since (it raced the fence) is left as
            // that writer left it, and that writer's own pinned write already
            // counted its change.
            if (!(await rollbackPinnedRow('item', id, itemRollbackUpdate(snap), rotated))) {
              logger.warn('Rotation rollback left a row another request changed meanwhile', {
                userId,
                itemId: id,
              });
              continue;
            }
            rolledBackItems++;
          } catch (rollbackErr) {
            rollbackFailures++;
            logger.error('Failed to roll back vault item during rotation rollback', {
              userId,
              itemId: id,
              error: rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr),
            });
          }
        }

        for (const id of writtenFolderIds) {
          const snap = folderSnapshotById.get(id);
          const rotated = rotatedFolderMeasures.get(id);
          if (!snap || !rotated) continue;
          try {
            if (!(await rollbackPinnedRow('folder', id, folderRotationUpdate(snap), rotated))) {
              logger.warn('Rotation rollback left a folder another request changed meanwhile', {
                userId,
                folderId: id,
              });
              continue;
            }
            rolledBackFolders++;
          } catch (rollbackErr) {
            rollbackFailures++;
            logger.error('Failed to roll back folder during rotation rollback', {
              userId,
              folderId: id,
              error: rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr),
            });
          }
        }

        for (const id of writtenDocumentIds) {
          const snap = documentSnapshotById.get(id);
          if (!snap) continue;
          try {
            // All three columns are required on the model, so unlike an item's
            // `passwordHistory` there is no absent-field case to `$unset`: the
            // snapshot always carries a full wrap to restore.
            await Document.updateOne(
              { _id: id, userId },
              {
                $set: {
                  encryptedDek: snap.encryptedDek,
                  dekIv: snap.dekIv,
                  dekTag: snap.dekTag,
                },
              },
            );
            rolledBackDocuments++;
          } catch (rollbackErr) {
            rollbackFailures++;
            logger.error('Failed to roll back document during rotation rollback', {
              userId,
              documentId: id,
              error: rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr),
            });
          }
        }

        logger.warn('Vault key rotation rolled back partially-written ciphertext', {
          userId,
          rolledBackItems,
          rolledBackFolders,
          rolledBackDocuments,
          rollbackFailures,
        });
        // Done once: the orderly abort throws into the catch below, which calls
        // this again, and a second pass would only miss every pin it just moved.
        writtenItemIds.length = 0;
        writtenFolderIds.length = 0;
        writtenDocumentIds.length = 0;
      };

      try {
        // Coverage, checked BEFORE the first write and AFTER the fence went up.
        // Before, because on this topology a shortfall discovered later would
        // have to be undone row by row; after, because a count taken before the
        // fence leaves the very window this closes. The missing-id abort above
        // has already established that every supplied id exists and is owned, so
        // matching cardinality here means the payload names every row.
        await assertRotationCoversEveryRow();

        // Strict abort-on-first-failure: every successful write is tracked so it
        // can be rolled back if a later write fails. This guarantees that on
        // failure, no item carries NEW ciphertext while the vault key is OLD.
        for (const item of items) {
          try {
            const update = { $set: buildItemSet(item) };
            const snap = itemSnapshotById.get(item.id);
            const written = snap
              ? await writePinnedRow(
                  'item',
                  item.id,
                  update,
                  measureImage('item', snap, measuredFields(update, itemRollbackUpdate(snap))),
                  itemReadPin(item),
                )
              : null;

            if (written === null) {
              rotationItemErrors.push({ id: item.id, error: 'Vault item not found' });
              break;
            }
            if (written === 'changed') {
              rotationItemErrors.push({ id: item.id, error: 'Changed after the vault was read' });
              changedSinceRead = true;
              break;
            }
            writtenItemIds.push(item.id);
            rotationIvs.set(`item:${item.id}`, { dataIv: item.dataIv, nameIv: item.nameIv });
          } catch (err) {
            const message = err instanceof Error ? err.message : 'Unknown error';
            rotationItemErrors.push({ id: item.id, error: message });
            logger.error('Failed to update vault item during rotation', {
              userId,
              itemId: item.id,
              error: message,
            });
            break;
          }
        }

        // Only proceed to folders if no item errors so we never compound failures.
        if (rotationItemErrors.length === 0) {
          for (const folder of folders) {
            try {
              const update = folderRotationUpdate(folder);
              const snap = folderSnapshotById.get(folder.id);
              const written = snap
                ? await writePinnedRow(
                    'folder',
                    folder.id,
                    update,
                    measureImage('folder', snap, update),
                    folderReadPin(folder),
                  )
                : null;

              if (written === null) {
                rotationFolderErrors.push({ id: folder.id, error: 'Folder not found' });
                break;
              }
              if (written === 'changed') {
                rotationFolderErrors.push({
                  id: folder.id,
                  error: 'Changed after the vault was read',
                });
                changedSinceRead = true;
                break;
              }
              writtenFolderIds.push(folder.id);
              rotationIvs.set(`folder:${folder.id}`, { nameIv: folder.nameIv });
            } catch (err) {
              const message = err instanceof Error ? err.message : 'Unknown error';
              rotationFolderErrors.push({ id: folder.id, error: message });
              logger.error('Failed to update folder during rotation', {
                userId,
                folderId: folder.id,
                error: message,
              });
              break;
            }
          }
        }

        // Documents last, and only if nothing failed before them, for the same
        // reason folders follow items: a failure here rolls back every leg, and
        // compounding failures across legs makes the rollback set ambiguous.
        if (rotationItemErrors.length === 0 && rotationFolderErrors.length === 0) {
          for (const doc of documents) {
            try {
              const documentResult = await Document.updateOne(
                { _id: doc.id, userId },
                { $set: buildDocumentSet(doc) },
              );

              if (documentResult.matchedCount === 0) {
                rotationDocumentErrors.push({ id: doc.id, error: 'Document not found' });
                break;
              }
              writtenDocumentIds.push(doc.id);
            } catch (err) {
              const message = err instanceof Error ? err.message : 'Unknown error';
              rotationDocumentErrors.push({ id: doc.id, error: message });
              logger.error('Failed to update document during rotation', {
                userId,
                documentId: doc.id,
                error: message,
              });
              break;
            }
          }
        }

        if (
          rotationItemErrors.length > 0 ||
          rotationFolderErrors.length > 0 ||
          rotationDocumentErrors.length > 0
        ) {
          logger.warn(
            'Vault key rotation aborted due to partial failures — rolling back partial writes',
            {
              userId,
              itemErrors: rotationItemErrors.length,
              folderErrors: rotationFolderErrors.length,
              documentErrors: rotationDocumentErrors.length,
              itemsUpdated: writtenItemIds.length,
              foldersUpdated: writtenFolderIds.length,
              documentsUpdated: writtenDocumentIds.length,
            },
          );

          // Roll back successfully-written ciphertext to its pre-rotation state
          // so the user's existing (unchanged) vault key can still decrypt
          // everything on next login. Not for a re-seal: its rewritten rows are
          // under that same key already.
          if (!resealing) await rollbackPartialWrites();

          // Clear rotation state so the user can retry. The vault key remains
          // as whatever was last successfully committed (i.e. unchanged).
          await lowerRotationFence(userId);

          throw httpErrors.conflict(
            changedSinceRead ? ROW_CHANGED_SINCE_READ_MESSAGE : rotationFailureMessage(),
          );
        }

        // Conditioned on the credential this request authenticated against — see
        // `unchangedCredentialFilter`. A miss means a master-password change
        // committed while this rotation ran, so the wrapper below is sealed under
        // a MEK the account no longer has. Throwing here reaches the catch under
        // it, which rolls every rewritten row back and lowers the fence; the
        // rollback is correct precisely because this write did NOT apply, and
        // `rollbackWouldDestroyACommittedRotation` confirms that rather than
        // assuming it.
        if (resealing) {
          // The re-seal's commit: the fence comes down and the idempotency key is
          // recorded, conditioned on the key being the one the proof read. A miss
          // throws into the catch below, which lowers the fence and — for a
          // re-seal — rolls nothing back.
          const resealCommit = await User.updateOne(
            {
              _id: userId,
              encryptedVaultKey: newEncryptedVaultKey,
              vaultKeyVersion: vaultKeyVersionFilter(vaultKeyVersion ?? 0),
            },
            {
              // The schema requires a re-seal's idempotency key.
              $set: { rotationInProgress: false, lastRotationKey: idempotencyKey },
            },
          );
          if (resealCommit.matchedCount === 0) {
            throw httpErrors.conflict(RESEAL_KEY_MOVED_MESSAGE);
          }
        } else {
          const keyWrite = await User.updateOne(unchangedCredentialFilter, {
            $set: {
              encryptedVaultKey: newEncryptedVaultKey,
              vaultKeyIv: newVaultKeyIv,
              vaultKeyTag: newVaultKeyTag,
              rotationInProgress: false,
              ...(idempotencyKey
                ? { lastRotationKey: idempotencyKey, lastRotationAt: new Date() }
                : {}),
            },
            // Same update document as the key it names, and `$inc` rather than a
            // value computed from the `user` read above, which happened before the
            // rotation lock was taken.
            $inc: { vaultKeyVersion: 1 },
            $unset: SUPERSEDED_BY_ROTATION,
          });
          if (keyWrite.matchedCount === 0) {
            logger.warn('Vault key rotation aborted: the master password changed mid-rotation', {
              userId,
            });
            throw httpErrors.conflict(credentialMovedMessage);
          }
        }
      } catch (rotationErr) {
        // Unexpected exception path (not the orderly conflict abort above). Roll
        // back any partially-written ciphertext and clean up rotation state so
        // the user isn't stuck with rotationInProgress=true. The vault key
        // remains as whatever was last successfully committed.
        logger.error('Sequential vault key rotation failed, cleaning up rotation state', {
          userId,
          error: errorMessage(rotationErr),
        });
        try {
          // A re-seal's partial writes are left in place: they are sealed under
          // the key the account still holds, and only their binding is newer.
          if (!resealing) await rollbackPartialWrites();
        } catch (rollbackErr) {
          logger.error('Rollback after rotation failure also failed', {
            userId,
            error: rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr),
          });
        }
        await lowerRotationFence(userId);
        throw rotationErr;
      }
    }
  } finally {
    // The sequential branch's rewritten rows (and any rollback), counted once. The
    // transactional branch moved its count inside its own transaction.
    if (quotaDelta !== 0) {
      await settleVaultWrite({ userId, bytes: 0, items: 0, folders: 0 }, quotaDelta);
    }
    await releaseVaultRotationLock(userId, lockId);
  }

  const totalErrors =
    rotationItemErrors.length + rotationFolderErrors.length + rotationDocumentErrors.length;

  const rotateCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'password_change',
    {
      action: resealing ? 'vault_reseal' : 'vault_key_rotation',
      itemCount: items.length,
      folderCount: folders.length,
      documentCount: documents.length,
      ...(totalErrors > 0
        ? {
            itemErrors: rotationItemErrors.length,
            folderErrors: rotationFolderErrors.length,
            documentErrors: rotationDocumentErrors.length,
          }
        : {}),
    },
    rotateCtx.ip,
    rotateCtx.userAgent,
  );

  logger.info(resealing ? 'Vault entries re-sealed' : 'Vault key rotated', {
    userId,
    itemCount: items.length,
    folderCount: folders.length,
    documentCount: documents.length,
    errors: totalErrors,
  });

  res.status(200).json({
    success: true,
    message:
      totalErrors > 0
        ? `Vault key rotated with ${String(totalErrors)} error(s)`
        : resealing
          ? 'Vault entries re-sealed successfully'
          : 'Vault key rotated successfully',
    data: {
      updatedCount: items.length + folders.length + documents.length - totalErrors,
      ...(rotationItemErrors.length > 0 ? { itemErrors: rotationItemErrors } : {}),
      ...(rotationFolderErrors.length > 0 ? { folderErrors: rotationFolderErrors } : {}),
      ...(rotationDocumentErrors.length > 0 ? { documentErrors: rotationDocumentErrors } : {}),
    },
  });
});

/**
 * What a purge is told when the account's vault key is no longer the one its client
 * judged the entries under. Under 200 characters, remedy first.
 */
const PURGE_KEY_MOVED_MESSAGE =
  "Check the entries again, then retry: this account's vault key changed since they were " +
  'checked, so nothing was deleted.';

/** What a purge is told while an interrupted rotation's key could still open the entries. */
const PURGE_INTERRUPTED_ROTATION_MESSAGE =
  'Finish the interrupted vault key rotation first: these entries may open under the key it ' +
  'was moving to. Nothing was deleted.';

/**
 * `POST /vault/items/purge-unreadable`: permanently deletes the entries and folders
 * no key the account stores can open, which a master password reset leaves behind
 * (it replaces the vault key and touches no row), so they stop filling the quota.
 *
 * ## What the server can and cannot know
 *
 * It holds no key, so it cannot tell which rows are unreadable: the owner's client
 * decides, after proving it holds the account's current key, and names each row
 * with the IVs it had when it was judged. The server's part is to make that
 * judgement impossible to apply to anything else:
 *
 * - the master password (`passwordVerifyLimiter` on the route; a wrong one is
 *   audited as `password_verification_failed`), so a stolen session alone cannot
 *   delete anything here;
 * - the same-key proof: the wrapper the client judged under must still be the
 *   account's, because a reset replaces the key WITHOUT moving `vaultKeyVersion`;
 * - no interrupted rotation (its pending key may open these rows) and no rotation
 *   running (its fence);
 * - every row deleted ONLY while its stored IVs are the ones named. Every ciphertext
 *   write mints fresh IVs, so a row re-sealed, recovered, restored or edited since
 *   the check is kept and counted as skipped, and another account's id matches
 *   nothing. That pin is what makes this safe without the rotation lock: whether a
 *   given ciphertext opens can only change by rewriting it.
 *
 * Items are deleted row by row through the quota (each row's bytes subtracted by
 * the call that removed it, settled in a `finally`). Folders go through
 * `removeFolderIfUnchanged`, which claims the folder first and only then moves its
 * members and child folders up to its parent. One `unreadable_entries_purged` audit
 * row carries the four counts.
 */
export const purgeUnreadable = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const body = req.body as PurgeUnreadableInput;

  const user = await User.findById(userId).read('primary').select('+authHash').lean();
  if (!user || user.deletionPending === true) {
    throw httpErrors.unauthorized(SESSION_INVALID_MESSAGE);
  }
  await assertMasterPasswordProof(req, user, body.authHash, 'purge_unreadable');
  if (
    user.encryptedVaultKey !== body.encryptedVaultKey ||
    user.vaultKeyIv !== body.vaultKeyIv ||
    user.vaultKeyTag !== body.vaultKeyTag
  ) {
    throw httpErrors.conflict(PURGE_KEY_MOVED_MESSAGE);
  }
  if (user.pendingEncryptedVaultKey !== undefined) {
    throw httpErrors.conflict(PURGE_INTERRUPTED_ROTATION_MESSAGE);
  }
  await assertVaultNotRotating(userId);

  const owner = new mongoose.Types.ObjectId(userId);
  const result: PurgeUnreadableResult = {
    deletedItems: 0,
    deletedFolders: 0,
    skippedItems: 0,
    skippedFolders: 0,
  };

  // Every deletion here is irreversible, so it is audited whatever happens after it:
  // a request that fails part-way still records what it removed, marked as not
  // completed. (`createAuditLog` never throws, so it cannot mask the failure.)
  const ctx = getRequestContext(req);
  let completed = false;
  try {
    // Touch first (F-24), settle what went in a `finally`: a failure part-way still
    // settles the rows it removed.
    const reservation = await reserveVaultWrite(userId, { bytes: 0 });
    let removedBytes = 0;
    try {
      for (const row of body.items) {
        const gone = await deleteCountedRow('item', {
          _id: new mongoose.Types.ObjectId(row.id),
          userId: owner,
          nameIv: { $eq: row.nameIv },
          dataIv: { $eq: row.dataIv },
        });
        if (gone) {
          result.deletedItems += 1;
          removedBytes += gone.counted;
        } else {
          result.skippedItems += 1;
        }
      }
    } finally {
      await settleVaultWrite(reservation, -removedBytes, { items: -result.deletedItems });
    }

    for (const folder of body.folders) {
      // The canonical hex of the id the schema proved is an ObjectId: the folder
      // helpers build their filters from a string, never from a value off the body.
      const folderId = new mongoose.Types.ObjectId(folder.id).toHexString();
      const removed = await removeFolderIfUnchanged(
        userId,
        folderId,
        { nameIv: { $eq: folder.nameIv } },
        () => {
          result.deletedFolders += 1;
        },
      );
      if (!removed) result.skippedFolders += 1;
    }
    completed = true;
  } finally {
    if (completed || result.deletedItems + result.deletedFolders > 0) {
      await createAuditLog(
        userId,
        'unreadable_entries_purged',
        { ...result, ...(completed ? {} : { completed: false }) },
        ctx.ip,
        ctx.userAgent,
      );
    }
  }

  logger.info('Unreadable entries purged', { userId, ...result });

  res.status(200).json({
    success: true,
    data: result,
    message: `${String(result.deletedItems + result.deletedFolders)} unreadable entries deleted`,
  });
});
