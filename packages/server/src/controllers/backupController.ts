import type { Request, Response } from 'express';
import type { z } from 'zod';
import { catchAsync, httpErrors } from '@hiprax/errors';
import { createModuleLogger, errorMessage } from '../utils/logger.js';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import { User } from '../models/User.js';
import { VaultItem } from '../models/VaultItem.js';
import { Folder } from '../models/Folder.js';
import { BackupLog } from '../models/BackupLog.js';
import { createAuditLog } from '../services/auditService.js';
import { sendEmail, escapeHtml } from '../utils/email.js';
import { config, emailConfigured } from '../config/index.js';
import { CREDENTIAL_MOVED_MESSAGE } from '../constants/index.js';
import { acquireJobLock, releaseJobLock } from '../utils/jobLock.js';
import { trackJob } from '../utils/jobTracker.js';
import {
  StaleVaultKeyError,
  assertMasterPasswordProof,
  acquireVaultRotationLock,
  assertTenantRowLive,
  assertVaultKeyVersion,
  assertVaultNotRotating,
  getRequestContext,
  getUserId,
  pickAllowedFields,
  releaseVaultRotationLock,
  resolveVaultKeyVersion,
  sendStaleVaultKey,
  vaultKeyVersionFilter,
  vaultKeyVersionOf,
} from '../utils/controllerHelpers.js';
import { carriesBoundField } from '../utils/vaultFieldFormat.js';
import {
  VaultQuotaExceededError,
  VaultRowLimitError,
  createCountedRow,
  updateCountedRow,
} from '../utils/vaultQuota.js';
import { estimateItemJsonSize, estimateFolderJsonSize } from '../utils/sizeEstimator.js';
import { collectDocumentSummary, type DocumentSummary } from '../utils/documentSummary.js';
import {
  EXPORTED_ROW_PROJECTION,
  ROW_CURSOR_BATCH_SIZE,
  closingMembers,
  forEachRow,
  jsonArrayOf,
  sendJsonStream,
} from '../utils/jsonStream.js';
import { sendDeadlineMs } from '../utils/heavyResponseBudget.js';
import { hasCycle } from '../utils/folderGraph.js';
import { LARGE_JSON_LIMITS, findJsonStructureProblem } from '../utils/jsonStructure.js';
import type { JsonStructureProblem } from '../utils/jsonStructure.js';
import { RestoreRowShapeError, boundedRestoreRow } from '../utils/restoreRow.js';
import {
  BACKUP_KEY_REFUSAL_TEXT,
  BackupKeyStateError,
  assertBackupKeyStateUnchanged,
  captureBackupKeyState,
  type BackupFileKeys,
  type BackupKeyState,
} from '../utils/backupKeyState.js';
import { claimOutboundMail } from '../utils/outboundMailBudget.js';
import {
  applyRecipientList,
  confirmRecipientToken,
  confirmedRecipientsFor,
  currentRecipientsFor,
  noteBackupDelivered,
  publicBackupSettings,
  publicRecipients,
  recordUndeliverableBackup,
  sendDueConfirmations,
  type UndeliverableReason,
} from '../utils/backupRecipients.js';
import { notifySecurityEventLater } from '../utils/securityNotifications.js';
import {
  APP_VERSION,
  ITEM_TYPES,
  MAX_IMPORT_ITEMS,
  MAX_ITEMS_PER_USER,
  MAX_FOLDERS_PER_USER,
  MAX_BACKUP_MAILS_PER_USER_PER_DAY,
  ERROR_CODES,
  maskEmail,
  backupPayloadSchema,
  MASTER_PASSWORD_PROOF_REFUSED_MESSAGE,
} from '@hvault/shared';
import type {
  BackupSetupInput,
  BackupSettingsInput,
  BackupRecipientsInput,
  ConfirmBackupRecipientInput,
  BackupChangePasswordInput,
  BackupHistoryInput,
  RestoreBackupInput,
  IItemSkipReason,
  IFolderSkipReason,
} from '@hvault/shared';

const logger = createModuleLogger('backup-controller');

/** TTL for the per-user backup trigger lock (5 minutes). */
const BACKUP_TRIGGER_LOCK_TTL_MS = 5 * 60 * 1000;

// ── Helpers ──────────────────────────────────────────────────────────

// Neither list names `searchHash`: a backup written by an earlier release carries
// a keyed hash of each row's name, and nothing stores one any more (F-12), so the
// projection is what drops it.
const ALLOWED_FOLDER_FIELDS = new Set([
  'encryptedName',
  'nameIv',
  'nameTag',
  'parentId',
  'icon',
  'color',
  'sortOrder',
]);

const ALLOWED_ITEM_FIELDS = new Set([
  'encryptedData',
  'dataIv',
  'dataTag',
  'encryptedName',
  'nameIv',
  'nameTag',
  'itemType',
  'tags',
  'favorite',
  'folderId',
  'passwordHistory',
]);

/**
 * Counts how many backup rows a restore will actually INSERT as net-new documents,
 * so the per-user caps reflect real collection growth rather than raw backup size.
 *
 * - `keep_both` always mints a fresh row per backup entry → every row is net-new
 *   (this is exactly the unbounded growth the caps exist to bound).
 * - `skip` / `overwrite` insert ONLY rows with no existing match; a row whose
 *   backup `_id` is already owned, or matches an existing `(userId, sourceRefId)`
 *   provenance row, is skipped / updated in place and adds nothing. Counting those
 *   as insertions would falsely 400 an idempotent repeat restore once
 *   existing + backup crosses the cap, breaking the documented "fully idempotent
 *   across repeated restores" guarantee.
 * - A backup row with a missing / invalid `_id` gets a freshly-minted id, so it can
 *   never match and always counts as net-new.
 *
 * `matchExisting` returns the subset of the candidate ids that already exist for
 * the user (by owned `_id` or by `sourceRefId`); it is injected so the caller
 * supplies the concrete model (VaultItem or Folder). The `(userId, sourceRefId)`
 * partial index backs its provenance lookup.
 */
/**
 * The backup's spelling of a row id, when it is one: a STRING of 24 hex digits.
 *
 * `mongoose.isValidObjectId` is not this test. It defers to bson's
 * `ObjectId.isValid`, which also accepts an OBJECT whose `id` is 24 hex digits,
 * and `String()` of that object is "[object Object]", which `new ObjectId` then
 * refuses: a 500 inside the restore's lock, after a `keep_both` restore had already
 * written its folders. A backup is JSON, so a real id is always a string.
 */
function backupRowId(value: unknown): string | undefined {
  return typeof value === 'string' && mongoose.isObjectIdOrHexString(value) ? value : undefined;
}

async function countNetNewRestoreRows(
  backupRows: Record<string, unknown>[],
  conflictStrategy: RestoreBackupInput['conflictStrategy'],
  matchExisting: (candidateIds: string[]) => Promise<Set<string>>,
): Promise<number> {
  if (backupRows.length === 0) return 0;
  // keep_both duplicates unconditionally, so every backup row is a fresh insert.
  if (conflictStrategy === 'keep_both') return backupRows.length;

  const candidateIds: string[] = [];
  let netNew = 0;
  for (const row of backupRows) {
    const id = backupRowId(row._id);
    if (id !== undefined) {
      candidateIds.push(id);
    } else {
      netNew++; // no valid _id → a fresh id is minted → always net-new
    }
  }
  if (candidateIds.length === 0) return netNew;

  const matched = await matchExisting(candidateIds);
  for (const id of candidateIds) {
    if (!matched.has(id)) netNew++;
  }
  return netNew;
}

/**
 * The rows a backup carries: every folder, and every live (untrashed) item. From the
 * PRIMARY, like the keys they are bundled with: a lagging secondary could serve rows
 * from before a rotation beside the key from after it.
 */
const backupFolderRows = (userId: string) =>
  Folder.find({ userId })
    .read('primary')
    .select(EXPORTED_ROW_PROJECTION)
    .batchSize(ROW_CURSOR_BATCH_SIZE)
    .lean()
    .cursor();
const backupItemRows = (userId: string) =>
  VaultItem.find({ userId, deletedAt: { $exists: false } })
    .read('primary')
    .select(EXPORTED_ROW_PROJECTION)
    .batchSize(ROW_CURSOR_BATCH_SIZE)
    .lean()
    .cursor();

/** What a backup document counted while it was produced. */
interface BackupTally {
  itemCount: number;
  folderCount: number;
}

/** Room left in an envelope's counts for the digits a full vault's counts take. */
const ENVELOPE_COUNT_DIGITS = 16;

/** The members a backup document closes with: wrapped keys, counts, the document summary. */
function backupClosingMembers(
  keys: BackupFileKeys,
  tally: BackupTally,
  documentSummary: DocumentSummary,
): Record<string, unknown> {
  return {
    ...keys,
    metadata: { itemCount: tally.itemCount, folderCount: tally.folderCount },
    // The documents this backup does NOT contain. Optional and additive on the
    // wire: a backup written before this field existed must still restore, which
    // is why nothing downstream may require it. See `utils/documentSummary.ts`
    // for why a backup mentions documents at all.
    documentSummary,
  };
}

/** The document's opening, up to the items array. */
const backupHead = (): string =>
  `{"version":${JSON.stringify(APP_VERSION)},"exportDate":${JSON.stringify(new Date().toISOString())},"items":`;

/**
 * The size check a backup is refused by, run BEFORE the first byte is produced, so
 * a refusal is a whole 413 envelope rather than a truncated file.
 *
 * The envelope (head, empty arrays, wrapped keys, counts, document summary) is
 * measured exactly; the rows are walked on both cursors with the conservative
 * field-length estimator (`utils/sizeEstimator.ts`, the same one the export uses),
 * one row at a time in bounded memory, stopping at the first row that crosses the
 * budget, so an oversized vault is refused after a fraction of it has been read.
 * Returns the estimate, which the download's send deadline is derived from.
 */
async function estimateBackupBytes(
  userId: string,
  keys: BackupFileKeys,
  documentSummary: DocumentSummary,
  maxSizeBytes: number,
): Promise<number> {
  const envelope =
    Buffer.byteLength(
      backupHead() +
        '[],"folders":[]' +
        closingMembers(
          backupClosingMembers(keys, { itemCount: 0, folderCount: 0 }, documentSummary),
        ),
      'utf8',
    ) + ENVELOPE_COUNT_DIGITS;
  let estimatedSize = envelope;
  const refuseDuringCollection = (): never => {
    throw httpErrors.payloadTooLarge(
      'Backup size exceeds the maximum allowed size during collection',
    );
  };
  // `forEachRow` closes each cursor on every exit, the refusal thrown here included.
  await forEachRow(backupFolderRows(userId), (folder) => {
    estimatedSize += estimateFolderJsonSize(folder as unknown as Record<string, unknown>);
    if (estimatedSize > maxSizeBytes) refuseDuringCollection();
  });
  await forEachRow(backupItemRows(userId), (item) => {
    estimatedSize += estimateItemJsonSize(item as unknown as Record<string, unknown>);
    if (estimatedSize > maxSizeBytes) refuseDuringCollection();
  });
  if (estimatedSize > maxSizeBytes) {
    throw httpErrors.payloadTooLarge(
      `Backup size exceeds the maximum allowed size (${String(config.BACKUP_MAX_SIZE_MB)} MB)`,
    );
  }
  return estimatedSize;
}

/**
 * The backup document, a chunk at a time: its fixed head, the items and the folders
 * straight from their cursors, then the account's wrapped keys, the counts and the
 * document summary. The same member order a whole-object `JSON.stringify` of it
 * produced, and the client verifies the file's `integrity` HMAC over its own
 * re-serialisation after parsing, so the layout of the bytes is not part of any
 * contract.
 *
 * `beforeLastChunk` runs once every row has been produced and before the closing
 * brace is. That is where the bundled keys are checked again
 * (`assertBackupKeyStateUnchanged`), a throw leaving the document without its end, and
 * where the download then records itself: after the content, and before the client can
 * observe the end of the response.
 */
async function* backupDocument(
  userId: string,
  keys: BackupFileKeys,
  documentSummary: DocumentSummary,
  tally: BackupTally,
  beforeLastChunk: () => Promise<void>,
): AsyncGenerator<string> {
  yield backupHead();
  yield* jsonArrayOf(backupItemRows(userId), () => {
    tally.itemCount += 1;
  });
  yield ',"folders":';
  yield* jsonArrayOf(backupFolderRows(userId), () => {
    tally.folderCount += 1;
  });
  yield closingMembers(backupClosingMembers(keys, tally, documentSummary)).slice(0, -1);
  await beforeLastChunk();
  yield '}';
}

/**
 * The whole backup as one string, for the one caller that needs the file whole:
 * the mailed backup, whose attachment has to be complete before it is sent. The
 * download streams the same document instead. Rejects with a `BackupKeyStateError`
 * when the keys it bundles are not settled, or moved while its rows were read.
 */
async function collectBackupData(
  userId: string,
  maxSizeBytes: number,
): Promise<{
  json: string;
  itemCount: number;
}> {
  const state = await captureBackupKeyState(userId);
  const documentSummary = await collectDocumentSummary(userId);
  await estimateBackupBytes(userId, state.keys, documentSummary, maxSizeBytes);
  const tally: BackupTally = { itemCount: 0, folderCount: 0 };
  let json = '';
  for await (const chunk of backupDocument(userId, state.keys, documentSummary, tally, () =>
    assertBackupKeyStateUnchanged(state),
  )) {
    json += chunk;
  }
  return { json, itemCount: tally.itemCount };
}

/**
 * Answers the conditional wrapper write that matched nothing.
 *
 * Both backup writes that seal the vault key take the same shape: the master-password
 * proof, the vault-key guard, then ONE `findOneAndUpdate` filtered on what the two
 * found. A miss means something moved in between, and one read of the primary says
 * what. In this order: an account that is gone or being erased has no session; a
 * credential that moved has ended the caller's session too, and a vault-key number
 * would only send the client round again with a dead password; what is left is a
 * rotation. Written once because the diagnosis and the envelope must be identical on
 * both, and because a second copy is a second place for the number the client rewraps
 * under to be left out.
 */
async function sendSupersededBackupWrite(
  res: Response,
  userId: string,
  proven: { authHash: string; vaultKeyVersion: number },
  endpoint: string,
): Promise<void> {
  const current = await User.findById(userId)
    .read('primary')
    .select('authHash deletionPending vaultKeyVersion')
    .lean();
  assertTenantRowLive(current);
  if (current.authHash !== proven.authHash) {
    throw httpErrors.unauthorized(CREDENTIAL_MOVED_MESSAGE);
  }
  const currentVersion = vaultKeyVersionOf(current);
  logger.warn('A backup key write was refused: the vault key was rotated mid-request', {
    userId,
    endpoint,
    guarded: proven.vaultKeyVersion,
    current: currentVersion,
  });
  sendStaleVaultKey(res, new StaleVaultKeyError(currentVersion, 'rotated'));
}

/**
 * What a backup key write is conditioned on: the credential that allowed it, an account
 * that is not being erased, and the vault key it sealed.
 *
 * A password change re-wraps the SAME vault key and leaves its generation alone, so the
 * generation cannot stand in for the credential. `vaultKeyVersionFilter` and NOT a bare
 * `vaultKeyVersion: resolved`: the field has no backfill migration and MongoDB equality
 * on `0` does not match a missing one, so a bare filter would refuse every legacy
 * account for ever. The measurement is in that helper's docblock.
 */
function provenBackupWrite(
  userId: string,
  proven: { authHash: string; vaultKeyVersion: number },
): Record<string, unknown> {
  return {
    _id: userId,
    authHash: proven.authHash,
    deletionPending: { $ne: true },
    vaultKeyVersion: vaultKeyVersionFilter(proven.vaultKeyVersion),
  };
}

/**
 * A key-state refusal as the HTTP error it is answered with: 404 for an account that
 * is gone, 400 without backup encryption, 409 (no `data`) otherwise. Anything else
 * passes through unchanged.
 */
function asBackupRefusal(err: unknown): unknown {
  if (!(err instanceof BackupKeyStateError)) return err;
  if (err.reason === 'account_gone') return httpErrors.notFound(err.message);
  if (err.reason === 'not_configured') return httpErrors.badRequest(DOWNLOAD_NOT_CONFIGURED);
  return httpErrors.conflict(err.message);
}

const DOWNLOAD_NOT_CONFIGURED = 'Backup encryption must be configured before downloading backups';

// ── Handlers ─────────────────────────────────────────────────────────

export const setupBackup = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const body = req.body as BackupSetupInput;

  // Verify current password before allowing backup setup — prevents an attacker
  // with a stolen JWT from overwriting the backup encryption configuration. From the
  // primary: the write below names the credential read here.
  const existingUser = await User.findById(userId).read('primary').select('+authHash');
  if (!existingUser) {
    throw httpErrors.notFound('User not found');
  }

  await assertMasterPasswordProof(req, existingUser, body.authHash, 'backup_setup');

  // ── The vault-key guard pair ───────────────────────────────────────────────
  //
  // `bwkEncryptedVaultKey` below is the account's VAULT KEY, wrapped under the
  // backup key rather than under the MEK — the copy a CROSS-ACCOUNT restore
  // unwraps to read a backup's rows. A session still holding a superseded vault
  // key writes the OLD key there and silently replaces the re-wrap the rotation
  // itself performed. Nothing fails at the time: the live vault is untouched, and
  // a same-account restore goes through the MEK path instead. It fails when
  // somebody restores a later backup into another account and every single row
  // fails to decrypt, which is as far from the mistake as a failure can get.
  //
  // AFTER the password proof, for the same two reasons `changePassword` places
  // its pair there: a wrong password must keep earning its 401 and its
  // `password_verification_failed` audit row rather than being answered 409 for
  // the duration of every rotation, and a 409 names a condition of the account,
  // so it is handed only to a caller that has proved it holds the credential.
  //
  // No lock, unlike the bulk writers: everything below is ONE conditional
  // `findOneAndUpdate`, so the check can travel in the write's own filter and a
  // rotation committing in between matches nothing instead of clobbering.
  await assertVaultNotRotating(userId);
  const resolvedVaultKeyVersion = await resolveVaultKeyVersion(res, userId, body.vaultKeyVersion);
  if (resolvedVaultKeyVersion === null) return;

  const setFields: Record<string, unknown> = {
    'settings.backup.encryptedBWK': body.encryptedBWK,
    'settings.backup.bwkIv': body.bwkIv,
    'settings.backup.bwkTag': body.bwkTag,
    'settings.backup.bwkSalt': body.bwkSalt,
    'settings.backup.isConfigured': true,
  };

  const unsetFields: Record<string, 1> = {};

  if (body.bwkEncryptedVaultKey && body.bwkVaultKeyIv && body.bwkVaultKeyTag) {
    setFields['settings.backup.bwkEncryptedVaultKey'] = body.bwkEncryptedVaultKey;
    setFields['settings.backup.bwkVaultKeyIv'] = body.bwkVaultKeyIv;
    setFields['settings.backup.bwkVaultKeyTag'] = body.bwkVaultKeyTag;
  } else {
    // Explicitly remove stale BWK-encrypted vault key (e.g. after vault key rotation)
    unsetFields['settings.backup.bwkEncryptedVaultKey'] = 1;
    unsetFields['settings.backup.bwkVaultKeyIv'] = 1;
    unsetFields['settings.backup.bwkVaultKeyTag'] = 1;
  }

  const updateOp: Record<string, unknown> = { $set: setFields };
  if (Object.keys(unsetFields).length > 0) {
    updateOp.$unset = unsetFields;
  }

  const proven = { authHash: existingUser.authHash, vaultKeyVersion: resolvedVaultKeyVersion };
  const user = await User.findOneAndUpdate(provenBackupWrite(userId, proven), updateOp, {
    returnDocument: 'after',
  })
    .select('-__v')
    .lean();

  if (!user) {
    // The password, the vault key or the account itself moved between the checks above
    // and this write. Nothing was written.
    await sendSupersededBackupWrite(res, userId, proven, 'backup_setup');
    return;
  }

  const setupCtx = getRequestContext(req);
  await createAuditLog(userId, 'backup_setup', undefined, setupCtx.ip, setupCtx.userAgent);

  logger.info('Backup configured', { userId });

  res.status(200).json({
    success: true,
    message: 'Backup password configured',
  });
});

export const updateBackupSettings = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const userId = getUserId(req);
    const body = req.body as BackupSettingsInput;

    const setFields: Record<string, unknown> = {};

    // The recipients are NOT set here: `backupSettingsSchema` refuses a body that
    // carries them (400 naming `PUT /backup/recipients`), before this runs.
    if (body.enabled !== undefined) {
      setFields['settings.backup.enabled'] = body.enabled;
    }
    if (body.scheduleHour !== undefined) {
      setFields['settings.backup.scheduleHour'] = body.scheduleHour;
    }

    if (Object.keys(setFields).length === 0) {
      throw httpErrors.badRequest('No backup settings provided to update');
    }

    // If enabling backup, require encryption to be configured
    if (body.enabled === true) {
      const existingUser = await User.findById(userId).lean();
      if (!existingUser) {
        throw httpErrors.notFound('User not found');
      }
      if (!existingUser.settings.backup.isConfigured) {
        throw httpErrors.badRequest('Backup encryption must be configured before enabling backups');
      }
    }

    const user = await User.findByIdAndUpdate(
      userId,
      { $set: setFields },
      { returnDocument: 'after' },
    )
      .select('-__v')
      .lean();

    if (!user) {
      throw httpErrors.notFound('User not found');
    }

    const settingsCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'backup_settings_update',
      { updatedFields: Object.keys(setFields) },
      settingsCtx.ip,
      settingsCtx.userAgent,
    );

    logger.info('Backup settings updated', { userId });

    res.status(200).json({
      success: true,
      message: 'Backup settings updated',
      data: publicBackupSettings(user.settings.backup),
    });
  },
);

/**
 * `PUT /backup/recipients`: replaces where mailed backups go (F-05).
 *
 * Behind the master-password proof, because this is where the whole vault leaves
 * the server: a stolen session alone must not be able to name a new address.
 * Every address other than the account's own verified one is stored UNCONFIRMED
 * and is mailed a confirmation link now (inside the daily email budget; whatever
 * is not sent now the hourly maintenance step sends). Nothing is mailed a backup
 * before it confirms. The audit row names the addresses masked.
 */
export const updateBackupRecipients = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const userId = getUserId(req);
    const body = req.body as BackupRecipientsInput;

    const user = await User.findById(userId).select('+authHash').lean();
    if (!user) {
      throw httpErrors.notFound('User not found');
    }
    await assertMasterPasswordProof(req, user, body.authHash, 'backup_recipients');

    const update = await applyRecipientList(userId, body.backupEmails, user.authHash);
    // The confirmation mails go out now, but the request waits for them only so
    // long: the list is already stored, and a relay that hangs must not hold the
    // response. Whatever is still owed when the wait ends is sent by this same run
    // in the background, or by the hourly maintenance step.
    // A failure here (the database, not the relay: `sendEmail` never throws) must not
    // turn a stored list into a 500; the mails simply stay owed for the hourly step.
    const sending = sendDueConfirmations(userId).catch((err: unknown) => {
      logger.error('Sending recipient confirmations failed; they stay owed', {
        userId,
        error: errorMessage(err),
      });
      return null;
    });
    trackJob(sending.then(() => undefined));
    const confirmations = await Promise.race([
      sending,
      new Promise<null>((resolve) => {
        setTimeout(() => resolve(null), INLINE_CONFIRMATION_WAIT_MS).unref();
      }),
    ]);

    const ctx = getRequestContext(req);
    await createAuditLog(
      userId,
      'backup_recipients_update',
      {
        recipients: update.recipients.map((entry) => maskEmail(entry.email)),
        added: update.added.length,
        removed: update.removed.length,
        reinstated: update.reinstated.map((email) => maskEmail(email)),
      },
      ctx.ip,
      ctx.userAgent,
    );
    // The owner is told where backups go now, masked (F-26).
    notifySecurityEventLater(userId, 'backup_recipients_changed', {
      ip: ctx.ip,
      recipients: update.recipients.map((entry) => entry.email),
    });
    logger.info('Backup recipients updated', {
      userId,
      recipients: update.recipients.length,
      confirmationsSent: confirmations?.sent ?? 'in progress',
    });

    // From the primary: the reply must show the list this request just wrote (the
    // settings page replaces the user's edit with it), not a lagging secondary's.
    const stored = await User.findById(userId)
      .select('settings.backup.backupRecipients')
      .read('primary')
      .lean();
    const storedList = stored?.settings.backup.backupRecipients ?? [];
    const recipients = publicRecipients(storedList);
    res.status(200).json({
      success: true,
      message: 'Backup recipients saved',
      data: {
        recipients,
        confirmationsSent: confirmations?.sent ?? 0,
        // Still being sent when the wait ended (or the run failed): the entries still
        // marked owed as the list stands now.
        confirmationsPending:
          confirmations?.pending ?? storedList.filter((entry) => entry.confirmationDue).length,
      },
    });
  },
);

/** How long a recipient-list update waits for its confirmation mails before answering. */
const INLINE_CONFIRMATION_WAIT_MS = 15_000;

/** What the owner's audit row carries instead of the recipient's address and browser. */
const RECIPIENT_CONTEXT_WITHHELD = 'withheld';

/**
 * `POST /backup/recipients/confirm`: a recipient following its confirmation link.
 *
 * PUBLIC: mounted before `authenticate`, because the recipient usually has no
 * account here. The token alone decides, and it is single use (see
 * `confirmRecipientToken`). Every refusal is the same 400, and the success body
 * says nothing about the account.
 */
export const confirmBackupRecipient = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const { token } = req.body as ConfirmBackupRecipientInput;

    const confirmed = await confirmRecipientToken(token);
    if (!confirmed) {
      throw httpErrors.badRequest(ERROR_CODES.TOKEN_INVALID);
    }

    // The row lands in the OWNER's log, but the request came from the RECIPIENT:
    // its network address and browser are a third party's, and are not recorded.
    await createAuditLog(
      confirmed.userId,
      'backup_recipient_confirmed',
      { recipient: maskEmail(confirmed.email) },
      RECIPIENT_CONTEXT_WITHHELD,
      RECIPIENT_CONTEXT_WITHHELD,
    );
    logger.info('Backup recipient confirmed', {
      userId: confirmed.userId,
      recipient: maskEmail(confirmed.email),
    });

    res.status(200).json({
      success: true,
      message: 'This address will now receive the encrypted backups it was asked to receive.',
    });
  },
);

/** What a manual backup that mailed nothing on purpose is answered with, by reason. */
const UNDELIVERED_TRIGGER_TEXT: Record<UndeliverableReason, string> = {
  ...BACKUP_KEY_REFUSAL_TEXT,
  no_confirmed_recipient:
    'No backup recipient is confirmed, so nothing was sent. Review the recipients in Backup settings.',
  daily_mail_budget: `Sending this backup to every confirmed recipient would go over the daily backup email limit (${String(MAX_BACKUP_MAILS_PER_USER_PER_DAY)} per account). Nothing was sent; try again tomorrow.`,
};

export const triggerBackup = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);

  const user = await User.findById(userId).lean();

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  if (!user.settings.backup.isConfigured) {
    throw httpErrors.badRequest('Backup encryption must be configured before triggering backups');
  }

  // Per-user deduplication via distributed MongoDB lock — works across PM2 cluster workers.
  const backupJobName = `backup:trigger:${userId}`;
  const lockId = await acquireJobLock(backupJobName, BACKUP_TRIGGER_LOCK_TTL_MS);
  if (!lockId) {
    throw httpErrors.conflict('A backup is already in progress for this account');
  }

  // The run happens inside the lock; its OUTCOME is answered after the lock is
  // released, so the lock is gone before the response reaches the client. A run that
  // mailed nothing on purpose comes back as the reason, recorded, and is answered 409.
  const triggerCtx = getRequestContext(req);
  const recordUndeliverable = async (
    reason: UndeliverableReason,
  ): Promise<{ undeliverable: UndeliverableReason }> => {
    await recordUndeliverableBackup(userId, reason, (metadata) =>
      createAuditLog(userId, 'backup_failed', metadata, triggerCtx.ip, triggerCtx.userAgent),
    );
    return { undeliverable: reason };
  };

  const runBackup = async (): Promise<
    | {
        sent: {
          itemCount: number;
          fileSizeBytes: number;
          emailSent: boolean;
          emailsSent: number;
          emailsFailed: number;
          failedEmails: string[];
          emails: string[];
        };
      }
    | { undeliverable: UndeliverableReason }
  > => {
    // Only CONFIRMED recipients (or, with no list at all, the account's own
    // verified address). Decided before the backup is built, so a run that could
    // mail nobody costs no vault read, and never widened to the account address
    // when a list exists but nobody on it has confirmed.
    let emails = confirmedRecipientsFor(user);
    if (emailConfigured && emails.length === 0) {
      return recordUndeliverable('no_confirmed_recipient');
    }

    const maxSizeBytes = config.BACKUP_MAX_SIZE_MB * 1024 * 1024;
    let built: Awaited<ReturnType<typeof collectBackupData>>;
    try {
      built = await collectBackupData(userId, maxSizeBytes);
    } catch (err: unknown) {
      // The keys the file would carry are not settled: nothing is mailed, no mail
      // budget is spent, and the owner reads why in the answer and in the history.
      if (!(err instanceof BackupKeyStateError) || err.reason === 'account_gone') {
        throw asBackupRefusal(err);
      }
      return recordUndeliverable(err.reason);
    }
    const { json, itemCount } = built;
    const fileSizeBytes = Buffer.byteLength(json, 'utf8');

    // Final size check on the complete serialized payload (includes metadata overhead)
    if (fileSizeBytes > maxSizeBytes) {
      throw httpErrors.payloadTooLarge(
        `Backup size (${String(Math.ceil(fileSizeBytes / (1024 * 1024)))} MB) exceeds the maximum allowed size (${String(config.BACKUP_MAX_SIZE_MB)} MB)`,
      );
    }

    // Re-read who may receive it NOW, from the primary: a reset, a password change
    // or "log out everywhere" that suspended a recipient while the backup was being
    // built must stop the mail to it. The budget is claimed for, and the mail sent
    // to, this list.
    if (emailConfigured) {
      emails = await currentRecipientsFor(userId);
      if (emails.length === 0) {
        return recordUndeliverable('no_confirmed_recipient');
      }
    }

    // The day's outbound budget, claimed for every recipient at once and before the
    // first send: a run the budget cannot cover sends nothing at all.
    if (emailConfigured && !(await claimOutboundMail(userId, emails.length))) {
      return recordUndeliverable('daily_mail_budget');
    }

    let emailsSentCount = 0;
    let emailsFailedCount = 0;
    const failedEmails: string[] = [];

    if (emailConfigured) {
      const backupBuffer = Buffer.from(json, 'utf-8');
      const safeAppName = escapeHtml(config.APP_NAME);
      const subject = `${config.APP_NAME} - Encrypted Vault Backup`;
      const html = `<h2>${safeAppName} Encrypted Backup</h2>
       <p>Your encrypted vault backup is attached.</p>
       <p>This backup was generated on ${new Date().toLocaleString()}.</p>
       <p>Items backed up: ${String(itemCount)}</p>
       <p><strong>This file can only be restored through the ${safeAppName} application using your backup encryption password.</strong></p>`;
      const attachment = {
        filename: `hvault-backup-${new Date().toISOString().split('T')[0]}.enc`,
        content: backupBuffer,
        contentType: 'application/octet-stream',
      };

      for (const email of emails) {
        const emailResult = await sendEmail(email, subject, html, [attachment]);
        if (emailResult.success) {
          emailsSentCount++;
        } else {
          emailsFailedCount++;
          failedEmails.push(email);
          logger.warn('Backup email failed during manual trigger', {
            userId,
            email: maskEmail(email),
            error: emailResult.message,
          });
        }
      }
    }

    const emailSent = emailsSentCount > 0;
    if (emailSent) await noteBackupDelivered(userId);
    const status = emailSent ? 'success' : emailConfigured ? 'failed' : 'success';

    await BackupLog.create({
      userId,
      status,
      fileSizeBytes,
      itemCount,
      sentTo: emails,
      ...(failedEmails.length > 0
        ? { errorMessage: `Email delivery failed for: ${failedEmails.join(', ')}` }
        : {}),
    });

    await User.findByIdAndUpdate(userId, {
      $set: {
        'settings.backup.lastBackupAt': new Date(),
        'settings.backup.lastBackupStatus': status,
      },
    });

    await createAuditLog(
      userId,
      'backup_triggered',
      {
        itemCount,
        fileSizeBytes,
        emailSent,
        emailsSent: emailsSentCount,
        emailsFailed: emailsFailedCount,
      },
      triggerCtx.ip,
      triggerCtx.userAgent,
    );

    logger.info('Backup triggered', {
      userId,
      itemCount,
      fileSizeBytes,
      emailsSentCount,
      emailsFailedCount,
    });

    return {
      sent: {
        itemCount,
        fileSizeBytes,
        emailSent,
        emailsSent: emailsSentCount,
        emailsFailed: emailsFailedCount,
        failedEmails,
        emails,
      },
    };
  };

  let outcome: Awaited<ReturnType<typeof runBackup>>;
  try {
    outcome = await runBackup();
  } finally {
    await releaseJobLock(backupJobName, lockId);
  }

  if ('undeliverable' in outcome) {
    throw httpErrors.conflict(UNDELIVERED_TRIGGER_TEXT[outcome.undeliverable]);
  }
  const responseData = outcome.sent;

  res.status(200).json({
    success: true,
    // "Not configured" is decided first: with email off nothing was sent to anyone,
    // which must never read as "sent to every recipient" (0 of 0).
    message: !emailConfigured
      ? 'Backup created successfully (email not configured)'
      : responseData.emailsSent === responseData.emails.length
        ? 'Backup created and sent successfully'
        : responseData.emailsSent > 0
          ? `Backup created. Sent to ${String(responseData.emailsSent)}/${String(responseData.emails.length)} recipients`
          : 'Backup created but all email deliveries failed',
    data: {
      itemCount: responseData.itemCount,
      fileSizeBytes: responseData.fileSizeBytes,
      emailSent: responseData.emailSent,
      emailsSent: responseData.emailsSent,
      emailsFailed: responseData.emailsFailed,
      failedEmails: responseData.failedEmails,
    },
  });
});

/**
 * `GET /backup/download`: the backup file, STREAMED.
 *
 * Admitted through the heavy-response budget (`middleware/heavyResponseAdmission.ts`)
 * before this runs. The size is decided first, by an estimate pass over the rows
 * (`estimateBackupBytes`), so an oversized vault is refused with a whole 413 before
 * a byte of the file exists; then the document is sent from the cursors with
 * backpressure, under an absolute send deadline derived from that estimate.
 *
 * The download is recorded (a `BackupLog` row and the `backup_download` audit
 * entry) once the content has been produced, before the final byte, so it is on
 * record by the time the client sees the file end. A transfer that ends early (the
 * client left, the deadline passed, a cursor failed) is recorded too, as failed and
 * `completed: false`: whatever reached the client before the cut is still a copy of
 * the vault that left the server.
 *
 * The keys in the file are captured before the first row and checked again after the
 * last (`utils/backupKeyState.ts`): 409 while nothing has been sent, a cut connection
 * and a failed row afterwards.
 */
export const downloadBackup = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);

  // Nothing has been sent yet, so every refusal here is a whole error response, a
  // rotation that landed during the size check included (it is checked again below,
  // once the rows have gone out).
  let state: BackupKeyState;
  let documentSummary: DocumentSummary;
  let estimate: number;
  try {
    state = await captureBackupKeyState(userId);
    if (!state.isConfigured) throw new BackupKeyStateError('not_configured');
    documentSummary = await collectDocumentSummary(userId);
    estimate = await estimateBackupBytes(
      userId,
      state.keys,
      documentSummary,
      config.BACKUP_MAX_SIZE_MB * 1024 * 1024,
    );
    await assertBackupKeyStateUnchanged(state);
  } catch (err: unknown) {
    throw asBackupRefusal(err);
  }

  const downloadCtx = getRequestContext(req);
  const tally: BackupTally = { itemCount: 0, folderCount: 0 };
  // An object rather than two `let`s: both are set inside callbacks the compiler
  // cannot see running before the check below. `failure` is what the history row of a
  // download that did not finish says.
  const recording = {
    done: false,
    failure: 'The download ended before the whole file was sent',
  };
  // The audit row FIRST (`createAuditLog` never throws), then the history row in
  // its own try: this runs inside the stream, just before the last byte, so a
  // history write that throws would destroy a file already all but delivered, and
  // with `done` set the interrupted-download fallback below would skip both rows.
  const record = async (completed: boolean, fileSizeBytes: number): Promise<void> => {
    recording.done = true;
    await createAuditLog(
      userId,
      'backup_download',
      { fileSizeBytes, itemCount: tally.itemCount, completed },
      downloadCtx.ip,
      downloadCtx.userAgent,
    );
    try {
      await BackupLog.create({
        userId,
        status: completed ? 'success' : 'failed',
        fileSizeBytes,
        itemCount: tally.itemCount,
        sentTo: ['download'],
        ...(completed ? {} : { errorMessage: recording.failure }),
      });
    } catch (err: unknown) {
      logger.error('Could not write a backup download to the backup history', {
        userId,
        error: errorMessage(err),
      });
    }
  };

  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const filename = `hvault-backup-${timestamp}.enc`;

  res.status(200);
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);

  let produced = 0;
  /**
   * After the last row, before the closing brace: the keys this file carries are still
   * the account's, or the file is left without its end and recorded as failed with the
   * reason. An account whose erasure began is recorded nowhere: the row would outlive it.
   */
  const finish = async (): Promise<void> => {
    try {
      await assertBackupKeyStateUnchanged(state);
    } catch (err: unknown) {
      if (err instanceof BackupKeyStateError) {
        recording.failure = err.message;
        recording.done = err.reason === 'account_gone';
      }
      throw err;
    }
    await record(true, produced + 1);
  };
  const outcome = await sendJsonStream(
    res,
    (async function* counting() {
      for await (const chunk of backupDocument(
        userId,
        state.keys,
        documentSummary,
        tally,
        finish,
      )) {
        produced += Buffer.byteLength(chunk, 'utf8');
        yield chunk;
      }
    })(),
    { deadlineMs: sendDeadlineMs(estimate), label: 'Backup download' },
  );

  // `record` cannot throw: the audit write swallows its own failures and the
  // history write sits in its own try (see `record` above).
  if (!outcome.completed && !recording.done) await record(false, outcome.bytes);
});

export const getBackupHistory = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);

  const { page, limit } = req.query as unknown as BackupHistoryInput;
  const skip = (page - 1) * limit;

  const [logs, total] = await Promise.all([
    BackupLog.find({ userId })
      .select('-userId')
      // A TOTAL order, because the page is cut with `skip`/`limit`. `timestamp`
      // alone is not one: `backupScheduler` writes a user's rows inside a single
      // tick and an import writes N audit rows from one `Date.now()`, so ties are
      // the normal case rather than a curiosity — and a row that moves across a
      // page boundary between two requests is one the reader either sees twice or
      // never sees at all. The reasoning, and why the index is deliberately left
      // alone rather than extended with `_id`, is written out at
      // `documentController.sendDocumentPage` and `vaultController`'s own sort.
      .sort({ timestamp: -1, _id: -1 })
      .skip(skip)
      .limit(limit)
      .lean(),
    BackupLog.countDocuments({ userId }),
  ]);

  const totalPages = Math.ceil(total / limit);

  res.status(200).json({
    success: true,
    data: logs,
    pagination: {
      page,
      limit,
      total,
      totalPages,
    },
  });
});

export const changeBackupPassword = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const userId = getUserId(req);
    const body = req.body as BackupChangePasswordInput;

    // Verify current password before allowing backup password change. From the primary,
    // as in `setupBackup`.
    const existingUser = await User.findById(userId).read('primary').select('+authHash');
    if (!existingUser) {
      throw httpErrors.notFound('User not found');
    }

    const isMatch = await bcrypt.compare(body.password, existingUser.authHash);
    if (!isMatch) {
      const failCtx = getRequestContext(req);
      await createAuditLog(
        userId,
        'password_verification_failed',
        { endpoint: 'change_backup_password' },
        failCtx.ip,
        failCtx.userAgent,
      );
      throw httpErrors.unauthorized(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
    }

    // The same guard pair, for the same reason, on the same wrapper — see
    // `setupBackup`. Re-keying backup encryption re-seals the account's vault key
    // under a new backup key, so the request has to say which vault key it
    // sealed, and the write below carries the answer in its own filter.
    await assertVaultNotRotating(userId);
    const resolvedVaultKeyVersion = await resolveVaultKeyVersion(res, userId, body.vaultKeyVersion);
    if (resolvedVaultKeyVersion === null) return;

    const pwSetFields: Record<string, unknown> = {
      'settings.backup.encryptedBWK': body.newEncryptedBWK,
      'settings.backup.bwkIv': body.newBwkIv,
      'settings.backup.bwkTag': body.newBwkTag,
      'settings.backup.bwkSalt': body.newBwkSalt,
    };

    const pwUnsetFields: Record<string, 1> = {};

    if (body.newBwkEncryptedVaultKey && body.newBwkVaultKeyIv && body.newBwkVaultKeyTag) {
      pwSetFields['settings.backup.bwkEncryptedVaultKey'] = body.newBwkEncryptedVaultKey;
      pwSetFields['settings.backup.bwkVaultKeyIv'] = body.newBwkVaultKeyIv;
      pwSetFields['settings.backup.bwkVaultKeyTag'] = body.newBwkVaultKeyTag;
    } else {
      pwUnsetFields['settings.backup.bwkEncryptedVaultKey'] = 1;
      pwUnsetFields['settings.backup.bwkVaultKeyIv'] = 1;
      pwUnsetFields['settings.backup.bwkVaultKeyTag'] = 1;
    }

    const pwUpdateOp: Record<string, unknown> = { $set: pwSetFields };
    if (Object.keys(pwUnsetFields).length > 0) {
      pwUpdateOp.$unset = pwUnsetFields;
    }

    const proven = { authHash: existingUser.authHash, vaultKeyVersion: resolvedVaultKeyVersion };
    const user = await User.findOneAndUpdate(provenBackupWrite(userId, proven), pwUpdateOp, {
      returnDocument: 'after',
    })
      .select('-__v')
      .lean();

    if (!user) {
      await sendSupersededBackupWrite(res, userId, proven, 'change_backup_password');
      return;
    }

    const changeCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'backup_password_changed',
      undefined,
      changeCtx.ip,
      changeCtx.userAgent,
    );

    logger.info('Backup password changed', { userId });

    res.status(200).json({
      success: true,
      message: 'Backup password changed successfully',
    });
  },
);

/**
 * A restore's backup file, parsed and with its skeleton checked: an object whose
 * `items` and `folders`, when present, are bounded arrays of objects. Each row's
 * fields are still unvalidated here; the restore's allowlists decide them row by row.
 */
interface BackupPayload {
  items?: Record<string, unknown>[];
  folders?: Record<string, unknown>[];
}

/** The length of `payload[key]` when the payload is an object and that is an array, else 0. */
function arrayLength(payload: unknown, key: 'items' | 'folders'): number {
  const value: unknown = (payload as Partial<Record<string, unknown>> | null)?.[key];
  return Array.isArray(value) ? value.length : 0;
}

/** What each problem of the structure scan says about a backup file. */
const BACKUP_FILE_REFUSALS: Readonly<Record<JsonStructureProblem, string>> = {
  'too-deep': 'is nested too deeply',
  'too-dense': 'holds too many values',
  'numbered-field': 'uses a number as a field name',
};

/**
 * Parses the restore's `data` string and checks its skeleton against
 * `backupPayloadSchema`, returning the payload AS PARSED (the schema's loose output
 * is a copy and is discarded). Refusals are 400s.
 *
 * Four refusals, in this order: a file nested too deeply or holding too many values
 * to parse safely, malformed JSON, more entries in total than `MAX_IMPORT_ITEMS`
 * (counted before any row is read), and a skeleton that does not match.
 *
 * The first is a SECOND scan of the same request. The parser of the request body saw
 * this file as one string, whose brackets count for nothing there
 * (`utils/jsonStructure.ts`); here that string is parsed in its own right.
 *
 * Called BEFORE the rotation fence and the vault-key lock, never inside them. A
 * malformed or oversized file is the client's error whatever the account's state, so it is
 * answered without reading the account or taking the lock; and the multi-megabyte
 * parse it costs is no longer spent while every other key-changing operation of the
 * account waits. It used to run in the locked span with no shape check, where a
 * payload whose `items` held `null` failed as a 500 and a payload that was not an
 * object at all "restored" nothing successfully.
 *
 * Only the FIRST problem is named, with its path: a file of ten thousand bad rows
 * is not answered with ten thousand sentences.
 */
function parseBackupPayload(data: string): BackupPayload {
  const problem = findJsonStructureProblem(data, LARGE_JSON_LIMITS);
  if (problem !== null) {
    throw httpErrors.badRequest(`Invalid backup data: it ${BACKUP_FILE_REFUSALS[problem]}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch {
    throw httpErrors.badRequest('Invalid backup data: malformed JSON');
  }
  // The entry count comes FIRST, before any row is looked at: it is two array
  // lengths, while the skeleton check below walks every row, so a file of
  // millions of junk entries is refused here for the price of reading them.
  const totalEntries = arrayLength(parsed, 'items') + arrayLength(parsed, 'folders');
  if (totalEntries > MAX_IMPORT_ITEMS) {
    throw httpErrors.badRequest(
      `Restore exceeds the maximum allowed item count (${String(MAX_IMPORT_ITEMS)}). Received ${String(totalEntries)} entries.`,
    );
  }
  const result = backupPayloadSchema.safeParse(parsed);
  if (!result.success) {
    // A failed parse always carries at least one issue; only the first is named.
    const [{ path, message }] = result.error.issues as [z.core.$ZodIssue, ...z.core.$ZodIssue[]];
    throw httpErrors.badRequest(
      path.length > 0
        ? `Invalid backup data at ${path.map(String).join('.')}: ${message}`
        : `Invalid backup data: ${message}`,
    );
  }
  return parsed as BackupPayload;
}

/** True for an error that condemns ONE restored row, and not the restore. */
function isRowDataError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  return (
    err instanceof RestoreRowShapeError ||
    err.name === 'ValidationError' ||
    err.name === 'CastError' ||
    (err as { code?: number }).code === 11000
  );
}

/**
 * How many entries were reported for each reason: what a restore's audit row holds
 * in place of the lists. The lists have one entry per skipped row and stay in the
 * response, where the page reads them; the names here come from a closed set, so
 * the row stays small whatever the file held.
 */
function countByReason<R extends string>(
  entries: readonly { reason: R }[],
): Partial<Record<R, number>> {
  const counts = new Map<R, number>();
  for (const { reason } of entries) counts.set(reason, (counts.get(reason) ?? 0) + 1);
  return Object.fromEntries(counts) as Partial<Record<R, number>>;
}

/** What a completed restore reports, so the lock can be released before it is sent. */
interface RestoreOutcome {
  itemsRestored: number;
  itemsSkipped: number;
  foldersRestored: number;
  foldersSkipped: number;
  itemSkipReasons: IItemSkipReason[];
  folderSkipReasons: IFolderSkipReason[];
  /**
   * Which of this account's folders each backup folder became, straight from the
   * map the item loop files items through. A full backup's documents are filed with
   * it by the client, which has no other way to learn a folder the restore created
   * (a keep-both copy, or a folder this account never had).
   */
  folderIdMap: { backupId: string; folderId: string }[];
}

/**
 * Everything `restoreBackup` does while it holds the per-user vault-key
 * exclusion lock.
 *
 * Split out so that lock can be released BEFORE the response is written rather
 * than after it, which is the ordering `importVault` and `completeUpload` both
 * take: a client that fires its next request the moment this one lands must not
 * race the release round trip and be refused by a span that has already
 * finished. It therefore RETURNS its counts instead of sending them. A refusal
 * still throws — an `httpErrors` throw carries its own status and the `finally`
 * around the call releases the lock on the way past — and the one refusal that
 * is ANSWERED rather than thrown, the recoverable stale-generation 409, returns
 * `null` to say so.
 */
async function restoreUnderRotationLock(
  req: Request,
  userId: string,
  backupPayload: BackupPayload,
): Promise<RestoreOutcome> {
  const body = req.body as RestoreBackupInput;
  const { conflictStrategy } = body;

  // A restore NEVER replaces the caller's vault key. The client re-encrypts every
  // backup row to this account's current vault key before sending, so restore only
  // ever adds/updates rows that are already decryptable under the account's key.
  // That is exactly why it must be fenced during a rotation: the key the client
  // re-encrypted against is the one the rotation is replacing.
  await assertVaultNotRotating(userId);

  const backupItems = backupPayload.items ?? [];
  const backupFolders = backupPayload.folders ?? [];

  // A field sealed to its row (format v2) never arrives here from a client that
  // understands it: that client re-seals every such field before sending, because
  // a row restored under a FRESH id could never open a field bound to its old one.
  // One that does arrive came from a client that could not open it and sent it on
  // unchanged, and on the fresh-id paths below it would be stored unreadable.
  // Refused before anything is counted or written. See `carriesBoundField`.
  if (carriesBoundField(backupItems, backupFolders)) {
    throw httpErrors.conflict(
      'Reload the app, then restore again: this backup holds entries in a newer format than ' +
        'this page understands, and restoring them from it would lose them.',
    );
  }

  // Enforce the per-user item + folder caps against the number of rows this
  // restore will actually INSERT, not the raw backup size. Under skip / overwrite
  // a repeat restore matches prior rows by owned `_id` or `(userId, sourceRefId)`
  // and inserts nothing, so a blunt `existing + backup.length` sum would falsely
  // reject an idempotent repeat restore once it crosses the cap — breaking the
  // "fully idempotent across repeated restores" guarantee. keep_both always mints
  // fresh rows, so there every backup row counts (the growth the cap bounds).
  //
  // These two counts are the WHOLE-restore refusal, answered before anything is
  // written. They are not what holds the caps: a create from another endpoint can
  // land between them and the inserts below. Every insert reserves its row in the
  // account's counters in one conditional write (`createCountedRow`, F-15), so a
  // row that no longer fits is skipped as `storage_limit` rather than stored past
  // the cap.
  const existingItemCount = await VaultItem.countDocuments({ userId });
  const netNewItems = await countNetNewRestoreRows(backupItems, conflictStrategy, async (ids) => {
    const objectIds = ids.map((id) => new mongoose.Types.ObjectId(id));
    const [owned, bySourceRef] = await Promise.all([
      VaultItem.find({ userId, _id: { $in: objectIds } })
        .select('_id')
        .lean(),
      VaultItem.find({ userId, sourceRefId: { $in: ids } })
        .select('sourceRefId')
        .lean(),
    ]);
    const matched = new Set<string>();
    for (const r of owned) matched.add(String(r._id));
    for (const r of bySourceRef) {
      if (typeof r.sourceRefId === 'string') matched.add(r.sourceRefId);
    }
    return matched;
  });
  if (existingItemCount + netNewItems > MAX_ITEMS_PER_USER) {
    throw httpErrors.badRequest(
      `Restore would exceed the per-user item limit (${String(MAX_ITEMS_PER_USER)}). You currently have ${String(existingItemCount)} items and this restore would add ${String(netNewItems)}.`,
    );
  }

  const existingFolderCount = await Folder.countDocuments({ userId });
  const netNewFolders = await countNetNewRestoreRows(
    backupFolders,
    conflictStrategy,
    async (ids) => {
      const objectIds = ids.map((id) => new mongoose.Types.ObjectId(id));
      const [owned, bySourceRef] = await Promise.all([
        Folder.find({ userId, _id: { $in: objectIds } })
          .select('_id')
          .lean(),
        Folder.find({ userId, sourceRefId: { $in: ids } })
          .select('sourceRefId')
          .lean(),
      ]);
      const matched = new Set<string>();
      for (const r of owned) matched.add(String(r._id));
      for (const r of bySourceRef) {
        if (typeof r.sourceRefId === 'string') matched.add(r.sourceRefId);
      }
      return matched;
    },
  );
  if (existingFolderCount + netNewFolders > MAX_FOLDERS_PER_USER) {
    throw httpErrors.badRequest(
      `Restore would exceed the per-user folder limit (${String(MAX_FOLDERS_PER_USER)}). You currently have ${String(existingFolderCount)} folders and this restore would add ${String(netNewFolders)}.`,
    );
  }

  // The vault-key generation, checked HERE rather than beside the fence at the
  // top of the handler, and this is the last statement before the first write.
  // Between the two lie the format gate and four collection scans for the
  // net-new counts — hundreds of milliseconds in
  // which a rotation can commit and leave every row below sealed under a key
  // the account has already replaced. The exclusion lock the caller holds is what
  // makes that span atomic rather than merely short.
  //
  // `assertVaultKeyVersion` and NOT `resolveVaultKeyVersion`, because the helper
  // ANSWERS the 409 where it is called and that would be inside the lock's span.
  // The throw is rendered by the caller, after its `finally` has released: a
  // response written under the lock invites the client to retry into a lock that
  // has not been let go of yet and be told a finished request is "already in
  // progress".
  await assertVaultKeyVersion(userId, body.vaultKeyVersion);

  let itemsRestored = 0;
  let itemsSkipped = 0;
  let foldersRestored = 0;
  let foldersSkipped = 0;
  const itemSkipReasons: IItemSkipReason[] = [];
  const folderSkipReasons: IFolderSkipReason[] = [];

  // Map old folder IDs to new folder IDs (used by keep_both to remap item folderIds)
  const folderIdMap = new Map<string, string>();

  // Restore folders first (items may reference them)
  if (backupFolders.length > 0) {
    // Only `_id` (owned-row identity) and `sourceRefId` (restore provenance) are
    // read from these rows — the conflict strategy is applied with a targeted
    // write, never from the fetched document — so project away everything else.
    // A full fetch would pull each folder's encrypted name/IV/tag into memory for
    // no reason, on a request that already holds a multi-MB backup payload.
    const existingFolders = await Folder.find({ userId }).select('_id sourceRefId').lean();
    const existingFolderIds = new Set(existingFolders.map((f) => String(f._id)));

    // Provenance index for idempotent REPEAT restores. A prior restore stamps
    // every FRESH row with `sourceRefId = the backup row's original _id`. On a
    // second restore of the same backup (cross-account, or same-account after a
    // permanent delete) that backup ref id is no longer owned by `_id`, but it
    // still matches a row's `sourceRefId` — so we can apply the conflict strategy
    // against THAT row instead of inserting a duplicate. `_id`-owned matching
    // (below) always takes precedence; this is the fallback. Non-unique index →
    // a keep_both duplicate may share a sourceRefId; the last write wins here,
    // which is deterministic per fetch and acceptable (keep_both is intentional
    // duplication, so which row skip/overwrite lands on does not matter).
    const existingFolderBySourceRef = new Map<string, (typeof existingFolders)[number]>();
    for (const f of existingFolders) {
      if (typeof f.sourceRefId === 'string') {
        existingFolderBySourceRef.set(f.sourceRefId, f);
      }
    }

    for (const folder of backupFolders) {
      const rawId = folder._id;
      const folderId = backupRowId(rawId) ?? new mongoose.Types.ObjectId().toString();
      // Resolve the row this backup folder maps onto, in precedence order:
      //   1. owned by `_id` (the strongest identity — the user's own live row);
      //   2. else a prior-restored row matched by `(userId, sourceRefId)`.
      // `targetFolderId` is the REAL `_id` to apply the conflict strategy against
      // (for an owned match it equals `folderId`; for a sourceRefId match it is
      // the prior row's own `_id`, which differs from the backup ref). `undefined`
      // means no existing row → fresh-insert with a new `_id`.
      const ownedByBackupId = existingFolderIds.has(folderId);
      const srcMatchedFolder = ownedByBackupId
        ? undefined
        : existingFolderBySourceRef.get(folderId);
      const targetFolderId = ownedByBackupId
        ? folderId
        : srcMatchedFolder
          ? String(srcMatchedFolder._id)
          : undefined;

      const sanitizedFolder = pickAllowedFields(folder, ALLOWED_FOLDER_FIELDS);
      // A position of -0 is stored as a double where every other is an int32; it
      // is 0 (the folder schemas normalise it the same way for every other write).
      if (typeof sanitizedFolder.sortOrder === 'number') {
        sanitizedFolder.sortOrder = sanitizedFolder.sortOrder + 0;
      }

      // Drop a malformed parentId up front so an un-castable value can't throw a
      // CastError and abort the restore — the primary goal of this sanitization,
      // mirroring the item loop's folderId handling. On the create paths (fresh
      // insert / keep_both duplicate) the folder is stored without a parent; on
      // the overwrite path the stripped value is simply ignored (a bare
      // `$set: undefined` is dropped by Mongoose), so an existing folder keeps
      // its current parent rather than being yanked to the root by corrupt
      // backup data — exactly how the item loop treats a stripped folderId on
      // overwrite. A valid-but-dangling parentId is separately cleared by the
      // post-loop cleanup below.
      if (
        sanitizedFolder.parentId !== undefined &&
        backupRowId(sanitizedFolder.parentId) === undefined
      ) {
        sanitizedFolder.parentId = undefined;
      }

      // Each folder write is guarded so one bad row never aborts the whole
      // restore: a value of the wrong shape (`boundedRestoreRow`), or a
      // residual persistence-layer data error — a ValidationError
      // (missing/over-length required field), a CastError, or an E11000 (no
      // unique index but `_id` remains on folders, and every insert below mints
      // a fresh one, so that is a race, not a shape a backup can carry) — skips
      // just that folder as `invalid_folder_data`, mirroring the item loop.
      // Anything else (a transient DB failure) still propagates and fails the
      // request. A backup's `searchHash` (an earlier release wrote one) is not in
      // ALLOWED_FOLDER_FIELDS, so it never reaches a write.
      // Set when the matched folder was deleted by another request while this
      // restore ran: it is gone, so nothing may be filed under it any more.
      let matchedFolderGone = false;
      if (targetFolderId !== undefined && conflictStrategy === 'skip') {
        foldersSkipped++;
        folderSkipReasons.push({ folderId, reason: 'conflict_skipped' });
        // Record backupRefId -> the existing row's real id so any restored
        // child that references this backup id remaps onto the kept row.
        folderIdMap.set(folderId, targetFolderId);
        continue;
      }
      try {
        // Every write below takes this row, never the one above: see `utils/restoreRow.ts`.
        const folderRow = boundedRestoreRow(sanitizedFolder);
        if (targetFolderId !== undefined) {
          // `targetFolderId` (narrowed to string) is the real `_id` of the matched
          // row — owned by backup id, or a prior-restored row keyed by sourceRefId.
          const matchedFolderId = targetFolderId;
          if (conflictStrategy === 'overwrite') {
            // Through the byte quota (F-24): pinned on the row it measured, and
            // refused (skipped as `storage_limit`) when the growth does not fit.
            const overwritten = await updateCountedRow({
              kind: 'folder',
              userId,
              id: matchedFolderId,
              update: { $set: { ...folderRow, userId } },
            });
            if (overwritten) {
              foldersRestored++;
              // The overwrite writes `parentId` from the raw backup row (a backup
              // ref id), so this row now needs the post-loop remap too — record it.
              folderIdMap.set(folderId, matchedFolderId);
              continue;
            }
            // The matched folder was deleted by another request while this restore
            // ran: the backup's folder comes back as a new one, created below.
            matchedFolderGone = true;
          }
          // keep_both: create a new folder with a new _id and record the mapping.
          // Duplication is keep_both's contract, so this fires even for a
          // sourceRefId match. Stamp `sourceRefId = folderId` so a later restore
          // recognizes this row.
          const duplicate = { ...folderRow, userId, sourceRefId: folderId };
          const newFolder = await createCountedRow('folder', userId, duplicate, () =>
            Folder.create(duplicate),
          );
          folderIdMap.set(folderId, String(newFolder._id));
          foldersRestored++;
        } else {
          // NEW to this user: either a folder deleted since the backup was made,
          // or a foreign _id from a cross-account backup. NEVER reuse the backup's
          // _id here — MongoDB `_id` is globally unique across the whole
          // collection, so a backup id that belongs to ANOTHER account (or was
          // already restored once) would throw E11000 and — via the outer guard —
          // silently drop this folder. Mint a fresh _id (omit `_id` so Mongoose
          // generates one) and stamp `sourceRefId = folderId` (the backup ref id)
          // so a REPEAT restore of the same backup recognizes this row by
          // `(userId, sourceRefId)` instead of duplicating it. Record backupRefId
          // -> newId so child folders and items that referenced the backup id are
          // rewired by the remap below.
          const fresh = { ...folderRow, userId, sourceRefId: folderId };
          const newFolder = await createCountedRow('folder', userId, fresh, () =>
            Folder.create(fresh),
          );
          folderIdMap.set(folderId, String(newFolder._id));
          foldersRestored++;
        }
      } catch (err: unknown) {
        if (err instanceof VaultQuotaExceededError || err instanceof VaultRowLimitError) {
          // No room in the account's storage quota for this folder, or none left
          // under the folder cap (a folder another request created while this
          // restore ran took the last place the count above saw free; the cap is
          // decided per row, atomically, F-15). When the backup's folder matched
          // one the account already has (an overwrite, or the duplicate a keep-both
          // would have added), that folder is still mapped, so the rows that name it
          // are filed there; only a folder that would have been new leaves them
          // unfiled, as does one that was deleted meanwhile.
          if (targetFolderId !== undefined && !matchedFolderGone) {
            folderIdMap.set(folderId, targetFolderId);
          }
          foldersSkipped++;
          folderSkipReasons.push({ folderId, reason: 'storage_limit' });
          continue;
        }
        if (!isRowDataError(err)) throw err;
        foldersSkipped++;
        folderSkipReasons.push({ folderId, reason: 'invalid_folder_data' });
        logger.warn('Skipped malformed backup folder during restore', {
          userId,
          folderId,
          error: err instanceof Error ? err.message : 'unknown',
        });
      }
    }

    // Remap parentIds for every RESTORE-MANAGED folder. `folderIdMap` maps each
    // backup ref id -> the resulting real `_id` for EVERY branch this restore
    // touched: fresh inserts and keep_both duplicates (backupRefId -> a fresh id),
    // AND — since Phase 4 — owned `_id` and sourceRefId matches (backupRefId -> an
    // EXISTING row's id, sometimes an identity mapping where the two are equal).
    // A restored/overwritten folder is stored with its raw backup parentId (a
    // backup ref id); once the parent's resulting id is known, point the child at
    // it.
    //
    // SCOPED, not global: the remap only touches folders whose `_id` is in
    // `folderIdMap.values()` — i.e. rows this restore created OR matched. A folder
    // the user created by hand outside any restore is never a map value (its id
    // corresponds to no backup ref), so it can never be re-parented here; an
    // unscoped updateMany would instead silently relocate such live children under
    // a restored folder. Identity mappings (owned same-account skip/overwrite,
    // where backupRefId === real id) are SKIPPED below: rewriting a parentId to
    // the value it already holds is a pure no-op, and skipping avoids a redundant
    // write per owned folder. A non-identity match only ever maps a backup ref id
    // (foreign / previously-restored) to a real id; an owned folder's live
    // parentId is always a real owned id, so it can never equal such a key and is
    // never wrongly relocated. The remap runs after all folder writes, so it
    // resolves child-before-parent orderings; map values never appear as map keys,
    // so it cannot cascade.
    if (folderIdMap.size > 0) {
      const newFolderObjectIds = [...folderIdMap.values()].map(
        (id) => new mongoose.Types.ObjectId(id),
      );
      for (const [oldId, newId] of folderIdMap) {
        if (oldId === newId) continue; // identity mapping — nothing to rewrite
        await Folder.updateMany(
          {
            userId,
            _id: { $in: newFolderObjectIds },
            parentId: new mongoose.Types.ObjectId(oldId),
          },
          { $set: { parentId: new mongoose.Types.ObjectId(newId) } },
        );
      }
    }

    // Validate parentIds — clear any that reference non-existent folders
    const restoredFolderIds = new Set(
      (await Folder.find({ userId }).select('_id').lean()).map((f) => String(f._id)),
    );
    await Folder.updateMany(
      {
        userId,
        parentId: {
          $exists: true,
          $nin: [...restoredFolderIds].map((id) => new mongoose.Types.ObjectId(id)),
        },
      },
      { $unset: { parentId: 1 } },
    );

    // Defense-in-depth against a tampered backup planting a self-referential
    // parentId (folder.parentId === folder._id). The dangling cleanup above
    // cannot catch it — the id IS a valid folder — yet it would loop any tree
    // walker (sidebar render, depth checks). Clear any self-parent for this user.
    // Global like the dangling cleanup: it only ever touches already-broken data.
    await Folder.updateMany(
      { userId, $expr: { $eq: ['$parentId', '$_id'] } },
      { $unset: { parentId: 1 } },
    );

    // Defense-in-depth against a tampered backup planting a MULTI-folder cycle
    // (A.parentId=B, B.parentId=A, or a longer A→B→C→A loop). The self-parent
    // guard above only catches a 1-cycle; in a 2+-folder cycle every folder
    // points at a real, existing folder, so neither the dangling cleanup nor the
    // self-parent guard touches it — yet it loops any tree walker (sidebar
    // render, depth checks). Break it with a GLOBAL sweep over ALL of the user's
    // folders, matching the deliberately-global dangling/self-parent sweeps
    // above. Every restore-managed folder (skip / overwrite / keep_both / fresh)
    // is recorded in folderIdMap, so a folderIdMap-scoped candidate set would in
    // practice catch the same cycles — any cycle this restore can create includes
    // at least one folder whose parentId it wrote, and that folder is always a
    // folderIdMap value. The sweep is global anyway for consistency with the
    // adjacent sweeps and as defense-in-depth (it also breaks any cycle among
    // folders NOT in folderIdMap), which is cheap and safe because it only ever
    // touches already-broken data.
    //
    // The predicate is self-membership ONLY (`hasCycle` → the folder appears in
    // its own ancestor chain), NEVER `depth >= MAX_FOLDER_NESTING_DEPTH`: a
    // legitimate acyclic chain can reach the maximum nesting depth without being
    // cyclic, and a depth check would wrongly detach a valid maximum-depth leaf.
    //
    // Break cycles ITERATIVELY — clear ONE offending parentId, then re-evaluate.
    // A single pass that cleared every currently-flagged folder would detach
    // BOTH edges of a 2-cycle (flattening the pair); clearing one edge at a time
    // leaves the pair as an acyclic child→parent chain. Clearing a parentId can
    // never create a new cycle, so every pass makes progress and the loop is
    // bounded by the parented-folder count (each cleared edge strictly shrinks
    // that set); it exits the moment a full pass finds no cycle. Only folders
    // that HAVE a parentId can be in a cycle, so the scan is confined to those.
    let brokeEdge = true;
    while (brokeEdge) {
      brokeEdge = false;
      const parentedFolders = await Folder.find({ userId, parentId: { $exists: true } })
        .select('_id')
        .lean();
      for (const candidate of parentedFolders) {
        if (await hasCycle(String(candidate._id), userId)) {
          await Folder.updateOne({ _id: candidate._id, userId }, { $unset: { parentId: 1 } });
          brokeEdge = true;
          break;
        }
      }
    }
  }

  // Restore vault items
  if (backupItems.length > 0) {
    // Include trashed items to avoid E11000 duplicate key errors when items exist
    // in trash. The loop below reads exactly three fields off these rows — `_id`
    // (owned-row identity), `sourceRefId` (restore provenance) and `deletedAt`
    // (the trashed auto-restore branch) — so project away the rest. Without this,
    // a vault at the 10,000-item cap pulls every `encryptedData` blob (up to
    // MAX_ENCRYPTED_DATA_LENGTH each) into memory purely to read an id, on the one
    // request that is already holding a multi-MB backup payload and its parse.
    const existingItems = await VaultItem.find({ userId })
      .select('_id sourceRefId deletedAt')
      .lean();
    const existingItemMap = new Map(existingItems.map((i) => [String(i._id), i]));

    // Provenance index for idempotent REPEAT restores (mirrors the folder index
    // above): a prior restore stamps each fresh item with `sourceRefId = the
    // backup row's original _id`, so a second restore matches it by
    // `(userId, sourceRefId)` instead of duplicating. `_id`-owned matching takes
    // precedence; this is the fallback.
    const existingItemBySourceRef = new Map<string, (typeof existingItems)[number]>();
    for (const i of existingItems) {
      if (typeof i.sourceRefId === 'string') {
        existingItemBySourceRef.set(i.sourceRefId, i);
      }
    }

    // Build set of currently valid user folder IDs (post-restore). Includes
    // any folders newly created during the keep_both branch (their target
    // remap IDs are already inside the user's collection by this point, but
    // we union folderIdMap.values() defensively to keep the contract explicit).
    const validFolderIds = new Set(
      (await Folder.find({ userId }).select('_id').lean()).map((f) => String(f._id)),
    );
    for (const newId of folderIdMap.values()) {
      validFolderIds.add(newId);
    }

    for (const item of backupItems) {
      // Validate itemType is a recognized enum value
      const itemType = typeof item.itemType === 'string' ? item.itemType : '';
      if (!(ITEM_TYPES as readonly string[]).includes(itemType)) {
        // Never the file's own text: what is not a row id is reported as unknown.
        const skipId = backupRowId(item._id) ?? 'unknown';
        itemsSkipped++;
        itemSkipReasons.push({ itemId: skipId, reason: 'invalid_item_type' });
        continue;
      }

      // Validate required encryption fields are present and non-empty
      const encryptedData = typeof item.encryptedData === 'string' ? item.encryptedData : '';
      const dataIv = typeof item.dataIv === 'string' ? item.dataIv : '';
      const dataTag = typeof item.dataTag === 'string' ? item.dataTag : '';
      const encryptedName = typeof item.encryptedName === 'string' ? item.encryptedName : '';
      const nameIv = typeof item.nameIv === 'string' ? item.nameIv : '';
      const nameTag = typeof item.nameTag === 'string' ? item.nameTag : '';
      if (!encryptedData || !dataIv || !dataTag || !encryptedName || !nameIv || !nameTag) {
        const skipId = backupRowId(item._id) ?? 'unknown';
        itemsSkipped++;
        itemSkipReasons.push({ itemId: skipId, reason: 'missing_encryption_fields' });
        continue;
      }

      const rawId = item._id;
      const itemId = backupRowId(rawId) ?? new mongoose.Types.ObjectId().toString();
      // Resolve the row this backup item maps onto, owned-by-`_id` first, then a
      // prior-restored row by `(userId, sourceRefId)`. When matched, the conflict
      // strategy is applied against the matched row's real `_id` (equal to `itemId`
      // for an owned match; the prior row's own id for a sourceRefId match — see
      // `matchedItemId` below). No match → fresh-insert with a new `_id`.
      const ownedItem = existingItemMap.get(itemId);
      const srcMatchedItem = ownedItem ? undefined : existingItemBySourceRef.get(itemId);
      const existingItem = ownedItem ?? srcMatchedItem;
      const isTrashed = existingItem?.deletedAt != null;

      const sanitizedItem = pickAllowedFields(item, ALLOWED_ITEM_FIELDS);

      // A folder reference that is not a string id is no reference: Mongoose would
      // cast an object such as `{"_id": "<24 hex>"}` to that id, filing the item
      // under a folder nothing below validated.
      if (
        sanitizedItem.folderId !== undefined &&
        backupRowId(sanitizedItem.folderId) === undefined
      ) {
        sanitizedItem.folderId = undefined;
      }

      // Remap folderId if a new folder was created during keep_both
      if (typeof sanitizedItem.folderId === 'string' && folderIdMap.has(sanitizedItem.folderId)) {
        sanitizedItem.folderId = folderIdMap.get(sanitizedItem.folderId);
      }

      // Strip folderId values that don't belong to the user's existing folders.
      // A tampered backup file could otherwise plant arbitrary ObjectIds in
      // folderId, leaving items pointing at non-existent or other-user folders.
      // Listing queries scope by userId so it isn't an IDOR escalation, but
      // the dangling reference would surface in the UI as "unknown folder".
      if (
        typeof sanitizedItem.folderId === 'string' &&
        !validFolderIds.has(sanitizedItem.folderId)
      ) {
        sanitizedItem.folderId = undefined;
      }

      if (existingItem && !isTrashed && conflictStrategy === 'skip') {
        itemsSkipped++;
        itemSkipReasons.push({ itemId, reason: 'conflict_skipped' });
        continue;
      }

      // Each per-item write is guarded so one bad row never aborts the whole
      // restore. Only a row of the wrong shape (`boundedRestoreRow`) and
      // persistence-layer rejections (Mongoose ValidationError —
      // e.g. an over-length encrypted field — or an E11000 duplicate key from a
      // tampered/legacy backup) are swallowed as a skip; any other error
      // (e.g. a transient DB failure) still propagates and fails the request.
      try {
        // Every write below takes this row, never the one above: see `utils/restoreRow.ts`.
        const itemRow = boundedRestoreRow(sanitizedItem);
        // Set when the matched row was permanently deleted by another request
        // while this restore ran: the backup row then comes back as a new one.
        let matchedRowGone = false;
        if (existingItem) {
          // The real `_id` of the matched row — owned by backup id, or a
          // prior-restored row keyed by sourceRefId.
          const matchedItemId = String(existingItem._id);
          if (isTrashed) {
            // Item exists in trash — auto-restore by updating its data and
            // clearing deletedAt, REGARDLESS of conflictStrategy. Surface this
            // override as a skip reason so the client can warn the user that
            // their `skip`/`keep_both` selection did not apply to trashed
            // entries.
            const restored = await updateCountedRow({
              kind: 'item',
              userId,
              id: matchedItemId,
              update: { $set: { ...itemRow, userId }, $unset: { deletedAt: 1 } },
            });
            if (restored) {
              itemsRestored++;
              itemSkipReasons.push({ itemId, reason: 'trashed_auto_restored' });
              continue;
            }
            matchedRowGone = true;
          } else if (conflictStrategy === 'overwrite') {
            const overwritten = await updateCountedRow({
              kind: 'item',
              userId,
              id: matchedItemId,
              update: { $set: { ...itemRow, userId } },
            });
            if (overwritten) {
              itemsRestored++;
              continue;
            }
            matchedRowGone = true;
          } else {
            // keep_both: create a new item with a new _id. Duplication is its
            // contract, so this fires even for a sourceRefId match. Stamp
            // `sourceRefId = itemId` so a later restore recognizes this row.
            const duplicate = { ...itemRow, userId, sourceRefId: itemId };
            await createCountedRow('item', userId, duplicate, () => VaultItem.create(duplicate));
            itemsRestored++;
          }
        }
        if (!existingItem || matchedRowGone) {
          // NEW to this user: an item deleted since the backup, or a foreign _id
          // from a cross-account backup. Mint a fresh _id (omit `_id`) — never
          // reuse the backup's globally-unique _id, which may belong to another
          // account and would throw E11000, silently dropping this item. VaultItem
          // has no unique index besides _id, so a Mongo-minted _id cannot collide.
          // Stamp `sourceRefId = itemId` (the backup ref id) so a REPEAT restore of
          // the same backup recognizes this row by `(userId, sourceRefId)` instead
          // of duplicating it.
          const fresh = { ...itemRow, userId, sourceRefId: itemId };
          await createCountedRow('item', userId, fresh, () => VaultItem.create(fresh));
          itemsRestored++;
        }
      } catch (err: unknown) {
        if (err instanceof VaultQuotaExceededError || err instanceof VaultRowLimitError) {
          // No room in the account's storage quota for this row, or none left under
          // the item cap (a row another request created while this restore ran took
          // the last place the count above saw free; the cap is decided per row,
          // atomically, F-15). The rest of the restore goes on: a later row may
          // fit, or shrink one already stored.
          itemsSkipped++;
          itemSkipReasons.push({ itemId, reason: 'storage_limit' });
          continue;
        }
        // Data-quality rejections are skipped per-item (`isRowDataError`):
        //   • RestoreRowShapeError — a list past its limit, or a list or object
        //     where the row holds a single value; refused before the model sees it
        //   • ValidationError — a failed model validator (over-length field, etc.)
        //   • CastError — an un-castable field (e.g. a malformed passwordHistory
        //     `changedAt` date in a tampered/legacy backup; the update path
        //     surfaces this as a bare CastError rather than a ValidationError)
        //   • E11000 — a duplicate key. With fresh _id minting on the insert path
        //     this is now unreachable for items: VaultItem has no unique index
        //     besides the Mongo-minted _id, and two backup rows sharing an _id each
        //     get a distinct fresh one. Kept defensively (races / future indexes).
        // Anything else (a transient DB failure, etc.) still propagates and
        // fails the request — we never want to silently swallow infra errors.
        if (!isRowDataError(err)) throw err;
        itemsSkipped++;
        itemSkipReasons.push({ itemId, reason: 'invalid_item_data' });
        logger.warn('Skipped malformed backup item during restore', {
          userId,
          itemId,
          error: err instanceof Error ? err.message : 'unknown',
        });
      }
    }
  }

  return {
    itemsRestored,
    itemsSkipped,
    foldersRestored,
    foldersSkipped,
    itemSkipReasons,
    folderSkipReasons,
    folderIdMap: Array.from(folderIdMap, ([backupId, folderId]) => ({ backupId, folderId })),
  };
}

/**
 * `POST /backup/restore` — add the backup's rows to this account, under the
 * vault key the client re-encrypted them with.
 *
 * ## Why this handler is a lock and (almost) nothing else
 *
 * The work is in {@link restoreUnderRotationLock}; what is here is the span that
 * work has to be atomic over, preceded by the one thing that needs no account
 * state at all: parsing the file, counting its entries and checking its skeleton
 * ({@link parseBackupPayload}), which refuses a malformed or oversized file with a
 * 400 before the lock is taken. A restore's vault-key checks are reads, and the
 * distance from them to the first row written is the format gate and four counted
 * collection scans — long enough for a
 * rotation to raise its fence, enumerate an account these rows are not yet part
 * of, and commit. Every row the restore then writes is sealed under the key that
 * rotation has just replaced: stranded on arrival, unreadable afterwards, and
 * silent at the time. `bulkReEncrypt` takes this same lock before it raises that
 * fence, so holding it here means the two exclude each other outright rather
 * than merely rarely interleaving.
 *
 * A conditional filter — the mechanism the master-password change uses instead —
 * cannot do the job here: the writes are inserts into two other collections and
 * there is nothing on them to condition on the account's generation.
 *
 * The lock is taken BEFORE the fence read inside, which is the order
 * `acquireVaultRotationLock` documents, and released in a `finally` on every
 * path including a refusal — a leaked one is a five-minute outage on rotation,
 * import, restore, document completion and the master-password change at once.
 */
export const restoreBackup = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { conflictStrategy, data } = req.body as RestoreBackupInput;

  // The file's shape is the client's business and is settled first, before the
  // lock below and the fence inside it. See `parseBackupPayload`.
  const backupPayload = parseBackupPayload(data);

  const rotationLockId = await acquireVaultRotationLock(userId);
  let outcome: RestoreOutcome | undefined;
  let staleVaultKey: StaleVaultKeyError | null = null;
  try {
    outcome = await restoreUnderRotationLock(req, userId, backupPayload);
  } catch (error) {
    // Caught NARROWLY, by type, and OUTSIDE the span: rendering it inside would
    // put the response on the wire while the lock is still held. A blanket catch
    // would turn any failure in there — a dropped connection, a timeout — into a
    // 409 saying the key was rotated, which is both false and unactionable.
    if (!(error instanceof StaleVaultKeyError)) throw error;
    staleVaultKey = error;
  } finally {
    await releaseVaultRotationLock(userId, rotationLockId);
  }
  if (staleVaultKey !== null) {
    sendStaleVaultKey(res, staleVaultKey);
    return;
  }
  // Unreachable with no outcome: the only way out of the span without one is the
  // refusal answered above, and every other failure was rethrown.
  if (outcome === undefined) return;

  const restoreCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'backup_restored',
    {
      itemsRestored: outcome.itemsRestored,
      itemsSkipped: outcome.itemsSkipped,
      foldersRestored: outcome.foldersRestored,
      foldersSkipped: outcome.foldersSkipped,
      conflictStrategy,
      ...(outcome.itemSkipReasons.length > 0
        ? { itemSkipCounts: countByReason(outcome.itemSkipReasons) }
        : {}),
      ...(outcome.folderSkipReasons.length > 0
        ? { folderSkipCounts: countByReason(outcome.folderSkipReasons) }
        : {}),
    },
    restoreCtx.ip,
    restoreCtx.userAgent,
  );

  logger.info('Backup restored', {
    userId,
    itemsRestored: outcome.itemsRestored,
    itemsSkipped: outcome.itemsSkipped,
    foldersRestored: outcome.foldersRestored,
    foldersSkipped: outcome.foldersSkipped,
  });

  res.status(200).json({
    success: true,
    message: 'Backup restored successfully',
    data: {
      itemsRestored: outcome.itemsRestored,
      itemsSkipped: outcome.itemsSkipped,
      foldersRestored: outcome.foldersRestored,
      foldersSkipped: outcome.foldersSkipped,
      itemSkipReasons: outcome.itemSkipReasons,
      folderSkipReasons: outcome.folderSkipReasons,
      folderIdMap: outcome.folderIdMap,
    },
  });
});
