import cron, { type ScheduledTask } from 'node-cron';
import { createModuleLogger } from '../utils/logger.js';
import { User } from '../models/User.js';
import { VaultItem } from '../models/VaultItem.js';
import { Folder } from '../models/Folder.js';
import { BackupLog } from '../models/BackupLog.js';
import { sendEmail, escapeHtml, isEmailConfigured } from '../utils/email.js';
import { config } from '../config/index.js';
import { APP_VERSION, maskEmail } from '@hvault/shared';
import { acquireJobLock, releaseJobLock } from '../utils/jobLock.js';
import { trackJob } from '../utils/jobTracker.js';
import { estimateItemJsonSize, estimateFolderJsonSize } from '../utils/sizeEstimator.js';
import { EXPORTED_ROW_PROJECTION, ROW_CURSOR_BATCH_SIZE, forEachRow } from '../utils/jsonStream.js';
import { collectDocumentSummary, type DocumentSummary } from '../utils/documentSummary.js';
import { acquireWithin, heavyResponseSemaphore } from '../utils/heavyResponseBudget.js';
import {
  BackupKeyStateError,
  assertBackupKeyStateUnchanged,
  captureBackupKeyState,
  type BackupFileKeys,
} from '../utils/backupKeyState.js';
import { vaultKeyVersionOf } from '../utils/controllerHelpers.js';
import { claimOutboundMail } from '../utils/outboundMailBudget.js';
import {
  confirmedRecipientsFor,
  currentRecipientsFor,
  noteBackupDelivered,
  recordUndeliverableBackup,
  type UndeliverableReason,
} from '../utils/backupRecipients.js';
import { recordJobAuditEntries } from '../services/auditService.js';
import type { IBackupRecipientDoc } from '../models/User.js';

const logger = createModuleLogger('jobs/backup');

interface BackupPayload extends BackupFileKeys {
  version: string;
  formatVersion: number;
  timestamp: string;
  encryptionVersion: number;
  items: unknown[];
  folders: unknown[];
  itemCount: number;
  /**
   * The documents this backup does NOT contain — see `utils/documentSummary.ts`.
   * Carried by the SCHEDULED payload as well as the manual one, because a
   * breadcrumb only the download had would leave the backup most users actually
   * receive silently incomplete.
   */
  documentSummary: DocumentSummary;
}

/**
 * How long one account's scheduled backup waits for a heavy-response slot before it
 * is recorded as failed and the run moves on (5 minutes). Bounded so a burst of
 * downloads cannot stall the whole run past its 30-minute lock. A plain object so a
 * test can shorten it; nothing in production writes to it.
 */
/** Thrown out of a size walk the moment the estimate passes the limit, to stop it. */
class BackupTooLargeError extends Error {
  constructor() {
    super('Backup file exceeds maximum size limit');
    this.name = 'BackupTooLargeError';
  }
}

export const SCHEDULED_BACKUP_SLOT_POLICY = { waitMs: 5 * 60 * 1000 };

type ScheduledUser = Parameters<typeof buildAndMailBackup>[0];

/**
 * One account's scheduled backup, inside one of the process's heavy-response slots:
 * the same budget the download, the export and the manual trigger are admitted
 * through, because this builds the same whole-vault document. It waits for a slot
 * (a job has no request to refuse) for at most {@link SCHEDULED_BACKUP_SLOT_POLICY}.
 */
async function processUserBackup(user: ScheduledUser): Promise<void> {
  // Who may receive it is decided BEFORE a slot is taken: a run that can mail
  // nobody is recorded without reading the vault or holding a slot another
  // account's backup is waiting for.
  if (confirmedRecipientsFor(user).length === 0) {
    const userId = String(user._id);
    logger.info(`Backup for user ${userId} not sent: no recipient has confirmed`);
    await recordUndeliverableOrLog(userId, 'no_confirmed_recipient');
    return;
  }
  const release = await acquireWithin(heavyResponseSemaphore, SCHEDULED_BACKUP_SLOT_POLICY.waitMs);
  if (release === null) {
    const userId = String(user._id);
    logger.warn(`Backup for user ${userId} skipped: no heavy-response slot became free in time`);
    await recordFailedRun(
      userId,
      'The server was busy with other backups; it will retry at the next schedule',
      [],
    ).catch((_e: unknown) => {
      /* best effort */
    });
    return;
  }
  try {
    await buildAndMailBackup(user);
  } finally {
    release();
  }
}

/**
 * Records a scheduled run that mails nothing (see `recordUndeliverableBackup`),
 * with the audit row written the way jobs write theirs.
 */
function recordUndeliverable(userId: string, reason: UndeliverableReason): Promise<void> {
  return recordUndeliverableBackup(userId, reason, (metadata) =>
    recordJobAuditEntries([
      {
        userId,
        action: 'backup_failed',
        metadata,
        ipAddress: 'system',
        userAgent: 'system/backup-scheduler',
      },
    ]),
  );
}

/** {@link recordUndeliverable} where nothing further up could report its failure. */
async function recordUndeliverableOrLog(
  userId: string,
  reason: UndeliverableReason,
): Promise<void> {
  await recordUndeliverable(userId, reason).catch((err: unknown) => {
    logger.error(`Could not record the undeliverable backup of user ${userId}: ${String(err)}`);
  });
}

/**
 * The failed history row of a run that ended before its keys were checked a last time,
 * unless the account's erasure has begun since the run read it: the row names the
 * recipients and would outlive the account.
 */
async function recordFailedRun(
  userId: string,
  errorMessage: string,
  sentTo: string[],
): Promise<void> {
  if ((await User.exists({ _id: userId, deletionPending: { $ne: true } })) === null) return;
  await BackupLog.create({ userId, status: 'failed', errorMessage, sentTo, timestamp: new Date() });
}

async function buildAndMailBackup(user: {
  _id: unknown;
  email: string;
  emailVerified?: boolean;
  /** The generation the run read; the key material itself is NOT taken from here. */
  vaultKeyVersion?: number;
  settings: { backup: { enabled: boolean; backupRecipients?: IBackupRecipientDoc[] } };
}): Promise<void> {
  const userId = String(user._id);
  // The ONE recipient rule the manual trigger uses too: confirmed entries only, the
  // account's own verified address when there is no list, and NEVER the account
  // address as a stand-in for a list nobody on has confirmed.
  let emails = confirmedRecipientsFor(user);

  try {
    // The keys the file bundles, read now that the slot is held (the account was read
    // when the run started). A key rotated in between ends this run: the owner is
    // told, rather than mailed a file the rotation's own re-wrap has not reached yet.
    // A password change re-wraps the same key and stops nothing.
    const state = await captureBackupKeyState(userId);
    if (state.vaultKeyVersion !== vaultKeyVersionOf(user)) {
      throw new BackupKeyStateError('keys_changed');
    }

    const maxSizeBytes = config.BACKUP_MAX_SIZE_MB * 1024 * 1024;
    const items: unknown[] = [];
    const folders: unknown[] = [];
    let estimatedSize = 0;

    // Stream folders and vault items via cursors against a shared size budget,
    // mirroring the strategy used by the manual backup trigger and the export
    // endpoint. The conservative field-length estimator (see
    // `utils/sizeEstimator.ts`) avoids per-iteration JSON.stringify in the hot
    // loop; the final payload is serialized once below.
    //
    // Through `forEachRow`, which closes each cursor on EVERY exit: a Mongoose
    // QueryCursor has no `return()`, so leaving a `for await` at the size limit
    // used to leave the cursor, with its remaining batches, open on the server
    // until its idle timeout, once per oversized account per run.
    let walking: 'folder' | 'item' = 'folder';
    try {
      await forEachRow(
        Folder.find({ userId })
          .read('primary')
          .select(EXPORTED_ROW_PROJECTION)
          .batchSize(ROW_CURSOR_BATCH_SIZE)
          .lean()
          .cursor(),
        (folder) => {
          estimatedSize += estimateFolderJsonSize(folder as unknown as Record<string, unknown>);
          if (estimatedSize > maxSizeBytes) throw new BackupTooLargeError();
          folders.push(folder);
        },
      );
      walking = 'item';
      await forEachRow(
        VaultItem.find({ userId, deletedAt: { $exists: false } })
          .read('primary')
          .select(EXPORTED_ROW_PROJECTION)
          .batchSize(ROW_CURSOR_BATCH_SIZE)
          .lean()
          .cursor(),
        (item) => {
          estimatedSize += estimateItemJsonSize(item as unknown as Record<string, unknown>);
          if (estimatedSize > maxSizeBytes) throw new BackupTooLargeError();
          items.push(item);
        },
      );
    } catch (error: unknown) {
      if (!(error instanceof BackupTooLargeError)) throw error;
      logger.warn(`Backup for user ${userId} exceeds max size during ${walking} streaming`);
      await recordFailedRun(userId, 'Backup file exceeds maximum size limit', emails);
      return;
    }

    const backupData: BackupPayload = {
      version: APP_VERSION,
      formatVersion: 1,
      timestamp: new Date().toISOString(),
      encryptionVersion: 1,
      items,
      folders,
      // The wrapped vault key and the backup-key metadata, for a self-contained
      // cross-account restore: only ever from the capture above.
      ...state.keys,
      itemCount: items.length,
      documentSummary: await collectDocumentSummary(userId),
    };

    const backupJson = JSON.stringify(backupData);
    const backupBuffer = Buffer.from(backupJson, 'utf-8');

    // Every row has been read: the keys beside them must still be the account's. An
    // erasure that began meanwhile is refused here too, so nothing is mailed or
    // recorded for it.
    await assertBackupKeyStateUnchanged(state);

    if (backupBuffer.length > maxSizeBytes) {
      logger.warn(
        `Backup for user ${userId} exceeds max size (${String(backupBuffer.length)} bytes)`,
      );
      await BackupLog.create({
        userId,
        status: 'failed',
        errorMessage: 'Backup file exceeds maximum size limit',
        sentTo: emails,
        timestamp: new Date(),
      });
      return;
    }

    const safeAppName = escapeHtml(config.APP_NAME);
    const subject = `${config.APP_NAME} - Encrypted Vault Backup`;
    const html = `<h2>${safeAppName} Encrypted Backup</h2>
       <p>Your encrypted vault backup is attached.</p>
       <p>This backup was generated on ${new Date().toLocaleString()}.</p>
       <p>Items backed up: ${String(items.length)}</p>
       <p><strong>This file can only be restored through the ${safeAppName} application using your backup encryption password.</strong></p>`;
    const attachment = {
      filename: `hvault-backup-${new Date().toISOString().split('T')[0]}.enc`,
      content: backupBuffer,
      contentType: 'application/octet-stream',
    };

    // Who may receive it NOW, read fresh from the primary: the account was read at
    // the start of the run and the slot may have been waited for, and a recovery
    // that suspended a recipient in between must stop the mail to it.
    emails = await currentRecipientsFor(userId);
    if (emails.length === 0) {
      logger.info(`Backup for user ${userId} not sent: no recipient is confirmed any more`);
      await recordUndeliverable(userId, 'no_confirmed_recipient');
      return;
    }

    // The day's outbound budget, for every recipient at once, before the first send
    // (not claimed with email off: nothing would be sent).
    if (isEmailConfigured() && !(await claimOutboundMail(userId, emails.length))) {
      logger.info(
        `Backup for user ${userId} not sent: its recipients would go over the daily email limit`,
      );
      await recordUndeliverable(userId, 'daily_mail_budget');
      return;
    }

    let emailsSentCount = 0;
    const failedEmails: string[] = [];

    for (const email of emails) {
      const emailResult = await sendEmail(email, subject, html, [attachment]);
      if (emailResult.success) {
        emailsSentCount++;
      } else {
        failedEmails.push(email);
        logger.warn(
          `Backup email failed for user ${userId} to ${maskEmail(email)}: ${emailResult.message}`,
        );
      }
    }

    if (emailsSentCount === 0) {
      await BackupLog.create({
        userId,
        status: 'failed',
        errorMessage: `Email delivery failed for: ${failedEmails.join(', ')}`,
        sentTo: emails,
        timestamp: new Date(),
      }).catch((_e: unknown) => {
        /* best effort */
      });

      await User.findByIdAndUpdate(userId, {
        'settings.backup.lastBackupAt': new Date(),
        'settings.backup.lastBackupStatus': 'failed',
      }).catch((_e: unknown) => {
        /* best effort */
      });

      return;
    }

    try {
      await BackupLog.create({
        userId,
        status: 'success',
        fileSizeBytes: backupBuffer.length,
        itemCount: items.length,
        sentTo: emails,
        ...(failedEmails.length > 0
          ? { errorMessage: `Email delivery failed for: ${failedEmails.join(', ')}` }
          : {}),
        timestamp: new Date(),
      });
      await User.findByIdAndUpdate(userId, {
        'settings.backup.lastBackupAt': new Date(),
        'settings.backup.lastBackupStatus': 'success',
      });
      await noteBackupDelivered(userId);
    } catch (statusError) {
      await User.findByIdAndUpdate(userId, {
        'settings.backup.lastBackupAt': new Date(),
        'settings.backup.lastBackupStatus': 'failed',
      }).catch((_e: unknown) => {
        /* best effort */
      });
      throw statusError;
    }

    logger.info(
      `Backup sent for user ${userId} (${String(items.length)} items, ${String(emailsSentCount)}/${String(emails.length)} emails)`,
    );
  } catch (error: unknown) {
    if (error instanceof BackupKeyStateError) {
      logger.warn(`Backup for user ${userId} not made: ${error.reason}`);
      if (error.reason !== 'account_gone') await recordUndeliverableOrLog(userId, error.reason);
      return;
    }
    const message = error instanceof Error ? error.message : 'Unknown error';
    logger.error(`Backup failed for user ${userId}: ${message}`);

    await recordFailedRun(userId, 'Backup processing failed', emails).catch((_e: unknown) => {
      /* best effort */
    });

    await User.findByIdAndUpdate(userId, {
      'settings.backup.lastBackupAt': new Date(),
      'settings.backup.lastBackupStatus': 'failed',
    }).catch((_e: unknown) => {
      /* best effort */
    });
  }
}

const BACKUP_LOCK_TTL_MS = 30 * 60 * 1000; // 30 minutes

export function startBackupScheduler(): ScheduledTask {
  // Run every hour, check which users need backups at this hour
  const task = cron.schedule(
    '0 * * * *',
    () => {
      const jobPromise = (async () => {
        let lockId: string | null = null;
        try {
          lockId = await acquireJobLock('backup-scheduler', BACKUP_LOCK_TTL_MS);
          if (!lockId) {
            logger.info('Backup scheduler skipped: another instance holds the lock');
            return;
          }

          const currentHour = new Date().getUTCHours();

          const userCursor = User.find({
            // An account being erased is never backed up: mailing its vault would
            // send data the owner asked to have destroyed, and the backup log row
            // (which names the recipients) would outlive the erasure.
            deletionPending: { $ne: true },
            'settings.backup.enabled': true,
            'settings.backup.scheduleHour': currentHour,
            'settings.backup.encryptedBWK': { $exists: true, $ne: '' },
          })
            .lean()
            .cursor();

          let userCount = 0;
          let batch: Parameters<typeof processUserBackup>[0][] = [];
          const batchSize = 5;

          for await (const user of userCursor) {
            batch.push(user as Parameters<typeof processUserBackup>[0]);
            userCount++;

            if (batch.length >= batchSize) {
              await Promise.allSettled(batch.map((u) => processUserBackup(u)));
              batch = [];
            }
          }

          // Process any remaining users in the final partial batch
          if (batch.length > 0) {
            await Promise.allSettled(batch.map((u) => processUserBackup(u)));
          }

          if (userCount > 0) {
            logger.info(
              `Processed backups for ${String(userCount)} users at hour ${String(currentHour)} UTC`,
            );
          }
        } catch (error: unknown) {
          const message = error instanceof Error ? error.message : 'Unknown error';
          logger.error(`Backup scheduler failed: ${message}`);
        } finally {
          // Only release a lock we actually acquired, and never let a transient
          // release failure escape the job promise (it would surface as an
          // unhandled rejection via the tracker bookkeeping chain).
          if (lockId) {
            try {
              await releaseJobLock('backup-scheduler', lockId);
            } catch (releaseErr: unknown) {
              const msg = releaseErr instanceof Error ? releaseErr.message : 'Unknown error';
              logger.error(`Failed to release backup-scheduler lock: ${msg}`);
            }
          }
        }
      })();
      trackJob(jobPromise);
      return jobPromise;
    },
    { timezone: 'UTC' },
  );

  logger.info('Backup scheduler started (checks every hour)');
  return task;
}
