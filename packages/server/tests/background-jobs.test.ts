import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { installTestClock, uninstallTestClock, withTestClock } from './clock.js';
import mongoose from 'mongoose';
import crypto from 'node:crypto';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { Folder } from '../src/models/Folder.js';
import { BackupLog } from '../src/models/BackupLog.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { JobLock } from '../src/models/JobLock.js';
import { config } from '../src/config/index.js';

// Capture logger output so the two failure cases can assert WHICH state the job
// reported. A marked row is one the hourly collector will finish; an unmarked one
// is not, and the difference is only ever visible in the message.
const { loggerError, loggerInfo, loggerWarn, loggerDebug } = vi.hoisted(() => ({
  loggerError: vi.fn(),
  loggerInfo: vi.fn(),
  loggerWarn: vi.fn(),
  loggerDebug: vi.fn(),
}));

vi.mock('@hiprax/logger', async (importOriginal) => {
  const original = await importOriginal<typeof import('@hiprax/logger')>();
  return {
    ...original,
    createLogger: () => ({
      error: loggerError,
      info: loggerInfo,
      warn: loggerWarn,
      debug: loggerDebug,
    }),
  };
});

// Mock node-cron BEFORE importing job modules
vi.mock('node-cron', () => ({
  default: {
    schedule: vi.fn().mockReturnValue({ stop: vi.fn() }),
  },
}));

/**
 * The document store is ON for this file, so `trashCleanup`'s second batch loop
 * runs. Its OFF state — where the loop must not run at all, because deleting a
 * document row without reaching its object destroys the only wrapped copy of the
 * key that opens it — is pinned in `coverage-cascade-scheduler.test.ts`, which
 * mocks no configuration and therefore has the feature genuinely disabled.
 */
vi.mock('../src/config/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/config/index.js')>();
  return { ...actual, storageConfigured: true };
});

const { storageRef } = vi.hoisted(() => ({
  storageRef: { current: undefined as ReturnType<typeof createInMemoryStorage> | undefined },
}));

vi.mock('../src/services/storage/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/services/storage/index.js')>();
  return {
    ...actual,
    getStorage: () => {
      if (storageRef.current === undefined) {
        throw new Error('the in-memory storage double was not installed for this test');
      }
      return storageRef.current;
    },
  };
});

// Mock email
vi.mock('../src/utils/email.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../src/utils/email.js')>();
  return {
    ...original,
    sendEmail: vi.fn().mockResolvedValue({ success: true, message: 'Email sent successfully.' }),
  };
});

import cron from 'node-cron';
import { startBackupScheduler } from '../src/jobs/backupScheduler.js';
import { startTokenCleanupJob } from '../src/jobs/tokenCleanup.js';
import { liveSessionFilter } from '../src/utils/liveRefreshSessions.js';
import { startTrashCleanupJob } from '../src/jobs/trashCleanup.js';
import { sendEmail } from '../src/utils/email.js';
import { Document } from '../src/models/Document.js';
import { buildObjectKey } from '../src/utils/documentObjects.js';
import { createInMemoryStorage } from './helpers/inMemoryStorage.js';
import { DOCUMENT_PLAINTEXT_CHUNK_BYTES, maskEmail } from '@hvault/shared';
import { seedConfirmedRecipients } from './support/backupRecipients.js';

const mockedSchedule = vi.mocked(cron.schedule);
const mockedSendEmail = vi.mocked(sendEmail);

/**
 * Helper: extract the cron callback from the most recent `cron.schedule` call.
 */
function getScheduledCallback(): () => Promise<void> {
  const calls = mockedSchedule.mock.calls;
  return calls[calls.length - 1]![1] as () => Promise<void>;
}

/**
 * Helper: create a user with backup enabled at the current UTC hour.
 */
async function createBackupUser(overrides: Record<string, unknown> = {}) {
  const currentHour = new Date().getUTCHours();
  const email =
    (overrides['email'] as string | undefined) ?? `backup-${crypto.randomUUID()}@example.com`;

  const user = await User.create({
    email,
    authHash: '$2a$04$fakehashfakehashfakehashfakehashfakehashfakehashfake',
    emailVerified: true,
    encryptedVaultKey: 'test-encrypted-vault-key',
    vaultKeyIv: 'test-vault-key-iv',
    vaultKeyTag: 'test-vault-key-tag',
    kdfIterations: 600_000,
    kdfAlgorithm: 'PBKDF2-SHA256',
    encryptionVersion: 1,
    settings: {
      backup: {
        enabled: true,
        scheduleHour: currentHour,
        encryptedBWK: 'test-encrypted-bwk',
        bwkIv: 'test-bwk-iv',
        bwkTag: 'test-bwk-tag',
        bwkSalt: 'test-bwk-salt',
        bwkEncryptedVaultKey: 'test-bwk-encrypted-vk',
        bwkVaultKeyIv: 'test-bwk-vk-iv',
        bwkVaultKeyTag: 'test-bwk-vk-tag',
        isConfigured: true,
        ...(overrides['backup'] as Record<string, unknown> | undefined),
      },
    },
  });

  return user;
}

/**
 * Helper: create a vault item for a given user.
 */
async function createVaultItem(
  userId: mongoose.Types.ObjectId,
  overrides: Record<string, unknown> = {},
) {
  return VaultItem.create({
    userId,
    itemType: 'login',
    encryptedData: 'test-encrypted-data',
    dataIv: 'test-data-iv',
    dataTag: 'test-data-tag',
    encryptedName: 'test-encrypted-name',
    nameIv: 'test-name-iv',
    nameTag: 'test-name-tag',
    ...overrides,
  });
}

/**
 * Helper: create a folder for a given user.
 */
async function createFolder(
  userId: mongoose.Types.ObjectId,
  overrides: Record<string, unknown> = {},
) {
  return Folder.create({
    userId,
    encryptedName: 'test-encrypted-folder-name',
    nameIv: 'test-folder-iv',
    nameTag: 'test-folder-tag',
    ...overrides,
  });
}

/**
 * Helper: a trashed document row beside its object, as the trash holds the pair.
 *
 * `deletedAt` is the only interesting parameter — everything else is the minimum
 * a `documents` row needs to be valid. Nothing here decrypts anything.
 */
async function createTrashedDocument(
  userId: mongoose.Types.ObjectId,
  deletedAt: Date,
): Promise<{ id: mongoose.Types.ObjectId; objectKey: string }> {
  const documentId = new mongoose.Types.ObjectId();
  const objectKey = buildObjectKey(userId.toHexString(), documentId.toHexString());

  await Document.create({
    _id: documentId,
    userId,
    objectKey,
    encryptedDek: 'dek-ciphertext',
    dekIv: 'dek-iv',
    dekTag: 'dek-tag',
    streamSalt: Buffer.alloc(32, 7).toString('base64'),
    noncePrefix: Buffer.alloc(7, 3).toString('base64'),
    encryptedMeta: 'meta-ciphertext',
    metaIv: 'meta-iv',
    metaTag: 'meta-tag',
    chunkPlaintextBytes: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
    chunkCount: 1,
    ciphertextBytes: 48,
    plaintextBytes: 32,
    deletedAt,
  });

  await storageRef.current!.putObject(objectKey, Buffer.alloc(48, 0x5a));
  return { id: documentId, objectKey };
}

/**
 * How many storage refusals in a row abandon a bulk walk over object storage.
 *
 * A LITERAL, not an import: `utils/storageBreaker.ts` keeps its own constant
 * module-private precisely so a test cannot agree with it by construction. If the
 * threshold moves, this goes red and somebody has to decide whether it should have.
 */
const BREAKER_THRESHOLD = 5;

/** `n` days before now, as the cron's cutoff arithmetic sees it. */
function daysAgo(n: number): Date {
  return new Date(Date.now() - n * 24 * 60 * 60 * 1000);
}

beforeEach(() => {
  vi.clearAllMocks();
  storageRef.current = createInMemoryStorage();
  mockedSchedule.mockReturnValue({ stop: vi.fn() } as unknown as ReturnType<typeof cron.schedule>);
});

// ─── Backup Scheduler ────────────────────────────────────────────────────────

describe('backupScheduler', () => {
  // The scheduler picks the accounts whose `scheduleHour` is the CURRENT UTC hour,
  // read when its tick runs; these tests set that hour when they seed the account.
  // A run straddling an hour boundary would seed one hour and tick in the next, so
  // the wall clock is frozen for the block (the date only: timers stay real).
  beforeEach(() => {
    installTestClock();
  });
  afterEach(() => {
    uninstallTestClock();
  });

  it('should register cron job with hourly schedule and UTC timezone', () => {
    startBackupScheduler();

    expect(mockedSchedule).toHaveBeenCalledTimes(1);
    expect(mockedSchedule).toHaveBeenCalledWith('0 * * * *', expect.any(Function), {
      timezone: 'UTC',
    });
  });

  it('never backs up an account that is being erased, and writes nothing for it', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const pending = await createBackupUser();
    await User.updateOne({ _id: pending._id }, { $set: { deletionPending: true } });
    await createVaultItem(pending._id);
    const live = await createBackupUser();
    const itemReads = vi.spyOn(VaultItem, 'find');

    await callback();

    // The account is not even selected: none of its data is read to assemble a
    // backup (the re-check before mailing is the second layer, pinned below).
    expect(
      itemReads.mock.calls.some(
        (call) =>
          String((call[0] as { userId?: unknown } | undefined)?.userId) === String(pending._id),
      ),
    ).toBe(false);
    // Negative: nothing mailed to, or logged for, the account being erased...
    expect(mockedSendEmail.mock.calls.map((call) => call[0])).toEqual([live.email]);
    expect(await BackupLog.countDocuments({ userId: pending._id })).toBe(0);
    // ...while the live account is backed up as before.
    expect(await BackupLog.countDocuments({ userId: live._id, status: 'success' })).toBe(1);
  });

  it('drops a backup whose account began erasure while the backup was being assembled', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    await createVaultItem(user._id);
    // The erasure begins after the scheduler selected the account: the flag lands
    // while the backup is being assembled (its document summary is the last read).
    const originalAggregate = Document.aggregate.bind(Document) as (...args: unknown[]) => unknown;
    vi.spyOn(Document, 'aggregate').mockImplementation((async (...args: unknown[]) => {
      await User.updateOne({ _id: user._id }, { $set: { deletionPending: true } });
      return originalAggregate(...args);
    }) as never);

    await callback();
    vi.restoreAllMocks();

    expect(mockedSendEmail).not.toHaveBeenCalled();
    expect(await BackupLog.countDocuments({ userId: user._id })).toBe(0);
  });

  it('should send backup email for eligible users', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    const item = await createVaultItem(user._id);
    const folder = await createFolder(user._id);

    await callback();

    expect(mockedSendEmail).toHaveBeenCalledTimes(1);
    const [to, subject, html, attachments] = mockedSendEmail.mock.calls[0]!;
    expect(to).toBe(user.email);
    expect(subject).toContain('Encrypted Vault Backup');
    expect(html).toContain(String(1)); // 1 item
    expect(attachments).toHaveLength(1);
    expect(attachments![0]!.filename).toMatch(/hvault-backup-.*\.enc/);
    expect(attachments![0]!.contentType).toBe('application/octet-stream');

    // Verify the attachment content is valid JSON with expected fields
    const backupData = JSON.parse(attachments![0]!.content.toString('utf-8')) as Record<
      string,
      unknown
    >;
    expect(backupData['formatVersion']).toBe(1);
    expect(backupData['encryptionVersion']).toBe(1);
    expect(backupData['itemCount']).toBe(1);
    expect(backupData['items']).toHaveLength(1);
    expect(backupData['folders']).toHaveLength(1);
    expect((backupData['items'] as { _id: string }[])[0]!._id).toBe(item._id.toString());
    expect((backupData['folders'] as { _id: string }[])[0]!._id).toBe(folder._id.toString());
  });

  it('mails backup rows without the account id or the document version counter', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    const item = await createVaultItem(user._id);
    const folder = await createFolder(user._id);

    await callback();

    expect(mockedSendEmail).toHaveBeenCalledTimes(1);
    const attachments = mockedSendEmail.mock.calls[0]![3];
    const content = attachments![0]!.content.toString('utf-8');
    const backupData = JSON.parse(content) as {
      items: Record<string, unknown>[];
      folders: Record<string, unknown>[];
    };
    // Positive control: the rows are there under the ids a restore matches on,
    // with the timestamps the file has always carried.
    expect(backupData.items.map((row) => row._id)).toEqual([item._id.toString()]);
    expect(backupData.folders.map((row) => row._id)).toEqual([folder._id.toString()]);
    for (const row of [...backupData.items, ...backupData.folders]) {
      expect(row).not.toHaveProperty('userId');
      expect(row).not.toHaveProperty('__v');
      expect(typeof row.createdAt).toBe('string');
    }
    expect(content).not.toContain(user._id.toString());
  });

  it('carries the documentSummary breadcrumb in the SCHEDULED payload, not only in the download', async () => {
    // The scheduled email is the backup most operators actually have. A
    // breadcrumb present only on the manual download would leave it silently
    // incomplete, so the two payload builders share one `collectDocumentSummary`
    // and both emit the field.
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    await createVaultItem(user._id);
    await createTrashedDocument(user._id, daysAgo(1));
    const documentId = new mongoose.Types.ObjectId();
    await Document.create({
      _id: documentId,
      userId: user._id,
      objectKey: buildObjectKey(user._id.toHexString(), documentId.toHexString()),
      encryptedDek: 'dek-ciphertext',
      dekIv: 'dek-iv',
      dekTag: 'dek-tag',
      streamSalt: Buffer.alloc(32, 7).toString('base64'),
      noncePrefix: Buffer.alloc(7, 3).toString('base64'),
      encryptedMeta: 'meta-ciphertext',
      metaIv: 'meta-iv',
      metaTag: 'meta-tag',
      chunkPlaintextBytes: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
      chunkCount: 1,
      ciphertextBytes: 1_016,
      plaintextBytes: 1_000,
    });

    await callback();

    const [, , , attachments] = mockedSendEmail.mock.calls[0]!;
    const raw = attachments![0]!.content.toString('utf-8');
    const backupData = JSON.parse(raw) as Record<string, unknown>;

    // The trashed document is excluded, exactly as a trashed ITEM is.
    expect(backupData['documentSummary']).toEqual({ count: 1, totalBytes: 1_000 });
    // And the bytes stayed behind: a summary is a breadcrumb, never an export.
    expect(raw).not.toContain('encryptedDek');
    expect(raw).not.toContain('objectKey');
  });

  it('should never emit sourceRefId in the scheduled backup payload', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    const foreignRef = new mongoose.Types.ObjectId().toString();
    // Seed rows carrying restore-provenance (as Phase 4 will stamp on
    // fresh-inserted, non-owned rows). The emitted backup must NOT leak it.
    await createVaultItem(user._id, { sourceRefId: foreignRef });
    await createFolder(user._id, { sourceRefId: foreignRef });

    await callback();

    expect(mockedSendEmail).toHaveBeenCalledTimes(1);
    const [, , , attachments] = mockedSendEmail.mock.calls[0]!;
    const raw = attachments![0]!.content.toString('utf-8');
    // Sanity: the provenance value was really persisted on the seeded rows.
    const stored = await VaultItem.findOne({ userId: user._id }).lean();
    expect(stored?.sourceRefId).toBe(foreignRef);
    // The emitted attachment carries the encrypted rows but no provenance.
    expect(raw).toContain('items');
    expect(raw).not.toContain('sourceRefId');
    expect(raw).not.toContain(foreignRef);
  });

  it('should include backupEncryption metadata for self-contained restore', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    await createBackupUser();
    await createVaultItem((await User.findOne().lean())!._id);

    await callback();

    expect(mockedSendEmail).toHaveBeenCalledTimes(1);
    const [, , , attachments] = mockedSendEmail.mock.calls[0]!;
    const backupData = JSON.parse(attachments![0]!.content.toString('utf-8')) as Record<
      string,
      unknown
    >;
    const backupEncryption = backupData['backupEncryption'] as Record<string, unknown>;
    expect(backupEncryption).toBeDefined();
    expect(backupEncryption['encryptedBWK']).toBe('test-encrypted-bwk');
    expect(backupEncryption['bwkIv']).toBe('test-bwk-iv');
    expect(backupEncryption['bwkTag']).toBe('test-bwk-tag');
    expect(backupEncryption['bwkSalt']).toBe('test-bwk-salt');
    expect(backupEncryption['bwkEncryptedVaultKey']).toBe('test-bwk-encrypted-vk');
    expect(backupEncryption['bwkVaultKeyIv']).toBe('test-bwk-vk-iv');
    expect(backupEncryption['bwkVaultKeyTag']).toBe('test-bwk-vk-tag');
  });

  it('should create success BackupLog entry after sending', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    await createVaultItem(user._id);

    await callback();

    const logs = await BackupLog.find({ userId: user._id });
    expect(logs).toHaveLength(1);
    expect(logs[0]!.status).toBe('success');
    expect(logs[0]!.itemCount).toBe(1);
    expect(logs[0]!.sentTo).toEqual([user.email]);
    expect(logs[0]!.fileSizeBytes).toBeGreaterThan(0);
  });

  // F-05: the recipients are `backupRecipients`, and only CONFIRMED ones are mailed.
  it('should mail the confirmed recipients instead of the account address', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const backupEmails = ['backup-recipient@example.com'];
    const user = await createBackupUser();
    await seedConfirmedRecipients(user._id, backupEmails);
    await createVaultItem(user._id);

    await callback();

    expect(mockedSendEmail).toHaveBeenCalledTimes(1);
    const [to] = mockedSendEmail.mock.calls[0]!;
    expect(to).toBe(backupEmails[0]);

    const logs = await BackupLog.find({ userId: user._id });
    expect(logs[0]!.sentTo).toEqual(backupEmails);
  });

  it('should create failed BackupLog when backup exceeds max size', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    await createVaultItem(user._id);

    // Temporarily set max size to 0 so any backup exceeds it
    const originalMaxSize = config.BACKUP_MAX_SIZE_MB;
    try {
      (config as { BACKUP_MAX_SIZE_MB: number }).BACKUP_MAX_SIZE_MB = 0;

      await callback();

      expect(mockedSendEmail).not.toHaveBeenCalled();

      const logs = await BackupLog.find({ userId: user._id });
      expect(logs).toHaveLength(1);
      expect(logs[0]!.status).toBe('failed');
      expect(logs[0]!.errorMessage).toMatch(/exceeds maximum size/i);
    } finally {
      (config as { BACKUP_MAX_SIZE_MB: number }).BACKUP_MAX_SIZE_MB = originalMaxSize;
    }
  });

  it('should skip processing when another instance holds the lock', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    // Create a non-expired lock held by another instance
    await JobLock.create({
      jobName: 'backup-scheduler',
      lockedBy: 'other-instance-id',
      lockedAt: new Date(),
      expiresAt: new Date(Date.now() + 30 * 60 * 1000),
    });

    const user = await createBackupUser();
    await createVaultItem(user._id);

    await callback();

    expect(mockedSendEmail).not.toHaveBeenCalled();
    const logs = await BackupLog.find({});
    expect(logs).toHaveLength(0);
  });

  it('should release lock after processing', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    // No users needed, just verify lock lifecycle
    await callback();

    const locks = await JobLock.find({ jobName: 'backup-scheduler' });
    expect(locks).toHaveLength(0);
  });

  it('should skip users without backup enabled', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    // Create a user with backup disabled
    await createBackupUser({
      backup: { enabled: false },
    });

    await callback();

    expect(mockedSendEmail).not.toHaveBeenCalled();
    const logs = await BackupLog.find({});
    expect(logs).toHaveLength(0);
  });

  it('should skip users without encryptedBWK', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    await User.create({
      email: `no-bwk-${crypto.randomUUID()}@example.com`,
      authHash: '$2a$04$fakehashfakehashfakehashfakehashfakehashfakehashfake',
      emailVerified: true,
      encryptedVaultKey: 'test-encrypted-vault-key',
      vaultKeyIv: 'test-vault-key-iv',
      vaultKeyTag: 'test-vault-key-tag',
      kdfIterations: 600_000,
      kdfAlgorithm: 'PBKDF2-SHA256',
      encryptionVersion: 1,
      settings: {
        backup: {
          enabled: true,
          scheduleHour: new Date().getUTCHours(),
          isConfigured: false,
          // No encryptedBWK set
        },
      },
    });

    await callback();

    expect(mockedSendEmail).not.toHaveBeenCalled();
  });

  it('should handle sendEmail failures gracefully and create failed BackupLog', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    mockedSendEmail.mockResolvedValueOnce({ success: false, message: 'SMTP connection refused' });

    const user = await createBackupUser();
    await createVaultItem(user._id);

    // Should not throw
    await callback();

    const logs = await BackupLog.find({ userId: user._id });
    // The user has a single (default account-email) recipient and the one send
    // fails, so the scheduler must write EXACTLY ONE failed log — not a success
    // log, and not spurious duplicates. Pinning the exact set (rather than
    // >= 1) catches both a stray extra BackupLog and a mis-statused success row.
    expect(logs).toHaveLength(1);
    expect(logs[0]!.status).toBe('failed');
    expect(logs[0]!.errorMessage).toMatch(/email delivery failed/i);

    // Verify user status was updated to failed
    const updatedUser = await User.findById(user._id);
    expect(updatedUser!.settings.backup.lastBackupStatus).toBe('failed');
  });

  it('should update user backup status on success', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    await createVaultItem(user._id);

    await callback();

    const updatedUser = await User.findById(user._id);
    expect(updatedUser!.settings.backup.lastBackupStatus).toBe('success');
    expect(updatedUser!.settings.backup.lastBackupAt).toBeDefined();
    expect(updatedUser!.settings.backup.lastBackupAt!.getTime()).toBeGreaterThan(
      Date.now() - 10_000,
    );
  });

  it('should exclude soft-deleted vault items from backup', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user = await createBackupUser();
    await createVaultItem(user._id); // active item
    await createVaultItem(user._id, { deletedAt: new Date() }); // soft-deleted

    await callback();

    expect(mockedSendEmail).toHaveBeenCalledTimes(1);
    const attachments = mockedSendEmail.mock.calls[0]![3]!;
    const backupData = JSON.parse(attachments[0]!.content.toString('utf-8')) as Record<
      string,
      unknown
    >;
    expect(backupData['itemCount']).toBe(1);
    expect(backupData['items']).toHaveLength(1);
  });

  it('should process multiple eligible users', async () => {
    startBackupScheduler();
    const callback = getScheduledCallback();

    const user1 = await createBackupUser();
    const user2 = await createBackupUser();
    await createVaultItem(user1._id);
    await createVaultItem(user2._id);

    await callback();

    expect(mockedSendEmail).toHaveBeenCalledTimes(2);

    const logs = await BackupLog.find({});
    expect(logs).toHaveLength(2);
    expect(logs.every((l) => l.status === 'success')).toBe(true);
  });
});

// ─── Token Cleanup ───────────────────────────────────────────────────────────

describe('tokenCleanup', () => {
  /**
   * Helper: create a refresh token.
   */
  async function createRefreshToken(overrides: Record<string, unknown> = {}) {
    const userId =
      (overrides['userId'] as mongoose.Types.ObjectId | undefined) ?? new mongoose.Types.ObjectId();
    return RefreshToken.create({
      userId,
      tokenHash: crypto.randomBytes(32).toString('hex'),
      familyId: crypto.randomUUID(),
      deviceInfo: {
        userAgent: 'test-agent',
        ip: '127.0.0.1',
        fingerprint: 'test-fp',
      },
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000), // 7 days from now
      ...overrides,
    });
  }

  it('should register cron job with 6-hour schedule and UTC timezone', () => {
    startTokenCleanupJob();

    expect(mockedSchedule).toHaveBeenCalledTimes(1);
    expect(mockedSchedule).toHaveBeenCalledWith('0 */6 * * *', expect.any(Function), {
      timezone: 'UTC',
    });
  });

  it('should delete expired refresh tokens', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    // Create an expired token
    await createRefreshToken({
      expiresAt: new Date(Date.now() - 60_000), // expired 1 minute ago
    });

    // Create a valid token
    const validToken = await createRefreshToken();

    await callback();

    const remaining = await RefreshToken.find({});
    expect(remaining).toHaveLength(1);
    expect(remaining[0]!._id.toString()).toBe(validToken._id.toString());
  });

  it('reaps an unspent token from the very millisecond it stops being live, and no other row', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();
    const userId = new mongoose.Types.ObjectId();

    await withTestClock({}, async () => {
      const now = new Date();
      const at = (offset: number): Date => new Date(now.getTime() + offset);
      await createRefreshToken({ userId, familyId: 'expired-1ms-ago', expiresAt: at(-1) });
      await createRefreshToken({ userId, familyId: 'expires-now', expiresAt: at(0) });
      await createRefreshToken({ userId, familyId: 'one-ms-left', expiresAt: at(1) });
      // Unspent can also be stored as an explicit null.
      const stored = await createRefreshToken({ userId, familyId: 'null-expires-now' });
      await RefreshToken.collection.updateOne(
        { _id: stored._id },
        { $set: { usedAt: null, expiresAt: at(0) } },
      );
      await createRefreshToken({
        userId,
        familyId: 'spent-and-expired',
        expiresAt: at(-1),
        usedAt: at(-1),
      });
      const live = await RefreshToken.find(liveSessionFilter(userId, now)).lean();
      expect(live.map((row) => row.familyId)).toEqual(['one-ms-left']);

      await callback();

      const left = await RefreshToken.find({ userId }).lean();
      // The live row, and the spent one reuse detection still needs.
      expect(left.map((row) => row.familyId).sort()).toEqual(['one-ms-left', 'spent-and-expired']);
    });
  });

  it('should delete consumed (usedAt set) refresh tokens older than 7 days', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    // Create a consumed token older than 7 days (should be deleted)
    await createRefreshToken({
      usedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000),
    });

    // Create a valid active token
    const activeToken = await createRefreshToken();

    await callback();

    const remaining = await RefreshToken.find({});
    expect(remaining).toHaveLength(1);
    expect(remaining[0]!._id.toString()).toBe(activeToken._id.toString());
  });

  it('should preserve recently consumed tokens for reuse detection', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    // Create a consumed token only 1 minute old (should be preserved for reuse detection)
    const recentUsedToken = await createRefreshToken({
      usedAt: new Date(Date.now() - 60_000),
    });

    // Create a valid active token
    const activeToken = await createRefreshToken();

    await callback();

    const remaining = await RefreshToken.find({});
    expect(remaining).toHaveLength(2);
    const remainingIds = remaining.map((t) => t._id.toString());
    expect(remainingIds).toContain(recentUsedToken._id.toString());
    expect(remainingIds).toContain(activeToken._id.toString());
  });

  it('should preserve consumed tokens whose expiresAt has passed but are still inside the reuse-detection window', async () => {
    // This is the regression guard for Task 3.3: under the previous TTL
    // strategy (`expiresAt: 1, expireAfterSeconds: 0`) MongoDB would have
    // deleted this token at `expiresAt`, collapsing the reuse-detection
    // window to near-zero for tokens consumed late in their 7-day life.
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    const recentlyConsumedExpired = await createRefreshToken({
      usedAt: new Date(Date.now() - 60_000), // consumed 1 minute ago
      expiresAt: new Date(Date.now() - 5 * 60_000), // expired 5 minutes ago
    });

    await callback();

    const remaining = await RefreshToken.find({});
    expect(remaining).toHaveLength(1);
    expect(remaining[0]!._id.toString()).toBe(recentlyConsumedExpired._id.toString());
  });

  it('should NOT delete valid active tokens', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    // Create 3 valid active tokens
    await createRefreshToken();
    await createRefreshToken();
    await createRefreshToken();

    await callback();

    const remaining = await RefreshToken.find({});
    expect(remaining).toHaveLength(3);
  });

  it('should skip when lock is held by another instance', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    await JobLock.create({
      jobName: 'token-cleanup',
      lockedBy: 'other-instance',
      lockedAt: new Date(),
      expiresAt: new Date(Date.now() + 10 * 60 * 1000),
    });

    // Create an expired token that should NOT be cleaned up
    await createRefreshToken({
      expiresAt: new Date(Date.now() - 60_000),
    });

    await callback();

    // Token should still exist because job was skipped
    const remaining = await RefreshToken.find({});
    expect(remaining).toHaveLength(1);
  });

  it('should release lock after processing', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    await callback();

    const locks = await JobLock.find({ jobName: 'token-cleanup' });
    expect(locks).toHaveLength(0);
  });

  it('should delete both expired and consumed tokens in one run', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    // Expired token
    await createRefreshToken({
      expiresAt: new Date(Date.now() - 60_000),
    });

    // Consumed token older than 7 days
    await createRefreshToken({
      usedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000),
    });

    // Active token
    const activeToken = await createRefreshToken();

    await callback();

    const remaining = await RefreshToken.find({});
    expect(remaining).toHaveLength(1);
    expect(remaining[0]!._id.toString()).toBe(activeToken._id.toString());
  });
});

// ─── Trash Cleanup ───────────────────────────────────────────────────────────

describe('trashCleanup', () => {
  it('should register cron job with daily 2AM schedule and UTC timezone', () => {
    startTrashCleanupJob();

    expect(mockedSchedule).toHaveBeenCalledTimes(1);
    expect(mockedSchedule).toHaveBeenCalledWith('0 2 * * *', expect.any(Function), {
      timezone: 'UTC',
    });
  });

  it('should permanently delete items trashed beyond 30 days', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    const userId = new mongoose.Types.ObjectId();

    // Item deleted 31 days ago — should be purged
    await createVaultItem(userId, {
      deletedAt: new Date(Date.now() - 31 * 24 * 60 * 60 * 1000),
    });

    await callback();

    const remaining = await VaultItem.find({ userId });
    expect(remaining).toHaveLength(0);
  });

  it('should NOT delete recently trashed items (10 days ago)', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    const userId = new mongoose.Types.ObjectId();

    // Item deleted 10 days ago — should be kept
    await createVaultItem(userId, {
      deletedAt: new Date(Date.now() - 10 * 24 * 60 * 60 * 1000),
    });

    await callback();

    const remaining = await VaultItem.find({ userId });
    expect(remaining).toHaveLength(1);
  });

  it('should NOT delete non-trashed items', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    const userId = new mongoose.Types.ObjectId();

    // Active item (no deletedAt)
    await createVaultItem(userId);

    await callback();

    const remaining = await VaultItem.find({ userId });
    expect(remaining).toHaveLength(1);
  });

  it('should create audit log entries per user with action trash_auto_purge and metadata.itemCount', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    const userId1 = new mongoose.Types.ObjectId();
    const userId2 = new mongoose.Types.ObjectId();

    // User 1: 2 items past cutoff
    await createVaultItem(userId1, {
      deletedAt: new Date(Date.now() - 35 * 24 * 60 * 60 * 1000),
    });
    await createVaultItem(userId1, {
      deletedAt: new Date(Date.now() - 40 * 24 * 60 * 60 * 1000),
    });

    // User 2: 1 item past cutoff
    await createVaultItem(userId2, {
      deletedAt: new Date(Date.now() - 31 * 24 * 60 * 60 * 1000),
    });

    await callback();

    const auditLogs = await AuditLog.find({ action: 'trash_auto_purge' }).sort({
      userId: 1,
    });
    expect(auditLogs).toHaveLength(2);

    const user1Log = auditLogs.find((l) => l.userId?.toString() === userId1.toString());
    const user2Log = auditLogs.find((l) => l.userId?.toString() === userId2.toString());

    expect(user1Log).toBeDefined();
    expect(user1Log!.metadata).toBeDefined();
    expect((user1Log!.metadata as { itemCount: number }).itemCount).toBe(2);
    expect((user1Log!.metadata as { cutoffDays: number }).cutoffDays).toBe(30);
    expect(user1Log!.ipAddress).toBe('system');
    expect(user1Log!.userAgent).toBe('system/trash-cleanup-job');

    expect(user2Log).toBeDefined();
    expect((user2Log!.metadata as { itemCount: number }).itemCount).toBe(1);
  });

  it('should skip when lock is held by another instance', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    await JobLock.create({
      jobName: 'trash-cleanup',
      lockedBy: 'other-instance',
      lockedAt: new Date(),
      expiresAt: new Date(Date.now() + 15 * 60 * 1000),
    });

    const userId = new mongoose.Types.ObjectId();
    await createVaultItem(userId, {
      deletedAt: new Date(Date.now() - 35 * 24 * 60 * 60 * 1000),
    });

    await callback();

    // Item should still exist because job was skipped
    const remaining = await VaultItem.find({ userId });
    expect(remaining).toHaveLength(1);
  });

  it('should release lock after processing', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    await callback();

    const locks = await JobLock.find({ jobName: 'trash-cleanup' });
    expect(locks).toHaveLength(0);
  });

  it('should handle batch deletion of multiple items', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    const userId = new mongoose.Types.ObjectId();

    // Create 10 items all past the cutoff date
    const promises = Array.from({ length: 10 }, () =>
      createVaultItem(userId, {
        deletedAt: new Date(Date.now() - 45 * 24 * 60 * 60 * 1000),
      }),
    );
    await Promise.all(promises);

    await callback();

    const remaining = await VaultItem.find({ userId });
    expect(remaining).toHaveLength(0);

    // Verify audit log records the total count
    const auditLogs = await AuditLog.find({
      userId,
      action: 'trash_auto_purge',
    });
    expect(auditLogs).toHaveLength(1);
    expect((auditLogs[0]!.metadata as { itemCount: number }).itemCount).toBe(10);
  });

  it('should not create audit log entries when no items are purged', async () => {
    startTrashCleanupJob();
    const callback = getScheduledCallback();

    // No trashed items in the database
    await callback();

    const auditLogs = await AuditLog.find({ action: 'trash_auto_purge' });
    expect(auditLogs).toHaveLength(0);
  });

  // ── The document batch ──────────────────────────────────────────────────
  //
  // A document is a row beside an object, and the row holds the only wrapped copy
  // of the key that decrypts it. So this loop is not the item loop with a second
  // model substituted: it deletes the OBJECT first and the ROW second, per row,
  // and a row whose object it cannot reach is deliberately left behind carrying
  // `purgePending` for the hourly collector to finish.
  //
  // Every case below therefore asserts the pair — row and object — and the
  // failure case asserts the marker, because the marker is the entire mechanism
  // by which an interrupted purge is ever completed.
  describe('the document batch', () => {
    it('purges a document trashed past the cutoff, marking it and deleting the object BEFORE the row', async () => {
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const expired = await createTrashedDocument(userId, daysAgo(31));

      // The order is the whole crash-safety argument, and no assertion about the
      // END state can see it: row-first and object-first both finish with the
      // same empty database and empty bucket. So record the sequence.
      const order: string[] = [];
      const realDeleteObject = storageRef.current!.deleteObject.bind(storageRef.current!);
      const deleteObject = vi
        .spyOn(storageRef.current!, 'deleteObject')
        .mockImplementation(async (key: string) => {
          order.push('object');
          // What the row looks like AT THIS MOMENT is the point: the marker must
          // already be committed, so a crash here leaves something the hourly
          // collector can finish.
          const midFlight = await Document.findById(expired.id).lean();
          order.push(midFlight?.purgePending === true ? 'marked' : 'unmarked');
          // Then do the real thing, so the end state below is still the real one.
          await realDeleteObject(key);
        });
      const deleteOne = vi.spyOn(Document, 'deleteOne');

      let deleteOneCalls = 0;
      try {
        await callback();
      } finally {
        // Counted BEFORE restoring: `mockRestore` clears the recorded calls as
        // well as putting the original method back, so a count taken afterwards
        // is always zero and reads exactly like "the row was never deleted".
        deleteOneCalls = deleteOne.mock.calls.length;
        deleteObject.mockRestore();
        deleteOne.mockRestore();
      }

      expect(order).toEqual(['object', 'marked']);
      expect(deleteOneCalls).toBe(1);

      expect(await Document.findById(expired.id).lean()).toBeNull();
      expect(storageRef.current!.storedKeys()).toEqual([]);

      const audit = await AuditLog.findOne({ userId, action: 'trash_auto_purge' }).lean();
      expect(audit, 'the purge must be audited under the existing action').not.toBeNull();
      expect(audit!.metadata).toMatchObject({
        documentCount: 1,
        cutoffDays: 30,
      });
      expect(audit!.userAgent).toBe('system/trash-cleanup-job');
    });

    it('leaves a recently trashed document and its object completely alone', async () => {
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const recent = await createTrashedDocument(userId, daysAgo(1));

      await callback();

      const survivor = await Document.findById(recent.id).lean();
      expect(survivor, 'a document one day in the trash is not expired').not.toBeNull();
      // Not merely present: untouched. A `purgePending` marker here would send the
      // collector after an object the user can still restore.
      expect(survivor!.purgePending).toBeUndefined();
      expect(storageRef.current!.storedKeys()).toEqual([recent.objectKey]);
      expect(await AuditLog.countDocuments({ action: 'trash_auto_purge' })).toBe(0);
    });

    it('leaves purgePending behind for the collector when the object delete fails, and still finishes the batch', async () => {
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const first = await createTrashedDocument(userId, daysAgo(40));
      const second = await createTrashedDocument(userId, daysAgo(35));

      loggerError.mockClear();
      const deleteSpy = vi
        .spyOn(storageRef.current!, 'deleteObject')
        .mockRejectedValue(new Error('storage engine unreachable') as never);

      let deleteCalls = 0;
      try {
        await callback();
      } finally {
        deleteCalls = deleteSpy.mock.calls.length;
        deleteSpy.mockRestore();
      }

      // Both rows survive, both carry the marker: the purge is DEFERRED, not lost.
      for (const row of [first, second]) {
        const survivor = await Document.findById(row.id).lean();
        expect(survivor, 'a failed purge must not delete the row').not.toBeNull();
        expect(survivor!.purgePending).toBe(true);
      }
      // Nothing was destroyed, so nothing may be claimed: an audit row here would
      // tell a user their documents are gone when they are not.
      expect(await AuditLog.countDocuments({ action: 'trash_auto_purge' })).toBe(0);
      // …and the bytes are still in the bucket, which is the other half of
      // "nothing was destroyed" and the half a surviving row cannot prove.
      expect(storageRef.current!.storedKeys()).toEqual([first.objectKey, second.objectKey].sort());
      // The message says the marker IS there, because it is: that is what tells
      // an operator the hourly collector will finish these two.
      expect(
        loggerError.mock.calls.filter((call) =>
          String(call[0]).includes('it keeps purgePending for the collector'),
        ),
      ).toHaveLength(2);

      // Exactly one attempt per row. Two things fail here: a loop that abandoned
      // the batch on the first failure would show one call, and a loop that
      // re-read its own predicate instead of paging on `_id` would never return
      // at all, because a failing row stays inside `deletedAt <= cutoff`.
      expect(deleteCalls).toBe(2);
    });

    it('does not audit a row a concurrent request purged between the read and the delete', async () => {
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const raced = await createTrashedDocument(userId, daysAgo(31));

      // The engine's own count is what the audit reports, never a bare `+= 1`.
      // A row removed by whoever raced this job is not this job's purge, and
      // claiming it would give the user a number nothing can be reconciled with.
      const deleteOne = vi
        .spyOn(Document, 'deleteOne')
        .mockResolvedValueOnce({ acknowledged: true, deletedCount: 0 } as never);

      try {
        await callback();
      } finally {
        deleteOne.mockRestore();
      }

      expect(await AuditLog.countDocuments({ action: 'trash_auto_purge' })).toBe(0);
      // The stubbed delete really did leave the row behind, so the assertion
      // above is about the COUNT the job reported and not about a row that
      // quietly went anyway.
      expect(await Document.findById(raced.id).lean()).not.toBeNull();
    });

    it('leaves a document alone when its owner restores it between the page read and the claim', async () => {
      // The race the claim exists for. The page is read at most a batch of network
      // round trips before each row is processed, and in that gap the owner can
      // pull a document back out of the trash — `restoreDocument` succeeds because
      // nothing has marked the row yet. If the claim were an unconditional write,
      // this job would then delete the object of a document the user had just
      // recovered AND the row holding its only wrapped key: unrecoverable, silent,
      // and reported as a successful nightly purge.
      //
      // Reproduced through the REAL claim: the restore is applied inside the very
      // call that would otherwise mark the row, so the filter is what refuses it.
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const restored = await createTrashedDocument(userId, daysAgo(31));

      const realUpdateOne = Document.updateOne.bind(Document);
      const updateOne = vi.spyOn(Document, 'updateOne').mockImplementationOnce(((
        ...args: unknown[]
      ) => {
        // The concurrent `POST /documents/:id/restore` lands here.
        return realUpdateOne({ _id: restored.id }, { $unset: { deletedAt: 1 } }).then(() =>
          (realUpdateOne as (...inner: unknown[]) => unknown)(...args),
        );
      }) as never);

      const deleteObject = vi.spyOn(storageRef.current!, 'deleteObject');

      try {
        await callback();
      } finally {
        updateOne.mockRestore();
        deleteObject.mockRestore();
      }

      const survivor = await Document.findById(restored.id).lean();
      expect(survivor, 'the restored document must survive the nightly purge').not.toBeNull();
      expect(survivor!.deletedAt, 'and it must still be out of the trash').toBeUndefined();
      // The marker was refused, so nothing sent the collector after it either.
      expect(survivor!.purgePending).toBeUndefined();
      // The negative that matters most: its bytes were never touched.
      expect(deleteObject).not.toHaveBeenCalled();
      expect(storageRef.current!.storedKeys()).toEqual([restored.objectKey]);
      // Not counted as a purge and not counted as a failure.
      expect(await AuditLog.countDocuments({ action: 'trash_auto_purge' })).toBe(0);
    });

    it('reports that a document was never marked when the claim itself fails', async () => {
      // The other arm of the failure log. A marked row is one the hourly collector
      // will finish; an unmarked one is not, because the collector only looks at
      // `purgePending` rows. Telling an operator triaging an outage that the GC
      // will finish rows it will never see is a message that costs them a search.
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const stuck = await createTrashedDocument(userId, daysAgo(31));

      loggerError.mockClear();
      const updateOne = vi
        .spyOn(Document, 'updateOne')
        .mockRejectedValueOnce(new Error('write concern error') as never);
      const deleteObject = vi.spyOn(storageRef.current!, 'deleteObject');

      try {
        await callback();
      } finally {
        updateOne.mockRestore();
        deleteObject.mockRestore();
      }

      // The message must NOT promise the collector a row it will never see: the
      // collector looks only at `purgePending`, and nothing set it here.
      expect(
        loggerError.mock.calls.some((call) =>
          String(call[0]).includes('it was never marked, so the next run retries it'),
        ),
      ).toBe(true);
      expect(
        loggerError.mock.calls.some((call) =>
          String(call[0]).includes('it keeps purgePending for the collector'),
        ),
      ).toBe(false);

      const survivor = await Document.findById(stuck.id).lean();
      expect(survivor).not.toBeNull();
      expect(survivor!.purgePending, 'the marker was never written').toBeUndefined();
      // Nothing after the claim ran, so the bytes are untouched.
      expect(deleteObject).not.toHaveBeenCalled();
      expect(storageRef.current!.storedKeys()).toEqual([stuck.objectKey]);
      expect(await AuditLog.countDocuments({ action: 'trash_auto_purge' })).toBe(0);
    });

    // ── The circuit breaker ──────────────────────────────────────────────
    //
    // Pressing on past a failing engine is the right answer for ONE unreachable
    // key and the wrong answer for an engine that is down. The S3 client is
    // pinned to a 5-second connect timeout and three attempts, so a nightly run
    // that walked a full trash against a dead engine would spend hours inside a
    // fifteen-minute lock — and the moment that TTL expires, the next tick can
    // acquire the same lock and start a SECOND run alongside the first, both
    // walking the same rows. The bound is therefore the ATTEMPT COUNT, which is
    // what the spy below measures; the clock is a consequence of it and not
    // something a test can assert without becoming a timing test that cannot
    // fail.

    it('stops the nightly walk after five refusals in a row, leaving the rest of the trash untouched', async () => {
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const seeded: { id: mongoose.Types.ObjectId; objectKey: string }[] = [];
      for (let index = 0; index < 9; index += 1) {
        seeded.push(await createTrashedDocument(userId, daysAgo(31 + index)));
      }
      // The walk reads its pages in `_id` order, so the split between the rows it
      // attempts and the rows it never reaches is in that order, not seeding order.
      seeded.sort((left, right) => (left.id.toHexString() < right.id.toHexString() ? -1 : 1));
      const attempted = seeded.slice(0, BREAKER_THRESHOLD);
      const untouched = seeded.slice(BREAKER_THRESHOLD);

      loggerError.mockClear();
      const deleteSpy = vi
        .spyOn(storageRef.current!, 'deleteObject')
        .mockRejectedValue(new Error('storage engine unreachable') as never);

      let deleteCalls = 0;
      try {
        await callback();
      } finally {
        deleteCalls = deleteSpy.mock.calls.length;
        deleteSpy.mockRestore();
      }

      // Exactly the threshold. Nine is the unbounded walk this case refuses.
      expect(deleteCalls).toBe(BREAKER_THRESHOLD);

      // The five it tried keep their marker, so the hourly collector finishes
      // exactly those — and the log line says so, which is what tells an operator
      // triaging the outage that those five are already accounted for.
      for (const row of attempted) {
        const survivor = await Document.findById(row.id).lean();
        expect(survivor, 'a row the walk attempted must not be deleted').not.toBeNull();
        expect(survivor!.purgePending).toBe(true);
      }
      expect(
        loggerError.mock.calls.filter((call) =>
          String(call[0]).includes('it keeps purgePending for the collector'),
        ),
      ).toHaveLength(BREAKER_THRESHOLD);

      // THE NEGATIVE: a row past the stopping point was never even claimed. A
      // marker written without an attempt would send the collector after a
      // document nothing tried to purge, and `restoreDocument` refuses a marked
      // row, so its owner could no longer pull it back out of the trash either.
      for (const row of untouched) {
        const survivor = await Document.findById(row.id).lean();
        expect(survivor, 'a row past the stopping point must survive').not.toBeNull();
        expect(survivor!.purgePending, 'and must carry no marker at all').toBeUndefined();
        expect(survivor!.deletedAt, 'and must still be in the trash').toBeInstanceOf(Date);
      }

      // Nothing was destroyed, so nothing may be claimed: every object is still
      // in the bucket and no account was told its documents are gone.
      expect(storageRef.current!.storedKeys().sort()).toEqual(
        seeded.map((row) => row.objectKey).sort(),
      );
      expect(await AuditLog.countDocuments({ action: 'trash_auto_purge' })).toBe(0);

      // And the run SAYS it gave up. The two counts alone cannot carry that: five
      // failures and a stopped walk look exactly like five failures and a
      // finished one, so without this line a night on which the bucket was dead
      // reads as a quiet night on which five keys were unreachable.
      expect(
        loggerError.mock.calls.filter((call) =>
          String(call[0]).includes('stopped its document walk'),
        ),
      ).toHaveLength(1);

      // And the lock is DOWN. A run that abandoned its walk but held the lock
      // would leave the next tick skipping for the rest of the TTL, which is the
      // same outage the breaker exists to shorten.
      expect(await JobLock.find({ jobName: 'trash-cleanup' })).toHaveLength(0);
    });

    it('finishes the whole nightly batch through scattered failures, counting consecutive ones only', async () => {
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const userId = new mongoose.Types.ObjectId();
      const seeded: { id: mongoose.Types.ObjectId; objectKey: string }[] = [];
      for (let index = 0; index < 12; index += 1) {
        seeded.push(await createTrashedDocument(userId, daysAgo(31 + index)));
      }
      seeded.sort((left, right) => (left.id.toHexString() < right.id.toHexString() ? -1 : 1));
      const doomed = new Set(
        seeded.filter((_row, index) => index % 2 === 0).map((row) => row.objectKey),
      );

      const realDelete = storageRef.current!.deleteObject.bind(storageRef.current!);
      const deleteSpy = vi
        .spyOn(storageRef.current!, 'deleteObject')
        .mockImplementation(async (key: string) => {
          if (doomed.has(key)) throw new Error('this one key is unreachable');
          await realDelete(key);
        });

      let deleteCalls = 0;
      try {
        await callback();
      } finally {
        deleteCalls = deleteSpy.mock.calls.length;
        deleteSpy.mockRestore();
      }

      // Six failures — more than the threshold — but never two in a row, so the
      // engine is plainly up and the batch finishes. A counter that was not reset
      // by a success would have abandoned this run after the ninth row and left
      // three expired documents in the trash for another night.
      expect(deleteCalls).toBe(12);
      expect(await Document.countDocuments({ purgePending: true })).toBe(6);
      expect(storageRef.current!.storedKeys().sort()).toEqual([...doomed].sort());
      // Six really were destroyed, and the account is told about exactly those.
      const audit = await AuditLog.findOne({ userId, action: 'trash_auto_purge' }).lean();
      expect(audit!.metadata).toMatchObject({ documentCount: 6 });
      // SIX failures and no giving up. A `gaveUp` derived from `failed > 0`
      // rather than from the breaker would fire here and tell an operator the
      // rest of the trash went unattempted when every row of it was walked.
      expect(
        loggerError.mock.calls.filter((call) =>
          String(call[0]).includes('stopped its document walk'),
        ),
      ).toHaveLength(0);
    });

    it('purges expired documents for several users and audits each account separately', async () => {
      startTrashCleanupJob();
      const callback = getScheduledCallback();

      const first = new mongoose.Types.ObjectId();
      const second = new mongoose.Types.ObjectId();
      await createTrashedDocument(first, daysAgo(31));
      await createTrashedDocument(first, daysAgo(45));
      await createTrashedDocument(second, daysAgo(60));

      await callback();

      expect(await Document.countDocuments({})).toBe(0);
      expect(storageRef.current!.storedKeys()).toEqual([]);

      const firstAudit = await AuditLog.findOne({
        userId: first,
        action: 'trash_auto_purge',
      }).lean();
      const secondAudit = await AuditLog.findOne({
        userId: second,
        action: 'trash_auto_purge',
      }).lean();
      expect(firstAudit!.metadata).toMatchObject({ documentCount: 2 });
      expect(secondAudit!.metadata).toMatchObject({ documentCount: 1 });
    });
  });
});

// ─── Deletion Pending Cleanup ───────────────────────────────────────────────

describe('deletionPending cleanup (in tokenCleanup)', () => {
  /**
   * Helper: create a user with deletionPending: true (simulating a crash
   * during the deleteAccount flow).
   */
  async function createZombieUser(overrides: Record<string, unknown> = {}) {
    return User.create({
      email: `zombie-${crypto.randomUUID()}@example.com`,
      authHash: '$2a$04$fakehashfakehashfakehashfakehashfakehashfakehashfake',
      emailVerified: true,
      encryptedVaultKey: 'test-encrypted-vault-key',
      vaultKeyIv: 'test-vault-key-iv',
      vaultKeyTag: 'test-vault-key-tag',
      kdfIterations: 600_000,
      kdfAlgorithm: 'PBKDF2-SHA256',
      encryptionVersion: 1,
      deletionPending: true,
      ...overrides,
    });
  }

  it('should complete deletion for users with deletionPending: true', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    const zombie = await createZombieUser();
    await createVaultItem(zombie._id);
    await createFolder(zombie._id);

    await callback();

    // User should be fully deleted
    const user = await User.findById(zombie._id);
    expect(user).toBeNull();

    // All associated data should also be deleted
    const items = await VaultItem.find({ userId: zombie._id });
    expect(items).toHaveLength(0);

    const folders = await Folder.find({ userId: zombie._id });
    expect(folders).toHaveLength(0);
  });

  it('should create a deletion_cleanup audit log entry', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    const zombie = await createZombieUser();

    await callback();

    const auditLogs = await AuditLog.find({ action: 'deletion_cleanup' });
    expect(auditLogs).toHaveLength(1);
    expect(auditLogs[0]!.userId).toBeNull();
    expect(auditLogs[0]!.ipAddress).toBe('system');
    expect(auditLogs[0]!.userAgent).toBe('system/token-cleanup-job');
    expect((auditLogs[0]!.metadata as Record<string, unknown>)['deletedUserId']).toBe(
      zombie._id.toString(),
    );
    // Masked, under its own name (F-02): the erasure record must not keep the
    // address it erased in clear for a year.
    expect((auditLogs[0]!.metadata as Record<string, unknown>)['maskedEmail']).toBe(
      maskEmail(zombie.email),
    );
    expect(JSON.stringify(auditLogs[0]!.metadata)).not.toContain(zombie.email);
  });

  it('should delete user-scoped audit logs during cleanup', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    const zombie = await createZombieUser();

    // Create a user-scoped audit log
    await AuditLog.create({
      userId: zombie._id,
      action: 'login',
      ipAddress: '127.0.0.1',
      userAgent: 'test-agent',
    });

    await callback();

    // User-scoped audit logs should be deleted
    const userLogs = await AuditLog.find({ userId: zombie._id });
    expect(userLogs).toHaveLength(0);

    // But the system-scoped deletion_cleanup log should remain
    const systemLogs = await AuditLog.find({ action: 'deletion_cleanup' });
    expect(systemLogs).toHaveLength(1);
  });

  it('should not affect users without deletionPending flag', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    // Create a normal user (no deletionPending)
    const normalUser = await User.create({
      email: `normal-${crypto.randomUUID()}@example.com`,
      authHash: '$2a$04$fakehashfakehashfakehashfakehashfakehashfakehashfake',
      emailVerified: true,
      encryptedVaultKey: 'test-encrypted-vault-key',
      vaultKeyIv: 'test-vault-key-iv',
      vaultKeyTag: 'test-vault-key-tag',
      kdfIterations: 600_000,
      kdfAlgorithm: 'PBKDF2-SHA256',
      encryptionVersion: 1,
    });

    await createVaultItem(normalUser._id);

    await callback();

    // Normal user should still exist
    const user = await User.findById(normalUser._id);
    expect(user).not.toBeNull();

    const items = await VaultItem.find({ userId: normalUser._id });
    expect(items).toHaveLength(1);
  });

  it('should handle multiple zombie users in a single run', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    const zombie1 = await createZombieUser();
    const zombie2 = await createZombieUser();
    await createVaultItem(zombie1._id);
    await createVaultItem(zombie2._id);

    await callback();

    const user1 = await User.findById(zombie1._id);
    const user2 = await User.findById(zombie2._id);
    expect(user1).toBeNull();
    expect(user2).toBeNull();

    const auditLogs = await AuditLog.find({ action: 'deletion_cleanup' });
    expect(auditLogs).toHaveLength(2);
  });

  it('should also delete refresh tokens and backup logs for zombie users', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    const zombie = await createZombieUser();

    // Create associated refresh token
    await RefreshToken.create({
      userId: zombie._id,
      tokenHash: crypto.randomBytes(32).toString('hex'),
      familyId: crypto.randomUUID(),
      deviceInfo: { userAgent: 'test-agent', ip: '127.0.0.1', fingerprint: 'test-fp' },
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    });

    // Create associated backup log
    await BackupLog.create({
      userId: zombie._id,
      status: 'success',
      itemCount: 1,
      fileSizeBytes: 100,
      sentTo: [zombie.email],
    });

    await callback();

    const tokens = await RefreshToken.find({ userId: zombie._id });
    expect(tokens).toHaveLength(0);

    const backupLogs = await BackupLog.find({ userId: zombie._id });
    expect(backupLogs).toHaveLength(0);
  });

  it('should skip users whose deletionPending flag has been cleared', async () => {
    startTokenCleanupJob();
    const callback = getScheduledCallback();

    // Create a zombie user and then clear the flag (e.g. the deletion was
    // aborted). `deletionPending` is the sole selector for the cleanup scan, so
    // the user must fall out of the sweep entirely.
    const zombie = await createZombieUser();
    await createVaultItem(zombie._id);
    await User.findByIdAndUpdate(zombie._id, { deletionPending: false });

    await callback();

    // User should still exist (not deleted) because the scan did not select it
    const user = await User.findById(zombie._id);
    expect(user).not.toBeNull();

    // Data should also remain
    const items = await VaultItem.find({ userId: zombie._id });
    expect(items).toHaveLength(1);

    // No cleanup audit log should have been created
    const auditLogs = await AuditLog.find({ action: 'deletion_cleanup' });
    expect(auditLogs).toHaveLength(0);
  });
});
