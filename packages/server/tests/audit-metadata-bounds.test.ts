/**
 * SEC-05: what one audit row may hold is bounded, at the one place every row goes
 * through (`services/auditService.ts`).
 *
 * `metadata` is free-form, and a restore copied text from the uploaded file into it:
 * one request stored a 16 MB `backup_restored` row, of a class that is never trimmed
 * and that no storage quota counts, and the audit page sent the whole of it back.
 *
 * Four controls, each pinned by a case only it satisfies: a restore reports a row
 * without a usable id as `unknown`; its audit row holds counts per reason instead of
 * one entry per skipped row; metadata over `AUDIT_METADATA_MAX_BYTES` is replaced
 * before anything is written; and the page leaves out the lists of rows stored
 * before. `HEAD /backup/download`, which recorded a backup nobody received, is
 * refused.
 */
import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';

/** Every warning the audit service logs, as it was handed to the logger. */
const warnings = vi.hoisted(() => ({ list: [] as unknown[][] }));
vi.mock('../src/utils/logger.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/utils/logger.js')>();
  return {
    ...actual,
    createModuleLogger: (module: string) => {
      const log = actual.createModuleLogger(module);
      if (module !== 'audit-service') return log;
      return Object.assign(Object.create(log) as typeof log, {
        warn: (...line: unknown[]) => {
          warnings.list.push(line);
        },
      });
    },
  };
});

import mongoose, { Types } from 'mongoose';
import request from 'supertest';
import { AUDIT_METADATA_MAX_BYTES, MAX_BACKUP_EMAILS } from '@hvault/shared';
import app from '../src/app.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { BackupLog } from '../src/models/BackupLog.js';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { createAuditLog, recordJobAuditEntries } from '../src/services/auditService.js';
import { authHeader, createTestUser, getCsrf, sampleVaultItem, type TestUser } from './helpers.js';
import { settleTrackedJobs } from './support/trackedJobs.js';

const IP = '203.0.113.7';
const UA = 'bounds-agent';

type Metadata = Record<string, unknown>;

/** What a value takes when stored as a document. */
const bsonBytes = (value: Metadata): number =>
  mongoose.mongo.BSON.serialize(value, { ignoreUndefined: false }).byteLength;

/** Metadata of exactly `bytes` stored bytes, `extra` included. */
function metadataOf(bytes: number, extra: Metadata = {}): Metadata {
  const padding = 'p'.repeat(bytes - bsonBytes({ ...extra, padding: '' }));
  const metadata = { ...extra, padding };
  expect(bsonBytes(metadata)).toBe(bytes);
  return metadata;
}

/** The account's audit rows as the database holds them, oldest first. */
async function storedRows(userId: string, action?: string): Promise<Metadata[]> {
  return AuditLog.collection
    .find({ userId: new Types.ObjectId(userId), ...(action === undefined ? {} : { action }) })
    .sort({ _id: 1 })
    .toArray();
}

/** The one stored row of `action`, which there must be exactly one of. */
async function onlyRow(userId: string, action: string): Promise<Metadata> {
  const rows = await storedRows(userId, action);
  expect(rows).toHaveLength(1);
  return rows[0]!;
}

async function send(
  user: TestUser,
  method: 'post' | 'put',
  path: string,
  body: Metadata,
): Promise<request.Response> {
  const agent = request(app);
  const csrf = await getCsrf(agent);
  return agent[method](`/api/v1${path}`)
    .set('Authorization', authHeader(user.accessToken))
    .set('x-csrf-token', csrf.token)
    .set('Cookie', csrf.cookie)
    .send(body);
}

const restore = (
  user: TestUser,
  payload: { items?: Metadata[]; folders?: Metadata[] },
  conflictStrategy = 'skip',
): Promise<request.Response> =>
  send(user, 'post', '/backup/restore', { conflictStrategy, data: JSON.stringify(payload) });

const auditPage = async (user: TestUser): Promise<Metadata[]> => {
  const res = await request(app)
    .get('/api/v1/user/audit-log')
    .set('Authorization', authHeader(user.accessToken));
  expect(res.status).toBe(200);
  return res.body.data as Metadata[];
};

let user: TestUser;

beforeEach(async () => {
  user = await createTestUser();
  warnings.list.length = 0;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('a restore copies nothing from the file into the audit log', () => {
  const HUGE_ID = 'h'.repeat(1_000_000);

  it.each([
    ['an unknown type', 'invalid_item_type', { itemType: 'nonexistent' }],
    ['no ciphertext', 'missing_encryption_fields', { encryptedData: '' }],
  ])(
    'reports an entry with %s and a million-character id as unknown, and stores none of the id',
    async (_what, reason, fields) => {
      const res = await restore(user, { items: [{ _id: HUGE_ID, ...sampleVaultItem(fields) }] });

      expect(res.status).toBe(200);
      expect(res.body.data.itemsSkipped).toBe(1);
      expect(res.body.data.itemsRestored).toBe(0);
      expect(res.body.data.itemSkipReasons).toEqual([{ itemId: 'unknown', reason }]);

      const row = await onlyRow(user.id, 'backup_restored');
      expect(bsonBytes(row)).toBeLessThan(AUDIT_METADATA_MAX_BYTES);
      expect(JSON.stringify(row)).not.toContain('hhhh');
      expect(row.metadata).toEqual({
        itemsRestored: 0,
        itemsSkipped: 1,
        foldersRestored: 0,
        foldersSkipped: 0,
        conflictStrategy: 'skip',
        itemSkipCounts: { [reason]: 1 },
      });
      expect(await VaultItem.countDocuments({ userId: user.id })).toBe(0);
    },
  );

  it.each([24, 'z'.repeat(24), { id: 'a'.repeat(24) }, ['a'.repeat(24)], null])(
    'reports %j as unknown too: only a string of 24 hex digits is an id',
    async (id) => {
      const res = await restore(user, {
        items: [{ _id: id, ...sampleVaultItem({ itemType: 'nonexistent' }) }],
      });
      expect(res.body.data.itemSkipReasons).toEqual([
        { itemId: 'unknown', reason: 'invalid_item_type' },
      ]);
    },
  );

  it('records how many entries were left out for each reason, however many there are', async () => {
    const ids = Array.from({ length: 300 }, () => new Types.ObjectId());
    const folderIds = Array.from({ length: 300 }, () => new Types.ObjectId());
    const items = ids.map((id) => ({ _id: String(id), ...sampleVaultItem() }));
    const folders = folderIds.map((id) => ({
      _id: String(id),
      encryptedName: 'folder',
      nameIv: 'iv',
      nameTag: 'tag',
    }));
    // The first restore stores fresh copies, which the second then finds in place.
    expect((await restore(user, { items, folders })).body.data.itemsRestored).toBe(300);
    await AuditLog.deleteMany({ userId: user.id });

    const res = await restore(user, {
      items: [...items, { _id: String(new Types.ObjectId()), itemType: 'nonexistent' }],
      folders,
    });

    // The answer still names every entry: the page counts them from this list.
    expect(res.status).toBe(200);
    expect(res.body.data.itemSkipReasons).toHaveLength(301);
    expect(res.body.data.folderSkipReasons).toEqual(
      folderIds.map((id) => ({ folderId: String(id), reason: 'conflict_skipped' })),
    );
    // The row holds the numbers, whole: nothing about it had to be cut.
    expect((await onlyRow(user.id, 'backup_restored')).metadata).toEqual({
      itemsRestored: 0,
      itemsSkipped: 301,
      foldersRestored: 0,
      foldersSkipped: 300,
      conflictStrategy: 'skip',
      itemSkipCounts: { conflict_skipped: 300, invalid_item_type: 1 },
      folderSkipCounts: { conflict_skipped: 300 },
    });
  });
});

describe('the size of one audit row is capped where every row is written', () => {
  /** Both writers, given the same metadata: a request's, and a background job's. */
  const WRITERS: [string, (metadata: Metadata) => Promise<void>][] = [
    ['a request', (metadata) => createAuditLog(user.id, 'item_update', metadata, IP, UA)],
    [
      'a job',
      (metadata) =>
        recordJobAuditEntries([
          { userId: user.id, action: 'item_update', metadata, ipAddress: IP, userAgent: UA },
        ]),
    ],
  ];

  describe.each(WRITERS)('written by %s', (_who, write) => {
    it('keeps metadata of exactly the limit whole', async () => {
      const metadata = metadataOf(AUDIT_METADATA_MAX_BYTES);
      await write(metadata);
      expect((await onlyRow(user.id, 'item_update')).metadata).toEqual(metadata);
    });

    it('replaces metadata one byte over it, and says so', async () => {
      await write(metadataOf(AUDIT_METADATA_MAX_BYTES + 1));
      const row = await onlyRow(user.id, 'item_update');
      expect(row.metadata).toEqual({ truncated: true });
      // Everything else about the event is recorded as ever.
      expect(row).toMatchObject({ action: 'item_update', ipAddress: IP, userAgent: UA, count: 1 });
    });

    it('keeps what the row is about: the entry, the folder, and whether contents changed', async () => {
      const about = {
        itemId: String(new Types.ObjectId()),
        folderId: String(new Types.ObjectId()),
        contentChanged: true,
      };
      await write(metadataOf(AUDIT_METADATA_MAX_BYTES + 1, about));
      expect((await onlyRow(user.id, 'item_update')).metadata).toEqual({
        ...about,
        truncated: true,
      });
    });

    it('never keeps an oversized or misshapen value under one of those names', async () => {
      await write({
        itemId: 'a'.repeat(AUDIT_METADATA_MAX_BYTES),
        folderId: { id: 'f'.repeat(24) },
        contentChanged: 'c'.repeat(AUDIT_METADATA_MAX_BYTES),
      });
      expect((await onlyRow(user.id, 'item_update')).metadata).toEqual({ truncated: true });
    });

    it('still records an event whose metadata cannot be stored at all', async () => {
      const circular: Metadata = { itemId: String(new Types.ObjectId()) };
      circular.self = circular;
      await write(circular);
      expect((await onlyRow(user.id, 'item_update')).metadata).toEqual({
        itemId: circular.itemId,
        truncated: true,
      });
    });

    it('counts a field without a value as the database stores it', async () => {
      // Stored as null, which takes room; measured as absent, the row would pass the
      // limit by whatever such fields add.
      const extra = { nothing: undefined };
      await write(metadataOf(AUDIT_METADATA_MAX_BYTES + 1, extra));
      expect((await onlyRow(user.id, 'item_update')).metadata).toEqual({ truncated: true });
    });
  });

  it('caps each row of a batch on its own', async () => {
    const small = { itemCount: 3 };
    const row = { userId: user.id, action: 'trash_auto_purge' as const, ipAddress: IP };
    await recordJobAuditEntries([
      { ...row, userAgent: UA, metadata: metadataOf(AUDIT_METADATA_MAX_BYTES + 1) },
      { ...row, userAgent: UA, metadata: small },
    ]);
    const rows = await storedRows(user.id, 'trash_auto_purge');
    expect(rows.map((stored) => stored.metadata)).toEqual([{ truncated: true }, small]);
  });

  it('caps the metadata an edit writes into an earlier row it is counted into', async () => {
    const about = { itemId: String(new Types.ObjectId()), contentChanged: false };
    await createAuditLog(user.id, 'item_update', about, IP, UA);
    await createAuditLog(
      user.id,
      'item_update',
      metadataOf(AUDIT_METADATA_MAX_BYTES + 1, about),
      IP,
      UA,
    );
    const row = await onlyRow(user.id, 'item_update');
    // One row counting both: the ids that make two edits the same event survive.
    expect(row.count).toBe(2);
    expect(row.metadata).toEqual({ ...about, truncated: true });
  });

  it('logs which kind of event was cut, and nothing of what it held', async () => {
    const itemId = String(new Types.ObjectId());
    await createAuditLog(user.id, 'item_update', metadataOf(AUDIT_METADATA_MAX_BYTES), IP, UA);
    expect(warnings.list).toEqual([]);

    await createAuditLog(
      user.id,
      'item_update',
      metadataOf(AUDIT_METADATA_MAX_BYTES + 1, { itemId }),
      IP,
      UA,
    );
    expect(warnings.list).toEqual([
      [
        'Audit metadata over its size limit was replaced',
        { action: 'item_update', limitBytes: AUDIT_METADATA_MAX_BYTES },
      ],
    ]);
  });

  it('leaves a row without metadata without any', async () => {
    await createAuditLog(user.id, 'logout', undefined, IP, UA);
    expect(await onlyRow(user.id, 'logout')).not.toHaveProperty('metadata');
  });

  it('stores the largest row the app writes on purpose whole: a full recipient list, all reinstated', async () => {
    // The longest address the schema takes, in the form masking lengthens: 254
    // characters, 257 once masked.
    const labels = ['a', 'b', 'c'].map((letter) => letter.repeat(61)).join('.');
    const addresses = Array.from({ length: MAX_BACKUP_EMAILS }, (_unused, index) => {
      const tail = `.${labels}.example.org`;
      const address = `a@${String(index)}${'d'.repeat(254 - 3 - tail.length)}${tail}`;
      expect(address).toHaveLength(254);
      return address;
    });
    const confirmedAt = new Date();
    await User.collection.updateOne(
      { _id: new Types.ObjectId(user.id) },
      {
        $set: {
          'settings.backup.isConfigured': true,
          'settings.backup.backupRecipients': addresses.map((email, index) => ({
            email,
            state: 'suspended',
            nonce: `nonce-${String(index)}`,
            confirmedAt,
          })),
        },
      },
    );

    const res = await send(user, 'put', '/backup/recipients', {
      authHash: user.authHash,
      backupEmails: addresses,
    });
    await settleTrackedJobs();

    expect(res.status).toBe(200);
    const { metadata } = await onlyRow(user.id, 'backup_recipients_update');
    const masked = addresses.map((address) => address.replace('a@', 'a***@'));
    expect(metadata).toEqual({ recipients: masked, added: 0, removed: 0, reinstated: masked });
    expect(bsonBytes(metadata as Metadata)).toBeGreaterThan(AUDIT_METADATA_MAX_BYTES / 2);
  });
});

describe('rows stored before the limit existed', () => {
  /** A `backup_restored` row as an earlier version wrote it, straight into the collection. */
  async function storeOldRow(): Promise<Metadata> {
    const metadata = {
      itemsRestored: 1,
      itemsSkipped: 2,
      foldersRestored: 0,
      foldersSkipped: 1,
      conflictStrategy: 'skip',
      itemSkipReasons: [
        { itemId: 'o'.repeat(100_000), reason: 'invalid_item_type' },
        { itemId: 'p'.repeat(100_000), reason: 'missing_encryption_fields' },
      ],
      folderSkipReasons: [{ folderId: 'q'.repeat(100_000), reason: 'conflict_skipped' }],
    };
    await AuditLog.collection.insertOne({
      userId: new Types.ObjectId(user.id),
      action: 'backup_restored',
      metadata,
      ipAddress: IP,
      userAgent: UA,
      timestamp: new Date(),
      count: 1,
    });
    return metadata;
  }

  it('reach the audit page without their lists, and with everything else', async () => {
    const stored = await storeOldRow();

    const page = await auditPage(user);

    expect(page).toHaveLength(1);
    expect(page[0]).toMatchObject({ action: 'backup_restored', ipAddress: IP, count: 1 });
    expect(page[0]!.metadata).toEqual({
      itemsRestored: 1,
      itemsSkipped: 2,
      foldersRestored: 0,
      foldersSkipped: 1,
      conflictStrategy: 'skip',
    });
    expect(page[0]).not.toHaveProperty('userId');
    // Left out of the answer, not removed from the record.
    expect((await onlyRow(user.id, 'backup_restored')).metadata).toEqual(stored);
  });

  it('do not take the counts of a row written since with them', async () => {
    await restore(user, { items: [sampleVaultItem({ itemType: 'nonexistent' })] });

    const page = await auditPage(user);

    expect(page).toHaveLength(1);
    expect(page[0]!.metadata).toMatchObject({ itemSkipCounts: { invalid_item_type: 1 } });
  });

  it('are not read whole by the next edit, which only asks what the newest row is about', async () => {
    await storeOldRow();
    const read = vi.spyOn(AuditLog, 'findOne');

    await createAuditLog(
      user.id,
      'item_update',
      { itemId: String(new Types.ObjectId()), contentChanged: false },
      IP,
      UA,
    );

    // The one read of the coalescing step, repeated here exactly as it was issued.
    expect(read).toHaveBeenCalledTimes(1);
    const query = read.mock.results[0]!.value as mongoose.Query<unknown, unknown>;
    const newest = await AuditLog.collection.findOne(
      { userId: new Types.ObjectId(user.id), action: 'backup_restored' },
      { projection: query.projection() as Record<string, 0 | 1> },
    );
    expect(newest?.action).toBe('backup_restored');
    expect(newest?.metadata).toEqual({});
    expect(await storedRows(user.id)).toHaveLength(2);
  });
});

describe('HEAD /backup/download', () => {
  beforeEach(async () => {
    const res = await send(user, 'post', '/backup/setup', {
      encryptedBWK: 'test-encrypted-bwk-data',
      bwkIv: 'test-bwk-iv-value',
      bwkTag: 'test-bwk-tag-value',
      bwkSalt: 'test-bwk-salt-value',
      authHash: user.authHash,
    });
    expect(res.status).toBe(200);
  });

  const downloadsRecorded = async (): Promise<[number, number]> => [
    await AuditLog.countDocuments({ userId: user.id, action: 'backup_download' }),
    await BackupLog.countDocuments({ userId: user.id }),
  ];

  it('is refused with 405 and records no backup, because none is sent', async () => {
    const res = await request(app)
      .head('/api/v1/backup/download')
      .set('Authorization', authHeader(user.accessToken));

    expect(res.status).toBe(405);
    expect(res.headers.allow).toBe('GET');
    expect(res.headers).not.toHaveProperty('content-disposition');
    expect(await downloadsRecorded()).toEqual([0, 0]);
  });

  it('says nothing more than 401 to a request that is not signed in', async () => {
    const res = await request(app).head('/api/v1/backup/download');
    expect(res.status).toBe(401);
    expect(res.headers).not.toHaveProperty('allow');
  });

  it('leaves GET as it was: the file, and one record of it in each log', async () => {
    const res = await request(app)
      .get('/api/v1/backup/download')
      .set('Authorization', authHeader(user.accessToken));

    expect(res.status).toBe(200);
    expect(res.headers['content-disposition']).toMatch(/^attachment; filename="hvault-backup-/);
    expect(await downloadsRecorded()).toEqual([1, 1]);
  });
});
