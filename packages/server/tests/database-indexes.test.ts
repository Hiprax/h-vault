import { describe, it, expect } from 'vitest';
import mongoose from 'mongoose';
import { User } from '../src/models/User.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { Folder } from '../src/models/Folder.js';
import { BackupLog } from '../src/models/BackupLog.js';
import { JobLock } from '../src/models/JobLock.js';
import { DeviceProof } from '../src/models/DeviceProof.js';
import {
  ON_DEMAND_RANGE_RETENTION_WINDOWS,
  PwnedRangeCache,
} from '../src/models/PwnedRangeCache.js';
import { Document } from '../src/models/Document.js';
import { DocumentUpload } from '../src/models/DocumentUpload.js';
import { buildObjectKey } from '../src/utils/documentObjects.js';
import { config } from '../src/config/index.js';

// ---- Helpers for explain()-based index-usage assertions ----
// A query may be served by an index (IXSCAN) or a full collection scan
// (COLLSCAN). These helpers walk the explain() winning-plan tree so a test can
// prove the cleanup-job queries actually hit an index rather than just that an
// index object exists.

interface PlanNode {
  stage?: string;
  inputStage?: PlanNode;
  inputStages?: PlanNode[];
  [k: string]: unknown;
}

interface ExplainResult {
  queryPlanner: { winningPlan: PlanNode };
}

/** Collect every `stage` name in an explain() winning-plan tree, depth-first. */
function collectStages(plan: PlanNode | undefined): string[] {
  if (!plan) return [];
  const stages: string[] = [];
  if (typeof plan.stage === 'string') stages.push(plan.stage);
  if (plan.inputStage) stages.push(...collectStages(plan.inputStage));
  if (Array.isArray(plan.inputStages)) {
    for (const child of plan.inputStages) stages.push(...collectStages(child));
  }
  return stages;
}

/** Find the first plan node with the given `stage`, depth-first. */
function findStageNode(plan: PlanNode | undefined, stage: string): PlanNode | undefined {
  if (!plan) return undefined;
  if (plan.stage === stage) return plan;
  const fromSingle = findStageNode(plan.inputStage, stage);
  if (fromSingle) return fromSingle;
  if (Array.isArray(plan.inputStages)) {
    for (const child of plan.inputStages) {
      const found = findStageNode(child, stage);
      if (found) return found;
    }
  }
  return undefined;
}

describe('Database indexes', () => {
  describe('User model indexes', () => {
    it('should have a compound index on backup settings for scheduler queries', async () => {
      await User.ensureIndexes();
      const indexes = await User.collection.indexes();

      const backupIndex = indexes.find(
        (idx) =>
          idx.key['settings.backup.enabled'] === 1 && idx.key['settings.backup.scheduleHour'] === 1,
      );

      expect(backupIndex).toBeDefined();
    });

    it('should have an index on emailVerified', async () => {
      await User.ensureIndexes();
      const indexes = await User.collection.indexes();

      const emailVerifiedIndex = indexes.find((idx) => idx.key['emailVerified'] === 1);
      expect(emailVerifiedIndex).toBeDefined();
    });

    it('should have a sparse index on lockoutUntil', async () => {
      await User.ensureIndexes();
      const indexes = await User.collection.indexes();

      const lockoutIndex = indexes.find((idx) => idx.key['lockoutUntil'] === 1);
      expect(lockoutIndex).toBeDefined();
      expect(lockoutIndex!.sparse).toBe(true);
    });

    it('should have a partial index on deletionPending for the zombie-user cleanup job', async () => {
      await User.ensureIndexes();
      const indexes = (await User.collection.indexes()) as {
        key: Record<string, number>;
        partialFilterExpression?: Record<string, unknown>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['deletionPending'] === 1);
      expect(index).toBeDefined();
      // Only users mid-deletion are indexed — keeps the index tiny.
      expect(index!.partialFilterExpression).toEqual({ deletionPending: true });
    });

    it('zombie-user cleanup query (deletionPending: true) uses an index, not a COLLSCAN', async () => {
      await User.ensureIndexes();

      const makeUser = (i: number, zombie: boolean) => ({
        email: `idx-${zombie ? 'zombie' : 'normal'}-${String(i)}@example.com`,
        authHash: 'x',
        encryptedVaultKey: 'x',
        vaultKeyIv: 'x',
        vaultKeyTag: 'x',
        ...(zombie ? { deletionPending: true } : {}),
      });
      // A realistic skew: the vast majority of users are NOT pending deletion,
      // so the planner must clearly prefer the selective partial index.
      await User.insertMany([
        ...Array.from({ length: 120 }, (_v, i) => makeUser(i, false)),
        ...Array.from({ length: 6 }, (_v, i) => makeUser(i, true)),
      ]);

      const explain = (await User.find({ deletionPending: true })
        .lean()
        .explain('queryPlanner')) as unknown as ExplainResult;

      const stages = collectStages(explain.queryPlanner.winningPlan);
      expect(stages).toContain('IXSCAN');
      expect(stages).not.toContain('COLLSCAN');
      // Prove the partial deletionPending index is the one used (not a vacuous
      // IXSCAN on some other index the planner might pick in the future).
      const ixscan = findStageNode(explain.queryPlanner.winningPlan, 'IXSCAN');
      expect(ixscan?.['indexName']).toBe('deletionPending_1');
    });
  });

  describe('RefreshToken model indexes', () => {
    it('should have a range index on expiresAt for cleanup queries (no TTL)', async () => {
      await RefreshToken.ensureIndexes();
      const indexes = await RefreshToken.collection.indexes();

      // The TTL index moved to `usedAt`. `expiresAt` is now a plain index
      // so the cleanup cron can sweep unused-and-expired tokens efficiently
      // without MongoDB pre-empting the reuse-detection window.
      const expiresIndex = indexes.find((idx) => idx.key['expiresAt'] === 1);
      expect(expiresIndex).toBeDefined();
      expect(expiresIndex!.expireAfterSeconds).toBeUndefined();
    });

    it('should have a TTL index on usedAt covering the reuse-detection window', async () => {
      await RefreshToken.ensureIndexes();
      const indexes = await RefreshToken.collection.indexes();

      const ttlIndex = indexes.find(
        (idx) =>
          idx.key['usedAt'] === 1 &&
          typeof idx.expireAfterSeconds === 'number' &&
          idx.expireAfterSeconds > 0,
      );

      expect(ttlIndex).toBeDefined();
      // Reuse-detection window is 7 days = 7 * 24 * 60 * 60 = 604800 seconds
      expect(ttlIndex!.expireAfterSeconds).toBe(7 * 24 * 60 * 60);
    });

    it('should have a compound index on userId and familyId', async () => {
      await RefreshToken.ensureIndexes();
      const indexes = await RefreshToken.collection.indexes();

      const compoundIndex = indexes.find(
        (idx) => idx.key['userId'] === 1 && idx.key['familyId'] === 1,
      );

      expect(compoundIndex).toBeDefined();
    });
  });

  describe('AuditLog model indexes', () => {
    it('should have a TTL index on timestamp for auto-cleanup', async () => {
      await AuditLog.ensureIndexes();
      const indexes = await AuditLog.collection.indexes();

      const ttlIndex = indexes.find(
        (idx) =>
          idx.key['timestamp'] === 1 &&
          typeof idx.expireAfterSeconds === 'number' &&
          idx.expireAfterSeconds > 0,
      );

      expect(ttlIndex).toBeDefined();
      // Default is 365 days = 365 * 24 * 60 * 60 = 31536000
      expect(ttlIndex!.expireAfterSeconds).toBe(365 * 24 * 60 * 60);
    });

    // F-02: both page indexes end in `_id`, so `GET /user/audit-log`'s total
    // order `{timestamp: -1, _id: -1}` is an index walk, and the two superseded
    // shapes (without `_id`) are gone (migration v2 drops them on old databases).
    it('should have the page index {userId, timestamp, _id}', async () => {
      await AuditLog.ensureIndexes();
      const indexes = await AuditLog.collection.indexes();
      const keys = indexes.map((idx) => JSON.stringify(idx.key));
      expect(keys).toContain(JSON.stringify({ userId: 1, timestamp: -1, _id: -1 }));
      expect(keys).not.toContain(JSON.stringify({ userId: 1, timestamp: -1 }));
    });

    it('should have the filtered page index {userId, action, timestamp, _id}', async () => {
      await AuditLog.ensureIndexes();
      const indexes = await AuditLog.collection.indexes();
      const keys = indexes.map((idx) => JSON.stringify(idx.key));
      expect(keys).toContain(JSON.stringify({ userId: 1, action: 1, timestamp: -1, _id: -1 }));
      expect(keys).not.toContain(JSON.stringify({ userId: 1, action: 1, timestamp: -1 }));
    });
  });

  describe('VaultItem model indexes', () => {
    it('should have one index holding every field a list filters or sorts by', async () => {
      await VaultItem.ensureIndexes();
      const indexes = await VaultItem.collection.indexes();

      expect(indexes.map((idx) => JSON.stringify(idx.key))).toContain(
        JSON.stringify({
          userId: 1,
          deletedAt: 1,
          updatedAt: -1,
          _id: -1,
          createdAt: 1,
          itemType: 1,
          favorite: 1,
          folderId: 1,
        }),
      );
    });

    it('should have a compound index on (userId, itemType)', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['itemType'] === 1);

      expect(index).toBeDefined();
    });

    it('should have a compound index on (userId, folderId)', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['folderId'] === 1);

      expect(index).toBeDefined();
    });

    it('should have a compound index on (userId, favorite)', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['favorite'] === 1);

      expect(index).toBeDefined();
    });

    it('should have a compound index on (userId, deletedAt)', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['deletedAt'] === -1);

      expect(index).toBeDefined();
    });

    it('should have a compound index on (userId, updatedAt desc)', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['updatedAt'] === -1);

      expect(index).toBeDefined();
    });

    it('has no index on searchHash: no keyed name hash is stored (F-12)', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
      }[];

      expect(indexes.some((idx) => 'searchHash' in idx.key)).toBe(false);
      // Negative control: the model's other per-user indexes were built.
      expect(indexes.some((idx) => idx.key['userId'] === 1 && idx.key['tags'] === 1)).toBe(true);
    });

    it('should have a compound index on (userId, tags)', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['tags'] === 1);

      expect(index).toBeDefined();
    });

    it('should have a non-unique partial compound index on (userId, sourceRefId) for restore idempotency', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        unique?: boolean;
        partialFilterExpression?: Record<string, unknown>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['sourceRefId'] === 1);

      expect(index).toBeDefined();
      // NON-unique: keep_both may mint multiple rows from one source.
      expect(index!.unique).toBeUndefined();
      // Partial (NOT sparse): a compound sparse index would index every doc since
      // `userId` is always present. The partial filter restricts it to only the
      // restore-provenance rows that carry a `sourceRefId`.
      expect(index!.partialFilterExpression).toEqual({ sourceRefId: { $type: 'string' } });
      expect(index!.sparse).toBeUndefined();
    });

    it('should have a sparse standalone index on deletedAt for the trash auto-purge job', async () => {
      await VaultItem.ensureIndexes();
      const indexes = (await VaultItem.collection.indexes()) as {
        key: Record<string, number>;
        sparse?: boolean;
        [k: string]: unknown;
      }[];

      // The standalone deletedAt index, NOT the (userId, deletedAt desc) compound:
      // the trash purge query filters on deletedAt with no userId predicate.
      const index = indexes.find(
        (idx) => idx.key['deletedAt'] === 1 && idx.key['userId'] === undefined,
      );

      expect(index).toBeDefined();
      expect(index!.sparse).toBe(true);
    });

    it('trash auto-purge query (deletedAt $lte) uses an index, not a COLLSCAN', async () => {
      await VaultItem.ensureIndexes();

      const userId = new mongoose.Types.ObjectId();
      const base = {
        userId,
        itemType: 'login' as const,
        encryptedData: 'x',
        dataIv: 'x',
        dataTag: 'x',
        encryptedName: 'x',
        nameIv: 'x',
        nameTag: 'x',
      };
      const oldDate = new Date('2000-01-01T00:00:00.000Z');
      // Mostly-active items (no deletedAt → excluded from the sparse index) with a
      // small soft-deleted minority, so the planner clearly prefers the index.
      await VaultItem.insertMany([
        ...Array.from({ length: 120 }, () => ({ ...base })),
        ...Array.from({ length: 12 }, () => ({ ...base, deletedAt: oldDate })),
      ]);

      const explain = (await VaultItem.find({ deletedAt: { $lte: new Date() } })
        .select('_id userId')
        .limit(500)
        .explain('queryPlanner')) as unknown as ExplainResult;

      const stages = collectStages(explain.queryPlanner.winningPlan);
      expect(stages).toContain('IXSCAN');
      expect(stages).not.toContain('COLLSCAN');
      // Prove the standalone sparse deletedAt index is the one used — not, e.g.,
      // the (userId, deletedAt) compound (which can't seek a userId-less query).
      const ixscan = findStageNode(explain.queryPlanner.winningPlan, 'IXSCAN');
      expect(ixscan?.['indexName']).toBe('deletedAt_1');
    });
  });

  describe('Folder model indexes', () => {
    it('should have a compound index on (userId, parentId)', async () => {
      await Folder.ensureIndexes();
      const indexes = (await Folder.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['parentId'] === 1);

      expect(index).toBeDefined();
    });

    it('should have a compound index on (userId, sortOrder)', async () => {
      await Folder.ensureIndexes();
      const indexes = (await Folder.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['sortOrder'] === 1);

      expect(index).toBeDefined();
    });

    it('has no index on searchHash, so two folders may share a name (F-12)', async () => {
      await Folder.ensureIndexes();
      const indexes = (await Folder.collection.indexes()) as {
        key: Record<string, number>;
      }[];

      expect(indexes.some((idx) => 'searchHash' in idx.key)).toBe(false);
      // Negative control: the model's other per-user indexes were built.
      expect(indexes.some((idx) => idx.key['userId'] === 1 && idx.key['parentId'] === 1)).toBe(
        true,
      );
    });

    it('should have a non-unique partial compound index on (userId, sourceRefId) for restore idempotency', async () => {
      await Folder.ensureIndexes();
      const indexes = (await Folder.collection.indexes()) as {
        key: Record<string, number>;
        unique?: boolean;
        partialFilterExpression?: Record<string, unknown>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['sourceRefId'] === 1);

      expect(index).toBeDefined();
      // NON-unique: keep_both may mint multiple rows from one source.
      expect(index!.unique).toBeUndefined();
      // Partial (NOT sparse): a compound sparse index would index every doc since
      // `userId` is always present. The partial filter restricts it to only the
      // restore-provenance rows that carry a `sourceRefId`.
      expect(index!.partialFilterExpression).toEqual({ sourceRefId: { $type: 'string' } });
      expect(index!.sparse).toBeUndefined();
    });
  });

  describe('BackupLog model indexes', () => {
    it('should have a compound index on (userId, timestamp desc)', async () => {
      await BackupLog.ensureIndexes();
      const indexes = (await BackupLog.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['timestamp'] === -1);

      expect(index).toBeDefined();
    });

    it('should have a compound index on (userId, status)', async () => {
      await BackupLog.ensureIndexes();
      const indexes = (await BackupLog.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['status'] === 1);

      expect(index).toBeDefined();
    });

    it('should have a TTL index on timestamp for auto-cleanup', async () => {
      await BackupLog.ensureIndexes();
      const indexes = (await BackupLog.collection.indexes()) as {
        key: Record<string, number>;
        expireAfterSeconds?: number;
        [k: string]: unknown;
      }[];

      const ttlIndex = indexes.find(
        (idx) =>
          idx.key['timestamp'] === 1 &&
          typeof idx.expireAfterSeconds === 'number' &&
          idx.expireAfterSeconds > 0,
      );

      expect(ttlIndex).toBeDefined();
      // Default is BACKUP_RETENTION_DAYS (30) = 30 * 24 * 60 * 60 = 2592000
      expect(ttlIndex!.expireAfterSeconds).toBe(30 * 24 * 60 * 60);
    });
  });

  describe('JobLock model indexes', () => {
    it('should have a unique index on jobName', async () => {
      await JobLock.ensureIndexes();
      const indexes = (await JobLock.collection.indexes()) as {
        key: Record<string, number>;
        unique?: boolean;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['jobName'] === 1);

      expect(index).toBeDefined();
      expect(index!.unique).toBe(true);
    });

    it('should have a TTL index on expiresAt for automatic cleanup', async () => {
      await JobLock.ensureIndexes();
      const indexes = (await JobLock.collection.indexes()) as {
        key: Record<string, number>;
        expireAfterSeconds?: number;
        [k: string]: unknown;
      }[];

      const ttlIndex = indexes.find(
        (idx) => idx.key['expiresAt'] === 1 && idx.expireAfterSeconds === 0,
      );

      expect(ttlIndex).toBeDefined();
    });
  });

  describe('Document model indexes', () => {
    /** A committed document row for `userId`, with a fresh id and object key. */
    const makeRow = (userId: mongoose.Types.ObjectId, overrides: Record<string, unknown> = {}) => {
      const documentId = new mongoose.Types.ObjectId();
      return {
        _id: documentId,
        userId,
        objectKey: buildObjectKey(userId.toString(), documentId.toString()),
        encryptedDek: 'x',
        dekIv: 'x',
        dekTag: 'x',
        streamSalt: 'x',
        noncePrefix: 'x',
        encryptedMeta: 'x',
        metaIv: 'x',
        metaTag: 'x',
        chunkPlaintextBytes: 1024,
        chunkCount: 1,
        ciphertextBytes: 16,
        plaintextBytes: 0,
        ...overrides,
      };
    };

    it('should have a compound index on (userId, deletedAt, updatedAt desc) for the list query', async () => {
      await Document.ensureIndexes();
      const indexes = (await Document.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find(
        (idx) =>
          idx.key['userId'] === 1 && idx.key['deletedAt'] === 1 && idx.key['updatedAt'] === -1,
      );

      expect(index).toBeDefined();
    });

    it('should have compound indexes on (userId, folderId) and (userId, favorite)', async () => {
      await Document.ensureIndexes();
      const indexes = (await Document.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      expect(
        indexes.find((idx) => idx.key['userId'] === 1 && idx.key['folderId'] === 1),
      ).toBeDefined();
      expect(
        indexes.find((idx) => idx.key['userId'] === 1 && idx.key['favorite'] === 1),
      ).toBeDefined();
    });

    it('should have a UNIQUE index on objectKey', async () => {
      await Document.ensureIndexes();
      const indexes = (await Document.collection.indexes()) as {
        key: Record<string, number>;
        unique?: boolean;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['objectKey'] === 1);

      expect(index).toBeDefined();
      // Two rows pointing at one object is the shape in which a permanent purge
      // deletes an object another live row still needs. The constraint makes it
      // unrepresentable rather than merely unlikely.
      expect(index!.unique).toBe(true);
    });

    it('should have sparse standalone indexes on deletedAt and purgePending', async () => {
      await Document.ensureIndexes();
      const indexes = (await Document.collection.indexes()) as {
        key: Record<string, number>;
        sparse?: boolean;
        partialFilterExpression?: Record<string, unknown>;
        [k: string]: unknown;
      }[];

      const deleted = indexes.find(
        (idx) => idx.key['deletedAt'] === 1 && idx.key['userId'] === undefined,
      );
      expect(deleted).toBeDefined();
      expect(deleted!.sparse).toBe(true);
      // Sparse and NOT partial: MongoDB will not use a `{ $exists: true }` partial
      // index for the `$lte` RANGE predicate the cross-user purge scan issues, so a
      // partial index here would be built and never chosen.
      expect(deleted!.partialFilterExpression).toBeUndefined();

      const purge = indexes.find((idx) => idx.key['purgePending'] === 1);
      expect(purge).toBeDefined();
      expect(purge!.sparse).toBe(true);
    });

    it('trash auto-purge query (deletedAt $lte) uses an index, not a COLLSCAN', async () => {
      await Document.ensureIndexes();

      const userId = new mongoose.Types.ObjectId();
      const oldDate = new Date('2000-01-01T00:00:00.000Z');
      // The same skew the VaultItem case uses: a large active majority carrying no
      // `deletedAt` at all (and therefore absent from the sparse index) with a
      // small soft-deleted minority, so the planner clearly prefers the index.
      await Document.insertMany([
        ...Array.from({ length: 120 }, () => makeRow(userId)),
        ...Array.from({ length: 12 }, () => makeRow(userId, { deletedAt: oldDate })),
      ]);

      const explain = (await Document.find({ deletedAt: { $lte: new Date() } })
        .select('_id userId objectKey')
        .limit(500)
        .explain('queryPlanner')) as unknown as ExplainResult;

      const stages = collectStages(explain.queryPlanner.winningPlan);
      expect(stages).toContain('IXSCAN');
      expect(stages).not.toContain('COLLSCAN');
      // The standalone sparse index, not the (userId, deletedAt, updatedAt)
      // compound — which cannot seek a query with no userId predicate.
      const ixscan = findStageNode(explain.queryPlanner.winningPlan, 'IXSCAN');
      expect(ixscan?.['indexName']).toBe('deletedAt_1');
    });

    it('garbage-collection query (purgePending: true) uses an index, not a COLLSCAN', async () => {
      await Document.ensureIndexes();

      const userId = new mongoose.Types.ObjectId();
      await Document.insertMany([
        ...Array.from({ length: 120 }, () => makeRow(userId)),
        ...Array.from({ length: 6 }, () => makeRow(userId, { purgePending: true })),
      ]);

      const explain = (await Document.find({ purgePending: true })
        .lean()
        .explain('queryPlanner')) as unknown as ExplainResult;

      const stages = collectStages(explain.queryPlanner.winningPlan);
      expect(stages).toContain('IXSCAN');
      expect(stages).not.toContain('COLLSCAN');
      const ixscan = findStageNode(explain.queryPlanner.winningPlan, 'IXSCAN');
      expect(ixscan?.['indexName']).toBe('purgePending_1');
    });
  });

  describe('DocumentUpload model indexes', () => {
    it('should have a TTL index on expiresAt (expireAfterSeconds: 0)', async () => {
      await DocumentUpload.ensureIndexes();
      const indexes = (await DocumentUpload.collection.indexes()) as {
        key: Record<string, number>;
        expireAfterSeconds?: number;
        [k: string]: unknown;
      }[];

      const ttlIndex = indexes.find(
        (idx) => idx.key['expiresAt'] === 1 && idx.expireAfterSeconds === 0,
      );

      expect(ttlIndex).toBeDefined();
      // Reminder, because a TTL index looks like cleanup and is not: this reaps the
      // ROW only. The stored parts and the engine-side multipart upload it named
      // are reclaimed by `jobs/documentCleanup.ts`, an hour later, from the
      // engine's own listing.
    });

    it('should have a compound index on (userId, createdAt desc)', async () => {
      await DocumentUpload.ensureIndexes();
      const indexes = (await DocumentUpload.collection.indexes()) as {
        key: Record<string, number>;
        [k: string]: unknown;
      }[];

      const index = indexes.find((idx) => idx.key['userId'] === 1 && idx.key['createdAt'] === -1);

      expect(index).toBeDefined();
    });
  });

  describe('DeviceProof model indexes', () => {
    it('declares and builds a UNIQUE index on tokenHash (one row per presented cookie)', async () => {
      expect(DeviceProof.schema.indexes()).toContainEqual([{ tokenHash: 1 }, { unique: true }]);
      await DeviceProof.ensureIndexes();
      const indexes = await DeviceProof.collection.indexes();
      const byHash = indexes.find((idx) => JSON.stringify(idx.key) === '{"tokenHash":1}');
      expect(byHash?.unique).toBe(true);
    });
  });

  describe('PwnedRangeCache model indexes', () => {
    it('should have a unique prefix index, a partial TTL on fetchedAt and the cap index', async () => {
      await PwnedRangeCache.ensureIndexes();
      const indexes = (await PwnedRangeCache.collection.indexes()) as {
        key: Record<string, number>;
        unique?: boolean;
        expireAfterSeconds?: number;
        partialFilterExpression?: Record<string, unknown>;
        [k: string]: unknown;
      }[];

      const prefixIndex = indexes.find((idx) => idx.key['prefix'] === 1);
      expect(prefixIndex).toBeDefined();
      expect(prefixIndex!.unique).toBe(true);

      // Exactly one TTL index, and it can only ever reach ON-DEMAND rows: seeded
      // rows are outside its partial filter. Its retention is a MULTIPLE of the
      // freshness window, because getRange serves a stale row as the fallback
      // when HIBP is unreachable.
      const ttl = indexes.filter((idx) => typeof idx.expireAfterSeconds === 'number');
      expect(ttl).toHaveLength(1);
      expect(ttl[0]!.key).toEqual({ fetchedAt: 1 });
      expect(ttl[0]!.partialFilterExpression).toEqual({ source: 'hibp' });
      expect(ttl[0]!.expireAfterSeconds).toBe(
        config.BREACH_CACHE_TTL_DAYS * ON_DEMAND_RANGE_RETENTION_WINDOWS * 86_400,
      );
      expect(ON_DEMAND_RANGE_RETENTION_WINDOWS).toBeGreaterThan(1);
      // The declaration too, not only a live index: an index built earlier with
      // these options would survive a schema that stopped declaring them.
      expect(PwnedRangeCache.schema.indexes()).toContainEqual([
        { fetchedAt: 1 },
        {
          expireAfterSeconds:
            config.BREACH_CACHE_TTL_DAYS * ON_DEMAND_RANGE_RETENTION_WINDOWS * 86_400,
          partialFilterExpression: { source: 'hibp' },
        },
      ]);

      // The row cap counts and walks the on-demand rows through this index.
      const capIndex = indexes.find(
        (idx) => JSON.stringify(idx.key) === JSON.stringify({ source: 1, fetchedAt: 1, _id: 1 }),
      );
      expect(capIndex).toBeDefined();
      expect(capIndex!.expireAfterSeconds).toBeUndefined();
    });
  });

  // NOTE: A "Connection pool config" test was removed here. It asserted only
  // `mongoose.connection.readyState === 1` — a precondition of the entire suite,
  // not the pool sizing its name advertised. The real maxPoolSize/minPoolSize
  // wiring lives in `config/database.ts`'s `connectDatabase`, which the test
  // harness (tests/setup.ts) deliberately bypasses: it connects via a bare
  // `mongoose.connect(uri)` with no pool options, so the connected client's
  // options reflect the driver defaults, NOT `config.MONGO_*_POOL_SIZE`. The
  // block therefore could not be repaired to assert the pool settings in this
  // harness (and the config-level `min > max` rejection is covered by
  // config.test.ts). Removed rather than left as false coverage.
});
