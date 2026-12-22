/**
 * The `document_upload_aborts` row: what a cancelled single-segment transfer leaves
 * behind so that a part still being stored may delete its own object. What the
 * handlers do with it is `document-uploads.test.ts` (written) and
 * `document-parts.test.ts` (required); this is what the collection itself accepts.
 */
import { describe, it, expect } from 'vitest';
import { Types } from 'mongoose';
import { DocumentUploadAbort } from '../src/models/DocumentUploadAbort.js';

const proof = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
  _id: new Types.ObjectId(),
  userId: new Types.ObjectId(),
  objectKey: 'u/owner/d/upload',
  expiresAt: new Date(Date.now() + 60_000),
  ...overrides,
});

describe('DocumentUploadAbort model', () => {
  it('stores the upload, its owner, its object and its deadline, and nothing else', async () => {
    // The collection's NAME is part of what an operator and a later migration see;
    // Mongoose would have derived another one.
    expect(DocumentUploadAbort.collection.collectionName).toBe('document_upload_aborts');
    const written = proof({ userId: new Types.ObjectId().toHexString() });
    const sent: Record<string, unknown> = { ...written, encryptedDek: 'never stored' };

    await DocumentUploadAbort.create(sent);

    const rows = await DocumentUploadAbort.collection.find({}).toArray();
    // The owner as an ObjectId, however it was handed in: the erasure looks for one.
    expect(rows).toEqual([{ ...written, userId: new Types.ObjectId(String(written.userId)) }]);
  });

  it.each(['_id', 'userId', 'objectKey', 'expiresAt'])(
    'refuses a proof without its %s, and writes nothing',
    async (field) => {
      await expect(DocumentUploadAbort.create(proof({ [field]: undefined }))).rejects.toThrow(
        field,
      );
      expect(await DocumentUploadAbort.collection.countDocuments({})).toBe(0);
    },
  );
});
