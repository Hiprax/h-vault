import mongoose, { Schema, type Model, type Types } from 'mongoose';

// ----- Main Interface -----

/**
 * Proof that the OWNER cancelled one single-segment transfer.
 *
 * A single-segment part is stored straight at the document's final object key, so a
 * part still being stored when its staging row disappears leaves an object that may
 * be anybody's: litter from a cancelled transfer, or the only bytes of a document
 * whose insert is running, or landed behind a lost reply. A missing staging row
 * cannot tell those apart, because a completion removes it too. This row can. The
 * cancel and the completion both take the staging row with ONE atomic
 * `findOneAndDelete`, so a cancel that took it proves that no completion ever will,
 * and only then may the late part delete what it stored
 * (`documentController.reclaimUnownedPartObject`).
 *
 * PRIVATE to the server: no response, export or backup carries it. It is not a lock
 * either, so it does not live in `job_locks`, where a row means "somebody is
 * working on this".
 *
 * Losing one is harmless. The object then waits for the collector's orphan sweep,
 * so the write is best-effort and an erasure simply removes the account's rows.
 */
export interface IDocumentUploadAbort {
  /** The upload's id, which would have become the document's. Never minted here. */
  _id: Types.ObjectId;
  userId: Types.ObjectId;
  /** The key the transfer wrote to; a proof speaks for this object and no other. */
  objectKey: string;
  /**
   * The staging row's own deadline, copied and never slid: past it no completion
   * could have succeeded and the proof has nothing left to say.
   */
  expiresAt: Date;
}

// ----- Main Schema -----

const documentUploadAbortSchema = new Schema<IDocumentUploadAbort>(
  {
    // Declared, so Mongoose mints none: a proof about no particular upload is refused.
    _id: { type: Schema.Types.ObjectId, required: true },
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    objectKey: { type: String, required: true, maxlength: 200 },
    expiresAt: { type: Date, required: true },
  },
  { collection: 'document_upload_aborts', versionKey: false },
);

// ----- Indexes -----

/** Backs the account erasure, which removes an account's rows by `userId`. */
documentUploadAbortSchema.index({ userId: 1 });
/** TTL. A lapsed proof is never honoured before the monitor removes it either. */
documentUploadAbortSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// ----- Model -----

export const DocumentUploadAbort: Model<IDocumentUploadAbort> =
  mongoose.model<IDocumentUploadAbort>('DocumentUploadAbort', documentUploadAbortSchema);
