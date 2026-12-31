import mongoose, { Schema, type Model } from 'mongoose';

/** The `_id` of the one document this collection can hold. */
export const DOCUMENT_SWEEP_REFUSAL_ID = 'orphan-sweep';

/**
 * The orphan sweep's standing refusal (`jobs/documentCleanup.ts`, SEC-09): present
 * while the sweep is stopped, absent otherwise.
 *
 * The sweep deletes stored files that no row names. After an older database has been
 * restored, the files of every document it lacks look exactly like that, so a run
 * that finds too many of them deletes nothing and writes this document. It lives in
 * the database, not in the process, because the refusal has to survive a restart,
 * and it has no expiry on purpose: judged again later, the same files would soon be
 * a minority of their window (new uploads are enough) and would be deleted. In the
 * application only `DOCUMENT_ORPHAN_SWEEP_FORCE=true` removes it.
 */
export interface IDocumentSweepRefusal {
  _id: string;
  /** When the sweep first refused. A later refused run does not renew it. */
  refusedAt: Date;
  /** How many of the files that run counted had no row. */
  unnamed: number;
  /** How many files that run counted: those old enough to delete, and younger ones without a row. */
  counted: number;
}

const documentSweepRefusalSchema = new Schema<IDocumentSweepRefusal>(
  {
    _id: { type: String, required: true },
    refusedAt: { type: Date, required: true },
    unnamed: { type: Number, required: true },
    counted: { type: Number, required: true },
  },
  { collection: 'document_sweep_state', versionKey: false },
);

export const DocumentSweepRefusal: Model<IDocumentSweepRefusal> =
  mongoose.model<IDocumentSweepRefusal>('DocumentSweepRefusal', documentSweepRefusalSchema);
