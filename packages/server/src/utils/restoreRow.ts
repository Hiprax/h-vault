/**
 * What one row of a restored backup may hold before Mongoose is given it.
 *
 * Every other request is checked field by field by its schema. A restore's rows are
 * not: one bad row costs that row and not the backup, so `backupPayloadSchema` takes
 * them as loose objects and the model judges each as it is written. The model has the
 * right limits, but it applies them LAST. A list that is too long is built and
 * validated entry by entry before its length is refused, an object where a single
 * value belongs is printed into the error that refuses it, and the name of a field no
 * entry has is resolved as a path before it is dropped or refused. So the work grows with
 * whatever the file holds. Here the shape is settled first.
 *
 * It decides nothing else: which values are present, valid or too long stays the
 * model's business.
 */
import { MAX_TAGS_PER_ITEM, PASSWORD_HISTORY_MAX } from '@hvault/shared';

/** Every field a stored password-history entry has. */
const HISTORY_ENTRY_FIELDS = ['encryptedPassword', 'iv', 'tag', 'changedAt'] as const;

/** A row the restore skips because of its shape, as `invalid_item_data` or `invalid_folder_data`. */
export class RestoreRowShapeError extends Error {
  constructor() {
    super('A list is longer than its limit, or a single value is a list or an object');
    this.name = 'RestoreRowShapeError';
  }
}

/** `value` when it is a string, number, boolean, `null` or absent: nothing with entries of its own. */
function singleValue(value: unknown): unknown {
  if (typeof value === 'object' && value !== null) throw new RestoreRowShapeError();
  return value;
}

/** A history entry rebuilt from the fields it can have, so that no other name goes on. */
function historyEntry(entry: unknown): unknown {
  if (typeof entry !== 'object' || entry === null) return entry;
  if (Array.isArray(entry)) throw new RestoreRowShapeError();
  const given = entry as Record<string, unknown>;
  return Object.fromEntries(
    HISTORY_ENTRY_FIELDS.filter((field) => Object.hasOwn(given, field)).map((field) => [
      field,
      singleValue(given[field]),
    ]),
  );
}

/** A list of at most `max` entries, counted before the first one is looked at. */
function listOf(value: unknown, max: number, entryOf: (entry: unknown) => unknown): unknown {
  if (!Array.isArray(value)) return singleValue(value);
  if (value.length > max) throw new RestoreRowShapeError();
  return value.map(entryOf);
}

/**
 * `row`, the allowlisted fields of a restored item or folder, as it may be handed to
 * the model: `tags` and `passwordHistory` within the limits the model gives them, each
 * history entry holding its own fields only, and every other field a single value.
 * Throws {@link RestoreRowShapeError} for a row that is anything else.
 */
export function boundedRestoreRow(row: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(row).map(([field, value]) => {
      if (field === 'tags') return [field, listOf(value, MAX_TAGS_PER_ITEM, singleValue)];
      if (field === 'passwordHistory') {
        return [field, listOf(value, PASSWORD_HISTORY_MAX, historyEntry)];
      }
      return [field, singleValue(value)];
    }),
  );
}
