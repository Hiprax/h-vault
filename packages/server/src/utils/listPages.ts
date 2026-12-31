import type { Response } from 'express';
import type { IndexDefinition, Model } from 'mongoose';
import {
  LIST_CURSOR_BATCH_SIZE,
  closingMembers,
  jsonArrayOf,
  sendJsonStream,
} from './jsonStream.js';
import { listSendDeadlineMs } from './listReadBudget.js';

/** The server's answer to a hint naming an index it does not have (`BadValue`). */
const HINTED_INDEX_MISSING = 2;

/**
 * Runs `query` with the list's index named and, on a server that has not built it
 * yet, once more without. On that answer ONLY: any other failure is the caller's to
 * report, and asking a failing database twice would double what it is failing under.
 */
async function preferringIndex<R>(
  index: IndexDefinition,
  query: (options: { hint?: IndexDefinition }) => Promise<R>,
): Promise<R> {
  try {
    return await query({ hint: index });
  } catch (error: unknown) {
    if ((error as { code?: unknown } | null)?.code !== HINTED_INDEX_MISSING) throw error;
    return query({});
  }
}

/** One page of a list, and everything that decides which rows it is. */
export interface ListPage<T> {
  readonly model: Model<T>;
  /** Whose rows, and which of them. Repeated on every query. */
  readonly filter: Record<string, unknown>;
  /** The column asked for; `_id` breaks its ties, so the order is TOTAL. */
  readonly sortBy: string;
  readonly sortOrder: 'asc' | 'desc';
  readonly page: number;
  readonly limit: number;
  /** What a row leaves the server without. */
  readonly projection: string;
  /** The index holding every field `filter` and `sortBy` can name, and `_id`. */
  readonly index: IndexDefinition;
  /** Names the list in the log. */
  readonly label: string;
}

/**
 * Sends one page of a list: the vault's, its trash, the documents and theirs.
 *
 * TWO STEPS, so that a page reads its own rows and no others. The sort carries an
 * `_id` tiebreak (a page is `skip`/`limit`, so the order has to be total, and an
 * import or a bulk move stamps one instant across every row it touches), and a sort
 * no index serves had the database read EVERY row the filter matched, up to
 * `MAX_ITEMS_PER_USER` of up to half a megabyte, to return a few.
 *
 *   1. The count and the page's ids, both answered from `index` alone. The index is
 *      NAMED, because the planner otherwise prefers a shorter one and goes back to
 *      the rows. Both run before the first byte, so a failure here is an ordinary
 *      error response.
 *   2. The rows, `LIST_CURSOR_BATCH_SIZE` ids per query, each batch put back in the
 *      order of the ids (`$in` promises none) and WRITTEN before the next is asked
 *      for. No cursor is open while the server waits for a slow client, and what
 *      that client keeps resident is one batch.
 *
 * Every row query repeats `filter`, so a row trashed, restored or moved since step 1
 * is left out rather than sent under a list it no longer belongs to. Such a page is
 * short; `total` and `totalPages` are the count's, and they, not a page's length, are
 * what the client walks by.
 *
 * A failure after the first byte destroys the connection rather than appending an
 * error to a half-sent page (`utils/jsonStream.ts`).
 */
export async function sendListPage<T>(res: Response, list: ListPage<T>): Promise<void> {
  const { model, filter, sortBy, page, limit, index } = list;
  const direction = list.sortOrder === 'asc' ? 1 : -1;

  const total = await preferringIndex(index, (options) =>
    model.countDocuments(filter, options).exec(),
  );
  const ids = await preferringIndex(index, (options) =>
    model
      .find(filter, { _id: 1 }, options)
      .sort({ [sortBy]: direction, _id: direction })
      .skip((page - 1) * limit)
      .limit(limit)
      .lean<{ _id: unknown }[]>()
      .exec(),
  );

  async function* rows(): AsyncGenerator {
    for (let start = 0; start < ids.length; start += LIST_CURSOR_BATCH_SIZE) {
      const batch = ids.slice(start, start + LIST_CURSOR_BATCH_SIZE).map((row) => row._id);
      const found = await model
        .find({ ...filter, _id: { $in: batch } })
        .select(list.projection)
        .hint({ _id: 1 })
        .lean<{ _id: unknown }[]>()
        .exec();
      const byId = new Map(found.map((row) => [String(row._id), row]));
      for (const id of batch) {
        const row = byId.get(String(id));
        if (row !== undefined) yield row;
      }
    }
  }

  res.status(200);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  await sendJsonStream(
    res,
    (async function* listPage() {
      yield '{"success":true,"data":';
      yield* jsonArrayOf(rows());
      yield closingMembers({
        pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
      });
    })(),
    { deadlineMs: listSendDeadlineMs, label: list.label },
  );
}
