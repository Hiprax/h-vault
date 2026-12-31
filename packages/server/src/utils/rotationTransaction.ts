import { httpErrors } from '@hiprax/errors';
import mongoose from 'mongoose';
import { createModuleLogger, errorMessage } from './logger.js';

const logger = createModuleLogger('rotation-transaction');

/**
 * The transaction reads at `snapshot`, so the two account totals a rotation takes
 * (before its first write and after its last) see ONE snapshot plus its own writes, and
 * their difference is exactly the rotation's own change (F-24); at `local` a
 * transaction only "might" read from one snapshot. The write concern is the
 * deployment's default, deliberately: forcing `majority` without a time limit could
 * hold a degraded replica set's commit (and the raised fence) indefinitely.
 */
const ROTATION_TRANSACTION_OPTIONS = {
  readConcern: { level: 'snapshot' },
} as const;

/**
 * How many runs of one rotation the database may throw away before the account gets an
 * answer. A transaction that does not fit in the cache does not fit the next time
 * either, unless another large operation was using it: measured, the driver ran one 17
 * times in two minutes, with the account's write fence up throughout.
 */
const MAX_DISCARDED_RUNS = 3;

/**
 * What a rotation (or a re-seal) is told when the database rolled it back. 409, because
 * production removes the text of a 5xx; under 200 characters with the remedy first,
 * because the page cuts there; without `data`, which on a 409 means a stale vault key.
 */
const ROTATION_ROLLED_BACK_MESSAGE =
  'Try again in a few minutes. If it keeps failing, whoever runs this server should give ' +
  'the database more memory: a large vault needs it. Your vault is unchanged.';

const WRITE_CONFLICT = 112;
const NO_SUCH_TRANSACTION = 251;
const TRANSACTION_LIFETIME_EXCEEDED = 290;
const TEMPORARILY_UNAVAILABLE = 365;
const TRANSACTION_TOO_LARGE_FOR_CACHE = 388;

/** The codes that say, label or no label, that the transaction is gone and wrote nothing. */
const ROLLED_BACK_CODES: ReadonlySet<unknown> = new Set([
  WRITE_CONFLICT,
  NO_SUCH_TRANSACTION,
  TRANSACTION_LIFETIME_EXCEEDED,
  TEMPORARILY_UNAVAILABLE,
  TRANSACTION_TOO_LARGE_FOR_CACHE,
]);

/**
 * Inside a transaction mongod reports a rollback that freed its cache as an ordinary
 * write conflict (112), and only the text tells the two apart. The first pair is
 * MongoDB 8.0's wording, the second that of 8.2 and 8.3.
 */
const CACHE_PRESSURE_TEXT =
  /rolled back for eviction|cache overflow|oldest pinned transaction|cache capacity has overflown/i;

/** Whether the database rolled this run back because it could not hold it in its cache. */
function isCachePressure(error: unknown): boolean {
  if (!(error instanceof mongoose.mongo.MongoError)) return false;
  return (
    error.code === TEMPORARILY_UNAVAILABLE ||
    error.code === TRANSACTION_TOO_LARGE_FOR_CACHE ||
    (error.code === WRITE_CONFLICT && CACHE_PRESSURE_TEXT.test(error.message))
  );
}

/**
 * Whether `error` proves that the transaction committed nothing.
 *
 * Never for a commit whose outcome is unknown, which may have landed. The driver labels
 * most of those; a missing transaction reported beside a write concern error is one the
 * server leaves without either label for the same reason.
 */
function provesRollback(error: unknown): error is mongoose.mongo.MongoError {
  if (!(error instanceof mongoose.mongo.MongoError)) return false;
  if (error.hasErrorLabel('UnknownTransactionCommitResult')) return false;
  if (error.hasErrorLabel('TransientTransactionError')) return true;
  if (
    error instanceof mongoose.mongo.MongoServerError &&
    error.errorResponse.writeConcernError !== undefined
  ) {
    return false;
  }
  return ROLLED_BACK_CODES.has(error.code);
}

/**
 * Runs `work` as the ONE transaction of a rotation or a re-seal of `userId`'s vault.
 *
 * An ordinary write conflict is repeated by the driver as always. A run the database
 * threw away for want of cache is repeated until {@link MAX_DISCARDED_RUNS} are gone,
 * and any transaction it finally rolled back is refused with a 409 that says so; every
 * other error passes through as it is.
 */
export async function runRotationTransaction(
  session: mongoose.ClientSession,
  userId: string,
  work: () => Promise<void>,
): Promise<void> {
  const refuse = (reason: string): Error => {
    logger.warn('Vault key rotation refused: the database rolled its transaction back', {
      userId,
      reason,
    });
    return httpErrors.conflict(ROTATION_ROLLED_BACK_MESSAGE);
  };

  let discardedRuns = 0;
  try {
    await session.withTransaction(async () => {
      // The refusal is thrown from here, whichever way the runs before were lost: an
      // error of the driver's own would carry the label that has it try again.
      if (discardedRuns >= MAX_DISCARDED_RUNS) {
        throw refuse(`${String(discardedRuns)} runs were rolled back`);
      }
      try {
        await work();
      } catch (error) {
        if (isCachePressure(error)) discardedRuns += 1;
        throw error;
      }
      // Only the commit is left, and nothing here sees one fail: if this callback is
      // called again after a complete run, that run was thrown away. Counted now, for
      // that case; a commit that succeeds never asks.
      discardedRuns += 1;
    }, ROTATION_TRANSACTION_OPTIONS);
  } catch (error) {
    if (provesRollback(error)) throw refuse(errorMessage(error));
    throw error;
  }
}
