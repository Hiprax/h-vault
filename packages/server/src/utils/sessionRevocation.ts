import mongoose from 'mongoose';
import { RefreshToken } from '../models/RefreshToken.js';
import { supportsTransactions } from './transactionSupport.js';

/**
 * Ending sessions: the one module every request by which somebody ends a session, or
 * replaces the password, goes through, and the operator's `end-sessions` command with
 * them. Outside it stay the session cap at sign-in, the
 * first sweep of reuse detection, token cleanup and account erasure.
 *
 * ## A session is a family, never a row
 *
 * A refresh spends its row and stores a successor with a new `_id` and a new token
 * under the same `familyId`. The row a page listed, or the one a cookie names, is
 * therefore only the member its holder knew. Deleting that row alone leaves a session
 * that has renewed since signed in, for as long as it goes on renewing, after its
 * owner was told that it is over.
 *
 * ## A delete has to meet a refresh that is under way
 *
 * A plain delete that runs beside a rotation removes the spent row and misses the
 * successor, which is committed a moment later. In a transaction the two write the
 * same claimed row, so one of them fails and runs again, and whichever is second sees
 * what the first one did. A standalone server has no transactions and nothing
 * conflicts there: the delete runs twice, for a successor stored while the first one
 * ran, and `refresh` looks at the row it claimed once more after storing a successor
 * and gives it back when that row is gone.
 *
 * One renewal outlives {@link endOtherSessions}: that of the CALLER's own cookie, still
 * under way. In a transaction the caller's row is read and not written, so nothing
 * conflicts, it still looks live and its family is spared. On a standalone server it
 * already looks spent and is kept alone, so the refresh finds the row it claimed. Either
 * way it is a copy the owner has not met yet, as an unrenewed one is, and the owner's
 * next refresh reports it.
 *
 * ## What goes with a family
 *
 * Its spent rows, and they are what recognises a replayed copy. A session that was
 * ended is therefore refused later without a report. The caller's own spent row is
 * kept where the owner ends a session from the list or ends all the others; a sign-out
 * keeps nothing.
 */

type UserId = mongoose.Types.ObjectId | string;
type RowFilter = Record<string, unknown>;

/**
 * Deletes what `choose` names, and returns how many rows went (spent ones included).
 *
 * `choose` reads inside the transaction and is asked again on every run of it: the row
 * it judged may be the very one a refresh claimed meanwhile. The count is assigned and
 * not added up there, because an aborted run's deletes were taken back. On a standalone
 * server both deletes do happen, and they use ONE choice: a renewal between them must
 * not turn "spare the caller" into "end the caller".
 */
async function deleteChosen(
  choose: (session?: mongoose.ClientSession) => Promise<RowFilter>,
): Promise<number> {
  if (!supportsTransactions(mongoose.connection)) {
    const chosen = await choose();
    const first = await RefreshToken.deleteMany(chosen);
    const second = await RefreshToken.deleteMany(chosen);
    return first.deletedCount + second.deletedCount;
  }

  let deleted = 0;
  const session = await mongoose.startSession();
  try {
    await session.withTransaction(async () => {
      const result = await RefreshToken.deleteMany(await choose(session), { session });
      deleted = result.deletedCount;
    });
  } finally {
    await session.endSession();
  }
  return deleted;
}

/**
 * The row the caller's own cookie names, when it is this account's. From the primary:
 * a lagging secondary could still show a spent row as live, and sparing its family
 * would spare whoever renewed the copy.
 */
async function callersRow(
  userId: UserId,
  callerTokenHash: string | null,
  session?: mongoose.ClientSession,
) {
  if (callerTokenHash === null) return null;
  return RefreshToken.findOne(
    { tokenHash: callerTokenHash, userId },
    'familyId usedAt expiresAt',
    session ? { session } : {},
  )
    .read('primary')
    .lean();
}

/**
 * Ends one session: every row of its family, live, spent or expired.
 *
 * `by` is given where the owner ends a session from a list. The session ended there
 * can be a thief's, opened by renewing a copy of the caller's own cookie, and then it
 * is in the caller's own family: the caller's cookie names a SPENT row of it. That one
 * row stays. It can no longer refresh, and the owner's next refresh with it is what
 * recognises the copy and reports it. Unless it is itself the row the owner chose to
 * end, `by.endedRow`.
 *
 * @returns how many rows were deleted; 0 when the session was already over.
 */
export async function endSessionFamily(
  userId: UserId,
  familyId: string,
  by?: { callerTokenHash: string | null; endedRow: mongoose.Types.ObjectId },
): Promise<number> {
  return deleteChosen(async (session) => {
    const family = { userId, familyId };
    if (!by) return family;
    const own = await callersRow(userId, by.callerTokenHash, session);
    const reportsTheft =
      own?.usedAt != null && own.familyId === familyId && !own._id.equals(by.endedRow);
    return reportsTheft ? { ...family, _id: { $ne: own._id } } : family;
  });
}

/**
 * Ends every session of the account but the caller's.
 *
 * The caller is recognised by the row their cookie names, and their family is spared
 * ONLY while that row is live:
 * - live: the whole family stays, its spent rows too, so that an old copy of the
 *   cookie is still recognised when it is replayed;
 * - spent: somebody has already renewed this cookie, and that session is in the
 *   caller's family. The family goes, except the spent row itself, for the reason
 *   {@link endSessionFamily} gives. Whether its time is over too makes no difference;
 * - missing, expired or another account's: nothing is spared.
 *
 * `callerTokenHash` is the hash of the presented cookie, or `null` without one. Each
 * caller reads and hashes its cookie BEFORE its own first write, so nothing a request
 * carries can fail between that write and this.
 *
 * @returns how many rows were deleted.
 */
export async function endOtherSessions(
  userId: UserId,
  callerTokenHash: string | null,
): Promise<number> {
  return deleteChosen(async (session) => {
    const own = await callersRow(userId, callerTokenHash, session);
    if (own?.usedAt != null) return { userId, _id: { $ne: own._id } };
    if (own && own.expiresAt > new Date()) return { userId, familyId: { $ne: own.familyId } };
    return { userId };
  });
}

/**
 * Ends every session of the account, the caller's included: a new master password is a
 * new footing, and a cookie copied before it must not outlive it. The operator's
 * `end-sessions` command calls it too, beside a server that may be running.
 *
 * Inside the caller's transaction this is one delete in it, so that a change which does
 * not commit signs nobody out.
 *
 * @returns how many rows were deleted.
 */
export async function endAllSessions(
  userId: UserId,
  session?: mongoose.ClientSession,
): Promise<number> {
  if (session) return (await RefreshToken.deleteMany({ userId }, { session })).deletedCount;
  return deleteChosen(() => Promise.resolve({ userId }));
}
