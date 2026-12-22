import type { Types } from 'mongoose';

/**
 * The one definition of a LIVE session.
 *
 * A row in `refresh_tokens` is not a session. Rotation leaves the spent row behind
 * (`usedAt` set) so that a replay can be recognised, and the cleanup job removes an
 * expired one only every few hours. A session is live when its token was never
 * spent AND has time left, and the session cap, the session list, the refresh claim
 * and the cleanup job all ask through this module: a second copy that forgot the
 * expiry is how rows that could no longer sign anybody in filled the cap, evicted a
 * session that could, and showed as active.
 *
 * `now` is a parameter so that one operation decides on ONE instant: with a clock
 * read per query, a row can be counted by the first and missed by the second.
 *
 * It answers "is this session usable", never "which rows must a revocation remove":
 * a revocation deletes by owner or by family and takes the spent and the expired
 * rows with it.
 */

/** Matches an unspent row with time left at `now`: `expiresAt` itself is too late. */
export function liveAt(now: Date) {
  return { usedAt: null, expiresAt: { $gt: now } };
}

/** Matches the sessions of `userId` that are live at `now`. */
export function liveSessionFilter(userId: Types.ObjectId | string, now: Date) {
  return { userId, ...liveAt(now) };
}

/**
 * The exact complement of {@link liveAt} among unspent rows, so that a row is
 * expired from the very millisecond it stops being live. `usedAt: null` matches a
 * missing field too, which is how an unspent row is stored.
 */
export function expiredUnspentAt(now: Date) {
  return { usedAt: null, expiresAt: { $lte: now } };
}
