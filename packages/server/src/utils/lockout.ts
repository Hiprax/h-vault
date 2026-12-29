/**
 * The failed-authentication brake, per FACTOR, in ONE module.
 *
 * Two factors, two states. The PASSWORD factor keeps the four legacy top-level
 * fields (`failedLoginAttempts`, `lockoutUntil`, `lockoutEpisodeId`,
 * `lockoutNotifiedAt`) under their old names; the SECOND factor keeps the same
 * four facts in `User.secondFactorLockout`. A wrong password writes only the
 * first, a wrong TOTP or backup code only the second, and each factor is read
 * only by its own step. One shared counter is what let ten wrong codes refuse
 * the CORRECT password with a distinct `ACCOUNT_LOCKED`, which confirmed the
 * password to whoever presented it.
 *
 * An attempt is counted BEFORE its credential is compared and undone when it was
 * right: {@link reserveAttempt}, then {@link refundAttempt} or {@link announceLock}.
 *
 * Every write the brake makes lives here, so the two places that check a credential
 * (`authController.login` for the password, `utils/secondFactor.ts` for every code)
 * cannot drift apart again, and every discharge goes through
 * {@link lockoutClearUpdate} or its document twin.
 */
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import type mongoose from 'mongoose';
import type { HydratedDocument, UpdateQuery } from 'mongoose';
import { LOCKOUT_DURATION_MINUTES, MAX_LOGIN_ATTEMPTS, maskEmail } from '@hvault/shared';
import { config } from '../config/index.js';
import { User } from '../models/User.js';
import type { IUser } from '../models/User.js';
import { sendAccountUnlockEmail } from './email.js';
import { notifySecurityEventLater } from './securityNotifications.js';
import { derivePurposeKey } from './token.js';
import { createModuleLogger } from './logger.js';

const logger = createModuleLogger('lockout');

/** Which factor's state a failure, a lock or a discharge belongs to. */
export type LockoutFactor = 'password' | 'second_factor';

/** Every factor an unlock link may name. The claim is checked against this list. */
export const LOCKOUT_FACTORS: readonly LockoutFactor[] = ['password', 'second_factor'];

const LOCKOUT_DURATION_MS = LOCKOUT_DURATION_MINUTES * 60 * 1000;

/**
 * How often a lockout that is already running may be pushed further out.
 *
 * During a password lockout every unproven attempt extends the deadline, so the
 * brake holds for as long as guessing continues, but at most once per this
 * interval: the reserving write moves only a deadline at least this old and
 * otherwise stores the row unchanged, so a flood of attempts costs the account
 * ONE modified User write a minute rather than one per request. Unbounded User
 * writes would also abort the owner's own vault-key rotation, whose transaction
 * writes the User document last.
 */
const LOCKOUT_EXTENSION_INTERVAL_MS = 60 * 1000;

/**
 * How long an emailed unlock link stays usable.
 *
 * ONE definition, because three things have to agree on it: the JWT's own
 * `expiresIn`, the re-mail decision in {@link announceLock} (which asks whether
 * the outstanding token will still verify when the new lockout ends), and the
 * sentence a user reads in `utils/email.ts` — "This link will expire in 1 hour".
 * The last of those is prose and no test can pin it, so the value must not be
 * changed here without changing it there.
 *
 * It must stay STRICTLY GREATER than `LOCKOUT_DURATION_MS`. The link is the
 * shortcut out of a lockout, so a token that expires before the lockout it was
 * minted for would leave the owner waiting out the full window with a dead link
 * in their inbox — the failure this whole mechanism exists to prevent.
 */
const UNLOCK_TOKEN_TTL_MINUTES = 60;
const UNLOCK_TOKEN_TTL_MS = UNLOCK_TOKEN_TTL_MINUTES * 60 * 1000;

/** The payload an unlock link carries. `factor` is absent on links minted before it existed. */
export interface JwtUnlockPayload {
  userId: string;
  purpose: string;
  stateHash: string;
  factor?: LockoutFactor;
}

interface FactorPaths {
  attempts: string;
  until: string;
  episode: string;
  notified: string;
  /** The top-level path a projection must name to read the three below it. */
  projection: string;
}

const FACTOR_PATHS: Record<LockoutFactor, FactorPaths> = {
  password: {
    attempts: 'failedLoginAttempts',
    until: 'lockoutUntil',
    episode: 'lockoutEpisodeId',
    notified: 'lockoutNotifiedAt',
    projection: '+lockoutEpisodeId +lockoutNotifiedAt',
  },
  second_factor: {
    attempts: 'secondFactorLockout.failedAttempts',
    until: 'secondFactorLockout.until',
    episode: 'secondFactorLockout.episodeId',
    notified: 'secondFactorLockout.notifiedAt',
    projection: '+secondFactorLockout',
  },
};

/** One factor's state, read off a loaded user document whatever its storage. */
export interface FactorState {
  failedAttempts: number;
  until?: Date | undefined;
  episodeId?: string | undefined;
}

export function factorStateOf(
  user: Pick<
    IUser,
    'failedLoginAttempts' | 'lockoutUntil' | 'lockoutEpisodeId' | 'secondFactorLockout'
  >,
  factor: LockoutFactor,
): FactorState {
  if (factor === 'password') {
    return {
      failedAttempts: user.failedLoginAttempts,
      until: user.lockoutUntil,
      episodeId: user.lockoutEpisodeId,
    };
  }
  const state = user.secondFactorLockout;
  return {
    failedAttempts: state?.failedAttempts ?? 0,
    until: state?.until,
    episodeId: state?.episodeId,
  };
}

/**
 * The update that ends one factor's lock episode, as ONE definition per factor.
 *
 * A lockout is four facts, not one — the counter, the deadline, the episode
 * identity the emailed link is bound to, and the timestamp of the link mailed for
 * it — and every site that discharges a lockout has to clear all four. Leaving
 * the episode behind would keep a spent unlock link alive; leaving the mail
 * timestamp behind would suppress the next episode's mail. The discharge sites
 * are: a right password that finds a served lockout ({@link refundAttempt}, and
 * `login` itself for a browser with a device proof, which reserves nothing here),
 * the completion of a sign-in (only for a factor that is not locked at that moment:
 * a client that proved itself past a running lockout does not clear what strangers
 * built), `unlockAccount`, and `resetPassword`, which merges it into the one write
 * that stores the new credential. A served SECOND-factor lockout is replaced by the
 * reservation that finds it.
 *
 * A fresh object per call: Mongoose may annotate the update it is handed, and a
 * shared literal would carry that annotation into the next caller.
 */
export function lockoutClearUpdate(factor: LockoutFactor): UpdateQuery<IUser> {
  if (factor === 'second_factor') {
    return { $unset: { secondFactorLockout: 1 } };
  }
  return {
    $set: { failedLoginAttempts: 0 },
    $unset: { lockoutUntil: 1, lockoutEpisodeId: 1, lockoutNotifiedAt: 1 },
  };
}

/**
 * The same discharge applied to a loaded document, for a caller that must correct
 * the copy it loaded (`login`'s served discharge). Change it together with
 * {@link lockoutClearUpdate}.
 */
export function clearLockoutStateOnDocument(
  user: HydratedDocument<IUser>,
  factor: LockoutFactor,
): void {
  if (factor === 'second_factor') {
    user.secondFactorLockout = undefined;
    return;
  }
  user.failedLoginAttempts = 0;
  user.lockoutUntil = undefined;
  user.lockoutEpisodeId = undefined;
  user.lockoutNotifiedAt = undefined;
}

function generateStateHash(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

/** The episode an unlock link for `factor` must name, read off a loaded document. */
export function unlockEpisodeOf(
  user: Pick<IUser, 'lockoutEpisodeId' | 'secondFactorLockout'>,
  factor: LockoutFactor,
): string | undefined {
  return factor === 'password' ? user.lockoutEpisodeId : user.secondFactorLockout?.episodeId;
}

/** Whether `stateHash` names `episodeId`. A missing episode matches nothing. */
export function unlockTokenNamesEpisode(stateHash: string, episodeId: string | undefined): boolean {
  return episodeId !== undefined && episodeId !== '' && stateHash === generateStateHash(episodeId);
}

function signUnlockToken(userId: string, episodeId: string, factor: LockoutFactor): string {
  return jwt.sign(
    {
      userId,
      purpose: 'account_unlock',
      // Bound to the EPISODE, never to the deadline: the deadline moves on every
      // re-lock and the identity does not.
      stateHash: generateStateHash(episodeId),
      // Signed, so a link can only ever discharge the factor it was mailed for.
      factor,
    } satisfies JwtUnlockPayload,
    derivePurposeKey(config.JWT_REFRESH_SECRET, 'account_unlock'),
    { algorithm: 'HS256', expiresIn: UNLOCK_TOKEN_TTL_MS / 1000 },
  );
}

/**
 * What {@link reserveAttempt} did, read off the row as the reserving write found it.
 */
export interface AttemptReservation {
  /**
   * - `counted`: the attempt has a slot; the credential may be compared.
   * - `locked`: the factor's lockout is running, so there was no slot.
   * - `gone`: no such account, or one that is being erased. Nothing was written.
   */
  kind: 'counted' | 'locked' | 'gone';
  /** The counter with this attempt in it; the threshold where nothing was counted. */
  attempts: number;
  /**
   * The deadline this write stored: it started a lockout (`counted`, the attempt
   * that reached the threshold) or pushed a running one out (`locked`). Null when
   * it left the deadline alone.
   */
  deadlineSet: Date | null;
  /** The deadline of an ended PASSWORD lockout this attempt found still stored. */
  endedUntil: Date | null;
}

const NOTHING_RESERVED: AttemptReservation = {
  kind: 'gone',
  attempts: MAX_LOGIN_ATTEMPTS,
  deadlineSet: null,
  endedUntil: null,
};

interface ReservationTimes {
  now: Date;
  /** Where a lockout that starts, or is extended, by this attempt ends. */
  deadline: Date;
  /** A running deadline before this instant is due for an extension. */
  extendBefore: Date;
}

function reservationTimes(): ReservationTimes {
  const now = new Date();
  const deadline = new Date(now.getTime() + LOCKOUT_DURATION_MS);
  return {
    now,
    deadline,
    extendBefore: new Date(deadline.getTime() - LOCKOUT_EXTENSION_INTERVAL_MS),
  };
}

/**
 * The reserving update: one aggregation stage, so whether there is a slot, the
 * count, the deadline and the episode are decided together, on the stored row.
 *
 * A PASSWORD lockout that is running is left exactly as it is, except that its
 * deadline moves when that is due. One that has ended keeps its count, so the
 * attempt that finds it reaches the threshold again and re-arms it: one attempt is
 * admitted, and a wrong one locks for another period. (A plain "count if below the
 * threshold" would refuse everybody who ever served a lockout, for ever.) A counter
 * left at the threshold without a deadline is treated the same way.
 *
 * The SECOND FACTOR differs twice. A running lockout is never extended, because it
 * is refused before a code is read. One that has ended starts over: the attempt is
 * the first of a fresh ten, with no deadline, episode or mail stamp left, because
 * codes fail for honest reasons (a phone clock that is off) and the password is
 * already proven at that step.
 *
 * `$ifNull` keeps an episode that exists and mints one only where there is none, so
 * exactly one of N concurrent attempts starts it and the link already in the
 * owner's inbox survives a re-lock. Every instant is passed in: the caller reads
 * the returned row against the same ones.
 */
function reservationStage(
  factor: LockoutFactor,
  { now, deadline, extendBefore }: ReservationTimes,
): { $set: Record<string, unknown> } {
  const paths = FACTOR_PATHS[factor];
  const attempts = `$${paths.attempts}`;
  const until = `$${paths.until}`;
  const running = { $gt: [until, now] };
  const episode = { $ifNull: [`$${paths.episode}`, crypto.randomUUID()] };
  const oneMoreThan = (counted: unknown) => ({
    $min: [{ $add: [counted, 1] }, MAX_LOGIN_ATTEMPTS],
  });

  if (factor === 'second_factor') {
    const state = '$secondFactorLockout';
    // A missing deadline sorts below every date, so "has ended" asks for one first.
    const ended = { $and: [{ $gt: [until, null] }, { $lte: [until, now] }] };
    const count = oneMoreThan({ $cond: [ended, 0, { $ifNull: [attempts, 0] }] });
    const counted = {
      $mergeObjects: [
        { $cond: [ended, {}, { $ifNull: [state, {}] }] },
        { failedAttempts: count },
        {
          $cond: [
            { $gte: [count, MAX_LOGIN_ATTEMPTS] },
            { until: deadline, episodeId: episode },
            {},
          ],
        },
      ],
    };
    return { $set: { secondFactorLockout: { $cond: [running, state, counted] } } };
  }

  const count = oneMoreThan({ $ifNull: [attempts, 0] });
  const setsDeadline = {
    $cond: [running, { $lt: [until, extendBefore] }, { $gte: [count, MAX_LOGIN_ATTEMPTS] }],
  };
  return {
    $set: {
      [paths.attempts]: { $cond: [running, attempts, count] },
      [paths.until]: { $cond: [setsDeadline, deadline, until] },
      [paths.episode]: { $cond: [setsDeadline, episode, `$${paths.episode}`] },
    },
  };
}

async function reserve(
  userId: mongoose.Types.ObjectId | null,
  factor: LockoutFactor,
): Promise<AttemptReservation> {
  const times = reservationTimes();
  const found = await User.findOneAndUpdate(
    // Never on an account being erased: the erasure must find the row as it left it.
    { _id: userId, deletionPending: { $ne: true } },
    [reservationStage(factor, times)],
    // `updatePipeline`: Mongoose takes a pipeline only when asked to, because it does
    // not cast one. `timestamps: false`: it would append `updatedAt` to the pipeline,
    // and a locked account must cost no modified row between two extensions.
    { returnDocument: 'before', updatePipeline: true, timestamps: false },
  ).select(FACTOR_PATHS[factor].projection);
  if (!found) return NOTHING_RESERVED;

  // The same decisions as the stage above, on the row it started from.
  const { failedAttempts, until } = factorStateOf(found, factor);
  if (until && until > times.now) {
    const extended = factor === 'password' && until < times.extendBefore;
    return {
      kind: 'locked',
      attempts: MAX_LOGIN_ATTEMPTS,
      deadlineSet: extended ? times.deadline : null,
      endedUntil: null,
    };
  }
  const startsOver = factor === 'second_factor' && until !== undefined;
  const attempts = Math.min((startsOver ? 0 : failedAttempts) + 1, MAX_LOGIN_ATTEMPTS);
  return {
    kind: 'counted',
    attempts,
    deadlineSet: attempts === MAX_LOGIN_ATTEMPTS ? times.deadline : null,
    endedUntil: factor === 'password' ? (until ?? null) : null,
  };
}

/**
 * Counts ONE attempt on `factor`, BEFORE the credential it brings is compared.
 *
 * Counting a failure after the comparison bounded nothing: every request that had
 * read the account before the threshold was stored still had its guess checked. With
 * the count first, no more than {@link MAX_LOGIN_ATTEMPTS} credentials are ever
 * being compared for one budget, however many requests arrive together.
 *
 * The caller compares, and then settles the reservation in one of two ways: a right
 * credential undoes it ({@link refundAttempt}), a wrong one keeps it and announces a
 * lockout it started ({@link announceLock}). A process that dies in between leaves
 * one attempt counted, which is the safe side.
 */
export async function reserveAttempt(
  userId: mongoose.Types.ObjectId,
  factor: LockoutFactor,
): Promise<AttemptReservation> {
  return reserve(userId, factor);
}

/**
 * The same awaited round trip {@link reserveAttempt} makes for a password, for a
 * login that named no account or one being erased: it can match nothing, so an
 * unregistered address costs what a registered one does and writes nothing.
 */
export async function reserveNothing(): Promise<AttemptReservation> {
  return reserve(null, 'password');
}

/**
 * Undoes exactly the attempt `reservation` counted, for a credential that was right.
 *
 * - The attempt started a lockout: matched on the deadline it wrote, so a lockout
 *   that is no longer its own (extended since, or discharged and started again) is
 *   left alone.
 * - It found a password lockout that had ended: that lockout was served, and a right
 *   password discharges it whole, counter included.
 * - Otherwise one is taken off the counter, unless something cleared it meanwhile.
 *
 * Every other attempt counted in between keeps its place.
 */
export async function refundAttempt(
  userId: mongoose.Types.ObjectId,
  factor: LockoutFactor,
  { kind, deadlineSet, endedUntil }: AttemptReservation,
): Promise<void> {
  if (kind !== 'counted') return;
  const paths = FACTOR_PATHS[factor];

  if (endedUntil !== null) {
    await User.updateOne(
      { _id: userId, [paths.until]: deadlineSet ?? endedUntil },
      lockoutClearUpdate(factor),
      { timestamps: false },
    );
    return;
  }
  // Its own lockout is recognised by the deadline it wrote and goes with the attempt.
  const armed = deadlineSet !== null;
  const mine = {
    _id: userId,
    ...(armed ? { [paths.until]: deadlineSet } : { [paths.attempts]: { $gt: 0 } }),
  };
  const attempts = `$${paths.attempts}`;
  if (factor === 'password') {
    // Never below zero: the counter may have been cleared since some of the attempts
    // taken back before this one were counted.
    const count = { $max: [{ $subtract: [attempts, 1] }, 0] };
    const lock = [paths.until, paths.episode, paths.notified];
    await User.updateOne(
      mine,
      [{ $set: { [paths.attempts]: count } }, ...(armed ? [{ $unset: lock }] : [])],
      { updatePipeline: true, timestamps: false },
    );
    return;
  }
  // The second factor's state exists only while there is something to remember: the
  // last attempt taken back removes it, unless a lockout started meanwhile.
  const last = { $lte: [attempts, 1] };
  const left = { failedAttempts: { $subtract: [attempts, 1] } };
  const state = armed
    ? { $cond: [last, '$$REMOVE', left] }
    : {
        $cond: [
          { $and: [last, { $not: [`$${paths.until}`] }] },
          '$$REMOVE',
          { $mergeObjects: ['$secondFactorLockout', left] },
        ],
      };
  await User.updateOne(mine, [{ $set: { secondFactorLockout: state } }], {
    updatePipeline: true,
    timestamps: false,
  });
}

/**
 * Guarantees that a usable unlock link is outstanding for the lockout `reservation`
 * started or extended, and does nothing for one that did neither.
 *
 * Called only AFTER the comparison. The attempt that reaches the threshold may still
 * turn out right, and then there is no lockout to mail about. An attempt that
 * extended a running password lockout calls it whether its password was right or
 * wrong, so the two cost the same, and an owner under steady guessing never holds
 * only expired links.
 *
 * 1. **Read back which episode won.** Pinned to the PRIMARY: `MONGODB_URI` is the
 *    operator's, and a `readPreference=secondaryPreferred` on it would make this
 *    a read that may predate the reserving write — the account would be locked with
 *    NO unlock link ever mailed. The episode path is `select: false`, so it is
 *    asked for by name.
 * 2. **Claim the mail.** A link is "outstanding" only while it will still verify
 *    at the moment the lockout ends, i.e. while
 *    `notifiedAt >= until - UNLOCK_TOKEN_TTL_MS`. The claim is a filter rather
 *    than a read-then-write so exactly one concurrent request wins it, and it is
 *    scoped to the episode it would mail for, so a discharge in the gap declines
 *    it instead of stamping a timestamp that would silence the next episode.
 *
 * Several live tokens can name one episode and that is harmless: they are the
 * same capability, and the first one spent clears the episode and kills the rest.
 */
export async function announceLock(
  userId: mongoose.Types.ObjectId,
  email: string,
  factor: LockoutFactor,
  { deadlineSet: until }: AttemptReservation,
): Promise<void> {
  if (until === null) return;
  const paths = FACTOR_PATHS[factor];

  const current = await User.findById(userId).read('primary').select(paths.projection);
  // Deleted, or discharged since the reserving write: there is no episode to name, and a
  // link bound to the empty string would match every account with no episode.
  const episodeId = current ? unlockEpisodeOf(current, factor) : undefined;
  if (!episodeId) return;

  const claimed = await User.findOneAndUpdate(
    {
      _id: userId,
      [paths.episode]: episodeId,
      $or: [
        { [paths.notified]: null },
        { [paths.notified]: { $lt: new Date(until.getTime() - UNLOCK_TOKEN_TTL_MS) } },
      ],
    },
    { $set: { [paths.notified]: new Date() } },
  );
  if (!claimed) return;

  logger.warn('Account factor locked due to too many failed attempts', {
    userId: userId.toString(),
    email: maskEmail(email),
    factor,
  });

  const unlockToken = signUnlockToken(userId.toString(), episodeId, factor);
  // A second-factor lockout means the master password was entered correctly, which
  // is a security notice of its own (F-26): sent through the ONE notification
  // helper, with no link, from this same claim, so it goes once per link lifetime
  // like the link itself. The link is the functional half and stays a mail of its
  // own. Neither is awaited: this runs inside a sign-in request.
  if (factor === 'second_factor') {
    notifySecurityEventLater(userId, 'second_factor_lockout');
  }
  // Fire-and-forget: the response must not wait on SMTP, and a send failure must
  // not turn a refusal into a 500.
  void sendAccountUnlockEmail(email, unlockToken, factor).then((result) => {
    if (!result.success) {
      logger.error('Failed to send account unlock email', {
        userId: userId.toString(),
        email: maskEmail(email),
        factor,
        error: result.message,
      });
    }
  });
}

/**
 * Discharges `factor`'s lockout for the unlock link that named `episodeId`, and
 * reports whether it did. The write is conditioned on that episode still being
 * the stored one, so a link verified against one episode never clears another:
 * a second use of the same link (a double click, a replay) finds the episode
 * already gone and discharges nothing.
 */
export async function dischargeUnlockedEpisode(
  userId: mongoose.Types.ObjectId,
  factor: LockoutFactor,
  episodeId: string,
): Promise<boolean> {
  const result = await User.updateOne(
    // Never on an account being erased: an unlock restores nothing there, and the
    // erasure must find the row as it left it.
    { _id: userId, [FACTOR_PATHS[factor].episode]: episodeId, deletionPending: { $ne: true } },
    lockoutClearUpdate(factor),
  );
  return result.matchedCount === 1;
}

/**
 * Whether a factor's stored deadline is absent or already passed: the filter that
 * makes a completion discharge conditional on the lockout still not running when
 * the write lands, rather than when the request read the account.
 */
function notRunning(untilPath: string, now: Date): Record<string, unknown> {
  return {
    $or: [
      { [untilPath]: { $exists: false } },
      { [untilPath]: null },
      { [untilPath]: { $lte: now } },
    ],
  };
}

/**
 * Discharges what a COMPLETED authentication clears: each factor's counter,
 * EXCEPT a factor whose lockout is running.
 *
 * A client can complete a sign-in past a running lockout only by proving itself
 * (a device proof past the password lockout, the password step before a later
 * password lockout, a trusted device past a second-factor lockout); the failures
 * that built that lockout were not its own, and clearing them would hand whoever
 * made them a fresh budget. So a factor locked when the request read the account
 * is left alone, and each clear is ALSO conditioned on the lockout still not
 * running when the write lands: a lockout that starts while this request is in
 * flight survives it. A lockout that has merely been SERVED is discharged at its
 * own step before a sign-in gets here.
 */
export async function dischargeOnCompletion(
  user: Pick<IUser, '_id' | 'failedLoginAttempts' | 'lockoutUntil' | 'secondFactorLockout'>,
  status: { passwordLocked: boolean; secondFactorLocked: boolean },
  now: Date = new Date(),
): Promise<void> {
  if (!status.passwordLocked && (user.failedLoginAttempts > 0 || user.lockoutUntil != null)) {
    await User.updateOne(
      { _id: user._id, ...notRunning(FACTOR_PATHS.password.until, now) },
      lockoutClearUpdate('password'),
    );
  }
  if (!status.secondFactorLocked && user.secondFactorLockout != null) {
    await User.updateOne(
      { _id: user._id, ...notRunning(FACTOR_PATHS.second_factor.until, now) },
      lockoutClearUpdate('second_factor'),
    );
  }
}
