import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import mongoose from 'mongoose';
import { catchAsync, httpErrors } from '@hiprax/errors';
import { createModuleLogger, errorMessage } from '../utils/logger.js';
import bcrypt from 'bcryptjs';
import { TOTP, Secret } from 'otpauth';
import { User, type IUserSettings } from '../models/User.js';
import { RefreshToken } from '../models/RefreshToken.js';
import { TrustedDevice } from '../models/TrustedDevice.js';
import { AuditLog } from '../models/AuditLog.js';
import { hashToken } from '../utils/token.js';
import { createAuditLog } from '../services/auditService.js';
import { cascadeDeleteUser } from '../utils/cascadeDelete.js';
import { supportsTransactions } from '../utils/transactionSupport.js';
import { revokeTrustedDevices } from '../utils/trustedDevices.js';
import { revokeDeviceProofs } from '../utils/deviceProofs.js';
import { revokeTwoFactorChallenges } from '../utils/twoFactorChallenge.js';
import { notifySecurityEventLater } from '../utils/securityNotifications.js';
import {
  publicBackupSettings,
  publicRecipients,
  suspendThirdPartyRecipients,
} from '../utils/backupRecipients.js';
import {
  StaleVaultKeyError,
  acquireVaultRotationLock,
  assertVaultKeyVersion,
  releaseVaultRotationLock,
  sendStaleVaultKey,
  assertTenantRowLive,
  assertVaultNotRotating,
  getRequestContext,
  assertMasterPasswordProof,
  getUserId,
  vaultKeyVersionFilter,
  vaultKeyVersionOf,
} from '../utils/controllerHelpers.js';
import {
  WRAPPER_BINDING_FIELDS,
  assertBindingKept,
  assertPendingFollowsLive,
  honouredBinding,
  newLiveWrapper,
  sentWrapper,
  wrapperWrite,
} from '../utils/vaultKeyWrapper.js';
import { canInvite } from '../utils/invitations.js';
import { vaultQuotaBytes } from '../utils/vaultQuota.js';
import { readStringCookie } from '../utils/cookies.js';
import { liveSessionFilter } from '../utils/liveRefreshSessions.js';
import { clearSessionCookies, isAnothersSession } from '../utils/sessionCookies.js';
import { endAllSessions, endOtherSessions, endSessionFamily } from '../utils/sessionRevocation.js';
import { lockoutClearUpdate } from '../utils/lockout.js';
import {
  verifySecondFactor,
  withSecondFactorCas,
  type SecondFactorVerdict,
} from '../utils/secondFactor.js';
import { cryptoManager } from '../utils/cryptoManager.js';
import { config, twoFactorEncryptionKey } from '../config/index.js';
import { CREDENTIAL_MOVED_MESSAGE, REFRESH_COOKIE_NAME } from '../constants/index.js';
import {
  APP_NAME,
  ERROR_CODES,
  BACKUP_CODES_COUNT,
  MAX_SESSIONS,
  MAX_TRUSTED_DEVICES,
  AUTO_LOCK_TIMEOUT_MINUTES,
  CLIPBOARD_CLEAR_SECONDS,
  DEFAULT_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  MAX_PASSWORD_CLASS_MINIMUM,
  LOCK_ON_HIDDEN_DEFAULT,
  LOCK_ON_HIDDEN_DELAY_MINUTES,
  SHOW_RELEASE_NOTES_DEFAULT,
  SECURITY_NOTIFICATION_PREFERENCE_EVENTS,
  CRITICAL_SECURITY_NOTIFICATION_EVENTS,
  MASTER_PASSWORD_PROOF_REFUSED_MESSAGE,
} from '@hvault/shared';
import type {
  SecurityNotificationPreferenceEvent,
  SecurityNotificationPreferences,
  UpdateNotificationPreferencesInput,
  UpdateSettingsInput,
  ChangePasswordInput,
  AuditLogQueryInput,
  Setup2faInput,
  Disable2faInput,
  DeleteAccountInput,
  RegenerateBackupCodesInput,
} from '@hvault/shared';

const logger = createModuleLogger('user-controller');

/**
 * Fill in settings an existing account has no stored value for.
 *
 * Both endpoints that return settings read through `.lean()`, and a lean read
 * returns the raw BSON document — Mongoose applies schema defaults on
 * instantiation, not on projection, so a field added to `userSettingsSchema`
 * after an account was created is simply ABSENT from that account's response
 * until something writes it. No backfill migration runs, and there is nothing to
 * trigger one.
 *
 * That gap is not cosmetic. `IUserSettings` declares these fields as required, so
 * every consumer is entitled to treat them as present: the client's
 * `useAutoLock` multiplies `lockOnHiddenDelay` into a real timer, and an absent
 * value would produce a `NaN` deadline that compares false against everything —
 * a lock the user had enabled would silently never fire, with no error anywhere.
 * Normalising HERE, at the one boundary where settings leave the server, is what
 * makes the declared type true rather than aspirational, and it keeps every
 * client free of defensive `??` chains that a type-aware linter would (correctly)
 * flag as unreachable.
 *
 * Add a field to `userSettingsSchema` and it belongs in this list.
 */
function withSettingsDefaults<T extends IUserSettings>(settings: T): T {
  // The parameter type says every field is present, because that is what
  // `IUserSettings` promises and what this function exists to MAKE true. At
  // runtime a lean read of an older document may omit some, so the reads below
  // deliberately go through a widened view rather than the declared type — the
  // declared type is the postcondition here, not the precondition.
  const raw = settings as Partial<IUserSettings>;
  return {
    ...settings,
    autoLockTimeout: raw.autoLockTimeout ?? AUTO_LOCK_TIMEOUT_MINUTES,
    lockOnHidden: raw.lockOnHidden ?? LOCK_ON_HIDDEN_DEFAULT,
    lockOnHiddenDelay: raw.lockOnHiddenDelay ?? LOCK_ON_HIDDEN_DELAY_MINUTES,
    clipboardClearTimeout: raw.clipboardClearTimeout ?? CLIPBOARD_CLEAR_SECONDS,
    showReleaseNotes: raw.showReleaseNotes ?? SHOW_RELEASE_NOTES_DEFAULT,
    defaultPasswordLength: clampLength(raw.defaultPasswordLength),
    defaultPasswordOptions: normalisePasswordGenOptions(raw.defaultPasswordOptions),
    notifications: notificationPreferences(raw.notifications),
  };
}

/**
 * Every security email an owner may choose (F-26), as stored: only an explicit
 * `false` is off, so an event added after the account was created is on.
 */
function notificationPreferences(
  stored: Partial<Record<SecurityNotificationPreferenceEvent, boolean>> | undefined,
): SecurityNotificationPreferences {
  return Object.fromEntries(
    SECURITY_NOTIFICATION_PREFERENCE_EVENTS.map((event) => [event, stored?.[event] !== false]),
  ) as SecurityNotificationPreferences;
}

const CRITICAL_EVENTS: readonly SecurityNotificationPreferenceEvent[] =
  CRITICAL_SECURITY_NOTIFICATION_EVENTS;

/** The events a partial preference map names, with the value it gives each. */
function notificationChanges(
  notifications: Partial<Record<SecurityNotificationPreferenceEvent, boolean | undefined>>,
): [SecurityNotificationPreferenceEvent, boolean][] {
  return (Object.entries(notifications) as [SecurityNotificationPreferenceEvent, unknown][]).filter(
    (entry): entry is [SecurityNotificationPreferenceEvent, boolean] =>
      typeof entry[1] === 'boolean',
  );
}

/** The `$set` fields that store those changes, one path per event. */
function notificationFields(
  changes: readonly [SecurityNotificationPreferenceEvent, boolean][],
): Record<string, boolean> {
  return Object.fromEntries(changes.map(([event, on]) => [`settings.notifications.${event}`, on]));
}

/** A stored length, repaired into the range the generator can actually use. */
function clampLength(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return DEFAULT_PASSWORD_LENGTH;
  return Math.min(MAX_PASSWORD_LENGTH, Math.max(MIN_PASSWORD_LENGTH, Math.round(value)));
}

function clampMinimum(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 0;
  return Math.min(MAX_PASSWORD_CLASS_MINIMUM, Math.round(value));
}

/**
 * Repair a stored generator policy on the way OUT, rather than rejecting it.
 *
 * Two things make this the right layer. First, nothing narrows an accepted
 * request range anywhere in this schema, deliberately (a narrowing is a breaking
 * OpenAPI change), so a value outside the generator's working range is storable
 * and has to be handled somewhere. Second, `registerType: 'prompt'` means a
 * client that has not accepted an update is still running older code against
 * this response, so repairing here reaches those users without shipping
 * anything.
 *
 * It must NEVER `.parse()`: this helper feeds both `getProfile` and
 * `updateSettings`, so a thrown `ZodError` would turn `GET /user/profile` into a
 * 500, and since the client reads all of its settings from that one response,
 * that would lock the affected user out of a vault that is working perfectly.
 */
function normalisePasswordGenOptions(value: unknown): IUserSettings['defaultPasswordOptions'] {
  const raw = (typeof value === 'object' && value !== null ? value : {}) as Record<string, unknown>;
  const bool = (key: string, fallback: boolean): boolean =>
    typeof raw[key] === 'boolean' ? raw[key] : fallback;

  return {
    length: clampLength(raw.length),
    uppercase: bool('uppercase', true),
    lowercase: bool('lowercase', true),
    numbers: bool('numbers', true),
    symbols: bool('symbols', true),
    excludeAmbiguous: bool('excludeAmbiguous', false),
    minUppercase: clampMinimum(raw.minUppercase),
    minLowercase: clampMinimum(raw.minLowercase),
    // 1 rather than 0: Mongoose has materialised exactly this on every account
    // since the subdocument existed, so it is what "unset" has always meant here.
    minNumbers: raw.minNumbers === undefined ? 1 : clampMinimum(raw.minNumbers),
    minSymbols: raw.minSymbols === undefined ? 1 : clampMinimum(raw.minSymbols),
  };
}

// ── Handlers ─────────────────────────────────────────────────────────

export const getProfile = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);

  // From the primary: this answer carries the wrapped vault key, which an unlock
  // falls back to and a session compares its held key against, so a lagging
  // secondary must not be able to hand back the wrapper a rotation just retired.
  const user = await User.findById(userId).select('-__v -passwordChangedAt').read('primary').lean();

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  const backupSettings = user.settings.backup;
  const isConfigured = Boolean(backupSettings.encryptedBWK);

  // Is a crashed vault key rotation still outstanding?
  //
  // DERIVED from the wrapper rather than from `rotationInProgress`, which answers a
  // different question: that flag is the LIVE write fence, true only while a
  // rotation is running (or until the next login lowers a crashed one), whereas the
  // wrapper persists until a rotation COMMITS. So the flag says "do not write now"
  // and this says "a rotation was left half-done and can be finished", and only the
  // second is actionable by the account. The sequential path writes the wrapper
  // beside the flag; the transactional path never writes it, because it rolls back
  // atomically and leaves nothing to finish — see `authController.login`'s
  // crash-recovery block.
  const interruptedRotation = Boolean(user.pendingEncryptedVaultKey);

  const profile = {
    ...user,
    // What the wrappers are bound to. Named here because the spread above carries the
    // STORED bindings, which hold an IV of their own and may belong to a wrapper an older
    // server has since replaced: such a one is `undefined` here and never sent.
    vaultKeyBinding: honouredBinding(user, 'live'),
    pendingVaultKeyBinding: honouredBinding(user, 'pending'),
    /**
     * Whether a crashed rotation left rows sealed under a key this account still
     * stores but does not yet use. The client offers to finish it.
     */
    interruptedRotation,
    // The pending wrapper, and ONLY when there is one to send.
    //
    // The spread above already carries these three whenever they exist — they are
    // the one piece of vault-key material the User model does not mark
    // `select: false` — so this block changes no byte of any response. It is here
    // because what a client DEPENDS ON must be named: with the wrapper reaching the
    // client only as a side effect of a model default, adding `select: false` to it
    // later, or narrowing this projection, would withdraw it silently and the only
    // symptom would be a Finish Rotation button that no longer works. Spelling it
    // out makes that a deliberate edit to this line instead.
    //
    // It is safe to disclose for the same reason `encryptedVaultKey` beside it is:
    // these are AES-256-GCM ciphertext under the MEK, which is derived from the
    // master password and never leaves the device, so the server hands out
    // something it cannot open and nobody else can either. Sending it is what lets
    // a client unwrap the in-flight key with the MEK it already holds and finish
    // the rotation, instead of minting a third key and stranding every row the
    // crash had already re-sealed.
    //
    // The `select: false` fields (`authHash`, `twoFactorSecret`,
    // `pendingTwoFactorSecret`, `pendingTwoFactorExpiry`, `backupCodes`,
    // `lockoutEpisodeId`, `lockoutNotifiedAt`, `secondFactorLockout`) are absent
    // from the `.lean()` read above and none of them is added back here. The last
    // three matter most to this list: the read is an unprojected `.lean()` spread,
    // so `select: false` is the ONLY thing keeping the unlock-link identities off
    // the wire, and an enumeration that fell behind the model is how somebody
    // concludes it is safe to drop.
    // Whether Settings should offer to mint an invitation: the server registers by
    // invitation AND this account is one of the operator's listed inviters. A
    // convenience for the UI only; `POST /auth/invitations` decides it again.
    canInvite: canInvite(user.email),
    // The vault byte quota: what this account's items and folders occupy (trash
    // included, since a trashed row stays stored until it is purged) and the
    // ceiling a growing write is refused at. `null` until the counter is installed,
    // which the first counted write or the hourly recount does; the client then
    // shows no usage rather than a zero it cannot vouch for.
    vaultBytes: typeof user.vaultBytes === 'number' ? user.vaultBytes : null,
    vaultQuotaBytes: vaultQuotaBytes(),
    ...(interruptedRotation
      ? {
          pendingEncryptedVaultKey: user.pendingEncryptedVaultKey,
          pendingVaultKeyIv: user.pendingVaultKeyIv,
          pendingVaultKeyTag: user.pendingVaultKeyTag,
        }
      : {}),
    settings: {
      ...withSettingsDefaults(user.settings),
      backup: {
        enabled: backupSettings.enabled,
        scheduleHour: backupSettings.scheduleHour,
        // Deprecated and always empty (the response schema keeps the property, so
        // an older client reading it finds an empty list rather than a missing one).
        // The recipients, and whether each has confirmed, are `backupRecipients`.
        backupEmails: [],
        backupRecipients: publicRecipients(backupSettings.backupRecipients),
        lastBackupAt: backupSettings.lastBackupAt,
        lastBackupStatus: backupSettings.lastBackupStatus,
        isConfigured,
        // Include encrypted BWK components so the client can verify the backup
        // password locally (zero-knowledge). These are opaque ciphertext, not secrets.
        encryptedBWK: backupSettings.encryptedBWK,
        bwkIv: backupSettings.bwkIv,
        bwkTag: backupSettings.bwkTag,
        bwkSalt: backupSettings.bwkSalt,
        // And the vault key sealed under that BWK. A master password reset replaces
        // the vault key and leaves this copy alone, so after a reset it is the one
        // remaining copy of the PREVIOUS key: what Settings' recovery opens, with the
        // backup password, to re-seal the entries the reset left unreadable. Opaque
        // ciphertext as well, and already in every backup file and download.
        bwkEncryptedVaultKey: backupSettings.bwkEncryptedVaultKey,
        bwkVaultKeyIv: backupSettings.bwkVaultKeyIv,
        bwkVaultKeyTag: backupSettings.bwkVaultKeyTag,
      },
    },
  };

  res.status(200).json({
    success: true,
    data: profile,
  });
});

export const updateSettings = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const body = req.body as UpdateSettingsInput;

  // Build a flat $set object for settings sub-fields
  const setFields: Record<string, unknown> = {};

  if (body.autoLockTimeout !== undefined) {
    setFields['settings.autoLockTimeout'] = body.autoLockTimeout;
  }
  if (body.lockOnHidden !== undefined) {
    setFields['settings.lockOnHidden'] = body.lockOnHidden;
  }
  if (body.lockOnHiddenDelay !== undefined) {
    setFields['settings.lockOnHiddenDelay'] = body.lockOnHiddenDelay;
  }
  if (body.clipboardClearTimeout !== undefined) {
    setFields['settings.clipboardClearTimeout'] = body.clipboardClearTimeout;
  }
  if (body.defaultPasswordLength !== undefined) {
    setFields['settings.defaultPasswordLength'] = body.defaultPasswordLength;
  }
  if (body.defaultPasswordOptions !== undefined) {
    setFields['settings.defaultPasswordOptions'] = body.defaultPasswordOptions;
  }
  if (body.theme !== undefined) {
    setFields['settings.theme'] = body.theme;
  }
  if (body.language !== undefined) {
    setFields['settings.language'] = body.language;
  }
  if (body.showReleaseNotes !== undefined) {
    setFields['settings.showReleaseNotes'] = body.showReleaseNotes;
  }
  if (body.notifications !== undefined) {
    // This route proves no password, so it may not silence the notices that exist
    // to tell the owner about a stolen password or session (F-26): turning one of
    // those off is refused, whatever is stored, and NOTHING in the request is
    // written. Turning one back on, and either way for the others, is fine.
    const changes = notificationChanges(body.notifications);
    const critical = changes.some(([event, on]) => !on && CRITICAL_EVENTS.includes(event));
    if (critical) {
      throw httpErrors.badRequest(
        'Turning off this security email needs your master password: use PUT /api/v1/user/notifications.',
      );
    }
    Object.assign(setFields, notificationFields(changes));
  }

  if (Object.keys(setFields).length === 0) {
    throw httpErrors.badRequest('No settings provided to update');
  }

  const user = await User.findByIdAndUpdate(
    userId,
    { $set: setFields },
    { returnDocument: 'after', runValidators: true },
  )
    .select('-__v')
    .lean();

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  const changedKeys = Object.keys(setFields).map((k) => k.replace('settings.', ''));

  const settingsCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'settings_update',
    { changedKeys },
    settingsCtx.ip,
    settingsCtx.userAgent,
  );

  logger.info('User settings updated', { userId });

  res.status(200).json({
    success: true,
    // Normalised for the same reason as `getProfile`: a settings write that
    // touched only `theme` still returns the whole subdocument, which for an
    // older account is missing every field added since it was created.
    data: {
      ...withSettingsDefaults(user.settings),
      // The stored backup subdocument, with its recipient list rebuilt field by
      // field so no entry's confirmation nonce can reach the wire.
      backup: publicBackupSettings(user.settings.backup),
    },
  });
});

/**
 * `PUT /user/notifications`: which security emails the owner receives (F-26), with
 * the master-password proof, which is what turning a CRITICAL one off requires
 * (`CRITICAL_SECURITY_NOTIFICATION_EVENTS`). On `passwordVerifyLimiter`, the budget
 * every proof shares.
 *
 * The write is conditioned on the stored credential the proof was checked against,
 * so a proof of a password that has since been reset or changed cannot land after
 * the change (401). Turning critical notices off mails the owner, unconditionally,
 * saying which: whoever silenced them held the master password, and the owner must
 * not lose the trail without being told once.
 */
export const updateNotificationPreferences = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const userId = getUserId(req);
    const body = req.body as UpdateNotificationPreferencesInput;
    const changes = notificationChanges(body.notifications);
    if (changes.length === 0) {
      throw httpErrors.badRequest('No notification preferences provided to update');
    }

    const user = await User.findById(userId).select('+authHash').lean();
    if (!user) {
      throw httpErrors.notFound('User not found');
    }
    await assertMasterPasswordProof(req, user, body.authHash, 'notifications');
    const before = notificationPreferences(user.settings.notifications);

    const updated = await User.findOneAndUpdate(
      { _id: userId, authHash: user.authHash },
      { $set: notificationFields(changes) },
      { returnDocument: 'after', runValidators: true },
    )
      .select('settings.notifications')
      .lean();
    if (!updated) {
      // The password changed between the proof and the write. NOT the wrong-proof
      // sentence: the proof was right when it was checked, and the client treats
      // that sentence as a typo that no refresh can fix.
      throw httpErrors.unauthorized(
        'Your master password changed while your security emails were being saved. Sign in again and retry.',
      );
    }

    const ctx = getRequestContext(req);
    await createAuditLog(
      userId,
      'settings_update',
      { changedKeys: changes.map(([event]) => `notifications.${event}`) },
      ctx.ip,
      ctx.userAgent,
    );
    const silenced = changes
      .filter(([event, on]) => !on && before[event] && CRITICAL_EVENTS.includes(event))
      .map(([event]) => event);
    if (silenced.length > 0) {
      notifySecurityEventLater(userId, 'security_notices_turned_off', {
        ip: ctx.ip,
        events: silenced,
      });
    }

    res.status(200).json({
      success: true,
      data: { notifications: notificationPreferences(updated.settings.notifications) },
    });
  },
);

/**
 * Thrown inside {@link changePassword}'s guarded span when the account the change
 * was prepared for is no longer the one stored: its credential moved, its vault key
 * did, or it is being erased.
 *
 * Two places throw it: the look at the credential before anything is revoked, and
 * the transactional branch's write when it matched nothing. There the refusal has
 * to roll the transaction back rather than return through it: the session
 * revocation that ran a few lines earlier is in the same transaction, and a change
 * that did not happen must not sign the user out of every device.
 *
 * It does not say WHICH of the three happened, on purpose. That takes a read of the
 * account after the span has ended, and one read there answers every refusal.
 */
class SupersededAccountWrite extends Error {
  constructor() {
    super('the account moved between the proof and the write');
    this.name = 'SupersededAccountWrite';
  }
}

/**
 * Thrown inside {@link changePassword}'s guarded span when the account carries an
 * interrupted rotation's vault key and the request does not carry its
 * replacement.
 *
 * ## The second key on the account, and why a password change can destroy it
 *
 * A crashed SEQUENTIAL rotation commits `pendingEncryptedVaultKey` and its IV/tag
 * before it re-encrypts anything: the key it was moving to, wrapped under the
 * master-encryption key in force at that moment. Every row it had already
 * re-sealed is readable only with that key, and nothing else anywhere stores it —
 * not the client, which minted it in memory, and not a backup, which stores
 * ciphertext. That is exactly why login crash-recovery keeps it (it lowers only
 * the write fence) and why `getProfile` reports it as `interruptedRotation`.
 *
 * A master-password change re-wraps the LIVE vault key under the NEW MEK and
 * stores that as the account's only copy. Leave the pending wrapper alone and it
 * is still sealed under a MEK nobody can derive any more: "Finish Rotation" can
 * never open it again, and the rows behind it are lost for good — silently, at
 * the moment the password changes, on an account whose data was intact a
 * millisecond earlier. The two wrappers move together or the change is refused.
 *
 * Refused rather than written-through, because only the client can re-wrap: the
 * server has neither MEK and the wrappers are opaque to it. Thrown rather than
 * answered where it is raised, for the reason the whole span documents — nothing
 * writes to `res` while the exclusion lock is still held.
 */
class InterruptedRotationNotCarried extends Error {
  constructor() {
    super('the account holds an interrupted rotation the request did not carry forward');
    this.name = 'InterruptedRotationNotCarried';
  }
}

export const changePassword = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const body = req.body as ChangePasswordInput;

  // From the primary, like every vault-key read on this path (`assertVaultKeyVersion`).
  const user = await User.findById(userId).read('primary').select('+authHash');

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  const isMatch = await bcrypt.compare(body.currentAuthHash, user.authHash);

  if (!isMatch) {
    const failCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'password_verification_failed',
      { endpoint: 'change_password' },
      failCtx.ip,
      failCtx.userAgent,
    );
    throw httpErrors.unauthorized(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
  }

  // Minted BEFORE the guards below, even though a refused request throws it
  // away. `bcrypt.hash` has no side effects, so moving it up costs a refusal
  // nothing that matters (the limiter has already spent the caller's slot on
  // arrival) and takes its ~250-500 ms out of the one window neither guard
  // covers — see the guard pair's own note on that window.
  const newHash = await bcrypt.hash(body.newAuthHash, config.BCRYPT_ROUNDS);

  // ── The vault-key guard pair ───────────────────────────────────────────────
  //
  // This endpoint is the one write that REPLACES `encryptedVaultKey` instead of
  // adding a row beside it: it re-wraps the vault key the calling session holds
  // under a MEK derived from the new password and stores that as the account's
  // only copy. A rotation performed in another session revokes no session and
  // refreshes no key, so a second session can hold the SUPERSEDED vault key
  // indefinitely with no way to notice — it can still decrypt everything it
  // loaded and still encrypt. A wrapper is opaque ciphertext, so without these
  // two checks the write lands, the live key's only stored copy is gone, and the
  // whole account is permanently undecryptable. No race is required; a tab left
  // open is enough.
  //
  // The two are peers and neither replaces the other. The fence catches a
  // rotation still PROCESSING (its flag is raised before it enumerates, so the
  // account is still on the old generation and the version alone would wave this
  // through); the version catches one that has already COMMITTED, which the fence
  // cannot see because the flag is cleared by then. The fence runs first so a
  // caller mid-rotation is told to wait rather than handed a "rotated elsewhere"
  // diagnosis of a rotation that has not finished.
  //
  // They run AFTER the password proof above, not at the top of the handler, and
  // that placement is load-bearing in two ways. A wrong current password must
  // keep earning its 401 and its `password_verification_failed` audit row — the
  // row that records a wrong password against this account — rather than being
  // answered 409 for the duration of every rotation. And a 409 names a condition
  // of the account, so it is handed only to a caller that has proved it holds the
  // current credential: the same decision `authController.login` documents for
  // `ACCOUNT_LOCKED`, which it deliberately surfaces only to a caller that
  // supplied the correct password.
  //
  // They also run as LATE as the work allows, which is `completeUpload`'s own
  // written doctrine and the plan's prescription for the bulk writers ("the span
  // is the point"). What the span buys here is not the interleaving the filter
  // below already handles, but the one NEITHER guard could cover on its own: a
  // rotation that STARTS after the fence read. Its flag goes up, it enumerates,
  // and the account is still on generation N — so the filtered write below
  // matches and commits the new `authHash` together with a wrapper sealed under
  // the new MEK, and then the rotation's own final write replaces that wrapper
  // with one sealed under the OLD MEK and bumps the generation. The account is
  // left with a password that works and a wrapper nothing can open: every item,
  // folder, note and document gone, permanently.
  //
  // That window is closed by the lock below, and by ONE more thing that does not
  // live here. The rotation reads the account — including the `authHash` it
  // verifies — BEFORE it takes this lock, so a password change that commits and
  // releases inside that gap is invisible to it, and Passport does not catch it
  // either (it re-checks `iat` against `passwordChangedAt` per REQUEST, and that
  // request is already past it). So `bulkReEncrypt`'s final write is conditioned
  // on the `authHash` it read. Neither half is sufficient alone; both are
  // required, and the pair is pinned in `change-password-stale-key.test.ts`.
  //
  // What the lock costs, weighed rather than assumed: a rotation killed
  // mid-flight holds it for `VAULT_ROTATION_LOCK_TTL_MS`, during which no master
  // password can be changed. That is not a NEW cost. The same crash leaves
  // `rotationInProgress` raised, which the fence above already refuses this
  // endpoint on, and only a LOGIN lowers it — which cannot happen until that same
  // TTL lapses, because login crash-recovery declines while the lock is live. The
  // lock adds no worst case the fence had not already imposed.
  // Both declared OUTSIDE the lock's span, because both describe a refusal that
  // is ANSWERED after the lock is released. Nothing writes to `res` inside the
  // span: a response that lands while the lock is still held invites the client
  // to retry into its own unreleased lock and be told a finished request is
  // "already in progress" — the race `completeUpload` and `importVault` both
  // compute their outcome under the lock and render it afterwards to avoid.
  let superseded = false;
  let guardedVaultKeyVersion = 0;
  let staleVaultKey: StaleVaultKeyError | null = null;
  let interruptedRotationNotCarried = false;
  // How many third-party backup recipients this change suspended, once committed.
  let suspendedRecipients = 0;

  /**
   * The interrupted rotation's key, re-wrapped by the client under the new MEK —
   * or `null` when the request did not offer a complete one.
   *
   * All of it or none: two thirds of a wrapper is not a wrapper, and
   * writing a partial one would replace a recoverable key with an unopenable one,
   * which is worse than refusing. See {@link InterruptedRotationNotCarried}.
   */
  const rewrappedPending = sentWrapper(
    body.newPendingEncryptedVaultKey,
    body.newPendingVaultKeyIv,
    body.newPendingVaultKeyTag,
    body.newPendingVaultKeyBinding,
  );
  const newWrapper = newLiveWrapper(body);

  const rotationLockId = await acquireVaultRotationLock(userId);
  try {
    await assertVaultNotRotating(userId);

    // The account as it stands under the lock: what the two checks below are made on.
    // `null` when the credential moved or an erasure began since the proof.
    const stored = await User.findOne({
      _id: userId,
      authHash: user.authHash,
      deletionPending: { $ne: true },
    })
      .read('primary')
      .select(`pendingEncryptedVaultKey ${WRAPPER_BINDING_FIELDS}`)
      .lean();
    const interruptedRotationOutstanding = stored?.pendingEncryptedVaultKey !== undefined;
    const carriedPending = interruptedRotationOutstanding ? rewrappedPending : null;

    // An outdated page would store an unbound wrapper over a bound one. Before the
    // generation: a page behind in both ways would otherwise be told the newer number,
    // wrap again and send the same form once more, where only a reload helps.
    if (stored) {
      assertBindingKept(stored, carriedPending ? [newWrapper, carriedPending] : [newWrapper]);
      if (carriedPending) assertPendingFollowsLive(newWrapper, carriedPending);
    }

    // `assertVaultKeyVersion` and NOT `resolveVaultKeyVersion`, for the reason
    // above: the helper ANSWERS the 409 where it is called, and here that would
    // be inside the span. The throw is caught below, after the `finally`, and
    // rendered there with the NUMBER the client rewraps under.
    guardedVaultKeyVersion = await assertVaultKeyVersion(userId, body.vaultKeyVersion);

    // ── The interrupted rotation's key, which is the OTHER key this write can
    // destroy ────────────────────────────────────────────────────────────────
    //
    // Read (above) INSIDE the span for the same reason the fence and the generation are:
    // holding the exclusion lock is what makes this answer still true when the
    // write below lands, since a rotation is what writes a pending wrapper and a
    // rotation cannot start while the lock is held. Its own read rather than a
    // wider projection on `assertVaultKeyVersion`, because that helper is shared
    // by eight other handlers and none of the rest has a second key to carry.
    //
    // The three outcomes, and the middle one is the fix:
    //   * no pending wrapper  -> write none, and IGNORE any the request offered.
    //     Inventing one would set the very field `bulkReEncrypt`'s
    //     outstanding-rotation guard reads, blocking every future rotation on the
    //     account behind a 200 from a request that looked ordinary.
    //   * pending wrapper, request carries its replacement -> move both together.
    //   * pending wrapper, request carries nothing -> refuse. See
    //     {@link InterruptedRotationNotCarried}.
    //
    // The same read looks at the credential once more. A reset takes no rotation lock
    // and moves no generation, so neither guard above can see one that committed since
    // the proof. Judged before the interrupted rotation, whose answer is about a
    // credential the caller still has to hold, and before anything is revoked.
    if (stored === null) throw new SupersededAccountWrite();
    if (interruptedRotationOutstanding && carriedPending === null) {
      throw new InterruptedRotationNotCarried();
    }

    // The filter is what makes the guard above safe, not the read it performed:
    // a rotation committing between that read and this write matches nothing here
    // instead of clobbering. `vaultKeyVersionFilter` and NOT a bare
    // `vaultKeyVersion: guardedVaultKeyVersion` — the field has no backfill
    // migration, MongoDB equality on `0` does not match a missing one, and a bare
    // filter would therefore refuse every legacy account for ever, which on THIS
    // endpoint is a master password that can never be changed again. The reason in
    // full, with the measurement, is in that helper's docblock.
    //
    // `authHash` and `deletionPending` make the look at the credential above safe the
    // same way: a reset, or an erasure's claim, landing after it matches nothing.
    const vaultKeyWriteFilter = {
      _id: userId,
      authHash: user.authHash,
      deletionPending: { $ne: true },
      vaultKeyVersion: vaultKeyVersionFilter(guardedVaultKeyVersion),
    };
    // `vaultKeyVersion` is deliberately absent from the update: this flow re-wraps
    // the SAME vault key under a new MEK, so the generation names the same key
    // afterwards and must not move (see the field's docblock on `IUser`).
    const vaultKeyWrite = () => {
      // Taken where the write is made, and again for every run of the transaction:
      // it is what refuses the access tokens already out (Passport compares it with
      // their `iat`), so one taken earlier would let a token issued to the old
      // password in between outlive it. `resetPassword` does the same.
      const passwordChangedAt = new Date();
      const live = wrapperWrite('live', newWrapper);
      // Only when the account actually HAS an interrupted rotation, so the two
      // wrappers move in the same write or not at all — and so an offered wrapper
      // can never conjure one onto an account with none.
      const pending = carriedPending ? wrapperWrite('pending', carriedPending) : undefined;
      return {
        $set: { authHash: newHash, ...live.$set, ...pending?.$set, passwordChangedAt },
        $unset: { ...live.$unset, ...pending?.$unset },
      };
    };

    // Use a transaction (if supported by the MongoDB topology) so that both the
    // refresh-token revocation and the user password update are committed atomically.
    // Standalone MongoDB (no replica set) does not support transactions — in that
    // fallback path, we delete refresh tokens BEFORE saving the user. This is the
    // safer ordering: if the process crashes between the two steps, the user's
    // refresh tokens are already gone and they'll be forced to log in again
    // (mild inconvenience). The reverse ordering could leave stale refresh tokens
    // valid for a user whose password has been changed, which is a security issue.
    //
    // The topology check itself is `utils/transactionSupport.ts` and nothing else:
    // it used to be inlined here, and an inlined copy is a second answer to a
    // question every multi-collection writer has to answer the same way (see
    // `tests/topology-predicate.test.ts`).
    const useTransaction = supportsTransactions(mongoose.connection);

    if (useTransaction) {
      const session = await mongoose.startSession();
      try {
        await session.withTransaction(async () => {
          await endAllSessions(userId, session);
          // Changing the master password invalidates every session; the trusted
          // devices granted under the old password must lose their 2FA-skip too
          // (§1.5 site 2). Runs in the same transaction so it commits atomically
          // with the password update.
          await revokeTrustedDevices(userId, session);
          // Every device proof goes with them: a new master password is a new
          // footing, and a proof exempts its browser from the password lockout.
          await revokeDeviceProofs(userId, { session });
          // And every sign-in still waiting for its second factor, each granted by
          // a proof of the password this change replaces.
          await revokeTwoFactorChallenges(userId, { session });
          // A new master password is a change of footing: every third-party backup
          // recipient is suspended (its mailed links die) until the owner approves
          // the list again. In the transaction, so it commits with the password.
          suspendedRecipients = await suspendThirdPartyRecipients(userId, session);
          const result = await User.updateOne(vaultKeyWriteFilter, vaultKeyWrite(), { session });
          if (result.matchedCount === 0) {
            throw new SupersededAccountWrite();
          }
        });
      } catch (error) {
        if (!(error instanceof SupersededAccountWrite)) throw error;
        superseded = true;
        // Aborted: the suspension was rolled back with everything else.
        suspendedRecipients = 0;
      } finally {
        await session.endSession();
      }
    } else {
      // Standalone MongoDB — revoke refresh tokens BEFORE updating the password.
      // If the subsequent write fails, the user simply has to log in again with
      // their existing password. The reverse order would leave stale tokens valid
      // for a user whose password has changed.
      await endAllSessions(userId);
      // Same revocation as the transactional branch (§1.5 site 2): drop trusted
      // devices so none skips 2FA under the new password.
      await revokeTrustedDevices(userId);
      await revokeDeviceProofs(userId);
      await revokeTwoFactorChallenges(userId);
      // Suspended BEFORE the write too, the same fail-safe order as the revocations.
      suspendedRecipients = await suspendThirdPartyRecipients(userId);
      // A conditional `updateOne` rather than the `user.save()` this branch used
      // to perform, because a hydrated save cannot carry a filter — it writes the
      // document it holds, which is exactly how a superseded wrapper used to land.
      // It also stops this branch backfilling `vaultKeyVersion: 0` onto a legacy
      // row as a side effect of hydration, which the transactional branch never
      // did; the two branches now write the same fields and nothing else.
      // Validators are not requested, matching the transactional branch: the Zod
      // bounds of the wrapper fields (200 / 24 / 32) are exactly the model's, and
      // `authHash` stores a 60-character bcrypt digest.
      const result = await User.updateOne(vaultKeyWriteFilter, vaultKeyWrite());
      superseded = result.matchedCount === 0;
      // Once more after the new credential is stored: a recipient-list update
      // proving the OLD password could have landed between the first suspension
      // and this write (its own write is conditioned on the credential it proved,
      // so none can land after it). The transactional branch needs no second pass:
      // the list update's write cannot interleave with the transaction's.
      if (!superseded) {
        suspendedRecipients += await suspendThirdPartyRecipients(userId);
      }
    }
  } catch (error) {
    // Caught NARROWLY, by type. A blanket catch here would turn any failure in
    // the span — a dropped connection, a timeout — into a 409 telling the user
    // their key was rotated, which is both false and unactionable.
    if (error instanceof InterruptedRotationNotCarried) {
      interruptedRotationNotCarried = true;
    } else if (error instanceof StaleVaultKeyError) {
      staleVaultKey = error;
    } else if (error instanceof SupersededAccountWrite) {
      superseded = true;
    } else {
      throw error;
    }
  } finally {
    // Released BEFORE the response is written, and before the audit row, the same
    // ordering `importVault` and `completeUpload` take: a client that fires its
    // next request the moment this one lands must not race the release round trip
    // and be refused by a span that has already finished.
    await releaseVaultRotationLock(userId, rotationLockId);
  }

  // Why a change that did not land did not, from ONE read of the primary. Before the
  // suspension is recorded: for an account being erased nothing is, because a row
  // written now could outlive it.
  const current = superseded
    ? await User.findById(userId)
        .read('primary')
        .select('authHash deletionPending vaultKeyVersion')
        .lean()
    : null;
  if (superseded) assertTenantRowLive(current);

  if (suspendedRecipients > 0) {
    const suspendCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'backup_recipients_suspended',
      { count: suspendedRecipients, reason: 'password_change' },
      suspendCtx.ip,
      suspendCtx.userAgent,
    );
    notifySecurityEventLater(userId, 'backup_recipients_suspended', {
      ip: suspendCtx.ip,
      count: suspendedRecipients,
      reason: 'password_change',
    });
  }

  if (interruptedRotationNotCarried) {
    // Answered after the `finally`, so the lock is already released, and kept
    // under 200 characters with the remedy leading because the client slices a
    // 4xx sentence there (`getApiErrorMessage`). Nothing was written.
    throw httpErrors.conflict(
      'An interrupted vault key rotation is outstanding on this account. Reload the application ' +
        'and change your password again, so the key that rotation was moving to is carried ' +
        'across rather than stranded.',
    );
  }

  if (staleVaultKey !== null) {
    sendStaleVaultKey(res, staleVaultKey);
    return;
  }

  if (current !== null) {
    // Nothing about the password or the vault key was written. On the sequential
    // branch the revocation above HAS committed when only the write itself missed (it
    // has no transaction to abort), so the caller is signed out of every device over a
    // change that did not happen — the same cost that branch's ordering already
    // accepts for a crash between its two steps, and the reason the transactional
    // branch aborts instead.
    //
    // The credential before the generation: whoever replaced it ended this session
    // too, and a number would only send the client round again with a dead password.
    if (current.authHash !== user.authHash) {
      throw httpErrors.unauthorized(CREDENTIAL_MOVED_MESSAGE);
    }
    const currentVersion = vaultKeyVersionOf(current);
    logger.warn('A master-password change was refused: the vault key was rotated mid-request', {
      userId,
      guarded: guardedVaultKeyVersion,
      current: currentVersion,
    });
    sendStaleVaultKey(res, new StaleVaultKeyError(currentVersion, 'rotated'));
    return;
  }

  const pwCtx = getRequestContext(req);
  await createAuditLog(userId, 'password_change', undefined, pwCtx.ip, pwCtx.userAgent);
  notifySecurityEventLater(userId, 'password_changed', { ip: pwCtx.ip });

  logger.info('Password changed', { userId });

  res.status(200).json({
    success: true,
    message: 'Password changed successfully. Please log in again.',
  });
});

/**
 * Renders a session-level verifier refusal. A locked second factor is a 403
 * `ACCOUNT_LOCKED`: the caller already proved the master password on this very
 * request, so naming the lock tells them nothing about the code. A wrong code
 * keeps the answer every session site has always given. Never returns.
 */
function throwSecondFactorRefusal(verdict: Extract<SecondFactorVerdict, { ok: false }>): never {
  if (verdict.reason === 'locked') {
    throw httpErrors.forbidden(ERROR_CODES.ACCOUNT_LOCKED);
  }
  throw httpErrors.badRequest('Invalid verification code');
}

export const setup2fa = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { password } = req.body as Setup2faInput;

  const user = await User.findById(userId).select('+authHash');

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  // Verify current password before allowing 2FA setup
  const isMatch = await bcrypt.compare(password, user.authHash);
  if (!isMatch) {
    const failCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'password_verification_failed',
      { endpoint: '2fa_setup' },
      failCtx.ip,
      failCtx.userAgent,
    );
    throw httpErrors.unauthorized(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
  }

  if (user.twoFactorEnabled) {
    throw httpErrors.conflict('Two-factor authentication is already enabled');
  }

  const secretObj = new Secret();
  const secret = secretObj.base32;
  const totp = new TOTP({
    issuer: APP_NAME,
    label: user.email,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: secretObj,
  });
  const otpauthUri = totp.toString();

  // Store the pending secret server-side (encrypted) with a 10-minute TTL.
  // Use findByIdAndUpdate to ensure the fields are persisted reliably, since the
  // user document was fetched with .select('+authHash') which excludes these fields.
  const encryptedPendingSecret = cryptoManager.encryptTextSync(secret, twoFactorEncryptionKey);
  await User.findByIdAndUpdate(userId, {
    $set: {
      pendingTwoFactorSecret: encryptedPendingSecret,
      pendingTwoFactorExpiry: new Date(Date.now() + 10 * 60 * 1000),
    },
  });

  // Backup codes are only generated in verify2fa after the user confirms 2FA setup
  res.status(200).json({
    success: true,
    data: {
      secret,
      otpauthUri,
      qrCodeDataUrl: otpauthUri,
    },
  });
});

/** The hash of the refresh cookie this request carries, or `null` without a usable one. */
function presentedTokenHash(req: Request): string | null {
  const token = readStringCookie(req, REFRESH_COOKIE_NAME);
  return token ? hashToken(token) : null;
}

/**
 * What enabling 2FA takes away from everybody but the caller: every session opened
 * with the password alone, which would otherwise go on without ever being asked for a
 * code, and every trusted device, whose trust must be earned under the new factor
 * (§1.5 site 4; a just-enabled account should hold none, they are minted only at a 2FA
 * login).
 *
 * Never throws: 2FA is on by now, and the answer is the only place that shows the
 * backup codes. A failure costing the owner those would be worse than the one it
 * reports, so it is logged and the answer says it.
 *
 * @returns whether both were done.
 */
async function endSessionsWithoutSecondFactor(
  userId: string,
  callerTokenHash: string | null,
): Promise<boolean> {
  const outcomes = await Promise.allSettled([
    endOtherSessions(userId, callerTokenHash),
    revokeTrustedDevices(userId),
  ]);
  const failures = outcomes.filter((outcome) => outcome.status === 'rejected');
  for (const { reason } of failures) {
    logger.error('2FA was enabled, but not every other session could be ended', {
      userId,
      error: errorMessage(reason),
    });
  }
  return failures.length === 0;
}

export const verify2fa = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { code } = req.body as { code: string };

  const user = await User.findById(userId).select(
    '+pendingTwoFactorSecret +pendingTwoFactorExpiry',
  );

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  if (user.twoFactorEnabled) {
    throw httpErrors.conflict('Two-factor authentication is already enabled');
  }

  if (!user.pendingTwoFactorSecret || !user.pendingTwoFactorExpiry) {
    throw httpErrors.badRequest(
      'No pending 2FA setup found. Please start the setup process first.',
    );
  }

  if (user.pendingTwoFactorExpiry < new Date()) {
    // Clear expired pending secret
    await User.findByIdAndUpdate(userId, {
      $unset: { pendingTwoFactorSecret: 1, pendingTwoFactorExpiry: 1 },
    });
    throw httpErrors.badRequest('2FA setup has expired. Please start the setup process again.');
  }

  // The ONE verifier, at its enrolment site: it checks the PENDING secret, and
  // it neither counts a wrong code nor refuses on a recorded lockout. The pending
  // secret is known to whoever called `setup2fa` with the master password moments
  // ago, so a wrong code here guesses nothing, and counting it would lock out a
  // user who mistypes while enrolling.
  const verdict = await verifySecondFactor(user, code, {
    site: 'verify2fa',
    acceptBackupCodes: false,
  });
  if (!verdict.ok) {
    throw httpErrors.badRequest('Invalid verification code');
  }

  // The pending ciphertext is stored as the permanent secret VERBATIM. It was
  // sealed under the same key by the setup step and has just been opened to check
  // the code, so re-sealing the same plaintext would only buy a second full KDF
  // derivation on the event loop. The in-memory copy read above is the one moved,
  // never a `$rename` of whatever the field holds at write time: a concurrent
  // setup could have replaced it with a secret this code was not checked against.
  const encryptedSecret = user.pendingTwoFactorSecret;

  // Read, and hashed, before the write below, for the reason `disable2fa` gives.
  const callerTokenHash = presentedTokenHash(req);

  // Generate and hash backup codes
  const backupCodes: string[] = [];
  const hashedBackupCodes: string[] = [];

  for (let i = 0; i < BACKUP_CODES_COUNT; i++) {
    const backupCode = crypto.randomBytes(8).toString('hex');
    backupCodes.push(backupCode);
    const hashed = await bcrypt.hash(backupCode, config.BCRYPT_ROUNDS);
    hashedBackupCodes.push(hashed);
  }

  // Atomic conditional update — ensures only one concurrent verify can enable
  // 2FA. If two requests race here (e.g. same user, two tabs), exactly one wins
  // the compare-and-set and commits a single set of backup codes. The loser
  // gets null back and returns 409, so the returned backup codes in the
  // successful response are the ones actually persisted. The verifier's fragment
  // is merged INTO this one write rather than applied beside it: it conditions
  // the write on the step being unspent (and on the pending secret still being
  // the one the code was checked against) and records the step, so enabling and
  // consuming the code stay one atomic statement. The new factor starts with a
  // clean brake: any second-factor state left from a previous enrolment belonged
  // to a secret that no longer exists.
  const cas = withSecondFactorCas(
    { _id: userId, twoFactorEnabled: false },
    {
      $set: {
        twoFactorSecret: encryptedSecret,
        backupCodes: hashedBackupCodes,
        twoFactorEnabled: true,
      },
      $unset: {
        pendingTwoFactorSecret: 1,
        pendingTwoFactorExpiry: 1,
        ...lockoutClearUpdate('second_factor').$unset,
      },
    },
    verdict,
  );
  const updated = await User.findOneAndUpdate(cas.filter, cas.update, {
    returnDocument: 'after',
  });

  if (!updated) {
    throw httpErrors.conflict('Two-factor authentication is already enabled');
  }

  const otherSessionsEnded = await endSessionsWithoutSecondFactor(userId, callerTokenHash);

  const enable2faCtx = getRequestContext(req);
  await createAuditLog(userId, '2fa_enable', undefined, enable2faCtx.ip, enable2faCtx.userAgent);
  notifySecurityEventLater(userId, 'two_factor_enabled', { ip: enable2faCtx.ip });

  logger.info('2FA enabled', { userId });

  res.status(200).json({
    success: true,
    message: otherSessionsEnded
      ? 'Two-factor authentication enabled'
      : 'Two-factor authentication enabled, but your other devices could not be signed out',
    data: {
      backupCodes,
      ...(otherSessionsEnded ? {} : { otherSessionsEnded }),
    },
  });
});

export const disable2fa = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { code, password } = req.body as Disable2faInput;

  const user = await User.findById(userId).select('+authHash +twoFactorSecret +backupCodes');

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  // Verify current password before allowing 2FA disable
  const isMatch = await bcrypt.compare(password, user.authHash);
  if (!isMatch) {
    const failCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'password_verification_failed',
      { endpoint: '2fa_disable' },
      failCtx.ip,
      failCtx.userAgent,
    );
    throw httpErrors.unauthorized(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
  }

  if (!user.twoFactorEnabled || !user.twoFactorSecret) {
    throw httpErrors.badRequest('Two-factor authentication is not enabled');
  }

  // Through the ONE verifier: a wrong code counts on the second factor's own
  // brake (this site used to count nothing, so a session holder who knew the
  // password could guess codes here for free), a locked factor is refused
  // without reading the code, and a right code comes back as a compare-and-set
  // merged into the disabling write below, so the step is consumed by the same
  // statement that removes the factor.
  const verdict = await verifySecondFactor(user, code, {
    site: 'disable2fa',
    acceptBackupCodes: false,
  });
  if (!verdict.ok) throwSecondFactorRefusal(verdict);

  // Disabling 2FA is a downgrade in account security. Every refresh token
  // issued under the 2FA-enabled regime must be revoked so those sessions
  // cannot continue under reduced authentication, all except the caller's own
  // (`endOtherSessions`, as "log out everywhere" does).
  //
  // ORDERING IS LOAD-BEARING, and this is the whole reason the cookie is read
  // here rather than beside the revocation it feeds. The flag OFF, the sessions
  // gone, the trusted devices gone and the `2fa_disable` row are one security
  // downgrade, and the cookie read is the only step among them that can fail for
  // a reason that has nothing to do with the database — so it goes FIRST. With it
  // sitting after the write, a caller who sent a malformed cookie left the account
  // with 2FA off, every pre-downgrade session still live, every trusted device
  // still honoured, and no audit row saying any of it happened.
  //
  // What this does NOT claim is a transaction. `createAuditLog` swallows its own
  // persistence errors on purpose (`services/auditService.ts`) so that auditing
  // can never break a request, and a revocation that fails still leaves the flag
  // cleared. The property bought here is narrower and is the one that was broken:
  // nothing whose failure depends on what the CLIENT sent runs after the write.
  //
  // `readStringCookie` now makes that particular throw impossible; the ordering
  // is kept because "read what the request carries before you write" is the
  // property, not a patch for one known throw.
  const callerTokenHash = presentedTokenHash(req);

  // One conditional write: the factor is removed only if the code's step is
  // still unspent AND the secret is still the one the code was checked against. A
  // write that matches nothing means a concurrent request spent the same code
  // (or replaced the factor) first; nothing is written and the code is refused.
  // The factor's own lockout state goes with it.
  const cas = withSecondFactorCas(
    { _id: userId },
    {
      $set: { twoFactorEnabled: false },
      $unset: {
        twoFactorSecret: 1,
        backupCodes: 1,
        lastTotpTimestamp: 1,
        ...lockoutClearUpdate('second_factor').$unset,
      },
    },
    verdict,
  );
  const disabled = await User.findOneAndUpdate(cas.filter, cas.update);
  if (!disabled) {
    throw httpErrors.badRequest('Invalid verification code');
  }

  await endOtherSessions(userId, callerTokenHash);

  // Disabling 2FA removes the second factor entirely, so every trusted-device
  // record — which exists solely to skip that factor — is now meaningless and
  // must be revoked (§1.5 site 3). Revoke ALL of them (not "all but current"):
  // a trusted device is a login-time construct, not the current session.
  await revokeTrustedDevices(userId);

  const disable2faCtx = getRequestContext(req);
  await createAuditLog(userId, '2fa_disable', undefined, disable2faCtx.ip, disable2faCtx.userAgent);
  notifySecurityEventLater(userId, 'two_factor_disabled', { ip: disable2faCtx.ip });

  logger.info('2FA disabled', { userId });

  res.status(200).json({
    success: true,
    message: 'Two-factor authentication disabled',
  });
});

export const regenerateBackupCodes = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const userId = getUserId(req);
    const { password, code } = req.body as RegenerateBackupCodesInput;

    const user = await User.findById(userId).select('+authHash +twoFactorSecret');

    if (!user) {
      throw httpErrors.notFound('User not found');
    }

    if (!user.twoFactorEnabled) {
      throw httpErrors.badRequest('Two-factor authentication is not enabled');
    }

    // Verify current password
    const isMatch = await bcrypt.compare(password, user.authHash);
    if (!isMatch) {
      const failCtx = getRequestContext(req);
      await createAuditLog(
        userId,
        'password_verification_failed',
        { endpoint: 'regenerate_backup_codes' },
        failCtx.ip,
        failCtx.userAgent,
      );
      throw httpErrors.unauthorized(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
    }

    // Require 2FA code when 2FA is enabled, checked by the ONE verifier: a wrong
    // code counts on the second factor's brake, a locked factor is refused, and a
    // right one is consumed by the same write that stores the new codes.
    let verdict: Extract<SecondFactorVerdict, { ok: true }> | undefined;
    if (user.twoFactorSecret) {
      if (!code) {
        throw httpErrors.badRequest('Two-factor authentication code is required');
      }
      const checked = await verifySecondFactor(user, code, {
        site: 'regenerateBackupCodes',
        acceptBackupCodes: false,
      });
      if (!checked.ok) throwSecondFactorRefusal(checked);
      verdict = checked;
    }

    // Generate new backup codes (old ones are completely replaced)
    const backupCodes: string[] = [];
    const hashedBackupCodes: string[] = [];

    for (let i = 0; i < BACKUP_CODES_COUNT; i++) {
      const backupCode = crypto.randomBytes(8).toString('hex');
      backupCodes.push(backupCode);
      const hashed = await bcrypt.hash(backupCode, config.BCRYPT_ROUNDS);
      hashedBackupCodes.push(hashed);
    }

    // Persist the new backup codes. Both writes are conditional on
    // `twoFactorEnabled: true` (mirroring verify2fa's conditional write): the
    // enabled-check above is a read, so a `disable2fa` that lands between it and
    // this write would otherwise let the regeneration re-populate `backupCodes` on
    // an account whose 2FA is already off. A no-match means the account was
    // disabled underneath us — the request is rejected, nothing is written.
    //
    // When a TOTP was verified, the replay guard is folded into the same atomic
    // compare-and-set: write only if this time step strictly advances
    // `lastTotpTimestamp`. A no-op (null result) also means a concurrent request
    // already consumed this code, so it is rejected as a replay — two racing
    // regenerations must not each publish a distinct backup-code set (the returned
    // codes must equal the ones persisted). The earlier read-check is non-atomic
    // and a same-time-step race can slip past.
    if (verdict !== undefined) {
      const cas = withSecondFactorCas(
        { _id: userId, twoFactorEnabled: true },
        { $set: { backupCodes: hashedBackupCodes } },
        verdict,
      );
      const updated = await User.findOneAndUpdate(cas.filter, cas.update);
      if (!updated) {
        throw httpErrors.badRequest('Invalid verification code');
      }
    } else {
      // No TOTP was verified (defensive: 2FA enabled without a stored secret) —
      // there is nothing to replay-guard, but the enabled-guard still applies.
      const updated = await User.findOneAndUpdate(
        { _id: userId, twoFactorEnabled: true },
        { $set: { backupCodes: hashedBackupCodes } },
      );
      if (!updated) {
        throw httpErrors.badRequest('Two-factor authentication is not enabled');
      }
    }

    // Regenerating backup codes replaces second-factor recovery material, so the
    // old trust in that factor must drop (§1.5 site 5) — a device trusted before
    // the rotation should re-prove the second factor.
    await revokeTrustedDevices(userId);

    const regenCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      '2fa_backup_codes_regenerated',
      { detail: 'Backup codes regenerated' },
      regenCtx.ip,
      regenCtx.userAgent,
    );
    notifySecurityEventLater(userId, 'backup_codes_regenerated', { ip: regenCtx.ip });

    logger.info('Backup codes regenerated', { userId });

    res.status(200).json({
      success: true,
      message: 'Backup codes regenerated',
      data: { backupCodes },
    });
  },
);

export const listSessions = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);

  // Only LIVE sessions are listed. A rotated row is left in place with `usedAt`
  // set as a reuse-detection tombstone (§1.4), not a session — including them
  // would inflate the count far past MAX_SESSIONS (an active session mints
  // hundreds of rows/day). An expired row can no longer be used, and stays only
  // until the cleanup job reaches it. The filter is the one `enforceSessionCap`
  // counts with, so the list and the cap can never disagree.
  const tokens = await RefreshToken.find(liveSessionFilter(userId, new Date()))
    .sort({ createdAt: -1, _id: -1 })
    .limit(MAX_SESSIONS)
    .lean();

  // Identify the current session by comparing refresh token hashes
  const currentTokenHash = presentedTokenHash(req);

  const sessions = tokens.map((token) => ({
    _id: String(token._id),
    deviceInfo: token.deviceInfo,
    createdAt: token.createdAt,
    expiresAt: token.expiresAt,
    current: currentTokenHash !== null && token.tokenHash === currentTokenHash,
  }));

  res.status(200).json({
    success: true,
    data: sessions,
  });
});

export const revokeSession = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { id } = req.params as { id: string };

  // The listed row only NAMES the session: it may have renewed since the list was
  // read, and then its live row is another one of the same family. A family never
  // changes, so it can be read ahead; whether anything of it is left is decided by the
  // delete, so of two requests ending one session only one says it did.
  const callerTokenHash = presentedTokenHash(req);
  const listed = await RefreshToken.findOne({ _id: id, userId })
    .read('primary')
    .select('familyId')
    .lean();
  const ended =
    listed &&
    (await endSessionFamily(userId, listed.familyId, { callerTokenHash, endedRow: listed._id }));

  if (!ended) {
    throw httpErrors.notFound('Session not found');
  }

  const sessRevokeCtx = getRequestContext(req);
  await createAuditLog(
    userId,
    'session_revoke',
    { sessionId: id },
    sessRevokeCtx.ip,
    sessRevokeCtx.userAgent,
  );

  logger.info('Session revoked', { userId, sessionId: id });

  res.status(200).json({
    success: true,
    message: 'Session revoked',
  });
});

// ── Trusted Devices ──────────────────────────────────────────────────

/**
 * GET /user/trusted-devices
 *
 * Lists the caller's trusted-device records (the devices allowed to skip the
 * 2FA step at login). Each record is explicitly projected so the server-only
 * `tokenHash` — the SHA-256 a stolen cookie would have to match — is NEVER
 * returned. `.lean()` bypasses the schema's `toJSON` strip, so the projection
 * here is the guard.
 */
export const getTrustedDevices = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);

  const records = await TrustedDevice.find({ userId })
    .sort({ createdAt: -1 })
    .limit(MAX_TRUSTED_DEVICES)
    .lean();

  const devices = records.map((d) => ({
    _id: String(d._id),
    deviceInfo: d.deviceInfo,
    createdAt: d.createdAt,
    lastUsedAt: d.lastUsedAt,
    expiresAt: d.expiresAt,
  }));

  res.status(200).json({
    success: true,
    data: devices,
  });
});

/**
 * DELETE /user/trusted-devices/:id
 *
 * Revokes a single trusted device by id, scoped to the caller — another user's
 * id matches nothing and 404s. The device must complete 2FA again on its next
 * login.
 */
export const revokeTrustedDevice = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const userId = getUserId(req);
    const { id } = req.params as { id: string };

    const record = await TrustedDevice.findOneAndDelete({ _id: id, userId });

    if (!record) {
      throw httpErrors.notFound('Trusted device not found');
    }

    const ctx = getRequestContext(req);
    await createAuditLog(
      userId,
      'trusted_device_revoke',
      { trustedDeviceId: id },
      ctx.ip,
      ctx.userAgent,
    );

    logger.info('Trusted device revoked', { userId, trustedDeviceId: id });

    res.status(200).json({
      success: true,
      message: 'Trusted device revoked',
    });
  },
);

/**
 * DELETE /user/trusted-devices
 *
 * Revokes ALL of the caller's trusted devices via the shared
 * `revokeTrustedDevices` helper — the ninth §1.5 revocation site. Every
 * previously-trusted device then has to complete 2FA again.
 */
export const revokeAllTrustedDevices = catchAsync(
  async (req: Request, res: Response): Promise<void> => {
    const userId = getUserId(req);

    const count = await revokeTrustedDevices(userId);

    const ctx = getRequestContext(req);
    await createAuditLog(userId, 'trusted_device_revoke', { count }, ctx.ip, ctx.userAgent);

    logger.info('All trusted devices revoked', { userId, count });

    res.status(200).json({
      success: true,
      message: 'All trusted devices revoked',
    });
  },
);

/**
 * What a row of the audit page carries: everything but the account's own id and the
 * two lists a `backup_restored` row held before its details were bounded
 * (`auditService.ts`). Those named every skipped row of the uploaded file, up to
 * megabytes of it; a row written since holds `itemSkipCounts` and `folderSkipCounts`
 * instead, which is why the names differ.
 */
const AUDIT_PAGE_PROJECTION = '-userId -metadata.itemSkipReasons -metadata.folderSkipReasons';

export const getAuditLog = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const query = req.query as unknown as AuditLogQueryInput;

  const { page, limit, action } = query;

  const filter: Record<string, unknown> = { userId };

  if (action) {
    filter.action = action;
  }

  const skip = (page - 1) * limit;

  const [logs, total] = await Promise.all([
    // A TOTAL order, because the page is cut with `skip`/`limit`. `timestamp`
    // alone is not one: `backupScheduler` writes a user's rows inside a single
    // tick and an import writes N audit rows from one `Date.now()`, so ties are
    // the normal case rather than a curiosity — and a row that moves across a
    // page boundary between two requests is one the reader either sees twice or
    // never sees at all (see `documentController.sendDocumentPage`).
    //
    // Unlike the item and document lists, whose rows a per-account cap bounds,
    // this sort IS index-served: `models/AuditLog.ts` carries `_id` at the end of
    // both `{userId, timestamp}` and `{userId, action, timestamp}` (migration v2
    // dropped the pair without it), so a page walks the index rather than
    // sorting every row the account has in memory.
    AuditLog.find(filter)
      .select(AUDIT_PAGE_PROJECTION)
      .sort({ timestamp: -1, _id: -1 })
      .skip(skip)
      .limit(limit)
      .lean(),
    AuditLog.countDocuments(filter),
  ]);

  const totalPages = Math.ceil(total / limit);

  res.status(200).json({
    success: true,
    data: logs,
    pagination: {
      page,
      limit,
      total,
      totalPages,
    },
  });
});

// ── Delete Account (GDPR) ──────────────────────────────────────────

export const deleteAccount = catchAsync(async (req: Request, res: Response): Promise<void> => {
  const userId = getUserId(req);
  const { password, code } = req.body as DeleteAccountInput;

  const user = await User.findById(userId).select('+authHash +twoFactorSecret');

  if (!user) {
    throw httpErrors.notFound('User not found');
  }

  // Verify the user's password before allowing account deletion
  const isMatch = await bcrypt.compare(password, user.authHash);
  if (!isMatch) {
    const failCtx = getRequestContext(req);
    await createAuditLog(
      userId,
      'password_verification_failed',
      { endpoint: 'delete_account' },
      failCtx.ip,
      failCtx.userAgent,
    );
    throw httpErrors.unauthorized(MASTER_PASSWORD_PROOF_REFUSED_MESSAGE);
  }

  // Require 2FA code when 2FA is enabled, checked by the ONE verifier: a wrong
  // code counts on the second factor's brake (this site used to count nothing),
  // a locked factor is refused, and a right one is consumed by the same write
  // that marks the account for deletion.
  let verdict: Extract<SecondFactorVerdict, { ok: true }> | undefined;
  if (user.twoFactorEnabled && user.twoFactorSecret) {
    if (!code) {
      throw httpErrors.badRequest('Two-factor authentication code is required');
    }
    const checked = await verifySecondFactor(user, code, {
      site: 'deleteAccount',
      acceptBackupCodes: false,
    });
    if (!checked.ok) throwSecondFactorRefusal(checked);
    verdict = checked;
  }

  // Whose session the browser's cookie is: another tab may have signed in to a second
  // account since. Asked before anything is marked, so that a read that fails refuses
  // the deletion instead of reporting a finished one as an error.
  const refreshToken = readStringCookie(req, REFRESH_COOKIE_NAME);
  const cookieIsAnothers =
    refreshToken !== undefined && (await isAnothersSession(hashToken(refreshToken), userId));

  // Phase 1: Mark user as pending deletion. If any subsequent step fails,
  // a background cleanup job can detect and complete the deletion. When a code
  // was verified, the mark is conditional on its step being unspent, so the same
  // code cannot be spent twice. And it is conditional on no deletion being under
  // way: of two requests that passed every check above at once (a double submit),
  // exactly one marks the account, erases it and sends the deletion email.
  const notYetPending = { _id: userId, deletionPending: { $ne: true } };
  const pending =
    verdict === undefined
      ? { filter: notYetPending, update: { $set: { deletionPending: true } } }
      : withSecondFactorCas(notYetPending, { $set: { deletionPending: true } }, verdict);
  const marked = await User.updateOne(pending.filter, pending.update);
  if (marked.matchedCount === 0) {
    // Nothing matched because another deletion got there first (its mark is set, or
    // its erasure has already removed the row), or, with two-factor, because the
    // code's step was spent or the factor changed since it was checked.
    if (!(await User.exists({ _id: userId, deletionPending: { $ne: true } }).read('primary'))) {
      throw httpErrors.conflict('Account deletion is already in progress.');
    }
    throw httpErrors.badRequest('Invalid verification code');
  }

  // The owner is told now, from what was read BEFORE the erasure: the cascade is
  // about to delete the row the address lives on. Requested is what the mail says,
  // so it goes even if the cascade below has to be finished by the cleanup job. It
  // is not a preference: an account being erased has no settings left to honour.
  const deleteCtx = getRequestContext(req);
  notifySecurityEventLater(userId, 'account_deletion_requested', {
    ip: deleteCtx.ip,
    snapshot: { email: user.email, emailVerified: user.emailVerified },
  });

  // Phase 2: Cascade delete all associated data. Uses a MongoDB transaction
  // when the topology supports it (replica set), otherwise falls back to
  // sequential deletes with retry via deletionPending flag.
  const deleted = await cascadeDeleteUser({
    userId,
    userEmail: user.email,
    ip: deleteCtx.ip,
    userAgent: deleteCtx.userAgent,
    auditAction: 'account_delete',
  });

  if (!deleted) {
    // The user is marked deletionPending — cleanup job will retry
    throw httpErrors.internalServerError(
      'Account deletion partially failed. Cleanup will complete shortly.',
    );
  }

  if (!cookieIsAnothers) clearSessionCookies(res);

  logger.info('Account deleted', { userId });

  res.status(200).json({
    success: true,
    message: 'Account deleted successfully',
  });
});
