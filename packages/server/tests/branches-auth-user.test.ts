/**
 * Error / edge branches of `authController` and `userController` that the rest
 * of the suite never reaches.
 *
 * Each block drives a real failure path end-to-end through the HTTP layer and
 * asserts the contract that path exists to uphold — the status, the error code,
 * the resulting database state, and (where the handler writes one) the audit row:
 *
 *   • login2fa integrity guards — a `twoFactorEnabled` record whose secret is
 *     gone, and a wrong code against an account with no backup codes left.
 *   • login2fa backup-code single-use under a genuine concurrent race (the
 *     `$pull` loser must NOT be issued tokens).
 *   • at most one NEW unlock link per lock EPISODE — a re-lock extends the
 *     episode and stays silent while the link already mailed for it still covers
 *     the new deadline, and that link is proven to still work.
 *   • login refuses an account whose cascade delete is still outstanding,
 *     writing no session and no audit row.
 *   • refresh: the new-token write failing AFTER the old token was claimed must
 *     clear the cookie, 500, and leave reuse detection guarding the old token.
 *   • verify2fa: a pending 2FA setup is only usable with BOTH halves present.
 *   • deleteAccount: a failed cascade must leave the account marked
 *     `deletionPending` (retryable) rather than reporting success.
 *   • registration is body-identical whether the SMTP send succeeds or fails
 *     (the anti-enumeration invariant the fire-and-forget send exists to keep).
 *   • logout-all / disable-2fa session revocation with and without a refresh
 *     cookie — the caller's own session is spared only when it is identified.
 *   • the TRANSACTIONAL refresh + change-password branches, which only run on a
 *     replica set (the production topology, `rs0`) and which the standalone
 *     harness never reaches.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';

// The email senders under assertion are stubbed so "was this mail sent, and did
// the send succeed?" is directly observable; the real senders are inert no-ops
// in the test environment (no SMTP configured), which makes the success arm of
// every `if (!result.success)` handler unreachable.
// One unlock-link sender serves both factors since F-26 (`sendAccountUnlockEmail(email,
// token, factor)`); the second factor's alert left the email module for the security
// notice helper. Each factor's link is still observed on a spy of its own, so every
// assertion below keeps its meaning: `password` for the password factor's link,
// `secondFactor` for the two-factor step's.
const unlockMails = vi.hoisted(() => ({
  password: vi.fn().mockResolvedValue({ success: true, message: 'sent' }),
  secondFactor: vi.fn().mockResolvedValue({ success: true, message: 'sent' }),
}));

vi.mock('../src/utils/email.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/utils/email.js')>();
  return {
    ...actual,
    sendAccountUnlockEmail: (email: string, token: string, factor = 'password') =>
      (factor === 'second_factor' ? unlockMails.secondFactor : unlockMails.password)(email, token),
    sendVerificationEmail: vi.fn().mockResolvedValue({ success: true, message: 'sent' }),
    sendRegistrationAttemptEmail: vi.fn().mockResolvedValue({ success: true, message: 'sent' }),
  };
});

// Delegates to the real cascade by default; a single test forces the failure
// return value to exercise the "deletion partially failed" branch.
vi.mock('../src/utils/cascadeDelete.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/utils/cascadeDelete.js')>();
  return { ...actual, cascadeDeleteUser: vi.fn(actual.cascadeDeleteUser) };
});

import request from 'supertest';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import { TOTP, Secret } from 'otpauth';
import { CryptoManager } from '@hiprax/crypto';
import { BACKUP_CODES_COUNT, LOCKOUT_DURATION_MINUTES } from '@hvault/shared';
import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { sendRegistrationAttemptEmail, sendVerificationEmail } from '../src/utils/email.js';
import { cascadeDeleteUser } from '../src/utils/cascadeDelete.js';
import { hashToken } from '../src/utils/token.js';
import { createModuleLogger } from '../src/utils/logger.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { config } from '../src/config/index.js';
import {
  createTestUser,
  authHeader,
  generateStateHash,
  getCsrf,
  deriveTestPurposeKey,
  seedItem,
  type TestUser,
  signTwoFactorChallenge,
} from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import { withTestClock } from './clock.js';
import { recordReads } from './support/primaryReads.js';

const API = '/api/v1';
const BCRYPT_ROUNDS = 4;
const cm = new CryptoManager();
const encKey = process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345';

const mockedUnlockEmail = unlockMails.password;
const mockedSecondFactorEmail = unlockMails.secondFactor;
const mockedVerificationEmail = vi.mocked(sendVerificationEmail);
const mockedRegistrationEmail = vi.mocked(sendRegistrationAttemptEmail);
const mockedCascade = vi.mocked(cascadeDeleteUser);

/** A well-formed registration body for a fresh (or given) email. */
function registrationBody(email: string): Record<string, unknown> {
  return {
    email,
    authHash: 'client-derived-auth-hash',
    encryptedVaultKey: 'encrypted-vault-key',
    vaultKeyIv: 'vault-key-iv',
    vaultKeyTag: 'vault-key-tag',
    kdfIterations: 600_000,
    kdfAlgorithm: 'PBKDF2-SHA256',
    encryptionVersion: 1,
  };
}

/** Seeds an extra refresh-token row (a second/third device) for a user. */
async function seedSession(userId: string): Promise<string> {
  const raw = crypto.randomBytes(64).toString('hex');
  await RefreshToken.create({
    userId,
    tokenHash: hashToken(raw),
    familyId: crypto.randomUUID(),
    deviceInfo: { userAgent: 'other-device', ip: '10.0.0.1', fingerprint: 'other' },
    expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
  });
  return raw;
}

/** Creates a 2FA-enabled user with a known secret and (optionally) backup codes. */
async function create2faUser(rawBackupCodes: string[] = []): Promise<{
  user: TestUser;
  secretObj: Secret;
}> {
  const secretObj = new Secret();
  const user = await createTestUser({ emailVerified: true });
  const hashed = await Promise.all(rawBackupCodes.map((c) => bcrypt.hash(c, BCRYPT_ROUNDS)));

  await User.findByIdAndUpdate(user.id, {
    $set: {
      twoFactorEnabled: true,
      twoFactorSecret: cm.encryptTextSync(secretObj.base32, encKey),
      backupCodes: hashed,
      lastTotpTimestamp: 1, // an old step, so fresh codes are accepted
    },
  });

  return { user, secretObj };
}

/** A device-unbound 2FA temp token (as issued when the login carried no device). */
async function makeTempToken(userId: string): Promise<string> {
  return signTwoFactorChallenge({ userId, purpose: '2fa_temp' });
}

function totpFor(secretObj: Secret): TOTP {
  return new TOTP({ algorithm: 'SHA1', digits: 6, period: 30, secret: secretObj });
}

/** A 6-digit code guaranteed NOT to be the live TOTP (or either drift window). */
function definitelyWrongCode(secretObj: Secret): string {
  const real = Number(totpFor(secretObj).generate());
  return String((real + 500_000) % 1_000_000).padStart(6, '0');
}

async function post2fa(
  agent: request.Agent,
  tempToken: string,
  code: string,
): Promise<request.Response> {
  const { token, cookie } = await getCsrf(agent);
  return agent
    .post(`${API}/auth/login/2fa`)
    .set('x-csrf-token', token)
    .set('Cookie', cookie)
    .send({ tempToken, code });
}

async function postUnlock(agent: request.Agent, token: string): Promise<request.Response> {
  const { token: csrf, cookie } = await getCsrf(agent);
  return agent
    .post(`${API}/auth/unlock-account`)
    .set('x-csrf-token', csrf)
    .set('Cookie', cookie)
    .send({ token });
}

async function postLogin(
  agent: request.Agent,
  email: string,
  authHash: string,
): Promise<request.Response> {
  const { token, cookie } = await getCsrf(agent);
  return agent
    .post(`${API}/auth/login`)
    .set('x-csrf-token', token)
    .set('Cookie', cookie)
    .send({ email, authHash });
}

describe('authController — login2fa record-integrity guards', () => {
  let agent: request.Agent;

  beforeEach(() => {
    agent = request.agent(app);
    mockedUnlockEmail.mockClear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('refuses to complete 2FA for an account flagged twoFactorEnabled whose secret is gone', async () => {
    const { user } = await create2faUser(['abcdef0123456789']);
    // A corrupted / half-migrated record: the flag survives, the secret does not.
    await User.findByIdAndUpdate(user.id, { $unset: { twoFactorSecret: 1 } });

    const res = await post2fa(agent, await makeTempToken(user.id), '123456');

    expect(res.status).toBe(400);
    expect(res.body.message).toBe('TWO_FA_NOT_ENABLED');
    // No session may be minted off a record whose second factor cannot be checked.
    expect(res.headers['set-cookie']).toBeUndefined();
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1); // the seeded one only
    expect(await AuditLog.countDocuments({ userId: user.id, action: 'login' })).toBe(0);
  });

  it('rejects a wrong TOTP for an account that has no backup codes left', async () => {
    // Every backup code already consumed — the backup-code fallback must be
    // skipped entirely rather than throwing on an empty array.
    const { user, secretObj } = await create2faUser([]);

    const res = await post2fa(agent, await makeTempToken(user.id), definitelyWrongCode(secretObj));

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('TWO_FA_INVALID');
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1);

    // The wrong code still counts, on the SECOND factor's own state (F-03/F-28:
    // two factors, two states); the password factor is not touched by a code.
    const after = await User.findById(user.id).select('+secondFactorLockout');
    expect(after).not.toBeNull();
    expect(after!.secondFactorLockout?.failedAttempts).toBe(1);
    expect(after!.failedLoginAttempts).toBe(0);
    expect(
      await AuditLog.countDocuments({ userId: user.id, action: 'login_failed' }),
    ).toBeGreaterThan(0);
  });
});

describe('authController — a backup code is consumed exactly once under a concurrent race', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('issues tokens to exactly one of two simultaneous logins using the same backup code', async () => {
    const rawCode = 'abcdef0123456789';
    const { user } = await create2faUser([rawCode]);

    // Two requests sent together need not overlap: on a busy machine one can finish
    // before the other reads the account, which then sees no such code and is
    // rightly told TWO_FA_INVALID. The race is the case where BOTH have verified
    // the code, so each is held at the write that spends it until both are there.
    // An attempt is also COUNTED before its code is read, by an update that is an
    // aggregation pipeline; those are not the write under test and pass straight on.
    const real = User.findOneAndUpdate.bind(User) as (...args: unknown[]) => {
      select: (fields: string) => Promise<unknown>;
    };
    let arrived = 0;
    let release!: () => void;
    const bothArrived = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.spyOn(User, 'findOneAndUpdate').mockImplementation(((...args: unknown[]) => {
      if (Array.isArray(args[1])) return real(...args);
      return {
        select: async (fields: string) => {
          arrived += 1;
          if (arrived === 2) release();
          await bothArrived;
          return real(...args).select(fields);
        },
      };
    }) as never);

    const [a, b] = await Promise.all([
      post2fa(request.agent(app), await makeTempToken(user.id), rawCode),
      post2fa(request.agent(app), await makeTempToken(user.id), rawCode),
    ]);

    expect(arrived).toBe(2);
    const statuses = [a.status, b.status].sort((x, y) => x - y);
    expect(statuses).toEqual([200, 401]);

    // The loser's own challenge was consumed before its code write missed, so its
    // token is dead: it is told so (TOKEN_INVALID), which is what makes the client
    // drop the key it holds for that sign-in, rather than invited to retype a code.
    const loser = a.status === 401 ? a : b;
    expect(loser.body.message).toBe('TOKEN_INVALID');
    expect(
      await AuditLog.countDocuments({
        userId: user.id,
        action: 'login_failed',
        'metadata.reason': '2fa_replay',
      }),
    ).toBe(1);

    // The code is gone, and exactly ONE new session exists (the seeded token + one).
    const after = await User.findById(user.id).select('+backupCodes');
    expect(after).not.toBeNull();
    expect(after!.backupCodes).toHaveLength(0);
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(2);
    expect(await AuditLog.countDocuments({ userId: user.id, action: 'login' })).toBe(1);
  });
});

describe('authController — at most one new unlock link per lock episode', () => {
  let agent: request.Agent;
  let user: TestUser;

  beforeEach(async () => {
    agent = request.agent(app);
    // Re-arm rather than merely clear: the sender is fire-and-forget
    // (`void send(...).then(...)`), so it must keep returning a promise.
    mockedUnlockEmail.mockReset();
    mockedUnlockEmail.mockResolvedValue({ success: true, message: 'sent' });
    mockedSecondFactorEmail.mockReset();
    mockedSecondFactorEmail.mockResolvedValue({ success: true, message: 'sent' });
    user = await createTestUser({ emailVerified: true });
  });

  it('sends the unlock email on the attempt that crosses the threshold (control)', async () => {
    await User.findByIdAndUpdate(user.id, { $set: { failedLoginAttempts: 9 } });

    const res = await postLogin(agent, user.email, 'wrong-auth-hash');

    expect(res.status).toBe(401);
    expect(mockedUnlockEmail).toHaveBeenCalledTimes(1);
    expect(mockedUnlockEmail.mock.calls[0]![0]).toBe(user.email);

    const after = await User.findById(user.id);
    expect(after!.failedLoginAttempts).toBe(10);
    expect(after!.lockoutUntil!.getTime()).toBeGreaterThan(Date.now());
  });

  it('re-locks without a second email while the outstanding link still covers the lockout', async () => {
    // An expired lockout whose counter was never reset (the user never logged in
    // again), with the link mailed when it began still live. A further failure
    // must re-lock — and must NOT re-mail, because a link that already covers the
    // new deadline is outstanding and re-mailing is then pure flood.
    //
    // This case used to assert the same silence for an account with NO live link,
    // which is the specification the phase corrects: `failedLoginAttempts` is
    // cleared only where an authentication completes, so an abandoned lockout sits
    // at the threshold for ever and every later failure was "past" it. Silence
    // there meant the victim was mailed once, ever, while each of those failures
    // rewrote `lockoutUntil` and killed the link bound to it. The anti-flood
    // property is kept; it is now keyed on whether a usable link exists rather
    // than on an equality that could only ever be true once.
    const episode = crypto.randomUUID();
    await User.findByIdAndUpdate(user.id, {
      $set: {
        failedLoginAttempts: 10,
        lockoutUntil: new Date(Date.now() - 60_000),
        lockoutEpisodeId: episode,
        lockoutNotifiedAt: new Date(),
      },
    });
    const outstandingLink = jwt.sign(
      { userId: user.id, purpose: 'account_unlock', stateHash: generateStateHash(episode) },
      deriveTestPurposeKey('account_unlock'),
      { algorithm: 'HS256', expiresIn: '1h' },
    );

    const res = await postLogin(agent, user.email, 'wrong-auth-hash');

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('Invalid email or password');
    expect(mockedUnlockEmail).not.toHaveBeenCalled();

    // `select: false` on the episode fields, so they are asked for by name;
    // without that the identity assertion below would pass on `undefined`.
    const after = await User.findById(user.id).select('+lockoutEpisodeId');
    // Capped at the threshold (F-03 bounded accounting): the failure re-locks
    // without growing the counter past MAX_LOGIN_ATTEMPTS.
    expect(after!.failedLoginAttempts).toBe(10);
    expect(after!.lockoutUntil!.getTime()).toBeGreaterThan(Date.now());
    // The re-lock extended the episode instead of starting a new one…
    expect(after!.lockoutEpisodeId).toBe(episode);

    // …which is what makes the silence safe: the link the owner already holds
    // still ends the lockout. Suppressing the mail without this would be the
    // permanent lockout.
    const unlocked = await postUnlock(agent, outstandingLink);
    expect(unlocked.status).toBe(200);
    const recovered = await User.findById(user.id);
    expect(recovered!.lockoutUntil).toBeUndefined();
    expect(recovered!.failedLoginAttempts).toBe(0);
  });

  it('sends the second-factor unlock email when a wrong 2FA code is the attempt that crosses the threshold', async () => {
    // F-03/F-28: the 2FA step counts on the second factor's OWN state, so the
    // crossing is that factor's, and so is the mail (which tells the owner their
    // master password was entered): the password's state and mail are untouched.
    const { user: twoFaUser, secretObj } = await create2faUser(['abcdef0123456789']);
    await User.findByIdAndUpdate(twoFaUser.id, {
      $set: { secondFactorLockout: { failedAttempts: 9 } },
    });

    const res = await post2fa(
      agent,
      await makeTempToken(twoFaUser.id),
      definitelyWrongCode(secretObj),
    );

    expect(res.status).toBe(401);
    expect(mockedSecondFactorEmail).toHaveBeenCalledTimes(1);
    expect(mockedSecondFactorEmail.mock.calls[0]![0]).toBe(twoFaUser.email);
    expect(mockedUnlockEmail).not.toHaveBeenCalled();

    const after = await User.findById(twoFaUser.id).select('+secondFactorLockout');
    expect(after!.secondFactorLockout?.failedAttempts).toBe(10);
    expect(after!.secondFactorLockout?.until!.getTime()).toBeGreaterThan(Date.now());
    expect(after!.failedLoginAttempts).toBe(0);
    expect(after!.lockoutUntil).toBeUndefined();
  });

  it('re-locks the 2FA step without a second email while its link still covers the lockout', async () => {
    // Same correction as the password step above: silence is conditioned on a
    // usable link existing, and the link is proven usable rather than assumed.
    // F-03/F-28: on the second factor's own state and with a `factor` claim.
    const { user: twoFaUser, secretObj } = await create2faUser(['abcdef0123456789']);
    const episode = crypto.randomUUID();
    await User.findByIdAndUpdate(twoFaUser.id, {
      $set: {
        secondFactorLockout: {
          failedAttempts: 10,
          episodeId: episode,
          notifiedAt: new Date(),
        },
      },
    });
    const outstandingLink = jwt.sign(
      {
        userId: twoFaUser.id,
        purpose: 'account_unlock',
        stateHash: generateStateHash(episode),
        factor: 'second_factor',
      },
      deriveTestPurposeKey('account_unlock'),
      { algorithm: 'HS256', expiresIn: '1h' },
    );

    const res = await post2fa(
      agent,
      await makeTempToken(twoFaUser.id),
      definitelyWrongCode(secretObj),
    );

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('TWO_FA_INVALID');
    expect(mockedSecondFactorEmail).not.toHaveBeenCalled();
    expect(mockedUnlockEmail).not.toHaveBeenCalled();

    const after = await User.findById(twoFaUser.id).select('+secondFactorLockout');
    // Capped at the threshold, re-locked, on the SAME episode.
    expect(after!.secondFactorLockout?.failedAttempts).toBe(10);
    expect(after!.secondFactorLockout?.until!.getTime()).toBeGreaterThan(Date.now());
    expect(after!.secondFactorLockout?.episodeId).toBe(episode);

    const unlocked = await postUnlock(agent, outstandingLink);
    expect(unlocked.status).toBe(200);
    const recovered = await User.findById(twoFaUser.id).select('+secondFactorLockout');
    expect(recovered!.secondFactorLockout).toBeUndefined();
  });
});

describe('authController — an account mid-erasure cannot sign in', () => {
  let agent: request.Agent;
  let user: TestUser;

  beforeEach(async () => {
    agent = request.agent(app);
    user = await createTestUser({ emailVerified: true });
  });

  /**
   * `deletionPending` survives only a FAILED cascade delete, and it is the sole
   * durable record that the account's data still needs erasing. The Passport
   * strategy and the refresh handler have always refused such a record; `login`
   * did not, so a zombie could complete a full sign-in — minting a session and
   * writing rows under an account being deleted — for the whole six-hour
   * `tokenCleanup` window.
   */
  it('refuses the correct password with the generic 401 and writes nothing', async () => {
    await User.findByIdAndUpdate(user.id, { $set: { deletionPending: true } });
    const auditBefore = await AuditLog.countDocuments({ userId: user.id });

    const res = await postLogin(agent, user.email, user.rawPassword);

    // Exactly the answer a wrong password gets: no new signal about an address
    // that is registered AND closing.
    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toBe('Invalid email or password');
    expect(res.body.data).toBeUndefined();
    expect(res.headers['set-cookie']).toBeUndefined();

    // Nothing was created under the dying account: no session, and not even a
    // `login_failed` row, because writing under an account mid-erasure is the
    // thing being refused.
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1); // the seeded one
    expect(await AuditLog.countDocuments({ userId: user.id })).toBe(auditBefore);

    // And the refusal is not a disguised lockout: the counter is untouched, so
    // the cleanup job still finds the record exactly as it left it.
    const after = await User.findById(user.id);
    expect(after!.failedLoginAttempts).toBe(0);
    expect(after!.lockoutUntil).toBeUndefined();
    expect(after!.deletionPending).toBe(true);
  });

  it('answers a wrong password on a dying account identically', async () => {
    await User.findByIdAndUpdate(user.id, { $set: { deletionPending: true } });

    const res = await postLogin(agent, user.email, 'wrong-auth-hash');

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('Invalid email or password');
    // The two answers must be the same shape, or the pair of them is an oracle
    // for "this address exists and is being deleted".
    expect(res.body.data).toBeUndefined();
    const after = await User.findById(user.id);
    expect(after!.failedLoginAttempts).toBe(0);
  });

  it('refuses a 2FA temp token minted before the deletion was requested', async () => {
    // `login` now refuses the account outright, but a temp token issued in the
    // five minutes before the deletion request is still signed and still valid,
    // and spending it would complete exactly the sign-in the refusal exists to
    // prevent.
    const { user: twoFaUser, secretObj } = await create2faUser([]);
    const tempToken = await makeTempToken(twoFaUser.id);
    await User.findByIdAndUpdate(twoFaUser.id, { $set: { deletionPending: true } });

    const res = await post2fa(agent, tempToken, totpFor(secretObj).generate());

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('TOKEN_INVALID');
    expect(res.headers['set-cookie']).toBeUndefined();
    expect(await RefreshToken.countDocuments({ userId: twoFaUser.id })).toBe(1);
    expect(await AuditLog.countDocuments({ userId: twoFaUser.id, action: 'login' })).toBe(0);
  });

  it.each([
    ['unset', { $unset: { deletionPending: 1 } }],
    // What the cleanup job writes when a deletion is ABORTED, and the reason the
    // predicate tests `=== true` rather than truthiness: a `false` here must not
    // read as "still being deleted" or the abort would lock the owner out.
    ['set to false', { $set: { deletionPending: false } }],
  ])('still signs the account in once the flag is %s', async (_label, clear) => {
    await User.findByIdAndUpdate(user.id, { $set: { deletionPending: true } });
    expect((await postLogin(agent, user.email, user.rawPassword)).status).toBe(401);

    await User.findByIdAndUpdate(user.id, clear);

    const res = await postLogin(agent, user.email, user.rawPassword);
    expect(res.status).toBe(200);
    expect(res.body.data.accessToken).toBeDefined();
  });
});

describe('authController — refresh fails safely when the new token cannot be written', () => {
  let agent: request.Agent;
  let user: TestUser;

  beforeEach(async () => {
    agent = request.agent(app);
    user = await createTestUser({ emailVerified: true });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('clears the cookie, 500s, and leaves reuse detection guarding the claimed token', async () => {
    const createSpy = vi
      .spyOn(RefreshToken, 'create')
      .mockRejectedValueOnce(new Error('transient mongo failure') as never);
    const logged = vi.spyOn(createModuleLogger('auth'), 'error');

    // The CSRF token is bound to the active refresh session, so it must be
    // minted with the refresh cookie already attached.
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(res.status).toBe(500);
    expect(res.body.success).toBe(false);

    // The cookie must be cleared — the old token is spent and no new one exists,
    // so the client has to re-authenticate rather than retry with dead state.
    const setCookie = res.headers['set-cookie'] as unknown as string[];
    expect(setCookie.some((c) => /^refreshToken=;/.test(c))).toBe(true);

    // Exactly the original row survives, claimed. No replacement was issued.
    const rows = await RefreshToken.find({ userId: user.id });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.tokenHash).toBe(hashToken(user.refreshToken));
    expect(rows[0]!.usedAt).toBeInstanceOf(Date);

    // The failure is logged with the driver's MESSAGE, never the error object.
    expect(logged).toHaveBeenCalledWith(
      'Non-transactional refresh: failed to create new token after claiming old one',
      { userId: user.id, error: 'transient mongo failure' },
    );

    // And the spent token is still guarded: presenting it again is reuse, which
    // revokes the family rather than silently minting a session.
    createSpy.mockRestore();
    const csrf2 = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const replay = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf2.token)
      .set('Cookie', `${csrf2.cookie}; refreshToken=${user.refreshToken}`);

    expect(replay.status).toBe(401);
    expect(replay.body.message).toBe('TOKEN_REUSE_DETECTED');
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);
  });
});

describe('userController — verify2fa requires a complete pending setup', () => {
  let agent: request.Agent;
  let user: TestUser;

  beforeEach(async () => {
    agent = request.agent(app);
    user = await createTestUser({ emailVerified: true });
  });

  it('rejects a pending secret that carries no expiry and does not enable 2FA', async () => {
    const secretObj = new Secret();
    // A half-written setup row: secret present, TTL missing. Accepting it would
    // resurrect a pending secret that can never expire.
    await User.findByIdAndUpdate(user.id, {
      $set: { pendingTwoFactorSecret: cm.encryptTextSync(secretObj.base32, encKey) },
      $unset: { pendingTwoFactorExpiry: 1 },
    });

    const { token, cookie } = await getCsrf(agent);
    const res = await agent
      .post(`${API}/user/2fa/verify`)
      .set('Authorization', authHeader(user.accessToken))
      .set('x-csrf-token', token)
      .set('Cookie', cookie)
      .send({ code: totpFor(secretObj).generate() });

    expect(res.status).toBe(400);
    expect(res.body.message).toMatch(/no pending 2fa setup/i);

    const after = await User.findById(user.id).select('+twoFactorSecret +backupCodes');
    expect(after).not.toBeNull();
    expect(after!.twoFactorEnabled).toBe(false);
    expect(after!.twoFactorSecret).toBeUndefined();
    expect(await AuditLog.countDocuments({ userId: user.id, action: '2fa_enable' })).toBe(0);
  });
});

describe('userController — deleteAccount reports a failed cascade instead of a false success', () => {
  let agent: request.Agent;
  let user: TestUser;

  beforeEach(async () => {
    agent = request.agent(app);
    user = await createTestUser({ emailVerified: true });
    mockedCascade.mockClear();
  });

  it('500s and leaves the account marked deletionPending so cleanup can retry', async () => {
    await seedItem(user.id);
    mockedCascade.mockResolvedValueOnce(false);

    const { token, cookie } = await getCsrf(agent);
    const res = await agent
      .delete(`${API}/user`)
      .set('Authorization', authHeader(user.accessToken))
      .set('x-csrf-token', token)
      .set('Cookie', cookie)
      .send({ password: user.rawPassword });

    expect(res.status).toBe(500);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toMatch(/cleanup will complete shortly/i);
    expect(res.headers['set-cookie']).toBeUndefined();

    // The GDPR erasure is NOT reported done: the durable retry marker stays set
    // and the still-unerased data is left for the zombie-cleanup job to finish.
    const after = await User.findById(user.id);
    expect(after).not.toBeNull();
    expect(after!.deletionPending).toBe(true);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(1);
  });
});

describe('authController — registration is body-identical whether the email send works or not', () => {
  let agent: request.Agent;

  beforeEach(() => {
    agent = request.agent(app);
    mockedVerificationEmail.mockReset();
  });

  async function register(body: Record<string, unknown>): Promise<request.Response> {
    const { token, cookie } = await getCsrf(agent);
    return agent
      .post(`${API}/auth/register`)
      .set('x-csrf-token', token)
      .set('Cookie', cookie)
      .send(body);
  }

  it('returns the same 201 body for a delivered and an undelivered verification email', async () => {
    // The response must not become an oracle for SMTP state: with mail broken,
    // `emailSent` must still read true (otherwise a broken relay would let an
    // attacker distinguish a new account from an existing one, whose
    // notification path returns the constant true).
    mockedVerificationEmail.mockResolvedValueOnce({ success: true, message: 'sent' });
    const delivered = await register(registrationBody(`ok-${crypto.randomUUID()}@example.com`));

    mockedVerificationEmail.mockResolvedValueOnce({
      success: false,
      message: 'smtp_send_failed: relay down',
    });
    const failed = await register(registrationBody(`bad-${crypto.randomUUID()}@example.com`));

    expect(delivered.status).toBe(201);
    expect(failed.status).toBe(201);
    expect(failed.body).toEqual(delivered.body);
    expect(failed.body.data).toEqual({ emailSent: true });

    // Both accounts really were created (the failed send must not roll one back).
    expect(mockedVerificationEmail).toHaveBeenCalledTimes(2);
    expect(await User.countDocuments({})).toBe(2);
  });

  it('answers a duplicate registration identically and creates no second account', async () => {
    const email = `dupe-${crypto.randomUUID()}@example.com`;
    mockedVerificationEmail.mockResolvedValue({ success: true, message: 'sent' });
    mockedRegistrationEmail.mockReset();
    mockedRegistrationEmail.mockResolvedValue({ success: true, message: 'sent' });

    const first = await register(registrationBody(email));
    const second = await register(registrationBody(email));

    // Byte-identical status and body: the endpoint must not reveal that the
    // address is already taken.
    expect(second.status).toBe(first.status);
    expect(second.body).toEqual(first.body);

    // The second attempt notified the real owner instead of creating an account.
    expect(mockedRegistrationEmail).toHaveBeenCalledTimes(1);
    expect(mockedRegistrationEmail.mock.calls[0]![0]).toBe(email);
    expect(await User.countDocuments({ email })).toBe(1);
  });
});

describe('authController — logout-all with no refresh cookie revokes every session', () => {
  it('spares nothing when the caller cannot be identified, and audits the count', async () => {
    const user = await createTestUser({ emailVerified: true });
    await seedSession(user.id);
    await seedSession(user.id);
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(3);

    const agent = request.agent(app);
    const { token, cookie } = await getCsrf(agent);
    const res = await agent
      .post(`${API}/auth/logout-all`)
      .set('Authorization', authHeader(user.accessToken))
      .set('x-csrf-token', token)
      .set('Cookie', cookie)
      .send({});

    expect(res.status).toBe(200);

    // Without a refresh cookie there is no "current" session to exclude, so the
    // whole family goes — a global sign-out, not a partial one.
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);

    const audit = await AuditLog.findOne({ userId: user.id, action: 'session_revoke' });
    expect(audit).not.toBeNull();
    expect(audit!.metadata).toMatchObject({ sessionsRevoked: 3 });
  });
});

describe('userController — disable2fa keeps the calling session and revokes the rest', () => {
  it('deletes every other refresh token while the caller stays signed in', async () => {
    const { user, secretObj } = await create2faUser(['abcdef0123456789']);
    await seedSession(user.id);
    await seedSession(user.id);
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(3);

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .delete(`${API}/user/2fa`)
      .set('Authorization', authHeader(user.accessToken))
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`)
      .send({ password: user.rawPassword, code: totpFor(secretObj).generate() });

    expect(res.status).toBe(200);

    // The security downgrade revokes the sessions minted under 2FA — except the
    // caller's own, which is identified by the refresh cookie it presented.
    const survivors = await RefreshToken.find({ userId: user.id });
    expect(survivors).toHaveLength(1);
    expect(survivors[0]!.tokenHash).toBe(hashToken(user.refreshToken));

    const after = await User.findById(user.id).select('+twoFactorSecret +backupCodes');
    expect(after!.twoFactorEnabled).toBe(false);
    expect(after!.twoFactorSecret).toBeUndefined();
  });
});

describe('userController — regenerateBackupCodes guards', () => {
  it('rejects a wrong TOTP and leaves the existing backup codes untouched', async () => {
    const { user, secretObj } = await create2faUser(['abcdef0123456789']);
    const before = await User.findById(user.id).select('+backupCodes');
    const originalCodes = [...before!.backupCodes!];

    const agent = request.agent(app);
    const { token, cookie } = await getCsrf(agent);
    const res = await agent
      .post(`${API}/user/2fa/regenerate-backup-codes`)
      .set('Authorization', authHeader(user.accessToken))
      .set('x-csrf-token', token)
      .set('Cookie', cookie)
      .send({ password: user.rawPassword, code: definitelyWrongCode(secretObj) });

    expect(res.status).toBe(400);
    expect(res.body.message).toMatch(/invalid verification code/i);

    // A rejected regeneration must not have invalidated the user's real codes.
    const after = await User.findById(user.id).select('+backupCodes');
    expect(after!.backupCodes).toEqual(originalCodes);
    expect(await bcrypt.compare('abcdef0123456789', after!.backupCodes![0]!)).toBe(true);
    expect(
      await AuditLog.countDocuments({ userId: user.id, action: '2fa_backup_codes_regenerated' }),
    ).toBe(0);
  });

  it('regenerates without a TOTP for a 2FA record that has no stored secret', async () => {
    // The defensive branch: `twoFactorEnabled` with no `twoFactorSecret` (a
    // half-written record). There is no code to verify — and no replay to
    // guard — but the account must still be able to publish fresh codes.
    const user = await createTestUser({ emailVerified: true });
    await User.findByIdAndUpdate(user.id, {
      $set: { twoFactorEnabled: true, backupCodes: [await bcrypt.hash('old-code-000000', 4)] },
      $unset: { twoFactorSecret: 1 },
    });

    const agent = request.agent(app);
    const { token, cookie } = await getCsrf(agent);
    const res = await agent
      .post(`${API}/user/2fa/regenerate-backup-codes`)
      .set('Authorization', authHeader(user.accessToken))
      .set('x-csrf-token', token)
      .set('Cookie', cookie)
      .send({ password: user.rawPassword });

    expect(res.status).toBe(200);
    const issued = res.body.data.backupCodes as string[];
    expect(issued).toHaveLength(BACKUP_CODES_COUNT);

    // The codes handed to the user are exactly the ones persisted (hashed), and
    // the old code is gone.
    const after = await User.findById(user.id).select('+backupCodes');
    expect(after!.backupCodes).toHaveLength(BACKUP_CODES_COUNT);
    expect(await bcrypt.compare(issued[0]!, after!.backupCodes![0]!)).toBe(true);
    expect(await bcrypt.compare('old-code-000000', after!.backupCodes![0]!)).toBe(false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Replica-set (transactional) branches.
//
// Production runs MongoDB as a single-node replica set (`rs0`), so
// `supportsTransactions(...)` is TRUE there and `refresh` / `changePassword`
// both take their transactional branch. The default harness connects to a
// STANDALONE server, where that branch is unreachable — every other test in the
// suite therefore exercises only the sequential fallback. Stand up a real
// replica set so the production path actually runs.
//
// This block no longer has to be LAST in the file. `useReplicaSetConnection()`
// borrows the process-wide mongoose connection and RETURNS it — its afterAll
// reconnects to the standalone URI tests/setup.ts owns — so the block is
// position-independent and `sequence.shuffle` can put it anywhere.
// ─────────────────────────────────────────────────────────────────────────────

describe('transactional (replica-set) auth branches', () => {
  useReplicaSetConnection({ timeoutMs: 120_000 });

  beforeAll(() => {
    // Guard: without a genuine replica set the handlers would silently take the
    // sequential path and these tests would assert the wrong branch. Registered
    // after the helper's own hook, so it observes the swapped connection.
    expect(supportsTransactions(mongoose.connection)).toBe(true);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('rotates the refresh token inside a transaction: old claimed, new issued in the same family', async () => {
    const user = await createTestUser({ emailVerified: true });
    const original = await RefreshToken.findOne({ tokenHash: hashToken(user.refreshToken) });
    expect(original).not.toBeNull();

    const sessionSpy = vi.spyOn(mongoose, 'startSession');

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);

    expect(res.status).toBe(200);
    expect(res.body.data.accessToken).toBeTruthy();
    // The sequential fallback never opens a session — this proves the branch.
    expect(sessionSpy).toHaveBeenCalled();

    // Claim and create BOTH committed: the old row is spent, the replacement
    // exists, and it inherits the family so reuse detection still spans them.
    const claimed = await RefreshToken.findById(original!._id);
    expect(claimed!.usedAt).toBeInstanceOf(Date);

    const rows = await RefreshToken.find({ userId: user.id });
    expect(rows).toHaveLength(2);
    const fresh = rows.find((r) => r.tokenHash !== hashToken(user.refreshToken));
    expect(fresh).toBeDefined();
    expect(fresh!.familyId).toBe(original!.familyId);
    expect(fresh!.usedAt == null).toBe(true);
  });

  it('rejects an unknown refresh token in the transactional path without minting anything', async () => {
    const user = await createTestUser({ emailVerified: true });
    const bogus = crypto.randomBytes(64).toString('hex');

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${bogus}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${bogus}`);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('TOKEN_INVALID');

    const setCookie = res.headers['set-cookie'] as unknown as string[];
    expect(setCookie.some((c) => /^refreshToken=;/.test(c))).toBe(true);

    // The transaction found no row to claim, so it must have created no token
    // either — only the user's original session remains.
    const rows = await RefreshToken.find({ userId: user.id });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.tokenHash).toBe(hashToken(user.refreshToken));
  });

  it('transactional rotation of a standard row slides and carries no absolute deadline', async () => {
    const DAY_MS = 24 * 60 * 60 * 1000;
    const user = await createTestUser({ emailVerified: true });
    // Shorten the seeded (deadline-free) row so a slide to the standard horizon
    // is observable.
    await RefreshToken.updateOne(
      { tokenHash: hashToken(user.refreshToken) },
      { $set: { expiresAt: new Date(Date.now() + DAY_MS) } },
    );

    const before = Date.now();
    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);
    expect(res.status).toBe(200);

    const rows = await RefreshToken.find({ userId: user.id });
    const fresh = rows.find((r) => r.tokenHash !== hashToken(user.refreshToken));
    expect(fresh).toBeDefined();
    expect(fresh!.absoluteExpiresAt).toBeUndefined();
    expect(fresh!.expiresAt.getTime()).toBeGreaterThan(before + 2 * DAY_MS);
    const expectedMs = before + config.REFRESH_TOKEN_DAYS * DAY_MS;
    expect(Math.abs(fresh!.expiresAt.getTime() - expectedMs)).toBeLessThan(5000);
  });

  it('transactional rotation of a remembered row carries the absolute deadline forward unchanged', async () => {
    const DAY_MS = 24 * 60 * 60 * 1000;
    const user = await createTestUser({ emailVerified: true });
    // Remembered family mid-life: deadline 5 days out (shorter than the 7-day
    // slide), so "copy forward" and "slide" differ observably.
    const absolute = new Date(Date.now() + 5 * DAY_MS);
    await RefreshToken.updateOne(
      { tokenHash: hashToken(user.refreshToken) },
      { $set: { absoluteExpiresAt: absolute, expiresAt: absolute } },
    );

    const before = Date.now();
    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);
    expect(res.status).toBe(200);

    const rows = await RefreshToken.find({ userId: user.id });
    const fresh = rows.find((r) => r.tokenHash !== hashToken(user.refreshToken));
    expect(fresh).toBeDefined();
    expect(fresh!.absoluteExpiresAt).toBeInstanceOf(Date);
    expect(Math.abs(fresh!.absoluteExpiresAt!.getTime() - absolute.getTime())).toBeLessThan(1000);
    expect(Math.abs(fresh!.expiresAt.getTime() - absolute.getTime())).toBeLessThan(1000);
    // Not extended: a slide would have pushed expiresAt to ~7 days.
    expect(fresh!.expiresAt.getTime()).toBeLessThan(before + 6 * DAY_MS);
  });

  it('judges a replayed token by a read of the PRIMARY, so a lagging secondary cannot hide a reuse', async () => {
    // With `readPreference=secondaryPreferred` in the URI, a secondary that has not
    // seen the rotation yet shows the spent row as unspent, and the replay would be
    // turned away as merely invalid, with the family left alive.
    const user = await createTestUser({ emailVerified: true });
    const cookies = `refreshToken=${user.refreshToken}`;
    const agent = request(app);
    const present = async (): Promise<request.Response> => {
      const csrf = await getCsrf(agent, cookies);
      return agent
        .post(`${API}/auth/refresh`)
        .set('x-csrf-token', csrf.token)
        .set('Cookie', `${csrf.cookie}; ${cookies}`);
    };
    expect((await present()).status).toBe(200);

    const reads = recordReads();
    const replay = await present();
    const verdictReads = reads.filter(
      (read) => read.model === 'RefreshToken' && read.op === 'findOne',
    );

    expect(replay.status).toBe(401);
    expect(replay.body.message).toBe('TOKEN_REUSE_DETECTED');
    expect(verdictReads).toEqual([
      { model: 'RefreshToken', op: 'findOne', fields: '', readPreference: 'primary' },
    ]);
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);
  });

  it('transactional path answers expired, not reused, at the exact expiry, and leaves the family alone', async () => {
    const user = await createTestUser({ emailVerified: true });
    const presented = await RefreshToken.findOne({ tokenHash: hashToken(user.refreshToken) });
    const sibling = hashToken(await seedSession(user.id));
    await RefreshToken.updateOne(
      { tokenHash: sibling },
      { $set: { familyId: presented!.familyId } },
    );

    const res = await withTestClock({}, async () => {
      await RefreshToken.updateOne(
        { _id: presented!._id },
        { $set: { expiresAt: new Date(Date.now()) } },
      );
      const agent = request(app);
      const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
      return agent
        .post(`${API}/auth/refresh`)
        .set('x-csrf-token', csrf.token)
        .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);
    });

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('TOKEN_EXPIRED');
    const rows = await RefreshToken.find({ userId: user.id }).lean();
    expect(rows.map((row) => row.tokenHash)).toEqual([sibling]);
    expect(await AuditLog.countDocuments({ userId: user.id, action: 'token_reuse_detected' })).toBe(
      0,
    );
  });

  it('transactional path rejects a remembered family past its absolute deadline', async () => {
    const user = await createTestUser({ emailVerified: true });
    const past = new Date(Date.now() - 1000);
    await RefreshToken.updateOne(
      { tokenHash: hashToken(user.refreshToken) },
      { $set: { absoluteExpiresAt: past, expiresAt: past } },
    );

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);
    expect(res.status).toBe(401);
    expect(res.body.message).toBe('TOKEN_EXPIRED');

    // No replacement minted; the expired row was removed.
    const rows = await RefreshToken.find({ userId: user.id });
    expect(rows).toHaveLength(0);
  });

  it('serves a locked account on the transactional path: a lockout is not a refusal', async () => {
    // F-03: this case pinned the transactional 403 `ACCOUNT_LOCKED` refusal (and
    // that its abort undid the claim). A lockout of either factor no longer
    // refuses a refresh at all, since the cookie is itself proof of a prior
    // authentication; what is pinned now is the ordinary rotation on the path
    // production runs, remembered deadline carried forward.
    const DAY_MS = 24 * 60 * 60 * 1000;
    const user = await createTestUser({ emailVerified: true });
    const absolute = new Date(Date.now() + config.REFRESH_TOKEN_REMEMBER_DAYS * DAY_MS);
    await RefreshToken.updateOne(
      { tokenHash: hashToken(user.refreshToken) },
      { $set: { absoluteExpiresAt: absolute, expiresAt: absolute } },
    );
    await User.updateOne(
      { _id: user.id },
      { $set: { lockoutUntil: new Date(Date.now() + LOCKOUT_DURATION_MINUTES * 60 * 1000) } },
    );

    const sessionSpy = vi.spyOn(mongoose, 'startSession');

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);

    expect(res.status).toBe(200);
    expect(res.body.message).not.toBe('ACCOUNT_LOCKED');
    // Proves the branch: the sequential fallback never opens a session.
    expect(sessionSpy).toHaveBeenCalled();

    // Rotated: the presented row spent, one successor with the same deadline.
    const rows = await RefreshToken.find({ userId: user.id });
    expect(rows).toHaveLength(2);
    const presented = rows.find((row) => row.tokenHash === hashToken(user.refreshToken));
    expect(presented!.usedAt).toBeInstanceOf(Date);
    const successor = rows.find((row) => row.tokenHash !== hashToken(user.refreshToken));
    expect(Math.abs(successor!.absoluteExpiresAt!.getTime() - absolute.getTime())).toBeLessThan(
      1000,
    );
    const setCookie = (res.headers['set-cookie'] as unknown as string[] | undefined) ?? [];
    expect(setCookie.some((c) => /^refreshToken=[^;]+/.test(c))).toBe(true);
  });

  it('aborts the claim for an account mid-erasure, answering 401 and clearing the cookie', async () => {
    const user = await createTestUser({ emailVerified: true });
    await User.updateOne({ _id: user.id }, { $set: { deletionPending: true } });

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('TOKEN_INVALID');

    // A dead session's cookie IS cleared — the opposite treatment to the lockout
    // above, and the whole reason the two refusals are kept apart.
    const setCookie = (res.headers['set-cookie'] as unknown as string[] | undefined) ?? [];
    expect(setCookie.some((c) => /^refreshToken=;/.test(c))).toBe(true);

    const rows = await RefreshToken.find({ userId: user.id });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.usedAt == null).toBe(true);
  });

  it('transactional reuse detection still outranks a lockout', async () => {
    const user = await createTestUser({ emailVerified: true });

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const first = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);
    expect(first.status).toBe(200);

    await User.updateOne(
      { _id: user.id },
      { $set: { lockoutUntil: new Date(Date.now() + LOCKOUT_DURATION_MINUTES * 60 * 1000) } },
    );

    const agent2 = request.agent(app);
    const csrf2 = await getCsrf(agent2, `refreshToken=${user.refreshToken}`);
    const replay = await agent2
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf2.token)
      .set('Cookie', `${csrf2.cookie}; refreshToken=${user.refreshToken}`);

    // The spent row never reaches the gate, so the compromise signal still wins
    // and the family still goes — a lockout must not be a place to hide a replay.
    expect(replay.status).toBe(401);
    expect(replay.body.message).toBe('TOKEN_REUSE_DETECTED');
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);
  });

  it('lets a non-refusal failure out of the transaction with the claim rolled back', async () => {
    // The other exit from the new `catch`: an error that is NOT a refusal is
    // re-thrown unchanged, so a genuine fault still becomes a 500 rather than
    // being mistaken for an account refusal. On this path the transaction aborts
    // too, which is the transactional branch's whole advantage over the
    // sequential one — the presented token is NOT left spent with no successor.
    const user = await createTestUser({ emailVerified: true });
    const createSpy = vi
      .spyOn(RefreshToken, 'create')
      .mockRejectedValueOnce(new Error('transient mongo failure') as never);

    const agent = request.agent(app);
    const csrf = await getCsrf(agent, `refreshToken=${user.refreshToken}`);
    const res = await agent
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', `${csrf.cookie}; refreshToken=${user.refreshToken}`);

    expect(createSpy).toHaveBeenCalled();
    expect(res.status).toBe(500);
    expect(res.body.success).toBe(false);
    // NOT an account refusal: neither refusal's message may be borrowed by a fault.
    expect(res.body.message).not.toBe('ACCOUNT_LOCKED');
    expect(res.body.message).not.toBe('TOKEN_INVALID');

    createSpy.mockRestore();
    // The abort undid the claim, so the session is still usable — retrying with
    // the same cookie succeeds instead of reading as a replay.
    const rows = await RefreshToken.find({ userId: user.id });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.usedAt == null).toBe(true);

    const agent2 = request.agent(app);
    const csrf2 = await getCsrf(agent2, `refreshToken=${user.refreshToken}`);
    const retry = await agent2
      .post(`${API}/auth/refresh`)
      .set('x-csrf-token', csrf2.token)
      .set('Cookie', `${csrf2.cookie}; refreshToken=${user.refreshToken}`);
    expect(retry.status).toBe(200);
  });

  it('commits the password change and the session revocation together', async () => {
    const user = await createTestUser({ emailVerified: true });
    await seedSession(user.id);
    const before = await User.findById(user.id).select('+authHash');

    const sessionSpy = vi.spyOn(mongoose, 'startSession');

    const agent = request.agent(app);
    const { token, cookie } = await getCsrf(agent);
    const res = await agent
      .put(`${API}/user/change-password`)
      .set('Authorization', authHeader(user.accessToken))
      .set('x-csrf-token', token)
      .set('Cookie', cookie)
      .send({
        currentAuthHash: user.rawPassword,
        newAuthHash: 'brand-new-auth-hash',
        newEncryptedVaultKey: 'txn-new-vault-key',
        newVaultKeyIv: 'txn-new-iv',
        newVaultKeyTag: 'txn-new-tag',
      });

    expect(res.status).toBe(200);
    expect(sessionSpy).toHaveBeenCalled();

    const after = await User.findById(user.id).select('+authHash');
    expect(after!.authHash).not.toBe(before!.authHash);
    expect(await bcrypt.compare('brand-new-auth-hash', after!.authHash)).toBe(true);
    expect(after!.encryptedVaultKey).toBe('txn-new-vault-key');
    expect(after!.passwordChangedAt.getTime()).toBeGreaterThan(Date.now() - 60_000);

    // The other half of the transaction: every refresh token is gone, so no
    // session survives a password change.
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);
  });
});
