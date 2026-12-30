/**
 * An attempt is counted BEFORE the credential is compared, and only that attempt
 * is undone when the credential was right.
 *
 * Counting after the comparison bounded nothing: every request that had read the
 * account before the tenth failure was stored still got its guess checked, so
 * forty guesses sent together were forty checked guesses, and a right one among
 * them signed in. These tests hold the comparisons of a batch of WRONG attempts
 * open (so none has failed yet) and only then send the right credential: the
 * brake must already be on.
 *
 * The other half is that the brake lets go. A lockout that has ended, a counter
 * left at the threshold without a deadline, and the tenth attempt itself each
 * admit one attempt, and a right one leaves nothing behind.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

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
  };
});

import request from 'supertest';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import { TOTP, Secret } from 'otpauth';
import { CryptoManager } from '@hiprax/crypto';
import { MAX_DEVICE_PROOF_FAILURES, MAX_LOGIN_ATTEMPTS } from '@hvault/shared';
import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { DeviceProof } from '../src/models/DeviceProof.js';
import { hashToken } from '../src/utils/token.js';
import { announceLock, refundAttempt, reserveAttempt } from '../src/utils/lockout.js';
import { verifySecondFactor } from '../src/utils/secondFactor.js';
import {
  chargeProofFailure,
  refundProofAttempt,
  reserveProofAttempt,
} from '../src/utils/deviceProofs.js';
import {
  createTestUser,
  getCsrf,
  signTwoFactorChallenge,
  type CsrfPair,
  type TestUser,
} from './helpers.js';

const API = '/api/v1';
const LOCKOUT_MS = 30 * 60 * 1000;
const WRONG = 'a-wrong-auth-hash';
const PROOF_COOKIE = '__hv_device';

const cm = new CryptoManager();
const encKey = process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345';

type RawUser = Record<string, unknown> & {
  failedLoginAttempts?: number;
  lockoutUntil?: Date;
  lockoutEpisodeId?: string;
  lockoutNotifiedAt?: Date;
  secondFactorLockout?: {
    failedAttempts?: number;
    until?: Date;
    episodeId?: string;
    notifiedAt?: Date;
  };
};

const oid = (id: string) => new mongoose.Types.ObjectId(id);

/** The stored document, read past the schema so an absent path reads as absent. */
async function raw(userId: string): Promise<RawUser> {
  const doc = await User.collection.findOne({ _id: oid(userId) });
  expect(doc).not.toBeNull();
  return doc as unknown as RawUser;
}

async function plant(userId: string, fields: Record<string, unknown>): Promise<void> {
  await User.collection.updateOne({ _id: oid(userId) }, { $set: fields });
}

let csrf: CsrfPair;

async function postLogin(email: string, authHash: string, proof?: string) {
  return request(app)
    .post(`${API}/auth/login`)
    .set('x-csrf-token', csrf.token)
    .set('Cookie', proof === undefined ? csrf.cookie : `${csrf.cookie}; ${PROOF_COOKIE}=${proof}`)
    .send({ email, authHash });
}

async function post2fa(tempToken: string, code: string) {
  return request(app)
    .post(`${API}/auth/login/2fa`)
    .set('x-csrf-token', csrf.token)
    .set('Cookie', csrf.cookie)
    .send({ tempToken, code });
}

/**
 * Holds every `bcrypt.compare` of a value `held` accepts until `release()`; all
 * others run through. `arrived(n)` resolves once n comparisons are being held.
 */
function holdCompares(held: (value: string) => boolean): {
  arrived: (n: number) => Promise<void>;
  release: () => void;
} {
  const real = bcrypt.compare.bind(bcrypt);
  let open!: () => void;
  const gate = new Promise<void>((resolve) => {
    open = resolve;
  });
  let count = 0;
  let waiters: { n: number; done: () => void }[] = [];
  vi.spyOn(bcrypt, 'compare').mockImplementation((async (value: string, hash: string) => {
    if (held(value)) {
      count += 1;
      waiters = waiters.filter((waiter) => {
        if (count < waiter.n) return true;
        waiter.done();
        return false;
      });
      await gate;
    }
    return real(value, hash);
  }) as unknown as typeof bcrypt.compare);
  return {
    arrived: (n) =>
      new Promise<void>((resolve) => {
        if (count >= n) resolve();
        else waiters.push({ n, done: resolve });
      }),
    release: () => {
      open();
    },
  };
}

async function seedProof(
  userId: string,
  overrides: Record<string, unknown> = {},
): Promise<{ raw: string; id: mongoose.Types.ObjectId }> {
  const value = crypto.randomBytes(32).toString('hex');
  const id = new mongoose.Types.ObjectId();
  await DeviceProof.collection.insertOne({
    _id: id,
    tokenHash: hashToken(value),
    userId: oid(userId),
    expiresAt: new Date(Date.now() + LOCKOUT_MS),
    failures: 0,
    singleUse: false,
    createdAt: new Date(),
    ...overrides,
  } as never);
  return { raw: value, id };
}

async function create2faUser(backupCode: string): Promise<{ user: TestUser; secret: Secret }> {
  const secret = new Secret();
  const user = await createTestUser({ emailVerified: true });
  await plant(user.id, {
    twoFactorEnabled: true,
    twoFactorSecret: cm.encryptTextSync(secret.base32, encKey),
    // ONE stored code: the verifier compares against every stored hash, so one
    // held comparison is one attempt.
    backupCodes: [await bcrypt.hash(backupCode, 4)],
    lastTotpTimestamp: 1,
  });
  return { user, secret };
}

const totp = (secret: Secret): string =>
  new TOTP({ algorithm: 'SHA1', digits: 6, period: 30, secret }).generate();

const tempTokenFor = (user: TestUser): Promise<string> =>
  signTwoFactorChallenge({ userId: user.id, purpose: '2fa_temp' });

/** What production sends: `stack` is added outside it only, and names a source line. */
function wireBody(res: request.Response): Record<string, unknown> {
  const { stack: _stack, ...body } = res.body as Record<string, unknown>;
  return body;
}

/** The uniform refusal: a wrong password's answer, with no session behind it. */
async function expectRefusedLikeAWrongPassword(
  res: request.Response,
  wrong: request.Response,
  user: TestUser,
): Promise<void> {
  expect(res.status).toBe(401);
  expect(wireBody(res)).toEqual(wireBody(wrong));
  expect(res.headers['set-cookie']).toEqual(wrong.headers['set-cookie']);
  expect(String(res.headers['set-cookie'] ?? '')).not.toMatch(/refreshToken=|__hv_device=/);
  // The seeded session only.
  expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1);
  expect(await AuditLog.countDocuments({ userId: user.id, action: 'login' })).toBe(0);
}

beforeEach(async () => {
  for (const mail of [unlockMails.password, unlockMails.secondFactor]) {
    mail.mockReset();
    mail.mockResolvedValue({ success: true, message: 'sent' });
  }
  csrf = await getCsrf(request.agent(app));
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('simultaneous attempts cannot outrun the lockout', () => {
  it('39 wrong passwords still being compared: the right password gets the wrong-password answer', async () => {
    const user = await createTestUser({ emailVerified: true });
    const hold = holdCompares((value) => value === WRONG);
    const wrong = Array.from({ length: 39 }, () => postLogin(user.email, WRONG));
    let right: request.Response;
    try {
      await hold.arrived(39);
      right = await postLogin(user.email, user.rawPassword);
    } finally {
      hold.release();
    }
    const answers = await Promise.all(wrong);

    expect(answers.map((res) => res.status)).toEqual(Array(39).fill(401));
    await expectRefusedLikeAWrongPassword(right, answers[0]!, user);
    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(MAX_LOGIN_ATTEMPTS);
    expect(stored.lockoutUntil!.getTime()).toBeGreaterThan(Date.now());
    // One lock, one link, however many attempts crossed the threshold together.
    expect(unlockMails.password).toHaveBeenCalledTimes(1);
    // Ten attempts had a slot; the other 29 and the right one were refused as locked.
    expect(
      await AuditLog.countDocuments({
        userId: user.id,
        action: 'login_failed',
        'metadata.reason': 'invalid_password',
      }),
    ).toBe(MAX_LOGIN_ATTEMPTS);
  }, 60_000);

  it('39 wrong passwords on ONE device proof: five are charged to it, ten to the account, and the right one is refused', async () => {
    const user = await createTestUser({ emailVerified: true });
    const proof = await seedProof(user.id);
    const hold = holdCompares((value) => value === WRONG);
    const wrong = Array.from({ length: 39 }, () => postLogin(user.email, WRONG, proof.raw));
    let right: request.Response;
    let charged: { failures?: number } | null;
    try {
      await hold.arrived(39);
      right = await postLogin(user.email, user.rawPassword, proof.raw);
      charged = await DeviceProof.findById(proof.id).lean();
    } finally {
      hold.release();
    }
    const answers = await Promise.all(wrong);

    expect(right.status).toBe(401);
    expect(wireBody(right)).toEqual(wireBody(answers[0]!));
    expect(String(right.headers['set-cookie'] ?? '')).not.toMatch(/refreshToken=/);
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1);
    expect(await AuditLog.countDocuments({ userId: user.id, action: 'login' })).toBe(0);
    expect(charged?.failures).toBe(MAX_DEVICE_PROOF_FAILURES);
    expect((await raw(user.id)).failedLoginAttempts).toBe(MAX_LOGIN_ATTEMPTS);
    // The budget is spent: the proof is revoked, and that is recorded once.
    expect(await DeviceProof.findById(proof.id).lean()).toBeNull();
    expect(await AuditLog.countDocuments({ userId: user.id, action: 'device_proof_revoked' })).toBe(
      1,
    );
  }, 60_000);

  it('ten wrong backup codes still being compared: the right TOTP code is refused as locked', async () => {
    const { user, secret } = await create2faUser('abcdef0123456789');
    const wrongCodes = Array.from({ length: MAX_LOGIN_ATTEMPTS }, (_, i) => `fffffffffffffff${i}`);
    const tokens = await Promise.all(wrongCodes.map(() => tempTokenFor(user)));
    const lastToken = await tempTokenFor(user);
    const hold = holdCompares((value) => value.startsWith('fffffffffffffff'));
    const wrong = wrongCodes.map((code, i) => post2fa(tokens[i]!, code));
    let right: request.Response;
    try {
      await hold.arrived(MAX_LOGIN_ATTEMPTS);
      right = await post2fa(lastToken, totp(secret));
    } finally {
      hold.release();
    }
    const answers = await Promise.all(wrong);

    expect(answers.map((res) => res.status)).toEqual(Array(MAX_LOGIN_ATTEMPTS).fill(401));
    expect(right.status).toBe(403);
    expect(right.body.message).toBe('ACCOUNT_LOCKED');
    expect(right.headers['set-cookie']).toBeUndefined();
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1);
    const stored = await raw(user.id);
    // The right code was not read: its step is unspent.
    expect(stored['lastTotpTimestamp']).toBe(1);
    expect(stored.secondFactorLockout?.failedAttempts).toBe(MAX_LOGIN_ATTEMPTS);
    expect(unlockMails.secondFactor).toHaveBeenCalledTimes(1);
    expect(unlockMails.password).not.toHaveBeenCalled();
  }, 60_000);
});

describe('the brake lets go of a right password', () => {
  it('the tenth attempt right signs in, sends no mail and leaves nothing behind', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, { failedLoginAttempts: MAX_LOGIN_ATTEMPTS - 1 });

    const res = await postLogin(user.email, user.rawPassword);

    expect(res.status).toBe(200);
    expect(res.body.data.accessToken).toEqual(expect.any(String));
    expect(unlockMails.password).not.toHaveBeenCalled();
    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(0);
    expect(stored).not.toHaveProperty('lockoutUntil');
    expect(stored).not.toHaveProperty('lockoutEpisodeId');
    expect(stored).not.toHaveProperty('lockoutNotifiedAt');
  });

  it('a lockout that has ended admits the right password and is cleared', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, {
      failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
      lockoutUntil: new Date(Date.now() - 1_000),
      lockoutEpisodeId: 'served',
      lockoutNotifiedAt: new Date(Date.now() - LOCKOUT_MS),
    });

    expect((await postLogin(user.email, user.rawPassword)).status).toBe(200);

    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(0);
    expect(stored).not.toHaveProperty('lockoutUntil');
    expect(stored).not.toHaveProperty('lockoutEpisodeId');
    expect(stored).not.toHaveProperty('lockoutNotifiedAt');
    expect(unlockMails.password).not.toHaveBeenCalled();
  });

  it('a lockout that has ended and a wrong password lock the account again, on the same episode', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, {
      failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
      lockoutUntil: new Date(Date.now() - 1_000),
      lockoutEpisodeId: 'served',
      lockoutNotifiedAt: new Date(),
    });

    expect((await postLogin(user.email, WRONG)).status).toBe(401);

    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(MAX_LOGIN_ATTEMPTS);
    expect(stored.lockoutUntil!.getTime()).toBeGreaterThan(Date.now());
    expect(stored.lockoutEpisodeId).toBe('served');
    // The link already in the inbox still covers it.
    expect(unlockMails.password).not.toHaveBeenCalled();
    // And the lock is real: the right password is refused now.
    expect((await postLogin(user.email, user.rawPassword)).status).toBe(401);
  });

  it('a wrong second-factor code after an ended lock is attempt 1 of 10', async () => {
    const { user } = await create2faUser('abcdef0123456789');
    await plant(user.id, {
      secondFactorLockout: {
        failedAttempts: MAX_LOGIN_ATTEMPTS,
        until: new Date(Date.now() - 1_000),
        episodeId: 'served',
        notifiedAt: new Date(),
      },
    });

    expect((await post2fa(await tempTokenFor(user), 'ffffffffffffffff')).status).toBe(401);

    expect((await raw(user.id)).secondFactorLockout).toEqual({ failedAttempts: 1 });
    expect(unlockMails.secondFactor).not.toHaveBeenCalled();
  });

  it('a counter at the threshold without a deadline admits the right password', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, { failedLoginAttempts: MAX_LOGIN_ATTEMPTS });

    expect((await postLogin(user.email, user.rawPassword)).status).toBe(200);

    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(0);
    expect(stored).not.toHaveProperty('lockoutUntil');
    expect(unlockMails.password).not.toHaveBeenCalled();
  });

  it('an account being erased has a byte-identical row after a right and a wrong password', async () => {
    const user = await createTestUser({ emailVerified: true });
    const proof = await seedProof(user.id);
    await plant(user.id, { deletionPending: true, failedLoginAttempts: 4 });
    const before = JSON.stringify(await raw(user.id));
    const proofBefore = JSON.stringify(await DeviceProof.findById(proof.id).lean());

    expect((await postLogin(user.email, user.rawPassword)).status).toBe(401);
    expect((await postLogin(user.email, WRONG)).status).toBe(401);
    expect((await postLogin(user.email, user.rawPassword, proof.raw)).status).toBe(401);
    expect((await postLogin(user.email, WRONG, proof.raw)).status).toBe(401);

    expect(JSON.stringify(await raw(user.id))).toBe(before);
    expect(JSON.stringify(await DeviceProof.findById(proof.id).lean())).toBe(proofBefore);
    expect(await AuditLog.countDocuments({ userId: user.id })).toBe(0);
  });
});

describe('a right credential undoes its own attempt and nothing else', () => {
  it('a right password that still owes a code leaves the whole row as it was', async () => {
    const { user } = await create2faUser('abcdef0123456789');
    await plant(user.id, { failedLoginAttempts: 4 });
    const before = JSON.stringify(await raw(user.id));

    const res = await postLogin(user.email, user.rawPassword);

    expect(res.status).toBe(200);
    expect(res.body.data.twoFactorRequired).toBe(true);
    // The four earlier failures stay, and neither write touched `updatedAt`.
    expect(JSON.stringify(await raw(user.id))).toBe(before);
  });

  it('the tenth attempt right, with a code still owed, leaves nine and no lockout', async () => {
    const { user } = await create2faUser('abcdef0123456789');
    await plant(user.id, { failedLoginAttempts: MAX_LOGIN_ATTEMPTS - 1 });

    expect((await postLogin(user.email, user.rawPassword)).status).toBe(200);

    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(MAX_LOGIN_ATTEMPTS - 1);
    expect(stored).not.toHaveProperty('lockoutUntil');
    expect(stored).not.toHaveProperty('lockoutEpisodeId');
    expect(unlockMails.password).not.toHaveBeenCalled();
  });

  it('a right password for an address not yet verified is taken back too', async () => {
    const user = await createTestUser({ emailVerified: false });
    await plant(user.id, { failedLoginAttempts: 2 });

    const res = await postLogin(user.email, user.rawPassword);

    expect(res.status).toBe(401);
    expect(res.body.data).toEqual({ reason: 'email_not_verified' });
    expect((await raw(user.id)).failedLoginAttempts).toBe(2);
  });

  it('five right passwords at once all sign in and leave no count', async () => {
    const user = await createTestUser({ emailVerified: true });

    const answers = await Promise.all(
      Array.from({ length: 5 }, () => postLogin(user.email, user.rawPassword)),
    );

    expect(answers.map((res) => res.status)).toEqual(Array(5).fill(200));
    expect((await raw(user.id)).failedLoginAttempts).toBe(0);
  });

  it('a lockout whose deadline moved on since is not this attempt to undo', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, { failedLoginAttempts: MAX_LOGIN_ATTEMPTS - 1 });
    const slot = await reserveAttempt(oid(user.id), 'password');
    expect(slot).toMatchObject({ kind: 'counted', attempts: MAX_LOGIN_ATTEMPTS });
    await plant(user.id, { lockoutUntil: new Date(slot.deadlineSet!.getTime() + 60_000) });
    const before = JSON.stringify(await raw(user.id));

    await refundAttempt(oid(user.id), 'password', slot);

    expect(JSON.stringify(await raw(user.id))).toBe(before);
  });

  it('a counter cleared meanwhile never goes below zero, on either factor', async () => {
    const user = await createTestUser({ emailVerified: true });
    const password = await reserveAttempt(oid(user.id), 'password');
    const second = await reserveAttempt(oid(user.id), 'second_factor');
    expect((await raw(user.id)).secondFactorLockout).toEqual({ failedAttempts: 1 });
    await User.collection.updateOne(
      { _id: oid(user.id) },
      { $set: { failedLoginAttempts: 0 }, $unset: { secondFactorLockout: 1 } },
    );

    await refundAttempt(oid(user.id), 'password', password);
    await refundAttempt(oid(user.id), 'second_factor', second);

    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(0);
    expect(stored).not.toHaveProperty('secondFactorLockout');
  });

  it('the attempt that locked, taken back last after a clear, ends its lockout and stops at zero', async () => {
    const user = await createTestUser({ emailVerified: true });
    const slots = [await reserveAttempt(oid(user.id), 'password')];
    // A sign-in completes meanwhile and clears the counter; ten more attempts follow.
    await plant(user.id, { failedLoginAttempts: 0 });
    for (let i = 0; i < MAX_LOGIN_ATTEMPTS; i++) {
      slots.push(await reserveAttempt(oid(user.id), 'password'));
    }
    expect(slots.at(-1)!.deadlineSet).not.toBeNull();

    for (const slot of slots) await refundAttempt(oid(user.id), 'password', slot);

    const stored = await raw(user.id);
    expect(stored.failedLoginAttempts).toBe(0);
    expect(stored).not.toHaveProperty('lockoutUntil');
    expect(stored).not.toHaveProperty('lockoutEpisodeId');
  });

  it('an attempt that had no slot takes nothing back', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, {
      failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
      lockoutUntil: new Date(Date.now() + LOCKOUT_MS),
      lockoutEpisodeId: 'running',
    });
    const slot = await reserveAttempt(oid(user.id), 'password');
    expect(slot).toEqual({
      kind: 'locked',
      attempts: MAX_LOGIN_ATTEMPTS,
      deadlineSet: null,
      endedUntil: null,
    });
    const before = JSON.stringify(await raw(user.id));

    await refundAttempt(oid(user.id), 'password', slot);

    expect(JSON.stringify(await raw(user.id))).toBe(before);
  });
});

describe('the second factor', () => {
  it('a counter at the threshold without a deadline admits one attempt, and a wrong one locks', async () => {
    const { user } = await create2faUser('abcdef0123456789');
    await plant(user.id, { secondFactorLockout: { failedAttempts: MAX_LOGIN_ATTEMPTS } });

    expect((await post2fa(await tempTokenFor(user), 'ffffffffffffffff')).status).toBe(401);

    const state = (await raw(user.id)).secondFactorLockout!;
    expect(state.failedAttempts).toBe(MAX_LOGIN_ATTEMPTS);
    expect(state.until!.getTime()).toBeGreaterThan(Date.now());
    expect(state.episodeId).toEqual(expect.any(String));
    expect(unlockMails.secondFactor).toHaveBeenCalledTimes(1);
  });

  it('a running lock refuses a right code and leaves the row byte-identical', async () => {
    const { user, secret } = await create2faUser('abcdef0123456789');
    await plant(user.id, {
      secondFactorLockout: {
        failedAttempts: MAX_LOGIN_ATTEMPTS,
        // Due for an extension if this factor had one: it has none.
        until: new Date(Date.now() + 60_000),
        episodeId: 'running',
        notifiedAt: new Date(Date.now() - 2 * LOCKOUT_MS),
      },
    });
    const before = JSON.stringify(await raw(user.id));

    expect((await post2fa(await tempTokenFor(user), totp(secret))).status).toBe(403);

    expect(JSON.stringify(await raw(user.id))).toBe(before);
    expect(unlockMails.secondFactor).not.toHaveBeenCalled();
  });

  it('a tenth attempt taken back leaves nine, with no deadline, episode or mail', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, { secondFactorLockout: { failedAttempts: MAX_LOGIN_ATTEMPTS - 1 } });
    const slot = await reserveAttempt(oid(user.id), 'second_factor');
    expect((await raw(user.id)).secondFactorLockout?.until).toEqual(slot.deadlineSet);

    await refundAttempt(oid(user.id), 'second_factor', slot);

    expect((await raw(user.id)).secondFactorLockout).toEqual({
      failedAttempts: MAX_LOGIN_ATTEMPTS - 1,
    });
    expect(unlockMails.secondFactor).not.toHaveBeenCalled();
  });

  it.each([
    ['last', false],
    ['first', true],
  ])(
    'ten right codes at once leave no state behind, the one that locked settled %s',
    async (_, reversed) => {
      const user = await createTestUser({ emailVerified: true });
      const slots = [];
      for (let i = 0; i < MAX_LOGIN_ATTEMPTS; i++) {
        slots.push(await reserveAttempt(oid(user.id), 'second_factor'));
      }
      expect(slots.at(-1)!.deadlineSet).not.toBeNull();

      // The tenth started the lockout.
      if (reversed) slots.reverse();
      for (const slot of slots) await refundAttempt(oid(user.id), 'second_factor', slot);

      expect(await raw(user.id)).not.toHaveProperty('secondFactorLockout');
    },
  );

  it('codes that cannot be checked use nothing up, and a backup code still signs in', async () => {
    // What a changed TWO_FACTOR_ENCRYPTION_KEY does to every enrolled account: the stored
    // secret opens under no key, and a backup code is the documented way back in.
    const backupCode = 'abcdef0123456789';
    const { user, secret } = await create2faUser(backupCode);
    await plant(user.id, {
      twoFactorSecret: cm.encryptTextSync(secret.base32, 'another-key-of-more-than-32-characters'),
    });

    for (let i = 0; i <= MAX_LOGIN_ATTEMPTS; i++) {
      expect((await post2fa(await tempTokenFor(user), totp(secret))).status).toBe(500);
    }

    expect(await raw(user.id)).not.toHaveProperty('secondFactorLockout');
    expect(unlockMails.secondFactor).not.toHaveBeenCalled();
    expect((await post2fa(await tempTokenFor(user), backupCode)).status).toBe(200);
  });

  it('a take-back that fails does not hide why the code could not be checked', async () => {
    const { user, secret } = await create2faUser('abcdef0123456789');
    vi.spyOn(bcrypt, 'compare').mockRejectedValue(new Error('the stored code is unreadable'));
    vi.spyOn(User, 'updateOne').mockImplementation(() => {
      throw new Error('the database went away');
    });

    await expect(
      verifySecondFactor(
        {
          _id: oid(user.id),
          email: user.email,
          twoFactorSecret: secret.base32,
          backupCodes: ['stored'],
        },
        'ffffffffffffffff',
        { site: 'login2fa', acceptBackupCodes: true },
      ),
    ).rejects.toThrow('the stored code is unreadable');

    // Still counted, which is the safe side, and it announces nothing.
    vi.restoreAllMocks();
    expect((await raw(user.id)).secondFactorLockout).toEqual({ failedAttempts: 1 });
    expect(unlockMails.secondFactor).not.toHaveBeenCalled();
  });

  it('an attempt taken back never removes a lockout that started since', async () => {
    const user = await createTestUser({ emailVerified: true });
    const slot = await reserveAttempt(oid(user.id), 'second_factor');
    const until = new Date(Date.now() + LOCKOUT_MS);
    await plant(user.id, { secondFactorLockout: { failedAttempts: 1, until, episodeId: 'new' } });

    await refundAttempt(oid(user.id), 'second_factor', slot);

    expect((await raw(user.id)).secondFactorLockout).toEqual({
      failedAttempts: 0,
      until,
      episodeId: 'new',
    });
  });
});

describe('a running password lockout', () => {
  it.each([
    ['right', true],
    ['wrong', false],
  ])(
    'extended by a %s password, mails a fresh link once the last one would lapse',
    async (_, ok) => {
      const user = await createTestUser({ emailVerified: true });
      await plant(user.id, {
        failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
        lockoutUntil: new Date(Date.now() + LOCKOUT_MS / 3),
        lockoutEpisodeId: 'running',
        lockoutNotifiedAt: new Date(Date.now() - 4 * LOCKOUT_MS),
      });

      expect((await postLogin(user.email, ok ? user.rawPassword : WRONG)).status).toBe(401);

      expect(unlockMails.password).toHaveBeenCalledTimes(1);
      const stored = await raw(user.id);
      expect(stored.lockoutEpisodeId).toBe('running');
      expect(stored.lockoutUntil!.getTime()).toBeGreaterThan(Date.now() + LOCKOUT_MS / 2);
      expect(stored.lockoutNotifiedAt!.getTime()).toBeGreaterThan(Date.now() - LOCKOUT_MS);
    },
  );

  it('gets an episode when it is extended without one, so its link can name it', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, {
      failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
      lockoutUntil: new Date(Date.now() + LOCKOUT_MS / 3),
    });

    expect((await postLogin(user.email, WRONG)).status).toBe(401);

    expect((await raw(user.id)).lockoutEpisodeId).toEqual(expect.any(String));
    expect(unlockMails.password).toHaveBeenCalledTimes(1);
  });

  it('that this attempt neither started nor extended is not announced', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, {
      failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
      lockoutUntil: new Date(Date.now() + LOCKOUT_MS),
      lockoutEpisodeId: 'running',
    });
    const slot = await reserveAttempt(oid(user.id), 'password');

    await announceLock(oid(user.id), user.email, 'password', slot);

    expect(unlockMails.password).not.toHaveBeenCalled();
    expect(await raw(user.id)).not.toHaveProperty('lockoutNotifiedAt');
  });
});

describe('the instants a lockout turns on', () => {
  const NOW = new Date('2030-01-01T00:00:00.000Z');

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: NOW });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('a password lockout is over at its deadline, and running one millisecond before', async () => {
    const user = await createTestUser({ emailVerified: true });
    const locked = { failedLoginAttempts: MAX_LOGIN_ATTEMPTS, lockoutEpisodeId: 'e' };

    await plant(user.id, { ...locked, lockoutUntil: NOW });
    expect(await reserveAttempt(oid(user.id), 'password')).toEqual({
      kind: 'counted',
      attempts: MAX_LOGIN_ATTEMPTS,
      deadlineSet: new Date(NOW.getTime() + LOCKOUT_MS),
      endedUntil: NOW,
    });
    expect((await raw(user.id)).lockoutUntil).toEqual(new Date(NOW.getTime() + LOCKOUT_MS));

    await plant(user.id, { ...locked, lockoutUntil: new Date(NOW.getTime() + 1) });
    expect((await reserveAttempt(oid(user.id), 'password')).kind).toBe('locked');
  });

  it('a second-factor lockout is over at its deadline, and running one millisecond before', async () => {
    const user = await createTestUser({ emailVerified: true });
    const locked = { failedAttempts: MAX_LOGIN_ATTEMPTS, episodeId: 'e' };

    await plant(user.id, { secondFactorLockout: { ...locked, until: NOW } });
    expect(await reserveAttempt(oid(user.id), 'second_factor')).toEqual({
      kind: 'counted',
      attempts: 1,
      deadlineSet: null,
      endedUntil: null,
    });
    expect((await raw(user.id)).secondFactorLockout).toEqual({ failedAttempts: 1 });

    const until = new Date(NOW.getTime() + 1);
    await plant(user.id, { secondFactorLockout: { ...locked, until } });
    expect((await reserveAttempt(oid(user.id), 'second_factor')).kind).toBe('locked');
    expect((await raw(user.id)).secondFactorLockout).toEqual({ ...locked, until });
  });

  it('a running password lockout is extended once it is more than a minute old, not at a minute', async () => {
    const user = await createTestUser({ emailVerified: true });
    const full = new Date(NOW.getTime() + LOCKOUT_MS);
    const minuteOld = new Date(full.getTime() - 60_000);
    const locked = { failedLoginAttempts: MAX_LOGIN_ATTEMPTS, lockoutEpisodeId: 'e' };

    await plant(user.id, { ...locked, lockoutUntil: minuteOld });
    expect((await reserveAttempt(oid(user.id), 'password')).deadlineSet).toBeNull();
    expect((await raw(user.id)).lockoutUntil).toEqual(minuteOld);

    await plant(user.id, { ...locked, lockoutUntil: new Date(minuteOld.getTime() - 1) });
    expect((await reserveAttempt(oid(user.id), 'password')).deadlineSet).toEqual(full);
    expect((await raw(user.id)).lockoutUntil).toEqual(full);
  });
});

describe('an account marked for erasure while its sign-in is under way', () => {
  it('is answered like an unknown address, and nothing is written for it', async () => {
    const user = await createTestUser({ emailVerified: true });
    const real = User.findOneAndUpdate.bind(User) as (...args: unknown[]) => {
      select: (fields: string) => Promise<unknown>;
    };
    vi.spyOn(User, 'findOneAndUpdate').mockImplementationOnce(((...args: unknown[]) => ({
      select: async (fields: string) => {
        await plant(user.id, { deletionPending: true });
        return real(...args).select(fields);
      },
    })) as never);

    const res = await postLogin(user.email, user.rawPassword);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe('Invalid email or password');
    expect(res.headers['set-cookie']).toBeUndefined();
    const stored = await raw(user.id);
    expect(stored['deletionPending']).toBe(true);
    expect(stored.failedLoginAttempts).toBe(0);
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1);
    expect(await AuditLog.countDocuments({ userId: user.id })).toBe(0);
  });
});

describe('the device proof budget', () => {
  const rowOf = (id: mongoose.Types.ObjectId) => DeviceProof.collection.findOne({ _id: id });
  const context = { ip: '203.0.113.9', userAgent: 'test' };

  it.each([
    ['no earlier failure', {}],
    ['two earlier failures', { failures: 2, failuresSince: new Date() }],
  ])(
    'a right password that still owes a code leaves a proof with %s as it was',
    async (_, seed) => {
      const { user } = await create2faUser('abcdef0123456789');
      const proof = await seedProof(user.id, seed);
      const before = JSON.stringify(await rowOf(proof.id));

      const res = await postLogin(user.email, user.rawPassword, proof.raw);

      expect(res.status).toBe(200);
      expect(res.body.data.twoFactorRequired).toBe(true);
      expect(JSON.stringify(await rowOf(proof.id))).toBe(before);
      expect((await raw(user.id)).failedLoginAttempts).toBe(0);
    },
  );

  it('a window that has ended starts over with this attempt', async () => {
    const user = await createTestUser({ emailVerified: true });
    const proof = await seedProof(user.id, {
      failures: MAX_DEVICE_PROOF_FAILURES - 1,
      failuresSince: new Date(Date.now() - 16 * 60 * 1000),
    });

    expect((await postLogin(user.email, WRONG, proof.raw)).status).toBe(401);

    const row = (await rowOf(proof.id))!;
    expect(row['failures']).toBe(1);
    expect((row['failuresSince'] as Date).getTime()).toBeGreaterThan(Date.now() - 60_000);
    expect((await raw(user.id)).failedLoginAttempts).toBe(0);
  });

  it('a proof with no attempt left counts on the account, and past its lockout proves nothing', async () => {
    const user = await createTestUser({ emailVerified: true });
    const proof = await seedProof(user.id, {
      failures: MAX_DEVICE_PROOF_FAILURES,
      failuresSince: new Date(),
    });

    expect((await postLogin(user.email, WRONG, proof.raw)).status).toBe(401);
    expect((await raw(user.id)).failedLoginAttempts).toBe(1);
    expect((await rowOf(proof.id))!['failures']).toBe(MAX_DEVICE_PROOF_FAILURES);

    await plant(user.id, {
      failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
      lockoutUntil: new Date(Date.now() + LOCKOUT_MS),
    });
    expect((await postLogin(user.email, user.rawPassword, proof.raw)).status).toBe(401);
  });

  it('the fifth failure revokes nothing when an earlier attempt turned out right', async () => {
    const user = await createTestUser({ emailVerified: true });
    const { id } = await seedProof(user.id, {
      failures: MAX_DEVICE_PROOF_FAILURES - 2,
      failuresSince: new Date(),
    });
    const row = (await DeviceProof.findById(id).lean())!;
    const fourth = (await reserveProofAttempt(row))!;
    const fifth = (await reserveProofAttempt(row))!;
    expect(fifth.failures).toBe(MAX_DEVICE_PROOF_FAILURES);
    expect(await reserveProofAttempt(row)).toBeNull();
    const res = { clearCookie: vi.fn() };

    await refundProofAttempt(fourth);
    await chargeProofFailure(res as never, fifth, context);

    expect((await rowOf(id))!['failures']).toBe(MAX_DEVICE_PROOF_FAILURES - 1);
    expect(res.clearCookie).not.toHaveBeenCalled();
    expect(await AuditLog.countDocuments({ userId: user.id })).toBe(0);
  });

  it('two right passwords on one single-use proof both sign in, and the loser leaves no count', async () => {
    const user = await createTestUser({ emailVerified: true });
    const proof = await seedProof(user.id, { singleUse: true });
    const hold = holdCompares((value) => value === user.rawPassword);
    const both = [1, 2].map(() => postLogin(user.email, user.rawPassword, proof.raw));
    try {
      await hold.arrived(2);
    } finally {
      hold.release();
    }

    expect((await Promise.all(both)).map((res) => res.status)).toEqual([200, 200]);
    expect(await rowOf(proof.id)).toBeNull();
    expect((await raw(user.id)).failedLoginAttempts).toBe(0);
  });

  it('two right passwords on one single-use proof during a lockout: only one passes it', async () => {
    const user = await createTestUser({ emailVerified: true });
    await plant(user.id, {
      failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
      lockoutUntil: new Date(Date.now() + LOCKOUT_MS),
      lockoutEpisodeId: 'running',
    });
    const proof = await seedProof(user.id, { singleUse: true });
    const hold = holdCompares((value) => value === user.rawPassword);
    const both = [1, 2].map(() => postLogin(user.email, user.rawPassword, proof.raw));
    try {
      await hold.arrived(2);
    } finally {
      hold.release();
    }

    const statuses = (await Promise.all(both)).map((res) => res.status).sort((a, b) => a - b);
    expect(statuses).toEqual([200, 401]);
    expect((await raw(user.id)).lockoutEpisodeId).toBe('running');
  });
});
