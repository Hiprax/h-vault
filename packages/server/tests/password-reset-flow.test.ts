/**
 * Task 6.1: Password Reset Flow Tests
 *
 * Covers: token expiration, reuse prevention (stateHash), session invalidation
 * after reset (refresh tokens + passwordChangedAt), timing equalization.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';
import request from 'supertest';
import jwt from 'jsonwebtoken';

interface SentMail {
  to: string;
  subject: string;
}

const transport = vi.hoisted(() => ({ sent: [] as SentMail[] }));

vi.mock('nodemailer', () => ({
  default: {
    createTransport: () => ({
      verify: () => Promise.resolve(true),
      sendMail: (message: SentMail) => {
        transport.sent.push(message);
        return Promise.resolve({ messageId: 'm', accepted: [message.to] });
      },
    }),
  },
}));

vi.mock('../src/config/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/config/index.js')>();
  return {
    ...actual,
    emailConfigured: true,
    config: { ...actual.config, SMTP_HOST: 'smtp.reset.test', SMTP_USER: 'u', SMTP_PASS: 'p' },
  };
});

// Pass-through, so a notice is counted where it is asked for: the mails alone are
// limited to one per account, event and hour, and would hide a second one.
vi.mock('../src/utils/securityNotifications.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/utils/securityNotifications.js')>();
  return { ...actual, notifySecurityEventLater: vi.fn(actual.notifySecurityEventLater) };
});

import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { TrustedDevice } from '../src/models/TrustedDevice.js';
import { DeviceProof } from '../src/models/DeviceProof.js';
import { Challenge } from '../src/models/Challenge.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { hashToken } from '../src/utils/token.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { vaultRotationLockName } from '../src/utils/controllerHelpers.js';
import { acquireJobLock, releaseJobLock } from '../src/utils/jobLock.js';
import { notifySecurityEventLater } from '../src/utils/securityNotifications.js';
import {
  authHeader,
  createTestUser,
  generateStateHash,
  deriveTestPurposeKey,
  getCsrf as getCsrfBase,
  type TestUser,
} from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import { seedConfirmedRecipients } from './support/backupRecipients.js';
import { gate, untilParked } from './support/parking.js';
import { expectReadFromPrimary, recordReads } from './support/primaryReads.js';
import { settleTrackedJobs } from './support/trackedJobs.js';

/** Seed one trusted-device record for a user. */
async function seedTrustedDevice(userId: string): Promise<void> {
  await TrustedDevice.create({
    userId: new mongoose.Types.ObjectId(userId),
    tokenHash: hashToken(crypto.randomBytes(32).toString('hex')),
    deviceInfo: { userAgent: 'seed-agent', ip: '127.0.0.1', fingerprint: 'seed-fp' },
    expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
  });
}

async function getCsrf(agent: request.Agent): Promise<{ csrfToken: string; csrfCookie: string }> {
  const { token, cookie } = await getCsrfBase(agent);
  return { csrfToken: token, csrfCookie: cookie };
}

const API = '/api/v1';

function resetPayload(overrides: Record<string, unknown> = {}) {
  return {
    newAuthHash: 'brand-new-auth-hash',
    newEncryptedVaultKey: 'new-enc-vault-key',
    newVaultKeyIv: 'new-vault-iv',
    newVaultKeyTag: 'new-vault-tag',
    ...overrides,
  };
}

describe('Password Reset Flow', () => {
  let agent: request.Agent;

  beforeEach(() => {
    agent = request(app);
  });

  // ── Token Expiration ──────────────────────────────────────────────────

  describe('expired token rejection', () => {
    it('should reject an expired reset token', async () => {
      const user = await createTestUser();
      const dbUser = await User.findById(user.id).select('+authHash');

      // Sign a token that expires immediately
      const expiredToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '0s' },
      );

      // Small delay to ensure the token is expired
      await new Promise((r) => setTimeout(r, 50));

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          token: expiredToken,
          email: user.email,
          ...resetPayload(),
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });

  // ── Token Reuse Prevention ────────────────────────────────────────────

  describe('token reuse prevention', () => {
    it('should reject a reset token after the password has already been changed', async () => {
      const user = await createTestUser();
      const dbUser = await User.findById(user.id).select('+authHash');

      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      // First use — should succeed
      const { csrfToken: csrf1, csrfCookie: cookie1 } = await getCsrf(agent);
      const res1 = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrf1)
        .set('Cookie', cookie1)
        .send({
          token: resetToken,
          email: user.email,
          ...resetPayload(),
        });
      expect(res1.status).toBe(200);

      // Second use of the same token — should fail because authHash changed
      const { csrfToken: csrf2, csrfCookie: cookie2 } = await getCsrf(agent);
      const res2 = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrf2)
        .set('Cookie', cookie2)
        .send({
          token: resetToken,
          email: user.email,
          ...resetPayload({ newAuthHash: 'yet-another-hash' }),
        });

      expect(res2.status).toBe(400);
      expect(res2.body.success).toBe(false);
    });
  });

  // ── Session Invalidation ──────────────────────────────────────────────

  describe('session invalidation after reset', () => {
    it('should delete all refresh tokens for the user after a successful reset', async () => {
      const user = await createTestUser();
      const dbUser = await User.findById(user.id).select('+authHash');

      // Verify there is at least one refresh token before reset
      const tokensBefore = await RefreshToken.countDocuments({ userId: user.id });
      expect(tokensBefore).toBeGreaterThan(0);

      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          token: resetToken,
          email: user.email,
          ...resetPayload(),
        });

      expect(res.status).toBe(200);

      const tokensAfter = await RefreshToken.countDocuments({ userId: user.id });
      expect(tokensAfter).toBe(0);
    });

    it('should revoke the user trusted devices after a successful reset', async () => {
      const user = await createTestUser();
      const dbUser = await User.findById(user.id).select('+authHash');
      await seedTrustedDevice(user.id);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(1);

      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ token: resetToken, email: user.email, ...resetPayload() });

      expect(res.status).toBe(200);
      // A device trusted under the old password must re-prove 2FA after a reset.
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
    });

    it('should update passwordChangedAt so old JWTs become invalid', async () => {
      const user = await createTestUser();
      const dbUser = await User.findById(user.id).select('+authHash');

      const passwordChangedBefore = dbUser!.passwordChangedAt;

      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          token: resetToken,
          email: user.email,
          ...resetPayload(),
        });

      const updatedUser = await User.findById(user.id);
      expect(updatedUser!.passwordChangedAt).toBeDefined();
      expect(updatedUser!.passwordChangedAt.getTime()).toBeGreaterThan(
        passwordChangedBefore?.getTime() ?? 0,
      );

      // The new passwordChangedAt should be very recent (within last few seconds)
      expect(Date.now() - updatedUser!.passwordChangedAt.getTime()).toBeLessThan(5000);
    });

    it('should clear failed login attempts and lockout after reset', async () => {
      const user = await createTestUser();

      // Simulate a locked-out user, WHOLE: a lockout is four fields, and the
      // episode identity is the one the emailed unlock link is bound to. Leaving
      // it behind would keep that link working against an account whose password
      // has since been changed by somebody else.
      await User.findByIdAndUpdate(user.id, {
        $set: {
          failedLoginAttempts: 10,
          lockoutUntil: new Date(Date.now() + 30 * 60 * 1000),
          lockoutEpisodeId: 'seeded-lock-episode',
          lockoutNotifiedAt: new Date(),
        },
      });

      const dbUser = await User.findById(user.id).select('+authHash');

      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          token: resetToken,
          email: user.email,
          ...resetPayload(),
        });
      expect(res.status).toBe(200);

      const updatedUser = await User.findById(user.id).select(
        '+lockoutEpisodeId +lockoutNotifiedAt',
      );
      expect(updatedUser!.failedLoginAttempts).toBe(0);
      expect(updatedUser!.lockoutUntil).toBeUndefined();
      expect(updatedUser!.lockoutEpisodeId).toBeUndefined();
      expect(updatedUser!.lockoutNotifiedAt).toBeUndefined();
    });

    it('drops an interrupted rotation the reset has just made unfinishable', async () => {
      // A crashed rotation leaves the key it was moving to wrapped under the MEK
      // in force at the time. A RESET is reached without the old master password,
      // so that MEK is gone and the client mints a brand-new vault key: the
      // wrapper is no longer a key, just ciphertext nothing can open.
      //
      // Keeping it is not neutral, which is why this is asserted rather than left
      // to tidiness. `getProfile` derives `interruptedRotation` from its presence,
      // so the Settings page would offer to finish a rotation that can never be
      // finished; and `bulkReEncrypt`'s outstanding-rotation guard reads the same
      // field, so every future rotation would be refused until the user discarded
      // a wrapper nothing had told them about.
      const user = await createTestUser();
      await User.findByIdAndUpdate(user.id, {
        $set: {
          pendingEncryptedVaultKey: 'the-interrupted-rotations-key',
          pendingVaultKeyIv: 'pending-iv',
          pendingVaultKeyTag: 'pending-tag',
          rotationInProgress: true,
        },
      });

      const dbUser = await User.findById(user.id).select('+authHash');
      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ token: resetToken, email: user.email, ...resetPayload() });
      expect(res.status).toBe(200);

      const after = await User.findById(user.id).lean();
      expect(after!.pendingEncryptedVaultKey).toBeUndefined();
      expect(after!.pendingVaultKeyIv).toBeUndefined();
      expect(after!.pendingVaultKeyTag).toBeUndefined();
      // The write fence goes down with it: a reset that left it raised would make
      // the account refuse its own writes until the next login lowered it.
      expect(after!.rotationInProgress).toBe(false);
      // And the reset still did its own job.
      expect(after!.encryptedVaultKey).toBe(resetPayload().newEncryptedVaultKey);
    });
  });

  // ── Timing Equalization ───────────────────────────────────────────────

  describe('timing equalization', () => {
    it('runs the dummy bcrypt.compare on BOTH the existing- and non-existing-email paths', async () => {
      // The security property is STRUCTURAL, not wall-clock: `forgotPassword`
      // must perform an equal-cost bcrypt.compare regardless of whether the
      // account exists, so response time can't be used to enumerate emails.
      // With BCRYPT_ROUNDS=4 in tests, a millisecond wall-clock budget can never
      // fail (it passes even with the dummy compare deleted). Spying on
      // bcrypt.compare and asserting an identical per-request call count on both
      // branches is what actually catches the enumeration regression.
      const bcrypt = (await import('bcryptjs')).default;
      const user = await createTestUser();

      const compareSpy = vi.spyOn(bcrypt, 'compare');

      const before1 = compareSpy.mock.calls.length;
      const { csrfToken: csrf1, csrfCookie: cookie1 } = await getCsrf(agent);
      await agent
        .post(`${API}/auth/forgot-password`)
        .set('x-csrf-token', csrf1)
        .set('Cookie', cookie1)
        .send({ email: user.email })
        .expect(200);
      const existingCalls = compareSpy.mock.calls.length - before1;

      const before2 = compareSpy.mock.calls.length;
      const { csrfToken: csrf2, csrfCookie: cookie2 } = await getCsrf(agent);
      await agent
        .post(`${API}/auth/forgot-password`)
        .set('x-csrf-token', csrf2)
        .set('Cookie', cookie2)
        .send({ email: 'definitely-not-a-user@example.com' })
        .expect(200);
      const nonExistingCalls = compareSpy.mock.calls.length - before2;

      // Exactly one bcrypt.compare per request on BOTH paths. Deleting the dummy
      // compare on the non-existent branch drops nonExistingCalls to 0 → red.
      expect(existingCalls).toBe(1);
      expect(nonExistingCalls).toBe(1);
      expect(existingCalls).toBe(nonExistingCalls);

      compareSpy.mockRestore();
    });
  });

  // ── Edge Cases ────────────────────────────────────────────────────────

  describe('edge cases', () => {
    it('should reject a token with wrong purpose', async () => {
      const user = await createTestUser();

      // Sign a token with a different purpose
      const wrongPurposeToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'email_verification',
          stateHash: 'irrelevant',
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          token: wrongPurposeToken,
          email: user.email,
          ...resetPayload(),
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should reject a token signed with the wrong secret', async () => {
      const user = await createTestUser();

      const badToken = jwt.sign(
        { userId: user.id, purpose: 'password_reset', stateHash: 'x' },
        'completely-wrong-secret-key-for-testing',
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          token: badToken,
          email: user.email,
          ...resetPayload(),
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should reject when the user associated with the token no longer exists', async () => {
      const user = await createTestUser();
      const dbUser = await User.findById(user.id).select('+authHash');

      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      // Delete the user
      await User.findByIdAndDelete(user.id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          token: resetToken,
          email: user.email,
          ...resetPayload(),
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should create a password_change audit log on successful reset', async () => {
      const user = await createTestUser();
      const dbUser = await User.findById(user.id).select('+authHash');

      const resetToken = jwt.sign(
        {
          userId: user.id,
          purpose: 'password_reset',
          stateHash: generateStateHash(dbUser!.authHash),
        },
        deriveTestPurposeKey('password_reset'),
        { algorithm: 'HS256', expiresIn: '1h' },
      );

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post(`${API}/auth/reset-password`)
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .set('User-Agent', 'test-agent')
        .send({
          token: resetToken,
          email: user.email,
          ...resetPayload(),
        });
      expect(res.status).toBe(200);

      const auditEntry = await AuditLog.findOne({
        userId: user.id,
        action: 'password_change',
      }).lean();
      expect(auditEntry).not.toBeNull();
      expect(auditEntry!.metadata).toEqual(expect.objectContaining({ method: 'reset' }));
    });
  });
});

/**
 * F12: a reset commits only over the credential its link proved.
 *
 * The link names the stored credential, and the reset used to check it once, hash
 * the new password for a quarter of a second, and then write by `_id` alone. Two
 * resets with one link therefore both succeeded, and a password change that landed
 * in between was overwritten. The write is now conditioned on the credential that
 * was proven, inside one transaction where the deployment has them.
 *
 * Every race is held open at `bcrypt.hash`, after the proof and before anything is
 * written, and never by a clock.
 */
function defineResetCommitCases(transactional: boolean): void {
  let user: TestUser;

  beforeEach(async () => {
    expect(supportsTransactions(mongoose.connection)).toBe(transactional);
    user = await createTestUser();
    vi.mocked(notifySecurityEventLater).mockClear();
    transport.sent.length = 0;
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await settleTrackedJobs();
  });

  /** What one request stores: its password proof and the wrapper that belongs to it. */
  const credential = (name: string) => ({
    newAuthHash: `${name}-auth-hash`,
    newEncryptedVaultKey: `${name}-wrapper`,
    newVaultKeyIv: `${name}-iv`,
    newVaultKeyTag: `${name}-tag`,
  });

  async function resetLink(): Promise<string> {
    const stored = await User.findById(user.id).select('+authHash').lean();
    return jwt.sign(
      {
        userId: user.id,
        purpose: 'password_reset',
        stateHash: generateStateHash(stored!.authHash),
      },
      deriveTestPurposeKey('password_reset'),
      { algorithm: 'HS256', expiresIn: '1h' },
    );
  }

  async function send(
    method: 'post' | 'put',
    path: string,
    body: Record<string, unknown>,
    accessToken?: string,
  ): Promise<request.Response> {
    const agent = request(app);
    const csrf = await getCsrfBase(agent);
    const req = agent[method](`${API}${path}`)
      .set('x-csrf-token', csrf.token)
      .set('Cookie', csrf.cookie);
    if (accessToken !== undefined) req.set('Authorization', authHeader(accessToken));
    return req.send(body);
  }

  const reset = (token: string, name: string): Promise<request.Response> =>
    send('post', '/auth/reset-password', { token, email: user.email, ...credential(name) });

  /** Holds the request that hashes `plaintext`: its proof is done, nothing is written. */
  function parkHashOf(...plaintexts: string[]): { parked: Promise<void>[]; release: () => void } {
    const realHash = bcrypt.hash.bind(bcrypt) as (data: string, rounds: number) => Promise<string>;
    const arrivals = new Map(plaintexts.map((plaintext) => [plaintext, gate()]));
    const held = gate();
    vi.spyOn(bcrypt, 'hash').mockImplementation((async (data: string, rounds: number) => {
      const arrival = arrivals.get(data);
      if (arrival !== undefined) {
        arrival.open();
        await held.opened;
      }
      return realHash(data, rounds);
    }) as never);
    return { parked: [...arrivals.values()].map((g) => g.opened), release: held.open };
  }

  /** Runs `action` once, in the middle of the write that stores the new credential. */
  function duringCredentialWrite(action: () => Promise<unknown>): { ran: () => number } {
    const realUpdateOne = User.updateOne.bind(User) as (...args: unknown[]) => Promise<unknown>;
    let ran = 0;
    vi.spyOn(User, 'updateOne').mockImplementation((async (
      filter: unknown,
      update: { $set?: Record<string, unknown> },
      ...rest: unknown[]
    ) => {
      if (update.$set?.['authHash'] !== undefined) {
        ran += 1;
        if (ran === 1) await action();
      }
      return realUpdateOne(filter, update, ...rest);
    }) as never);
    return { ran: () => ran };
  }

  /** One raw write outside every session: a second whole request here would wait for this one. */
  const setRaw = (fields: Record<string, unknown>): Promise<unknown> =>
    User.collection.updateOne({ _id: new mongoose.Types.ObjectId(user.id) }, { $set: fields });

  const storedAccount = async () => (await User.findById(user.id).select('+authHash').lean())!;

  async function expectStoredCredential(name: string): Promise<void> {
    const stored = await storedAccount();
    expect(await bcrypt.compare(`${name}-auth-hash`, stored.authHash)).toBe(true);
    // The wrapper belongs to the same request as the password: a mix of the two is a
    // vault key nobody can open.
    expect([stored.encryptedVaultKey, stored.vaultKeyIv, stored.vaultKeyTag]).toEqual([
      `${name}-wrapper`,
      `${name}-iv`,
      `${name}-tag`,
    ]);
  }

  /** How many resets this account has on record: audit rows, and notices asked for. */
  async function recordedResets(): Promise<{ audits: number; notices: number }> {
    await settleTrackedJobs();
    return {
      audits: await AuditLog.countDocuments({ userId: user.id, 'metadata.method': 'reset' }),
      notices: vi
        .mocked(notifySecurityEventLater)
        .mock.calls.filter(([, event]) => event === 'password_reset').length,
    };
  }

  /** Signs in as the owner would after the winning request; the session must outlive the loser. */
  async function signInWith(name: string): Promise<void> {
    const res = await send('post', '/auth/login', {
      email: user.email,
      authHash: `${name}-auth-hash`,
    });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
  }

  const accessRows = async () => ({
    sessions: await RefreshToken.countDocuments({ userId: user.id }),
    proofs: await DeviceProof.countDocuments({ userId: user.id }),
  });

  it('lets a link be used once: the second of two resets that proved it is refused', async () => {
    const token = await resetLink();
    const loser = parkHashOf('loser-auth-hash');
    const held = reset(token, 'loser');
    await untilParked(loser.parked[0]!, held, 'losing reset');

    expect((await reset(token, 'winner')).status).toBe(200);
    await signInWith('winner');
    const before = await storedAccount();
    loser.release();
    const refused = await held;

    expect({ status: refused.status, message: refused.body.message as unknown }).toEqual({
      status: 400,
      message: 'TOKEN_INVALID',
    });
    await expectStoredCredential('winner');
    expect((await storedAccount()).passwordChangedAt).toEqual(before.passwordChangedAt);
    // The owner's new session, and the proof its sign-in earned, are not the loser's to end.
    expect(await accessRows()).toEqual({ sessions: 1, proofs: 1 });
    expect(await recordedResets()).toEqual({ audits: 1, notices: 1 });
    expect(transport.sent.map((mail) => mail.subject)).toEqual([
      'Your H-Vault master password was reset',
    ]);
  });

  it('answers exactly one of two resets that write at the same moment', async () => {
    const token = await resetLink();
    const both = parkHashOf('first-auth-hash', 'second-auth-hash');
    const requests = [reset(token, 'first'), reset(token, 'second')];
    await Promise.all(
      requests.map((response, i) => untilParked(both.parked[i]!, response, `reset ${String(i)}`)),
    );

    both.release();
    const statuses = (await Promise.all(requests)).map((res) => res.status);

    expect([...statuses].sort((a, b) => a - b)).toEqual([200, 400]);
    await expectStoredCredential(statuses[0] === 200 ? 'first' : 'second');
    expect(await recordedResets()).toEqual({ audits: 1, notices: 1 });
  });

  it('is refused when a password change wins while it is held, and touches nothing', async () => {
    const loser = parkHashOf('loser-auth-hash');
    const held = reset(await resetLink(), 'loser');
    await untilParked(loser.parked[0]!, held, 'losing reset');

    const change = await send(
      'put',
      '/user/change-password',
      { currentAuthHash: user.rawPassword, ...credential('changed') },
      user.accessToken,
    );
    expect(change.status, JSON.stringify(change.body)).toBe(200);
    await signInWith('changed');
    loser.release();
    const refused = await held;

    expect({ status: refused.status, message: refused.body.message as unknown }).toEqual({
      status: 400,
      message: 'TOKEN_INVALID',
    });
    await expectStoredCredential('changed');
    expect(await accessRows()).toEqual({ sessions: 1, proofs: 1 });
    expect(await recordedResets()).toEqual({ audits: 0, notices: 0 });
  });

  it('is refused when the credential moves in the middle of its own write', async () => {
    const token = await resetLink();
    const race = duringCredentialWrite(() => setRaw({ authHash: 'moved-by-another-request' }));

    const res = await reset(token, 'late');

    expect({ status: res.status, message: res.body.message as unknown }).toEqual({
      status: 400,
      message: 'TOKEN_INVALID',
    });
    expect(race.ran()).toBeGreaterThan(0);
    const stored = await storedAccount();
    expect(stored.authHash).toBe('moved-by-another-request');
    expect(stored.encryptedVaultKey).toBe('test-encrypted-vault-key');
    expect(await recordedResets()).toEqual({ audits: 0, notices: 0 });
    // A transaction takes the revocation back. Without one it has already happened by
    // the time the write misses: every session ends over a reset that did not happen.
    expect((await accessRows()).sessions).toBe(transactional ? 1 : 0);
  });

  it('gives back, or has already ended, every kind of access when its write misses', async () => {
    await seedTrustedDevice(user.id);
    await seedConfirmedRecipients(user.id, ['third@example.org']);
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
    await DeviceProof.create({ userId: user.id, tokenHash: 'proof', expiresAt });
    await Challenge.create({ userId: user.id, jti: 'jti', expiresAt });
    const token = await resetLink();
    // After the first revocation and before the recipients are suspended: from then on
    // the transaction holds the account row and a write from outside would wait for it.
    const realDeleteMany = RefreshToken.deleteMany.bind(RefreshToken) as (
      ...args: unknown[]
    ) => Promise<unknown>;
    let moved = false;
    vi.spyOn(RefreshToken, 'deleteMany').mockImplementation((async (...args: unknown[]) => {
      const result = await realDeleteMany(...args);
      if (!moved) {
        moved = true;
        await setRaw({ authHash: 'moved-by-another-request' });
      }
      return result;
    }) as never);

    const res = await reset(token, 'late');

    expect(moved).toBe(true);
    expect({ status: res.status, message: res.body.message as unknown }).toEqual({
      status: 400,
      message: 'TOKEN_INVALID',
    });
    const kept = transactional ? 1 : 0;
    const where = { userId: user.id };
    expect({
      sessions: await RefreshToken.countDocuments(where),
      devices: await TrustedDevice.countDocuments(where),
      proofs: await DeviceProof.countDocuments(where),
      challenges: await Challenge.countDocuments(where),
      recipient: (await storedAccount()).settings.backup?.backupRecipients?.[0]?.state,
    }).toEqual({
      sessions: kept,
      devices: kept,
      proofs: kept,
      challenges: kept,
      recipient: transactional ? 'confirmed' : 'suspended',
    });
    // On success only, also for a suspension that has already happened.
    expect(await AuditLog.countDocuments(where)).toBe(0);
  });

  it('is refused, with nothing revoked, when an erasure claims the account while it is held', async () => {
    const loser = parkHashOf('loser-auth-hash');
    const held = reset(await resetLink(), 'loser');
    await untilParked(loser.parked[0]!, held, 'reset');
    const before = await storedAccount();

    await setRaw({ deletionPending: true });
    loser.release();
    const refused = await held;

    expect({ status: refused.status, message: refused.body.message as unknown }).toEqual({
      status: 400,
      message: 'TOKEN_INVALID',
    });
    expect(await storedAccount()).toEqual({ ...before, deletionPending: true });
    expect((await accessRows()).sessions).toBe(1);
    expect(await recordedResets()).toEqual({ audits: 0, notices: 0 });
  });

  it('records nothing for an account whose erasure begins right after the write', async () => {
    const realExists = User.exists.bind(User) as (filter: unknown) => unknown;
    let claimed = false;
    vi.spyOn(User, 'exists').mockImplementation(((filter: Record<string, unknown>) => {
      // Only the check that follows the write names no credential.
      if ('authHash' in filter) return realExists(filter);
      return {
        read: async () => {
          claimed = true;
          await setRaw({ deletionPending: true });
          return (realExists(filter) as { read: (mode: string) => unknown }).read('primary');
        },
      };
    }) as never);

    const res = await reset(await resetLink(), 'late');

    expect(claimed).toBe(true);
    expect({ status: res.status, message: res.body.message as unknown }).toEqual({
      status: 400,
      message: 'TOKEN_INVALID',
    });
    expect(await recordedResets()).toEqual({ audits: 0, notices: 0 });
  });

  it('stores the credential and clears what belonged to the old one in ONE write', async () => {
    const other = await createTestUser();
    await setRaw({
      pendingEncryptedVaultKey: 'the-interrupted-rotations-key',
      pendingVaultKeyIv: 'pending-iv',
      pendingVaultKeyTag: 'pending-tag',
      rotationInProgress: true,
      failedLoginAttempts: 10,
      lockoutUntil: new Date(Date.now() + 30 * 60 * 1000),
      lockoutEpisodeId: 'episode',
      lockoutNotifiedAt: new Date(),
      vaultKeyVersion: 3,
    });
    await seedConfirmedRecipients(user.id, ['third@example.org']);
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
    for (const owner of [user, other]) {
      await seedTrustedDevice(owner.id);
      await DeviceProof.create({ userId: owner.id, tokenHash: `proof-${owner.id}`, expiresAt });
      await Challenge.create({ userId: owner.id, jti: `jti-${owner.id}`, expiresAt });
    }
    const token = await resetLink();
    const writes = duringCredentialWrite(() => Promise.resolve());
    const reads = recordReads();

    expect((await reset(token, 'fresh')).status).toBe(200);

    expect(writes.ran()).toBe(1);
    // A lagging secondary could still show the credential a winner has replaced.
    expectReadFromPrimary(reads, 'User', '+authHash');
    await expectStoredCredential('fresh');
    const stored = (await User.collection.findOne({ _id: new mongoose.Types.ObjectId(user.id) }))!;
    for (const field of [
      'pendingEncryptedVaultKey',
      'pendingVaultKeyIv',
      'pendingVaultKeyTag',
      'lockoutUntil',
      'lockoutEpisodeId',
      'lockoutNotifiedAt',
    ]) {
      expect(stored, `${field} belonged to the old credential`).not.toHaveProperty(field);
    }
    expect(stored).toMatchObject({
      rotationInProgress: false,
      failedLoginAttempts: 0,
      // A reset is not a rotation: the generation stays.
      vaultKeyVersion: 3,
      settings: { backup: { backupRecipients: [{ state: 'suspended' }] } },
    });
    const held = async (id: string) => [
      await RefreshToken.countDocuments({ userId: id }),
      await TrustedDevice.countDocuments({ userId: id }),
      await DeviceProof.countDocuments({ userId: id }),
      await Challenge.countDocuments({ userId: id }),
    ];
    expect(await held(user.id)).toEqual([0, 0, 0, 0]);
    expect(await held(other.id)).toEqual([1, 1, 1, 1]);
    expect(
      (await AuditLog.find({ userId: user.id }).sort({ action: 1 }).lean()).map((row) => ({
        action: row.action,
        metadata: row.metadata as unknown,
      })),
    ).toEqual([
      {
        action: 'backup_recipients_suspended',
        metadata: { count: 1, reason: 'password_reset' },
      },
      { action: 'password_change', metadata: { method: 'reset', trustedDevicesRevoked: 1 } },
    ]);
  });

  it('does not wait for a vault-key rotation: the lock never stands between an owner and a reset', async () => {
    const lock = await acquireJobLock(vaultRotationLockName(user.id), 60_000);
    expect(lock).not.toBeNull();

    const res = await reset(await resetLink(), 'fresh');

    expect(res.status).toBe(200);
    await expectStoredCredential('fresh');
    await releaseJobLock(vaultRotationLockName(user.id), lock!);
  });

  if (transactional) {
    it('takes every revocation back when the transaction fails', async () => {
      await seedTrustedDevice(user.id);
      await seedConfirmedRecipients(user.id, ['third@example.org']);
      const before = await storedAccount();
      const token = await resetLink();
      duringCredentialWrite(() => Promise.reject(new Error('the disk is full')));

      expect((await reset(token, 'fresh')).status).toBe(500);

      expect(await storedAccount()).toEqual(before);
      expect((await accessRows()).sessions).toBe(1);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(1);
      expect(await recordedResets()).toEqual({ audits: 0, notices: 0 });
    });

    it('counts what it revoked once, and dates the change, when the driver runs the transaction again', async () => {
      await seedTrustedDevice(user.id);
      await seedConfirmedRecipients(user.id, ['third@example.org', 'fourth@example.org']);
      const token = await resetLink();
      let failedAt = 0;
      const attempts = duringCredentialWrite(async () => {
        const started = Date.now();
        while (Date.now() <= started + 1) await new Promise((next) => setImmediate(next));
        failedAt = Date.now();
        throw new mongoose.mongo.MongoServerError({
          message: 'a transient failure',
          errorLabels: ['TransientTransactionError'],
        });
      });

      expect((await reset(token, 'fresh')).status).toBe(200);

      expect(attempts.ran()).toBe(2);
      // The attempt that committed says when: a token issued to the old password since the
      // failed one is refused too.
      expect((await storedAccount()).passwordChangedAt.getTime()).toBeGreaterThanOrEqual(failedAt);
      const rows = await AuditLog.find({ userId: user.id }).lean();
      expect(rows.map((row) => row.metadata as unknown)).toEqual(
        expect.arrayContaining([
          { count: 2, reason: 'password_reset' },
          { method: 'reset', trustedDevicesRevoked: 1 },
        ]),
      );
      expect(rows).toHaveLength(2);
    });
  }
}

describe('a reset commits over the credential its link proved (standalone)', () => {
  defineResetCommitCases(false);
});

describe('a reset commits over the credential its link proved (replica set)', () => {
  useReplicaSetConnection({ timeoutMs: 60_000 });
  defineResetCommitCases(true);
});
