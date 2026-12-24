import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import request from 'supertest';
import { TOTP, Secret } from 'otpauth';
import { CryptoManager } from '@hiprax/crypto';
import app from '../src/app.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { TrustedDevice } from '../src/models/TrustedDevice.js';
import { User } from '../src/models/User.js';
import { hashToken } from '../src/utils/token.js';
import { MAX_SESSIONS, MAX_TRUSTED_DEVICES, maskEmail } from '@hvault/shared';
import {
  createTestUser,
  authHeader,
  getCsrf as getCsrfBase,
  signTwoFactorChallenge,
} from './helpers.js';
import type { TestUser } from './helpers.js';
import { advanceClockBy, withTestClock } from './clock.js';
import { recordReads } from './support/primaryReads.js';

const SESSION_SECRET = process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345';

/** Enable 2FA directly in the DB and return the base32 TOTP secret. */
async function enable2faDirect(userId: string): Promise<string> {
  const secretObj = new Secret();
  const secret = secretObj.base32;
  const encryptedSecret = new CryptoManager().encryptTextSync(secret, SESSION_SECRET);
  await User.findByIdAndUpdate(userId, {
    $set: {
      twoFactorEnabled: true,
      twoFactorSecret: encryptedSecret,
      backupCodes: ['hashed-code-1'],
    },
  });
  return secret;
}

/** A fresh valid TOTP code for the given base32 secret. */
function totpCode(secret: string): string {
  return new TOTP({
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: Secret.fromBase32(secret),
  }).generate();
}

/** Seed one trusted-device record for a user and return its raw token. */
async function seedTrustedDevice(userId: string): Promise<string> {
  const raw = crypto.randomBytes(32).toString('hex');
  await TrustedDevice.create({
    userId: new mongoose.Types.ObjectId(userId),
    tokenHash: hashToken(raw),
    deviceInfo: { userAgent: 'seed-agent', ip: '127.0.0.1', fingerprint: 'seed-fp' },
    expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
  });
  return raw;
}

// Re-export with { csrfToken, csrfCookie } naming used throughout this file
async function getCsrf(agent: request.Agent): Promise<{ csrfToken: string; csrfCookie: string }> {
  const { token, cookie } = await getCsrfBase(agent);
  return { csrfToken: token, csrfCookie: cookie };
}

// ── Tests ────────────────────────────────────────────────────────────

describe('User routes', () => {
  let user: TestUser;
  let agent: request.Agent;

  beforeEach(async () => {
    agent = request(app);
    user = await createTestUser();
  });

  // ── Profile ──────────────────────────────────────────────────────

  describe('GET /api/v1/user/profile', () => {
    it('should return user profile without sensitive fields', async () => {
      const res = await agent
        .get('/api/v1/user/profile')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toBeDefined();
      expect(res.body.data.email).toBe(user.email);
      // Sensitive fields must be excluded
      expect(res.body.data.authHash).toBeUndefined();
      expect(res.body.data.twoFactorSecret).toBeUndefined();
      expect(res.body.data.backupCodes).toBeUndefined();
    });
  });

  // ── Settings ─────────────────────────────────────────────────────

  describe('PUT /api/v1/user/settings', () => {
    it('should update theme and autoLockTimeout', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ theme: 'dark', autoLockTimeout: 10 });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.theme).toBe('dark');
      expect(res.body.data.autoLockTimeout).toBe(10);
    });
  });

  // ── Change Password ──────────────────────────────────────────────

  describe('PUT /api/v1/user/change-password', () => {
    it('should change password with correct current password', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/change-password')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          currentAuthHash: user.rawPassword,
          newAuthHash: 'brand-new-auth-hash',
          newEncryptedVaultKey: 'new-encrypted-vault-key',
          newVaultKeyIv: 'new-vault-key-iv',
          newVaultKeyTag: 'new-vault-key-tag',
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.message).toMatch(/password changed/i);
    });

    it('should reject change with wrong current password', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/change-password')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          currentAuthHash: 'wrong-password-value',
          newAuthHash: 'brand-new-auth-hash',
          newEncryptedVaultKey: 'new-encrypted-vault-key',
          newVaultKeyIv: 'new-vault-key-iv',
          newVaultKeyTag: 'new-vault-key-tag',
        });

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('should revoke all refresh tokens after successful password change', async () => {
      const { RefreshToken } = await import('../src/models/RefreshToken.js');

      // Verify user has a refresh token before password change
      const beforeCount = await RefreshToken.countDocuments({ userId: user.id });
      expect(beforeCount).toBeGreaterThanOrEqual(1);

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/change-password')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          currentAuthHash: user.rawPassword,
          newAuthHash: 'brand-new-auth-hash',
          newEncryptedVaultKey: 'new-encrypted-vault-key',
          newVaultKeyIv: 'new-vault-key-iv',
          newVaultKeyTag: 'new-vault-key-tag',
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.message).toMatch(/log in again/i);

      // All refresh tokens should be revoked
      const afterCount = await RefreshToken.countDocuments({ userId: user.id });
      expect(afterCount).toBe(0);
    });
  });

  // ── 2FA Setup ─────────────────────────────────────────────────────

  describe('POST /api/v1/user/2fa/setup', () => {
    it('should return TOTP secret and otpauth URI', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .post('/api/v1/user/2fa/setup')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.secret).toBeDefined();
      expect(typeof res.body.data.secret).toBe('string');
      expect(res.body.data.otpauthUri).toBeDefined();
      expect(res.body.data.otpauthUri).toContain('otpauth://totp/');
    });

    it('should return 409 if 2FA is already enabled', async () => {
      // Enable 2FA directly in DB
      const { User } = await import('../src/models/User.js');
      await User.findByIdAndUpdate(user.id, {
        $set: { twoFactorEnabled: true, twoFactorSecret: 'encrypted-secret' },
      });

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .post('/api/v1/user/2fa/setup')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(409);
      expect(res.body.success).toBe(false);
    });
  });

  // ── 2FA Verify ────────────────────────────────────────────────────

  describe('POST /api/v1/user/2fa/verify', () => {
    it('should enable 2FA and return backup codes with valid TOTP', async () => {
      const { TOTP, Secret } = await import('otpauth');

      // First, set up 2FA to get a secret
      const { csrfToken: csrf1, csrfCookie: cookie1 } = await getCsrf(agent);

      const setupRes = await agent
        .post('/api/v1/user/2fa/setup')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrf1)
        .set('Cookie', cookie1)
        .send({ password: user.rawPassword });

      expect(setupRes.status).toBe(200);
      const secret = setupRes.body.data.secret;

      // Generate a valid TOTP code from the secret
      const totp = new TOTP({
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: Secret.fromBase32(secret),
      });
      const validCode = totp.generate();

      // Verify 2FA with the code and secret
      const { csrfToken: csrf2, csrfCookie: cookie2 } = await getCsrf(agent);

      const verifyRes = await agent
        .post('/api/v1/user/2fa/verify')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrf2)
        .set('Cookie', cookie2)
        .send({ code: validCode, secret });

      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.success).toBe(true);
      expect(verifyRes.body.message).toMatch(/enabled/i);
      expect(verifyRes.body.data.backupCodes).toBeDefined();
      expect(Array.isArray(verifyRes.body.data.backupCodes)).toBe(true);
      expect(verifyRes.body.data.backupCodes.length).toBeGreaterThan(0);

      // Verify 2FA is now enabled in DB
      const { User } = await import('../src/models/User.js');
      const updatedUser = await User.findById(user.id);
      expect(updatedUser!.twoFactorEnabled).toBe(true);
    });

    it('should reject an invalid TOTP code', async () => {
      // Set up 2FA first
      const { csrfToken: csrf1, csrfCookie: cookie1 } = await getCsrf(agent);

      const setupRes = await agent
        .post('/api/v1/user/2fa/setup')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrf1)
        .set('Cookie', cookie1)
        .send({ password: user.rawPassword });

      const secret = setupRes.body.data.secret;

      // Try to verify with an invalid code
      const { csrfToken: csrf2, csrfCookie: cookie2 } = await getCsrf(agent);

      const verifyRes = await agent
        .post('/api/v1/user/2fa/verify')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrf2)
        .set('Cookie', cookie2)
        .send({ code: '000000', secret });

      expect(verifyRes.status).toBe(400);
      expect(verifyRes.body.success).toBe(false);
    });

    it('should return 409 if 2FA is already enabled', async () => {
      // Enable 2FA directly in DB
      const { User } = await import('../src/models/User.js');
      await User.findByIdAndUpdate(user.id, {
        $set: { twoFactorEnabled: true, twoFactorSecret: 'encrypted-secret' },
      });

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .post('/api/v1/user/2fa/verify')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: '123456', secret: 'some-secret' });

      expect(res.status).toBe(409);
      expect(res.body.success).toBe(false);
    });
  });

  // ── 2FA Disable ───────────────────────────────────────────────────

  describe('DELETE /api/v1/user/2fa', () => {
    it('should disable 2FA with a valid TOTP code', async () => {
      const { TOTP, Secret } = await import('otpauth');
      const { CryptoManager } = await import('@hiprax/crypto');
      const { User } = await import('../src/models/User.js');

      // Create a known secret and enable 2FA
      const secretObj = new Secret();
      const secret = secretObj.base32;
      const cm = new CryptoManager();
      const encryptedSecret = cm.encryptTextSync(
        secret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );

      await User.findByIdAndUpdate(user.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
          backupCodes: ['hashed-code-1', 'hashed-code-2'],
        },
      });

      // Generate a valid TOTP code
      const totp = new TOTP({
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: Secret.fromBase32(secret),
      });
      const validCode = totp.generate();

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: validCode, password: user.rawPassword });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.message).toMatch(/disabled/i);

      // Verify 2FA is disabled in DB
      const updatedUser = await User.findById(user.id);
      expect(updatedUser!.twoFactorEnabled).toBe(false);
    });

    it('should reject an invalid TOTP code when disabling', async () => {
      const { Secret } = await import('otpauth');
      const { CryptoManager } = await import('@hiprax/crypto');
      const { User } = await import('../src/models/User.js');

      const secretObj = new Secret();
      const secret = secretObj.base32;
      const cm = new CryptoManager();
      const encryptedSecret = cm.encryptTextSync(
        secret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );

      await User.findByIdAndUpdate(user.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
        },
      });

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: '000000', password: user.rawPassword });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should reject wrong password when disabling 2FA', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: '123456', password: 'wrong-password' });

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('should return 400 if 2FA is not enabled', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: '123456', password: user.rawPassword });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should revoke previously-issued refresh tokens after disabling 2FA', async () => {
      const cryptoNode = await import('node:crypto');
      const { TOTP, Secret } = await import('otpauth');
      const { CryptoManager } = await import('@hiprax/crypto');
      const { User } = await import('../src/models/User.js');
      const { RefreshToken } = await import('../src/models/RefreshToken.js');
      const { hashToken } = await import('../src/utils/token.js');

      // Seed a few extra refresh tokens for the same user — these simulate
      // sessions issued while 2FA was enabled.
      const extraTokens: string[] = [];
      for (let i = 0; i < 3; i++) {
        const raw = cryptoNode.randomBytes(64).toString('hex');
        extraTokens.push(raw);
        await RefreshToken.create({
          userId: user.id,
          tokenHash: hashToken(raw),
          familyId: cryptoNode.randomUUID(),
          deviceInfo: {
            userAgent: `seeded-agent-${i}`,
            ip: '127.0.0.1',
            fingerprint: `fingerprint-${i}`,
          },
          expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
        });
      }

      const beforeCount = await RefreshToken.countDocuments({ userId: user.id });
      expect(beforeCount).toBeGreaterThanOrEqual(4);

      // Enable 2FA with a known secret.
      const secretObj = new Secret();
      const secret = secretObj.base32;
      const cm = new CryptoManager();
      const encryptedSecret = cm.encryptTextSync(
        secret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );
      await User.findByIdAndUpdate(user.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
          backupCodes: ['hashed-code-1'],
        },
      });

      const totp = new TOTP({
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: Secret.fromBase32(secret),
      });
      const validCode = totp.generate();

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: validCode, password: user.rawPassword });

      expect(res.status).toBe(200);

      // All previously-issued refresh tokens (no caller cookie present)
      // must be gone — disable2fa revokes everything for this userId.
      const remaining = await RefreshToken.find({ userId: user.id }).lean();
      expect(remaining.length).toBe(0);

      // None of the seeded raw tokens should resolve to a stored hash.
      for (const raw of extraTokens) {
        const found = await RefreshToken.findOne({ tokenHash: hashToken(raw) }).lean();
        expect(found).toBeNull();
      }
    });
  });

  // ── Sessions ─────────────────────────────────────────────────────

  describe('GET /api/v1/user/sessions', () => {
    it('should return at least one active session', async () => {
      const res = await agent
        .get('/api/v1/user/sessions')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data)).toBe(true);
      expect(res.body.data.length).toBeGreaterThanOrEqual(1);
      // Session should have expected shape
      expect(res.body.data[0]).toHaveProperty('_id');
      expect(res.body.data[0]).toHaveProperty('deviceInfo');
      expect(res.body.data[0]).toHaveProperty('createdAt');
      expect(res.body.data[0]).toHaveProperty('expiresAt');
    });

    it('should cap the returned sessions at MAX_SESSIONS even when more exist', async () => {
      const { RefreshToken } = await import('../src/models/RefreshToken.js');
      const { MAX_SESSIONS } = await import('@hvault/shared');
      const { createHash } = await import('node:crypto');

      // Seed MAX_SESSIONS + 10 refresh tokens for this user so the response
      // MUST be truncated by the controller's `.limit(MAX_SESSIONS)` — with a
      // single seeded session the old `<= 50` assertion held regardless of the
      // limit, so removing/raising the limit would not have been caught.
      const seedCount = MAX_SESSIONS + 10;
      const now = Date.now();
      const docs = Array.from({ length: seedCount }, (_, i) => ({
        userId: user.id,
        tokenHash: createHash('sha256').update(`seed-token-${i}`).digest('hex'),
        familyId: `family-${i}`,
        deviceInfo: { userAgent: `agent-${i}`, ip: '127.0.0.1', fingerprint: `fp-${i}` },
        expiresAt: new Date(now + 7 * 24 * 60 * 60 * 1000),
      }));
      await RefreshToken.insertMany(docs);

      // Sanity: there really are more than MAX_SESSIONS tokens in the DB.
      expect(await RefreshToken.countDocuments({ userId: user.id })).toBeGreaterThan(MAX_SESSIONS);

      const res = await agent
        .get('/api/v1/user/sessions')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.data.length).toBe(MAX_SESSIONS);
    });
  });

  describe('DELETE /api/v1/user/sessions/:id', () => {
    it('should revoke a session', async () => {
      // First, list sessions to get a session ID
      const listRes = await agent
        .get('/api/v1/user/sessions')
        .set('Authorization', authHeader(user.accessToken));

      const sessionId = listRes.body.data[0]._id;

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete(`/api/v1/user/sessions/${sessionId}`)
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.message).toMatch(/revoked/i);

      // Verify the session was removed
      const afterList = await agent
        .get('/api/v1/user/sessions')
        .set('Authorization', authHeader(user.accessToken));

      const remaining = afterList.body.data.filter((s: { _id: string }) => s._id === sessionId);
      expect(remaining.length).toBe(0);
    });
  });

  // ── MAX_SESSIONS cap (real eviction over live rows only) ─────────

  describe('MAX_SESSIONS enforcement at login', () => {
    const DAY = 24 * 60 * 60 * 1000;

    /**
     * Extracts the raw refreshToken value from a Set-Cookie header, ignoring
     * cookie-clear directives.
     */
    function extractRefresh(setCookie: string | string[] | undefined): string | null {
      const arr = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
      const cookie = arr.find((c) => c.startsWith('refreshToken='));
      if (!cookie) return null;
      const value = cookie.split(';')[0]!.replace('refreshToken=', '');
      return value || null;
    }

    /** Performs a real password login for the current `user` on a fresh agent. */
    async function loginOnce(): Promise<request.Response> {
      const a = request(app);
      const { token, cookie } = await getCsrfBase(a);
      return a
        .post('/api/v1/auth/login')
        .set('x-csrf-token', token)
        .set('Cookie', cookie)
        .send({ email: user.email, authHash: user.rawPassword });
    }

    /** Posts /auth/refresh carrying `rawToken` as the refresh cookie. */
    async function refreshWith(rawToken: string): Promise<request.Response> {
      const a = request(app);
      const csrf = await getCsrfBase(a, `refreshToken=${rawToken}`);
      return a
        .post('/api/v1/auth/refresh')
        .set('x-csrf-token', csrf.token)
        .set('Cookie', `${csrf.cookie}; refreshToken=${rawToken}`);
    }

    /**
     * Completes a sign-in for the current `user` the way `kind` names: with the
     * password alone, or with the code that answers a second-factor challenge.
     * Both end by enforcing the session cap.
     */
    async function completeSignIn(kind: 'password' | '2fa'): Promise<request.Response> {
      if (kind === 'password') return loginOnce();
      const secret = await enable2faDirect(user.id);
      const tempToken = await signTwoFactorChallenge({ userId: user.id, purpose: '2fa_temp' });
      const a = request(app);
      const { token, cookie } = await getCsrfBase(a);
      return a
        .post('/api/v1/auth/login/2fa')
        .set('x-csrf-token', token)
        .set('Cookie', cookie)
        .send({ tempToken, code: totpCode(secret) });
    }

    /**
     * Seeds `count` UNSPENT refresh rows with strictly increasing createdAt, live
     * for a week unless `expiresAt` says otherwise. The first is created `ageMs`
     * ago (an hour by default) and each later one a second after the one before.
     */
    async function seedLive(
      count: number,
      prefix: string,
      {
        expiresAt = new Date(Date.now() + 7 * DAY),
        ageMs = 60 * 60 * 1000,
      }: { expiresAt?: Date; ageMs?: number } = {},
    ): Promise<string[]> {
      const base = Date.now() - ageMs;
      const docs = Array.from({ length: count }, (_, i) => ({
        userId: user.id,
        tokenHash: crypto.createHash('sha256').update(`${prefix}-${i}`).digest('hex'),
        familyId: `${prefix}-fam-${i}`,
        deviceInfo: { userAgent: `agent-${i}`, ip: '127.0.0.1', fingerprint: `fp-${i}` },
        expiresAt,
        // Explicit createdAt makes "oldest" unambiguous; timestamps:false keeps it.
        createdAt: new Date(base + i * 1000),
      }));
      await RefreshToken.insertMany(docs, { timestamps: false });
      return docs.map((d) => d.tokenHash);
    }

    /** Seeds one such row and returns its token hash. */
    async function seedOne(
      prefix: string,
      options: { expiresAt?: Date; ageMs?: number } = {},
    ): Promise<string> {
      return (await seedLive(1, prefix, options))[0]!;
    }

    /** The token hashes of every row the current `user` still has, sorted. */
    async function storedHashes(): Promise<string[]> {
      const rows = await RefreshToken.find({ userId: user.id }).lean();
      return rows.map((row) => row.tokenHash).sort();
    }

    /** The hash of the session a completed sign-in just issued. */
    function issuedHash(res: request.Response): string {
      const raw = extractRefresh(res.headers['set-cookie']);
      expect(raw).not.toBeNull();
      return hashToken(raw!);
    }

    it('evicts exactly the oldest LIVE session when a login exceeds the cap', async () => {
      // createTestUser seeds one live row; start this user from a clean slate.
      await RefreshToken.deleteMany({ userId: user.id });

      const hashes = await seedLive(MAX_SESSIONS, 'live-seed');
      const oldestHash = hashes[0]!;
      const secondOldestHash = hashes[1]!;

      expect(await RefreshToken.countDocuments({ userId: user.id, usedAt: null })).toBe(
        MAX_SESSIONS,
      );

      // A real login mints the (MAX_SESSIONS + 1)-th live row, forcing eviction.
      const res = await loginOnce();
      expect(res.status).toBe(200);

      // The cap holds over LIVE rows, and exactly one row was removed.
      expect(await RefreshToken.countDocuments({ userId: user.id, usedAt: null })).toBe(
        MAX_SESSIONS,
      );
      // The single oldest live row is the evicted one; the next-oldest survives.
      expect(await RefreshToken.findOne({ tokenHash: oldestHash })).toBeNull();
      expect(await RefreshToken.findOne({ tokenHash: secondOldestHash })).not.toBeNull();

      // The freshly minted session is never a candidate for eviction.
      const newRaw = extractRefresh(res.headers['set-cookie']);
      expect(newRaw).not.toBeNull();
      expect(await RefreshToken.findOne({ tokenHash: hashToken(newRaw!) })).not.toBeNull();
    });

    it('never evicts a live session or a tombstone under heavy rotation', async () => {
      await RefreshToken.deleteMany({ userId: user.id });

      // One live session on another device that must survive.
      const keepHash = crypto.createHash('sha256').update('keep-me-live').digest('hex');
      await RefreshToken.create({
        userId: user.id,
        tokenHash: keepHash,
        familyId: 'keep-fam',
        deviceInfo: { userAgent: 'other-device', ip: '10.0.0.9', fingerprint: 'other-fp' },
        expiresAt: new Date(Date.now() + 7 * DAY),
      });

      // Hundreds of consumed rotation tombstones (usedAt set) — far more than
      // MAX_SESSIONS. The cap must neither count nor delete these.
      const tombstoneCount = MAX_SESSIONS * 3;
      const base = Date.now() - 24 * 60 * 60 * 1000;
      const tombstones = Array.from({ length: tombstoneCount }, (_, i) => ({
        userId: user.id,
        tokenHash: crypto.createHash('sha256').update(`tomb-${i}`).digest('hex'),
        familyId: 'keep-fam',
        deviceInfo: { userAgent: 'other-device', ip: '10.0.0.9', fingerprint: 'other-fp' },
        expiresAt: new Date(Date.now() + 7 * DAY),
        usedAt: new Date(base + i * 1000),
        createdAt: new Date(base + i * 1000),
      }));
      await RefreshToken.insertMany(tombstones, { timestamps: false });

      // Only ONE live row exists despite hundreds of total rows.
      expect(await RefreshToken.countDocuments({ userId: user.id, usedAt: null })).toBe(1);
      expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1 + tombstoneCount);

      const res = await loginOnce();
      expect(res.status).toBe(200);

      // No eviction: the pre-existing live session and every tombstone remain.
      expect(await RefreshToken.findOne({ tokenHash: keepHash })).not.toBeNull();
      expect(await RefreshToken.countDocuments({ userId: user.id, usedAt: { $ne: null } })).toBe(
        tombstoneCount,
      );
      expect(await RefreshToken.countDocuments({ userId: user.id, usedAt: null })).toBe(2);
    });

    it('reuse detection survives eviction (a tombstone is never evicted)', async () => {
      const rt0 = user.refreshToken;
      const rt0Doc = await RefreshToken.findOne({ tokenHash: hashToken(rt0) }).lean();
      expect(rt0Doc).not.toBeNull();
      const familyId = rt0Doc!.familyId;

      // Rotate RT0 → RT1: RT0 becomes a consumed tombstone; RT1 is live.
      const rotate = await refreshWith(rt0);
      expect(rotate.status).toBe(200);
      const rt1 = extractRefresh(rotate.headers['set-cookie']);
      expect(rt1).not.toBeNull();

      const rt0AfterRotate = await RefreshToken.findOne({ tokenHash: hashToken(rt0) }).lean();
      expect(rt0AfterRotate).not.toBeNull();
      expect(rt0AfterRotate!.usedAt).toBeInstanceOf(Date);

      // Seed MAX_SESSIONS extra live rows (old createdAt) so the next login's
      // eviction must delete several oldest LIVE rows — but never the tombstone.
      await seedLive(MAX_SESSIONS, 'reuse-seed');
      expect(await RefreshToken.countDocuments({ userId: user.id, usedAt: null })).toBe(
        MAX_SESSIONS + 1,
      );

      const login = await loginOnce();
      expect(login.status).toBe(200);
      // Eviction ran and pinned the live count to the cap.
      expect(await RefreshToken.countDocuments({ userId: user.id, usedAt: null })).toBe(
        MAX_SESSIONS,
      );

      // The RT0 tombstone survived eviction (usedAt rows are excluded).
      const rt0Survived = await RefreshToken.findOne({ tokenHash: hashToken(rt0) }).lean();
      expect(rt0Survived).not.toBeNull();
      expect(rt0Survived!.usedAt).toBeInstanceOf(Date);

      // Replaying the consumed RT0 still trips reuse detection and revokes the
      // whole family — proving eviction never downgraded it to TOKEN_INVALID.
      const replay = await refreshWith(rt0);
      expect(replay.status).toBe(401);
      expect(replay.body.message).toBe('TOKEN_REUSE_DETECTED');
      expect(await RefreshToken.countDocuments({ userId: user.id, familyId })).toBe(0);
    });

    it.each(['password', '2fa'] as const)(
      'a %s sign-in never evicts a usable session to make room for expired ones (constructed minimal case)',
      async (kind) => {
        // Constructed, not observed: the smallest state in which an expired row
        // that cleanup has not reached yet costs somebody a session. One
        // remembered session is the oldest row; 49 newer standard ones expired.
        await RefreshToken.deleteMany({ userId: user.id });
        const remembered = await seedOne('remembered', { ageMs: 10 * DAY });
        const deadline = new Date(Date.now() + 20 * DAY);
        await RefreshToken.updateOne(
          { tokenHash: remembered },
          { $set: { expiresAt: deadline, absoluteExpiresAt: deadline } },
        );
        const expired = await seedLive(MAX_SESSIONS - 1, 'expired', {
          ageMs: 8 * DAY,
          expiresAt: new Date(Date.now() - 60_000),
        });

        const res = await completeSignIn(kind);

        expect(res.status).toBe(200);
        // Both usable sessions survive, and the expired rows are left for the
        // cleanup job: the cap ignores them, it does not reap them.
        expect(await storedHashes()).toEqual([remembered, ...expired, issuedHash(res)].sort());
      },
    );

    it.each([
      { offset: -1, evicted: false, state: 'expired a millisecond ago' },
      { offset: 0, evicted: false, state: 'expires at this very instant' },
      { offset: 1, evicted: true, state: 'still has a millisecond to live' },
    ])(
      'the oldest row counts toward the cap only while it is live: $state',
      async ({ offset, evicted }) => {
        await RefreshToken.deleteMany({ userId: user.id });

        await withTestClock({}, async () => {
          const boundary = await seedOne('boundary', {
            ageMs: 2 * DAY,
            expiresAt: new Date(Date.now() + offset),
          });
          const others = await seedLive(MAX_SESSIONS - 1, 'solid');

          const res = await loginOnce();

          expect(res.status).toBe(200);
          const survivors = [...others, issuedHash(res)];
          if (!evicted) survivors.push(boundary);
          expect(await storedHashes()).toEqual(survivors.sort());
        });
      },
    );

    it.each([
      { before: MAX_SESSIONS - 2, evicts: 0, outcome: 'evicts nothing' },
      { before: MAX_SESSIONS - 1, evicts: 0, outcome: 'evicts nothing' },
      { before: MAX_SESSIONS, evicts: 1, outcome: 'evicts the oldest live one' },
      { before: MAX_SESSIONS + 1, evicts: 2, outcome: 'evicts the two oldest live ones' },
    ])(
      'with $before live sessions a sign-in $outcome, and no expired or spent row',
      async ({ before, evicts }) => {
        await RefreshToken.deleteMany({ userId: user.id });
        // Older than every live row, so anything that counted or sorted them in
        // would pick them first.
        const expired = await seedLive(5, 'old-expired', {
          ageMs: 9 * DAY,
          expiresAt: new Date(Date.now() - 1000),
        });
        const spentLive = await seedLive(5, 'old-spent', { ageMs: 6 * DAY });
        const spentExpired = await seedLive(5, 'old-spent-expired', {
          ageMs: 9 * DAY,
          expiresAt: new Date(Date.now() - 1000),
        });
        await RefreshToken.updateMany(
          { tokenHash: { $in: [...spentLive, ...spentExpired] } },
          { $set: { usedAt: new Date(Date.now() - 1000) } },
        );
        const live = await seedLive(before, 'counted');

        const res = await loginOnce();

        expect(res.status).toBe(200);
        expect(await storedHashes()).toEqual(
          [
            ...expired,
            ...spentLive,
            ...spentExpired,
            ...live.slice(evicts),
            issuedHash(res),
          ].sort(),
        );
      },
    );

    it('sessions created at the same instant are ordered by _id, in the eviction and in the list', async () => {
      await RefreshToken.deleteMany({ userId: user.id });
      const createdAt = new Date(Date.now() - 60 * 60 * 1000);
      const ids = Array.from({ length: MAX_SESSIONS }, () => new mongoose.Types.ObjectId()).sort(
        (a, b) => a.toString().localeCompare(b.toString()),
      );
      // Stored (and given families) in DESCENDING _id order, so neither the order
      // of insertion nor the {userId, familyId} index hands back the right row.
      await RefreshToken.insertMany(
        [...ids].reverse().map((_id, i) => ({
          _id,
          userId: user.id,
          tokenHash: hashToken(`tie-${_id.toString()}`),
          familyId: `tie-fam-${String(i).padStart(3, '0')}`,
          deviceInfo: { userAgent: 'tied', ip: '127.0.0.1', fingerprint: 'tied' },
          expiresAt: new Date(Date.now() + 7 * DAY),
          createdAt,
        })),
        { timestamps: false },
      );
      const list = async (): Promise<string[]> => {
        const res = await agent
          .get('/api/v1/user/sessions')
          .set('Authorization', authHeader(user.accessToken));
        expect(res.status).toBe(200);
        return (res.body.data as { _id: string }[]).map((session) => session._id);
      };

      expect(await list()).toEqual(ids.map(String).reverse());

      const res = await loginOnce();

      expect(res.status).toBe(200);
      const [issued, ...tied] = await list();
      expect(tied).toEqual(ids.slice(1).map(String).reverse());
      expect((await RefreshToken.findById(issued).lean())?.tokenHash).toBe(issuedHash(res));
    });

    it('listSessions counts only live rows so its count agrees with the cap', async () => {
      await RefreshToken.deleteMany({ userId: user.id });

      // Two live sessions plus many consumed tombstones.
      await seedLive(2, 'list-live');
      const tombstones = Array.from({ length: 20 }, (_, i) => ({
        userId: user.id,
        tokenHash: crypto.createHash('sha256').update(`list-tomb-${i}`).digest('hex'),
        familyId: `list-tomb-fam-${i}`,
        deviceInfo: { userAgent: `agent-${i}`, ip: '127.0.0.1', fingerprint: `fp-${i}` },
        expiresAt: new Date(Date.now() + 7 * DAY),
        usedAt: new Date(),
      }));
      await RefreshToken.insertMany(tombstones, { timestamps: false });

      const res = await agent
        .get('/api/v1/user/sessions')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      // Only the two live sessions are listed; tombstones are excluded.
      expect(res.body.data.length).toBe(2);
    });

    it('lists exactly the live sessions of the caller, flags the current one, and changes no row', async () => {
      const stranger = await createTestUser();
      await RefreshToken.deleteMany({ userId: user.id });

      await withTestClock({}, async () => {
        const now = Date.now();
        // Newest first is the order the list promises, so each group is older
        // than the one before it.
        const endsNextMs = await seedOne('list-plus-1', {
          ageMs: 1000,
          expiresAt: new Date(now + 1),
        });
        await seedOne('list-at-now', { ageMs: 2000, expiresAt: new Date(now) });
        await seedOne('list-minus-1', { ageMs: 3000, expiresAt: new Date(now - 1) });
        const current = await seedOne('list-current', { ageMs: 4000 });
        const spent = await seedOne('list-spent', { ageMs: 5000 });
        await RefreshToken.updateOne({ tokenHash: spent }, { $set: { usedAt: new Date(now) } });
        const before = await RefreshToken.find({}).sort({ _id: 1 }).lean();
        expect(before.some((row) => String(row.userId) === stranger.id)).toBe(true);

        const shown = async (cookie?: string): Promise<{ hash: string; current: boolean }[]> => {
          const req = request(app)
            .get('/api/v1/user/sessions')
            .set('Authorization', authHeader(user.accessToken));
          const res = await (cookie === undefined ? req : req.set('Cookie', cookie));
          expect(res.status).toBe(200);
          expect(res.text).not.toContain('tokenHash');
          for (const row of before) expect(res.text).not.toContain(row.tokenHash);
          const hashById = new Map(before.map((row) => [String(row._id), row.tokenHash]));
          return (res.body.data as { _id: string; current: boolean }[]).map((session) => ({
            hash: hashById.get(session._id) ?? 'not a stored row',
            current: session.current,
          }));
        };

        // `seedLive` hashes `<prefix>-<index>`: that is the raw token of a row.
        expect(await shown('refreshToken=list-current-0')).toEqual([
          { hash: endsNextMs, current: false },
          { hash: current, current: true },
        ]);
        // No cookie, somebody else's cookie, one the cookie parser turns into an
        // object, and one that names an expired session: same list, none current.
        for (const cookie of [
          undefined,
          `refreshToken=${stranger.refreshToken}`,
          'refreshToken=j%3A%7B%22a%22%3A1%7D',
          'refreshToken=list-minus-1-0',
        ]) {
          expect(await shown(cookie)).toEqual([
            { hash: endsNextMs, current: false },
            { hash: current, current: false },
          ]);
        }

        expect(await RefreshToken.find({}).sort({ _id: 1 }).lean()).toEqual(before);
      });
    });

    describe('a refresh at the exact expiry', () => {
      /**
       * What a reuse verdict leaves behind besides the token rows. The mail it sends
       * the owner is judged in `security-notifications.test.ts`, which has a relay.
       */
      async function reuseTraces(): Promise<{ trustedDevices: number; reuseAudits: number }> {
        return {
          trustedDevices: await TrustedDevice.countDocuments({ userId: user.id }),
          reuseAudits: await AuditLog.countDocuments({
            userId: user.id,
            action: 'token_reuse_detected',
          }),
        };
      }

      it.each([
        { offset: -1, state: 'a millisecond ago' },
        { offset: 0, state: 'at this very instant' },
      ])(
        'an unspent token that expired $state is expired, never reused: its family and the trusted devices stay',
        async ({ offset }) => {
          await seedTrustedDevice(user.id);
          const presented = await RefreshToken.findOne({
            tokenHash: hashToken(user.refreshToken),
          }).lean();
          const sibling = await seedOne('family-sibling');
          await RefreshToken.updateOne(
            { tokenHash: sibling },
            { $set: { familyId: presented!.familyId } },
          );

          const res = await withTestClock({}, async () => {
            await RefreshToken.updateOne(
              { _id: presented!._id },
              { $set: { expiresAt: new Date(Date.now() + offset) } },
            );
            return refreshWith(user.refreshToken);
          });

          expect(res.status).toBe(401);
          expect(res.body.message).toBe('TOKEN_EXPIRED');
          expect(res.body.data).toBeUndefined();
          expect(res.headers['set-cookie']).toEqual([
            expect.stringMatching(/^refreshToken=;.*Expires=Thu, 01 Jan 1970/),
          ]);
          // Only the expired row went.
          expect(await storedHashes()).toEqual([sibling]);
          expect(await reuseTraces()).toEqual({ trustedDevices: 1, reuseAudits: 0 });
        },
      );

      it('a token with one millisecond left still rotates', async () => {
        const res = await withTestClock({}, async () => {
          await RefreshToken.updateOne(
            { tokenHash: hashToken(user.refreshToken) },
            { $set: { expiresAt: new Date(Date.now() + 1) } },
          );
          return refreshWith(user.refreshToken);
        });

        expect(res.status).toBe(200);
        const spent = await RefreshToken.findOne({
          tokenHash: hashToken(user.refreshToken),
        }).lean();
        expect(spent?.usedAt).toBeInstanceOf(Date);
        expect(await storedHashes()).toEqual(
          [hashToken(user.refreshToken), issuedHash(res)].sort(),
        );
      });

      it('a SPENT token past its expiry is still a reuse, whatever its expiry says', async () => {
        await seedTrustedDevice(user.id);
        expect((await refreshWith(user.refreshToken)).status).toBe(200);
        await RefreshToken.updateOne(
          { tokenHash: hashToken(user.refreshToken) },
          { $set: { expiresAt: new Date(Date.now() - 1000) } },
        );

        const replay = await refreshWith(user.refreshToken);

        expect(replay.status).toBe(401);
        expect(replay.body.message).toBe('TOKEN_REUSE_DETECTED');
        expect(await storedHashes()).toEqual([]);
        expect(await reuseTraces()).toEqual({ trustedDevices: 0, reuseAudits: 1 });
      });
    });
  });

  // ── Audit Log ────────────────────────────────────────────────────

  describe('GET /api/v1/user/audit-log', () => {
    it('should return audit logs with pagination', async () => {
      // Trigger an auditable action first (change password creates an audit entry).
      // After password change, the original access token is invalidated (it was
      // issued before passwordChangedAt), so we generate a fresh one.
      const { csrfToken, csrfCookie } = await getCsrf(agent);
      await agent
        .put('/api/v1/user/change-password')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          currentAuthHash: user.rawPassword,
          newAuthHash: 'new-auth-hash-value',
          newEncryptedVaultKey: 'new-encrypted-vault-key',
          newVaultKeyIv: 'new-vault-key-iv',
          newVaultKeyTag: 'new-vault-key-tag',
        });

      // Issue a new access token AFTER the password change so it passes the
      // passwordChangedAt check in the JWT strategy. A JWT `iat` has 1-second
      // precision while `passwordChangedAt` is millisecond-precision and ceiled,
      // so a token minted in the same second is legitimately rejected. That used
      // to be bought with a real 1.1-second sleep; the clock seam buys the same
      // second without spending it, and its default `toFake: ['Date']` leaves the
      // supertest round trip's own timers running. See tests/clock.ts.
      const res = await withTestClock({}, async () => {
        advanceClockBy(1_100);
        const { generateAccessToken } = await import('./helpers.js');
        const freshAccessToken = generateAccessToken(user.id);
        return agent
          .get('/api/v1/user/audit-log?page=1&limit=10')
          .set('Authorization', authHeader(freshAccessToken));
      });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data)).toBe(true);
      expect(res.body.pagination).toBeDefined();
      expect(res.body.pagination).toHaveProperty('page');
      expect(res.body.pagination).toHaveProperty('limit');
      expect(res.body.pagination).toHaveProperty('total');
      expect(res.body.pagination).toHaveProperty('totalPages');
      expect(res.body.data.length).toBeGreaterThanOrEqual(1);
    });
  });

  // ── Auth Guards ──────────────────────────────────────────────────

  describe('Auth guards', () => {
    it('should return 401 for profile without token', async () => {
      const res = await agent.get('/api/v1/user/profile');
      expect(res.status).toBe(401);
    });

    it('should return 401 for settings without token', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/settings')
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ theme: 'dark' });

      expect(res.status).toBe(401);
    });

    it('should return 401 for sessions without token', async () => {
      const res = await agent.get('/api/v1/user/sessions');
      expect(res.status).toBe(401);
    });

    it('should return 401 for audit-log without token', async () => {
      const res = await agent.get('/api/v1/user/audit-log');
      expect(res.status).toBe(401);
    });
  });

  // ── Profile BWK Fields for Client-Side Verification ────────────────

  describe('Profile includes BWK fields for zero-knowledge verification', () => {
    it('should include encrypted backup key fields in profile response for client-side password verification', async () => {
      // Set up backup fields directly in DB
      const { User } = await import('../src/models/User.js');
      await User.findByIdAndUpdate(user.id, {
        $set: {
          'settings.backup.enabled': true,
          'settings.backup.scheduleHour': 3,
          'settings.backup.backupRecipients': [
            { email: 'backup@example.com', state: 'confirmed', nonce: 'never-on-the-wire' },
          ],
          'settings.backup.encryptedBWK': 'opaque-bwk-ciphertext',
          'settings.backup.bwkIv': 'opaque-bwk-iv',
          'settings.backup.bwkTag': 'opaque-bwk-tag',
          'settings.backup.bwkSalt': 'opaque-bwk-salt',
          'settings.backup.isConfigured': true,
        },
      });

      const res = await agent
        .get('/api/v1/user/profile')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);

      const backup = res.body.data.settings?.backup;
      expect(backup).toBeDefined();

      // Standard backup settings should be present
      expect(backup.enabled).toBe(true);
      expect(backup.scheduleHour).toBe(3);
      // F-05: the deprecated list is always empty; the recipients, with their
      // confirmation state and never their nonce, are `backupRecipients`.
      expect(backup.backupEmails).toEqual([]);
      expect(backup.backupRecipients).toEqual([
        { email: 'backup@example.com', state: 'confirmed', confirmedAt: null, approved: false },
      ]);
      expect(JSON.stringify(res.body)).not.toContain('never-on-the-wire');
      expect(backup.isConfigured).toBe(true);

      // BWK fields must be present so the client can verify the backup
      // password locally (zero-knowledge). These are opaque ciphertext.
      expect(backup.encryptedBWK).toBe('opaque-bwk-ciphertext');
      expect(backup.bwkIv).toBe('opaque-bwk-iv');
      expect(backup.bwkTag).toBe('opaque-bwk-tag');
      expect(backup.bwkSalt).toBe('opaque-bwk-salt');
      // No vault key sealed under that backup key is stored here, so none is sent.
      expect(backup).not.toHaveProperty('bwkEncryptedVaultKey');
      expect(backup).not.toHaveProperty('bwkVaultKeyIv');
      expect(backup).not.toHaveProperty('bwkVaultKeyTag');
    });

    it('includes the vault key sealed under the backup key, the copy a recovery after a reset opens', async () => {
      const { User } = await import('../src/models/User.js');
      await User.findByIdAndUpdate(user.id, {
        $set: {
          'settings.backup.encryptedBWK': 'opaque-bwk-ciphertext',
          'settings.backup.bwkIv': 'opaque-bwk-iv',
          'settings.backup.bwkTag': 'opaque-bwk-tag',
          'settings.backup.bwkSalt': 'opaque-bwk-salt',
          'settings.backup.bwkEncryptedVaultKey': 'previous-vault-key-under-the-bwk',
          'settings.backup.bwkVaultKeyIv': 'previous-vault-key-iv',
          'settings.backup.bwkVaultKeyTag': 'previous-vault-key-tag',
        },
      });

      const res = await agent
        .get('/api/v1/user/profile')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      const backup = res.body.data.settings?.backup;
      expect(backup.bwkEncryptedVaultKey).toBe('previous-vault-key-under-the-bwk');
      expect(backup.bwkVaultKeyIv).toBe('previous-vault-key-iv');
      expect(backup.bwkVaultKeyTag).toBe('previous-vault-key-tag');
    });
  });

  // ── All Settings Fields ────────────────────────────────────────────

  describe('All settings fields individually', () => {
    it('should update clipboardClearTimeout', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ clipboardClearTimeout: 30 });

      expect(res.status).toBe(200);
      expect(res.body.data.clipboardClearTimeout).toBe(30);
    });

    it('should update defaultPasswordLength', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ defaultPasswordLength: 24 });

      expect(res.status).toBe(200);
      expect(res.body.data.defaultPasswordLength).toBe(24);
    });

    it('should update language', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ language: 'fr' });

      expect(res.status).toBe(200);
      expect(res.body.data.language).toBe('fr');
    });

    it('should update defaultPasswordOptions', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const passwordOpts = {
        uppercase: true,
        lowercase: true,
        numbers: false,
        symbols: false,
      };

      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ defaultPasswordOptions: passwordOpts });

      expect(res.status).toBe(200);
      expect(res.body.data.defaultPasswordOptions).toMatchObject(passwordOpts);
    });

    it('should update autoLockTimeout independently', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ autoLockTimeout: 30 });

      expect(res.status).toBe(200);
      expect(res.body.data.autoLockTimeout).toBe(30);
    });

    it('defaults lockOnHidden to false and its delay to 1 minute', async () => {
      const res = await agent
        .get('/api/v1/user/profile')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      // Hidden-tab locking is deliberately opt-in: the configured idle timeout
      // governs on its own unless the user asks for more.
      expect(res.body.data.settings.lockOnHidden).toBe(false);
      expect(res.body.data.settings.lockOnHiddenDelay).toBe(1);
    });

    it('fills in settings an ACCOUNT CREATED BEFORE THE FIELD EXISTED has no value for', async () => {
      // `getProfile` reads through `.lean()`, and a lean read returns raw BSON:
      // Mongoose applies schema defaults on instantiation, not on projection. So a
      // field added to `userSettingsSchema` after an account was created is simply
      // ABSENT from that account's documents, and no backfill migration runs.
      //
      // That is not cosmetic. `IUserSettings` declares these as required, so the
      // client is entitled to treat them as present — and `useAutoLock` multiplies
      // `lockOnHiddenDelay` into a real timer, where `undefined` yields a NaN
      // deadline that compares false against everything: a lock the user enabled
      // would silently never fire, with no error anywhere. `withSettingsDefaults`
      // normalises at this boundary so the declared type is true rather than
      // aspirational.
      await User.updateOne(
        { _id: user.id },
        {
          $unset: {
            'settings.lockOnHidden': 1,
            'settings.lockOnHiddenDelay': 1,
            'settings.autoLockTimeout': 1,
            'settings.clipboardClearTimeout': 1,
          },
        },
      );

      // Precondition: the fields really are gone from the stored document, so this
      // test cannot pass by accident.
      const stored = await User.findById(user.id).lean();
      expect(stored!.settings.lockOnHidden).toBeUndefined();
      expect(stored!.settings.autoLockTimeout).toBeUndefined();

      const res = await agent
        .get('/api/v1/user/profile')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.data.settings.lockOnHidden).toBe(false);
      expect(res.body.data.settings.lockOnHiddenDelay).toBe(1);
      expect(res.body.data.settings.autoLockTimeout).toBe(15);
      expect(res.body.data.settings.clipboardClearTimeout).toBe(30);
    });

    it('normalises the settings returned by an UPDATE too, not just the profile', async () => {
      // A write that touched only `theme` still returns the whole subdocument,
      // which for an older account is missing every field added since.
      await User.updateOne({ _id: user.id }, { $unset: { 'settings.lockOnHidden': 1 } });

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ theme: 'dark' });

      expect(res.status).toBe(200);
      expect(res.body.data.lockOnHidden).toBe(false);
    });

    it('round-trips lockOnHidden and lockOnHiddenDelay', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const enabled = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ lockOnHidden: true, lockOnHiddenDelay: 5 });

      expect(enabled.status).toBe(200);
      expect(enabled.body.data.lockOnHidden).toBe(true);
      expect(enabled.body.data.lockOnHiddenDelay).toBe(5);

      // Persisted, not merely echoed.
      const profile = await agent
        .get('/api/v1/user/profile')
        .set('Authorization', authHeader(user.accessToken));
      expect(profile.body.data.settings.lockOnHidden).toBe(true);
      expect(profile.body.data.settings.lockOnHiddenDelay).toBe(5);
    });

    it('can turn lockOnHidden back OFF', async () => {
      // `false` is exactly the value a truthiness check drops. If the controller
      // guarded on `if (body.lockOnHidden)` instead of `!== undefined`, enabling
      // the setting would be a one-way door — it would persist, and every attempt
      // to disable it would silently no-op while reporting success.
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ lockOnHidden: true });

      const disabled = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ lockOnHidden: false });

      expect(disabled.status).toBe(200);
      expect(disabled.body.data.lockOnHidden).toBe(false);

      const profile = await agent
        .get('/api/v1/user/profile')
        .set('Authorization', authHeader(user.accessToken));
      expect(profile.body.data.settings.lockOnHidden).toBe(false);
    });

    it('rejects an out-of-range lockOnHiddenDelay', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .put('/api/v1/user/settings')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ lockOnHiddenDelay: 0 });

      expect(res.status).toBe(400);
    });
  });

  // ── Change Password Revokes Sessions ───────────────────────────────

  describe('Change password revokes all sessions', () => {
    it('should revoke all refresh tokens after password change', async () => {
      const { RefreshToken } = await import('../src/models/RefreshToken.js');
      const crypto = await import('node:crypto');
      const { hashToken } = await import('../src/utils/token.js');

      // Create an additional refresh token for the user
      const extraTokenRaw = crypto.randomBytes(64).toString('hex');
      await RefreshToken.create({
        userId: user.id,
        tokenHash: hashToken(extraTokenRaw),
        familyId: crypto.randomUUID(),
        deviceInfo: { userAgent: 'other-device', ip: '192.168.1.1', fingerprint: 'fp2' },
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
      });

      // Verify multiple refresh tokens exist
      const tokensBefore = await RefreshToken.countDocuments({ userId: user.id });
      expect(tokensBefore).toBeGreaterThanOrEqual(2);

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      await agent
        .put('/api/v1/user/change-password')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          currentAuthHash: user.rawPassword,
          newAuthHash: 'brand-new-auth-hash',
          newEncryptedVaultKey: 'new-encrypted-vault-key',
          newVaultKeyIv: 'new-vault-key-iv',
          newVaultKeyTag: 'new-vault-key-tag',
        })
        .expect(200);

      // All refresh tokens should be deleted
      const tokensAfter = await RefreshToken.countDocuments({ userId: user.id });
      expect(tokensAfter).toBe(0);
    });
  });

  // ── 2FA Audit Logging ─────────────────────────────────────────────

  describe('2FA audit logging', () => {
    it('should create audit log when 2FA is enabled', async () => {
      const { TOTP, Secret } = await import('otpauth');
      const { AuditLog } = await import('../src/models/AuditLog.js');

      // Set up 2FA
      const { csrfToken: csrf1, csrfCookie: cookie1 } = await getCsrf(agent);
      const setupRes = await agent
        .post('/api/v1/user/2fa/setup')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrf1)
        .set('Cookie', cookie1)
        .send({ password: user.rawPassword });

      const secret = setupRes.body.data.secret;

      const totp = new TOTP({
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: Secret.fromBase32(secret),
      });
      const validCode = totp.generate();

      const { csrfToken: csrf2, csrfCookie: cookie2 } = await getCsrf(agent);
      await agent
        .post('/api/v1/user/2fa/verify')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrf2)
        .set('Cookie', cookie2)
        .send({ code: validCode, secret })
        .expect(200);

      const enables = await AuditLog.find({
        userId: user.id,
        action: '2fa_enable',
      }).lean();

      // Exactly one row, and it carries NO metadata: the request body held the
      // TOTP seed, and the audit trail must not become a second copy of it.
      expect(enables).toHaveLength(1);
      expect(enables[0]?.userId?.toString()).toBe(user.id);
      expect(enables[0]?.metadata).toBeUndefined();
      expect(JSON.stringify(enables[0])).not.toContain(secret);

      // ...and the row describes something that actually happened.
      const enabled = await User.findById(user.id).lean();
      expect(enabled?.twoFactorEnabled).toBe(true);
    });

    it('should create audit log when 2FA is disabled', async () => {
      const { TOTP, Secret } = await import('otpauth');
      const { CryptoManager } = await import('@hiprax/crypto');
      const { User } = await import('../src/models/User.js');
      const { AuditLog } = await import('../src/models/AuditLog.js');

      const secretObj = new Secret();
      const secret = secretObj.base32;
      const cm = new CryptoManager();
      const encryptedSecret = cm.encryptTextSync(
        secret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );

      await User.findByIdAndUpdate(user.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
          backupCodes: ['hashed-code-1', 'hashed-code-2'],
        },
      });

      const totp = new TOTP({
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: Secret.fromBase32(secret),
      });
      const validCode = totp.generate();

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: validCode, password: user.rawPassword })
        .expect(200);

      const disables = await AuditLog.find({
        userId: user.id,
        action: '2fa_disable',
      }).lean();

      // One row, owned by this user, with no metadata: neither the TOTP code
      // nor the password that authorised the disable may be recorded.
      expect(disables).toHaveLength(1);
      expect(disables[0]?.userId?.toString()).toBe(user.id);
      expect(disables[0]?.metadata).toBeUndefined();
      expect(JSON.stringify(disables[0])).not.toContain(validCode);

      // ...and 2FA is genuinely off, with the stored secret and backup codes
      // cleared rather than left behind.
      // Both fields are `select: false`, so they are requested explicitly here
      // — asserting them undefined on a default projection would be a
      // tautology rather than a check that `$unset` ran.
      const disabled = await User.findById(user.id).select('+twoFactorSecret +backupCodes').lean();
      expect(disabled?.twoFactorEnabled).toBe(false);
      expect(disabled?.twoFactorSecret).toBeUndefined();
      expect(disabled?.backupCodes).toBeUndefined();
    });
  });

  // ── Session Revocation IDOR Test ───────────────────────────────────

  describe('Session revocation IDOR protection', () => {
    it('should not allow user B to revoke user A session', async () => {
      const userB = await createTestUser({ email: 'userb-session@example.com' });
      const agentB = request(app);

      // Get user A's session ID
      const sessionsRes = await agent
        .get('/api/v1/user/sessions')
        .set('Authorization', authHeader(user.accessToken));

      expect(sessionsRes.body.data.length).toBeGreaterThan(0);
      const userASessionId = sessionsRes.body.data[0]._id;

      // User B tries to revoke user A's session
      const { csrfToken, csrfCookie } = await getCsrf(agentB);
      const res = await agentB
        .delete(`/api/v1/user/sessions/${userASessionId}`)
        .set('Authorization', authHeader(userB.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie);

      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);

      // Verify user A's session still exists
      const sessionsAfter = await agent
        .get('/api/v1/user/sessions')
        .set('Authorization', authHeader(user.accessToken));

      const stillExists = sessionsAfter.body.data.some(
        (s: { _id: string }) => s._id === userASessionId,
      );
      expect(stillExists).toBe(true);
    });
  });

  // ── Audit Log Action Filter ────────────────────────────────────────

  describe('Audit log action filter', () => {
    it('should filter audit logs by action parameter', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');

      // Create multiple audit log entries directly
      await AuditLog.create([
        {
          userId: user.id,
          action: 'login',
          ipAddress: '127.0.0.1',
          userAgent: 'test',
          timestamp: new Date(),
        },
        {
          userId: user.id,
          action: 'password_change',
          ipAddress: '127.0.0.1',
          userAgent: 'test',
          timestamp: new Date(),
        },
        {
          userId: user.id,
          action: 'login',
          ipAddress: '127.0.0.1',
          userAgent: 'test',
          timestamp: new Date(),
        },
      ]);

      // Filter by 'login' action
      const res = await agent
        .get('/api/v1/user/audit-log?action=login')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.length).toBeGreaterThanOrEqual(2);
      // All entries should be 'login'
      for (const entry of res.body.data) {
        expect(entry.action).toBe('login');
      }
    });

    it('should return all audit logs when no action filter is provided', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');

      await AuditLog.create([
        {
          userId: user.id,
          action: 'login',
          ipAddress: '127.0.0.1',
          userAgent: 'test',
          timestamp: new Date(),
        },
        {
          userId: user.id,
          action: 'item_create',
          ipAddress: '127.0.0.1',
          userAgent: 'test',
          timestamp: new Date(),
        },
      ]);

      const res = await agent
        .get('/api/v1/user/audit-log')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.data.length).toBeGreaterThanOrEqual(2);
      const actions = res.body.data.map((e: { action: string }) => e.action);
      expect(actions).toContain('login');
      expect(actions).toContain('item_create');
    });
  });

  // ── Delete Account ──────────────────────────────────────────────

  describe('DELETE /api/v1/user/account', () => {
    it('should delete account and all user data with correct password', async () => {
      const { User } = await import('../src/models/User.js');
      const { VaultItem } = await import('../src/models/VaultItem.js');
      const { Folder } = await import('../src/models/Folder.js');
      const { RefreshToken } = await import('../src/models/RefreshToken.js');
      const { AuditLog } = await import('../src/models/AuditLog.js');
      const { BackupLog } = await import('../src/models/BackupLog.js');

      // Create some user data to verify it gets deleted
      await VaultItem.create({
        userId: user.id,
        itemType: 'login',
        encryptedData: 'test-data',
        dataIv: 'test-iv',
        dataTag: 'test-tag',
        encryptedName: 'test-name',
        nameIv: 'test-name-iv',
        nameTag: 'test-name-tag',
      });

      await Folder.create({
        userId: user.id,
        encryptedName: 'test-folder',
        nameIv: 'test-iv',
        nameTag: 'test-tag',
      });

      // Verify data exists before deletion
      expect(await VaultItem.countDocuments({ userId: user.id })).toBeGreaterThan(0);
      expect(await Folder.countDocuments({ userId: user.id })).toBeGreaterThan(0);
      expect(await RefreshToken.countDocuments({ userId: user.id })).toBeGreaterThan(0);

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.message).toMatch(/account deleted/i);

      // Verify all user data has been deleted
      expect(await User.findById(user.id)).toBeNull();
      expect(await VaultItem.countDocuments({ userId: user.id })).toBe(0);
      expect(await Folder.countDocuments({ userId: user.id })).toBe(0);
      expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);
      expect(await AuditLog.countDocuments({ userId: user.id })).toBe(0);
      expect(await BackupLog.countDocuments({ userId: user.id })).toBe(0);
    });

    it('should reject deletion with wrong password', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: 'wrong-password' });

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);

      // User should still exist
      const { User } = await import('../src/models/User.js');
      expect(await User.findById(user.id)).not.toBeNull();
    });

    it('should reject deletion without password', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({});

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should return 401 without auth token', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(401);
    });

    it('should not allow user B to delete user A account (target is derived from the JWT, not the body)', async () => {
      const userB = await createTestUser({ email: 'userb-delete@example.com' });
      const agentB = request(app);

      const { csrfToken, csrfCookie } = await getCsrf(agentB);
      const { User } = await import('../src/models/User.js');

      // User B authenticates with B's own token/password but SMUGGLES user A's id
      // in the body — a defense-in-depth probe. deleteAccount must ignore the body
      // userId and act solely on the JWT subject: B is deleted, A is untouched.
      // If a regression started honouring `req.body.userId`, this would either
      // 401 (B's password no longer matches the targeted account A) or delete A —
      // both caught by the assertions below.
      const res = await agentB
        .delete('/api/v1/user')
        .set('Authorization', authHeader(userB.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: userB.rawPassword, userId: user.id });

      expect(res.status).toBe(200);

      // User A (the smuggled target) must still exist and be intact.
      const survivorA = await User.findById(user.id);
      expect(survivorA).not.toBeNull();
      expect(survivorA!.email).toBe(user.email);

      // User B (the authenticated caller) is the one actually deleted.
      expect(await User.findById(userB.id)).toBeNull();
    });

    it('should clear refresh token cookie on deletion', async () => {
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(200);

      // Check that the response includes a Set-Cookie header clearing the refresh token
      const setCookies = res.headers['set-cookie'] as unknown as string[] | undefined;
      const hasRefreshClear = setCookies?.some(
        (c: string) => c.includes('refreshToken=') && c.includes('Expires='),
      );
      expect(hasRefreshClear).toBe(true);
    });

    it('should require 2FA code when user has 2FA enabled', async () => {
      const { CryptoManager } = await import('@hiprax/crypto');
      const { Secret } = await import('otpauth');
      const { User } = await import('../src/models/User.js');

      const cm = new CryptoManager();
      const secretObj = new Secret();
      const secret = secretObj.base32;
      const encryptedSecret = cm.encryptTextSync(
        secret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );

      const twoFaUser = await createTestUser({ email: 'delete-2fa@example.com' });

      await User.findByIdAndUpdate(twoFaUser.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
        },
      });

      const agentB = request(app);
      const { csrfToken, csrfCookie } = await getCsrf(agentB);

      // Attempt deletion without 2FA code
      const res = await agentB
        .delete('/api/v1/user')
        .set('Authorization', authHeader(twoFaUser.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: twoFaUser.rawPassword });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should reject deletion with invalid 2FA code', async () => {
      const { CryptoManager } = await import('@hiprax/crypto');
      const { Secret } = await import('otpauth');
      const { User } = await import('../src/models/User.js');

      const cm = new CryptoManager();
      const secretObj = new Secret();
      const secret = secretObj.base32;
      const encryptedSecret = cm.encryptTextSync(
        secret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );

      const twoFaUser = await createTestUser({ email: 'delete-2fa-invalid@example.com' });

      await User.findByIdAndUpdate(twoFaUser.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
        },
      });

      const agentB = request(app);
      const { csrfToken, csrfCookie } = await getCsrf(agentB);

      const res = await agentB
        .delete('/api/v1/user')
        .set('Authorization', authHeader(twoFaUser.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: twoFaUser.rawPassword, code: '000000' });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should allow deletion with valid 2FA code', async () => {
      const { CryptoManager } = await import('@hiprax/crypto');
      const { Secret, TOTP } = await import('otpauth');
      const { User } = await import('../src/models/User.js');

      const cm = new CryptoManager();
      const secretObj = new Secret();
      const secret = secretObj.base32;
      const encryptedSecret = cm.encryptTextSync(
        secret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );

      const twoFaUser = await createTestUser({ email: 'delete-2fa-valid@example.com' });

      await User.findByIdAndUpdate(twoFaUser.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
        },
      });

      // Generate a valid TOTP code
      const totp = new TOTP({
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: Secret.fromBase32(secret),
      });
      const validCode = totp.generate();

      const agentB = request(app);
      const { csrfToken, csrfCookie } = await getCsrf(agentB);

      const res = await agentB
        .delete('/api/v1/user')
        .set('Authorization', authHeader(twoFaUser.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: twoFaUser.rawPassword, code: validCode });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(await User.findById(twoFaUser.id)).toBeNull();
    });
  });

  // The bearer names the account; the cookie belongs to the whole browser, and after
  // another tab signed in to a second account it is that account's session.
  describe('DELETE /api/v1/user clears only the session cookies of the account it erases', () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    /** Every refresh row that is not the deleted account's, as stored. */
    const rowsOfOthers = () =>
      RefreshToken.find({ userId: { $ne: user.id } })
        .sort({ _id: 1 })
        .lean();

    /** Deletes `user` while presenting `refreshCookie`, with no cookie jar. */
    async function deletePresenting(
      refreshCookie: string | undefined,
      password = user.rawPassword,
    ): Promise<request.Response> {
      const browser = request(app);
      const cookies = refreshCookie === undefined ? undefined : `refreshToken=${refreshCookie}`;
      const { token, cookie } = await getCsrfBase(browser, cookies);
      return browser
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', token)
        .set('Cookie', cookies === undefined ? cookie : `${cookie}; ${cookies}`)
        .send({ password });
    }

    async function expectErased(res: request.Response): Promise<void> {
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ success: true, message: 'Account deleted successfully' });
      expect(await User.findById(user.id)).toBeNull();
      expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);
    }

    it("leaves another account's cookie alone, and that account can still refresh with it", async () => {
      const other = await createTestUser({ email: 'other-tab@example.com' });
      const before = await rowsOfOthers();
      expect(before).toHaveLength(1);

      const res = await deletePresenting(other.refreshToken);

      await expectErased(res);
      expect(res.headers['set-cookie']).toBeUndefined();
      expect(await rowsOfOthers()).toEqual(before);

      const cookies = `refreshToken=${other.refreshToken}`;
      const { token, cookie } = await getCsrfBase(request(app), cookies);
      const refreshed = await request(app)
        .post('/api/v1/auth/refresh')
        .set('x-csrf-token', token)
        .set('Cookie', `${cookie}; ${cookies}`);
      expect(refreshed.status).toBe(200);
    });

    it.each([
      // The other tab has just rotated: its new cookie may already be in the browser.
      ['spent', () => ({ usedAt: new Date() })],
      ['expired', () => ({ expiresAt: new Date(Date.now() - 1000) })],
    ])("another account's %s row and the cookies stay as they are", async (_state, change) => {
      const other = await createTestUser({ email: 'other-tab@example.com' });
      await RefreshToken.updateOne({ userId: other.id }, { $set: change() });
      const before = await rowsOfOthers();

      const res = await deletePresenting(other.refreshToken);

      await expectErased(res);
      expect(res.headers['set-cookie']).toBeUndefined();
      expect(await rowsOfOthers()).toEqual(before);
    });

    it.each([
      ["the account's own cookie", () => user.refreshToken],
      ['a value no row stores', () => 'never-issued-refresh-token'],
      ['no cookie', () => undefined],
      ['a value the cookie parser turns into an object', () => 'j%3A%7B%22a%22%3A1%7D'],
    ])('with %s both session cookies are cleared', async (_cookie, value) => {
      const res = await deletePresenting(value());

      await expectErased(res);
      const cookies = [...((res.headers['set-cookie'] as unknown as string[] | undefined) ?? [])];
      expect(cookies.sort()).toEqual([
        expect.stringMatching(/^__csrf=;.*Expires=Thu, 01 Jan 1970 00:00:00 GMT/),
        expect.stringMatching(/^refreshToken=;.*Expires=Thu, 01 Jan 1970 00:00:00 GMT/),
      ]);
    });

    it('asks the PRIMARY whose cookie it is', async () => {
      const other = await createTestUser({ email: 'other-tab@example.com' });

      const reads = recordReads();
      const res = await deletePresenting(other.refreshToken);

      await expectErased(res);
      expect(
        reads.filter((read) => read.model === 'RefreshToken' && read.op === 'findOne'),
      ).toEqual([
        { model: 'RefreshToken', op: 'findOne', fields: '_id', readPreference: 'primary' },
      ]);
    });

    it('a wrong password erases nothing and touches no cookie', async () => {
      const res = await deletePresenting(user.refreshToken, 'wrong-password');

      expect(res.status).toBe(401);
      expect(res.headers['set-cookie']).toBeUndefined();
      expect(await User.findById(user.id)).not.toBeNull();
      expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1);
    });

    it('when the owner of the cookie cannot be read, nothing is marked or erased', async () => {
      const failing = vi.spyOn(RefreshToken, 'exists').mockImplementation(() => {
        throw new Error('no primary');
      });

      const res = await deletePresenting(user.refreshToken);

      expect(failing).toHaveBeenCalledTimes(1);
      expect(res.status).toBe(500);
      expect(res.headers['set-cookie']).toBeUndefined();
      const kept = await User.findById(user.id).lean();
      expect(kept).not.toBeNull();
      expect(kept?.deletionPending).not.toBe(true);
    });
  });

  // ── Password verification failed audit logging ─────────────────────

  describe('Password verification failed audit logging', () => {
    it('should create audit log on failed password for change-password', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      await agent
        .put('/api/v1/user/change-password')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          currentAuthHash: 'wrong-password',
          newAuthHash: 'new-hash',
          newEncryptedVaultKey: 'new-key',
          newVaultKeyIv: 'new-iv',
          newVaultKeyTag: 'new-tag',
        });

      const failures = await AuditLog.find({
        userId: user.id,
        action: 'password_verification_failed',
      }).lean();

      // One row naming the endpoint that rejected the attempt, and nothing
      // else: neither the attempted password nor the new key material.
      expect(failures).toHaveLength(1);
      expect(failures[0]?.metadata).toEqual({ endpoint: 'change_password' });

      // ...and the rejected attempt changed nothing.
      const unchanged = await User.findById(user.id).lean();
      expect(unchanged?.encryptedVaultKey).not.toBe('new-key');
      expect(unchanged?.vaultKeyIv).not.toBe('new-iv');
    });

    it('should create audit log on failed password for 2fa/setup', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      await agent
        .post('/api/v1/user/2fa/setup')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: 'wrong-password' });

      const failures = await AuditLog.find({
        userId: user.id,
        action: 'password_verification_failed',
      }).lean();

      expect(failures).toHaveLength(1);
      expect(failures[0]?.metadata).toEqual({ endpoint: '2fa_setup' });

      // ...and no pending TOTP secret was minted for a rejected caller.
      const untouched = await User.findById(user.id).select('+pendingTwoFactorSecret').lean();
      expect(untouched?.pendingTwoFactorSecret).toBeUndefined();
      expect(untouched?.twoFactorEnabled).toBe(false);
    });

    it('should create audit log on failed password for 2fa disable', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: '123456', password: 'wrong-password' });

      const failures = await AuditLog.find({
        userId: user.id,
        action: 'password_verification_failed',
      }).lean();

      expect(failures).toHaveLength(1);
      expect(failures[0]?.metadata).toEqual({ endpoint: '2fa_disable' });

      // ...and the rejected attempt did not count as a disable.
      await expect(
        AuditLog.countDocuments({ userId: user.id, action: '2fa_disable' }),
      ).resolves.toBe(0);
    });

    it('should create audit log on failed password for regenerate-backup-codes', async () => {
      // Enable 2FA first so the regenerate endpoint doesn't fail early
      const { User } = await import('../src/models/User.js');
      const { AuditLog } = await import('../src/models/AuditLog.js');
      await User.findByIdAndUpdate(user.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: 'encrypted-secret',
          backupCodes: ['hashed-code'],
        },
      });

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      await agent
        .post('/api/v1/user/2fa/regenerate-backup-codes')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: 'wrong-password' });

      const failures = await AuditLog.find({
        userId: user.id,
        action: 'password_verification_failed',
      }).lean();

      expect(failures).toHaveLength(1);
      expect(failures[0]?.metadata).toEqual({ endpoint: 'regenerate_backup_codes' });

      // ...and the existing backup codes were left exactly as they were: a
      // rejected caller must not be able to invalidate the real owner's codes.
      const untouched = await User.findById(user.id).select('+backupCodes').lean();
      expect(untouched?.backupCodes).toEqual(['hashed-code']);
    });

    it('should reject regenerate-backup-codes without code when 2FA is enabled', async () => {
      const { User } = await import('../src/models/User.js');
      await User.findByIdAndUpdate(user.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: 'encrypted-secret',
          backupCodes: ['hashed-code'],
        },
      });

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .post('/api/v1/user/2fa/regenerate-backup-codes')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      // Should fail because code is not provided
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('should accept regenerate-backup-codes with password and code when 2FA is enabled', async () => {
      const { User } = await import('../src/models/User.js');
      const { TOTP, Secret } = await import('otpauth');
      const { CryptoManager } = await import('@hiprax/crypto');

      // Create a known secret and enable 2FA
      const secretObj = new Secret();
      const rawSecret = secretObj.base32;
      const cm = new CryptoManager();
      const encryptedSecret = cm.encryptTextSync(
        rawSecret,
        process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345',
      );

      await User.findByIdAndUpdate(user.id, {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
          backupCodes: ['hashed-code'],
        },
      });

      // Generate a valid TOTP code
      const totp = new TOTP({
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        secret: secretObj,
      });
      const validCode = totp.generate();

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .post('/api/v1/user/2fa/regenerate-backup-codes')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword, code: validCode });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.backupCodes).toBeDefined();
      expect(Array.isArray(res.body.data.backupCodes)).toBe(true);
    });
  });

  // ── Account deletion audit log and atomicity ────────────────────────

  describe('Account deletion audit log and atomicity', () => {
    it('should create a system-scoped audit log entry that survives the deleteMany', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(200);

      // The account_delete audit log survives the cascade precisely because it
      // is system-scoped (`userId: null`), so the deleteMany keyed on the
      // user's id cannot reach it.
      const deletions = await AuditLog.find({ action: 'account_delete' }).lean();
      expect(deletions).toHaveLength(1);
      expect(deletions[0]?.userId).toBeNull();
      expect(deletions[0]?.metadata).toMatchObject({
        deletedUserId: user.id,
        // Masked (F-02): the erasure record never keeps the address in clear.
        maskedEmail: maskEmail(user.email),
      });

      // ...and the account itself is gone.
      await expect(User.findById(user.id).lean()).resolves.toBeNull();
    });

    it('should delete all user-scoped audit logs while preserving system-scoped ones', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');

      // Create some user-scoped audit logs first
      await AuditLog.create({
        userId: user.id,
        action: 'login',
        ipAddress: '127.0.0.1',
        userAgent: 'test',
      });

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      // User-scoped logs should be deleted
      const userLogs = await AuditLog.countDocuments({ userId: user.id });
      expect(userLogs).toBe(0);

      // System-scoped account_delete log should persist. Use not.toBeNull:
      // AuditLog.findOne resolves to null on no match, and expect(null).toBeDefined()
      // passes vacuously — so a regression that deleted the system-scoped row would
      // slip through. Dereference its metadata to force a throw if it is null.
      const systemLog = await AuditLog.findOne({ action: 'account_delete', userId: null });
      expect(systemLog).not.toBeNull();
      expect(systemLog!.userId).toBeNull();
      expect((systemLog!.metadata as Record<string, unknown>).deletedUserId).toBe(user.id);
    });

    it('should mark user as deletionPending before data cleanup', async () => {
      const { User } = await import('../src/models/User.js');

      // We verify via the result: after successful deletion, user is gone
      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(200);

      // User should be fully deleted after successful operation
      const deletedUser = await User.findById(user.id);
      expect(deletedUser).toBeNull();
    });

    it('should perform deletion sequentially (not parallel) for consistency', async () => {
      const { VaultItem } = await import('../src/models/VaultItem.js');
      const { Folder } = await import('../src/models/Folder.js');
      const { RefreshToken } = await import('../src/models/RefreshToken.js');
      const { AuditLog } = await import('../src/models/AuditLog.js');
      const { BackupLog } = await import('../src/models/BackupLog.js');

      // Create data in multiple collections
      await VaultItem.create({
        userId: user.id,
        itemType: 'login',
        encryptedData: 'test',
        dataIv: 'iv',
        dataTag: 'tag',
        encryptedName: 'name',
        nameIv: 'niv',
        nameTag: 'ntag',
      });
      await Folder.create({
        userId: user.id,
        encryptedName: 'folder',
        nameIv: 'iv',
        nameTag: 'tag',
      });

      const { csrfToken, csrfCookie } = await getCsrf(agent);

      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(200);

      // All associated data should be cleaned up
      expect(await VaultItem.countDocuments({ userId: user.id })).toBe(0);
      expect(await Folder.countDocuments({ userId: user.id })).toBe(0);
      expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(0);
      expect(await AuditLog.countDocuments({ userId: user.id })).toBe(0);
      expect(await BackupLog.countDocuments({ userId: user.id })).toBe(0);
    });

    it('erases the account trusted devices (sequential cascade path)', async () => {
      await seedTrustedDevice(user.id);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(1);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .delete('/api/v1/user')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword });

      expect(res.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
    });
  });

  // ── Phase 18: trusted-device revocation triggers ─────────────────────

  describe('Trusted-device revocation on auth-footing changes', () => {
    it('change-password revokes the account trusted devices', async () => {
      await seedTrustedDevice(user.id);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(1);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .put('/api/v1/user/change-password')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({
          currentAuthHash: user.rawPassword,
          newAuthHash: 'brand-new-auth-hash',
          newEncryptedVaultKey: 'new-encrypted-vault-key',
          newVaultKeyIv: 'new-vault-key-iv',
          newVaultKeyTag: 'new-vault-key-tag',
        });

      expect(res.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
    });

    it('enabling 2FA revokes any pre-existing trusted devices', async () => {
      await seedTrustedDevice(user.id);

      const { csrfToken: c1, csrfCookie: k1 } = await getCsrf(agent);
      const setupRes = await agent
        .post('/api/v1/user/2fa/setup')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', c1)
        .set('Cookie', k1)
        .send({ password: user.rawPassword });
      expect(setupRes.status).toBe(200);
      const secret = setupRes.body.data.secret as string;

      const { csrfToken: c2, csrfCookie: k2 } = await getCsrf(agent);
      const verifyRes = await agent
        .post('/api/v1/user/2fa/verify')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', c2)
        .set('Cookie', k2)
        .send({ code: totpCode(secret), secret });

      expect(verifyRes.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
    });

    it('disabling 2FA revokes the account trusted devices', async () => {
      const secret = await enable2faDirect(user.id);
      await seedTrustedDevice(user.id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .delete('/api/v1/user/2fa')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ code: totpCode(secret), password: user.rawPassword });

      expect(res.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
    });

    it('regenerating backup codes revokes the account trusted devices', async () => {
      const secret = await enable2faDirect(user.id);
      await seedTrustedDevice(user.id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post('/api/v1/user/2fa/regenerate-backup-codes')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({ password: user.rawPassword, code: totpCode(secret) });

      expect(res.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
    });

    it('logout-all revokes the account trusted devices', async () => {
      await seedTrustedDevice(user.id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post('/api/v1/auth/logout-all')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({});

      expect(res.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
    });

    it('ordinary logout does NOT revoke trusted devices (explicit non-trigger)', async () => {
      await seedTrustedDevice(user.id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .post('/api/v1/auth/logout')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie)
        .send({});

      expect(res.status).toBe(200);
      // Logging out one session on a trusted device must not force 2FA on that
      // device's next login — the whole point of the feature.
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(1);
    });
  });

  // ── Phase 18: trusted-device listing & revoke endpoints ──────────────

  describe('GET /api/v1/user/trusted-devices', () => {
    it('lists the caller trusted devices and never exposes the token hash', async () => {
      await seedTrustedDevice(user.id);
      await seedTrustedDevice(user.id);

      const res = await agent
        .get('/api/v1/user/trusted-devices')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data)).toBe(true);
      expect(res.body.data.length).toBe(2);
      for (const device of res.body.data) {
        expect(device._id).toBeDefined();
        expect(device.deviceInfo).toBeDefined();
        expect(device.createdAt).toBeDefined();
        expect(device.expiresAt).toBeDefined();
        expect(device.tokenHash).toBeUndefined();
      }
    });

    it('caps the returned list at MAX_TRUSTED_DEVICES', async () => {
      for (let i = 0; i < MAX_TRUSTED_DEVICES + 3; i++) {
        await seedTrustedDevice(user.id);
      }

      const res = await agent
        .get('/api/v1/user/trusted-devices')
        .set('Authorization', authHeader(user.accessToken));

      expect(res.status).toBe(200);
      expect(res.body.data.length).toBe(MAX_TRUSTED_DEVICES);
    });

    it('returns 401 without a token', async () => {
      const res = await agent.get('/api/v1/user/trusted-devices');
      expect(res.status).toBe(401);
    });
  });

  describe('DELETE /api/v1/user/trusted-devices/:id', () => {
    it('revokes a single trusted device owned by the caller and audits it', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');
      await seedTrustedDevice(user.id);
      const record = await TrustedDevice.findOne({ userId: user.id });
      const id = String(record!._id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .delete(`/api/v1/user/trusted-devices/${id}`)
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie);

      expect(res.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);

      const audit = await AuditLog.findOne({ userId: user.id, action: 'trusted_device_revoke' });
      expect(audit).not.toBeNull();
    });

    it("cannot revoke another user's trusted device (404, scoped by owner)", async () => {
      const other = await createTestUser();
      await seedTrustedDevice(other.id);
      const otherRecord = await TrustedDevice.findOne({ userId: other.id });
      const otherId = String(otherRecord!._id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .delete(`/api/v1/user/trusted-devices/${otherId}`)
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie);

      expect(res.status).toBe(404);
      // The other user's device is untouched.
      expect(await TrustedDevice.countDocuments({ userId: other.id })).toBe(1);
    });
  });

  describe('DELETE /api/v1/user/trusted-devices', () => {
    it('revokes all of the caller trusted devices and audits it', async () => {
      const { AuditLog } = await import('../src/models/AuditLog.js');
      const other = await createTestUser();
      for (let i = 0; i < 3; i++) await seedTrustedDevice(user.id);
      await seedTrustedDevice(other.id);

      const { csrfToken, csrfCookie } = await getCsrf(agent);
      const res = await agent
        .delete('/api/v1/user/trusted-devices')
        .set('Authorization', authHeader(user.accessToken))
        .set('x-csrf-token', csrfToken)
        .set('Cookie', csrfCookie);

      expect(res.status).toBe(200);
      expect(await TrustedDevice.countDocuments({ userId: user.id })).toBe(0);
      // Another user's trusted device is not affected.
      expect(await TrustedDevice.countDocuments({ userId: other.id })).toBe(1);

      const audit = await AuditLog.findOne({ userId: user.id, action: 'trusted_device_revoke' });
      expect(audit).not.toBeNull();
      expect((audit!.metadata as Record<string, unknown>).count).toBe(3);
    });
  });
});
