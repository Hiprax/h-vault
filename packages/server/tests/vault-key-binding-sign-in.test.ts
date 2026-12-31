/**
 * Every answer that hands a wrapped vault key to a client also names what the
 * wrapper is bound to, and a client that cannot open a bound wrapper is told so
 * before it spends anything.
 *
 * A bound wrapper opens only with its additional data, so an answer that carried the
 * wrapper without its binding would be a vault nobody can open. An older client does
 * not send `vaultKeyFormat`, and on an account whose live OR pending wrapper is bound
 * it is refused with a 409: only after its password proved right (a stranger learns
 * nothing), and before a second-factor code, an unlock link's proof or a trusted
 * device is spent on a sign-in that could not have opened the vault.
 *
 * The bound wrappers are planted in the database (`support/boundWrapper.ts`).
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import request from 'supertest';
import { TOTP, Secret } from 'otpauth';
import { CryptoManager } from '@hiprax/crypto';
import { MAX_DEVICE_PROOF_FAILURES, MAX_LOGIN_ATTEMPTS } from '@hvault/shared';

interface SentMail {
  subject: string;
}
const relay = vi.hoisted(() => ({ sent: [] as SentMail[] }));
vi.mock('nodemailer', () => ({
  default: {
    createTransport: () => ({
      verify: () => Promise.resolve(true),
      sendMail: (message: SentMail) => {
        relay.sent.push(message);
        return Promise.resolve({ messageId: 'm', accepted: [] });
      },
    }),
  },
}));
vi.mock('../src/config/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/config/index.js')>();
  return {
    ...actual,
    emailConfigured: true,
    config: { ...actual.config, SMTP_HOST: 'smtp.binding.test', SMTP_USER: 'u', SMTP_PASS: 'p' },
  };
});

import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { Challenge } from '../src/models/Challenge.js';
import { DeviceProof } from '../src/models/DeviceProof.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { TrustedDevice } from '../src/models/TrustedDevice.js';
import type { AuditAction } from '@hvault/shared';
import { hashToken } from '../src/utils/token.js';
import {
  authHeader,
  createTestUser,
  getCsrf,
  signTwoFactorChallenge,
  type TestUser,
} from './helpers.js';
import { LIVE, PENDING, opaque, plant, storedKeys } from './support/boundWrapper.js';
import { settleTrackedJobs } from './support/trackedJobs.js';

const API = '/api/v1';
const OUTDATED = /^Reload and accept the update, or close every H-Vault tab\./;
const NEW_CLIENT = { vaultKeyFormat: 2 };

const live = opaque('live');
const pending = opaque('pending');

async function post(
  path: string,
  body: Record<string, unknown>,
  options: { cookies?: string; token?: string } = {},
): Promise<request.Response> {
  const agent = request(app);
  const csrf = await getCsrf(agent);
  const req = agent
    .post(`${API}${path}`)
    .set('x-csrf-token', csrf.token)
    .set('Cookie', options.cookies ? `${csrf.cookie}; ${options.cookies}` : csrf.cookie);
  if (options.token !== undefined) req.set('Authorization', authHeader(options.token));
  return req.send(body);
}

const signIn = (
  user: TestUser,
  extra: Record<string, unknown> = {},
  cookies?: string,
): Promise<request.Response> =>
  post(
    '/auth/login',
    { email: user.email, authHash: user.rawPassword, ...extra },
    cookies ? { cookies } : {},
  );

const unlock = (user: TestUser, extra: Record<string, unknown> = {}): Promise<request.Response> =>
  post(
    '/auth/verify-unlock',
    { authHash: user.rawPassword, ...extra },
    { token: user.accessToken },
  );

async function profileOf(user: TestUser): Promise<Record<string, unknown>> {
  const res = await request(app)
    .get(`${API}/user/profile`)
    .set('Authorization', authHeader(user.accessToken));
  expect(res.status).toBe(200);
  return res.body.data as Record<string, unknown>;
}

const cookiesSet = (res: request.Response): string => String(res.headers['set-cookie'] ?? '');

/** The refusal an outdated client gets: the remedy first, and nothing granted. */
function expectOutdated(res: request.Response): void {
  expect(res.status, JSON.stringify(res.body)).toBe(409);
  expect(res.body.message).toMatch(OUTDATED);
  // The client cuts a refusal at 200 characters, and a `data` would read as
  // "your vault key moved, retry" to a client that rotates or changes a password.
  expect((res.body.message as string).length).toBeLessThan(200);
  expect(res.body.data).toBeUndefined();
  expect(cookiesSet(res)).not.toMatch(/refreshToken=|__hv_device=|trustedDevice=/);
}

async function enableTwoFactor(user: TestUser): Promise<() => string> {
  const secret = new Secret();
  await User.updateOne(
    { _id: user.id },
    {
      $set: {
        twoFactorEnabled: true,
        twoFactorSecret: new CryptoManager().encryptTextSync(
          secret.base32,
          process.env['SESSION_SECRET'] ?? 'test-session-secret-for-testing-only-32chars!',
        ),
      },
    },
  );
  const totp = new TOTP({ secret, algorithm: 'SHA1', digits: 6, period: 30 });
  return () => totp.generate();
}

async function seedProof(user: TestUser, singleUse: boolean): Promise<string> {
  const raw = crypto.randomBytes(32).toString('hex');
  await DeviceProof.create({
    userId: user.id,
    tokenHash: hashToken(raw),
    expiresAt: new Date(Date.now() + 10 * 60_000),
    singleUse,
  });
  return raw;
}

const lockPassword = (user: TestUser): Promise<unknown> =>
  User.updateOne(
    { _id: user.id },
    {
      $set: {
        failedLoginAttempts: MAX_LOGIN_ATTEMPTS,
        lockoutUntil: new Date(Date.now() + 20 * 60_000),
        lockoutEpisodeId: 'episode',
      },
    },
  );

const passwordState = async (user: TestUser) => {
  const row = (await User.findById(user.id).lean())!;
  return { attempts: row.failedLoginAttempts, locked: row.lockoutUntil !== undefined };
};

const audits = (user: TestUser, action: AuditAction): Promise<number> =>
  AuditLog.countDocuments({ userId: user.id, action });

afterEach(async () => {
  await settleTrackedJobs();
  relay.sent.length = 0;
});

describe('an answer that carries a wrapped vault key names its binding', () => {
  it('at sign-in, at the second factor and at an unlock: epoch and generation, never the IV', async () => {
    const user = await createTestUser();
    await plant(user.id, 'live', live, LIVE);

    const login = await signIn(user, NEW_CLIENT);
    const unlocked = await unlock(user, NEW_CLIENT);
    const code = await enableTwoFactor(user);
    const second = await post('/auth/login/2fa', {
      tempToken: await signTwoFactorChallenge({ userId: user.id, purpose: '2fa_temp' }),
      code: code(),
      ...NEW_CLIENT,
    });

    for (const res of [login, unlocked, second]) {
      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(res.body.data).toMatchObject({
        encryptedVaultKey: live.encrypted,
        vaultKeyIv: live.iv,
        vaultKeyTag: live.tag,
      });
      expect(res.body.data.vaultKeyBinding).toEqual(LIVE);
    }
  });

  it('in the profile, for the live and for the interrupted rotation’s wrapper', async () => {
    const user = await createTestUser();
    await plant(user.id, 'live', live, LIVE);
    await plant(user.id, 'pending', pending, PENDING);

    const profile = await profileOf(user);

    expect(profile['vaultKeyBinding']).toEqual(LIVE);
    expect(profile['pendingVaultKeyBinding']).toEqual(PENDING);
    expect([profile['vaultKeyIv'], profile['pendingVaultKeyIv']]).toEqual([live.iv, pending.iv]);
  });

  it('but never a binding that belongs to another wrapper', async () => {
    // What an older server leaves behind: it replaced the wrapper and did not know
    // the field beside it. Handed out, it would make an unbound wrapper unopenable.
    const user = await createTestUser();
    await plant(user.id, 'live', live, LIVE, 'the-iv-of-an-earlier-wrapper');
    await plant(user.id, 'pending', pending, PENDING, 'the-iv-of-an-earlier-wrapper');

    const profile = await profileOf(user);
    // And the account counts as unbound: an older client still works on it.
    const answers = [await signIn(user), await unlock(user)];
    const code = (await enableTwoFactor(user))();
    const tempToken = await signTwoFactorChallenge({ userId: user.id, purpose: '2fa_temp' });
    answers.push(await post('/auth/login/2fa', { tempToken, code }));

    expect(profile).not.toHaveProperty('vaultKeyBinding');
    expect(profile).not.toHaveProperty('pendingVaultKeyBinding');
    for (const res of answers) {
      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(res.body.data).not.toHaveProperty('vaultKeyBinding');
    }
  });

  it('and nothing at all for an account whose wrapper is unbound', async () => {
    const user = await createTestUser();

    const answers = [await signIn(user, NEW_CLIENT), await unlock(user, NEW_CLIENT)];

    for (const res of answers) {
      expect(res.status).toBe(200);
      expect(res.body.data).not.toHaveProperty('vaultKeyBinding');
    }
    expect(await profileOf(user)).not.toHaveProperty('vaultKeyBinding');
  });
});

describe.each([
  ['the live wrapper is bound', 'live'],
  ['only an interrupted rotation’s wrapper is bound', 'pending'],
] as const)('an outdated client, when %s', (_name, slot) => {
  async function boundAccount(): Promise<TestUser> {
    const user = await createTestUser();
    if (slot === 'live') await plant(user.id, 'live', live, LIVE);
    else await plant(user.id, 'pending', pending, PENDING);
    return user;
  }

  it('is refused at sign-in once its password is right, and gets nothing', async () => {
    const user = await boundAccount();
    const before = await storedKeys(user.id);

    expectOutdated(await signIn(user));

    expect(await storedKeys(user.id)).toEqual(before);
    expect(await RefreshToken.countDocuments({ userId: user.id })).toBe(1); // the seeded one
    expect(await DeviceProof.countDocuments({ userId: user.id })).toBe(0);
    expect(await audits(user, 'login')).toBe(0);
    expect(await passwordState(user)).toEqual({ attempts: 0, locked: false });
    expect((await signIn(user, NEW_CLIENT)).status).toBe(200);
  });

  it('never locks the account, however often it is refused', async () => {
    const user = await boundAccount();

    for (let i = 0; i < MAX_LOGIN_ATTEMPTS + 2; i += 1) expectOutdated(await signIn(user));

    expect(await passwordState(user)).toEqual({ attempts: 0, locked: false });
    expect((await signIn(user, NEW_CLIENT)).status).toBe(200);
  });

  it('learns nothing with a wrong password', async () => {
    const user = await boundAccount();

    const login = await signIn(user, { authHash: 'wrong' });
    const unlocked = await unlock(user, { authHash: 'wrong' });

    expect([login.status, login.body.message]).toEqual([401, 'Invalid email or password']);
    expect([unlocked.status, unlocked.body.message]).toEqual([401, 'Invalid credentials']);
  });

  it('is refused before a trusted device or a second-factor challenge is touched', async () => {
    const user = await boundAccount();
    await enableTwoFactor(user);
    await TrustedDevice.create({
      userId: user.id,
      tokenHash: hashToken('trusted-raw'),
      deviceInfo: { userAgent: 'a', ip: '127.0.0.1', fingerprint: 'f' },
      expiresAt: new Date(Date.now() + 60_000),
    });

    expectOutdated(await signIn(user, {}, 'trustedDevice=trusted-raw'));

    expect(await TrustedDevice.countDocuments({ tokenHash: hashToken('trusted-raw') })).toBe(1);
    expect(await Challenge.countDocuments({ userId: user.id })).toBe(0);
    expect(await audits(user, 'trusted_device_rejected')).toBe(0);
  });

  it('keeps its challenge and its code when refused at the second factor', async () => {
    const user = await boundAccount();
    const code = (await enableTwoFactor(user))();
    const tempToken = await signTwoFactorChallenge({ userId: user.id, purpose: '2fa_temp' });

    expectOutdated(await post('/auth/login/2fa', { tempToken, code }));

    expect(await audits(user, 'login_failed')).toBe(0);
    const res = await post('/auth/login/2fa', { tempToken, code, ...NEW_CLIENT });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
  });

  it('is refused at an unlock, which is then not on record as one', async () => {
    const user = await boundAccount();

    expectOutdated(await unlock(user));

    expect(await audits(user, 'vault_unlock')).toBe(0);
    expect(await audits(user, 'password_verification_failed')).toBe(0);
    expect((await unlock(user, NEW_CLIENT)).status).toBe(200);
    expect(await audits(user, 'vault_unlock')).toBe(1);
  });
});

describe('an outdated client’s refused sign-ins cost the account nothing', () => {
  it('never use up the budget of the browser’s device proof', async () => {
    const user = await createTestUser();
    await plant(user.id, 'live', live, LIVE);
    const cookie = `__hv_device=${await seedProof(user, false)}`;

    for (let i = 0; i < MAX_DEVICE_PROOF_FAILURES + 2; i += 1) {
      expectOutdated(await signIn(user, {}, cookie));
    }

    expect((await DeviceProof.findOne({ userId: user.id }).lean())?.failures).toBe(0);
    expect(await passwordState(user)).toEqual({ attempts: 0, locked: false });
  });

  it('leave an unlock link’s single-use proof for the client that can use it, lockout or not', async () => {
    const user = await createTestUser();
    await plant(user.id, 'live', live, LIVE);
    const cookie = `__hv_device=${await seedProof(user, true)}`;
    await lockPassword(user);

    // Beside a right password the proof still proves the browser: the owner reads the
    // remedy, not "wrong password", and gets no mail about a stranger's right guess.
    for (let i = 0; i < MAX_DEVICE_PROOF_FAILURES + 2; i += 1) {
      expectOutdated(await signIn(user, {}, cookie));
    }
    await settleTrackedJobs();
    expect(relay.sent).toEqual([]);
    expect(
      await DeviceProof.find({ userId: user.id }).select('singleUse failures -_id').lean(),
    ).toEqual([{ singleUse: true, failures: 0 }]);

    expect((await signIn(user, NEW_CLIENT, cookie)).status).toBe(200);
    expect(await DeviceProof.countDocuments({ userId: user.id, singleUse: true })).toBe(0);
  });

  it('are not told apart from a wrong password while the account is locked for strangers', async () => {
    const user = await createTestUser();
    await plant(user.id, 'live', live, LIVE);
    await lockPassword(user);

    const res = await signIn(user);

    expect([res.status, res.body.message, res.body.data]).toEqual([
      401,
      'Invalid email or password',
      undefined,
    ]);
  });

  it('come after the unverified-address answer', async () => {
    const user = await createTestUser({ emailVerified: false });
    await plant(user.id, 'live', live, LIVE);

    const res = await signIn(user);

    expect([res.status, res.body.data]).toEqual([401, { reason: 'email_not_verified' }]);
  });
});

describe('a registration in the bound form', () => {
  it('stores the wrapper with its binding, and the first sign-in hands both back', async () => {
    const email = `bound-${crypto.randomUUID()}@example.com`;
    const wrapper = opaque('registered');
    const binding = { epochId: LIVE.epochId, generation: 0 };

    const res = await post('/auth/register', {
      email,
      authHash: 'registered-auth-hash',
      encryptedVaultKey: wrapper.encrypted,
      vaultKeyTag: wrapper.tag,
      vaultKeyBinding: { ...binding, iv: wrapper.iv },
      kdfIterations: 600_000,
      kdfAlgorithm: 'PBKDF2-SHA256',
      encryptionVersion: 1,
    });
    expect(res.status, JSON.stringify(res.body)).toBe(201);

    const row = await mongoose.connection.collection('users').findOne({ email });
    expect(row).toMatchObject({
      encryptedVaultKey: wrapper.encrypted,
      vaultKeyIv: wrapper.iv,
      vaultKeyTag: wrapper.tag,
    });
    expect(row?.['vaultKeyBinding']).toEqual({ ...binding, iv: wrapper.iv });
    await User.updateOne({ email }, { $set: { emailVerified: true } });
    const login = await post('/auth/login', {
      email,
      authHash: 'registered-auth-hash',
      ...NEW_CLIENT,
    });
    expect(login.body.data.vaultKeyIv).toBe(wrapper.iv);
    expect(login.body.data.vaultKeyBinding).toEqual(binding);
  });
});
