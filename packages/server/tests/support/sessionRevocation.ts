/**
 * The cast of the session-revocation suites: browsers that refresh, every request
 * that ends sessions, and a refresh held between its claim and its successor.
 *
 * A session is a token FAMILY: every refresh spends one row of `refresh_tokens` and
 * stores the next under the same `familyId`. What the suites ask is always what a
 * browser would find out, whether its cookie still refreshes.
 */
import { expect, vi } from 'vitest';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { CryptoManager } from '@hiprax/crypto';
import { Secret, TOTP } from 'otpauth';
import app from '../../src/app.js';
import { runEndSessionsCli } from '../../src/cli/endSessionsCli.js';
import { RefreshToken } from '../../src/models/RefreshToken.js';
import { User } from '../../src/models/User.js';
import { hashToken } from '../../src/utils/token.js';
import {
  authHeader,
  createTestUser,
  deriveTestPurposeKey,
  generateStateHash,
  getCsrf,
  type TestUser,
} from '../helpers.js';
import { captureIo } from './operatorCommand.js';
import { gate, untilParked } from './parking.js';

const API = '/api/v1';
const DAY_MS = 24 * 60 * 60 * 1000;
const cryptoManager = new CryptoManager();
const twoFactorKey = process.env['SESSION_SECRET'] ?? 'TestSessionSecret4Testing!!12345';

export interface Session {
  /** The `_id` the Sessions page lists. */
  id: string;
  /** The raw cookie value. */
  token: string;
  familyId: string;
}

/** Stores one session of `userId`, as a sign-in on another device would. */
export async function seedSession(
  userId: string,
  fields: { familyId?: string; expiresAt?: Date; usedAt?: Date } = {},
): Promise<Session> {
  const token = crypto.randomBytes(64).toString('hex');
  const familyId = fields.familyId ?? crypto.randomUUID();
  const row = await RefreshToken.create({
    userId,
    tokenHash: hashToken(token),
    deviceInfo: { userAgent: 'another-device', ip: '10.0.0.7', fingerprint: 'another' },
    expiresAt: new Date(Date.now() + 7 * DAY_MS),
    ...fields,
    familyId,
  });
  return { id: String(row._id), token, familyId };
}

/** The session whose current cookie is `token`. */
export async function sessionOf(token: string): Promise<Session> {
  const row = await RefreshToken.findOne({ tokenHash: hashToken(token) }).lean();
  if (!row) throw new Error('no stored session carries this cookie');
  return { id: String(row._id), token, familyId: row.familyId };
}

/** A browser that holds `token` asks for a new access token. */
export async function refreshWith(token: string): Promise<request.Response> {
  const agent = request.agent(app);
  const cookie = `refreshToken=${token}`;
  const csrf = await getCsrf(agent, cookie);
  return agent
    .post(`${API}/auth/refresh`)
    .set('x-csrf-token', csrf.token)
    .set('Cookie', `${csrf.cookie}; ${cookie}`);
}

/** The cookie a refresh answered with. */
export function renewedCookie(res: request.Response): string {
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  const cookies = ([] as string[]).concat(res.headers['set-cookie'] ?? []);
  const value = cookies.map((c) => /^refreshToken=([^;]+)/.exec(c)?.[1]).find(Boolean);
  if (value === undefined) throw new Error('the refresh set no cookie');
  return value;
}

/** Refreshes `token` and returns the cookie that replaces it. */
export async function renew(token: string): Promise<string> {
  return renewedCookie(await refreshWith(token));
}

export async function expectStillRefreshes(token: string): Promise<void> {
  const res = await refreshWith(token);
  expect(res.status, JSON.stringify(res.body)).toBe(200);
}

/** `token` is refused, with `code`. */
export async function expectEnded(token: string, code = 'TOKEN_INVALID'): Promise<void> {
  const res = await refreshWith(token);
  expect({ status: res.status, message: res.body.message as unknown }).toEqual({
    status: 401,
    message: code,
  });
}

/** How many rows of `where` could still be exchanged for a session. */
export function liveRows(where: { userId: string; familyId?: string }): Promise<number> {
  return RefreshToken.countDocuments({
    ...where,
    usedAt: null,
    expiresAt: { $gt: new Date() },
  }).exec();
}

interface Send {
  method: 'post' | 'put' | 'delete';
  path: string;
  /** The refresh cookie of the browser that sends it, if it holds one. */
  cookie: string | undefined;
  body?: Record<string, unknown>;
}

/** Sends one state-changing request as `user`, from a browser holding `cookie`. */
export async function sendAs(
  user: TestUser,
  { method, path, cookie, body }: Send,
): Promise<request.Response> {
  const agent = request.agent(app);
  const refresh = cookie === undefined ? undefined : `refreshToken=${cookie}`;
  const csrf = await getCsrf(agent, refresh);
  return agent[method](`${API}${path}`)
    .set('Authorization', authHeader(user.accessToken))
    .set('x-csrf-token', csrf.token)
    .set('Cookie', [csrf.cookie, refresh].filter(Boolean).join('; '))
    .send(body);
}

const NEW_CREDENTIAL = {
  newEncryptedVaultKey: 'new-encrypted-vault-key',
  newVaultKeyIv: 'new-vault-key-iv',
  newVaultKeyTag: 'new-vault-key-tag',
};

/** The owner ends one session on the Sessions page, by the id listed there. */
export function revokeSession(
  owner: TestUser,
  cookie: string | undefined,
  id: string,
): Promise<request.Response> {
  return sendAs(owner, { method: 'delete', path: `/user/sessions/${id}`, cookie });
}

export function signOut(owner: TestUser, cookie: string | undefined): Promise<request.Response> {
  return sendAs(owner, { method: 'post', path: '/auth/logout', cookie });
}

export function signOutEverywhere(
  owner: TestUser,
  cookie: string | undefined,
): Promise<request.Response> {
  return sendAs(owner, { method: 'post', path: '/auth/logout-all', cookie });
}

/** Puts a finished authenticator on the account and turns two-factor sign-in off. */
export async function disableTwoFactor(
  owner: TestUser,
  cookie: string | undefined,
): Promise<request.Response> {
  const secret = new Secret();
  await User.updateOne(
    { _id: owner.id },
    {
      $set: {
        twoFactorEnabled: true,
        twoFactorSecret: cryptoManager.encryptTextSync(secret.base32, twoFactorKey),
      },
    },
  );
  return sendAs(owner, {
    method: 'delete',
    path: '/user/2fa',
    cookie,
    body: { password: owner.rawPassword, code: new TOTP({ secret }).generate() },
  });
}

/** Completes a set-up begun with the master password: two-factor sign-in goes on. */
export async function enableTwoFactor(
  owner: TestUser,
  cookie: string | undefined,
): Promise<request.Response> {
  const secret = new Secret();
  await User.updateOne(
    { _id: owner.id },
    {
      $set: {
        pendingTwoFactorSecret: cryptoManager.encryptTextSync(secret.base32, twoFactorKey),
        pendingTwoFactorExpiry: new Date(Date.now() + 10 * 60 * 1000),
      },
    },
  );
  return sendAs(owner, {
    method: 'post',
    path: '/user/2fa/verify',
    cookie,
    body: { code: new TOTP({ secret }).generate() },
  });
}

export function changePassword(
  owner: TestUser,
  cookie: string | undefined,
): Promise<request.Response> {
  return sendAs(owner, {
    method: 'put',
    path: '/user/change-password',
    cookie,
    body: {
      currentAuthHash: owner.rawPassword,
      newAuthHash: 'the-new-auth-hash',
      vaultKeyVersion: 0,
      ...NEW_CREDENTIAL,
    },
  });
}

/** Follows a reset link mailed for the credential stored now. */
export async function resetPassword(
  owner: TestUser,
  cookie: string | undefined,
): Promise<request.Response> {
  const stored = await User.findById(owner.id).select('+authHash').lean();
  const token = jwt.sign(
    {
      userId: owner.id,
      purpose: 'password_reset',
      stateHash: generateStateHash(stored!.authHash),
    },
    deriveTestPurposeKey('password_reset'),
    { algorithm: 'HS256', expiresIn: '1h' },
  );
  return sendAs(owner, {
    method: 'post',
    path: '/auth/reset-password',
    cookie,
    body: { token, email: owner.email, newAuthHash: 'the-reset-auth-hash', ...NEW_CREDENTIAL },
  });
}

/** Every request that ends sessions, aimed at `victim` by the owner of the account. */
export interface Ending {
  what: string;
  /** Whether the session of the browser that asks survives. */
  sparesCaller: boolean;
  run: (owner: TestUser, victim: Session) => Promise<Pick<request.Response, 'status' | 'body'>>;
}

/** The operator ends the sessions of one account from the command line, as an answer. */
async function runCommand(owner: TestUser): Promise<{ status: number; body: unknown }> {
  const io = captureIo();
  const exitCode = await runEndSessionsCli(['--email', owner.email], io);
  return { status: exitCode === 0 ? 200 : 500, body: { out: io.out, err: io.err } };
}

export const ENDINGS: Record<
  'revoke' | 'signOut' | 'everywhere' | 'disable' | 'enable' | 'change' | 'reset' | 'command',
  Ending
> = {
  revoke: {
    what: 'ending it on the Sessions page',
    sparesCaller: true,
    run: (owner, victim) => revokeSession(owner, owner.refreshToken, victim.id),
  },
  signOut: {
    // The victim is the caller's own session: another tab, or a copy of its cookie.
    what: 'signing out of it',
    sparesCaller: true,
    run: (owner, victim) => signOut(owner, victim.token),
  },
  everywhere: {
    what: 'log out everywhere',
    sparesCaller: true,
    run: (owner) => signOutEverywhere(owner, owner.refreshToken),
  },
  disable: {
    what: 'turning two-factor sign-in off',
    sparesCaller: true,
    run: (owner) => disableTwoFactor(owner, owner.refreshToken),
  },
  enable: {
    what: 'turning two-factor sign-in on',
    sparesCaller: true,
    run: (owner) => enableTwoFactor(owner, owner.refreshToken),
  },
  change: {
    what: 'a master-password change',
    sparesCaller: false,
    run: (owner) => changePassword(owner, owner.refreshToken),
  },
  reset: {
    what: 'a master-password reset',
    sparesCaller: false,
    run: (owner) => resetPassword(owner, undefined),
  },
  command: {
    what: "the operator's end-sessions command",
    sparesCaller: false,
    run: (owner) => runCommand(owner),
  },
};

export interface HeldRefresh {
  /** Lets the refresh store its successor. */
  release: () => void;
  /** Its answer, once released. */
  answer: Promise<request.Response>;
}

/**
 * Refreshes `victim` and holds the request after it has claimed its row and before it
 * stores the successor: the moment in which a revocation used to miss it.
 */
export async function holdRefresh(victim: Session): Promise<HeldRefresh> {
  const claimed = gate();
  const released = gate();
  const realCreate = RefreshToken.create.bind(RefreshToken) as (
    ...args: unknown[]
  ) => Promise<unknown>;
  let held = false;
  vi.spyOn(RefreshToken, 'create').mockImplementation((async (...args: unknown[]) => {
    const [first] = ([] as { familyId?: string }[]).concat(args[0] as { familyId?: string });
    if (!held && first?.familyId === victim.familyId) {
      held = true;
      claimed.open();
      await released.opened;
    }
    return realCreate(...args);
  }) as never);
  const answer = refreshWith(victim.token);
  await untilParked(claimed.opened, answer, 'refresh');
  return { release: released.open, answer };
}

export interface Scene {
  owner: TestUser;
  /** The session the owner wants ended. */
  victim: Session;
  /**
   * Somebody else's session, stored under the SAME family id as the victim's: only the
   * account in the filter keeps it apart.
   */
  neighbour: Session;
}

export async function setScene(): Promise<Scene> {
  const owner = await createTestUser();
  const other = await createTestUser();
  const victim = await seedSession(owner.id);
  const neighbour = await seedSession(other.id, { familyId: victim.familyId });
  return { owner, victim, neighbour };
}

/** Nobody but the sessions that were to go has been signed out. */
export async function expectBystandersSignedIn(ending: Ending, scene: Scene): Promise<void> {
  await expectStillRefreshes(scene.neighbour.token);
  if (ending.sparesCaller) await expectStillRefreshes(scene.owner.refreshToken);
  else await expectEnded(scene.owner.refreshToken);
}
