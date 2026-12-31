/**
 * Which sessions a request that ends sessions really ends, on both topologies
 * (SEC-28, SEC-08, SEC-32).
 *
 * A session is a token family, and the row a page or a cookie names is only the
 * member it knew: a session that has renewed since has another row and the same
 * family. "All others" spares the family of the browser that asks only while that
 * browser's own row is live. A spent one means somebody else has renewed a copy of
 * its cookie, inside that same family: the family then goes, except the spent row
 * itself, which can no longer refresh and whose next use is what reports the theft.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import mongoose from 'mongoose';
import type request from 'supertest';
import { BACKUP_CODES_COUNT, type AuditAction } from '@hvault/shared';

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
    config: { ...actual.config, SMTP_HOST: 'smtp.sessions.test', SMTP_USER: 'u', SMTP_PASS: 'p' },
  };
});

import { AuditLog } from '../src/models/AuditLog.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { TrustedDevice } from '../src/models/TrustedDevice.js';
import { User } from '../src/models/User.js';
import { createModuleLogger } from '../src/utils/logger.js';
import { hashToken } from '../src/utils/token.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { createTestUser, type TestUser } from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import { expectReadFromPrimary, recordReads, type RecordedRead } from './support/primaryReads.js';
import { settleTrackedJobs } from './support/trackedJobs.js';
import {
  changePassword,
  disableTwoFactor,
  enableTwoFactor,
  expectEnded,
  expectStillRefreshes,
  liveRows,
  refreshWith,
  renew,
  resetPassword,
  revokeSession,
  seedSession,
  sessionOf,
  signOut,
  signOutEverywhere,
} from './support/sessionRevocation.js';

type OthersEnding = (owner: TestUser, cookie: string | undefined) => Promise<request.Response>;

/** The three requests that end every session but the caller's. */
const OTHERS: [string, OthersEnding][] = [
  ['log out everywhere', signOutEverywhere],
  ['turning two-factor sign-in off', disableTwoFactor],
  ['turning two-factor sign-in on', enableTwoFactor],
];

function defineRevocationCases(transactional: boolean): void {
  let owner: TestUser;

  beforeAll(() => {
    expect(supportsTransactions(mongoose.connection)).toBe(transactional);
  });

  beforeEach(async () => {
    owner = await createTestUser();
    transport.sent.length = 0;
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await settleTrackedJobs();
  });

  async function expectOk(answer: Promise<request.Response>): Promise<request.Response> {
    const res = await answer;
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    return res;
  }

  function audits(action: AuditAction): Promise<{ metadata?: unknown }[]> {
    return AuditLog.find({ userId: owner.id, action }).lean().exec();
  }

  /**
   * The caller's row was asked for on the primary, and inside the transaction that
   * deletes where there is one: judged outside it, the row and the delete could belong
   * to two different states of the account. How often is not asserted, because the
   * driver may run a transaction again.
   */
  function expectCallerJudgedWithTheDelete(reads: readonly RecordedRead[]): void {
    const fields = 'expiresAt familyId usedAt';
    expectReadFromPrimary(reads, 'RefreshToken', fields);
    const judged = reads
      .filter((read) => read.model === 'RefreshToken' && read.fields === fields)
      .map((read) => read.inTransaction ?? false);
    expect([...new Set(judged)]).toEqual([transactional]);
  }

  /** The owner's own next refresh is what tells them that their cookie was copied. */
  async function expectTheftReported(spentCookie: string): Promise<void> {
    expect(await audits('token_reuse_detected')).toHaveLength(0);
    await expectEnded(spentCookie, 'TOKEN_REUSE_DETECTED');
    await settleTrackedJobs();
    expect(await audits('token_reuse_detected')).toHaveLength(1);
    expect(
      transport.sent.filter((mail) => mail.subject.startsWith('A copied H-Vault session')),
    ).toEqual([expect.objectContaining({ to: owner.email })]);
    expect(await RefreshToken.countDocuments({ userId: owner.id })).toBe(0);
  }

  describe('ending one session on the Sessions page', () => {
    it('ends the session behind a listed id although it has renewed since', async () => {
      const device = await seedSession(owner.id);
      const elsewhere = await createTestUser();
      const neighbour = await seedSession(elsewhere.id, { familyId: device.familyId });
      const renewed = await renew(await renew(device.token));

      await expectOk(revokeSession(owner, owner.refreshToken, device.id));

      await expectEnded(renewed);
      expect(
        await RefreshToken.countDocuments({ userId: owner.id, familyId: device.familyId }),
      ).toBe(0);
      await expectStillRefreshes(owner.refreshToken);
      await expectStillRefreshes(neighbour.token);
      expect(await audits('session_revoke')).toEqual([
        expect.objectContaining({ metadata: { sessionId: device.id } }),
      ]);
    });

    it('answers 404, and records nothing, for a session that is already over', async () => {
      const device = await seedSession(owner.id);
      const realDeleteMany = RefreshToken.deleteMany.bind(RefreshToken) as (
        ...args: unknown[]
      ) => Promise<unknown>;
      // Another request ends it between this one's look and its delete.
      const race = vi.spyOn(RefreshToken, 'deleteMany').mockImplementation((async (
        ...args: unknown[]
      ) => {
        await RefreshToken.collection.deleteMany({ familyId: device.familyId });
        return realDeleteMany(...args);
      }) as never);

      const res = await revokeSession(owner, owner.refreshToken, device.id);

      expect(race).toHaveBeenCalled();
      expect({ status: res.status, message: res.body.message as unknown }).toEqual({
        status: 404,
        message: 'Session not found',
      });
      expect(await audits('session_revoke')).toHaveLength(0);
      vi.restoreAllMocks();
      await expectStillRefreshes(owner.refreshToken);
    });

    it('asks the PRIMARY which session the id and the cookie name', async () => {
      const device = await seedSession(owner.id);
      const reads = recordReads();

      await expectOk(revokeSession(owner, owner.refreshToken, device.id));

      expectReadFromPrimary(reads, 'RefreshToken', 'familyId');
      expectCallerJudgedWithTheDelete(reads);
    });

    it("ends a thief's session opened with a copy of the caller's cookie, and the theft is still reported", async () => {
      const thief = await renew(owner.refreshToken);

      await expectOk(revokeSession(owner, owner.refreshToken, (await sessionOf(thief)).id));

      await expectEnded(thief);
      await expectTheftReported(owner.refreshToken);
    });

    it("leaves the caller's own family alone when it ends another one", async () => {
      const device = await seedSession(owner.id);
      const own = await sessionOf(owner.refreshToken);
      const renewed = await renew(owner.refreshToken);

      // The caller's cookie is spent, and it names another family than the ended one.
      await expectOk(revokeSession(owner, owner.refreshToken, device.id));

      await expectEnded(device.token);
      expect(await RefreshToken.countDocuments({ userId: owner.id, familyId: own.familyId })).toBe(
        2,
      );
      await expectStillRefreshes(renewed);
    });

    it("ends the whole family when the ended row is the caller's own spent one", async () => {
      const own = await sessionOf(owner.refreshToken);
      const renewed = await renew(owner.refreshToken);

      await expectOk(revokeSession(owner, owner.refreshToken, own.id));

      expect(await RefreshToken.countDocuments({ userId: owner.id })).toBe(0);
      await expectEnded(renewed);
    });

    it("ends the caller too when the ended session is the caller's own", async () => {
      const own = await sessionOf(owner.refreshToken);
      const current = await renew(owner.refreshToken);

      await expectOk(revokeSession(owner, current, own.id));

      expect(await RefreshToken.countDocuments({ userId: owner.id })).toBe(0);
      await expectEnded(current);
    });
  });

  describe('signing out', () => {
    it('ends the family of a cookie that somebody else has renewed', async () => {
      const device = await seedSession(owner.id);
      const thief = await renew(owner.refreshToken);

      const res = await expectOk(signOut(owner, owner.refreshToken));

      await expectEnded(thief);
      expect(await RefreshToken.countDocuments({ userId: owner.id })).toBe(1);
      const cookies = ([] as string[]).concat(res.headers['set-cookie'] ?? []);
      expect(cookies.some((c) => /^refreshToken=;/.test(c))).toBe(true);
      await expectStillRefreshes(device.token);
    });
  });

  describe.each(OTHERS)('%s', (_what, endOthers) => {
    it('ends every other session of the account and keeps the caller signed in', async () => {
      const passwordOnly = await seedSession(owner.id);
      const other = await createTestUser();

      await expectOk(endOthers(owner, owner.refreshToken));

      await expectEnded(passwordOnly.token);
      await expectStillRefreshes(owner.refreshToken);
      await expectStillRefreshes(other.refreshToken);
    });

    it('ends a copied session that was renewed, and the theft is still reported', async () => {
      const thief = await renew(await renew(owner.refreshToken));

      await expectOk(endOthers(owner, owner.refreshToken));

      expect(await liveRows({ userId: owner.id })).toBe(0);
      // The caller's own spent row, alone: the rest of its family is gone.
      expect(
        (await RefreshToken.find({ userId: owner.id }).lean()).map((r) => r.tokenHash),
      ).toEqual([hashToken(owner.refreshToken)]);
      await expectEnded(thief);
      await expectTheftReported(owner.refreshToken);
    });

    it("keeps a spent row of the caller's whose own time is over as well", async () => {
      const thief = await renew(owner.refreshToken);
      await RefreshToken.updateOne(
        { tokenHash: hashToken(owner.refreshToken) },
        { $set: { expiresAt: new Date(Date.now() - 1000) } },
      );

      await expectOk(endOthers(owner, owner.refreshToken));

      await expectEnded(thief);
      await expectTheftReported(owner.refreshToken);
    });

    it("keeps the spent rows of the caller's live session, so an old copy is still recognised", async () => {
      const current = await renew(owner.refreshToken);

      await expectOk(endOthers(owner, current));

      await expectTheftReported(owner.refreshToken);
      await expectEnded(current);
    });

    it.each([
      ['no cookie', () => Promise.resolve(undefined)],
      ['a cookie no session stores', () => Promise.resolve('never-issued')],
      [
        "another account's live cookie of the same family id",
        async (familyId: string) =>
          (await seedSession((await createTestUser()).id, { familyId })).token,
      ],
      [
        'an expired cookie of the same family',
        async (familyId: string) =>
          (await seedSession(owner.id, { familyId, expiresAt: new Date(Date.now() - 1000) })).token,
      ],
    ])('spares nothing for a caller with %s', async (_cookie, cookieFor) => {
      const { familyId } = await sessionOf(owner.refreshToken);
      const cookie = await cookieFor(familyId);

      await expectOk(endOthers(owner, cookie));

      expect(await RefreshToken.countDocuments({ userId: owner.id })).toBe(0);
      await expectEnded(owner.refreshToken);
      // A foreign cookie is not the caller's to end.
      expect(await RefreshToken.countDocuments({ familyId, userId: { $ne: owner.id } })).toBe(
        _cookie.startsWith('another') ? 1 : 0,
      );
    });
  });

  it('log out everywhere asks the PRIMARY whether the caller still holds a live session', async () => {
    // A lagging secondary could show a cookie that was renewed elsewhere as live, and
    // the renewed copy would be spared with it.
    const reads = recordReads();

    await expectOk(signOutEverywhere(owner, owner.refreshToken));

    expectCallerJudgedWithTheDelete(reads);
  });

  it('log out everywhere records how many sessions it ended, once each', async () => {
    await seedSession(owner.id);
    await seedSession(owner.id);
    if (transactional) {
      // A commit that fails in passing takes the deletes back, and the driver runs the
      // transaction again: the first run's count belongs to nothing that happened.
      vi.spyOn(mongoose.mongo.ClientSession.prototype, 'commitTransaction').mockImplementationOnce(
        async function (this: mongoose.ClientSession) {
          await this.abortTransaction();
          throw new mongoose.mongo.MongoServerError({
            message: 'a transient failure',
            errorLabels: ['TransientTransactionError'],
          });
        },
      );
    }

    await expectOk(signOutEverywhere(owner, owner.refreshToken));

    expect(await audits('session_revoke')).toEqual([
      expect.objectContaining({ metadata: { sessionsRevoked: 2, trustedDevicesRevoked: 0 } }),
    ]);
  });

  it.each<[string, OthersEnding]>([
    ['a master-password change', changePassword],
    ['a master-password reset', resetPassword],
  ])('%s ends every session: a copied cookie too, renewed or not', async (_what, replace) => {
    const device = await seedSession(owner.id);
    const { familyId } = await sessionOf(owner.refreshToken);
    const renewed = await renew(owner.refreshToken);
    const unrenewed = await seedSession(owner.id, { familyId });

    // The cookie that asks is live: the caller is not spared either.
    await expectOk(replace(owner, unrenewed.token));

    expect(await RefreshToken.countDocuments({ userId: owner.id })).toBe(0);
    for (const cookie of [device.token, renewed, unrenewed.token, owner.refreshToken]) {
      await expectEnded(cookie);
    }
  });

  describe('turning two-factor sign-in on', () => {
    it.each([
      ['the other sessions', RefreshToken],
      ['the trusted devices', TrustedDevice],
    ])('still shows the backup codes when ending %s fails, and says so', async (_what, model) => {
      const device = await seedSession(owner.id);
      vi.spyOn(model as typeof RefreshToken, 'deleteMany').mockRejectedValue(
        new Error('connection reset') as never,
      );
      const logged = vi.spyOn(createModuleLogger('user-controller'), 'error');

      const res = await expectOk(enableTwoFactor(owner, owner.refreshToken));

      // The answer was a 200, so this line is all the operator has to find the cause.
      expect(logged.mock.calls).toEqual([
        [
          '2FA was enabled, but not every other session could be ended',
          { userId: owner.id, error: 'connection reset' },
        ],
      ]);

      expect(res.body.data).toEqual({
        backupCodes: expect.any(Array) as unknown,
        otherSessionsEnded: false,
      });
      expect(res.body.data.backupCodes).toHaveLength(BACKUP_CODES_COUNT);
      expect(res.body.message).toBe(
        'Two-factor authentication enabled, but your other devices could not be signed out',
      );
      expect((await User.findById(owner.id).lean())?.twoFactorEnabled).toBe(true);
      expect(await audits('2fa_enable')).toHaveLength(1);
      vi.restoreAllMocks();
      // What the message says is true: a session it failed to end is still there.
      expect((await refreshWith(device.token)).status).toBe(model === RefreshToken ? 200 : 401);
    });

    it('says nothing about the other devices when they were signed out', async () => {
      const res = await expectOk(enableTwoFactor(owner, owner.refreshToken));

      expect(Object.keys(res.body.data as object)).toEqual(['backupCodes']);
      expect(res.body.message).toBe('Two-factor authentication enabled');
    });
  });
}

describe('which sessions a revocation ends (standalone server)', () => {
  defineRevocationCases(false);
});

describe('which sessions a revocation ends (replica set)', () => {
  useReplicaSetConnection({ timeoutMs: 120_000 });

  defineRevocationCases(true);

  it.each([
    ['worked', 200],
    ['failed', 500],
  ])('gives the database session back when the delete %s', async (outcome, status) => {
    // One left open per sign-out would pile up in the driver and on the server.
    const owner = await createTestUser();
    const opened = vi.spyOn(mongoose, 'startSession');
    if (outcome === 'failed') {
      vi.spyOn(RefreshToken, 'deleteMany').mockRejectedValueOnce(
        new Error('connection reset') as never,
      );
    }

    expect((await signOutEverywhere(owner, owner.refreshToken)).status).toBe(status);

    const sessions = await Promise.all(
      opened.mock.results.map((result) => result.value as Promise<mongoose.ClientSession>),
    );
    vi.restoreAllMocks();
    expect(sessions.map((session) => session.hasEnded)).toEqual([true]);
  });
});
