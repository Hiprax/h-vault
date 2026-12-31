/**
 * Ending a session that is renewing at that very moment (SEC-28, SEC-08), on a
 * standalone server.
 *
 * Without transactions a delete and a refresh never run into each other: the delete
 * finds the claimed row, removes it and answers, and the refresh then stores its
 * successor into a family that was just ended. So the refresh looks at its own row
 * once more after storing, and gives the successor back when the row is gone; and a
 * request that ends sessions deletes twice, for a successor stored while its first
 * delete ran.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import mongoose from 'mongoose';
import { AuditLog } from '../src/models/AuditLog.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { createTestUser } from './helpers.js';
import {
  ENDINGS,
  expectBystandersSignedIn,
  expectEnded,
  holdRefresh,
  liveRows,
  seedSession,
  setScene,
  signOutEverywhere,
  type Session,
} from './support/sessionRevocation.js';
import { expectReadFromPrimary, recordReads } from './support/primaryReads.js';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('ending a session that is renewing at that moment (standalone server)', () => {
  it('runs without transactions', () => {
    expect(supportsTransactions(mongoose.connection)).toBe(false);
  });

  it.each(Object.values(ENDINGS))(
    '$what: a refresh that finishes afterwards is refused and leaves no session',
    async (ending) => {
      const scene = await setScene();
      const refresh = await holdRefresh(scene.victim);

      const ended = await ending.run(scene.owner, scene.victim);
      const reads = recordReads();
      refresh.release();
      const res = await refresh.answer;

      expect(ended.status, JSON.stringify(ended.body)).toBe(200);
      expect({ status: res.status, message: res.body.message as unknown }).toEqual({
        status: 401,
        message: 'TOKEN_INVALID',
      });
      expect(res.body.data).toBeUndefined();
      // The look that found its row gone: a lagging secondary would still show it.
      expectReadFromPrimary(reads, 'RefreshToken', '_id');
      // The only cookie it sets is the one that clears the browser's.
      const cookies = ([] as string[]).concat(res.headers['set-cookie'] ?? []);
      expect(cookies.filter((c) => c.startsWith('refreshToken='))).toEqual([
        expect.stringMatching(/^refreshToken=;/),
      ]);
      expect(
        await RefreshToken.countDocuments({
          userId: scene.owner.id,
          familyId: scene.victim.familyId,
        }),
      ).toBe(0);
      await expectBystandersSignedIn(ending, scene);
    },
  );

  it.each(Object.values(ENDINGS))(
    '$what: a successor stored while the first delete ran goes with the second',
    async (ending) => {
      const scene = await setScene();
      const realDeleteMany = RefreshToken.deleteMany.bind(RefreshToken) as (
        ...args: unknown[]
      ) => Promise<unknown>;
      let successor: Session | undefined;
      vi.spyOn(RefreshToken, 'deleteMany').mockImplementation((async (...args: unknown[]) => {
        const result = await realDeleteMany(...args);
        successor ??= await seedSession(scene.owner.id, { familyId: scene.victim.familyId });
        return result;
      }) as never);

      const ended = await ending.run(scene.owner, scene.victim);

      expect(ended.status, JSON.stringify(ended.body)).toBe(200);
      expect(successor, 'the request deleted sessions').toBeDefined();
      await expectEnded(successor!.token);
      expect(await liveRows({ userId: scene.owner.id, familyId: scene.victim.familyId })).toBe(0);
      vi.restoreAllMocks();
      await expectBystandersSignedIn(ending, scene);
    },
  );

  it('log out everywhere counts what each of its two deletes took', async () => {
    const owner = await createTestUser();
    const { familyId } = await seedSession(owner.id);
    const realDeleteMany = RefreshToken.deleteMany.bind(RefreshToken) as (
      ...args: unknown[]
    ) => Promise<unknown>;
    vi.spyOn(RefreshToken, 'deleteMany').mockImplementationOnce((async (...args: unknown[]) => {
      const result = await realDeleteMany(...args);
      await seedSession(owner.id, { familyId });
      return result;
    }) as never);

    expect((await signOutEverywhere(owner, owner.refreshToken)).status).toBe(200);

    // The security record of the account keeps this number.
    const rows = await AuditLog.find({ userId: owner.id, action: 'session_revoke' }).lean();
    expect(rows.map((row) => row.metadata)).toEqual([
      { sessionsRevoked: 2, trustedDevicesRevoked: 0 },
    ]);
  });

  it('a refresh that cannot tell whether its session was ended hands out nothing', async () => {
    const { victim } = await setScene();
    const refresh = await holdRefresh(victim);
    const look = vi.spyOn(RefreshToken, 'exists').mockReturnValueOnce({
      read: () => Promise.reject(new Error('connection reset')),
    } as never);

    refresh.release();
    const res = await refresh.answer;

    expect(look).toHaveBeenCalledTimes(1);
    expect(res.status).toBe(500);
    expect(res.body.data).toBeUndefined();
    // Its cookie is spent, and presenting it again would read as a stolen session:
    // the browser is told to drop it.
    const cookies = ([] as string[]).concat(res.headers['set-cookie'] ?? []);
    expect(cookies.filter((c) => c.startsWith('refreshToken='))).toEqual([
      expect.stringMatching(/^refreshToken=;/),
    ]);
  });
});
