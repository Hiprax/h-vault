/**
 * Ending a session that is renewing at that very moment (SEC-28, SEC-08), on a
 * replica set.
 *
 * A refresh spends its row and stores a successor in one transaction. A plain delete
 * that meets the claimed row waits for that commit, removes the row, and never sees
 * the successor, which had not existed when the delete began: the session the owner
 * was told is over goes on. Each case holds a refresh at exactly that point, starts
 * one of the requests that end sessions, and lets the refresh finish as soon as the
 * request has run into the claimed row.
 *
 * What a browser finds is what is asserted: the successor no longer refreshes, while
 * the caller's own session and another account's still do.
 */
import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest';
import mongoose from 'mongoose';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import { gate } from './support/parking.js';
import {
  ENDINGS,
  expectBystandersSignedIn,
  expectEnded,
  holdRefresh,
  liveRows,
  renew,
  renewedCookie,
  setScene,
} from './support/sessionRevocation.js';

const WRITE_CONFLICT = 112;
const COLLECTION = 'refresh_tokens';

interface CommandStarted {
  requestId: number;
  command: Record<string, unknown>;
}
interface CommandFailed {
  requestId: number;
  failure: { code?: unknown };
}

/** Whether some operation on the tokens is waiting for a row another one has claimed. */
async function isWaitingForTheClaim(): Promise<boolean> {
  const { inprog } = (await mongoose.connection
    .db!.admin()
    .command({ currentOp: 1, writeConflicts: { $gt: 0 } })) as unknown as {
    inprog: { ns?: string }[];
  };
  return inprog.some((op) => op.ns?.endsWith(`.${COLLECTION}`) === true);
}

/**
 * Resolves once a request has run into the row the held refresh claimed: a plain write
 * waits for it, which the server reports as write conflicts of a running operation,
 * and a transaction fails at once with code 112 and is run again. The failure names no
 * collection, so it is matched to the command that started it.
 */
function watchForTheConflict(): { met: Promise<void>; stop: () => void } {
  const client = mongoose.connection.getClient();
  const onTokens = new Set<number>();
  const met = gate();
  let watching = true;
  const started = ({ requestId, command }: CommandStarted) => {
    if (Object.values(command).includes(COLLECTION)) onTokens.add(requestId);
  };
  const failed = ({ requestId, failure }: CommandFailed) => {
    if (failure.code === WRITE_CONFLICT && onTokens.has(requestId)) met.open();
  };
  client.on('commandStarted', started);
  client.on('commandFailed', failed as never);
  const poll = async () => {
    while (watching) {
      if (await isWaitingForTheClaim()) {
        met.open();
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
  };
  const polling = poll();
  return {
    met: Promise.race([met.opened, polling.then(() => met.opened)]),
    stop: () => {
      watching = false;
      client.off('commandStarted', started);
      client.off('commandFailed', failed as never);
    },
  };
}

describe('ending a session that is renewing at that moment (replica set)', () => {
  useReplicaSetConnection({ timeoutMs: 120_000, connectOptions: { monitorCommands: true } });

  beforeAll(() => {
    // Without this the cases would test the fallback for a standalone server.
    expect(supportsTransactions(mongoose.connection)).toBe(true);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each(Object.values(ENDINGS))('$what ends the renewed session too', async (ending) => {
    const scene = await setScene();
    const conflict = watchForTheConflict();
    try {
      const refresh = await holdRefresh(scene.victim);

      const ended = ending.run(scene.owner, scene.victim);
      // Whichever comes first: a request that never looks at the sessions has none to
      // run into, and its answer must not leave the refresh held for ever.
      await Promise.race([conflict.met, ended]);
      refresh.release();
      const [endedRes, refreshRes] = await Promise.all([ended, refresh.answer]);

      expect(endedRes.status, JSON.stringify(endedRes.body)).toBe(200);
      await expectEnded(renewedCookie(refreshRes));
      expect(await liveRows({ userId: scene.owner.id, familyId: scene.victim.familyId })).toBe(0);
      await expectBystandersSignedIn(ending, scene);
    } finally {
      conflict.stop();
    }
  });

  it("judges the caller's cookie again when it has to start over: one renewed by a thief meanwhile spares nobody", async () => {
    const scene = await setScene();
    const conflict = watchForTheConflict();
    try {
      const refresh = await holdRefresh(scene.victim);
      const ended = ENDINGS.everywhere.run(scene.owner, scene.victim);
      await Promise.race([conflict.met, ended]);
      // Its first look at the cookie found it live. While it waits for the held
      // refresh, a copy of that cookie is renewed.
      const thief = await renew(scene.owner.refreshToken);
      refresh.release();

      expect((await ended).status).toBe(200);
      await expectEnded(renewedCookie(await refresh.answer));
      await expectEnded(thief);
      await expectEnded(scene.owner.refreshToken, 'TOKEN_REUSE_DETECTED');
    } finally {
      conflict.stop();
    }
  });
});
