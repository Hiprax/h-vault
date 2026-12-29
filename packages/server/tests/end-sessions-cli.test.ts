/**
 * The operator's command that ends sessions (`npm run end-sessions`), driven through
 * `runEndSessionsCli` against the suite's real database, plus its entry point (SEC-35).
 *
 * New JWT secrets do not end a session: its refresh cookie is a random value that is
 * looked up by its hash. And a dump that is put back brings back every session that was
 * live when it was taken. What the command must do is therefore asserted the way a
 * browser would find out: the old cookie no longer refreshes. What it must not do is
 * touch anything else, or read a mistyped command as "everybody".
 *
 * That a session which is renewing at that very moment goes too is held by the two
 * suites every other way of ending sessions is in (`session-revocation-race`,
 * `session-revocation-standalone`).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import { runEndSessionsCli } from '../src/cli/endSessionsCli.js';
import { config } from '../src/config/index.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { Challenge } from '../src/models/Challenge.js';
import { DeviceProof } from '../src/models/DeviceProof.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { TrustedDevice } from '../src/models/TrustedDevice.js';
import { createTestUser, seedFolder, seedItem, type TestUser } from './helpers.js';
import {
  captureIo,
  runEntryPoint,
  storedRows,
  withoutConnection,
  type CapturedIo,
} from './support/operatorCommand.js';
import {
  expectEnded,
  expectStillRefreshes,
  renew,
  seedSession,
} from './support/sessionRevocation.js';

/** What the command must leave exactly as it is. */
const UNTOUCHED = ['users', 'vault_items', 'folders'] as const;
/** What it is there to delete. */
const SIGNED_IN = ['refresh_tokens', 'trusted_devices', 'device_proofs', 'challenges'] as const;

let io: CapturedIo;

beforeEach(() => {
  io = captureIo();
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** An account with a vault, two sessions, and one of everything that eases a sign-in. */
async function seedAccount(): Promise<{ user: TestUser; otherSession: string }> {
  const user = await createTestUser();
  await seedItem(user.id);
  await seedFolder(user.id);
  const { token } = await seedSession(user.id);
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
  await TrustedDevice.create({
    userId: user.id,
    tokenHash: crypto.randomUUID(),
    deviceInfo: { userAgent: 'browser', ip: '10.0.0.7', fingerprint: 'f' },
    expiresAt,
  });
  await DeviceProof.create({ userId: user.id, tokenHash: crypto.randomUUID(), expiresAt });
  await Challenge.create({ userId: user.id, jti: crypto.randomUUID(), expiresAt });
  return { user, otherSession: token };
}

/** How many rows of each kind the account still has. */
async function signedInRows(userId: string): Promise<number[]> {
  const owner = { userId: new mongoose.Types.ObjectId(userId) };
  return Promise.all(
    SIGNED_IN.map((name) => mongoose.connection.collection(name).countDocuments(owner)),
  );
}

async function commandAudit(): Promise<unknown[]> {
  const rows = await AuditLog.find({ action: 'session_revoke' }).sort({ _id: 1 }).lean();
  return rows.map(({ userId, metadata, ipAddress, userAgent }) => ({
    userId: String(userId),
    metadata,
    ipAddress,
    userAgent,
  }));
}

const auditRow = (userId: string) => ({
  userId,
  metadata: { via: 'cli' },
  ipAddress: 'system',
  userAgent: 'system/end-sessions-command',
});

describe('end-sessions --all', () => {
  it('ends every session of every account, and changes no account and no vault', async () => {
    const first = await seedAccount();
    const second = await seedAccount();
    // A renewed session: its spent row is part of it and goes with it.
    const renewed = await renew(first.otherSession);
    const before = await storedRows(UNTOUCHED);

    const code = await runEndSessionsCli(['--all'], io);

    expect(io.err).toEqual([]);
    expect(code).toBe(0);
    for (const cookie of [
      first.user.refreshToken,
      renewed,
      second.user.refreshToken,
      second.otherSession,
    ]) {
      await expectEnded(cookie);
    }
    expect(await signedInRows(first.user.id)).toEqual([0, 0, 0, 0]);
    expect(await signedInRows(second.user.id)).toEqual([0, 0, 0, 0]);
    expect(await storedRows(UNTOUCHED)).toEqual(before);
    expect(await commandAudit()).toEqual([auditRow(first.user.id), auditRow(second.user.id)]);
    expect(io.out).toEqual([
      'Ended every session of 2 accounts.',
      '  Session records: 5',
      '  Trusted devices: 2',
      '  Recognised browsers: 2',
      '  Sign-ins waiting for a second factor: 2',
      `Pages that are open now keep working until their access token expires (JWT_ACCESS_EXPIRY=${config.JWT_ACCESS_EXPIRY}), unless JWT_ACCESS_SECRET changes too.`,
    ]);
  });

  it('succeeds on a server without accounts, so that a restore can go on', async () => {
    expect(await runEndSessionsCli(['--all'], io)).toBe(0);
    expect(io.err).toEqual([]);
    expect(io.out[0]).toBe('Ended every session of 0 accounts.');
    expect(await AuditLog.countDocuments({})).toBe(0);
  });
});

describe('end-sessions --email', () => {
  it.each([
    ['--email <address>', (email: string) => ['--email', email]],
    ['--email=<address>', (email: string) => [`--email=${email}`]],
    ['an address typed in capitals', (email: string) => ['--email', email.toUpperCase()]],
  ])('%s ends the sessions of that account and of nobody else', async (_form, argv) => {
    const target = await seedAccount();
    const other = await seedAccount();
    const before = await storedRows(UNTOUCHED);

    const code = await runEndSessionsCli(argv(target.user.email), io);

    expect(io.err).toEqual([]);
    expect(code).toBe(0);
    await expectEnded(target.user.refreshToken);
    await expectEnded(target.otherSession);
    expect(await signedInRows(target.user.id)).toEqual([0, 0, 0, 0]);
    expect(await signedInRows(other.user.id)).toEqual([2, 1, 1, 1]);
    await expectStillRefreshes(other.user.refreshToken);
    expect(await storedRows(UNTOUCHED)).toEqual(before);
    expect(await commandAudit()).toEqual([auditRow(target.user.id)]);
    expect(io.out[0]).toBe(`Ended every session of ${target.user.email}.`);
    expect(io.out).toContain('  Session records: 2');
  });
});

describe('a command that does not say exactly whose sessions', () => {
  // `npm run end-sessions --email=a@b` without the `--` in front: npm keeps the option
  // for itself and runs the script with NO arguments. That must never mean everybody.
  const REFUSED: [string, string[]][] = [
    ['no argument at all', []],
    ['both options', ['--all', '--email', 'a@example.org']],
    ['both options, the other way round', ['--email', 'a@example.org', '--all']],
    ['both options in one-word form', ['--email=a@example.org', '--all']],
    ['--email without a value', ['--email']],
    ['--email with an empty value', ['--email', '']],
    ['--email= with nothing behind it', ['--email=']],
    ['two addresses', ['--email', 'a@example.org', 'b@example.org']],
    ['--email twice', ['--email=a@example.org', '--email=b@example.org']],
    ['an address without its option', ['a@example.org']],
    ['--all with something behind it', ['--all', 'a@example.org']],
    ['--all twice', ['--all', '--all']],
    ['--all with a value', ['--all=true']],
    ['an unknown option', ['--everyone']],
    ['an unknown option before a known one', ['--dry-run', '--all']],
    ['an option that only begins like one', ['--emails=a@example.org']],
    ['--help beside another option', ['--all', '--help']],
    ['--help beside an unknown option', ['--everyone', '--help']],
  ];

  it.each(REFUSED)('is refused with the usage and deletes nothing: %s', async (_what, argv) => {
    const { user } = await seedAccount();
    const before = await storedRows([...UNTOUCHED, ...SIGNED_IN]);

    const code = await runEndSessionsCli(argv, io);

    expect(code).toBe(1);
    expect(io.out).toEqual([]);
    expect(io.err.join('\n')).toMatch(/^Usage: end-sessions \(--email <address> \| --all\)/);
    expect(await storedRows([...UNTOUCHED, ...SIGNED_IN])).toEqual(before);
    expect(await commandAudit()).toEqual([]);
    await expectStillRefreshes(user.refreshToken);
  });

  it.each([
    ['is no address', 'somebody', 'Not an e-mail address: somebody'],
    ['is the other option', '--all', 'Not an e-mail address: --all'],
    [
      'belongs to no account',
      'nobody@example.org',
      'No account has the address nobody@example.org. No session was ended.',
    ],
  ])(
    'is refused with the reason and deletes nothing when the value %s',
    async (_w, value, reason) => {
      await seedAccount();
      const before = await storedRows([...UNTOUCHED, ...SIGNED_IN]);

      const code = await runEndSessionsCli(['--email', value], io);

      expect(code).toBe(1);
      expect(io.out).toEqual([]);
      expect(io.err).toEqual([reason]);
      expect(await storedRows([...UNTOUCHED, ...SIGNED_IN])).toEqual(before);
      expect(await commandAudit()).toEqual([]);
    },
  );

  it.each(['--help', '-h'])('prints the usage for %s alone and deletes nothing', async (option) => {
    const { user } = await seedAccount();

    expect(await runEndSessionsCli([option], io)).toBe(0);
    // What it deletes, what it leaves, and the `--` without which npm keeps the options.
    expect(io.out.join('\n').split('\n')).toEqual([
      'Usage: end-sessions (--email <address> | --all)',
      '',
      'Signs one account, or every account, out of every browser: deletes its sessions, its',
      'trusted devices, its recognised browsers and its sign-ins waiting for a second factor.',
      'Accounts and vaults stay as they are.',
      '',
      'Through npm, put -- in front of the options, or npm keeps them for itself:',
      '  npm run end-sessions -w packages/server -- --all',
    ]);
    expect(io.err).toEqual([]);
    expect(await signedInRows(user.id)).toEqual([2, 1, 1, 1]);
  });
});

describe('what goes first', () => {
  it('ends the sessions after everything that can still turn into one', async () => {
    // The other way round, a sign-in that completes in between keeps its session.
    const { user } = await seedAccount();
    const order: string[] = [];
    for (const model of [Challenge, TrustedDevice, DeviceProof, RefreshToken]) {
      const real = (model.deleteMany as (...a: unknown[]) => unknown).bind(model);
      vi.spyOn(model, 'deleteMany').mockImplementation(((...args: unknown[]) => {
        order.push(model.collection.name);
        return real(...args);
      }) as never);
    }

    expect(await runEndSessionsCli(['--email', user.email], io)).toBe(0);

    const firstSession = order.indexOf('refresh_tokens');
    expect(new Set(order.slice(0, firstSession))).toEqual(
      new Set(['challenges', 'trusted_devices', 'device_proofs']),
    );
    expect(new Set(order.slice(firstSession))).toEqual(new Set(['refresh_tokens']));
  });
});

describe('when something fails', () => {
  it('says what was already ended when the record of it cannot be written', async () => {
    const { user } = await seedAccount();
    vi.spyOn(AuditLog, 'insertMany').mockRejectedValueOnce(new Error('disk full') as never);

    const code = await runEndSessionsCli(['--email', user.email], io);

    expect(code).toBe(1);
    expect(io.out).toEqual([]);
    expect(io.err).toEqual([
      'Stopped by an error: disk full',
      'Finished for 0 of 1 account. Deleted until then, at least:',
      '  Session records: 2',
      '  Trusted devices: 1',
      '  Recognised browsers: 1',
      '  Sign-ins waiting for a second factor: 1',
      'Run the same command again: what has ended stays ended.',
    ]);
    await expectEnded(user.refreshToken);
  });

  it('stops at the account it could not finish, and a second run ends the rest', async () => {
    const first = await seedAccount();
    const second = await seedAccount();
    const real = RefreshToken.deleteMany.bind(RefreshToken) as (...a: unknown[]) => unknown;
    const spy = vi.spyOn(RefreshToken, 'deleteMany').mockImplementation(((
      filter: { userId: unknown },
      ...rest: unknown[]
    ) => {
      if (String(filter.userId) === second.user.id) throw new Error('connection reset');
      return real(filter, ...rest);
    }) as never);

    expect(await runEndSessionsCli(['--all'], io)).toBe(1);

    spy.mockRestore();
    expect(io.err.slice(0, 2)).toEqual([
      'Stopped by an error: connection reset',
      'Finished for 1 of 2 accounts. Deleted until then, at least:',
    ]);
    await expectEnded(first.user.refreshToken);
    expect(await commandAudit()).toEqual([auditRow(first.user.id)]);

    expect(await runEndSessionsCli(['--all'], captureIo())).toBe(0);
    await expectEnded(second.user.refreshToken);
  });

  it('gives the reason when it cannot reach the database', async () => {
    await withoutConnection(async ({ connect }) => {
      connect.mockRejectedValue(new Error('connect ECONNREFUSED 127.0.0.1:27017'));

      expect(await runEndSessionsCli(['--all'], io)).toBe(1);
      expect(io.out).toEqual([]);
      expect(io.err).toEqual([
        'Stopped by an error: connect ECONNREFUSED 127.0.0.1:27017',
        'No session was ended.',
      ]);
    });
  });
});

describe('the connection', () => {
  it('is opened without building indexes, because a restored database may be older than this version, and is closed', async () => {
    const { user } = await seedAccount();
    await withoutConnection(async ({ connect, disconnect }) => {
      expect(await runEndSessionsCli(['--email', user.email], io)).toBe(0);
      expect(connect).toHaveBeenCalledTimes(1);
      expect(connect).toHaveBeenCalledWith(config.MONGODB_URI, {
        serverSelectionTimeoutMS: 10_000,
        autoIndex: false,
        autoCreate: false,
      });
      expect(disconnect).toHaveBeenCalledTimes(1);
    });
  });

  it('is left alone when the process already had one', async () => {
    const disconnect = vi.spyOn(mongoose, 'disconnect');
    expect(await runEndSessionsCli(['--all'], io)).toBe(0);
    expect(disconnect).not.toHaveBeenCalled();
  });

  it('is not opened at all for a refused command', async () => {
    await withoutConnection(async ({ connect }) => {
      expect(await runEndSessionsCli([], io)).toBe(1);
      expect(await runEndSessionsCli(['--email', 'somebody'], io)).toBe(1);
      expect(connect).not.toHaveBeenCalled();
    });
  });
});

describe('the entry point', () => {
  it('runs the command with the process arguments and sets the exit code from it', async () => {
    const { exitCode, errors } = await runEntryPoint(
      () => import('../src/cli/endSessions.js'),
      ['--email', 'not-an-address'],
    );
    expect(exitCode).toBe(1);
    expect(errors).toEqual(['Not an e-mail address: not-an-address']);
  });
});
