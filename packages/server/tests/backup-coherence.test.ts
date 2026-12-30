/**
 * F11: a backup never bundles keys that cannot open its rows.
 *
 * A backup file carries the account's wrapped vault key (and the copy under the
 * backup key) next to rows sealed under that vault key. The keys were read once, at
 * the start, and the rows later, so a vault-key rotation landing in between gave a
 * file whose own keys opened nothing in it, recorded as a success and, for two of
 * the three producers, mailed. All three (`GET /backup/download`,
 * `POST /backup/trigger`, the hourly scheduler) now read their keys once from the
 * primary and read them again after the last row; a file whose keys moved is not
 * delivered.
 *
 * Every row and key here is real ciphertext, every rotation is the real endpoint,
 * and only the SMTP transport is a double. A rotation is placed at an exact point of
 * a cursor walk (`duringWalk`), never raced against a clock or a socket.
 */
import { describe, it, expect, vi, beforeAll, beforeEach, afterAll, afterEach } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import mongoose from 'mongoose';
import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { Folder } from '../src/models/Folder.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { BackupLog } from '../src/models/BackupLog.js';
import { startBackupScheduler } from '../src/jobs/backupScheduler.js';
import { heavyResponseSemaphore } from '../src/utils/heavyResponseBudget.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import { installTestClock, uninstallTestClock } from './clock.js';
import { authHeader } from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import {
  bindVaultKey,
  createCryptoAccount,
  duringWalk,
  expectOpensWithItsOwnKeys,
  post,
  resealRows,
  rotate,
  type BackupFile,
  type CryptoAccount,
} from './support/backupCoherence.js';
import { sealText } from './recovery/vaultFormat.js';
import { LIVE } from './support/boundWrapper.js';

interface SentMail {
  to: string;
  attachments?: { content: Buffer }[];
}
const relay = vi.hoisted(() => ({ sent: [] as SentMail[] }));
vi.mock('nodemailer', () => ({
  default: {
    createTransport: () => ({
      verify: () => Promise.resolve(true),
      sendMail: (message: SentMail) => {
        relay.sent.push(message);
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
    config: { ...actual.config, SMTP_HOST: 'smtp.coherence.test', SMTP_USER: 'u', SMTP_PASS: 'p' },
  };
});
const cronCallbacks = vi.hoisted(() => ({ list: [] as (() => Promise<void>)[] }));
vi.mock('node-cron', () => ({
  default: {
    schedule: (_expr: string, cb: () => Promise<void>) => {
      cronCallbacks.list.push(cb);
      return { stop: () => undefined };
    },
  },
}));

const RUNNING = /rotation is running or was cut off/i;
const UNFINISHED = /finish the interrupted vault key rotation/i;
const CHANGED = /changed while the backup was being made/i;

/** More rows than one driver batch (16), so a later batch is read after the pause. */
const ROWS = 40;

let server: http.Server;
let port: number;
beforeAll(async () => {
  server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});
afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});
beforeEach(() => {
  // The scheduler picks the accounts of the current UTC hour: freeze the date, so a
  // test that straddles the hour does not seed one and tick in the next.
  installTestClock();
  relay.sent.length = 0;
});
afterEach(() => {
  vi.restoreAllMocks();
  uninstallTestClock();
});

interface Download {
  status: number;
  /** Whether the whole response arrived (false: the connection was cut). */
  whole: boolean;
  body: string;
}

/** `GET /backup/download` over a plain client, which can see how a response ended. */
function download(account: CryptoAccount): Promise<Download> {
  return new Promise((resolve, reject) => {
    const req = http.get(
      {
        host: '127.0.0.1',
        port,
        path: '/api/v1/backup/download',
        headers: { Authorization: authHeader(account.user.accessToken), Connection: 'close' },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('error', () => undefined);
        res.on('close', () => {
          resolve({
            status: res.statusCode ?? 0,
            whole: res.complete,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
  });
}

async function runScheduler(): Promise<void> {
  cronCallbacks.list.length = 0;
  startBackupScheduler();
  await cronCallbacks.list[0]!();
}

const mailedBackups = (): BackupFile[] =>
  relay.sent.flatMap((mail) =>
    (mail.attachments ?? []).map((a) => JSON.parse(a.content.toString('utf8')) as BackupFile),
  );

const history = (account: CryptoAccount) => BackupLog.find({ userId: account.user.id }).lean();

/** The one trace of a refused run: a failed row with the remedy, and nothing else. */
async function expectRefusedRun(
  account: CryptoAccount,
  message: RegExp,
  reason: string,
): Promise<void> {
  expect(relay.sent).toEqual([]);
  const rows = await history(account);
  expect(rows.map((row) => row.status)).toEqual(['failed']);
  expect(rows[0]!.errorMessage).toMatch(message);
  expect(rows[0]!.sentTo).toEqual([]);
  const audit = await AuditLog.find({ userId: account.user.id, action: 'backup_failed' }).lean();
  expect(audit.map((row) => row.metadata)).toEqual([{ reason }]);
  expect(
    await AuditLog.countDocuments({ userId: account.user.id, action: 'backup_triggered' }),
  ).toBe(0);
  const user = await User.findById(account.user.id).select('+outboundMail').lean();
  expect(user!.settings.backup.lastBackupStatus).toBe('failed');
  // Refused before the day's mail budget was touched.
  expect(user!.outboundMail).toBeUndefined();
}

/** Resolves once every download's handler has settled: only then is its slot free again. */
const slotReturned = (): Promise<void> =>
  vi.waitFor(() => expect(heavyResponseSemaphore.available).toBe(heavyResponseSemaphore.permits));

/** The rows a refused backup never opened a cursor for. */
function countWalks(): () => number {
  const spy = vi.spyOn(mongoose.mongo.Collection.prototype, 'find');
  return () =>
    spy.mock.contexts.filter((collection) =>
      ['vault_items', 'folders'].includes((collection as mongoose.mongo.Collection).collectionName),
    ).length;
}

/** A sequential rotation that fails after rewriting the items, and rolls them back. */
async function failSequentialRotation(account: CryptoAccount): Promise<void> {
  vi.spyOn(Folder, 'updateOne').mockRejectedValueOnce(new Error('the disk is full'));
  expect((await rotate(account)).status).toBe(409);
  const user = await User.findById(account.user.id).lean();
  expect(user!.rotationInProgress).toBe(false);
  expect(user!.pendingEncryptedVaultKey).toEqual(expect.any(String));
}

const PENDING = {
  pendingEncryptedVaultKey: 'pending-wrapped-key',
  pendingVaultKeyIv: 'pending-iv',
  pendingVaultKeyTag: 'pending-tag',
};

describe('a backup opens with its own keys', () => {
  it('from the download, item and folder alike, with the wrapper and with the backup copy', async () => {
    const account = await createCryptoAccount({ items: ROWS, folders: 3 });
    const { status, whole, body } = await download(account);
    expect({ status, whole }).toEqual({ status: 200, whole: true });
    await expectOpensWithItsOwnKeys(account, JSON.parse(body) as BackupFile);
    expect((await history(account)).map((row) => row.status)).toEqual(['success']);
  });

  it('from the manual trigger', async () => {
    const account = await createCryptoAccount({ items: ROWS, folders: 3 });
    expect((await post(account.user, '/api/v1/backup/trigger')).status).toBe(200);
    expect(mailedBackups()).toHaveLength(1);
    await expectOpensWithItsOwnKeys(account, mailedBackups()[0]!);
  });

  it('from the scheduler', async () => {
    const account = await createCryptoAccount({ items: ROWS, folders: 3 });
    await runScheduler();
    expect(mailedBackups()).toHaveLength(1);
    await expectOpensWithItsOwnKeys(account, mailedBackups()[0]!);
  });

  it('from every producer when its wrapped key is bound, naming what it is bound to', async () => {
    // Without the binding in the file, its own wrapper opens under nothing, and an
    // account that stores no backup copy has no other key in there.
    const account = await createCryptoAccount({ items: 2, folders: 1 });
    await bindVaultKey(account, LIVE);
    await User.updateOne(
      { _id: account.user.id },
      {
        $unset: Object.fromEntries(
          ['bwkEncryptedVaultKey', 'bwkVaultKeyIv', 'bwkVaultKeyTag'].map((field) => [
            `settings.backup.${field}`,
            1,
          ]),
        ),
      },
    );

    const { status, body } = await download(account);
    expect((await post(account.user, '/api/v1/backup/trigger')).status).toBe(200);
    await runScheduler();

    expect(status).toBe(200);
    const files = [JSON.parse(body) as BackupFile, ...mailedBackups()];
    expect(files).toHaveLength(3);
    for (const file of files) {
      expect(file.vaultKeyBinding).toEqual(LIVE);
      await expectOpensWithItsOwnKeys(account, file, { copy: 'absent' });
    }
  });

  it('without a binding the stored wrapper does not have', async () => {
    const account = await createCryptoAccount();
    expect(JSON.parse((await download(account)).body)).not.toHaveProperty('vaultKeyBinding');
    // Nor the one an older server left beside the wrapper it replaced.
    await User.collection.updateOne(
      { _id: new mongoose.Types.ObjectId(account.user.id) },
      { $set: { vaultKeyBinding: { ...LIVE, iv: 'the-iv-of-an-earlier' } } },
    );
    expect(JSON.parse((await download(account)).body)).not.toHaveProperty('vaultKeyBinding');
  });

  it('from the primary alone: no row is read from a secondary that may lag behind the keys', async () => {
    const account = await createCryptoAccount();
    const real = mongoose.mongo.Collection.prototype.find;
    const preferences: string[] = [];
    vi.spyOn(mongoose.mongo.Collection.prototype, 'find').mockImplementation(function (
      this: mongoose.mongo.Collection,
      ...args: Parameters<typeof real>
    ) {
      if (this.collectionName === 'vault_items' || this.collectionName === 'folders') {
        const preference = args[1]?.readPreference as { mode?: string } | string | undefined;
        preferences.push(String(typeof preference === 'object' ? preference.mode : preference));
      }
      return real.apply(this, args);
    } as never);
    await download(account);
    await post(account.user, '/api/v1/backup/trigger');
    await runScheduler();
    // Two walks of both collections for each request path, one for the scheduler.
    expect(preferences).toEqual(Array.from({ length: 10 }, () => 'primary'));
  });

  it('after a rotation has finished', async () => {
    const account = await createCryptoAccount();
    expect((await rotate(account)).status).toBe(200);
    const { status, body } = await download(account);
    expect(status).toBe(200);
    // No client re-wrapped the backup copy here: the bundled wrapper is what opens it.
    await expectOpensWithItsOwnKeys(account, JSON.parse(body) as BackupFile, { copy: 'any' });
  });

  it('while ordinary edits under the same key go on: they refuse nothing', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    // Every item sealed again under the same key, as a save does, before the walk
    // reaches the later ones.
    const edit = async () => {
      for (const { _id } of await VaultItem.find({ userId: account.user.id }).select('_id')) {
        const data = await sealText(
          JSON.stringify({ name: account.names.get(String(_id)) }),
          account.vaultKey,
        );
        await VaultItem.updateOne(
          { _id },
          {
            $set: { encryptedData: data.encrypted, dataIv: data.iv, dataTag: data.tag },
            $inc: { __v: 1 },
          },
        );
      }
    };
    const walk = duringWalk('vault_items', { walk: 2, row: 20 }, edit);
    const { status, whole, body } = await download(account);
    expect(walk.ran()).toBe(true);
    expect({ status, whole }).toEqual({ status: 200, whole: true });
    await expectOpensWithItsOwnKeys(account, JSON.parse(body) as BackupFile);
  });

  it('across a re-seal that finishes between the items and the folders: it refuses nothing', async () => {
    const account = await createCryptoAccount({ items: ROWS, folders: 3 });
    const sealedBefore = {
      items: await VaultItem.find({ userId: account.user.id }).distinct('dataIv'),
      folders: await Folder.find({ userId: account.user.id }).distinct('nameIv'),
    };
    const walk = duringWalk('folders', { walk: 2, row: 0 }, async () => {
      expect((await resealRows(account)).status).toBe(200);
    });

    const { status, whole, body } = await download(account);

    expect(walk.ran()).toBe(true);
    expect({ status, whole }).toEqual({ status: 200, whole: true });
    const file = JSON.parse(body) as BackupFile;
    // The items are from before the re-seal and the folders from after it, under one key.
    expect(file.items.map((row) => row.dataIv).sort()).toEqual(sealedBefore.items.sort());
    expect(file.folders.filter((row) => sealedBefore.folders.includes(row.nameIv!))).toEqual([]);
    await expectOpensWithItsOwnKeys(account, file);
    expect((await history(account)).map((row) => row.status)).toEqual(['success']);
  });
});

describe('a rotation that commits while the backup is being made', () => {
  it('refuses the manual trigger between its size check and its rows: 409, a failed row, no mail', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    const walk = duringWalk('vault_items', { walk: 2, row: 0 }, async () => {
      expect((await rotate(account)).status).toBe(200);
    });

    const res = await post(account.user, '/api/v1/backup/trigger');

    expect(walk.ran()).toBe(true);
    expect(res.status).toBe(409);
    expect(res.body.message).toMatch(CHANGED);
    expect(res.body.data).toBeUndefined();
    await expectRefusedRun(account, CHANGED, 'keys_changed');
    // The refused run gave its lock back: the next one is a whole, coherent backup.
    vi.restoreAllMocks();
    expect((await post(account.user, '/api/v1/backup/trigger')).status).toBe(200);
    await expectOpensWithItsOwnKeys(account, mailedBackups()[0]!, { copy: 'any' });
  });

  it('stops the scheduled backup between the folders and the items', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    const walk = duringWalk('vault_items', { walk: 1, row: 0 }, async () => {
      expect((await rotate(account)).status).toBe(200);
    });
    await runScheduler();
    expect(walk.ran()).toBe(true);
    await expectRefusedRun(account, CHANGED, 'keys_changed');
  });

  it('cuts a download off before its closing brace, and records why', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    const walk = duringWalk('vault_items', { walk: 2, row: 20 }, async () => {
      expect((await rotate(account)).status).toBe(200);
    });

    const { status, whole, body } = await download(account);

    expect(walk.ran()).toBe(true);
    // The status was already sent; what tells the client is the cut connection.
    expect({ status, whole }).toEqual({ status: 200, whole: false });
    expect(() => JSON.parse(body) as unknown).toThrow();
    // The rows went out before the re-check, so the cut is the re-check's.
    expect(body.length).toBeGreaterThan(ROWS * 100);

    await vi.waitFor(async () => expect(await history(account)).toHaveLength(1));
    const [row] = await history(account);
    expect(row).toMatchObject({ status: 'failed', sentTo: ['download'], itemCount: ROWS });
    expect(row!.errorMessage).toMatch(CHANGED);
    const audit = await AuditLog.find({
      userId: account.user.id,
      action: 'backup_download',
    }).lean();
    expect(audit.map((entry) => entry.metadata)).toEqual([
      expect.objectContaining({ completed: false }),
    ]);
  });

  it('refuses a download with a whole 409 when nothing has been sent yet', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    duringWalk('vault_items', { walk: 1, row: 20 }, async () => {
      expect((await rotate(account)).status).toBe(200);
    });
    const { status, whole, body } = await download(account);
    expect({ status, whole }).toEqual({ status: 409, whole: true });
    const refusal = JSON.parse(body) as { message: string; data?: unknown };
    expect(refusal.message).toMatch(CHANGED);
    expect(refusal.data).toBeUndefined();
    // Nothing left the server, so nothing is recorded as a download.
    expect(await history(account)).toEqual([]);
    expect(await AuditLog.countDocuments({ action: 'backup_download' })).toBe(0);
  });
});

describe('a sequential rotation that fails while the backup is being made', () => {
  it('stops the manual, the scheduled and the downloaded backup: its key is still outstanding', async () => {
    const manual = await createCryptoAccount({ items: ROWS });
    const first = duringWalk('vault_items', { walk: 2, row: 20 }, () =>
      failSequentialRotation(manual),
    );
    const res = await post(manual.user, '/api/v1/backup/trigger');
    expect(first.ran()).toBe(true);
    expect(res.status).toBe(409);
    expect(res.body.message).toMatch(UNFINISHED);
    await expectRefusedRun(manual, UNFINISHED, 'rotation_unfinished');
    vi.restoreAllMocks();
    await User.updateOne({ _id: manual.user.id }, { $set: { 'settings.backup.enabled': false } });

    const scheduled = await createCryptoAccount({ items: ROWS });
    const second = duringWalk('vault_items', { walk: 1, row: 20 }, () =>
      failSequentialRotation(scheduled),
    );
    await runScheduler();
    expect(second.ran()).toBe(true);
    await expectRefusedRun(scheduled, UNFINISHED, 'rotation_unfinished');
    vi.restoreAllMocks();

    const downloaded = await createCryptoAccount({ items: ROWS });
    const third = duringWalk('vault_items', { walk: 2, row: 20 }, () =>
      failSequentialRotation(downloaded),
    );
    expect((await download(downloaded)).whole).toBe(false);
    expect(third.ran()).toBe(true);
    await vi.waitFor(async () => expect(await history(downloaded)).toHaveLength(1));
    const [row] = await history(downloaded);
    expect(row).toMatchObject({
      status: 'failed',
      errorMessage: expect.stringMatching(UNFINISHED),
    });
    const audit = await AuditLog.findOne({
      userId: downloaded.user.id,
      action: 'backup_download',
    }).lean();
    expect(audit?.metadata).toMatchObject({ completed: false });
  });
});

describe('a rotation that is running or unfinished when the backup starts', () => {
  const states = [
    // A running sequential rotation has BOTH: it must read as running, not as
    // something for the owner to finish.
    {
      name: 'the fence and the pending key',
      set: { rotationInProgress: true, ...PENDING },
      message: RUNNING,
      reason: 'rotation_running',
    },
    {
      name: 'the fence alone',
      set: { rotationInProgress: true },
      message: RUNNING,
      reason: 'rotation_running',
    },
    {
      name: 'the pending key alone',
      set: PENDING,
      message: UNFINISHED,
      reason: 'rotation_unfinished',
    },
  ];
  it.each(states)('$name: every producer refuses before reading a row', async (state) => {
    const account = await createCryptoAccount();
    await User.updateOne({ _id: account.user.id }, { $set: state.set });

    const walks = countWalks();
    const refused = await download(account);
    expect(refused.status).toBe(409);
    expect((JSON.parse(refused.body) as { message: string }).message).toMatch(state.message);
    expect(await history(account)).toEqual([]);

    const res = await post(account.user, '/api/v1/backup/trigger');
    expect(res.status).toBe(409);
    expect(res.body.message).toMatch(state.message);
    await expectRefusedRun(account, state.message, state.reason);

    await BackupLog.deleteMany({});
    await AuditLog.deleteMany({});
    await runScheduler();
    await expectRefusedRun(account, state.message, state.reason);
    expect(walks()).toBe(0);
  });
});

describe('what else moves the bundled keys while the backup is being made', () => {
  it('a master-password change (the wrapper, not the version) stops the scheduled backup', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    duringWalk('vault_items', { walk: 1, row: 20 }, () =>
      User.updateOne({ _id: account.user.id }, { $set: { encryptedVaultKey: 're-wrapped' } }),
    );
    await runScheduler();
    await expectRefusedRun(account, CHANGED, 'keys_changed');
  });

  it('a backup-password change stops it too', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    duringWalk('vault_items', { walk: 1, row: 20 }, () =>
      User.updateOne({ _id: account.user.id }, { $set: { 'settings.backup.bwkSalt': 'other' } }),
    );
    await runScheduler();
    await expectRefusedRun(account, CHANGED, 'keys_changed');
  });

  it('an erasure ends a download unfinished and leaves no row behind for the erased account', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    duringWalk('vault_items', { walk: 2, row: 20 }, () =>
      User.updateOne({ _id: account.user.id }, { $set: { deletionPending: true } }),
    );
    expect((await download(account)).whole).toBe(false);
    // The slot comes back only once the handler has settled, so a row written after
    // the cut would be there by now.
    await slotReturned();
    expect(await history(account)).toEqual([]);
    expect(await AuditLog.countDocuments({ action: 'backup_download' })).toBe(0);
  });

  it('a re-check the database cannot answer is not a pass: the download ends unfinished', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    duringWalk('folders', { walk: 2, row: 0 }, () => {
      vi.spyOn(User, 'findById').mockImplementationOnce(() => {
        throw new Error('the primary cannot be reached');
      });
      return Promise.resolve();
    });
    expect((await download(account)).whole).toBe(false);
    await vi.waitFor(async () => expect(await history(account)).toHaveLength(1));
    expect((await history(account))[0]).toMatchObject({
      status: 'failed',
      errorMessage: 'The download ended before the whole file was sent',
    });
  });

  it('a client that leaves during the re-check is recorded once, not twice', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    const closed = new Promise<void>((resolve) => {
      server.once('connection', (socket) => socket.once('close', () => resolve()));
    });
    let request: http.ClientRequest | undefined;
    let held = false;
    duringWalk('folders', { walk: 2, row: 0 }, () => {
      const real = User.findById.bind(User) as (id: string) => mongoose.Query<unknown, unknown>;
      vi.spyOn(User, 'findById').mockImplementationOnce(((id: string) => {
        const query = real(id);
        const exec = query.exec.bind(query);
        query.exec = async () => {
          request!.destroy();
          await closed;
          held = true;
          return exec();
        };
        return query;
      }) as never);
      return Promise.resolve();
    });

    await new Promise<void>((resolve) => {
      request = http.get(
        {
          host: '127.0.0.1',
          port,
          path: '/api/v1/backup/download',
          headers: { Authorization: authHeader(account.user.accessToken), Connection: 'close' },
        },
        (res) => {
          res.on('error', () => undefined);
          res.resume();
        },
      );
      request.on('error', () => undefined);
      request.on('close', () => resolve());
    });
    await slotReturned();

    expect(held).toBe(true);
    expect(await history(account)).toHaveLength(1);
    expect(await AuditLog.countDocuments({ action: 'backup_download' })).toBe(1);
  });

  it('an erasure during a manual backup mails nothing and records nothing', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    duringWalk('vault_items', { walk: 2, row: 20 }, () =>
      User.updateOne({ _id: account.user.id }, { $set: { deletionPending: true } }),
    );
    expect((await post(account.user, '/api/v1/backup/trigger')).status).toBe(404);
    expect(relay.sent).toEqual([]);
    expect(await history(account)).toEqual([]);
  });
});

describe('what the bracket relies on: the sequential rotation', () => {
  it('stores the pending key before its first row write', async () => {
    const account = await createCryptoAccount();
    expect(supportsTransactions(mongoose.connection)).toBe(false);
    const seen: unknown[] = [];
    const real = VaultItem.updateOne.bind(VaultItem) as (...args: unknown[]) => unknown;
    vi.spyOn(VaultItem, 'updateOne').mockImplementation((async (...args: unknown[]) => {
      const user = await User.findById(account.user.id).lean();
      seen.push([user!.rotationInProgress, typeof user!.pendingEncryptedVaultKey]);
      return real(...args);
    }) as never);
    expect((await rotate(account)).status).toBe(200);
    expect(seen).toEqual([
      [true, 'string'],
      [true, 'string'],
      [true, 'string'],
    ]);
  });

  const aborts: { name: string; arm: (account: CryptoAccount) => void }[] = [
    {
      name: 'a row write that fails',
      arm: () => {
        vi.spyOn(VaultItem, 'updateOne').mockRejectedValueOnce(new Error('the disk is full'));
      },
    },
    {
      name: 'a row the request does not name',
      arm: (account) => {
        // Created between the raised fence and the completeness count.
        const real = VaultItem.countDocuments.bind(VaultItem) as (...args: unknown[]) => unknown;
        vi.spyOn(VaultItem, 'countDocuments').mockImplementationOnce((async (
          ...args: unknown[]
        ) => {
          await Folder.create({
            userId: account.user.id,
            encryptedName: 'late',
            nameIv: 'late-iv',
            nameTag: 'late-tag',
          });
          return real(...args);
        }) as never);
      },
    },
    {
      name: 'a master-password change before the commit',
      arm: (account) => {
        const real = VaultItem.updateOne.bind(VaultItem) as (...args: unknown[]) => unknown;
        vi.spyOn(VaultItem, 'updateOne').mockImplementationOnce((async (...args: unknown[]) => {
          await User.updateOne({ _id: account.user.id }, { $set: { authHash: 'moved' } });
          return real(...args);
        }) as never);
      },
    },
  ];
  it.each(aborts)('keeps the pending key and the version after $name', async ({ arm }) => {
    const account = await createCryptoAccount();
    arm(account);
    expect((await rotate(account)).status).toBe(409);
    const user = await User.findById(account.user.id).lean();
    expect(user!.rotationInProgress).toBe(false);
    expect(user!.pendingEncryptedVaultKey).toEqual(expect.any(String));
    expect(user!.vaultKeyVersion ?? 0).toBe(0);
  });
});

describe('with transactions (a replica set)', () => {
  useReplicaSetConnection();

  it('shows no rewritten row before the commit, and the commit moves the wrapper and the version', async () => {
    const account = await createCryptoAccount();
    expect(supportsTransactions(mongoose.connection)).toBe(true);
    const rows = () => VaultItem.find({ userId: account.user.id }).sort({ _id: 1 }).lean();
    const before = await rows();
    const keysBefore = await User.findById(account.user.id).lean();
    let during: { rows: unknown; wrapper: unknown; pending: unknown } | undefined;
    const real = User.updateOne.bind(User) as (...args: unknown[]) => unknown;
    vi.spyOn(User, 'updateOne').mockImplementation((async (...args: unknown[]) => {
      const inTransaction = (args[2] as { session?: unknown } | undefined)?.session !== undefined;
      const setsKey = JSON.stringify(args[1]).includes('"encryptedVaultKey"');
      if (inTransaction && setsKey) {
        // Every row has been rewritten inside the transaction; read from outside it.
        const user = await User.findById(account.user.id).lean();
        during = {
          rows: await rows(),
          wrapper: user!.encryptedVaultKey,
          pending: user!.pendingEncryptedVaultKey,
        };
      }
      return real(...args);
    }) as never);

    expect((await rotate(account)).status).toBe(200);

    expect(during).toEqual({
      rows: before,
      wrapper: keysBefore!.encryptedVaultKey,
      pending: undefined,
    });
    const after = await User.findById(account.user.id).lean();
    expect(after!.encryptedVaultKey).not.toBe(keysBefore!.encryptedVaultKey);
    expect(after!.vaultKeyVersion).toBe((keysBefore!.vaultKeyVersion ?? 0) + 1);
    expect((await rows())[0]!.encryptedName).not.toBe(before[0]!.encryptedName);
  });

  it('a rotation that aborts during a download leaves it whole and coherent', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    const walk = duringWalk('vault_items', { walk: 2, row: 20 }, async () => {
      vi.spyOn(Folder, 'updateOne').mockRejectedValueOnce(new Error('the disk is full'));
      expect((await rotate(account)).status).toBeGreaterThanOrEqual(400);
    });
    const { status, whole, body } = await download(account);
    expect(walk.ran()).toBe(true);
    expect({ status, whole }).toEqual({ status: 200, whole: true });
    await expectOpensWithItsOwnKeys(account, JSON.parse(body) as BackupFile);
  });

  it('a rotation that commits during the manual trigger refuses it', async () => {
    const account = await createCryptoAccount({ items: ROWS });
    duringWalk('vault_items', { walk: 2, row: 20 }, async () => {
      expect((await rotate(account)).status).toBe(200);
    });
    expect((await post(account.user, '/api/v1/backup/trigger')).status).toBe(409);
    await expectRefusedRun(account, CHANGED, 'keys_changed');
  });
});
