/**
 * The breach-corpus seed command as a real process that receives real signals.
 *
 * `seed-breaches-runner.test.ts` covers every branch in-process; what only a
 * process can show is that a signal reaches the handlers instead of killing it,
 * and that it then ends BY ITSELF with the status it promised: nobody calls
 * `process.exit` on this path, so an open connection pool would keep it alive
 * until the deadline.
 *
 * The child runs from a staged copy with an explicit environment, against this
 * worker's mongod in a database of its own. It preloads the harness's socket
 * guard, so HIBP is unreachable: every download fails, and the run stays in its
 * retry loop for as long as a test needs it.
 */
import { describe, it, expect, afterEach, beforeEach } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { cpSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import mongoose from 'mongoose';
import { BREACH_SEED_LOCK_NAME } from '../src/jobs/breachSeed.js';
import { getStandaloneUri } from './mongoHarness.js';
import { childBaseEnv, stageServer } from './support/stagedServer.js';
import { REPO_ROOT } from './tempDir.js';

/** A hang is a failure. Both cases end in about 3 s on the reference machine. */
const DEADLINE_MS = 60_000;

let database: string;
let child: ChildProcess | undefined;

const childDb = () => mongoose.connection.useDb(database, { useCache: false });
const locks = () => childDb().collection('job_locks');

beforeEach(() => {
  database = `hvault-seed-child-${randomBytes(4).toString('hex')}`;
});

afterEach(async () => {
  if (child?.exitCode === null && child.signalCode === null) {
    child.kill('SIGKILL');
    await once(child, 'close');
  }
  child = undefined;
  await childDb().dropDatabase();
});

/** The suite's mongod, reached on `port`, in the child's own database. */
function uriOn(port: string): string {
  const uri = new URL(getStandaloneUri());
  uri.port = port;
  uri.pathname = `/${database}`;
  return uri.toString();
}

/** Starts the command and collects what it prints. */
function startSeeder(uri: string, flags: string[]) {
  const server = stageServer('hv-seed-child-');
  cpSync(
    path.join(REPO_ROOT, 'tests', 'harness', 'socketEgress.ts'),
    path.join(server, 'socketEgress.ts'),
  );
  // Installed before the command loads, and proved: a guard that let one
  // connection through would send this test's prefixes to HIBP.
  const offline = path.join(server, 'offline.mts');
  writeFileSync(
    offline,
    [
      "import net from 'node:net';",
      "import { installSocketEgressGuard } from './socketEgress.ts';",
      'installSocketEgressGuard();',
      'try {',
      "  net.connect({ host: 'api.pwnedpasswords.com', port: 443 });",
      "  console.log('ONLINE');",
      '  process.exit(99);',
      '} catch {',
      "  console.log('OFFLINE');",
      '}',
      '',
    ].join('\n'),
  );

  const running = spawn(
    process.execPath,
    [
      '--import',
      'tsx',
      '--import',
      pathToFileURL(offline).href,
      'src/cli/seedBreaches.ts',
      ...flags,
    ],
    {
      cwd: server,
      env: {
        ...childBaseEnv(server),
        NODE_ENV: 'test',
        MONGODB_URI: uri,
        LOG_DIRECTORY: path.join(server, 'logs'),
        JWT_ACCESS_SECRET: 'child-access-secret-for-testing-only-32!',
        JWT_REFRESH_SECRET: 'child-refresh-secret-for-testing-only-32!',
        SESSION_SECRET: 'child-session-secret-for-testing-only-32!',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  child = running;

  let output = '';
  let errors = '';
  const waiting = new Set<() => void>();
  running.stdout.setEncoding('utf8').on('data', (chunk: string) => {
    output += chunk;
    for (const check of waiting) check();
  });
  running.stderr.setEncoding('utf8').on('data', (chunk: string) => {
    errors += chunk;
  });
  const closed = once(running, 'close') as Promise<[number | null, NodeJS.Signals | null]>;

  return {
    running,
    closed,
    output: () => output,
    errors: () => errors,
    /** Resolves when the child has printed `text`; rejects when it ends without. */
    printed: (text: string) =>
      new Promise<void>((resolve, reject) => {
        const check = () => {
          if (!output.includes(text)) return;
          waiting.delete(check);
          resolve();
        };
        waiting.add(check);
        check();
        void closed.then(([code, signal]) => {
          reject(
            new Error(`ended (${String(code ?? signal)}) before "${text}":\n${output}\n${errors}`),
          );
        });
      }),
  };
}

/** A loopback door to the suite's mongod that stays shut until it is opened. */
async function holdDatabase() {
  const target = Number(new URL(getStandaloneUri()).port);
  const held: net.Socket[] = [];
  let open = false;
  const sockets = new Set<net.Socket>();
  const forward = (socket: net.Socket) => {
    const upstream = net.connect({ host: '127.0.0.1', port: target });
    sockets.add(upstream);
    for (const [from, to] of [
      [socket, upstream],
      [upstream, socket],
    ] as const) {
      from.on('error', () => to.destroy());
      from.pipe(to);
    }
  };
  const door = net.createServer({ pauseOnConnect: true }, (socket) => {
    sockets.add(socket);
    socket.on('error', () => undefined);
    if (open) forward(socket);
    else held.push(socket);
  });
  door.listen(0, '127.0.0.1');
  await once(door, 'listening');
  return {
    port: String((door.address() as net.AddressInfo).port),
    knocked: once(door, 'connection'),
    open: () => {
      open = true;
      for (const socket of held) forward(socket);
    },
    close: async () => {
      for (const socket of sockets) socket.destroy();
      door.close();
      await once(door, 'close');
    },
  };
}

describe('the seed command as a process', () => {
  it(
    'SIGTERM in the middle of a run: it drains, frees its lock and exits 143 by itself',
    async () => {
      // Far more prefixes than it can try before the signal, all of them bounded.
      const seeder = startSeeder(uriOn(new URL(getStandaloneUri()).port), [
        '--concurrency=500',
        '--from=00000',
        '--to=03FFF',
      ]);
      await seeder.printed('  1000/16384');
      expect(await locks().countDocuments({ jobName: BREACH_SEED_LOCK_NAME })).toBe(1);

      seeder.running.kill('SIGTERM');

      expect(await seeder.closed, seeder.output() + seeder.errors()).toEqual([143, null]);
      expect(await locks().countDocuments({})).toBe(0);
      expect(seeder.output()).toMatch(/^OFFLINE$/m);
      expect(seeder.output()).toContain('SIGTERM received: finishing what is in flight');
      expect(seeder.output()).toMatch(
        /^Interrupted after \d+s — fetched 0, skipped 0, failed \d+/m,
      );
      expect(seeder.output()).not.toContain('Done');
      expect(seeder.errors()).not.toMatch(/Could not|exiting without/);
      expect(await childDb().collection('pwned_range_cache').countDocuments({})).toBe(0);
    },
    DEADLINE_MS,
  );

  it(
    'SIGINT before the work starts: it exits 130 and never asks for the lock',
    async () => {
      // Another run's live lock: asking for it would be refused in so many words.
      const foreign = {
        jobName: BREACH_SEED_LOCK_NAME,
        lockedBy: 'another-run',
        lockedAt: new Date(),
        expiresAt: new Date(Date.now() + 3_600_000),
      };
      await locks().insertOne({ ...foreign });
      const door = await holdDatabase();
      try {
        const seeder = startSeeder(uriOn(door.port), ['--from=00000', '--to=00003']);
        // It is connecting, and cannot get any further until the door opens.
        await Promise.race([door.knocked, seeder.printed('never printed')]);
        seeder.running.kill('SIGINT');
        await seeder.printed('SIGINT received');
        door.open();

        expect(await seeder.closed, seeder.output() + seeder.errors()).toEqual([130, null]);
        expect(
          await locks()
            .find({}, { projection: { _id: 0 } })
            .toArray(),
        ).toEqual([foreign]);
        expect(seeder.output()).not.toMatch(/Seeding|Done/);
        // Nothing but dotenv's note about the empty file, which it writes to stderr.
        expect(seeder.errors().trim().split('\n')).toEqual([
          expect.stringContaining('injected env (0)'),
        ]);
      } finally {
        await door.close();
      }
    },
    DEADLINE_MS,
  );
});
