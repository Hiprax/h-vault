/**
 * The breach-corpus seed command (`npm run seed-breaches`), driven through
 * `runSeedBreachesCli`: what it refuses, what it gives back however it ends (the
 * job lock, the connection, the signal handlers), and the status it exits with.
 *
 * The database is the suite's real one. A dependency is replaced only to make a
 * step fail or stop on demand, and HIBP is the network boundary (`axios.get`). No
 * case seeds the default range for real: that would be the whole corpus.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';
import axios from 'axios';
import mongoose from 'mongoose';
import { config } from '../src/config/index.js';
import { runSeedBreachesCli, type SeedBreachesCliDeps } from '../src/cli/seedBreachesCli.js';
import { BREACH_SEED_LOCK_NAME, BREACH_SEED_LOCK_TTL_MS } from '../src/jobs/breachSeed.js';
import { JobLock } from '../src/models/JobLock.js';
import { PwnedRangeCache } from '../src/models/PwnedRangeCache.js';
import { TOTAL_PREFIXES, type SeedOptions, type SeedResult } from '../src/utils/breachSeed.js';
import { acquireJobLock } from '../src/utils/jobLock.js';
import { getStandaloneUri, restoreStandaloneConnection } from './mongoHarness.js';

const mutableConfig = config as unknown as Record<string, unknown>;
const configuredUri = config.MONGODB_URI;

const SLICE = ['--from=00000', '--to=00003'];
const COMPLETE: SeedResult = { fetched: 4, skipped: 0, failed: [], aborted: false };
const INTERRUPTED: SeedResult = { fetched: 1, skipped: 0, failed: [], aborted: true };

let out: string[];
let err: string[];
/** Every step and every error line, in the order they happened. */
let events: string[];
const io = {
  log: (message: string) => {
    out.push(message);
  },
  error: (message: string) => {
    err.push(message);
    events.push(`error: ${message}`);
  },
};

/** The process's signals, raised by hand. */
let signals: EventEmitter;
let clock: number;
let exit: ReturnType<typeof vi.fn<(status: number) => void>>;

/**
 * A command that has to open its own connection, with every step succeeding and
 * recorded. `steps` replaces what a step does.
 */
function deps(steps: Partial<SeedBreachesCliDeps> = {}) {
  const step = <A extends unknown[], R>(name: string, run: (...args: A) => R) =>
    vi.fn((...args: A): R => {
      events.push([name, ...args.filter((arg) => typeof arg === 'string')].join(' '));
      return run(...args);
    });
  return {
    isConnected: steps.isConnected ?? (() => false),
    connect: step('connect', steps.connect ?? (() => Promise.resolve())),
    disconnect: step('disconnect', steps.disconnect ?? (() => Promise.resolve())),
    ensureIndexes: step('ensureIndexes', steps.ensureIndexes ?? (() => Promise.resolve())),
    acquireLock: step('acquire', steps.acquireLock ?? (() => Promise.resolve('lock-7'))),
    releaseLock: step('release', steps.releaseLock ?? (() => Promise.resolve())),
    seed: step('seed', steps.seed ?? (() => Promise.resolve(COMPLETE))),
    signals,
    exit,
    now: () => clock,
  };
}

const run = (argv: string[], overrides: Partial<SeedBreachesCliDeps> = {}) =>
  runSeedBreachesCli(argv, io, { signals, exit, now: () => clock, ...overrides });

const lockRow = () => JobLock.findOne({ jobName: BREACH_SEED_LOCK_NAME }).lean();

function mockHibp(answer: (prefix: string) => Promise<{ data: string }>) {
  return vi.spyOn(axios, 'get').mockImplementation((url: string) => answer(url.slice(-5)));
}

beforeEach(() => {
  out = [];
  err = [];
  events = [];
  signals = new EventEmitter();
  clock = 5_000;
  exit = vi.fn<(status: number) => void>();
});

afterEach(async () => {
  vi.restoreAllMocks();
  mutableConfig.MONGODB_URI = configuredUri;
  if (mongoose.connection.readyState !== mongoose.ConnectionStates.connected) {
    await restoreStandaloneConnection();
  }
  // However a run ended, it listens to nothing any more.
  expect(signals.eventNames()).toEqual([]);
});

describe('flags', () => {
  const RANGE = 'Invalid --from/--to range: ';
  const CONCURRENCY = 'Invalid --concurrency: expected a positive integer (e.g. --concurrency=24).';
  const STALE = 'Invalid --stale-days: expected a non-negative integer (e.g. --stale-days=30).';

  it.each([
    [['--from=ZZZ'], `${RANGE}00NAN..FFFFF`],
    [['--to=ZZZ'], `${RANGE}00000..00NAN`],
    [['--from=-1'], `${RANGE}000-1..FFFFF`],
    [['--to=100000'], `${RANGE}00000..100000`],
    [['--from=00002', '--to=00001'], `${RANGE}00002..00001`],
    [['--concurrency=many'], CONCURRENCY],
    [['--concurrency=0'], CONCURRENCY],
    [['--stale-days=old'], STALE],
    [['--stale-days=-1'], STALE],
  ])('refuses %j with its reason and exit 1, touching nothing', async (argv, reason) => {
    expect(await run(argv, deps())).toBe(1);
    expect(err).toEqual([reason]);
    expect(out).toEqual([]);
    expect(events).toEqual([`error: ${reason}`]);
  });

  it('hands every flag to the seeder, at the lowest value each accepts', async () => {
    const d = deps();
    const argv = ['--force', '--concurrency=1', '--from=00005', '--to=00005', '--stale-days=0'];
    expect(await run(argv, d)).toBe(0);
    expect(d.seed).toHaveBeenCalledExactlyOnceWith({
      force: true,
      concurrency: 1,
      staleAfterDays: 0,
      fromPrefix: 5,
      toPrefix: 5,
      signal: { aborted: false },
      onProgress: expect.any(Function) as unknown,
    });
    expect(out).toContain('Seeding 1 prefix range(s) [00005..00005]');
  });

  it('asks for the whole corpus without flags, leaving the defaults to the seeder, and warns', async () => {
    const d = deps();
    expect(await run([], d)).toBe(0);
    // Strict: a flag nobody gave is absent, not present and undefined.
    expect(d.seed.mock.calls[0]?.[0]).toStrictEqual({
      force: false,
      fromPrefix: 0,
      toPrefix: TOTAL_PREFIXES - 1,
      signal: { aborted: false },
      onProgress: expect.any(Function) as unknown,
    });
    expect(out).toContain('Seeding 1048576 prefix range(s) [00000..FFFFF]');
    expect(out.join('\n')).toContain('at least 40 GB free');
  });

  it.each([[['--from=00001']], [['--to=FFFFE']]])(
    'does not warn about a full corpus for %j',
    async (argv) => {
      expect(await run(argv, deps())).toBe(0);
      expect(out.join('\n')).not.toContain('WARNING');
    },
  );
});

describe('a run against the real database', () => {
  it('stores the ranges under the lock, then gives the lock back', async () => {
    const heldWhileFetching: (string | undefined)[] = [];
    mockHibp(async () => {
      heldWhileFetching.push((await lockRow())?.lockedBy);
      return { data: 'S:1' };
    });

    expect(await run([...SLICE, '--concurrency=1'])).toBe(0);

    expect(heldWhileFetching).toHaveLength(4);
    expect(new Set(heldWhileFetching)).toEqual(new Set([expect.stringMatching(/^[0-9a-f-]{36}$/)]));
    expect(await lockRow()).toBeNull();
    expect(await PwnedRangeCache.distinct('prefix')).toEqual(['00000', '00001', '00002', '00003']);
    expect(err).toEqual([]);
    expect(out).toContain('Done after 0s — fetched 4, skipped 0, failed 0.');
    // The suite's connection was open already, so it is not this command's to close.
    expect(out.join('\n')).not.toContain('Connecting');
    expect(mongoose.connection.readyState).toBe(mongoose.ConnectionStates.connected);
  });

  it('can be run again in the same process, and then has nothing left to fetch', async () => {
    const get = mockHibp(() => Promise.resolve({ data: 'S:1' }));
    expect(await run(SLICE)).toBe(0);
    expect(await run(SLICE)).toBe(0);
    expect(get).toHaveBeenCalledTimes(4);
    expect(out).toContain('Done after 0s — fetched 0, skipped 4, failed 0.');
    expect(await lockRow()).toBeNull();
  });

  it('opens the configured connection when there is none, and closes it', async () => {
    mockHibp(() => Promise.resolve({ data: 'S:1' }));
    await mongoose.disconnect();
    mutableConfig.MONGODB_URI = getStandaloneUri();
    const connect = vi.spyOn(mongoose, 'connect');

    expect(await run(SLICE)).toBe(0);

    expect(connect).toHaveBeenCalledExactlyOnceWith(getStandaloneUri(), {
      maxPoolSize: config.MONGO_MAX_POOL_SIZE,
      minPoolSize: config.MONGO_MIN_POOL_SIZE,
      serverSelectionTimeoutMS: 10_000,
    });
    expect(mongoose.connection.readyState).toBe(mongoose.ConnectionStates.disconnected);
    await restoreStandaloneConnection();
    expect(await PwnedRangeCache.countDocuments()).toBe(4);
    // Released before the connection it needs was closed.
    expect(await lockRow()).toBeNull();
  });

  it('has the unique prefix index in place before the first range is fetched', async () => {
    await PwnedRangeCache.collection.dropIndex('prefix_1');
    const seen: unknown[] = [];
    mockHibp(async () => {
      const indexes = await PwnedRangeCache.collection.indexes();
      seen.push(indexes.find(({ name }) => name === 'prefix_1'));
      return { data: 'S:1' };
    });

    expect(await run(SLICE)).toBe(0);
    const unique = expect.objectContaining({ key: { prefix: 1 }, unique: true }) as unknown;
    expect(seen).toEqual([unique, unique, unique, unique]);
  });

  it('is refused while another run holds the lock, and leaves that lock alone', async () => {
    const get = mockHibp(() => Promise.resolve({ data: 'S:1' }));
    await acquireJobLock(BREACH_SEED_LOCK_NAME, BREACH_SEED_LOCK_TTL_MS);
    const held = await lockRow();

    expect(await run(SLICE)).toBe(1);

    expect(err).toEqual([
      'Another breach-seed run holds the lock. Aborting to avoid a concurrent seed.',
    ]);
    expect(await lockRow()).toEqual(held);
    expect(get).not.toHaveBeenCalled();
  });

  it('keeps the lock after a refused write until the last download is back', async () => {
    // A default batch is 1000 ranges, so 1100 prefixes reach one mid-run write.
    await mongoose.connection.db!.command({
      collMod: 'pwned_range_cache',
      validator: { prefix: { $ne: '00000' } },
    });
    try {
      let release!: () => void;
      const held = new Promise<{ data: string }>((resolve) => {
        release = () => {
          resolve({ data: 'LATE:1' });
        };
      });
      const get = mockHibp((prefix) =>
        prefix === '00005' ? held : Promise.resolve({ data: 'S:1' }),
      );
      const write = PwnedRangeCache.bulkWrite.bind(PwnedRangeCache);
      const bulk = vi.spyOn(PwnedRangeCache, 'bulkWrite');
      const written = new Promise<void>((resolve) => {
        bulk.mockImplementation(async (...args) => {
          try {
            return await write(...args);
          } finally {
            resolve();
          }
        });
      });

      const status = run(['--from=00000', '--to=0044B', '--concurrency=2']);
      await written;
      const fetched = get.mock.calls.length;
      expect(await lockRow()).not.toBeNull();
      expect(err).toEqual([]);

      release();
      expect(await status).toBe(1);
      expect(err).toEqual([expect.stringMatching(/^Breach seed failed: .*validation/i)]);
      expect(await lockRow()).toBeNull();
      expect(get).toHaveBeenCalledTimes(fetched);
      expect(bulk).toHaveBeenCalledTimes(1);
      expect(await PwnedRangeCache.countDocuments({ prefix: '00005' })).toBe(0);
      expect(out.join('\n')).not.toContain('Done');
    } finally {
      await mongoose.connection.db!.command({ collMod: 'pwned_range_cache', validator: {} });
    }
  });
});

describe('what a failed step leaves behind', () => {
  const boom = (what: string) => () => Promise.reject(new Error(`${what} broke`));
  const EXPIRES = 'The next run is refused until it expires (24 hours after this run started).';

  it.each<[string, Partial<SeedBreachesCliDeps>, string[]]>([
    [
      'connecting',
      { connect: boom('connect') },
      ['connect', 'error: Breach seed failed: connect broke', 'disconnect'],
    ],
    [
      'the index check',
      { ensureIndexes: boom('index') },
      ['connect', 'ensureIndexes', 'error: Breach seed failed: index broke', 'disconnect'],
    ],
    [
      'taking the lock',
      { acquireLock: boom('acquire') },
      [
        'connect',
        'ensureIndexes',
        'acquire',
        'error: Breach seed failed: acquire broke',
        'disconnect',
      ],
    ],
    [
      'a lock held elsewhere',
      { acquireLock: () => Promise.resolve(null) },
      [
        'connect',
        'ensureIndexes',
        'acquire',
        'error: Another breach-seed run holds the lock. Aborting to avoid a concurrent seed.',
        'disconnect',
      ],
    ],
    [
      'the seed',
      { seed: boom('seed') },
      [
        'connect',
        'ensureIndexes',
        'acquire',
        'seed',
        'error: Breach seed failed: seed broke',
        'release lock-7',
        'disconnect',
      ],
    ],
    [
      'releasing the lock',
      { releaseLock: boom('release') },
      [
        'connect',
        'ensureIndexes',
        'acquire',
        'seed',
        'release lock-7',
        `error: Could not release the breach-seed lock: release broke. ${EXPIRES}`,
        'disconnect',
      ],
    ],
    [
      'disconnecting',
      { disconnect: boom('disconnect') },
      [
        'connect',
        'ensureIndexes',
        'acquire',
        'seed',
        'release lock-7',
        'disconnect',
        'error: Could not close the MongoDB connection: disconnect broke',
      ],
    ],
    [
      'everything from the seed on',
      { seed: boom('seed'), releaseLock: boom('release'), disconnect: boom('disconnect') },
      [
        'connect',
        'ensureIndexes',
        'acquire',
        'seed',
        'error: Breach seed failed: seed broke',
        'release lock-7',
        `error: Could not release the breach-seed lock: release broke. ${EXPIRES}`,
        'disconnect',
        'error: Could not close the MongoDB connection: disconnect broke',
      ],
    ],
  ])('%s: exit 1, and only what was taken is given back', async (_label, steps, expected) => {
    expect(await run(SLICE, deps(steps))).toBe(1);
    expect(events).toEqual(expected);
  });

  it('never closes a connection it did not open, even when the seed fails', async () => {
    expect(await run(SLICE, deps({ isConnected: () => true, seed: boom('seed') }))).toBe(1);
    expect(events).toEqual([
      'ensureIndexes',
      'acquire',
      'seed',
      'error: Breach seed failed: seed broke',
      'release lock-7',
    ]);
  });

  it.each([
    ['', [], 'run the same command again'],
    [' of a fresh-enough refresh', ['--stale-days=1'], 'run the same command again'],
    [' under --force', ['--force'], 'run it again with --stale-days=1 instead of --force'],
    [
      ' under --stale-days=0',
      ['--stale-days=0'],
      'run it again with --stale-days=1 instead of --stale-days=0',
    ],
  ])(
    'exits 1 when prefixes failed%s, names the first twenty and says how to fill them',
    async (_name, flags, advice) => {
      const failed = Array.from({ length: 21 }, (_v, i) => `F${String(i).padStart(4, '0')}`);
      const seed = () => Promise.resolve({ ...COMPLETE, failed });
      expect(await run([...SLICE, ...flags], deps({ seed }))).toBe(1);
      expect(err).toEqual([
        `21 prefix(es) failed after retries. To fill the gaps, ${advice}. ` +
          `First few: ${failed.slice(0, 20).join(', ')}`,
      ]);
      expect(out).toContain('Done after 0s — fetched 4, skipped 0, failed 21.');
    },
  );
});

describe('what it prints', () => {
  it('hides the credentials of the connection string', async () => {
    const credentials = ['operator', 'hunter2'].join(':');
    mutableConfig.MONGODB_URI = `mongodb://${credentials}@db.internal:27017/hvault`;
    expect(await run(SLICE, deps())).toBe(0);
    expect(out).toContain('Connecting to MongoDB: mongodb://***@db.internal:27017/hvault');
    expect(out.join('\n')).not.toContain('hunter2');
  });

  it('reports progress as a percentage, and how long the run took', async () => {
    const seed = (options: SeedOptions) => {
      options.onProgress?.(1000, 3000, 2);
      clock += 61_400;
      return Promise.resolve(COMPLETE);
    };
    expect(await run(SLICE, deps({ seed }))).toBe(0);
    expect(out).toContain('  1000/3000 (33.3%) — failed so far: 2');
    expect(out).toContain('Done after 61s — fetched 4, skipped 0, failed 0.');
  });
});

describe('the entry point', () => {
  it('runs the command with the process arguments and sets the exit status from it', async () => {
    const savedArgv = process.argv;
    const savedExitCode = process.exitCode;
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    process.argv = ['node', 'seedBreaches.js', '--concurrency=0'];
    try {
      await import('../src/cli/seedBreaches.js');
      expect(process.exitCode).toBe(1);
      expect(error.mock.calls).toEqual([
        ['Invalid --concurrency: expected a positive integer (e.g. --concurrency=24).'],
      ]);
    } finally {
      process.argv = savedArgv;
      process.exitCode = savedExitCode;
    }
  });
});

describe('signals', () => {
  const CASES = [
    ['SIGINT', 130],
    ['SIGTERM', 143],
  ] as const;

  describe.each(CASES)('%s before the run is complete exits %i', (signal, status) => {
    /** A step that succeeds, with the signal arriving while it runs. */
    const interrupted =
      <T>(result: T) =>
      () => {
        signals.emit(signal);
        return Promise.resolve(result);
      };

    it.each<[string, Partial<SeedBreachesCliDeps>, string[]]>([
      ['while it connects', { connect: interrupted(undefined) }, ['connect', 'disconnect']],
      [
        'while it checks the indexes',
        { ensureIndexes: interrupted(undefined) },
        ['connect', 'ensureIndexes', 'disconnect'],
      ],
      [
        'while it takes the lock, which is then given back unused',
        { acquireLock: interrupted('lock-7') },
        ['connect', 'ensureIndexes', 'acquire', 'release lock-7', 'disconnect'],
      ],
      [
        'while it finds the lock taken',
        { acquireLock: interrupted(null) },
        [
          'connect',
          'ensureIndexes',
          'acquire',
          'error: Another breach-seed run holds the lock. Aborting to avoid a concurrent seed.',
          'disconnect',
        ],
      ],
      [
        'while it seeds',
        { seed: interrupted(INTERRUPTED) },
        ['connect', 'ensureIndexes', 'acquire', 'seed', 'release lock-7', 'disconnect'],
      ],
    ])('%s', async (_label, steps, expected) => {
      expect(await run(SLICE, deps(steps))).toBe(status);
      expect(events).toEqual(expected);
      expect(out.join('\n')).toContain(`${signal} received: finishing what is in flight`);
      expect(out.join('\n')).not.toContain('Done');
      expect(exit).not.toHaveBeenCalled();
    });

    it('whatever else goes wrong, and every failure is still reported', async () => {
      const steps = deps({
        seed: () => {
          signals.emit(signal);
          return Promise.reject(new Error('disk full'));
        },
        releaseLock: () => Promise.reject(new Error('no primary')),
        disconnect: () => Promise.reject(new Error('socket hang up')),
      });
      expect(await run(SLICE, steps)).toBe(status);
      expect(err).toEqual([
        'Breach seed failed: disk full',
        expect.stringContaining('Could not release the breach-seed lock: no primary.'),
        'Could not close the MongoDB connection: socket hang up',
      ]);
    });

    it('with the real seeder: what was fetched is stored, the lock is free, a re-run continues', async () => {
      const get = mockHibp((prefix) => {
        if (prefix === '00001') signals.emit(signal);
        return Promise.resolve({ data: 'S:1' });
      });

      expect(await run([...SLICE, '--concurrency=1'])).toBe(status);
      expect(await PwnedRangeCache.distinct('prefix')).toEqual(['00000', '00001']);
      expect(await lockRow()).toBeNull();
      expect(out).toContain('Interrupted after 0s — fetched 2, skipped 0, failed 0.');
      expect(out).toContain(
        'Every range fetched is stored. To continue, run the same command again.',
      );

      expect(await run([...SLICE, '--concurrency=1'])).toBe(0);
      expect(get).toHaveBeenCalledTimes(4);
      expect(out).toContain('Done after 0s — fetched 2, skipped 2, failed 0.');
    });
  });

  it('says how to continue an interrupted --force, and that refreshes only what is left', async () => {
    await PwnedRangeCache.create(
      ['00000', '00001', '00002', '00003'].map((prefix) => ({
        prefix,
        range: 'OLD:1',
        source: 'seed' as const,
        fetchedAt: new Date(Date.now() - 3 * 24 * 3_600_000),
      })),
    );
    const get = mockHibp((prefix) => {
      if (prefix === '00001') signals.emit('SIGINT');
      return Promise.resolve({ data: 'NEW:1' });
    });

    expect(await run([...SLICE, '--concurrency=1', '--force'])).toBe(130);
    expect(out).toContain(
      'Every range fetched is stored. To continue, run it again with --stale-days=1 instead of --force.',
    );
    expect(await PwnedRangeCache.countDocuments({ range: 'OLD:1' })).toBe(2);

    expect(await run([...SLICE, '--concurrency=1', '--stale-days=1'])).toBe(0);
    expect(get).toHaveBeenCalledTimes(4);
    expect(await PwnedRangeCache.countDocuments({ range: 'NEW:1' })).toBe(4);
  });

  it('is listening before it connects', async () => {
    const connect = () => {
      expect(signals.listenerCount('SIGINT')).toBe(1);
      expect(signals.listenerCount('SIGTERM')).toBe(1);
      return Promise.resolve();
    };
    expect(await run(SLICE, deps({ connect }))).toBe(0);
    expect(err).toEqual([]);
  });

  it.each<[string, SeedResult, number]>([
    ['every prefix is stored', COMPLETE, 0],
    ['one prefix failed', { ...COMPLETE, failed: ['00002'] }, 1],
  ])(
    'a signal that came too late to cost a prefix keeps the status of the run: %s',
    async (_label, result, status) => {
      const seed = () => {
        signals.emit('SIGINT');
        return Promise.resolve(result);
      };
      expect(await run(SLICE, deps({ seed }))).toBe(status);
      expect(out).toContain(
        'The signal came after the last prefix had been taken: every prefix has been tried.',
      );
      expect(out.join('\n')).not.toContain('Interrupted');
    },
  );

  describe.each(['releaseLock', 'disconnect'] as const)('during %s', (step) => {
    const late = {
      [step]: () => {
        signals.emit('SIGTERM');
        return Promise.resolve();
      },
    };

    it.each<[string, Partial<SeedBreachesCliDeps>, number]>([
      ['a completed run stays 0', {}, 0],
      ['a failed run stays 1', { seed: () => Promise.reject(new Error('disk full')) }, 1],
    ])('%s, the clean-up finishes and the signal is reported', async (_label, steps, status) => {
      expect(await run(SLICE, deps({ ...steps, ...late }))).toBe(status);
      expect(events.slice(-2)).toEqual(['release lock-7', 'disconnect']);
      expect(out.join('\n')).toContain('SIGTERM received: the run had already ended');
      expect(out.join('\n')).not.toContain('finishing what is in flight');
      expect(exit).not.toHaveBeenCalled();
    });
  });

  describe('a second signal', () => {
    /** Raises each signal, the given time after the first, while the seeder runs. */
    const raise = (...received: [signal: string, at: number][]) =>
      deps({
        seed: () => {
          const start = clock;
          for (const [signal, at] of received) {
            clock = start + at;
            signals.emit(signal);
          }
          return Promise.resolve(INTERRUPTED);
        },
      });

    it('exits at once with its status, and says the lock may stay', async () => {
      await run(SLICE, raise(['SIGINT', 0], ['SIGINT', 1_000]));
      expect(exit).toHaveBeenCalledExactlyOnceWith(130);
      expect(err).toEqual([
        'SIGINT received: exiting without cleaning up. If this run still held its lock, the next ' +
          'one is refused until the lock expires (24 hours after this run started).',
      ]);
    });

    it('is the same key press when it is the same signal inside the window', async () => {
      const again = 999;
      expect(await run(SLICE, raise(['SIGINT', 0], ['SIGINT', 0], ['SIGINT', again]))).toBe(130);
      expect(exit).not.toHaveBeenCalled();
      expect(err).toEqual([]);
      expect(out.filter((line) => line.includes('SIGINT received'))).toHaveLength(1);
    });

    it('a held key still gets out: the window starts at the first signal and does not slide', async () => {
      await run(SLICE, raise(['SIGINT', 0], ['SIGINT', 600], ['SIGINT', 1200]));
      expect(exit).toHaveBeenCalledExactlyOnceWith(130);
    });

    it('a different signal is never a repeat: it exits at once, with its own status', async () => {
      await run(SLICE, raise(['SIGINT', 0], ['SIGTERM', 0]));
      expect(exit).toHaveBeenCalledExactlyOnceWith(143);
    });

    it('also cuts the clean-up short', async () => {
      const releaseLock = () => {
        signals.emit('SIGTERM');
        signals.emit('SIGINT');
        return Promise.resolve();
      };
      await run(SLICE, deps({ releaseLock }));
      expect(exit).toHaveBeenCalledExactlyOnceWith(130);
    });
  });

  it('by default listens to the process itself, and leaves by process.exit', async () => {
    const before = [process.listeners('SIGINT'), process.listeners('SIGTERM')];
    const leave = vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never);
    const own = (signal: 'SIGINT' | 'SIGTERM', known: unknown[]) =>
      process.listeners(signal).filter((listener) => !known.includes(listener));
    const seed = () => {
      // Called directly: raising a real signal would reach the test runner too.
      const [int] = own('SIGINT', before[0]!);
      const [term] = own('SIGTERM', before[1]!);
      int?.('SIGINT');
      int?.('SIGINT');
      expect(leave).not.toHaveBeenCalled();
      term?.('SIGTERM');
      return Promise.resolve(INTERRUPTED);
    };

    const status = await runSeedBreachesCli(SLICE, io, {
      isConnected: () => true,
      ensureIndexes: () => Promise.resolve(),
      seed,
    });

    expect(status).toBe(130);
    // The clock is the real one here as well: it told the repeat from a second press.
    expect(out).toContainEqual(expect.stringMatching(/^Interrupted after \d+s — /));
    expect(leave).toHaveBeenCalledExactlyOnceWith(143);
    expect([process.listeners('SIGINT'), process.listeners('SIGTERM')]).toEqual(before);
  });
});
