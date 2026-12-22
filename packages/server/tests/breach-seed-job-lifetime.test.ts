/**
 * The scheduled breach-seed refresh holds its lock for as long as the seeder runs.
 *
 * `breach-seed-cron.test.ts` stubs the lock, the tracker and the model, so it can
 * say which calls the tick makes and nothing about how long the lock lives. Here
 * they are the real ones, against the suite's database; only node-cron (to fire a
 * tick by hand) and the seeder (whose end the test decides) are replaced.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const h = vi.hoisted(() => ({
  tick: undefined as undefined | (() => Promise<void>),
  seed: vi.fn(),
  stopCron: vi.fn(),
}));

vi.mock('node-cron', () => ({
  default: {
    validate: () => true,
    schedule: (_expression: string, tick: () => Promise<void>) => {
      h.tick = tick;
      return { stop: h.stopCron };
    },
  },
}));
vi.mock('../src/utils/breachSeed.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/utils/breachSeed.js')>()),
  seedBreachCorpus: h.seed,
}));

import { config } from '../src/config/index.js';
import { BREACH_SEED_LOCK_NAME, initBreachRangeCache } from '../src/jobs/breachSeed.js';
import { JobLock } from '../src/models/JobLock.js';
import type { SeedOptions, SeedResult } from '../src/utils/breachSeed.js';
import { acquireJobLock, releaseJobLock } from '../src/utils/jobLock.js';
import { getRunningJobs } from '../src/utils/jobTracker.js';

const mutableConfig = config as unknown as Record<string, unknown>;
const saved = {
  BREACH_SEED_REFRESH_CRON: mutableConfig.BREACH_SEED_REFRESH_CRON,
  BREACH_SEED_AUTO: mutableConfig.BREACH_SEED_AUTO,
};

const RESULT: SeedResult = { fetched: 1, skipped: 0, failed: [], aborted: false };

/**
 * The next seeder run, ended by the test. `started` settles with the options the job
 * passed, once the job has the lock and calls the seeder.
 */
function holdSeeder(): {
  started: Promise<SeedOptions>;
  finish: (result?: SeedResult) => void;
  fail: (error: Error) => void;
} {
  let finish!: (result: SeedResult) => void;
  let fail!: (error: Error) => void;
  const ended = new Promise<SeedResult>((resolve, reject) => {
    finish = resolve;
    fail = reject;
  });
  const started = new Promise<SeedOptions>((resolve) => {
    h.seed.mockImplementationOnce((options: SeedOptions) => {
      resolve(options);
      return ended;
    });
  });
  return {
    started,
    finish: (result = RESULT) => {
      finish(result);
    },
    fail,
  };
}

const lockRow = () => JobLock.findOne({ jobName: BREACH_SEED_LOCK_NAME }).lean();

let job: Awaited<ReturnType<typeof initBreachRangeCache>>;

beforeEach(async () => {
  h.seed.mockReset();
  h.stopCron.mockReset();
  mutableConfig.BREACH_SEED_REFRESH_CRON = '0 3 * * 0';
  mutableConfig.BREACH_SEED_AUTO = true;
  job = await initBreachRangeCache();
});

afterEach(() => {
  vi.restoreAllMocks();
  Object.assign(mutableConfig, saved);
});

describe('the scheduled breach-seed refresh', () => {
  it.each([
    [
      'finishes',
      (seeder: ReturnType<typeof holdSeeder>) => {
        seeder.finish();
      },
    ],
    [
      'fails',
      (seeder: ReturnType<typeof holdSeeder>) => {
        seeder.fail(new Error('disk full'));
      },
    ],
  ])(
    'keeps the lock and stays listed until the seeder %s, then releases its own lock once',
    async (_label, end) => {
      const seeder = holdSeeder();
      const release = vi.spyOn(JobLock, 'deleteOne');

      const running = h.tick!();
      await seeder.started;

      const held = await lockRow();
      expect(held?.expiresAt.getTime()).toBeGreaterThan(Date.now());
      const listed = getRunningJobs();
      expect(listed).toHaveLength(1);
      expect(listed[0]).toBe(running);
      expect(release).not.toHaveBeenCalled();

      end(seeder);
      // A failed refresh is logged, never thrown at the scheduler.
      await expect(running).resolves.toBeUndefined();

      expect(release.mock.calls).toEqual([
        [{ jobName: BREACH_SEED_LOCK_NAME, lockedBy: held?.lockedBy }],
      ]);
      expect(await lockRow()).toBeNull();
      expect(getRunningJobs()).toEqual([]);
    },
  );

  it('refuses a second tick while the first still seeds, and admits one afterwards', async () => {
    const seeder = holdSeeder();
    const first = h.tick!();
    await seeder.started;
    const held = await lockRow();

    await h.tick!();
    expect(h.seed).toHaveBeenCalledTimes(1);
    // The refused tick neither took nor released the lock it did not own.
    expect(await lockRow()).toEqual(held);

    seeder.finish();
    await first;

    h.seed.mockResolvedValueOnce(RESULT);
    await h.tick!();
    expect(h.seed).toHaveBeenCalledTimes(2);
    expect(await lockRow()).toBeNull();
  });

  it('stopping it aborts the running seeder, and the lock goes when that run has ended, not before', async () => {
    const seeder = holdSeeder();
    const release = vi.spyOn(JobLock, 'deleteOne');
    const running = h.tick!();
    const { signal } = await seeder.started;
    expect(signal).toEqual({ aborted: false });

    await job!.stop();

    expect(h.stopCron).toHaveBeenCalledTimes(1);
    expect(signal).toEqual({ aborted: true });
    // Ranges already asked for are still being stored: nobody else may start yet.
    const held = await lockRow();
    expect(held).not.toBeNull();
    expect(release).not.toHaveBeenCalled();

    seeder.finish({ fetched: 3, skipped: 0, failed: [], aborted: true });
    await running;

    expect(release.mock.calls).toEqual([
      [{ jobName: BREACH_SEED_LOCK_NAME, lockedBy: held?.lockedBy }],
    ]);
    // A seed run by hand after the restart is admitted at once, not a day later.
    const next = await acquireJobLock(BREACH_SEED_LOCK_NAME, 60_000);
    expect(next).not.toBeNull();
    await releaseJobLock(BREACH_SEED_LOCK_NAME, next!);
  });

  it('a stop that arrives while the lock is still being taken reaches the seeder too', async () => {
    const seeder = holdSeeder();
    const running = h.tick!();

    // Nothing has been awaited since the tick, so its lock request is still out.
    expect(h.seed).not.toHaveBeenCalled();
    await job!.stop();

    expect((await seeder.started).signal).toEqual({ aborted: true });
    seeder.finish({ fetched: 0, skipped: 0, failed: [], aborted: true });
    await running;
    expect(await lockRow()).toBeNull();
  });
});
