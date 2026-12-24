import mongoose from 'mongoose';
import { config } from '../config/index.js';
import { BREACH_SEED_LOCK_NAME, BREACH_SEED_LOCK_TTL_MS } from '../jobs/breachSeed.js';
import { PwnedRangeCache } from '../models/PwnedRangeCache.js';
import {
  seedBreachCorpus,
  toPrefixHex,
  TOTAL_PREFIXES,
  type SeedOptions,
  type SeedResult,
  type SeedSignal,
} from '../utils/breachSeed.js';
import { acquireJobLock, releaseJobLock } from '../utils/jobLock.js';
import { errorMessage } from '../utils/logger.js';
import { createIndexesWithCurrentRetention } from '../utils/ttlIndexReconcile.js';
import type { CliIo } from './cliIo.js';
import { parseArgs } from './seedBreachesArgs.js';

/**
 * The breach-corpus seed command, apart from its two-line entry point
 * (`cli/seedBreaches.ts`, which documents the flags) so that every branch runs
 * under the suite.
 *
 * It owns three things and gives each back however the run ends: the job lock it
 * acquired, the database connection it opened, and its signal handlers.
 *
 * Exit statuses, first match wins:
 *
 * - 130 (SIGINT) or 143 (SIGTERM): interrupted before the run was complete. Unless
 *   an error was reported too, what had been fetched is stored, and the summary
 *   says how to continue.
 * - 1: a bad flag, a lock held by another run, an error, a prefix that failed
 *   after its retries, or a clean-up step that failed.
 * - 0: every prefix is in the cache.
 */

/** Exit statuses by convention: 128 plus the signal's number. */
const SIGNAL_STATUS = { SIGINT: 130, SIGTERM: 143 } as const;
type StopSignal = keyof typeof SIGNAL_STATUS;
const STOP_SIGNALS: readonly StopSignal[] = ['SIGINT', 'SIGTERM'];

/**
 * One Ctrl-C can arrive twice: the terminal signals the whole process group, and
 * a wrapper in front of the command (`npm run`, tsx) forwards its own copy. The
 * copies were measured up to 45 ms apart, so the same signal within this window
 * of the first is that one key press, not a demand to exit at once.
 */
const REPEATED_SIGNAL_WINDOW_MS = 1_000;

/** How long a lock nobody released keeps the next run out. */
const LOCK_HOURS = String(BREACH_SEED_LOCK_TTL_MS / 3_600_000);

/** How many failed prefixes the summary names. */
const FAILED_PREVIEW = 20;

/** The process, as far as the command listens to it. */
interface SignalSource {
  on: (signal: StopSignal, listener: () => void) => unknown;
  off: (signal: StopSignal, listener: () => void) => unknown;
}

/** Everything the command touches outside itself. */
export interface SeedBreachesCliDeps {
  isConnected: () => boolean;
  connect: () => Promise<unknown>;
  disconnect: () => Promise<void>;
  ensureIndexes: () => Promise<unknown>;
  acquireLock: () => Promise<string | null>;
  releaseLock: (lockId: string) => Promise<void>;
  seed: (options: SeedOptions) => Promise<SeedResult>;
  signals: SignalSource;
  /** Ends the process at once, skipping every clean-up. */
  exit: (status: number) => void;
  now: () => number;
}

const realDeps: SeedBreachesCliDeps = {
  isConnected: () => mongoose.connection.readyState === mongoose.ConnectionStates.connected,
  connect: () =>
    mongoose.connect(config.MONGODB_URI, {
      maxPoolSize: config.MONGO_MAX_POOL_SIZE,
      minPoolSize: config.MONGO_MIN_POOL_SIZE,
      serverSelectionTimeoutMS: 10_000,
    }),
  disconnect: () => mongoose.disconnect(),
  // The unique prefix index must exist before the bulk upserts; this also rebuilds
  // the on-demand TTL index if BREACH_CACHE_TTL_DAYS changed since it was built.
  ensureIndexes: () => createIndexesWithCurrentRetention(PwnedRangeCache),
  acquireLock: () => acquireJobLock(BREACH_SEED_LOCK_NAME, BREACH_SEED_LOCK_TTL_MS),
  releaseLock: (lockId) => releaseJobLock(BREACH_SEED_LOCK_NAME, lockId),
  seed: seedBreachCorpus,
  signals: process,
  exit: (status) => process.exit(status),
  now: () => performance.now(),
};

/** What the flags ask for, once they have been checked. */
interface SeedRequest {
  from: number;
  to: number;
  options: Pick<SeedOptions, 'force' | 'concurrency' | 'staleAfterDays'>;
}

/** Reads and checks the flags; a string is the reason they cannot be used. */
function readRequest(argv: readonly string[]): SeedRequest | string {
  const args = parseArgs(argv);
  const from = args.from ?? 0;
  const to = args.to ?? TOTAL_PREFIXES - 1;

  if (
    !Number.isInteger(from) ||
    !Number.isInteger(to) ||
    from < 0 ||
    to > TOTAL_PREFIXES - 1 ||
    from > to
  ) {
    return `Invalid --from/--to range: ${toPrefixHex(from)}..${toPrefixHex(to)}`;
  }
  // Fail fast on a malformed numeric flag. Without this a typo'd --concurrency
  // parses to NaN, which collapses the worker pool to zero and makes the run
  // report "fetched 0, failed 0" as if it had succeeded.
  if (
    args.concurrency !== undefined &&
    (!Number.isInteger(args.concurrency) || args.concurrency < 1)
  ) {
    return 'Invalid --concurrency: expected a positive integer (e.g. --concurrency=24).';
  }
  if (args.staleDays !== undefined && (!Number.isInteger(args.staleDays) || args.staleDays < 0)) {
    return 'Invalid --stale-days: expected a non-negative integer (e.g. --stale-days=30).';
  }

  return {
    from,
    to,
    options: {
      force: args.force,
      ...(args.concurrency !== undefined ? { concurrency: args.concurrency } : {}),
      ...(args.staleDays !== undefined ? { staleAfterDays: args.staleDays } : {}),
    },
  };
}

/** The command's view of SIGINT and SIGTERM while it runs. */
interface SignalWatch {
  /** The flag the seeder's workers stop on. */
  abort: SeedSignal;
  /** The signal that interrupted the work, if one did before {@link SignalWatch.workEnded}. */
  interruptedBy: () => StopSignal | undefined;
  /** From here on a signal can no longer interrupt the work, only cut the clean-up short. */
  workEnded: () => void;
  stop: () => void;
}

function watchSignals(io: CliIo, deps: SeedBreachesCliDeps): SignalWatch {
  const abort: SeedSignal = { aborted: false };
  let first: { name: StopSignal; at: number } | undefined;
  let interruptedBy: StopSignal | undefined;
  let working = true;

  const receive = (name: StopSignal): void => {
    const at = deps.now();
    if (first === undefined) {
      first = { name, at };
      if (working) {
        interruptedBy = name;
        abort.aborted = true;
        io.log(`\n${name} received: finishing what is in flight, then stopping.`);
      } else {
        io.log(`\n${name} received: the run had already ended, finishing the clean-up.`);
      }
      io.log(
        'Signal again after a second to exit at once; that can leave the seed locked for up to ' +
          `${LOCK_HOURS} hours.`,
      );
      return;
    }
    if (name === first.name && at - first.at < REPEATED_SIGNAL_WINDOW_MS) return;
    io.error(
      `${name} received: exiting without cleaning up. If this run still held its lock, the ` +
        `next one is refused until the lock expires (${LOCK_HOURS} hours after this run started).`,
    );
    deps.exit(SIGNAL_STATUS[name]);
  };

  const listeners = STOP_SIGNALS.map((name) => ({
    name,
    listener: () => {
      receive(name);
    },
  }));
  for (const { name, listener } of listeners) deps.signals.on(name, listener);

  return {
    abort,
    interruptedBy: () => interruptedBy,
    workEnded: () => {
      working = false;
    },
    stop: () => {
      for (const { name, listener } of listeners) deps.signals.off(name, listener);
    },
  };
}

function announce({ from, to }: SeedRequest, io: CliIo): void {
  io.log('');
  io.log(
    `Seeding ${String(to - from + 1)} prefix range(s) [${toPrefixHex(from)}..${toPrefixHex(to)}]`,
  );
  if (from === 0 && to === TOTAL_PREFIXES - 1) {
    io.log('WARNING: a full-corpus seed transfers roughly 30-40 GB and stores');
    io.log('         ~15-25 GB on disk (after WiredTiger compression). Ensure the');
    io.log('         MongoDB data volume has at least 40 GB free before continuing.');
    io.log('         The run is resumable: Ctrl-C stops it cleanly and says how to continue.');
  }
  io.log('');
}

/**
 * Runs the command and returns its exit status (see the module comment). Connects
 * to MongoDB only when the process is not connected already, and disconnects only
 * a connection it opened.
 */
export async function runSeedBreachesCli(
  argv: readonly string[],
  io: CliIo,
  overrides: Partial<SeedBreachesCliDeps> = {},
): Promise<number> {
  const request = readRequest(argv);
  if (typeof request === 'string') {
    io.error(request);
    return 1;
  }

  const deps = { ...realDeps, ...overrides };
  // Before anything is opened or acquired: the default action of a signal would
  // end the process there and leave a lock behind.
  const signals = watchSignals(io, deps);
  try {
    return await run(request, io, deps, signals);
  } finally {
    signals.stop();
  }
}

async function run(
  request: SeedRequest,
  io: CliIo,
  deps: SeedBreachesCliDeps,
  signals: SignalWatch,
): Promise<number> {
  const problems: string[] = [];
  const problem = (message: string): void => {
    problems.push(message);
    io.error(message);
  };

  let openedHere = false;
  let lockId: string | null = null;
  let complete = false;
  try {
    if (!deps.isConnected()) {
      // Set first: a connection attempt that fails is closed as well.
      openedHere = true;
      io.log(`Connecting to MongoDB: ${config.MONGODB_URI.replace(/\/\/[^@]+@/, '//***@')}`);
      await deps.connect();
    }
    if (!signals.interruptedBy()) await deps.ensureIndexes();
    if (!signals.interruptedBy()) {
      lockId = await deps.acquireLock();
      if (lockId === null) {
        problem('Another breach-seed run holds the lock. Aborting to avoid a concurrent seed.');
      }
    }
    if (lockId !== null && !signals.interruptedBy()) {
      complete = await seed(request, io, deps, signals, problem);
    }
  } catch (error: unknown) {
    problem(`Breach seed failed: ${errorMessage(error)}`);
  }
  signals.workEnded();

  if (lockId !== null) {
    try {
      await deps.releaseLock(lockId);
    } catch (error: unknown) {
      problem(
        `Could not release the breach-seed lock: ${errorMessage(error)}. The next run is refused ` +
          `until it expires (${LOCK_HOURS} hours after this run started).`,
      );
    }
  }
  if (openedHere) {
    try {
      await deps.disconnect();
    } catch (error: unknown) {
      problem(`Could not close the MongoDB connection: ${errorMessage(error)}`);
    }
  }

  const interruptedBy = signals.interruptedBy();
  if (interruptedBy !== undefined && !complete) return SIGNAL_STATUS[interruptedBy];
  return problems.length > 0 ? 1 : 0;
}

/** Runs the seeder and reports its result. Returns whether no prefix was left untried. */
async function seed(
  request: SeedRequest,
  io: CliIo,
  deps: SeedBreachesCliDeps,
  signals: SignalWatch,
  problem: (message: string) => void,
): Promise<boolean> {
  announce(request, io);
  const started = deps.now();
  const result = await deps.seed({
    ...request.options,
    fromPrefix: request.from,
    toPrefix: request.to,
    signal: signals.abort,
    onProgress: (done, total, failed) => {
      const percent = ((done / total) * 100).toFixed(1);
      io.log(`  ${String(done)}/${String(total)} (${percent}%) — failed so far: ${String(failed)}`);
    },
  });

  // With either flag the same command would start over, and without it a re-run
  // would skip the old copies this run did not get to.
  const { force, staleAfterDays } = request.options;
  const again =
    force || staleAfterDays === 0
      ? `run it again with --stale-days=1 instead of ${force ? '--force' : '--stale-days=0'}`
      : 'run the same command again';
  const seconds = ((deps.now() - started) / 1000).toFixed(0);
  io.log('');
  io.log(
    `${result.aborted ? 'Interrupted' : 'Done'} after ${seconds}s — fetched ${String(result.fetched)}, ` +
      `skipped ${String(result.skipped)}, failed ${String(result.failed.length)}.`,
  );
  if (result.aborted) {
    io.log(`Every range fetched is stored. To continue, ${again}.`);
  } else if (signals.interruptedBy() !== undefined) {
    io.log('The signal came after the last prefix had been taken: every prefix has been tried.');
  }
  if (result.failed.length > 0) {
    problem(
      `${String(result.failed.length)} prefix(es) failed after retries. To fill the gaps, ${again}. ` +
        `First few: ${result.failed.slice(0, FAILED_PREVIEW).join(', ')}`,
    );
  }
  return !result.aborted;
}
