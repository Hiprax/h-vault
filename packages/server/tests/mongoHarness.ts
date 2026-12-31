/**
 * Ownership of the suite's mongod instances and of the process-wide mongoose
 * connection.
 *
 * Two defects live here, and both are parallelism/ordering defects rather than
 * bugs in any single test:
 *
 * ── 1. The borrowed connection ──────────────────────────────────────────────
 *
 * Five `describe` blocks need a REPLICA SET, because `supportsTransactions()` is
 * false against a standalone server and the transactional branches of
 * `refresh`, `changePassword`, `cascadeDeleteUser`, `importVault` and
 * `bulkReEncrypt` are unreachable without one. Each of them used to open with
 * `await mongoose.disconnect()`, stand up a `MongoMemoryReplSet`, and
 * `mongoose.connect(replSet.getUri())` — on the process-wide mongoose singleton
 * that `tests/setup.ts` connected to a standalone server — and then close in an
 * `afterAll` that disconnected and stopped the replica set WITHOUT reconnecting.
 *
 * That works only if the swapping block is the last thing in its file, which is
 * why each of the five carried a comment saying so. It is a declared,
 * load-bearing dependence on declaration order, and `sequence.shuffle` reorders
 * blocks WITHIN a file: as soon as a swapping block runs early, every later
 * block in that file talks to a closed client (`MongoNotConnectedError`) and
 * `setup.ts`'s `afterEach` dereferences a `connection.db` that is gone.
 *
 * {@link useReplicaSetConnection} is the fix: the block still borrows the
 * connection, but the borrow is a lifecycle with a matching RETURN — its
 * `afterAll` reconnects to the standalone URI the harness is holding, so the
 * suite is in exactly the state the next block expects, wherever the shuffle
 * puts it.
 *
 * ── 2. The mongod port race ─────────────────────────────────────────────────
 *
 * Vitest runs test files in parallel forks, each creating its own mongod. Left
 * to itself, `mongodb-memory-server` asks `getFreePort()` for a port, and on the
 * FIRST attempt only it honours a preferred port; every later attempt falls back
 * to `listen(0)`, i.e. an OS-assigned ephemeral port. Its ports cache is
 * per-process, so it cannot see the port a sibling fork just took: two forks
 * probe, both see the port free, both hand it to mongod, and the loser dies with
 * `Port "45543" already in use` — taking an unrelated test file down with it.
 *
 * {@link createStandaloneMongo} and {@link createReplicaSet} therefore hand mms a
 * PREFERRED port drawn from a band that belongs to this worker alone
 * ({@link preferredPort}), so two concurrent forks never probe the same number,
 * and retry on a fresh candidate if the residual check-then-bind race is still
 * lost. Nothing here pins the suite to one worker: single-worker mode hides
 * shared state rather than fixing it (Forbidden Action 7).
 */
import { existsSync, readFileSync } from 'node:fs';
import { MongoMemoryReplSet, MongoMemoryServer } from 'mongodb-memory-server';
import mongoose from 'mongoose';
import { afterAll, beforeAll } from 'vitest';
import { withEgressAllowed } from './egressGuard.js';
import { applyMongoKernelCompat } from './mongoKernelCompat.js';

/**
 * SERVER-121912 — every mongod this file spawns has to have the rseq tunable in its
 * inherited environment or it aborts at startup on Linux kernels 6.19.0 to 7.0.13.
 * See `scripts/ci/lib/mongo-rseq.mjs` for why, and why it is a merge.
 *
 * It is applied HERE, at module scope, as well as in `tests/setup.ts`, and this is not
 * a live fix: every specialised vitest config in this package (`storage`, `resource`,
 * `recovery`, `mutation`, `upgrade`, `fuzz`, …) spreads `...baseTest` from
 * `vitest.config.ts` and so inherits its `setupFiles`, checked. Two reasons to put it
 * at the spawn site anyway.
 *
 * The first is structural, and it is what this call buys: THIS module is where mongod
 * is actually constructed — both {@link createStandaloneMongo} and `createReplicaSet`
 * are below — so making it self-sufficient is what lets
 * `tests/docker-hardening.test.ts` ENUMERATE the repository's mongod launch sites
 * ("every file that constructs one applies the tunable at module scope") instead of
 * listing two of them by name. An exception saying "this one is covered by another
 * file" is exactly the kind of hole that let the smoke gate go unchecked.
 *
 * The second is that the inheritance above is a convention, not a guarantee. It is
 * held by an object spread that any config is free to override, and several of them
 * already override `coverage` exactly that way (the storage, resource, recovery,
 * mutation, upgrade and fuzz configs do; the security and observability ones name no
 * `coverage` key at all) — so a config that set its own `setupFiles`, or a script that
 * imported this harness outside vitest, would silently spawn an aborting mongod. The
 * merge is idempotent, so both calls cost nothing.
 */
applyMongoKernelCompat();

/**
 * The first port of the kernel's ephemeral range: the bottom of the ports the OS
 * hands to client sockets, which the band pool must stay below.
 *
 * READ from `/proc/sys/net/ipv4/ip_local_port_range`, never assumed: Linux's
 * default starts at `32768`, and a host may move it (`20000`–`32767` since
 * 2026-10-29), where a pool placed for the default lies entirely inside the range
 * and the collision class it exists to remove is back. Where the file is absent
 * (Windows, whose range starts at `49152`), Linux's default is used, which keeps
 * the pool far below Windows' too.
 */
function readEphemeralPortFloor(rangeFile = '/proc/sys/net/ipv4/ip_local_port_range'): number {
  if (!existsSync(rangeFile)) return 32_768;
  const text = readFileSync(rangeFile, 'utf8');
  const floor = Number(text.trim().split(/\s+/)[0]);
  if (!Number.isInteger(floor) || floor <= 0) {
    throw new Error(`${rangeFile} is not a port range: ${JSON.stringify(text)}`);
  }
  return floor;
}

/**
 * The fixed ports this project's development and test stack binds: 5000 API, 5173 Vite, 8080 stack
 * ingress, 27017 the E2E mongod. Two release-time scripts bind fixed ports too, the deploy drill
 * (scripts/ci/deploy-drill.mjs, 18080) and the release image smoke (scripts/ci/release-images.mjs,
 * 18090); on a host whose range starts at 20000 both fall inside the pool (15232-19999). A test
 * mongod that meets one of them while a drill is running loses that bind, and {@link withPortRetry}
 * moves on to another candidate; the other way round, a drill started while a test mongod holds its
 * port fails to bind, so do not run a drill and the test suites at the same time on such a host.
 */
export const OWN_PORTS: readonly number[] = [5000, 5173, 8080, 27_017];

/** How far below the ephemeral floor the band pool reaches: 28000 up to Linux's default floor. */
const BAND_POOL_SPAN = 32_768 - 28_000;

/**
 * First port of the band pool for a kernel whose ephemeral range starts at
 * `floor`: the pool ends right below the floor, so a harness mongod cannot
 * collide with an OS-assigned client socket — which is the collision class that
 * produced the observed failure. On Linux's default range that is 28000.
 *
 * A floor that would put the pool over one of {@link OWN_PORTS}, or down into the
 * privileged ports, is refused by name rather than worked around.
 */
export function portBandStart(floor: number): number {
  const start = floor - BAND_POOL_SPAN;
  const clash = OWN_PORTS.find((port) => port >= start && port < floor);
  if (start < 1024 || clash !== undefined) {
    throw new Error(
      `The kernel's ephemeral range starts at ${String(floor)}, so the mongod port pool below it ` +
        `(${String(start)}-${String(floor - 1)}) would ` +
        (clash === undefined
          ? 'reach the privileged ports'
          : `cover port ${String(clash)}, which this project binds`) +
        '; move the range (net.ipv4.ip_local_port_range) or this pool.',
    );
  }
  return start;
}

/**
 * The kernel's floor, read once. Exported so `mongoHarness.test.ts` can assert the
 * pool against the real value: a test that hardcoded a number would stay green if
 * the floor moved, which is how the pool once sat inside a moved range unnoticed.
 */
export const EPHEMERAL_PORT_FLOOR = readEphemeralPortFloor();

/** First port of the band pool on this host. */
export const PORT_BAND_START = portBandStart(EPHEMERAL_PORT_FLOOR);

/** Ports reserved per worker. Two mongods per file at once is the realistic peak. */
export const PORTS_PER_WORKER = 64;

/**
 * How many disjoint bands fit between {@link PORT_BAND_START} and the bottom of
 * the kernel's ephemeral range. Bands beyond this wrap around; retry then covers
 * the overlap.
 *
 * DERIVED rather than written down, because a hardcoded ceiling is wrong in both
 * directions: too high and a band runs into the ephemeral range, which is the
 * collision class the bands exist to remove; too low and two worker slots more
 * than the ceiling apart share a band, silently reintroducing the intra-run race
 * on a host with many cores. The literal it replaces was 48 against a range that
 * fits 74.
 */
export const MAX_WORKER_BANDS = Math.floor(
  (EPHEMERAL_PORT_FLOOR - PORT_BAND_START) / PORTS_PER_WORKER,
);

/** Attempts before giving up and letting mms choose freely. */
const PORT_ATTEMPTS = 5;

/** Rotates within this worker's band so two instances in one file differ. */
let bandCursor = 0;

/**
 * This worker's band index.
 *
 * `VITEST_POOL_ID` is the pool SLOT (1..maxWorkers) and is what makes bands
 * disjoint between concurrently-running files. `VITEST_WORKER_ID` counts files
 * and grows without bound, so it is only a fallback — modulo the band count it
 * still spreads, it just no longer guarantees disjointness.
 */
export function workerBandIndex(
  env: NodeJS.ProcessEnv = process.env,
  parentPid: number = process.ppid,
): number {
  const raw = env['VITEST_POOL_ID'] ?? env['VITEST_WORKER_ID'] ?? '1';
  const parsed = Number.parseInt(raw, 10);
  const slot = Number.isInteger(parsed) && parsed > 0 ? parsed - 1 : 0;
  // The parent pid shifts the whole band assignment per VITEST RUN.
  //
  // Within one run every worker shares a parent, so distinct pool slots land on
  // distinct bands — that is a GUARANTEE (the shift is constant, so the mapping
  // stays injective) and it is the property that removes the observed race,
  // because `VITEST_POOL_ID` is a slot in 1..maxWorkers and only one worker holds
  // a slot at a time.
  //
  // Across two CONCURRENT runs — which this repo explicitly supports, see
  // `VITEST_COVERAGE_DIR` in vitest.config.ts — the shift makes a collision
  // UNLIKELY rather than impossible: two runs whose parent pids happen to be
  // congruent modulo the band count land on the same assignment. That residual
  // case degrades to the pre-existing behaviour (mms retries on an OS-assigned
  // port) rather than to a failure, so it is stated honestly here instead of
  // being claimed away.
  const runOffset = Number.isInteger(parentPid) ? Math.abs(parentPid) : 0;
  // Stryker's own worker index, which is the one case the two shifts above
  // cannot separate.
  //
  // `test:mutation` runs several test-runner processes at once, and every one of
  // them is a child of the same Stryker process (so `parentPid` is IDENTICAL)
  // pinned to a single vitest worker (so `VITEST_POOL_ID` is `1` in all of
  // them). Both discriminators therefore collapse and every concurrent runner
  // computes the same band — reintroducing exactly the port race the bands
  // exist to remove, in the one gate where a lost race is worst: a mongod that
  // fails to start fails its test file, and Stryker records a failing test file
  // as a KILLED mutant. That is a false kill, which inflates the score with a
  // test that never ran.
  //
  // The variable is set by `@stryker-mutator/vitest-runner` on each runner
  // process (it names its per-worker setup file with it) and is absent
  // everywhere else, so this term is 0 in every ordinary run and the mapping
  // above is unchanged.
  const strykerWorker = Number.parseInt(env['STRYKER_MUTATOR_WORKER'] ?? '0', 10);
  const strykerOffset = Number.isInteger(strykerWorker) && strykerWorker > 0 ? strykerWorker : 0;
  return (slot + strykerOffset + runOffset) % MAX_WORKER_BANDS;
}

/**
 * The next candidate port for this worker. Exported for its own test: a band
 * calculation that quietly returned the same port for every worker would
 * reintroduce the race while looking fixed.
 */
export function preferredPort(attempt: number): number {
  const offset = (bandCursor++ + attempt) % PORTS_PER_WORKER;
  return PORT_BAND_START + workerBandIndex() * PORTS_PER_WORKER + offset;
}

/**
 * mms surfaces a lost bind race as a stdout error naming the port.
 *
 * Exported for its own test: without one, deleting the `if (!isPortCollision(...))
 * throw` guard below — which turns a single clear "mongod binary is missing"
 * failure into five slow identical ones — would break nothing.
 */
export function isPortCollision(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /already in use|EADDRINUSE|address already in use/i.test(message);
}

export async function withPortRetry<T>(create: (port: number) => Promise<T>): Promise<T> {
  let lastError: unknown;

  for (let attempt = 0; attempt < PORT_ATTEMPTS; attempt += 1) {
    try {
      return await create(preferredPort(attempt));
    } catch (error) {
      // Only a port collision is retried. Retrying anything else (a missing
      // binary, a kernel that refuses to start mongod) would turn one clear
      // failure into five slow identical ones.
      if (!isPortCollision(error)) throw error;
      lastError = error;
    }
  }

  throw new Error(
    `Could not start mongod: ${String(PORT_ATTEMPTS)} candidate ports in band ` +
      `${String(PORT_BAND_START + workerBandIndex() * PORTS_PER_WORKER)}+ were all in use. ` +
      `Last error: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
  );
}

/**
 * The journal every mongod of this suite gets: one 8 MB file and no spare.
 *
 * MongoDB's default is a 100 MB file plus a 100 MB preallocated spare, reserved in
 * full at startup: 201 MB for an empty database. With one mongod per worker that was
 * 9.5 GB on a 48-CPU host, in an `os.tmpdir()` that is often a memory disk shared
 * with everything else on the machine, and the suite then failed at an index build
 * (MongoDB refuses one below 500 MB free) for a reason no test names.
 *
 * Only the reservation changes. The journal stays on, a write acknowledged with
 * `j: true` survives a killed mongod, and a record larger than the file (a 16 MB
 * document, a 60 MB transaction) still commits: measured on mongod 8.2.6, and the suite runs on 8.3.
 */
const TEST_JOURNAL_ARGS: readonly string[] = [
  '--wiredTigerEngineConfigString',
  'log=(file_max=8MB,prealloc=false)',
];

/** The standalone mongod every test file gets by default. */
export async function createStandaloneMongo(): Promise<MongoMemoryServer> {
  return withPortRetry((port) =>
    MongoMemoryServer.create({ instance: { port, args: [...TEST_JOURNAL_ARGS] } }),
  );
}

/**
 * A single-node replica set: the only topology where `supportsTransactions()` is
 * true and `session.withTransaction(...)` actually runs.
 *
 * Not exported: {@link useReplicaSetConnection} is the only legitimate caller, and
 * a block that stood one up itself would be back to owning a connection lifecycle
 * by hand. The `withEgressAllowed` wrapper covers the case where THIS is the first
 * mongod of the run (a lazier `setup.ts`, or a file that only uses the helper), so
 * the binary can still be provisioned on a machine that has not cached it.
 *
 * `args` are extra mongod arguments, for a block that needs a server parameter only
 * settable at start (`enableTestCommands`, without which there are no failpoints).
 */
async function createReplicaSet(args: readonly string[] = []): Promise<MongoMemoryReplSet> {
  return withEgressAllowed(() =>
    withPortRetry((port) =>
      MongoMemoryReplSet.create({
        replSet: { count: 1, storageEngine: 'wiredTiger' },
        instanceOpts: [{ port, args: [...TEST_JOURNAL_ARGS, ...args] }],
      }),
    ),
  );
}

/**
 * The URI of the standalone server `tests/setup.ts` owns, so a block that
 * borrows the connection knows what to return it to.
 */
let standaloneUri: string | undefined;

/**
 * The URI the process-wide mongoose singleton is connected to RIGHT NOW —
 * the standalone by default, the replica set while a block has borrowed the
 * connection.
 *
 * It exists for the crash drill (`tests/recovery/`), which spawns a real child
 * process that has to reach THE SAME database this worker is using: without it
 * the child would either guess or be handed a URI the enclosing block has since
 * swapped away from, and a probe pointed at the wrong database asserts nothing
 * while looking green. Maintained beside the two places that actually move the
 * connection, so it cannot describe a state the process is not in.
 */
let activeUri: string | undefined;

/** Called once by `tests/setup.ts` after it starts its server. */
export function setStandaloneUri(uri: string): void {
  standaloneUri = uri;
  activeUri = uri;
}

/**
 * Points the process-wide mongoose singleton at `uri` and builds every model's
 * indexes there.
 *
 * The one way a test moves the connection outside {@link useReplicaSetConnection},
 * so that {@link getActiveMongoUri} cannot describe a database the process left.
 * The caller owns the RETURN: pair it with {@link restoreStandaloneConnection}
 * in a `finally`, or the next test in the file — and `tests/setup.ts`'s own
 * `afterEach` truncation — runs against the wrong database.
 */
export async function switchMongoConnection(uri: string): Promise<void> {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
  await mongoose.connect(uri);
  activeUri = uri;
  await buildModelIndexes();
}

/** Returns the borrowed connection to the standalone server `setup.ts` owns. */
export async function restoreStandaloneConnection(): Promise<void> {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
  await mongoose.connect(getStandaloneUri());
  activeUri = getStandaloneUri();
}

/** The URI of the mongod this worker is connected to at this moment. */
export function getActiveMongoUri(): string {
  if (activeUri === undefined) {
    throw new Error(
      'No mongod URI is registered. tests/setup.ts must call setStandaloneUri() in its ' +
        'beforeAll before anything asks which database this worker is using.',
    );
  }
  return activeUri;
}

export function getStandaloneUri(): string {
  if (standaloneUri === undefined) {
    throw new Error(
      'The standalone mongod URI is not registered. tests/setup.ts must call ' +
        'setStandaloneUri() in its beforeAll before any block borrows the connection.',
    );
  }
  return standaloneUri;
}

/**
 * Builds every registered model's indexes on the CURRENT connection.
 *
 * `createIndexes()` rather than `init()`: `init()` memoizes on `Model.$init`, so
 * after a connection swap it resolves instantly having built nothing on the new
 * database. Several behaviours under test are enforced BY these indexes and not
 * by application code — `acquireJobLock`'s mutual exclusion is the unique
 * `jobName` index, and a retried create's 409 is the derived `_id` colliding —
 * so a block running against an index-less database asserts the wrong thing
 * rather than failing.
 */
export async function buildModelIndexes(): Promise<void> {
  await Promise.all(Object.values(mongoose.models).map((model) => model.createIndexes()));
}

/**
 * Points the process-wide mongoose singleton at a fresh single-node replica set
 * for the enclosing `describe`, and puts it back afterwards.
 *
 * Call it as the first statement of the block. The hooks it registers run before
 * any the block adds afterwards, so a `beforeAll` that asserts
 * `supportsTransactions(...)` — worth keeping, since it is the difference
 * between testing the transactional branch and silently testing the fallback —
 * still sees the swapped connection.
 *
 * The `afterAll` reconnects to {@link getStandaloneUri} unconditionally, even
 * when this block is the last in its file. Making the restore conditional on
 * "is anything left to run" is not possible from inside a hook, and a restore
 * that only happens sometimes is the defect this function exists to remove.
 *
 * `connectOptions` reach the borrowed connection only (`monitorCommands`, say, for a
 * suite that listens to the driver); the restored one is always the plain default.
 * `args` are extra arguments for the borrowed mongod.
 */
export function useReplicaSetConnection(
  options: {
    timeoutMs?: number;
    connectOptions?: mongoose.ConnectOptions;
    args?: readonly string[];
  } = {},
): void {
  // Each call site passes the budget it carried before this helper existed
  // (120 s / 90 s / 60 s), so no block silently got a looser one. The default is
  // the largest of them because a single hook can now contain up to
  // `PORT_ATTEMPTS` replica-set starts, and the `afterAll` does strictly more work
  // than the hand-rolled version it replaced (stop, then reconnect).
  const timeoutMs = options.timeoutMs ?? 120_000;
  let replSet: MongoMemoryReplSet | undefined;

  beforeAll(async () => {
    // Keep the standalone server RUNNING (setup.ts owns its lifecycle and stops
    // it in its own afterAll); only the client connection moves.
    if (mongoose.connection.readyState !== 0) {
      await mongoose.disconnect();
    }
    replSet = await createReplicaSet(options.args);
    const uri = replSet.getUri();
    await mongoose.connect(uri, options.connectOptions);
    activeUri = uri;
    await buildModelIndexes();
  }, timeoutMs);

  afterAll(async () => {
    try {
      if (mongoose.connection.readyState !== 0) {
        // Swallowed deliberately, and ONLY here: if the disconnect fails the
        // connection is still open against the replica-set URI, and mongoose
        // rejects `connect()` on an active connection with a different string —
        // so an unhandled failure here would replace the real error with a
        // confusing one AND skip the restore. The `readyState` re-check in the
        // `finally` is what decides whether the restore is safe.
        await mongoose.disconnect().catch(() => undefined);
      }
      if (replSet) {
        await replSet.stop();
        replSet = undefined;
      }
    } finally {
      // Return what was borrowed. Without this the next block in the file — and
      // `setup.ts`'s own `afterEach` truncation — runs against a closed client.
      // In a `finally` so a failed stop still restores the connection rather
      // than cascading one teardown error into every remaining test.
      if (mongoose.connection.readyState === 0) {
        await mongoose.connect(getStandaloneUri());
        activeUri = getStandaloneUri();
      }
    }
  }, timeoutMs);
}
