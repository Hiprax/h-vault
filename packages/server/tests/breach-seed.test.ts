import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import axios from 'axios';
import mongoose from 'mongoose';
import { seedBreachCorpus, toPrefixHex } from '../src/utils/breachSeed.js';
import { PwnedRangeCache } from '../src/models/PwnedRangeCache.js';
import { withTestClock } from './clock.js';

/** Resolve every prefix to a canned body unless a per-url override is given. */
function mockHibp(bodyFor: (prefix: string) => string | Promise<never>) {
  return vi.spyOn(axios, 'get').mockImplementation((url: string) => {
    const prefix = url.split('/range/')[1] ?? '';
    const body = bodyFor(prefix);
    return body instanceof Promise ? body : Promise.resolve({ data: body });
  });
}

/** A promise the test settles by hand: the only barrier these cases wait on. */
interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
}

function defer<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

/** Lets every callback that is already due run, `unhandledRejection` included. */
async function settleDueWork(): Promise<void> {
  for (let turn = 0; turn < 5; turn++) {
    await new Promise<void>((done) => setImmediate(done));
  }
}

/** A range fetch that stays in flight until the test answers it. */
function heldRange(range: string) {
  const answer = defer<undefined>();
  return {
    release: () => {
      answer.resolve(undefined);
    },
    response: answer.promise.then(() => ({ data: range })),
  };
}

describe('seedBreachCorpus', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('imports a range of prefixes as source:"seed" with padding stripped', async () => {
    mockHibp(() => 'GOOD:3\r\nPAD:0');
    const res = await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 3,
      concurrency: 1,
      retries: 0,
    });

    expect(res.fetched).toBe(4);
    expect(res.skipped).toBe(0);
    expect(res.failed).toEqual([]);

    const doc = await PwnedRangeCache.findOne({ prefix: '00000' }).lean();
    expect(doc?.range).toBe('GOOD:3');
    expect(doc?.source).toBe('seed');
    expect(await PwnedRangeCache.estimatedDocumentCount()).toBe(4);
  });

  it('is idempotent: a second run skips everything already present', async () => {
    mockHibp(() => 'S:1');
    const first = await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 3,
      concurrency: 1,
      retries: 0,
    });
    expect(first.fetched).toBe(4);

    const second = await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 3,
      concurrency: 1,
      retries: 0,
    });
    expect(second.fetched).toBe(0);
    expect(second.skipped).toBe(4);
  });

  it('resumes: only missing prefixes are fetched', async () => {
    await PwnedRangeCache.create([
      { prefix: '00000', range: 'A:1', source: 'seed', fetchedAt: new Date() },
      { prefix: '00002', range: 'C:1', source: 'seed', fetchedAt: new Date() },
    ]);
    const getSpy = mockHibp(() => 'NEW:1');

    const res = await seedBreachCorpus({ fromPrefix: 0, toPrefix: 3, concurrency: 1, retries: 0 });

    expect(res.fetched).toBe(2); // 00001 and 00003
    expect(res.skipped).toBe(2);
    expect(getSpy).toHaveBeenCalledTimes(2);
  });

  it('--force re-fetches even fresh entries', async () => {
    await PwnedRangeCache.create(
      Array.from({ length: 4 }, (_v, i) => ({
        prefix: toPrefixHex(i),
        range: 'OLD:1',
        source: 'seed' as const,
        fetchedAt: new Date(),
      })),
    );
    mockHibp(() => 'FRESH:2');

    const res = await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 3,
      concurrency: 1,
      retries: 0,
      force: true,
    });

    expect(res.fetched).toBe(4);
    expect(res.skipped).toBe(0);
    const doc = await PwnedRangeCache.findOne({ prefix: '00001' }).lean();
    expect(doc?.range).toBe('FRESH:2');
  });

  it('records a persistently failing prefix in failed[] without aborting the run', async () => {
    mockHibp((prefix) => (prefix === '00002' ? Promise.reject(new Error('upstream 500')) : 'OK:1'));

    const res = await seedBreachCorpus({ fromPrefix: 0, toPrefix: 3, concurrency: 1, retries: 0 });

    expect(res.fetched).toBe(3);
    expect(res.failed).toEqual(['00002']);
    expect(await PwnedRangeCache.findOne({ prefix: '00002' }).lean()).toBeNull();
  });

  it('flushes upserts in batches of the configured size', async () => {
    const bulkSpy = vi.spyOn(PwnedRangeCache, 'bulkWrite');
    mockHibp(() => 'S:1');

    await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 4, // 5 prefixes
      concurrency: 1,
      retries: 0,
      batchSize: 2,
    });

    // 5 items, batch size 2 → flushes at 2 and 4, plus a final flush for the 5th.
    expect(bulkSpy.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(await PwnedRangeCache.estimatedDocumentCount()).toBe(5);
  });

  it('reports progress periodically over a large range', async () => {
    mockHibp(() => 'S:1');
    const onProgress = vi.fn();

    const res = await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 999, // 1000 prefixes → crosses the periodic-progress threshold
      concurrency: 16,
      retries: 0,
      onProgress,
    });

    expect(res.fetched).toBe(1000);
    expect(onProgress).toHaveBeenCalled();
    expect(onProgress).toHaveBeenCalledWith(1000, 1000, 0);
  });

  it('stops early when already aborted, fetching nothing', async () => {
    const getSpy = mockHibp(() => 'S:1');
    const res = await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 3,
      concurrency: 1,
      retries: 0,
      signal: { aborted: true },
    });

    expect(res.aborted).toBe(true);
    expect(res.fetched).toBe(0);
    expect(getSpy).not.toHaveBeenCalled();
  });

  it('aborts mid-flight during a retry backoff', async () => {
    const signal = { aborted: false };
    // Reject and flip the abort flag on the first call so the retry loop observes
    // the abort on its next attempt and gives up → the worker records the abort.
    vi.spyOn(axios, 'get').mockImplementation(() => {
      signal.aborted = true;
      return Promise.reject(new Error('boom'));
    });

    const res = await seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 3,
      concurrency: 1,
      retries: 1,
      retryDelayMs: 0,
      signal,
    });

    expect(res.aborted).toBe(true);
    expect(res.failed).toEqual([]);
  });

  it('is complete, not aborted, when the abort arrives after the last prefix was taken', async () => {
    const signal = { aborted: false };
    const last = heldRange('LAST:1');
    const lastTaken = defer<undefined>();
    vi.spyOn(axios, 'get').mockImplementation((url: string) => {
      if (!url.endsWith('00001')) return Promise.resolve({ data: 'S:1' });
      lastTaken.resolve(undefined);
      return last.response;
    });

    const run = seedBreachCorpus({ fromPrefix: 0, toPrefix: 1, concurrency: 2, signal });
    await lastTaken.promise;
    signal.aborted = true;
    last.release();

    // Nothing was left undone, so a caller must not be told to run it again.
    await expect(run).resolves.toEqual({ fetched: 2, skipped: 0, failed: [], aborted: false });
    expect(await PwnedRangeCache.countDocuments()).toBe(2);
  });

  it('an abort takes no new prefix and still stores every range fetched before and after it', async () => {
    const signal = { aborted: false };
    const held = heldRange('LATE:1');
    const urls: string[] = [];
    const onProgress = vi.fn();
    const abortedMidRun = defer<undefined>();
    vi.spyOn(axios, 'get').mockImplementation((url: string) => {
      urls.push(url.slice(-5));
      // Two ranges are answered at once; the third is still in flight at the abort.
      if (!url.endsWith('00002')) return Promise.resolve({ data: 'EARLY:1' });
      signal.aborted = true;
      abortedMidRun.resolve(undefined);
      return held.response;
    });

    const run = seedBreachCorpus({
      fromPrefix: 0,
      toPrefix: 50,
      concurrency: 1,
      signal,
      onProgress,
    });
    await abortedMidRun.promise;
    held.release();

    await expect(run).resolves.toEqual({ fetched: 3, skipped: 0, failed: [], aborted: true });
    expect(urls).toEqual(['00000', '00001', '00002']);
    const rows = await PwnedRangeCache.find().sort({ prefix: 1 }).lean();
    expect(rows.map((row) => [row.prefix, row.range])).toEqual([
      ['00000', 'EARLY:1'],
      ['00001', 'EARLY:1'],
      ['00002', 'LATE:1'],
    ]);
    // The closing progress line counts what was taken, not the whole range.
    expect(onProgress.mock.calls).toEqual([[3, 51, 0]]);
  });

  it('a prefix that had used every attempt when the abort came is failed, and one with attempts left is not', async () => {
    const attempts = async (retries: number) => {
      const signal = { aborted: false };
      vi.spyOn(axios, 'get').mockImplementation(() => {
        signal.aborted = true;
        return Promise.reject(new Error('upstream 500'));
      });
      return seedBreachCorpus({ fromPrefix: 7, toPrefix: 7, retries, retryDelayMs: 0, signal });
    };

    await expect(attempts(0)).resolves.toMatchObject({ failed: ['00007'], aborted: false });
    await expect(attempts(1)).resolves.toMatchObject({ failed: [], aborted: true });
    // One attempt each: the abort stopped the second one of the second run.
    expect(axios.get).toHaveBeenCalledTimes(2);
  });

  it('staleAfterDays refetches a range older than that, and keeps one of exactly that age', async () => {
    const now = new Date('2026-06-15T12:00:00.000Z');
    const cutoff = now.getTime() - 30 * 86_400_000;
    await PwnedRangeCache.create(
      [cutoff - 1, cutoff, now.getTime()].map((fetchedAt, i) => ({
        prefix: toPrefixHex(i),
        range: 'OLD:1',
        source: 'seed' as const,
        fetchedAt: new Date(fetchedAt),
      })),
    );
    mockHibp(() => 'NEW:1');

    const res = await withTestClock({ at: now.getTime() }, () =>
      seedBreachCorpus({ fromPrefix: 0, toPrefix: 3, concurrency: 1, staleAfterDays: 30 }),
    );

    expect(res).toEqual({ fetched: 2, skipped: 2, failed: [], aborted: false });
    const rows = await PwnedRangeCache.find().sort({ prefix: 1 }).lean();
    expect(rows.map((row) => row.range)).toEqual(['NEW:1', 'OLD:1', 'OLD:1', 'NEW:1']);
  });

  it.each([
    ['', undefined, new Date()],
    [' for fresh ranges, none of which is', 1, new Date('2020-01-01T00:00:00.000Z')],
  ])(
    'an abort during the scan of what is already cached%s ends the scan and fetches nothing',
    async (_label, staleAfterDays, fetchedAt) => {
      await PwnedRangeCache.insertMany(
        Array.from({ length: 1500 }, (_v, i) => ({
          prefix: toPrefixHex(i),
          range: 'OLD:1',
          source: 'seed' as const,
          fetchedAt,
        })),
      );
      const getSpy = mockHibp(() => 'S:1');
      const openCursor = vi.spyOn(mongoose.Query.prototype, 'cursor');
      // Raised by the scan's third look at the flag, with most rows still unread.
      let looks = 0;
      const signal = {
        get aborted() {
          looks++;
          return looks >= 3;
        },
      };

      const res = await seedBreachCorpus({
        fromPrefix: 0,
        toPrefix: 1500,
        concurrency: 1,
        signal,
        ...(staleAfterDays === undefined ? {} : { staleAfterDays }),
      });

      expect(res).toEqual({ fetched: 0, skipped: 0, failed: [], aborted: true });
      // The third look, and the only worker's first one: the other rows were not walked.
      expect(looks).toBe(4);
      expect(getSpy).not.toHaveBeenCalled();
      // Rows are ~36 KB: a default reply would read gigabytes before the next look.
      expect(openCursor.mock.calls).toEqual([[{ batchSize: 1000 }]]);
      const scan = openCursor.mock.results[0]?.value as { cursor: { killed: boolean } };
      expect(scan.cursor.killed).toBe(true);
    },
  );

  describe('a fatal error stops every worker before the run rejects', () => {
    const unhandled = vi.fn();
    let urls: string[];
    let asked: Map<string, Deferred<undefined>>;

    beforeEach(() => {
      unhandled.mockClear();
      process.on('unhandledRejection', unhandled);
      urls = [];
      asked = new Map();
    });
    afterEach(async () => {
      process.off('unhandledRejection', unhandled);
      // The suite's own cleanup deletes documents only, so a validator would stay.
      await mongoose.connection.db!.command({ collMod: 'pwned_range_cache', validator: {} });
    });

    /** Makes the DATABASE refuse one prefix (code 121) and accept every other. */
    async function refuseWritesOf(prefix: string): Promise<void> {
      await mongoose.connection.db!.command({
        collMod: 'pwned_range_cache',
        validator: { prefix: { $ne: prefix } },
      });
    }

    /** Settles when the seeder asks for `prefix`, before or after this is called. */
    function askedFor(prefix: string): Deferred<undefined> {
      const known = asked.get(prefix) ?? defer<undefined>();
      asked.set(prefix, known);
      return known;
    }

    /** Answers from `held` when the prefix is there, at once otherwise. */
    function answerRanges(held: Record<string, Promise<{ data: string }>>): void {
      vi.spyOn(axios, 'get').mockImplementation((url: string) => {
        const prefix = url.slice(-5);
        urls.push(prefix);
        askedFor(prefix).resolve(undefined);
        return held[prefix] ?? Promise.resolve({ data: 'S:1' });
      });
    }

    /**
     * The REAL write behind a spy that says when the first one started and when it
     * settled, whichever way it went. `mayStart` holds every write until the test
     * lets it go.
     */
    function watchWrites(mayStart: Promise<unknown> = Promise.resolve()) {
      const realBulkWrite = PwnedRangeCache.bulkWrite.bind(PwnedRangeCache);
      const started = defer<undefined>();
      const settled = defer<undefined>();
      const bulk = vi.spyOn(PwnedRangeCache, 'bulkWrite').mockImplementation((async (
        ...args: Parameters<typeof realBulkWrite>
      ) => {
        started.resolve(undefined);
        try {
          await mayStart;
          return await realBulkWrite(...args);
        } finally {
          settled.resolve(undefined);
        }
      }) as typeof PwnedRangeCache.bulkWrite);
      return { bulk, started: started.promise, settled: settled.promise };
    }

    /** Runs the seeder and records how it ends, without ever leaving it unhandled. */
    function observe(options: Parameters<typeof seedBreachCorpus>[0]) {
      const run = seedBreachCorpus({ fromPrefix: 0, toPrefix: 50, retries: 0, ...options });
      const outcome: { settled: boolean; error?: unknown } = { settled: false };
      const done = run.then(
        () => {
          outcome.settled = true;
        },
        (error: unknown) => {
          outcome.settled = true;
          outcome.error = error;
        },
      );
      return { outcome, done };
    }

    it('a refused write: the run stays pending until the other worker is back, and writes nothing more', async () => {
      await refuseWritesOf('00000');
      const held = heldRange('LATE:1');
      answerRanges({ '00001': held.response });
      const { bulk, settled } = watchWrites();

      const { outcome, done } = observe({ concurrency: 2, batchSize: 1 });
      await settled;
      await settleDueWork();
      expect(bulk.mock.settledResults[0]?.type).toBe('rejected');

      // The other worker is still fetching: its caller must keep holding the lock.
      expect(outcome.settled).toBe(false);

      held.release();
      await done;
      await settleDueWork();

      expect(outcome.error).toBe(bulk.mock.settledResults[0]?.value);
      expect(outcome.error).toMatchObject({ code: 121 });
      expect(urls).toEqual(['00000', '00001']);
      expect(bulk).toHaveBeenCalledTimes(1);
      expect(await PwnedRangeCache.countDocuments()).toBe(0);
      expect(unhandled).not.toHaveBeenCalled();
    });

    it('a refused write: ranges still waiting for their batch are not flushed on the way out', async () => {
      await refuseWritesOf('00000');
      const held = heldRange('LATE:1');
      const third = heldRange('THIRD:1');
      answerRanges({
        '00002': third.response,
        '00003': held.response,
        '00004': held.response,
      });
      const writeMayStart = defer<undefined>();
      const { bulk, started, settled } = watchWrites(writeMayStart.promise);
      const onProgress = vi.fn();

      // Two ranges fill a batch whose write is held; a third is fetched meanwhile
      // and waits for the next batch when the write is refused.
      const { outcome, done } = observe({ concurrency: 3, batchSize: 2, onProgress });
      await started;
      third.release();
      await askedFor('00004').promise;
      writeMayStart.resolve(undefined);
      await settled;
      // The refusal has to reach the run before the last answers do.
      await settleDueWork();
      expect(bulk.mock.settledResults[0]?.type).toBe('rejected');
      held.release();
      await done;

      expect(outcome.error).toMatchObject({ code: 121 });
      expect(bulk).toHaveBeenCalledTimes(1);
      expect(urls).toEqual(['00000', '00001', '00002', '00003', '00004']);
      // Only the accepted half of the refused, unordered batch is stored.
      expect(await PwnedRangeCache.distinct('prefix')).toEqual(['00001']);
      // No closing progress line for a run that failed.
      expect(onProgress).not.toHaveBeenCalled();
    });

    it('a second failure during the drain does not replace the first', async () => {
      const first = new Error('first write failed');
      const second = defer<undefined>();
      const secondStarted = defer<undefined>();
      answerRanges({});
      const bulk = vi
        .spyOn(PwnedRangeCache, 'bulkWrite')
        .mockImplementationOnce(() => Promise.reject(first))
        .mockImplementationOnce(() => {
          secondStarted.resolve(undefined);
          return second.promise.then(() => {
            throw new Error('second write failed');
          });
        });

      const { outcome, done } = observe({ concurrency: 2, batchSize: 1 });
      await secondStarted.promise;
      await settleDueWork();
      expect(outcome.settled).toBe(false);
      second.resolve(undefined);
      await done;
      await settleDueWork();

      expect(outcome.error).toBe(first);
      expect(bulk).toHaveBeenCalledTimes(2);
      expect(urls).toEqual(['00000', '00001']);
      expect(unhandled).not.toHaveBeenCalled();
    });

    it('a fetch that fails after the run has failed is not retried', async () => {
      const failed = new Error('write failed');
      const refused = defer<undefined>();
      const bulk = vi.spyOn(PwnedRangeCache, 'bulkWrite').mockImplementation(() => {
        refused.resolve(undefined);
        return Promise.reject(failed);
      });
      const upstream = defer<undefined>();
      answerRanges({
        '00001': upstream.promise.then(() => {
          throw new Error('upstream 500');
        }),
      });

      const { outcome, done } = observe({
        concurrency: 2,
        batchSize: 1,
        retries: 5,
        retryDelayMs: 1,
      });
      await refused.promise;
      await settleDueWork();
      expect(outcome.settled).toBe(false);
      upstream.resolve(undefined);
      await done;

      expect(outcome.error).toBe(failed);
      expect(bulk).toHaveBeenCalledTimes(1);
      expect(urls).toEqual(['00000', '00001']);
    });

    it('a worker whose own write succeeded does not walk on through the cached prefixes', async () => {
      await PwnedRangeCache.insertMany(
        Array.from({ length: 1100 }, (_v, i) => ({
          prefix: toPrefixHex(i + 2),
          range: 'OLD:1',
          source: 'seed' as const,
          fetchedAt: new Date(),
        })),
      );
      const failed = new Error('write failed');
      const ownWrite = defer<undefined>();
      const ownWriteStarted = defer<undefined>();
      answerRanges({});
      const bulk = vi
        .spyOn(PwnedRangeCache, 'bulkWrite')
        .mockImplementationOnce(() => Promise.reject(failed))
        .mockImplementationOnce((() => {
          ownWriteStarted.resolve(undefined);
          return ownWrite.promise;
        }) as unknown as typeof PwnedRangeCache.bulkWrite);
      const onProgress = vi.fn();

      const { outcome, done } = observe({
        toPrefix: 1101,
        concurrency: 2,
        batchSize: 1,
        onProgress,
      });
      await ownWriteStarted.promise;
      await settleDueWork();
      ownWrite.resolve(undefined);
      await done;

      expect(outcome.error).toBe(failed);
      expect(bulk).toHaveBeenCalledTimes(2);
      // It would have reported "1000 of 1102" for a run that had already failed.
      expect(onProgress).not.toHaveBeenCalled();
    });

    it('a throwing progress callback takes the same path', async () => {
      const failure = new Error('stdout is gone');
      const held = heldRange('LATE:1');
      // The callback fires once 1000 prefixes are taken: the 1000th is still in flight.
      answerRanges({ '003E7': held.response });
      const bulk = vi.spyOn(PwnedRangeCache, 'bulkWrite');
      const reported = defer<undefined>();
      const onProgress = vi.fn(() => {
        reported.resolve(undefined);
        throw failure;
      });

      const { outcome, done } = observe({
        toPrefix: 5000,
        concurrency: 2,
        batchSize: 5000,
        onProgress,
      });
      await reported.promise;
      await settleDueWork();
      expect(outcome.settled).toBe(false);
      const taken = urls.length;
      held.release();
      await done;
      await settleDueWork();

      expect(outcome.error).toBe(failure);
      expect(urls).toHaveLength(taken);
      expect(onProgress).toHaveBeenCalledTimes(1);
      expect(bulk).not.toHaveBeenCalled();
      expect(await PwnedRangeCache.countDocuments()).toBe(0);
      expect(unhandled).not.toHaveBeenCalled();
    });
  });
});
