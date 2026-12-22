import { vi } from 'vitest';

/**
 * Waiting on real work while `setTimeout` is faked.
 *
 * For suites whose clock fakes `setTimeout`/`clearTimeout` alone: `setImmediate` and
 * `Date` stay real, and everything here depends on both.
 */

/**
 * Yield to the REAL event loop once.
 *
 * `setImmediate` is not faked, so this is a turn the WebAssembly instantiation, the
 * Web Crypto calls and `Blob.arrayBuffer()` between two parts can actually make
 * progress on. `vi.advanceTimersByTimeAsync` flushes MICROTASKS between its ticks
 * and nothing more, so advancing ten seconds in one call runs past a `setTimeout`
 * the transfer has not reached yet: the classic shape of a fake-timer test that
 * hangs rather than fails.
 */
export function realTurn(): Promise<void> {
  return new Promise((resolve) => {
    setImmediate(resolve);
  });
}

/**
 * How long a step may take, in REAL milliseconds.
 *
 * A turn budget is the wrong unit, and was measurably wrong twice: `setImmediate`
 * costs microseconds, so two thousand turns can elapse in a few milliseconds while
 * the first `hash-wasm` instantiation is still compiling, or while a loaded machine
 * is slow to answer one Web Crypto call. A step making perfectly good progress then
 * "times out", or its next retry is armed on a clock nobody moves any more. Wall
 * time is what these waits are actually bounded by.
 *
 * It exists to make a STUCK transfer fail loudly, naming what it was waiting for,
 * rather than hang until the runner's own timeout, which reports nothing.
 */
export const MAX_WAIT_MS = 10_000;

/**
 * Settles a transfer that sleeps on the 1s/2s/4s backoff.
 *
 * Alternates real turns (so the awaited crypto and file reads progress) with a
 * one-second advance of the faked `setTimeout` (so the next retry becomes due),
 * which is the only ordering that works when a promise chain contains both.
 */
export async function settleWithBackoff<T>(promise: Promise<T>): Promise<T> {
  let settled = false;
  const tracked = promise.finally(() => {
    settled = true;
  });
  // Keeps a rejection from being reported as unhandled while we pump; the caller
  // still receives it by awaiting the returned promise.
  const guarded = tracked.catch(() => undefined);
  const deadline = Date.now() + MAX_WAIT_MS;
  while (!settled && Date.now() < deadline) {
    // SEVERAL real turns per advance, not one: the chain between two parts needs a
    // turn each for the WebAssembly instantiation, the crypto and the file read,
    // and one turn per faked second starves it.
    for (let turn = 0; turn < 10 && !settled; turn += 1) await realTurn();
    if (!settled) await vi.advanceTimersByTimeAsync(1_000);
  }
  if (!settled) throw new Error('The transfer never settled within the pump budget');
  await guarded;
  return tracked;
}
