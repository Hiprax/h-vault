/**
 * The outcome of `work`, or `signal`'s reason the moment it aborts, whichever comes first.
 *
 * For a wait that takes no signal of its own. Work already begun is not stopped: only
 * nobody waits for it any more, and what it comes to is ignored. Once `signal` has
 * aborted, none is begun.
 */
export async function beforeAbort<T>(signal: AbortSignal, work: () => Promise<T>): Promise<T> {
  signal.throwIfAborted();
  const aborted = new Promise<never>((_resolve, reject) => {
    signal.addEventListener(
      'abort',
      () => {
        reject(signal.reason as Error);
      },
      { once: true },
    );
  });
  return Promise.race([aborted, work()]);
}
