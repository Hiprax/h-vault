/**
 * The one lock around every request that reads or replaces the browser's sign-in cookie.
 *
 * The refresh-token cookie is shared by every tab of the origin. If two tabs refresh at
 * the same moment they present the SAME token: the server claims it once and treats the
 * second presentation as token reuse, revoking the whole token family, which logs every
 * session out. A same-origin Web Lock around the POST serializes the rotation across
 * tabs, so the waiting tab refreshes with the already-rotated cookie and succeeds. The
 * server's strict reuse detection is left untouched.
 *
 * Signing in replaces that cookie and signing out clears it, so their requests take the
 * same lock: a refresh answered after them would put the previous session's cookie back,
 * or wipe the new one.
 *
 * EVERY such POST must take it: a writer that skips it defeats the serialization for
 * everyone. ONLY the POST runs inside: key derivation takes seconds, and every other tab
 * waits as long. And nothing inside may ask for it again, which would wait for itself.
 */

const REFRESH_LOCK_NAME = 'hv-token-refresh';

// How long a tab waits for a sibling before giving up and going ahead unserialized. The
// shared Axios instance deliberately has no global timeout (it would abort the
// legitimately-long 30 MB restore / rotation requests), so without this bound a single
// stalled POST would hold the lock indefinitely and park every other tab behind it:
// trading a per-tab hang for an origin-wide one.
const REFRESH_LOCK_WAIT_MS = 10_000;

/** The part of `navigator.locks` used here. */
export type RefreshLocks = Pick<LockManager, 'request'>;

let injectedLocks: RefreshLocks | null | undefined;

/**
 * Use `locks` instead of the browser's; `null` for a browser that has none, `undefined`
 * for the browser's own again. Production never calls this. jsdom has no Web Locks, so a
 * suite says which it means.
 */
export function __setRefreshLocks(locks: RefreshLocks | null | undefined): void {
  injectedLocks = locks;
}

/**
 * The Web Locks manager, or `null` where the API is unavailable (older browsers, jsdom,
 * non-browser contexts).
 *
 * The DOM lib types `navigator.locks` as always present, so availability is
 * probed with `'locks' in navigator` inside a `try` around the `navigator`
 * access — the same idiom `getClipboardApi()` in
 * `services/clipboard/clipboardService.ts` uses for `navigator.clipboard`.
 * An optional chain or a `typeof … === 'undefined'` check would be reported as
 * an unnecessary condition by the type-aware lint rules.
 */
function lockManager(): RefreshLocks | null {
  if (injectedLocks !== undefined) return injectedLocks;
  try {
    if ('locks' in navigator) return navigator.locks;
  } catch {
    // `navigator` itself is unavailable — fall back to running unserialized.
  }
  return null;
}

/** How long a caller can wait. With neither, it waits ten seconds and then goes ahead. */
export interface RefreshLockTerms {
  /**
   * The caller's own deadline. Past it nothing runs: a refresh sent beside the tab that
   * holds the lock can present the cookie that tab is spending, which the server answers
   * as a stolen one.
   */
  signal?: AbortSignal;
  /**
   * The moment to stop waiting and go ahead without the lock, for a request that must be
   * sent. Once it has passed the lock is still taken when it is free.
   */
  lockBy?: AbortSignal;
}

/**
 * Aborting the signal only drops a request that has NOT been granted yet (a lock already
 * held keeps running to completion), so this caps the WAIT, never the work.
 */
function lockOptions({ signal, lockBy }: RefreshLockTerms): LockOptions {
  // The browser refuses the two options together.
  if (lockBy?.aborted) return { ifAvailable: true };
  const until = lockBy ?? signal;
  if (until) return { signal: until };
  try {
    return { signal: AbortSignal.timeout(REFRESH_LOCK_WAIT_MS) };
  } catch {
    // `AbortSignal.timeout` is newer than the Web Locks API, so a browser can have locks
    // without it: wait unbounded.
    return {};
  }
}

/**
 * Runs `run` while holding the browser's lock called `name`.
 *
 * Runs it directly, single-flighted per tab only, when the Web Locks API is unavailable
 * or when the lock could not be acquired (the wait timed out, or the lock manager
 * rejected the request). A lock-layer failure must degrade to an unserialized request
 * rather than surface as a failed one: callers read a rejection as a dead session and log
 * the user out, so letting a lock hiccup escape would cause the very spurious logout this
 * lock exists to prevent.
 *
 * The two are told apart by whether `run` ever STARTED. Once it has, its request may have
 * reached the server, and nothing it throws makes it run again.
 */
export async function withBrowserLock<T>(
  name: string,
  run: () => Promise<T>,
  terms: RefreshLockTerms = {},
): Promise<T> {
  const locks = lockManager();
  if (!locks) return run();

  const progress = { started: false };
  try {
    const outcome = await locks.request(name, lockOptions(terms), async () => {
      progress.started = true;
      return { value: await run() };
    });
    return outcome.value;
  } catch (error) {
    if (progress.started || terms.signal?.aborted) throw error;
    return run();
  }
}

/** {@link withBrowserLock}, with the lock every request on the sign-in cookie takes. */
export const withRefreshLock = <T>(run: () => Promise<T>, terms?: RefreshLockTerms): Promise<T> =>
  withBrowserLock(REFRESH_LOCK_NAME, run, terms);
