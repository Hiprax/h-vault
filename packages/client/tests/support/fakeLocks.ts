/**
 * The browser's Web Locks: jsdom has none. What it reports is about ONE lock, the sign-in
 * cookie's unless a suite names another; any other lock is granted beside it, as the
 * browser does, by a set of its own. First come, first served, and
 * the option rules the browser enforces (measured in Chromium): `ifAvailable` runs the
 * callback with `null` when the lock is taken, cannot be combined with `signal`, and an
 * aborted `signal` ends the wait without ever running it.
 */
import type { RefreshLocks } from '../../src/services/api/refreshLock';

type Options = Pick<LockOptions, 'signal' | 'ifAvailable'>;
type Run = (lock: Lock | null) => unknown;

export class FakeLocks {
  /** What each request asked for, in order. */
  readonly asked: Options[] = [];
  /** Whether each callback that ran held the lock, in order. */
  readonly ran: ('held' | 'without')[] = [];
  private busy = false;
  private readonly others = new Map<string, FakeLocks>();

  constructor(private readonly name = 'hv-token-refresh') {}

  private readonly queue: (() => void)[] = [];

  /** Somebody holds the lock right now. */
  get taken(): boolean {
    return this.busy;
  }

  /** Requests waiting for their turn. */
  get waiting(): number {
    return this.queue.length;
  }

  /** Take the free lock as another tab would; the answer gives it back. */
  holdElsewhere(): () => void {
    if (this.busy) throw new Error('The lock is taken');
    this.busy = true;
    return () => {
      this.next();
    };
  }

  /** What the client is given in place of `navigator.locks`. */
  get manager(): RefreshLocks {
    return { request: this.request } as unknown as RefreshLocks;
  }

  private readonly request = async (name: string, options: Options, run: Run): Promise<unknown> => {
    if (name !== this.name) {
      const other = this.others.get(name) ?? new FakeLocks(name);
      this.others.set(name, other);
      return other.request(name, options, run);
    }
    this.asked.push(options);
    const { signal, ifAvailable } = options;
    if (signal && ifAvailable) throw new DOMException('Not both', 'NotSupportedError');
    if (this.busy && ifAvailable) {
      this.ran.push('without');
      return run(null);
    }
    await this.turn(signal);
    this.ran.push('held');
    try {
      return await run({ name, mode: 'exclusive' });
    } finally {
      this.next();
    }
  };

  private turn(signal: AbortSignal | undefined): Promise<void> {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason as Error);
        return;
      }
      if (!this.busy) {
        this.busy = true;
        resolve();
        return;
      }
      const granted = (): void => {
        signal?.removeEventListener('abort', gaveUp);
        resolve();
      };
      const gaveUp = (): void => {
        this.queue.splice(this.queue.indexOf(granted), 1);
        reject(signal?.reason as Error);
      };
      signal?.addEventListener('abort', gaveUp, { once: true });
      this.queue.push(granted);
    });
  }

  /** Hand the lock to the next in line, or leave it free. */
  private next(): void {
    const granted = this.queue.shift();
    if (granted) granted();
    else this.busy = false;
  }
}
