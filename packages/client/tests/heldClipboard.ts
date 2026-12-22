import { vi } from 'vitest';
import { copySecretToClipboard } from '../src/services/clipboard/clipboardService.js';

/**
 * A clipboard whose writes can be held open, for the suites that drive the real
 * clipboard guard.
 *
 * `contents` changes when a write LANDS, not when it is called, as the system
 * clipboard does. That is what lets a test assert "no secret is left on the
 * clipboard" instead of inferring it from the order of the calls.
 */
export interface HeldWrite {
  /** Let the browser accept the write: the contents change and it resolves. */
  land: () => void;
  /** Let the browser refuse the write: the contents stay and it rejects. */
  refuse: (error: Error) => void;
}

export class HeldClipboard {
  /** What a paste would produce right now. */
  contents = '';
  /** Every value the application asked to write, in call order. */
  readonly writes: string[] = [];
  private readonly holds: ((text: string) => Promise<void>)[] = [];

  /** Replace `navigator.clipboard` with this one. */
  install(): this {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: (text: string) => this.writeText(text) },
      writable: true,
      configurable: true,
    });
    return this;
  }

  /**
   * Hold the next write that is not already held. Writes past the last hold land
   * at once.
   */
  holdNext(): HeldWrite {
    let text: string | null = null;
    let resolve!: () => void;
    let reject!: (error: Error) => void;
    const outcome = new Promise<void>((onLand, onRefuse) => {
      resolve = onLand;
      reject = onRefuse;
    });
    this.holds.push((value) => {
      text = value;
      return outcome;
    });
    const started = (): string => {
      if (text === null) throw new Error('This write has not been issued yet');
      return text;
    };
    return {
      land: () => {
        this.contents = started();
        resolve();
      },
      refuse: (error) => {
        started();
        reject(error);
      },
    };
  }

  private writeText(text: string): Promise<void> {
    this.writes.push(text);
    const hold = this.holds.shift();
    if (hold) return hold(text);
    this.contents = text;
    return Promise.resolve();
  }
}

/** The two ways a copy can be unsettled when a lock, a logout or a discard arrives. */
export const UNSETTLED_COPIES = ['first', 'queued'] as const;

export interface UnsettledCopy {
  /** What had been written when the copy was left unsettled. */
  writesBefore: string[];
  /** What has been written once the copy lands, if nothing erases it. */
  writesLanded: string[];
  /** Settle everything held, in order, without moving the clock to a deadline. */
  land: () => Promise<void>;
}

/**
 * Leave a copy of `s3cret` (30 s deadline) unsettled: either the FIRST copy, with
 * its own write held, or one QUEUED behind the held erase of an older secret.
 * Drives the real guard; the caller has installed fake timers.
 */
export async function startUnsettledCopy(
  clipboard: HeldClipboard,
  kind: (typeof UNSETTLED_COPIES)[number],
): Promise<UnsettledCopy> {
  const settle = (): Promise<unknown> => vi.advanceTimersByTimeAsync(0);

  let erase: HeldWrite | null = null;
  if (kind === 'queued') {
    await copySecretToClipboard('older', 5_000);
    erase = clipboard.holdNext();
    await vi.advanceTimersByTimeAsync(5_000);
  }
  const write = clipboard.holdNext();
  const copy = copySecretToClipboard('s3cret', 30_000);
  await settle();

  return {
    writesBefore: kind === 'queued' ? ['older', ''] : ['s3cret'],
    writesLanded: kind === 'queued' ? ['older', '', 's3cret'] : ['s3cret'],
    land: async () => {
      erase?.land();
      await settle();
      write.land();
      await copy;
      await settle();
    },
  };
}
