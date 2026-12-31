import { screen, waitFor } from '@testing-library/react';
import { settleRememberedKeys } from '../../src/lib/lazyVaultKeyFloor';

/**
 * How long work a test started may take to end, in milliseconds: a guard against work
 * that never does, not an expectation about its speed. It is below the ten seconds
 * Vitest gives a hook and the fifteen this suite gives a test, so that something stuck
 * is reported by what it was waiting for whenever the test has that much time left.
 */
export const WORK_END_LIMIT_MS = 9_000;

/**
 * Waits until the Settings or Backup page no longer says it is changing a password or a
 * key, or making a backup.
 *
 * Neither the request nor the toast is the end of that. A password change signs out
 * after both, which costs a real WebCrypto digest, then wipes its keys, and only then
 * drops its busy label. What a test reads before that depends on how fast the machine
 * is, and an update that lands later fails the test for a change outside `act`. (The
 * Backup page drops its label just before its last wipes, which change nothing on it.)
 *
 * A committed rotation also remembers its key in the background, which nothing on the
 * page shows: this waits for that too.
 *
 * Call it outside `act`, which holds every render back until it returns.
 */
export async function settleBusyPage(): Promise<void> {
  await waitFor(
    () => {
      // By prefix: a rotation's label goes on with a percentage.
      const busy = screen.queryByText(
        /^(Changing|Rotating|Finishing|Re-sealing|Recovering|Setting Up|Downloading)\.\.\./,
      );
      if (busy !== null) throw new Error(`the page is still busy: ${busy.textContent}`);
    },
    { timeout: WORK_END_LIMIT_MS },
  );
  await settleRememberedKeys();
}
