/**
 * The database behind the Vault Health snapshot: how it is opened, the one queue every
 * change to it goes through, and how a sign-out clears it.
 *
 * Kept apart from `healthResultsStore`, which reads, seals and merges the snapshot,
 * because of what each costs to load. `authStore.logout` needs the clear, so this
 * module is in the initial payload; everything else is needed by the Vault Health page
 * alone and is loaded with it.
 *
 * `authStore.logout` AWAITS {@link clearHealthResults} and runs three teardown steps
 * after that await, so the clear never rejects and always settles:
 *
 * - its transaction listens for `abort` as well as `complete` and `error`, because one
 *   can end with neither of the latter two (a commit-time failure, or an abort raised
 *   while no request is outstanding);
 * - the database is opened through `offlineCache`'s `openVersionedDatabase`, the one
 *   shared open, so the OPEN settles as well: an upgrade another tab on an older bundle
 *   is holding up is refused after a grace period, and an open the engine never answers
 *   at all is given up after `OPEN_RESPONSE_DEADLINE_MS`. A pending open would wedge
 *   the queue below for the tab's life.
 */
import { deriveUserHash, openVersionedDatabase, transactionFailureError } from '../offlineCache';

const DB_NAME_PREFIX = 'hvault-health';
/**
 * Bumping this runs an upgrade in every tab that opens the database afterwards.
 * Keep whatever that upgrade does FAR inside `OPEN_RESPONSE_DEADLINE_MS`
 * (`services/offlineCache.ts`): a tab whose open is queued behind another tab's
 * upgrade hears nothing until it ends, and gives up once that deadline passes.
 */
const DB_VERSION = 1;
export const RESULTS_STORE = 'results';

/**
 * Serializes ALL mutating operations (both savers + clear) through a single
 * per-tab promise chain, so their read-modify-write against the one health
 * record can never interleave. Without this, a breach save and a strength save
 * that both loaded the pre-update snapshot would have the last-committer clobber
 * the other's contribution; and a logout `clear` could be overtaken by an
 * in-flight save that resurrects the just-cleared snapshot. Queueing clear after
 * any in-flight save closes both windows. Reads (`loadHealthResults`) are NOT
 * queued — a concurrent read just sees the current committed record.
 */
let writeQueue: Promise<unknown> = Promise.resolve();
export function enqueueWrite(op: () => Promise<void>): Promise<void> {
  const run = writeQueue.then(op, op);
  // Keep the chain alive regardless of any op's outcome (ops swallow internally).
  writeQueue = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

export async function openDb(userId: string): Promise<IDBDatabase> {
  if (typeof indexedDB === 'undefined') {
    throw new Error('IndexedDB is not available');
  }
  const hash = await deriveUserHash(userId);
  return openVersionedDatabase(`${DB_NAME_PREFIX}-${hash}`, DB_VERSION, (db) => {
    if (!db.objectStoreNames.contains(RESULTS_STORE)) {
      db.createObjectStore(RESULTS_STORE, { keyPath: 'key' });
    }
  });
}

/**
 * Delete this user's health snapshot (called on explicit logout). Queued behind
 * any in-flight save so a persist cannot land after the clear and resurrect a
 * cleared snapshot.
 */
export function clearHealthResults(userId: string): Promise<void> {
  return enqueueWrite(async () => {
    let db: IDBDatabase | undefined;
    try {
      db = await openDb(userId);
      const database = db;
      await new Promise<void>((resolve, reject) => {
        const tx = database.transaction(RESULTS_STORE, 'readwrite');
        tx.objectStore(RESULTS_STORE).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = (event) => reject(transactionFailureError(event, 'IndexedDB clear failed'));
        tx.onabort = (event) => reject(transactionFailureError(event, 'IndexedDB clear aborted'));
      });
    } catch {
      // Best-effort — a failed clear must never block logout.
    } finally {
      db?.close();
    }
  });
}
