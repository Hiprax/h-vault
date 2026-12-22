/**
 * Encrypted, per-user persistence of Vault Health results (breach findings and
 * weak-strength scores) so they survive a page refresh AND a browser close.
 *
 * Design notes:
 * - A DEDICATED IndexedDB database (`hvault-health-<userHash>`), separate from
 *   `offlineCache`, so it is NOT wiped by `offlineCache.clear()` on lock/login.
 *   It is cleared only on explicit logout (see `authStore.logout`). Encrypted at
 *   rest under the vault key, so surviving a lock is exactly as safe as the
 *   already-persisted MEK-wrapped vault key.
 * - STATELESS w.r.t. user scope: every call takes `userId` explicitly and derives
 *   its DB name per call. `offlineCache.setUser()` is not called on unlock, so
 *   relying on module state would read the wrong DB after a refresh.
 * - Every function SWALLOWS errors and degrades gracefully (load → null, writes →
 *   no-op). A locked vault, a rotated key, IndexedDB being unavailable, or a quota
 *   error must never break the page or block logout.
 * - Opening the database, the queue every change goes through and the clear a
 *   sign-out runs live in `healthResultsDb`, which is in the initial payload; this
 *   module is loaded with the Vault Health page. There is ONE queue, that one.
 * - The handlers below read their error the same way the sibling `offlineCache`
 *   does, through the shared `transactionFailureError`, rather than with an
 *   `x.error instanceof Error` test. Two measured reasons: `IDBTransaction.error`
 *   is still `null` while the failing request's `error` event bubbles (the
 *   specification populates it during the abort that follows), and `DOMException
 *   instanceof Error` is true in every browser but false under jsdom, whose
 *   DOMException inherits from a different realm's `Error.prototype`. Nothing
 *   currently READS these rejection values — every caller swallows — so this is
 *   about the two services not drifting, and about not leaving the exact
 *   construct that was a shipped defect next door alive here.
 * - {@link putStoredRecord}, whose completion is awaited, listens for `abort` as well
 *   as `complete` and `error`, for the reason `healthResultsDb` gives: a promise that
 *   never settles would stop ALL later persistence for the tab's life, since
 *   `enqueueWrite` chains every change through one promise.
 *
 *   {@link getStoredRecord} attaches nothing to its transaction, and that is not
 *   an omission: it awaits the REQUEST, and the abort algorithm fires `error` at
 *   every request still outstanding when a transaction aborts. A read transaction
 *   has exactly one request, so there is no ordering in which the transaction ends
 *   while that promise is unsettled — a commit-time failure can only arrive after
 *   the single `get` has already resolved it, and `db.transaction(…)` throwing
 *   synchronously rejects from inside the `new Promise` executor. The same shape,
 *   for the same reason, is `offlineCache`'s three readers.
 * - A saver whose READ is refused writes nothing (see {@link snapshotToMerge}), since
 *   both write the whole record.
 */
import { cryptoService } from '../crypto/cryptoService';
import { transactionFailureError } from '../offlineCache';
import { RESULTS_STORE, enqueueWrite, openDb } from './healthResultsDb';

/** Single-record key: the whole health snapshot lives in one encrypted blob. */
const RECORD_KEY = 'v1';

interface HealthPerItem {
  /** The item's `updatedAt` at compute time — the cache-busting version. */
  v: string;
  /** HIBP breach count; present ONLY when breached (> 0). Absence ⇒ checked-clean. */
  breach?: number;
  /** zxcvbn score 0-4 from the last strength analysis. */
  strength?: number;
}

export interface HealthResultsPayload {
  perItem: Record<string, HealthPerItem>;
  /** Epoch ms of the last fully-completed breach scan; null if none completed. */
  scanCompletedAt: number | null;
  /** Unique passwords that could not be checked in the last breach scan. */
  breachFailedCount: number;
}

export interface BreachSaveEntry {
  id: string;
  v: string;
  breach?: number;
}

export interface StrengthSaveEntry {
  id: string;
  v: string;
  strength: number;
}

interface EncryptedBlob {
  encrypted: string;
  iv: string;
  tag: string;
}

interface StoredRecord {
  key: string;
  blob: EncryptedBlob;
}

function emptyPayload(): HealthResultsPayload {
  return { perItem: {}, scanCompletedAt: null, breachFailedCount: 0 };
}

function isValidPayload(value: unknown): value is HealthResultsPayload {
  if (typeof value !== 'object' || value === null) return false;
  const p = value as Record<string, unknown>;
  if (typeof p.perItem !== 'object' || p.perItem === null) return false;
  if (!(typeof p.scanCompletedAt === 'number' || p.scanCompletedAt === null)) return false;
  if (typeof p.breachFailedCount !== 'number') return false;
  return true;
}

function getStoredRecord(db: IDBDatabase): Promise<StoredRecord | undefined> {
  return new Promise((resolve, reject) => {
    const request = db.transaction(RESULTS_STORE).objectStore(RESULTS_STORE).get(RECORD_KEY);
    request.onsuccess = () => resolve(request.result as StoredRecord | undefined);
    request.onerror = () => reject(request.error ?? new Error('IndexedDB read failed'));
  });
}

function putStoredRecord(db: IDBDatabase, record: StoredRecord): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(RESULTS_STORE, 'readwrite');
    tx.objectStore(RESULTS_STORE).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = (event) => reject(transactionFailureError(event, 'IndexedDB write failed'));
    tx.onabort = (event) => reject(transactionFailureError(event, 'IndexedDB write aborted'));
  });
}

/**
 * Read and decrypt the stored snapshot. Resolves `null` for a snapshot that is
 * ABSENT or UNUSABLE (no record, a decrypt failure after a vault-key rotation,
 * corruption, an invalid shape): there is nothing a merge could preserve, so a
 * saver starts from empty. REJECTS when storage refused the read itself (the
 * database would not open, the request failed): the snapshot may be perfectly
 * good, and the caller simply could not see it.
 */
async function readPayload(
  userId: string,
  vaultKey: CryptoKey,
): Promise<HealthResultsPayload | null> {
  let db: IDBDatabase | undefined;
  try {
    db = await openDb(userId);
    const record = await getStoredRecord(db);
    if (!record) return null;
    try {
      const json = await cryptoService.decryptData(
        record.blob.encrypted,
        record.blob.iv,
        record.blob.tag,
        vaultKey,
      );
      const parsed: unknown = JSON.parse(json);
      return isValidPayload(parsed) ? parsed : null;
    } catch {
      return null;
    }
  } finally {
    db?.close();
  }
}

/**
 * Load and decrypt the health snapshot. Returns null on ANY failure (no record,
 * decrypt failure after a vault-key rotation, corruption, invalid shape, or
 * IndexedDB being unavailable) — all of which are treated as a clean cache miss.
 */
export async function loadHealthResults(
  userId: string,
  vaultKey: CryptoKey,
): Promise<HealthResultsPayload | null> {
  try {
    return await readPayload(userId, vaultKey);
  } catch {
    return null;
  }
}

/**
 * The snapshot a saver merges into, or `undefined` when it could not be read.
 *
 * Both savers write the WHOLE record, so a saver that merged into "nothing"
 * after a failed read would replace a snapshot it never saw: every breach
 * datum, or every strength score, gone. A read storage refused therefore skips
 * the save (persistence degrades to session-only, as for any failed write)
 * rather than being mistaken for an empty snapshot. This is reachable in
 * ordinary use: while another tab holds the database at an older version, a
 * read can be refused and the write straight after it allowed, the moment that
 * tab lets go. The cost, accepted: a record the engine itself can never read
 * (a request that fails every time) now blocks every save until logout clears
 * the database, where a save used to overwrite it.
 */
async function snapshotToMerge(
  userId: string,
  vaultKey: CryptoKey,
): Promise<HealthResultsPayload | undefined> {
  try {
    return (await readPayload(userId, vaultKey)) ?? emptyPayload();
  } catch {
    return undefined;
  }
}

async function writePayload(
  userId: string,
  vaultKey: CryptoKey,
  payload: HealthResultsPayload,
): Promise<void> {
  let db: IDBDatabase | undefined;
  try {
    const blob = await cryptoService.encryptData(JSON.stringify(payload), vaultKey);
    db = await openDb(userId);
    await putStoredRecord(db, { key: RECORD_KEY, blob });
  } catch {
    // Persistence degrades to session-only; never surface to the UI.
  } finally {
    db?.close();
  }
}

/**
 * Replace the breach portion of the snapshot after a fully-completed scan.
 * `entries` are ALL checked login items (breach set only when count > 0). The
 * strength score for a version-matched item is carried over; strength-only
 * entries for items not in this scan are preserved.
 */
export function saveBreachResults(
  userId: string,
  vaultKey: CryptoKey,
  entries: readonly BreachSaveEntry[],
  breachFailedCount: number,
  scanCompletedAt: number,
): Promise<void> {
  return enqueueWrite(async () => {
    const existing = await snapshotToMerge(userId, vaultKey);
    if (!existing) return;
    const perItem: Record<string, HealthPerItem> = {};

    // Preserve strength for items not part of this breach scan.
    for (const [id, datum] of Object.entries(existing.perItem)) {
      if (datum.strength !== undefined) {
        perItem[id] = { v: datum.v, strength: datum.strength };
      }
    }
    // Rebuild the scanned items (breach wholesale-replaced; strength carried when version matches).
    for (const entry of entries) {
      const prev = existing.perItem[entry.id];
      const strength = prev?.v === entry.v ? prev.strength : undefined;
      perItem[entry.id] = {
        v: entry.v,
        ...(entry.breach !== undefined ? { breach: entry.breach } : {}),
        ...(strength !== undefined ? { strength } : {}),
      };
    }

    await writePayload(userId, vaultKey, { perItem, scanCompletedAt, breachFailedCount });
  });
}

/**
 * Merge in weak-strength scores. Preserves each item's breach datum when the
 * version matches; leaves `scanCompletedAt`/`breachFailedCount` untouched.
 */
export function saveStrengthScores(
  userId: string,
  vaultKey: CryptoKey,
  entries: readonly StrengthSaveEntry[],
): Promise<void> {
  return enqueueWrite(async () => {
    const existing = await snapshotToMerge(userId, vaultKey);
    if (!existing) return;
    const perItem: Record<string, HealthPerItem> = { ...existing.perItem };

    for (const entry of entries) {
      const prev = existing.perItem[entry.id];
      const breach = prev?.v === entry.v ? prev.breach : undefined;
      perItem[entry.id] = {
        v: entry.v,
        strength: entry.strength,
        ...(breach !== undefined ? { breach } : {}),
      };
    }

    await writePayload(userId, vaultKey, {
      perItem,
      scanCompletedAt: existing.scanCompletedAt,
      breachFailedCount: existing.breachFailedCount,
    });
  });
}
