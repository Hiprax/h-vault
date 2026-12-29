import {
  MAX_IN_FLIGHT_LIST_READS,
  MAX_IN_FLIGHT_LIST_READS_PER_USER,
  MIN_SUSTAINED_UPLOAD_BYTES_PER_SECOND,
} from '@hvault/shared';
import { transferDeadlineMs } from './jsonStream.js';
import { createKeyedQuota, createSemaphore } from './partSemaphore.js';
import type { KeyedQuota, Semaphore } from './partSemaphore.js';

/**
 * The budget the four LIST reads are admitted through (`GET /vault/items`,
 * `/vault/items/trash`, `/documents` and `/documents/trash`), and the deadline a page
 * is sent under. The middleware that spends it is `middleware/listReadAdmission.ts`.
 *
 * Its own budget, never `heavyResponseBudget.ts`: that one holds two responses per
 * process and one per account, so two slow readers of an ordinary list would stop
 * every other account from opening its vault.
 */

/** List pages being sent by this process, across every account. */
export const listReadSemaphore: Semaphore = createSemaphore(MAX_IN_FLIGHT_LIST_READS);

/** One account's share of {@link listReadSemaphore}, over the four lists together. */
export const listReadUserQuota: KeyedQuota = createKeyedQuota(MAX_IN_FLIGHT_LIST_READS_PER_USER);

/** How long a list read waits for a slot of the process budget before it is refused. */
export const LIST_READ_SLOT_WAIT_MS = 10_000;

/**
 * The inputs of {@link listSendDeadlineMs}: the slowest rate a client is assumed to
 * read at and a fixed slack. A plain object so a test can shorten it, exactly as
 * `SEND_DEADLINE_POLICY` is; nothing in production writes to it.
 */
export const LIST_SEND_DEADLINE_POLICY = {
  bytesPerSecond: MIN_SUSTAINED_UPLOAD_BYTES_PER_SECOND,
  slackMs: 60_000,
};

/**
 * How long a client may take over the first `bytesTaken` bytes of a page. Asked again
 * as the page goes out (`sendJsonStream`), because a page's size is not known before
 * its rows are read: a reader that stopped is cut off once the time its bytes
 * earned has passed (about a minute if it took little), and one that keeps the assumed
 * rate never is.
 */
export function listSendDeadlineMs(bytesTaken: number): number {
  return transferDeadlineMs(LIST_SEND_DEADLINE_POLICY, bytesTaken);
}
