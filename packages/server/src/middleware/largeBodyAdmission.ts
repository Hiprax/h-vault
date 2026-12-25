import type { RequestHandler } from 'express';
import {
  MAX_IN_FLIGHT_LARGE_BODY_REQUESTS,
  MAX_IN_FLIGHT_LARGE_BODY_REQUESTS_PER_USER,
} from '@hvault/shared';
import { createModuleLogger } from '../utils/logger.js';
import { createKeyedQuota, createSemaphore } from '../utils/partSemaphore.js';
import type { KeyedQuota, Semaphore } from '../utils/partSemaphore.js';
import { LARGE_JSON_LIMITS } from '../utils/jsonStructure.js';
import { createSlotHolder } from './admission.js';
import { createJsonBodyParser } from './jsonStructureGuard.js';

const logger = createModuleLogger('large-body-admission');

/**
 * Admission to the two routes that accept a 30 MB JSON body, `POST /backup/restore`
 * and `POST /vault/items/bulk-reencrypt`, in the order it must run:
 *
 *   1. the route's rate limiter (`passwordVerifyLimiter`), which keys on the user
 *      the router-level `authenticate` has already set and so needs nothing from
 *      the body;
 *   2. {@link holdLargeBodySlot}, this account's share and one process-wide slot;
 *   3. {@link parseLargeJsonBody}, which buffers the body, judges its structure
 *      (`middleware/jsonStructureGuard.ts`) and parses it, followed
 *      IMMEDIATELY by `sanitizeRequestBody` (`middleware/sanitizeBody.ts`): the
 *      app-level sanitizer ran before this body existed and filtered only the query;
 *   4. validation, then the handler, wrapped by {@link holdingLargeBodySlot} so the
 *      slot outlives the response when the handler does.
 *
 * THE ORDER IS THE CONTROL. A limiter or a slot placed after the parser runs only
 * once 30 MB has been buffered and `JSON.parse` has allocated it, so it bounds how
 * many requests are ANSWERED and never how many are BUFFERED. Both routes shipped
 * that way once: the sixth request in a window cost exactly what the first five did
 * before it was refused. `tests/route-table.test.ts` pins the order by reading the
 * real router stack, because an assertion that a limiter is merely PRESENT on a
 * route cannot see where it sits.
 *
 * What moving the limiter first changes, stated rather than left to be found: a
 * request the parser would refuse (413, malformed JSON) now spends a unit of the
 * limiter's budget, and a rate-limit store outage now answers 500 before the body
 * is read rather than after.
 */

/**
 * The parser ceiling on both routes.
 *
 * NOT `MAX_RESTORE_DATA_LENGTH` (25 MiB) rounded up. A restore posts
 * `{ conflictStrategy, data: JSON.stringify(backupData) }`, so the backup document
 * travels as a JSON STRING value and every `"` inside it is escaped to `\"` on the
 * wire. A quote-dense backup (thousands of small items, each carrying a full
 * password history) is ~6-7% quotes, which inflates a body whose inner `data` is
 * still within the 25 MiB schema cap to well over 26 MB — a 413 from the parser
 * before Zod ever sees it, i.e. a backup the app produced but could not restore.
 * 30 MB keeps ~20% headroom over the inner cap and still sits below nginx's
 * `client_max_body_size 32m`, so a genuinely oversized payload is refused by the app
 * with a structured JSON error rather than by the proxy with an opaque one. A full
 * key rotation re-encrypts every item and folder in one request and is comparable
 * in size to a full backup, so it shares the number.
 */
export const LARGE_JSON_BODY_LIMIT_BYTES = 30 * 1024 * 1024;

/**
 * Buffers and parses a large JSON body. ONE instance, mounted on both routes, so
 * the route table can find it by identity. Both paths are exempted from the default
 * parser in `app.ts` (`parsesItsOwnJson`), so the app-level sanitizer
 * filters only their query, which is why each route mounts `sanitizeRequestBody`
 * straight after this parser.
 */
export const parseLargeJsonBody: RequestHandler = createJsonBodyParser({
  limitBytes: LARGE_JSON_BODY_LIMIT_BYTES,
  structure: LARGE_JSON_LIMITS,
});

/**
 * The process-wide budget: large-body requests whose body is being read, parsed or
 * handled right now. Sized in `@hvault/shared` beside the measurements it is sized
 * from.
 *
 * A request past it WAITS rather than being refused. Waiting costs a socket and no
 * memory, because its body has not been read, and the condition clears when an
 * operation already in flight finishes. That is not milliseconds here, unlike the
 * part route: a 10,000-row restore measures 17-21 seconds and a full rotation 7-10,
 * so a third concurrent request can wait tens of seconds. The time it waits counts
 * against the server-wide receive deadline (`HTTP_REQUEST_TIMEOUT_MS`, 240 s by
 * default, operator-tunable), which was derived from this very body size and is
 * why no second, route-scoped deadline is armed here: it would be the same number.
 */
export const largeBodySemaphore: Semaphore = createSemaphore(MAX_IN_FLIGHT_LARGE_BODY_REQUESTS);

/**
 * One account's share of {@link largeBodySemaphore}: a request past it is refused
 * at once, holding nothing. Without the share, two requests from one account that
 * declare a `Content-Length` and then send nothing hold every slot in the process
 * for as long as the server will wait for a body. The share bounds ONE account, not
 * a pair: two accounts can still hold both slots that way, each for up to
 * `HTTP_REQUEST_TIMEOUT_MS`, which is the ceiling on that residual.
 */
export const largeBodyUserQuota: KeyedQuota = createKeyedQuota(
  MAX_IN_FLIGHT_LARGE_BODY_REQUESTS_PER_USER,
);

/**
 * The refusal past the share. 409, remedy first, under 200 characters (the client
 * shows a 4xx message verbatim and slices at 200), and with NO `data`: a 409
 * carrying `data.vaultKeyVersion` means "your vault key is stale" to every client
 * consumer, and this is not that.
 *
 * 409 because it is the answer the second of two concurrent requests from one
 * account already got: both handlers take the per-account vault-rotation lock and
 * the loser is refused with 409. The share gives the same request the same status,
 * before its body is read instead of after. Never 503, which is redacted to its
 * status text in production, and never 429, which the client reads as "the
 * fifteen-minute budget is spent".
 */
export const LARGE_BODY_BUSY_MESSAGE =
  'Wait for the restore or vault key rotation already in progress on this account to finish, then try again.';

/** The holder and its wrapper, built on the one copy of the slot mechanics. */
const largeBodySlot = createSlotHolder({
  semaphore: largeBodySemaphore,
  quota: largeBodyUserQuota,
  busyMessage: LARGE_BODY_BUSY_MESSAGE,
  logRefusal() {
    logger.warn('Large-body request refused: the account already has one in flight', {
      limit: MAX_IN_FLIGHT_LARGE_BODY_REQUESTS_PER_USER,
    });
  },
  handlerName: 'largeBodyHandler',
  unadmittedMessage: 'Large-body handler reached without an admission slot',
});

/**
 * Charges this account's share, then holds one {@link largeBodySemaphore} slot from
 * before the body is read until the response has closed AND the handler has
 * settled. The admission mechanics (the destroyed check, charging before queueing,
 * registering `close` before `acquire`) are `admitWithinBudget`'s, and the deferred
 * release is `createHandlerSettledRelease`'s, both in `middleware/admission.ts`.
 *
 * On these routes the deferral is what the budget is FOR. A client that aborts
 * mid-request closes the response while the handler is still running, and a restore
 * keeps its parsed body, parses the backup inside it and writes up to 10,000 rows
 * for another twenty seconds. Released on `close`, that slot would let one account
 * send a full body, drop the connection, and send the next, with every one of them
 * resident at once.
 */
export const holdLargeBodySlot = largeBodySlot.hold;

/**
 * Wraps the handler of a large-body route so the slot {@link holdLargeBodySlot}
 * took is held until the handler has SETTLED, not merely until the response closed.
 * A handler reached with no slot is refused with 500 rather than run.
 */
export const holdingLargeBodySlot = largeBodySlot.holding;
