import type { Request, RequestHandler } from 'express';
import {
  MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS,
  MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS_PER_USER,
} from '@hvault/shared';
import { DEFAULT_BODY_LIMIT_BYTES } from '../constants/index.js';
import { ACCOUNT_JSON_LIMITS } from '../utils/jsonStructure.js';
import { createModuleLogger } from '../utils/logger.js';
import { createKeyedQuota, createSemaphore } from '../utils/partSemaphore.js';
import type { KeyedQuota, Semaphore } from '../utils/partSemaphore.js';
import { createSlotHolder } from './admission.js';
import { createJsonBodyParser } from './jsonStructureGuard.js';

const logger = createModuleLogger('account-body-admission');

/**
 * Admission to the four routes whose legal bodies do not fit the default parser:
 * `POST /tools/import`, `POST /vault/items`, `PUT /vault/items/:id` and
 * `POST /vault/items/purge-unreadable`.
 *
 * The default parser runs before sign-in, so it takes 64 KB. These four parse their
 * own body behind the router-level `authenticate`, in the order the 30 MB routes
 * established (`middleware/largeBodyAdmission.ts` says why the order IS the control):
 *
 *   limiter -> {@link holdAccountBodySlot} -> {@link parseAccountJsonBody} ->
 *   `sanitizeRequestBody` -> validation -> {@link holdingAccountBodySlot}(handler)
 *
 * What differs is that MOST requests here are small. Saving one entry, and the
 * client's per-row bulk actions, are a few kilobytes each and come many at a time, so
 * a body the default parser would have taken takes no slot: it never waits and is
 * never refused. Only a request that declares more than 64 KB, or no length at all,
 * is counted.
 */

/** The parser ceiling on the four routes. */
export const ACCOUNT_JSON_BODY_LIMIT_BYTES = 2 * 1024 * 1024;

/** ONE instance, mounted on all four, so the route table can find it by identity. */
export const parseAccountJsonBody: RequestHandler = createJsonBodyParser({
  limitBytes: ACCOUNT_JSON_BODY_LIMIT_BYTES,
  structure: ACCOUNT_JSON_LIMITS,
});

/** The process-wide budget. A request past it WAITS, its body unread. */
export const accountBodySemaphore: Semaphore = createSemaphore(MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS);

/**
 * One account's share of it: a request past the share is refused at once. It bounds
 * ONE account. Four accounts that declare large bodies and send them slowly can still
 * hold every slot, each until the server's receive deadline
 * (`HTTP_REQUEST_TIMEOUT_MS`); bodies of up to 64 KB are not affected meanwhile.
 */
export const accountBodyUserQuota: KeyedQuota = createKeyedQuota(
  MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS_PER_USER,
);

/**
 * The refusal past the share: 409, remedy first, under 200 characters (the client
 * shows a 4xx message verbatim up to there), and NO `data`: a 409 carrying
 * `data.vaultKeyVersion` means "your vault key is stale" to every client consumer.
 */
export const ACCOUNT_BODY_BUSY_MESSAGE =
  'Wait for the large saves or imports already in progress on this account to finish, then try again.';

/**
 * Whether the request's head promises a body the default parser would have taken.
 * Node refuses a length that is not a number and holds a body to the one it declares,
 * so a small number cannot be a lie. A request that declares none is not small:
 * `Number(undefined)` is `NaN`, which no comparison admits.
 */
function declaresDefaultSizedBody(req: Request): boolean {
  return Number(req.headers['content-length']) <= DEFAULT_BODY_LIMIT_BYTES;
}

const accountBodySlot = createSlotHolder({
  semaphore: accountBodySemaphore,
  quota: accountBodyUserQuota,
  busyMessage: ACCOUNT_BODY_BUSY_MESSAGE,
  logRefusal() {
    logger.warn('Large save refused: the account already has its share in flight', {
      limit: MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS_PER_USER,
    });
  },
  handlerName: 'accountBodyHandler',
  unadmittedMessage: 'Account-body handler reached without an admission slot',
  exempt: declaresDefaultSizedBody,
});

/** Charges this account's share, then holds one slot from before the body is read. */
export const holdAccountBodySlot = accountBodySlot.hold;

/**
 * Wraps the handler of one of the four routes, last in its chain, so the slot is held
 * until the response has closed AND the handler has settled. Reached without a slot
 * the request needed, it refuses with 500.
 */
export const holdingAccountBodySlot = accountBodySlot.holding;
