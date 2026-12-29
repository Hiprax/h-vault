import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { httpErrors } from '@hiprax/errors';
import { createModuleLogger } from '../utils/logger.js';
import {
  LIST_READ_SLOT_WAIT_MS,
  listReadSemaphore,
  listReadUserQuota,
} from '../utils/listReadBudget.js';
import { admitWithinBudget, createHandlerSettledRelease } from './admission.js';
import type { SlotHandler } from './admission.js';

const logger = createModuleLogger('list-read-admission');

/**
 * Admission to the four list routes: `GET /vault/items`, `/vault/items/trash`,
 * `/documents` and `/documents/trash`. Mounted after each route's limiter and query
 * validation, as {@link holdListReadSlot} in front of the handler and
 * {@link holdingListReadSlot} around it. ONE budget for the four.
 *
 * The limiters bound how many pages an account asks for in a window; nothing bounded
 * how many were being sent at once, and each one that is keeps rows resident for as
 * long as its reader takes. The mechanics are the shared ones (`admission.ts`).
 *
 * The refusal is 503 with `Retry-After`, not the 409 of the other holders: a list is
 * a plain read the client repeats, and a 409 on it would mean nothing a client can
 * act on. Never 429, which the browser treats as a spent fifteen-minute budget, while
 * this clears as soon as one page finishes. A request that finds the whole process
 * budget taken waits for a bounded time, so a queue of list reads cannot outlive the
 * proxy's own patience.
 */

/** How soon a refused client may try again. One second: the condition is another page. */
const LIST_READ_RETRY_AFTER_SECONDS = '1';

const REFUSALS = {
  share: 'Too many lists are already being sent to this account, please try again shortly',
  wait: 'The server is sending as many lists as it can, please try again shortly',
} as const;

/** When a list read's slot comes back: once the response closed AND the handler settled. */
const settledRelease = createHandlerSettledRelease();

/** Charges this account's share, then holds one list-read slot, or answers 503. */
export function holdListReadSlot(req: Request, res: Response, next: NextFunction): void {
  admitWithinBudget(res, next, {
    semaphore: listReadSemaphore,
    quota: listReadUserQuota,
    // Always set: both routers mount `authenticate`. The shared fallback fails CLOSED.
    identity: req.user?._id ?? 'anonymous',
    maxWaitMs: LIST_READ_SLOT_WAIT_MS,
    refuse(refused, fail, bound) {
      // Logged without the identity, as the rate limiters omit their key.
      logger.warn('List read refused: no slot', { bound });
      refused.setHeader('Retry-After', LIST_READ_RETRY_AFTER_SECONDS);
      fail(httpErrors.serviceUnavailable(REFUSALS[bound]));
    },
    granted() {
      settledRelease.admit(res);
    },
    closed(release) {
      settledRelease.closed(res, release);
    },
  });
}

/**
 * Wraps a list route's handler so its slot is held until the handler has SETTLED,
 * not merely until the response closed. Reached without a slot, it refuses with 500
 * rather than run unbudgeted.
 */
export function holdingListReadSlot(handler: SlotHandler): RequestHandler {
  return function listReadHandler(req, res, next) {
    return settledRelease.run(
      handler,
      req,
      res,
      next,
      'List handler reached without an admission slot',
    );
  };
}
