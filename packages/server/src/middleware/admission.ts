import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { httpErrors } from '@hiprax/errors';
import type { KeyedQuota, Semaphore } from '../utils/partSemaphore.js';

/**
 * The mechanics of holding a slot in a process-wide memory budget from BEFORE a
 * body is read (or, for the heavy responses and the list pages, before the rows
 * are), shared by every middleware that does it: the part-upload slot holder
 * (`middleware/documentPartBody.ts`), the 30 MB one (`middleware/largeBodyAdmission.ts`),
 * the 2 MB one (`middleware/accountBodyAdmission.ts`), the heavy responses'
 * (`middleware/heavyResponseAdmission.ts`) and the list reads'
 * (`middleware/listReadAdmission.ts`).
 *
 * They differ in what happens AROUND the slot, which is what the hooks carry: how a
 * request past its share is answered, what arms when a slot is granted, and when a
 * closed response may hand its slot back. Every step below is shared because each
 * one is a leak or a wasted slot when it is got wrong, and two copies of it would be
 * two places to get it wrong:
 *
 *   1. `res.destroyed` FIRST. The middlewares ahead of a holder await MongoDB round
 *      trips (`authenticate` reads the user on every request, a limiter writes its
 *      counter in production), so a client that disconnects during one arrives here
 *      with `close` ALREADY fired, and a listener added now would never run. Nothing
 *      is charged or taken for it, and the chain stops: there is nobody to answer.
 *   2. The identity's SHARE is charged before the slot is even requested, so it
 *      bounds QUEUED requests as well as granted ones. A request past it is refused
 *      at once, holding nothing. (A request that gives up while queued hands its share
 *      back at once; its place in the queue goes when the next grant reaches it.)
 *   3. The `close` listener is registered BEFORE `acquire`. A queued request whose
 *      client disconnects would otherwise have no listener when `close` fires, and
 *      the slot it is later granted would never come back.
 *   4. A slot granted to a request that closed while it waited is handed straight
 *      back, and the chain does not continue.
 *   5. A request that may wait only so long (`maxWaitMs`) is treated, when that runs
 *      out, as one that closed: it is refused, and a slot granted to it later is
 *      handed straight back. The semaphore cannot drop a waiter, so without that
 *      mark the slot would run the handler on a request already answered. The timer
 *      is armed BEFORE `acquire`, which may grant synchronously.
 *   6. `next()` runs SYNCHRONOUSLY inside the grant, after the `granted` hook, so
 *      whatever the hook arms is armed before the parser starts reading.
 *
 * The quota and the semaphore are read through `admission` at CALL time rather than
 * captured, so the module-level instances each holder passes stay the live objects
 * a test can observe.
 *
 * WHEN a slot comes back is the other half, and both holders need the same answer:
 * see {@link createHandlerSettledRelease}.
 */
export interface SlotAdmission {
  readonly semaphore: Semaphore;
  readonly quota: KeyedQuota;
  /** Who the share is charged to. */
  readonly identity: string;
  /** The longest a request may wait for a slot. Absent, it waits as long as its client does. */
  readonly maxWaitMs?: number;
  /**
   * Answers a request that gets no slot, and says which bound refused it: `share`,
   * its identity already holds its share (nothing is held by then), or `wait`,
   * `maxWaitMs` ran out (its share is held until the response closes).
   */
  readonly refuse: (res: Response, next: NextFunction, bound: 'share' | 'wait') => void;
  /** Runs once a LIVE request holds its slot, immediately before `next()`. */
  readonly granted: () => void;
  /**
   * Runs once when the response closes, with the function that hands back both the
   * share and the slot (idempotent). A hook that must keep them past `close` calls
   * it later; one that need not calls it now.
   */
  readonly closed: (release: () => void) => void;
}

export function admitWithinBudget(
  res: Response,
  next: NextFunction,
  admission: SlotAdmission,
): void {
  if (res.destroyed) return;

  const releaseShare = admission.quota.charge(admission.identity);
  if (releaseShare === null) {
    admission.refuse(res, next, 'share');
    return;
  }

  let releaseSlot: (() => void) | undefined;
  /** Nobody is waiting for the slot any more: the response closed, or was refused. */
  let abandoned = false;
  const waitTimer =
    admission.maxWaitMs === undefined
      ? undefined
      : setTimeout(() => {
          abandoned = true;
          admission.refuse(res, next, 'wait');
        }, admission.maxWaitMs);
  waitTimer?.unref();

  res.once('close', () => {
    abandoned = true;
    clearTimeout(waitTimer);
    admission.closed(() => {
      releaseShare();
      releaseSlot?.();
    });
  });

  admission.semaphore.acquire((grantedRelease) => {
    releaseSlot = grantedRelease;
    clearTimeout(waitTimer);
    if (abandoned) {
      // The response ended, or was refused, while this request was queued. The share
      // is the `close` listener's to hand back; the slot goes back here.
      grantedRelease();
      return;
    }
    admission.granted();
    next();
  });
}

/**
 * What a slot holder and its handler wrapper share for one request: whether the
 * handler is running, and the release a `close` during it had to defer.
 */
interface SlotTicket {
  inHandler: boolean;
  releaseWhenSettled: (() => void) | null;
}

/** The shape `catchAsync` hands back, which is what every wrapped route mounts. */
export type SlotHandler = (req: Request, res: Response, next: NextFunction) => unknown;

/**
 * A slot is handed back once the response has closed AND the handler has SETTLED,
 * never on `close` alone. One of these per holder: its `granted` hook calls
 * `admit`, its `closed` hook calls `closed`, and the route's handler is mounted
 * through `run`, last in the chain.
 *
 * WHY `close` ALONE IS NOT THE END. A client that aborts mid-request closes the
 * response while the handler is still running, and Express does not cancel a
 * handler: it keeps the body it was handed, and whatever it allocates from it, until
 * its own work returns. Released on `close`, the slot would let one account send a
 * whole body, drop the connection, and send the next, with every one of them
 * resident at once; the budget would bound connections, not memory. So a `close`
 * that arrives while the handler runs DEFERS the release to the moment it settles,
 * and a `close` before the handler was reached (a refusal from the parser, a request
 * that waited in the queue) releases at once.
 *
 * Keyed by the response in a `WeakMap`, so a ticket lives exactly as long as its
 * request.
 */
export interface HandlerSettledRelease {
  /** From the holder's `granted` hook: this response now holds a slot its handler may keep. */
  readonly admit: (res: Response) => void;
  /** From the holder's `closed` hook: release now, or when this response's handler settles. */
  readonly closed: (res: Response, release: () => void) => void;
  /**
   * Wraps a route's handler. A handler reached with no ticket means the chain in
   * front of it is wrong (the holder is missing, or sits after this), and it is
   * refused with 500 carrying `unadmittedMessage` rather than run: running it would
   * be running an operation that no budget counted. `tests/route-table.test.ts` is
   * what keeps the chain right; this is what makes a wrong one fail CLOSED rather
   * than silently unbounded.
   */
  readonly run: (
    handler: SlotHandler,
    req: Request,
    res: Response,
    next: NextFunction,
    unadmittedMessage: string,
  ) => Promise<void>;
}

export function createHandlerSettledRelease(): HandlerSettledRelease {
  const tickets = new WeakMap<Response, SlotTicket>();
  return {
    admit(res) {
      tickets.set(res, { inHandler: false, releaseWhenSettled: null });
    },
    closed(res, release) {
      const ticket = tickets.get(res);
      if (ticket?.inHandler === true) ticket.releaseWhenSettled = release;
      else release();
    },
    async run(handler, req, res, next, unadmittedMessage) {
      const ticket = tickets.get(res);
      if (ticket === undefined) {
        next(httpErrors.internalServerError(unadmittedMessage));
        return;
      }
      ticket.inHandler = true;
      try {
        await handler(req, res, next);
      } finally {
        ticket.inHandler = false;
        ticket.releaseWhenSettled?.();
      }
    },
  };
}

/** What {@link createSlotHolder} needs to build one holder and its handler wrapper. */
export interface SlotHolderSpec {
  readonly semaphore: Semaphore;
  readonly quota: KeyedQuota;
  /** The 409 a request past its account's share gets. Remedy first, no `data`. */
  readonly busyMessage: string;
  /** Logs a refusal. The identity is deliberately never logged, as the limiters omit their key. */
  readonly logRefusal: () => void;
  /** The name the wrapped handler carries, which is how the route table finds it. */
  readonly handlerName: string;
  /** The 500 a handler reached without a slot answers with. */
  readonly unadmittedMessage: string;
  /**
   * Whether a request needs no slot at all. Asked TWICE, by the holder and by the
   * wrapper, so it must be a function of what cannot change in between: the headers.
   */
  readonly exempt?: (req: Request) => boolean;
}

/** A slot holder and the wrapper its route's handler must be mounted through, last. */
export interface SlotHolder {
  readonly hold: (req: Request, res: Response, next: NextFunction) => void;
  readonly holding: (handler: SlotHandler) => RequestHandler;
}

/**
 * Builds the holder/wrapper pair for a budget that answers a request past its share
 * with 409 and arms nothing when a slot is granted: the routes with a JSON parser of
 * their own and the heavy responses. ONE copy of that pair, because two would be two places for the
 * release rule to drift. The part-upload holder is not one of these: it answers 503
 * with `Retry-After` and arms a body deadline.
 *
 * The identity is `req.user._id`: every route these guard sits behind a
 * router-level `authenticate`. The shared `'anonymous'` fallback fails CLOSED.
 */
export function createSlotHolder(spec: SlotHolderSpec): SlotHolder {
  const settled = createHandlerSettledRelease();
  return {
    hold(req, res, next) {
      if (spec.exempt?.(req) === true) {
        next();
        return;
      }
      admitWithinBudget(res, next, {
        semaphore: spec.semaphore,
        quota: spec.quota,
        identity: req.user?._id ?? 'anonymous',
        refuse(_refused, fail) {
          spec.logRefusal();
          fail(httpErrors.conflict(spec.busyMessage));
        },
        granted() {
          settled.admit(res);
        },
        closed(release) {
          settled.closed(res, release);
        },
      });
    },
    holding(handler) {
      const wrapped: RequestHandler = async (req, res, next): Promise<void> => {
        if (spec.exempt?.(req) === true) {
          await handler(req, res, next);
          return;
        }
        await settled.run(handler, req, res, next, spec.unadmittedMessage);
      };
      Object.defineProperty(wrapped, 'name', { value: spec.handlerName });
      return wrapped;
    },
  };
}
