import type { NextFunction, Request, Response } from 'express';
import { httpErrors } from '@hiprax/errors';

/**
 * Answers `HEAD` with 405, for a `GET` route whose handler records what it sends.
 *
 * Express runs a route's `GET` handler for a `HEAD` request and Node then drops the
 * body, so `HEAD /backup/download` built the whole file, sent none of it, and left
 * an audit entry and a history row saying that a complete backup had been taken.
 *
 * Mounted FIRST in the `GET` route's own chain, ahead of its limiter and its
 * admission slot, so a refusal spends neither. Not a `head` route of its own: the
 * refusal would then depend on that route being declared before the `GET` one.
 */
export function refuseHeadRequest(req: Request, res: Response, next: NextFunction): void {
  if (req.method !== 'HEAD') {
    next();
    return;
  }
  // RFC 9110, section 15.5.6: a 405 names the methods the resource does support.
  res.setHeader('Allow', 'GET');
  next(httpErrors.methodNotAllowed('HEAD is not supported here. Use GET.'));
}
