import type { Request, Response, NextFunction } from 'express';
import type { z } from 'zod';
import { httpErrors } from '@hiprax/errors';

/** Allowed request properties to validate. */
type RequestLocation = 'body' | 'query' | 'params';

/**
 * How many problems a refusal names, and how long it may be. A body the parsers admit
 * can hold tens of thousands of broken values, and nobody reads past the first few.
 * The issues are cut BEFORE they are joined, so the text never grows with their number;
 * the length is cut as well because ONE issue can name every key of a body.
 */
const MAX_REPORTED_ISSUES = 20;
const MAX_REFUSAL_LENGTH = 2_000;

/**
 * Creates an Express middleware that validates `req[location]` against the
 * provided Zod schema. On success the parsed (and potentially transformed)
 * data replaces the original value on the request. On failure a 400 Bad
 * Request error is forwarded to the Express error handler.
 *
 * @param schema  A Zod schema (object, effect, etc.)
 * @param location  Which part of the request to validate (defaults to `'body'`)
 */
export function validate(schema: z.ZodType, location: RequestLocation = 'body') {
  return (req: Request, _res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req[location]);

    if (!result.success) {
      const issues = result.error.issues.slice(0, MAX_REPORTED_ISSUES).map((issue) => ({
        path: issue.path.join('.'),
        message: issue.message,
      }));

      const message = issues
        .map((i) => (i.path ? `${i.path}: ${i.message}` : i.message))
        .join('; ')
        .slice(0, MAX_REFUSAL_LENGTH);

      next(httpErrors.badRequest(message));
      return;
    }

    // Replace the raw data with the parsed + transformed data.
    //
    // Express 5 defines `req.query` and `req.params` as getter-only properties,
    // so a plain assignment via bracket notation would throw (or silently fail)
    // unless upstream middleware (e.g. `hppx`) has already redefined them as
    // writable. Use `Object.defineProperty` for `query` and `params` to override
    // the getter defensively — this decouples us from middleware ordering and
    // guarantees Zod-coerced values (defaults, `z.coerce.number()`, etc.) are
    // visible to downstream handlers.
    if (location === 'query' || location === 'params') {
      Object.defineProperty(req, location, {
        value: result.data,
        writable: true,
        configurable: true,
        enumerable: true,
      });
    } else {
      (req as unknown as Record<string, unknown>)[location] = result.data;
    }
    next();
  };
}
