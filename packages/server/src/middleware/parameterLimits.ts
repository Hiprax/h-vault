import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { httpErrors } from '@hiprax/errors';

/**
 * Turns `hppx`'s parameter-limit refusals into the 400 they are.
 *
 * `hppx` bounds what it will expand and walk (20 levels, 5,000 keys), and past
 * either bound it THROWS a plain `Error` and hands it to `next`. Nothing on that
 * error says it is the client's fault, so the error handler answered a malformed
 * query string (`?a[b][b]…`, twenty-one levels deep) with a 500. A limit refusal is
 * a request the server declines to read, which is a 400; every other error that
 * comes out of the middleware is a real failure and passes through untouched.
 *
 * The limit errors are recognised by their exact text, because that is all `hppx`
 * gives them (0.5.0: `dist/index.mjs` builds them at `:122`, `:213`, `:230`, `:414`
 * and `:419`, and forwards them from its one `catch` at `:696`). Only a PLAIN
 * `Error` carrying one of those two sentences is mapped. If a later release
 * rewords them, the end-to-end tests in `tests/input-filter-order.test.ts` drive
 * the real middleware past both bounds and fail.
 *
 * An over-long array is not among them: `hppx` truncates it to 1,000 elements
 * rather than refusing it.
 */
const LIMIT_REFUSALS: readonly { pattern: RegExp; message: string }[] = [
  {
    pattern: /^Maximum object depth \(\d+\) exceeded$/,
    message: 'Request parameters are nested too deeply',
  },
  {
    pattern: /^Maximum key count \(\d+\) exceeded$/,
    message: 'Request has too many parameters',
  },
];

/** The 400 sentence for an `hppx` limit refusal, or `null` for any other error. */
function limitRefusalMessage(error: unknown): string | null {
  if (!(error instanceof Error) || Object.getPrototypeOf(error) !== Error.prototype) return null;
  const refusal = LIMIT_REFUSALS.find(({ pattern }) => pattern.test(error.message));
  return refusal?.message ?? null;
}

/**
 * `middleware` with its parameter-limit refusals answered as 400s. Every other
 * call of `next`, with or without an argument, is forwarded exactly as made.
 */
export function refuseParameterLimitErrors(middleware: RequestHandler): RequestHandler {
  return function parameterLimits(req: Request, res: Response, next: NextFunction): void {
    const forward = (error?: unknown): void => {
      if (error === undefined) {
        next();
        return;
      }
      const message = limitRefusalMessage(error);
      if (message !== null) {
        next(httpErrors.badRequest(message));
        return;
      }
      next(error as Parameters<NextFunction>[0]);
    };
    void middleware(req, res, forward);
  };
}

export const NUMBERED_PARAMETER_MESSAGE = 'Request parameters use a number as a field name';

/** `name` cut into fields exactly as `hppx` cuts it: `]` is dropped, `[` and `.` separate. */
const hasNumberedField = (name: string): boolean =>
  name
    .replaceAll(']', '')
    .split(/[.[]/)
    .some((field) => /^\d+$/.test(field));

/**
 * Refuses a query or a form in which a field is named by a number (`a[1023]=`, `a.0=`),
 * BEFORE `hppx` expands the names into objects. The engine reserves room for every
 * smaller number, 12 KB for that one name, so 10 KB of them cost 23 MB, before sign-in.
 * A JSON body gets the same refusal from the scan (`utils/jsonStructure.ts`); the names
 * at its top are judged here as well, which refuses nothing any route reads.
 *
 * The app sends no such name: a list is a repeated parameter.
 */
export function refuseNumberedNames(req: Request, _res: Response, next: NextFunction): void {
  for (const source of [req.query, req.body] as unknown[]) {
    if (source === null || typeof source !== 'object' || Array.isArray(source)) continue;
    if (Object.keys(source).some(hasNumberedField)) {
      next(httpErrors.badRequest(NUMBERED_PARAMETER_MESSAGE));
      return;
    }
  }
  next();
}
