/**
 * SEC-27: `hppx` writes nothing to the console about a request with repeated parameters.
 *
 * `hppx` reports every polluted request through `console.warn` unless told not to,
 * with the whole path of every repeated name, for requests that anybody can send and
 * nothing refuses. In the shipped stack the console IS the container's log, a window
 * of 30 MB, so enough of them pushed out everything it held, the evidence of an attack
 * included. The health route is used because the request log leaves it out, so that any
 * line at all is one too many.
 *
 * Every request here goes through the real application, and each case also asserts
 * that the protection itself still works: the values are still collapsed.
 */
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import type { NextFunction, Request, Response } from 'express';
import request from 'supertest';
import app from '../src/app.js';
import { sanitizeRequestBody } from '../src/middleware/sanitizeBody.js';

/** What is left of the parameters once the last filter over them has run. */
const seen: { query: unknown; body: unknown }[] = [];

interface StackLayer {
  handle?: unknown;
}

const stack = (app as unknown as { router: { stack: StackLayer[] } }).router.stack;
const METHODS = ['log', 'info', 'warn', 'error', 'debug'] as const;

let probe: StackLayer;
let written: MockInstance[];

beforeEach(() => {
  seen.length = 0;
  app.use((req: Request, _res: Response, next: NextFunction) => {
    seen.push({ query: req.query, body: req.body as unknown });
    next();
  });
  probe = stack.pop()!;
  const lastFilter = stack.findIndex((layer) => layer.handle === sanitizeRequestBody);
  expect(lastFilter).toBeGreaterThan(0);
  stack.splice(lastFilter + 1, 0, probe);
  written = METHODS.map((method) => vi.spyOn(console, method).mockImplementation(() => undefined));
});

afterEach(() => {
  stack.splice(stack.indexOf(probe), 1);
  vi.restoreAllMocks();
});

/** Every line the console was given, whichever of its methods wrote it. */
function consoleLines(): string[] {
  return written.flatMap((spy) => spy.mock.calls.map((call) => call.map(String).join(' ')));
}

describe('a polluted request leaves the console alone', () => {
  it('in the query string, and the last value still wins', async () => {
    const response = await request(app).get('/api/v1/health?sort=a&sort=b&page=1&page=2');

    expect(response.status).toBe(200);
    expect(seen).toEqual([expect.objectContaining({ query: { sort: 'b', page: '2' } })]);
    expect(consoleLines()).toEqual([]);
  });

  it('in a form body, and the last value still wins', async () => {
    // Refused for its missing CSRF token, which comes after the parameters were read:
    // exactly what an anonymous sender gets.
    const response = await request(app)
      .post('/api/v1/health?q=1&q=2')
      .type('form')
      .send('email=a%40example.org&email=b%40example.org');

    expect(response.status).toBe(403);
    expect(seen).toEqual([
      expect.objectContaining({ query: { q: '2' }, body: { email: 'b@example.org' } }),
    ]);
    expect(consoleLines()).toEqual([]);
  });

  it('with hundreds of repeated names, one of them long, which is what filled the log', async () => {
    const parent = 'a'.repeat(150);
    const query = Array.from({ length: 300 }, (_, i) => `n${String(i)}=1`);

    const response = await request(app).get(
      `/api/v1/health?${[`${parent}.x=1`, `${parent}.x=2`, ...query, ...query].join('&')}`,
    );

    expect(response.status).toBe(200);
    expect(seen).toEqual([
      expect.objectContaining({ query: expect.objectContaining({ n0: '1', n299: '1' }) as object }),
    ]);
    expect(consoleLines()).toEqual([]);
  });
});
