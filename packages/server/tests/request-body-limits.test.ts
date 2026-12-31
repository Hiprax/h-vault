/**
 * What the server refuses to parse, over the wire and through the whole app.
 *
 * A parsed body costs many times its size on the wire, and the default parsers run
 * before anyone has signed in and before any rate limiter. These cases pin the four
 * things that bound the cost (SEC-01, SEC-02): nothing is decompressed, nothing but
 * UTF-8 is decoded, a body is judged by its STRUCTURE before `JSON.parse` sees it,
 * and only a signed-in request may send more than 64 KB.
 *
 * Every refusal is told from the route's own by its sentence. The schemas answer 400
 * as well, so a bare status would pass with the guard deleted.
 *
 * `scripts/ci/smoke-gate.mjs` sends the same classes of body, many at once, to the
 * built artifact under production's heap ceiling. This file is the exact boundaries.
 */
import http from 'node:http';
import { brotliCompressSync, deflateSync, gzipSync } from 'node:zlib';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import request from 'supertest';
import app from '../src/app.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { authHeader, createTestUser, getCsrf, sampleVaultItem, seedItem } from './helpers.js';
import type { CsrfPair, TestUser } from './helpers.js';
import { heldRequest } from './support/heldRequest.js';
import {
  BODY_LIMITS,
  REFUSALS,
  nested,
  nestedParameters,
  numberedObjects,
  sizedObject,
} from '../../../scripts/ci/lib/hostile-bodies.mjs';

const LOGIN = '/api/v1/auth/login';
const IMPORT = '/api/v1/tools/import';
const ITEMS = '/api/v1/vault/items';
const PURGE = '/api/v1/vault/items/purge-unreadable';
const ROTATE = '/api/v1/vault/items/bulk-reencrypt';
const RESTORE = '/api/v1/backup/restore';

/** Shaped like an item id; no such item exists. */
const ITEM_ID = 'a'.repeat(24);

const JSON_TYPE = 'application/json';

let server: http.Server;
let port: number;

beforeAll(async () => {
  server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

/** Sends `body` exactly as given, as a visitor or, with `user`, signed in. */
async function send(
  path: string,
  body: string | Buffer,
  {
    user,
    type = JSON_TYPE,
    encoding,
    method = 'post',
  }: { user?: TestUser; type?: string; encoding?: string; method?: 'post' | 'put' } = {},
): Promise<request.Response> {
  const agent = request.agent(app);
  const csrf = await getCsrf(agent);
  const pending = agent[method](path)
    .set('Cookie', csrf.cookie)
    .set('x-csrf-token', csrf.token)
    .set('Content-Type', type);
  if (user !== undefined) void pending.set('Authorization', authHeader(user.accessToken));
  if (encoding !== undefined) void pending.set('Content-Encoding', encoding);
  // A Buffer, whatever the type: superagent serialises a string body by its
  // Content-Type, and these are the bytes under test.
  return pending.serialize((raw: unknown) => raw as string).send(Buffer.from(body as string));
}

/** A refusal by the parser: the flat envelope, and nothing a schema would say. */
function expectRefused(res: request.Response, status: number, message?: string): void {
  expect(res.status, JSON.stringify(res.body).slice(0, 300)).toBe(status);
  expect(res.body).toMatchObject({ success: false, statusCode: status });
  if (message !== undefined) expect((res.body as { message: string }).message).toBe(message);
  expect((res.body as { message: string }).message).not.toContain('Invalid input');
}

/** The sign-in form's own refusal: the body was parsed, and read by its schema. */
function expectReachedLogin(res: request.Response): void {
  expect(res.status, JSON.stringify(res.body).slice(0, 300)).toBe(400);
  expect((res.body as { message: string }).message).toContain('authHash: Invalid input');
}

describe('nothing is decompressed', () => {
  const small = '{"email":"someone@example.com"}';
  const form = 'email=someone%40example.com';
  const codecs = [
    { encoding: 'br', compress: brotliCompressSync },
    { encoding: 'gzip', compress: gzipSync },
    { encoding: 'deflate', compress: deflateSync },
  ] as const;

  it.each(codecs)('refuses a $encoding body, JSON or form, with 415', async (codec) => {
    const { encoding, compress } = codec;
    expectRefused(await send(LOGIN, compress(Buffer.from(small)), { encoding }), 415);
    expectRefused(
      await send(LOGIN, compress(Buffer.from(form)), {
        encoding,
        type: 'application/x-www-form-urlencoded',
      }),
      415,
    );
    // The control: the same two bodies, uncompressed, are read.
    expectReachedLogin(await send(LOGIN, small));
    expectReachedLogin(await send(LOGIN, form, { type: 'application/x-www-form-urlencoded' }));
  });

  it.each([IMPORT, ITEMS, PURGE, ROTATE, RESTORE])(
    'refuses a compressed body on %s, which parses its own',
    async (path) => {
      const user = await createTestUser();
      const res = await send(path, brotliCompressSync(Buffer.from('{}')), { user, encoding: 'br' });
      expectRefused(res, 415);
    },
  );
});

describe('nothing but UTF-8 is decoded', () => {
  /** `[[[1]]]` in UTF-7, which holds no bracket byte at all. */
  const HIDDEN_BRACKETS = '+AFsAWwBb-1+AF0AXQBd-';

  it.each([
    ['utf-7', Buffer.from(HIDDEN_BRACKETS)],
    ['utf-16', Buffer.from('{}', 'utf16le')],
    ['utf-16le', Buffer.from('{}', 'utf16le')],
    ['utf-32', Buffer.from([0x7b, 0, 0, 0, 0x7d, 0, 0, 0])],
  ])('refuses charset=%s with 415', async (charset, body) => {
    expectRefused(await send(LOGIN, body, { type: `${JSON_TYPE}; charset=${charset}` }), 415);
  });

  it('names UTF-8 in the refusal, so a client that sent another encoding knows what to change', async () => {
    const res = await send(LOGIN, HIDDEN_BRACKETS, { type: `${JSON_TYPE}; charset=utf-7` });
    expectRefused(res, 415, 'Request body must be UTF-8');
  });

  it.each([IMPORT, ROTATE])('refuses it on %s as well', async (path) => {
    const user = await createTestUser();
    const type = `${JSON_TYPE}; charset=utf-7`;
    expectRefused(await send(path, HIDDEN_BRACKETS, { user, type }), 415);
  });

  it.each(['utf-8', 'UTF-8', '"utf-8"'])('reads charset=%s', async (charset) => {
    expectReachedLogin(await send(LOGIN, '{}', { type: `${JSON_TYPE}; charset=${charset}` }));
  });
});

describe('the default parsers, which run before sign-in', () => {
  const { bytes, containers, commas } = BODY_LIMITS.default;
  const sparse = (size: number): string => sizedObject({ containers: 1, commas: 1, bytes: size });
  const form = (size: number): string => `pad=${'x'.repeat(size - 4)}`;
  const FORM_TYPE = 'application/x-www-form-urlencoded';

  it('reads a JSON body of 64 KB and refuses one byte more with 413', async () => {
    expect(Buffer.byteLength(sparse(bytes))).toBe(65_536);
    expectReachedLogin(await send(LOGIN, sparse(bytes)));
    expectRefused(await send(LOGIN, sparse(bytes + 1)), 413);
  });

  it.each([
    // The vault router asks for a sign-in before it looks for a route.
    { where: 'below it', path: `${ITEMS}/${ITEM_ID}/extra`, unmatched: 401 },
    { where: 'above it', path: `/x${ITEMS}/${ITEM_ID}`, unmatched: 404 },
  ])('keeps the 64 KB limit on a path that only contains the item route: $where', async (c) => {
    // `PUT /vault/items/:id` parses its own, larger body, so the default parser skips it.
    // A path that merely contains that one has no parser of its own: skipped too, it
    // would no longer be refused for its size.
    const over = sparse(bytes + 1);
    expectRefused(await send(c.path, over, { method: 'put' }), 413);
    const small = await send(c.path, '{}', { method: 'put' });
    expect(small.status).toBe(c.unmatched);
  });

  it('reads a form of 64 KB and refuses one byte more with 413', async () => {
    expectReachedLogin(await send(LOGIN, form(bytes), { type: FORM_TYPE }));
    expectRefused(await send(LOGIN, form(bytes + 1), { type: FORM_TYPE }), 413);
  });

  it('reads the most objects and commas allowed, and refuses one more of either by name', async () => {
    expectReachedLogin(await send(LOGIN, sizedObject({ containers, commas, bytes })));
    for (const over of [
      { containers: containers + 1, commas },
      { containers, commas: commas + 1 },
    ]) {
      expectRefused(
        await send(LOGIN, sizedObject({ ...over, bytes })),
        400,
        'Request body holds too many values',
      );
    }
  });

  it('counts nothing inside a string', async () => {
    const res = await send(LOGIN, JSON.stringify({ pad: '[{,'.repeat(20_000) }));
    expectReachedLogin(res);
  });

  it('refuses 33 levels by name and reads 32', async () => {
    expectRefused(await send(LOGIN, nested(33)), 400, 'Request body is nested too deeply');
    const res = await send(LOGIN, nested(32));
    expect(res.status).toBe(400);
    expect((res.body as { message: string }).message).toContain('expected object, received array');
  });
});

describe('a field named by a number is refused before anything copies it', () => {
  const FORM_TYPE = 'application/x-www-form-urlencoded';

  it.each([
    ['at the top', '{"7":0}'],
    ['deep inside', '{"rows":[{"a":{"1023":0}}]}'],
    ['written as an escape', String.raw`{"rows":[{"\u0031023":0}]}`],
  ])('in a JSON body, %s', async (_label, body) => {
    expectRefused(await send(LOGIN, body), 400, REFUSALS.numberedField);
  });

  it('but not a number that is a value, or part of a name', async () => {
    expectReachedLogin(await send(LOGIN, '{"a":"1023","b7":["12",7],"7c":0,"":0}'));
  });

  it.each([IMPORT, ITEMS, PURGE, ROTATE, RESTORE])('on %s, which parses its own', async (path) => {
    const user = await createTestUser();
    const res = await send(path, `{"items":${numberedObjects(3)}}`, { user });
    expectRefused(res, 400, REFUSALS.numberedField);
  });

  it.each([
    'a[1023]=',
    'a.1023=',
    'a.0.b=',
    '1023=',
    'a%5B1023%5D=',
    'a%2E1023=',
    // `hppx` drops every `]` before it cuts a name, so this is `a.1023`.
    'a[10]23=',
    nestedParameters(100, '.1023'),
  ])('in a form and in a query: %.24s', async (parameters) => {
    const inForm = await send(LOGIN, parameters, { type: FORM_TYPE });
    expectRefused(inForm, 400, REFUSALS.numberedParameter);
    const inQuery = await send(`${LOGIN}?${parameters}`, '{}');
    expectRefused(inQuery, 400, REFUSALS.numberedParameter);
  });

  it('but not a list, a value, or a name that only holds a digit', async () => {
    const parameters = 'ids[]=1&ids[]=2&tags=3&tags=4&a.b7=5&a[7c]=6';
    expectReachedLogin(await send(LOGIN, parameters, { type: FORM_TYPE }));
    expectReachedLogin(await send(`${LOGIN}?${parameters}`, '{}'));
  });
});

/** The four routes whose bodies may pass 64 KB, as `method path`. */
const accountRoutes = [
  { method: 'POST', path: IMPORT },
  { method: 'POST', path: ITEMS },
  { method: 'PUT', path: `${ITEMS}/${'a'.repeat(24)}` },
  // Express matches without regard to case and with one trailing slash.
  { method: 'PUT', path: `/api/v1/Vault/Items/${'A'.repeat(24)}/` },
  { method: 'POST', path: PURGE },
] as const;

describe('a body over 64 KB is read only after sign-in', () => {
  const DECLARED = 1_000_000;

  it.each(accountRoutes)(
    '$method $path answers 401 with the body unread',
    async ({ method, path }) => {
      const csrf: CsrfPair = await getCsrf(request.agent(app));
      const visitor = heldRequest(
        port,
        path,
        { Cookie: csrf.cookie, 'x-csrf-token': csrf.token },
        DECLARED,
        '{',
        method,
      );
      try {
        expect(
          await visitor.answered,
          'never answered: a parser ran first and is waiting for a body nobody is sending',
        ).toBe('HTTP/1.1 401 Unauthorized');
      } finally {
        visitor.abandon();
      }
    },
  );

  it('stores an entry of 490 KB, and updates one, for an account that is signed in', async () => {
    const user = await createTestUser();
    const encryptedData = 'd'.repeat(490_000);
    const created = await send(ITEMS, JSON.stringify(sampleVaultItem({ encryptedData })), { user });
    expect(created.status, JSON.stringify(created.body).slice(0, 300)).toBe(201);

    const item = await seedItem(user.id, { itemType: 'login' });
    const updated = await send(
      `${ITEMS}/${String(item._id)}`,
      JSON.stringify({ encryptedData, dataIv: 'new-iv', dataTag: 'new-tag' }),
      { user, method: 'put' },
    );
    expect(updated.status, JSON.stringify(updated.body).slice(0, 300)).toBe(200);
    const stored = await VaultItem.find({ userId: user.id }).select('encryptedData').lean();
    expect(stored.map((row) => row.encryptedData.length)).toEqual([490_000, 490_000]);
  });

  it('refuses a body over 2 MB with 413 and stores nothing', async () => {
    const user = await createTestUser();
    const { bytes } = BODY_LIMITS.account;
    const inside = await send(IMPORT, sizedObject({ containers: 1, commas: 1, bytes }), { user });
    expect((inside.body as { message: string }).message).toContain('operations: Invalid input');
    const over = await send(IMPORT, sizedObject({ containers: 1, commas: 1, bytes: bytes + 1 }), {
      user,
    });
    expectRefused(over, 413);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(0);
  });

  it.each([IMPORT, ITEMS, PURGE])('judges the structure on %s by its own limits', async (path) => {
    const user = await createTestUser();
    const { containers, commas, bytes } = BODY_LIMITS.account;
    const inside = await send(path, sizedObject({ containers, commas, bytes }), { user });
    expect(inside.status).toBe(400);
    expect((inside.body as { message: string }).message).toContain('Invalid input');
    for (const over of [
      { containers: containers + 1, commas },
      { containers, commas: commas + 1 },
    ]) {
      expectRefused(
        await send(path, sizedObject({ ...over, bytes }), { user }),
        400,
        REFUSALS.tooDense,
      );
    }
  });
});

describe('the backup file inside a restore is judged before it is parsed', () => {
  const { containers, commas } = BODY_LIMITS.large;
  const bytes = 12 * 1024 * 1024;
  const tooManyRows = `"items":[${Array.from({ length: 10_001 }, () => '{}').join(',')}]`;
  const restore = (user: TestUser, data: string): Promise<request.Response> =>
    send(RESTORE, JSON.stringify({ conflictStrategy: 'skip', data }), { user });

  let user: TestUser;
  beforeEach(async () => {
    user = await createTestUser();
  });

  it('reads the most a file may hold, and refuses one object or one comma more', async () => {
    const at = await restore(user, sizedObject({ containers, commas, bytes, lead: tooManyRows }));
    expect(at.status).toBe(400);
    // The route's own refusal: the file was parsed and its rows were counted.
    expect((at.body as { message: string }).message).toContain('Received 10001 entries');

    for (const over of [
      { containers: containers + 1, commas },
      { containers, commas: commas + 1 },
    ]) {
      expectRefused(
        await restore(user, sizedObject({ ...over, bytes, lead: tooManyRows })),
        400,
        'Invalid backup data: it holds too many values',
      );
    }
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(0);
    expect(await AuditLog.countDocuments({ userId: user.id, action: 'backup_restored' })).toBe(0);
  });

  it('refuses a file with a field named by a number, wherever it is', async () => {
    for (const file of [`{"items":${numberedObjects(2)}}`, '{"items":[],"extra":{"5":1}}']) {
      expectRefused(await restore(user, file), 400, REFUSALS.restoreNumberedField);
    }
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(0);
  });

  it('refuses a file nested past 32 levels by name', async () => {
    expectRefused(
      await restore(user, `{"items":[],"extra":${nested(32)}}`),
      400,
      'Invalid backup data: it is nested too deeply',
    );
    const at = await restore(user, `{"items":[],"extra":${nested(31)}}`);
    expect(at.status, JSON.stringify(at.body)).toBe(200);
  });
});
