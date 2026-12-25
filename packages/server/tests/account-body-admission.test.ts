/**
 * Admission to the four routes whose bodies may reach 2 MB.
 *
 * `POST /tools/import`, `POST /vault/items`, `PUT /vault/items/:id` and
 * `POST /vault/items/purge-unreadable` used to be read by the app-level parser, before
 * sign-in and before any limiter, so sixty strangers could hold sixty such bodies at
 * once. They now parse their own, behind sign-in and a counted slot, in the order
 * `large-body-admission.test.ts` pins for the 30 MB routes; that file's docblock says
 * why a refusal is observed over a raw socket, and why the routers are mounted bare.
 *
 * What is particular to these four, and pinned here: most requests to them are SMALL.
 * A body the default parser would have taken needs no slot, so ordinary saves are
 * served while the large ones wait.
 *
 * MONGO IS REAL, the limiters are the production ones (`isProduction` is forced true
 * for this file's module graph).
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import express from 'express';
import passport from 'passport';
import request from 'supertest';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import { createErrorMiddleware } from '@hiprax/errors';
import {
  MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS,
  MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS_PER_USER,
} from '@hvault/shared';

vi.mock('../src/config/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/config/index.js')>();
  return { ...actual, isProduction: true };
});

import toolsRoutes from '../src/routes/tools.js';
import vaultRoutes from '../src/routes/vault.js';
import { DEFAULT_BODY_LIMIT_BYTES } from '../src/constants/index.js';
import { RATE_LIMIT_COLLECTION } from '../src/middleware/rateLimitStore.js';
import {
  ACCOUNT_BODY_BUSY_MESSAGE,
  accountBodySemaphore,
  accountBodyUserQuota,
  holdingAccountBodySlot,
} from '../src/middleware/accountBodyAdmission.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { createModuleLogger } from '../src/utils/logger.js';
import { authHeader, createTestUser, sampleVaultItem, type TestUser } from './helpers.js';
import { heldRequest, type HeldRequest } from './support/heldRequest.js';

const SHARE = MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS_PER_USER;
const BUDGET = MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS;

/** Inside the 2 MB parser limit, so a parser that ran first would WAIT for the rest. */
const DECLARED_BODY_BYTES = 1024 * 1024;

const ITEMS = '/api/v1/vault/items';
const PURGE = '/api/v1/vault/items/purge-unreadable';
const ROUTES = [
  { method: 'POST', path: '/api/v1/tools/import' },
  { method: 'POST', path: ITEMS },
  { method: 'PUT', path: `${ITEMS}/65f000000000000000000001` },
  { method: 'POST', path: PURGE },
] as const;

function accountBodyApp(): express.Express {
  const local = express();
  local.use(passport.initialize());
  local.use('/api/v1/tools', toolsRoutes);
  local.use('/api/v1/vault', vaultRoutes);
  local.use(createErrorMiddleware({ exposeServerErrors: false }));
  return local;
}

let server: http.Server;
let port: number;
const held: HeldRequest[] = [];

beforeEach(async () => {
  server = http.createServer(accountBodyApp());
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});

afterEach(async () => {
  for (const pending of held.splice(0)) pending.abandon();
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  vi.restoreAllMocks();
  // THE LEAK CHECK, after every case: every slot and every share is back.
  await vi.waitFor(() => {
    expect(accountBodySemaphore.available, 'an account-body slot leaked').toBe(BUDGET);
    expect(accountBodySemaphore.waiting, 'an account-body request is still queued').toBe(0);
    expect(accountBodyUserQuota.keys, 'an account still holds a share').toBe(0);
  }, PATIENT);
});

/** A hang guard, not a measurement: a busy host may take seconds over one step. */
const PATIENT = { timeout: 30_000 };

/** Starts a request that declares `declared` bytes (`null`: none) and sends one. */
function stall(
  user: TestUser | null,
  route: { method: string; path: string } = ROUTES[0],
  declared: number | null = DECLARED_BODY_BYTES,
): HeldRequest {
  const headers = user === null ? {} : { Authorization: authHeader(user.accessToken) };
  const pending = heldRequest(port, route.path, headers, declared, '{', route.method);
  held.push(pending);
  return pending;
}

/** Fills `user`'s share with stalled bodies and waits until each holds its slot. */
async function fillShare(user: TestUser): Promise<void> {
  for (let index = 0; index < SHARE; index += 1) stall(user, ROUTES[index % ROUTES.length]);
  await vi.waitFor(() => expect(accountBodyUserQuota.heldBy(user.id)).toBe(SHARE), PATIENT);
}

const saveSmallEntry = (user: TestUser) =>
  request(server)
    .post(ITEMS)
    .set('Authorization', authHeader(user.accessToken))
    .send(sampleVaultItem());

describe.each(ROUTES)('$method $path', (route) => {
  it('answers a signed-out request 401 with its body unread and nothing counted', async () => {
    expect(await stall(null, route).answered).toBe('HTTP/1.1 401 Unauthorized');
    expect(accountBodySemaphore.available).toBe(BUDGET);
    expect(await mongoose.connection.collection(RATE_LIMIT_COLLECTION).countDocuments({})).toBe(0);
  });

  it('refuses one body over the account share with 409, unread, and takes nothing for it', async () => {
    const warn = vi.spyOn(createModuleLogger('account-body-admission'), 'warn');
    const user = await createTestUser();
    await fillShare(user);

    const refused = stall(user, route);

    expect(
      await refused.answered,
      'never answered: it was admitted and waits for a body nobody is sending',
    ).toBe('HTTP/1.1 409 Conflict');
    expect(refused.received()).toContain(ACCOUNT_BODY_BUSY_MESSAGE);
    expect(warn).toHaveBeenCalledWith(
      'Large save refused: the account already has its share in flight',
      { limit: SHARE },
    );
    // No `data`: a 409 with `data.vaultKeyVersion` means "stale key" to the client.
    expect(refused.received()).not.toContain('"data"');
    expect(accountBodySemaphore.available).toBe(BUDGET - SHARE);
    expect(accountBodySemaphore.waiting).toBe(0);
    expect(accountBodyUserQuota.heldBy(user.id)).toBe(SHARE);
  });
});

describe('a body the default parser would have taken', () => {
  it('is served while the account has its whole share of large ones in flight', async () => {
    const user = await createTestUser();
    await fillShare(user);

    const res = await saveSmallEntry(user);

    expect(res.status).toBe(201);
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(1);
    expect(accountBodyUserQuota.heldBy(user.id)).toBe(SHARE);
  });

  it('is served while every slot of the process is taken', async () => {
    const holders = await Promise.all(
      Array.from({ length: BUDGET / SHARE }, () => createTestUser()),
    );
    for (const holder of holders) await fillShare(holder);
    expect(accountBodySemaphore.available).toBe(0);

    const res = await saveSmallEntry(await createTestUser());

    expect(res.status).toBe(201);
    expect(accountBodySemaphore.waiting).toBe(0);
  });

  it('is one that declares 64 KB or less: one byte more, or no length, needs a slot', async () => {
    const user = await createTestUser();
    await fillShare(user);
    /** A valid entry, padded with white space to exactly `bytes`. */
    const save = (bytes: number) => {
      const entry = JSON.stringify(sampleVaultItem());
      return request(server)
        .post(ITEMS)
        .set('Authorization', authHeader(user.accessToken))
        .set('Content-Type', 'application/json')
        .send(entry + ' '.repeat(bytes - Buffer.byteLength(entry)));
    };

    expect((await save(DEFAULT_BODY_LIMIT_BYTES)).status).toBe(201);
    expect((await save(DEFAULT_BODY_LIMIT_BYTES + 1)).status).toBe(409);
    expect(await stall(user, ROUTES[1], null).answered).toBe('HTTP/1.1 409 Conflict');
    // Only the first was stored.
    expect(await VaultItem.countDocuments({ userId: user.id })).toBe(1);
  });
});

describe('the process-wide budget', () => {
  /** `body` as JSON, padded past 64 KB with white space, so that it needs a slot. */
  const padded = (body: object): string =>
    JSON.stringify(body) + ' '.repeat(DEFAULT_BODY_LIMIT_BYTES);

  it('queues a large body past it unread, drops one whose client left, and serves the other when a slot frees', async () => {
    const holders = await Promise.all(
      Array.from({ length: BUDGET / SHARE }, () => createTestUser()),
    );
    for (const holder of holders) await fillShare(holder);
    const [first] = held;
    const [waiter, quitter] = await Promise.all([createTestUser(), createTestUser()]);

    // A COMPLETE body its schema refuses: parsed, it would be answered 400 at once.
    const complete = padded({});
    const queue = (user: TestUser): HeldRequest => {
      const pending = heldRequest(
        port,
        ITEMS,
        { Authorization: authHeader(user.accessToken) },
        complete.length,
        complete,
      );
      held.push(pending);
      return pending;
    };
    const queued = queue(waiter);
    await vi.waitFor(() => expect(accountBodySemaphore.waiting).toBe(1), PATIENT);
    const gaveUp = queue(quitter);
    await vi.waitFor(() => expect(accountBodySemaphore.waiting).toBe(2), PATIENT);
    expect(queued.received(), 'the queued request was answered, so its body was parsed').toBe('');
    gaveUp.abandon();
    await vi.waitFor(() => expect(accountBodyUserQuota.heldBy(quitter.id)).toBe(0), PATIENT);

    first!.abandon();

    expect(await queued.answered).toBe('HTTP/1.1 400 Bad Request');
    await vi.waitFor(() => {
      expect(accountBodySemaphore.waiting).toBe(0);
      expect(accountBodySemaphore.available).toBe(1);
    }, PATIENT);
  });

  it('gives the slot back after an answer, so an account can save large entries one after another', async () => {
    const user = await createTestUser();
    for (let round = 0; round <= SHARE; round += 1) {
      const res = await request(server)
        .post(ITEMS)
        .set('Authorization', authHeader(user.accessToken))
        .send(sampleVaultItem({ encryptedData: 'A'.repeat(490_000) }));
      expect(res.status, `large entry ${String(round + 1)}`).toBe(201);
    }
  });

  it('keeps the slot of an aborted request until its handler has settled', async () => {
    const user = await createTestUser();
    // Park the purge at its password check: the body is parsed, nothing is written.
    let announceParked!: () => void;
    const parked = new Promise<void>((resolve) => (announceParked = resolve));
    let releasePark!: () => void;
    const park = new Promise<void>((resolve) => (releasePark = resolve));
    let settled = false;
    vi.spyOn(bcrypt, 'compare').mockImplementation((() => {
      announceParked();
      return park.then(() => false).finally(() => (settled = true));
    }) as never);
    const body = padded({
      authHash: user.rawPassword,
      encryptedVaultKey: 'wrapped',
      vaultKeyIv: 'iv',
      vaultKeyTag: 'tag',
      items: [{ id: '65f000000000000000000001', nameIv: 'iv', dataIv: 'iv' }],
      folders: [],
    });
    const purge = heldRequest(
      port,
      PURGE,
      { Authorization: authHeader(user.accessToken) },
      body.length,
      body,
    );
    held.push(purge);
    await parked;

    purge.abandon();
    await vi.waitFor(async () => {
      const open = await new Promise<number>((resolve, reject) => {
        server.getConnections((error, count) => (error ? reject(error) : resolve(count)));
      });
      expect(open).toBe(0);
    }, PATIENT);
    expect(settled).toBe(false);
    expect(
      accountBodySemaphore.available,
      'the slot came back while the handler still held the parsed body',
    ).toBe(BUDGET - 1);
    expect(accountBodyUserQuota.heldBy(user.id)).toBe(1);

    releasePark();
    await vi.waitFor(() => {
      expect(accountBodySemaphore.available).toBe(BUDGET);
      expect(accountBodyUserQuota.keys).toBe(0);
    }, PATIENT);
    expect(settled).toBe(true);
  });

  it('refuses a large body whose handler no slot holder admitted, and runs a small one', async () => {
    // The wrapper mounted without the holder in front of it: a misassembled chain.
    const handler = vi.fn((_req: express.Request, res: express.Response) => {
      res.json({ ran: true });
    });
    const bare = express();
    bare.post('/bare', holdingAccountBodySlot(handler));
    bare.use(createErrorMiddleware({ exposeServerErrors: true }));

    const large = await request(bare)
      .post('/bare')
      .send({ pad: 'x'.repeat(70_000) });
    expect(large.status).toBe(500);
    expect(large.body.message).toBe('Account-body handler reached without an admission slot');
    expect(handler).not.toHaveBeenCalled();

    expect((await request(bare).post('/bare').send({})).body).toEqual({ ran: true });
  });
});
