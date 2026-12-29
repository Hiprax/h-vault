/**
 * SEC-04: how many list pages are read at once, and for how long one may be sent.
 *
 * The list routes had a budget of requests per window and none on concurrency, and
 * nothing ended the send to a client that stopped reading. Each stalled reader kept
 * its rows resident, so one signed-in account could hold a process's memory with a
 * few hundred idle connections.
 *
 * Every list read now holds one slot of its own budget: 8 per account and 40 per
 * process, over the vault and the document lists together, and never the budget of
 * the heavy responses (two per process), or two slow readers of an ordinary list
 * would stop everyone. A page is sent under a deadline that grows with the bytes the
 * client has taken: a reader that stopped is cut off, a slow and steady one is not.
 */
import { EventEmitter } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { Writable } from 'node:stream';
import { describe, it, expect, beforeAll, beforeEach, afterAll, afterEach, vi } from 'vitest';
import type { NextFunction, Request, Response } from 'express';
import mongoose from 'mongoose';
import request from 'supertest';
import {
  MAX_IN_FLIGHT_LIST_READS,
  MAX_IN_FLIGHT_LIST_READS_PER_USER,
  MIN_SUSTAINED_UPLOAD_BYTES_PER_SECOND,
} from '@hvault/shared';

vi.mock('../src/config/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/config/index.js')>();
  return { ...actual, storageConfigured: true };
});

import app from '../src/app.js';
import { Document } from '../src/models/Document.js';
import { VaultItem } from '../src/models/VaultItem.js';
import vaultRouter from '../src/routes/vault.js';
import documentsRouter from '../src/routes/documents.js';
import {
  heavyResponseSemaphore,
  heavyResponseUserQuota,
} from '../src/utils/heavyResponseBudget.js';
import { sendJsonStream } from '../src/utils/jsonStream.js';
import {
  LIST_SEND_DEADLINE_POLICY,
  listReadSemaphore,
  listReadUserQuota,
  listSendDeadlineMs,
} from '../src/utils/listReadBudget.js';
import { authHeader, createTestUser, sampleVaultItem, type TestUser } from './helpers.js';

const LIST_PATHS = [
  '/api/v1/vault/items',
  '/api/v1/vault/items/trash',
  '/api/v1/documents',
  '/api/v1/documents/trash',
];

const savedPolicy = { ...LIST_SEND_DEADLINE_POLICY };

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  Object.assign(LIST_SEND_DEADLINE_POLICY, savedPolicy);
});

/** Every slot of the process budget is free again. */
function expectBudgetFree(...accounts: string[]): void {
  expect(listReadSemaphore.available).toBe(listReadSemaphore.permits);
  for (const account of accounts) expect(listReadUserQuota.heldBy(account)).toBe(0);
}

const list = (path: string, user: TestUser) =>
  request(app).get(path).set('Authorization', authHeader(user.accessToken));

/**
 * Holds the first `count` list reads at their count query, which then runs for real
 * once `open` is called. Every later read goes straight through.
 */
function holdFirstReads(count: number): { reached: () => number; open: () => void } {
  let open: () => void = () => undefined;
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  let reached = 0;
  for (const model of [VaultItem, Document] as unknown as mongoose.Model<never>[]) {
    const real = model.countDocuments.bind(model) as (
      ...args: unknown[]
    ) => mongoose.Query<number, unknown>;
    vi.spyOn(model, 'countDocuments').mockImplementation(((...args: unknown[]) => {
      const query = real(...args);
      if (reached < count) {
        reached += 1;
        const exec = query.exec.bind(query);
        query.exec = () => opened.then(() => exec());
      }
      return query;
    }) as never);
  }
  return { reached: () => reached, open: () => open() };
}

describe('one account’s share of the list reads', () => {
  it('refuses the read past it, on every list, while another account is served', async () => {
    const user = await createTestUser();
    const other = await createTestUser();
    const gate = holdFirstReads(MAX_IN_FLIGHT_LIST_READS_PER_USER);
    const held = Array.from({ length: MAX_IN_FLIGHT_LIST_READS_PER_USER }, (_, index) =>
      // `.then` sends it; supertest is lazy.
      list(LIST_PATHS[index % LIST_PATHS.length]!, user).then((res) => res.status),
    );
    try {
      await vi.waitFor(() => expect(gate.reached()).toBe(MAX_IN_FLIGHT_LIST_READS_PER_USER), {
        timeout: 10_000,
      });

      for (const path of LIST_PATHS) {
        const refused = await list(path, user);
        expect(refused.status, path).toBe(503);
        expect(refused.headers['retry-after'], path).toBe('1');
        expect(refused.body.success, path).toBe(false);
        expect(refused.body, path).not.toHaveProperty('data');
        expect((await list(path, other)).status, path).toBe(200);
      }
      expect(listReadUserQuota.heldBy(user.id)).toBe(MAX_IN_FLIGHT_LIST_READS_PER_USER);
      // Not the heavy responses' budget: a list reader never costs anybody a backup.
      expect(heavyResponseUserQuota.heldBy(user.id)).toBe(0);
      expect(heavyResponseSemaphore.available).toBe(heavyResponseSemaphore.permits);
    } finally {
      gate.open();
    }
    expect(await Promise.all(held)).toEqual(held.map(() => 200));
    // Handed back: the same account reads again.
    await vi.waitFor(() => expectBudgetFree(user.id, other.id), { timeout: 10_000 });
    expect((await list(LIST_PATHS[0]!, user)).status).toBe(200);
  }, 30_000);

  it('hands the slot back when a read fails', async () => {
    const user = await createTestUser();
    for (const model of [VaultItem, Document] as unknown as mongoose.Model<never>[]) {
      vi.spyOn(model, 'countDocuments').mockImplementation(() => {
        throw new Error('the database is gone');
      });
    }
    for (const path of LIST_PATHS) expect((await list(path, user)).status, path).toBe(500);
    await vi.waitFor(() => expectBudgetFree(user.id), { timeout: 10_000 });
  });
});

type Middleware = (req: Request, res: Response, next: NextFunction) => unknown;

interface RouterLayer {
  route?: { path: string; stack: { method: string; handle: Middleware }[] };
}

/** What a router really mounts on `GET path`, by function name. */
function mounted(router: unknown, path: string, name: string): Middleware | undefined {
  return (router as { stack: RouterLayer[] }).stack
    .filter((layer) => layer.route?.path === path)
    .flatMap((layer) => layer.route!.stack)
    .find((layer) => layer.method === 'get' && layer.handle.name === name)?.handle;
}

const ROUTES: [string, unknown, string][] = [
  ['GET /vault/items', vaultRouter, '/items'],
  ['GET /vault/items/trash', vaultRouter, '/items/trash'],
  ['GET /documents', documentsRouter, '/'],
  ['GET /documents/trash', documentsRouter, '/trash'],
];

/** A response that is only ever closed, and a request of `account`. */
function exchange(account: string) {
  const res = Object.assign(new EventEmitter(), { destroyed: false, setHeader: vi.fn() });
  const next = vi.fn();
  return {
    res,
    next,
    run: (middleware: Middleware) =>
      middleware({ user: { _id: account } } as unknown as Request, res as never, next),
  };
}

describe('a list read that finds every slot of the process taken', () => {
  let releases: (() => void)[];

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    releases = [];
    for (let slot = 0; slot < MAX_IN_FLIGHT_LIST_READS; slot += 1) {
      listReadSemaphore.acquire((release) => releases.push(release));
    }
    expect(listReadSemaphore.available).toBe(0);
  });

  afterEach(() => {
    for (const release of releases) release();
    expectBudgetFree('waiter');
  });

  it.each(ROUTES)('%s: is refused after ten seconds, and never runs', (_name, router, path) => {
    const holder = mounted(router, path, 'holdListReadSlot');
    expect(holder).toBeDefined();
    const { res, next, run } = exchange('waiter');

    run(holder!);
    vi.advanceTimersByTime(9_999);
    expect(next).not.toHaveBeenCalled();
    expect(listReadUserQuota.heldBy('waiter')).toBe(1);

    vi.advanceTimersByTime(1);
    expect(next).toHaveBeenCalledTimes(1);
    expect(next).toHaveBeenCalledWith(expect.objectContaining({ statusCode: 503 }));
    expect(res.setHeader).toHaveBeenCalledWith('Retry-After', '1');

    // The slot arrives after the answer: straight back, and the chain does not go on.
    releases.pop()!();
    expect(next).toHaveBeenCalledTimes(1);
    expect(listReadSemaphore.available).toBe(1);
    res.emit('close');
    expect(listReadUserQuota.heldBy('waiter')).toBe(0);
    expect(listReadSemaphore.available).toBe(1);
  });

  it('is served when a slot comes back in time, and no timer is left', () => {
    const holder = mounted(vaultRouter, '/items', 'holdListReadSlot');
    expect(holder).toBeDefined();
    const { res, next, run } = exchange('waiter');
    run(holder!);
    vi.advanceTimersByTime(9_999);

    releases.pop()!();
    expect(next.mock.calls).toEqual([[]]);
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(60_000);
    expect(next).toHaveBeenCalledTimes(1);
    expect(res.setHeader).not.toHaveBeenCalled();
    expect(listReadSemaphore.available).toBe(0);
    res.emit('close');
    expect(listReadSemaphore.available).toBe(1);
  });

  it('is not answered once its client has left, and no timer is left', () => {
    const holder = mounted(documentsRouter, '/', 'holdListReadSlot');
    expect(holder).toBeDefined();
    const { res, next, run } = exchange('waiter');
    run(holder!);
    expect(vi.getTimerCount()).toBe(1);

    res.emit('close');
    expect(vi.getTimerCount()).toBe(0);
    expect(listReadUserQuota.heldBy('waiter')).toBe(0);
    vi.advanceTimersByTime(60_000);
    releases.pop()!();
    expect(next).not.toHaveBeenCalled();
    expect(listReadSemaphore.available).toBe(1);
  });
});

describe('a free slot', () => {
  it('is granted at once and arms no timer', () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const holder = mounted(vaultRouter, '/items/trash', 'holdListReadSlot');
    expect(holder).toBeDefined();
    const { res, next, run } = exchange('waiter');
    run(holder!);
    expect(next.mock.calls).toEqual([[]]);
    expect(vi.getTimerCount()).toBe(0);
    res.emit('close');
    expectBudgetFree('waiter');
  });

  it.each(ROUTES)('%s: the handler refuses to run without one', async (_name, router, path) => {
    const handler = mounted(router, path, 'listReadHandler');
    expect(handler).toBeDefined();
    const { next, run } = exchange('waiter');
    await run(handler!);
    expect(next.mock.calls).toEqual([[expect.objectContaining({ statusCode: 500 })]]);
  });
});

const CHUNK = 10_000;

/** A connection whose reader takes one chunk each time `take` is called. */
function pacedReader() {
  let pending: (() => void) | undefined;
  let received = 0;
  const sink = new Writable({
    highWaterMark: 1,
    write(chunk: Buffer, _encoding, done) {
      received += chunk.length;
      pending = done;
    },
  });
  return {
    sink,
    received: () => received,
    take: () => {
      const done = pending;
      pending = undefined;
      done?.();
    },
  };
}

/** Lets the stream machinery (which runs on ticks, not timers) come to rest. */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 5; turn += 1) await new Promise((resolve) => setImmediate(resolve));
}

/** `count` chunks, then how many the producer was asked for. */
function producer(count: number) {
  async function* chunks(): AsyncGenerator<string> {
    for (let index = 0; index < count; index += 1) yield 'x'.repeat(CHUNK);
  }
  return chunks();
}

describe('the deadline a page is sent under', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  });

  // One millisecond more for each byte taken, on top of a minute.
  const limit = (bytes: number): number => 60_000 + bytes;

  it('cuts off a reader that stops, once what it took has been allowed for', async () => {
    const reader = pacedReader();
    const sent = sendJsonStream(reader.sink as never, producer(50), {
      deadlineMs: limit,
      label: 'test',
    });
    await settle();
    // Takes three chunks at once, then nothing more.
    for (let taken = 0; taken < 3; taken += 1) {
      reader.take();
      await settle();
    }
    const handed = reader.received();
    expect(handed).toBe(4 * CHUNK);

    await vi.advanceTimersByTimeAsync(limit(handed) - 1);
    expect(reader.sink.destroyed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(reader.sink.destroyed).toBe(true);
    vi.useRealTimers();
    expect((await sent).completed).toBe(false);
  });

  it('cuts off a reader that never takes a byte after the first chunk', async () => {
    const reader = pacedReader();
    const sent = sendJsonStream(reader.sink as never, producer(50), {
      deadlineMs: limit,
      label: 'test',
    });
    await settle();
    await vi.advanceTimersByTimeAsync(limit(CHUNK) - 1);
    expect(reader.sink.destroyed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(reader.sink.destroyed).toBe(true);
    vi.useRealTimers();
    expect((await sent).completed).toBe(false);
  });

  it('never cuts off a slow reader that keeps the pace, however long the page takes', async () => {
    const reader = pacedReader();
    const sent = sendJsonStream(reader.sink as never, producer(60), {
      deadlineMs: limit,
      label: 'test',
    });
    let elapsed = 0;
    for (let chunk = 0; chunk < 60; chunk += 1) {
      await settle();
      await vi.advanceTimersByTimeAsync(CHUNK - 1_000);
      elapsed += CHUNK - 1_000;
      expect(reader.sink.destroyed, `after ${String(elapsed)} ms`).toBe(false);
      reader.take();
    }
    await settle();
    // Nine times the fixed part of the allowance.
    expect(elapsed).toBeGreaterThan(8 * limit(0));
    expect(await sent).toEqual({ completed: true, bytes: 60 * CHUNK });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('cuts off a reader slower than the pace, long before the page is through', async () => {
    const reader = pacedReader();
    const sent = sendJsonStream(reader.sink as never, producer(1_000), {
      deadlineMs: limit,
      label: 'test',
    });
    let taken = 0;
    while (!reader.sink.destroyed && taken < 1_000) {
      await settle();
      await vi.advanceTimersByTimeAsync(2 * CHUNK);
      reader.take();
      taken += 1;
    }
    expect(reader.sink.destroyed).toBe(true);
    // Two chunks' time spent on each chunk: the fixed minute is gone after about six.
    expect(taken).toBeGreaterThan(4);
    expect(taken).toBeLessThan(10);
    vi.useRealTimers();
    expect((await sent).completed).toBe(false);
  });

  it('is a minute plus the time the bytes need at the slowest rate a client is assumed to have', () => {
    expect(listSendDeadlineMs(0)).toBe(60_000);
    expect(listSendDeadlineMs(MIN_SUSTAINED_UPLOAD_BYTES_PER_SECOND)).toBe(61_000);
    expect(listSendDeadlineMs(MIN_SUSTAINED_UPLOAD_BYTES_PER_SECOND * 100 + 1)).toBe(160_001);
  });
});

describe('a client that stops reading a list', () => {
  let server: http.Server;
  let port: number;

  beforeAll(async () => {
    server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  /** A page of ~12 MB, far more than the loopback socket buffers hold. */
  async function seedLargePage(user: TestUser, path: string): Promise<void> {
    const trashed = path.endsWith('/trash') ? { deletedAt: new Date() } : {};
    const now = new Date();
    const rows = Array.from({ length: 200 }, () => {
      const _id = new mongoose.Types.ObjectId();
      return {
        _id,
        userId: new mongoose.Types.ObjectId(user.id),
        ...sampleVaultItem(),
        encryptedData: 'e'.repeat(60_000),
        encryptedMetadata: 'e'.repeat(60_000),
        objectKey: `u/x/d/${String(_id)}`,
        ...trashed,
        createdAt: now,
        updatedAt: now,
      };
    });
    const model = path.includes('/documents') ? Document : VaultItem;
    await model.collection.insertMany(rows as never);
  }

  it.each(LIST_PATHS)(
    '%s: is cut off, and its slot comes back',
    async (path) => {
      const user = await createTestUser();
      await seedLargePage(user, path);
      LIST_SEND_DEADLINE_POLICY.bytesPerSecond = 1024 * 1024 * 1024;
      LIST_SEND_DEADLINE_POLICY.slackMs = 1_500;

      const socket = net.connect(port, '127.0.0.1');
      socket.on('error', () => undefined);
      socket.pause();
      socket.write(
        `GET ${path}?limit=200 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${user.accessToken}\r\nConnection: close\r\n\r\n`,
      );
      try {
        await vi.waitFor(() => expect(listReadUserQuota.heldBy(user.id)).toBe(1), {
          timeout: 5_000,
          interval: 5,
        });
        // The client has not read a byte: the server gives up on its own.
        await vi.waitFor(() => expectBudgetFree(user.id), { timeout: 15_000, interval: 25 });

        const received: Buffer[] = [];
        const closed = new Promise<void>((resolve) => socket.once('close', () => resolve()));
        socket.on('data', (chunk: Buffer) => received.push(chunk));
        socket.resume();
        await closed;
        const text = Buffer.concat(received).toString('utf8');
        expect(text).toMatch(/^HTTP\/1\.1 200/);
        expect(text).not.toContain('"pagination"');
        expect(text).not.toContain('"success":false');
      } finally {
        socket.destroy();
      }
    },
    40_000,
  );

  /** One raw connection asking for `paths` in turn without waiting for the answers. */
  function askAll(user: TestUser, paths: string[]): net.Socket {
    const socket = net.connect(port, '127.0.0.1');
    socket.on('error', () => undefined);
    socket.pause();
    for (const [index, path] of paths.entries()) {
      const last = index === paths.length - 1;
      socket.write(
        `GET ${path}?limit=200 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${user.accessToken}\r\n${last ? 'Connection: close\r\n' : ''}\r\n`,
      );
    }
    return socket;
  }

  it('is not cut off for a pause its earlier reading has paid for, and gets the whole page', async () => {
    const user = await createTestUser();
    await seedLargePage(user, LIST_PATHS[0]!);
    // A slow pace, so what fits in the socket buffers alone is worth many minutes.
    LIST_SEND_DEADLINE_POLICY.bytesPerSecond = 1024;
    LIST_SEND_DEADLINE_POLICY.slackMs = 4_000;

    const socket = askAll(user, [LIST_PATHS[0]!]);
    try {
      await vi.waitFor(() => expect(listReadUserQuota.heldBy(user.id)).toBe(1), {
        timeout: 5_000,
        interval: 5,
      });
      // Past the first deadline, with most of the page still to send.
      await new Promise((resolve) => setTimeout(resolve, 5_500));

      const received: Buffer[] = [];
      const closed = new Promise<void>((resolve) => socket.once('close', () => resolve()));
      socket.on('data', (chunk: Buffer) => received.push(chunk));
      socket.resume();
      await closed;
      const text = Buffer.concat(received).toString('utf8');
      expect(text).toMatch(/^HTTP\/1\.1 200/);
      expect(text).toContain('"pagination":{"page":1,"limit":200,"total":200,"totalPages":1}');
    } finally {
      socket.destroy();
    }
  }, 40_000);

  it('hands back the slot of a page queued behind another on its connection', async () => {
    const user = await createTestUser();
    await seedLargePage(user, LIST_PATHS[0]!);
    LIST_SEND_DEADLINE_POLICY.bytesPerSecond = 1024 * 1024 * 1024;
    LIST_SEND_DEADLINE_POLICY.slackMs = 1_500;

    // The second answer has no socket of its own until the first is through.
    const socket = askAll(user, [LIST_PATHS[0]!, LIST_PATHS[1]!]);
    try {
      await vi.waitFor(() => expect(listReadUserQuota.heldBy(user.id)).toBe(2), {
        timeout: 5_000,
        interval: 5,
      });
      await vi.waitFor(() => expectBudgetFree(user.id), { timeout: 15_000, interval: 25 });
    } finally {
      socket.destroy();
    }
  }, 40_000);
});
