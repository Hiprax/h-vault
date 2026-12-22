import http from 'node:http';
import net, { type AddressInfo } from 'node:net';
import express from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { stopSharedListeners } from './sharedListener.js';

/** An app that answers with the port its request came in on. */
function portApp(): express.Express {
  const app = express();
  app.get('/port', (req, res) => {
    res.json({ port: req.socket.localPort });
  });
  return app;
}

async function portOf(target: Parameters<typeof request>[0]): Promise<number> {
  const res = await request(target).get('/port').expect(200);
  return (res.body as { port: number }).port;
}

/** Whether something accepts a connection on `port`; only a refusal counts as "no". */
function connects(port: number): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'ECONNREFUSED') resolve(false);
      else reject(err);
    });
  });
}

describe('one listening port per app in a test file', () => {
  it('serves every request to one app, from request() and from an agent, on one port', async () => {
    const app = portApp();
    const agent = request.agent(app);

    const ports = [await portOf(app), await portOf(app)];
    for (let i = 0; i < 2; i++) {
      const res = await agent.get('/port').expect(200);
      ports.push((res.body as { port: number }).port);
    }
    const parallel = await Promise.all(Array.from({ length: 8 }, () => portOf(app)));

    expect(new Set([...ports, ...parallel]).size).toBe(1);
  });

  it('never routes one app’s request to another app', async () => {
    const first = express().get('/who', (_req, res) => void res.send('first'));
    const second = express().get('/who', (_req, res) => void res.send('second'));

    const answers = [];
    for (const app of [first, second, first, second]) {
      answers.push((await request(app).get('/who').expect(200)).text);
    }

    expect(answers).toEqual(['first', 'second', 'first', 'second']);
  });

  it('really closes the port when the file is done, and opens a new one if asked again', async () => {
    const app = portApp();
    const port = await portOf(app);
    await expect(connects(port)).resolves.toBe(true);

    await stopSharedListeners();

    await expect(connects(port)).resolves.toBe(false);
    await expect(portOf(app)).resolves.toBeGreaterThan(0);
  });

  it('leaves a server the test started itself to that test', async () => {
    const own = http.createServer(portApp());
    await new Promise<void>((resolve) => own.listen(0, '127.0.0.1', resolve));
    const { port } = own.address() as AddressInfo;

    expect(await portOf(own)).toBe(port);
    expect(own.listening).toBe(true);

    await new Promise<void>((resolve, reject) => {
      own.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
    expect(own.listening).toBe(false);
  });
});
