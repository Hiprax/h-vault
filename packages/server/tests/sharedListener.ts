import http, { type RequestListener } from 'node:http';
import type request from 'supertest';

/**
 * One listening port per app and test file, instead of one per request.
 *
 * Supertest opens a listener for a request and closes it when the request ends.
 * The kernel then holds that port in TIME_WAIT for sixty seconds, so the suite
 * used one ephemeral port per request. On a fast machine it makes more requests
 * in a minute than a narrow `ip_local_port_range` has ports, and the next
 * `listen(0)` fails with a bare `EADDRINUSE: address already in use 127.0.0.1`
 * in whichever file happens to ask.
 *
 * `setup.ts` installs this in front of `supertest` for every test file. Only an
 * app FUNCTION is affected: a server the test started itself passes through.
 */
type Supertest = typeof request;

const servers = new Map<RequestListener, { server: http.Server; stop: () => Promise<void> }>();

function serverFor(app: RequestListener): http.Server {
  const known = servers.get(app);
  if (known) return known.server;

  const server = http.createServer(app);

  // Supertest starts a server it is handed and closes it after the request.
  // Answering that close without closing keeps the port; from then on supertest
  // sees a listening server and leaves it alone. The real close is `stop`.
  const close = server.close.bind(server);
  server.close = (callback) => {
    queueMicrotask(() => callback?.());
    return server;
  };
  servers.set(app, {
    server,
    stop: () =>
      new Promise((resolve) => {
        close(() => {
          resolve();
        });
        server.closeAllConnections();
      }),
  });
  return server;
}

export function withSharedListeners(actual: { default: Supertest }): { default: Supertest } {
  const real = actual.default;
  const target = (app: unknown): never =>
    (typeof app === 'function' ? serverFor(app as RequestListener) : app) as never;

  const shared = Object.assign(
    (app: unknown, options?: Parameters<Supertest>[1]) =>
      real(options?.http2 ? (app as never) : target(app), options),
    real,
    {
      agent: (app: unknown, options?: Parameters<Supertest['agent']>[1]) =>
        real.agent(options?.http2 ? (app as never) : target(app), options),
    },
  );
  return { ...actual, default: shared as unknown as Supertest };
}

/** Closes every listener this file opened. `setup.ts` calls it from the last `afterAll`. */
export async function stopSharedListeners(): Promise<void> {
  const open = [...servers.values()];
  servers.clear();
  await Promise.all(open.map(({ stop }) => stop()));
}
