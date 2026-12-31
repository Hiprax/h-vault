import net from 'node:net';

/**
 * A request that starts and does not finish, over a raw socket.
 *
 * What it can observe and no HTTP client can: whether an answer arrives while the
 * body is still unsent. A middleware that refuses before the body is read answers
 * at once; a parser that runs first waits for bytes that never come.
 */
export interface HeldRequest {
  /**
   * The status line, or `null` when the connection closed without one or none came
   * within {@link HANG_GUARD_MS} of the FIRST time this was read. The clock starts
   * there and not with the request, because a case may do several slow steps between
   * the two, and a correct answer that comes after them is still the answer.
   */
  readonly answered: Promise<string | null>;
  /** Everything the server sent, once it has sent it. */
  readonly received: () => string;
  /** Tears the socket down from the client's side. */
  readonly abandon: () => void;
}

/**
 * How long one step of a case may take: an answer to arrive, a slot to be taken or
 * given back. A hang guard, not a measurement: in the right order each takes
 * milliseconds, and the bound only matters when the order is wrong, where the step
 * never happens and this is how long the case waits to say so.
 */
const HANG_GUARD_MS = 20_000;

/** The same guard for `vi.waitFor`, whose own default is one second. */
export const PATIENT = { timeout: HANG_GUARD_MS };

/**
 * For `vi.setConfig` in a file that uses these guards: a case holds several of them
 * and a hook one, so the runner's limits must be longer or its bare "timed out"
 * arrives before the guard that knows what was being waited for.
 */
export const GUARDED_FILE_TIMEOUTS = {
  testTimeout: 10 * HANG_GUARD_MS,
  hookTimeout: 3 * HANG_GUARD_MS,
};

/** `answer`, or `null` once the guard has run out. */
async function withinGuard(answer: Promise<string | null>): Promise<string | null> {
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), HANG_GUARD_MS);
  });
  try {
    return await Promise.race([answer, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Writes a complete request head that declares `declaredBytes` of JSON (or, given
 * `null`, a chunked body of no declared length), sends `firstBytes` of it, and then
 * sends nothing ever again.
 */
export function heldRequest(
  port: number,
  path: string,
  headers: Record<string, string>,
  declaredBytes: number | null,
  firstBytes: string,
  method = 'POST',
): HeldRequest {
  const socket = net.connect(port, '127.0.0.1');
  let received = '';

  const statusLine = new Promise<string | null>((resolve) => {
    socket.on('connect', () => {
      const head = Object.entries({
        Host: `127.0.0.1:${String(port)}`,
        'Content-Type': 'application/json',
        ...(declaredBytes === null
          ? { 'Transfer-Encoding': 'chunked' }
          : { 'Content-Length': String(declaredBytes) }),
        ...headers,
      })
        .map(([name, value]) => `${name}: ${value}\r\n`)
        .join('');
      socket.write(`${method} ${path} HTTP/1.1\r\n${head}\r\n`);
      socket.write(
        declaredBytes === null
          ? `${Buffer.byteLength(firstBytes).toString(16)}\r\n${firstBytes}\r\n`
          : firstBytes,
      );
    });
    socket.on('data', (chunk: Buffer) => {
      received += chunk.toString('latin1');
      if (received.includes('\r\n\r\n')) resolve(received.split('\r\n')[0] ?? null);
    });
    // A reset is not an answer. It closes the socket, and so does `abandon`: whatever
    // had not been answered by then never will be.
    socket.on('error', () => undefined);
    socket.on('close', () => resolve(null));
  });

  let answered: Promise<string | null> | undefined;
  return {
    get answered() {
      answered ??= withinGuard(statusLine);
      return answered;
    },
    received: () => received,
    abandon: () => socket.destroy(),
  };
}
