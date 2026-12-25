import net from 'node:net';

/**
 * A request that starts and does not finish, over a raw socket.
 *
 * What it can observe and no HTTP client can: whether an answer arrives while the
 * body is still unsent. A middleware that refuses before the body is read answers
 * at once; a parser that runs first waits for bytes that never come.
 */
export interface HeldRequest {
  /** The status line, or `null` when nothing was answered before the deadline. */
  readonly answered: Promise<string | null>;
  /** Everything the server sent, once it has sent it. */
  readonly received: () => string;
  /** Tears the socket down from the client's side. */
  readonly abandon: () => void;
}

/**
 * How long an answer may take to arrive. Generous: in the right order it arrives in
 * milliseconds, and the bound only matters when the order is wrong, where the
 * request is never answered at all and this is how long the case waits to say so.
 */
const ANSWER_DEADLINE_MS = 5_000;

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

  const answered = new Promise<string | null>((resolve) => {
    const timer = setTimeout(() => resolve(null), ANSWER_DEADLINE_MS);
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
      if (received.includes('\r\n\r\n')) {
        clearTimeout(timer);
        resolve(received.split('\r\n')[0] ?? null);
      }
    });
    // A reset is not an answer; the deadline above decides what it was.
    socket.on('error', () => undefined);
  });

  return { answered, received: () => received, abandon: () => socket.destroy() };
}
