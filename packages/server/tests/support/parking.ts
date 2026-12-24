import type request from 'supertest';

/** A promise and the function that settles it, for parking one request at a known point. */
export function gate(): { opened: Promise<void>; open: () => void } {
  let open!: () => void;
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { opened, open };
}

/**
 * Resolves once `parked` opens, and fails fast instead of timing out if the
 * request it is waiting on is answered without ever reaching the park.
 */
export async function untilParked(
  parked: Promise<void>,
  response: Promise<request.Response>,
  what: string,
): Promise<void> {
  await Promise.race([
    parked,
    response.then((res) => {
      throw new Error(
        `the ${what} was answered before it was parked: ${String(res.status)} ${JSON.stringify(res.body)}`,
      );
    }),
  ]);
}
