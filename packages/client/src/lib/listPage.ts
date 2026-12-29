import { isAxiosError } from 'axios';

/** How long a refused page waits before it is asked for again: the server's `Retry-After`. */
const LIST_PAGE_RETRY_MS = 1_000;

/**
 * Asks for one page of a list, and once more, a second later, when the server had no
 * room to send it: a 503, which the shipped proxy turns into a 502. The room comes back
 * as soon as another page finishes, so one refusal must not fail a whole walk.
 *
 * `stillWanted` is asked after the wait and before the second request, which would carry
 * whichever sign-in this tab holds BY THEN: after a sign-out and another sign-in it would
 * read another account's rows into work begun for the first. `null` means it was not.
 */
export async function requestListPage<T>(
  request: () => Promise<T>,
  stillWanted: () => boolean,
): Promise<T | null> {
  try {
    return await request();
  } catch (error) {
    const status = isAxiosError(error) ? error.response?.status : undefined;
    if (status !== 502 && status !== 503) throw error;
  }
  await new Promise((resolve) => setTimeout(resolve, LIST_PAGE_RETRY_MS));
  return stillWanted() ? request() : null;
}
