import { test, expect, type Page, type Response } from '@playwright/test';
import {
  createNoteViaUI,
  expectVaultVisible,
  registerAndSignInViaUI,
  signInViaUI,
  testDb,
  LAZY_ROUTE_TIMEOUT_MS,
} from './helpers';

/**
 * One browser, two tabs: they share the sign-in cookie and `localStorage`, and each has
 * its own `sessionStorage` and its own access token.
 *
 * The unit suites drive all of this over a stub adapter and a stand-in for the browser's
 * locks. Here the cookie jar, the locks and the storage events are Chromium's.
 */

/** The answers `page` received from `path`, as they come in. */
function statusesOf(page: Page, path: string): number[] {
  const statuses: number[] = [];
  page.on('response', (res: Response) => {
    if (new URL(res.url()).pathname === `/api/v1${path}`) statuses.push(res.status());
  });
  return statuses;
}

/**
 * Without the 403s: a CSRF token goes with the cookie, so after a sign-in the one a tab
 * still holds is refused, before the session is looked at, and the request is sent again.
 */
const past403 = (statuses: number[]): number[] => statuses.filter((status) => status !== 403);

/** Refuse the next item `page` saves, once, as the server does when an access token has expired. */
async function expireAccessAtNextSave(page: Page): Promise<() => number> {
  let refused = 0;
  await page.route(
    '**/api/v1/vault/items',
    (route) => {
      refused += 1;
      return route.fulfill({
        status: 401,
        json: {
          success: false,
          message: 'UNAUTHORIZED',
          statusCode: 401,
          statusText: 'Unauthorized',
        },
      });
    },
    { times: 1 },
  );
  return () => refused;
}

/** How many items the server stores for the account, the only count neither tab can colour. */
async function storedItems(email: string): Promise<number> {
  const db = await testDb();
  const account = await db.collection('users').findOne({ email });
  if (!account) throw new Error(`No account is stored for ${email}`);
  return db.collection('vault_items').countDocuments({ userId: account._id });
}

test.describe('Two tabs of one browser', () => {
  test('a tab whose sign-in another account replaced signs itself out and writes nothing into it', async ({
    page: tabOfA,
    context,
  }) => {
    // Three sign-ins and two registrations, each a full key derivation.
    test.setTimeout(480_000);
    const a = await registerAndSignInViaUI(tabOfA);
    await createNoteViaUI(tabOfA, 'the note of A');
    await expect(tabOfA.getByText('the note of A')).toBeVisible();

    const tabOfB = await context.newPage();
    const b = await registerAndSignInViaUI(tabOfB);
    expect(await storedItems(b.email)).toBe(0);

    const refreshes = statusesOf(tabOfA, '/auth/refresh');
    // Requests, not answers: one still on its way counts too.
    const signOuts: string[] = [];
    tabOfA.on('request', (req) => {
      if (req.url().endsWith('/api/v1/auth/logout')) signOuts.push(req.method());
    });
    const refused = await expireAccessAtNextSave(tabOfA);
    await createNoteViaUI(tabOfA, 'meant for A');

    await expect(tabOfA).toHaveURL(/\/login/, { timeout: LAZY_ROUTE_TIMEOUT_MS });
    await expect(tabOfA.getByText(/another account signed in from this browser/i)).toBeVisible();
    expect(refused()).toBe(1);
    // The renewal succeeded, for B. It was asked for once, and its session was left alone.
    expect(past403(refreshes)).toEqual([200]);
    expect(signOuts).toEqual([]);
    expect(await storedItems(b.email)).toBe(0);
    expect(await storedItems(a.email)).toBe(1);

    // B is still signed in, and its shared cookie still renews: checked before A signs in
    // again, which takes the cookie over.
    const refreshesOfB = statusesOf(tabOfB, '/auth/refresh');
    const refusedB = await expireAccessAtNextSave(tabOfB);
    await createNoteViaUI(tabOfB, 'the note of B');
    await expect(tabOfB.getByText('the note of B')).toBeVisible();
    expect(refusedB()).toBe(1);
    expect(past403(refreshesOfB)).toEqual([200]);
    expect(await storedItems(b.email)).toBe(1);
    await expect(tabOfB.getByText('meant for A')).toHaveCount(0);

    await signInViaUI(tabOfA, a.email, a.password);
    await expectVaultVisible(tabOfA);
    await expect(tabOfA.getByText('the note of A')).toBeVisible();
    await expect(tabOfA.getByText('meant for A')).toHaveCount(0);
    expect(past403(refreshes)).toEqual([200]);
  });

  test('a sign-out still reaches the server while another tab keeps the refresh lock', async ({
    page,
    context,
  }) => {
    await registerAndSignInViaUI(page);
    const other = await context.newPage();
    await other.goto('/login');
    // A tab whose own renewal has stalled: it never gives the lock back.
    await other.evaluate(
      () =>
        new Promise<void>((granted) => {
          void navigator.locks.request('hv-token-refresh', () => {
            granted();
            return new Promise(() => {});
          });
        }),
    );
    const signOuts = statusesOf(page, '/auth/logout');

    await page.getByRole('button', { name: 'Logout' }).click();

    await expect(page).toHaveURL(/\/login/, { timeout: LAZY_ROUTE_TIMEOUT_MS });
    expect(past403(signOuts)).toEqual([200]);
  });
});
