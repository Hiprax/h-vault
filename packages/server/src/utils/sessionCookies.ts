import type { Response } from 'express';
import type { Types } from 'mongoose';
import { isProduction } from '../config/index.js';
import { REFRESH_COOKIE_NAME } from '../constants/index.js';
import { clearCsrfCookie } from '../middleware/csrf.js';
import { RefreshToken } from '../models/RefreshToken.js';

/**
 * Ending a session's cookies, for the requests that end the session itself.
 *
 * A bearer token belongs to one tab and the refresh cookie to the whole browser, so
 * after another tab signed in to a second account the cookie that arrives with a
 * request is that account's session, not the caller's. Sign-out and account deletion
 * both ask here first: clearing by name would sign the other tab out.
 *
 * Not in `utils/cookies.ts`: `middleware/csrf.ts` imports that one and this module
 * imports the middleware, so the two together would be an import cycle.
 */

/**
 * Whether the presented refresh token (by its hash) is a session of somebody other
 * than `userId`.
 *
 * A row in ANY state counts. A spent one means the other tab has just rotated, and
 * its new cookie may already be the one a `Set-Cookie` sent from here would wipe.
 * Read from the primary: a lagging secondary may not have that account's row yet.
 */
export async function isAnothersSession(
  tokenHash: string,
  userId: Types.ObjectId | string,
): Promise<boolean> {
  const row = await RefreshToken.exists({ tokenHash, userId: { $ne: userId } }).read('primary');
  return row !== null;
}

export function clearRefreshCookie(res: Response): void {
  res.clearCookie(REFRESH_COOKIE_NAME, {
    httpOnly: true,
    secure: isProduction,
    sameSite: isProduction ? 'strict' : 'lax',
    path: '/api/v1',
  });
}

/** Clears the refresh cookie and the CSRF cookie, whose token is bound to it. */
export function clearSessionCookies(res: Response): void {
  clearRefreshCookie(res);
  clearCsrfCookie(res);
}
