/**
 * Access tokens shaped like the server's (`server/src/utils/token.ts`): three parts, a
 * `sub` naming the account and an `exp` in the future. Built at run time, so no
 * token-shaped literal sits in the repository.
 */

/** 2100-01-01: always in the future, whatever clock a suite runs on. */
const FAR_FUTURE_SECONDS = 4_102_444_800;

/** Base64url without padding, as a JWT carries it. */
function segment(value: object): string {
  return btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** A token with exactly these claims, for the malformed ones a test needs. */
export function accessTokenWith(claims: Record<string, unknown>): string {
  return `${segment({ alg: 'HS256', typ: 'JWT' })}.${segment(claims)}.sig`;
}

/** A usable token for `userId`; `serial` tells two tokens of one account apart. */
export function accessTokenFor(userId: string, serial = 1): string {
  return accessTokenWith({ sub: userId, exp: FAR_FUTURE_SECONDS, serial });
}
