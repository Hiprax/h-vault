/**
 * Classifying a failed session operation: is the session GONE, or was that a
 * hiccup?
 *
 * This is one of the load-bearing distinctions in the client, and getting it
 * wrong is destructive rather than merely annoying. Every caller that refreshes
 * the access token reads a rejection as "log the user out". Because
 * `authStore.lock()` deliberately keeps `accessToken` set, that logout is not a
 * local teardown — it reaches `POST /auth/logout`, which DELETES the refresh-token
 * row server-side. So treating a 429, a 502 or a dropped Wi-Fi connection as an
 * expired session does not just bounce the user to the login screen: it destroys
 * a perfectly valid session that had days or weeks left on it, irreversibly, and
 * strands them on a login form.
 *
 * That is exactly what shipped. `UnlockScreen`, `ProtectedRoute` and the Axios
 * 401 interceptor each wrapped their refresh in a bare `catch` and logged out on
 * anything. Only `sessionResume` got it right, and this module is that predicate
 * promoted to the single definition all four now share.
 *
 * The rule, stated once:
 *
 *   - **401 / 403 — authoritative.** The server looked at the credential and
 *     rejected it: the refresh token is unknown, expired, or replayed (reuse
 *     detection has already revoked the family). The session really is over; log
 *     out.
 *   - **403 `ACCOUNT_LOCKED` — never a dead session.** A lockout is about a
 *     FACTOR of the account, not about the session: the server never refuses a
 *     refresh for one (the refresh cookie is itself proof of a prior sign-in), and
 *     it answers `ACCOUNT_LOCKED` only where a two-factor code is checked. Should a
 *     request that carries a session ever receive it, logging out would
 *     `POST /auth/logout` and DELETE a session the server never ended. See
 *     {@link isAccountLocked}.
 *   - **Everything else — transient.** 429 (a rate limit we will be under again
 *     shortly), any 5xx, a network error with no `response` at all (offline, DNS,
 *     a restarting container), a timeout, or a non-Axios throw from our own code.
 *     KEEP the session and surface a retryable error. (A `SessionOwnershipError` is the
 *     one throw of ours to keep quiet about: see {@link isSessionGone}.)
 *
 * Note the asymmetry is deliberate and safe in both directions: mistaking a dead
 * session for a transient one costs the user one extra failed request before the
 * next 401 settles it, while mistaking a transient failure for a dead session
 * costs them the session itself.
 */

import { isAxiosError } from 'axios';
import { ERROR_CODES, MASTER_PASSWORD_PROOF_REFUSED_MESSAGE } from '@hvault/shared';

/**
 * Whether a 403 came from the CSRF middleware rather than from a handler that
 * refused the request on its merits.
 *
 * The server's error envelope is flat — `{ success, message, statusCode,
 * statusText }` with no code field — so the message is the only signal, and
 * `middleware/csrf.ts` emits exactly one: `'invalid csrf token'`. Matched
 * case-insensitively on the substring `csrf` so a rewording of that sentence
 * does not silently change behaviour. Every other 403 the API can produce carries
 * an `ERROR_CODES` constant as its message and contains no such token.
 *
 * Two callers depend on this, for opposite reasons: the Axios interceptor replays
 * only a CSRF 403, and {@link isSessionGone} refuses to call one a dead session.
 */
export function isCsrfRejection(error: unknown): boolean {
  if (!isAxiosError(error)) return false;
  if (error.response?.status !== 403) return false;
  const message: unknown = (error.response.data as Record<string, unknown> | undefined)?.message;
  return typeof message === 'string' && message.toLowerCase().includes('csrf');
}

/**
 * Whether `error` is the server refusing a two-factor code because the account's
 * SECOND FACTOR is temporarily locked (ten wrong codes).
 *
 * The server answers it at the 2FA sign-in step and at the three signed-in code
 * checks (turning 2FA off, regenerating backup codes, deleting the account) —
 * each of which has already verified the master password, so the distinct answer
 * confirms nothing. A PASSWORD lockout never produces it: the sign-in step
 * answers every unproven attempt during one exactly like a wrong password, and a
 * refresh is never refused for either factor.
 *
 * Matched by EXACT equality against the `ERROR_CODES` constant, unlike
 * {@link isCsrfRejection}'s substring test. The two are deliberately different:
 * the CSRF middleware's message is an English sentence that may be reworded,
 * while this one is a machine-readable constant shared with the server — so a
 * substring test here would buy nothing and would misclassify any future message
 * that merely quoted the code.
 */
/**
 * The one sentence this client says about a lockout.
 *
 * It lives here, beside {@link isAccountLocked}, because the two must move
 * together, and its one renderer is `lib/utils.ts`'s `getApiErrorMessage`, which
 * every sign-in and settings form uses. The server's message on that refusal is
 * the machine constant `ACCOUNT_LOCKED`, which is not something to show anybody.
 *
 * It names both exits deliberately. Waiting is not the only one: the lockout also
 * ends the moment the owner follows the link already in their inbox, and a
 * sentence that said only "try again later" would hide the faster remedy.
 */
export const ACCOUNT_LOCKED_MESSAGE =
  'Too many wrong two-factor codes, so two-factor verification is locked for now. Use the unlock link we emailed you, or try again later.';

export function isAccountLocked(error: unknown): boolean {
  if (!isAxiosError(error)) return false;
  if (error.response?.status !== 403) return false;
  const message: unknown = (error.response.data as Record<string, unknown> | undefined)?.message;
  return message === ERROR_CODES.ACCOUNT_LOCKED;
}

/**
 * Whether `error` is the server refusing a WRONG master-password proof: a 401
 * carrying exactly `MASTER_PASSWORD_PROOF_REFUSED_MESSAGE`.
 *
 * Every route that re-checks the master password answers a wrong proof that way,
 * and only after `authenticate` has accepted the session, so the session is
 * known to be fine: refreshing it cannot change the answer, and replaying the
 * request would spend a second unit of the account's small re-authentication
 * budget on the same typo. The status AND the exact sentence are the signal; a
 * 401 with any other wording is still a possibly expired session.
 */
export function isMasterPasswordRefusal(error: unknown): boolean {
  if (!isAxiosError(error)) return false;
  if (error.response?.status !== 401) return false;
  const message: unknown = (error.response.data as Record<string, unknown> | undefined)?.message;
  return message === MASTER_PASSWORD_PROOF_REFUSED_MESSAGE;
}

/**
 * Whether `error` proves the session is authoritatively gone and the user must
 * sign in again.
 *
 * Returns `false` for anything it cannot prove — that default is the point.
 *
 * That includes our own `SessionOwnershipError` (`lib/sessionOwnership.ts`), work
 * cancelled because the session it was prepared under is gone: the session on screen
 * by then is a different, valid one, and signing it out would be the harm.
 *
 * **A CSRF 403 is explicitly excluded**, and that exclusion is load-bearing. A
 * CSRF token is bound to `hashToken(refreshToken)` and every refresh rotates that
 * cookie, so a stale token is an ordinary, expected, entirely recoverable
 * condition — the interceptor's job is to fetch a fresh one and replay. Treating
 * it as authoritative would mean that a CSRF token which failed to refresh (the
 * token endpoint briefly unreachable or rate-limited) logged the user out and
 * revoked a session that was never in question.
 *
 * **A locked factor is excluded for the same reason**, and it is the second
 * thing this predicate got wrong in a destructive direction: `ACCOUNT_LOCKED` is
 * a temporary condition on a FACTOR of the account and never ends a session, so
 * calling it a dead session made the client delete a session the server had
 * declined to end. The server no longer answers a refresh with it at all; the
 * exclusion stays because signed-in requests (the 2FA code checks in Settings)
 * can now receive it, and no caller may ever read it as "log out". Everything
 * else — an unknown, expired or replayed token, a deleted or unverified user, a
 * 401 from any authenticated route — is unaffected.
 *
 * **A wrong master-password proof is excluded too** ({@link isMasterPasswordRefusal}):
 * the server sends it only after accepting the session, so reading it as an
 * ended session would sign a user out over a typo.
 */
export function isSessionGone(error: unknown): boolean {
  if (!isAxiosError(error)) return false;
  if (isCsrfRejection(error)) return false;
  if (isAccountLocked(error)) return false;
  if (isMasterPasswordRefusal(error)) return false;
  const status = error.response?.status;
  return status === 401 || status === 403;
}

/**
 * The refusals that mean a 2FA temp token is spent: resubmitting the same code,
 * or a corrected one, against the same token can never succeed.
 *
 * `POST /auth/login/2fa` answers an expired, malformed, purpose-mismatched or
 * device-mismatched temp token, one whose single-use challenge has already been
 * spent by a completed sign-in (or that predates challenges), was cancelled by a
 * password reset or change, "log out everywhere" or a detected session replay, or
 * was consumed by an exchange whose code another sign-in spent first — and an
 * account that no longer exists, or is mid-erasure — with `TOKEN_INVALID`; an account whose second factor is locked
 * (a thirty-minute condition that outlives the five-minute temp token) with
 * `ACCOUNT_LOCKED`. `TOKEN_EXPIRED` is listed
 * because this predicate lives in the module the refresh consumers share and
 * `/auth/refresh` does emit it; the 2FA route itself does not.
 *
 * Deliberately NOT here: `TWO_FA_INVALID` (a mistyped code, correctable on the
 * same token, which is the case the split exists to protect) and
 * `TWO_FA_NOT_ENABLED` (a 400, and the abandon timer still reaps behind it).
 */
const DEAD_2FA_SESSION_MESSAGES: readonly string[] = [
  ERROR_CODES.TOKEN_EXPIRED,
  ERROR_CODES.TOKEN_INVALID,
  ERROR_CODES.ACCOUNT_LOCKED,
];

/**
 * Whether `error` proves the 2FA temp token behind an in-flight sign-in is dead.
 *
 * The consequence is narrower than {@link isSessionGone}'s and points the other
 * way: there is no session yet to destroy, and what is at stake is the
 * master-password-derived MEK that `login()` left resident so the user could
 * finish the second factor. A dead temp token means nothing will finish, and the
 * five-minute abandon timer is the ONLY reaper, so `authStore.verify2fa` clears
 * the key immediately rather than leaving it in memory for five minutes.
 *
 * It reads `data.message`, the flat envelope `createErrorMiddleware` actually
 * emits — `{ success, message, statusCode, statusText }` — which is the whole
 * reason this lives here rather than at the call site. The call site read
 * `data.error.code`, a NESTED shape the API has never emitted, so the code was
 * always `undefined`, every Axios failure was classified retryable, and the
 * teardown branch was unreachable. Three tests fabricated that shape and so
 * pinned nothing.
 *
 * Corroborated by status, exactly like {@link isAccountLocked}: 401 for the two
 * token verdicts, 403 for the lockout. A body alone is not enough — a proxy or a
 * captive portal can return any JSON it likes with a 200 — and a status alone is
 * not either, because a 401 `TWO_FA_INVALID` is the retryable case.
 */
export function is2faSessionDead(error: unknown): boolean {
  if (!isAxiosError(error)) return false;
  const response = error.response;
  if (response === undefined) return false;
  if (response.status !== 401 && response.status !== 403) return false;
  const message: unknown = (response.data as Record<string, unknown> | undefined)?.message;
  return typeof message === 'string' && DEAD_2FA_SESSION_MESSAGES.includes(message);
}

/**
 * Whether `error` is a rate-limit rejection (HTTP 429).
 *
 * Split out from {@link isSessionGone} because a 429 needs its own treatment
 * rather than merely "not a logout": it is the one transient failure that carries
 * a usable recovery time, and the one the user must be told about explicitly, or
 * they will keep retrying and keep extending the very window they are waiting on.
 */
export function isRateLimited(error: unknown): boolean {
  return isAxiosError(error) && error.response?.status === 429;
}

/** Upper bound on a `Retry-After` we will quote back to the user, in seconds. */
const MAX_RETRY_AFTER_SECONDS = 3600;

/**
 * Seconds to wait, parsed from a 429's `Retry-After` header, or `null` when the
 * response carries no usable value.
 *
 * Handles both forms RFC 9110 permits — a delay in seconds, and an HTTP-date —
 * mirroring `services/health/breachCheck.ts`, which is the one place in the
 * client that already reads this header correctly. Clamped to a sane range so a
 * malformed or hostile header cannot render "try again in 4 million seconds".
 */
export function retryAfterSeconds(error: unknown): number | null {
  if (!isAxiosError(error)) return null;

  // `headers` is typed non-nullable on a present response, so an optional chain
  // there is flagged as unreachable; `response` itself is what may be absent.
  const header: unknown = error.response?.headers['retry-after'];
  if (typeof header !== 'string' || header.length === 0) return null;

  const asSeconds = Number(header);
  if (Number.isFinite(asSeconds)) {
    if (asSeconds <= 0) return null;
    return Math.min(Math.ceil(asSeconds), MAX_RETRY_AFTER_SECONDS);
  }

  const asDate = Date.parse(header);
  if (Number.isNaN(asDate)) return null;
  const deltaSeconds = Math.ceil((asDate - Date.now()) / 1000);
  if (deltaSeconds <= 0) return null;
  return Math.min(deltaSeconds, MAX_RETRY_AFTER_SECONDS);
}

/**
 * A user-facing sentence for a transient failure, or `null` when `error` is not
 * one of the cases this module speaks for (so the caller falls back to
 * `getApiErrorMessage`).
 *
 * Kept here, next to the classification, so the message and the branch that
 * produces it cannot drift: a 429 that is silently rendered as
 * "Request failed with status code 429" reads to the user as "wrong password".
 */
export function describeTransientFailure(error: unknown): string | null {
  if (isRateLimited(error)) {
    const wait = retryAfterSeconds(error);
    return wait === null
      ? 'Too many attempts. Please wait a moment and try again.'
      : `Too many attempts. Please try again in ${formatWait(wait)}.`;
  }

  if (isAxiosError(error) && error.response === undefined) {
    return 'Could not reach the server. Check your connection and try again.';
  }

  if (isAxiosError(error) && (error.response?.status ?? 0) >= 500) {
    return 'The server is temporarily unavailable. Please try again in a moment.';
  }

  return null;
}

/** `90` -> `"1 minute 30 seconds"`-free, compact wait rendering. */
function formatWait(totalSeconds: number): string {
  if (totalSeconds < 60) {
    return `${totalSeconds} second${totalSeconds === 1 ? '' : 's'}`;
  }
  const minutes = Math.ceil(totalSeconds / 60);
  return `${minutes} minute${minutes === 1 ? '' : 's'}`;
}
