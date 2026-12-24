/**
 * Axios HTTP client configured for the H-Vault API.
 *
 * - Base URL: /api/v1
 * - Automatically attaches the Bearer access token from the auth store.
 * - Automatically fetches and attaches CSRF tokens for state-changing requests.
 * - On 401 responses, transparently attempts a token refresh via the
 *   refresh-token cookie and retries the original request.
 * - Sends credentials (cookies) with every request for refresh-token support.
 */

import axios, {
  type AxiosError,
  type AxiosRequestConfig,
  type InternalAxiosRequestConfig,
} from 'axios';
import { useAuthStore } from '../../stores/authStore.js';
import { decodeJwtPayload } from '../../lib/accessToken.js';
import { sessionEpoch } from '../../lib/sessionEpoch.js';
import { SessionOwnershipError } from '../../lib/sessionOwnership.js';
import { beforeAbort } from '../../lib/beforeAbort.js';
import { withRefreshLock } from './refreshLock.js';
import { isSessionGone, isCsrfRejection, isMasterPasswordRefusal } from '../auth/sessionFailure.js';

// Augment Axios's request config with a per-request flag that lets specific
// requests opt out of the automatic "401 → token refresh → retry" behaviour
// implemented by the response interceptor below.
declare module 'axios' {
  interface AxiosRequestConfig {
    /**
     * When `true`, a 401 response to this request is surfaced to the caller
     * directly instead of triggering a token refresh + replay. Used for
     * credential re-verification requests (e.g. `/auth/verify-unlock`) where a
     * 401 means "wrong password", not "expired access token" — refreshing and
     * replaying would consume a second server-side rate-limit slot and rotate
     * the refresh token on every wrong attempt.
     */
    _skipAuthRefresh?: boolean;
    /**
     * The session the request was made in (`lib/sessionEpoch.ts`). Set by the request
     * interceptor as the request is made and kept through every replay, so a request
     * never leaves under a session other than its own. A caller that prepared the
     * request under a session it captured earlier sets it itself.
     */
    _hvEpoch?: number;
    /**
     * When the caller stops waiting for this request to be SENT. The CSRF token has no
     * timeout of its own, and a request that holds the refresh lock while its fetch
     * stalls would hold up every other tab. Unlike Axios's `signal`, which is not even
     * looked at before that, it leaves a request already sent alone.
     */
    _hvWaitUntil?: AbortSignal | undefined;
  }
}

// `useAuthStore` is imported statically above. The API client, auth store, and
// auth API form an import cycle (client -> authStore -> authApi -> client), but
// every cross-module reference is read at call time — inside the interceptors
// and store actions, never during module evaluation — so the live ESM bindings
// are always initialized before they are used (the Axios `api` instance is
// created before any interceptor runs). Do not reintroduce a dynamic import.

// ---------------------------------------------------------------------------
// CSRF token management
// ---------------------------------------------------------------------------

const CSRF_SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];
const CSRF_INVALIDATION_KEY = '__hv_csrf_invalidated';

let csrfToken: string | null = null;
let csrfFetchPromise: Promise<string> | null = null;

/**
 * Fetches a CSRF token from the server and caches it.
 * The server also sets the __csrf cookie as a side-effect.
 *
 * Uses promise deduplication so that concurrent callers share a single
 * in-flight fetch instead of triggering multiple parallel requests.
 *
 * **Exported for ONE caller, and for a reason worth stating precisely, because
 * the obvious justification is wrong.** The request interceptor below already
 * awaits this for every state-changing method, so a caller that awaits it first
 * does not change which token the request carries, and it does not by itself
 * prevent a replay: a refresh that lands mid-request clears the cache after the
 * header was attached, and the 403 replay is what recovers that — correctly.
 *
 * What it does change is WHERE a failure to obtain a token surfaces. A document
 * upload sends one 8 MiB sealed segment per request under its own recovery
 * policy (`services/documents/uploadRecovery.ts`, which is where this is called).
 * If the CSRF fetch fails inside the interceptor (offline, or the csrf-token
 * endpoint rate-limited), the rejection arrives with no `response`,
 * indistinguishable from the transport failing, and it arrives AFTER the part
 * body has been handed to Axios. Awaiting the token first makes that failure a
 * plain, classifiable step of the transfer, one that never reached the server and
 * so is waited out rather than counted against the part, before a byte of the
 * segment is committed to a request.
 */
export async function ensureCsrfToken(): Promise<string> {
  if (csrfToken) return csrfToken;

  // If a fetch is already in flight, piggy-back on it
  if (csrfFetchPromise) return csrfFetchPromise;

  // `clearCsrfToken` forgets a fetch it cannot cancel. One that has been forgotten still
  // answers whoever waited for it, but no longer touches what came after it.
  const fetching: Promise<string> = axios
    .get<{ data: { csrfToken: string } }>('/api/v1/csrf-token', {
      withCredentials: true,
      withXSRFToken: false, // As for `api` below.
    })
    .then((res) => {
      const token = res.data.data.csrfToken;
      if (csrfFetchPromise === fetching) csrfToken = token;
      return token;
    })
    .finally(() => {
      if (csrfFetchPromise === fetching) csrfFetchPromise = null;
    });
  csrfFetchPromise = fetching;

  return fetching;
}

/** The CSRF token for `config`, waited for no longer than it allows. */
function csrfTokenFor(config: InternalAxiosRequestConfig): Promise<string> {
  const { _hvWaitUntil: until } = config;
  return until ? beforeAbort(until, ensureCsrfToken) : ensureCsrfToken();
}

/**
 * Invalidates the cached CSRF token so the next state-changing request
 * fetches a fresh one.  Also broadcasts the invalidation to other tabs
 * via a localStorage signal so they don't keep using a stale token.
 */
export function clearCsrfToken(): void {
  csrfToken = null;
  csrfFetchPromise = null;
  try {
    localStorage.setItem(CSRF_INVALIDATION_KEY, Date.now().toString());
  } catch {
    // localStorage may be unavailable — ignore
  }
}

// Listen for CSRF invalidation signals from other tabs
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event: StorageEvent) => {
    if (event.key === CSRF_INVALIDATION_KEY) {
      csrfToken = null;
      csrfFetchPromise = null;
    }
  });
}

// ---------------------------------------------------------------------------
// Axios instance
// ---------------------------------------------------------------------------

export const api = axios.create({
  baseURL: '/api/v1',
  withCredentials: true,
  // Off, not unused: left to itself, Axios looks for a CSRF cookie of its own, which this
  // app does not have, and where the browser has a Cookie Store it waits for the answer
  // before it sends. That wait would sit between the session check below and the send.
  withXSRFToken: false,
  headers: {
    'Content-Type': 'application/json',
  },
});

// ---------------------------------------------------------------------------
// Request interceptor: bind to the session, attach CSRF token + access token
// ---------------------------------------------------------------------------

api.interceptors.request.use(
  async (config: InternalAxiosRequestConfig): Promise<InternalAxiosRequestConfig> => {
    // A replay keeps the session of its first send. A request carries whatever the auth
    // store holds when it leaves, so one that outlived its session would otherwise be
    // made in the name of the next.
    config._hvEpoch ??= sessionEpoch();
    if (isOfAnotherSession(config)) throw new SessionOwnershipError('stale');

    // Attach CSRF token for state-changing methods
    const method = (config.method ?? 'GET').toUpperCase();
    if (!CSRF_SAFE_METHODS.includes(method)) {
      const token = await csrfTokenFor(config);
      config.headers['x-csrf-token'] = token;
      // That wait is as long as the server makes it.
      if (isOfAnotherSession(config)) throw new SessionOwnershipError('stale');
    }

    // Attach the Bearer access token LAST, with nothing awaited after the check above,
    // so it is the current token of the session the request belongs to.
    const { accessToken } = useAuthStore.getState();
    if (accessToken) {
      config.headers.Authorization = `Bearer ${accessToken}`;
    }

    return config;
  },
);

// ---------------------------------------------------------------------------
// Response interceptor: CSRF retry + silent token refresh on 401
// ---------------------------------------------------------------------------

// The latest refresh in flight, and the session it is for. Requests of that session that
// expire meanwhile wait for the same promise instead of starting another, so a page
// full of them refreshes once. A request of ANOTHER session never waits for it: it
// says nothing about that session, so the request starts one of its own.
interface RefreshInFlight {
  epoch: number;
  promise: Promise<string>;
}
let refreshInFlight: RefreshInFlight | null = null;

/** The session's one refresh: joined when it is already running, started otherwise. */
function sharedRefresh(epoch: number): { promise: Promise<string>; started: boolean } {
  if (refreshInFlight?.epoch === epoch) {
    return { promise: refreshInFlight.promise, started: false };
  }
  return { promise: performTokenRefresh(), started: true };
}

/** Whether `config` was made in a session this tab is no longer in. */
function isOfAnotherSession(config: InternalAxiosRequestConfig): boolean {
  return config._hvEpoch !== undefined && config._hvEpoch !== sessionEpoch();
}

/**
 * Rotate the access token. **The one and only way to refresh in this client.**
 *
 * There used to be four hand-rolled copies of this — the 401 interceptor,
 * `authApi.refreshTokenApi`, `sessionResume` and the unlock screen — and they had
 * quietly diverged on all three things that matter:
 *
 *  1. **Envelope validation.** Only `ProtectedRoute` checked `success`. The unlock
 *     screen read `res.data.data.accessToken` straight off the response, so a 2xx
 *     with an unexpected body threw a `TypeError` that landed in its catch and was
 *     treated as an expired session.
 *  2. **CSRF invalidation.** A CSRF token is an HMAC bound to
 *     `hashToken(refreshToken)` (`middleware/csrf.ts`), and this POST rotates that
 *     cookie — so after every refresh the cached token is dead in EVERY tab. Only
 *     the interceptor called `clearCsrfToken()`. The others left the stale token
 *     cached, so the caller's very next write 403'd and had to be replayed: a
 *     guaranteed extra round-trip on every single vault unlock.
 *  3. **Storing the result.** Each site set the access token itself, or forgot to.
 *
 * Doing it once removes all three. The POST is held under the cross-tab lock
 * (`refreshLock.ts`), because the refresh cookie is shared by every tab of the origin.
 *
 * Rejections propagate UNCHANGED so the caller can classify them with
 * `isSessionGone` — this function must never decide on its own that a session is
 * over.
 *
 * **Except about WHOSE session it is, which is settled here and nowhere else**, because
 * nothing downstream could tell. The cookie belongs to whichever account signed in last,
 * in any tab, so the token that comes back can be another account's: adopting it would
 * make this tab speak for that account while still showing its own. Such a token is
 * dropped, this tab signs out locally, and the caller gets a `SessionOwnershipError`
 * (`'replaced'`). And once this tab's own session has moved on, whatever comes back, a
 * refusal included, says nothing about the one it holds now (`'stale'`).
 *
 * `signal` is for a caller that can wait only so long (a sign-out). It ends every wait
 * before the request, and then none is sent. A request already sent when it aborts is
 * left to finish under the lock, and its token is not adopted. Dropping it would leave
 * the browser holding a cookie the server has already spent, and the next refresh to
 * present that, another account's included, is answered as a theft.
 */
export function performTokenRefresh({ signal }: { signal?: AbortSignal } = {}): Promise<string> {
  const epoch = sessionEpoch();
  const promise = rotateToken(epoch, signal).finally(() => {
    // Off the record before anyone waiting for it hears the outcome, because what they
    // do next (a sign-out, a replay) can need a refresh of its own. And only while it is
    // still the one on record: a newer one may have started since.
    if (refreshInFlight?.promise === promise) refreshInFlight = null;
  });
  refreshInFlight = { epoch, promise };
  return promise;
}

async function rotateToken(epoch: number, signal: AbortSignal | undefined): Promise<string> {
  const assertSameSession = (): void => {
    if (sessionEpoch() !== epoch) throw new SessionOwnershipError('stale');
  };

  const refresh = async (): Promise<string> => {
    const response = await api.post<{ success?: boolean; data?: { accessToken?: unknown } }>(
      '/auth/refresh',
      undefined,
      // The wait for the lock can outlast the session, and the cookie may by now be the
      // next one's: rotating it on behalf of a session that is over helps nobody.
      { _hvEpoch: epoch, _hvWaitUntil: signal },
    );
    const body = response.data;
    const token = body.data?.accessToken;
    // `success === false` on a 2xx should not happen, and neither should a body
    // without a string token. Both are rejected here rather than allowed to become
    // a `TypeError` at a call site, where the shape of the throw decides whether
    // the user keeps their session.
    if (body.success === false || typeof token !== 'string' || token.length === 0) {
      throw new Error('Token refresh returned an unexpected response');
    }
    return token;
  };
  const accessToken = await withRefreshLock(refresh, signal ? { signal } : {}).catch(
    (error: unknown) => {
      assertSameSession();
      throw error;
    },
  );

  // The refresh-token cookie just rotated, so every cached CSRF token on this
  // origin is now bound to a session identifier that no longer exists. Clearing
  // here (which also broadcasts to sibling tabs) is what stops the caller's next
  // state-changing request from 403-ing. Before the checks: it rotated whoever owns it.
  clearCsrfToken();

  // Nothing is awaited from here to the adoption, so the answers cannot go out of date.
  assertSameSession();
  const owner = decodeJwtPayload(accessToken)?.sub;
  if (typeof owner !== 'string') {
    throw new Error('Token refresh returned an unexpected response');
  }
  // The account the store holds NOW: within one session it can only be filled in (the
  // stored account is read back asynchronously after a reload), never changed. It is
  // empty during a two-factor sign-in and on a cold start, which have nothing to compare.
  const { user, endLocalSession, setAccessToken } = useAuthStore.getState();
  if (user?.userId && user.userId !== owner) {
    // Not awaited: the state is cleared before this returns, and what is left is the
    // clean-up of browser storage, which nobody's failed request should wait for.
    void endLocalSession('account-switched');
    throw new SessionOwnershipError('replaced');
  }
  // After the owner: that the cookie is another account's is worth knowing however late.
  signal?.throwIfAborted();
  setAccessToken(accessToken);

  return accessToken;
}

api.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    const originalRequest = error.config as
      (InternalAxiosRequestConfig & { _retry?: boolean; _csrfRetry?: boolean }) | undefined;

    const csrfRejected = isCsrfRejection(error);

    // --- An answer for a session that is over ---
    // A 401 or a CSRF refusal says the server did not act on the request, and what it
    // objected to went with that session. Neither is news about the current one, which
    // must not be refreshed, spent on a replay or signed out for it. Any other answer
    // reaches the caller as it came: the request may have been carried out.
    if (
      originalRequest &&
      (error.response?.status === 401 || csrfRejected) &&
      isOfAnotherSession(originalRequest)
    ) {
      return Promise.reject(new SessionOwnershipError('stale'));
    }

    // --- CSRF 403 retry ---
    // A stale CSRF token (session rotation, server restart, another tab
    // invalidating it) is recoverable: clear the cache, fetch a fresh token and
    // replay once. `_csrfRetry` bounds it to a single replay.
    //
    // The replay is gated on the 403 ACTUALLY being a CSRF rejection. It used to
    // fire on every 403 of a state-changing request, which silently doubled some
    // of the most expensive requests in the app: a 403 refusal on the merits
    // (today `ACCOUNT_LOCKED` from a two-factor code check, once also from
    // `POST /auth/login`) was sent twice — two bcrypt compares and two rate-limit
    // slots for one visible attempt, halving the user's real budget precisely when
    // they could least afford it. Replaying a request the server has already
    // refused on its merits cannot succeed; it only costs.
    const method = originalRequest?.method?.toUpperCase();
    const isStateChanging = method !== undefined && !CSRF_SAFE_METHODS.includes(method);
    if (
      error.response?.status === 403 &&
      originalRequest &&
      isStateChanging &&
      !originalRequest._csrfRetry &&
      csrfRejected
    ) {
      originalRequest._csrfRetry = true;
      clearCsrfToken();
      try {
        const freshToken = await csrfTokenFor(originalRequest);
        originalRequest.headers['x-csrf-token'] = freshToken;
      } catch {
        // The token fetch itself failed (offline, or the CSRF endpoint is being
        // rate-limited). Surface the ORIGINAL 403 rather than replacing it with a
        // second, less informative error about a request the caller never made.
        return Promise.reject(error);
      }
      return api(originalRequest as AxiosRequestConfig);
    }

    // --- 401 token refresh ---
    // Only attempt refresh on 401 and when this is not already a retry.
    // The _retry flag ensures we don't enter an infinite refresh loop.
    if (error.response?.status !== 401 || !originalRequest || originalRequest._retry) {
      return Promise.reject(error);
    }

    // Guard: never attempt to refresh the refresh endpoint itself or logout,
    // as that would create infinite recursion (refresh → 401 → refresh → …).
    if (originalRequest.url === '/auth/refresh' || originalRequest.url === '/auth/logout') {
      return Promise.reject(error);
    }

    // Guard: a wrong master-password proof. The server sends that exact 401 only
    // after accepting the session, so a refresh cannot change it, and the replay
    // would spend a second unit of the account's re-authentication budget on the
    // same typo. Checked BEFORE the shared refresh below: one already in flight
    // must not hold it either.
    if (isMasterPasswordRefusal(error)) {
      return Promise.reject(error);
    }

    // Guard: requests that opt out of automatic refresh (credential
    // re-verification such as /auth/verify-unlock, where a 401 means
    // "wrong password" rather than "expired access token") must surface the
    // 401 directly. Refreshing + replaying would burn a second server-side
    // rate-limit slot and rotate the refresh token on every wrong attempt.
    if (originalRequest._skipAuthRefresh) {
      return Promise.reject(error);
    }

    // Guard: don't attempt token refresh if already logged out.
    // During logout, the access token is cleared from the store before
    // async cleanup completes. Any in-flight requests that receive a 401
    // should fail immediately rather than triggering a futile refresh cycle.
    if (!useAuthStore.getState().accessToken) {
      return Promise.reject(error);
    }

    originalRequest._retry = true;
    const refresh = sharedRefresh(sessionEpoch());
    try {
      // `performTokenRefresh` owns the Web Lock, the envelope and owner checks, storing
      // the new access token and invalidating the now-stale CSRF token.
      await refresh.promise;
    } catch (refreshError) {
      // Log out ONLY when the server authoritatively rejected the refresh TOKEN.
      // A 429, a 5xx or an offline blip means the session is fine and we simply
      // could not reach it — and logging out here is not a local teardown, it
      // calls `POST /auth/logout` and deletes a refresh token that still had days
      // left. That turned a momentary rate limit into a permanently destroyed
      // session. Anything transient propagates to the caller with the session
      // intact, so the next request retries normally.
      //
      // A 403 `ACCOUNT_LOCKED` is deliberately NOT a logout either: a locked factor
      // never ends a session (the server does not even refuse a refresh for one).
      // `isSessionGone` encodes that exclusion, so no caller can read the code as
      // "the session is over". Nor is a refusal that came after the session changed:
      // `performTokenRefresh` reports that as a `SessionOwnershipError`, which it
      // excludes too, so the session signed out here is always the refused one.
      //
      // Only the request that started the refresh does it; the others only waited.
      if (refresh.started && isSessionGone(refreshError)) {
        await useAuthStore.getState().logout({ sessionGone: true });
      }

      return Promise.reject(
        refreshError instanceof Error ? refreshError : new Error(String(refreshError)),
      );
    }

    // Replay the original request; the request interceptor attaches the fresh token, or
    // refuses it if the session has changed since. OUTSIDE the catch above, so that its
    // rejection (a benign 4xx, a 5xx, or a transient network error) propagates to the
    // caller unchanged and never forces a logout.
    return api(originalRequest as AxiosRequestConfig);
  },
);
