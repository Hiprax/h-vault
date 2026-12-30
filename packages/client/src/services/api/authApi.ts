/**
 * Authentication API service.
 *
 * All endpoints are relative to the base URL configured on the Axios instance
 * (/api/v1), so paths here start from /auth/...
 */

import type { AxiosRequestConfig, AxiosResponse } from 'axios';
import type {
  ApiResponse,
  CreatedInvitation,
  LoginResponse,
  SuccessfulLoginResponse,
  RegisterResponse,
  StoredVaultKeyBinding,
  EmailStatusResponse,
} from '@hvault/shared';
import { VAULT_KEY_FORMAT } from '@hvault/shared';
import { sessionEpoch } from '../../lib/sessionEpoch.js';
import { api, performTokenRefresh } from './client.js';
import { withRefreshLock, type RefreshLockTerms } from './refreshLock.js';

// ---------------------------------------------------------------------------
// Request payload types
// ---------------------------------------------------------------------------

export interface RegisterPayload {
  email: string;
  authHash: string;
  encryptedVaultKey: string;
  vaultKeyIv?: string;
  vaultKeyTag: string;
  vaultKeyBinding?: StoredVaultKeyBinding;
  kdfIterations: number;
  kdfAlgorithm: string;
  encryptionVersion: number;
  /** The invitation, on a server that registers by invitation. */
  invitationToken?: string;
}

export interface CreateInvitationPayload {
  authHash: string;
  email: string;
}

export interface LoginPayload {
  email: string;
  authHash: string;
  // Hand-mirrored from the shared `loginSchema` (`rememberMe: z.boolean().default(false)`).
  // Optional on the wire because the server defaults an absent field to false;
  // the UI always sends it explicitly. Carried into the signed 2FA temp token
  // server-side, so it can never be injected at the 2FA step.
  rememberMe?: boolean;
  deviceInfo?: {
    userAgent: string;
    fingerprint: string;
  };
}

export interface Login2faPayload {
  tempToken: string;
  code: string;
  deviceInfo?: {
    userAgent: string;
    fingerprint: string;
  };
}

export interface VerifyEmailPayload {
  token: string;
}

export interface ForgotPasswordPayload {
  email: string;
}

export interface ResetPasswordPayload {
  token: string;
  email: string;
  newAuthHash: string;
  newEncryptedVaultKey: string;
  newVaultKeyIv?: string;
  newVaultKeyTag: string;
  newVaultKeyBinding?: StoredVaultKeyBinding;
}

// ---------------------------------------------------------------------------
// API functions
// ---------------------------------------------------------------------------

export function registerApi(
  data: RegisterPayload,
): Promise<AxiosResponse<ApiResponse<RegisterResponse>>> {
  return api.post('/auth/register', data);
}

/** `POST /auth/invitations`: mint an invitation link (listed inviters, invite mode). */
export function createInvitationApi(
  data: CreateInvitationPayload,
): Promise<AxiosResponse<ApiResponse<CreatedInvitation>>> {
  return api.post('/auth/invitations', data);
}

/**
 * POST a request that replaces or clears the browser's sign-in cookie, in its turn with
 * every other one that does (`refreshLock.ts`).
 *
 * It belongs to the session it was asked for in, not to the one it finds after waiting.
 * And a 401 is its own answer, never a reason to refresh: that would wait for the lock
 * this request holds.
 */
function postInTurn<T>(
  url: string,
  data?: unknown,
  config?: AxiosRequestConfig,
  terms?: RefreshLockTerms,
): Promise<AxiosResponse<T>> {
  const bound = { _hvEpoch: sessionEpoch(), _skipAuthRefresh: true, ...config };
  return withRefreshLock(() => api.post<T>(url, data, bound), terms);
}

export function loginApi(data: LoginPayload): Promise<AxiosResponse<ApiResponse<LoginResponse>>> {
  return postInTurn('/auth/login', { ...data, vaultKeyFormat: VAULT_KEY_FORMAT });
}

export function login2faApi(
  data: Login2faPayload,
): Promise<AxiosResponse<ApiResponse<SuccessfulLoginResponse>>> {
  return postInTurn('/auth/login/2fa', { ...data, vaultKeyFormat: VAULT_KEY_FORMAT });
}

/**
 * Rotate the access token and return it.
 *
 * A thin alias for `performTokenRefresh`, which is the single implementation:
 * it takes the cross-tab refresh lock (`refreshLock.ts`), validates the response
 * envelope, stores the new access token, and invalidates the CSRF token that the
 * cookie rotation just made stale.
 *
 * It resolves to the token rather than the Axios response because callers have no
 * business inspecting the envelope themselves — every one that did got some part
 * of it wrong.
 */
export function refreshTokenApi(): Promise<string> {
  return performTokenRefresh();
}

/** What a sign-out's request is bound to. */
export interface SignOutTerms {
  /** The session it ends (`lib/sessionEpoch.ts`), so it never leaves under the next one's name. */
  epoch: number;
  /**
   * When the caller stops waiting. A signal and not an Axios `timeout`, which counts from
   * the moment the request is sent and so covers no wait before that.
   */
  signal: AbortSignal;
  /** When to stop waiting for the request's turn and send it all the same. */
  lockBy: AbortSignal;
}

/** Revoke the current session server-side. */
export function logoutApi({
  epoch,
  signal,
  lockBy,
}: SignOutTerms): Promise<AxiosResponse<ApiResponse<null>>> {
  return postInTurn(
    '/auth/logout',
    undefined,
    { _hvEpoch: epoch, _hvWaitUntil: signal, signal },
    { signal, lockBy },
  );
}

/**
 * Record a `vault_lock` audit entry server-side (session stays alive).
 *
 * @param timeoutMs Optional per-call timeout (ms). Bounds a best-effort request on a
 *   stalled/black-holed connection. A per-call timeout is used deliberately instead
 *   of a global Axios timeout, which would risk aborting the legitimately-long
 *   backup-restore / vault-key-rotation calls.
 */
export function lockApi(timeoutMs?: number): Promise<AxiosResponse<ApiResponse<null>>> {
  return api.post('/auth/lock', undefined, timeoutMs !== undefined ? { timeout: timeoutMs } : {});
}

export function logoutAllApi(): Promise<AxiosResponse<ApiResponse<null>>> {
  return api.post('/auth/logout-all');
}

export function verifyEmailApi(
  data: VerifyEmailPayload,
): Promise<AxiosResponse<ApiResponse<null>>> {
  return api.post('/auth/verify-email', data);
}

export function forgotPasswordApi(
  data: ForgotPasswordPayload,
): Promise<AxiosResponse<ApiResponse<EmailStatusResponse>>> {
  return api.post('/auth/forgot-password', data);
}

export function resetPasswordApi(
  data: ResetPasswordPayload,
): Promise<AxiosResponse<ApiResponse<null>>> {
  return api.post('/auth/reset-password', data);
}

export interface UnlockAccountPayload {
  token: string;
}

export function unlockAccountApi(
  data: UnlockAccountPayload,
): Promise<AxiosResponse<ApiResponse<null>>> {
  return api.post('/auth/unlock-account', data);
}
