/**
 * Cold-start "remember me" session resume.
 *
 * When a user opted into "remember me" on this device, a bare hint marker is
 * written to `localStorage` at login (see `stores/authStore.ts`). On the next
 * cold boot — crucially, a full browser restart, where the per-session
 * `encryptedStorage` key is gone and nothing rehydrates — this module silently
 * re-establishes the *authenticated-but-locked* session so the user lands on
 * the Unlock screen (master password only) instead of the login screen.
 *
 * What it does and, more importantly, does NOT do:
 *   - It refreshes the access token from the httpOnly refresh-token cookie and
 *     fetches the profile to recover the wrapped-vault-key material.
 *   - It sets `isAuthenticated: true` and `isLocked: true` so `ProtectedRoute`
 *     renders the Unlock screen.
 *   - It NEVER sets `vaultKey` or `mek`. Remember-me changes authentication
 *     only, never cryptography: the vault key is always re-derived from the
 *     master password on the Unlock screen. Persisting or reconstructing key
 *     material here would break the zero-knowledge model.
 *
 * Transient vs authoritative failure (this is an offline-capable PWA):
 *   - A 401/403 from either request means the session is genuinely gone
 *     (expired / revoked). The hint is removed and the user falls back to the
 *     login screen.
 *   - A network error or a 5xx (offline cold boot, a brief server restart) must
 *     NOT destroy a valid 30-day session. The hint is KEPT so the next boot
 *     retries, and this boot simply lands on the login screen.
 */

import { useAuthStore, REMEMBER_HINT_KEY } from '../../stores/authStore.js';
import { refreshTokenApi } from '../api/authApi.js';
import { getProfileApi } from '../api/userApi.js';
import { isSessionGone } from './sessionFailure.js';
import { advanceSessionEpoch, sessionEpoch } from '../../lib/sessionEpoch.js';

/**
 * Whether the remember-me cold-start resume hint is present. Best-effort:
 * reading `localStorage` can throw (private browsing, storage disabled), in
 * which case there is nothing to resume.
 */
function hasRememberHint(): boolean {
  try {
    return localStorage.getItem(REMEMBER_HINT_KEY) === '1';
  } catch {
    return false;
  }
}

/**
 * Remove the cold-start hint. Called only when the session is authoritatively
 * gone (a 401/403). Best-effort for the same reason as {@link hasRememberHint}.
 */
function clearRememberHint(): void {
  try {
    localStorage.removeItem(REMEMBER_HINT_KEY);
  } catch {
    // localStorage may be unavailable; the hint is only an optimization.
  }
}

/**
 * Give up the token a resume obtained but could put no account beside.
 *
 * The stored account is read back asynchronously, so it can arrive after the refresh
 * and be another one than the token's. The unlock screen would then prove THAT account's
 * password with this token and be told it is wrong. Without a token it refreshes first,
 * which checks the owner.
 */
function abandonToken(epoch: number): void {
  if (sessionEpoch() === epoch) useAuthStore.getState().setAccessToken(null);
}

/**
 * Whether a cold-start resume should be attempted at all. True only when a
 * remember hint exists AND the store is not already authenticated (e.g. the
 * stored account has already been read back). Exported so the app root can gate its
 * initial render synchronously — showing no loading state when there is nothing
 * to resume — without duplicating the hint-key or the auth check.
 */
export function shouldAttemptResume(): boolean {
  return hasRememberHint() && !useAuthStore.getState().isAuthenticated;
}

/**
 * Attempt to resume a remembered session. Resolves to `true` when the session
 * was re-established (the caller should render the Unlock screen) and `false`
 * otherwise. NEVER throws and NEVER sets vault key material.
 */
export async function resumeSession(): Promise<boolean> {
  if (!shouldAttemptResume()) {
    return false;
  }

  const epoch = sessionEpoch();
  try {
    // `refreshTokenApi` delegates to `performTokenRefresh`, which takes the
    // cross-tab lock (so a sibling refreshing at the same instant cannot trip
    // reuse detection with the pre-rotation cookie), validates the envelope —
    // rejecting a 2xx that is not a success response, which lands in the catch
    // below and is treated as transient, keeping the hint — stores the access
    // token, and invalidates the CSRF token the cookie rotation just staled.
    await refreshTokenApi();

    // The access token is now in the store, so the request interceptor will
    // attach the Bearer header for the profile fetch.
    const profileResponse = await getProfileApi();
    // Another session began, or this one ended, while the profile was on its way.
    if (sessionEpoch() !== epoch) return false;
    if (!profileResponse.data.success) {
      abandonToken(epoch);
      return false;
    }
    const profile = profileResponse.data.data;

    advanceSessionEpoch();
    useAuthStore.setState({
      user: { userId: profile._id, email: profile.email },
      isAuthenticated: true,
      // Locked: crypto material is never set here; the Unlock screen re-derives
      // the vault key from the master password.
      isLocked: true,
      encryptedVaultKeyData: {
        encrypted: profile.encryptedVaultKey,
        iv: profile.vaultKeyIv,
        tag: profile.vaultKeyTag,
      },
      // Which generation the wrapped key above is, from the same response. The
      // Unlock screen replaces both with what verify-unlock answers, and falls
      // back to this blob only when that answer carries none, so if this were
      // left at its default such a session would claim generation 0 while
      // holding whatever the account has rotated to.
      vaultKeyVersion: profile.vaultKeyVersion ?? 0,
      kdfIterations: profile.kdfIterations,
    });
    return true;
  } catch (error) {
    if (isSessionGone(error)) {
      clearRememberHint();
    }
    abandonToken(epoch);
    // Transient failure (network / 5xx): keep the hint for the next boot.
    return false;
  }
}
