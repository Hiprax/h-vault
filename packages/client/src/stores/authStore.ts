/**
 * Authentication Zustand store.
 *
 * Manages authentication state, key material, and vault key lifecycle.
 * Sensitive cryptographic material (vaultKey, mek, accessToken) is NEVER
 * persisted to localStorage -- only non-sensitive user metadata is persisted
 * so the app can show the lock screen on reload instead of the login screen.
 */

import { create } from 'zustand';
import { persist, createJSONStorage } from 'zustand/middleware';
import { encryptedStorage } from './encryptedStorage.js';
import {
  liveWrapperOf,
  registeredWrapperFields,
  newEpoch,
  wrapVaultKey,
  type WrappedVaultKey,
} from '../services/crypto/accountVaultKey.js';
import { cryptoService } from '../services/crypto/cryptoService.js';
import { registerApi, loginApi, login2faApi, logoutApi, lockApi } from '../services/api/authApi.js';
import { clearCsrfToken, performTokenRefresh } from '../services/api/client.js';
import { deriveUserHash, offlineCache } from '../services/offlineCache.js';
import { clearHealthResults } from '../services/health/healthResultsDb.js';
import { clearSettingsCache } from '../hooks/useUserSettings.js';
import { eraseCopiedSecretNow } from '../services/clipboard/clipboardService.js';
import { endScanSession } from '../services/totpImport/heldSecrets.js';
import { logger } from '../lib/logger.js';
import {
  ACCESS_TOKEN_FRESHNESS_MARGIN_MS,
  decodeJwtPayload,
  isAccessTokenUsable,
} from '../lib/accessToken.js';
import { beforeAbort } from '../lib/beforeAbort.js';
import { advanceSessionEpoch, sessionEpoch } from '../lib/sessionEpoch.js';
import { useVaultStore } from './vaultStore.js';
import { useUIStore, type SignedOutReason } from './uiStore.js';
import { useDocumentsStore } from './documentsStore.js';
import { resetHeldVaultKeyChecks } from './heldVaultKey.js';
import { isAxiosError } from 'axios';
import type { SuccessfulLoginResponse, VerifyUnlockResult } from '@hvault/shared';
import { KDF_ITERATIONS, KDF_ALGORITHM, ENCRYPTION_VERSION } from '@hvault/shared';
import { is2faSessionDead } from '../services/auth/sessionFailure.js';
import {
  StoredVaultKeyUnreadableError,
  UnlockSessionChangedError,
  VaultKeyCheckError,
  isVaultKeyRefusal,
} from '../services/auth/unlockFailures.js';
import { loadVaultKeyFloor } from '../lib/lazyVaultKeyFloor.js';
import { isSessionOwnershipError } from '../lib/sessionOwnership.js';
import { getDeviceFingerprint } from '../utils/deviceFingerprint.js';

/**
 * How long the best-effort lock/logout network calls may take (ms): the one request of a
 * lock, and everything a sign-out asks the server together.
 * These requests must never block local session teardown indefinitely on a
 * stalled/black-holed connection. A per-call bound is used deliberately
 * instead of a global Axios timeout, which would risk aborting the
 * legitimately-long backup-restore / vault-key-rotation requests.
 */
const LOCK_LOGOUT_TIMEOUT_MS = 5000;

/**
 * How far into a sign-out (ms) it still waits for something better than what it holds. The
 * rest of {@link LOCK_LOGOUT_TIMEOUT_MS} is for the request that ends the session.
 */
const LOGOUT_PATIENCE_MS = 3000;

/**
 * localStorage key for the cold-start "remember me" hint. It is a bare marker
 * ('1') and holds NO session or key material — only a signal that this browser
 * has an opted-in remembered session worth attempting a silent cold-start
 * resume for (see `services/auth/sessionResume.ts`). It is written at the two
 * points a login can complete (the non-2FA branch of `login` and `verify2fa`),
 * cleared on any non-remembered login, and removed on `logout` but NOT on
 * `lock` (a lock is not a logout).
 */
export const REMEMBER_HINT_KEY = '__hv_remember';

/**
 * Persist or clear the remember-me cold-start hint. Best-effort: localStorage
 * can be unavailable (private browsing, storage disabled), and the hint is only
 * an optimization for silent resume, so a failure is swallowed rather than
 * allowed to break login/logout.
 */
function writeRememberHint(remember: boolean): void {
  try {
    if (remember) {
      localStorage.setItem(REMEMBER_HINT_KEY, '1');
    } else {
      localStorage.removeItem(REMEMBER_HINT_KEY);
    }
  } catch {
    // localStorage may be unavailable in some contexts (e.g. private browsing).
  }
}

/**
 * Why the vault locked itself, when it was not the user or the idle timer.
 *
 * `vault-key-replaced`: this session found that the account's vault key is no
 * longer the one it holds (a rotation made in another session), so nothing it
 * reads can be opened and nothing it writes can be saved. Unlocking again loads
 * the current key; the unlock screen says so.
 */
export type LockReason = 'vault-key-replaced';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface AuthUser {
  userId: string;
  email: string;
}

interface AuthState {
  // Session
  accessToken: string | null;
  user: AuthUser | null;
  isAuthenticated: boolean;
  isLocked: boolean;

  // Crypto material (never persisted)
  vaultKey: CryptoKey | null;
  mek: CryptoKey | null;

  // Encrypted vault key data (persisted so we can unlock without re-login)
  encryptedVaultKeyData: WrappedVaultKey | null;
  /**
   * WHICH vault key `vaultKey` and `encryptedVaultKeyData` are — the account's
   * vault-key generation as it stood in the response that delivered them.
   *
   * It moves with the wrapped key and never on its own: a sign-in, a cold-start
   * resume, an unlock (from the live wrapper `verify-unlock` answers with) and
   * this session's own rotation each record the two from ONE response. An unlock
   * that got no live wrapper re-derives from the blob recorded here and leaves
   * both as they are.
   *
   * A rotation started elsewhere revokes no session and refreshes no key, so a
   * session can hold a superseded key indefinitely and has no way to notice.
   * That is what this number is for: anything binding data to the vault key
   * sends THIS, so the server can tell "the key you hold" from "the key that is
   * current" — a distinction it cannot make from a number of its own.
   */
  vaultKeyVersion: number;
  kdfIterations: number;

  /** Why the vault locked itself, or `null`. Never persisted; see {@link LockReason}. */
  lockReason: LockReason | null;

  // 2FA flow
  twoFactorRequired: boolean;
  tempToken: string | null;
  _2faTimeoutId: ReturnType<typeof setTimeout> | null;

  // Transient "remember me" flag, stashed across the 2FA step so verify2fa can
  // honor the choice made at the login screen. NEVER persisted (excluded from
  // `partialize`) — it is a per-attempt UI intent, not session state.
  _rememberMe: boolean;

  // Loading guard (prevents concurrent login/2FA attempts)
  isLoading: boolean;

  // Actions
  register: (
    email: string,
    masterPassword: string,
    invitationToken?: string,
  ) => Promise<{ emailSent: boolean }>;
  login: (email: string, masterPassword: string, rememberMe?: boolean) => Promise<void>;
  verify2fa: (code: string) => Promise<void>;
  unlock: (
    masterPassword: string,
    preDerivedMek?: CryptoKey,
    liveVaultKey?: VerifyUnlockResult,
  ) => Promise<void>;
  lock: (reason?: LockReason) => Promise<void>;
  /**
   * The person, or a dead session, ends it: tells the server and this account's tabs.
   * `sessionGone`: the server has just refused to refresh it, so it is not asked again.
   */
  logout: (options?: { sessionGone?: boolean }) => Promise<void>;
  /**
   * End the session in THIS tab, and nothing else: no sign-out request, no word of it to
   * the other tabs, and the remember-me marker left alone. For a session that is over already or
   * was never this tab's to end: the shared sign-in now belongs to another account, or
   * another tab has signed this one out. The state is cleared before the call returns;
   * the promise is for the clean-up of browser storage.
   */
  endLocalSession: (reason: SignedOutReason) => Promise<void>;
  setAccessToken: (token: string | null) => void;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * After a successful login / 2FA response, decrypt the vault key and return
 * the pieces needed to update the store. Refuses one older than this device has accepted
 * for the account; `floor` is loaded before the request, which this is the answer to.
 */
async function processLoginResponse(
  floor: Awaited<ReturnType<typeof loadVaultKeyFloor>>,
  loginData: SuccessfulLoginResponse,
  mek: CryptoKey,
  email: string,
  step: 'signIn' | 'secondFactor',
): Promise<{
  vaultKey: CryptoKey;
  encryptedVaultKeyData: WrappedVaultKey;
}> {
  const encryptedVaultKeyData = liveWrapperOf(loginData);
  const vaultKey = await floor.openAtSignIn(encryptedVaultKeyData, mek, email, step);
  return { vaultKey, encryptedVaultKeyData };
}

/**
 * Extract userId from a JWT access token payload (without verification --
 * the server has already verified it). Returns the `sub` claim.
 */
function parseAccessTokenUserId(accessToken: string): string {
  const parsed = decodeJwtPayload(accessToken);
  if (!parsed) {
    logger.error('Token parse failed: invalid token format');
    throw new Error('Authentication error');
  }
  if (typeof parsed.sub === 'string') {
    return parsed.sub;
  }
  logger.error('Token parse failed: missing or invalid sub claim');
  throw new Error('Authentication error');
}

/**
 * Whose session this is, or `null`. The token answers for a session whose stored account
 * has not been read back; a two-factor sign-in has an empty id and no token yet.
 */
function sessionOwner({ user, accessToken }: AuthState): string | null {
  if (user?.userId) return user.userId;
  const subject = accessToken === null ? null : decodeJwtPayload(accessToken)?.sub;
  return typeof subject === 'string' ? subject : null;
}

// ---------------------------------------------------------------------------
// Ending a session
// ---------------------------------------------------------------------------

/**
 * What a session has running or holds outside the auth store: a secret on the OS
 * clipboard, document transfers with their keys, and the keys of an authenticator
 * import. All synchronous, or started and not waited for.
 */
function stopSessionWork(): void {
  eraseCopiedSecretNow();
  // Aborts every transfer and zeroes every document key held in memory.
  useDocumentsStore.getState().clearStore();
  // The plainest secret this application ever has in memory: unwrapped, unencrypted,
  // and useless to nobody.
  endScanSession();
}

/**
 * The local end of a session, for every way one ends. It tells neither the server nor the
 * other tabs that the session is over; `signOut()` does both around it.
 *
 * Everything up to the first `await` runs in the caller's turn, so by the time this
 * returns its promise no reader finds the session in any store.
 */
async function tearDownSession(): Promise<void> {
  // Read NOW, not when a sign-out began: its request takes seconds, and an unlock can
  // have put keys here since.
  const { vaultKey, mek, user, _2faTimeoutId } = useAuthStore.getState();
  const owner = sessionOwner(useAuthStore.getState());
  const epoch = advanceSessionEpoch();
  // Again for a sign-out that already did it before its request: the app stays usable
  // while that is out, and an upload begun then would carry on into the next session.
  stopSessionWork();
  if (_2faTimeoutId) clearTimeout(_2faTimeoutId);

  // Clear the state before zeroing the keys, so concurrent readers see `null` and bail
  // out rather than decrypt with a zeroed buffer (the same order as lock()).
  useAuthStore.setState(SIGNED_OUT_STATE);
  useVaultStore.getState().clearStore();

  // The superseded-vault-key notice is DERIVED from the number reset above and cannot
  // clear itself across an account switch: it compares the generation the server last
  // refused a write with against `vaultKeyVersion`, so an undismissable "reload to
  // continue" would sit over a session in which every save works. lock() deliberately
  // does NOT do this: its key is still the superseded one until the unlock that follows.
  useUIStore.getState().setStaleVaultKeyVersion(null);
  // And everything the superseded-key check remembers about this session — its answers,
  // its loop guard, the notices it raised — so the next one starts from nothing.
  useUIStore.getState().setInterruptedRotationNotice(false);
  useUIStore.getState().setUnreadableEntriesNotice(false);
  resetHeldVaultKeyChecks();
  // After the state above: its listeners refetch when the store still looks signed in.
  clearSettingsCache();
  // The CSRF token is bound to the session's refresh cookie.
  clearCsrfToken();

  // Told whose copy to clear: this page may never have been unlocked since a reload, and a
  // sign-in can change the cache's own scope during any `await` below.
  const cacheCleared = clearOfflineCache('logout', owner);

  if (vaultKey) await cryptoService.clearCryptoKey(vaultKey);
  if (mek) await cryptoService.clearCryptoKey(mek);

  await cacheCleared;
  // Reset the scope whether or not that clear worked (another tab holding the database
  // on a different version is a realistic refusal), or whatever ran next would use the
  // signed-out account's database. Unless a sign-in has set its own since.
  if (sessionEpoch() === epoch) await offlineCache.setUser(null);

  // Clear the per-user encrypted Vault Health snapshot (breach + strength). When a
  // session ends ONLY — NOT on a lock: it is encrypted at rest under the vault key, so
  // keeping it across a lock is exactly as safe as the already-persisted wrapped vault
  // key, and is required for results to survive a refresh / auto-lock.
  // clearHealthResults never throws; the try/catch is defense-in-depth.
  if (user?.userId) {
    try {
      await clearHealthResults(user.userId);
    } catch (err) {
      logger.warn('Failed to clear health results during logout', err);
    }
  }
}

/** Clear the cached vault rows. A refusal never blocks what the caller does next. */
async function clearOfflineCache(during: 'lock' | 'logout', owner: string | null): Promise<void> {
  try {
    await offlineCache.clear(owner);
  } catch (err) {
    logger.warn(`Failed to clear offline cache during ${during}`, err);
  }
}

const LOGOUT_EVENT_KEY = '__hv_logout_event';

/**
 * Tell the other tabs that the account `tag` stands for has signed out. A hash, never
 * the id: what this app stores about the account is encrypted for a reason.
 */
function announceSignOut(tag: string): void {
  try {
    localStorage.setItem(LOGOUT_EVENT_KEY, `${tag}:${String(Date.now())}`);
  } catch {
    // localStorage may be unavailable in some contexts (e.g., private browsing)
  }
}

/** A sign-out under way, and the session it ends; see `logout()`. */
interface SignOut {
  user: AuthUser | null;
  /** Another tab signed the same session out meanwhile, and has told every tab. */
  announced: boolean;
  done: Promise<void>;
}

let signingOut: SignOut | null = null;

/**
 * Have the server end the session. Never throws, and settles within
 * {@link LOCK_LOGOUT_TIMEOUT_MS}: the person asked to be signed out, and is.
 *
 * The request needs an access token, which is never stored and lasts minutes, so after a
 * reload or a pause there is none to send, and the session would outlive the sign-out by
 * days. A new one is asked for first. A session with no known account is not refreshed:
 * the token could be anyone's, and it would be that person who is signed out.
 */
async function revokeSession(epoch: number, sessionGone: boolean): Promise<void> {
  const deadline = new AbortController();
  const patience = new AbortController();
  const timers = [
    setTimeout(() => {
      deadline.abort();
    }, LOCK_LOGOUT_TIMEOUT_MS),
    setTimeout(() => {
      patience.abort();
    }, LOGOUT_PATIENCE_MS),
  ];

  const ask = async (): Promise<void> => {
    const { accessToken, user } = useAuthStore.getState();
    if (user?.userId && !sessionGone && !isAccessTokenUsable(accessToken)) {
      // One that outlasts this sign-out is still worth sending, so its renewal waits for
      // its turn only while there is time for that. Once SENT it is waited for in any
      // case: the server ends the session of the cookie it is sent, and until the answer
      // that is the spent one.
      const outlasts = isAccessTokenUsable(
        accessToken,
        Date.now() + LOCK_LOGOUT_TIMEOUT_MS - ACCESS_TOKEN_FRESHNESS_MARGIN_MS,
      );
      try {
        await performTokenRefresh({ signal: outlasts ? patience.signal : deadline.signal });
      } catch (err) {
        logger.warn('Failed to renew the access token for a sign-out', err);
      }
    }
    // Another tab can hold the lock for longer than there is time. Then this goes without
    // it: a sign-out that was never sent would leave the session open.
    if (useAuthStore.getState().accessToken) {
      await logoutApi({ epoch, signal: deadline.signal, lockBy: patience.signal });
    }
  };

  try {
    await beforeAbort(deadline.signal, ask);
  } catch (err) {
    logger.warn('Failed to call logout API', err);
  } finally {
    timers.forEach(clearTimeout);
  }
}

/** End the session everywhere it is known: this tab, the server, this account's tabs. */
async function signOut(ending: SignOut, sessionGone: boolean): Promise<void> {
  const state = useAuthStore.getState();
  const { accessToken, user, isAuthenticated } = state;
  const ownerId = sessionOwner(state);
  // The session ends when the person says so, not when the server answers: work
  // of this session that finishes during the request below must find it over.
  const epoch = advanceSessionEpoch();
  // Before the request, although the rest of the teardown waits for it. This runs
  // inside the click that asked for the sign-out, which is the activation Firefox
  // and Safari require for a clipboard write, and a stalled connection must not
  // keep a copied secret, a document key or a running transfer for its whole
  // timeout on the one path where the user has asked to end the session.
  stopSessionWork();
  const tag = ownerId === null ? null : deriveUserHash(ownerId);

  // Call the server BEFORE clearing state so the Axios interceptor can still
  // read the access token from the store and send a valid Bearer header. This
  // ensures the refresh token is revoked server-side.
  await revokeSession(epoch, sessionGone);

  // Still the session this sign-out began for? It can have been cleared during the
  // request (another tab signed out), and someone can have signed in since. Every
  // session puts its own object here, so this tells even the same account's next
  // session apart.
  const { user: holder } = useAuthStore.getState();
  if (holder !== user) {
    // This tab was cleared because the browser's sign-in is another account's. The rest
    // of this account's tabs still have to hear of a sign-out that was asked for: unless
    // the tab that ended this session has told them (it can be signed in to the account again
    // since, and would be signed out), or someone has signed in here.
    if (holder === null && !ending.announced) await tag?.then(announceSignOut);
    return;
  }

  const cleared = tearDownSession();
  // Remove the cold-start remember hint: a full logout ends the remembered
  // session, so the next boot must land on the login screen. lock() must NOT do
  // this — a lock keeps the session and its remembered status — and neither must
  // a tab that had no session left to end, whose hint may be another account's.
  if (isAuthenticated || accessToken) writeRememberHint(false);
  // Tell the other tabs at once rather than after the storage clean-up, which
  // another tab can hold up for seconds.
  await Promise.all([cleared, tag?.then(announceSignOut)]);
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/**
 * The state of a store holding no session: what it starts as, and what
 * `tearDownSession()` returns it to. One definition, so a field added to the session
 * cannot be reset in one place and forgotten in the other.
 */
const SIGNED_OUT_STATE = {
  accessToken: null,
  user: null,
  isAuthenticated: false,
  isLocked: false,
  vaultKey: null,
  mek: null,
  encryptedVaultKeyData: null,
  vaultKeyVersion: 0,
  kdfIterations: KDF_ITERATIONS,
  lockReason: null,
  twoFactorRequired: false,
  tempToken: null,
  _2faTimeoutId: null,
  _rememberMe: false,
  isLoading: false,
} satisfies Partial<AuthState>;

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      // State
      ...SIGNED_OUT_STATE,

      // -------------------------------------------------------------------
      // Register
      // -------------------------------------------------------------------
      register: async (
        email: string,
        masterPassword: string,
        invitationToken?: string,
      ): Promise<{ emailSent: boolean }> => {
        const { masterEncryptionKey, authKey } = await cryptoService.deriveKeys(
          masterPassword,
          email,
        );
        const authHash = cryptoService.getAuthHash(authKey);

        const rawVaultKey = cryptoService.generateVaultKey();
        const vaultKeyCK = await cryptoService.importVaultKey(rawVaultKey);
        cryptoService.clearKey(rawVaultKey);
        const wrapper = await wrapVaultKey(vaultKeyCK, masterEncryptionKey, newEpoch());

        const response = await registerApi({
          email,
          authHash,
          ...registeredWrapperFields(wrapper),
          kdfIterations: KDF_ITERATIONS,
          kdfAlgorithm: KDF_ALGORITHM,
          encryptionVersion: ENCRYPTION_VERSION,
          // Only on a server that registers by invitation; the others ignore it,
          // but a token has no business travelling where it is not needed.
          ...(invitationToken === undefined ? {} : { invitationToken }),
        });

        // Clear sensitive material after registration
        await cryptoService.clearCryptoKey(vaultKeyCK);
        cryptoService.clearKey(authKey);
        await cryptoService.clearCryptoKey(masterEncryptionKey);

        const data = response.data;
        const emailSent = data.success && 'data' in data && data.data.emailSent;
        return { emailSent };
      },

      // -------------------------------------------------------------------
      // Login
      // -------------------------------------------------------------------
      login: async (email: string, masterPassword: string, rememberMe = false): Promise<void> => {
        // Prevent concurrent login attempts to avoid MEK state corruption
        if (get().isLoading) return;
        set({ isLoading: true });

        let masterEncryptionKey: CryptoKey | null = null;
        try {
          const floor = await loadVaultKeyFloor();
          const derived = await cryptoService.deriveKeys(masterPassword, email);
          masterEncryptionKey = derived.masterEncryptionKey;
          const authHash = cryptoService.getAuthHash(derived.authKey);

          // Clear auth key as soon as we have the hash
          cryptoService.clearKey(derived.authKey);

          const fingerprint = await getDeviceFingerprint();
          const response = await loginApi({
            email,
            authHash,
            rememberMe,
            deviceInfo: {
              userAgent: navigator.userAgent,
              fingerprint,
            },
          });

          const loginResult = response.data;
          if (!loginResult.success) {
            throw new Error('Login response did not contain expected data');
          }
          const loginData = loginResult.data;

          // 2FA required -- store MEK temporarily so we can decrypt the vault
          // key after the 2FA code is verified. Start a 5-minute auto-cleanup
          // timer in case the user abandons the 2FA dialog. Store the email
          // so it's available for verify2fa and subsequent unlock/disable flows.
          if ('twoFactorRequired' in loginData) {
            set({
              twoFactorRequired: true,
              tempToken: loginData.tempToken,
              mek: masterEncryptionKey,
              user: { userId: '', email },
              // Stash the choice so verify2fa can write the cold-start hint at
              // the ACTUAL completion point (a 2FA login only finishes there).
              // Not persisted — see `partialize`.
              _rememberMe: rememberMe,
              isLoading: false,
            });

            // Auto-clear MEK and 2FA state after 5 minutes if still pending.
            // Store the timeout ID so verify2fa can cancel it on success.
            const mekRef = masterEncryptionKey;
            const timeoutId = setTimeout(
              () => {
                const state = get();
                if (state.twoFactorRequired && state.mek === mekRef) {
                  void cryptoService.clearCryptoKey(mekRef);
                  set({
                    mek: null,
                    twoFactorRequired: false,
                    tempToken: null,
                    _2faTimeoutId: null,
                  });
                }
              },
              5 * 60 * 1000,
            );
            set({ _2faTimeoutId: timeoutId });

            // Ownership transferred to store state; prevent cleanup below
            masterEncryptionKey = null;
            return;
          }

          const { vaultKey, encryptedVaultKeyData } = await processLoginResponse(
            floor,
            loginData,
            masterEncryptionKey,
            email,
            'signIn',
          );

          const userId = parseAccessTokenUserId(loginData.accessToken);

          // The new session begins here, before its cache is scoped: what an earlier
          // one is still cleaning up must not reset that scope afterwards.
          advanceSessionEpoch();
          // Scope the offline cache to the new user and clear any stale data
          // to prevent cross-user data leakage in IndexedDB
          try {
            await offlineCache.setUser(userId);
            await offlineCache.clear();
          } catch (err) {
            logger.warn('Failed to clear offline cache during login', err);
          }

          set({
            accessToken: loginData.accessToken,
            user: { userId, email },
            isAuthenticated: true,
            isLocked: false,
            vaultKey,
            mek: masterEncryptionKey,
            encryptedVaultKeyData,
            // Recorded from the SAME response that delivered the key above, so
            // the two can never describe different generations. `?? 0` for a
            // server that predates the field, matching how the server itself
            // reads a missing column.
            vaultKeyVersion: loginData.vaultKeyVersion ?? 0,
            kdfIterations: loginData.kdfIterations,
            twoFactorRequired: false,
            tempToken: null,
            _rememberMe: false,
            isLoading: false,
          });

          // A non-2FA login completes HERE, so write (or actively clear) the
          // cold-start hint now. A non-remembered login removes any stale hint
          // left by a prior remembered session on this browser.
          writeRememberHint(rememberMe);

          // Ownership transferred to store state; prevent cleanup below
          masterEncryptionKey = null;
        } catch (error) {
          set({ isLoading: false });
          // Clear MEK if it was derived but not transferred to store state
          if (masterEncryptionKey) {
            await cryptoService.clearCryptoKey(masterEncryptionKey);
          }
          throw error;
        }
      },

      // -------------------------------------------------------------------
      // 2FA verification
      // -------------------------------------------------------------------
      verify2fa: async (code: string): Promise<void> => {
        // Prevent concurrent 2FA verification attempts
        if (get().isLoading) return;
        set({ isLoading: true });

        try {
          const { tempToken, mek, user, _2faTimeoutId, _rememberMe } = get();
          if (!tempToken) {
            throw new Error('No pending 2FA session');
          }
          if (!mek) {
            throw new Error('Master encryption key is not available');
          }

          // Before the request, which spends the code.
          const floor = await loadVaultKeyFloor();
          const email = user?.email ?? '';
          const fingerprint = await getDeviceFingerprint();
          const response = await login2faApi({
            tempToken,
            code,
            deviceInfo: {
              userAgent: navigator.userAgent,
              fingerprint,
            },
          });

          const tfaResult = response.data;
          if (!tfaResult.success) {
            throw new Error('2FA response did not contain expected data');
          }
          const loginData = tfaResult.data;

          const { vaultKey, encryptedVaultKeyData } = await processLoginResponse(
            floor,
            loginData,
            mek,
            email,
            'secondFactor',
          );

          const userId = parseAccessTokenUserId(loginData.accessToken);

          // The new session begins here; see login().
          advanceSessionEpoch();
          // Scope the offline cache to the new user and clear any stale data
          // to prevent cross-user data leakage in IndexedDB
          try {
            await offlineCache.setUser(userId);
            await offlineCache.clear();
          } catch (err) {
            logger.warn('Failed to clear offline cache during 2FA login', err);
          }

          // 2FA finalization succeeded — cancel the 5-minute MEK abandon-cleanup
          // timer now. Cancellation is deferred to this point (rather than at the
          // start of the flow) so that a retryable failure mid-flow leaves the
          // reaper running.
          if (_2faTimeoutId) clearTimeout(_2faTimeoutId);

          set({
            accessToken: loginData.accessToken,
            user: { userId, email },
            isAuthenticated: true,
            isLocked: false,
            vaultKey,
            mek,
            encryptedVaultKeyData,
            vaultKeyVersion: loginData.vaultKeyVersion ?? 0,
            kdfIterations: loginData.kdfIterations,
            twoFactorRequired: false,
            tempToken: null,
            _2faTimeoutId: null,
            _rememberMe: false,
            isLoading: false,
          });

          // A 2FA login only completes HERE (login() returned early). Write (or
          // clear) the cold-start hint using the choice stashed at the login
          // screen, so a remembered 2FA session resumes just like a non-2FA one.
          writeRememberHint(_rememberMe);
        } catch (error) {
          // Decide whether the same temp token can be retried:
          //   Retryable     → a wrong-but-correctable 2FA code or a transient
          //     network error (an Axios failure {@link is2faSessionDead} does
          //     not speak for), or a check that did not load, before anything was
          //     sent. Keep the MEK and the abandon-cleanup timer so
          //     the user can resubmit and the 5-minute reaper still fires if
          //     they walk away.
          //   Non-retryable → the temp token / session is dead (expired,
          //     invalid, locked) OR a post-verification crypto/parse failure
          //     (corrupt or rotated vault key, malformed JWT) that surfaced as
          //     a plain, non-Axios Error. A resubmit cannot fix any of these,
          //     and the abandon timer was the only reaper, so clear the MEK
          //     immediately instead of leaving it resident with no cleanup.
          //
          // The classification lives in `services/auth/sessionFailure.ts`, which
          // already reads the FLAT `{ success, message, statusCode, statusText }`
          // envelope the API actually emits. It was inlined here against a NESTED
          // `data.error.code` the server has never produced, so the code was
          // always `undefined`, every Axios failure read as retryable, and this
          // teardown was dead: a dead 2FA session left the master-password-derived
          // MEK resident for the full five minutes.
          const retryable =
            error instanceof VaultKeyCheckError ||
            (isAxiosError(error) && !is2faSessionDead(error));
          if (!retryable) {
            const { mek: currentMek, _2faTimeoutId: tid } = get();
            if (tid) clearTimeout(tid);
            if (currentMek) {
              void cryptoService.clearCryptoKey(currentMek);
            }
            set({
              mek: null,
              twoFactorRequired: false,
              tempToken: null,
              _2faTimeoutId: null,
              isLoading: false,
            });
            throw error;
          }
          set({ isLoading: false });
          throw error;
        }
      },

      // -------------------------------------------------------------------
      // Unlock (re-derive keys from stored email + master password)
      //
      // When the caller has already run PBKDF2 (e.g. for the server-side
      // rate-limited verify-unlock check), the pre-derived MEK can be passed
      // in to avoid a second PBKDF2 round.
      //
      // `liveVaultKey` is the account's CURRENT wrapper, as `verify-unlock` (or,
      // from an older instance, the profile) answered with it, and it is what the
      // key is derived from whenever it is given. The copy cached at sign-in is a
      // fallback for an answer that carried none: a rotation made in another
      // session re-wraps a new key under the SAME master key and signs nothing out,
      // so the cached copy still opens — onto the superseded key, which opens none
      // of the rows the rotation rewrote, on every unlock and every reload.
      //
      // Either way a key older than this device has accepted is refused
      // (`services/crypto/vaultKeyFloor.ts`).
      // -------------------------------------------------------------------
      unlock: async (
        masterPassword: string,
        preDerivedMek?: CryptoKey,
        liveVaultKey?: VerifyUnlockResult,
      ): Promise<void> => {
        const { user, encryptedVaultKeyData: cachedVaultKeyData } = get();
        const epoch = sessionEpoch();
        if (!user?.email) {
          throw new Error('Cannot unlock: user email is not available');
        }
        const source = liveVaultKey ?? cachedVaultKeyData;
        if (!source) {
          throw new Error('Cannot unlock: encrypted vault key data is not available');
        }

        let masterEncryptionKey: CryptoKey;
        if (preDerivedMek) {
          masterEncryptionKey = preDerivedMek;
        } else {
          const derived = await cryptoService.deriveKeys(masterPassword, user.email);
          masterEncryptionKey = derived.masterEncryptionKey;
          cryptoService.clearKey(derived.authKey);
        }

        let vaultKey: CryptoKey;
        // The answer the key came from, which is a later one when the first was too old.
        let live: VerifyUnlockResult | undefined;
        try {
          const floor = await loadVaultKeyFloor();
          if ('encryptedVaultKey' in source) {
            ({ vaultKey, live } = await floor.openAtUnlock(
              source,
              masterEncryptionKey,
              user.email,
            ));
          } else {
            vaultKey = await floor.openKeptVaultKey(source, masterEncryptionKey, user.email);
          }
        } catch (error) {
          await cryptoService.clearCryptoKey(masterEncryptionKey);
          // A live wrapper that will not open is not a wrong password (the server
          // has just accepted it), and it is never retried with the cached copy.
          const unreadable = !isVaultKeyRefusal(error) && !isSessionOwnershipError(error);
          if (liveVaultKey && unreadable) throw new StoredVaultKeyUnreadableError();
          throw error;
        }

        // A reload forgot whose offline copy this page reads and writes. Not once another
        // session has begun: it has set its own.
        if (sessionEpoch() === epoch) await offlineCache.setUser(user.userId);

        // Still the session this unlock began for? A sign-out, here or in another tab,
        // can land while the key is being opened, and writing now would leave a vault
        // key resident (and a wrapper persisted) in a signed-out browser.
        const now = get();
        if (
          sessionEpoch() !== epoch ||
          now.user?.userId !== user.userId ||
          !now.isAuthenticated ||
          !now.isLocked
        ) {
          await cryptoService.clearCryptoKey(vaultKey);
          await cryptoService.clearCryptoKey(masterEncryptionKey);
          throw new UnlockSessionChangedError();
        }

        // Only set crypto material here; isLocked stays true until
        // ProtectedRoute has refreshed the access token. This prevents
        // child components from firing API calls before a token is available,
        // which would cause concurrent refresh calls and trigger reuse detection.
        set({
          vaultKey,
          mek: masterEncryptionKey,
          lockReason: null,
          // The live wrapper and its generation, from the SAME answer, so the
          // number still names the blob the key came from.
          ...(live
            ? { encryptedVaultKeyData: liveWrapperOf(live), vaultKeyVersion: live.vaultKeyVersion }
            : {}),
        });

        // This session now holds the account's current key, so a "your key was
        // replaced" notice recorded under an older generation no longer applies,
        // and would otherwise sit undismissable over a session that saves fine.
        // Nor does an interrupted-rotation notice raised before: the account may
        // have finished it elsewhere, and the next failing read raises it again
        // if it still applies.
        if (live) {
          useUIStore.getState().setStaleVaultKeyVersion(null);
          useUIStore.getState().setInterruptedRotationNotice(false);
          useUIStore.getState().setUnreadableEntriesNotice(false);
        }
      },

      // -------------------------------------------------------------------
      // Lock (clear crypto material, keep session alive)
      // -------------------------------------------------------------------
      lock: async (reason?: LockReason): Promise<void> => {
        const { vaultKey, mek, accessToken } = get();
        const owner = sessionOwner(get());

        // Secure local state FIRST — before ANY network I/O — so a stalled or
        // black-holed connection can never leave the vault unlocked with
        // resident key material (the exact state auto-lock exists to
        // eliminate). Set state before zeroing keys to prevent concurrent
        // readers from seeing zeroed-but-non-null keys (which would cause
        // silent decryption failures).
        set({ vaultKey: null, mek: null, isLocked: true, lockReason: reason ?? null });
        // Erase any secret still on the OS clipboard. The guard's own events
        // (focus / visible / terminal pagehide) never fire when the lock screen
        // replaces the layout in a still-visible tab, so without this the secret
        // would sit there behind the lock screen until its deadline. If the
        // browser refuses the write the guard keeps it pending and retries, so a
        // lock can no longer silently abandon the erase.
        eraseCopiedSecretNow();
        // Clear decrypted vault data from the vault store
        useVaultStore.getState().clearStore();
        // Tear the document session down in the same breath, and for the same
        // reason: it aborts every in-flight transfer and ZEROES every document key
        // held in memory. A lock during a long upload is the expected outcome —
        // auto-lock is a wall-clock deadline and uploading is not activity — so
        // this has to be inside the secure-local-state-first block, not after the
        // network call below. A key that decrypts user plaintext must not outlive
        // the lock, and the per-upload abort it fires is itself un-awaited and
        // bounded so a stalled connection cannot hold the lock open.
        useDocumentsStore.getState().clearStore();
        // Zero any TOTP keys an authenticator import is still holding, for the
        // same reason and in the same breath. They are the plainest secret this
        // application ever has in memory: unwrapped, unencrypted, and useless to
        // nobody. Scanning is not activity either, so a lock part way through an
        // import is expected rather than exceptional.
        endScanSession();

        // Record the vault_lock audit entry best-effort, AFTER local state is
        // already secured. Fire-and-forget with a bounded per-call timeout so a
        // stalled connection cannot delay or block the lock. lock() does not
        // clear accessToken (the session stays alive), so the request
        // interceptor can still attach the Bearer header.
        if (accessToken) {
          void lockApi(LOCK_LOGOUT_TIMEOUT_MS).catch((err: unknown) => {
            logger.warn('Failed to record vault_lock audit entry', err);
          });
        }

        // Then zero the actual key material
        if (vaultKey) await cryptoService.clearCryptoKey(vaultKey);
        if (mek) await cryptoService.clearCryptoKey(mek);
        // Clear offline cache to prevent cross-user data leakage
        await clearOfflineCache('lock', owner);
      },

      // -------------------------------------------------------------------
      // Logout (full cleanup)
      // -------------------------------------------------------------------
      logout: ({ sessionGone = false } = {}): Promise<void> => {
        // Asked twice (a second click, a dead session noticed by two requests), it is one
        // sign-out. Each ends the session in this tab, which withdraws every request still
        // waiting to leave: two would withdraw each other's, and the server hear neither.
        const { user } = get();
        if (signingOut?.user === user) return signingOut.done;
        const ending: SignOut = { user, announced: false, done: Promise.resolve() };
        signingOut = ending;
        ending.done = signOut(ending, sessionGone).finally(() => {
          if (signingOut === ending) signingOut = null;
        });
        return ending.done;
      },

      // -------------------------------------------------------------------
      // End the session in this tab only
      // -------------------------------------------------------------------
      endLocalSession: async (reason: SignedOutReason): Promise<void> => {
        // First, so the sign-in page that replaces this one already has it.
        useUIStore.getState().setSignedOutReason(reason);
        if (reason === 'signed-out-elsewhere' && signingOut?.user === get().user) {
          signingOut.announced = true;
        }
        await tearDownSession();
      },

      // -------------------------------------------------------------------
      // Token management (called by the Axios interceptor)
      // -------------------------------------------------------------------
      setAccessToken: (token: string | null): void => {
        set({ accessToken: token });
      },
    }),
    {
      name: 'hvault-auth',
      storage: createJSONStorage(() => encryptedStorage),
      // Only persist non-sensitive data. CryptoKeys, ArrayBuffers, and
      // access tokens must NEVER be written to localStorage.
      //
      // SECURITY NOTE: `encryptedVaultKeyData` is persisted as the LAST
      // fallback an unlock derives from: the Unlock screen takes the live
      // wrapper verify-unlock answers with, then the profile's, and only when
      // neither can be read this copy, which goes stale the moment the vault key
      // is rotated in another session. This ciphertext
      // is AES-256-GCM encrypted under the MEK, which itself is derived
      // from the user's master password via PBKDF2 (600k iterations).
      // An attacker with access to localStorage would still need the
      // master password to derive MEK and decrypt the vault key. The risk
      // is that offline brute-force attacks become possible against the
      // stored ciphertext — the accepted price of keeping a fallback for an
      // unlock whose server answer carries no live wrapper.
      partialize: (state) => ({
        user: state.user,
        isAuthenticated: state.isAuthenticated,
        encryptedVaultKeyData: state.encryptedVaultKeyData,
        // Persisted BECAUSE `encryptedVaultKeyData` is: an unlock with no live
        // wrapper re-derives the vault key from that blob, so the generation it
        // belongs to has to survive the same rehydrate. Dropping it would leave every rehydrated
        // session claiming generation 0, which for a rotated account means every
        // upload taking the recovery path it exists to make rare. It is a
        // monotonic counter, not key material.
        vaultKeyVersion: state.vaultKeyVersion,
        kdfIterations: state.kdfIterations,
      }),
      onRehydrateStorage: () => (state) => {
        // After rehydration, if the user is authenticated but the vault key
        // is gone (it's never persisted), mark the vault as locked so that
        // ProtectedRoute shows the unlock screen.
        if (state && state.isAuthenticated && !state.vaultKey) {
          state.isLocked = true;
        }
      },
    },
  ),
);

// ---------------------------------------------------------------------------
// Cross-tab logout synchronization
// ---------------------------------------------------------------------------
// When one tab signs out, it writes `<tag>:<time>` to localStorage, the tag being a hash
// of its account. A tab of the same account clears its own state: the session is over for
// both, and telling the server and everyone else was up to the tab that ended it, so this
// one tells nobody. A tab of ANOTHER account, whose sign-in replaced the shared cookie, is
// untouched. A tab still running an older version writes the time alone, naming nobody,
// and that signs every tab out, as it always did.

async function followSignOut(value: string): Promise<void> {
  const { isAuthenticated, isLocked, user, endLocalSession } = useAuthStore.getState();
  if (!isAuthenticated && !isLocked) return;

  const separator = value.indexOf(':');
  // A tab that does not know its own account cannot rule itself out, and signs out.
  if (separator !== -1 && user?.userId) {
    const epoch = sessionEpoch();
    const own = await deriveUserHash(user.userId);
    if (own !== value.slice(0, separator) || sessionEpoch() !== epoch) return;
  }
  await endLocalSession('signed-out-elsewhere');
}

if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event: StorageEvent) => {
    if (event.key === LOGOUT_EVENT_KEY && event.newValue) void followSignOut(event.newValue);
  });
}
