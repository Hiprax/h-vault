/**
 * Tests for the cold-start "remember me" session resume
 * (`services/auth/sessionResume.ts`) and the app-root render gating in
 * `App.tsx`.
 *
 * Two layers are exercised:
 *   1. `resumeSession()` / `shouldAttemptResume()` behavior against the REAL
 *      auth store with the two network calls mocked — success, absent hint,
 *      already-authenticated, authoritative rejection (401/403 → hint cleared),
 *      and transient failure (network / 5xx / non-Axios → hint kept).
 *   2. The `<App/>` boot path — a hint renders a neutral loading state until the
 *      attempt settles, then the Unlock screen (success) or the login screen
 *      (rejection), so neither route guard can redirect a resuming user first.
 */

import { render, screen, waitFor } from '@testing-library/react';
import { createElement } from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { KDF_ITERATIONS } from '@hvault/shared';

// ---------------------------------------------------------------------------
// Mocks — declared before importing the store/services under test.
// ---------------------------------------------------------------------------

// The auth store persists through the encrypted storage adapter; stub it so no
// real (de)serialization happens and rehydration is a no-op.
vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));

// The real auth store imports these heavy modules only for actions we never
// invoke here (login / logout / lock). Stub them so importing the real store is
// cheap and side-effect free.
vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    deriveKeys: vi.fn(),
    getAuthHash: vi.fn(),
    generateVaultKey: vi.fn(),
    importVaultKey: vi.fn(),
    encryptVaultKey: vi.fn(),
    decryptVaultKey: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  // Spread the real module so exports it grows (the error class, the
  // classifier) stay real; only the IndexedDB-backed singleton is faked.
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    setUser: vi.fn().mockResolvedValue(undefined),
    clear: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/health/healthResultsDb', () => ({
  clearHealthResults: vi.fn().mockResolvedValue(undefined),
}));

vi.mock('../src/hooks/useUserSettings', () => ({
  clearSettingsCache: vi.fn(),
}));

// App now mounts useClipboardGuard (above the lock boundary), so the guard's
// service imports must all be stubbed here, not just the one authStore uses.
vi.mock('../src/services/clipboard/clipboardService', () => ({
  eraseCopiedSecretNow: vi.fn(),
  flushDueErase: vi.fn(),
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
}));

vi.mock('../src/lib/logger', () => ({
  logger: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));

// The two calls the resume actually makes.
const mockRefreshTokenApi = vi.fn();
const mockGetProfileApi = vi.fn();

vi.mock('../src/services/api/authApi', () => ({
  refreshTokenApi: (...args: unknown[]) => mockRefreshTokenApi(...args),
  // Present so the real auth store's import destructuring succeeds; unused here.
  registerApi: vi.fn(),
  loginApi: vi.fn(),
  login2faApi: vi.fn(),
  logoutApi: vi.fn(),
  lockApi: vi.fn(),
}));

vi.mock('../src/services/api/userApi', () => ({
  getProfileApi: (...args: unknown[]) => mockGetProfileApi(...args),
}));

// ---------------------------------------------------------------------------
// Imports under test (real modules) — after the mocks above.
// ---------------------------------------------------------------------------

import { resumeSession, shouldAttemptResume } from '../src/services/auth/sessionResume';
import { useAuthStore, REMEMBER_HINT_KEY } from '../src/stores/authStore';
import { advanceSessionEpoch, sessionEpoch } from '../src/lib/sessionEpoch';
import { loadBeforeTests } from './support/loadBeforeTests';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

interface FakeAxiosError extends Error {
  isAxiosError: true;
  response?: { status: number; data?: unknown };
}

/**
 * A response-less error mimics a network failure; a status mimics an HTTP error.
 * `data` carries the flat envelope, which is what routes a 403 — the server sends
 * no code field, so the message IS the code.
 */
function axiosError(status?: number, data?: unknown): FakeAxiosError {
  const err = new Error(status ? `HTTP ${status}` : 'Network Error') as FakeAxiosError;
  err.isAxiosError = true;
  if (status !== undefined) err.response = data === undefined ? { status } : { status, data };
  return err;
}

/**
 * Make the mocked `refreshTokenApi` behave like the real one.
 *
 * The real implementation delegates to `performTokenRefresh`, which resolves to
 * the access token AND stores it in the auth store itself — callers no longer
 * unwrap an envelope or call `setAccessToken`. Mirroring that here keeps
 * `resumeSession`'s assertion that the token ends up in the store honest;
 * returning a bare value would make the mock lie about the contract.
 */
function refreshOk(accessToken = 'access-token'): Promise<string> {
  useAuthStore.setState({ accessToken });
  return Promise.resolve(accessToken);
}

const PROFILE = {
  _id: 'user-1',
  email: 'user@example.com',
  encryptedVaultKey: 'enc-vk',
  vaultKeyIv: 'vk-iv',
  vaultKeyTag: 'vk-tag',
  kdfIterations: 700_000,
};

function profileOk(profile: Record<string, unknown> = PROFILE) {
  return { data: { success: true, data: profile } };
}

function resetStore(): void {
  useAuthStore.setState({
    accessToken: null,
    user: null,
    isAuthenticated: false,
    isLocked: false,
    vaultKey: null,
    mek: null,
    encryptedVaultKeyData: null,
    vaultKeyVersion: 0,
    kdfIterations: KDF_ITERATIONS,
  });
}

function setHint(): void {
  localStorage.setItem(REMEMBER_HINT_KEY, '1');
}

function getHint(): string | null {
  return localStorage.getItem(REMEMBER_HINT_KEY);
}

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  resetStore();
  window.history.pushState({}, '', '/');
});

// ---------------------------------------------------------------------------
// resumeSession behavior
// ---------------------------------------------------------------------------

describe('resumeSession', () => {
  it('resumes to an authenticated-but-locked session and keeps the hint on success', async () => {
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockResolvedValue(profileOk());

    const result = await resumeSession();

    expect(result).toBe(true);
    expect(mockRefreshTokenApi).toHaveBeenCalledTimes(1);
    expect(mockGetProfileApi).toHaveBeenCalledTimes(1);

    const state = useAuthStore.getState();
    expect(state.isAuthenticated).toBe(true);
    expect(state.isLocked).toBe(true);
    expect(state.user).toEqual({ userId: 'user-1', email: 'user@example.com' });
    expect(state.accessToken).toBe('access-token');
    expect(state.encryptedVaultKeyData).toEqual({
      encrypted: 'enc-vk',
      iv: 'vk-iv',
      tag: 'vk-tag',
    });
    expect(state.kdfIterations).toBe(700_000);
    // Crypto material is NEVER set by the resume path.
    expect(state.vaultKey).toBeNull();
    expect(state.mek).toBeNull();
    // A successful resume keeps the hint for future boots.
    expect(getHint()).toBe('1');
  });

  it('records the vault key generation the profile named, beside the wrapped key', async () => {
    // The third and last place a session learns which vault key it is about to
    // hold. The Unlock screen re-derives from the blob recorded here and re-reads
    // nothing, so a resume that dropped the number would leave a rotated account
    // claiming generation 0 for the rest of the session — and every upload from it
    // paying a refusal and a profile round trip before it could commit. A non-zero
    // generation is served so a dropped line cannot pass as the default.
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockResolvedValue(profileOk({ ...PROFILE, vaultKeyVersion: 5 }));

    expect(await resumeSession()).toBe(true);

    const state = useAuthStore.getState();
    expect(state.vaultKeyVersion).toBe(5);
    expect(state.encryptedVaultKeyData).toEqual({
      encrypted: 'enc-vk',
      iv: 'vk-iv',
      tag: 'vk-tag',
    });
    // Still no key material: this path never sets one, whatever it records about it.
    expect(state.vaultKey).toBeNull();
  });

  it('records generation 0 for an account created before the column existed', async () => {
    // A `.lean()` read applies no schema default, so such an account genuinely
    // carries nothing. Zero is what the server itself reads it as, and it is the
    // safe direction: it can only make a later upload look behind, never current.
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockResolvedValue(profileOk());
    useAuthStore.setState({ vaultKeyVersion: 7 });

    expect(await resumeSession()).toBe(true);

    expect(useAuthStore.getState().vaultKeyVersion).toBe(0);
  });

  it('returns false and makes no network call when the hint is absent', async () => {
    mockRefreshTokenApi.mockImplementation(() => refreshOk());

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(mockRefreshTokenApi).not.toHaveBeenCalled();
    expect(mockGetProfileApi).not.toHaveBeenCalled();
  });

  it('returns false and makes no network call when already authenticated', async () => {
    setHint();
    useAuthStore.setState({ isAuthenticated: true });

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(mockRefreshTokenApi).not.toHaveBeenCalled();
    expect(mockGetProfileApi).not.toHaveBeenCalled();
  });

  it('returns false and makes no network call when localStorage access throws', async () => {
    const spy = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('storage disabled');
    });
    try {
      const result = await resumeSession();
      expect(result).toBe(false);
      expect(mockRefreshTokenApi).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('clears the hint and returns false on a 401 from refresh (session gone)', async () => {
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError(401));

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBeNull();
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it.each([
    ['cannot be read', () => Promise.reject(axiosError(503))],
    ['is not a success', () => Promise.resolve({ data: { success: false } })],
  ])('gives up its token when the profile %s, and keeps the hint', async (_label, profile) => {
    // The stored account is read back asynchronously and can arrive after the refresh.
    // Were the token kept, the unlock screen would prove that account's password with
    // it, and be told a right password is wrong if the token is another account's.
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockImplementation(profile);

    expect(await resumeSession()).toBe(false);

    expect(useAuthStore.getState().accessToken).toBeNull();
    expect(getHint()).toBe('1');
  });

  it('does not lay a late profile over a session that began meanwhile', async () => {
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockImplementation(() => {
      // What a sign-in does, in the order it does it.
      advanceSessionEpoch();
      useAuthStore.setState({
        accessToken: 'their-token',
        user: { userId: 'user-2', email: 'other@example.com' },
        isAuthenticated: true,
        isLocked: false,
      });
      return Promise.resolve(profileOk());
    });

    expect(await resumeSession()).toBe(false);

    expect(useAuthStore.getState()).toMatchObject({
      accessToken: 'their-token',
      user: { userId: 'user-2' },
      isLocked: false,
    });
  });

  it('leaves the token of a session that began meanwhile when the profile fails', async () => {
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockImplementation(() => {
      advanceSessionEpoch();
      useAuthStore.setState({ accessToken: 'their-token' });
      return Promise.reject(axiosError(503));
    });

    expect(await resumeSession()).toBe(false);

    expect(useAuthStore.getState().accessToken).toBe('their-token');
  });

  it('begins a new session: what the tab was doing before it is out of date', async () => {
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockResolvedValue(profileOk());
    const before = sessionEpoch();

    expect(await resumeSession()).toBe(true);

    expect(sessionEpoch()).toBeGreaterThan(before);
  });

  it('clears the hint and returns false on a 403 from the profile fetch', async () => {
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockRejectedValue(axiosError(403));

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBeNull();
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('KEEPS the hint when a refresh is answered with ACCOUNT_LOCKED', async () => {
    // A lockout is never a dead session. The server no longer refuses a refresh
    // for a locked factor at all (F-03: the cookie is itself proof of a prior
    // sign-in); this pins the client half of the same rule, which `isSessionGone`
    // keeps as an invariant: were the code ever to arrive here, clearing the hint
    // would make the app forget a session nobody ended.
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError(403, { message: 'ACCOUNT_LOCKED' }));

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBe('1');
    // And nothing was half-set: a refused resume leaves the store signed out.
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('CLEARS the hint on any other 403 from refresh', async () => {
    // The control: only the exact lockout code is spared.
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError(403, { message: 'FORBIDDEN' }));

    expect(await resumeSession()).toBe(false);
    expect(getHint()).toBeNull();
  });

  it('KEEPS the hint on a network error (offline cold boot)', async () => {
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError()); // no response -> network error

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBe('1');
  });

  it('KEEPS the hint on a 5xx from refresh (brief server restart)', async () => {
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError(503));

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBe('1');
  });

  it('KEEPS the hint on a non-Axios error', async () => {
    setHint();
    mockRefreshTokenApi.mockRejectedValue(new Error('boom'));

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBe('1');
  });

  it('KEEPS the hint when the refresh rejects an unexpected response envelope', async () => {
    setHint();
    // Envelope validation moved INTO `performTokenRefresh` (behind
    // `refreshTokenApi`), which now REJECTS a 2xx that is not a success response
    // instead of resolving one for each caller to re-check — two of the four call
    // sites never did. From here it is simply a rejection, and a non-Axios one, so
    // it must be treated as transient and keep the hint. The rejection itself is
    // asserted in `refresh-multitab.test.ts`.
    mockRefreshTokenApi.mockRejectedValue(
      new Error('Token refresh returned an unexpected response'),
    );

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBe('1');
    expect(mockGetProfileApi).not.toHaveBeenCalled();
  });

  it('KEEPS the hint when the profile resolves a non-success envelope', async () => {
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockResolvedValue({ data: { success: false } });

    const result = await resumeSession();

    expect(result).toBe(false);
    expect(getHint()).toBe('1');
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('never throws even when clearing the hint fails on an authoritative rejection', async () => {
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError(401));
    const spy = vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(() => {
      throw new Error('storage disabled');
    });
    try {
      await expect(resumeSession()).resolves.toBe(false);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('shouldAttemptResume', () => {
  it('is true only with a hint and an unauthenticated store', () => {
    expect(shouldAttemptResume()).toBe(false); // no hint
    setHint();
    expect(shouldAttemptResume()).toBe(true);
    useAuthStore.setState({ isAuthenticated: true });
    expect(shouldAttemptResume()).toBe(false); // hint but already authenticated
  });
});

// ---------------------------------------------------------------------------
// App boot-path gating
// ---------------------------------------------------------------------------

vi.mock('../src/hooks/useFavicon', () => ({ useFavicon: () => undefined }));
vi.mock('../src/components/layout/ReloadPrompt', () => ({
  ReloadPrompt: () => createElement('div', { 'data-testid': 'reload-prompt' }),
}));
vi.mock('../src/components/layout/AppLayout', async () => {
  const { Outlet } = await import('react-router');
  return {
    AppLayout: () => createElement('div', { 'data-testid': 'app-layout' }, createElement(Outlet)),
  };
});
vi.mock('../src/components/auth/UnlockScreen', () => ({
  UnlockScreen: () => createElement('div', { 'data-testid': 'unlock-screen' }, 'Unlock'),
}));

function pageStub(name: string) {
  return { default: () => createElement('div', { 'data-testid': `page-${name}` }, name) };
}
vi.mock('../src/pages/LoginPage', () => pageStub('login'));
vi.mock('../src/pages/RegisterPage', () => pageStub('register'));
vi.mock('../src/pages/ForgotPasswordPage', () => pageStub('forgot'));
vi.mock('../src/pages/VaultPage', () => pageStub('vault'));
vi.mock('../src/pages/VaultItemPage', () => pageStub('vault-item'));
vi.mock('../src/pages/VaultHealthPage', () => pageStub('vault-health'));
vi.mock('../src/pages/GeneratorPage', () => pageStub('generator'));
vi.mock('../src/pages/FileEncryptionPage', () => pageStub('file-encryption'));
vi.mock('../src/pages/SettingsPage', () => pageStub('settings'));
vi.mock('../src/pages/BackupSettingsPage', () => pageStub('backup'));
vi.mock('../src/pages/SessionsPage', () => pageStub('sessions'));
vi.mock('../src/pages/AuditLogPage', () => pageStub('audit'));
vi.mock('../src/pages/ExportDataPage', () => pageStub('export-data'));
vi.mock('../src/pages/VerifyEmailPage', () => pageStub('verify-email'));
vi.mock('../src/pages/ResetPasswordPage', () => pageStub('reset-password'));
vi.mock('../src/pages/UnlockAccountPage', () => pageStub('unlock-account'));
vi.mock('../src/pages/NotFoundPage', () => pageStub('not-found'));

loadBeforeTests(() => import('../src/App'));

async function renderAppAt(path: string): Promise<void> {
  window.history.pushState({}, '', path);
  const { App } = await import('../src/App');
  render(createElement(App));
}

describe('App resume gating', () => {
  it('renders the routes immediately when there is no hint', async () => {
    await renderAppAt('/login');
    expect(await screen.findByTestId('page-login')).toBeInTheDocument();
    expect(mockRefreshTokenApi).not.toHaveBeenCalled();
  });

  it('gates on a hint, then lands on the Unlock screen after a successful resume', async () => {
    setHint();
    mockRefreshTokenApi.mockImplementation(() => refreshOk());
    mockGetProfileApi.mockResolvedValue(profileOk());

    await renderAppAt('/vault');

    expect(await screen.findByTestId('unlock-screen')).toBeInTheDocument();
    expect(screen.queryByTestId('page-login')).not.toBeInTheDocument();
    expect(getHint()).toBe('1');
    expect(useAuthStore.getState().vaultKey).toBeNull();
  });

  it('gates on a hint, then lands on the login screen and clears the hint on a 401', async () => {
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError(401));

    await renderAppAt('/vault');

    expect(await screen.findByTestId('page-login')).toBeInTheDocument();
    expect(screen.queryByTestId('unlock-screen')).not.toBeInTheDocument();
    expect(getHint()).toBeNull();
  });

  it('lands on the login screen but KEEPS the hint on a transient network failure', async () => {
    setHint();
    mockRefreshTokenApi.mockRejectedValue(axiosError());

    await renderAppAt('/vault');

    expect(await screen.findByTestId('page-login')).toBeInTheDocument();
    expect(getHint()).toBe('1');
  });

  it('does not settle the render state after the app unmounts mid-resume', async () => {
    setHint();
    let resolveRefresh: (value: unknown) => void = () => undefined;
    mockRefreshTokenApi.mockReturnValue(
      new Promise((resolve) => {
        resolveRefresh = resolve;
      }),
    );
    mockGetProfileApi.mockResolvedValue(profileOk());

    window.history.pushState({}, '', '/vault');
    const { App } = await import('../src/App');
    const { unmount } = render(createElement(App));

    // The loading state is shown while the resume is in flight.
    expect(useAuthStore.getState().isAuthenticated).toBe(false);

    // Unmount before the resume settles, then let it finish. The guarded
    // `finally` must not call setState on the unmounted component (no throw).
    unmount();
    resolveRefresh(refreshOk());
    await waitFor(() => {
      expect(mockGetProfileApi).toHaveBeenCalled();
    });
  });
});
