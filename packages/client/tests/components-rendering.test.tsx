/**
 * Rendering tests for untested components.
 *
 * Covers:
 * 1 - NotFoundPage (static rendering, link target)
 * 2 - ProtectedRoute (redirect, unlock, children)
 * 3 - OnboardingGuide (visibility, step navigation, close)
 * 4 - AppLayout (nav links, user email, lock/logout buttons, degraded storage)
 * 5 - FolderRail (All Items, Favorites, Trash, type filters, New Folder dialog)
 * 6 - VaultItemDetail (item name, action buttons, type-specific fields)
 * 7 - VaultList (empty state, item rendering, loading skeleton)
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { AxiosError, AxiosHeaders } from 'axios';
import React from 'react';

// ---------------------------------------------------------------------------
// Polyfill matchMedia for jsdom
// ---------------------------------------------------------------------------

vi.hoisted(() => {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  });
});

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    deriveKeys: vi.fn(),
    getAuthHash: vi.fn(),
    generateVaultKey: vi.fn(),
    encryptVaultKey: vi.fn(),
    decryptVaultKey: vi.fn(),
    encryptData: vi.fn(),
    decryptData: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/api/authApi', () => ({
  registerApi: vi.fn(),
  loginApi: vi.fn(),
  login2faApi: vi.fn(),
  logoutApi: vi.fn(),
  lockApi: vi.fn().mockResolvedValue({ data: { success: true } }),
  refreshTokenApi: vi.fn(),
}));

vi.mock('../src/services/api/vaultApi', () => ({
  listItemsApi: vi.fn(),
  createItemApi: vi.fn(),
  updateItemApi: vi.fn(),
  deleteItemApi: vi.fn(),
  permanentDeleteApi: vi.fn(),
  emptyTrashApi: vi.fn(),
  restoreItemApi: vi.fn(),
  listFoldersApi: vi.fn(),
  createFolderApi: vi.fn(),
  updateFolderApi: vi.fn(),
  deleteFolderApi: vi.fn(),
  listTrashApi: vi.fn(),
  reorderFolderApi: vi.fn(),
  bulkDeleteApi: vi.fn(),
  bulkMoveApi: vi.fn(),
}));

vi.mock('../src/services/api/userApi', () => ({
  getProfileApi: vi.fn(),
  updateSettingsApi: vi.fn(),
}));

// AppLayout asks the public config whether this server has a document store
// before it can decide whether the Documents entry exists. Left PENDING here:
// none of these tests is about that entry, and an answer arriving after a
// synchronous assertion is an un-awaited state update React rightly complains
// about. `getFileEncryptionMaxBytes` keeps its real contract of never rejecting.
vi.mock('../src/services/api/configApi', () => ({
  getFileEncryptionMaxBytes: vi.fn().mockResolvedValue(100 * 1024 * 1024),
  getDocumentsConfig: vi.fn(() => new Promise(() => undefined)),
  getCustomFieldsLimit: () => Promise.resolve(30),
  cachedCustomFieldsLimitValue: () => null,
  readCustomFieldsLimitFresh: () => Promise.resolve(30),
}));

vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  // Spread the real module so exports it grows (the error class, the
  // classifier) stay real; only the IndexedDB-backed singleton is faked.
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    setUser: vi.fn().mockResolvedValue(undefined),
    cacheItems: vi.fn().mockResolvedValue(undefined),
    cacheFolders: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    getCachedFolders: vi.fn().mockResolvedValue([]),
    clear: vi.fn().mockResolvedValue(undefined),
  },
}));

// These suites test the shell, not its release notes: the status read stays
// pending, as on a slow network, so the release-notes host never settles after a
// test's synchronous assertions, outside act(...).
vi.mock('../src/services/api/releaseStatusApi', async (importActual) => ({
  ...(await importActual<typeof import('../src/services/api/releaseStatusApi')>()),
  getReleaseStatusApi: () => new Promise<never>(() => {}),
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    interceptors: {
      request: { use: vi.fn() },
      response: { use: vi.fn() },
    },
    defaults: { headers: { common: {} } },
  },
}));

vi.mock('../src/hooks/useUserSettings', () => ({
  useUserSettings: vi.fn().mockReturnValue({
    autoLockTimeout: 15,
    clipboardClearTimeout: 30,
    theme: 'system',
  }),
  clearSettingsCache: vi.fn(),
}));

vi.mock('../src/hooks/useAutoLock', () => ({
  useAutoLock: vi.fn(),
}));

// The real hook probes `/api/v1/health` on mount and applies the result
// asynchronously, which lands as an un-acted state update after every
// synchronous assertion below. It has its own suite
// (`tests/useConnectionStatus.test.tsx`); here it is a fixed input, as it
// already is in the other layout suites.
vi.mock('../src/hooks/useConnectionStatus', () => ({
  useConnectionStatus: () => ({ isOnline: true }),
}));

vi.mock('../src/hooks/useKeyboardShortcuts', () => ({
  useKeyboardShortcuts: vi.fn(),
}));

vi.mock('../src/hooks/useClipboardCountdown', () => ({
  useClipboardCountdown: vi.fn().mockReturnValue({
    startCountdown: vi.fn(),
    stopCountdown: vi.fn(),
  }),
}));

vi.mock('../src/components/ui/Toast', () => ({
  useToast: vi.fn().mockReturnValue({
    toast: vi.fn(),
    dismiss: vi.fn(),
    update: vi.fn(),
  }),
  ToastProvider: ({ children }: { children: React.ReactNode }) =>
    React.createElement(React.Fragment, null, children),
  Toaster: () => null,
}));

vi.mock('@hvault/shared', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('@hvault/shared');
  return {
    ...actual,
    KDF_ITERATIONS: 600_000,
    KDF_ALGORITHM: 'PBKDF2',
    ENCRYPTION_VERSION: 1,
  };
});

// Mock react-window — VaultList imports `List` (not FixedSizeList)
vi.mock('react-window', () => ({
  List: ({
    rowComponent: RowComponent,
    rowCount,
    rowHeight,
    rowProps,
  }: {
    rowComponent: React.ComponentType<Record<string, unknown>>;
    rowCount: number;
    rowHeight: number;
    rowProps: Record<string, unknown>;
  }) => {
    const items = [];
    for (let i = 0; i < Math.min(rowCount, 20); i++) {
      items.push(
        React.createElement(RowComponent, {
          key: i,
          index: i,
          style: { height: rowHeight },
          ...rowProps,
        }),
      );
    }
    return React.createElement('div', { role: 'list', 'data-testid': 'virtual-list' }, ...items);
  },
}));

// Mock the LAZY LOADER as well as the library, delegating to whatever this file
// mocked `zxcvbn` to be. `lazyZxcvbn` caches the resolved library in a
// module-level binding, and the pages that gate on strength call `getZxcvbn()`
// from both a mount effect and a submit handler — two concurrent cold dynamic
// imports racing for one cache slot, where a win by the unmocked module makes
// every later assertion in the file score against the REAL zxcvbn. Order used to
// hide it; `sequence.shuffle` does not.
vi.mock('../src/lib/lazyZxcvbn', async () => {
  const zxcvbn = await import('zxcvbn');
  return { getZxcvbn: () => Promise.resolve(zxcvbn.default) };
});

vi.mock('zxcvbn', () => ({
  default: () => ({ score: 3, feedback: { warning: '', suggestions: [] } }),
}));

// Mock UnlockScreen so ProtectedRoute tests don't pull in the real component
vi.mock('../src/components/auth/UnlockScreen', () => ({
  UnlockScreen: () =>
    React.createElement('div', { 'data-testid': 'unlock-screen' }, 'Unlock Screen'),
}));

// Mock react-markdown for VaultItemDetail
vi.mock('react-markdown', () => ({
  default: ({ children }: { children: string }) =>
    React.createElement('div', { 'data-testid': 'markdown-content' }, children),
}));

// Mock OnboardingGuide for AppLayout tests to avoid interference
// (We test OnboardingGuide separately.)
vi.mock('../src/components/layout/OnboardingGuide', () => ({
  OnboardingGuide: () => null,
}));

// ---------------------------------------------------------------------------
// Store imports (AFTER mocks)
// ---------------------------------------------------------------------------

import { useAuthStore } from '../src/stores/authStore';
import { useVaultStore } from '../src/stores/vaultStore';
import { useUIStore } from '../src/stores/uiStore';
import { isStorageDegraded } from '../src/stores/encryptedStorage';

// ---------------------------------------------------------------------------
// Component imports
// ---------------------------------------------------------------------------

import NotFoundPage from '../src/pages/NotFoundPage';
import { ProtectedRoute } from '../src/components/layout/ProtectedRoute';
import { PublicOnlyRoute } from '../src/components/layout/PublicOnlyRoute';
import { AppLayout } from '../src/components/layout/AppLayout';
import { FolderRail } from '../src/components/folders/FolderRail';
import { useVaultFolderScope } from '../src/hooks/useVaultFolderScope';
import { VaultItemDetail } from '../src/components/vault/VaultItemDetail';
import { VaultList } from '../src/components/vault/VaultList';
import { loadBeforeTests } from './support/loadBeforeTests';

/**
 * The shared rail, bound to the VAULT scope — which is what every case below is
 * about. `FolderRail` now renders on `/vault` and on `/documents`, and takes the
 * counts, the active filter and the selection callbacks as a `scope` prop; this
 * binding supplies the vault's, so each assertion still runs against the real
 * `useVaultStore` exactly as it did when the component read it directly.
 */
function VaultRail(props: { className?: string; onClose?: () => void }) {
  return <FolderRail scope={useVaultFolderScope()} {...props} />;
}

// Import OnboardingGuide from the REAL module (unmock for its own tests)
// We use a dynamic import trick: import the actual component for standalone tests
// and define a helper that renders the real implementation.

// The guide's dialog is fetched on demand, so its code is ready before the first test.
loadBeforeTests(() => import('../src/components/layout/OnboardingGuideDialog'));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function renderWithRouter(ui: React.ReactElement, { route = '/' } = {}) {
  return render(<MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>);
}

function makeDecryptedItem(
  overrides: Partial<{
    id: string;
    name: string;
    itemType: 'login' | 'secret' | 'note' | 'card' | 'identity';
    favorite: boolean;
    tags: string[];
    folderId: string;
    data: Record<string, unknown>;
  }> = {},
) {
  const now = new Date().toISOString();
  const id = overrides.id ?? 'item-1';
  return {
    id,
    itemType: overrides.itemType ?? ('login' as const),
    name: overrides.name ?? 'Test Item',
    favorite: overrides.favorite ?? false,
    tags: overrides.tags ?? [],
    folderId: overrides.folderId,
    data: overrides.data ?? {
      username: 'user@example.com',
      password: 'secret123',
      uris: [{ uri: 'https://example.com', match: 'domain' }],
      totp: '',
      notes: '',
      customFields: [],
    },
    createdAt: now,
    updatedAt: now,
    _raw: {
      _id: id,
      userId: 'u1',
      itemType: overrides.itemType ?? 'login',
      encryptedData: 'enc',
      dataIv: 'iv',
      dataTag: 'tag',
      encryptedName: 'enc',
      nameIv: 'iv',
      nameTag: 'tag',
      tags: overrides.tags ?? [],
      favorite: overrides.favorite ?? false,
      passwordHistory: [],
      createdAt: now,
      updatedAt: now,
    },
  };
}

// ==========================================================================
// 1 - NotFoundPage
// ==========================================================================

describe('NotFoundPage', () => {
  it('renders the 404 heading', () => {
    renderWithRouter(<NotFoundPage />);
    expect(screen.getByText('404')).toBeInTheDocument();
  });

  it('renders the "Page Not Found" text', () => {
    renderWithRouter(<NotFoundPage />);
    expect(screen.getByText('Page Not Found')).toBeInTheDocument();
  });

  it('renders a description message', () => {
    renderWithRouter(<NotFoundPage />);
    expect(
      screen.getByText('The page you are looking for does not exist or has been moved.'),
    ).toBeInTheDocument();
  });

  it('has a link pointing to /login with "Back to Login" text when unauthenticated', () => {
    useAuthStore.setState({ isAuthenticated: false });
    renderWithRouter(<NotFoundPage />);
    const link = screen.getByRole('link', { name: /back to login/i });
    expect(link).toBeInTheDocument();
    expect(link).toHaveAttribute('href', '/login');
  });

  it('has a link pointing to /vault with "Back to Vault" text when authenticated', () => {
    useAuthStore.setState({ isAuthenticated: true });
    renderWithRouter(<NotFoundPage />);
    const link = screen.getByRole('link', { name: /back to vault/i });
    expect(link).toBeInTheDocument();
    expect(link).toHaveAttribute('href', '/vault');
  });
});

// ==========================================================================
// 2 - ProtectedRoute
// ==========================================================================

/**
 * A genuine AxiosError carrying an HTTP status, as `isSessionGone` demands.
 * `services/auth/sessionFailure.ts` classifies with axios' `isAxiosError`, so a
 * plain `Error` is transient by construction and can never drive a logout.
 */
function axiosStatusError(status: number): AxiosError {
  const error = new AxiosError(`Request failed with status code ${status}`);
  error.response = {
    status,
    statusText: '',
    data: {},
    headers: new AxiosHeaders(),
    config: { headers: new AxiosHeaders() },
  };
  return error;
}

describe('ProtectedRoute', () => {
  beforeEach(() => {
    useAuthStore.setState({
      accessToken: null,
      user: null,
      isAuthenticated: false,
      isLocked: false,
      vaultKey: null,
      mek: null,
      encryptedVaultKeyData: null,
      twoFactorRequired: false,
      tempToken: null,
    });
  });

  it('redirects to /login when not authenticated', () => {
    useAuthStore.setState({ isAuthenticated: false, isLocked: false });

    render(
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route
            path="/vault"
            element={
              <ProtectedRoute>
                <div>Protected Content</div>
              </ProtectedRoute>
            }
          />
          <Route path="/login" element={<div>Login Page</div>} />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.getByText('Login Page')).toBeInTheDocument();
    expect(screen.queryByText('Protected Content')).not.toBeInTheDocument();
  });

  it('shows UnlockScreen when authenticated but locked', () => {
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: true,
      user: { userId: 'u1', email: 'test@example.com' },
    });

    render(
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route
            path="/vault"
            element={
              <ProtectedRoute>
                <div>Protected Content</div>
              </ProtectedRoute>
            }
          />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.getByTestId('unlock-screen')).toBeInTheDocument();
    expect(screen.queryByText('Protected Content')).not.toBeInTheDocument();
  });

  it('renders children when authenticated and not locked', () => {
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      accessToken: 'mock-token',
      user: { userId: 'u1', email: 'test@example.com' },
    });

    render(
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route
            path="/vault"
            element={
              <ProtectedRoute>
                <div>Protected Content</div>
              </ProtectedRoute>
            }
          />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.getByText('Protected Content')).toBeInTheDocument();
  });

  it('renders Outlet when no children are provided', () => {
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      accessToken: 'mock-token',
      user: { userId: 'u1', email: 'test@example.com' },
    });

    render(
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route element={<ProtectedRoute />}>
            <Route path="/vault" element={<div>Outlet Content</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.getByText('Outlet Content')).toBeInTheDocument();
  });

  it('shows loading state and refreshes token when authenticated without accessToken', async () => {
    const { refreshTokenApi } = await import('../src/services/api/authApi');
    // `refreshTokenApi` resolves to the access token itself; storing it in the
    // auth store is `performTokenRefresh`'s job, not the caller's.
    vi.mocked(refreshTokenApi).mockResolvedValueOnce('new-token');

    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      accessToken: null,
      user: { userId: 'u1', email: 'test@example.com' },
    });

    const { container } = render(
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route
            path="/vault"
            element={
              <ProtectedRoute>
                <div>Protected Content</div>
              </ProtectedRoute>
            }
          />
        </Routes>
      </MemoryRouter>,
    );

    // Should show loading spinner initially
    expect(container.querySelector('.animate-spin')).toBeTruthy();
    expect(refreshTokenApi).toHaveBeenCalled();

    // Let the async refresh settle inside act() so the post-resolution state
    // updates (setAccessToken + setIsRefreshing) are flushed and the protected
    // children render -- otherwise the update lands outside act() and React
    // warns about an un-wrapped update after the test completes.
    await screen.findByText('Protected Content');
  });

  it('logs out when the server authoritatively rejects the refresh token (401)', async () => {
    const { refreshTokenApi } = await import('../src/services/api/authApi');
    // Only a 401/403 proves the session is gone. `isSessionGone` runs the error
    // through axios' own `isAxiosError`, so this must be a real AxiosError with a
    // response status -- a bare `new Error()` is (correctly) classified transient.
    vi.mocked(refreshTokenApi).mockRejectedValueOnce(axiosStatusError(401));

    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      accessToken: null,
      user: { userId: 'u1', email: 'test@example.com' },
    });

    render(
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route
            path="/vault"
            element={
              <ProtectedRoute>
                <div>Protected Content</div>
              </ProtectedRoute>
            }
          />
          <Route path="/login" element={<div>Login Page</div>} />
        </Routes>
      </MemoryRouter>,
    );

    // The refresh fails and triggers logout
    expect(refreshTokenApi).toHaveBeenCalled();

    // Await the resulting logout + redirect so the floating async (which clears
    // auth state and calls offlineCache.setUser during teardown) settles inside
    // act() and the navigation to /login completes before the test ends.
    await screen.findByText('Login Page');
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  // This test replaces one that asserted "any refresh failure logs out". That
  // rule was the defect: `logout()` is not a local teardown, it POSTs
  // /auth/logout and DELETES a refresh token that was still valid, so a dropped
  // connection permanently destroyed a session with days left on it.
  it('keeps the session and offers a retry when the refresh fails transiently', async () => {
    const { refreshTokenApi } = await import('../src/services/api/authApi');
    const offline = new AxiosError('Network Error');
    vi.mocked(refreshTokenApi).mockRejectedValueOnce(offline);

    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      accessToken: null,
      user: { userId: 'u1', email: 'test@example.com' },
    });

    render(
      <MemoryRouter initialEntries={['/vault']}>
        <Routes>
          <Route
            path="/vault"
            element={
              <ProtectedRoute>
                <div>Protected Content</div>
              </ProtectedRoute>
            }
          />
          <Route path="/login" element={<div>Login Page</div>} />
        </Routes>
      </MemoryRouter>,
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not reach the server');
    // No logout, no redirect: the session is untouched.
    expect(screen.queryByText('Login Page')).not.toBeInTheDocument();
    expect(useAuthStore.getState().isAuthenticated).toBe(true);

    // "Try again" re-runs the refresh; on success the protected children render.
    // Counted relative to the calls already on the shared module mock rather than
    // absolutely, so this stays honest whatever else in the file refreshed.
    const callsBeforeRetry = vi.mocked(refreshTokenApi).mock.calls.length;
    vi.mocked(refreshTokenApi).mockResolvedValueOnce('new-token');
    fireEvent.click(screen.getByRole('button', { name: /try again/i }));

    await screen.findByText('Protected Content');
    expect(vi.mocked(refreshTokenApi).mock.calls.length).toBe(callsBeforeRetry + 1);
  });
});

// ==========================================================================
// 3 - OnboardingGuide
// ==========================================================================

// For OnboardingGuide we need to import the REAL implementation (not the mock
// used by AppLayout). We dynamically require it to bypass the module-level mock.
describe('OnboardingGuide', () => {
  let OnboardingGuideReal: React.ComponentType;

  beforeEach(async () => {
    localStorage.clear();
    // Use importActual to get the real module instead of the mock
    const mod = await vi.importActual<{ OnboardingGuide: React.ComponentType }>(
      '../src/components/layout/OnboardingGuide',
    );
    OnboardingGuideReal = mod.OnboardingGuide;
  });

  it('shows the first step on first visit (no localStorage flag)', async () => {
    render(<OnboardingGuideReal />);
    expect(await screen.findByText('Welcome to H-Vault')).toBeInTheDocument();
  });

  it('does not show when localStorage flag is already set', async () => {
    localStorage.setItem('hvault_onboarding_completed', 'true');
    render(<OnboardingGuideReal />);
    // A guide on its way would be on screen after this.
    await act(async () => {
      await import('../src/components/layout/OnboardingGuideDialog');
    });
    expect(screen.queryByText('Welcome to H-Vault')).not.toBeInTheDocument();
  });

  it('navigates to the next step when Next is clicked', async () => {
    render(<OnboardingGuideReal />);
    expect(await screen.findByText('Welcome to H-Vault')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Next'));
    expect(screen.getByText('Zero-Knowledge Architecture')).toBeInTheDocument();
  });

  it('says what a copied database does not give away, and promises no safety from a hostile server', async () => {
    render(<OnboardingGuideReal />);
    fireEvent.click(await screen.findByText('Next'));

    const promise = screen.getByText(/^Your entries are encrypted and decrypted/).textContent;
    // The database also holds the vault key locked under the backup password, if there is one.
    expect(promise).toContain(
      'copies its database cannot read them without your master password, or your backup password if you have set up encrypted backups.',
    );
    // Such a server also delivers the app, so the vault is not safe from it. And it stores
    // tags and dates readable, so it does see some unencrypted data.
    expect(promise).not.toMatch(/compromised|remains secure|unencrypted data/);
  });

  it('names the one way back from a lost master password', async () => {
    render(<OnboardingGuideReal />);
    fireEvent.click(await screen.findByText('Next'));
    fireEvent.click(screen.getByText('Next'));

    expect(screen.getByText(/^Your master password is the key/)).toHaveTextContent(
      'it never leaves your device. If you lose it, your data cannot be recovered, unless you have already set up encrypted backups and still know the backup password.',
    );
  });

  it('navigates back when Back is clicked', async () => {
    render(<OnboardingGuideReal />);
    // Go forward
    fireEvent.click(await screen.findByText('Next'));
    expect(screen.getByText('Zero-Knowledge Architecture')).toBeInTheDocument();

    // Go back
    fireEvent.click(screen.getByText('Back'));
    expect(screen.getByText('Welcome to H-Vault')).toBeInTheDocument();
  });

  it('closes and sets localStorage flag when Close is clicked', async () => {
    render(<OnboardingGuideReal />);
    expect(await screen.findByText('Welcome to H-Vault')).toBeInTheDocument();

    const closeButton = screen.getByLabelText('Close onboarding');
    fireEvent.click(closeButton);

    expect(screen.queryByText('Welcome to H-Vault')).not.toBeInTheDocument();
    expect(localStorage.getItem('hvault_onboarding_completed')).toBe('true');
  });

  it('walks through its five steps, with no way back from the first', async () => {
    render(<OnboardingGuideReal />);
    const title = () => screen.getByRole('heading', { level: 2 }).textContent;

    expect(await screen.findByText('Welcome to H-Vault')).toBeInTheDocument();
    expect(screen.getByText('Back')).toBeDisabled();
    const seen = [title()];
    for (let i = 0; i < 4; i++) {
      fireEvent.click(screen.getByText('Next'));
      seen.push(title());
      expect(screen.getByText('Back')).toBeEnabled();
    }

    expect(seen).toEqual([
      'Welcome to H-Vault',
      'Zero-Knowledge Architecture',
      'Your Master Password',
      'Auto-Lock Protection',
      "You're All Set!",
    ]);
    expect(screen.queryByText('Next')).not.toBeInTheDocument();
    expect(localStorage.getItem('hvault_onboarding_completed')).toBeNull();
  });

  it('closes on a click beside it, not on a click inside it', async () => {
    render(<OnboardingGuideReal />);
    const dialog = await screen.findByRole('dialog', { name: 'Welcome to H-Vault' });

    fireEvent.click(dialog);
    expect(dialog).toBeInTheDocument();
    expect(localStorage.getItem('hvault_onboarding_completed')).toBeNull();

    const backdrop = dialog.parentElement;
    if (!backdrop) throw new Error('the guide has no backdrop');
    fireEvent.click(backdrop);
    expect(dialog).not.toBeInTheDocument();
    expect(localStorage.getItem('hvault_onboarding_completed')).toBe('true');
  });

  it('shows "Get Started" on the last step and closes on click', async () => {
    render(<OnboardingGuideReal />);
    expect(await screen.findByText('Welcome to H-Vault')).toBeInTheDocument();
    // Navigate to the last step (5 steps total: indices 0-4)
    for (let i = 0; i < 4; i++) {
      fireEvent.click(screen.getByText(i < 3 ? 'Next' : 'Next'));
    }
    expect(screen.getByText("You're All Set!")).toBeInTheDocument();
    expect(screen.getByText('Get Started')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Get Started'));
    expect(screen.queryByText("You're All Set!")).not.toBeInTheDocument();
    expect(localStorage.getItem('hvault_onboarding_completed')).toBe('true');
  });
});

// ==========================================================================
// 4 - AppLayout
// ==========================================================================

describe('AppLayout', () => {
  beforeEach(() => {
    localStorage.clear();
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      user: { userId: 'u1', email: 'test@example.com' },
      accessToken: 'token',
      vaultKey: null,
      mek: null,
    });
    vi.mocked(isStorageDegraded).mockReturnValue(false);
  });

  function renderAppLayout(route = '/vault') {
    return render(
      <MemoryRouter initialEntries={[route]}>
        <Routes>
          <Route element={<AppLayout />}>
            <Route path="/vault" element={<div>Vault Content</div>} />
            <Route path="/generator" element={<div>Generator Content</div>} />
            <Route path="/settings" element={<div>Settings Content</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );
  }

  it('renders navigation links', () => {
    renderAppLayout();

    expect(screen.getByText('Vault')).toBeInTheDocument();
    expect(screen.getByText('Password Generator')).toBeInTheDocument();
    expect(screen.getByText('Vault Health')).toBeInTheDocument();
    expect(screen.getByText('Settings')).toBeInTheDocument();
  });

  it('displays the user email exactly once', () => {
    renderAppLayout();

    const emailElements = screen.getAllByText('test@example.com');
    expect(emailElements).toHaveLength(1);
  });

  it('renders the Lock Vault button', () => {
    renderAppLayout();
    expect(screen.getByText('Lock Vault')).toBeInTheDocument();
  });

  it('renders the Logout button', () => {
    renderAppLayout();
    expect(screen.getByText('Logout')).toBeInTheDocument();
  });

  it('shows the online indicator by default', () => {
    renderAppLayout();
    expect(screen.getByText('Online')).toBeInTheDocument();
  });

  it('shows degraded storage warning when isStorageDegraded returns true', () => {
    vi.mocked(isStorageDegraded).mockReturnValue(true);
    renderAppLayout();
    expect(screen.getByText(/does not support secure storage/i)).toBeInTheDocument();
  });

  it('does not show degraded storage warning when isStorageDegraded returns false', () => {
    vi.mocked(isStorageDegraded).mockReturnValue(false);
    renderAppLayout();
    expect(screen.queryByText(/does not support secure storage/i)).not.toBeInTheDocument();
  });

  it('renders the Outlet child content', () => {
    renderAppLayout('/vault');
    expect(screen.getByText('Vault Content')).toBeInTheDocument();
  });

  // -----------------------------------------------------------------------
  // Collapsible sidebar
  // -----------------------------------------------------------------------

  describe('Collapsible sidebar', () => {
    beforeEach(() => {
      useUIStore.setState({ sidebarCollapsed: false });
    });

    it('renders the sidebar collapse toggle button with correct aria-label', () => {
      renderAppLayout();
      const toggleBtn = screen.getByLabelText('Collapse sidebar');
      expect(toggleBtn).toBeInTheDocument();
    });

    it('hides navigation labels when sidebar is collapsed', () => {
      useUIStore.setState({ sidebarCollapsed: true });
      renderAppLayout();

      // When collapsed and not hovered, labels have opacity-0 class
      const vaultLabel = screen.getByText('Vault');
      expect(vaultLabel.className).toContain('opacity-0');
      const generatorLabel = screen.getByText('Password Generator');
      expect(generatorLabel.className).toContain('opacity-0');
      const settingsLabel = screen.getByText('Settings');
      expect(settingsLabel.className).toContain('opacity-0');
    });

    it('hides user email when sidebar is collapsed', () => {
      useUIStore.setState({ sidebarCollapsed: true });
      renderAppLayout();

      const emailContainer = screen
        .getByText('test@example.com')
        .closest('div[class*="transition-opacity"]')!;
      expect(emailContainer.className).toContain('opacity-0');
    });

    it('hides Lock Vault and Logout text labels when sidebar is collapsed', () => {
      useUIStore.setState({ sidebarCollapsed: true });
      renderAppLayout();

      // Button text is visually hidden with opacity-0 when collapsed
      const lockLabel = screen.getByText('Lock Vault');
      expect(lockLabel.className).toContain('opacity-0');
      const logoutLabel = screen.getByText('Logout');
      expect(logoutLabel.className).toContain('opacity-0');
    });

    it('shows Expand sidebar label when sidebar is collapsed', () => {
      useUIStore.setState({ sidebarCollapsed: true });
      renderAppLayout();

      const expandBtn = screen.getByLabelText('Expand sidebar');
      expect(expandBtn).toBeInTheDocument();
    });

    it('toggles sidebar collapsed state when toggle button is clicked', () => {
      renderAppLayout();

      expect(useUIStore.getState().sidebarCollapsed).toBe(false);

      const toggleBtn = screen.getByLabelText('Collapse sidebar');
      fireEvent.click(toggleBtn);

      expect(useUIStore.getState().sidebarCollapsed).toBe(true);
    });

    it('shows navigation labels when sidebar is expanded (not collapsed)', () => {
      useUIStore.setState({ sidebarCollapsed: false });
      renderAppLayout();

      expect(screen.getByText('Vault')).toBeInTheDocument();
      expect(screen.getByText('Password Generator')).toBeInTheDocument();
      expect(screen.getByText('Settings')).toBeInTheDocument();
      expect(screen.getByText('Lock Vault')).toBeInTheDocument();
      expect(screen.getByText('Logout')).toBeInTheDocument();
    });

    it('shows H-Vault branding text when sidebar is expanded', () => {
      useUIStore.setState({ sidebarCollapsed: false });
      renderAppLayout();

      expect(screen.getByText('H-Vault')).toBeInTheDocument();
    });

    it('hides H-Vault branding text when sidebar is collapsed', () => {
      useUIStore.setState({ sidebarCollapsed: true });
      renderAppLayout();

      const branding = screen.getByText('H-Vault');
      expect(branding.className).toContain('opacity-0');
    });

    it('expands sidebar temporarily on hover when collapsed', () => {
      useUIStore.setState({ sidebarCollapsed: true });
      renderAppLayout();

      // Before hover: labels have opacity-0
      const vaultLabel = screen.getByText('Vault');
      expect(vaultLabel.className).toContain('opacity-0');

      // Simulate mouseEnter on the sidebar
      const sidebar = screen.getByLabelText('Expand sidebar').closest('header')!;
      fireEvent.mouseEnter(sidebar);

      // After hover: labels should have opacity-100
      expect(vaultLabel.className).toContain('opacity-100');
      const generatorLabel = screen.getByText('Password Generator');
      expect(generatorLabel.className).toContain('opacity-100');
    });

    it('collapses sidebar again on mouseLeave when collapsed mode is on', () => {
      useUIStore.setState({ sidebarCollapsed: true });
      renderAppLayout();

      const sidebar = screen.getByLabelText('Expand sidebar').closest('header')!;
      const vaultLabel = screen.getByText('Vault');

      // Hover to expand
      fireEvent.mouseEnter(sidebar);
      expect(vaultLabel.className).toContain('opacity-100');

      // Leave to collapse again
      fireEvent.mouseLeave(sidebar);
      expect(vaultLabel.className).toContain('opacity-0');
    });

    it('shows Online indicator text only when expanded', () => {
      useUIStore.setState({ sidebarCollapsed: false });
      renderAppLayout();

      const onlineText = screen.getByText('Online');
      expect(onlineText.className).toContain('opacity-100');

      // Toggle to collapsed
      fireEvent.click(screen.getByLabelText('Collapse sidebar'));
      expect(onlineText.className).toContain('opacity-0');
    });
  });
});

// ==========================================================================
// 5 - FolderRail
// ==========================================================================

describe('FolderRail', () => {
  beforeEach(() => {
    useVaultStore.setState({
      items: [],
      trashItems: [],
      folders: [],
      selectedFolder: null,
      selectedType: null,
      showFavorites: false,
      showTrash: false,
      searchQuery: '',
      sortBy: 'name',
      sortOrder: 'asc',
      loading: false,
      itemsLoading: false,
      trashLoading: false,
    });
  });

  it('renders "All Items" button', () => {
    renderWithRouter(<VaultRail />);
    expect(screen.getByText('All Items')).toBeInTheDocument();
  });

  it('renders "Favorites" button', () => {
    renderWithRouter(<VaultRail />);
    expect(screen.getByText('Favorites')).toBeInTheDocument();
  });

  it('renders "Trash" button', () => {
    renderWithRouter(<VaultRail />);
    expect(screen.getByText('Trash')).toBeInTheDocument();
  });

  it('renders type filter buttons', () => {
    renderWithRouter(<VaultRail />);
    expect(screen.getByText('Logins')).toBeInTheDocument();
    expect(screen.getByText('Secrets')).toBeInTheDocument();
    expect(screen.getByText('Notes')).toBeInTheDocument();
    expect(screen.getByText('Cards')).toBeInTheDocument();
    expect(screen.getByText('Identities')).toBeInTheDocument();
  });

  it('renders "Folders" heading and "Create folder" button', () => {
    renderWithRouter(<VaultRail />);
    expect(screen.getByText('Folders')).toBeInTheDocument();
    expect(screen.getByLabelText('Create folder')).toBeInTheDocument();
  });

  it('shows "No folders yet" when there are no folders', () => {
    renderWithRouter(<VaultRail />);
    expect(screen.getByText('No folders yet')).toBeInTheDocument();
  });

  it('opens the "New Folder" dialog when the create button is clicked', () => {
    renderWithRouter(<VaultRail />);

    fireEvent.click(screen.getByLabelText('Create folder'));

    // The dialog's title continues the page outline: one level below the page h1.
    expect(screen.getByRole('heading', { level: 2, name: 'New Folder' })).toBeInTheDocument();
    expect(screen.getByPlaceholderText('Folder name')).toBeInTheDocument();
    expect(screen.getByText('Create')).toBeInTheDocument();
    expect(screen.getByText('Cancel')).toBeInTheDocument();
  });

  it('renders folder names when folders exist', () => {
    const now = new Date().toISOString();
    useVaultStore.setState({
      folders: [
        {
          id: 'f1',
          name: 'Work',
          sortOrder: 0,
          createdAt: now,
          updatedAt: now,
          _raw: {
            _id: 'f1',
            encryptedName: 'enc',
            nameIv: 'iv',
            nameTag: 'tag',
            sortOrder: 0,
            createdAt: now,
            updatedAt: now,
          },
        },
        {
          id: 'f2',
          name: 'Personal',
          sortOrder: 1,
          createdAt: now,
          updatedAt: now,
          _raw: {
            _id: 'f2',
            encryptedName: 'enc',
            nameIv: 'iv',
            nameTag: 'tag',
            sortOrder: 1,
            createdAt: now,
            updatedAt: now,
          },
        },
      ],
    });

    renderWithRouter(<VaultRail />);
    expect(screen.getByText('Work')).toBeInTheDocument();
    expect(screen.getByText('Personal')).toBeInTheDocument();
    expect(screen.queryByText('No folders yet')).not.toBeInTheDocument();
  });

  it('shows item counts next to type filters', () => {
    useVaultStore.setState({
      items: [
        makeDecryptedItem({ id: 'i1', itemType: 'login', name: 'Login 1' }),
        makeDecryptedItem({ id: 'i2', itemType: 'login', name: 'Login 2' }),
        makeDecryptedItem({ id: 'i3', itemType: 'note', name: 'Note 1' }),
      ] as never[],
    });

    renderWithRouter(<VaultRail />);
    // All Items count = 3
    expect(screen.getByText('3')).toBeInTheDocument();
    // Logins count = 2
    expect(screen.getByText('2')).toBeInTheDocument();
  });
});

// ==========================================================================
// 6 - VaultItemDetail
// ==========================================================================

describe('VaultItemDetail', () => {
  const onEdit = vi.fn();

  beforeEach(() => {
    onEdit.mockClear();
    useVaultStore.setState({
      items: [],
      trashItems: [],
      folders: [],
      selectedFolder: null,
      selectedType: null,
      showFavorites: false,
      showTrash: false,
    });
  });

  it('displays the item name', () => {
    const item = makeDecryptedItem({ name: 'My Login Item' });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByText('My Login Item')).toBeInTheDocument();
  });

  it('displays "Unnamed item" when name is empty', () => {
    const item = makeDecryptedItem({ name: '' });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Unnamed item')).toBeInTheDocument();
  });

  it('renders Edit, Favorite, and Delete buttons for non-trashed items', () => {
    const item = makeDecryptedItem({ name: 'Item 1' });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Edit')).toBeInTheDocument();
    expect(screen.getByText('Favorite')).toBeInTheDocument();
    expect(screen.getByText('Delete')).toBeInTheDocument();
  });

  it('renders Restore and Delete Forever buttons for trashed items', () => {
    const item = makeDecryptedItem({ name: 'Trashed Item' });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} isTrashed={true} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Restore')).toBeInTheDocument();
    expect(screen.getByText('Delete Forever')).toBeInTheDocument();
    expect(screen.queryByText('Edit')).not.toBeInTheDocument();
  });

  it('shows "Favorited" text when item is a favorite', () => {
    const item = makeDecryptedItem({ name: 'Fav Item', favorite: true });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Favorited')).toBeInTheDocument();
  });

  it('calls onEdit when Edit button is clicked', () => {
    const item = makeDecryptedItem({ name: 'Item 1' });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByText('Edit'));
    expect(onEdit).toHaveBeenCalledOnce();
  });

  it('renders login-specific fields (username label)', () => {
    const item = makeDecryptedItem({
      name: 'Login Item',
      itemType: 'login',
      data: {
        username: 'testuser',
        password: 'pass123',
        uris: [],
        totp: '',
        notes: '',
        customFields: [],
      },
    });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Username')).toBeInTheDocument();
    expect(screen.getByText('Password')).toBeInTheDocument();
  });

  it('renders note content for note items', () => {
    const item = makeDecryptedItem({
      name: 'My Note',
      itemType: 'note',
      data: {
        content: 'This is note content',
        format: 'plaintext',
      },
    });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByText('This is note content')).toBeInTheDocument();
  });

  it('renders tags when present', () => {
    const item = makeDecryptedItem({
      name: 'Tagged Item',
      tags: ['work', 'important'],
    });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByText('work')).toBeInTheDocument();
    expect(screen.getByText('important')).toBeInTheDocument();
  });

  it('renders the back to vault button', () => {
    const item = makeDecryptedItem({ name: 'Item' });

    render(
      <MemoryRouter>
        <VaultItemDetail item={item as never} onEdit={onEdit} />
      </MemoryRouter>,
    );

    expect(screen.getByLabelText('Back to vault')).toBeInTheDocument();
  });
});

// ==========================================================================
// 7 - VaultList
// ==========================================================================

describe('VaultList', () => {
  const onCreateNew = vi.fn();

  beforeEach(() => {
    onCreateNew.mockClear();
    useVaultStore.setState({
      items: [],
      trashItems: [],
      folders: [],
      selectedFolder: null,
      selectedType: null,
      showFavorites: false,
      showTrash: false,
      searchQuery: '',
      sortBy: 'name',
      sortOrder: 'asc',
      loading: false,
      itemsLoading: false,
      trashLoading: false,
    });
  });

  it('renders empty state with "No items found" when there are no items', () => {
    render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    expect(screen.getByRole('heading', { level: 2, name: 'No items found' })).toBeInTheDocument();
    expect(screen.getByText('Create Item')).toBeInTheDocument();
  });

  it('renders "Trash is empty" when in trash view with no items', () => {
    useVaultStore.setState({ showTrash: true });

    render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    expect(screen.getByRole('heading', { level: 2, name: 'Trash is empty' })).toBeInTheDocument();
  });

  it('calls onCreateNew when "Create Item" is clicked in empty state', () => {
    render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByText('Create Item'));
    expect(onCreateNew).toHaveBeenCalledOnce();
  });

  it('renders items when present', () => {
    useVaultStore.setState({
      items: [
        makeDecryptedItem({ id: 'i1', name: 'Github Login', itemType: 'login' }),
        makeDecryptedItem({ id: 'i2', name: 'API Secret', itemType: 'secret' }),
      ] as never[],
    });

    render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Github Login')).toBeInTheDocument();
    expect(screen.getByText('API Secret')).toBeInTheDocument();
  });

  it('renders type badges for items', () => {
    useVaultStore.setState({
      items: [
        makeDecryptedItem({ id: 'i1', name: 'My Login', itemType: 'login' }),
        makeDecryptedItem({ id: 'i2', name: 'My Note', itemType: 'note' }),
      ] as never[],
    });

    render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Login')).toBeInTheDocument();
    expect(screen.getByText('Note')).toBeInTheDocument();
  });

  it('shows the floating "Create new item" button when not in trash', () => {
    useVaultStore.setState({
      items: [makeDecryptedItem({ id: 'i1', name: 'Item 1' })] as never[],
    });

    render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    expect(screen.getByLabelText('Create new item')).toBeInTheDocument();
  });

  it('renders sort controls', () => {
    useVaultStore.setState({
      items: [makeDecryptedItem({ id: 'i1', name: 'Item 1' })] as never[],
    });

    render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    // Default sort is 'name' so the button should display 'Name'
    expect(screen.getByText('Name')).toBeInTheDocument();
  });

  it('shows loading skeleton when loading is true', () => {
    useVaultStore.setState({ loading: true, itemsLoading: true });

    const { container } = render(
      <MemoryRouter>
        <VaultList onCreateNew={onCreateNew} />
      </MemoryRouter>,
    );

    // The skeleton renders divs with animate-pulse class
    const pulsingElements = container.querySelectorAll('.animate-pulse');
    expect(pulsingElements.length).toBeGreaterThan(0);
  });
});

// ==========================================================================
// PublicOnlyRoute
// ==========================================================================

describe('PublicOnlyRoute', () => {
  beforeEach(() => {
    useAuthStore.setState({
      isAuthenticated: false,
      isLocked: false,
      accessToken: null,
    });
  });

  it('renders outlet for unauthenticated users', () => {
    render(
      <MemoryRouter initialEntries={['/login']}>
        <Routes>
          <Route element={<PublicOnlyRoute />}>
            <Route path="/login" element={<div data-testid="login-page">Login</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.getByTestId('login-page')).toBeInTheDocument();
  });

  it('redirects authenticated users to /vault', () => {
    useAuthStore.setState({ isAuthenticated: true, accessToken: 'token' });

    render(
      <MemoryRouter initialEntries={['/login']}>
        <Routes>
          <Route element={<PublicOnlyRoute />}>
            <Route path="/login" element={<div data-testid="login-page">Login</div>} />
          </Route>
          <Route path="/vault" element={<div data-testid="vault-page">Vault</div>} />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.queryByTestId('login-page')).not.toBeInTheDocument();
    expect(screen.getByTestId('vault-page')).toBeInTheDocument();
  });
});
