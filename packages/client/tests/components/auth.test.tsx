import { act, render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AxiosError, AxiosHeaders } from 'axios';
import { MAX_INVITATION_TOKEN_LENGTH } from '@hvault/shared';
import { LoginPage } from '../../src/components/auth/LoginPage';
import { RegisterPage } from '../../src/components/auth/RegisterPage';
import { UnlockScreen } from '../../src/components/auth/UnlockScreen';
import { useAuthStore } from '../../src/stores/authStore';
import { api, performTokenRefresh } from '../../src/services/api/client';
import { cryptoService } from '../../src/services/crypto/cryptoService';
import { loadVaultKeyFloor } from '../../src/lib/lazyVaultKeyFloor';
import { logger } from '../../src/lib/logger';
import { advanceSessionEpoch, sessionEpoch } from '../../src/lib/sessionEpoch';
import {
  StoredVaultKeyUnreadableError,
  UnlockSessionChangedError,
} from '../../src/services/auth/unlockFailures';
import { loadBeforeTests } from '../support/loadBeforeTests';

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

const mockNavigate = vi.fn();

vi.mock('react-router', async () => {
  const actual = await vi.importActual<typeof import('react-router')>('react-router');
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock('../../src/stores/authStore', () => ({
  useAuthStore: Object.assign(vi.fn(), {
    getState: vi.fn(),
    setState: vi.fn(),
  }),
}));

vi.mock('../../src/services/api/client', () => ({
  api: {
    post: vi.fn(),
    get: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
  },
  // Refreshing is now ONE exported helper rather than a POST each caller
  // hand-rolls: it holds the cross-tab lock, validates the `{ success, data }`
  // envelope and stores the token itself. It is therefore mocked as the unit it
  // has become — `api.post` here only ever sees `/auth/verify-unlock`.
  performTokenRefresh: vi.fn(),
  clearCsrfToken: vi.fn(),
}));

vi.mock('../../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    deriveKeys: vi.fn(),
    getAuthHash: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn(),
  },
}));

// The unlock screen reads the profile only when verify-unlock answered without the
// live wrapped vault key (an older instance during a rolling restart).
const mockGetProfileApi = vi.fn();
vi.mock('../../src/services/api/userApi', () => ({
  getProfileApi: (...args: unknown[]) => mockGetProfileApi(...args) as unknown,
}));

// Mock the LAZY LOADER as well as the library, delegating to whatever this file
// mocked `zxcvbn` to be.
//
// `lazyZxcvbn` caches the resolved library in a module-level binding, and
// `RegisterPage` calls `getZxcvbn()` TWICE on a cold cache — once from its mount
// effect (`RegisterPage.tsx:88`), once from the submit handler (`:105`) — with no
// microtask checkpoint between them in a synchronous test body. Two concurrent
// cold dynamic imports then race for that one cache slot, and when the unmocked
// module won it, every later test in this file scored against the REAL zxcvbn:
// '12345678' rendered 'Very weak' (real score 0) instead of the 'Weak' the scorer
// below defines (score 1). It only surfaced once `sequence.shuffle` stopped
// guaranteeing that a mount-only test warmed the cache first. Mocking the loader
// removes both the cache and the race; the `zxcvbn` mock stays so any STATIC
// import of the library is covered too.
vi.mock('../../src/lib/lazyZxcvbn', async () => {
  const zxcvbn = await import('zxcvbn');
  return { getZxcvbn: () => Promise.resolve(zxcvbn.default) };
});

// A lightweight scorer, so the tests need neither the ~400 KB dictionary nor the
// real library's exact scores.
vi.mock('zxcvbn', () => ({
  default: (password: string) => {
    let score = 0;
    if (password.length >= 8) score = 1;
    if (password.length >= 12) score = 2;
    if (password.length >= 16) score = 3;
    if (password.length >= 20) score = 4;
    return {
      score,
      feedback: {
        warning: '',
        suggestions: [],
      },
    };
  },
}));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type AuthState = ReturnType<typeof useAuthStore.getState>;

/**
 * Each test supplies only the slice of the store its component selects; the
 * remaining `AuthState` members are never touched, so the cast is the shape
 * of the mock rather than a claim about the real store.
 */
function authStateSlice(partial: Partial<AuthState>): AuthState {
  return partial as AuthState;
}

function renderWithRouter(ui: React.ReactElement) {
  return render(<MemoryRouter>{ui}</MemoryRouter>);
}

/**
 * A genuine `AxiosError` carrying an HTTP status.
 *
 * `services/auth/sessionFailure.isSessionGone` runs `axios.isAxiosError` first,
 * so a bare `new Error()` is classified as TRANSIENT and deliberately does NOT
 * end the session. Any test that expects a logout has to reject with a real 401
 * or 403 — which is the whole point of the change: a 429, a 5xx or a dropped
 * connection used to hit the same bare `catch` and destroy a session with days
 * left on it.
 */
function axiosErrorWithStatus(status: number, message = 'Request failed'): AxiosError {
  const error = new AxiosError(message);
  error.response = {
    status,
    statusText: '',
    data: { success: false, message, statusCode: status, statusText: '' },
    headers: new AxiosHeaders(),
    config: { headers: new AxiosHeaders() },
  };
  return error;
}

loadBeforeTests(loadVaultKeyFloor);

// ---------------------------------------------------------------------------
// LoginPage
// ---------------------------------------------------------------------------

describe('LoginPage', () => {
  const mockLogin = vi.fn();
  const mockVerify2fa = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();

    vi.mocked(useAuthStore).mockImplementation((selector?: (state: AuthState) => unknown) => {
      const state = authStateSlice({
        login: mockLogin,
        verify2fa: mockVerify2fa,
        twoFactorRequired: false,
      });
      return selector ? selector(state) : state;
    });

    vi.mocked(useAuthStore.getState).mockReturnValue({
      twoFactorRequired: false,
      isAuthenticated: true,
    } as unknown as ReturnType<typeof useAuthStore.getState>);
  });

  it('renders the login form with title and fields', () => {
    renderWithRouter(<LoginPage />);

    expect(screen.getByText('Welcome Back')).toBeInTheDocument();
    expect(screen.getByLabelText('Email')).toBeInTheDocument();
    expect(screen.getByLabelText('Master Password')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument();
  });

  it('renders the "Forgot password?" link', () => {
    renderWithRouter(<LoginPage />);

    expect(screen.getByText('Forgot password?')).toBeInTheDocument();
  });

  it('renders the "Create account" link', () => {
    renderWithRouter(<LoginPage />);

    expect(screen.getByText('Create account')).toBeInTheDocument();
  });

  it('shows validation errors when submitting empty form', async () => {
    renderWithRouter(<LoginPage />);

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(screen.getByText('Email is required')).toBeInTheDocument();
    });
    await waitFor(() => {
      expect(screen.getByText('Master password is required')).toBeInTheDocument();
    });
  });

  it('shows email validation error for invalid email', async () => {
    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'not-an-email' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'somepassword' },
    });

    // Use fireEvent.submit to bypass native HTML5 email validation in jsdom
    const form = screen.getByLabelText('Email').closest('form')!;
    fireEvent.submit(form);

    await waitFor(() => {
      expect(screen.getByText('Enter a valid email address')).toBeInTheDocument();
    });
  });

  it('toggles password visibility', () => {
    renderWithRouter(<LoginPage />);

    const passwordInput = screen.getByLabelText('Master Password');
    expect(passwordInput).toHaveAttribute('type', 'password');

    const toggleButton = screen.getByLabelText('Show password');
    fireEvent.click(toggleButton);

    expect(passwordInput).toHaveAttribute('type', 'text');
    expect(screen.getByLabelText('Hide password')).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText('Hide password'));
    expect(passwordInput).toHaveAttribute('type', 'password');
  });

  it('calls login with email and password on valid submit', async () => {
    mockLogin.mockResolvedValue(undefined);

    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword123' },
    });

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      // Third argument is the (default-unchecked) remember-me flag.
      expect(mockLogin).toHaveBeenCalledWith('user@example.com', 'myMasterPassword123', false);
    });
  });

  it('renders an accessible, keyboard-reachable "Remember me on this device" checkbox', () => {
    renderWithRouter(<LoginPage />);

    const checkbox = screen.getByLabelText('Remember me on this device');
    expect(checkbox).toBeInTheDocument();
    expect(checkbox).toHaveAttribute('type', 'checkbox');
    // A native checkbox input is focusable/toggleable by keyboard by default
    // (not removed from the tab order).
    expect(checkbox).not.toHaveAttribute('tabindex', '-1');
    // Defaults to unchecked (opt-in).
    expect(checkbox).not.toBeChecked();
  });

  it('shows a hint that never suggests the master password is remembered', () => {
    renderWithRouter(<LoginPage />);

    const hint = screen.getByText(/only use this on a device you trust/i);
    expect(hint).toBeInTheDocument();
    // The hint must reassure the master password is STILL required and never
    // stored — it must not promise the master password is remembered.
    expect(hint).toHaveTextContent(/master password/i);
    expect(hint).toHaveTextContent(/never stored/i);
    expect(hint.textContent ?? '').not.toMatch(/remember (your |the )?master password/i);

    // The hint is wired as the checkbox's accessible description so a screen
    // reader announces it when the control receives focus.
    const checkbox = screen.getByLabelText('Remember me on this device');
    expect(checkbox).toHaveAttribute('aria-describedby', hint.id);
  });

  it('passes rememberMe = true to login when the box is checked', async () => {
    mockLogin.mockResolvedValue(undefined);

    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword123' },
    });

    const checkbox = screen.getByLabelText('Remember me on this device');
    fireEvent.click(checkbox);
    expect(checkbox).toBeChecked();

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalledWith('user@example.com', 'myMasterPassword123', true);
    });
  });

  it('passes rememberMe = false to login when the box is left unchecked', async () => {
    mockLogin.mockResolvedValue(undefined);

    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword123' },
    });

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalledWith('user@example.com', 'myMasterPassword123', false);
    });
  });

  it('navigates to /vault after successful login when not 2FA', async () => {
    mockLogin.mockResolvedValue(undefined);
    vi.mocked(useAuthStore.getState).mockReturnValue({
      twoFactorRequired: false,
      isAuthenticated: true,
    } as unknown as ReturnType<typeof useAuthStore.getState>);

    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword123' },
    });

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/vault', { replace: true });
    });
  });

  it('does not navigate when 2FA is required after login', async () => {
    mockLogin.mockResolvedValue(undefined);
    vi.mocked(useAuthStore.getState).mockReturnValue({
      twoFactorRequired: true,
      isAuthenticated: false,
    } as unknown as ReturnType<typeof useAuthStore.getState>);

    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword123' },
    });

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalled();
    });

    expect(mockNavigate).not.toHaveBeenCalled();
  });

  it('displays an API error on login failure', async () => {
    mockLogin.mockRejectedValue(new Error('Invalid credentials'));

    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword123' },
    });

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Invalid credentials');
    });
  });

  it('displays a generic error when login throws a non-Error', async () => {
    mockLogin.mockRejectedValue('something went wrong');

    renderWithRouter(<LoginPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword123' },
    });

    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Login failed. Please try again.');
    });
  });

  // -- 2FA view --
  // These tests set up twoFactorRequired inline (not via a nested beforeEach)
  // to avoid a jsdom 28 + Vitest 4 compatibility issue where `document` can
  // become unavailable inside nested describe/beforeEach blocks.

  function setup2FA() {
    vi.mocked(useAuthStore).mockImplementation((selector?: (state: AuthState) => unknown) => {
      const state = authStateSlice({
        login: mockLogin,
        verify2fa: mockVerify2fa,
        twoFactorRequired: true,
      });
      return selector ? selector(state) : state;
    });
  }

  /** Fill all 6 OTP digit boxes by pasting `code` into the first box. */
  function fillOtpCode(code: string) {
    const inputs = screen.getAllByRole('textbox');
    fireEvent.paste(inputs[0]!, {
      clipboardData: { getData: () => code },
    });
  }

  it('renders the 2FA form when twoFactorRequired is true', () => {
    setup2FA();
    renderWithRouter(<LoginPage />);

    expect(screen.getByText('Two-Factor Authentication')).toBeInTheDocument();
    // OTP input renders a role="group" container with individual digit boxes
    expect(
      screen.getByRole('group', { name: /verification code|one-time password/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /verify/i })).toBeInTheDocument();
  });

  it('disables verify button when OTP code is incomplete', () => {
    setup2FA();
    renderWithRouter(<LoginPage />);

    // Button is disabled when fewer than 6 digits are entered
    expect(screen.getByRole('button', { name: /verify/i })).toBeDisabled();

    // Enter only 3 digits — button should still be disabled
    fillOtpCode('123');
    expect(screen.getByRole('button', { name: /verify/i })).toBeDisabled();
  });

  it('calls verify2fa and navigates on valid OTP code', async () => {
    setup2FA();
    mockVerify2fa.mockResolvedValue(undefined);

    renderWithRouter(<LoginPage />);

    fillOtpCode('123456');

    fireEvent.click(screen.getByRole('button', { name: /verify/i }));

    await waitFor(() => {
      expect(mockVerify2fa).toHaveBeenCalledWith('123456');
    });

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/vault', { replace: true });
    });
  });

  it('displays an API error on 2FA OTP failure', async () => {
    setup2FA();
    mockVerify2fa.mockRejectedValue(new Error('Invalid 2FA code'));

    renderWithRouter(<LoginPage />);

    fillOtpCode('000000');

    fireEvent.click(screen.getByRole('button', { name: /verify/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Invalid 2FA code');
    });
  });

  it('displays a generic error on 2FA OTP non-Error rejection', async () => {
    setup2FA();
    mockVerify2fa.mockRejectedValue('unknown error');

    renderWithRouter(<LoginPage />);

    fillOtpCode('123456');

    fireEvent.click(screen.getByRole('button', { name: /verify/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Invalid code. Please try again.');
    });
  });

  it('switches to backup code input and validates submission', async () => {
    setup2FA();
    mockVerify2fa.mockResolvedValue(undefined);

    renderWithRouter(<LoginPage />);

    // Switch to backup code mode
    fireEvent.click(screen.getByText('Use a backup code'));

    // Backup code input should now be visible
    expect(screen.getByLabelText('Backup Code')).toBeInTheDocument();

    // Submit with a valid backup code
    fireEvent.change(screen.getByLabelText('Backup Code'), {
      target: { value: 'abcdef1234567890' },
    });
    fireEvent.click(screen.getByRole('button', { name: /verify/i }));

    await waitFor(() => {
      expect(mockVerify2fa).toHaveBeenCalledWith('abcdef1234567890');
    });

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/vault', { replace: true });
    });
  });

  it('shows green registration success banner when navigated from register with emailSent', () => {
    render(
      <MemoryRouter
        initialEntries={[{ pathname: '/login', state: { registered: true, emailSent: true } }]}
      >
        <LoginPage />
      </MemoryRouter>,
    );

    expect(screen.getByRole('status')).toHaveTextContent(/account created/i);
    expect(screen.getByRole('status')).toHaveTextContent(/check your email/i);
  });

  it('shows yellow warning banner when registration succeeded but email failed', () => {
    render(
      <MemoryRouter
        initialEntries={[{ pathname: '/login', state: { registered: true, emailSent: false } }]}
      >
        <LoginPage />
      </MemoryRouter>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent(/could not send/i);
  });
});

// ---------------------------------------------------------------------------
// RegisterPage
// ---------------------------------------------------------------------------

describe('RegisterPage', () => {
  const mockRegister = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();

    vi.mocked(useAuthStore).mockImplementation((selector?: (state: AuthState) => unknown) => {
      const state = authStateSlice({
        register: mockRegister,
      });
      return selector ? selector(state) : state;
    });
  });

  it('renders the registration form with title and all fields', async () => {
    renderWithRouter(<RegisterPage />);
    // Settled inside `act`: `RegisterPage` loads zxcvbn lazily on mount and sets it
    // in a `.then`, which in a synchronous case lands after the body has finished
    // and outside `act(...)`. The strength meter is not what these four cases read
    // — they read the static markup — so nothing here changes but the warning.
    await act(async () => {
      await Promise.resolve();
    });

    expect(screen.getByRole('heading', { name: /create account/i })).toBeInTheDocument();
    expect(screen.getByLabelText('Email')).toBeInTheDocument();
    expect(screen.getByLabelText('Master Password')).toBeInTheDocument();
    expect(screen.getByLabelText('Confirm Master Password')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /create account/i })).toBeInTheDocument();
  });

  it('renders the "Sign in" link', async () => {
    renderWithRouter(<RegisterPage />);
    // Settled inside `act`: `RegisterPage` loads zxcvbn lazily on mount and sets it
    // in a `.then`, which in a synchronous case lands after the body has finished
    // and outside `act(...)`. The strength meter is not what these four cases read
    // — they read the static markup — so nothing here changes but the warning.
    await act(async () => {
      await Promise.resolve();
    });

    expect(screen.getByText('Sign in')).toBeInTheDocument();
  });

  it('renders the password recovery warning', async () => {
    renderWithRouter(<RegisterPage />);
    // Settled inside `act`: `RegisterPage` loads zxcvbn lazily on mount and sets it
    // in a `.then`, which in a synchronous case lands after the body has finished
    // and outside `act(...)`. The strength meter is not what these four cases read
    // — they read the static markup — so nothing here changes but the warning.
    await act(async () => {
      await Promise.resolve();
    });

    expect(screen.getByText(/your master password cannot be recovered/i)).toBeInTheDocument();
  });

  it('renders the terms checkbox text', async () => {
    renderWithRouter(<RegisterPage />);
    // Settled inside `act`: `RegisterPage` loads zxcvbn lazily on mount and sets it
    // in a `.then`, which in a synchronous case lands after the body has finished
    // and outside `act(...)`. The strength meter is not what these four cases read
    // — they read the static markup — so nothing here changes but the warning.
    await act(async () => {
      await Promise.resolve();
    });

    expect(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    ).toBeInTheDocument();
  });

  it('shows validation errors when submitting empty form', async () => {
    renderWithRouter(<RegisterPage />);

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(screen.getByText('Email is required')).toBeInTheDocument();
    });
    await waitFor(() => {
      expect(
        screen.getByText('Master password must be at least 12 characters'),
      ).toBeInTheDocument();
    });
  });

  it('shows email validation error for invalid email', async () => {
    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'bad-email' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'longEnoughPass12' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'longEnoughPass12' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    // Use fireEvent.submit to bypass native HTML5 email validation in jsdom
    const form = screen.getByLabelText('Email').closest('form')!;
    fireEvent.submit(form);

    await waitFor(() => {
      expect(screen.getByText('Enter a valid email address')).toBeInTheDocument();
    });
  });

  it('shows error when password is shorter than 12 characters', async () => {
    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'short' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'short' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(
        screen.getByText('Master password must be at least 12 characters'),
      ).toBeInTheDocument();
    });
  });

  it('shows error when passwords do not match', async () => {
    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'longEnoughPass12' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'differentPass999' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(screen.getByText('Passwords do not match')).toBeInTheDocument();
    });
  });

  it('shows error when terms are not accepted', async () => {
    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'longEnoughPass12' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'longEnoughPass12' },
    });

    // Do NOT click the terms checkbox

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(screen.getByText('You must acknowledge this to continue')).toBeInTheDocument();
    });
  });

  it('shows password strength indicator when typing a password', async () => {
    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'short' },
    });

    // Our mock zxcvbn returns score 0 for < 8 chars => "Very weak"
    // zxcvbn loads asynchronously so wait for the indicator to appear
    await waitFor(() => {
      expect(screen.getByText('Very weak')).toBeInTheDocument();
    });
  });

  it('updates the strength label as the password gets stronger', async () => {
    renderWithRouter(<RegisterPage />);

    // 8 chars => score 1 => "Weak"
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: '12345678' },
    });
    await waitFor(() => {
      expect(screen.getByText('Weak')).toBeInTheDocument();
    });

    // 12 chars => score 2 => "Fair"
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: '123456789012' },
    });
    await waitFor(() => {
      expect(screen.getByText('Fair')).toBeInTheDocument();
    });

    // 16 chars => score 3 => "Strong"
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: '1234567890123456' },
    });
    await waitFor(() => {
      expect(screen.getByText('Strong')).toBeInTheDocument();
    });

    // 20 chars => score 4 => "Very strong"
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: '12345678901234567890' },
    });
    await waitFor(() => {
      expect(screen.getByText('Very strong')).toBeInTheDocument();
    });
  });

  it('calls register and navigates to /login on successful submit', async () => {
    mockRegister.mockResolvedValue({ emailSent: true });

    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'newuser@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      // No invitation on an open server: the third argument is pinned absent.
      expect(mockRegister).toHaveBeenCalledWith(
        'newuser@example.com',
        'superStrongPass1',
        undefined,
      );
    });

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/login', {
        replace: true,
        state: { registered: true, emailSent: true },
      });
    });
  });

  it('displays an API error on registration failure', async () => {
    mockRegister.mockRejectedValue(new Error('Email already registered'));

    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'existing@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Email already registered');
    });
  });

  it('displays a generic error on non-Error rejection', async () => {
    mockRegister.mockRejectedValue('unknown error');

    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Registration failed. Please try again.');
    });
  });

  // ── zxcvbn strength enforcement ────────────────────────────────────────────
  // The mock zxcvbn returns score 2 ("Fair") for 12-15 chars, score 3 ("Strong")
  // for 16-19 chars, and score 4 ("Very strong") for 20+ chars. The form
  // schema allows any password >= 12 chars, but submission must additionally
  // be gated on score >= 3 to mirror the change-password flow in SettingsPage.

  it('rejects submission when zxcvbn score is below 3 (weak password)', async () => {
    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    // 12 chars => mock score 2 ("Fair") — passes the schema length check
    // but should be rejected by the zxcvbn gate.
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'password1234' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'password1234' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        'New password is too weak. Please choose a stronger password.',
      );
    });

    // The register function must NOT have been called for a weak password
    expect(mockRegister).not.toHaveBeenCalled();
  });

  it('accepts submission when zxcvbn score is >= 3 (strong password)', async () => {
    mockRegister.mockResolvedValue({ emailSent: true });

    renderWithRouter(<RegisterPage />);

    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'user@example.com' },
    });
    // 16 chars => mock score 3 ("Strong")
    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
      target: { value: 'superStrongPass1' },
    });
    fireEvent.click(
      screen.getByText(/I understand that H-Vault cannot recover my master password/),
    );

    fireEvent.click(screen.getByRole('button', { name: /create account/i }));

    await waitFor(() => {
      expect(mockRegister).toHaveBeenCalledWith('user@example.com', 'superStrongPass1', undefined);
    });
  });

  describe('registration mode and invitations', () => {
    // `vi.clearAllMocks()` keeps implementations, so the mode a test serves would
    // otherwise leak into whichever test the shuffle runs next.
    afterEach(() => {
      vi.mocked(api.get).mockReset();
    });

    /** Answers `GET /config` with the given registration mode (or no block for `null`). */
    function serveMode(mode: 'open' | 'invite' | 'closed' | null) {
      vi.mocked(api.get).mockResolvedValue({
        data: {
          success: true,
          data: {
            fileEncryption: { maxSizeMB: 100 },
            ...(mode === null ? {} : { registration: { mode } }),
          },
        },
      });
    }

    function renderAt(entry: string) {
      return render(
        <MemoryRouter initialEntries={[entry]}>
          <RegisterPage />
        </MemoryRouter>,
      );
    }

    async function fillAndSubmit(email = 'invitee@example.com') {
      fireEvent.change(screen.getByLabelText('Email'), { target: { value: email } });
      fireEvent.change(screen.getByLabelText('Master Password'), {
        target: { value: 'superStrongPass1' },
      });
      fireEvent.change(screen.getByLabelText('Confirm Master Password'), {
        target: { value: 'superStrongPass1' },
      });
      fireEvent.click(
        screen.getByText(/I understand that H-Vault cannot recover my master password/),
      );
      fireEvent.click(screen.getByRole('button', { name: /create account/i }));
    }

    it('reads the invitation from the link fragment, drops the fragment and sends the invitation', async () => {
      serveMode('invite');
      mockRegister.mockResolvedValue({ emailSent: true });

      renderAt('/register#invite=tok_ABC-123');

      // The fragment is replaced away at once, so it lives in no history entry.
      await waitFor(() => {
        expect(mockNavigate).toHaveBeenCalledWith(
          { pathname: '/register', search: '', hash: '' },
          { replace: true },
        );
      });
      expect(await screen.findByLabelText('Invitation code')).toHaveValue('tok_ABC-123');

      await fillAndSubmit();

      await waitFor(() => {
        expect(mockRegister).toHaveBeenCalledWith(
          'invitee@example.com',
          'superStrongPass1',
          'tok_ABC-123',
        );
      });
    });

    it('asks for an invitation on an invite-only server and does not submit without one', async () => {
      serveMode('invite');
      renderAt('/register');

      expect(await screen.findByLabelText('Invitation code')).toHaveValue('');
      await fillAndSubmit();

      expect(
        await screen.findByText('An invitation is required to register on this server.'),
      ).toBeInTheDocument();
      expect(mockRegister).not.toHaveBeenCalled();
    });

    it('refuses a pasted invitation that cannot be one, marking the field', async () => {
      serveMode('invite');
      renderAt('/register');

      const field = await screen.findByLabelText('Invitation code');
      // A token is not prose: no spell-checking marks on it, and no error state
      // before anything was submitted.
      expect(field).toHaveAttribute('spellcheck', 'false');
      expect(field).toHaveAttribute('aria-invalid', 'false');
      expect(screen.getByText('Invitation code').className).not.toMatch(/destructive/);
      fireEvent.change(field, {
        target: { value: 'not a token!' },
      });
      await fillAndSubmit();

      expect(await screen.findByText('That is not an invitation code.')).toBeInTheDocument();
      expect(mockRegister).not.toHaveBeenCalled();
      // The field and its label both show the error.
      expect(screen.getByLabelText('Invitation code')).toHaveAttribute('aria-invalid', 'true');
      expect(screen.getByText('Invitation code').className).toMatch(/destructive/);
    });

    it('sends a pasted invitation without its surrounding spaces', async () => {
      serveMode('invite');
      mockRegister.mockResolvedValue({ emailSent: true });
      renderAt('/register');

      fireEvent.change(await screen.findByLabelText('Invitation code'), {
        target: { value: '  tok_ABC-123  ' },
      });
      await fillAndSubmit();

      await waitFor(() => {
        expect(mockRegister).toHaveBeenCalledWith(
          'invitee@example.com',
          'superStrongPass1',
          'tok_ABC-123',
        );
      });
    });

    it('holds an invitation to the server bound: at the bound it is sent, one past it is refused', async () => {
      serveMode('invite');
      mockRegister.mockResolvedValue({ emailSent: true });
      renderAt('/register');

      const field = await screen.findByLabelText('Invitation code');
      fireEvent.change(field, { target: { value: 'x'.repeat(MAX_INVITATION_TOKEN_LENGTH + 1) } });
      await fillAndSubmit();
      expect(await screen.findByText('That is not an invitation code.')).toBeInTheDocument();
      expect(mockRegister).not.toHaveBeenCalled();

      fireEvent.change(field, { target: { value: 'x'.repeat(MAX_INVITATION_TOKEN_LENGTH) } });
      fireEvent.click(screen.getByRole('button', { name: /create account/i }));
      await waitFor(() => {
        expect(mockRegister).toHaveBeenCalledWith(
          'invitee@example.com',
          'superStrongPass1',
          'x'.repeat(MAX_INVITATION_TOKEN_LENGTH),
        );
      });
    });

    it('says a closed server is closed and offers no form to fill', async () => {
      serveMode('closed');
      renderAt('/register');

      expect(await screen.findByText(/registration is closed on this server/i)).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: /create account/i })).toBeNull();
      expect(screen.queryByLabelText('Master Password')).toBeNull();
      expect(screen.getByText('Sign in')).toBeInTheDocument();
      expect(mockRegister).not.toHaveBeenCalled();
    });

    it('shows no invitation field on an open server', async () => {
      serveMode('open');
      renderAt('/register');
      await act(async () => {
        await Promise.resolve();
      });
      expect(screen.queryByLabelText('Invitation code')).toBeNull();
    });

    it('shows the plain form when the server says nothing about registration', async () => {
      serveMode(null);
      renderAt('/register');
      await act(async () => {
        await Promise.resolve();
      });
      expect(screen.getByRole('button', { name: /create account/i })).toBeInTheDocument();
      expect(screen.queryByLabelText('Invitation code')).toBeNull();
    });
  });
});

// ---------------------------------------------------------------------------
// UnlockScreen
// ---------------------------------------------------------------------------

/** What a current server's verify-unlock answers with once the password is proved. */
const LIVE_VAULT_KEY = {
  encryptedVaultKey: 'enc-vk-live',
  vaultKeyIv: 'vk-iv-live',
  vaultKeyTag: 'vk-tag-live',
  vaultKeyVersion: 7,
};

describe('UnlockScreen', () => {
  const mockUnlock = vi.fn();
  const mockLogout = vi.fn();
  const mockSetAccessToken = vi.fn();
  const fakeMek = { __cryptoKey: 'mek' } as unknown as CryptoKey;
  const fakeAuthKey = new ArrayBuffer(32);

  beforeEach(() => {
    vi.clearAllMocks();
    // Clear persisted rate-limiting state so tests start fresh
    sessionStorage.removeItem('__hv_unlock_failed_attempts');
    sessionStorage.removeItem('__hv_unlock_lockout_until');
    localStorage.removeItem('__hv_unlock_failed_attempts');
    localStorage.removeItem('__hv_unlock_lockout_until');

    vi.mocked(useAuthStore).mockImplementation((selector?: (state: AuthState) => unknown) => {
      const state = authStateSlice({
        user: { userId: 'user-1', email: 'vault@example.com' },
        unlock: mockUnlock,
        logout: mockLogout,
      });
      return selector ? selector(state) : state;
    });

    vi.mocked(useAuthStore.getState).mockReturnValue({
      setAccessToken: mockSetAccessToken,
      // The screen now skips the refresh when the held token is still usable
      // (`isAccessTokenUsable`). `null` fails that check closed, which keeps the
      // refresh branch — what every test below is exercising — live.
      accessToken: null,
    } as unknown as ReturnType<typeof useAuthStore.getState>);

    vi.mocked(useAuthStore.setState).mockImplementation(() => {});

    vi.mocked(performTokenRefresh).mockResolvedValue('new-token-123');

    // `api.post` is now only ever the authenticated /auth/verify-unlock probe,
    // and its body carries the account's CURRENT wrapped vault key, which the
    // unlock derives the key from instead of the copy cached at sign-in.
    vi.mocked(api.post).mockResolvedValue({
      data: { success: true, message: 'Unlock verified', data: LIVE_VAULT_KEY },
    });
    mockGetProfileApi.mockRejectedValue(new Error('the profile is not read on this path'));

    vi.mocked(cryptoService.deriveKeys).mockResolvedValue({
      masterEncryptionKey: fakeMek,
      authKey: fakeAuthKey,
    });
    vi.mocked(cryptoService.getAuthHash).mockReturnValue('mock-auth-hash');
    vi.mocked(cryptoService.clearKey).mockReturnValue();
    vi.mocked(cryptoService.clearCryptoKey).mockResolvedValue();
  });

  it('renders the unlock form with title', () => {
    renderWithRouter(<UnlockScreen />);

    expect(screen.getByText('Vault Locked')).toBeInTheDocument();
    expect(screen.getByLabelText('Master Password')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /unlock vault/i })).toBeInTheDocument();
  });

  it('displays the user email when available', () => {
    renderWithRouter(<UnlockScreen />);

    expect(screen.getByText('Signed in as vault@example.com')).toBeInTheDocument();
  });

  it('shows fallback text when user has no email', () => {
    vi.mocked(useAuthStore).mockImplementation((selector?: (state: AuthState) => unknown) => {
      const state = authStateSlice({
        user: null,
        unlock: mockUnlock,
        logout: mockLogout,
      });
      return selector ? selector(state) : state;
    });

    renderWithRouter(<UnlockScreen />);

    expect(screen.getByText('Enter your master password to unlock')).toBeInTheDocument();
  });

  it('renders the logout button', () => {
    renderWithRouter(<UnlockScreen />);

    expect(screen.getByRole('button', { name: /logout/i })).toBeInTheDocument();
  });

  it('shows validation error when submitting empty password', async () => {
    renderWithRouter(<UnlockScreen />);

    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));

    await waitFor(() => {
      expect(screen.getByText('Master password is required')).toBeInTheDocument();
    });
  });

  it('calls verify-unlock before unlock and refreshes session on valid submit', async () => {
    mockUnlock.mockResolvedValue(undefined);

    renderWithRouter(<UnlockScreen />);

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword' },
    });

    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));

    await waitFor(() => {
      expect(performTokenRefresh).toHaveBeenCalledTimes(1);
    });

    await waitFor(() => {
      expect(api.post).toHaveBeenCalledWith(
        '/auth/verify-unlock',
        { authHash: 'mock-auth-hash', vaultKeyFormat: 2 },
        { _skipAuthRefresh: true, _hvEpoch: sessionEpoch() },
      );
    });

    await waitFor(() => {
      expect(mockUnlock).toHaveBeenCalledWith('myMasterPassword', fakeMek, LIVE_VAULT_KEY);
    });

    // verify-unlock must be invoked BEFORE the local unlock/decrypt step.
    const apiPostMock = vi.mocked(api.post);
    const verifyCallIdx = apiPostMock.mock.calls.findIndex((c) => c[0] === '/auth/verify-unlock');
    const unlockCallIdx = mockUnlock.mock.invocationCallOrder[0] ?? 0;
    const verifyOrder = apiPostMock.mock.invocationCallOrder[verifyCallIdx] ?? Infinity;
    expect(verifyOrder).toBeLessThan(unlockCallIdx);

    // The refresh must come first: /auth/verify-unlock is authenticated, so a
    // stale token would 401 and read as a wrong master password.
    const refreshOrder = vi.mocked(performTokenRefresh).mock.invocationCallOrder[0] ?? Infinity;
    expect(refreshOrder).toBeLessThan(verifyOrder);

    // The screen no longer POSTs /auth/refresh itself, and no longer stores the
    // token: `performTokenRefresh` owns the envelope check AND `setAccessToken`.
    // Four hand-rolled copies of that is exactly how the envelope validation and
    // the CSRF invalidation drifted apart between call sites.
    expect(vi.mocked(api.post).mock.calls.map(([url]) => url)).not.toContain('/auth/refresh');
    expect(mockSetAccessToken).not.toHaveBeenCalled();

    await waitFor(() => {
      expect(useAuthStore.setState).toHaveBeenCalledWith({
        isLocked: false,
      });
    });
  });

  it('does not run local decrypt when server rejects verify-unlock', async () => {
    mockUnlock.mockResolvedValue(undefined);

    // The refresh succeeds (beforeEach), then /auth/verify-unlock 401s — the
    // server's verdict that the master password is wrong.
    vi.mocked(api.post).mockRejectedValueOnce(axiosErrorWithStatus(401, 'Invalid master password'));

    renderWithRouter(<UnlockScreen />);

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'wrongPassword' },
    });

    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));

    await waitFor(() => {
      expect(api.post).toHaveBeenCalledWith(
        '/auth/verify-unlock',
        { authHash: 'mock-auth-hash', vaultKeyFormat: 2 },
        { _skipAuthRefresh: true, _hvEpoch: sessionEpoch() },
      );
    });

    // Must not proceed to the local vault key decrypt step
    expect(mockUnlock).not.toHaveBeenCalled();
    expect(useAuthStore.setState).not.toHaveBeenCalledWith({ isLocked: false });
  });

  it('logs out and navigates to /login when the session refresh is rejected as gone', async () => {
    mockUnlock.mockResolvedValue(undefined);
    mockLogout.mockResolvedValue(undefined);
    // A 401 from /auth/refresh is the server looking at the refresh cookie and
    // rejecting it: the session really is over.
    vi.mocked(performTokenRefresh).mockRejectedValue(axiosErrorWithStatus(401, 'Session expired'));

    renderWithRouter(<UnlockScreen />);

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword' },
    });

    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));

    await waitFor(() => {
      expect(mockLogout).toHaveBeenCalled();
    });

    await waitFor(() => {
      // The redirect now carries the reason. Without it the user lands on a bare
      // login form with no idea why they were moved.
      expect(mockNavigate).toHaveBeenCalledWith('/login', {
        replace: true,
        state: { sessionExpired: true },
      });
    });
  });

  it('keeps the session and reports a retryable error when the refresh is rate-limited', async () => {
    // This is the whole point of routing the refresh failure through
    // `isSessionGone`. `logout()` is not a local teardown — it POSTs
    // /auth/logout and DELETES a refresh token with days left on it. The old
    // bare `catch` did that on ANY rejection, so a momentary 429 (or a 5xx, or
    // a dropped connection) permanently destroyed a perfectly valid session and
    // stranded the user on the login form.
    mockLogout.mockResolvedValue(undefined);
    vi.mocked(performTokenRefresh).mockRejectedValue(
      axiosErrorWithStatus(429, 'Too many requests'),
    );

    renderWithRouter(<UnlockScreen />);

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'myMasterPassword' },
    });

    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/too many attempts/i);
    });

    expect(mockLogout).not.toHaveBeenCalled();
    expect(mockNavigate).not.toHaveBeenCalled();
    // Nothing was verified, so nothing may be derived or decrypted...
    expect(cryptoService.deriveKeys).not.toHaveBeenCalled();
    expect(mockUnlock).not.toHaveBeenCalled();
    // ...and it is not evidence of a wrong password, so it must not burn one of
    // the five local attempts (which would stack this client's backoff on top of
    // the server's and lock the user out twice over).
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('displays an API error when unlock itself fails', async () => {
    mockUnlock.mockRejectedValue(new Error('Incorrect master password'));

    renderWithRouter(<UnlockScreen />);

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'wrongPassword' },
    });

    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Incorrect master password');
    });
  });

  it('displays a generic error when unlock throws a non-Error', async () => {
    mockUnlock.mockRejectedValue('unknown failure');

    renderWithRouter(<UnlockScreen />);

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'wrongPassword' },
    });

    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        'Incorrect master password. Please try again.',
      );
    });
  });

  it('calls logout and navigates to /login when clicking the Logout button', async () => {
    mockLogout.mockResolvedValue(undefined);

    renderWithRouter(<UnlockScreen />);

    fireEvent.click(screen.getByRole('button', { name: /logout/i }));

    await waitFor(() => {
      expect(mockLogout).toHaveBeenCalled();
    });

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/login', {
        replace: true,
      });
    });
  });

  async function submitUnlock(password = 'myMasterPassword'): Promise<void> {
    fireEvent.change(screen.getByLabelText('Master Password'), { target: { value: password } });
    fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));
  }

  it('reads no profile once the session it verified has ended', async () => {
    // An older server's answer carries no wrapper; the profile is the next session's now.
    vi.mocked(api.post).mockImplementation(() => {
      advanceSessionEpoch();
      return Promise.resolve({ data: { success: true, message: 'Unlock verified' } });
    });

    renderWithRouter(<UnlockScreen />);
    await submitUnlock();

    await waitFor(() => {
      expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(fakeMek);
    });
    expect(mockGetProfileApi).not.toHaveBeenCalled();
    expect(mockUnlock).not.toHaveBeenCalled();
  });

  it('reads the profile for the live wrapper when verify-unlock answers without one', async () => {
    // An older instance (a rolling restart) answers 200 with no `data`. Falling
    // straight back to the cached wrapper would re-derive a superseded key on
    // exactly the session this fix exists for, so the profile is asked instead.
    vi.mocked(api.post).mockResolvedValue({ data: { success: true, message: 'Unlock verified' } });
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          encryptedVaultKey: 'enc-vk-profile',
          vaultKeyIv: 'vk-iv-profile',
          vaultKeyTag: 'vk-tag-profile',
          vaultKeyVersion: 9,
        },
      },
    });
    mockUnlock.mockResolvedValue(undefined);

    renderWithRouter(<UnlockScreen />);
    await submitUnlock();

    await waitFor(() => {
      expect(mockUnlock).toHaveBeenCalledWith('myMasterPassword', fakeMek, {
        encryptedVaultKey: 'enc-vk-profile',
        vaultKeyIv: 'vk-iv-profile',
        vaultKeyTag: 'vk-tag-profile',
        vaultKeyVersion: 9,
      });
    });
    await waitFor(() => {
      expect(useAuthStore.setState).toHaveBeenCalledWith({ isLocked: false });
    });
  });

  it.each([
    ['no body at all', null],
    ['a bare string', 'Unlock verified'],
  ])('reads the profile when verify-unlock answers with %s', async (_case, body) => {
    vi.mocked(api.post).mockResolvedValue({ data: body });
    mockGetProfileApi.mockResolvedValue({ data: { success: true, data: LIVE_VAULT_KEY } });
    mockUnlock.mockResolvedValue(undefined);

    renderWithRouter(<UnlockScreen />);
    await submitUnlock();

    await waitFor(() => {
      expect(mockUnlock).toHaveBeenCalledWith('myMasterPassword', fakeMek, LIVE_VAULT_KEY);
    });
    await waitFor(() => {
      expect(useAuthStore.setState).toHaveBeenCalledWith({ isLocked: false });
    });
    // Not a wrong password: no attempt is charged for an answer it could not use.
    expect(localStorage.getItem('__hv_unlock_failed_attempts')).toBeNull();
  });

  it('hands on the binding of a bound vault key from either answer', async () => {
    // Without it the wrapper opens under no key, which reads as a wrong password.
    const bound = {
      ...LIVE_VAULT_KEY,
      vaultKeyBinding: { epochId: 'Ab-dEfGhIjKlMnOp_rStUv', generation: 3 },
    };
    mockUnlock.mockResolvedValue(undefined);
    vi.mocked(api.post).mockResolvedValue({ data: { success: true, data: bound } });
    const { unmount } = renderWithRouter(<UnlockScreen />);
    await submitUnlock();
    await waitFor(() => {
      expect(mockUnlock).toHaveBeenLastCalledWith('myMasterPassword', fakeMek, bound);
    });
    unmount();

    vi.mocked(api.post).mockResolvedValue({ data: { success: true } });
    mockGetProfileApi.mockResolvedValue({
      data: { success: true, data: { ...bound, vaultKeyVersion: 8 } },
    });
    renderWithRouter(<UnlockScreen />);
    await submitUnlock();
    await waitFor(() => {
      expect(mockUnlock).toHaveBeenLastCalledWith('myMasterPassword', fakeMek, {
        ...bound,
        vaultKeyVersion: 8,
      });
    });
  });

  it('reads a profile with no stored generation as generation 0', async () => {
    vi.mocked(api.post).mockResolvedValue({ data: { success: true } });
    mockGetProfileApi.mockResolvedValue({
      data: {
        success: true,
        data: {
          encryptedVaultKey: 'enc-vk-profile',
          vaultKeyIv: 'vk-iv-profile',
          vaultKeyTag: 'vk-tag-profile',
        },
      },
    });
    mockUnlock.mockResolvedValue(undefined);

    renderWithRouter(<UnlockScreen />);
    await submitUnlock();

    await waitFor(() => {
      expect(mockUnlock).toHaveBeenCalledWith(
        'myMasterPassword',
        fakeMek,
        expect.objectContaining({ encryptedVaultKey: 'enc-vk-profile', vaultKeyVersion: 0 }),
      );
    });
    await waitFor(() => {
      expect(useAuthStore.setState).toHaveBeenCalledWith({ isLocked: false });
    });
  });

  it('falls back to the cached wrapper only when neither answer carries a usable one', async () => {
    // A malformed live answer is refused by its schema, not handed to the key
    // derivation; and a failed profile read leaves today's behaviour in place.
    vi.mocked(api.post).mockResolvedValue({
      data: { success: true, data: { ...LIVE_VAULT_KEY, vaultKeyIv: '' } },
    });
    mockGetProfileApi.mockRejectedValue(new Error('offline'));
    mockUnlock.mockResolvedValue(undefined);

    renderWithRouter(<UnlockScreen />);
    await submitUnlock();

    await waitFor(() => {
      expect(mockUnlock).toHaveBeenCalledWith('myMasterPassword', fakeMek, undefined);
    });
    await waitFor(() => {
      expect(useAuthStore.setState).toHaveBeenCalledWith({ isLocked: false });
    });
  });

  it.each([
    ['a profile answer saying success: false', { data: { success: false } }],
    [
      'a profile whose wrapper is malformed',
      { data: { success: true, data: { ...LIVE_VAULT_KEY, vaultKeyTag: '' } } },
    ],
  ])('falls back to the cached wrapper on %s, and says so in the log', async (_case, answer) => {
    const warn = vi.spyOn(logger, 'warn');
    vi.mocked(api.post).mockResolvedValue({ data: { success: true } });
    mockGetProfileApi.mockResolvedValue(answer);
    mockUnlock.mockResolvedValue(undefined);

    renderWithRouter(<UnlockScreen />);
    await submitUnlock();

    await waitFor(() => {
      expect(mockUnlock).toHaveBeenCalledWith('myMasterPassword', fakeMek, undefined);
    });
    expect(warn).toHaveBeenCalledWith(
      'Unlocking from the cached vault key: the live one could not be read',
      expect.anything(),
    );
    warn.mockRestore();
    await waitFor(() => {
      expect(useAuthStore.setState).toHaveBeenCalledWith({ isLocked: false });
    });
  });

  it.each([
    [
      'a stored vault key that will not open',
      () => new StoredVaultKeyUnreadableError(),
      'The vault key this account stores could not be opened. Sign out and sign in again.',
    ],
    [
      'a session that ended mid-unlock',
      () => new UnlockSessionChangedError(),
      'This session ended while the vault was being unlocked. Sign in again.',
    ],
  ])('reports %s in its own words and charges no failed attempt', async (_case, failure, text) => {
    mockUnlock.mockRejectedValue(failure());

    renderWithRouter(<UnlockScreen />);
    await submitUnlock();

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(text);
    });
    // verify-unlock has just accepted this password, so this is no evidence of a
    // wrong one: the local backoff must not move.
    expect(screen.getByRole('alert')).not.toHaveTextContent('Incorrect master password');
    expect(localStorage.getItem('__hv_unlock_failed_attempts')).toBeNull();
    expect(screen.queryByText(/attempts? remaining/)).not.toBeInTheDocument();
    expect(useAuthStore.setState).not.toHaveBeenCalledWith({ isLocked: false });
  });

  it('says why the vault locked itself when its key was replaced elsewhere', () => {
    vi.mocked(useAuthStore).mockImplementation((selector?: (state: AuthState) => unknown) => {
      const state = authStateSlice({
        user: { userId: 'user-1', email: 'vault@example.com' },
        unlock: mockUnlock,
        logout: mockLogout,
        lockReason: 'vault-key-replaced',
      });
      return selector ? selector(state) : state;
    });

    renderWithRouter(<UnlockScreen />);

    expect(screen.getByRole('status')).toHaveTextContent(
      'Your vault key was changed in another session, so this vault locked itself. Unlock to load it with the current key.',
    );
  });

  it('gives an ordinary lock no such notice', () => {
    renderWithRouter(<UnlockScreen />);

    expect(screen.queryByText(/changed in another session/)).not.toBeInTheDocument();
  });

  it('toggles password visibility', () => {
    renderWithRouter(<UnlockScreen />);

    const passwordInput = screen.getByLabelText('Master Password');
    expect(passwordInput).toHaveAttribute('type', 'password');

    fireEvent.click(screen.getByLabelText('Show password'));
    expect(passwordInput).toHaveAttribute('type', 'text');

    fireEvent.click(screen.getByLabelText('Hide password'));
    expect(passwordInput).toHaveAttribute('type', 'password');
  });
});
