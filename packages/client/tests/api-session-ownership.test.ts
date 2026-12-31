/**
 * A tab never adopts, or speaks for, a session that is not its own.
 *
 * Every tab of a browser shares ONE refresh cookie. A second account signing in from
 * another tab overwrites it, and the first tab's next refresh is then answered with the
 * SECOND account's access token. These tests run the real Axios instance, its
 * interceptors and the real auth store over a replaceable adapter; only key derivation
 * and browser storage are faked.
 */

import { createElement } from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import axios, {
  AxiosError,
  type AxiosAdapter,
  type AxiosRequestConfig,
  type AxiosResponse,
} from 'axios';
import { KDF_ITERATIONS } from '@hvault/shared';

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    deriveKeys: vi.fn(),
    getAuthHash: vi.fn(() => 'auth-hash'),
    decryptVaultKey: vi.fn(),
    importVaultKey: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn(),
    encryptDataWithAad: vi.fn(),
  },
}));

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));

vi.mock('../src/services/offlineCache', async (importOriginal) => {
  const real = await importOriginal<typeof import('../src/services/offlineCache')>();
  return {
    ...real,
    // The real hash, observable so a test can hold it open.
    deriveUserHash: vi.fn(real.deriveUserHash),
    offlineCache: { clear: vi.fn(), setUser: vi.fn() },
  };
});

vi.mock('../src/services/health/healthResultsDb', () => ({ clearHealthResults: vi.fn() }));

import { LoginPage } from '../src/components/auth/LoginPage';
import { UnlockScreen } from '../src/components/auth/UnlockScreen';
import { ProtectedRoute } from '../src/components/layout/ProtectedRoute';
import { loadVaultKeyFloor } from '../src/lib/lazyVaultKeyFloor';
import { advanceSessionEpoch, sessionEpoch } from '../src/lib/sessionEpoch';
import { SessionOwnershipError } from '../src/lib/sessionOwnership';
import { getApiErrorMessage } from '../src/lib/utils';
import { loginApi } from '../src/services/api/authApi';
import {
  api,
  clearCsrfToken,
  ensureCsrfToken,
  performTokenRefresh,
} from '../src/services/api/client';
import {
  __resetClipboardGuardForTests,
  copySecretToClipboard,
} from '../src/services/clipboard/clipboardService';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { clearHealthResults } from '../src/services/health/healthResultsDb';
import { deriveUserHash, offlineCache } from '../src/services/offlineCache';
import { holdEntries } from '../src/services/totpImport/scanSession';
import { REMEMBER_HINT_KEY, useAuthStore } from '../src/stores/authStore';
import { documentsMutationGeneration, useDocumentsStore } from '../src/stores/documentsStore';
import { useUIStore } from '../src/stores/uiStore';
import { useVaultStore, type DecryptedVaultItem } from '../src/stores/vaultStore';
import {
  __setRefreshLocks,
  withRefreshLock,
  type RefreshLocks,
} from '../src/services/api/refreshLock';
import { accessTokenFor, accessTokenWith } from './support/accessTokens';
import { FakeLocks } from './support/fakeLocks';
import { loadBeforeTests } from './support/loadBeforeTests';
import { held, type Held } from './support/restoringSession';

const LOGOUT_EVENT_KEY = '__hv_logout_event';
const ALICE = { userId: 'aaaaaaaaaaaaaaaaaaaaaaaa', email: 'alice@example.com' };
const BOB = { userId: 'bbbbbbbbbbbbbbbbbbbbbbbb', email: 'bob@example.com' };
const SWITCHED = /another account signed in/i;
const ELSEWHERE = /signed out in another tab/i;

// ---------------------------------------------------------------------------
// The wire
// ---------------------------------------------------------------------------

type Config = AxiosResponse['config'];
type Answer = (config: Config) => Promise<AxiosResponse>;

interface Sent {
  url: string;
  bearer: string | undefined;
}

/** Every request that left, in order, the CSRF fetches included. */
let sent: Sent[] = [];
/** What each URL answers with; anything unnamed answers an empty success. */
let answers: Map<string, Answer>;

const ok =
  (data: unknown): Answer =>
  (config) =>
    Promise.resolve({ data, status: 200, statusText: 'OK', headers: {}, config } as AxiosResponse);

const refuse =
  (status: number, message = 'UNAUTHORIZED', data?: unknown): Answer =>
  (config) =>
    Promise.reject(
      new AxiosError(`status ${String(status)}`, AxiosError.ERR_BAD_REQUEST, config, undefined, {
        status,
        statusText: 'Refused',
        data: {
          success: false,
          message,
          statusCode: status,
          statusText: 'Refused',
          ...(data === undefined ? {} : { data }),
        },
        headers: {},
        config,
      }),
    );

const token = (value: string): Answer => ok({ success: true, data: { accessToken: value } });

/** Hold `url` until the test answers it; `reached` settles once the request is out. */
function hold(url: string): { reached: Promise<void>; answer: (with_: Answer) => void } {
  const reached = held<undefined>();
  const gate: Held<Answer> = held<Answer>();
  answers.set(url, async (config) => {
    reached.resolve(undefined);
    return (await gate.promise)(config);
  });
  return { reached: reached.promise, answer: gate.resolve };
}

const adapter: AxiosAdapter = (config) => {
  const url = config.url ?? '';
  const bearer = config.headers.Authorization as string | undefined;
  sent.push({ url, bearer });
  return (answers.get(url) ?? ok({ success: true, data: {} }))(config);
};

const urls = (): string[] => sent.map((request) => request.url);

const originalApiAdapter = api.defaults.adapter;
const originalAxiosAdapter = axios.defaults.adapter;

/** `defaults.adapter` is optional but never `undefined` in Axios's types. */
function restoreAdapter(
  defaults: { adapter?: AxiosRequestConfig['adapter'] },
  original: AxiosRequestConfig['adapter'],
): void {
  defaults.adapter = original;
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

const keyOf = (name: string): CryptoKey => ({ name }) as unknown as CryptoKey;
const ALICE_VAULT_KEY = keyOf('alice-vault-key');
const ALICE_MEK = keyOf('alice-mek');

/** An unlocked session, as a sign-in left it. */
function unlockedAs(user: typeof ALICE, accessToken: string | null = accessTokenFor(user.userId)) {
  useAuthStore.setState({
    accessToken,
    user: { ...user },
    isAuthenticated: true,
    isLocked: false,
    vaultKey: ALICE_VAULT_KEY,
    mek: ALICE_MEK,
    encryptedVaultKeyData: { encrypted: 'e', iv: 'i', tag: 't', binding: undefined },
  });
}

/** A real sign-in through the store, answered by the adapter. */
async function signIn(user: typeof ALICE, serial = 50): Promise<string> {
  const accessToken = accessTokenFor(user.userId, serial);
  answers.set(
    '/auth/login',
    ok({
      success: true,
      data: {
        accessToken,
        encryptedVaultKey: 'e',
        vaultKeyIv: 'i',
        vaultKeyTag: 't',
        vaultKeyVersion: 0,
        kdfIterations: KDF_ITERATIONS,
      },
    }),
  );
  await useAuthStore.getState().login(user.email, 'Master-Password-1!');
  return accessToken;
}

/** A browser with Web Locks, which other tabs share. */
function withLocks(): FakeLocks {
  const locks = new FakeLocks();
  __setRefreshLocks(locks.manager);
  return locks;
}

/** The outcome of a promise that must settle, as a value. */
const outcome = (promise: Promise<unknown>): Promise<unknown> =>
  promise.then(
    () => 'resolved',
    (error: unknown) => error,
  );

function expectOwnership(error: unknown, kind: 'stale' | 'replaced'): void {
  expect(error).toBeInstanceOf(SessionOwnershipError);
  expect(error).toMatchObject({ kind });
}

function expectSignedOut(): void {
  expect(useAuthStore.getState()).toMatchObject({
    accessToken: null,
    user: null,
    isAuthenticated: false,
    isLocked: false,
    vaultKey: null,
    mek: null,
    encryptedVaultKeyData: null,
  });
}

function expectSignedInAs(user: typeof ALICE, accessToken: string): void {
  expect(useAuthStore.getState()).toMatchObject({ accessToken, user, isAuthenticated: true });
  expect(useAuthStore.getState().vaultKey).not.toBeNull();
}

/** The sign-in page, on its own. */
function renderLogin(): void {
  render(createElement(MemoryRouter, null, createElement(LoginPage)));
}

/** A page of the app that needs a session, and the sign-in page it falls back to. */
function renderVault(): void {
  render(
    createElement(
      MemoryRouter,
      { initialEntries: ['/vault'] },
      createElement(
        Routes,
        null,
        createElement(Route, { path: '/login', element: createElement(LoginPage) }),
        createElement(Route, {
          path: '/vault',
          element: createElement(ProtectedRoute, null, 'the vault'),
        }),
      ),
    ),
  );
}

/** Another tab's write, as this tab hears it. */
function otherTabSignedOut(newValue: string): void {
  window.dispatchEvent(new StorageEvent('storage', { key: LOGOUT_EVENT_KEY, newValue }));
}

/** The value a tab signed in as `user` writes when it signs out. */
async function logoutEventOf(user: typeof ALICE): Promise<string> {
  unlockedAs(user);
  await useAuthStore.getState().logout();
  const value = localStorage.getItem(LOGOUT_EVENT_KEY);
  if (value === null) throw new Error('The sign-out told no other tab');
  localStorage.removeItem(LOGOUT_EVENT_KEY);
  sent = [];
  return value;
}

loadBeforeTests(loadVaultKeyFloor);

beforeEach(() => {
  sent = [];
  answers = new Map([['/api/v1/csrf-token', ok({ data: { csrfToken: 'csrf' } })]]);
  vi.clearAllMocks();
  vi.mocked(cryptoService.deriveKeys).mockResolvedValue({
    masterEncryptionKey: keyOf('derived-mek'),
    authKey: new ArrayBuffer(32),
  });
  vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
  vi.mocked(cryptoService.importVaultKey).mockResolvedValue(keyOf('derived-vault-key'));
  vi.mocked(cryptoService.clearCryptoKey).mockResolvedValue(undefined);
  vi.mocked(offlineCache.clear).mockResolvedValue(undefined);
  vi.mocked(offlineCache.setUser).mockResolvedValue(undefined);
  vi.mocked(clearHealthResults).mockResolvedValue(undefined);
  api.defaults.adapter = adapter;
  axios.defaults.adapter = adapter;
  clearCsrfToken();
  localStorage.clear();
  useAuthStore.setState(useAuthStore.getInitialState(), true);
  useUIStore.setState({ signedOutReason: null });
});

afterEach(() => {
  cleanup();
  __setRefreshLocks(undefined);
  restoreAdapter(api.defaults, originalApiAdapter);
  restoreAdapter(axios.defaults, originalAxiosAdapter);
});

// ---------------------------------------------------------------------------

describe('a refresh answered with another account’s token', () => {
  it('is not adopted: the tab signs out locally and leaves the other session alone', async () => {
    unlockedAs(ALICE);
    localStorage.setItem(REMEMBER_HINT_KEY, '1');
    const held_: (string | null)[] = [];
    const unsubscribe = useAuthStore.subscribe((state) => held_.push(state.accessToken));
    const generation = documentsMutationGeneration();
    answers.set('/auth/refresh', token(accessTokenFor(BOB.userId)));

    const error = await outcome(performTokenRefresh());
    unsubscribe();

    expectOwnership(error, 'replaced');
    expectSignedOut();
    expect(held_).not.toContain(accessTokenFor(BOB.userId));
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(ALICE_VAULT_KEY);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(ALICE_MEK);
    expect(documentsMutationGeneration()).toBeGreaterThan(generation);
    // Browser storage is cleaned up behind the failed request, never in front of it.
    await vi.waitFor(() =>
      expect(clearHealthResults).toHaveBeenCalledExactlyOnceWith(ALICE.userId),
    );
    // Nothing of the other session was touched: no sign-out request, no message to
    // the other tabs, and the remember-me marker, which may be the other account's.
    expect(urls()).toEqual(['/api/v1/csrf-token', '/auth/refresh']);
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toBeNull();
    expect(localStorage.getItem(REMEMBER_HINT_KEY)).toBe('1');
  });

  it('says why on the sign-in page, once', async () => {
    unlockedAs(ALICE);
    answers.set('/auth/refresh', token(accessTokenFor(BOB.userId)));
    await outcome(performTokenRefresh());

    renderLogin();
    expect(screen.getByRole('status')).toHaveTextContent(SWITCHED);
    cleanup();

    renderLogin();
    expect(screen.queryByText(SWITCHED)).toBeNull();
  });

  it('drops the cached CSRF token, which the rotated cookie has made useless', async () => {
    unlockedAs(ALICE);
    answers.set('/auth/refresh', token(accessTokenFor(BOB.userId)));
    await outcome(performTokenRefresh());
    sent = [];

    await ensureCsrfToken();

    expect(urls()).toEqual(['/api/v1/csrf-token']);
  });

  it('sends a reloaded tab to the sign-in page with the reason, not to a retry screen', async () => {
    // After a reload the account is remembered and the token is not.
    unlockedAs(ALICE, null);
    answers.set('/auth/refresh', token(accessTokenFor(BOB.userId)));

    renderVault();

    expect(await screen.findByText(SWITCHED)).toBeInTheDocument();
    expect(screen.queryByText(/your session has expired/i)).toBeNull();
    expect(screen.queryByText(/could not reach the server/i)).toBeNull();
    expect(screen.queryByText('the vault')).toBeNull();
    expect(urls()).not.toContain('/auth/logout');
  });

  it('offers no retry while a sign-out is already under way', async () => {
    unlockedAs(ALICE, null);
    const refresh = hold('/auth/refresh');
    render(
      createElement(
        MemoryRouter,
        null,
        createElement(ProtectedRoute, null, createElement('p', null, 'the vault')),
      ),
    );
    await refresh.reached;

    await act(async () => {
      // What a sign-out does first, before the request it waits for.
      advanceSessionEpoch();
      refresh.answer(token(accessTokenFor(ALICE.userId, 2)));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(screen.queryByText(/could not reach the server/i)).toBeNull();
    expect(screen.queryByText('the vault')).toBeNull();
  });

  it('is not counted as a wrong master password by the unlock screen', async () => {
    unlockedAs(ALICE, null);
    useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });
    answers.set('/auth/refresh', token(accessTokenFor(BOB.userId)));
    render(createElement(MemoryRouter, null, createElement(UnlockScreen)));

    fireEvent.change(screen.getByLabelText('Master Password'), { target: { value: 'secret' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));
      await vi.waitFor(() => expect(useAuthStore.getState().isAuthenticated).toBe(false));
    });

    expect(useUIStore.getState().signedOutReason).toBe('account-switched');
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByText(/attempts? remaining/i)).toBeNull();
    expect(localStorage.getItem('__hv_unlock_failed_attempts')).toBeNull();
    expect(urls()).not.toContain('/auth/verify-unlock');
    expect(urls()).not.toContain('/auth/logout');
  });
});

describe('a refresh that outlives its session', () => {
  it.each([
    ['another account', BOB],
    // The owner is the same, so only the session itself can tell the two apart.
    ['the same account again', ALICE],
  ])('is not adopted once %s has signed in', async (_label, next) => {
    unlockedAs(ALICE);
    const refresh = hold('/auth/refresh');
    const pending = outcome(performTokenRefresh());
    await refresh.reached;

    await useAuthStore.getState().logout();
    const current = await signIn(next);
    refresh.answer(token(accessTokenFor(ALICE.userId, 9)));

    expectOwnership(await pending, 'stale');
    expectSignedInAs(next, current);
    expect(useUIStore.getState().signedOutReason).toBeNull();
    // It rotated the cookie all the same, so the CSRF token in hand is bound to one that
    // no longer exists: the next write fetches another instead of being refused.
    sent = [];
    await ensureCsrfToken();
    expect(urls()).toEqual(['/api/v1/csrf-token']);
  });

  it('reports a late refusal as stale, which nobody reads as the end of the new session', async () => {
    unlockedAs(ALICE);
    const refresh = hold('/auth/refresh');
    const pending = outcome(performTokenRefresh());
    await refresh.reached;

    await useAuthStore.getState().logout();
    const current = await signIn(BOB);
    refresh.answer(refuse(401));

    expectOwnership(await pending, 'stale');
    expectSignedInAs(BOB, current);
  });

  it('is never sent when the session ended while it waited for its turn', async () => {
    // Another tab is refreshing, and holds the lock. By the time it lets go, the cookie
    // may belong to the next session, and rotating that one is not this tab's to do.
    const locks = withLocks();
    const release = locks.holdElsewhere();
    unlockedAs(ALICE);
    const pending = outcome(performTokenRefresh());
    await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
    expect(locks.waiting).toBe(1);
    release();

    expectOwnership(await pending, 'stale');
    expect(urls()).not.toContain('/auth/refresh');
  });

  it('is not adopted into the signed-out tab when it began during the sign-out itself', async () => {
    unlockedAs(ALICE);
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;
    const refresh = hold('/auth/refresh');
    const pending = outcome(performTokenRefresh());
    await refresh.reached;

    logout.answer(ok({ success: true, data: null }));
    await signingOut;
    refresh.answer(token(accessTokenFor(ALICE.userId, 9)));

    expectOwnership(await pending, 'stale');
    expectSignedOut();
  });
});

describe('an ordinary refresh', () => {
  it('is sent once and adopted', async () => {
    unlockedAs(ALICE);
    const fresh = accessTokenFor(ALICE.userId, 2);
    answers.set('/auth/refresh', token(fresh));

    await expect(performTokenRefresh()).resolves.toBe(fresh);

    expectSignedInAs(ALICE, fresh);
    expect(useAuthStore.getState().vaultKey).toBe(ALICE_VAULT_KEY);
    expect(urls()).toEqual(['/api/v1/csrf-token', '/auth/refresh']);
    expect(useUIStore.getState().signedOutReason).toBeNull();
  });

  it.each([
    [
      'during a two-factor sign-in, whose account id is not known yet',
      { userId: '', email: 'a@b.c' },
    ],
    ['on a cold start, which has no account yet', null],
  ])('is adopted %s', async (_label, user) => {
    useAuthStore.setState({ user });
    const fresh = accessTokenFor(BOB.userId);
    answers.set('/auth/refresh', token(fresh));

    await expect(performTokenRefresh()).resolves.toBe(fresh);

    expect(useAuthStore.getState().accessToken).toBe(fresh);
  });

  it('is refused when the remembered account turns out to be another one', async () => {
    // A cold start can refresh before the stored account has been read back.
    const refresh = hold('/auth/refresh');
    const pending = outcome(performTokenRefresh());
    await refresh.reached;
    unlockedAs(ALICE, null);
    refresh.answer(token(accessTokenFor(BOB.userId)));

    expectOwnership(await pending, 'replaced');
    expectSignedOut();
  });

  it.each([
    ['no subject', accessTokenWith({ exp: 4_102_444_800 })],
    ['a subject that is not text', accessTokenWith({ sub: 7 })],
    ['no JWT at all', 'opaque'],
  ])('refuses a token with %s, and keeps the session', async (_label, malformed) => {
    unlockedAs(ALICE);
    answers.set('/auth/refresh', token(malformed));

    await expect(performTokenRefresh()).rejects.toThrow(
      'Token refresh returned an unexpected response',
    );

    expectSignedInAs(ALICE, accessTokenFor(ALICE.userId));
  });
});

describe('a sign-out in another tab', () => {
  it('names its account by a hash, never by the id', async () => {
    const value = await logoutEventOf(ALICE);

    expect(value).toMatch(/^[0-9a-f]{32}:\d+$/);
    expect(value).not.toContain(ALICE.userId);
    expect(value.split(':')[0]).not.toBe((await logoutEventOf(BOB)).split(':')[0]);
  });

  it('signs out a tab of the same account, locally and with the reason', async () => {
    const value = await logoutEventOf(ALICE);
    unlockedAs(ALICE);

    otherTabSignedOut(value);
    await vi.waitFor(expectSignedOut);

    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(ALICE_VAULT_KEY);
    // The tab that signed out has already ended the shared session, and told everyone.
    expect(sent).toEqual([]);
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toBeNull();
    renderLogin();
    expect(screen.getByRole('status')).toHaveTextContent(ELSEWHERE);
  });

  it('changes nothing in a tab of another account', async () => {
    const value = await logoutEventOf(ALICE);
    unlockedAs(BOB);

    vi.mocked(deriveUserHash).mockClear();
    otherTabSignedOut(value);
    // The comparison is made, with this tab's own id, and what follows it has run.
    expect(deriveUserHash).toHaveBeenCalledExactlyOnceWith(BOB.userId);
    await vi.mocked(deriveUserHash).mock.results[0]?.value;
    await new Promise((resolve) => setTimeout(resolve, 0));

    expectSignedInAs(BOB, accessTokenFor(BOB.userId));
    expect(useAuthStore.getState().vaultKey).toBe(ALICE_VAULT_KEY);
    expect(sent).toEqual([]);
    expect(useUIStore.getState().signedOutReason).toBeNull();
  });

  it('signs out every account when an older tab names none', () => {
    unlockedAs(BOB);

    otherTabSignedOut('1766400000000');

    expectSignedOut();
    expect(sent).toEqual([]);
  });

  it('signs out a tab that cannot tell whose it is', async () => {
    // Storage without Web Crypto keeps only "signed in", with no account.
    const value = await logoutEventOf(ALICE);
    useAuthStore.setState({ isAuthenticated: true, isLocked: true, user: null });

    otherTabSignedOut(value);

    await vi.waitFor(expectSignedOut);
  });

  it('is not announced by a tab that no longer knows its account', async () => {
    // Changing the password ends with a sign-out even when another tab has already
    // signed this one out. A message naming nobody would sign out every account.
    unlockedAs(ALICE);
    await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
    localStorage.setItem(REMEMBER_HINT_KEY, '1');

    await useAuthStore.getState().logout();

    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toBeNull();
    // Nor is the marker of whoever is remembered in this browser now taken away.
    expect(localStorage.getItem(REMEMBER_HINT_KEY)).toBe('1');
  });

  it('names the account of the token when the stored one was never read back', async () => {
    // A remembered session that turns out to be over is signed out before the account
    // is known; its token still says whose it was.
    useAuthStore.setState({ accessToken: accessTokenFor(ALICE.userId) });
    await useAuthStore.getState().logout();
    const value = localStorage.getItem(LOGOUT_EVENT_KEY) ?? '';

    expect(value.split(':')[0]).toBe((await logoutEventOf(ALICE)).split(':')[0]);
  });

  it('is explained on a sign-in page that was already open', async () => {
    const value = await logoutEventOf(ALICE);
    unlockedAs(ALICE);
    renderLogin();

    await act(async () => {
      otherTabSignedOut(value);
      await vi.waitFor(expectSignedOut);
    });

    expect(screen.getByRole('status')).toHaveTextContent(ELSEWHERE);
    expect(useUIStore.getState().signedOutReason).toBeNull();
  });

  it('does not end a session that began while the account was being compared', async () => {
    const value = await logoutEventOf(ALICE);
    const tag = value.split(':')[0] ?? '';
    unlockedAs(ALICE);
    const comparing = held<string>();
    vi.mocked(deriveUserHash).mockReturnValueOnce(comparing.promise);

    otherTabSignedOut(value);
    // This tab signs out and in again by itself before it knows the answer.
    await useAuthStore.getState().endLocalSession('account-switched');
    const current = await signIn(ALICE);
    comparing.resolve(tag);
    await new Promise((resolve) => setTimeout(resolve, 0));

    expectSignedInAs(ALICE, current);
  });
});

describe('sign-outs that overlap', () => {
  it.each([
    ['another account', BOB],
    // Only the session tells these two apart; the account is the same.
    ['the same account', ALICE],
  ])('a slow one does not sign out %s that signed in meanwhile', async (_label, next) => {
    unlockedAs(ALICE);
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;
    otherTabSignedOut('1766400000000');
    expectSignedOut();
    const current = await signIn(next);

    logout.answer(ok({ success: true, data: null }));
    await signingOut;

    expectSignedInAs(next, current);
    // Nor in another tab, where the same account may be signed in again as well.
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toBeNull();
  });

  it('one whose tab was cleared meanwhile still tells the account’s other tabs', async () => {
    unlockedAs(ALICE);
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;
    await useAuthStore.getState().endLocalSession('account-switched');

    logout.answer(ok({ success: true, data: null }));
    await signingOut;

    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toMatch(/^[0-9a-f]{32}:\d+$/);
  });

  it('one that another tab finished first is not announced a second time', async () => {
    // That tab has told every tab, and can be signed in to the same account again by now.
    const value = await logoutEventOf(ALICE);
    unlockedAs(ALICE);
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;
    otherTabSignedOut(value);
    await vi.waitFor(expectSignedOut);

    logout.answer(ok({ success: true, data: null }));
    await signingOut;

    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toBeNull();
  });

  it('one is still announced after the next account here was signed out elsewhere', async () => {
    const value = await logoutEventOf(ALICE);
    unlockedAs(ALICE);
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;
    await useAuthStore.getState().endLocalSession('account-switched');
    await signIn(BOB);
    // Another tab told the browser about BOB, and nobody about ALICE.
    await useAuthStore.getState().endLocalSession('signed-out-elsewhere');

    logout.answer(ok({ success: true, data: null }));
    await signingOut;

    expect(localStorage.getItem(LOGOUT_EVENT_KEY)?.split(':')[0]).toBe(value.split(':')[0]);
  });

  it('a sign-in during the last clean-up keeps its own cache, and the other tabs are told', async () => {
    unlockedAs(ALICE);
    const clearing = held<undefined>();
    vi.mocked(offlineCache.clear).mockReturnValueOnce(clearing.promise as Promise<void>);
    const signingOut = useAuthStore.getState().logout();
    await vi.waitFor(() => expect(offlineCache.clear).toHaveBeenCalledTimes(1));
    await vi.waitFor(() => expect(localStorage.getItem(LOGOUT_EVENT_KEY)).not.toBeNull());

    const current = await signIn(BOB);
    clearing.resolve(undefined);
    await signingOut;

    expectSignedInAs(BOB, current);
    // The scope still names the account now signed in; it was never reset after it.
    expect(offlineCache.setUser).toHaveBeenLastCalledWith(BOB.userId);
    expect(clearHealthResults).toHaveBeenCalledExactlyOnceWith(ALICE.userId);
  });
});

describe('work begun while a sign-out waits for the server', () => {
  it('is stopped with the session, although the sign-out had already cleared once', async () => {
    unlockedAs(ALICE);
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;
    // The app is still usable. An upload begun now captures this, and carries on for as
    // long as it has not moved: into the next session, under the next bearer.
    const generation = documentsMutationGeneration();
    const uploading = {
      id: 'late',
      fileName: 'late.txt',
      totalBytes: 1,
      sentBytes: 0,
      status: 'uploading' as const,
    };
    useDocumentsStore.setState({ uploads: { late: uploading } });

    logout.answer(ok({ success: true, data: null }));
    await signingOut;

    expect(documentsMutationGeneration()).toBeGreaterThan(generation);
    expect(useDocumentsStore.getState().uploads).toEqual({});
  });

  it('has its keys cleared when an unlock put them there meanwhile', async () => {
    unlockedAs(ALICE);
    useAuthStore.setState({ vaultKey: null, mek: null, isLocked: true });
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;
    useAuthStore.setState({ vaultKey: ALICE_VAULT_KEY, mek: ALICE_MEK });

    logout.answer(ok({ success: true, data: null }));
    await signingOut;

    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(ALICE_VAULT_KEY);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(ALICE_MEK);
    expectSignedOut();
  });
});

describe('an unlock overtaken by a sign-out', () => {
  const LIVE_WRAPPER = {
    encryptedVaultKey: 'live',
    vaultKeyIv: 'live-iv',
    vaultKeyTag: 'live-tag',
    vaultKeyVersion: 2,
  };

  /** The lock screen of ALICE's session, with a password sent and `reached` come to pass. */
  async function submitPassword(reached: () => Promise<unknown>): Promise<void> {
    unlockedAs(ALICE);
    useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });
    render(createElement(MemoryRouter, null, createElement(UnlockScreen)));
    await act(async () => {
      fireEvent.change(screen.getByLabelText('Master Password'), { target: { value: 'secret' } });
      fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));
      await reached();
    });
  }

  const submitting = (): boolean =>
    screen.getByRole('button', { name: /unlock vault/i }).hasAttribute('disabled');

  function expectNothingCharged(): void {
    expect(screen.queryByRole('alert')).toBeNull();
    expect(localStorage.getItem('__hv_unlock_failed_attempts')).toBeNull();
  }

  it.each([
    ['accepts the password', ok({ success: true, data: LIVE_WRAPPER })],
    ['refuses it', refuse(401, 'INVALID_CREDENTIALS')],
  ])('opens nothing when the server %s during the sign-out', async (_label, answer) => {
    const verify = hold('/auth/verify-unlock');
    const logout = hold('/auth/logout');
    await submitPassword(() => verify.reached);
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;

    // The store still says "signed in and locked" here: only the session has moved.
    await act(async () => {
      verify.answer(answer);
      await vi.waitFor(() => expect(submitting()).toBe(false));
    });

    expect(useAuthStore.getState()).toMatchObject({ isLocked: true, vaultKey: null, mek: null });
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith({ name: 'derived-mek' });
    expect(urls()).not.toContain('/auth/refresh');
    expectNothingCharged();

    await act(async () => {
      logout.answer(ok({ success: true, data: null }));
      await signingOut;
    });
  });

  it('charges nothing when the sign-out lands during the second opinion', async () => {
    // A first refusal can mean the token rather than the password, so the screen
    // refreshes and asks once more. This is that second question.
    answers.set('/auth/refresh', token(accessTokenFor(ALICE.userId, 2)));
    let asked = 0;
    const second = held<Answer>();
    const reached = held<undefined>();
    answers.set('/auth/verify-unlock', async (config) => {
      asked += 1;
      if (asked === 1) return refuse(401, 'INVALID_CREDENTIALS')(config);
      reached.resolve(undefined);
      return (await second.promise)(config);
    });
    await submitPassword(() => reached.promise);
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;

    await act(async () => {
      // A wait, which the screen would otherwise announce.
      second.resolve(refuse(429, 'Too many attempts'));
      await vi.waitFor(() => expect(submitting()).toBe(false));
    });

    expect(asked).toBe(2);
    expectNothingCharged();
    await act(async () => {
      logout.answer(ok({ success: true, data: null }));
      await signingOut;
    });
  });

  it('asks the server nothing when the sign-out lands while the key is derived', async () => {
    const deriving = held<Awaited<ReturnType<typeof cryptoService.deriveKeys>>>();
    vi.mocked(cryptoService.deriveKeys).mockReturnValueOnce(deriving.promise);
    await submitPassword(() =>
      vi.waitFor(() => expect(cryptoService.deriveKeys).toHaveBeenCalled()),
    );

    await act(async () => {
      otherTabSignedOut('1766400000000');
      deriving.resolve({
        masterEncryptionKey: keyOf('derived-mek'),
        authKey: new ArrayBuffer(32),
      });
      await vi.waitFor(() =>
        expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith({ name: 'derived-mek' }),
      );
    });

    expect(urls()).not.toContain('/auth/verify-unlock');
    expectSignedOut();
    expectNothingCharged();
  });

  it('installs no key when the sign-out lands while the vault key is opened', async () => {
    const opening = held<ArrayBuffer>();
    vi.mocked(cryptoService.decryptVaultKey).mockReturnValueOnce(opening.promise);
    answers.set('/auth/verify-unlock', ok({ success: true, data: LIVE_WRAPPER }));
    const logout = hold('/auth/logout');
    await submitPassword(() =>
      vi.waitFor(() => expect(cryptoService.decryptVaultKey).toHaveBeenCalled()),
    );
    const signingOut = useAuthStore.getState().logout();
    await logout.reached;

    await act(async () => {
      opening.resolve(new ArrayBuffer(32));
      await vi.waitFor(() => expect(submitting()).toBe(false));
    });

    expect(useAuthStore.getState()).toMatchObject({ isLocked: true, vaultKey: null, mek: null });
    expect(localStorage.getItem('__hv_unlock_failed_attempts')).toBeNull();
    await act(async () => {
      logout.answer(ok({ success: true, data: null }));
      await signingOut;
    });
  });
});

describe('the session a tab is in', () => {
  it('is a new one after a sign-in, and after a sign-out', async () => {
    const before = sessionEpoch();
    await signIn(ALICE);
    const signedIn = sessionEpoch();
    expect(signedIn).toBeGreaterThan(before);

    await useAuthStore.getState().logout();
    expect(sessionEpoch()).toBeGreaterThan(signedIn);
  });

  it('is a new one once a two-factor code is accepted, and not before', async () => {
    const before = sessionEpoch();
    answers.set(
      '/auth/login',
      ok({ success: true, data: { twoFactorRequired: true, tempToken: 'temp' } }),
    );
    await useAuthStore.getState().login(ALICE.email, 'Master-Password-1!');
    answers.set('/auth/login/2fa', refuse(401, 'INVALID_2FA_CODE'));
    await outcome(useAuthStore.getState().verify2fa('000000'));
    expect(sessionEpoch()).toBe(before);

    answers.set(
      '/auth/login/2fa',
      ok({
        success: true,
        data: {
          accessToken: accessTokenFor(ALICE.userId),
          encryptedVaultKey: 'e',
          vaultKeyIv: 'i',
          vaultKeyTag: 't',
          vaultKeyVersion: 0,
          kdfIterations: KDF_ITERATIONS,
        },
      }),
    );
    await useAuthStore.getState().verify2fa('123456');

    expectSignedInAs(ALICE, accessTokenFor(ALICE.userId));
    expect(sessionEpoch()).toBeGreaterThan(before);
  });

  it('is the same one through a refused sign-in, a lock, an unlock and a refresh', async () => {
    const before = sessionEpoch();
    answers.set('/auth/login', refuse(401, 'INVALID_CREDENTIALS'));
    await outcome(useAuthStore.getState().login(ALICE.email, 'wrong'));

    unlockedAs(ALICE);
    await useAuthStore.getState().lock();
    await useAuthStore.getState().unlock('Master-Password-1!');
    answers.set('/auth/refresh', token(accessTokenFor(ALICE.userId, 2)));
    await performTokenRefresh();

    expect(sessionEpoch()).toBe(before);
  });
});

describe('a request belongs to the session it was made in', () => {
  const ITEMS = '/vault/items';
  const CSRF = '/api/v1/csrf-token';
  const times = (url: string): number => urls().filter((seen) => seen === url).length;

  /** Refused while it carries `old`, answered once it carries anything else. */
  const expiredWith =
    (old: string): Answer =>
    (config) =>
      config.headers.Authorization === `Bearer ${old}`
        ? refuse(401, 'Invalid or expired token')(config)
        : ok({ success: true, data: 'answered' })(config);

  /** Another tab ends ALICE's session, and BOB signs in here. Sends no sign-out. */
  async function switchToBob(): Promise<string> {
    await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
    return signIn(BOB);
  }

  /** BOB's session was not used, not refreshed and not ended by what came late. */
  function expectBobUntouched(current: string): void {
    expectSignedInAs(BOB, current);
    expect(sent.filter((request) => request.bearer === `Bearer ${current}`)).toEqual([]);
    expect(urls()).not.toContain('/auth/refresh');
    expect(urls()).not.toContain('/auth/logout');
  }

  it.each(['get', 'post'] as const)(
    'a %s refused after the session changed is neither refreshed nor sent again',
    async (method) => {
      unlockedAs(ALICE);
      const items = hold(ITEMS);
      const pending = outcome(api[method](ITEMS));
      await items.reached;
      const current = await switchToBob();
      sent = [];

      items.answer(refuse(401, 'Invalid or expired token'));

      expectOwnership(await pending, 'stale');
      expect(urls()).not.toContain(ITEMS);
      expectBobUntouched(current);
    },
  );

  it('a request prepared in an earlier session is never sent, nor a CSRF token fetched', async () => {
    unlockedAs(ALICE);
    const prepared = sessionEpoch();
    await switchToBob();
    clearCsrfToken();
    sent = [];

    expectOwnership(await outcome(api.get(ITEMS, { _hvEpoch: prepared })), 'stale');
    expectOwnership(await outcome(api.post(ITEMS, {}, { _hvEpoch: prepared })), 'stale');

    expect(sent).toEqual([]);
  });

  it('neither the request that is refreshing nor one waiting for it is sent again', async () => {
    unlockedAs(ALICE);
    answers.set(ITEMS, refuse(401, 'Invalid or expired token'));
    const refresh = hold('/auth/refresh');
    const first = outcome(api.get(ITEMS));
    const waiting = outcome(api.get(ITEMS));
    await refresh.reached;
    const current = await switchToBob();
    sent = [];

    refresh.answer(token(accessTokenFor(ALICE.userId, 2)));

    expectOwnership(await first, 'stale');
    expectOwnership(await waiting, 'stale');
    expect(urls()).not.toContain(ITEMS);
    expectBobUntouched(current);
  });

  it('a refresh refused after the session changed does not sign the next one out', async () => {
    unlockedAs(ALICE);
    answers.set(ITEMS, refuse(401, 'Invalid or expired token'));
    const refresh = hold('/auth/refresh');
    const pending = outcome(api.get(ITEMS));
    await refresh.reached;
    const current = await switchToBob();
    sent = [];

    refresh.answer(refuse(401));

    expectOwnership(await pending, 'stale');
    expectBobUntouched(current);
  });

  it('a write refused for its CSRF token after the session changed is not sent again', async () => {
    unlockedAs(ALICE);
    const items = hold(ITEMS);
    const pending = outcome(api.post(ITEMS, {}));
    await items.reached;
    const current = await switchToBob();
    sent = [];

    items.answer(refuse(403, 'invalid csrf token'));

    expectOwnership(await pending, 'stale');
    expect(urls()).toEqual([]);
    expectBobUntouched(current);
  });

  it.each([
    [409, 'The vault key was rotated elsewhere.'],
    [503, 'Service Unavailable'],
    [403, 'You may not do this.'],
  ])(
    'a late %i reaches the caller as it is, since the request may have been carried out',
    async (status, message) => {
      unlockedAs(ALICE);
      const items = hold(ITEMS);
      const pending = outcome(api.post(ITEMS, {}));
      await items.reached;
      const current = await switchToBob();
      sent = [];

      items.answer(refuse(status, message));

      expect(await pending).toMatchObject({ response: { status, data: { message } } });
      expect(urls()).toEqual([]);
      expectBobUntouched(current);
    },
  );

  it('a write waiting for a new CSRF token when the session changes is not sent again', async () => {
    unlockedAs(ALICE);
    await ensureCsrfToken();
    const csrf = hold(CSRF);
    answers.set(ITEMS, refuse(403, 'invalid csrf token'));
    const pending = outcome(api.post(ITEMS, {}));
    await csrf.reached;
    answers.set(CSRF, ok({ data: { csrfToken: 'of the next session' } }));
    const current = await switchToBob();
    sent = [];

    csrf.answer(ok({ data: { csrfToken: 'late' } }));

    expectOwnership(await pending, 'stale');
    expect(urls()).toEqual([]);
    expectBobUntouched(current);
  });

  it('a write waiting for its first CSRF token when the session changes is never sent', async () => {
    unlockedAs(ALICE);
    const csrf = hold(CSRF);
    const pending = outcome(api.post(ITEMS, {}));
    await csrf.reached;
    answers.set(CSRF, ok({ data: { csrfToken: 'of the next session' } }));
    const current = await switchToBob();

    csrf.answer(ok({ data: { csrfToken: 'late' } }));

    expectOwnership(await pending, 'stale');
    expect(urls()).not.toContain(ITEMS);
    expectBobUntouched(current);
  });

  it('a refresh waiting for its CSRF token when the session changes is never sent', async () => {
    unlockedAs(ALICE);
    const csrf = hold(CSRF);
    const pending = outcome(performTokenRefresh());
    await csrf.reached;
    answers.set(CSRF, ok({ data: { csrfToken: 'of the next session' } }));
    const current = await switchToBob();

    csrf.answer(ok({ data: { csrfToken: 'late' } }));

    expectOwnership(await pending, 'stale');
    expectBobUntouched(current);
  });

  it('a write carries the token held when it leaves, not when it began to wait', async () => {
    unlockedAs(ALICE);
    const csrf = hold(CSRF);
    const pending = api.post(ITEMS, {});
    await csrf.reached;
    const newer = accessTokenFor(ALICE.userId, 2);
    useAuthStore.getState().setAccessToken(newer);

    csrf.answer(ok({ data: { csrfToken: 'csrf' } }));
    await pending;

    expect(sent.at(-1)).toEqual({ url: ITEMS, bearer: `Bearer ${newer}` });
  });

  it('a new session refreshes for itself while the last one still waits for its own', async () => {
    unlockedAs(ALICE);
    answers.set(ITEMS, refuse(401, 'Invalid or expired token'));
    const old = hold('/auth/refresh');
    const abandoned = outcome(api.get(ITEMS));
    await old.reached;
    const current = await switchToBob();
    answers.set(ITEMS, expiredWith(current));
    const own = hold('/auth/refresh');
    const first = api.get(ITEMS);
    await own.reached;
    expect(times('/auth/refresh')).toBe(2);

    // The old one settling must not make the next request think nobody is refreshing.
    old.answer(refuse(401));
    expectOwnership(await abandoned, 'stale');
    const joined = api.get(ITEMS);
    await vi.waitFor(() => expect(times(ITEMS)).toBe(3));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(times('/auth/refresh')).toBe(2);

    const fresh = accessTokenFor(BOB.userId, 51);
    own.answer(token(fresh));
    expect((await first).data).toMatchObject({ data: 'answered' });
    expect((await joined).data).toMatchObject({ data: 'answered' });
    expectSignedInAs(BOB, fresh);
  });

  it('requests that expire together refresh once, and are each sent again once', async () => {
    unlockedAs(ALICE);
    const old = accessTokenFor(ALICE.userId);
    const fresh = accessTokenFor(ALICE.userId, 2);
    answers.set(ITEMS, expiredWith(old));
    answers.set('/auth/refresh', token(fresh));

    const responses = await Promise.all([api.get(ITEMS), api.post(ITEMS, {}), api.get(ITEMS)]);

    expect(responses.map((response) => response.status)).toEqual([200, 200, 200]);
    expect(times('/auth/refresh')).toBe(1);
    const carried = sent.filter((request) => request.url === ITEMS).map(({ bearer }) => bearer);
    expect(carried).toHaveLength(6);
    expect(carried.filter((bearer) => bearer === `Bearer ${fresh}`)).toHaveLength(3);
  });

  it('requests whose refresh is refused sign the tab out once, and each hears why', async () => {
    unlockedAs(ALICE);
    answers.set(ITEMS, refuse(401, 'Invalid or expired token'));
    answers.set('/auth/refresh', refuse(401));

    const errors = await Promise.all([outcome(api.get(ITEMS)), outcome(api.get(ITEMS))]);

    for (const error of errors) {
      expect(error).toBeInstanceOf(AxiosError);
      expect(error).toMatchObject({ config: { url: '/auth/refresh' } });
    }
    await vi.waitFor(expectSignedOut);
    expect(times('/auth/refresh')).toBe(1);
    expect(times('/auth/logout')).toBe(1);
  });

  it('a write refused for its CSRF token is sent again once in the same session', async () => {
    unlockedAs(ALICE);
    let attempts = 0;
    answers.set(ITEMS, (config) => {
      attempts += 1;
      return (attempts === 1 ? refuse(403, 'invalid csrf token') : ok({ success: true }))(config);
    });

    expect((await api.post(ITEMS, {})).status).toBe(200);

    expect(times(ITEMS)).toBe(2);
    expect(times('/auth/refresh')).toBe(0);
  });
});

/**
 * Where the browser has a Cookie Store, Axios looks there for a CSRF cookie of its own
 * and waits for the answer before it sends. This app has no such cookie, and that wait
 * would sit between the last check of the session and the send, for as long as the
 * browser makes it.
 */
describe('a browser with a cookie store', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('is never asked for a cookie before a request leaves', async () => {
    const asked: string[] = [];
    const left: { line: string; headers: Map<string, string> }[] = [];
    vi.stubGlobal('cookieStore', {
      get: (name: string) => {
        asked.push(name);
        return Promise.resolve({ name, value: 'not-ours' });
      },
    });
    vi.stubGlobal(
      'XMLHttpRequest',
      class {
        readonly status = 200;
        readonly statusText = 'OK';
        readonly responseText = JSON.stringify({ success: true, data: { csrfToken: 'csrf-1' } });
        onloadend: (() => void) | null = null;
        private line = '';
        private readonly headers = new Map<string, string>();
        open(method: string, url: string): void {
          this.line = `${method} ${url}`;
        }
        setRequestHeader(name: string, value: string): void {
          this.headers.set(name.toLowerCase(), value);
        }
        getAllResponseHeaders(): string {
          return 'content-type: application/json';
        }
        send(): void {
          left.push({ line: this.line, headers: this.headers });
          queueMicrotask(() => this.onloadend?.());
        }
      },
    );
    api.defaults.adapter = 'xhr';
    axios.defaults.adapter = 'xhr';
    const bearer = accessTokenFor(ALICE.userId);
    useAuthStore.setState({ accessToken: bearer });

    await expect(api.post('/vault/items', { name: 'x' })).resolves.toMatchObject({ status: 200 });

    expect(left.map(({ line }) => line)).toEqual([
      'GET /api/v1/csrf-token',
      'POST /api/v1/vault/items',
    ]);
    expect(asked).toEqual([]);
    // The app's own CSRF token still goes with the write, and nothing of Axios's does.
    const write = left[1]?.headers;
    expect(write?.get('x-csrf-token')).toBe('csrf-1');
    expect(write?.get('authorization')).toBe(`Bearer ${bearer}`);
    expect(write?.has('x-xsrf-token')).toBe(false);
  });
});

describe('a save refused because the account moved to another vault key', () => {
  const ROW_ID = '65a1b2c3d4e5f60718293a4b';
  const ROW = `/vault/items/${ROW_ID}`;
  const REFUSED_FOR_7 = refuse(409, 'The vault key was replaced elsewhere.', {
    vaultKeyVersion: 7,
  });

  const noticed = (): number | null => useUIStore.getState().staleVaultKeyVersion;

  /** ALICE saves an item through the real store, and the request is held on the wire. */
  async function saveHeld(): Promise<{ answer: (with_: Answer) => void; saved: Promise<unknown> }> {
    unlockedAs(ALICE);
    useUIStore.setState({ staleVaultKeyVersion: null });
    vi.mocked(cryptoService.encryptDataWithAad).mockResolvedValue({
      encrypted: 'c',
      iv: 'i',
      tag: 't',
    });
    useVaultStore.setState({
      items: [
        { id: ROW_ID, itemType: 'note', name: 'Before', data: {}, tags: [], favorite: false },
      ] as unknown as DecryptedVaultItem[],
    });
    const request = hold(ROW);
    const saved = outcome(
      useVaultStore.getState().updateItem(ROW_ID, 'note', 'After', { content: 'x' }),
    );
    await request.reached;
    return { answer: request.answer, saved };
  }

  it('raises the notice while its session lasts, a lock and an unlock in between included', async () => {
    const { answer, saved } = await saveHeld();
    await useAuthStore.getState().lock();
    unlockedAs(ALICE);

    answer(REFUSED_FOR_7);

    expect(await saved).toMatchObject({ response: { status: 409 } });
    expect(noticed()).toBe(7);
  });

  it.each([
    ['another account', BOB],
    ['the same account again', ALICE],
  ])('raises none over %s signed in since, and still fails the save', async (_who, next) => {
    const { answer, saved } = await saveHeld();
    await useAuthStore.getState().logout();
    const current = await signIn(next);

    answer(REFUSED_FOR_7);

    expect(await saved).toMatchObject({ response: { status: 409 } });
    expect(noticed()).toBeNull();
    expectSignedInAs(next, current);
  });

  it('raises none over the sign-in page either', async () => {
    const { answer, saved } = await saveHeld();
    await useAuthStore.getState().logout();

    answer(REFUSED_FOR_7);

    expect(await saved).toMatchObject({ response: { status: 409 } });
    expect(noticed()).toBeNull();
    expectSignedOut();
  });
});

describe('a CSRF token that arrives late', () => {
  const CSRF = '/api/v1/csrf-token';
  const csrf = (value: string): Answer => ok({ data: { csrfToken: value } });

  it('does not replace the newer one', async () => {
    const first = hold(CSRF);
    const late = ensureCsrfToken();
    await first.reached;
    clearCsrfToken();
    answers.set(CSRF, csrf('newer'));
    await expect(ensureCsrfToken()).resolves.toBe('newer');

    first.answer(csrf('older'));
    await late;

    await expect(ensureCsrfToken()).resolves.toBe('newer');
    expect(urls()).toEqual([CSRF, CSRF]);
  });

  it('does not make a third caller fetch again while the newer one is on its way', async () => {
    const first = hold(CSRF);
    const late = ensureCsrfToken();
    await first.reached;
    clearCsrfToken();
    const second = hold(CSRF);
    const newer = ensureCsrfToken();
    await second.reached;

    first.answer(csrf('older'));
    await late;
    const third = ensureCsrfToken();
    second.answer(csrf('newer'));

    await expect(Promise.all([newer, third])).resolves.toEqual(['newer', 'newer']);
    expect(urls()).toEqual([CSRF, CSRF]);
  });
});

describe('a sign-out asked for twice', () => {
  it('still reaches the server when its CSRF token has to be fetched first', async () => {
    // Each sign-out ends the session in this tab, so two that waited together would
    // each make the other's request out of date, and the server would hear of neither.
    unlockedAs(ALICE);
    const csrf = hold('/api/v1/csrf-token');
    const first = useAuthStore.getState().logout();
    const second = useAuthStore.getState().logout();
    await csrf.reached;

    csrf.answer(ok({ data: { csrfToken: 'csrf' } }));
    await Promise.all([first, second]);

    expect(sent.filter((request) => request.url === '/auth/logout')).toEqual([
      { url: '/auth/logout', bearer: `Bearer ${accessTokenFor(ALICE.userId)}` },
    ]);
    expectSignedOut();
  });
});

describe('a session that ends', () => {
  it.each([
    ['here', () => useAuthStore.getState().logout()],
    ['in another tab', () => useAuthStore.getState().endLocalSession('signed-out-elsewhere')],
  ])('%s stops its requests and its uploads in the same turn', async (_label, end) => {
    unlockedAs(ALICE);
    const epoch = sessionEpoch();
    const generation = documentsMutationGeneration();

    const ending = end();

    // Nothing was awaited: neither can be seen moved without the other.
    expect(sessionEpoch()).toBeGreaterThan(epoch);
    expect(documentsMutationGeneration()).toBeGreaterThan(generation);
    await ending;
  });
});

describe('what a caller says about work whose session ended', () => {
  it('is one sentence that blames nothing, whatever the caller would have said', () => {
    expect(getApiErrorMessage(new SessionOwnershipError('stale'), 'Check your password.')).toBe(
      'Your session ended before this finished.',
    );
  });
});

describe('a sign-out with no usable access token', () => {
  const CSRF = '/api/v1/csrf-token';
  const bearerOf = (url: string): (string | undefined)[] =>
    sent.filter((request) => request.url === url).map(({ bearer }) => bearer);
  /** ALICE's token, with this much of its life left. */
  const tokenEndingIn = (ms: number): string =>
    accessTokenWith({ sub: ALICE.userId, exp: Math.floor((Date.now() + ms) / 1000) });
  const FRESH = accessTokenFor(ALICE.userId, 9);

  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([
    // After a reload the account is remembered and the token is not.
    ['was never read back after a reload', () => null],
    ['has expired', () => tokenEndingIn(-1_000)],
    ['would expire on the way', () => tokenEndingIn(30_000)],
  ])('renews one that %s, and revokes the session with the new one', async (_label, held_) => {
    const old = held_();
    unlockedAs(ALICE, old);
    answers.set('/auth/refresh', token(FRESH));

    await useAuthStore.getState().logout();

    expect(urls().filter((url) => url !== CSRF)).toEqual(['/auth/refresh', '/auth/logout']);
    expect(bearerOf('/auth/logout')).toEqual([`Bearer ${FRESH}`]);
    expectSignedOut();
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toMatch(/^[0-9a-f]{32}:\d+$/);
    expect(useUIStore.getState().signedOutReason).toBeNull();
  });

  it('renews nothing while the token it holds is good for the request', async () => {
    const usable = tokenEndingIn(61_000 + 5_000);
    unlockedAs(ALICE, usable);

    await useAuthStore.getState().logout();

    expect(urls()).toEqual([CSRF, '/auth/logout']);
    expect(bearerOf('/auth/logout')).toEqual([`Bearer ${usable}`]);
  });

  it('stops the session’s work before it asks the server for anything', async () => {
    // A clipboard write needs the click that asked for the sign-out, which no request
    // may come before.
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });
    const secret = Uint8Array.from([7, 7, 7]);
    try {
      await copySecretToClipboard('s3cret', 30_000);
      holdEntries([
        {
          type: 'totp',
          secret,
          name: 'alice',
          issuer: 'Acme',
          algorithm: 'SHA1',
          digits: 6,
          counter: null,
        },
      ]);
      unlockedAs(ALICE, null);
      const generation = documentsMutationGeneration();
      const atFirstRequest = vi.fn();
      answers.set(CSRF, (config) => {
        atFirstRequest({
          copied: writeText.mock.lastCall?.[0] as unknown,
          key: [...secret],
          uploadsStopped: documentsMutationGeneration() > generation,
        });
        return ok({ data: { csrfToken: 'csrf' } })(config);
      });
      answers.set('/auth/refresh', token(FRESH));

      await useAuthStore.getState().logout();

      expect(atFirstRequest.mock.calls[0]).toEqual([
        { copied: '', key: [0, 0, 0], uploadsStopped: true },
      ]);
    } finally {
      __resetClipboardGuardForTests();
      Reflect.deleteProperty(navigator, 'clipboard');
    }
  });

  it('gives the request only what the renewal left of the five seconds', async () => {
    vi.useFakeTimers();
    unlockedAs(ALICE, null);
    const refresh = hold('/auth/refresh');
    const logout = hold('/auth/logout');
    const signingOut = useAuthStore.getState().logout();
    await refresh.reached;
    await vi.advanceTimersByTimeAsync(4_900);
    refresh.answer(token(FRESH));
    await logout.reached;

    await vi.advanceTimersByTimeAsync(99);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);

    await vi.advanceTimersByTimeAsync(1);
    // Awaited, not expected to have settled: the announcement that follows hashes the
    // account's id on a real thread, which no fake clock hurries.
    await signingOut;
    expectSignedOut();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('gives up a renewal that takes longer, and ignores what it answers later', async () => {
    vi.useFakeTimers();
    unlockedAs(ALICE, null);
    const refresh = hold('/auth/refresh');
    const signingOut = useAuthStore.getState().logout();
    await refresh.reached;

    await vi.advanceTimersByTimeAsync(4_999);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
    await vi.advanceTimersByTimeAsync(1);
    await signingOut;
    expectSignedOut();

    refresh.answer(token(FRESH));
    await vi.advanceTimersByTimeAsync(10_000);
    expect(useAuthStore.getState().accessToken).toBeNull();
    expect(urls()).toEqual([CSRF, '/auth/refresh']);
  });

  it.each([
    ['its renewal', null],
    ['its own request', accessTokenFor(ALICE.userId)],
  ])('does not wait longer for the CSRF token of %s', async (_label, held_) => {
    vi.useFakeTimers();
    unlockedAs(ALICE, held_);
    const csrf = hold(CSRF);
    const signingOut = useAuthStore.getState().logout();
    await csrf.reached;

    await vi.advanceTimersByTimeAsync(5_000);
    await signingOut;
    expectSignedOut();

    csrf.answer(ok({ data: { csrfToken: 'late' } }));
    await vi.advanceTimersByTimeAsync(10_000);
    expect(urls().filter((url) => url !== CSRF)).toEqual([]);
  });

  it('leaves the shared sign-in alone when it turns out to be another account’s', async () => {
    unlockedAs(ALICE, null);
    localStorage.setItem(REMEMBER_HINT_KEY, '1');
    answers.set('/auth/refresh', token(accessTokenFor(BOB.userId)));

    await useAuthStore.getState().logout();

    expectSignedOut();
    expect(urls()).toEqual([CSRF, '/auth/refresh']);
    // This account's other tabs still hold its keys, and only they answer to its name.
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)?.split(':')[0]).toBe(
      await deriveUserHash(ALICE.userId),
    );
    expect(localStorage.getItem(REMEMBER_HINT_KEY)).toBe('1');
    // Worth saying: this account's own session could not be ended from here.
    expect(useUIStore.getState().signedOutReason).toBe('account-switched');
  });

  it.each([
    ['is refused', refuse(401)],
    ['is rate limited', refuse(429, 'Too many requests')],
    ['meets a server error', refuse(500, 'Internal Server Error')],
    ['never leaves the browser', () => Promise.reject(new AxiosError('Network Error'))],
  ])('still ends the session here when the renewal %s', async (_label, answer) => {
    unlockedAs(ALICE, null);
    answers.set('/auth/refresh', answer as Answer);

    await useAuthStore.getState().logout();

    expectSignedOut();
    expect(urls()).toEqual([CSRF, '/auth/refresh']);
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).not.toBeNull();
  });

  it('sends the token it had when the renewal fails: it can still have a minute to live', async () => {
    const old = tokenEndingIn(30_000);
    unlockedAs(ALICE, old);
    answers.set('/auth/refresh', refuse(503, 'Service Unavailable'));

    await useAuthStore.getState().logout();

    expect(urls().filter((url) => url !== CSRF)).toEqual(['/auth/refresh', '/auth/logout']);
    expect(bearerOf('/auth/logout')).toEqual([`Bearer ${old}`]);
    expectSignedOut();
  });

  it('never overtakes its own renewal, which would leave the renewed session behind', async () => {
    // The server ends the session of the cookie it is sent. While a renewal is out that
    // is the spent one, and the session goes on under the cookie of the answer.
    vi.useFakeTimers();
    const old = tokenEndingIn(30_000);
    unlockedAs(ALICE, old);
    const refresh = hold('/auth/refresh');
    const signingOut = useAuthStore.getState().logout();
    await refresh.reached;
    await vi.advanceTimersByTimeAsync(4_000);
    expect(urls()).not.toContain('/auth/logout');

    refresh.answer(token(FRESH));
    await vi.advanceTimersByTimeAsync(0);
    await signingOut;

    expect(urls().filter((url) => url !== CSRF)).toEqual(['/auth/refresh', '/auth/logout']);
    // The late answer is not adopted, but its cookie is the one sent along.
    expect(bearerOf('/auth/logout')).toEqual([`Bearer ${old}`]);
    expectSignedOut();
  });

  it('leaves the shared sign-in alone also when it learns late that it is another account’s', async () => {
    // The old token could still be sent here: only the renewal's answer says not to.
    vi.useFakeTimers();
    unlockedAs(ALICE, tokenEndingIn(30_000));
    const refresh = hold('/auth/refresh');
    const signingOut = useAuthStore.getState().logout();
    await refresh.reached;
    await vi.advanceTimersByTimeAsync(4_000);
    refresh.answer(token(accessTokenFor(BOB.userId)));
    await vi.advanceTimersByTimeAsync(0);
    await signingOut;

    expect(urls()).toEqual([CSRF, '/auth/refresh']);
    expectSignedOut();
    const told = localStorage.getItem(LOGOUT_EVENT_KEY);
    expect(told?.split(':')[0]).toBe(await deriveUserHash(ALICE.userId));
  });

  it('sends a token that is still good for a moment when its renewal gets no turn', async () => {
    vi.useFakeTimers();
    const locks = withLocks();
    locks.holdElsewhere();
    const old = tokenEndingIn(30_000);
    unlockedAs(ALICE, old);
    const signingOut = useAuthStore.getState().logout();
    await vi.advanceTimersByTimeAsync(2_999);
    expect(sent).toEqual([]);

    await vi.advanceTimersByTimeAsync(1);
    await signingOut;

    expect(urls()).toEqual([CSRF, '/auth/logout']);
    expect(bearerOf('/auth/logout')).toEqual([`Bearer ${old}`]);
    expectSignedOut();
  });

  it('waits for the renewal of one that could run out during the sign-out itself', async () => {
    vi.useFakeTimers({ now: 1_000_000_000_000 });
    const locks = withLocks();
    const release = locks.holdElsewhere();
    unlockedAs(ALICE, tokenEndingIn(5_000));
    answers.set('/auth/refresh', token(FRESH));
    const signingOut = useAuthStore.getState().logout();
    await vi.advanceTimersByTimeAsync(4_000);
    expect(sent).toEqual([]);

    release();
    await vi.advanceTimersByTimeAsync(0);
    await signingOut;

    expect(bearerOf('/auth/logout')).toEqual([`Bearer ${FRESH}`]);
    expectSignedOut();
  });

  it('is joined by a request that is refused meanwhile, instead of renewing twice', async () => {
    // Stopping the uploads sends their cancels, which carry the same expired token.
    const old = tokenEndingIn(-1_000);
    unlockedAs(ALICE, old);
    answers.set('/documents/uploads/1', (config) =>
      config.headers.Authorization === `Bearer ${old}`
        ? refuse(401, 'Invalid or expired token')(config)
        : ok({ success: true })(config),
    );
    const refresh = hold('/auth/refresh');
    const signingOut = useAuthStore.getState().logout();
    const cancel = outcome(api.delete('/documents/uploads/1'));
    await refresh.reached;
    await vi.waitFor(() => expect(bearerOf('/documents/uploads/1')).toHaveLength(1));
    await new Promise((resolve) => setTimeout(resolve, 0));

    refresh.answer(token(FRESH));
    await signingOut;
    await cancel;

    expect(urls().filter((url) => url === '/auth/refresh')).toHaveLength(1);
    expect(bearerOf('/auth/logout')).toEqual([`Bearer ${FRESH}`]);
  });

  it('is withdrawn while it still waits to be sent when another tab signs the account out', async () => {
    const value = await logoutEventOf(ALICE);
    clearCsrfToken();
    unlockedAs(ALICE);
    const csrf = hold(CSRF);
    const signingOut = useAuthStore.getState().logout();
    await csrf.reached;
    otherTabSignedOut(value);
    await vi.waitFor(expectSignedOut);

    csrf.answer(ok({ data: { csrfToken: 'late' } }));
    await signingOut;

    // Ending it on the server was up to the tab that said so, which had its own time for it.
    expect(urls()).not.toContain('/auth/logout');
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toBeNull();
  });

  it.each([
    ['the renewal is answered', token(FRESH)],
    ['the renewal is refused', refuse(401)],
  ])('never signs out an account that signed in here before %s', async (_label, answer) => {
    unlockedAs(ALICE, null);
    const refresh = hold('/auth/refresh');
    const signingOut = useAuthStore.getState().logout();
    await refresh.reached;
    await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
    const current = await signIn(BOB);
    sent = [];

    refresh.answer(answer);
    await signingOut;

    expectSignedInAs(BOB, current);
    expect(urls()).not.toContain('/auth/logout');
    expect(localStorage.getItem(LOGOUT_EVENT_KEY)).toBeNull();
  });

  it('gives the lock back when its time is up, so a stalled connection holds up no other tab', async () => {
    vi.useFakeTimers();
    const locks = withLocks();
    unlockedAs(ALICE, null);
    const csrf = hold(CSRF);
    const signingOut = useAuthStore.getState().logout();
    await csrf.reached;
    await vi.advanceTimersByTimeAsync(4_999);
    expect(locks.taken).toBe(true);
    await vi.advanceTimersByTimeAsync(1);
    await signingOut;

    expect(locks.taken).toBe(false);
    expect(urls()).toEqual([CSRF]);
  });

  it.each([
    ['during the second step of a sign-in', { user: { userId: '', email: 'a@b.c' } }],
    ['when the account was never read back', { user: null, isAuthenticated: true }],
  ])('asks for no renewal %s, which could be anyone’s', async (_label, state) => {
    useAuthStore.setState(state);

    await useAuthStore.getState().logout();

    expect(sent).toEqual([]);
    expectSignedOut();
  });
});

describe('a session the server has already refused', () => {
  const EXPIRED = accessTokenWith({ sub: ALICE.userId, exp: 1_000 });
  const times = (url: string): number => urls().filter((seen) => seen === url).length;

  beforeEach(() => {
    answers.set('/auth/refresh', refuse(401));
  });

  it('is signed out by a request without asking for another refresh', async () => {
    unlockedAs(ALICE, EXPIRED);
    answers.set('/vault/items', refuse(401, 'Invalid or expired token'));

    await outcome(api.get('/vault/items'));

    await vi.waitFor(expectSignedOut);
    expect(times('/auth/refresh')).toBe(1);
  });

  it('is signed out by a reloaded page without asking for another refresh', async () => {
    unlockedAs(ALICE, null);
    renderVault();
    await act(async () => {
      await vi.waitFor(expectSignedOut);
    });

    expect(times('/auth/refresh')).toBe(1);
  });

  it('is signed out by the unlock screen without asking for another refresh', async () => {
    unlockedAs(ALICE, null);
    useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });
    render(createElement(MemoryRouter, null, createElement(UnlockScreen)));

    fireEvent.change(screen.getByLabelText('Master Password'), { target: { value: 'secret' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /unlock vault/i }));
      await vi.waitFor(expectSignedOut);
    });

    expect(times('/auth/refresh')).toBe(1);
  });
});

describe('a refresh with a deadline', () => {
  const CSRF = '/api/v1/csrf-token';

  it('adopts nothing once the deadline has passed, although the session is the same', async () => {
    unlockedAs(ALICE);
    const refresh = hold('/auth/refresh');
    const deadline = new AbortController();
    const pending = outcome(performTokenRefresh({ signal: deadline.signal }));
    await refresh.reached;
    deadline.abort();
    refresh.answer(token(accessTokenFor(ALICE.userId, 2)));

    expect(await pending).toMatchObject({ name: 'AbortError' });
    expectSignedInAs(ALICE, accessTokenFor(ALICE.userId));
  });

  it('is not sent when the deadline has already passed', async () => {
    unlockedAs(ALICE);

    const pending = performTokenRefresh({ signal: AbortSignal.abort() });

    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
    expect(sent).toEqual([]);
    expectSignedInAs(ALICE, accessTokenFor(ALICE.userId));
  });

  it('is not sent without the lock when another tab holds it past the deadline', async () => {
    // Sent anyway, it could present the cookie that tab is just spending, which the
    // server answers as a stolen one: every session revoked, and the owner warned.
    const locks = withLocks();
    locks.holdElsewhere();
    unlockedAs(ALICE);
    const deadline = new AbortController();
    const pending = outcome(performTokenRefresh({ signal: deadline.signal }));
    expect(locks.waiting).toBe(1);
    deadline.abort(new DOMException('Out of time', 'TimeoutError'));
    expect(locks.waiting).toBe(0);

    expect(await pending).toMatchObject({ message: 'Out of time' });
    expect(sent).toEqual([]);
    expectSignedInAs(ALICE, accessTokenFor(ALICE.userId));
  });

  it('leaves nothing for the lock to run past the deadline', async () => {
    const locks = withLocks();
    locks.holdElsewhere();
    const run = vi.fn(() => Promise.resolve('sent'));
    const deadline = new AbortController();
    const pending = outcome(withRefreshLock(run, { signal: deadline.signal }));
    deadline.abort();

    expect(await pending).toMatchObject({ name: 'AbortError' });
    expect(run).not.toHaveBeenCalled();
  });

  it('is sent without the lock when the browser cannot give one and there is time left', async () => {
    __setRefreshLocks({
      request: () => Promise.reject(new DOMException('Not here', 'SecurityError')),
    } as unknown as RefreshLocks);
    unlockedAs(ALICE);
    const renewed = accessTokenFor(ALICE.userId, 2);
    answers.set('/auth/refresh', token(renewed));

    await performTokenRefresh({ signal: new AbortController().signal });

    expect(urls()).toEqual([CSRF, '/auth/refresh']);
    expectSignedInAs(ALICE, renewed);
  });

  it('gives the lock back at the deadline while it still waits for its CSRF token', async () => {
    const locks = withLocks();
    unlockedAs(ALICE);
    const csrf = hold(CSRF);
    const deadline = new AbortController();
    const pending = outcome(performTokenRefresh({ signal: deadline.signal }));
    await csrf.reached;
    expect(locks.taken).toBe(true);
    deadline.abort();

    expect(await pending).toMatchObject({ name: 'AbortError' });
    expect(locks.taken).toBe(false);
    expect(urls()).toEqual([CSRF]);
  });

  it('gives it back too when the token is refused and another has to be fetched', async () => {
    const locks = withLocks();
    unlockedAs(ALICE);
    const refresh = hold('/auth/refresh');
    const deadline = new AbortController();
    const pending = outcome(performTokenRefresh({ signal: deadline.signal }));
    await refresh.reached;
    const csrf = hold(CSRF);
    refresh.answer(refuse(403, 'invalid csrf token'));
    await csrf.reached;
    deadline.abort();
    await pending;

    expect(locks.taken).toBe(false);
    csrf.answer(ok({ data: { csrfToken: 'late' } }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(urls()).toEqual([CSRF, '/auth/refresh', CSRF]);
  });

  it('keeps the lock for a request already sent, until that is answered', async () => {
    // Dropping it would leave the browser with a cookie the server has already spent, and
    // whoever refreshes next, another account included, taken for a thief.
    const locks = withLocks();
    unlockedAs(ALICE);
    const answer = held<undefined>();
    let cancelled: boolean | undefined;
    const reached = held<undefined>();
    answers.set('/auth/refresh', async (config) => {
      reached.resolve(undefined);
      await answer.promise;
      cancelled = config.signal?.aborted ?? false;
      return token(accessTokenFor(ALICE.userId, 2))(config);
    });
    const deadline = new AbortController();
    const pending = outcome(performTokenRefresh({ signal: deadline.signal }));
    await reached.promise;
    deadline.abort();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(locks.taken).toBe(true);

    answer.resolve(undefined);
    expect(await pending).toMatchObject({ name: 'AbortError' });
    expect(cancelled).toBe(false);
    expect(locks.taken).toBe(false);
    expectSignedInAs(ALICE, accessTokenFor(ALICE.userId));
  });
});

/**
 * Signing in replaces the browser's one sign-in cookie, signing out clears it, and a
 * refresh swaps it. Answered in the wrong order, they undo each other.
 */
describe('sign-in, sign-out and refresh take turns', () => {
  const CSRF = '/api/v1/csrf-token';
  const posts = (): string[] => urls().filter((url) => url !== CSRF);

  /** The second step of a sign-in, waiting for its code. */
  function askedForACode(): void {
    useAuthStore.setState({
      twoFactorRequired: true,
      tempToken: 'challenge',
      mek: keyOf('derived-mek'),
      user: { userId: '', email: BOB.email },
    });
  }

  const signedInAs = (user: typeof ALICE, serial: number): Answer =>
    ok({
      success: true,
      data: {
        accessToken: accessTokenFor(user.userId, serial),
        encryptedVaultKey: 'e',
        vaultKeyIv: 'i',
        vaultKeyTag: 't',
        vaultKeyVersion: 0,
        kdfIterations: KDF_ITERATIONS,
      },
    });

  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([
    ['a sign-in', '/auth/login', () => signIn(BOB, 7)],
    [
      'the second step of a sign-in',
      '/auth/login/2fa',
      () => {
        askedForACode();
        answers.set('/auth/login/2fa', signedInAs(BOB, 7));
        return useAuthStore.getState().verify2fa('123456');
      },
    ],
  ])('%s waits for the refresh another tab has under way', async (_label, url, start) => {
    const locks = withLocks();
    const release = locks.holdElsewhere();
    const signingIn = start();
    await vi.waitFor(() => expect(locks.waiting).toBe(1));
    expect(sent).toEqual([]);

    release();
    await signingIn;

    expect(posts()).toEqual([url]);
    expect(locks.ran).toEqual(['held']);
    expect(locks.taken).toBe(false);
    expectSignedInAs(BOB, accessTokenFor(BOB.userId, 7));
  });

  it('a sign-in waits for a refresh this tab still has under way', async () => {
    const locks = withLocks();
    unlockedAs(ALICE);
    const refresh = hold('/auth/refresh');
    const refreshing = outcome(performTokenRefresh());
    await refresh.reached;
    await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
    const signingIn = signIn(BOB, 7);
    await vi.waitFor(() => expect(locks.waiting).toBe(1));
    expect(posts()).toEqual(['/auth/refresh']);

    refresh.answer(token(accessTokenFor(ALICE.userId, 2)));
    await signingIn;

    expectOwnership(await refreshing, 'stale');
    expect(posts()).toEqual(['/auth/refresh', '/auth/login']);
    expectSignedInAs(BOB, accessTokenFor(BOB.userId, 7));
  });

  it('a sign-in goes ahead when the browser cannot give the lock', async () => {
    __setRefreshLocks({
      request: () => Promise.reject(new DOMException('Too long', 'TimeoutError')),
    } as unknown as RefreshLocks);

    const current = await signIn(BOB, 7);

    expect(posts()).toEqual(['/auth/login']);
    expectSignedInAs(BOB, current);
  });

  it('a sign-in still waits its turn in a browser that cannot limit the wait', async () => {
    // `AbortSignal.timeout` is newer than the locks.
    const timeout = vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => {
      throw new TypeError('AbortSignal.timeout is not a function');
    });
    try {
      const locks = withLocks();
      const release = locks.holdElsewhere();
      const signingIn = signIn(BOB, 7);
      await vi.waitFor(() => expect(locks.waiting).toBe(1));
      expect(locks.asked).toEqual([{}]);
      release();

      expectSignedInAs(BOB, await signingIn);
      expect(locks.ran).toEqual(['held']);
      expect(posts()).toEqual(['/auth/login']);
    } finally {
      timeout.mockRestore();
    }
  });

  it('the key is derived before the lock is asked for, so no other tab waits for that', async () => {
    const locks = withLocks();
    const derived = held<Awaited<ReturnType<typeof cryptoService.deriveKeys>>>();
    vi.mocked(cryptoService.deriveKeys).mockReturnValue(derived.promise);
    const signingIn = signIn(BOB, 7);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(locks.asked).toEqual([]);

    derived.resolve({ masterEncryptionKey: keyOf('derived-mek'), authKey: new ArrayBuffer(32) });
    await signingIn;
    expect(locks.ran).toEqual(['held']);
  });

  it('a failure to open the vault after a sign-in does not send the sign-in again', async () => {
    withLocks();
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(
      new DOMException('Bad key', 'OperationError'),
    );

    expect(await outcome(signIn(BOB))).toMatchObject({ name: 'OperationError' });

    expect(posts()).toEqual(['/auth/login']);
    expect(cryptoService.deriveKeys).toHaveBeenCalledTimes(1);
  });

  it('a request that fails inside the lock is not sent again without it', async () => {
    const locks = withLocks();
    answers.set('/auth/login', () => Promise.reject(new DOMException('Gone', 'NetworkError')));

    const refused = outcome(
      loginApi({
        email: BOB.email,
        authHash: 'hash',
        deviceInfo: { userAgent: '', fingerprint: '' },
      }),
    );

    expect(await refused).toMatchObject({ name: 'NetworkError' });
    expect(posts()).toEqual(['/auth/login']);
    expect(locks.taken).toBe(false);
  });

  it.each([
    ['a sign-in', () => signIn(BOB)],
    [
      'a two-factor code',
      () => {
        askedForACode();
        return useAuthStore.getState().verify2fa('123456');
      },
    ],
  ])(
    '%s refused with a 401 asks for no refresh, which would wait for itself',
    async (_l, start) => {
      // A token is held only when a session began behind the sign-in page, and it is what
      // makes an ordinary request refresh.
      const locks = withLocks();
      useAuthStore.setState({ accessToken: accessTokenFor(ALICE.userId) });
      const signingIn = start();
      answers.set('/auth/login', refuse(401));
      answers.set('/auth/login/2fa', refuse(401));

      expect(await outcome(signingIn)).toMatchObject({ response: { status: 401 } });

      expect(posts()).not.toContain('/auth/refresh');
      expect(locks.asked).toHaveLength(1);
      expect(locks.taken).toBe(false);
    },
  );

  it('a sign-in is not sent when a session began here while it waited', async () => {
    const locks = withLocks();
    const release = locks.holdElsewhere();
    const signingIn = outcome(signIn(BOB));
    await vi.waitFor(() => expect(locks.waiting).toBe(1));
    advanceSessionEpoch();
    release();

    expectOwnership(await signingIn, 'stale');
    expect(posts()).toEqual([]);
  });

  it('a sign-out renews and then ends the session, each in its turn', async () => {
    const locks = withLocks();
    unlockedAs(ALICE, null);
    answers.set('/auth/refresh', token(accessTokenFor(ALICE.userId, 2)));

    await useAuthStore.getState().logout();

    expect(posts()).toEqual(['/auth/refresh', '/auth/logout']);
    expect(locks.ran).toEqual(['held', 'held']);
    expect(locks.taken).toBe(false);
  });

  it('a sign-out waits three seconds for its turn, and then goes ahead without it', async () => {
    vi.useFakeTimers();
    const locks = withLocks();
    locks.holdElsewhere();
    unlockedAs(ALICE);
    const signingOut = useAuthStore.getState().logout();

    await vi.advanceTimersByTimeAsync(2_999);
    expect(sent).toEqual([]);
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
    await vi.advanceTimersByTimeAsync(1);
    await signingOut;

    expect(sent.filter(({ url }) => url !== CSRF)).toEqual([
      { url: '/auth/logout', bearer: `Bearer ${accessTokenFor(ALICE.userId)}` },
    ]);
    expect(locks.waiting).toBe(0);
    expectSignedOut();
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([
    ['takes the lock when it is free', false, 'held'],
    ['does not wait for it when it is taken', true, 'without'],
  ])('a sign-out whose renewal took over three seconds %s', async (_label, taken, ran) => {
    // Without the lock, its answer could clear the cookie another tab is just receiving.
    vi.useFakeTimers();
    const locks = withLocks();
    unlockedAs(ALICE, null);
    const refresh = hold('/auth/refresh');
    const signingOut = useAuthStore.getState().logout();
    await refresh.reached;
    if (taken) {
      // The next in line gets it the moment the renewal gives it back, and keeps it.
      void locks.manager.request('hv-token-refresh', {}, () => new Promise(() => {}));
    }
    await vi.advanceTimersByTimeAsync(3_500);
    refresh.answer(token(accessTokenFor(ALICE.userId, 2)));
    await vi.advanceTimersByTimeAsync(0);
    await signingOut;

    expect(posts()).toEqual(['/auth/refresh', '/auth/logout']);
    expect(locks.ran.at(-1)).toBe(ran);
    expectSignedOut();
  });

  it('a sign-out waiting for its turn never ends the session that began here meanwhile', async () => {
    const locks = withLocks();
    const release = locks.holdElsewhere();
    unlockedAs(ALICE);
    const signingOut = useAuthStore.getState().logout();
    await vi.waitFor(() => expect(locks.waiting).toBe(1));
    await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
    const signingIn = signIn(BOB, 7);
    await vi.waitFor(() => expect(locks.waiting).toBe(2));
    release();
    await Promise.all([signingOut, signingIn]);

    expect(posts()).toEqual(['/auth/login']);
    expectSignedInAs(BOB, accessTokenFor(BOB.userId, 7));
  });

  it('a sign-out gives the lock back when its time is up', async () => {
    vi.useFakeTimers();
    const locks = withLocks();
    unlockedAs(ALICE);
    const csrf = hold(CSRF);
    const signingOut = useAuthStore.getState().logout();
    await csrf.reached;
    await vi.advanceTimersByTimeAsync(5_000);
    await signingOut;

    expect(locks.taken).toBe(false);
    expectSignedOut();
  });

  it('a sign-out refused with a 401 is not sent again and renews nothing', async () => {
    const locks = withLocks();
    unlockedAs(ALICE);
    answers.set('/auth/logout', refuse(401));

    await useAuthStore.getState().logout();

    expect(posts()).toEqual(['/auth/logout']);
    expect(locks.taken).toBe(false);
    expectSignedOut();
  });
});
