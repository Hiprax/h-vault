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
import { advanceSessionEpoch, sessionEpoch } from '../src/lib/sessionEpoch';
import { SessionOwnershipError } from '../src/lib/sessionOwnership';
import { getApiErrorMessage } from '../src/lib/utils';
import {
  api,
  clearCsrfToken,
  ensureCsrfToken,
  performTokenRefresh,
} from '../src/services/api/client';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { clearHealthResults } from '../src/services/health/healthResultsDb';
import { deriveUserHash, offlineCache } from '../src/services/offlineCache';
import { REMEMBER_HINT_KEY, useAuthStore } from '../src/stores/authStore';
import { documentsMutationGeneration, useDocumentsStore } from '../src/stores/documentsStore';
import { useUIStore } from '../src/stores/uiStore';
import { accessTokenFor, accessTokenWith } from './support/accessTokens';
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
  (status: number, message = 'UNAUTHORIZED'): Answer =>
  (config) =>
    Promise.reject(
      new AxiosError(`status ${String(status)}`, AxiosError.ERR_BAD_REQUEST, config, undefined, {
        status,
        statusText: 'Refused',
        data: { success: false, message, statusCode: status, statusText: 'Refused' },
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
    encryptedVaultKeyData: { encrypted: 'e', iv: 'i', tag: 't' },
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
    const granted = held<undefined>();
    const queued = held<undefined>();
    Object.defineProperty(navigator, 'locks', {
      configurable: true,
      value: {
        request: async (_name: string, _options: unknown, run: () => Promise<unknown>) => {
          queued.resolve(undefined);
          await granted.promise;
          return run();
        },
      },
    });
    try {
      unlockedAs(ALICE);
      const pending = outcome(performTokenRefresh());
      await queued.promise;
      await useAuthStore.getState().logout();
      granted.resolve(undefined);

      expectOwnership(await pending, 'stale');
      expect(urls()).not.toContain('/auth/refresh');
    } finally {
      Reflect.deleteProperty(navigator, 'locks');
    }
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
