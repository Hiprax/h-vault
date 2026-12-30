/**
 * The client opens a vault key that is bound to its epoch and generation, wherever it
 * reads one, and says at every sign-in that it can.
 *
 * Bound means sealed with additional data: opened without exactly that binding, the
 * wrapper does not open at all, and the person sees a wrong password, a "replaced"
 * key or a refused backup. So each reader has to carry the binding from the answer it
 * came in to the one place that opens it. The wrappers here are sealed by
 * `support/boundWrapper.ts`, from the specification and not by the client.
 *
 * The `api` instance, the stores and the crypto are real; an adapter is the server,
 * and only the password stretch is a plain digest.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import axios, { AxiosError, type AxiosAdapter, type AxiosResponse } from 'axios';
import { changePasswordSchema, registerSchema, type IUserProfile } from '@hvault/shared';

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));
vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    clear: vi.fn().mockResolvedValue(undefined),
    setUser: vi.fn().mockResolvedValue(undefined),
  },
}));

import { REMEMBER_HINT_KEY, useAuthStore } from '../src/stores/authStore';
import { api, clearCsrfToken } from '../src/services/api/client';
import { cryptoService } from '../src/services/crypto/cryptoService';
import {
  holdsAccountVaultKey,
  isSameWrapper,
  newPendingWrapperFields,
  newWrapperFields,
  pendingWrapperOf,
  registeredWrapperFields,
} from '../src/services/crypto/accountVaultKey';
import { resumeSession } from '../src/services/auth/sessionResume';
import { checkFileKeys } from '../src/services/backup/backupFileKeys';
import { deriveWrapKey, unwrapDek } from '../src/services/crypto/documentCryptoService';
import { completeTransfer, type TransferContext } from '../src/services/documents/uploadRecovery';
import type { UploadSession } from '../src/stores/documentsStore';
import { scanUnreadableEntries } from '../src/services/vault/unreadableEntries';
import { judgeHeldKey } from '../src/lib/masterPasswordProof';
import {
  checkHeldVaultKey,
  resetHeldVaultKeyChecks,
  settleHeldVaultKeyChecks,
} from '../src/stores/heldVaultKey';
import { accessTokenFor } from './support/accessTokens';
import { EPOCH, LIVE, PENDING, bindKey, inAnAnswer } from './support/boundWrapper';

const USER = { userId: '65a1b2c3d4e5f60718293a4b', email: 'owner@example.com' };
const PASSWORD = 'MasterPassword1!';

let mek: CryptoKey;
let vaultKey: CryptoKey;
let bound: Awaited<ReturnType<typeof bindKey>>;
/** What each endpoint answers, and every body it was sent. */
let answers: Record<string, unknown>;
let sent: { url: string; body: unknown }[];

const digestKey = async (text: string): Promise<CryptoKey> =>
  crypto.subtle.importKey(
    'raw',
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)),
    'AES-GCM',
    true,
    ['encrypt', 'decrypt'],
  );

const server: AxiosAdapter = (config) => {
  const url = config.url ?? '';
  if (typeof config.data === 'string') sent.push({ url, body: JSON.parse(config.data) as unknown });
  const data = url.includes('csrf-token') ? { csrfToken: 'csrf' } : (answers[url] ?? []);
  return Promise.resolve({
    data: { success: true, data, pagination: { totalPages: 1 } },
    status: 200,
    statusText: 'OK',
    headers: {},
    config,
  } as AxiosResponse);
};

const bodyOf = (url: string): unknown => sent.find((request) => request.url === url)?.body;

const signedIn = () => ({
  accessToken: accessTokenFor(USER.userId),
  ...inAnAnswer(bound),
  kdfIterations: 600_000,
  kdfAlgorithm: 'PBKDF2-SHA256',
  vaultKeyVersion: 3,
});

const profile = (): IUserProfile =>
  ({
    _id: USER.userId,
    email: USER.email,
    ...inAnAnswer(bound),
    vaultKeyVersion: 3,
    interruptedRotation: false,
    kdfIterations: 600_000,
    settings: { backup: {} },
  }) as unknown as IUserProfile;

/** Whether the store now holds the account's vault key, and what it recorded of it. */
async function expectOpened(): Promise<void> {
  const state = useAuthStore.getState();
  const raw = await crypto.subtle.exportKey('raw', vaultKey);
  expect(await cryptoService.vaultKeyEqualsRaw(state.vaultKey!, raw)).toBe(true);
  expect(state.encryptedVaultKeyData).toEqual(bound);
  expect(state.vaultKeyVersion).toBe(3);
}

const unlockedState = () => ({
  accessToken: accessTokenFor(USER.userId),
  user: USER,
  isAuthenticated: true,
  isLocked: false,
  vaultKey,
  mek,
  vaultKeyVersion: 3,
  encryptedVaultKeyData: bound,
});

const originalApiAdapter = api.defaults.adapter;
const originalAxiosAdapter = axios.defaults.adapter;

beforeEach(async () => {
  vi.spyOn(cryptoService, 'deriveKeys').mockImplementation(async (password) => ({
    masterEncryptionKey: await digestKey(`mek:${password}`),
    authKey: new TextEncoder().encode(password).buffer as ArrayBuffer,
  }));
  mek = await digestKey(`mek:${PASSWORD}`);
  vaultKey = await cryptoService.importVaultKey(cryptoService.generateVaultKey());
  bound = await bindKey(vaultKey, mek, LIVE);
  answers = { '/user/profile': profile() };
  sent = [];
  resetHeldVaultKeyChecks();
  clearCsrfToken();
  localStorage.clear();
  api.defaults.adapter = server;
  axios.defaults.adapter = server;
});

afterEach(async () => {
  await settleHeldVaultKeyChecks();
  await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
  if (originalApiAdapter !== undefined) api.defaults.adapter = originalApiAdapter;
  if (originalAxiosAdapter !== undefined) axios.defaults.adapter = originalAxiosAdapter;
  clearCsrfToken();
  vi.restoreAllMocks();
});

describe('a bound vault key opens', () => {
  it('at a sign-in, which says the client understands it', async () => {
    answers['/auth/login'] = signedIn();

    await useAuthStore.getState().login(USER.email, PASSWORD);

    await expectOpened();
    expect(bodyOf('/auth/login')).toMatchObject({ email: USER.email, vaultKeyFormat: 2 });
  });

  it('at the second factor, which says so as well', async () => {
    answers['/auth/login'] = { twoFactorRequired: true, tempToken: 'temp' };
    answers['/auth/login/2fa'] = signedIn();

    await useAuthStore.getState().login(USER.email, PASSWORD);
    await useAuthStore.getState().verify2fa('123456');

    await expectOpened();
    expect(bodyOf('/auth/login/2fa')).toMatchObject({ code: '123456', vaultKeyFormat: 2 });
  });

  it.each([
    ['from the answer of the unlock check', true],
    ['from the copy kept since the sign-in', false],
  ])('at an unlock, %s', async (_name, live) => {
    useAuthStore.setState({ ...unlockedState(), isLocked: true, vaultKey: null, mek: null });

    await useAuthStore
      .getState()
      .unlock(PASSWORD, undefined, live ? { ...inAnAnswer(bound), vaultKeyVersion: 3 } : undefined);

    await expectOpened();
  });

  it('after a resumed session, whose stored copy keeps the binding', async () => {
    answers['/auth/refresh'] = { accessToken: accessTokenFor(USER.userId) };
    localStorage.setItem(REMEMBER_HINT_KEY, '1');

    expect(await resumeSession()).toBe(true);

    expect(useAuthStore.getState().encryptedVaultKeyData).toEqual(bound);
    await useAuthStore.getState().unlock(PASSWORD);
    await expectOpened();
  });

  it('when a session asks whether its key is still the account’s', async () => {
    useAuthStore.setState(unlockedState());

    checkHeldVaultKey(vaultKey);
    await settleHeldVaultKeyChecks();

    // Not locked for a key that was "replaced".
    expect(useAuthStore.getState()).toMatchObject({ isLocked: false, lockReason: null });
    expect(useAuthStore.getState().vaultKey).toBe(vaultKey);
    expect(await judgeHeldKey(vaultKey, 3, profile(), mek, USER.email)).toBe('current');
  });

  it('when an upload finishes after a rotation made elsewhere', async () => {
    useAuthStore.setState(unlockedState());
    const theirs = await cryptoService.importVaultKey(cryptoService.generateVaultKey());
    answers['/user/profile'] = {
      ...profile(),
      ...inAnAnswer(await bindKey(theirs, mek, PENDING)),
      vaultKeyVersion: 4,
    };
    const id = '66c0f1a2b3c4d5e6f7a8b9c0';
    const complete = `/documents/uploads/${id}/complete`;
    api.defaults.adapter = async (config) => {
      const answer = await server(config);
      if (config.url !== complete || sent.filter(({ url }) => url === complete).length > 1) {
        return answer;
      }
      throw new AxiosError('stale', 'ERR_BAD_REQUEST', config, undefined, {
        ...answer,
        status: 409,
        data: { success: false, message: 'rotated', data: { vaultKeyVersion: 4 } },
      });
    };
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const ctx: TransferContext = {
      uploadId: id,
      session: { dek, wake: null } as unknown as UploadSession,
      signal: new AbortController().signal,
      report: () => undefined,
    };

    await completeTransfer(ctx, { encryptedMeta: 'm', metaIv: 'i', metaTag: 't' }, vaultKey, 3);

    const again = sent.filter(({ url }) => url === complete)[1]?.body as Record<string, string>;
    expect(again.vaultKeyVersion).toBe(4);
    const wrapped = {
      encryptedDek: again.encryptedDek!,
      dekIv: again.dekIv!,
      dekTag: again.dekTag!,
    };
    expect(await unwrapDek(wrapped, await deriveWrapKey(theirs, id))).toEqual(dek);
  });

  it('when the entries of the vault are checked for ones nothing opens', async () => {
    useAuthStore.setState(unlockedState());
    answers['/config'] = { fileEncryption: { maxSizeMB: 100 }, documents: { enabled: false } };

    const outcome = await scanUnreadableEntries(vaultKey, mek, () => undefined);

    expect(outcome.kind).toBe('scanned');
  });
});

it('a sign-in whose answer names a malformed binding opens nothing, and says so in a sentence', async () => {
  answers['/auth/login'] = { ...signedIn(), vaultKeyBinding: { epochId: 'short' } };

  await expect(useAuthStore.getState().login(USER.email, PASSWORD)).rejects.toThrow(
    'Failed to decrypt vault key. The vault key data is corrupted.',
  );

  const { vaultKey: held, mek: heldMek, isAuthenticated } = useAuthStore.getState();
  expect([held, heldMek, isAuthenticated]).toEqual([null, null, false]);
});

describe('a backup file whose vault key is bound', () => {
  const signer = { encryptedBWK: 'k', bwkIv: 'i', bwkTag: 't', bwkSalt: 's' };
  const check = (wrapper: Record<string, unknown>) =>
    checkFileKeys(
      { ...wrapper, backupEncryption: signer },
      { mek, vaultKey, email: USER.email },
      signer,
    );

  it('is signed when its key is the session’s', async () => {
    expect(await check(inAnAnswer(bound))).toBeNull();
  });

  it.each([
    ['another generation', { epochId: EPOCH, generation: 4 }],
    ['the epoch of unbound accounts', { epochId: 'legacy', generation: 3 }],
    ['a generation as text', { epochId: EPOCH, generation: '3' }],
    ['no epoch', { generation: 3 }],
    ['nothing in it', {}],
    ['null', null],
  ])('is refused when its binding names %s', async (_name, vaultKeyBinding) => {
    expect(await check({ ...inAnAnswer(bound), vaultKeyBinding })).toMatchObject({
      stop: 'key-changed',
    });
  });

  it('is refused when an UNBOUND key carries a malformed binding: it is never ignored', async () => {
    const plain = await cryptoService.encryptVaultKey(vaultKey, mek);
    const wrapper = {
      encryptedVaultKey: plain.encrypted,
      vaultKeyIv: plain.iv,
      vaultKeyTag: plain.tag,
    };
    expect(await check(wrapper)).toBeNull();
    expect(await check({ ...wrapper, vaultKeyBinding: { epochId: 'short' } })).toMatchObject({
      stop: 'key-changed',
    });
  });
});

describe('a wrapper on its way to the server', () => {
  const change = { currentAuthHash: 'a', newAuthHash: 'b' };

  it('carries the IV of a bound key inside its binding, and nowhere else', async () => {
    const pending = await bindKey(vaultKey, mek, PENDING);

    expect(newWrapperFields(bound)).toEqual({
      newEncryptedVaultKey: bound.encrypted,
      newVaultKeyTag: bound.tag,
      newVaultKeyBinding: { ...LIVE, iv: bound.iv },
    });
    expect(registeredWrapperFields(bound)).toEqual({
      encryptedVaultKey: bound.encrypted,
      vaultKeyTag: bound.tag,
      vaultKeyBinding: { ...LIVE, iv: bound.iv },
    });
    expect(newPendingWrapperFields(pending)).toEqual({
      newPendingEncryptedVaultKey: pending.encrypted,
      newPendingVaultKeyTag: pending.tag,
      newPendingVaultKeyBinding: { ...PENDING, iv: pending.iv },
    });
  });

  it('carries the plain IV of an unbound key and says nothing of a binding', async () => {
    const plain = { ...(await cryptoService.encryptVaultKey(vaultKey, mek)), binding: undefined };

    expect(newWrapperFields(plain)).toEqual({
      newEncryptedVaultKey: plain.encrypted,
      newVaultKeyTag: plain.tag,
      newVaultKeyIv: plain.iv,
    });
    expect(registeredWrapperFields(plain)).toEqual({
      encryptedVaultKey: plain.encrypted,
      vaultKeyTag: plain.tag,
      vaultKeyIv: plain.iv,
    });
    expect(newPendingWrapperFields(plain)).toEqual({
      newPendingEncryptedVaultKey: plain.encrypted,
      newPendingVaultKeyTag: plain.tag,
      newPendingVaultKeyIv: plain.iv,
    });
  });

  it('is a form the server’s own schema accepts, bound or not', async () => {
    const plain = { ...(await cryptoService.encryptVaultKey(vaultKey, mek)), binding: undefined };
    for (const wrapper of [bound, plain]) {
      const body = { ...change, ...newWrapperFields(wrapper), ...newPendingWrapperFields(wrapper) };
      expect(changePasswordSchema.parse(body)).toEqual(body);
      const account = {
        email: USER.email,
        authHash: 'a',
        kdfIterations: 600_000,
        kdfAlgorithm: 'PBKDF2-SHA256',
        encryptionVersion: 1,
        ...registeredWrapperFields(wrapper),
      };
      expect(registerSchema.parse(account)).toEqual(account);
    }
  });
});

describe('the vault key inside a wrapper', () => {
  it('is compared under its own binding, and opens under no other and under none', async () => {
    expect(await holdsAccountVaultKey(vaultKey, bound, mek)).toBe(true);
    for (const binding of [undefined, { epochId: EPOCH, generation: 2 }]) {
      await expect(holdsAccountVaultKey(vaultKey, { ...bound, binding }, mek)).rejects.toThrow();
    }
  });
});

describe('the wrapper an interrupted rotation left on a profile', () => {
  const left = {
    pendingEncryptedVaultKey: 'w',
    pendingVaultKeyIv: 'i',
    pendingVaultKeyTag: 't',
    pendingVaultKeyBinding: PENDING,
  };

  it('is read with its binding when all of it is there', () => {
    expect(pendingWrapperOf(left)).toEqual({
      encrypted: 'w',
      iv: 'i',
      tag: 't',
      binding: PENDING,
    });
  });

  it.each(['pendingEncryptedVaultKey', 'pendingVaultKeyIv', 'pendingVaultKeyTag'] as const)(
    'is none at all without its %s, whatever else is there',
    (missing) => {
      expect(pendingWrapperOf({ ...left, [missing]: undefined })).toBeNull();
    },
  );
});

describe('two wrappers', () => {
  const wrapper = { encrypted: 'w', iv: 'i', tag: 't', binding: LIVE };

  it('are the same one when every part agrees', () => {
    expect(isSameWrapper(wrapper, { ...wrapper, binding: { ...LIVE } })).toBe(true);
    const unbound = { ...wrapper, binding: undefined };
    expect(isSameWrapper(unbound, { ...unbound })).toBe(true);
  });

  it.each([
    ['ciphertext', { encrypted: 'x' }],
    ['IV', { iv: 'x' }],
    ['tag', { tag: 'x' }],
    ['epoch', { binding: { ...LIVE, epochId: 'legacy' } }],
    ['generation', { binding: { ...LIVE, generation: LIVE.generation + 1 } }],
    ['binding, which one of them lacks', { binding: undefined }],
  ])('are different ones when only the %s differs', (_part, change) => {
    expect(isSameWrapper(wrapper, { ...wrapper, ...change })).toBe(false);
    expect(isSameWrapper({ ...wrapper, ...change }, wrapper)).toBe(false);
  });
});
