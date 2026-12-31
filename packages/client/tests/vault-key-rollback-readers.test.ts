/**
 * Every place outside the sign-in and unlock screens that opens the account's wrapped
 * vault key refuses one older than this device has accepted, and says so as itself: never
 * as a wrong password, a changed key or a lost connection. (`vault-key-rollback.test.tsx`
 * has the screens; the Settings page is in `stale-tab-credentials.test.tsx`.)
 *
 * The `api` instance, the stores and the crypto are real; an adapter is the server.
 * The bound vault keys here are planted; `vault-key-minting.test.tsx` has the app's own.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import axios, { AxiosError, type AxiosAdapter, type AxiosResponse } from 'axios';
import type { IUserProfile } from '@hvault/shared';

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

import { useAuthStore } from '../src/stores/authStore';
import { api, clearCsrfToken } from '../src/services/api/client';
import { cryptoService } from '../src/services/crypto/cryptoService';
import { checkFileKeys } from '../src/services/backup/backupFileKeys';
import { completeTransfer, type TransferContext } from '../src/services/documents/uploadRecovery';
import { deriveWrapKey, unwrapDek } from '../src/services/crypto/documentCryptoService';
import type { UploadSession } from '../src/stores/documentsStore';
import { scanUnreadableEntries } from '../src/services/vault/unreadableEntries';
import { judgeHeldKey, proveMasterPasswordForHeldKey } from '../src/lib/masterPasswordProof';
import { rememberVaultKey } from '../src/services/crypto/vaultKeyFloor';
import { resetHeldVaultKeyChecks } from '../src/stores/heldVaultKey';
import { SessionOwnershipError } from '../src/lib/sessionOwnership';
import { accessTokenFor } from './support/accessTokens';
import { bindKey, inAnAnswer, type Binding } from './support/boundWrapper';

const EPOCH = 'Ab-dEfGhIjKlMnOp_rStUv';
const USER = { userId: '65a1b2c3d4e5f60718293a4b', email: 'owner@example.com' };
const PASSWORD = 'MasterPassword1!';
const UPLOAD = '66c0f1a2b3c4d5e6f7a8b9c0';
const COMPLETE = `/documents/uploads/${UPLOAD}/complete`;
const ROLLED_BACK = { name: 'VaultKeyRollbackError' };

type Wrapper = Awaited<ReturnType<typeof bindKey>>;
const at = (generation: number, epochId = EPOCH): Binding => ({ epochId, generation });

let mek: CryptoKey;
/** The key this session holds, and the wrapper it accepted it from. */
let vaultKey: CryptoKey;
let current: Wrapper;
/** What the account presents, at which version, and every request it was sent. */
let presented: Wrapper;
let version: number;
let seen: string[];
let answers: Record<string, (config: Parameters<AxiosAdapter>[0]) => Promise<AxiosResponse>>;

const digestKey = async (text: string): Promise<CryptoKey> =>
  crypto.subtle.importKey(
    'raw',
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)),
    'AES-GCM',
    true,
    ['encrypt', 'decrypt'],
  );

const profile = (): IUserProfile =>
  ({
    _id: USER.userId,
    email: USER.email,
    ...inAnAnswer(presented),
    vaultKeyVersion: version,
    interruptedRotation: false,
    kdfIterations: 600_000,
    settings: { backup: {} },
  }) as unknown as IUserProfile;

const signedIn = () => ({
  accessToken: accessTokenFor(USER.userId),
  ...inAnAnswer(presented),
  kdfIterations: 600_000,
  kdfAlgorithm: 'PBKDF2-SHA256',
  vaultKeyVersion: version,
});

const server: AxiosAdapter = (config) => {
  const url = config.url ?? '';
  seen.push(url);
  const special = answers[url];
  if (special) return special(config);
  const data = url.includes('csrf-token')
    ? { csrfToken: 'csrf' }
    : url === '/user/profile'
      ? profile()
      : url.startsWith('/auth/login')
        ? signedIn()
        : [];
  return Promise.resolve({
    data: { success: true, data, pagination: { totalPages: 1 } },
    status: 200,
    statusText: 'OK',
    headers: {},
    config,
  } as AxiosResponse);
};

const newKey = (): Promise<CryptoKey> =>
  cryptoService.importVaultKey(cryptoService.generateVaultKey());
const count = (url: string): number => seen.filter((entry) => entry === url).length;
const refusal = (work: Promise<unknown>): Promise<unknown> =>
  work.then(
    () => 'nothing was refused',
    (error: unknown) => error,
  );

const originalApiAdapter = api.defaults.adapter;
const originalAxiosAdapter = axios.defaults.adapter;

beforeEach(async () => {
  vi.spyOn(cryptoService, 'deriveKeys').mockImplementation(async (password) => ({
    masterEncryptionKey: await digestKey(`mek:${password}`),
    authKey: new TextEncoder().encode(password).buffer as ArrayBuffer,
  }));
  mek = await digestKey(`mek:${PASSWORD}`);
  vaultKey = await newKey();
  current = await bindKey(vaultKey, mek, at(6));
  presented = current;
  version = 6;
  seen = [];
  answers = {};
  resetHeldVaultKeyChecks();
  clearCsrfToken();
  localStorage.clear();
  api.defaults.adapter = server;
  axios.defaults.adapter = server;
  // This device accepts generation 6, the way any device does.
  await useAuthStore.getState().login(USER.email, PASSWORD);
  ({ vaultKey, mek } = useAuthStore.getState() as { vaultKey: CryptoKey; mek: CryptoKey });
  seen = [];
});

afterEach(async () => {
  await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
  if (originalApiAdapter !== undefined) api.defaults.adapter = originalApiAdapter;
  if (originalAxiosAdapter !== undefined) axios.defaults.adapter = originalAxiosAdapter;
  clearCsrfToken();
  vi.restoreAllMocks();
});

/** The very key this session holds, sealed under the generation before the accepted one. */
const goBack = async (): Promise<void> => {
  presented = await bindKey(vaultKey, mek, at(5));
};

describe('the store', () => {
  it.each([
    ['login', () => useAuthStore.getState().login(USER.email, PASSWORD)],
    [
      'verify2fa',
      () => {
        useAuthStore.setState({ tempToken: 'temp', mek, user: { userId: '', email: USER.email } });
        return useAuthStore.getState().verify2fa('123456');
      },
    ],
    [
      'unlock',
      () => {
        useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });
        return useAuthStore
          .getState()
          .unlock(PASSWORD, undefined, { ...inAnAnswer(presented), vaultKeyVersion: version });
      },
    ],
  ] as const)('refuses it at %s with an error of its own', async (_name, enter) => {
    await goBack();
    const mekBefore = useAuthStore.getState().mek;
    const wrapperBefore = useAuthStore.getState().encryptedVaultKeyData;

    expect(await refusal(enter())).toMatchObject(ROLLED_BACK);

    // What it had is what it has: nothing of the refused answer was adopted.
    expect(useAuthStore.getState().encryptedVaultKeyData).toEqual(wrapperBefore);
    expect(mekBefore).not.toBeNull();
  });

  it('says that the session moved on when it did while an unlock asked once more', async () => {
    await goBack();
    const movedOn = new SessionOwnershipError('replaced');
    answers['/user/profile'] = () => Promise.reject(movedOn);
    useAuthStore.setState({ isLocked: true, vaultKey: null, mek: null });

    const outcome = await refusal(
      useAuthStore
        .getState()
        .unlock(PASSWORD, undefined, { ...inAnAnswer(presented), vaultKeyVersion: version }),
    );

    // Not that the key could not be checked, which would send its owner to try again.
    expect(outcome).toBe(movedOn);
    expect(count('/user/profile')).toBe(1);
    expect(useAuthStore.getState().vaultKey).toBeNull();
  });

  it('wipes the key it had just opened from the refused answer', async () => {
    await goBack();
    const opened: CryptoKey[] = [];
    const importVaultKey = cryptoService.importVaultKey.bind(cryptoService);
    vi.spyOn(cryptoService, 'importVaultKey').mockImplementation(async (raw) => {
      const key = await importVaultKey(raw);
      opened.push(key);
      return key;
    });
    const wiped = vi.spyOn(cryptoService, 'clearCryptoKey');

    await refusal(useAuthStore.getState().login(USER.email, PASSWORD));

    expect(opened).toHaveLength(1);
    expect(wiped.mock.calls.map(([key]) => key)).toContain(opened[0]);
  });
});

/**
 * The account answers with the key this session is on just before another tab rotates it
 * to generation 8, which this device accepts at once; what is asked next shows that, or
 * fails.
 */
function overtake({ thenFail = false, from = current } = {}): { key: CryptoKey | null } {
  const theirs: { key: CryptoKey | null } = { key: null };
  const answer = (config: Parameters<AxiosAdapter>[0]): AxiosResponse =>
    ({
      data: { success: true, data: profile() },
      status: 200,
      statusText: 'OK',
      headers: {},
      config,
    }) as AxiosResponse;
  answers['/user/profile'] = async (config) => {
    presented = from;
    const first = answer(config);
    theirs.key = await newKey();
    presented = await bindKey(theirs.key, mek, at(8));
    version = 8;
    await rememberVaultKey(presented, USER.email);
    answers['/user/profile'] = (next) =>
      thenFail
        ? Promise.reject(new AxiosError('Network Error', 'ERR_NETWORK', next))
        : Promise.resolve(answer(next));
    return first;
  };
  return theirs;
}

describe('a session that asks whether its key is still the account’s', () => {
  it.each([
    ['at the version it knows', 6],
    ['at another version, which a restored server also has', 5],
  ])('refuses %s', async (_name, shown) => {
    await goBack();
    version = shown;

    expect(await refusal(judgeHeldKey(vaultKey, 6, profile(), mek, USER.email))).toMatchObject(
      ROLLED_BACK,
    );
  });

  it('still tells a rotation made elsewhere, a reset and a changed password apart', async () => {
    const theirs = await newKey();
    const ask = () => judgeHeldKey(vaultKey, 6, profile(), mek, USER.email);
    expect(await ask()).toBe('current');

    presented = await bindKey(theirs, mek, at(7));
    version = 7;
    expect(await ask()).toBe('rotated');

    presented = await bindKey(theirs, mek, at(0, 'Zz-yXwVuTsRqPoNm_lKjIh'));
    version = 6;
    expect(await ask()).toBe('replaced');

    presented = await bindKey(vaultKey, await digestKey('mek:another'), at(7));
    expect(await ask()).toBe('unopened');
    version = 7;
    expect(await ask()).toBe('rotated');
  });

  it('only asks: a wrapper that was only looked at does not become the newest one seen', async () => {
    presented = await bindKey(vaultKey, mek, at(9));
    expect(await judgeHeldKey(vaultKey, 6, profile(), mek, USER.email)).toBe('current');

    presented = await bindKey(vaultKey, mek, at(7));
    expect(await judgeHeldKey(vaultKey, 6, profile(), mek, USER.email)).toBe('current');
  });
});

describe('the master password typed for a deletion or a recovery', () => {
  it('is not called wrong when the wrapper it opens is an older one', async () => {
    await goBack();

    const outcome = await refusal(
      proveMasterPasswordForHeldKey(PASSWORD, USER.email, vaultKey, presented),
    );

    expect(outcome).toMatchObject(ROLLED_BACK);
  });

  it('is still called wrong when it is', async () => {
    expect(
      await proveMasterPasswordForHeldKey('WrongPassword1!', USER.email, vaultKey, current),
    ).toBeNull();
  });
});

describe('the check for entries nothing opens', () => {
  it('judges no row under an older key, and reads none', async () => {
    await goBack();

    const outcome = await refusal(scanUnreadableEntries(vaultKey, mek, () => undefined));

    expect(outcome).toMatchObject(ROLLED_BACK);
    // Asked twice before the server is accused of anything.
    expect(seen).toEqual(['/user/profile', '/user/profile']);
  });

  it('looks again first, because another tab may have rotated since the account answered', async () => {
    overtake();
    const shown: IUserProfile[] = [];

    const outcome = await scanUnreadableEntries(vaultKey, mek, (profile) => shown.push(profile));

    expect(outcome).toEqual({ kind: 'key-not-current' });
    expect(seen).toEqual(['/user/profile', '/user/profile']);
    // The page goes on with the answer that was judged last.
    expect(shown.at(-1)).toMatchObject({ vaultKeyVersion: 8 });
  });

  it('says to try again when the account cannot be read a second time', async () => {
    overtake({ thenFail: true });

    expect(await refusal(scanUnreadableEntries(vaultKey, mek, () => undefined))).toMatchObject({
      name: 'VaultKeyCheckError',
      message: expect.stringMatching(/nothing was changed\. .*try again\.$/) as string,
    });
  });
});

describe('an upload that finishes after the account changed its key', () => {
  /** The bodies of the completions sent. */
  let completions: Record<string, unknown>[];
  /** The key of the document, and whether completion `index` has it sealed under `key`. */
  let dek: Uint8Array<ArrayBuffer>;
  const opensWith = async (index: number, key: CryptoKey | null): Promise<boolean> => {
    const sealed = completions[index] as unknown as Parameters<typeof unwrapDek>[0];
    return unwrapDek(sealed, await deriveWrapKey(key!, UPLOAD)).then(
      (opened) => {
        expect(opened).toEqual(dek);
        return true;
      },
      () => false,
    );
  };
  const finish = async (shown: Wrapper): Promise<unknown> => {
    presented = shown;
    completions = [];
    dek = crypto.getRandomValues(new Uint8Array(32));
    answers[COMPLETE] = (config) => {
      completions.push(JSON.parse(config.data as string) as Record<string, unknown>);
      // Once: what is asked next is answered as usual.
      answers[COMPLETE] = (again) => {
        completions.push(JSON.parse(again.data as string) as Record<string, unknown>);
        return Promise.resolve({
          data: { success: true, data: {} },
          status: 200,
          statusText: 'OK',
          headers: {},
          config: again,
        } as AxiosResponse);
      };
      return Promise.reject(
        new AxiosError('stale', 'ERR_BAD_REQUEST', config, undefined, {
          data: { success: false, message: 'rotated', data: { vaultKeyVersion: 7 } },
          status: 409,
          statusText: 'Conflict',
          headers: {},
          config,
        }),
      );
    };
    const ctx: TransferContext = {
      uploadId: UPLOAD,
      session: {
        dek: dek.slice(),
        wake: null,
      } as unknown as UploadSession,
      signal: new AbortController().signal,
      report: () => undefined,
    };
    return refusal(
      completeTransfer(ctx, { encryptedMeta: 'm', metaIv: 'i', metaTag: 't' }, vaultKey, 6),
    );
  };

  it('wraps nothing under an older key: it stops at once and says why', async () => {
    const outcome = await finish(await bindKey(await newKey(), mek, at(5)));

    // One attempt, and no second one under the retired key.
    expect(count(COMPLETE)).toBe(1);
    expect(count('/user/profile')).toBe(2);
    expect(outcome).toBeInstanceOf(Error);
    expect((outcome as Error).message).toMatch(/older vault key than this device has already used/);
    expect((outcome as Error).message).toMatch(/[Ll]ock the vault/);
  });

  it('still finishes under the key of a rotation made elsewhere', async () => {
    expect(await finish(await bindKey(await newKey(), mek, at(7)))).toBe('nothing was refused');
    expect(count(COMPLETE)).toBe(2);
  });

  it('names the version of the key it wraps under, not the one of the refusal', async () => {
    // A second rotation, between the refusal (which said 7) and the read of the account.
    version = 9;

    const theirs = await newKey();
    expect(await finish(await bindKey(theirs, mek, at(9)))).toBe('nothing was refused');

    expect(completions.map((body) => body.vaultKeyVersion)).toEqual([6, 9]);
    expect(await opensWith(1, theirs)).toBe(true);
    expect(await opensWith(1, vaultKey)).toBe(false);
  });

  it('looks at the account again before it calls the key an older one', async () => {
    const theirs = overtake();

    expect(await finish(current)).toBe('nothing was refused');

    expect(count('/user/profile')).toBe(2);
    expect(completions.map((body) => body.vaultKeyVersion)).toEqual([6, 8]);
    expect(await opensWith(1, theirs.key)).toBe(true);
    expect(await opensWith(1, vaultKey)).toBe(false);
  });

  it('rides out a connection that drops between the two looks, like any other', async () => {
    overtake({ thenFail: true });
    const first = answers['/user/profile']!;
    answers['/user/profile'] = async (config) => {
      const answered = await first(config);
      const failing = answers['/user/profile']!;
      answers['/user/profile'] = (next) => {
        delete answers['/user/profile'];
        return failing(next);
      };
      return answered;
    };

    expect(await finish(current)).toBe('nothing was refused');

    expect(completions.at(-1)).toMatchObject({ vaultKeyVersion: 8 });
  });
});

describe('a backup the server has just built', () => {
  const signer = { encryptedBWK: 'k', bwkIv: 'i', bwkTag: 't', bwkSalt: 's' };
  const check = (wrapper: Wrapper) =>
    refusal(
      checkFileKeys(
        { ...inAnAnswer(wrapper), backupEncryption: signer },
        { mek, vaultKey, email: USER.email },
        signer,
      ).then((found) => {
        throw Object.assign(new Error('answered'), { found });
      }),
    );
  const KEY_CHANGED = {
    found: {
      stop: 'key-changed',
      message: 'Your vault key changed. Reload the page and start again.',
    },
  };

  it('from just before another tab rotated is a changed key, as it always was', async () => {
    // The file holds generation 5; the account, read again, is where this device is.
    const outcome = await check(await bindKey(vaultKey, mek, at(5)));

    expect(outcome).toMatchObject(KEY_CHANGED);
    expect(count('/user/profile')).toBe(1);
  });

  it('is an older vault when the account itself presents one', async () => {
    await goBack();

    expect(await check(presented)).toMatchObject(ROLLED_BACK);
  });

  it('is a changed key when the account cannot be read to tell', async () => {
    answers['/user/profile'] = (config) =>
      Promise.reject(new AxiosError('Network Error', 'ERR_NETWORK', config));

    expect(await check(await bindKey(vaultKey, mek, at(5)))).toMatchObject(KEY_CHANGED);
  });

  it('is signed when its key is the one this session holds, without another read', async () => {
    expect(await check(current)).toMatchObject({ found: null });
    expect(seen).toEqual([]);
  });

  it('is a changed key for a session that no longer knows its account', async () => {
    const found = await checkFileKeys(
      { ...inAnAnswer(current), backupEncryption: signer },
      { mek, vaultKey, email: undefined },
      signer,
    );
    expect(found).toMatchObject({ stop: 'key-changed' });
  });
});
