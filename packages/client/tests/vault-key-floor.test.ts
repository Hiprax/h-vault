/**
 * What a device remembers of the vault keys it has accepted, and which one it calls older.
 *
 * The rules as a table, then the memory itself: one step under a lock, across tabs, and
 * with a storage that is full, unreadable or holds something else. The screens and the
 * services that ask are in `vault-key-rollback*.test.*`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { IUserProfile } from '@hvault/shared';
import { logger } from '../src/lib/logger';
import { SessionOwnershipError } from '../src/lib/sessionOwnership';
import { MAX_ERROR_MESSAGE_LENGTH, getApiErrorMessage } from '../src/lib/utils';
import {
  VAULT_KEY_CHECK_UNAVAILABLE_MESSAGE,
  loadVaultKeyFloor,
  rememberRotatedKey,
  settleRememberedKeys,
} from '../src/lib/lazyVaultKeyFloor';
import { api } from '../src/services/api/client';
import { __setRefreshLocks } from '../src/services/api/refreshLock';
import { VaultKeyRollbackError } from '../src/services/auth/unlockFailures';
import { cryptoService } from '../src/services/crypto/cryptoService';
import {
  FLOOR_KEY_PREFIX,
  VAULT_KEY_REFUSALS,
  bindingForRotation,
  floorAt,
  isOlderThan,
  lookTwice,
  openAtSignIn,
  openAtUnlock,
  openCurrentVaultKey,
  openKeptVaultKey,
  openPendingVaultKey,
  rememberVaultKey,
  sealForNewPassword,
  type ShownKey,
  type VaultKeyFloor,
} from '../src/services/crypto/vaultKeyFloor';
import type { WrappedVaultKey } from '../src/services/crypto/accountVaultKey';
import { bindKey, openKey, type Binding } from './support/boundWrapper';
import { FakeLocks } from './support/fakeLocks';

const A = 'Ab-dEfGhIjKlMnOp_rStUv';
const B = 'Zz-yXwVuTsRqPoNm_lKjIh';
const EMAIL = 'owner@example.com';

const shown = (epochId: string, generation: number, digest = 'one'): ShownKey => ({
  epochId,
  generation,
  digest,
});
const floor = (
  epochId: string,
  generation: number,
  rest: Partial<VaultKeyFloor> = {},
): VaultKeyFloor => ({
  epochId,
  generation,
  digest: 'one',
  leftEpochs: [],
  highestMinted: 0,
  ...rest,
});

describe('which key is an older one', () => {
  it.each<[string, VaultKeyFloor | null, ShownKey, boolean]>([
    ['nothing is remembered', null, shown(A, 0), false],
    ['the very same key', floor(A, 5), shown(A, 5), false],
    ['one generation up', floor(A, 5), shown(A, 6, 'two'), false],
    ['one generation down', floor(A, 5), shown(A, 4, 'two'), true],
    ['the same generation of another key', floor(A, 5), shown(A, 5, 'two'), true],
    ['another key at the start of an epoch', floor(A, 0), shown(A, 0, 'two'), true],
    ['a new epoch at its start', floor(A, 5), shown(B, 0, 'two'), false],
    ['an epoch that was left', floor(B, 0, { leftEpochs: [A] }), shown(A, 99, 'two'), true],
    ['unbound after unbound', floor('legacy', 0), shown('legacy', 0, 'two'), false],
    ['bound after unbound', floor('legacy', 0), shown('legacy', 1, 'two'), false],
    ['a reset after unbound', floor('legacy', 0), shown(A, 0, 'two'), false],
    ['unbound after bound, same epoch', floor('legacy', 1), shown('legacy', 0, 'two'), true],
    ['unbound after a random epoch', floor(A, 0), shown('legacy', 0, 'two'), true],
    ['the unbound epoch after a random one', floor(A, 1), shown('legacy', 7, 'two'), true],
  ])('%s', (_name, remembered, key, older) => {
    expect(isOlderThan(remembered, key)).toBe(older);
  });
});

describe('what is remembered next', () => {
  it('starts with the key and nothing else', () => {
    expect(floorAt(null, shown(A, 4))).toEqual(floor(A, 4));
  });

  it('goes up within an epoch and leaves nothing', () => {
    expect(floorAt(floor(A, 4, { leftEpochs: [B], highestMinted: 9 }), shown(A, 5, 'two'))).toEqual(
      floor(A, 5, { digest: 'two', leftEpochs: [B], highestMinted: 9 }),
    );
  });

  it('leaves an epoch for good, and keeps the height it reached there', () => {
    expect(floorAt(floor(A, 9, { highestMinted: 2 }), shown(B, 0, 'two'))).toEqual(
      floor(B, 0, { digest: 'two', leftEpochs: [A], highestMinted: 9 }),
    );
  });

  it('after a confirmed restore to generation 3 still knows that 7 was reached', () => {
    const next = floorAt(floor(A, 7), shown(A, 3, 'two'));

    expect(next).toEqual(floor(A, 3, { digest: 'two', highestMinted: 7 }));
    expect(isOlderThan(next, shown(A, 2))).toBe(true);
  });

  it('after a restore from before a reset takes the old epoch back and leaves the new one', () => {
    const afterReset = floorAt(floor(A, 9), shown(B, 0, 'two'));
    const restored = floorAt(afterReset, shown(A, 3, 'three'));

    expect(restored).toEqual(floor(A, 3, { digest: 'three', leftEpochs: [B], highestMinted: 9 }));
  });
});

describe('the memory of a device', () => {
  let mek: CryptoKey;
  let vaultKey: CryptoKey;
  const seal = (generation: number, epochId = A): Promise<WrappedVaultKey> =>
    bindKey(vaultKey, mek, { epochId, generation });
  const unbound = async (): Promise<WrappedVaultKey> => ({
    ...(await cryptoService.encryptVaultKey(vaultKey, mek)),
    binding: undefined,
  });
  const entries = (): [string, VaultKeyFloor][] =>
    Object.keys(localStorage)
      .filter((key) => key.startsWith(FLOOR_KEY_PREFIX))
      .map((key) => [key, JSON.parse(localStorage.getItem(key) ?? 'null') as VaultKeyFloor]);
  const remembered = (): VaultKeyFloor | undefined => entries()[0]?.[1];
  const signIn = (wrapper: WrappedVaultKey, email = EMAIL): Promise<unknown> =>
    openAtSignIn(wrapper, mek, email, 'signIn').then(
      () => 'opened',
      (error: unknown) => error,
    );

  beforeEach(async () => {
    mek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
    vaultKey = await cryptoService.importVaultKey(cryptoService.generateVaultKey());
  });
  afterEach(() => {
    __setRefreshLocks(undefined);
    vi.restoreAllMocks();
  });

  it('is filed under a hash of the address as the key derivation reads it, never the address', async () => {
    await signIn(await seal(2), ' OWNER@example.com');
    await signIn(await seal(3), EMAIL);

    const [[key, value] = []] = entries();
    expect(entries()).toHaveLength(1);
    expect(`${String(key)}${JSON.stringify(value)}`).not.toMatch(/owner|example/i);
    expect(value).toEqual({
      epochId: A,
      generation: 3,
      digest: expect.stringMatching(/^[0-9a-f]{64}$/) as string,
      leftEpochs: [],
      highestMinted: 2,
    });
  });

  it('is emptied between tests by the prefix the test setup spells out', () => {
    expect(FLOOR_KEY_PREFIX).toBe('hv-vault-key-floor:');
    expect(entries()).toEqual([]);
  });

  it.each([
    ['text that is no JSON', '{'],
    ['another shape', '[]'],
    ['a generation below zero', { generation: -1 }],
    ['a generation that is no number', { generation: '7' }],
    ['an epoch that is none', { epochId: 'short' }],
    ['no list of epochs', { leftEpochs: A }],
    ['no digest', { digest: '' }],
  ])('is a first sight when it holds %s', async (_name, damage) => {
    await signIn(await seal(7));
    const [[key, value] = []] = entries();
    const text = typeof damage === 'string' ? damage : JSON.stringify({ ...value, ...damage });
    localStorage.setItem(String(key), text);

    expect(await signIn(await seal(3))).toBe('opened');
    expect(remembered()).toMatchObject({ generation: 3, highestMinted: 0 });
  });

  it('is asked, and not written, by an open session and by a kept copy', async () => {
    await signIn(await seal(5));

    await openCurrentVaultKey(await seal(8), mek, EMAIL);
    await openKeptVaultKey(await seal(8), mek, EMAIL);
    expect(remembered()).toMatchObject({ generation: 5 });

    await expect(openCurrentVaultKey(await seal(4), mek, EMAIL)).rejects.toMatchObject({
      name: 'VaultKeyRollbackError',
      message: VAULT_KEY_REFUSALS.open,
      accept: undefined,
    });
    await expect(openKeptVaultKey(await seal(4), mek, EMAIL)).rejects.toMatchObject({
      name: 'VaultKeyCheckError',
      message: VAULT_KEY_REFUSALS.keptIsOlder,
    });
  });

  it('is not lowered by a tab whose key was the newest when it began', async () => {
    const locks = new FakeLocks('hv-vault-key-floor');
    __setRefreshLocks(locks.manager);
    const release = locks.holdElsewhere();
    const higher = signIn(await seal(6));
    await vi.waitFor(() => expect(locks.waiting).toBe(1));
    const lower = signIn(await seal(5));
    await vi.waitFor(() => expect(locks.waiting).toBe(2));

    release();

    expect(await higher).toBe('opened');
    expect(await lower).toBeInstanceOf(VaultKeyRollbackError);
    expect(remembered()).toMatchObject({ generation: 6 });
    expect(locks.ran).toEqual(['held', 'held']);
  });

  it('accepts a restored key once that is confirmed, and refuses what it replaced', async () => {
    const reset = await seal(0, B);
    await signIn(await seal(9));
    await signIn(reset);
    const restored = await seal(3);
    const refusal = await signIn(restored);
    if (!(refusal instanceof VaultKeyRollbackError)) throw new Error('not refused');
    expect(remembered()).toMatchObject({ epochId: B, leftEpochs: [A] });

    await refusal.accept?.();

    expect(remembered()).toMatchObject({
      epochId: A,
      generation: 3,
      leftEpochs: [B],
      highestMinted: 9,
    });
    expect(await signIn(restored)).toBe('opened');
    expect(await signIn(reset)).toBeInstanceOf(VaultKeyRollbackError);
  });

  it('lets a confirmed restore through although the storage is full', async () => {
    await signIn(await seal(7));
    const restored = await seal(3);
    const refusal = await signIn(restored);
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('full', 'QuotaExceededError');
    });

    await (refusal as VaultKeyRollbackError).accept?.();

    expect(await signIn(restored)).toBe('opened');
  });

  it('says in the log that a device could not remember a key, and opens it', async () => {
    const full = new DOMException('full', 'QuotaExceededError');
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw full;
    });
    const warned = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);

    expect(await signIn(await seal(3))).toBe('opened');

    expect(warned.mock.calls).toEqual([
      ['Could not remember which vault key this device accepted', full],
    ]);
  });

  it('keeps why an unlock could not ask the server once more', async () => {
    await signIn(await seal(5));
    const older = await seal(4);
    const offline = new Error('offline');
    vi.spyOn(api, 'get').mockRejectedValue(offline);

    await expect(
      openAtUnlock(
        {
          encryptedVaultKey: older.encrypted,
          vaultKeyIv: older.iv,
          vaultKeyTag: older.tag,
          vaultKeyBinding: older.binding,
          vaultKeyVersion: 4,
        },
        mek,
        EMAIL,
      ),
    ).rejects.toMatchObject({
      name: 'VaultKeyCheckError',
      message: VAULT_KEY_REFUSALS.notChecked,
      cause: offline,
    });
  });

  it('takes a key this device rotated to in the background, and never goes down for one', async () => {
    await signIn(await seal(5));

    rememberRotatedKey(await seal(6), EMAIL);
    await settleRememberedKeys();
    expect(remembered()).toMatchObject({ generation: 6 });

    await rememberVaultKey(await seal(4), EMAIL);
    expect(remembered()).toMatchObject({ generation: 6 });
  });

  it.each<[string, Binding | undefined, Binding | undefined, boolean]>([
    ['both unbound', undefined, undefined, true],
    ['the next generation', { epochId: A, generation: 3 }, { epochId: A, generation: 4 }, true],
    ['bound over unbound', undefined, { epochId: 'legacy', generation: 1 }, true],
    ['the same generation', { epochId: A, generation: 3 }, { epochId: A, generation: 3 }, false],
    ['a lower one', { epochId: A, generation: 3 }, { epochId: A, generation: 2 }, false],
    ['another epoch', { epochId: A, generation: 3 }, { epochId: B, generation: 4 }, false],
    ['a random epoch over unbound', undefined, { epochId: A, generation: 1 }, false],
    ['unbound over bound', { epochId: A, generation: 3 }, undefined, false],
  ])('opens an interrupted rotation’s key, or not: %s', async (_name, live, pending, opens) => {
    const wrap = (binding: Binding | undefined): Promise<WrappedVaultKey> =>
      binding ? bindKey(vaultKey, mek, binding) : unbound();
    const opened = openPendingVaultKey(await wrap(pending), await wrap(live), mek, EMAIL);

    if (opens) {
      const raw = await crypto.subtle.exportKey('raw', vaultKey);
      expect(await cryptoService.vaultKeyEqualsRaw(await opened, raw)).toBe(true);
    } else {
      await expect(opened).rejects.toMatchObject({
        name: 'VaultKeyRollbackError',
        message: VAULT_KEY_REFUSALS.pending,
        accept: undefined,
      });
    }
  });

  it('opens no interrupted rotation’s key after a live one that is older than the last', async () => {
    await signIn(await seal(5));

    await expect(
      openPendingVaultKey(await seal(9), await seal(4), mek, EMAIL),
    ).rejects.toMatchObject({
      name: 'VaultKeyRollbackError',
      message: VAULT_KEY_REFUSALS.open,
      accept: undefined,
    });
  });

  it.each<[string, (wrapper: WrappedVaultKey) => WrappedVaultKey]>([
    ['bound', (wrapper) => wrapper],
    [
      'with its binding altered to fit',
      ({ binding, ...wrapper }) => ({
        ...wrapper,
        binding: binding && { ...binding, generation: 0 },
      }),
    ],
    ['with its binding dropped', (wrapper) => ({ ...wrapper, binding: undefined })],
  ])('takes no live wrapper at its word that does not open: %s', async (name, shownAs) => {
    const theirs =
      name === 'bound'
        ? await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
            'encrypt',
            'decrypt',
          ])
        : mek;
    const live = shownAs(await bindKey(vaultKey, theirs, { epochId: 'legacy', generation: 2 }));

    await expect(
      openPendingVaultKey(
        await bindKey(vaultKey, mek, { epochId: 'legacy', generation: 3 }),
        live,
        mek,
        EMAIL,
      ),
    ).rejects.toMatchObject({
      name: 'VaultKeyCheckError',
      message: VAULT_KEY_REFUSALS.liveUnopened,
      cause: expect.any(Error) as Error,
    });
  });
});

describe('the loader', () => {
  it('loads the module once', async () => {
    expect(await loadVaultKeyFloor()).toBe(await loadVaultKeyFloor());
  });
});

describe('the number of the next key', () => {
  const FOREIGN = 'Mm-nOpQrStUvWxYz_aBcDe';
  const LAST = Number.MAX_SAFE_INTEGER;
  let current: CryptoKey;
  let next: CryptoKey;
  let vaultKey: CryptoKey;
  const masterKey = (): Promise<CryptoKey> =>
    crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const newVaultKey = (): Promise<CryptoKey> =>
    cryptoService.importVaultKey(cryptoService.generateVaultKey());
  const plain = async (key: CryptoKey, mek = current): Promise<WrappedVaultKey> => ({
    ...(await cryptoService.encryptVaultKey(key, mek)),
    binding: undefined,
  });
  const at = (epochId: string, generation: number): Binding => ({ epochId, generation });

  /** The account as it answers: its live wrapper and, if one is left, an interrupted one. */
  function accountOf(
    live: WrappedVaultKey,
    pending: WrappedVaultKey | null = null,
    vaultKeyVersion: number | null = 4,
  ): IUserProfile {
    return {
      encryptedVaultKey: live.encrypted,
      vaultKeyIv: live.iv,
      vaultKeyTag: live.tag,
      vaultKeyBinding: live.binding,
      ...(vaultKeyVersion !== null && { vaultKeyVersion }),
      interruptedRotation: pending !== null,
      ...(pending && {
        pendingEncryptedVaultKey: pending.encrypted,
        pendingVaultKeyIv: pending.iv,
        pendingVaultKeyTag: pending.tag,
        pendingVaultKeyBinding: pending.binding,
      }),
    } as unknown as IUserProfile;
  }
  const kept = (): VaultKeyFloor | null => {
    const key = Object.keys(localStorage).find((name) => name.startsWith(FLOOR_KEY_PREFIX));
    return key === undefined ? null : (JSON.parse(localStorage.getItem(key)!) as VaultKeyFloor);
  };
  /** Changes what is remembered, as another tab would. */
  function overwrite(change: Partial<VaultKeyFloor>): void {
    const [name] = Object.keys(localStorage).filter((key) => key.startsWith(FLOOR_KEY_PREFIX));
    localStorage.setItem(name!, JSON.stringify({ ...kept(), ...change }));
  }
  const same = async (key: CryptoKey, other: CryptoKey): Promise<boolean> =>
    cryptoService.vaultKeyEqualsRaw(key, await crypto.subtle.exportKey('raw', other));
  const change = (account: IUserProfile, held = { vaultKey, vaultKeyVersion: 4 }) =>
    sealForNewPassword(account, held, { current, next }, EMAIL);

  beforeEach(async () => {
    [current, next, vaultKey] = await Promise.all([masterKey(), masterKey(), newVaultKey()]);
  });
  afterEach(() => {
    __setRefreshLocks(undefined);
    vi.restoreAllMocks();
  });

  it('carries an interrupted rotation only while the account says that there is one', async () => {
    const live = await bindKey(vaultKey, current, at(A, 7));
    const left = await bindKey(await newVaultKey(), current, at(A, 8));
    const account = accountOf(live, left);

    expect(await change(account)).toMatchObject({
      kind: 'sealed',
      pending: { binding: at(A, 10) },
    });
    const without = { ...account, interruptedRotation: false };
    // Without one there is nothing to carry: the server ignores a second wrapper then.
    expect(await change(without)).toMatchObject({ kind: 'sealed', pending: null });
  });

  // One row for each number that can be the highest known, the others being lower.
  it.each<
    [string, Binding | undefined, Binding | undefined | null, Partial<VaultKeyFloor>, Binding]
  >([
    ['an unbound account', undefined, null, {}, at('legacy', 1)],
    ['the account’s own', at(A, 7), null, {}, at(A, 8)],
    ['an interrupted rotation’s', at(A, 7), at(A, 9), {}, at(A, 10)],
    ['an unbound interrupted rotation', undefined, undefined, {}, at('legacy', 1)],
    ['one from an epoch left', at(A, 0), null, { leftEpochs: [B], highestMinted: 12 }, at(A, 13)],
    ['one that was never stored', at(A, 7), at(A, 8), { highestMinted: 20 }, at(A, 21)],
  ])('comes after %s', async (_name, live, pending, change, expected) => {
    const seal = async (binding: Binding | undefined): Promise<WrappedVaultKey> =>
      binding ? bindKey(vaultKey, current, binding) : plain(vaultKey);
    const wrapper = await seal(live);
    await rememberVaultKey(wrapper, EMAIL);
    overwrite(change);
    const before = kept();
    const account = accountOf(wrapper, pending === null ? null : await seal(pending));

    expect(await bindingForRotation(account, current, EMAIL)).toEqual(expected);

    // Nothing but the highest number moved: the account is still on the key it was on.
    expect(kept()).toEqual({ ...before, highestMinted: expected.generation });
  });

  it('comes after the newest key accepted, though the account shows one of another epoch', async () => {
    await rememberVaultKey(await bindKey(vaultKey, current, at(A, 30)), EMAIL);
    const afterReset = await bindKey(vaultKey, current, at(B, 0));

    expect(await bindingForRotation(accountOf(afterReset), current, EMAIL)).toEqual(at(B, 31));
    expect(kept()).toMatchObject({ epochId: A, generation: 30, highestMinted: 31 });
  });

  it('starts from the account’s own key where nothing is remembered, and remembers that', async () => {
    const live = await bindKey(vaultKey, current, at(A, 5));

    expect(await bindingForRotation(accountOf(live), current, EMAIL)).toEqual(at(A, 6));
    expect(kept()).toMatchObject({ epochId: A, generation: 5, leftEpochs: [], highestMinted: 6 });
  });

  it('is never handed out twice, to two tabs at once either', async () => {
    const live = await bindKey(vaultKey, current, at(A, 5));
    await rememberVaultKey(live, EMAIL);
    const account = accountOf(live);
    const locks = new FakeLocks('hv-vault-key-floor');
    __setRefreshLocks(locks.manager);
    const release = locks.holdElsewhere();

    const taken = Promise.all([
      bindingForRotation(account, current, EMAIL),
      bindingForRotation(account, current, EMAIL),
    ]);
    await vi.waitFor(() => expect(locks.waiting).toBe(2));
    // Another tab is changing what is remembered: this one has not even read it yet.
    overwrite({ highestMinted: 20 });
    release();

    expect((await taken).map(({ generation }) => generation).sort()).toEqual([21, 22]);
  });

  it('takes no number from an interrupted rotation that does not open', async () => {
    const live = await bindKey(vaultKey, current, at(A, 5));
    const claim = await bindKey(vaultKey, await masterKey(), at(A, LAST));

    expect(await bindingForRotation(accountOf(live, claim), current, EMAIL)).toEqual(at(A, 6));
  });

  it('wipes the interrupted rotation’s key once it is counted', async () => {
    const wiped = vi.spyOn(cryptoService, 'clearCryptoKey');
    const pendingKey = await newVaultKey();
    const account = accountOf(
      await bindKey(vaultKey, current, at(A, 5)),
      await bindKey(pendingKey, current, at(A, 6)),
    );

    await bindingForRotation(account, current, EMAIL);

    expect(wiped).toHaveBeenCalledTimes(1);
    expect(await same(wiped.mock.calls[0]![0], pendingKey)).toBe(true);
  });

  it('runs out before a number is no longer one above another, and changes nothing then', async () => {
    const last = await bindKey(vaultKey, current, at(A, LAST - 2));
    expect(await bindingForRotation(accountOf(last), current, EMAIL)).toEqual(at(A, LAST - 1));
    const before = kept();

    await expect(bindingForRotation(accountOf(last), current, EMAIL)).rejects.toThrow(
      'No further vault key can be numbered',
    );
    expect(kept()).toEqual(before);
  });

  it('is followed by the one of the interrupted rotation a password change carries', async () => {
    const pendingKey = await newVaultKey();
    const account = accountOf(
      await bindKey(vaultKey, current, at(A, 5)),
      await bindKey(pendingKey, current, at(A, 8)),
    );

    const sealed = await change(account);

    if (sealed.kind !== 'sealed') throw new Error(sealed.kind);
    expect(sealed.vaultKeyVersion).toBe(4);
    expect(sealed.live.binding).toEqual(at(A, 9));
    expect(sealed.pending?.binding).toEqual(at(A, 10));
    expect(await same(await openKey(sealed.live, next), vaultKey)).toBe(true);
    expect(await same(await openKey(sealed.pending!, next), pendingKey)).toBe(true);
    expect(kept()).toMatchObject({ generation: 5, highestMinted: 10 });
  });

  it('is one, not two, for a password change that carries nothing', async () => {
    const sealed = await change(accountOf(await plain(vaultKey), null, null), {
      vaultKey,
      vaultKeyVersion: 0,
    });

    expect(sealed).toMatchObject({
      kind: 'sealed',
      live: { binding: at('legacy', 1) },
      pending: null,
      vaultKeyVersion: 0,
    });
    expect(kept()).toMatchObject({ highestMinted: 1 });
  });

  it('goes to the account’s key, never to the one a rotation elsewhere replaced', async () => {
    const wiped = vi.spyOn(cryptoService, 'clearCryptoKey');
    const theirs = await newVaultKey();

    const sealed = await change(accountOf(await bindKey(theirs, current, at(A, 6)), null, 5));

    if (sealed.kind !== 'sealed') throw new Error(sealed.kind);
    expect(sealed.vaultKeyVersion).toBe(5);
    expect(await same(await openKey(sealed.live, next), theirs)).toBe(true);
    // The key opened for it is wiped; the one the session goes on with is not.
    expect(wiped).toHaveBeenCalledTimes(1);
    expect(await same(wiped.mock.calls[0]![0], theirs)).toBe(true);
    expect(wiped.mock.calls[0]![0]).not.toBe(vaultKey);
  });

  it.each([
    ['replaced', 'a reset, which leaves the version alone', () => newVaultKey(), () => current],
    ['unopened', 'a password that opens nothing', () => vaultKey, () => next],
  ] as const)('is not taken for a key that is %s: %s', async (kind, _why, key, under) => {
    const live = await bindKey(await key(), under(), at(A, 6));

    expect(await change(accountOf(live))).toEqual({ kind });
    expect(kept()).toBeNull();
  });

  it('is not taken either when the interrupted rotation cannot be carried', async () => {
    const wiped = vi.spyOn(cryptoService, 'clearCryptoKey');
    const theirs = await newVaultKey();
    const account = accountOf(
      await bindKey(theirs, current, at(A, 6)),
      await bindKey(theirs, current, at(FOREIGN, 7)),
      5,
    );

    await expect(change(account)).rejects.toMatchObject({
      name: 'VaultKeyRollbackError',
      message: VAULT_KEY_REFUSALS.pending,
    });

    expect(kept()).toBeNull();
    for (const [key] of wiped.mock.calls) expect(await same(key, theirs)).toBe(true);
    // The key for the change, and the live one opened again beside the interrupted one.
    expect(wiped).toHaveBeenCalledTimes(2);
  });
});

describe('a second look at the account', () => {
  const older = (): VaultKeyRollbackError => new VaultKeyRollbackError(VAULT_KEY_REFUSALS.open);
  const reader = (): ReturnType<typeof vi.fn<() => Promise<string>>> =>
    vi.fn<() => Promise<string>>().mockResolvedValueOnce('first').mockResolvedValueOnce('second');

  it('is not taken when the first shows nothing older', async () => {
    const read = reader();

    expect(await lookTwice(read, () => Promise.resolve('fine'))).toEqual({
      account: 'first',
      verdict: 'fine',
    });
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('decides alone, and answers with the account it judged', async () => {
    const judge = vi
      .fn<(account: string) => Promise<string>>()
      .mockRejectedValueOnce(older())
      .mockResolvedValueOnce('fine');

    expect(await lookTwice(reader(), judge)).toEqual({ account: 'second', verdict: 'fine' });
    expect(judge.mock.calls).toEqual([['first'], ['second']]);
  });

  it('is the last: a second older one is refused', async () => {
    const read = reader();
    const second = older();
    const judge = vi
      .fn<(account: string) => Promise<string>>()
      .mockRejectedValueOnce(older())
      .mockRejectedValueOnce(second);

    await expect(lookTwice(read, judge)).rejects.toBe(second);
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('is not taken for any other refusal, nor for a first read that fails', async () => {
    const broken = new Error('broken');
    const read = reader();
    await expect(lookTwice(read, () => Promise.reject(broken))).rejects.toBe(broken);
    expect(read).toHaveBeenCalledTimes(1);

    const judge = vi.fn<(account: string) => Promise<string>>();
    await expect(lookTwice(() => Promise.reject(broken), judge)).rejects.toBe(broken);
    expect(judge).not.toHaveBeenCalled();
  });

  it('that fails accuses nobody: it says to try again, or what the caller makes of it', async () => {
    const offline = new Error('offline');
    const failing = (): Promise<string>[] => [Promise.resolve('first'), Promise.reject(offline)];
    const refuse = (): Promise<string> => Promise.reject(older());

    const reads = failing();
    await expect(lookTwice(() => reads.shift()!, refuse)).rejects.toMatchObject({
      name: 'VaultKeyCheckError',
      message: VAULT_KEY_REFUSALS.notCheckedOpen,
      cause: offline,
    });
    const again = failing();
    await expect(
      lookTwice(
        () => again.shift()!,
        refuse,
        (error) => error,
      ),
    ).rejects.toBe(offline);
  });

  it('that finds the session ended says that, whatever the caller makes of a failure', async () => {
    const ended = new SessionOwnershipError('stale');
    const reads = [Promise.resolve('first'), Promise.reject(ended)];

    await expect(
      lookTwice(
        () => reads.shift()!,
        () => Promise.reject(older()),
        () => new Error('something else'),
      ),
    ).rejects.toBe(ended);
  });
});

describe('every sentence of a refusal', () => {
  const REMEDIES: Record<string, RegExp> = {
    [VAULT_KEY_REFUSALS.signIn]: /restored from a backup, confirm that below\.$/,
    [VAULT_KEY_REFUSALS.secondFactor]: /with a new code.*confirm that below first\.$/,
    [VAULT_KEY_REFUSALS.unlock]: /restored from a backup, confirm that below\.$/,
    [VAULT_KEY_REFUSALS.open]: /Lock the vault and unlock it to see what you can do\.$/,
    [VAULT_KEY_REFUSALS.pending]: /Reload the page; if this stays, discard that rotation\.$/,
    [VAULT_KEY_REFUSALS.liveUnopened]: /Sign out and sign in again, then try once more\.$/,
    [VAULT_KEY_REFUSALS.notChecked]: /Check your connection and try again\.$/,
    [VAULT_KEY_REFUSALS.notCheckedOpen]:
      /nothing was changed\. Check your connection and try again\.$/,
    [VAULT_KEY_REFUSALS.keptIsOlder]: /Try again in a moment\.$/,
    [VAULT_KEY_CHECK_UNAVAILABLE_MESSAGE]: /Reload the app and try again\.$/,
  };

  it('reaches a page whole, remedy included', () => {
    expect(Object.keys(REMEDIES)).toEqual(
      expect.arrayContaining(Object.values(VAULT_KEY_REFUSALS)),
    );
    for (const [sentence, remedy] of Object.entries(REMEDIES)) {
      expect(sentence.length).toBeLessThanOrEqual(MAX_ERROR_MESSAGE_LENGTH);
      const shownText = getApiErrorMessage(new VaultKeyRollbackError(sentence), 'fallback');
      expect(shownText).toBe(sentence);
      expect(shownText).toMatch(remedy);
    }
  });
});
