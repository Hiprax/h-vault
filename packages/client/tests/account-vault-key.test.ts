/**
 * `holdsAccountVaultKey`: does the key this session holds equal the one the
 * account's wrapper opens to?
 *
 * The one question both the re-seal's same-key proof and a session checking a
 * superseded key ask, answered with real crypto: open the wrapper with the master
 * key, compare the bytes in constant time, and clear the plaintext key bytes on
 * every path.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { vaultKeyBindingSchema } from '@hvault/shared';
import { cryptoService } from '../src/services/crypto/cryptoService';
import {
  holdsAccountVaultKey,
  mintVaultKey,
  newEpoch,
  openVaultKey,
  wrapVaultKey,
} from '../src/services/crypto/accountVaultKey';
import { openKey } from './support/boundWrapper';

async function freshMek(): Promise<CryptoKey> {
  return globalThis.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

async function freshVaultKey(): Promise<CryptoKey> {
  return cryptoService.importVaultKey(cryptoService.generateVaultKey());
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('holdsAccountVaultKey', () => {
  it('answers true for the very key the wrapper holds', async () => {
    const mek = await freshMek();
    const key = await freshVaultKey();

    expect(await holdsAccountVaultKey(key, await wrapVaultKey(key, mek, newEpoch()), mek)).toBe(
      true,
    );
  });

  it('answers false for any other key, such as the one a rotation replaced', async () => {
    const mek = await freshMek();
    const held = await freshVaultKey();

    expect(
      await holdsAccountVaultKey(
        held,
        await wrapVaultKey(await freshVaultKey(), mek, newEpoch()),
        mek,
      ),
    ).toBe(false);
  });

  it('throws when the master key cannot open the wrapper, rather than answering either way', async () => {
    const key = await freshVaultKey();
    const wrapper = await wrapVaultKey(key, await freshMek(), newEpoch());

    await expect(holdsAccountVaultKey(key, wrapper, await freshMek())).rejects.toThrow(
      'Failed to decrypt vault key',
    );
  });

  it('zeroes the opened key bytes once compared, whichever way the answer goes', async () => {
    // The exact buffers the wrapper was opened into, so the assertion is about
    // THIS function's plaintext and not the copy the comparison exports and clears.
    const opened: ArrayBuffer[] = [];
    const realDecrypt = cryptoService.decryptVaultKey.bind(cryptoService);
    vi.spyOn(cryptoService, 'decryptVaultKey').mockImplementation(async (...args) => {
      const raw = await realDecrypt(...args);
      opened.push(raw);
      return raw;
    });
    const clearKey = vi.spyOn(cryptoService, 'clearKey');
    const mek = await freshMek();
    const key = await freshVaultKey();

    await holdsAccountVaultKey(key, await wrapVaultKey(key, mek, newEpoch()), mek);
    await holdsAccountVaultKey(
      key,
      await wrapVaultKey(await freshVaultKey(), mek, newEpoch()),
      mek,
    );

    expect(opened).toHaveLength(2);
    for (const raw of opened) {
      expect(clearKey).toHaveBeenCalledWith(raw);
      expect(new Uint8Array(raw).every((byte) => byte === 0)).toBe(true);
    }
  });
});

describe('a vault key that is opened', () => {
  it('leaves no raw bytes behind, also when they cannot be imported', async () => {
    const mek = await freshMek();
    const key = await freshVaultKey();
    const wrapper = await wrapVaultKey(key, mek, newEpoch());
    const opened: ArrayBuffer[] = [];
    const realDecrypt = cryptoService.decryptVaultKey.bind(cryptoService);
    vi.spyOn(cryptoService, 'decryptVaultKey').mockImplementation(async (...args) => {
      const raw = await realDecrypt(...args);
      opened.push(raw);
      return raw;
    });

    const reopened = await openVaultKey(wrapper, mek);
    const failure = new Error('not a 32-byte key');
    vi.spyOn(cryptoService, 'importVaultKey').mockRejectedValueOnce(failure);
    await expect(openVaultKey(wrapper, mek)).rejects.toBe(failure);

    const raw = await globalThis.crypto.subtle.exportKey('raw', key);
    expect(await cryptoService.vaultKeyEqualsRaw(reopened, raw)).toBe(true);
    expect(opened).toHaveLength(2);
    for (const bytes of opened) {
      expect(bytes.byteLength).toBe(32);
      expect(new Uint8Array(bytes).every((byte) => byte === 0)).toBe(true);
    }
  });
});

describe('a vault key that is sealed', () => {
  it('starts an epoch no other account or reset has, at generation 0', () => {
    const epochs = Array.from({ length: 50 }, () => newEpoch());

    expect(new Set(epochs.map(({ epochId }) => epochId)).size).toBe(50);
    for (const epoch of epochs) {
      expect(epoch).toEqual({
        epochId: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/) as string,
        generation: 0,
      });
      expect(vaultKeyBindingSchema.parse(epoch)).toEqual(epoch);
    }
  });

  it('opens with its binding, as the format is specified, and without it does not', async () => {
    const mek = await freshMek();
    const binding = { epochId: 'legacy', generation: 12 };
    const { vaultKey, wrapper } = await mintVaultKey(mek, binding);

    expect(wrapper.binding).toEqual(binding);
    const opened = await openKey(wrapper, mek);
    const raw = await crypto.subtle.exportKey('raw', opened);
    expect(await cryptoService.vaultKeyEqualsRaw(vaultKey, raw)).toBe(true);
    // What an older version of the app would try.
    await expect(openKey({ ...wrapper, binding: undefined }, mek)).rejects.toThrow();
  });

  it.each([
    ['an epoch that is none', { epochId: 'short', generation: 1 }],
    ['a generation below zero', { epochId: 'legacy', generation: -1 }],
    ['a generation past the last safe one', { epochId: 'legacy', generation: 2 ** 53 }],
  ])('is not sealed at all with %s', async (_name, binding) => {
    const encrypt = vi.spyOn(crypto.subtle, 'encrypt');
    const mek = await freshMek();

    await expect(wrapVaultKey(await freshVaultKey(), mek, binding)).rejects.toThrow();
    await expect(mintVaultKey(mek, binding)).rejects.toThrow();

    expect(encrypt).not.toHaveBeenCalled();
  });
});
