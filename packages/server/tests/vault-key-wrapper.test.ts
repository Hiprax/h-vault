/**
 * The one module that reads, compares and stores a wrapped vault key with its binding
 * (`utils/vaultKeyWrapper.ts`), where its answers do not depend on a request.
 *
 * What a request does with it is `vault-key-binding-writers.test.ts` and
 * `vault-key-binding-sign-in.test.ts`, over HTTP and on both topologies.
 */
import { describe, expect, it } from 'vitest';
import {
  OUTDATED_CLIENT_MESSAGE,
  honouredBinding,
  isOutdatedClient,
  newLiveWrapper,
  sentWrapper,
  wrapperWrite,
} from '../src/utils/vaultKeyWrapper.js';
import { EPOCH } from './support/boundWrapper.js';

const BINDING = { epochId: EPOCH, generation: 3, iv: 'bound-iv' };

describe('a wrapped vault key in a request', () => {
  it('reads the same from either wire form', () => {
    expect(sentWrapper('w', 'plain-iv', 't', undefined)).toEqual({
      encrypted: 'w',
      iv: 'plain-iv',
      tag: 't',
      binding: undefined,
    });
    expect(sentWrapper('w', undefined, 't', BINDING)).toEqual({
      encrypted: 'w',
      iv: 'bound-iv',
      tag: 't',
      binding: BINDING,
    });
  });

  it.each([
    ['its ciphertext', undefined, 'i', 't'],
    ['its IV', 'w', undefined, 't'],
    ['its tag', 'w', 'i', undefined],
  ])('is no wrapper without %s', (_name, encrypted, iv, tag) => {
    expect(sentWrapper(encrypted, iv, tag, undefined)).toBeNull();
  });

  it('is refused rather than stored without its IV, whatever the schema let through', () => {
    expect(() => newLiveWrapper({ newEncryptedVaultKey: 'w', newVaultKeyTag: 't' })).toThrow(
      expect.objectContaining({ statusCode: 400 }) as Error,
    );
  });
});

describe('the write that stores one', () => {
  it('stores or clears the binding in the same update, and names no field twice', () => {
    const bound = wrapperWrite('live', sentWrapper('w', undefined, 't', BINDING)!);
    expect(bound).toEqual({
      $set: {
        encryptedVaultKey: 'w',
        vaultKeyIv: 'bound-iv',
        vaultKeyTag: 't',
        vaultKeyBinding: BINDING,
      },
      $unset: {},
    });
    const unbound = wrapperWrite('pending', sentWrapper('w', 'i', 't', undefined)!);
    expect(unbound).toEqual({
      $set: { pendingEncryptedVaultKey: 'w', pendingVaultKeyIv: 'i', pendingVaultKeyTag: 't' },
      $unset: { pendingVaultKeyBinding: '' },
    });
  });
});

describe('the binding of a stored wrapper', () => {
  it('counts only beside the IV it was sealed with, and goes out without it', () => {
    const stored = { vaultKeyIv: 'bound-iv', vaultKeyBinding: BINDING };
    expect(honouredBinding(stored, 'live')).toEqual({ epochId: EPOCH, generation: 3 });
    expect(honouredBinding({ ...stored, vaultKeyIv: 'another' }, 'live')).toBeUndefined();
    expect(honouredBinding(stored, 'pending')).toBeUndefined();
    // A binding that names no IV, beside a wrapper that is not there.
    const { iv: _iv, ...withoutIv } = BINDING;
    const leftover = { vaultKeyIv: 'i', pendingVaultKeyBinding: withoutIv as typeof BINDING };
    expect(honouredBinding(leftover, 'pending')).toBeUndefined();
  });

  it('makes a client outdated unless it names exactly the format this release has', () => {
    const live = { vaultKeyIv: 'bound-iv', vaultKeyBinding: BINDING };
    const pending = {
      vaultKeyIv: 'i',
      pendingVaultKeyIv: 'bound-iv',
      pendingVaultKeyBinding: BINDING,
    };
    for (const stored of [live, pending]) {
      expect(isOutdatedClient(stored, undefined)).toBe(true);
      expect(isOutdatedClient(stored, 1)).toBe(true);
      expect(isOutdatedClient(stored, 2)).toBe(false);
    }
    expect(isOutdatedClient({ vaultKeyIv: 'i' }, undefined)).toBe(false);
  });
});

it('the refusal an outdated client gets starts with the remedy the protocol names', () => {
  expect(OUTDATED_CLIENT_MESSAGE.startsWith('Reload and accept the update')).toBe(true);
});
