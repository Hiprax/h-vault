/**
 * How the check for an older vault key is loaded, and what a load that fails becomes.
 *
 * It is fetched when someone signs in, unlocks or rotates. The screens tell a check that
 * did not load from a wrong password by its class alone, so a bare import error here would
 * count a failed attempt and end a pending second factor; and a kept rejection would leave
 * the tab unable to sign in until it is reloaded.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { WrappedVaultKey } from '../src/services/crypto/accountVaultKey';
import { loadBeforeTests } from './support/loadBeforeTests';

const CHUNK = '../src/services/crypto/vaultKeyFloor.js';
const WRAPPER: WrappedVaultKey = { encrypted: 'e', iv: 'i', tag: 't', binding: undefined };

/** The loader and what it uses, in a registry of their own: its memo is what is tested. */
async function fresh() {
  vi.resetModules();
  const loader = await import('../src/lib/lazyVaultKeyFloor');
  const failures = await import('../src/services/auth/unlockFailures');
  const { logger } = await import('../src/lib/logger');
  return { ...loader, ...failures, logger };
}

/** Makes the chunk fail to arrive, `times` times, and then be `module`. */
function dropChunk(times: number, module: Record<string, unknown> = {}): void {
  let left = times;
  vi.doMock(CHUNK, () => {
    left -= 1;
    if (left >= 0) throw new Error('Failed to fetch dynamically imported module');
    return module;
  });
}

afterEach(() => {
  vi.doUnmock(CHUNK);
  vi.resetModules();
  vi.restoreAllMocks();
});

loadBeforeTests(fresh, () => import('../src/services/crypto/vaultKeyFloor'));

describe('the check for an older vault key', () => {
  it('is loaded once, for everybody who asks', async () => {
    const { loadVaultKeyFloor } = await fresh();

    const first = loadVaultKeyFloor();

    expect(loadVaultKeyFloor()).toBe(first);
    expect((await first).openAtSignIn).toBeTypeOf('function');
    expect(loadVaultKeyFloor()).toBe(first);
  });

  it('that does not load is no verdict on a password, and says to reload', async () => {
    dropChunk(1);
    const { loadVaultKeyFloor, VaultKeyCheckError, isVaultKeyRefusal } = await fresh();

    const failure: unknown = await loadVaultKeyFloor().catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(VaultKeyCheckError);
    expect(isVaultKeyRefusal(failure)).toBe(true);
    expect((failure as Error).message).toBe(
      'Part of H-Vault that checks your vault key did not load. Reload the app and try again.',
    );
    expect((failure as Error).cause).toBeInstanceOf(Error);
  });

  it('is asked for again after a load that failed', async () => {
    dropChunk(1, { marker: 'the check' });
    const { loadVaultKeyFloor } = await fresh();
    await expect(loadVaultKeyFloor()).rejects.toThrow(Error);

    await expect(loadVaultKeyFloor()).resolves.toMatchObject({ marker: 'the check' });
  });

  it('that does not load after a rotation leaves the rotation as it is, and a line in the log', async () => {
    dropChunk(1);
    const { rememberRotatedKey, settleRememberedKeys, VaultKeyCheckError, logger } = await fresh();
    const warned = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);

    rememberRotatedKey(WRAPPER, 'owner@example.com');
    await expect(settleRememberedKeys()).resolves.toBeUndefined();

    expect(warned.mock.calls).toEqual([
      ['Could not remember the rotated vault key', expect.any(VaultKeyCheckError)],
    ]);
  });
});
