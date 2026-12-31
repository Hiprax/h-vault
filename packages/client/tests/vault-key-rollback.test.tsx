/**
 * A server that shows an earlier vault key to a browser that has seen a later one.
 *
 * A wrapped vault key names its epoch and generation, and this device remembers the
 * newest it accepted for an account. A server that was restored from a backup, or that
 * lies, can present an older one, which the same master password opens. It is refused
 * before a single list is read, in its own words, without counting against the password;
 * and only the person at the device can say that the older vault is the right one.
 *
 * Every key here is planted; the ones the app seals itself are `vault-key-minting.test.tsx`'s.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
  isStorageDegraded: vi.fn().mockReturnValue(false),
}));
vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    clear: vi.fn().mockResolvedValue(undefined),
    setUser: vi.fn().mockResolvedValue(undefined),
    cacheItems: vi.fn().mockResolvedValue(undefined),
    cacheFolders: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    getCachedFolders: vi.fn().mockResolvedValue([]),
  },
}));

import { RollbackOffer } from '../src/components/auth/RollbackOffer';
import { loadVaultKeyFloor } from '../src/lib/lazyVaultKeyFloor';
import { VaultKeyRollbackError } from '../src/services/auth/unlockFailures';
import { useAuthStore } from '../src/stores/authStore';
import { checkHeldVaultKey, settleHeldVaultKeyChecks } from '../src/stores/heldVaultKey';
import type { Binding } from './support/boundWrapper';
import { loadBeforeTests } from './support/loadBeforeTests';
import {
  PASSWORD,
  account,
  installVaultKeyApp,
  listRequests,
  lock,
  makeVault,
  openApp,
  openedEntries,
  removeVaultKeyApp,
  requests,
  signIn,
  signOut,
  unlock,
  type Outcome,
  type Vault,
} from './support/vaultKeyApp';

const EPOCH = 'Ab-dEfGhIjKlMnOp_rStUv';
const AFTER_RESET = 'Zz-yXwVuTsRqPoNm_lKjIh';
const OLDER = /older vault key than this device has already used/;
const OFFER = 'My server was restored from a backup';
const CONFIRM = 'Yes, it was restored';
const CONFIRMED = /^Confirmed\. Enter your master password again/;
/** Where the unlock screen keeps its count of wrong passwords. */
const FAILED_ATTEMPTS = '__hv_unlock_failed_attempts';

const legacy = (generation: number): Binding => ({ epochId: 'legacy', generation });
const at = (generation: number, epochId = EPOCH): Binding => ({ epochId, generation });

loadBeforeTests(loadVaultKeyFloor);

// React fetches the offer the first time one is shown, and then holds it back a moment.
// Shown once here, it is on the screen as soon as a refusal that has one is, so that
// finding none says that there is none.
beforeAll(async () => {
  render(<RollbackOffer refusal={new VaultKeyRollbackError('', vi.fn())} onAccepted={vi.fn()} />);
  await screen.findByRole('button', { name: OFFER });
  cleanup();
});
beforeEach(installVaultKeyApp);
afterEach(removeVaultKeyApp);

/** Makes this device accept `vault`, by a sign-in, and leaves the app signed out. */
async function accept(vault: Vault): Promise<void> {
  account.vault = vault;
  expect(await signIn()).toBe('open');
  await signOut();
}

const alertText = (): string => screen.getByRole('alert').textContent ?? '';

/** Nothing of the presented vault was opened, and no password was called wrong. */
function expectNothingOpened(): void {
  const { vaultKey, mek } = useAuthStore.getState();
  expect({ vaultKey, mek }).toEqual({ vaultKey: null, mek: null });
  expect(listRequests()).toEqual([]);
  expect(localStorage.getItem(FAILED_ATTEMPTS)).toBeNull();
  expect(screen.queryByText(/remaining before/)).toBeNull();
}

/** The three ways into a vault, each from a device that has accepted `seen`. */
const WAYS_IN: { way: string; present: (seen: Vault, shown: Vault) => Promise<Outcome> }[] = [
  {
    way: 'a sign-in',
    present: async (seen, shown) => {
      await accept(seen);
      account.vault = shown;
      return signIn();
    },
  },
  {
    way: 'a second factor',
    present: async (seen, shown) => {
      account.twoFactor = true;
      await accept(seen);
      account.vault = shown;
      return signIn();
    },
  },
  {
    way: 'an unlock',
    present: async (seen, shown) => {
      account.vault = seen;
      expect(await signIn()).toBe('open');
      await lock();
      account.vault = shown;
      return unlock();
    },
  },
];

describe.each(WAYS_IN)('$way', ({ way, present }) => {
  const settled = way === 'an unlock' ? 'Vault Locked' : 'Welcome Back';

  it('refuses the vault from before the key was bound, and reads none of its entries', async () => {
    openApp();
    const earlier = await makeVault('before');

    expect(await present(await makeVault('after', legacy(1)), earlier)).toBe('refused');

    expect(alertText()).toMatch(OLDER);
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(settled);
    expectNothingOpened();
  });

  it.each([
    ['a lower generation', at(7), at(6)],
    ['the same generation of another key', at(7), at(7)],
    ['an unbound key after a bound one', at(7), undefined],
    ['the epoch of unbound keys after a random one', at(7), legacy(9)],
  ])('refuses %s', async (_name, seen, shown) => {
    openApp();

    const outcome = await present(await makeVault('after', seen), await makeVault('before', shown));

    expect(outcome).toBe('refused');
    expect(alertText()).toMatch(OLDER);
    expectNothingOpened();
  });

  it('refuses an epoch the device has left, however high its generation', async () => {
    openApp();
    await accept(await makeVault('old epoch', at(4)));

    const outcome = await present(
      await makeVault('after the reset', at(0, AFTER_RESET)),
      await makeVault('old epoch again', at(99)),
    );

    expect(outcome).toBe('refused');
    expect(alertText()).toMatch(OLDER);
    expectNothingOpened();
  });

  it.each([
    ['epoch', at(8, AFTER_RESET)],
    ['generation', at(9)],
  ])('opens nothing when the %s was altered, and offers no way round', async (_name, claimed) => {
    openApp();
    const honest = await makeVault('altered', at(8));
    const altered = { ...honest, wrapper: { ...honest.wrapper, binding: claimed } };

    expect(await present(await makeVault('seen', at(7)), altered)).toBe('refused');

    // It is not an older key: it opens under no binding but its own.
    expect(alertText()).not.toMatch(OLDER);
    expect(alertText()).toMatch(/could not be opened|Failed to decrypt vault key/);
    expect(screen.queryByRole('button', { name: OFFER })).toBeNull();
    expectNothingOpened();
    // And it left no mark: the vault this device knows still opens.
    account.vault = await makeVault('next', at(8));
    expect(await (way === 'an unlock' ? unlock() : signIn())).toBe('open');
  });

  it.each([
    ['the same key again', at(3), at(3), true],
    ['a later generation', at(3), at(9), false],
    ['a new epoch, after a password reset', at(3), at(0, AFTER_RESET), false],
    ['a bound key after an unbound one', undefined, legacy(1), false],
    ['one unbound key after another, which an older app still makes', undefined, undefined, false],
  ])('accepts %s', async (_name, seen, shown, same) => {
    openApp();
    const first = await makeVault('first', seen);
    const second = same ? first : await makeVault('second', shown);

    expect(await present(first, second)).toBe('open');

    expect(openedEntries()).toEqual([same ? 'first' : 'second']);
  });

  it('opens the restored vault once the person confirms the restore, and not before', async () => {
    openApp();
    const restored = await makeVault('restored', at(3));
    expect(await present(await makeVault('newer', at(7)), restored)).toBe('refused');

    fireEvent.click(screen.getByRole('button', { name: OFFER }));
    await screen.findByRole('button', { name: CONFIRM });
    // Asking is not answering: backing out leaves the refusal as it was.
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(await (way === 'an unlock' ? unlock() : signIn())).toBe('refused');
    expectNothingOpened();

    await confirmRestore();
    // The button that was pressed is gone; the focus is on what to do next.
    expect(screen.getByText(CONFIRMED)).toHaveFocus();
    expect(screen.queryByRole('button', { name: OFFER })).toBeNull();
    expect(await (way === 'an unlock' ? unlock() : signIn())).toBe('open');

    expect(openedEntries()).toEqual(['restored']);
  });
});

/** Says that the server was restored, and waits until the device has taken it. */
async function confirmRestore(): Promise<void> {
  fireEvent.click(screen.getByRole('button', { name: OFFER }));
  fireEvent.click(await screen.findByRole('button', { name: CONFIRM }));
  // Not the button's absence: that is gone while the device still writes it down.
  await screen.findByText(CONFIRMED);
}

describe('a refused second factor', () => {
  it('says that a new code is needed, because the one just typed is spent', async () => {
    openApp();
    account.twoFactor = true;
    await accept(await makeVault('newer', at(7)));
    account.vault = await makeVault('older', at(3));

    expect(await signIn()).toBe('refused');

    expect(alertText()).toMatch(/new code/);
    // The attempt is over: the page is back at the password, with nothing kept of it.
    expect(useAuthStore.getState()).toMatchObject({ twoFactorRequired: false, tempToken: null });
    expect(screen.getByRole('button', { name: OFFER })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Master Password'), { target: { value: PASSWORD } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));
    expect(await screen.findByLabelText('Backup Code')).toHaveValue('');
  });
});

describe('a confirmed restore', () => {
  it('retires the epoch it replaced: that vault is refused from then on', async () => {
    openApp();
    await accept(await makeVault('before the reset', at(4)));
    const afterReset = await makeVault('after the reset', at(2, AFTER_RESET));
    await accept(afterReset);
    // The dump is from before the reset.
    account.vault = await makeVault('restored', at(3));
    expect(await signIn()).toBe('refused');
    await confirmRestore();
    await accept(account.vault);

    account.vault = afterReset;

    expect(await signIn()).toBe('refused');
    expect(alertText()).toMatch(OLDER);
    expectNothingOpened();
  });
});

describe('an unlock that finds an older key', () => {
  const lockedAfterSeeing = async (binding: Binding): Promise<Vault> => {
    openApp();
    const vault = await makeVault('seen', binding);
    account.vault = vault;
    expect(await signIn()).toBe('open');
    await lock();
    return vault;
  };

  it('asks the server once more first, because another tab may have rotated meanwhile', async () => {
    await lockedAfterSeeing(at(5));
    const current = await makeVault('current', at(6));
    account.vault = await makeVault('answered too early', at(4));
    account.onProfile = () => {
      account.vault = current;
      return current;
    };

    expect(await unlock()).toBe('open');

    expect(requests.filter((url) => url === '/user/profile')).toHaveLength(1);
    expect(openedEntries()).toEqual(['current']);
    // The session is on the key it opened with, not on the answer it refused.
    expect(useAuthStore.getState()).toMatchObject({
      encryptedVaultKeyData: current.wrapper,
      vaultKeyVersion: 6,
    });
  });

  it('says to try again, and nothing of an older key, when it cannot ask', async () => {
    await lockedAfterSeeing(at(5));
    account.vault = await makeVault('older', at(4));
    account.onProfile = () => null;

    expect(await unlock()).toBe('refused');

    expect(alertText()).toMatch(/try again/i);
    expect(alertText()).not.toMatch(OLDER);
    expect(screen.queryByRole('button', { name: OFFER })).toBeNull();
    expectNothingOpened();
  });

  it('opens nothing from the copy kept since the sign-in when that is older', async () => {
    await lockedAfterSeeing(at(5));
    // Another tab has seen the rotation; this one holds the copy from before it.
    const kept = useAuthStore.getState();
    await signOut();
    await accept(await makeVault('rotated elsewhere', at(6)));
    await act(async () => {
      useAuthStore.setState({
        user: kept.user,
        accessToken: kept.accessToken,
        isAuthenticated: true,
        isLocked: true,
        encryptedVaultKeyData: kept.encryptedVaultKeyData,
        vaultKeyVersion: kept.vaultKeyVersion,
      });
    });
    await screen.findByRole('heading', { name: 'Vault Locked' });
    account.unlockCarriesWrapper = false;
    account.onProfile = () => null;
    requests.length = 0;

    expect(await unlock()).toBe('refused');

    expect(alertText()).toMatch(/could not be read/);
    expect(alertText()).toMatch(/try again/i);
    expect(alertText()).not.toMatch(OLDER);
    expect(screen.queryByRole('button', { name: OFFER })).toBeNull();
    expectNothingOpened();
  });
});

describe('an open vault that finds its server went back', () => {
  it('locks, and the unlock screen says why', async () => {
    openApp();
    const seen = await makeVault('seen', at(5));
    account.vault = seen;
    expect(await signIn()).toBe('open');
    // The very key this tab holds, under the generation before the one it accepted.
    const earlier = await makeVault('seen', at(4), seen.key);
    account.vault = earlier;

    await act(async () => {
      checkHeldVaultKey(useAuthStore.getState().vaultKey!);
      await settleHeldVaultKeyChecks();
    });

    expect(useAuthStore.getState()).toMatchObject({
      isLocked: true,
      vaultKey: null,
      lockReason: 'vault-key-replaced',
    });
    requests.length = 0;
    expect(await unlock()).toBe('refused');
    expect(alertText()).toMatch(OLDER);
    expect(screen.getByRole('button', { name: OFFER })).toBeInTheDocument();
  });
});

describe('a device that cannot keep what it has seen', () => {
  const FLOOR = /vault-key-floor/;

  it.each([
    [
      'refuses to be read',
      'getItem',
      () => {
        throw new DOMException('denied', 'SecurityError');
      },
    ],
    [
      'is full',
      'setItem',
      () => {
        throw new DOMException('full', 'QuotaExceededError');
      },
    ],
  ] as const)(
    'signs in and unlocks all the same when its storage %s',
    async (_name, method, fail) => {
      const real = Storage.prototype[method];
      const storage = vi.spyOn(Storage.prototype, method).mockImplementation(function (
        this: Storage,
        ...args: string[]
      ) {
        if (FLOOR.test(args[0] ?? '')) fail();
        return (real as (...given: string[]) => string | null).apply(this, args) as never;
      });
      openApp();
      account.vault = await makeVault('mine', at(3));

      expect(await signIn()).toBe('open');
      await lock();
      expect(await unlock()).toBe('open');

      expect(openedEntries()).toEqual(['mine']);
      // At the sign-in and at the unlock.
      const asked = storage.mock.calls.filter(([key]) => FLOOR.test(key));
      expect(asked.length).toBeGreaterThanOrEqual(2);
    },
  );

  it('signs in all the same when the browser has no storage to give', async () => {
    openApp();
    account.vault = await makeVault('mine', at(3));
    const storage = vi.spyOn(window, 'localStorage', 'get').mockImplementation(() => {
      throw new DOMException('denied', 'SecurityError');
    });

    expect(await signIn()).toBe('open');
    expect(storage).toHaveBeenCalled();
  });
});

describe('another account, and another device', () => {
  it('is not judged by what this device has seen of someone else', async () => {
    openApp();
    await accept(await makeVault('mine', at(7)));
    account.vault = await makeVault('theirs', at(1));

    expect(await signIn('other@example.com')).toBe('open');
  });

  it('is accepted on first sight, whatever its generation', async () => {
    openApp();
    await accept(await makeVault('mine', at(7)));
    localStorage.clear();
    account.vault = await makeVault('first sight', at(2));

    expect(await signIn()).toBe('open');
  });

  it('is the same one however the address is typed', async () => {
    openApp();
    await accept(await makeVault('newer', at(7)));
    account.vault = await makeVault('older', at(3));

    expect(await signIn('  OWNER@Example.com ')).toBe('refused');
    expect(alertText()).toMatch(OLDER);
  });
});
