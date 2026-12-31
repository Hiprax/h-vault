/**
 * The vault keys this app seals: what each is bound to, and what opens afterwards.
 *
 * A registration and a password reset start an epoch of their own at generation 0. A
 * rotation and a password change stay in the account's epoch and take the next
 * generation above every one this device knows of, so that the key they replace is
 * refused from then on, by this device and by every device that has seen the new one.
 * An interrupted rotation that a password change carries across comes one above that,
 * or it could never be finished.
 *
 * The pages, the stores and the crypto are real. The server is a stand-in that parses
 * each request as the real one does and stores the key it is given, so what a test opens
 * afterwards is what the app really sent.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactElement } from 'react';
import { MemoryRouter } from 'react-router';
import { loadSettingsLazyModules } from './settingsLazyModules';
import { loadBeforeTests } from './support/loadBeforeTests';
import { release0232 } from './support/release0232';
import { LIVE, PENDING, bindKey, openKey, type Binding } from './support/boundWrapper';
import { WORK_END_LIMIT_MS, settleBusyPage } from './support/settlePage';

const mocks = vi.hoisted(() => ({ toast: vi.fn() }));

vi.mock('../src/components/ui/Toast', () => ({
  useToast: () => ({ toast: mocks.toast }),
  ToastProvider: ({ children }: { children: ReactElement }) => children,
}));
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
// It reads the whole vault in the background; not what is under test here.
vi.mock('../src/components/settings/UnreadableEntriesCard', () => ({
  UnreadableEntriesCard: () => null,
}));

import { cryptoService } from '../src/services/crypto/cryptoService';
import { FLOOR_KEY_PREFIX, VAULT_KEY_REFUSALS } from '../src/services/crypto/vaultKeyFloor';
import { useAuthStore } from '../src/stores/authStore';
import { getZxcvbn } from '../src/lib/lazyZxcvbn';
import {
  bodiesTo,
  breakOffNextRotation,
  installAccountServer,
  store,
  stored,
  whenAsked,
  type StoredAccount,
  type StoredWrapper,
} from './support/accountServer';
import {
  PASSWORD,
  USER,
  installVaultKeyApp,
  listRequests,
  makeNote,
  masterKey,
  openApp,
  openedEntries,
  removeVaultKeyApp,
  requests,
  signIn,
} from './support/vaultKeyApp';

const NEXT = 'Qw7!nBv4$Zx8#Lp2&Mt6';
/** The second note's row id; `makeNote` gives the first one its own. */
const SECOND_ID = 'b2'.repeat(12);
const ROTATE = '/vault/items/bulk-reencrypt';
const CHANGE = '/user/change-password';
const EPOCH = /^[A-Za-z0-9_-]{22}$/;
const ABANDON = 'Rotate with a new key instead, abandoning the interrupted one';

const legacy = (generation: number): Binding => ({ epochId: 'legacy', generation });
const at = (generation: number): Binding => ({ ...LIVE, generation });

beforeAll(loadSettingsLazyModules);
loadBeforeTests(
  () => import('../src/pages/SettingsPage'),
  () => import('../src/pages/BackupSettingsPage'),
  () => import('../src/pages/RegisterPage'),
  () => import('../src/pages/ResetPasswordPage'),
  () => import('../src/components/auth/RestoredServerOffer'),
  getZxcvbn,
);

beforeEach(() => {
  installVaultKeyApp();
  installAccountServer();
  mocks.toast.mockReset();
});

afterEach(async () => {
  vi.unstubAllGlobals();
  await removeVaultKeyApp();
});

const newKey = (): Promise<CryptoKey> =>
  cryptoService.importVaultKey(cryptoService.generateVaultKey());

/** `key` wrapped for the account, bound to `binding`, or unbound without one. */
async function wrapped(
  key: CryptoKey,
  binding: Binding | undefined,
  password = PASSWORD,
): Promise<StoredWrapper> {
  const mek = await masterKey(password);
  return binding
    ? bindKey(key, mek, binding)
    : { ...(await cryptoService.encryptVaultKey(key, mek)), binding: undefined };
}

/** An account with two notes, one of them already under an interrupted rotation's key. */
async function anAccount(
  binding: Binding | undefined,
  pending?: { binding: Binding | undefined; password?: string },
): Promise<StoredAccount> {
  const key = await newKey();
  const inFlight = pending ? await newKey() : null;
  const account: StoredAccount = {
    ...USER,
    authHash: cryptoService.getAuthHash(new TextEncoder().encode(PASSWORD).buffer as ArrayBuffer),
    live: await wrapped(key, binding),
    pending: inFlight && (await wrapped(inFlight, pending?.binding, pending?.password)),
    version: 5,
    items: [await makeNote('first', key), await makeNote('second', inFlight ?? key, SECOND_ID)],
    folders: [],
    backup: {},
  };
  store(account);
  return account;
}

const titles = (): string[] =>
  mocks.toast.mock.calls.map(([toast]) => (toast as { title: string }).title);

/** Signs in on the page the app starts with, and answers with what the vault then shows. */
async function opens(password = PASSWORD, email = USER.email): Promise<string[] | 'refused'> {
  cleanup();
  await useAuthStore.getState().endLocalSession('signed-out-elsewhere');
  requests.length = 0;
  openApp();
  const outcome = await signIn(email, password);
  return outcome === 'open' ? openedEntries().sort() : 'refused';
}

/** Another device: one that has seen nothing of this account. Run it, and come back. */
async function elsewhere<T>(run: () => Promise<T>): Promise<T> {
  const here = { ...localStorage };
  localStorage.clear();
  try {
    return await run();
  } finally {
    localStorage.clear();
    for (const [name, value] of Object.entries(here)) localStorage.setItem(name, String(value));
  }
}

async function show(page: ReactElement, entry = '/'): Promise<void> {
  cleanup();
  mocks.toast.mockClear();
  await act(async () => {
    render(<MemoryRouter initialEntries={[entry]}>{page}</MemoryRouter>);
  });
}

async function type(field: HTMLElement | null, value: string): Promise<void> {
  fireEvent.change(field!, { target: { value } });
}

/** Presses `button` on the open Settings page and returns everything it then said. */
async function submit(button: string): Promise<string[]> {
  await act(async () => {
    fireEvent.click(screen.getByText(button));
    await vi.waitFor(() => expect(titles()).not.toHaveLength(0), { timeout: WORK_END_LIMIT_MS });
  });
  await settleBusyPage();
  return titles();
}

async function openSettings(): Promise<void> {
  const { default: SettingsPage } = await import('../src/pages/SettingsPage');
  await show(<SettingsPage />);
}

async function rotate(control = 'Rotate Key', password = PASSWORD): Promise<string[]> {
  await openSettings();
  fireEvent.click(await screen.findByText(control));
  await type(await screen.findByPlaceholderText('Master password'), password);
  return submit('Confirm Rotation');
}

async function changePassword(current = PASSWORD, next = NEXT): Promise<string[]> {
  await openSettings();
  fireEvent.click(await screen.findByText('Change'));
  await type(screen.getByPlaceholderText('Current master password'), current);
  await type(screen.getByPlaceholderText('New master password'), next);
  await type(screen.getByPlaceholderText('Confirm new password'), next);
  return submit('Change Password');
}

const ROTATED = ['Vault key rotated successfully'];
const FINISHED = ['Interrupted vault key rotation finished'];
const CHANGED = ['Password changed. Please log in again with your new password.'];

async function register(password = PASSWORD): Promise<void> {
  const { default: RegisterPage } = await import('../src/pages/RegisterPage');
  await show(<RegisterPage />);
  await type(document.querySelector('#register-email'), USER.email);
  await type(document.querySelector('#register-password'), password);
  await type(document.querySelector('#register-confirm'), password);
  fireEvent.click(screen.getByRole('checkbox'));
  const before = bodiesTo('/auth/register').length;
  fireEvent.click(screen.getByRole('button', { name: 'Create Account' }));
  const guard = { timeout: WORK_END_LIMIT_MS };
  await waitFor(() => expect(bodiesTo('/auth/register')).toHaveLength(before + 1), guard);
  // The page goes to the sign-in, which this test does not show; its button says when.
  await waitFor(
    () => expect(screen.getByRole('button', { name: 'Create Account' })).toBeEnabled(),
    guard,
  );
}

async function reset(password = NEXT): Promise<void> {
  const { default: ResetPasswordPage } = await import('../src/pages/ResetPasswordPage');
  await show(<ResetPasswordPage />, '/reset-password#token=a.reset.token');
  await type(document.querySelector('#reset-email'), USER.email);
  await type(document.querySelector('#reset-new-password'), password);
  await type(document.querySelector('#reset-confirm-password'), password);
  fireEvent.click(screen.getByRole('button', { name: 'Reset Password' }));
  await screen.findByText('Password Reset Complete', undefined, { timeout: WORK_END_LIMIT_MS });
}

/** What this device remembers of the account, whoever it says it is. */
const remembered = (): Record<string, unknown> | null => {
  const name = Object.keys(localStorage).find((key) => key.startsWith(FLOOR_KEY_PREFIX));
  return name === undefined
    ? null
    : (JSON.parse(localStorage.getItem(name)!) as Record<string, unknown>);
};

/** The server puts back an earlier state of the account. */
const goBackTo = (earlier: StoredAccount): void => store(earlier);

/** `earlier` is refused in its own words, and none of its entries is asked for. */
async function expectRefused(
  earlier: StoredAccount,
  password = PASSWORD,
  email = USER.email,
): Promise<void> {
  const now = structuredClone(stored);
  goBackTo(earlier);
  expect(await opens(password, email)).toBe('refused');
  expect(screen.getByRole('alert')).toHaveTextContent(VAULT_KEY_REFUSALS.signIn);
  expect(listRequests()).toEqual([]);
  goBackTo(now);
}

describe('a registration', () => {
  it('stores a key bound to an epoch of its own, at generation 0', async () => {
    await register();

    const { live } = stored;
    expect(live.binding).toEqual({
      epochId: expect.stringMatching(EPOCH) as string,
      generation: 0,
    });
    // The IV travels inside the binding: a server that would drop the binding has no IV.
    expect(bodiesTo('/auth/register')[0]).not.toHaveProperty('vaultKeyIv');
    // Nothing has opened yet, so nothing is remembered.
    expect(remembered()).toBeNull();
    stored.items = [await makeNote('mine', await openKey(live, await masterKey()))];
    expect(await opens()).toEqual(['mine']);
    expect(await elsewhere(() => opens())).toEqual(['mine']);
  });

  it('never takes the epoch of another registration', async () => {
    await register();
    const first = stored.live.binding?.epochId;
    await register();

    expect(first).toMatch(EPOCH);
    expect(stored.live.binding?.epochId).toMatch(EPOCH);
    expect(stored.live.binding?.epochId).not.toBe(first);
  });
});

describe('a password reset', () => {
  it.each([
    ['an unbound', undefined],
    ['a bound', at(3)],
  ])('starts a new epoch for %s account, and the vault before it is refused', async (_n, from) => {
    const before = await anAccount(from);
    expect(await opens()).toEqual(['first', 'second']);
    const floor = remembered();

    await reset();

    const { live } = stored;
    expect(live.binding).toEqual({
      epochId: expect.stringMatching(EPOCH) as string,
      generation: 0,
    });
    expect(live.binding?.epochId).not.toBe(LIVE.epochId);
    expect(remembered()).toEqual(floor);
    stored.items = [await makeNote('afterwards', await openKey(live, await masterKey(NEXT)))];
    expect(await opens(NEXT)).toEqual(['afterwards']);
    expect(await elsewhere(() => opens(NEXT))).toEqual(['afterwards']);
    await expectRefused(before);
  });
});

describe('a rotation', () => {
  it.each([
    ['an account that was never bound', undefined, legacy(1)],
    ['an account in the unbound epoch', legacy(2), legacy(3)],
    ['a bound account', at(3), at(4)],
  ])('takes the next generation of the same epoch: %s', async (_name, from, to) => {
    await anAccount(from);
    await opens();
    const wasOn = useAuthStore.getState().encryptedVaultKeyData;

    expect(await rotate()).toEqual(ROTATED);

    expect(stored.live.binding).toEqual(to);
    expect(bodiesTo(ROTATE)).toHaveLength(1);
    expect(bodiesTo(ROTATE)[0]).not.toHaveProperty('newVaultKeyIv');
    // The session goes on with the key it stored, binding included.
    const isOn = useAuthStore.getState().encryptedVaultKeyData;
    expect(isOn).not.toEqual(wasOn);
    expect(isOn).toEqual(stored.live);
    expect(await opens()).toEqual(['first', 'second']);
    expect(await elsewhere(() => opens())).toEqual(['first', 'second']);
  });

  it('is what makes the key before it refused, on every device that has seen the new one', async () => {
    const before = await anAccount(undefined);
    await opens();
    expect(await rotate()).toEqual(ROTATED);

    await expectRefused(before);
    await elsewhere(async () => {
      // First sight of the account is after the rotation.
      expect(await opens()).toEqual(['first', 'second']);
      await expectRefused(before);
    });
  });

  it('comes after a generation from before a restored server, which stays refused', async () => {
    const newest = await anAccount(at(7));
    await opens();
    const restored = await anAccount(at(3));
    expect(await opens()).toBe('refused');
    fireEvent.click(
      await screen.findByRole('button', { name: 'My server was restored from a backup' }),
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Yes, it was restored' }));
    await screen.findByText(/^Confirmed\. Enter your master password again/);
    goBackTo(restored);
    expect(await opens()).toEqual(['first', 'second']);

    expect(await rotate()).toEqual(ROTATED);

    expect(stored.live.binding).toEqual(at(8));
    await expectRefused(newest);
  });

  it('remembers the generation it used before the request leaves, and never uses it again', async () => {
    await anAccount(at(3));
    await opens();
    const floors: unknown[] = [];
    whenAsked(() => {
      floors.push(remembered());
      throw new Error('the connection dropped');
    });
    await rotate();
    whenAsked(null);

    // The key it could not store raises nothing else: the account's own is still accepted.
    expect(floors).toEqual([expect.objectContaining({ generation: 3, highestMinted: 4 })]);
    expect(stored.live.binding).toEqual(at(3));
    expect(await rotate()).toEqual(ROTATED);
    expect(stored.live.binding).toEqual(at(5));
  });

  it('still takes the next generation where the browser keeps nothing', async () => {
    await anAccount(at(3));
    const setItem = Storage.prototype.setItem;
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(function (
      this: Storage,
      name: string,
      value: string,
    ) {
      if (name.startsWith(FLOOR_KEY_PREFIX)) throw new DOMException('full', 'QuotaExceededError');
      setItem.call(this, name, value);
    });
    await opens();

    expect(await rotate()).toEqual(ROTATED);

    expect(stored.live.binding).toEqual(at(4));
    expect(await opens()).toEqual(['first', 'second']);
  });

  it('starts from the account’s own key on a device that remembers nothing', async () => {
    await anAccount(at(3));
    await opens();
    localStorage.clear();

    expect(await rotate()).toEqual(ROTATED);

    expect(stored.live.binding).toEqual(at(4));
    expect(await opens()).toEqual(['first', 'second']);
  });
});

describe('a password change', () => {
  it.each([
    ['an account that was never bound', undefined, legacy(1)],
    ['a bound account', at(3), at(4)],
  ])('takes the next generation of the same epoch: %s', async (_name, from, to) => {
    await anAccount(from);
    await opens();

    expect(await changePassword()).toEqual(CHANGED);

    expect(stored.live.binding).toEqual(to);
    expect(bodiesTo(CHANGE)).toHaveLength(1);
    expect(bodiesTo(CHANGE)[0]).not.toHaveProperty('newVaultKeyIv');
    expect(await opens(NEXT)).toEqual(['first', 'second']);
    expect(await elsewhere(() => opens(NEXT))).toEqual(['first', 'second']);
  });

  it('makes the key before it refused, should the old password come back with it', async () => {
    const before = await anAccount(at(3));
    await opens();
    await changePassword();
    await opens(NEXT);

    await expectRefused(before);
  });

  // Any other order and Finish would refuse the interrupted rotation for ever.
  it.each([
    ['bound', LIVE, PENDING, at(5), at(6)],
    ['begun before the upgrade', undefined, undefined, legacy(1), legacy(2)],
    ['begun from an unbound key', undefined, legacy(1), legacy(2), legacy(3)],
  ])(
    'puts an interrupted rotation one above the new key, and it can be finished: %s',
    async (_name, live, pending, newLive, newPending) => {
      await anAccount(live, { binding: pending });
      await opens();

      expect(await changePassword()).toEqual(CHANGED);

      expect(stored.live.binding).toEqual(newLive);
      expect(stored.pending?.binding).toEqual(newPending);
      expect(bodiesTo(CHANGE)[0]).not.toHaveProperty('newPendingVaultKeyIv');
      const carried = stored.pending;
      await opens(NEXT);
      expect(await rotate('Finish Rotation', NEXT)).toEqual(FINISHED);
      expect(stored.live).toEqual(carried);
      expect(await opens(NEXT)).toEqual(['first', 'second']);
      expect(await elsewhere(() => opens(NEXT))).toEqual(['first', 'second']);
    },
  );

  it('takes both generations again when the vault key was rotated while it was sent', async () => {
    const theirs = await anAccount(at(6), { binding: at(7) });
    await anAccount(at(3));
    await opens();
    whenAsked((url) => {
      if (url !== CHANGE) return;
      whenAsked(null);
      store({ ...theirs, version: 6 });
    });

    expect(await changePassword()).toEqual(CHANGED);

    const bodies = bodiesTo(CHANGE);
    expect(bodies.map((body) => body.vaultKeyVersion)).toEqual([5, 6]);
    expect(bodies[0]).not.toHaveProperty('newPendingVaultKeyBinding');
    expect(stored.live.binding).toEqual(at(8));
    expect(stored.pending?.binding).toEqual(at(9));
    await opens(NEXT);
    expect(await rotate('Finish Rotation', NEXT)).toEqual(FINISHED);
    expect(await opens(NEXT)).toEqual(['first', 'second']);
  });

  it('remembers both generations before the request leaves', async () => {
    await anAccount(LIVE, { binding: PENDING });
    await opens();
    const floors: unknown[] = [];
    whenAsked(() => {
      floors.push(remembered());
      throw new Error('the connection dropped');
    });
    await changePassword();

    expect(floors).toEqual([expect.objectContaining({ generation: 3, highestMinted: 6 })]);
  });
});

describe('an interrupted rotation', () => {
  it.each([
    ['from before the upgrade', undefined, undefined],
    ['of a bound account', LIVE, PENDING],
  ])('is finished with exactly the key the server stores: %s', async (_name, live, pending) => {
    const { pending: inFlight } = await anAccount(live, { binding: pending });
    await opens();
    const floor = remembered();

    // One that fails changes nothing of what this device accepts.
    whenAsked(() => {
      throw new Error('the connection dropped');
    });
    await rotate('Finish Rotation');
    expect(bodiesTo(ROTATE)).toHaveLength(1);
    expect(remembered()).toEqual(floor);
    whenAsked(null);
    expect(await rotate('Finish Rotation')).toEqual(FINISHED);

    expect(stored.live).toEqual(inFlight);
    expect(useAuthStore.getState().encryptedVaultKeyData).toEqual(inFlight);
    expect(await opens()).toEqual(['first', 'second']);
    expect(await elsewhere(() => opens())).toEqual(['first', 'second']);
  });

  it('is left by a rotation that breaks off, and then finished', async () => {
    await anAccount(at(3));
    await opens();
    breakOffNextRotation(1);
    await rotate();
    expect(stored.pending?.binding).toEqual(at(4));
    expect(stored.live.binding).toEqual(at(3));

    expect(await rotate('Finish Rotation')).toEqual(FINISHED);

    expect(stored.live.binding).toEqual(at(4));
    expect(await opens()).toEqual(['first', 'second']);
  });

  it.each([
    ['one from before the upgrade', undefined, undefined, PASSWORD, legacy(1)],
    ['one of a bound account', LIVE, PENDING, PASSWORD, at(5)],
    // What a wrapper that will not open says of itself is only a claim.
    ['one that does not open', LIVE, at(40), 'nobody’s password', at(4)],
  ])('is abandoned for a key above both: %s', async (_name, live, pending, password, to) => {
    await anAccount(live, { binding: pending, password });
    await opens();

    await rotate(ABANDON);

    expect(bodiesTo(ROTATE)).toHaveLength(1);
    expect(bodiesTo(ROTATE)[0]).toMatchObject({ discardPendingVaultKey: true });
    expect(stored.live.binding).toEqual(to);
    expect(stored.pending).toBeNull();
    // Abandoned with it, as the page says before it is confirmed: the entry only it opened.
    expect(await opens()).toEqual(['first']);
  });
});

describe('an account of release 0.23.2', () => {
  const { email, masterPassword, userId } = release0232;
  const ENTRIES = ['Greeting', 'Library', 'Router'];

  it('signs in, rotates, restores its backup and changes its password', async () => {
    // Its own keys, from its own password.
    vi.mocked(cryptoService.deriveKeys).mockRestore();
    const backup = release0232.profile.settings.backup as unknown as Record<string, unknown>;
    const { authKey } = await cryptoService.deriveKeys(masterPassword, email);
    store({
      userId,
      email,
      authHash: cryptoService.getAuthHash(authKey),
      live: { ...release0232.live, binding: undefined },
      pending: null,
      version: 0,
      items: release0232.items as unknown as Record<string, unknown>[],
      folders: release0232.folders as unknown as Record<string, unknown>[],
      backup,
    });
    const before = structuredClone(stored);

    expect(await opens(masterPassword, email)).toEqual(ENTRIES);
    expect(await rotate('Rotate Key', masterPassword)).toContain(ROTATED[0]);
    expect(stored.live.binding).toEqual(legacy(1));
    expect(await opens(masterPassword, email)).toEqual(ENTRIES);

    const { default: BackupSettingsPage } = await import('../src/pages/BackupSettingsPage');
    await show(<BackupSettingsPage />);
    fireEvent.click(await screen.findByText('Restore from File'));
    const file = new File([JSON.stringify(release0232.backupFile)], 'backup.enc');
    fireEvent.change(document.querySelector('input[type="file"]')!, {
      target: { files: [file] },
    });
    await type(document.querySelector('#restore-password'), release0232.backupPassword);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
    });
    await waitFor(() => expect(titles()).not.toHaveLength(0), { timeout: WORK_END_LIMIT_MS });
    expect(titles()).toEqual(['Backup restored successfully']);
    const guard = { timeout: WORK_END_LIMIT_MS };
    fireEvent.click(await screen.findByText('Restore from File', undefined, guard));
    await screen.findByRole('button', { name: 'Restore' }, guard);
    const [restored] = bodiesTo('/backup/restore');
    const { items } = JSON.parse(String(restored?.data)) as {
      items: { encryptedName: string; nameIv: string; nameTag: string }[];
    };
    const { vaultKey } = useAuthStore.getState();
    const names = items.map((item) =>
      cryptoService.decryptData(item.encryptedName, item.nameIv, item.nameTag, vaultKey!),
    );
    expect((await Promise.all(names)).sort()).toEqual(ENTRIES);

    expect(await changePassword(masterPassword)).toEqual(CHANGED);
    expect(stored.live.binding).toEqual(legacy(2));
    expect(await opens(NEXT, email)).toEqual(ENTRIES);
    await expectRefused(before, masterPassword, email);
  }, 60_000);
});
