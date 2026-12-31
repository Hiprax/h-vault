/**
 * vaultKeyFloor: the newest vault key this device has accepted for an account, and the
 * refusal of an older one.
 *
 * A rotation keeps the master key, so every earlier wrapped vault key still opens with the
 * master password: a server that went back in time, or that lies, could present the old
 * vault and nobody would notice. A BOUND wrapper names its epoch (one per registration or
 * password reset) and its generation in it, authenticated when it is opened
 * (`accountVaultKey.ts`). This module remembers both and refuses what is older.
 *
 * What is remembered, the FLOOR, lives in `localStorage` across sign-out, filed under a
 * hash of the e-mail address and never of the user id, which the server chooses. It holds
 * nothing derived from the password. A missing, unreadable or malformed floor is a first
 * sight, and a failed write is logged: neither ever stops a sign-in.
 *
 * Only the account's LIVE wrapper raises it, once it has opened: at sign-in, at the second
 * factor, at unlock, and after this device's own rotation. Everything else only asks.
 *
 * It also numbers the keys this device seals ({@link nextBindings}): each comes after every
 * generation known here, so that the key it replaces is an older one everywhere.
 *
 * Reached only through `lib/lazyVaultKeyFloor.ts`; the offer to accept a restored server
 * travels in the same chunk.
 */
import {
  vaultKeyBindingSchema,
  verifyUnlockResultSchema,
  type IUserProfile,
  type VaultKeyBinding,
  type VerifyUnlockResult,
} from '@hvault/shared';
import { z } from '@hvault/shared/zod';
import { withBrowserLock } from '../api/refreshLock.js';
import { getProfileApi } from '../api/userApi.js';
import { VaultKeyCheckError, VaultKeyRollbackError } from '../auth/unlockFailures.js';
import { isSessionOwnershipError } from '../../lib/sessionOwnership.js';
import { saltEmail } from '../../lib/kdfSalt.js';
import { logger } from '../../lib/logger.js';
import {
  holdsAccountVaultKey,
  liveWrapperOf,
  openVaultKey,
  pendingWrapperOf,
  wrapVaultKey,
  type WrappedVaultKey,
} from './accountVaultKey.js';
import { cryptoService } from './cryptoService.js';

export { RestoredServerOffer } from '../../components/auth/RestoredServerOffer.js';

const OLDER = 'This server sent an older vault key than this device has already used';

/** Every sentence of a refusal; each fits what an error toast shows, remedy included. */
export const VAULT_KEY_REFUSALS = {
  signIn: `${OLDER}, so you were not signed in. If the server was restored from a backup, confirm that below.`,
  secondFactor: `${OLDER}, so you were not signed in. Sign in again with a new code, or, if the server was restored from a backup, confirm that below first.`,
  unlock: `${OLDER}, so the vault stays locked. If the server was restored from a backup, confirm that below.`,
  open: `${OLDER}, so it was not used and nothing was changed. Lock the vault and unlock it to see what you can do.`,
  pending:
    'The interrupted rotation shown by the server does not belong to your vault key, so nothing was changed. Reload the page; if this stays, discard that rotation.',
  liveUnopened:
    'Your current vault key did not open, so the interrupted rotation was not used and nothing was changed. Sign out and sign in again, then try once more.',
  notChecked:
    'Your vault key could not be checked with the server, so the vault stays locked. Check your connection and try again.',
  notCheckedOpen:
    'Your vault key could not be checked with the server, so nothing was changed. Check your connection and try again.',
  keptIsOlder:
    'Your current vault key could not be read from the server, so the vault stays locked. Try again in a moment.',
} as const;

/** A wrapper without a binding counts as generation 0 of this fixed epoch. */
const UNBOUND = { epochId: 'legacy', generation: 0 } as const;

export const FLOOR_KEY_PREFIX = 'hv-vault-key-floor:';
const FLOOR_LOCK = 'hv-vault-key-floor';

/** What an opened wrapper says of itself, and the hash that tells it from another. */
export interface ShownKey {
  epochId: string;
  generation: number;
  digest: string;
}

const floorSchema = vaultKeyBindingSchema.extend({
  digest: z.string().min(1),
  /** Epochs a password reset, or a confirmed restore, has replaced on this device. */
  leftEpochs: z.array(vaultKeyBindingSchema.shape.epochId),
  /** No key minted here may have this generation or a lower one, in any epoch. */
  highestMinted: vaultKeyBindingSchema.shape.generation,
});
export type VaultKeyFloor = z.infer<typeof floorSchema>;

const isUnbound = ({ epochId, generation }: ShownKey): boolean =>
  epochId === UNBOUND.epochId && generation === UNBOUND.generation;

/** Whether `shown` is older than what `floor` remembers. `null`: nothing is remembered. */
export function isOlderThan(floor: VaultKeyFloor | null, shown: ShownKey): boolean {
  if (floor === null) return false;
  if (floor.leftEpochs.includes(shown.epochId)) return true;
  // Another epoch is a password reset, except the unbound one: nothing goes back to that.
  if (shown.epochId !== floor.epochId) return shown.epochId === UNBOUND.epochId;
  // Older apps, and a rotation begun before the upgrade, replace unbound keys by unbound.
  if (isUnbound(shown) && isUnbound(floor)) return false;
  return (
    shown.generation < floor.generation ||
    (shown.generation === floor.generation && shown.digest !== floor.digest)
  );
}

/**
 * The floor once `shown` is accepted. The epoch it was on, when that is another one, is
 * left for good, and `highestMinted` keeps the height reached there: after a confirmed
 * restore the next key minted must not repeat a generation from before it.
 */
export function floorAt(floor: VaultKeyFloor | null, shown: ShownKey): VaultKeyFloor {
  const { epochId, generation, digest } = shown;
  if (floor === null) return { epochId, generation, digest, leftEpochs: [], highestMinted: 0 };
  return {
    epochId,
    generation,
    digest,
    leftEpochs: [...new Set([...floor.leftEpochs, floor.epochId])].filter((id) => id !== epochId),
    highestMinted: Math.max(floor.highestMinted, floor.generation),
  };
}

async function sha256(text: string): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

const storageKeyFor = async (email: string): Promise<string> =>
  FLOOR_KEY_PREFIX + (await sha256(saltEmail(email)));

async function describe(wrapper: WrappedVaultKey): Promise<ShownKey> {
  const { epochId, generation } = wrapper.binding ?? UNBOUND;
  return {
    epochId,
    generation,
    digest: await sha256(`${wrapper.encrypted}|${wrapper.iv}|${wrapper.tag}`),
  };
}

function readFloor(key: string): VaultKeyFloor | null {
  try {
    return floorSchema.safeParse(JSON.parse(localStorage.getItem(key) ?? 'null')).data ?? null;
  } catch {
    return null;
  }
}

function writeFloor(key: string, floor: VaultKeyFloor): void {
  try {
    localStorage.setItem(key, JSON.stringify(floor));
  } catch (error) {
    logger.warn('Could not remember which vault key this device accepted', error);
  }
}

/**
 * Judges `shown` and, when it is accepted, remembers it: one step under a lock, so a tab
 * with an older key never lowers what another tab has just raised.
 */
async function admit(shown: ShownKey, email: string): Promise<boolean> {
  const key = await storageKeyFor(email);
  return withBrowserLock(FLOOR_LOCK, () => {
    const floor = readFloor(key);
    if (isOlderThan(floor, shown)) return Promise.resolve(false);
    writeFloor(key, floorAt(floor, shown));
    return Promise.resolve(true);
  });
}

/** Whether `wrapper`, which has opened, is older than what is remembered. Remembers nothing. */
async function isOlder(wrapper: WrappedVaultKey, email: string): Promise<boolean> {
  const [shown, key] = await Promise.all([describe(wrapper), storageKeyFor(email)]);
  return isOlderThan(readFloor(key), shown);
}

/** The person at this device says the server was restored: `shown` is the newest key now. */
async function acceptRestored(shown: ShownKey, email: string): Promise<void> {
  const key = await storageKeyFor(email);
  await withBrowserLock(FLOOR_LOCK, () => {
    const next = floorAt(readFloor(key), shown);
    // Removed first: a full storage that refuses the new floor must not keep the old one,
    // or the vault could never be opened.
    try {
      localStorage.removeItem(key);
    } catch {
      // Then it cannot be read either, and nothing is remembered.
    }
    writeFloor(key, next);
    return Promise.resolve();
  });
}

/** Opens the live `wrapper` and remembers it, or answers with what it was refused as. */
async function openLive(
  wrapper: WrappedVaultKey,
  mek: CryptoKey,
  email: string,
): Promise<{ vaultKey: CryptoKey } | { refused: ShownKey }> {
  const vaultKey = await openVaultKey(wrapper, mek);
  const shown = await describe(wrapper);
  if (await admit(shown, email)) return { vaultKey };
  await cryptoService.clearCryptoKey(vaultKey);
  return { refused: shown };
}

const rollback = (
  text: 'signIn' | 'secondFactor' | 'unlock',
  shown: ShownKey,
  email: string,
): VaultKeyRollbackError =>
  new VaultKeyRollbackError(VAULT_KEY_REFUSALS[text], () => acceptRestored(shown, email));

/** The vault key a sign-in or a second factor was answered with. */
export async function openAtSignIn(
  wrapper: WrappedVaultKey,
  mek: CryptoKey,
  email: string,
  step: 'signIn' | 'secondFactor',
): Promise<CryptoKey> {
  const opened = await openLive(wrapper, mek, email);
  if ('refused' in opened) throw rollback(step, opened.refused, email);
  return opened.vaultKey;
}

/**
 * The account's live wrapped vault key and its version, from the profile. Parsed rather
 * than trusted; THROWS when there is none to be had.
 */
export async function readLiveVaultKey(): Promise<VerifyUnlockResult> {
  const body = (await getProfileApi()).data;
  if (!body.success) throw new Error('The account could not be read');
  const { encryptedVaultKey, vaultKeyIv, vaultKeyTag, vaultKeyBinding, vaultKeyVersion } =
    body.data;
  return verifyUnlockResultSchema.parse({
    encryptedVaultKey,
    vaultKeyIv,
    vaultKeyTag,
    vaultKeyBinding,
    // An account that has never rotated stores no generation, and is on 0.
    vaultKeyVersion: vaultKeyVersion ?? 0,
  });
}

/**
 * The vault key an unlock was answered with, and the answer it came from. One that looks
 * older is asked for once more before anything is said: another tab can have rotated since.
 */
export async function openAtUnlock(
  answered: VerifyUnlockResult,
  mek: CryptoKey,
  email: string,
): Promise<{ vaultKey: CryptoKey; live: VerifyUnlockResult }> {
  const first = await openLive(liveWrapperOf(answered), mek, email);
  if ('vaultKey' in first) return { vaultKey: first.vaultKey, live: answered };

  let live: VerifyUnlockResult;
  try {
    live = await readLiveVaultKey();
  } catch (error) {
    if (isSessionOwnershipError(error)) throw error;
    throw new VaultKeyCheckError(VAULT_KEY_REFUSALS.notChecked, { cause: error });
  }
  const second = await openLive(liveWrapperOf(live), mek, email);
  if ('refused' in second) throw rollback('unlock', second.refused, email);
  return { vaultKey: second.vaultKey, live };
}

/**
 * The vault key inside the copy kept since the sign-in, for an unlock that could read no
 * live one. An older copy says nothing about the server, so it is no rollback and there is
 * nothing to confirm.
 */
export async function openKeptVaultKey(
  kept: WrappedVaultKey,
  mek: CryptoKey,
  email: string,
): Promise<CryptoKey> {
  const vaultKey = await openVaultKey(kept, mek);
  if (!(await isOlder(kept, email))) return vaultKey;
  await cryptoService.clearCryptoKey(vaultKey);
  throw new VaultKeyCheckError(VAULT_KEY_REFUSALS.keptIsOlder);
}

/** The vault key inside the wrapper an open session has just read from the account. */
export async function openCurrentVaultKey(
  wrapper: WrappedVaultKey,
  mek: CryptoKey,
  email: string,
): Promise<CryptoKey> {
  const vaultKey = await openVaultKey(wrapper, mek);
  if (!(await isOlder(wrapper, email))) return vaultKey;
  await cryptoService.clearCryptoKey(vaultKey);
  throw new VaultKeyRollbackError(VAULT_KEY_REFUSALS.open);
}

/**
 * Whether `heldKey` is the key inside `wrapper`, the account's as just read. THROWS when
 * the wrapper does not open, as {@link holdsAccountVaultKey} does, and with a
 * {@link VaultKeyRollbackError} when it opens and is an older one, held or not.
 */
export async function holdsCurrentVaultKey(
  heldKey: CryptoKey,
  wrapper: WrappedVaultKey,
  mek: CryptoKey,
  email: string,
): Promise<boolean> {
  const holds = await holdsAccountVaultKey(heldKey, wrapper, mek);
  if (await isOlder(wrapper, email)) throw new VaultKeyRollbackError(VAULT_KEY_REFUSALS.open);
  return holds;
}

/**
 * The vault key an interrupted rotation was moving to. It must come after `live`, the
 * account's own wrapper from the same answer, and `live` is opened and judged here first:
 * the epoch and generation beside a wrapper are only a claim until it has opened, and a
 * retired key can be made to follow any claim.
 */
export async function openPendingVaultKey(
  pending: WrappedVaultKey,
  live: WrappedVaultKey,
  mek: CryptoKey,
  email: string,
): Promise<CryptoKey> {
  let liveKey: CryptoKey;
  try {
    liveKey = await openCurrentVaultKey(live, mek, email);
  } catch (error) {
    if (error instanceof VaultKeyRollbackError) throw error;
    throw new VaultKeyCheckError(VAULT_KEY_REFUSALS.liveUnopened, { cause: error });
  }
  await cryptoService.clearCryptoKey(liveKey);

  const from = live.binding ?? UNBOUND;
  const to = pending.binding ?? UNBOUND;
  const bothUnbound = pending.binding === undefined && live.binding === undefined;
  if (!bothUnbound && !(to.epochId === from.epochId && to.generation > from.generation)) {
    throw new VaultKeyRollbackError(VAULT_KEY_REFUSALS.pending);
  }
  return openVaultKey(pending, mek);
}

/** Remembers a wrapper that this device has made the account's live one. */
export async function rememberVaultKey(wrapper: WrappedVaultKey, email: string): Promise<void> {
  await admit(await describe(wrapper), email);
}

/**
 * Reads the account and judges it, and, before a server is accused of going back, does
 * both once more: another tab can have rotated between the answer and the judgement, and
 * an honest server would be reported as showing an older key. Everything the caller takes
 * from the account has to come from the answer returned here, never from the first one.
 *
 * `unread` may name another error for a second read that failed.
 */
export async function lookTwice<Account, Verdict>(
  read: () => Promise<Account>,
  judge: (account: Account) => Promise<Verdict>,
  unread?: (error: unknown) => unknown,
): Promise<{ account: Account; verdict: Verdict }> {
  const first = await read();
  try {
    return { account: first, verdict: await judge(first) };
  } catch (error) {
    if (!(error instanceof VaultKeyRollbackError)) throw error;
  }
  let second: Account;
  try {
    second = await read();
  } catch (error) {
    if (isSessionOwnershipError(error)) throw error;
    const thrown: unknown =
      unread?.(error) ??
      new VaultKeyCheckError(VAULT_KEY_REFUSALS.notCheckedOpen, { cause: error });
    throw thrown;
  }
  return { account: second, verdict: await judge(second) };
}

/**
 * What the next key sealed for this account is bound to: the epoch of `live`, the
 * account's own wrapper, and the generation after every one known here. That is `live`'s,
 * that of `pending` (an interrupted rotation's wrapper that has OPENED: what one says of
 * itself is only a claim until then), the newest accepted and the highest ever sealed on
 * this device, in whatever epoch. `pending` in the answer is one above that: where a
 * password change puts the interrupted rotation it carries, which must follow the new key
 * to be finished later.
 *
 * The highest number handed out is remembered BEFORE the caller sends anything, under the
 * same lock as every other change of the floor: a request whose answer is lost may have
 * been stored, and the next key must not repeat its number. Nothing else of the floor
 * moves, because only a key the account is on raises it. On a device that remembers
 * nothing, `live`, which the caller has opened and judged, is its first sight of the
 * account.
 */
async function nextBindings(
  live: WrappedVaultKey,
  pending: WrappedVaultKey | null,
  email: string,
  carriesPending: boolean,
): Promise<{ live: VaultKeyBinding; pending: VaultKeyBinding }> {
  const [shown, key] = await Promise.all([describe(live), storageKeyFor(email)]);
  return withBrowserLock(FLOOR_LOCK, () => {
    const floor = readFloor(key) ?? floorAt(null, shown);
    const next =
      Math.max(
        shown.generation,
        pending?.binding?.generation ?? 0,
        floor.generation,
        floor.highestMinted,
      ) + 1;
    // Past this no number is higher than another, and a floor that held one would not parse.
    if (!Number.isSafeInteger(next + 1)) throw new Error('No further vault key can be numbered');
    writeFloor(key, { ...floor, highestMinted: carriesPending ? next + 1 : next });
    const { epochId } = shown;
    return Promise.resolve({
      live: { epochId, generation: next },
      pending: { epochId, generation: next + 1 },
    });
  });
}

/**
 * What the new key of a rotation is bound to. `account` has been judged: its live wrapper
 * opened with `mek` and is not an older one. An interrupted rotation it still shows is
 * being abandoned; its number counts only if it opens, so that one that does not, for
 * which abandoning is the way out, neither decides the next number nor stops the rotation.
 */
export async function bindingForRotation(
  account: IUserProfile,
  mek: CryptoKey,
  email: string,
): Promise<VaultKeyBinding> {
  let pending = pendingWrapperOf(account);
  if (pending !== null) {
    try {
      await cryptoService.clearCryptoKey(await openVaultKey(pending, mek));
    } catch {
      pending = null;
    }
  }
  return (await nextBindings(liveWrapperOf(account), pending, email, false)).live;
}

/** What a password change found of the account's keys, and sealed under the new password. */
export type NewPasswordWrappers =
  | {
      kind: 'sealed';
      live: WrappedVaultKey;
      /** An interrupted rotation's, carried across; `null` when the account shows none. */
      pending: WrappedVaultKey | null;
      /** The account's version of the vault key in `live`. */
      vaultKeyVersion: number;
    }
  /** The account is on another key at the version this session knows: a password reset. */
  | { kind: 'replaced' }
  /** `current` does not open the account's wrapper. */
  | { kind: 'unopened' };

/**
 * Seals the vault key of `account`, as just read, under a new password's key `next`, and
 * the key of an interrupted rotation with it.
 *
 * It must be the account's OWN key: this session holds a superseded one after a rotation
 * made elsewhere, and sealed as the newest generation that would be trusted from then on.
 * So the held key is used only while the account is on it, and otherwise the account's is
 * opened, with the key `current` of the password just typed: a password changed elsewhere
 * leaves the session's own behind. For the same reason nothing is sealed when `current`
 * opens nothing.
 *
 * THROWS a {@link VaultKeyRollbackError} when the account shows an older key, and what the
 * interrupted rotation's wrapper throws when it does not open: carrying nothing would
 * lose the entries already sealed under it.
 */
export async function sealForNewPassword(
  account: IUserProfile,
  held: { vaultKey: CryptoKey; vaultKeyVersion: number },
  { current, next }: { current: CryptoKey; next: CryptoKey },
  email: string,
): Promise<NewPasswordWrappers> {
  const live = liveWrapperOf(account);
  // An account with no stored version has never rotated, so `0`.
  const vaultKeyVersion = account.vaultKeyVersion ?? 0;
  const pending = account.interruptedRotation === true ? pendingWrapperOf(account) : null;
  const opened: CryptoKey[] = [];
  try {
    let vaultKey = held.vaultKey;
    try {
      if (!(await holdsCurrentVaultKey(vaultKey, live, current, email))) {
        if (vaultKeyVersion === held.vaultKeyVersion) return { kind: 'replaced' };
        vaultKey = await openCurrentVaultKey(live, current, email);
        opened.push(vaultKey);
      }
    } catch (error) {
      if (error instanceof VaultKeyRollbackError) throw error;
      return { kind: 'unopened' };
    }
    let pendingKey: CryptoKey | null = null;
    if (pending !== null) {
      pendingKey = await openPendingVaultKey(pending, live, current, email);
      opened.push(pendingKey);
    }
    const bindings = await nextBindings(live, pending, email, pendingKey !== null);
    return {
      kind: 'sealed',
      live: await wrapVaultKey(vaultKey, next, bindings.live),
      pending: pendingKey && (await wrapVaultKey(pendingKey, next, bindings.pending)),
      vaultKeyVersion,
    };
  } finally {
    for (const key of opened) await cryptoService.clearCryptoKey(key);
  }
}
