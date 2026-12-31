/**
 * The account's wrapped vault keys and what they are bound to: the ONE module that
 * reads, compares, answers and stores the pair.
 *
 * A wrapper is the vault key sealed under the master encryption key. A BOUND one was
 * sealed with its epoch and generation as additional data, so that a browser can tell
 * an earlier vault from the current one. It opens only with exactly that binding, so a
 * wrapper stored or handed out without its binding is a vault nobody can open.
 *
 * ## What is stored
 *
 * The three fields of the wrapper as always, and beside them the binding TOGETHER WITH
 * the IV of the wrapper it belongs to. A server older than the binding replaces the
 * wrapper and leaves the binding it does not know in place; the IV, fresh for every
 * wrapper, is what shows that the two no longer belong together. So a binding counts
 * ({@link honouredBinding}) only while its IV is the stored one, and every other
 * reading of the stored field is a mistake.
 *
 * ## On the wire
 *
 * A request carries a bound wrapper with its IV INSIDE the binding and without the plain
 * IV field (`sentVaultKeyBindingSchema`); an answer keeps the plain IV and names the
 * epoch and generation beside it, only for a bound wrapper.
 */
import { httpErrors } from '@hiprax/errors';
import { VAULT_KEY_FORMAT, type StoredVaultKeyBinding, type VaultKeyBinding } from '@hvault/shared';
import type { IUser } from '../models/User.js';

/** One wrapped vault key, whichever wire form carried it. */
export interface VaultKeyWrapper {
  readonly encrypted: string;
  readonly iv: string;
  readonly tag: string;
  /** What it is bound to, its own IV included; `undefined` for an unbound one. */
  readonly binding: StoredVaultKeyBinding | undefined;
}

/** `live` is the account's key; `pending` the one an interrupted rotation moved to. */
type WrapperSlot = 'live' | 'pending';

const STORED_FIELDS = {
  live: {
    encrypted: 'encryptedVaultKey',
    iv: 'vaultKeyIv',
    tag: 'vaultKeyTag',
    binding: 'vaultKeyBinding',
  },
  pending: {
    encrypted: 'pendingEncryptedVaultKey',
    iv: 'pendingVaultKeyIv',
    tag: 'pendingVaultKeyTag',
    binding: 'pendingVaultKeyBinding',
  },
} as const;

/** The stored fields a binding is judged on. */
export type StoredWrapperBindings = Pick<
  IUser,
  'vaultKeyIv' | 'vaultKeyBinding' | 'pendingVaultKeyIv' | 'pendingVaultKeyBinding'
>;

/** The projection {@link StoredWrapperBindings} needs. */
export const WRAPPER_BINDING_FIELDS =
  'vaultKeyIv vaultKeyBinding pendingVaultKeyIv pendingVaultKeyBinding';

/**
 * The wrapper a request carries, from either wire form, or `null` when a part is
 * missing. Everything that compares or stores a sent wrapper takes it from here.
 */
export function sentWrapper(
  encrypted: string | undefined,
  iv: string | undefined,
  tag: string | undefined,
  binding: StoredVaultKeyBinding | undefined,
): VaultKeyWrapper | null {
  const ownIv = binding?.iv ?? iv;
  if (encrypted === undefined || ownIv === undefined || tag === undefined) return null;
  return { encrypted, iv: ownIv, tag, binding };
}

/** The new live wrapper of a reset, a password change or a rotation. */
export function newLiveWrapper(body: {
  newEncryptedVaultKey: string;
  newVaultKeyIv?: string | undefined;
  newVaultKeyTag: string;
  newVaultKeyBinding?: StoredVaultKeyBinding | undefined;
}): VaultKeyWrapper {
  const wrapper = sentWrapper(
    body.newEncryptedVaultKey,
    body.newVaultKeyIv,
    body.newVaultKeyTag,
    body.newVaultKeyBinding,
  );
  // The schemas refuse it first. Stored without its IV, it would be the account's only
  // copy of its key, and unopenable.
  if (wrapper === null) throw httpErrors.badRequest('A wrapped vault key must carry its IV');
  return wrapper;
}

/** The binding of the wrapper stored in `slot`, or `undefined` when it is unbound. */
export function honouredBinding(
  stored: StoredWrapperBindings,
  slot: WrapperSlot,
): VaultKeyBinding | undefined {
  const names = STORED_FIELDS[slot];
  const binding = stored[names.binding];
  const iv = stored[names.iv];
  if (!binding || iv === undefined || binding.iv !== iv) return undefined;
  return { epochId: binding.epochId, generation: binding.generation };
}

/**
 * Whether `sent` is exactly the wrapper stored as pending, its IV, tag and binding
 * included. What finishes an interrupted rotation has to be: the ciphertext alone would
 * also let through a wrapper that opens under no key, and storing it drops the pending
 * one, the only copy of the key that rotation's entries are sealed under.
 */
export function isPendingWrapper(
  stored: StoredWrapperBindings & Pick<IUser, 'pendingEncryptedVaultKey' | 'pendingVaultKeyTag'>,
  sent: VaultKeyWrapper,
): boolean {
  const binding = honouredBinding(stored, 'pending');
  return (
    stored.pendingEncryptedVaultKey === sent.encrypted &&
    stored.pendingVaultKeyIv === sent.iv &&
    stored.pendingVaultKeyTag === sent.tag &&
    binding?.epochId === sent.binding?.epochId &&
    binding?.generation === sent.binding?.generation
  );
}

/** Whether either stored wrapper is bound. */
export const holdsBoundWrapper = (stored: StoredWrapperBindings): boolean =>
  honouredBinding(stored, 'live') !== undefined || honouredBinding(stored, 'pending') !== undefined;

/** The live wrapper as every answer and every backup file names it, its binding included. */
export function liveWrapperAnswer(
  stored: StoredWrapperBindings & Pick<IUser, 'encryptedVaultKey' | 'vaultKeyTag'>,
): {
  encryptedVaultKey: string;
  vaultKeyIv: string;
  vaultKeyTag: string;
  vaultKeyBinding?: VaultKeyBinding;
} {
  const vaultKeyBinding = honouredBinding(stored, 'live');
  return {
    encryptedVaultKey: stored.encryptedVaultKey,
    vaultKeyIv: stored.vaultKeyIv,
    vaultKeyTag: stored.vaultKeyTag,
    ...(vaultKeyBinding ? { vaultKeyBinding } : {}),
  };
}

/**
 * The update that puts `wrapper` in `slot`. Its binding is stored or cleared in the SAME
 * update, so no reader ever finds a wrapper beside the binding of another.
 */
export function wrapperWrite(
  slot: WrapperSlot,
  wrapper: VaultKeyWrapper,
): { $set: Record<string, unknown>; $unset: Record<string, ''> } {
  const names = STORED_FIELDS[slot];
  const fields = {
    [names.encrypted]: wrapper.encrypted,
    [names.iv]: wrapper.iv,
    [names.tag]: wrapper.tag,
  };
  return wrapper.binding
    ? { $set: { ...fields, [names.binding]: wrapper.binding }, $unset: {} }
    : { $set: fields, $unset: { [names.binding]: '' } };
}

/** The `$unset` that drops an interrupted rotation's wrapper, its binding included. */
export const PENDING_WRAPPER_DROPPED = {
  pendingEncryptedVaultKey: '',
  pendingVaultKeyIv: '',
  pendingVaultKeyTag: '',
  pendingVaultKeyBinding: '',
} as const;

/**
 * What a client that cannot open a bound wrapper is told: the remedy first, and under 200
 * characters, because the client cuts a refusal there. It goes out with no `data`: a
 * rotating client reads `data.vaultKeyVersion` as "wrap again and resend", which would
 * send the same unbound form once more.
 */
export const OUTDATED_CLIENT_MESSAGE =
  'Reload and accept the update, or close every H-Vault tab. This page is older than the vault ' +
  'key this account uses.';

/** The reset's own: its page has already taken the link's token out of the address. */
export const OUTDATED_RESET_CLIENT_MESSAGE =
  'Reload, accept the update, then open the link in your e-mail again. This page is older than ' +
  'the vault key this account uses.';

/**
 * Whether the client that signs in or unlocks cannot open this account's vault key: a
 * wrapper is bound and the client did not say that it understands one. The PENDING one
 * counts as well: such a client could not finish the interrupted rotation, and abandoning
 * it would drop the only key of the entries already re-encrypted.
 *
 * Act on it only once the password is proven: it is a fact about the account.
 */
export function isOutdatedClient(
  stored: StoredWrapperBindings,
  vaultKeyFormat: number | undefined,
): boolean {
  return vaultKeyFormat !== VAULT_KEY_FORMAT && holdsBoundWrapper(stored);
}

/** Answers {@link isOutdatedClient}'s client with the 409 that says what to do. */
export function refuseOutdatedClient(
  stored: StoredWrapperBindings,
  vaultKeyFormat: number | undefined,
): void {
  if (isOutdatedClient(stored, vaultKeyFormat)) throw httpErrors.conflict(OUTDATED_CLIENT_MESSAGE);
}

/**
 * Refuses a request that would store an unbound wrapper on an account that holds a bound
 * one, live or pending; `written` is every wrapper it would store. That would take away
 * what lets a browser notice an older vault, and only an outdated page asks for it.
 */
export function assertBindingKept(
  stored: StoredWrapperBindings,
  written: readonly VaultKeyWrapper[],
  message = OUTDATED_CLIENT_MESSAGE,
): void {
  if (written.some((wrapper) => wrapper.binding === undefined) && holdsBoundWrapper(stored)) {
    throw httpErrors.conflict(message);
  }
}

/** Why a password change was refused for its two wrappers; under 200 characters. */
const PENDING_NOT_AFTER_LIVE_MESSAGE =
  'Reload the page and try again. The interrupted key rotation sent with this change does not ' +
  'follow the new vault key, so nothing was changed.';

/**
 * Refuses a password change whose interrupted rotation nobody could finish afterwards. A
 * browser finishes one only when its key follows the live one: both unbound, or in one
 * epoch with the higher generation. Stored any other way it would be refused for ever, and
 * abandoning it loses the entries already sealed under it.
 *
 * For a password change only, which seals both wrappers anew. A rotation that starts from
 * an unbound key leaves a bound pending wrapper beside it, and that one can be finished.
 */
export function assertPendingFollowsLive(live: VaultKeyWrapper, pending: VaultKeyWrapper): void {
  const from = live.binding;
  const to = pending.binding;
  const follows =
    from && to
      ? to.epochId === from.epochId && to.generation > from.generation
      : from === undefined && to === undefined;
  if (!follows) throw httpErrors.conflict(PENDING_NOT_AFTER_LIVE_MESSAGE);
}

/**
 * {@link honouredBinding} as an aggregation expression. Two MISSING fields are equal to
 * `$eq`, so the IV has to be there as well: an account with no pending wrapper would
 * otherwise count as bound for ever.
 */
const isBoundExpr = (slot: WrapperSlot): Record<string, unknown> => {
  const iv = `$${STORED_FIELDS[slot].iv}`;
  return { $and: [{ $gt: [iv, null] }, { $eq: [`$${STORED_FIELDS[slot].binding}.iv`, iv] }] };
};

/**
 * {@link assertBindingKept} as a filter, for a write that no lock protects (the reset's):
 * an unbound `wrapper` matches the account only while neither stored one is bound. A bound
 * one adds no condition.
 */
export function bindingKeptFilter(wrapper: VaultKeyWrapper): Record<string, unknown> {
  return wrapper.binding
    ? {}
    : { $expr: { $not: [{ $or: [isBoundExpr('live'), isBoundExpr('pending')] }] } };
}
