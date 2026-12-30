/**
 * accountVaultKey: the account's wrapped vault key, opened, compared and sealed in ONE
 * place.
 *
 * A wrapper is the vault key sealed under the master key. It may be BOUND: sealed with
 * its epoch and generation as additional data, so that a browser can tell an earlier
 * vault from the current one. A bound wrapper opens only with exactly that binding, and
 * every answer and backup file that carries it names it beside the wrapper. So no other
 * module calls `cryptoService`'s vault-key functions (`vault-key-wrapper-calls.test.ts`):
 * one that did would work on every unbound account and lose a bound one its vault.
 *
 * Every wrapper sealed here is bound. An unbound one, from an older version, still opens.
 * Registration and a password reset start an epoch of their own ({@link newEpoch}); which
 * generation a rotation or a password change takes is decided in `vaultKeyFloor.ts`.
 *
 * {@link holdsAccountVaultKey} answers whether the key a session holds is the account's
 * current one, and its callers ask for different reasons. A re-seal must prove it before
 * sealing every row under the key it holds (a re-seal under a key that is not the
 * account's would be a vault nothing can open). A session that finds rows it cannot open
 * asks it to tell a superseded key, because the account rotated from another session,
 * from a row that is genuinely damaged (`stores/heldVaultKey.ts`). A backup asks it of
 * the wrapper inside the file, before signing one no restore could open
 * (`services/backup/backupFileKeys.ts`).
 */
import {
  vaultKeyBindingSchema,
  type StoredVaultKeyBinding,
  type VaultKeyBinding,
} from '@hvault/shared';
import { cryptoService } from './cryptoService';

/** An epoch's random bytes: 22 characters of unpadded base64url. */
const EPOCH_BYTES = 16;

/** The account's stored wrapper: the vault key sealed under the master key. */
export interface WrappedVaultKey {
  readonly encrypted: string;
  readonly iv: string;
  readonly tag: string;
  /**
   * What it was sealed with; `undefined` for an unbound one. Required, so the compiler
   * finds every place that builds a wrapper and would forget it.
   */
  readonly binding: VaultKeyBinding | undefined;
}

/** The live wrapper of a sign-in or unlock answer, a profile or a backup file. */
export const liveWrapperOf = (source: {
  encryptedVaultKey: string;
  vaultKeyIv: string;
  vaultKeyTag: string;
  vaultKeyBinding?: VaultKeyBinding | undefined;
}): WrappedVaultKey => ({
  encrypted: source.encryptedVaultKey,
  iv: source.vaultKeyIv,
  tag: source.vaultKeyTag,
  binding: source.vaultKeyBinding,
});

/** The wrapper an interrupted rotation left on the account, or `null` when none is there. */
export function pendingWrapperOf(profile: {
  pendingEncryptedVaultKey?: string | undefined;
  pendingVaultKeyIv?: string | undefined;
  pendingVaultKeyTag?: string | undefined;
  pendingVaultKeyBinding?: VaultKeyBinding | undefined;
}): WrappedVaultKey | null {
  const {
    pendingEncryptedVaultKey: encrypted,
    pendingVaultKeyIv: iv,
    pendingVaultKeyTag: tag,
    pendingVaultKeyBinding: binding,
  } = profile;
  if (encrypted === undefined || iv === undefined || tag === undefined) return null;
  return { encrypted, iv, tag, binding };
}

/** The start of an epoch: a registration, or a password reset, which replaces the key. */
export function newEpoch(): VaultKeyBinding {
  const random = crypto.getRandomValues(new Uint8Array(EPOCH_BYTES));
  const epochId = btoa(String.fromCharCode(...random))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '');
  return { epochId, generation: 0 };
}

/**
 * The bytes a wrapper is sealed with, and has to be opened with again, for `binding`:
 * one definition for both. THROWS on a malformed one, so that none is ever sealed under
 * a binding no reader would accept, nor read as "unbound".
 */
function bindingBytes(binding: VaultKeyBinding): BufferSource {
  const parsed = vaultKeyBindingSchema.safeParse(binding);
  if (!parsed.success) {
    throw new Error('Failed to decrypt vault key. The vault key data is corrupted.');
  }
  const { epochId, generation } = parsed.data;
  return new TextEncoder().encode(`hvault/vault-key/v2|${epochId}|${String(generation)}`);
}

/**
 * The raw vault key inside `wrapper`, for the caller to clear; {@link openVaultKey} hands
 * out a key instead. THROWS when it does not open under `mek`.
 *
 * The binding is parsed HERE, because it can come from a file or a stored copy: a
 * malformed one opens nothing, and is never read as "unbound".
 */
export async function openRawVaultKey(
  { encrypted, iv, tag, binding }: WrappedVaultKey,
  mek: CryptoKey,
): Promise<ArrayBuffer> {
  if (binding === undefined) return cryptoService.decryptVaultKey(encrypted, iv, tag, mek);
  return cryptoService.decryptVaultKey(encrypted, iv, tag, mek, bindingBytes(binding));
}

/** The vault key inside `wrapper`. Its raw bytes are cleared on every path. */
export async function openVaultKey(wrapper: WrappedVaultKey, mek: CryptoKey): Promise<CryptoKey> {
  const raw = await openRawVaultKey(wrapper, mek);
  try {
    return await cryptoService.importVaultKey(raw);
  } finally {
    cryptoService.clearKey(raw);
  }
}

/** Seals `vaultKey` under `mek`, bound to `binding`. */
export async function wrapVaultKey(
  vaultKey: CryptoKey,
  mek: CryptoKey,
  binding: VaultKeyBinding,
): Promise<WrappedVaultKey> {
  const sealed = await cryptoService.encryptVaultKey(vaultKey, mek, bindingBytes(binding));
  const { encrypted, iv, tag } = sealed;
  return { encrypted, iv, tag, binding };
}

/** A fresh vault key, and its wrapper under `mek`, bound to `binding`. */
export async function mintVaultKey(
  mek: CryptoKey,
  binding: VaultKeyBinding,
): Promise<{ vaultKey: CryptoKey; wrapper: WrappedVaultKey }> {
  const minted = await cryptoService.rotateVaultKey(mek, bindingBytes(binding));
  const { newVaultKey, encrypted, iv, tag } = minted;
  return { vaultKey: newVaultKey, wrapper: { encrypted, iv, tag, binding } };
}

/** Whether two wrappers are the same one: every byte, and what it is bound to. */
export const isSameWrapper = (a: WrappedVaultKey, b: WrappedVaultKey): boolean =>
  a.encrypted === b.encrypted &&
  a.iv === b.iv &&
  a.tag === b.tag &&
  a.binding?.epochId === b.binding?.epochId &&
  a.binding?.generation === b.binding?.generation;

/**
 * A bound wrapper's IV travels INSIDE its binding, and the plain IV field is left out: a
 * server that does not know the binding would drop it and store a wrapper nothing opens,
 * and without the plain IV it refuses the request instead.
 */
const sentBinding = ({ binding, iv }: WrappedVaultKey): StoredVaultKeyBinding | undefined =>
  binding && { ...binding, iv };

/** The fields of a registration that carry the new account's `wrapper`. */
export function registeredWrapperFields(wrapper: WrappedVaultKey): {
  encryptedVaultKey: string;
  vaultKeyTag: string;
  vaultKeyIv?: string;
  vaultKeyBinding?: StoredVaultKeyBinding;
} {
  const vaultKeyBinding = sentBinding(wrapper);
  return {
    encryptedVaultKey: wrapper.encrypted,
    vaultKeyTag: wrapper.tag,
    ...(vaultKeyBinding ? { vaultKeyBinding } : { vaultKeyIv: wrapper.iv }),
  };
}

/** The fields of a request that carry `wrapper` as the account's new live one. */
export function newWrapperFields(wrapper: WrappedVaultKey): {
  newEncryptedVaultKey: string;
  newVaultKeyTag: string;
  newVaultKeyIv?: string;
  newVaultKeyBinding?: StoredVaultKeyBinding;
} {
  const newVaultKeyBinding = sentBinding(wrapper);
  return {
    newEncryptedVaultKey: wrapper.encrypted,
    newVaultKeyTag: wrapper.tag,
    ...(newVaultKeyBinding ? { newVaultKeyBinding } : { newVaultKeyIv: wrapper.iv }),
  };
}

/** The fields of a password change that carry an interrupted rotation's wrapper across. */
export function newPendingWrapperFields(wrapper: WrappedVaultKey): {
  newPendingEncryptedVaultKey: string;
  newPendingVaultKeyTag: string;
  newPendingVaultKeyIv?: string;
  newPendingVaultKeyBinding?: StoredVaultKeyBinding;
} {
  const newPendingVaultKeyBinding = sentBinding(wrapper);
  return {
    newPendingEncryptedVaultKey: wrapper.encrypted,
    newPendingVaultKeyTag: wrapper.tag,
    ...(newPendingVaultKeyBinding
      ? { newPendingVaultKeyBinding }
      : { newPendingVaultKeyIv: wrapper.iv }),
  };
}

/**
 * Opens `wrapper` with `mek` and compares the key inside, in constant time, with
 * `heldKey`.
 *
 * THROWS when the wrapper will not open under `mek` rather than answering either
 * way, because the callers need different answers: the re-seal aborts, a backup is
 * refused, and the held-key check reads it as "this session's master key no longer opens the
 * account". The opened key bytes are cleared on every path.
 */
export async function holdsAccountVaultKey(
  heldKey: CryptoKey,
  wrapper: WrappedVaultKey,
  mek: CryptoKey,
): Promise<boolean> {
  const raw = await openRawVaultKey(wrapper, mek);
  try {
    return await cryptoService.vaultKeyEqualsRaw(heldKey, raw);
  } finally {
    cryptoService.clearKey(raw);
  }
}
