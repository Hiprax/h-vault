/**
 * Bound vault-key wrappers for tests: written straight into the database, because
 * no client creates one yet, and sealed and opened here from the specification
 * rather than through application code.
 *
 * A bound wrapper is AES-256-GCM of the vault key under the master encryption key
 * with the additional data `hvault/vault-key/v2|<epochId>|<generation>`. The account
 * stores that binding beside the wrapper TOGETHER with the IV it was sealed with, and
 * a request carries the IV only inside the binding.
 */
import type { webcrypto } from 'node:crypto';
import mongoose from 'mongoose';
import { User } from '../../src/models/User.js';
import { randomBytes, type Bytes, type Sealed } from '../recovery/vaultFormat.js';

const { subtle } = globalThis.crypto;
const TAG_BYTES = 16;
const toBase64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');

export interface Binding {
  epochId: string;
  generation: number;
}

/** A random-looking epoch: 22 base64url characters. */
export const EPOCH = 'Ab-dEfGhIjKlMnOp_rStUv';
export const LIVE: Binding = { epochId: EPOCH, generation: 3 };
export const PENDING: Binding = { epochId: EPOCH, generation: 4 };

const parameters = (iv: Bytes, binding: Binding) => ({
  name: 'AES-GCM',
  iv,
  additionalData: new TextEncoder().encode(
    `hvault/vault-key/v2|${binding.epochId}|${String(binding.generation)}`,
  ),
  tagLength: TAG_BYTES * 8,
});

export async function sealBoundKey(
  raw: Bytes,
  mek: webcrypto.CryptoKey,
  binding: Binding,
): Promise<Sealed> {
  const iv = randomBytes(12);
  const combined = new Uint8Array(await subtle.encrypt(parameters(iv, binding), mek, raw));
  return {
    encrypted: toBase64(combined.slice(0, -TAG_BYTES)),
    iv: toBase64(iv),
    tag: toBase64(combined.slice(-TAG_BYTES)),
  };
}

export async function openBoundKey(
  sealed: Sealed,
  mek: webcrypto.CryptoKey,
  binding: Binding,
): Promise<Bytes> {
  const iv = new Uint8Array(Buffer.from(sealed.iv, 'base64'));
  const combined = new Uint8Array(
    Buffer.concat([Buffer.from(sealed.encrypted, 'base64'), Buffer.from(sealed.tag, 'base64')]),
  );
  return new Uint8Array(await subtle.decrypt(parameters(iv, binding), mek, combined));
}

/** A wrapper whose content the server never looks at, distinct by `name`. */
export const opaque = (name: string): Sealed => ({
  encrypted: `${name}-wrapper`,
  iv: `${name}-iv`,
  tag: `${name}-tag`,
});

type Slot = 'live' | 'pending';

const STORED = {
  live: ['encryptedVaultKey', 'vaultKeyIv', 'vaultKeyTag', 'vaultKeyBinding'],
  pending: [
    'pendingEncryptedVaultKey',
    'pendingVaultKeyIv',
    'pendingVaultKeyTag',
    'pendingVaultKeyBinding',
  ],
} as const;

const REQUESTED = {
  live: ['newEncryptedVaultKey', 'newVaultKeyIv', 'newVaultKeyTag', 'newVaultKeyBinding'],
  pending: [
    'newPendingEncryptedVaultKey',
    'newPendingVaultKeyIv',
    'newPendingVaultKeyTag',
    'newPendingVaultKeyBinding',
  ],
} as const;

/** The fields of a REQUEST that carry `sealed`: bound (the IV inside) or plain. */
export function onTheWire(slot: Slot, sealed: Sealed, binding?: Binding): Record<string, unknown> {
  const [wrapper, iv, tag, bound] = REQUESTED[slot];
  return {
    [wrapper]: sealed.encrypted,
    [tag]: sealed.tag,
    ...(binding ? { [bound]: { ...binding, iv: sealed.iv } } : { [iv]: sealed.iv }),
  };
}

const accounts = () => User.collection;
const idOf = (userId: string) => ({ _id: new mongoose.Types.ObjectId(userId) });

/**
 * Stores `sealed` as the account's live or pending wrapper, past the model: with its
 * binding, without one, or (`boundIv`) beside a binding an older server left behind,
 * which names another wrapper's IV.
 */
export async function plant(
  userId: string,
  slot: Slot,
  sealed: Sealed,
  binding?: Binding,
  boundIv: string = sealed.iv,
): Promise<void> {
  const [wrapper, iv, tag, bound] = STORED[slot];
  const set = { [wrapper]: sealed.encrypted, [iv]: sealed.iv, [tag]: sealed.tag };
  await accounts().updateOne(
    idOf(userId),
    binding
      ? { $set: { ...set, [bound]: { ...binding, iv: boundIv } } }
      : { $set: set, $unset: { [bound]: 1 } },
  );
}

/** Both wrappers as the database holds them; an absent field is absent here too. */
export async function storedKeys(userId: string): Promise<Record<string, unknown>> {
  const row = (await accounts().findOne(idOf(userId))) as unknown as Record<string, unknown>;
  return Object.fromEntries(
    [...STORED.live, ...STORED.pending]
      .filter((field) => field in row)
      .map((field) => [field, row[field]]),
  );
}

/** What {@link storedKeys} holds after `sealed` was stored in `slot`. */
export function asStored(slot: Slot, sealed: Sealed, binding?: Binding): Record<string, unknown> {
  const [wrapper, iv, tag, bound] = STORED[slot];
  return {
    [wrapper]: sealed.encrypted,
    [iv]: sealed.iv,
    [tag]: sealed.tag,
    ...(binding ? { [bound]: { ...binding, iv: sealed.iv } } : {}),
  };
}
