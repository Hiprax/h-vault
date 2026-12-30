/**
 * A vault key sealed with its epoch and generation, as a client that binds wrappers
 * seals it. Written from the specification with plain Web Crypto rather than through
 * the module under test, which only reads this form.
 */
const TAG_BYTES = 16;

export interface Binding {
  epochId: string;
  generation: number;
}

/** A random-looking epoch: 22 base64url characters. */
export const EPOCH = 'Ab-dEfGhIjKlMnOp_rStUv';
export const LIVE: Binding = { epochId: EPOCH, generation: 3 };
export const PENDING: Binding = { epochId: EPOCH, generation: 4 };

const base64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));

export async function bindKey(
  vaultKey: CryptoKey,
  mek: CryptoKey,
  binding: Binding,
): Promise<{ encrypted: string; iv: string; tag: string; binding: Binding }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = new TextEncoder().encode(
    `hvault/vault-key/v2|${binding.epochId}|${String(binding.generation)}`,
  );
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData, tagLength: TAG_BYTES * 8 },
      mek,
      await crypto.subtle.exportKey('raw', vaultKey),
    ),
  );
  return {
    encrypted: base64(sealed.slice(0, -TAG_BYTES)),
    iv: base64(iv),
    tag: base64(sealed.slice(-TAG_BYTES)),
    binding,
  };
}

/** The wrapper as an answer, a profile or a backup file names its fields. */
export const inAnAnswer = (wrapper: Awaited<ReturnType<typeof bindKey>>) => ({
  encryptedVaultKey: wrapper.encrypted,
  vaultKeyIv: wrapper.iv,
  vaultKeyTag: wrapper.tag,
  vaultKeyBinding: wrapper.binding,
});
