/**
 * An account's e-mail address as the master-password key derivation salts it. ONE
 * definition: what this browser remembers about an account's vault key is filed under the
 * same form (`services/crypto/vaultKeyFloor.ts`), and two spellings that open one vault
 * must find one memory.
 */
export const saltEmail = (email: string): string => email.trim().toLowerCase();
