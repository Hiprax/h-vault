/**
 * The keys an authenticator import is holding, and their one teardown.
 *
 * Kept apart from `scanSession.ts`, which decides what goes in and builds what comes
 * out, because `authStore` ends a session through {@link endScanSession} and is part of
 * the first page load: importing it from there would put the whole `otpauth://` codec
 * in front of someone who has not signed in yet. What this can and cannot promise about
 * a key is stated in `scanSession.ts`.
 */

/** The authority on what this session is holding: key bytes by scan id. */
export const heldSecrets = new Map<string, Uint8Array>();

/** Zero every key and forget them all. Idempotent. */
export function endScanSession(): void {
  for (const bytes of heldSecrets.values()) bytes.fill(0);
  heldSecrets.clear();
}
