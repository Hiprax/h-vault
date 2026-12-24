/**
 * The ONE cancellation for work that outlived the session it belongs to.
 *
 * Encrypting a backup, sealing a document or preparing an import takes seconds, and
 * the vault can lock, or the account can change, in the middle of it. Work prepared
 * under one session must never be sent by the next: a row sealed for one account and
 * stored under another opens for nobody. So a long operation checks who it belongs to
 * immediately before it sends, and throws this when the answer moved.
 *
 * It says nothing about the CURRENT session, which is why
 * `services/auth/sessionFailure.ts` `isSessionGone` must answer `false` for it:
 * reading it as an ended session would sign the new one out.
 */

/**
 * - `'stale'`: the session, or the vault key, this work was prepared under is no longer
 *   the one held. A caller that recognises it shows no error: there is nobody to tell,
 *   or nothing went wrong. One that reports every failure says
 *   {@link SESSION_ENDED_MESSAGE}.
 * - `'replaced'`: the browser's shared sign-in now belongs to another account.
 */
export type SessionOwnershipKind = 'stale' | 'replaced';

/**
 * What a caller that shows every failure says for this one. It names no cause, because
 * the caller's own fallback would: "check your password" is false here.
 */
export const SESSION_ENDED_MESSAGE = 'Your session ended before this finished.';

export class SessionOwnershipError extends Error {
  constructor(readonly kind: SessionOwnershipKind) {
    super('This work belongs to a session that is no longer active.');
    this.name = 'SessionOwnershipError';
  }
}

export function isSessionOwnershipError(value: unknown): value is SessionOwnershipError {
  return value instanceof SessionOwnershipError;
}
