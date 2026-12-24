/**
 * WHICH session this tab is in, as a number that moves whenever that changes.
 *
 * A request, a refresh or an unlock started under one session can finish under the
 * next: the same tab signs out and in again while it waits. The account id cannot tell
 * the two apart when it is the same account, and the state in the store is already the
 * new session's. So work captures this number when it starts and does nothing if it has
 * moved by the time it finishes.
 *
 * It moves when a session ends or begins (`stores/authStore.ts`, and
 * `services/auth/sessionResume.ts` for a remembered one), and never on a lock, an
 * unlock, a refresh or a failed sign-in, which all leave the session what it was. It is
 * this tab's alone and is never stored: another tab taking over the shared sign-in is
 * caught by the owner of the token (`performTokenRefresh`), which this cannot see.
 */
let epoch = 0;

export function sessionEpoch(): number {
  return epoch;
}

/** The session ended, or another begins. Returns the new number. */
export function advanceSessionEpoch(): number {
  epoch += 1;
  return epoch;
}
