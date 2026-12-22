/**
 * `lib/sessionOwnership.ts`: the one cancellation for work that outlived its session,
 * and the rule that it never reads as an ended session.
 */
import { describe, it, expect } from 'vitest';
import {
  SessionOwnershipError,
  isSessionOwnershipError,
  type SessionOwnershipKind,
} from '../src/lib/sessionOwnership';
import { isSessionGone } from '../src/services/auth/sessionFailure';

const KINDS: SessionOwnershipKind[] = ['stale', 'replaced'];

describe('isSessionOwnershipError', () => {
  it.each(KINDS)(
    'recognises a %s cancellation, which keeps its kind and stays an Error',
    (kind) => {
      const error: unknown = new SessionOwnershipError(kind);
      expect(isSessionOwnershipError(error)).toBe(true);
      expect(error).toBeInstanceOf(Error);
      expect(error).toMatchObject({
        kind,
        name: 'SessionOwnershipError',
        message: 'This work belongs to a session that is no longer active.',
      });
    },
  );

  it.each([
    ['an ordinary error', new Error('This work belongs to a session that is no longer active.')],
    ['an object that only looks like one', { name: 'SessionOwnershipError', kind: 'stale' }],
    ['a string', 'stale'],
    ['null', null],
    ['undefined', undefined],
  ])('refuses %s', (_label, value) => {
    expect(isSessionOwnershipError(value)).toBe(false);
  });
});

describe('isSessionGone', () => {
  // Every caller signs the user out on `true`, and the session on screen when one of
  // these arrives is a DIFFERENT, valid one.
  it.each(KINDS)('is false for a %s cancellation, so nobody is signed out over it', (kind) => {
    expect(isSessionGone(new SessionOwnershipError(kind))).toBe(false);
  });
});
