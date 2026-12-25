/**
 * The smoke gate's probes (`scripts/ci/lib/hostile-bodies.mjs`) send bodies exactly at
 * and just past the server's limits and expect its exact sentences. The gate runs
 * against the built artifact and cannot import the server's source, so it states both
 * again. This is what keeps the two copies one: a limit moved here and not there would
 * leave the gate probing a boundary that is no longer the boundary.
 */
import { describe, it, expect } from 'vitest';
import { MAX_RESTORE_DATA_LENGTH } from '@hvault/shared';
import {
  BODY_LIMITS,
  REFUSALS,
  distinctObjects,
  nested,
  sizedObject,
} from '../../../scripts/ci/lib/hostile-bodies.mjs';
import { DEFAULT_BODY_LIMIT_BYTES } from '../src/constants/index.js';
import {
  ACCOUNT_BODY_BUSY_MESSAGE,
  ACCOUNT_JSON_BODY_LIMIT_BYTES,
} from '../src/middleware/accountBodyAdmission.js';
import { NUMBERED_FIELD_MESSAGE, TOO_DENSE_MESSAGE } from '../src/middleware/jsonStructureGuard.js';
import { LARGE_JSON_BODY_LIMIT_BYTES } from '../src/middleware/largeBodyAdmission.js';
import { NUMBERED_PARAMETER_MESSAGE } from '../src/middleware/parameterLimits.js';
import { TOO_DEEP_MESSAGE } from '../src/middleware/sanitizeBody.js';
import {
  ACCOUNT_JSON_LIMITS,
  DEFAULT_JSON_LIMITS,
  LARGE_JSON_LIMITS,
  findJsonStructureProblem,
} from '../src/utils/jsonStructure.js';

describe('the smoke probes and the server state the same thing', () => {
  it.each([
    ['default', DEFAULT_BODY_LIMIT_BYTES, DEFAULT_JSON_LIMITS],
    ['account', ACCOUNT_JSON_BODY_LIMIT_BYTES, ACCOUNT_JSON_LIMITS],
    ['large', LARGE_JSON_BODY_LIMIT_BYTES, LARGE_JSON_LIMITS],
  ] as const)('on the %s limits', (tier, bytes, structure) => {
    expect(BODY_LIMITS[tier]).toEqual({ bytes, ...structure });
  });

  it('on the size of the file inside a restore', () => {
    expect(BODY_LIMITS.restoreDataBytes).toBe(MAX_RESTORE_DATA_LENGTH);
  });

  it('on the sentences', () => {
    expect(REFUSALS.tooDeep).toBe(TOO_DEEP_MESSAGE);
    expect(REFUSALS.tooDense).toBe(TOO_DENSE_MESSAGE);
    expect(REFUSALS.numberedField).toBe(NUMBERED_FIELD_MESSAGE);
    expect(REFUSALS.numberedParameter).toBe(NUMBERED_PARAMETER_MESSAGE);
    expect(REFUSALS.accountBusy).toBe(ACCOUNT_BODY_BUSY_MESSAGE);
    // The client cuts a 4xx message at 200 characters.
    expect(ACCOUNT_BODY_BUSY_MESSAGE.length).toBeLessThan(200);
  });
});

describe('the probes build the bodies they say they do', () => {
  it.each(['default', 'account', 'large'] as const)(
    'one at the %s limits is admitted, and one more of either is not',
    (tier) => {
      const { bytes, containers, commas } = BODY_LIMITS[tier];
      const judged = (counts: { containers: number; commas: number }): string | null => {
        const body = sizedObject({ bytes, ...counts });
        expect(Buffer.byteLength(body)).toBe(bytes);
        expect(() => JSON.parse(body) as unknown).not.toThrow();
        return findJsonStructureProblem(body, { containers, commas });
      };
      expect(judged({ containers, commas })).toBeNull();
      expect(judged({ containers: containers + 1, commas })).toBe('too-dense');
      expect(judged({ containers, commas: commas + 1 })).toBe('too-dense');
    },
  );

  it('sends different keys in bodies that travel together', () => {
    // Shared keys are stored once by the engine, which hides most of the cost.
    const bodies = distinctObjects(3, { containers: 5, commas: 20, bytes: 1_000 }).map(
      (body: Buffer) =>
        Object.keys(JSON.parse(body.toString()) as object).filter((key) => key !== 'pad'),
    );
    expect(bodies.map((keys) => keys.length)).toEqual([20, 20, 20]);
    expect(new Set(bodies.flat()).size).toBe(bodies.flat().length);
  });

  it('nests as deep as asked', () => {
    const roomy = { containers: 100, commas: 0 };
    expect(findJsonStructureProblem(nested(32), roomy)).toBeNull();
    expect(findJsonStructureProblem(nested(33), roomy)).toBe('too-deep');
  });
});
