import express from 'express';
import type { IncomingMessage } from 'node:http';
import type { RequestHandler } from 'express';
import { httpErrors } from '@hiprax/errors';
import { findJsonStructureProblem } from '../utils/jsonStructure.js';
import type { JsonStructureLimits, JsonStructureProblem } from '../utils/jsonStructure.js';
import { TOO_DEEP_MESSAGE } from './sanitizeBody.js';

/**
 * The ONE way this server builds a JSON body parser. All three go through it: the
 * default parser (`app.ts`), the 2 MB one (`accountBodyAdmission.ts`) and the 30 MB
 * one (`largeBodyAdmission.ts`). A parser built with a bare `express.json()` would
 * have none of what follows.
 *
 *   1. NOTHING IS DECOMPRESSED (`inflate: false`, 415). A size limit counts the bytes
 *      that come OUT of the decompressor, so 24 bytes of brotli were a legal way to
 *      hand the parser 2 MB of brackets. The app never compresses a request.
 *   2. THE STRUCTURE IS JUDGED BEFORE `JSON.parse` runs (`utils/jsonStructure.ts`),
 *      in body-parser's `verify` hook, which is handed the raw bytes once they are
 *      all here and before anything decodes them.
 *   3. ONLY UTF-8 (415). body-parser accepts every `utf-*` charset and decodes AFTER
 *      the hook, so a byte scan alone is walked round: `[[[1]]]` in UTF-7 holds no
 *      bracket byte at all.
 *
 * A refusal thrown from the hook must carry its own `status`, which `httpErrors`
 * sets: body-parser answers 403 to one that has none.
 */
export const TOO_DENSE_MESSAGE = 'Request body holds too many values';
export const NUMBERED_FIELD_MESSAGE = 'Request body uses a number as a field name';

const REFUSALS: Readonly<Record<JsonStructureProblem, string>> = {
  'too-deep': TOO_DEEP_MESSAGE,
  'too-dense': TOO_DENSE_MESSAGE,
  'numbered-field': NUMBERED_FIELD_MESSAGE,
};

function refuseUnsafeJson(limits: JsonStructureLimits) {
  return (_req: IncomingMessage, _res: unknown, body: Buffer, charset: string): void => {
    if (charset !== 'utf-8') {
      throw httpErrors.unsupportedMediaType('Request body must be UTF-8');
    }
    const problem = findJsonStructureProblem(body, limits);
    if (problem !== null) throw httpErrors.badRequest(REFUSALS[problem]);
  };
}

export function createJsonBodyParser(options: {
  readonly limitBytes: number;
  readonly structure: JsonStructureLimits;
}): RequestHandler {
  return express.json({
    limit: options.limitBytes,
    inflate: false,
    verify: refuseUnsafeJson(options.structure),
  });
}
