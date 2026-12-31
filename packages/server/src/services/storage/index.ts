import { ErrorHandler, httpErrors } from '@hiprax/errors';
import { config } from '../../config/index.js';
import { createS3Provider, describeError, type S3StorageOptions } from './s3Provider.js';
import type { StorageProvider } from './types.js';

/**
 * The document store's one entry point into object storage.
 *
 * Everything that needs storage calls `getStorage()`; nothing constructs a
 * provider itself. That gives three properties worth having:
 *
 *   * ONE client per process, so a thirteen-part upload reuses one keep-alive
 *     connection pool instead of building thirteen;
 *   * ONE place the configuration is read, so an operator's settings cannot be
 *     interpreted two ways;
 *   * ONE module the unit tier mocks. `services/storage/index.js` is the seam the
 *     server suite replaces with an in-memory double, which is why the provider
 *     construction lives behind a function rather than at module scope: a client
 *     built on import would be built even in the suites that never touch storage.
 */

/**
 * Memoised provider. `undefined` until the first call, and never reset: the
 * configuration it is built from is read once at boot and cannot change while the
 * process runs.
 */
let provider: StorageProvider | undefined;

/**
 * Reads the four connection variables and narrows them, or reports that storage is
 * not configured.
 *
 * This is the NARROWING counterpart of `storageConfigured` in `config/index.ts`,
 * not a second decision: both are the conjunction of exactly these four variables
 * being set, and `loadConfig` has already normalised a partial set to none (and
 * refused to boot on one in production). It is written as a resolver rather than as
 * a `storageConfigured` check followed by four non-null assertions because the
 * assertions would be unchecked claims, while this returns a value whose type
 * proves the claim.
 *
 * Exported for its own unit test, which is not a testability fig leaf: a PARTIAL
 * set is unreachable through configuration, because `loadConfig` refuses one in
 * production and normalises it to none everywhere else, so calling this directly is
 * the only way to prove it refuses each missing value on its own. `getStorage` is
 * the only production caller.
 */
export function resolveStorageOptions(): S3StorageOptions | undefined {
  const {
    S3_ENDPOINT: endpoint,
    S3_BUCKET: bucket,
    S3_ACCESS_KEY_ID: accessKeyId,
    S3_SECRET_ACCESS_KEY: secretAccessKey,
  } = config;

  if (
    endpoint === undefined ||
    bucket === undefined ||
    accessKeyId === undefined ||
    secretAccessKey === undefined
  ) {
    return undefined;
  }

  return {
    endpoint,
    bucket,
    accessKeyId,
    secretAccessKey,
    region: config.S3_REGION,
    forcePathStyle: config.S3_FORCE_PATH_STYLE,
  };
}

/**
 * The configured storage provider, built on first use.
 *
 * Throws 503 when storage is not configured. Every document route sits behind a
 * `requireStorage` guard that answers 503 before a controller runs, and the
 * garbage-collection job checks the same flag before it starts, so reaching this
 * throw means one of those guards is missing: the status is the honest answer
 * either way, and it keeps a misconfigured deployment from reporting a 500 that
 * looks like a defect in the storage engine.
 */
export function getStorage(): StorageProvider {
  if (provider !== undefined) return provider;

  const options = resolveStorageOptions();
  if (options === undefined) {
    throw httpErrors.serviceUnavailable('Object storage is not configured');
  }

  provider = createS3Provider(options);
  return provider;
}

/**
 * Whether a storage failure is the engine saying "the thing you named is not
 * there", as opposed to saying nothing at all.
 *
 * THE one definition, because three callers need the identical answer and they sit
 * far apart: the documents controller (which treats a missing object as a plain
 * 404 for the browser, and a missing multipart handle as a cancellation that has
 * already happened), and the garbage collector (which treats a missing handle as an
 * abort it no longer has to perform). A second copy of this rule is not a style
 * problem — it decides whether a failure is counted as success.
 *
 * `s3Provider.mapStorageError` is the single place the classification is MADE — it
 * maps `NoSuchKey`, `NotFound` and `NoSuchUpload` to a 404 and an unreachable
 * engine to a 503 — so this reads the status that produced rather than
 * re-classifying an SDK error shape a second time.
 *
 * `ErrorHandler` is checked BEFORE the status, and that order is the whole point:
 * a bare object carrying a `statusCode` is not an error this codebase threw, and
 * duck-typing on the number alone would let a foreign value be read as "already
 * gone" — which on the collector's path means counting an abort that never
 * happened and resetting its circuit breaker while the upload survives.
 */
export function isStorageNotFound(error: unknown): boolean {
  return error instanceof ErrorHandler && error.statusCode === 404;
}

/** System error codes that mean the request never reached an engine at all. */
const NEVER_SENT_CODES = ['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN'] as const;

/**
 * Whether a failed write certainly left nothing in the engine, so the bytes charged
 * for it may be given back.
 *
 * Yes when the engine ANSWERED with a status that is not a success, or when no
 * connection was ever made. No for everything else, a `TimeoutError` first of all:
 * the SDK gives that one name to a connection reset, a broken pipe and an idle or
 * connect timeout, and after any of them the engine may hold every byte. "No" is the
 * safe answer, because what stays charged only brings the end of the upload's
 * allowance nearer, while a wrong refund is storage nobody is counted for.
 *
 * It reads the `cause` that `mapStorageError` keeps. An `ErrorHandler` WITHOUT one is
 * the provider reporting an incomplete success (a stored part whose receipt was
 * missing), which is not a failure to store.
 *
 * One limit: the SDK makes up to three attempts and reports only the last, so a reset
 * followed by a refused connection, or by an error status, reads as definite.
 */
export function isDefiniteStorageFailure(error: unknown): boolean {
  if (!(error instanceof ErrorHandler)) return false;
  const { tokens, status } = describeError(error.cause);
  if (tokens.has('TimeoutError')) return false;
  if (status !== undefined) return status >= 300;
  return NEVER_SENT_CODES.some((code) => tokens.has(code));
}
