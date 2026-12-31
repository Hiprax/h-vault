import type { JsonObject } from 'swagger-ui-express';
import {
  APP_VERSION,
  DOCUMENT_CIPHERTEXT_CHUNK_BYTES,
  DOCUMENT_PLAINTEXT_CHUNK_BYTES,
  HIBP_BATCH_MAX_PREFIXES,
  HIBP_MAX_MISSES_PER_USER_PER_DAY,
  HIBP_MAX_MISSES_PER_USER_PER_WINDOW,
  HIBP_MISS_BUDGET_WINDOW_MINUTES,
  MAX_DOCUMENTS_PER_ROTATION,
  MAX_ENCRYPTED_DOCUMENT_META_LENGTH,
  MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH,
  MAX_PASSWORD_CLASS_MINIMUM,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  PASSWORD_VERIFY_RATE_LIMIT_MAX,
  MAX_RELEASE_CHANGES,
  MAX_RELEASE_HIGHLIGHTS,
  MAX_RELEASE_HIGHLIGHT_TITLE_LENGTH,
  MIN_RELEASE_CHANGES,
  MIN_RELEASE_HIGHLIGHTS,
  MIN_RELEASE_HIGHLIGHT_TITLE_LENGTH,
  MIN_RELEASE_SUMMARY_LENGTH,
  MIN_RELEASE_TEXT_LENGTH,
  MIN_RELEASE_TITLE_LENGTH,
  MAX_RELEASE_NOTES_LISTED,
  MAX_RELEASE_SUMMARY_LENGTH,
  MAX_RELEASE_TEXT_LENGTH,
  MAX_RELEASE_TITLE_LENGTH,
  MAX_RELEASE_URL_LENGTH,
  MAX_RELEASE_VERSION_LENGTH,
  MAX_RELEASE_WIRE_CODE_LENGTH,
  RELEASE_AUDIENCES,
  RELEASE_CHANGE_KINDS,
  RELEASE_ICONS,
  UPDATE_STATES,
  MAX_IMPORT_ITEMS,
  MAX_ITEMS_PER_USER,
  MAX_FOLDERS_PER_USER,
  MAX_FIELD_IV_LENGTH,
  MAX_WRAPPED_VAULT_KEY_LENGTH,
  MAX_VAULT_KEY_IV_LENGTH,
  MAX_VAULT_KEY_TAG_LENGTH,
  VAULT_KEY_EPOCH_PATTERN,
  VAULT_KEY_FORMAT,
  SECURITY_NOTIFICATION_PREFERENCE_EVENTS,
  CRITICAL_SECURITY_NOTIFICATION_EVENTS,
} from '@hvault/shared';

// ---------------------------------------------------------------------------
// Document-route building blocks
// ---------------------------------------------------------------------------
//
// The sixteen document operations repeated four things verbatim: the id path
// parameter, the pagination query parameters, the `{ success, data }` envelope
// and the tail of `$ref`ed error responses. Naming each once and spreading it
// leaves the SERVED document byte-for-byte identical — a spread emits the same
// keys, and JavaScript enumerates integer-like keys in ascending numeric order
// however they were inserted, which is why an error tail may be spread before
// the 2xx it follows — while giving a response added to every document route one
// place to be added rather than sixteen.
//
// Plain constants rather than `components.parameters` / `components.responses`
// entries with `$ref`s: a `$ref` would change what /api/v1/docs.json serves, and
// this file's output IS the published contract. The existing
// `components.responses` entries are referenced from here for the same reason
// they always were — they were already `$ref`s in the served document.

/** The document id, as every `/documents/{id}` route declares it. */
const DOCUMENT_ID_PARAM = {
  name: 'id',
  in: 'path',
  required: true,
  description:
    'The document id. An id belonging to another account is answered with 404, exactly as one that never existed, so documents cannot be enumerated.',
  schema: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c0' },
};

/**
 * The staging-transfer id, as every `/documents/uploads/{id}` route declares it.
 *
 * Same shape as {@link DOCUMENT_ID_PARAM} and deliberately a separate constant:
 * a transfer id and a document id are the SAME value for one upload — the id is
 * minted at init because the browser binds its key derivation to it before
 * sealing the first byte — and a reader has to be told that rather than left to
 * infer it from two identical declarations.
 */
const UPLOAD_ID_PARAM = {
  name: 'id',
  in: 'path',
  required: true,
  description:
    'The transfer id returned by POST /documents/uploads. It is also the id the committed document will have.',
  schema: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c0' },
};

/**
 * The `page` and `limit` query parameters, at whichever ceiling the endpoint sets.
 *
 * `page` is identical everywhere and `limit` never is, which is why this takes the
 * two numbers rather than being two constants: written out twice, the pair became
 * a clone of itself the moment the second one existed.
 */
const pageParams = (maxLimit: number, defaultLimit: number): Record<string, unknown>[] => [
  {
    name: 'page',
    in: 'query',
    description: 'One-based page number. A page past the end is an empty array, not a 404.',
    schema: { type: 'integer', minimum: 1, default: 1, example: 1 },
  },
  {
    name: 'limit',
    in: 'query',
    description: `Rows per page, at most ${String(maxLimit)}. A larger value is a validation error rather than a silent clamp.`,
    schema: {
      type: 'integer',
      minimum: 1,
      maximum: maxLimit,
      default: defaultLimit,
      example: defaultLimit,
    },
  },
];

/**
 * `page` and `limit` as the four ITEM lists declare them — documents, trashed
 * documents, vault items, trashed vault items.
 *
 * Separate from `LOG_PAGE_PARAMS` below because the two ceilings are different
 * decisions rather than one number written twice: an item list is what a client
 * pages through to render a vault, while a log is read a screenful at a time.
 * `paginationSchema` in `@hvault/shared` is what actually enforces either.
 */
const LIST_PAGE_PARAMS = pageParams(200, 50);

/** `page` and `limit` as the two LOG lists declare them: a smaller page, capped lower. */
const LOG_PAGE_PARAMS = pageParams(100, 20);

/** `sortOrder`; the two list endpoints differ in their sort KEYS, never in the direction. */
const DOCUMENT_SORT_ORDER_PARAM = {
  name: 'sortOrder',
  in: 'query',
  description:
    'Direction of the chosen sort key. The document id is always the final tie-break, so a page boundary is stable even when many rows share a timestamp.',
  schema: { type: 'string', enum: ['asc', 'desc'], default: 'desc' },
};

/**
 * The name hash an earlier release accepted on item and folder writes (F-12).
 *
 * Kept in the REQUEST schemas, unconstrained and deprecated, rather than removed:
 * oasdiff grades a removed request property as a breaking change (measured), and
 * an older client that still sends one is accepted, so the document says what
 * happens to it. Nothing stores it.
 */
const IGNORED_SEARCH_HASH_PROPERTY = {
  type: 'string',
  deprecated: true,
  description:
    'Ignored. An earlier release stored a keyed hash of the name; nothing stores one now, and a value sent by an older client is dropped.',
};

/** `sortOrder` as the two vault item lists declare it. */
const VAULT_SORT_ORDER_PARAM = {
  name: 'sortOrder',
  in: 'query',
  schema: { type: 'string', enum: ['asc', 'desc'], default: 'desc' },
};

/** The one schema reference three document responses return. */
const DOCUMENT_RESPONSE_REF = { $ref: '#/components/schemas/DocumentResponse' };

/**
 * The three answers EVERY document route can give: it is authenticated, it is
 * budgeted, and it needs object storage the operator may not have configured.
 *
 * Three operations declare a status of their own between the 404 and the 429 — a
 * 409 on the two that commit, 411/413/415 on the part route — and they simply
 * declare it after the spread. Integer-like keys serialise in ascending numeric
 * order whatever order they were written in, so the emitted document is the same
 * either way and no second, partial constant is needed for them.
 */
const DOCUMENT_BASE_ERRORS = {
  401: { $ref: '#/components/responses/Unauthorized' },
  429: { $ref: '#/components/responses/RateLimited' },
  503: { $ref: '#/components/responses/StorageUnavailable' },
};

/** ...and a 400 wherever `validate()` stands in front of the handler. */
const DOCUMENT_INPUT_ERRORS = {
  ...DOCUMENT_BASE_ERRORS,
  400: { $ref: '#/components/responses/ValidationError' },
};

/** ...and a 404 wherever the route names one row, which a foreign id also earns. */
const DOCUMENT_ITEM_ERRORS = {
  ...DOCUMENT_INPUT_ERRORS,
  404: { $ref: '#/components/responses/NotFound' },
};

/** ...and a 403 wherever the route changes state and therefore carries the CSRF check. */
const DOCUMENT_ITEM_WRITE_ERRORS = {
  ...DOCUMENT_ITEM_ERRORS,
  403: { $ref: '#/components/responses/Forbidden' },
};

/** The CSRF-checked write that names no row: emptying the trash. */
const DOCUMENT_BULK_WRITE_ERRORS = {
  ...DOCUMENT_BASE_ERRORS,
  403: { $ref: '#/components/responses/Forbidden' },
};

/**
 * The standard `{ success, data }` envelope, as a response object.
 *
 * `extraProperties` is spread AFTER `data`, which is where the two responses
 * that carry a `message` already put it. `required`, when given, names the
 * members the answer always carries.
 */
const jsonEnvelope = (
  description: string,
  data: Record<string, unknown>,
  extraProperties: Record<string, unknown> = {},
  required: readonly string[] = [],
): Record<string, unknown> => ({
  description,
  content: {
    'application/json': {
      schema: {
        type: 'object',
        ...(required.length > 0 ? { required: [...required] } : {}),
        properties: {
          success: { type: 'boolean', example: true },
          data,
          ...extraProperties,
        },
      },
    },
  },
});

/**
 * The vault-key generation a write CLAIMS it sealed its ciphertext under.
 *
 * Optional on every request that carries it, and that is a compatibility
 * decision rather than a statement about how much it matters: requiring it would
 * be a breaking request-schema change. The server closes the gap at the other
 * end — a write that omits it is refused once the account has rotated at least
 * once. A client with nothing to rewrap should send the version it was given
 * with its wrapped vault key, never a guess and never zero.
 */
const VAULT_KEY_VERSION_PROPERTY = {
  type: 'integer',
  minimum: 0,
  example: 0,
  description:
    "The generation of the vault key the ciphertext in this request was sealed under, as the client recorded it when it received its wrapped vault key. Refused with 409 — carrying the account's current generation in `data.vaultKeyVersion` — when it is not the current one, and also when it is ABSENT on an account that has rotated at least once, since a client that cannot name a generation may be holding a superseded key.",
};

/** The epoch and generation a bound vault-key wrapper is sealed with. */
const VAULT_KEY_BINDING_PROPERTIES = {
  epochId: {
    type: 'string',
    pattern: VAULT_KEY_EPOCH_PATTERN.source,
    example: 'legacy',
  },
  generation: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER, example: 0 },
};

/** The binding of a wrapper in an ANSWER, where the plain IV field stays. */
const VAULT_KEY_BINDING_ANSWER = {
  type: 'object',
  description:
    'What the wrapped vault key beside it was sealed with: the additional data of the seal is `hvault/vault-key/v2|<epochId>|<generation>`, and the wrapper opens with exactly that. Absent when the wrapper was sealed without additional data.',
  required: ['epochId', 'generation'],
  properties: VAULT_KEY_BINDING_PROPERTIES,
};

/** The binding of a wrapper in a REQUEST, which replaces the plain IV field. */
const VAULT_KEY_BINDING_REQUEST = {
  type: 'object',
  description:
    'What the wrapped vault key in this request was sealed with (additional data `hvault/vault-key/v2|<epochId>|<generation>`), WITH its IV. A wrapper sealed that way carries its IV only here and omits the plain IV field; one sealed without additional data carries the plain IV field and omits this. Neither, or both, is refused with 400. Once the account holds a bound wrapper, an unbound one is refused with 409.',
  required: ['epochId', 'generation', 'iv'],
  properties: {
    ...VAULT_KEY_BINDING_PROPERTIES,
    iv: { type: 'string', minLength: 1, maxLength: MAX_VAULT_KEY_IV_LENGTH },
  },
};

/** The wrapped vault key sent with a reset, a rotation or a password change. */
const NEW_VAULT_KEY_PROPERTIES = {
  newEncryptedVaultKey: { type: 'string', minLength: 1, maxLength: 200 },
  newVaultKeyIv: { type: 'string', minLength: 1, maxLength: 24 },
  newVaultKeyTag: { type: 'string', minLength: 1, maxLength: 32 },
  newVaultKeyBinding: VAULT_KEY_BINDING_REQUEST,
};

const VAULT_KEY_FORMAT_PROPERTY = {
  type: 'integer',
  enum: [VAULT_KEY_FORMAT],
  description:
    'Sent by a client that can open a wrapped vault key bound to its epoch and generation (`vaultKeyBinding`). Without it, an account that holds such a wrapper answers 409 once the password is proven.',
};

/** The 409 of every step that proves a password and then hands out the wrapped key. */
const outdatedClientConflict = (untouched: string): Record<string, unknown> =>
  errorResponse(
    `The password is right and this client is too old for the account: a wrapped vault key it holds is bound to its epoch and generation, and the request did not say \`vaultKeyFormat: 2\`. ${untouched} Reload the app and try again. Carries no \`data\`.`,
  );

/**
 * The nonce a create sends so the new row's id is known before the row exists.
 *
 * ONE definition for the three creates that accept it, because the three must
 * describe one derivation. Optional: a create without it gets a server-minted id,
 * exactly as before the field existed.
 */
const ID_NONCE_PROPERTY = {
  type: 'string',
  pattern: '^[0-9a-f]{40}$',
  description:
    '40 lower-case hex characters: eight of seconds since the epoch, then thirty-two of randomness. The new row is stored under the id derived from this and the caller\'s own user id — the first eight characters, then the first sixteen hex characters of SHA-256("hvault/row-id/v1|" + userId + "|" + idNonce) — so a client can seal the row\'s fields to its id before the row exists. An id that is already stored is refused with 409 and nothing is written.',
};

/**
 * The RECOVERABLE 409 every write derived from the vault key can answer with.
 *
 * It is the one refusal in this document whose body carries a NUMBER, and it is
 * answered directly by the handler rather than through `httpErrors`, because the
 * standard error envelope is flat (`{ success, message, statusCode, statusText }`)
 * and has nowhere to put one. Without the number a client has to re-read its
 * profile before it can rewrap and retry; with it, the retry costs one request.
 *
 * `extraCauses` is the OTHER things the same status means on that endpoint — a
 * rotation already in progress, an id already taken, a concurrent import —
 * because 409 is one status key per operation and a reader needs every cause
 * under it, not just this one. Those causes carry no `data`, which is what the
 * `data` description says.
 *
 * `completeDocumentUpload` declares this shape inline. It is left as written:
 * its wording is specific to a transfer that has already crossed the network in
 * full, and rewriting a published response body to save four lines is a change
 * to the contract's text for no gain to a consumer.
 */
const staleVaultKeyConflict = (extraCauses: string): Record<string, unknown> => ({
  description:
    'The vault key this request was sealed under is not the one the account is on, so nothing was ' +
    'written. The current version is returned in `data.vaultKeyVersion`: the client re-derives the ' +
    'live vault key, re-encrypts, and retries. A request that names NO version is refused the same ' +
    'way once the account has rotated at least once, because a client that cannot say which key it ' +
    'used may be holding a superseded one; an account that has never rotated is unaffected. ' +
    extraCauses,
  content: {
    'application/json': {
      schema: {
        type: 'object',
        properties: {
          success: { type: 'boolean', example: false },
          message: { type: 'string' },
          data: {
            type: 'object',
            description: 'Present only for a refusal about the vault key version.',
            properties: {
              vaultKeyVersion: { type: 'integer', minimum: 0, example: 1 },
            },
          },
        },
      },
    },
  },
});

/** The paginated form of the same envelope, for every list endpoint in this document. */
const pageEnvelope = (description: string, itemsRef: string): Record<string, unknown> =>
  jsonEnvelope(
    description,
    { type: 'array', items: { $ref: itemsRef } },
    { pagination: { $ref: '#/components/schemas/Pagination' } },
  );

// ---------------------------------------------------------------------------
// Building blocks every other operation shares
// ---------------------------------------------------------------------------
//
// The same move as the document-route blocks above, for the shapes the rest of
// the document had written out by hand dozens of times: a request body that is
// one component schema, an acknowledgement, one repeated set of answers, the
// bare `{id}` parameter and the two derived write budgets. The served document
// stays byte-for-byte identical for the same reasons, and these stay plain
// values rather than `$ref`s for the same reason too.

/** A required JSON request body that is exactly one component schema. */
const jsonRequestBody = (schemaName: string): Record<string, unknown> => ({
  required: true,
  content: {
    'application/json': {
      schema: { $ref: `#/components/schemas/${schemaName}` },
    },
  },
});

/** A response whose body is exactly one component schema. */
const schemaResponse = (description: string, schemaName: string): Record<string, unknown> => ({
  description,
  content: {
    'application/json': {
      schema: { $ref: `#/components/schemas/${schemaName}` },
    },
  },
});

/** A response whose body is the plain `SuccessResponse` acknowledgement. */
const successResponse = (description: string): Record<string, unknown> =>
  schemaResponse(description, 'SuccessResponse');

/** A response whose body is the flat `ErrorResponse` envelope, with its own description. */
const errorResponse = (description: string): Record<string, unknown> =>
  schemaResponse(description, 'ErrorResponse');

/** One more cause of the 409 on the four routes of `middleware/accountBodyAdmission.ts`. */
const ACCOUNT_BODY_BUSY =
  ' It is also returned, with no `data` and before the body is read, to a request of more than 64 KB (or of no declared length) while this account already has three such saves, imports or purges in flight; repeat it when one of them has finished. A smaller request is never refused this way.';

/** The 415 of every route that parses its own JSON body. */
const BODY_ENCODING_REFUSED = errorResponse(
  'The body is compressed (`Content-Encoding`) or is not UTF-8.',
);

/** What those four routes answer to a body they will not read. */
const ACCOUNT_BODY_REFUSALS = {
  413: errorResponse(
    'The body is larger than 2 MB. Every other route stops at 64 KB, except a restore and a key rotation (30 MB) and an uploaded document part.',
  ),
  415: BODY_ENCODING_REFUSED,
};

/** The same two on a restore and a key rotation, the only JSON routes that read more. */
const LARGE_BODY_REFUSALS = {
  413: errorResponse('The body is larger than 30 MB.'),
  415: BODY_ENCODING_REFUSED,
};

/**
 * The refusal every site that checks a two-factor code gives while the SECOND
 * factor is locked (ten wrong codes). Each of them has already verified the
 * master password on the same request, so naming the lock confirms nothing.
 */
const SECOND_FACTOR_LOCKED = errorResponse(
  '`ACCOUNT_LOCKED`: the second factor is locked after too many wrong codes. The code is not checked and nothing is counted; the lock ends at its deadline or through the unlock link emailed to the owner.',
);

/** The 401 of the two writes that store the backup key. */
const BACKUP_KEY_PROOF_REFUSED = errorResponse(
  'Not signed in, a wrong master password, an account that is gone or being deleted, or a master password that a reset or a change replaced while this request was being handled. In every case the stored backup keys are left as they were. Only the wrong-password answer leaves the session known to be good.',
);

/**
 * The 429 of the two breach endpoints: the request tier, or the account's fetch
 * budget. Both send `Retry-After`; in production the tier's `RateLimit-*`
 * headers ride on either, describing the tier, never the budget.
 */
const BREACH_LOOKUP_REFUSED = {
  ...errorResponse(
    `Either the endpoint's request tier is spent, or this account's breach fetch budget is: ${HIBP_MAX_MISSES_PER_USER_PER_WINDOW.toLocaleString('en-US')} lookups per ${String(HIBP_MISS_BUDGET_WINDOW_MINUTES)} minutes and ${HIBP_MAX_MISSES_PER_USER_PER_DAY.toLocaleString('en-US')} per day that the shared range cache could not answer and the server had to fetch from Have I Been Pwned (cache hits are free). A request the budget refuses is refused whole; ranges it fetched first are kept, so the retry gets them free.`,
  ),
  headers: {
    'Retry-After': {
      description:
        "Seconds until whatever refused the request has room again: the request tier's window, or the fetch budget's (at most one day).",
      schema: { type: 'integer', example: 600 },
    },
  },
};

/**
 * The answers of a request that re-checks the caller's own credentials: deleting
 * the account, which then only acknowledges, and verifying an unlock, which
 * replaces the 200 with one carrying the live wrapped vault key. The 404 is the
 * account having been deleted in the meantime ("User not found").
 */
const ACKNOWLEDGED_REAUTH_RESPONSES = {
  200: { $ref: '#/components/responses/Acknowledged' },
  400: { $ref: '#/components/responses/ValidationError' },
  401: { $ref: '#/components/responses/Unauthorized' },
  404: { $ref: '#/components/responses/NotFound' },
  429: { $ref: '#/components/responses/RateLimited' },
};

/** The `{id}` of a vault item, folder, session or trusted device, as those routes declare it. */
const ID_PATH_PARAM = { name: 'id', in: 'path', required: true, schema: { type: 'string' } };

/**
 * The vault-item, folder and document write budgets, as every mutation that spends
 * one quotes it.
 *
 * All three numbers are DERIVED in `middleware/rateLimiter.ts` (two passes over the
 * most rows an account may hold) and are written out here rather than imported:
 * importing that module evaluates the server configuration and constructs every
 * limiter, while this one imports nothing but `@hvault/shared`, which is what lets
 * `scripts/ci/emit-openapi.mjs` build it with no side effects. `docs-sync.test.ts`
 * compares every description quoting any of these sentences with the constants, so
 * a cap that moves without this text fails there.
 */
const ITEM_WRITE_BUDGET =
  'Rate limited: 20,000 req/user per 15 min, one budget across every item mutation (sized for a bulk action over the whole vault).';
const FOLDER_WRITE_BUDGET =
  'Rate limited: 1,000 req/user per 15 min, one budget across every folder mutation.';
const DOCUMENT_WRITE_BUDGET =
  'Rate limited: 10,006 req/user per 15 min, one budget across every document mutation (sized for a bulk action over every document an account can hold).';

/**
 * A count an earlier revision of this document declared under a name the handler
 * never used. Kept, because removing a documented response property is a breaking
 * change to the contract; described, so nobody reads it.
 */
const NEVER_SENT_COUNT = {
  type: 'integer',
  description: 'Declared by earlier revisions of this document; never sent.',
};

/**
 * The 200 of a bulk vault operation: `data.<sent>` is the count the handler
 * really returns, beside the name this document used to declare for it.
 */
const bulkCountResponse = (
  description: string,
  declared: string,
  sent: string,
): Record<string, unknown> =>
  jsonEnvelope(
    description,
    { type: 'object', properties: { [declared]: NEVER_SENT_COUNT, [sent]: { type: 'integer' } } },
    { message: { type: 'string' } },
  );

/**
 * The refusal every loser of the per-account re-seal lock receives, as the five
 * operations that hold it describe it. The server sends one message for all five,
 * because the loser cannot know which of them won.
 */
const RESEAL_LOCK_BUSY =
  ' The same status, with no `data`, also answers a request that arrives while another change re-sealing this account under its vault key holds the account (a vault-key rotation, an import, a backup restore, a document completion or a master-password change): wait for it to finish and retry.';

/**
 * The vault byte quota (F-24), said once for every write that can grow the vault.
 * Appended to the operation descriptions: the 400 itself is the shared
 * `ValidationError` response, whose shape the quota refusal shares.
 */
const VAULT_QUOTA_NOTE =
  'A write that would grow the vault past the account storage quota (`VAULT_STORAGE_QUOTA_MB_PER_USER`, counting the items and folders the account stores, trashed ones included until they are purged) is refused with 400 and the message "Storage limit reached: delete items or empty the trash to make room, then try again. ...". A write that adds no item or folder and makes none larger is never refused for the quota.';

/**
 * The per-account row caps (F-15), said once for the two creates that spend one.
 * Decided by the same conditional update as the byte quota, so concurrent creates
 * can never pass it together.
 */
const ROW_LIMIT_NOTE = (kind: 'item' | 'folder', cap: number): string =>
  `A create past the account's limit of ${cap.toLocaleString('en-US')} ${kind}s${kind === 'item' ? ' (trashed ones included until they are purged)' : ''} is refused with 400 and the message "${kind === 'item' ? 'Item' : 'Folder'} limit reached. You can have a maximum of ${String(cap)} ${kind}s."`;

/** The answer to an update that lost its row to other writers on every attempt. */
const ROW_CHANGED_CONFLICT =
  'The same status, carrying no `data`, also answers an update whose row other requests kept changing while it was being saved (three attempts); reload and retry.';

/** A rotation row's optional precondition: the IV the row carried when the client read it. */
const PRIOR_IV_PROPERTY = { type: 'string', minLength: 1, maxLength: MAX_FIELD_IV_LENGTH };
const PRIOR_IV_DESCRIPTION =
  'The IV this row carried when the client READ it (`priorNameIv` and `priorDataIv` for an item, sent together or not at all; `priorNameIv` for a folder). The row is rewritten only while its stored IVs are still these: every ciphertext write mints fresh IVs, so a row an edit rewrote after the enumeration refuses the whole request with 409, and no entry is changed. Moving, favouriting, tagging and reordering never change an IV. Optional: a row without them is rewritten as before.';

/** The refusal a rotation meets when a row it names changed after the page read it. */
const ROW_CHANGED_SINCE_READ_CONFLICT =
  ' The same status, carrying no `data`, also answers a request naming a row whose stored IVs are no longer its prior ones: an edit on another device or tab saved after the page read the vault. No entry was changed (without transactions, a refusal that arrives after the rotation started writing also leaves its new key stored as an interrupted rotation, which finishing it completes); re-read the vault and retry.';

/** How a list page is read and sent, for all four list routes. */
const LIST_PAGE_SENDING =
  'A page is sent as it is read from the database, four rows at a time, in the order asked for with the row id breaking ties. An entry that leaves the list while its page is being sent is left out of it, so a page can be shorter than `pagination` says: walk by `totalPages`, never by the length of a page. A client that stops reading is cut off: it has 60 seconds plus the time the bytes it has taken need at 128 KiB per second.';

/** What a list answers when there is no room to send one more. */
const LIST_READ_BUSY_TEXT =
  'this account already has eight list pages being sent by this server process (vault items, documents and both trashes together), or the server has as many as it sends at once and none finished within ten seconds; `Retry-After` says to try again in a second';
const LIST_READ_BUSY_HEADERS = {
  'Retry-After': {
    description: 'Seconds to wait before asking for the page again.',
    schema: { type: 'integer', example: 1 },
  },
};
const VAULT_LIST_BUSY = {
  ...errorResponse(`No room to send one more list: ${LIST_READ_BUSY_TEXT}.`),
  headers: LIST_READ_BUSY_HEADERS,
};
const DOCUMENT_LIST_BUSY = {
  ...errorResponse(
    `Either ${LIST_READ_BUSY_TEXT}, or no object storage is configured on this deployment (which GET /config advertises), which carries no \`Retry-After\`. In production both bodies are redacted to their status text, so the header is what tells them apart; the inner Nginx of the Docker deployment answers 502 without it in place of either.`,
  ),
  headers: LIST_READ_BUSY_HEADERS,
};

/** The list budget both vault list routes share, quoted from its constant. */
const VAULT_LIST_BUDGET = `Rate limited: 3,100 req/user per 15 min, one budget shared by this route and the other vault list route (one full read of the largest vault every fifteen seconds). ${LIST_PAGE_SENDING}`;

/**
 * The admission every heavy response shares (download, trigger, export), and the
 * 409 it refuses a second request from one account with.
 */
const HEAVY_RESPONSE_ADMISSION =
  ' Admitted through a per-process budget of two such responses at once (downloads, exports, backups mailed on demand and scheduled backups share it) and one per account: a further request waits for a slot, while a second one from the same account is refused with 409.';
const HEAVY_RESPONSE_BUSY_TEXT =
  'This account already has a backup download, a mailed backup or an export in progress. No `data`. Wait for it to finish and retry.';
const HEAVY_RESPONSE_BUSY = errorResponse(HEAVY_RESPONSE_BUSY_TEXT);
/** The refusal every backup shares while the keys it would bundle are not settled. */
const BACKUP_KEYS_UNSETTLED =
  'a vault key rotation is running, or was left unfinished (finish it in Settings), or the vault key, the master password or the backup password changed while the backup was being made';

/**
 * The re-authentication budget, as every route that re-checks the master password
 * quotes it. Derived from the shared constant the limiter enforces, so the
 * fourteen descriptions cannot keep a number the server no longer uses.
 */
const PASSWORD_VERIFY_LIMIT = `${String(PASSWORD_VERIFY_RATE_LIMIT_MAX)} req/user per 15 min`;
const PASSWORD_VERIFY_BUDGET = `Rate limited: ${PASSWORD_VERIFY_LIMIT}, one budget per account shared by every request that re-checks the master password.`;
/** The same budget as the two 30 MB routes quote it: they spend it before the body is read. */
const PASSWORD_VERIFY_LARGE_BODY_BUDGET = `Rate limited: ${String(PASSWORD_VERIFY_RATE_LIMIT_MAX)} requests per account per 15 min, one budget shared by every request that re-checks the master password, counted before the body is read.`;

/** The heavy-operation budget, as the vault's bulk routes quote it. */
const HEAVY_OP_BUDGET =
  'Rate limited: 10 req/user per 15 min, one budget shared with the other heavy operations (bulk delete and bulk move, emptying either trash, export, and triggering or downloading a backup).';

/**
 * OpenAPI 3.0.3 specification for the H-Vault REST API.
 *
 * This spec documents all public and authenticated endpoints, request/response
 * schemas, authentication mechanisms, and rate limiting tiers.
 *
 * The version is read from the shared APP_VERSION constant (injected from the
 * root package.json at build time), never copied here as a literal: a hardcoded
 * string silently drifts from the released version on the first bump nobody
 * remembers to mirror, and a published API document that lies about its own
 * version is worse than one that has none.
 */
export const swaggerSpec: JsonObject = {
  openapi: '3.0.3',
  info: {
    title: 'H-Vault API',
    version: APP_VERSION,
    description:
      'Zero-knowledge password manager, secret store, and encrypted note-taking API. All vault data is encrypted client-side with AES-256-GCM before reaching the server — the server never sees plaintext user data. Every response the application sends under /api/v1, errors included, carries Cache-Control: no-store and Pragma: no-cache. A request a browser marks Sec-Fetch-Site: cross-site is refused with 403 before any operation runs, whatever its destination; requests without that header (non-browser clients) are unaffected.',
    license: {
      name: 'MIT',
      url: 'https://opensource.org/licenses/MIT',
    },
    // The issues page, not an address: a vulnerability must never arrive in a
    // public issue, and `.github/ISSUE_TEMPLATE/config.yml` is what routes one
    // to the private Security Advisory instead. See SECURITY.md.
    contact: {
      name: 'H-Vault',
      url: 'https://github.com/Hiprax/h-vault/issues',
    },
  },
  servers: [
    {
      url: '/api/v1',
      description: 'API v1',
    },
  ],
  tags: [
    { name: 'Health', description: 'Health check endpoint' },
    { name: 'Auth', description: 'Authentication and account management' },
    { name: 'Vault', description: 'Encrypted vault item CRUD operations' },
    { name: 'Folders', description: 'Folder management for organizing vault items' },
    { name: 'User', description: 'User profile, settings, 2FA, and session management' },
    { name: 'Tools', description: 'Password generation, breach checking, import/export' },
    { name: 'Backup', description: 'Encrypted backup management' },
    {
      name: 'Documents',
      description:
        'Encrypted document store. Present on every server; usable only where the operator has configured object storage, which GET /config advertises.',
    },
    {
      name: 'Releases',
      description:
        'The version this server runs, its release notes, and whether a newer release is published. Signed-in only: the running version is never part of an unauthenticated response.',
    },
  ],

  // ---------------------------------------------------------------------------
  // Security schemes
  // ---------------------------------------------------------------------------
  components: {
    securitySchemes: {
      bearerAuth: {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT',
        description:
          'Short-lived JWT access token (default 5 min lifetime, configurable via JWT_ACCESS_EXPIRY). Obtain via POST /auth/login.',
      },
      csrfToken: {
        type: 'apiKey',
        in: 'header',
        name: 'x-csrf-token',
        description:
          'HMAC-SHA256 double-submit CSRF token. Fetch from GET /csrf-token before state-changing requests.',
      },
      metricsToken: {
        type: 'apiKey',
        in: 'header',
        name: 'x-metrics-token',
        description:
          'The operator-configured METRICS_TOKEN. GET /metrics exists only when it is set, and compares it in constant time.',
      },
    },

    // -----------------------------------------------------------------------
    // Reusable schemas
    // -----------------------------------------------------------------------
    schemas: {
      // -- Generic response wrappers --
      SuccessResponse: {
        type: 'object',
        properties: {
          success: { type: 'boolean', example: true },
          message: { type: 'string' },
        },
        required: ['success'],
      },
      ErrorResponse: {
        type: 'object',
        description:
          'An error answered through the error middleware is FLAT: `{ success: false, message, statusCode, statusText }`. A few refusals written by their handlers carry `{ success: false, message, data }` instead, with `data` explaining the refusal (the stale-vault-key 409s and the unverified-email 401); none carries `error`. `message` is the sentence to show, `statusCode` repeats the HTTP status and `statusText` names it. In production a 5xx carries only the status text as its message. The nested `error` object is declared for compatibility with earlier revisions of this document and is never sent; read `message`.',
        properties: {
          success: { type: 'boolean', example: false },
          message: { type: 'string', example: 'Invalid request body' },
          statusCode: { type: 'integer', example: 400 },
          statusText: { type: 'string', example: 'Bad Request' },
          error: {
            type: 'object',
            properties: {
              code: { type: 'string', example: 'VALIDATION_ERROR' },
              message: { type: 'string', example: 'Invalid request body' },
            },
            required: ['code', 'message'],
          },
        },
        required: ['success', 'error'],
      },
      Pagination: {
        type: 'object',
        properties: {
          page: { type: 'integer', example: 1 },
          limit: { type: 'integer', example: 50 },
          total: { type: 'integer', example: 120 },
          totalPages: { type: 'integer', example: 3 },
        },
        required: ['page', 'limit', 'total', 'totalPages'],
      },

      // -- Device info (shared) --
      DeviceInfo: {
        type: 'object',
        properties: {
          userAgent: { type: 'string', maxLength: 512 },
          fingerprint: { type: 'string', maxLength: 128 },
        },
      },

      // -- Auth schemas --
      RegisterRequest: {
        type: 'object',
        required: [
          'email',
          'authHash',
          'encryptedVaultKey',
          'vaultKeyTag',
          'kdfIterations',
          'kdfAlgorithm',
        ],
        properties: {
          email: { type: 'string', format: 'email', maxLength: 254 },
          authHash: { type: 'string', minLength: 1, maxLength: 100 },
          encryptedVaultKey: { type: 'string', minLength: 1, maxLength: 200 },
          vaultKeyIv: { type: 'string', minLength: 1, maxLength: 24 },
          vaultKeyTag: { type: 'string', minLength: 1, maxLength: 32 },
          vaultKeyBinding: VAULT_KEY_BINDING_REQUEST,
          kdfIterations: {
            type: 'integer',
            minimum: 100000,
            description:
              "The server accepts 500,000 to 10,000,000 and refuses anything else with 400; the `minimum` above is an earlier revision's bound, kept because narrowing a request schema is a breaking change. It is recorded for the account, but the client derives with its own constant (600,000) and never with a count the server hands back, so a server cannot talk a client into a weaker derivation.",
          },
          kdfAlgorithm: { type: 'string', enum: ['PBKDF2-SHA256'] },
          encryptionVersion: { type: 'integer', default: 1 },
          invitationToken: {
            type: 'string',
            minLength: 1,
            maxLength: 128,
            pattern: '^[A-Za-z0-9_-]+$',
            description:
              'The invitation, as the invitation link carries it after `#invite=`. Required while the server registers by invitation (REGISTRATION_MODE=invite), where it must have been minted for this exact address, unexpired and unspent; the first registration of that address spends it. Ignored in the other modes.',
          },
        },
      },
      CreateInvitationRequest: {
        type: 'object',
        required: ['authHash', 'email'],
        properties: {
          authHash: {
            type: 'string',
            minLength: 1,
            maxLength: 100,
            description: 'The master-password proof of the inviting account.',
          },
          email: {
            type: 'string',
            format: 'email',
            maxLength: 254,
            description: 'The one address the invitation will admit.',
          },
        },
      },
      CreatedInvitation: {
        type: 'object',
        required: ['link', 'expiresAt'],
        properties: {
          link: {
            type: 'string',
            description:
              'The invitation link, `<APP_URL>/register#invite=<token>`. Returned once: the server keeps only a keyed hash of the token and never mails it.',
          },
          expiresAt: { type: 'string', format: 'date-time' },
        },
      },
      LoginRequest: {
        type: 'object',
        required: ['email', 'authHash'],
        properties: {
          email: { type: 'string', format: 'email', maxLength: 254 },
          authHash: { type: 'string', minLength: 1, maxLength: 100 },
          rememberMe: {
            type: 'boolean',
            default: false,
            description:
              'Opt-in "remember me on this device". Extends the refresh-token horizon to the remember lifetime and, for a 2FA account, lets this device skip the 2FA step on later logins until the trust grant expires. Carried into the signed 2FA temp token, so it cannot be tampered with at the 2FA step. The master password is still always required to decrypt the vault.',
          },
          vaultKeyFormat: VAULT_KEY_FORMAT_PROPERTY,
          deviceInfo: { $ref: '#/components/schemas/DeviceInfo' },
        },
      },
      LoginSuccessResponse: {
        type: 'object',
        properties: {
          success: { type: 'boolean', example: true },
          data: {
            type: 'object',
            properties: {
              accessToken: { type: 'string' },
              encryptedVaultKey: { type: 'string' },
              vaultKeyIv: { type: 'string' },
              vaultKeyTag: { type: 'string' },
              vaultKeyBinding: VAULT_KEY_BINDING_ANSWER,
              kdfIterations: { type: 'integer' },
              kdfAlgorithm: { type: 'string' },
              vaultKeyVersion: {
                type: 'integer',
                minimum: 0,
                description:
                  "Which vault key the wrapped key above IS — the account's vault-key generation when this response was built. A rotation revokes no session and refreshes no key already held in a running one, so this is where a client learns which generation the key it is about to decrypt belongs to. Anything binding data to the vault key sends this number back, rather than a number the server told it later, so the server can tell a stale key from a current one.",
              },
            },
          },
        },
      },
      Login2faRequiredResponse: {
        type: 'object',
        properties: {
          success: { type: 'boolean', example: true },
          data: {
            type: 'object',
            properties: {
              twoFactorRequired: { type: 'boolean', example: true },
              tempToken: { type: 'string' },
            },
          },
        },
      },
      Login2faRequest: {
        type: 'object',
        required: ['tempToken', 'code'],
        properties: {
          tempToken: { type: 'string', minLength: 1 },
          code: { type: 'string', minLength: 6, maxLength: 16 },
          vaultKeyFormat: VAULT_KEY_FORMAT_PROPERTY,
          deviceInfo: { $ref: '#/components/schemas/DeviceInfo' },
        },
      },
      VerifyEmailRequest: {
        type: 'object',
        required: ['token'],
        properties: {
          token: { type: 'string', minLength: 1 },
        },
      },
      ResendVerificationRequest: {
        type: 'object',
        required: ['email'],
        properties: {
          email: { type: 'string', format: 'email', maxLength: 254 },
        },
      },
      ForgotPasswordRequest: {
        type: 'object',
        required: ['email'],
        properties: {
          email: { type: 'string', format: 'email', maxLength: 254 },
        },
      },
      ResetPasswordRequest: {
        type: 'object',
        required: ['token', 'newAuthHash', 'newEncryptedVaultKey', 'newVaultKeyTag'],
        properties: {
          token: { type: 'string', minLength: 1 },
          email: {
            type: 'string',
            format: 'email',
            maxLength: 254,
            description:
              "REQUIRED by the server (400 when absent), and listed as optional here only because this document once omitted it. It must be the account's address (400 `EMAIL_MISMATCH` otherwise), because the email is the salt the new keys were derived with: keys derived from any other address would never open the vault.",
          },
          newAuthHash: { type: 'string', minLength: 1, maxLength: 100 },
          ...NEW_VAULT_KEY_PROPERTIES,
        },
      },
      UnlockAccountRequest: {
        type: 'object',
        required: ['token'],
        properties: {
          token: { type: 'string', minLength: 1 },
        },
      },

      // -- Vault item schemas --
      VaultItemResponse: {
        type: 'object',
        properties: {
          _id: { type: 'string' },
          userId: { type: 'string' },
          itemType: { type: 'string', enum: ['login', 'secret', 'note', 'card', 'identity'] },
          folderId: { type: 'string', nullable: true },
          tags: { type: 'array', items: { type: 'string' } },
          favorite: { type: 'boolean' },
          encryptedData: { type: 'string' },
          dataIv: { type: 'string' },
          dataTag: { type: 'string' },
          encryptedName: { type: 'string' },
          nameIv: { type: 'string' },
          nameTag: { type: 'string' },
          searchHash: {
            type: 'string',
            nullable: true,
            deprecated: true,
            description:
              'Never sent: lists, reads, restore-from-trash, update answers, exports and backups all exclude it. An earlier release stored and returned a keyed hash of the name; nothing stores one now.',
          },
          passwordHistory: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                encryptedPassword: { type: 'string' },
                iv: { type: 'string' },
                tag: { type: 'string' },
                changedAt: { type: 'string', format: 'date-time' },
              },
            },
          },
          createdAt: { type: 'string', format: 'date-time' },
          updatedAt: { type: 'string', format: 'date-time' },
          deletedAt: { type: 'string', format: 'date-time', nullable: true },
        },
      },
      CreateVaultItemRequest: {
        type: 'object',
        required: [
          'itemType',
          'encryptedData',
          'dataIv',
          'dataTag',
          'encryptedName',
          'nameIv',
          'nameTag',
        ],
        properties: {
          itemType: { type: 'string', enum: ['login', 'secret', 'note', 'card', 'identity'] },
          folderId: { type: 'string', description: 'MongoDB ObjectId of the target folder' },
          tags: { type: 'array', items: { type: 'string', maxLength: 50 }, maxItems: 20 },
          favorite: { type: 'boolean', default: false },
          encryptedData: { type: 'string', minLength: 1, maxLength: 500000 },
          dataIv: { type: 'string', minLength: 1, maxLength: 24 },
          dataTag: { type: 'string', minLength: 1, maxLength: 32 },
          encryptedName: { type: 'string', minLength: 1, maxLength: 1000 },
          nameIv: { type: 'string', minLength: 1, maxLength: 24 },
          nameTag: { type: 'string', minLength: 1, maxLength: 32 },
          searchHash: IGNORED_SEARCH_HASH_PROPERTY,
          idNonce: ID_NONCE_PROPERTY,
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },
      UpdateVaultItemRequest: {
        type: 'object',
        properties: {
          folderId: { type: 'string', nullable: true },
          tags: { type: 'array', items: { type: 'string', maxLength: 50 }, maxItems: 20 },
          favorite: { type: 'boolean' },
          encryptedData: { type: 'string', minLength: 1, maxLength: 500000 },
          dataIv: { type: 'string', minLength: 1, maxLength: 24 },
          dataTag: { type: 'string', minLength: 1, maxLength: 32 },
          encryptedName: { type: 'string', minLength: 1, maxLength: 1000 },
          nameIv: { type: 'string', minLength: 1, maxLength: 24 },
          nameTag: { type: 'string', minLength: 1, maxLength: 32 },
          searchHash: IGNORED_SEARCH_HASH_PROPERTY,
          passwordHistory: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                encryptedPassword: { type: 'string' },
                iv: { type: 'string' },
                tag: { type: 'string' },
                changedAt: { type: 'string', format: 'date-time' },
              },
            },
            maxItems: 10,
          },
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },
      BulkDeleteRequest: {
        type: 'object',
        required: ['ids'],
        properties: {
          ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 100 },
        },
      },
      BulkMoveRequest: {
        type: 'object',
        required: ['ids', 'folderId'],
        properties: {
          ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 100 },
          folderId: { type: 'string', nullable: true },
        },
      },

      PurgeUnreadableRequest: {
        type: 'object',
        additionalProperties: false,
        required: [
          'authHash',
          'encryptedVaultKey',
          'vaultKeyIv',
          'vaultKeyTag',
          'items',
          'folders',
        ],
        properties: {
          authHash: {
            type: 'string',
            minLength: 1,
            maxLength: 100,
            description: 'Current auth hash, the master-password proof.',
          },
          encryptedVaultKey: {
            type: 'string',
            minLength: 1,
            maxLength: MAX_WRAPPED_VAULT_KEY_LENGTH,
            description:
              "The account's wrapped vault key as the client read it when it judged the entries; refused with 409 unless it is still the stored one.",
          },
          vaultKeyIv: { type: 'string', minLength: 1, maxLength: MAX_VAULT_KEY_IV_LENGTH },
          vaultKeyTag: { type: 'string', minLength: 1, maxLength: MAX_VAULT_KEY_TAG_LENGTH },
          items: {
            type: 'array',
            maxItems: MAX_ITEMS_PER_USER,
            description:
              'Items to delete, each with the IVs it had when it was judged. No id twice.',
            items: {
              type: 'object',
              additionalProperties: false,
              required: ['id', 'nameIv', 'dataIv'],
              properties: {
                id: { type: 'string' },
                nameIv: { type: 'string', minLength: 1, maxLength: MAX_FIELD_IV_LENGTH },
                dataIv: { type: 'string', minLength: 1, maxLength: MAX_FIELD_IV_LENGTH },
              },
            },
          },
          folders: {
            type: 'array',
            maxItems: MAX_FOLDERS_PER_USER,
            description:
              'Folders to delete, each with the name IV it had when it was judged. No id twice. Together with items, at least one row.',
            items: {
              type: 'object',
              additionalProperties: false,
              required: ['id', 'nameIv'],
              properties: {
                id: { type: 'string' },
                nameIv: { type: 'string', minLength: 1, maxLength: MAX_FIELD_IV_LENGTH },
              },
            },
          },
        },
      },

      BulkReEncryptRequest: {
        type: 'object',
        required: ['authHash', 'items', 'newEncryptedVaultKey', 'newVaultKeyTag'],
        properties: {
          authHash: {
            type: 'string',
            minLength: 1,
            maxLength: 100,
            description: 'Current auth hash for verification',
          },
          items: {
            type: 'array',
            items: {
              type: 'object',
              required: [
                'id',
                'encryptedName',
                'nameIv',
                'nameTag',
                'encryptedData',
                'dataIv',
                'dataTag',
              ],
              properties: {
                id: { type: 'string' },
                encryptedName: { type: 'string' },
                nameIv: { type: 'string' },
                nameTag: { type: 'string' },
                encryptedData: { type: 'string' },
                dataIv: { type: 'string' },
                dataTag: { type: 'string' },
                searchHash: IGNORED_SEARCH_HASH_PROPERTY,
                passwordHistory: {
                  type: 'array',
                  maxItems: 10,
                  items: { $ref: '#/components/schemas/ImportPasswordHistoryEntry' },
                  description:
                    "The item's previous passwords, each re-encrypted under the new key. Omit to leave the stored history as it is.",
                },
                priorNameIv: { ...PRIOR_IV_PROPERTY, description: PRIOR_IV_DESCRIPTION },
                priorDataIv: { ...PRIOR_IV_PROPERTY, description: PRIOR_IV_DESCRIPTION },
              },
            },
            maxItems: 10000,
          },
          idempotencyKey: {
            type: 'string',
            format: 'uuid',
            description:
              'Optional for a rotation and REQUIRED for a re-seal (400 when absent). A retry carrying the key of a rotation that already committed is answered as a success without rotating a second time, so a client that lost the response can safely send the same request again.',
          },
          reseal: {
            type: 'boolean',
            description:
              "Re-seal every row under the SAME vault key instead of rotating to a new one, to move each row's fields to the current format. The whole rotation machinery runs (the password check, the completeness check, the write fence) but no key is stored, the account's vault-key version does not move and no interrupted-rotation state is written. The three newVaultKey fields must equal the account's stored wrapper and vaultKeyVersion must be the current generation; either mismatch is refused with 409 before anything is written. vaultKeyVersion and idempotencyKey are required, and combining it with discardPendingVaultKey is not allowed: each of those is refused with 400 by schema validation. It is refused with 409 while an interrupted rotation is outstanding. Absent means false.",
          },
          vaultFieldFormat: {
            type: 'integer',
            enum: [2],
            description:
              'The vault-field format the sending client understands. A request carrying any field sealed to its row (an IV beginning `v2:`) without stating 2 is refused with 409 before anything is read: only a client that could not open such a field would send it back unchanged, and a rotation would leave it under the key it retires.',
          },
          vaultKeyVersion: {
            ...VAULT_KEY_VERSION_PROPERTY,
            description:
              "The generation of the vault key this request rotates FROM (for a re-seal, the one its rows were sealed under), checked for every rotation, finish, discard and re-seal. Refused with 409, carrying the account's current generation in `data.vaultKeyVersion`, when it is not the current one, and when it is absent on an account that has rotated at least once (an older page must update first): a rotation from a superseded key would pass every row of the live key through unopened and then retire that key. Required when reseal is true.",
          },
          discardPendingVaultKey: {
            type: 'boolean',
            description:
              'Abandon an interrupted rotation instead of finishing it. While the account holds a pending vault-key wrapper, the only rotation accepted is one that sends that wrapper whole (ciphertext, IV, tag and, when it has one, its binding), because entries re-encrypted before the interruption are sealed under it and it is stored nowhere else; any other rotation is refused with 409. Set this to true to rotate to a fresh key anyway, accepting that those entries become unreadable. Absent means false.',
          },
          folders: {
            type: 'array',
            description:
              'Every folder in the account, with its name re-encrypted under the new vault key.',
            items: {
              type: 'object',
              required: ['id', 'encryptedName', 'nameIv', 'nameTag'],
              properties: {
                id: { type: 'string' },
                encryptedName: { type: 'string' },
                nameIv: { type: 'string' },
                nameTag: { type: 'string' },
                priorNameIv: { ...PRIOR_IV_PROPERTY, description: PRIOR_IV_DESCRIPTION },
              },
            },
            maxItems: 1000,
          },
          documents: {
            type: 'array',
            description:
              'Every document in the account, active and trashed alike, with its document key (DEK) rewrapped under the new vault key. Only the wrapped key travels: no stored object is read or written by a rotation, which is why rotating an account holding gigabytes is possible at all. Omit the field entirely on a server with no storage configured.',
            items: {
              type: 'object',
              required: ['id', 'encryptedDek', 'dekIv', 'dekTag'],
              properties: {
                id: { type: 'string' },
                encryptedDek: { type: 'string', minLength: 1, maxLength: 200 },
                dekIv: { type: 'string', minLength: 1, maxLength: 24 },
                dekTag: { type: 'string', minLength: 1, maxLength: 32 },
              },
            },
            // The rotation bound, not the advertised per-user limit: an account
            // can finish a few rows past that limit, and a rotation must name
            // every row it holds. See the constant's own comment.
            maxItems: MAX_DOCUMENTS_PER_ROTATION,
          },
          ...NEW_VAULT_KEY_PROPERTIES,
        },
      },

      RotationRowErrors: {
        type: 'array',
        description:
          'Rows of one kind the rotation could not write, each with its id and the reason. Present only when there is at least one.',
        items: {
          type: 'object',
          properties: {
            id: { type: 'string' },
            error: { type: 'string' },
          },
        },
      },

      // -- Folder schemas --
      FolderResponse: {
        type: 'object',
        properties: {
          _id: { type: 'string' },
          userId: { type: 'string' },
          encryptedName: { type: 'string' },
          nameIv: { type: 'string' },
          nameTag: { type: 'string' },
          parentId: { type: 'string', nullable: true },
          icon: { type: 'string', nullable: true },
          color: { type: 'string', nullable: true },
          sortOrder: { type: 'integer' },
          createdAt: { type: 'string', format: 'date-time' },
          updatedAt: { type: 'string', format: 'date-time' },
        },
      },
      CreateFolderRequest: {
        type: 'object',
        required: ['encryptedName', 'nameIv', 'nameTag'],
        properties: {
          encryptedName: { type: 'string', minLength: 1, maxLength: 1000 },
          nameIv: { type: 'string', minLength: 1, maxLength: 24 },
          nameTag: { type: 'string', minLength: 1, maxLength: 32 },
          searchHash: IGNORED_SEARCH_HASH_PROPERTY,
          parentId: { type: 'string' },
          icon: { type: 'string', maxLength: 50 },
          color: { type: 'string', maxLength: 20 },
          sortOrder: { type: 'integer', default: 0 },
          idNonce: ID_NONCE_PROPERTY,
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },
      UpdateFolderRequest: {
        type: 'object',
        properties: {
          encryptedName: { type: 'string', minLength: 1, maxLength: 1000 },
          nameIv: { type: 'string', minLength: 1, maxLength: 24 },
          nameTag: { type: 'string', minLength: 1, maxLength: 32 },
          searchHash: IGNORED_SEARCH_HASH_PROPERTY,
          parentId: { type: 'string', nullable: true },
          icon: { type: 'string', maxLength: 50 },
          color: { type: 'string', maxLength: 20 },
          sortOrder: { type: 'integer' },
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },
      ReorderFolderRequest: {
        type: 'object',
        required: ['sortOrder'],
        properties: {
          sortOrder: { type: 'integer', minimum: 0 },
        },
      },

      // -- User schemas --
      UserProfile: {
        type: 'object',
        properties: {
          _id: { type: 'string' },
          email: { type: 'string', format: 'email' },
          emailVerified: { type: 'boolean' },
          twoFactorEnabled: { type: 'boolean' },
          kdfIterations: { type: 'integer' },
          kdfAlgorithm: { type: 'string' },
          encryptionVersion: { type: 'integer' },
          vaultKeyVersion: { type: 'integer', minimum: 0 },
          encryptedVaultKey: {
            type: 'string',
            description:
              'The account vault key, wrapped under the MEK derived from the master password (AES-256-GCM, base64). The client unwraps it to resume a session and to prove a re-seal keeps the same key.',
          },
          vaultKeyIv: { type: 'string' },
          vaultKeyTag: { type: 'string' },
          vaultKeyBinding: VAULT_KEY_BINDING_ANSWER,
          interruptedRotation: {
            type: 'boolean',
            description:
              'True when a crashed vault key rotation is still outstanding: some rows are sealed under the pending key below and the rotation can be finished with it. Derived from the pending wrapper, not from the write fence.',
          },
          pendingEncryptedVaultKey: {
            type: 'string',
            description:
              'The in-flight vault key of an interrupted rotation, wrapped under the account MEK (AES-256-GCM). Present only while interruptedRotation is true.',
          },
          pendingVaultKeyIv: { type: 'string' },
          pendingVaultKeyTag: { type: 'string' },
          pendingVaultKeyBinding: VAULT_KEY_BINDING_ANSWER,
          canInvite: {
            type: 'boolean',
            description:
              'True when this account may mint invitations (POST /auth/invitations): the server registers by invitation and the account is listed in REGISTRATION_INVITERS.',
          },
          vaultBytes: {
            type: 'integer',
            nullable: true,
            description:
              'Bytes the storage quota counts for this account: every vault item and folder it stores, trashed ones included until they are purged. Null until the counter is installed (by the first write that touches the vault, the hourly recount, or the startup migration).',
          },
          vaultQuotaBytes: {
            type: 'integer',
            minimum: 0,
            description:
              'The storage quota in bytes (VAULT_STORAGE_QUOTA_MB_PER_USER). A write that would take vaultBytes past it is refused with 400, except a vault key rotation or re-seal; a write that adds no item or folder and makes none larger never is.',
          },
          settings: { $ref: '#/components/schemas/UserSettings' },
          createdAt: { type: 'string', format: 'date-time' },
          updatedAt: { type: 'string', format: 'date-time' },
        },
      },
      UserSettings: {
        type: 'object',
        properties: {
          backup: {
            type: 'object',
            readOnly: true,
            description:
              'Ignored if sent; change it through the /backup endpoints. The profile returns the backup schedule and state plus the backup wrapping key still sealed under the backup password (opaque ciphertext, returned so the browser can check a backup password locally). The replies to PUT /user/settings and PUT /backup/settings carry the stored subdocument instead, which also holds the vault key sealed under the backup key (`bwkEncryptedVaultKey`, `bwkVaultKeyIv`, `bwkVaultKeyTag`); every key field in it is ciphertext the account owner already holds. In every reply the recipients are `backupRecipients` (address, state, confirmation time, owner approval; never a confirmation nonce) and `backupEmails` is an empty array.',
            properties: {
              enabled: { type: 'boolean' },
              scheduleHour: { type: 'integer', minimum: 0, maximum: 23 },
              backupEmails: {
                type: 'array',
                deprecated: true,
                items: { type: 'string', format: 'email' },
                description:
                  'Deprecated: always an empty array. The recipients, and whether each has confirmed, are `backupRecipients`.',
              },
              backupRecipients: {
                type: 'array',
                items: { $ref: '#/components/schemas/BackupRecipient' },
                description:
                  'Where mailed backups go. Only `confirmed` addresses receive one; with no recipients at all, backups go to the account address.',
              },
              lastBackupAt: { type: 'string', format: 'date-time', nullable: true },
              lastBackupStatus: { type: 'string', nullable: true },
              isConfigured: { type: 'boolean' },
              encryptedBWK: { type: 'string' },
              bwkIv: { type: 'string' },
              bwkTag: { type: 'string' },
              bwkSalt: { type: 'string' },
              bwkEncryptedVaultKey: {
                type: 'string',
                description:
                  'The vault key sealed under the backup wrapping key (opaque ciphertext). A master password reset leaves it alone, so afterwards it may be the only copy of the PREVIOUS vault key: the browser opens it with the backup password to recover the entries the reset left unreadable. Absent when no copy is stored.',
              },
              bwkVaultKeyIv: { type: 'string' },
              bwkVaultKeyTag: { type: 'string' },
            },
          },
          autoLockTimeout: { type: 'integer', description: 'Idle minutes before lock (1-1440)' },
          lockOnHidden: {
            type: 'boolean',
            description: 'Also lock once the tab has been hidden for lockOnHiddenDelay minutes',
          },
          lockOnHiddenDelay: {
            type: 'integer',
            description: 'Minutes hidden before locking, when lockOnHidden is true (1-1440)',
          },
          clipboardClearTimeout: { type: 'integer', description: 'Seconds (5-300)' },
          defaultPasswordLength: {
            type: 'integer',
            description: `${String(MIN_PASSWORD_LENGTH)}-${String(MAX_PASSWORD_LENGTH)}`,
          },
          defaultPasswordOptions: {
            type: 'object',
            properties: {
              length: { type: 'integer' },
              uppercase: { type: 'boolean' },
              lowercase: { type: 'boolean' },
              numbers: { type: 'boolean' },
              symbols: { type: 'boolean' },
              excludeAmbiguous: { type: 'boolean' },
              minUppercase: {
                type: 'integer',
                description: `Minimum uppercase characters. Values above ${String(MAX_PASSWORD_CLASS_MINIMUM)} are clamped by the generator.`,
              },
              minLowercase: {
                type: 'integer',
                description: `Minimum lowercase characters. Values above ${String(MAX_PASSWORD_CLASS_MINIMUM)} are clamped by the generator.`,
              },
              minNumbers: {
                type: 'integer',
                description: `Minimum digits. Values above ${String(MAX_PASSWORD_CLASS_MINIMUM)} are clamped by the generator.`,
              },
              minSymbols: {
                type: 'integer',
                description: `Minimum symbols. Values above ${String(MAX_PASSWORD_CLASS_MINIMUM)} are clamped by the generator.`,
              },
            },
          },
          theme: { type: 'string', enum: ['light', 'dark', 'system'] },
          language: { type: 'string' },
          showReleaseNotes: {
            type: 'boolean',
            description:
              'Open the release notes by themselves on the first visit after the server is updated (default true). When false they stay one click away.',
          },
          notifications: {
            $ref: '#/components/schemas/SecurityNotificationPreferences',
          },
        },
      },
      SecurityNotificationPreferences: {
        type: 'object',
        additionalProperties: false,
        description: `Which security emails the account owner receives, one boolean per event (true = emailed, the default). In a request only the events named are changed. On PUT /user/settings, which takes no password, a critical event (${CRITICAL_SECURITY_NOTIFICATION_EVENTS.join(', ')}) may be turned on but not off: turning one off is refused with 400 and needs PUT /user/notifications with the master password. Two notices are always sent and are not preferences: an account deletion, and critical notices being turned off.`,
        properties: Object.fromEntries(
          SECURITY_NOTIFICATION_PREFERENCE_EVENTS.map((event) => [event, { type: 'boolean' }]),
        ),
      },
      UpdateNotificationPreferencesRequest: {
        type: 'object',
        required: ['authHash', 'notifications'],
        properties: {
          authHash: {
            type: 'string',
            maxLength: 100,
            description: 'The master-password proof, as at sign-in.',
          },
          notifications: { $ref: '#/components/schemas/SecurityNotificationPreferences' },
        },
      },
      ReleaseVersion: {
        type: 'string',
        maxLength: MAX_RELEASE_VERSION_LENGTH,
        pattern: '^(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})$',
        description: 'A release version, MAJOR.MINOR.PATCH, with no prefix or suffix.',
        example: '0.15.0',
      },
      ReleaseHighlight: {
        type: 'object',
        required: ['icon', 'title', 'body'],
        properties: {
          icon: {
            type: 'string',
            maxLength: MAX_RELEASE_WIRE_CODE_LENGTH,
            description: `One of: ${RELEASE_ICONS.join(', ')}. A client shows a neutral picture for a value it does not know, so the list may grow without breaking older clients.`,
          },
          title: {
            type: 'string',
            minLength: MIN_RELEASE_HIGHLIGHT_TITLE_LENGTH,
            maxLength: MAX_RELEASE_HIGHLIGHT_TITLE_LENGTH,
          },
          body: {
            type: 'string',
            minLength: MIN_RELEASE_TEXT_LENGTH,
            maxLength: MAX_RELEASE_TEXT_LENGTH,
          },
          audience: {
            type: 'string',
            enum: [...RELEASE_AUDIENCES],
            description:
              'Absent for everyone. `administrators` items are sent only to accounts in the update audience.',
          },
        },
      },
      ReleaseChange: {
        type: 'object',
        required: ['kind', 'text'],
        properties: {
          kind: {
            type: 'string',
            maxLength: MAX_RELEASE_WIRE_CODE_LENGTH,
            description: `One of: ${RELEASE_CHANGE_KINDS.join(', ')}. May grow; a client treats an unknown kind neutrally.`,
          },
          text: {
            type: 'string',
            minLength: MIN_RELEASE_TEXT_LENGTH,
            maxLength: MAX_RELEASE_TEXT_LENGTH,
          },
          audience: { type: 'string', enum: [...RELEASE_AUDIENCES] },
        },
      },
      ReleaseNote: {
        type: 'object',
        description: 'One release, as this caller may read it. Plain text throughout.',
        required: ['version', 'date', 'title', 'summary', 'highlights', 'changes', 'isNew'],
        properties: {
          version: { $ref: '#/components/schemas/ReleaseVersion' },
          date: {
            type: 'string',
            format: 'date',
            description: 'Release date (UTC), as in CHANGELOG.md.',
          },
          title: {
            type: 'string',
            minLength: MIN_RELEASE_TITLE_LENGTH,
            maxLength: MAX_RELEASE_TITLE_LENGTH,
          },
          summary: {
            type: 'string',
            minLength: MIN_RELEASE_SUMMARY_LENGTH,
            maxLength: MAX_RELEASE_SUMMARY_LENGTH,
          },
          highlights: {
            type: 'array',
            minItems: MIN_RELEASE_HIGHLIGHTS,
            maxItems: MAX_RELEASE_HIGHLIGHTS,
            items: { $ref: '#/components/schemas/ReleaseHighlight' },
          },
          changes: {
            type: 'array',
            minItems: MIN_RELEASE_CHANGES,
            maxItems: MAX_RELEASE_CHANGES,
            items: { $ref: '#/components/schemas/ReleaseChange' },
          },
          isNew: {
            type: 'boolean',
            description: 'Newer than the release notes this account last acknowledged.',
          },
        },
      },
      UpdateStatus: {
        type: 'object',
        description:
          'What the server last learned from GitHub about newer releases. Sent only to accounts in the update audience (UPDATE_NOTIFY_EMAILS, or every account when it is unset).',
        required: [
          'state',
          'latestVersion',
          'publishedAt',
          'releaseUrl',
          'lastCheckedAt',
          'lastSuccessAt',
          'canCheckNow',
        ],
        properties: {
          state: {
            type: 'string',
            maxLength: MAX_RELEASE_WIRE_CODE_LENGTH,
            description: `One of: ${UPDATE_STATES.join(', ')}. \`current\` requires a successful check within the last 72 hours; an older or absent success reads \`unknown\`.`,
          },
          latestVersion: {
            type: 'string',
            nullable: true,
            maxLength: MAX_RELEASE_VERSION_LENGTH,
            description: 'The newest release the last successful check found.',
          },
          publishedAt: { type: 'string', format: 'date-time', nullable: true },
          releaseUrl: {
            type: 'string',
            nullable: true,
            maxLength: MAX_RELEASE_URL_LENGTH,
            description: 'The release page, built by the server from its configuration.',
          },
          lastCheckedAt: { type: 'string', format: 'date-time', nullable: true },
          lastSuccessAt: { type: 'string', format: 'date-time', nullable: true },
          canCheckNow: { type: 'boolean', description: 'False while checks are turned off.' },
        },
      },
      ReleaseStatus: {
        type: 'object',
        required: ['version', 'releaseUrl', 'releaseNotes', 'update'],
        properties: {
          version: { $ref: '#/components/schemas/ReleaseVersion' },
          releaseUrl: {
            type: 'string',
            maxLength: MAX_RELEASE_URL_LENGTH,
            description: "The running version's release page.",
          },
          releaseNotes: {
            type: 'object',
            required: ['seenVersion', 'unseenCount', 'showOnUpdate'],
            properties: {
              seenVersion: { $ref: '#/components/schemas/ReleaseVersion' },
              unseenCount: { type: 'integer', minimum: 0 },
              showOnUpdate: { type: 'boolean', description: 'The showReleaseNotes setting.' },
            },
          },
          update: {
            // `type` beside `nullable`: OpenAPI 3.0.3 gives `nullable` no effect without it.
            type: 'object',
            allOf: [{ $ref: '#/components/schemas/UpdateStatus' }],
            nullable: true,
            description: 'Null for an account outside the update audience.',
          },
        },
      },
      ReleaseNotesList: {
        type: 'object',
        required: ['version', 'seenVersion', 'releases'],
        properties: {
          version: { $ref: '#/components/schemas/ReleaseVersion' },
          seenVersion: { $ref: '#/components/schemas/ReleaseVersion' },
          releases: {
            type: 'array',
            maxItems: MAX_RELEASE_NOTES_LISTED,
            description: 'Newest first.',
            items: { $ref: '#/components/schemas/ReleaseNote' },
          },
        },
      },
      MarkReleaseNotesSeenRequest: {
        type: 'object',
        required: ['version'],
        properties: {
          version: {
            allOf: [{ $ref: '#/components/schemas/ReleaseVersion' }],
            description:
              'The newest release whose notes were shown. A version newer than the server is stored as the server version; an older one than already stored changes nothing.',
          },
        },
      },
      ReleaseNotesSeen: {
        type: 'object',
        required: ['seenVersion', 'unseenCount'],
        properties: {
          seenVersion: { $ref: '#/components/schemas/ReleaseVersion' },
          unseenCount: { type: 'integer', minimum: 0 },
        },
      },
      UpdateCheckResult: {
        type: 'object',
        required: ['update', 'fetched'],
        properties: {
          update: { $ref: '#/components/schemas/UpdateStatus' },
          fetched: {
            type: 'boolean',
            description:
              'False when the answer came from the stored state: a check ran within the last five minutes, or one is running now.',
          },
        },
      },
      ChangePasswordRequest: {
        type: 'object',
        required: ['currentAuthHash', 'newAuthHash', 'newEncryptedVaultKey', 'newVaultKeyTag'],
        properties: {
          currentAuthHash: { type: 'string', minLength: 1, maxLength: 100 },
          newAuthHash: { type: 'string', minLength: 1, maxLength: 100 },
          ...NEW_VAULT_KEY_PROPERTIES,
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
          newPendingEncryptedVaultKey: {
            type: 'string',
            minLength: 1,
            maxLength: 200,
            description:
              "An interrupted vault key rotation's key, re-wrapped under the new master-encryption key. A crashed rotation leaves a second key on the account (reported by GET /user/profile as interruptedRotation), wrapped under the master-encryption key in force at the time, and every entry that rotation had already re-encrypted is readable only with it. Changing the master password replaces that master-encryption key, so a change that does not carry this across strands those entries for ever. Send the whole wrapper or none of it (its IV inside `newPendingVaultKeyBinding` when it is bound): the request is refused with 409 when the account has such a key and this is absent, and the fields are ignored for an account that has none.",
          },
          newPendingVaultKeyIv: { type: 'string', minLength: 1, maxLength: 24 },
          newPendingVaultKeyTag: { type: 'string', minLength: 1, maxLength: 32 },
          newPendingVaultKeyBinding: VAULT_KEY_BINDING_REQUEST,
        },
      },
      Setup2faRequest: {
        type: 'object',
        required: ['password'],
        properties: {
          password: { type: 'string', minLength: 1, maxLength: 500 },
        },
      },
      Verify2faRequest: {
        type: 'object',
        required: ['code'],
        properties: {
          code: { type: 'string', minLength: 6, maxLength: 6 },
        },
      },
      Disable2faRequest: {
        type: 'object',
        required: ['code'],
        properties: {
          code: { type: 'string', minLength: 6, maxLength: 16 },
          password: {
            type: 'string',
            minLength: 1,
            maxLength: 500,
            description:
              'The account password. The server REQUIRES it (a request without it is refused with 400); it is listed as optional here only until the next major version, since marking a request field required is a breaking change to this document.',
          },
        },
      },
      VerifyUnlockRequest: {
        type: 'object',
        required: ['authHash'],
        properties: {
          authHash: {
            type: 'string',
            minLength: 1,
            maxLength: 100,
            description:
              'The auth hash derived from the master password, never the password itself.',
          },
          vaultKeyFormat: VAULT_KEY_FORMAT_PROPERTY,
        },
      },
      VerifyUnlockResult: {
        type: 'object',
        description:
          "The account's current wrapped vault key, exactly as `GET /user/profile` reports it, and the generation it names. The client opens it with the master encryption key it just derived; a session that cached an older wrapper at sign-in uses this one instead and records its generation with it.",
        required: ['encryptedVaultKey', 'vaultKeyIv', 'vaultKeyTag', 'vaultKeyVersion'],
        properties: {
          encryptedVaultKey: { type: 'string', minLength: 1, maxLength: 200 },
          vaultKeyIv: { type: 'string', minLength: 1, maxLength: 24 },
          vaultKeyTag: { type: 'string', minLength: 1, maxLength: 32 },
          vaultKeyBinding: VAULT_KEY_BINDING_ANSWER,
          vaultKeyVersion: {
            type: 'integer',
            minimum: 0,
            description:
              'The vault-key generation the wrapper above is. `0` for an account that has never rotated.',
          },
        },
      },
      ReauthenticateWithCodeRequest: {
        type: 'object',
        required: ['password'],
        properties: {
          password: { type: 'string', minLength: 1, maxLength: 500 },
          code: {
            type: 'string',
            minLength: 6,
            maxLength: 16,
            pattern: '^[a-zA-Z0-9]+$',
            description:
              'A current TOTP or unused backup code. Optional in the schema; required by the handler whenever two-factor authentication is enabled.',
          },
        },
      },
      PublicConfig: {
        type: 'object',
        required: ['fileEncryption'],
        properties: {
          fileEncryption: {
            type: 'object',
            required: ['maxSizeMB'],
            properties: { maxSizeMB: { type: 'integer' } },
          },
          documents: {
            type: 'object',
            description:
              'Absent from a server older than the document store; `enabled: false` when no object storage is configured; otherwise the limits the browser enforces before it encrypts.',
            required: ['enabled'],
            properties: {
              enabled: { type: 'boolean' },
              maxSizeMB: { type: 'integer' },
              chunkPlaintextBytes: { type: 'integer' },
              maxDocuments: { type: 'integer' },
              quotaMB: { type: 'integer' },
              allowedExtensions: {
                type: 'array',
                items: { type: 'string' },
                description: 'Advisory: the server receives ciphertext and never sees a filename.',
              },
            },
          },
          registration: {
            type: 'object',
            description:
              'Who may register (REGISTRATION_MODE): `open`, `invite` (an invitation minted for the address is required) or `closed`. Absent from an older server. The domain allowlist is not published.',
            required: ['mode'],
            properties: {
              mode: { type: 'string', enum: ['open', 'invite', 'closed'] },
            },
          },
          vault: {
            type: 'object',
            description:
              'The custom-field limit (CUSTOM_FIELDS_LIMIT) the item editor and every import apply. Advisory: custom fields are inside the encrypted item data, so the server cannot count them. Absent from an older server, which a client reads as the default of 30.',
            required: ['customFieldsLimit'],
            properties: {
              customFieldsLimit: { type: 'integer', minimum: 1, maximum: 100 },
            },
          },
        },
      },
      SessionInfo: {
        type: 'object',
        properties: {
          _id: { type: 'string' },
          deviceInfo: {
            type: 'object',
            properties: {
              userAgent: { type: 'string' },
              ip: { type: 'string' },
              fingerprint: { type: 'string' },
            },
          },
          createdAt: { type: 'string', format: 'date-time' },
          expiresAt: { type: 'string', format: 'date-time' },
          current: { type: 'boolean' },
        },
      },
      TrustedDeviceInfo: {
        type: 'object',
        description:
          'A device allowed to skip the 2FA step at login. The server-only SHA-256 token hash is never included.',
        properties: {
          _id: { type: 'string' },
          deviceInfo: {
            type: 'object',
            properties: {
              userAgent: { type: 'string' },
              ip: { type: 'string' },
              fingerprint: { type: 'string' },
            },
          },
          createdAt: { type: 'string', format: 'date-time' },
          lastUsedAt: { type: 'string', format: 'date-time' },
          expiresAt: { type: 'string', format: 'date-time' },
        },
      },
      AuditLogEntry: {
        type: 'object',
        properties: {
          _id: { type: 'string' },
          action: { type: 'string' },
          metadata: {
            type: 'object',
            additionalProperties: true,
            description:
              "Per action. `token_reuse_detected` (a refresh token presented again after it was rotated, so its family, every trusted device and every device proof were revoked): `familyIdHash` (the first 16 hex characters of the SHA-256 of the revoked family id, never the id or any token), `sessionsRevoked` and `trustedDevicesRevoked` (what this detection revoked; a second replay racing it may have revoked some first) and `revokedDeviceInfo` (`userAgent`, `ip`: the browser the family was issued to; the row's own `ipAddress` and `userAgent` are those of the request that replayed the token). `session_revoke` (log out everywhere) carries `sessionsRevoked` and `trustedDevicesRevoked`, or only `via: 'cli'` when the operator ended the account's sessions with the `end-sessions` command; `password_change` with `method` `reset` carries `trustedDevicesRevoked`. `backup_restored` carries what was restored and skipped and, when anything was reported, `itemSkipCounts` and `folderSkipCounts`: how many entries for each `reason` of the restore's answer (`trashed_auto_restored` is counted there too, although such an item was restored); an entry written by an earlier version held lists instead, which are left out. Details that would take more than 8,192 bytes are replaced by `truncated: true` and, where the entry names them, `itemId`, `folderId` and `contentChanged`.",
          },
          ipAddress: { type: 'string' },
          userAgent: { type: 'string' },
          timestamp: { type: 'string', format: 'date-time' },
          count: {
            type: 'integer',
            minimum: 1,
            description:
              'How many events the row stands for: 1, except for a coalesced row. `login_failed` with `metadata.reason` `locked` counts every sign-in attempt made during a password lockout within one minute (its timestamp is the first attempt). `item_update` and `folder_update` with `metadata.contentChanged` `false`, and `folder_reorder`, count an uninterrupted run of identical edits of one item or folder from one address and user agent, each within a minute of the last (its timestamp is the latest edit). Rows written before the field existed omit it (read as 1).',
          },
        },
      },

      // -- Tools schemas --
      CheckBreachRequest: {
        type: 'object',
        required: ['hashPrefix'],
        properties: {
          hashPrefix: {
            type: 'string',
            minLength: 5,
            maxLength: 5,
            description: 'First 5 hex chars of SHA-1 hash (k-anonymity)',
          },
        },
      },
      CheckBreachBatchRequest: {
        type: 'object',
        required: ['hashPrefixes'],
        properties: {
          hashPrefixes: {
            type: 'array',
            minItems: 1,
            maxItems: HIBP_BATCH_MAX_PREFIXES,
            items: {
              type: 'string',
              minLength: 5,
              maxLength: 5,
            },
            description:
              'Deduplicated 5-char SHA-1 prefixes of the caller’s unique passwords (k-anonymity). Only prefixes are sent; the full hash never leaves the client.',
          },
        },
      },
      ImportPasswordHistoryEntry: {
        type: 'object',
        required: ['encryptedPassword', 'iv', 'tag', 'changedAt'],
        properties: {
          encryptedPassword: {
            type: 'string',
            minLength: 1,
            maxLength: MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH,
          },
          iv: { type: 'string', minLength: 1, maxLength: 24 },
          tag: { type: 'string', minLength: 1, maxLength: 32 },
          changedAt: { type: 'string', format: 'date-time' },
        },
      },
      ImportInsertItem: {
        type: 'object',
        required: [
          'itemType',
          'encryptedName',
          'nameIv',
          'nameTag',
          'encryptedData',
          'dataIv',
          'dataTag',
        ],
        properties: {
          itemType: {
            type: 'string',
            enum: ['login', 'card', 'identity', 'note', 'secret'],
          },
          encryptedName: { type: 'string', minLength: 1, maxLength: 1000 },
          nameIv: { type: 'string', minLength: 1, maxLength: 24 },
          nameTag: { type: 'string', minLength: 1, maxLength: 32 },
          encryptedData: { type: 'string', minLength: 1, maxLength: 500000 },
          dataIv: { type: 'string', minLength: 1, maxLength: 24 },
          dataTag: { type: 'string', minLength: 1, maxLength: 32 },
          searchHash: IGNORED_SEARCH_HASH_PROPERTY,
          idNonce: {
            ...ID_NONCE_PROPERTY,
            description: `${ID_NONCE_PROPERTY.description} Two inserts in one request may not name the same nonce.`,
          },
          tags: {
            type: 'array',
            items: { type: 'string', minLength: 1, maxLength: 50 },
            maxItems: 20,
            default: [],
            description:
              'Each tag is trimmed before its length is checked, so a whitespace-only tag is rejected.',
          },
          favorite: { type: 'boolean', default: false },
          folderId: {
            type: 'string',
            pattern: '^[0-9a-fA-F]{24}$',
            description: 'ObjectId; stripped when not owned by you.',
          },
          passwordHistory: {
            type: 'array',
            maxItems: 10,
            items: { $ref: '#/components/schemas/ImportPasswordHistoryEntry' },
            description:
              "Preserves an item's previous passwords when it is recreated from a native H-Vault export.",
          },
        },
      },
      ImportUpdateItem: {
        type: 'object',
        required: [
          'id',
          'encryptedName',
          'nameIv',
          'nameTag',
          'encryptedData',
          'dataIv',
          'dataTag',
        ],
        properties: {
          id: {
            type: 'string',
            pattern: '^[0-9a-fA-F]{24}$',
            description: 'ObjectId of the LIVE item of yours this operation replaces.',
          },
          encryptedName: { type: 'string', minLength: 1, maxLength: 1000 },
          nameIv: { type: 'string', minLength: 1, maxLength: 24 },
          nameTag: { type: 'string', minLength: 1, maxLength: 32 },
          encryptedData: { type: 'string', minLength: 1, maxLength: 500000 },
          dataIv: { type: 'string', minLength: 1, maxLength: 24 },
          dataTag: { type: 'string', minLength: 1, maxLength: 32 },
          searchHash: IGNORED_SEARCH_HASH_PROPERTY,
          passwordHistory: {
            type: 'array',
            maxItems: 10,
            items: { $ref: '#/components/schemas/ImportPasswordHistoryEntry' },
            description: "The replaced password, prepended to the item's history.",
          },
        },
        description:
          'Content only: an update deliberately cannot carry tags, favorite, folderId or itemType, so an import can never reorganize or retype an existing vault.',
      },
      ImportRequest: {
        type: 'object',
        required: ['format', 'operations'],
        properties: {
          format: {
            type: 'string',
            enum: [
              'bitwarden',
              'lastpass',
              'keepass',
              'chrome',
              'firefox',
              'onepassword',
              'csv',
              'json',
            ],
            description:
              'Source the items originated from (audit metadata only). All parsing and encryption happen client-side; the server receives already-encrypted native items regardless of format.',
          },
          operations: {
            type: 'object',
            description:
              'The explicit work to perform. `inserts.length + updates.length` must be between 1 and 10,000; a large import is split into several sequential requests by the client, which cannot change the outcome.',
            properties: {
              inserts: {
                type: 'array',
                default: [],
                maxItems: MAX_IMPORT_ITEMS,
                items: { $ref: '#/components/schemas/ImportInsertItem' },
              },
              updates: {
                type: 'array',
                default: [],
                maxItems: MAX_IMPORT_ITEMS,
                items: { $ref: '#/components/schemas/ImportUpdateItem' },
              },
            },
          },
          conflictStrategy: {
            type: 'string',
            enum: ['skip', 'overwrite', 'keep_both'],
            default: 'skip',
            description:
              'Audit metadata only. The server performs NO matching: the match key for a login is its site and username, both of which live inside the encrypted blob, so conflict resolution happens client-side and arrives here already decided.',
          },
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },

      // -- Backup schemas --
      BackupSetupRequest: {
        type: 'object',
        required: ['encryptedBWK', 'bwkIv', 'bwkTag', 'bwkSalt'],
        description:
          'The optional `bwkEncryptedVaultKey`, `bwkVaultKeyIv` and `bwkVaultKeyTag` are the vault key sealed under the backup key, the copy a restore into ANOTHER account opens; send all three or none.',
        properties: {
          authHash: {
            type: 'string',
            minLength: 1,
            maxLength: 100,
            description:
              'REQUIRED by the server (400 when absent; listed as optional only because this document once omitted it): the auth hash of the master password, re-checked before anything is stored (401 when wrong).',
          },
          encryptedBWK: { type: 'string', minLength: 1, maxLength: 500 },
          bwkIv: { type: 'string', minLength: 1, maxLength: 24 },
          bwkTag: { type: 'string', minLength: 1, maxLength: 32 },
          bwkSalt: { type: 'string', minLength: 1, maxLength: 64 },
          bwkEncryptedVaultKey: { type: 'string', minLength: 1, maxLength: 500 },
          bwkVaultKeyIv: { type: 'string', minLength: 1, maxLength: 24 },
          bwkVaultKeyTag: { type: 'string', minLength: 1, maxLength: 32 },
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },
      BackupSettingsRequest: {
        type: 'object',
        properties: {
          enabled: { type: 'boolean' },
          scheduleHour: { type: 'integer', minimum: 0, maximum: 23 },
          backupEmails: {
            type: 'array',
            deprecated: true,
            items: { type: 'string', format: 'email', maxLength: 254 },
            maxItems: 10,
            description:
              'REFUSED: a body carrying this field is answered 400 and nothing in it is stored. Recipients are changed with PUT /backup/recipients, which requires the master password.',
          },
        },
      },
      BackupRecipient: {
        type: 'object',
        required: ['email', 'state', 'confirmedAt', 'approved'],
        properties: {
          email: { type: 'string', format: 'email' },
          state: {
            type: 'string',
            enum: ['pending', 'confirmed', 'suspended'],
            description:
              '`confirmed`: receives backups (it followed its confirmation link, or it is the account address). `pending`: waiting for the address to confirm, or, when `approved` is false, for the owner to approve it. `suspended`: a password reset, a password change or "log out everywhere" happened since; waits for the owner to approve the list again.',
          },
          confirmedAt: { type: 'string', format: 'date-time', nullable: true },
          approved: {
            type: 'boolean',
            description:
              'Whether the owner approved this address with the master password since it last changed state.',
          },
        },
      },
      BackupRecipientsRequest: {
        type: 'object',
        required: ['authHash', 'backupEmails'],
        properties: {
          authHash: {
            type: 'string',
            minLength: 1,
            maxLength: 100,
            description:
              'The auth hash of the master password, re-checked before anything is stored.',
          },
          backupEmails: {
            type: 'array',
            items: { type: 'string', format: 'email', maxLength: 254 },
            maxItems: 10,
            description:
              'The whole list. Addresses left out are removed; duplicates are stored once.',
          },
        },
      },
      BackupRecipientsResponse: {
        type: 'object',
        required: ['recipients', 'confirmationsSent', 'confirmationsPending'],
        properties: {
          recipients: { type: 'array', items: { $ref: '#/components/schemas/BackupRecipient' } },
          confirmationsSent: { type: 'integer', minimum: 0 },
          confirmationsPending: {
            type: 'integer',
            minimum: 0,
            description:
              'Confirmation emails still owed (the daily email limit, the mail relay, or email not configured); the server sends them hourly.',
          },
        },
      },
      ConfirmBackupRecipientRequest: {
        type: 'object',
        required: ['token'],
        properties: {
          token: { type: 'string', minLength: 1, maxLength: 2000 },
        },
      },
      BackupChangePasswordRequest: {
        type: 'object',
        required: ['newEncryptedBWK', 'newBwkIv', 'newBwkTag', 'newBwkSalt'],
        description:
          'The optional `newBwkEncryptedVaultKey`, `newBwkVaultKeyIv` and `newBwkVaultKeyTag` re-seal the vault key under the new backup key, for a restore into another account; send all three or none.',
        properties: {
          password: {
            type: 'string',
            minLength: 1,
            maxLength: 500,
            description:
              'REQUIRED by the server (400 when absent; listed as optional only because this document once omitted it). Despite its name it carries the auth hash of the master password, not the backup password, and is re-checked before anything is stored (401 when wrong).',
          },
          newEncryptedBWK: { type: 'string', minLength: 1, maxLength: 500 },
          newBwkIv: { type: 'string', minLength: 1, maxLength: 24 },
          newBwkTag: { type: 'string', minLength: 1, maxLength: 32 },
          newBwkSalt: { type: 'string', minLength: 1, maxLength: 64 },
          newBwkEncryptedVaultKey: { type: 'string', minLength: 1, maxLength: 500 },
          newBwkVaultKeyIv: { type: 'string', minLength: 1, maxLength: 24 },
          newBwkVaultKeyTag: { type: 'string', minLength: 1, maxLength: 32 },
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },
      RestoreBackupRequest: {
        type: 'object',
        required: ['data'],
        properties: {
          conflictStrategy: {
            type: 'string',
            enum: ['skip', 'overwrite', 'keep_both'],
            default: 'skip',
          },
          data: {
            type: 'string',
            minLength: 1,
            maxLength: 26214400,
            description: `Backup file contents (max 25 MB): a JSON object with \`items\`, \`folders\` or both, each an array of objects, at most ${String(MAX_IMPORT_ITEMS)} entries in total, ${String(MAX_ITEMS_PER_USER)} items and ${String(MAX_FOLDERS_PER_USER)} folders. Anything else is refused with 400 before the restore takes any lock.`,
          },
          vaultKeyVersion: VAULT_KEY_VERSION_PROPERTY,
        },
      },
      BackupLogEntry: {
        type: 'object',
        properties: {
          _id: { type: 'string' },
          status: { type: 'string', enum: ['success', 'failed'] },
          fileSizeBytes: { type: 'integer' },
          itemCount: { type: 'integer' },
          errorMessage: { type: 'string' },
          sentTo: { type: 'array', items: { type: 'string' } },
          timestamp: { type: 'string', format: 'date-time' },
        },
      },

      // -- Document store --
      //
      // The upload shapes, plus the committed document row — which first crosses
      // the wire from the completion endpoint, so it is documented here rather
      // than waiting for the read endpoints that also return it.
      InitDocumentUploadRequest: {
        type: 'object',
        description:
          'Opens a transfer. The document key (DEK) is already wrapped under a key derived from the vault key and bound to the upload id; the salt and nonce prefix are the plaintext framing parameters of the stored container. chunkPlaintextBytes, vaultKeyVersion and the storage key are assigned by the server and are ignored if sent.',
        required: [
          'encryptedDek',
          'dekIv',
          'dekTag',
          'streamSalt',
          'noncePrefix',
          'declaredPlaintextBytes',
          'declaredChunkCount',
        ],
        properties: {
          encryptedDek: {
            type: 'string',
            maxLength: 200,
            description: 'The 256-bit document key, AES-256-GCM wrapped, base64.',
            example: 'ZGVrLWNpcGhlcnRleHQtYmFzZTY0',
          },
          dekIv: { type: 'string', maxLength: 24, example: 'ZGVrLWl2LWJhc2U2NA==' },
          dekTag: { type: 'string', maxLength: 32, example: 'ZGVrLXRhZy1iYXNlNjQ=' },
          streamSalt: {
            type: 'string',
            description:
              'HKDF salt for the stream and metadata keys: 32 random bytes, padded base64.',
            example: 'c3RyZWFtLXNhbHQtZXhhY3RseS0zMi1ieXRlcy0hIQ==',
          },
          noncePrefix: {
            type: 'string',
            description:
              'First 7 bytes of every segment nonce, padded base64. The remaining 5 bytes are the segment index and the last-segment flag.',
            example: 'AQIDBAUGBw==',
          },
          declaredPlaintextBytes: {
            type: 'integer',
            minimum: 0,
            description:
              'Plaintext size the client intends to send. Refused above the operator size cap.',
            example: DOCUMENT_PLAINTEXT_CHUNK_BYTES + 1,
          },
          declaredChunkCount: {
            type: 'integer',
            minimum: 1,
            description:
              'Must equal ceil(declaredPlaintextBytes / the server chunk size), and at least 1 — a zero-byte document is still one segment.',
            example: 2,
          },
          folderId: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c0' },
        },
      },
      InitDocumentUploadResponse: {
        type: 'object',
        required: ['uploadId', 'vaultKeyVersion', 'chunkPlaintextBytes'],
        properties: {
          uploadId: {
            type: 'string',
            description:
              'The FUTURE document id, minted here because it is bound into the key derivation before the first byte is sealed.',
            example: '66c0f1a2b3c4d5e6f7a8b9c0',
          },
          vaultKeyVersion: {
            type: 'integer',
            minimum: 0,
            description:
              "The account's vault-key generation as it stood when this transfer opened. Informational: the completion checks the number the CLIENT sends against the account's current one, not this echo, because only the client knows which key it actually wrapped with.",
            example: 0,
          },
          chunkPlaintextBytes: {
            type: 'integer',
            description:
              'Plaintext one segment holds. Server-chosen; the client frames its segments to it.',
            example: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
          },
        },
      },
      DocumentUploadResponse: {
        type: 'object',
        description:
          'A transfer in progress. It deliberately carries no wrapped key, no storage key and no engine handle: the client holds the document key in memory for the life of the upload.',
        required: [
          '_id',
          'streamSalt',
          'noncePrefix',
          'declaredPlaintextBytes',
          'declaredChunkCount',
          'chunkPlaintextBytes',
          'vaultKeyVersion',
          'parts',
          'receivedBytes',
          'createdAt',
          'expiresAt',
        ],
        properties: {
          _id: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c0' },
          folderId: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c1' },
          streamSalt: { type: 'string', example: 'c3RyZWFtLXNhbHQtZXhhY3RseS0zMi1ieXRlcy0hIQ==' },
          noncePrefix: { type: 'string', example: 'AQIDBAUGBw==' },
          declaredPlaintextBytes: { type: 'integer', example: DOCUMENT_PLAINTEXT_CHUNK_BYTES + 1 },
          declaredChunkCount: { type: 'integer', example: 2 },
          chunkPlaintextBytes: { type: 'integer', example: DOCUMENT_PLAINTEXT_CHUNK_BYTES },
          vaultKeyVersion: { type: 'integer', example: 0 },
          parts: {
            type: 'array',
            description:
              'The parts the server already holds, so a resumed transfer sends only what is missing.',
            items: {
              type: 'object',
              required: ['partNumber', 'bytes'],
              properties: {
                partNumber: { type: 'integer', minimum: 1, example: 1 },
                bytes: { type: 'integer', example: DOCUMENT_CIPHERTEXT_CHUNK_BYTES },
              },
            },
          },
          receivedBytes: { type: 'integer', example: DOCUMENT_CIPHERTEXT_CHUNK_BYTES },
          createdAt: { type: 'string', format: 'date-time' },
          expiresAt: {
            type: 'string',
            format: 'date-time',
            description:
              'Set once at init and never slid forward. Past it the transfer can no longer accept a part, and the staging row is removed by a TTL index — which deletes the row ONLY, not the stored parts.',
          },
        },
      },

      CompleteDocumentUploadRequest: {
        type: 'object',
        description:
          'Turns a finished transfer into a document. The wrapped document key is sent a SECOND time here, and that is what makes a mid-transfer vault-key rotation cost one request instead of the whole file: on a 409 the browser rewraps the key it still holds and retries this request alone. The sizes of the document are NOT in this body — the server derives them from the parts the storage engine reports and refuses anything the client claims about them.',
        required: [
          'encryptedMeta',
          'metaIv',
          'metaTag',
          'encryptedDek',
          'dekIv',
          'dekTag',
          'vaultKeyVersion',
        ],
        properties: {
          encryptedMeta: {
            type: 'string',
            maxLength: MAX_ENCRYPTED_DOCUMENT_META_LENGTH,
            description:
              'The sealed metadata blob: filename, MIME type, extension, size, content digest, tags and note, encrypted under a key derived from the document key. The server never sees any of it.',
            example: 'ZG9jdW1lbnQtbWV0YWRhdGEtY2lwaGVydGV4dA==',
          },
          metaIv: { type: 'string', maxLength: 24, example: 'bWV0YS1pdi1iYXNlNjQ=' },
          metaTag: { type: 'string', maxLength: 32, example: 'bWV0YS10YWctYmFzZTY0' },
          encryptedDek: {
            type: 'string',
            maxLength: 200,
            description:
              'The wrapped document key, under the vault key named by vaultKeyVersion. Taken from HERE rather than from the copy recorded at init.',
            example: 'ZGVrLWNpcGhlcnRleHQtYmFzZTY0',
          },
          dekIv: { type: 'string', maxLength: 24, example: 'ZGVrLWl2LWJhc2U2NA==' },
          dekTag: { type: 'string', maxLength: 32, example: 'ZGVrLXRhZy1iYXNlNjQ=' },
          vaultKeyVersion: {
            type: 'integer',
            minimum: 0,
            description:
              "The vault-key version the wrapped key above was produced under — the number this session received alongside the wrapped vault key it signed in with, NOT the one echoed by init. Refused with 409, carrying the current version, when it is not the account's current one; the client then rewraps and retries this request alone.",
            example: 0,
          },
        },
      },
      UpdateDocumentRequest: {
        type: 'object',
        description:
          "Everything a stored document may be changed to. CONTENT IS IMMUTABLE AFTER UPLOAD: a segment is never rewritten, which is what guarantees a nonce is never reused under the stream key, so this body cannot reach a framing field, the wrapped document key or the storage key — replacing a document's bytes means uploading a new document. The three metadata fields move together or not at all, because they are one seal. Every field is optional and a body naming none of them is answered with the row as it stands.",
        properties: {
          encryptedMeta: {
            type: 'string',
            maxLength: MAX_ENCRYPTED_DOCUMENT_META_LENGTH,
            description:
              'The re-sealed metadata blob — a rename, a retag or an edited note. Sealed under a key derived from the document key, which a vault-key rotation does not change, which is why this endpoint is not refused during one.',
            example: 'cmVuYW1lZC1tZXRhZGF0YS1jaXBoZXJ0ZXh0',
          },
          metaIv: {
            type: 'string',
            maxLength: 24,
            description:
              'A FRESHLY RANDOM IV for every re-seal. The metadata key is fixed for a document’s whole life while the blob is mutable, so this is the one value in the design that must never repeat; the browser generates it and never accepts one from a caller.',
            example: 'bmV3LW1ldGEtaXYtYmFzZTY0',
          },
          metaTag: { type: 'string', maxLength: 32, example: 'bmV3LW1ldGEtdGFnLWJhc2U2NA==' },
          favorite: { type: 'boolean', example: true },
          folderId: {
            type: 'string',
            nullable: true,
            description:
              'An owned folder id, or null to remove the document from its folder. A folder belonging to another account is answered with 404, not 403, so folders cannot be enumerated.',
            example: '66c0f1a2b3c4d5e6f7a8b9c1',
          },
        },
      },
      DocumentResponse: {
        type: 'object',
        description:
          'A committed document. Everything the server can read about it is here; the filename, type, tags, note and content digest are inside encryptedMeta. The storage key and the owner are stripped from every response. The three sizes are derived server-side from the parts the storage engine reported and satisfy two identities the client re-checks: chunkCount is ceil(plaintextBytes / chunkPlaintextBytes) and at least 1, and ciphertextBytes is plaintextBytes plus one authentication tag per segment.',
        required: [
          '_id',
          'favorite',
          'encryptedDek',
          'dekIv',
          'dekTag',
          'streamSalt',
          'noncePrefix',
          'encryptedMeta',
          'metaIv',
          'metaTag',
          'chunkPlaintextBytes',
          'chunkCount',
          'ciphertextBytes',
          'plaintextBytes',
          'createdAt',
          'updatedAt',
        ],
        properties: {
          _id: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c0' },
          folderId: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c1' },
          favorite: { type: 'boolean', example: false },
          encryptedDek: { type: 'string', example: 'ZGVrLWNpcGhlcnRleHQtYmFzZTY0' },
          dekIv: { type: 'string', example: 'ZGVrLWl2LWJhc2U2NA==' },
          dekTag: { type: 'string', example: 'ZGVrLXRhZy1iYXNlNjQ=' },
          streamSalt: { type: 'string', example: 'c3RyZWFtLXNhbHQtZXhhY3RseS0zMi1ieXRlcy0hIQ==' },
          noncePrefix: { type: 'string', example: 'AQIDBAUGBw==' },
          encryptedMeta: { type: 'string', example: 'ZG9jdW1lbnQtbWV0YWRhdGEtY2lwaGVydGV4dA==' },
          metaIv: { type: 'string', example: 'bWV0YS1pdi1iYXNlNjQ=' },
          metaTag: { type: 'string', example: 'bWV0YS10YWctYmFzZTY0' },
          chunkPlaintextBytes: {
            type: 'integer',
            description:
              'Read from the ROW and never from the server constant, so changing that constant cannot re-frame a document that already exists.',
            example: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
          },
          chunkCount: { type: 'integer', minimum: 1, example: 2 },
          ciphertextBytes: { type: 'integer', example: DOCUMENT_PLAINTEXT_CHUNK_BYTES + 33 },
          plaintextBytes: { type: 'integer', example: DOCUMENT_PLAINTEXT_CHUNK_BYTES + 1 },
          purgePending: {
            type: 'boolean',
            description:
              'Present only between the object delete and the row delete of a permanent purge, so a crash between the two leaves a marker the collector finishes.',
          },
          deletedAt: { type: 'string', format: 'date-time' },
          createdAt: { type: 'string', format: 'date-time' },
          updatedAt: { type: 'string', format: 'date-time' },
        },
      },
      DocumentUsageResponse: {
        type: 'object',
        description:
          'What this account has stored and what it may store. Trashed documents are counted in both measurements, because they still occupy their objects in the bucket and both caps are enforced that way; the UI says so rather than letting a user assume a deletion failed. The two limits are reported alongside the measurements because an operator can change either at a restart.',
        required: ['documentCount', 'usedBytes', 'quotaBytes', 'maxDocumentSizeBytes'],
        properties: {
          documentCount: { type: 'integer', minimum: 0, example: 42 },
          usedBytes: {
            type: 'integer',
            minimum: 0,
            description: 'Plaintext bytes, summed over every document including trashed ones.',
            example: 734003200,
          },
          quotaBytes: {
            type: 'integer',
            minimum: 1,
            description: 'DOCUMENT_STORAGE_QUOTA_MB_PER_USER, in bytes.',
            example: 2147483648,
          },
          maxDocumentSizeBytes: {
            type: 'integer',
            minimum: 1,
            description: 'MAX_DOCUMENT_SIZE_MB, in bytes.',
            example: 104857600,
          },
        },
      },

      // -- Health --
      HealthResponse: {
        type: 'object',
        properties: {
          status: { type: 'string', enum: ['ok', 'error'] },
          uptime: {
            type: 'number',
            description:
              'Never sent. /health answers with the same fields in every mode; uptime is on /metrics.',
          },
          version: {
            type: 'string',
            description:
              'Never sent. No unauthenticated response names the running version; signed-in accounts read it from /releases/status.',
          },
          timestamp: { type: 'string', format: 'date-time' },
          database: { type: 'string', enum: ['connected', 'disconnected'] },
        },
      },
    },

    // -----------------------------------------------------------------------
    // Reusable response references
    // -----------------------------------------------------------------------
    responses: {
      Unauthorized: errorResponse('Missing or invalid authentication token'),
      Forbidden: errorResponse('CSRF token invalid or insufficient permissions'),
      NotFound: errorResponse('Requested resource not found'),
      RateLimited: errorResponse('Rate limit exceeded'),
      ValidationError: errorResponse(
        'Request body failed schema validation. Refused the same way on every route, before validation runs: a JSON body nested more than 32 levels deep or holding too many objects, arrays or values, and a body field or query parameter named by a number.',
      ),
      Acknowledged: successResponse(
        'The operation succeeded and returns no payload beyond the acknowledgement',
      ),
      StorageUnavailable: errorResponse(
        'The document store is not available on this deployment because no object storage is configured. In production the body is redacted to its status text, so a client determines availability from GET /config rather than from this response.',
      ),
    },
  },

  // ---------------------------------------------------------------------------
  // Paths
  // ---------------------------------------------------------------------------
  paths: {
    // -- Documents --
    //
    // Every route here sits behind `authenticate` AND a storage guard that answers
    // 503 where the operator has configured no object storage, so 503 is a
    // documented outcome of every one of them rather than an error condition.
    '/documents': {
      get: {
        operationId: 'listDocuments',
        tags: ['Documents'],
        summary: 'List documents',
        description:
          "The caller's own documents that are not in the trash, paginated. The server cannot sort by name — the name lives inside encryptedMeta and it never sees it — so the sort keys are the three columns it does hold, and the document id breaks ties so that skip/limit pagination has a total order and a row cannot slip across a page boundary between two requests. " +
          LIST_PAGE_SENDING,
        security: [{ bearerAuth: [] }],
        parameters: [
          ...LIST_PAGE_PARAMS,
          {
            name: 'folderId',
            in: 'query',
            description:
              'Return only the documents in this owned folder. A folder belonging to another account simply matches nothing.',
            schema: { type: 'string', example: '66c0f1a2b3c4d5e6f7a8b9c1' },
          },
          {
            name: 'favorite',
            in: 'query',
            description: 'Return only favorites when true.',
            schema: { type: 'boolean', example: true },
          },
          {
            name: 'sortBy',
            in: 'query',
            description:
              'One of the three columns the server can actually read. There is no name sort: the name is inside encryptedMeta and the server never sees it, so a client that wants alphabetical order sorts the decrypted page itself.',
            schema: {
              type: 'string',
              enum: ['createdAt', 'updatedAt', 'favorite'],
              default: 'updatedAt',
            },
          },
          DOCUMENT_SORT_ORDER_PARAM,
        ],
        responses: {
          200: pageEnvelope('Paginated documents', '#/components/schemas/DocumentResponse'),
          ...DOCUMENT_INPUT_ERRORS,
          503: DOCUMENT_LIST_BUSY,
        },
      },
    },
    '/documents/trash': {
      get: {
        operationId: 'listDocumentTrash',
        tags: ['Documents'],
        summary: 'List trashed documents',
        description:
          'Documents this account has moved to the trash, paginated and sorted by deletion time by default. A trashed document still occupies its object in the bucket and still counts against the storage quota reported by GET /documents/usage, so recovering that space needs a permanent delete rather than a trash. ' +
          LIST_PAGE_SENDING,
        security: [{ bearerAuth: [] }],
        parameters: [
          ...LIST_PAGE_PARAMS,
          {
            name: 'sortBy',
            in: 'query',
            description:
              'Defaults to the deletion time, because the trash is read newest-deleted-first; the other two are the same columns the active list offers.',
            schema: {
              type: 'string',
              enum: ['deletedAt', 'createdAt', 'updatedAt'],
              default: 'deletedAt',
            },
          },
          DOCUMENT_SORT_ORDER_PARAM,
        ],
        responses: {
          200: pageEnvelope('Paginated trashed documents', '#/components/schemas/DocumentResponse'),
          ...DOCUMENT_INPUT_ERRORS,
          503: DOCUMENT_LIST_BUSY,
        },
      },
    },
    '/documents/usage': {
      get: {
        operationId: 'getDocumentUsage',
        tags: ['Documents'],
        summary: 'Storage usage and limits',
        description:
          'The document count and plaintext bytes this account holds, alongside the per-user quota and the per-document size cap the operator configured. Both measurements include trashed documents, because both caps are enforced that way and a usage figure smaller than the one an upload is refused against would be an explanation the user cannot see.',
        security: [{ bearerAuth: [] }],
        responses: {
          200: jsonEnvelope('Usage and limits', {
            $ref: '#/components/schemas/DocumentUsageResponse',
          }),
          ...DOCUMENT_BASE_ERRORS,
        },
      },
    },
    '/documents/uploads': {
      get: {
        operationId: 'listDocumentUploads',
        tags: ['Documents'],
        summary: 'List transfers in progress',
        description:
          "The caller's own staging uploads, newest first, each with the parts the server already holds. Expired rows are included on purpose: they can no longer accept a part, and listing them is how a user finds one to cancel.",
        security: [{ bearerAuth: [] }],
        responses: {
          200: jsonEnvelope('Transfers in progress', {
            type: 'array',
            items: { $ref: '#/components/schemas/DocumentUploadResponse' },
          }),
          ...DOCUMENT_BASE_ERRORS,
        },
      },
      post: {
        operationId: 'initDocumentUpload',
        tags: ['Documents'],
        summary: 'Open a transfer',
        description:
          'Reserves an upload id, records the wrapped document key and the framing, and opens an engine-side multipart upload when more than one segment is declared. The id it returns is the future document id: the browser binds its key derivation to it before sealing the first byte, so it can never be reassigned without re-encrypting the file. Refused with 400 when the declared size exceeds the operator cap, the document count or concurrent-transfer cap is reached, or the storage quota would be exceeded, and with 409 while a vault-key rotation is running or while another transfer is already being opened for the same account. Those per-account budgets are decided under a per-user lock, so an account can never hold more than the concurrent-transfer cap allows however many opens arrive at once.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('InitDocumentUploadRequest'),
        responses: {
          201: jsonEnvelope('Transfer opened', {
            $ref: '#/components/schemas/InitDocumentUploadResponse',
          }),
          ...DOCUMENT_ITEM_WRITE_ERRORS,
          409: errorResponse(
            'A vault-key rotation is in progress, or another transfer is already being opened for this account; retry when it finishes',
          ),
        },
      },
    },
    '/documents/uploads/{id}': {
      get: {
        operationId: 'getDocumentUpload',
        tags: ['Documents'],
        summary: 'Get one transfer',
        description:
          'One staging upload with its part ledger, which is what makes a resume possible: the client compares the ledger with the segments it has sealed and sends only the missing ones. An id belonging to another account is indistinguishable from one that never existed.',
        security: [{ bearerAuth: [] }],
        parameters: [UPLOAD_ID_PARAM],
        responses: {
          200: jsonEnvelope('The transfer', {
            $ref: '#/components/schemas/DocumentUploadResponse',
          }),
          ...DOCUMENT_ITEM_ERRORS,
        },
      },
      delete: {
        operationId: 'abortDocumentUpload',
        tags: ['Documents'],
        summary: 'Cancel a transfer',
        description:
          'Releases what the transfer holds in the storage engine and deletes the staging row. A multipart transfer has its engine-side upload aborted first and its row deleted second, so a crash between the two leaves a row that still names the upload rather than an upload nothing names. A single-segment transfer has its row claimed first and then its stored object deleted, so the bytes are reclaimed at once instead of waiting a day for the collector; the claim is what decides a race with a completion of the same transfer, so a cancel that loses it answers 404 and leaves the committed document intact. A multipart cancel that arrives after a completion has already assembled the object finds the engine-side upload gone, treats that as cancelled and answers 200 while the completed document remains: the answer cannot tell a cancelled transfer from one that finished first. A cancel never creates, deletes or changes a document.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [UPLOAD_ID_PARAM],
        responses: {
          200: { $ref: '#/components/responses/Acknowledged' },
          ...DOCUMENT_ITEM_WRITE_ERRORS,
        },
      },
    },

    '/documents/uploads/{id}/parts/{partNumber}': {
      put: {
        operationId: 'uploadDocumentPart',
        tags: ['Documents'],
        summary: 'Store one sealed segment',
        description:
          'Stores one part of a transfer. The body is the raw sealed segment as application/octet-stream, `Content-Length` is required (411 without it), and `x-hv-part-sha256` carries the SHA-256 the server recomputes over the bytes it received. Every part must be exactly the size the declaration of the transfer frames: the ciphertext chunk size for every part but the last, and for the last the declared plaintext length minus the full segments before it, plus one 16-byte tag. The storage engine accepts a short middle part, and one would shift every later segment boundary and leave the document permanently undecryptable, so the server is what refuses it; holding the last part to the declaration also means the ledger of a transfer can never exceed what init reserved for it. Re-sending a part number replaces its ledger entry rather than adding a second one, which is what makes a retried part safe, and re-sending exactly the bytes already stored is acknowledged without storing them again. The storage engine keeps every other copy it is sent until the transfer ends, so what a transfer sends is counted over all its attempts, and past four times its declared size it is refused with 409 and has to be opened again. Two refusals on this route are about CAPACITY rather than the request: 503 when this account already holds its share of the parts the server buffers at once (retry in a second — the header says so), and a dropped connection when the body does not arrive inside the deadline this route sets for it. Both leave the transfer resumable, and neither stores anything.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [
          UPLOAD_ID_PARAM,
          {
            name: 'partNumber',
            in: 'path',
            required: true,
            description: 'One-based, as S3 numbers parts; segment indices are zero-based.',
            schema: { type: 'integer', minimum: 1, example: 1 },
          },
          {
            name: 'x-hv-part-sha256',
            in: 'header',
            required: true,
            description:
              'SHA-256 of the sealed segment, 64 lowercase hexadecimal characters. The server recomputes it over the bytes it received and refuses a mismatch, so this detects a truncated or corrupted transfer before the part enters the ledger.',
            schema: {
              type: 'string',
              pattern: '^[a-f0-9]{64}$',
              example: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            },
          },
        ],
        requestBody: {
          required: true,
          content: {
            'application/octet-stream': {
              schema: { type: 'string', format: 'binary' },
            },
          },
        },
        responses: {
          200: jsonEnvelope('Part stored', {
            type: 'object',
            properties: {
              partNumber: { type: 'integer', example: 1 },
              bytes: { type: 'integer', example: DOCUMENT_CIPHERTEXT_CHUNK_BYTES },
              receivedBytes: {
                type: 'integer',
                description: 'The sum of every part stored so far.',
                example: DOCUMENT_CIPHERTEXT_CHUNK_BYTES,
              },
            },
          }),
          ...DOCUMENT_ITEM_WRITE_ERRORS,
          409: errorResponse(
            'This transfer has sent as many bytes as it may, counted over every attempt, and nothing of this request was stored. Waiting does not help: cancel the transfer and open a new one',
          ),
          411: errorResponse('The request declared no Content-Length'),
          413: errorResponse('The body is larger than one sealed segment'),
          415: errorResponse('The body was not sent as unencoded application/octet-stream'),
          503: {
            ...errorResponse(
              'Either this account already has its share of the parts the server buffers at once (three of the four), and `Retry-After` says to try again in a second, or no object storage is configured on this deployment (which GET /config advertises), or the storage engine cannot be reached; neither of those two carries `Retry-After`. In production every such body is redacted to its status text, so the header is what tells the per-account refusal apart.',
            ),
            headers: {
              'Retry-After': {
                description:
                  'Seconds to wait before re-sending the part; sent only on the per-account refusal.',
                schema: { type: 'integer', example: 1 },
              },
            },
          },
        },
      },
    },

    '/documents/uploads/{id}/complete': {
      post: {
        operationId: 'completeDocumentUpload',
        tags: ['Documents'],
        summary: 'Turn a finished transfer into a document',
        description:
          "Verifies every part against the storage engine's own ledger, DERIVES the document's chunk count and its ciphertext and plaintext sizes from that ledger rather than from this request, re-checks the storage quota against the bytes actually received, and commits the document row. Nothing the client says about the size of its own file is believed. Refused with 400 when a part is missing, when the engine and the server disagree about a part, or when the parts cannot frame a document (a final segment holding only its authentication tag is the case that looks valid and is not); with 409 while a vault-key rotation is running, when the wrapped key was produced under a superseded vault key, or when another completion for the same account is already in flight. Completions of one account are decided one at a time, so the quota is measured against every document committed before this one and is not overshot by several finishing together. A repeat completion returns the document the first one committed, so a client that retried after a timeout cannot tell whether its first attempt landed. A completion whose account was deleted while it waited on the storage engine is answered 401, and the row it had just written is taken back, with its stored object (removed at once when the engine allows, otherwise by the hourly storage clean-up).",
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [UPLOAD_ID_PARAM],
        requestBody: jsonRequestBody('CompleteDocumentUploadRequest'),
        responses: {
          201: jsonEnvelope('The document, committed', DOCUMENT_RESPONSE_REF),
          ...DOCUMENT_ITEM_WRITE_ERRORS,
          409: {
            description:
              "The completion cannot proceed yet. A vaultKeyVersion that is not the account's current one carries the current one in `data`, so the client rewraps the document key it still holds and retries this request alone rather than re-sending the file; the message distinguishes a key superseded by a rotation from a version the account has never had, which no rotation can explain. A rotation in progress, a completion already in flight, and a transfer that another request finished, refused or cancelled while this one was at work carry no data and are retried unchanged; the retry is answered with the document when there is one." +
              RESEAL_LOCK_BUSY,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: false },
                    message: { type: 'string' },
                    data: {
                      type: 'object',
                      description: 'Present only for a superseded vault key.',
                      properties: {
                        vaultKeyVersion: { type: 'integer', minimum: 0, example: 1 },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },

    '/documents/{id}': {
      get: {
        operationId: 'getDocument',
        tags: ['Documents'],
        summary: 'Get one document',
        description:
          'One document row: the wrapped document key, the plaintext framing parameters, the sealed metadata blob and the sizes. Trashed documents are returned too, and carry deletedAt, so the trash view can open one before restoring or purging it. An id belonging to another account is indistinguishable from one that never existed. Before decrypting anything a client should check this row against itself (the two size identities), and then check every framing field against the AUTHENTICATED copy inside the metadata blob — that second comparison is mandatory and is what a substituted salt or nonce prefix is caught by.',
        security: [{ bearerAuth: [] }],
        parameters: [DOCUMENT_ID_PARAM],
        responses: {
          200: jsonEnvelope('The document', DOCUMENT_RESPONSE_REF),
          ...DOCUMENT_ITEM_ERRORS,
        },
      },
      put: {
        operationId: 'updateDocument',
        tags: ['Documents'],
        summary: 'Update a document’s metadata and attributes',
        description:
          'Re-seals the metadata blob (a rename, a retag, an edited note) and sets the favorite flag and the folder. It cannot change a single byte of the stored content or of the framing that describes it, and it cannot touch the wrapped document key or the storage key: content is immutable after upload, so replacing bytes means uploading a new document. Sending folderId as null removes the document from its folder; the field is then ABSENT from the response rather than present and null. Unlike every other write that produces ciphertext, this endpoint is NOT refused while a vault-key rotation is running, because the metadata blob is sealed under a key derived from the document key and a rotation only rewraps that key. ' +
          DOCUMENT_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [DOCUMENT_ID_PARAM],
        requestBody: jsonRequestBody('UpdateDocumentRequest'),
        responses: {
          200: jsonEnvelope('The updated document', DOCUMENT_RESPONSE_REF),
          ...DOCUMENT_ITEM_WRITE_ERRORS,
        },
      },
      delete: {
        operationId: 'deleteDocument',
        tags: ['Documents'],
        summary: 'Move a document to the trash',
        description:
          'A soft delete: the deletion time is stamped on the row and nothing else happens. The stored object stays in the bucket, the row keeps its wrapped key, and the document still counts against both the document limit and the storage quota reported by GET /documents/usage — so the space comes back at DELETE /documents/{id}/permanent, or when the trash auto-purge reaches it, and the UI says so rather than letting a user assume the deletion failed. ' +
          DOCUMENT_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [DOCUMENT_ID_PARAM],
        responses: {
          200: { $ref: '#/components/responses/Acknowledged' },
          ...DOCUMENT_ITEM_WRITE_ERRORS,
        },
      },
    },

    '/documents/{id}/restore': {
      post: {
        operationId: 'restoreDocument',
        tags: ['Documents'],
        summary: 'Restore a document from the trash',
        description:
          'Clears the deletion time and returns the restored row. Refused with 404 for a document that is not in the trash, and also for one whose permanent deletion has already begun — such a row carries purgePending, its stored object is gone or going, and the garbage collector will remove the row, so restoring it would return a document that cannot be downloaded and then disappears. ' +
          DOCUMENT_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [DOCUMENT_ID_PARAM],
        responses: {
          200: jsonEnvelope('The restored document', DOCUMENT_RESPONSE_REF, {
            message: { type: 'string', example: 'Document restored from trash' },
          }),
          ...DOCUMENT_ITEM_WRITE_ERRORS,
        },
      },
    },

    '/documents/{id}/permanent': {
      delete: {
        operationId: 'purgeDocument',
        tags: ['Documents'],
        summary: 'Permanently delete a trashed document',
        description:
          "Destroys a trashed document for good, in three ordered steps: the row is marked purgePending, the stored object is deleted, and only then is the row deleted. A crash after any of them leaves a marker the hourly collector finishes, and the order is what stops an object outliving the row that names it. Deleting the row destroys the server's wrapped copy of the document key, so any object that somehow survived is ciphertext under a key the server no longer holds; documents are absent from the server-built backup payload, and only a full backup the owner's browser saved earlier can still hold one. Only a document already in the trash may be purged. " +
          DOCUMENT_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [DOCUMENT_ID_PARAM],
        responses: {
          200: { $ref: '#/components/responses/Acknowledged' },
          ...DOCUMENT_ITEM_WRITE_ERRORS,
        },
      },
    },

    '/documents/trash/empty': {
      delete: {
        operationId: 'emptyDocumentTrash',
        tags: ['Documents'],
        summary: 'Permanently delete every trashed document',
        description:
          'Runs the same three ordered steps as a per-document purge over every document that was in the trash when the request arrived — a document trashed by another tab while it runs is outside that set and survives. It is not a bulk row delete: every document owns an object, so deleting the rows alone would leave the objects behind with nothing naming them. A document whose object cannot be deleted is counted rather than thrown, because it is already marked purgePending and the hourly collector will finish it, so the response reports both counts and the request succeeds either way. If the storage engine refuses several deletes in a row the walk stops there rather than spending hours on a service that is plainly down; the two counts then describe only what was attempted, and the documents past that point are left untouched, unmarked and still in the trash, so re-reading the trash listing is what tells a client the true remaining set.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          200: jsonEnvelope(
            'What was destroyed, and what was deferred to the collector',
            {
              type: 'object',
              required: ['deletedCount', 'failedCount'],
              properties: {
                deletedCount: { type: 'integer', minimum: 0, example: 4 },
                failedCount: {
                  type: 'integer',
                  minimum: 0,
                  description:
                    'Documents left marked purgePending for the collector to finish. Zero on a healthy deployment.',
                  example: 0,
                },
              },
            },
            { message: { type: 'string', example: '4 document(s) permanently deleted' } },
          ),
          ...DOCUMENT_BULK_WRITE_ERRORS,
        },
      },
    },

    '/documents/{id}/segments/{index}': {
      get: {
        operationId: 'getDocumentSegment',
        tags: ['Documents'],
        summary: 'Read one sealed segment',
        description:
          "One segment of the stored ciphertext, streamed as application/octet-stream with Cache-Control: no-store and an exact Content-Length. There is no Range header on this endpoint and there must never be one: the byte window is computed on the server from the document's own framing columns, so a segment can only ever be read from the offset it was written to. Segment indices are zero-based and the last one is chunkCount - 1; an index outside that is 400, and a document whose stored object has gone missing is 404. The client requests segments one at a time, verifies each one's authentication tag, and compares a running SHA-256 with the digest inside the metadata blob at the end.",
        security: [{ bearerAuth: [] }],
        parameters: [
          DOCUMENT_ID_PARAM,
          {
            name: 'index',
            in: 'path',
            required: true,
            description: 'Zero-based segment index, below the document chunkCount.',
            schema: { type: 'integer', minimum: 0, example: 0 },
          },
        ],
        responses: {
          200: {
            description:
              'The sealed segment. The body is raw ciphertext, not a JSON envelope, and Content-Length is the exact segment length so a truncated response cannot be mistaken for a whole one.',
            headers: {
              'Cache-Control': {
                description: 'Always no-store: a segment is user ciphertext and is never cached.',
                schema: { type: 'string', example: 'no-store' },
              },
            },
            content: {
              'application/octet-stream': {
                schema: { type: 'string', format: 'binary' },
              },
            },
          },
          ...DOCUMENT_ITEM_ERRORS,
        },
      },
    },

    // -- Health --
    '/health': {
      get: {
        operationId: 'healthCheck',
        tags: ['Health'],
        summary: 'Health check',
        description:
          'Returns server health status and database connectivity, with the same body fields in every mode: no version, no uptime and no mode (those are on the token-gated /metrics). Only the body is uniform: outside production the rate limiter is off, so the response carries no RateLimit-* headers there.',
        responses: {
          200: jsonEnvelope('Server is healthy', { $ref: '#/components/schemas/HealthResponse' }),
          503: jsonEnvelope(
            'The database is unreachable: the same three fields, with `status` "error" and `database` "disconnected", and `success` false.',
            { $ref: '#/components/schemas/HealthResponse' },
            { success: { type: 'boolean', example: false } },
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/config': {
      get: {
        operationId: 'getPublicConfig',
        tags: ['Health'],
        summary: 'Public client configuration',
        description:
          'Returns the operator-tunable limits the browser needs before or without signing in: the File Encryption size cap, whether the document store is enabled with its limits, who may register, and the custom-field limit. Unauthenticated, and nothing in it names the storage engine. Rate limited: 60 req/IP per minute, counted in memory per process.',
        responses: {
          200: jsonEnvelope('Public configuration', { $ref: '#/components/schemas/PublicConfig' }),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/metrics': {
      get: {
        operationId: 'getMetrics',
        tags: ['Health'],
        summary: 'Operator metrics',
        description:
          'Process uptime, memory, database connection state, the object-storage gauge from the boot preflight, the mode the process runs in (a non-production mode has every rate limiter off; never reported on /health), whether proxied requests have arrived that the server does not trust (TRUST_PROXY unset or 0 behind a proxy), and the total the vault storage quota counts across accounts. Mounted only when METRICS_TOKEN is configured: without it the path does not exist and answers 404. Rate limited: 60 req/IP per minute, counted in memory per process.',
        security: [{ metricsToken: [] }],
        responses: {
          200: jsonEnvelope('Metrics', {
            type: 'object',
            properties: {
              uptime: { type: 'number' },
              memory: {
                type: 'object',
                properties: {
                  rss: { type: 'integer' },
                  heapTotal: { type: 'integer' },
                  heapUsed: { type: 'integer' },
                  external: { type: 'integer' },
                },
              },
              database: {
                type: 'object',
                properties: {
                  state: { type: 'string', enum: ['connected', 'disconnected'] },
                  readyState: { type: 'integer' },
                },
              },
              storage: { type: 'object' },
              mode: { type: 'string', enum: ['development', 'production', 'test'] },
              proxy: {
                type: 'object',
                properties: {
                  misconfigSuspected: {
                    type: 'boolean',
                    description:
                      'True once a production server with TRUST_PROXY unset or 0 has received X-Forwarded-For from a loopback or private address (logged once as well).',
                  },
                },
              },
              vaultStorage: {
                type: 'object',
                nullable: true,
                description:
                  'What the vault storage quota counts across every account whose counter is installed, from a snapshot this endpoint refreshes in the background, without waiting for it, when it is more than five minutes old (null until the first refresh has landed; `measuredAt` says when it was taken).',
                properties: {
                  accounts: { type: 'integer', minimum: 0 },
                  totalBytes: { type: 'integer' },
                  measuredAt: { type: 'string', format: 'date-time' },
                },
              },
            },
          }),
          403: { $ref: '#/components/responses/Forbidden' },
          404: { $ref: '#/components/responses/NotFound' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },

    // -- CSRF --
    '/csrf-token': {
      get: {
        operationId: 'getCsrfToken',
        tags: ['Auth'],
        summary: 'Get CSRF token',
        description:
          'Returns a double-submit CSRF token. Include this token in the `x-csrf-token` header for all state-changing requests (POST, PUT, DELETE). Rate limited by csrfLimiter (100 req/IP per 15 min) in production.',
        responses: {
          200: {
            description: 'CSRF token',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'object',
                      properties: {
                        token: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },

    // -- Auth --
    '/auth/register': {
      post: {
        operationId: 'register',
        tags: ['Auth'],
        summary: 'Register a new account',
        description:
          "Creates a new user account, subject to the operator's REGISTRATION_MODE (published as `registration.mode` on GET /config). Returns the same generic success for every registration that is not refused outright, so this answer does not tell a registered address from a new one (a later sign-in with the chosen password can: only a new address is asked to verify it): an existing account receives a notification email instead of an error, and an address outside REGISTRATION_ALLOWED_DOMAINS gets the same answer with nothing created and nothing mailed. A closed server refuses every registration with 403, and a server that registers by invitation refuses one without a valid `invitationToken` for its address with 403; both refusals are decided before the account lookup, so neither says anything about whether the address is registered. Rate limited: 20 req/IP per 15 min, shared with the other credential endpoints.",
        requestBody: jsonRequestBody('RegisterRequest'),
        responses: {
          201: successResponse('Registration initiated (check email for verification link)'),
          400: { $ref: '#/components/responses/ValidationError' },
          403: errorResponse(
            'Registration is closed on this server (REGISTRATION_MODE=closed), or the server registers by invitation and the invitation is missing, not for this address, expired or already used. A fixed message for each; no account data is involved.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/login': {
      post: {
        operationId: 'login',
        tags: ['Auth'],
        summary: 'Login with credentials',
        description:
          'Authenticates with email and auth hash. If 2FA is enabled, returns a temporary token for the 2FA step — UNLESS the request carries a valid `trustedDevice` cookie for this account, in which case the 2FA step is skipped and the login completes directly (the cookie is checked strictly after the password comparison, so a wrong password never consumes it). A recognized trusted-device cookie is consumed and rotated, carrying its original expiry forward; an unknown/expired/foreign cookie is cleared and the login falls back to the normal 2FA prompt. A completed sign-in also sets (or rotates) the httpOnly `__hv_device` proof cookie (path `/api/v1/auth`, 30 days): while the PASSWORD of the account is locked after too many wrong attempts, a request presenting a live proof for this account is answered normally, and every other request gets exactly the answer a wrong password gets, whether or not the password was right (same status, message, delay and audit row), so a lockout never confirms a guess. A wrong password presented with a proof counts against the proof (five in 15 min revoke it), not against the account. An attempt that counts is counted before the password is checked and taken back when it was right. Rate limited: 20 req/IP per 15 min. Progressive delay: 1s at 3+ failures at the address, 3s at 5+, 5s at 7+; a right password does not end it, and a request presenting a live proof for this account is neither delayed nor counted toward it.',
        requestBody: jsonRequestBody('LoginRequest'),
        responses: {
          200: {
            description: 'Login successful or 2FA required',
            content: {
              'application/json': {
                schema: {
                  oneOf: [
                    { $ref: '#/components/schemas/LoginSuccessResponse' },
                    { $ref: '#/components/schemas/Login2faRequiredResponse' },
                  ],
                },
              },
            },
          },
          400: { $ref: '#/components/responses/ValidationError' },
          401: errorResponse(
            'Invalid email or password. The same status and message answer an account whose deletion is still being completed, an account whose email is not yet verified (and, only once the password was correct and no lockout applies, with `data: { reason: "email_not_verified" }` so the client can say what to do), and EVERY sign-in without a device proof while the password is locked, right password or wrong.',
          ),
          403: errorResponse(
            'The CSRF token is missing or invalid. Never a lockout: a password lockout answers 401 as above.',
          ),
          409: outdatedClientConflict(
            'Nothing was counted, spent or issued: no challenge, no session, no trusted device.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/login/2fa': {
      post: {
        operationId: 'loginWithTwoFactor',
        tags: ['Auth'],
        summary: 'Complete 2FA verification',
        description:
          'Verifies a TOTP code (or backup code) to complete two-factor authentication. Rate limited: 20 req/IP per 15 min, shared with the other credential endpoints, plus the token-verification budget of 20 req/IP per 15 min. When the originating login opted into "remember me" (carried in the signed temp token, not the request body) AND the code submitted was a TOTP code, a successful response additionally sets a httpOnly `trustedDevice` cookie scoped to `/api/v1/auth`, allowing this device to skip the 2FA step on later logins until the trust grant expires. A **backup code** never sets that cookie, whatever the remember-me setting: it is a single-use recovery credential, so it completes this login (and still opens the longer remembered session) without registering the device as trusted. The temp token is **single-use**: it names a challenge that lives five minutes, and the first exchange that presents a correct code consumes it. Presenting a spent token again is refused with 401 `TOKEN_INVALID` before the code is read (nothing counted, no code spent); of two exchanges racing on one token, the one that loses the consumption is refused with 401 `TOKEN_INVALID` before its code is consumed. A code another sign-in spends in the moment after this exchange consumed its challenge is answered 401 `TOKEN_INVALID` too: the challenge is spent, so the sign-in starts again. A password reset, a password change, "log out everywhere" and a detected refresh-token replay cancel every open challenge of the account (401 `TOKEN_INVALID`). A wrong code leaves the token usable. A six-digit code is checked only as a TOTP code, anything else only as a backup code.',
        requestBody: jsonRequestBody('Login2faRequest'),
        responses: {
          200: {
            description:
              '2FA verification successful. Sets a httpOnly refresh-token cookie, the httpOnly `__hv_device` proof cookie (scoped to `/api/v1/auth`), and — only when the login opted into "remember me" and the code was a TOTP code rather than a backup code — a httpOnly `trustedDevice` cookie (scoped to `/api/v1/auth`). No raw cookie value is ever returned in the response body.',
            headers: {
              'Set-Cookie': {
                description:
                  'Sets `refreshToken` (httpOnly, path `/api/v1`), `__hv_device` (httpOnly, path `/api/v1/auth`) and, for a remembered login completed with a TOTP code, `trustedDevice` (httpOnly, path `/api/v1/auth`). Only the SHA-256 of the device-proof and trusted-device tokens is stored server-side.',
                schema: { type: 'string' },
              },
            },
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/LoginSuccessResponse' },
              },
            },
          },
          400: errorResponse(
            'The body failed schema validation, or the account no longer has two-factor authentication enabled (`TWO_FA_NOT_ENABLED`).',
          ),
          401: errorResponse(
            'The temp token is invalid, expired, already spent or cancelled (`TOKEN_INVALID`, the code unread), or the code is wrong or its time step was already used (`TWO_FA_INVALID`, counted toward the second-factor lockout). A code spent by a concurrent sign-in after this exchange consumed its challenge also answers `TOKEN_INVALID` (not counted; the challenge is spent).',
          ),
          403: errorResponse(
            '`ACCOUNT_LOCKED`: the SECOND factor is locked after too many wrong codes (counted here and at every other code check). The password is already proven at this step, so naming the lock confirms nothing; a PASSWORD lockout does not refuse this step. The same status also answers a missing or invalid CSRF token.',
          ),
          409: outdatedClientConflict('Neither the code nor the challenge was spent.'),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/refresh': {
      post: {
        operationId: 'refreshSession',
        tags: ['Auth'],
        summary: 'Refresh access token',
        description:
          'Exchanges a valid refresh token (httpOnly cookie) for a new access token. Implements token rotation with reuse detection (a replayed token revokes its whole family, every trusted device, every device proof and every open two-factor challenge of the account, and records a `token_reuse_detected` audit entry with the address and user agent of the replaying request, never a token (two replays of one token record one entry; two different spent tokens of a sign-in replayed at the same moment can record one each); a token spent more than 7 days ago is simply refused). The account is evaluated BEFORE the presented token is claimed, so a refusal costs nothing. A lockout of either factor never refuses a refresh: the cookie is itself proof of a prior authentication.',
        responses: {
          200: {
            description:
              'Token refreshed: the body carries only `data.accessToken` (none of the wrapped-key fields a login returns), and a rotated refresh-token cookie is set.',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/LoginSuccessResponse' },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          403: errorResponse(
            'The CSRF token is missing, invalid or not bound to the presented refresh cookie. Never a lockout.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/logout': {
      post: {
        operationId: 'logout',
        tags: ['Auth'],
        summary: 'Logout current session',
        description:
          "Ends the caller's own session, whatever it has renewed to since the cookie was issued, and clears the refresh and CSRF cookies. When the cookie belongs to a different account, because another tab of the same browser signed in to it, nothing is deleted and both cookies are kept: they are that account's session. The sign-out is answered with 200 and recorded in the audit log in every case.",
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          200: successResponse('Logged out'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/lock': {
      post: {
        operationId: 'lockVault',
        tags: ['Auth'],
        summary: 'Record a vault lock',
        description:
          'Records that this session locked its vault, in the audit log. The session itself stays signed in; the keys are discarded in the browser. Rate limited: 60 req/user per minute.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          200: { $ref: '#/components/responses/Acknowledged' },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/verify-unlock': {
      post: {
        operationId: 'verifyUnlock',
        tags: ['Auth'],
        summary: 'Verify a vault unlock',
        description:
          "Checks the auth hash derived from the master password, records the unlock (or the failed attempt) in the audit log, clears the CSRF cookie so the next state-changing request fetches a fresh token, and answers with the account's current wrapped vault key and its generation. Rate limited: 5 req/user per 5 min.",
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('VerifyUnlockRequest'),
        responses: {
          ...ACKNOWLEDGED_REAUTH_RESPONSES,
          409: outdatedClientConflict('No unlock was recorded.'),
          200: jsonEnvelope(
            "Unlock verified. `data` is the account's CURRENT wrapped vault key and its generation, which the unlock derives the vault key from instead of the copy the browser cached at sign-in: a rotation made in another session re-wraps a new vault key under the same master key and revokes no session, so that cached copy would open the superseded key. Sent only after the auth hash matched; a 401 carries no `data`.",
            { $ref: '#/components/schemas/VerifyUnlockResult' },
            { message: { type: 'string', example: 'Unlock verified' } },
            ['success', 'data'],
          ),
        },
      },
    },
    '/auth/logout-all': {
      post: {
        operationId: 'logoutAll',
        tags: ['Auth'],
        summary: 'Logout all other sessions',
        description:
          'Ends every session except the current one, a session that renews at that very moment included, and revokes every trusted device, and every `__hv_device` proof, including the one this browser presented; a browser that presented a live proof for the account is given a fresh one in its place (single-use for single-use). Cancels every open two-factor challenge of the account. Suspends every backup recipient other than the account address until the owner saves the list again (PUT /backup/recipients). The current session is spared only while the refresh cookie sent with the request is unspent: when a copy of it has been renewed elsewhere, that session ends too, and the next refresh with the spent cookie reports the reuse.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          200: successResponse('All other sessions revoked'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/invitations': {
      post: {
        operationId: 'createInvitation',
        tags: ['Auth'],
        summary: 'Mint an invitation to register',
        description:
          'While the server registers by invitation (REGISTRATION_MODE=invite), an account listed in REGISTRATION_INVITERS mints a single-use invitation for one address, proving its master password. The response carries the invitation link once (`Cache-Control: no-store`); the server stores only a keyed hash of the token, never mails the link, and audits the mint (`invitation_create`, address masked). The invitation admits only that address, once, for 7 days. At most 10 per inviter per 24 hours. Rate limited: ' +
          PASSWORD_VERIFY_LIMIT +
          ' (the master-password proof budget).',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('CreateInvitationRequest'),
        responses: {
          201: jsonEnvelope('Invitation minted', {
            $ref: '#/components/schemas/CreatedInvitation',
          }),
          400: errorResponse(
            'The body failed validation, or the address is outside REGISTRATION_ALLOWED_DOMAINS. Nothing is stored.',
          ),
          401: errorResponse(
            'Not authenticated, or the master-password proof is wrong (the failure is audited). Nothing is stored.',
          ),
          403: errorResponse('This account is not listed in REGISTRATION_INVITERS.'),
          404: errorResponse(
            'The account was deleted while the request was in flight ("User not found").',
          ),
          409: errorResponse(
            'The server does not register by invitation, or another invitation for this inviter is being minted at this moment.',
          ),
          429: errorResponse(
            'The master-password proof budget is spent, or this inviter has minted its 10 invitations for the last 24 hours.',
          ),
        },
      },
    },
    '/auth/verify-email': {
      post: {
        operationId: 'verifyEmail',
        tags: ['Auth'],
        summary: 'Verify email address',
        description:
          'Verifies the email address using a token from the verification email. Rate limited: 20 req/IP per 15 min.',
        requestBody: jsonRequestBody('VerifyEmailRequest'),
        responses: {
          200: successResponse('Email verified'),
          403: { $ref: '#/components/responses/Forbidden' },
          400: { $ref: '#/components/responses/ValidationError' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/resend-verification': {
      post: {
        operationId: 'resendVerification',
        tags: ['Auth'],
        summary: 'Resend email verification',
        description:
          'Resends the email verification link. Rate limited: 20 req/IP per 15 min, shared with the other credential endpoints.',
        requestBody: jsonRequestBody('ResendVerificationRequest'),
        responses: {
          200: successResponse('Verification email sent (generic response for all inputs)'),
          403: { $ref: '#/components/responses/Forbidden' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/forgot-password': {
      post: {
        operationId: 'forgotPassword',
        tags: ['Auth'],
        summary: 'Request password reset',
        description:
          'Sends a password reset email. Rate limited: 20 req/IP per 15 min, shared with the other credential endpoints.',
        requestBody: jsonRequestBody('ForgotPasswordRequest'),
        responses: {
          200: successResponse('Reset email sent (generic response for all inputs)'),
          403: { $ref: '#/components/responses/Forbidden' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/reset-password': {
      post: {
        operationId: 'resetPassword',
        tags: ['Auth'],
        summary: 'Reset password with token',
        description:
          'Resets the master password using a valid reset token. Suspends every backup recipient other than the account address until the owner saves the list again (PUT /backup/recipients), and cancels every open two-factor challenge. An account whose deletion has begun is answered 400 `TOKEN_INVALID`, like a dead link, before anything is written (and, when the deletion begins between the read and the write, nothing further is written: no audit entry and no email). A link replaces only the password it was mailed for: of several requests carrying it at once, one is applied and the others are answered 400 `TOKEN_INVALID`. Rate limited: 20 req/IP per 15 min.',
        requestBody: jsonRequestBody('ResetPasswordRequest'),
        responses: {
          200: successResponse('Password reset successful'),
          403: { $ref: '#/components/responses/Forbidden' },
          400: { $ref: '#/components/responses/ValidationError' },
          409: errorResponse(
            'The account holds a wrapped vault key bound to its epoch and generation, and the new one in this request is unbound (`newVaultKeyBinding` is absent): the page is older than the vault key. The password is unchanged and the link still works. Reload the app and open the link again.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/auth/unlock-account': {
      post: {
        operationId: 'unlockAccount',
        tags: ['Auth'],
        summary: 'Unlock locked account',
        description:
          'Ends the lockout the emailed link names: the password lockout, or the second-factor lockout when the signed token says `factor: "second_factor"` (a link minted before that claim existed is a password link). Only that factor is discharged. The browser that follows the link also receives a single-use `__hv_device` proof valid for 10 minutes, so it can sign in even if the account is re-locked by further guessing. An account whose deletion has begun is answered 400 `TOKEN_INVALID`, like a dead link, and nothing is discharged. Rate limited: 20 req/IP per 15 min.',
        requestBody: jsonRequestBody('UnlockAccountRequest'),
        responses: {
          200: successResponse('Account unlocked'),
          403: { $ref: '#/components/responses/Forbidden' },
          400: { $ref: '#/components/responses/ValidationError' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },

    // -- Vault items --
    '/vault/items': {
      get: {
        operationId: 'listVaultItems',
        tags: ['Vault'],
        summary: 'List vault items',
        description: `Returns paginated, filterable, sortable list of vault items. All item data is encrypted. ${VAULT_LIST_BUDGET}`,
        security: [{ bearerAuth: [] }],
        parameters: [
          ...LIST_PAGE_PARAMS,
          {
            name: 'itemType',
            in: 'query',
            schema: { type: 'string', enum: ['login', 'secret', 'note', 'card', 'identity'] },
          },
          { name: 'folderId', in: 'query', schema: { type: 'string' } },
          { name: 'favorite', in: 'query', schema: { type: 'boolean' } },
          {
            name: 'sortBy',
            in: 'query',
            schema: {
              type: 'string',
              enum: ['createdAt', 'updatedAt', 'itemType', 'favorite'],
              default: 'updatedAt',
            },
          },
          VAULT_SORT_ORDER_PARAM,
          {
            name: 'trash',
            in: 'query',
            description:
              'true lists trashed items instead of live ones, as GET /vault/items/trash does; false or absent lists live items.',
            schema: { type: 'boolean' },
          },
        ],
        responses: {
          200: pageEnvelope('Paginated vault items', '#/components/schemas/VaultItemResponse'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          503: VAULT_LIST_BUSY,
        },
      },
      post: {
        operationId: 'createVaultItem',
        tags: ['Vault'],
        summary: 'Create vault item',
        description: `Creates a new encrypted vault item. ${VAULT_QUOTA_NOTE} ${ROW_LIMIT_NOTE('item', MAX_ITEMS_PER_USER)} ${ITEM_WRITE_BUDGET}`,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('CreateVaultItemRequest'),
        responses: {
          404: errorResponse('The folder named by `folderId` does not exist or is not yours.'),
          201: jsonEnvelope('Item created', { $ref: '#/components/schemas/VaultItemResponse' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          400: { $ref: '#/components/responses/ValidationError' },
          409: staleVaultKeyConflict(
            'The same status, carrying no `data`, is also how a vault-key rotation that is currently in progress is reported, which is retried unchanged once it finishes; and how a create whose `idNonce` derives an id that is already stored is refused, which on a retry means the first delivery landed.' +
              ACCOUNT_BODY_BUSY,
          ),
          ...ACCOUNT_BODY_REFUSALS,
        },
      },
    },
    '/vault/items/trash': {
      get: {
        operationId: 'listVaultItemTrash',
        tags: ['Vault'],
        summary: 'List trashed items',
        description: `Returns paginated list of soft-deleted vault items. ${VAULT_LIST_BUDGET}`,
        security: [{ bearerAuth: [] }],
        parameters: [
          ...LIST_PAGE_PARAMS,
          {
            name: 'sortBy',
            in: 'query',
            schema: {
              type: 'string',
              enum: ['deletedAt', 'createdAt', 'updatedAt', 'itemType'],
              default: 'deletedAt',
            },
          },
          VAULT_SORT_ORDER_PARAM,
        ],
        responses: {
          200: pageEnvelope('Paginated trashed items', '#/components/schemas/VaultItemResponse'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          503: VAULT_LIST_BUSY,
        },
      },
    },
    '/vault/items/trash/empty': {
      delete: {
        operationId: 'emptyVaultItemTrash',
        tags: ['Vault'],
        summary: 'Empty trash',
        description: 'Permanently deletes all items in the trash. ' + HEAVY_OP_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          200: bulkCountResponse('Trash emptied', 'deleted', 'deletedCount'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/vault/items/bulk-delete': {
      post: {
        operationId: 'bulkDeleteVaultItems',
        tags: ['Vault'],
        summary: 'Bulk soft-delete items',
        description: 'Soft-deletes up to 100 vault items at once. ' + HEAVY_OP_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('BulkDeleteRequest'),
        responses: {
          200: bulkCountResponse('Items soft-deleted', 'deleted', 'modifiedCount'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          400: { $ref: '#/components/responses/ValidationError' },
        },
      },
    },
    '/vault/items/bulk-move': {
      post: {
        operationId: 'bulkMoveVaultItems',
        tags: ['Vault'],
        summary: 'Bulk move items to folder',
        description:
          'Moves up to 100 vault items to a folder (or root if folderId is null). ' +
          HEAVY_OP_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('BulkMoveRequest'),
        responses: {
          200: bulkCountResponse('Items moved', 'updated', 'modifiedCount'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
          400: { $ref: '#/components/responses/ValidationError' },
        },
      },
    },
    '/vault/items/bulk-reencrypt': {
      post: {
        operationId: 'bulkReEncryptVault',
        tags: ['Vault'],
        summary: 'Bulk re-encrypt vault items',
        description:
          'Re-encrypts an account onto a new vault key: every item, every folder and every document key, in one request. (Changing the master password does not need this: it re-wraps the SAME vault key, through PUT /user/change-password.) A rotation that succeeds also removes the copy of the replaced vault key stored with the backup settings (`bwkEncryptedVaultKey`, `bwkVaultKeyIv`, `bwkVaultKeyTag`); send a copy of the new key through POST /backup/setup or PUT /backup/change-password. With `reseal: true` it re-seals every row under the SAME key instead, to move each row to the current field format, and stores no key and removes no copy. Verifies the current auth hash before proceeding. The payload must name EVERY row the account holds, including trashed ones — the request is refused with 409 when it does not, because a row created between the enumeration and the request would otherwise be left under the superseded key. ' +
          PASSWORD_VERIFY_LARGE_BODY_BUDGET +
          ' Each server process admits at most one restore or key rotation per account at a time, and a few in total; a request past the process budget waits for a slot before its body is read.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('BulkReEncryptRequest'),
        responses: {
          200: {
            description: 'Items re-encrypted',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    message: { type: 'string' },
                    data: {
                      type: 'object',
                      properties: {
                        updated: NEVER_SENT_COUNT,
                        updatedCount: {
                          type: 'integer',
                          description: 'Rows written: items, folders and documents together.',
                        },
                        itemErrors: { $ref: '#/components/schemas/RotationRowErrors' },
                        folderErrors: { $ref: '#/components/schemas/RotationRowErrors' },
                        documentErrors: { $ref: '#/components/schemas/RotationRowErrors' },
                      },
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          400: { $ref: '#/components/responses/ValidationError' },
          404: { $ref: '#/components/responses/NotFound' },
          409: staleVaultKeyConflict(
            "Every rotation is refused for a vault key version that is not the account's current one, or for none once the account has rotated. The same status, carrying no `data`, means the rotation was refused and the vault key was NOT changed: another rotation is already running, a named row could not be updated, the payload did not cover every row the account holds, an interrupted rotation is still outstanding and this request neither adopts its pending vault key nor sets discardPendingVaultKey (a re-seal must finish it first), a re-seal named a wrapper that is not the stored one, the new wrapper is unbound while the account holds a bound one (an outdated page: reload it), the payload carries a field sealed to its row without `vaultFieldFormat: 2`, or the database rolled the rotation back, most often because it does not have the memory to hold it in one transaction (given up after three attempts: retry later, or give the database more memory). Re-read the vault and retry. It is also returned before the body is read when this account already has a restore or key rotation in flight." +
              ROW_CHANGED_SINCE_READ_CONFLICT +
              RESEAL_LOCK_BUSY,
          ),
          ...LARGE_BODY_REFUSALS,
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/vault/items/purge-unreadable': {
      post: {
        operationId: 'purgeUnreadableEntries',
        tags: ['Vault'],
        summary: 'Permanently delete entries no stored key can open',
        description:
          "Permanently deletes the vault items and folders the owner's browser found it cannot open with any key the account stores (what a master password reset leaves behind: it replaces the vault key and keeps every row, which still counts against the storage quota). The server holds no key and cannot tell which rows those are, so it trusts the owner's client and bounds what that can do: the master password is required; the wrapper the client judged under must still be the account's (409 otherwise, nothing deleted); nothing is deleted while an interrupted rotation is outstanding or a rotation is running (409); and each row is deleted only while its stored IVs are the ones named, so a row rewritten since the check (re-sealed, recovered, restored or edited) is kept and counted as skipped, as is another account's id. A deleted folder's items, documents and child folders move to its parent. Cannot be undone. " +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('PurgeUnreadableRequest'),
        responses: {
          200: jsonEnvelope(
            'Unreadable entries deleted',
            {
              type: 'object',
              required: ['deletedItems', 'deletedFolders', 'skippedItems', 'skippedFolders'],
              properties: {
                deletedItems: { type: 'integer', minimum: 0 },
                deletedFolders: { type: 'integer', minimum: 0 },
                skippedItems: {
                  type: 'integer',
                  minimum: 0,
                  description:
                    "Named items kept: already gone, not this account's, or rewritten since the check.",
                },
                skippedFolders: { type: 'integer', minimum: 0 },
              },
            },
            { message: { type: 'string' } },
            ['success', 'data'],
          ),
          400: { $ref: '#/components/responses/ValidationError' },
          401: { $ref: '#/components/responses/Unauthorized' },
          409: errorResponse(
            "Nothing was deleted: the account's vault key changed since the entries were checked (check again), an interrupted vault key rotation is outstanding (finish it first: its key may open these entries), or a vault key rotation is running. No `data`." +
              ACCOUNT_BODY_BUSY,
          ),
          ...ACCOUNT_BODY_REFUSALS,
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/vault/items/{id}': {
      get: {
        operationId: 'getVaultItem',
        tags: ['Vault'],
        summary: 'Get vault item',
        description:
          'Returns a single vault item by ID. Rate limited: 3,100 req/user per 15 min, a budget of its own.',
        security: [{ bearerAuth: [] }],
        parameters: [ID_PATH_PARAM],
        responses: {
          200: jsonEnvelope('Vault item', { $ref: '#/components/schemas/VaultItemResponse' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
        },
      },
      put: {
        operationId: 'updateVaultItem',
        tags: ['Vault'],
        summary: 'Update vault item',
        description: `Updates an existing vault item. ${VAULT_QUOTA_NOTE} ${ITEM_WRITE_BUDGET}`,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        requestBody: jsonRequestBody('UpdateVaultItemRequest'),
        responses: {
          200: jsonEnvelope('Item updated', { $ref: '#/components/schemas/VaultItemResponse' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
          400: { $ref: '#/components/responses/ValidationError' },
          409: staleVaultKeyConflict(
            `The same status, carrying no \`data\`, is also how a vault-key rotation that is currently in progress is reported; that one is retried unchanged once it finishes. ${ROW_CHANGED_CONFLICT}` +
              ACCOUNT_BODY_BUSY,
          ),
          ...ACCOUNT_BODY_REFUSALS,
        },
      },
      delete: {
        operationId: 'deleteVaultItem',
        tags: ['Vault'],
        summary: 'Soft-delete vault item',
        description: 'Moves a vault item to the trash (soft delete). ' + ITEM_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        responses: {
          200: successResponse('Item soft-deleted'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
        },
      },
    },
    '/vault/items/{id}/permanent': {
      delete: {
        operationId: 'purgeVaultItem',
        tags: ['Vault'],
        summary: 'Permanently delete vault item',
        description:
          'Permanently deletes a trashed vault item. Cannot be undone. ' + ITEM_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        responses: {
          200: successResponse('Item permanently deleted'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
        },
      },
    },
    '/vault/items/restore/{id}': {
      post: {
        operationId: 'restoreVaultItem',
        tags: ['Vault'],
        summary: 'Restore trashed item',
        description: 'Restores a soft-deleted vault item from the trash. ' + ITEM_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        responses: {
          200: jsonEnvelope('Item restored', { $ref: '#/components/schemas/VaultItemResponse' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
        },
      },
    },

    // -- Folders --
    '/folders': {
      get: {
        operationId: 'listFolders',
        tags: ['Folders'],
        summary: 'List folders',
        description: 'Returns all folders for the authenticated user.',
        security: [{ bearerAuth: [] }],
        responses: {
          200: {
            description: 'Folder list',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'array',
                      items: { $ref: '#/components/schemas/FolderResponse' },
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
      post: {
        operationId: 'createFolder',
        tags: ['Folders'],
        summary: 'Create folder',
        description: `Creates a new folder for organizing vault items. ${VAULT_QUOTA_NOTE} ${ROW_LIMIT_NOTE('folder', MAX_FOLDERS_PER_USER)} ${FOLDER_WRITE_BUDGET}`,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('CreateFolderRequest'),
        responses: {
          404: errorResponse('The parent folder does not exist or is not yours.'),
          201: jsonEnvelope('Folder created', { $ref: '#/components/schemas/FolderResponse' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          400: { $ref: '#/components/responses/ValidationError' },
          409: staleVaultKeyConflict(
            'The same status, carrying no `data`, also reports a vault-key rotation currently in progress and a create whose `idNonce` derives an id that is already stored; neither is about the vault key version. Two folders may share a name.',
          ),
        },
      },
    },
    '/folders/{id}': {
      put: {
        operationId: 'updateFolder',
        tags: ['Folders'],
        summary: 'Update folder',
        description:
          `Updates folder properties. Validates against circular parent references. ${VAULT_QUOTA_NOTE} ` +
          FOLDER_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        requestBody: jsonRequestBody('UpdateFolderRequest'),
        responses: {
          200: jsonEnvelope('Folder updated', { $ref: '#/components/schemas/FolderResponse' }),
          400: errorResponse(
            'The move would create a cycle, a folder was made its own parent, or the move would nest folders deeper than the maximum depth (counting the subtree it carries).',
          ),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
          409: staleVaultKeyConflict(
            `The same status, carrying no \`data\`, also reports a vault-key rotation currently in progress and a re-parent that lost a race with a concurrent move. ${ROW_CHANGED_CONFLICT}`,
          ),
        },
      },
      delete: {
        operationId: 'deleteFolder',
        tags: ['Folders'],
        summary: 'Delete folder',
        description:
          "Deletes a folder. Its members are the vault items AND the documents inside it, and both are treated the same way: `action=move` (default) re-parents them to the folder's parent, or to the root when it has none, while `action=delete` moves them to the trash alongside the folder. Trashing a document does not delete its stored bytes; the scheduled trash purge does that once it is `TRASH_AUTO_PURGE_DAYS` old. " +
          FOLDER_WRITE_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [
          { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
          {
            name: 'action',
            in: 'query',
            schema: { type: 'string', enum: ['move', 'delete'], default: 'move' },
          },
        ],
        responses: {
          200: successResponse('Folder deleted'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
        },
      },
    },
    '/folders/{id}/sort': {
      put: {
        operationId: 'reorderFolder',
        tags: ['Folders'],
        summary: 'Reorder folder',
        description: `Updates the sort order of a folder. ${VAULT_QUOTA_NOTE} ${FOLDER_WRITE_BUDGET}`,
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        requestBody: jsonRequestBody('ReorderFolderRequest'),
        responses: {
          200: jsonEnvelope('Folder reordered', { $ref: '#/components/schemas/FolderResponse' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
          404: { $ref: '#/components/responses/NotFound' },
          400: { $ref: '#/components/responses/ValidationError' },
          409: errorResponse(
            'The folder was changed by other requests on every attempt while this one was saving it (three attempts); reload and retry.',
          ),
        },
      },
    },

    // -- User --
    '/user': {
      delete: {
        operationId: 'deleteAccount',
        tags: ['User'],
        summary: 'Delete the account',
        description:
          'Permanently deletes the account and everything it owns: vault items, folders, documents and their stored objects, uploads in progress, sessions, trusted devices, and its own audit and backup logs. Requires the password, and a current TOTP code (not a backup code) when two-factor authentication is enabled. Cannot be undone. The refresh and CSRF cookies are cleared, unless the refresh cookie is the session of another account signed in on the same browser. ' +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('ReauthenticateWithCodeRequest'),
        responses: {
          ...ACKNOWLEDGED_REAUTH_RESPONSES,
          403: SECOND_FACTOR_LOCKED,
          409: errorResponse(
            'A deletion of this account is already in progress (a second request sent at the same moment); nothing more is done and no second email is sent.',
          ),
        },
      },
    },
    '/user/profile': {
      get: {
        operationId: 'getProfile',
        tags: ['User'],
        summary: 'Get user profile',
        description: 'Returns the authenticated user profile and settings.',
        security: [{ bearerAuth: [] }],
        responses: {
          200: jsonEnvelope('User profile', { $ref: '#/components/schemas/UserProfile' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/settings': {
      put: {
        operationId: 'updateSettings',
        tags: ['User'],
        summary: 'Update user settings',
        description:
          'Updates user preferences such as theme, auto-lock timeout, password generation defaults and the security emails (`notifications`). Turning OFF a critical security email (one that signals a stolen password or session, or a change only the password holder could make) is refused here with 400, and nothing is written: that needs `PUT /user/notifications` and the master password. Turning any of them back on is accepted.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('UserSettings'),
        responses: {
          200: jsonEnvelope(
            'Settings updated. `data` is the settings object alone, with every default filled in, not the whole profile the schema below names (kept for compatibility with earlier revisions of this document).',
            { $ref: '#/components/schemas/UserProfile' },
          ),
          401: { $ref: '#/components/responses/Unauthorized' },
          400: { $ref: '#/components/responses/ValidationError' },
          404: errorResponse(
            'The account was deleted while the request was in flight ("User not found").',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/notifications': {
      put: {
        operationId: 'updateNotificationPreferences',
        tags: ['User'],
        summary: 'Choose which security emails are sent, with the master password',
        description:
          'Turns security emails on or off, including the critical ones PUT /user/settings refuses to turn off. Requires the master-password proof; the write is conditioned on the credential it proved, so a proof of a password that has since changed is refused with 401. Turning critical notices off emails the owner once, saying which. ' +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('UpdateNotificationPreferencesRequest'),
        responses: {
          200: jsonEnvelope('The preferences now stored, every event filled in', {
            type: 'object',
            properties: {
              notifications: { $ref: '#/components/schemas/SecurityNotificationPreferences' },
            },
          }),
          400: { $ref: '#/components/responses/ValidationError' },
          401: { $ref: '#/components/responses/Unauthorized' },
          404: errorResponse('The account could not be read (it was deleted mid-request).'),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/change-password': {
      put: {
        operationId: 'changePassword',
        tags: ['User'],
        summary: 'Change master password',
        description:
          'Changes the master password, re-wrapping the SAME vault key under a key derived from the new one. Requires current auth hash for verification. Every refresh token, every trusted device and device proof granted under the old password, and every open two-factor challenge is revoked, and every backup recipient other than the account address is suspended until the owner saves the list again (PUT /backup/recipients). ' +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('ChangePasswordRequest'),
        responses: {
          200: successResponse('Password changed'),
          401: errorResponse(
            'Not signed in, a wrong current password, an account that is gone or being deleted, or a master password that a reset or another change replaced while this request was being handled. In every case the password and the wrapped vault key are left as they were. Only the wrong-password answer leaves the session known to be good.',
          ),
          400: { $ref: '#/components/responses/ValidationError' },
          409: staleVaultKeyConflict(
            'This is the endpoint where the refusal matters most: the new wrapper REPLACES the stored one, so accepting a wrapper built from a superseded vault key would overwrite the only copy of the live one and there is nothing anywhere that could decrypt the vault afterwards. The same status, carrying no `data`, is also how a vault-key rotation that is currently in progress is reported; that one is retried unchanged once it finishes, and how a change is refused for not carrying an outstanding interrupted rotation forward (see `newPendingEncryptedVaultKey`), which is resolved by re-reading the profile and re-sending with that whole wrapper. It is also how a new wrapper that is unbound is refused while the account holds a bound one (an outdated page: reload it), and how two wrappers are refused that do not belong together: the carried interrupted rotation has to be unbound beside an unbound new wrapper, or bound in the same epoch with a higher generation.' +
              RESEAL_LOCK_BUSY,
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/2fa/setup': {
      post: {
        operationId: 'setupTwoFactor',
        tags: ['User'],
        summary: 'Start 2FA setup',
        description:
          'Initiates two-factor authentication setup. Returns a TOTP secret and QR code. ' +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('Setup2faRequest'),
        responses: {
          400: { $ref: '#/components/responses/ValidationError' },
          409: errorResponse('Two-factor authentication is already enabled.'),
          200: {
            description: '2FA setup data',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'object',
                      properties: {
                        secret: { type: 'string' },
                        otpauthUri: { type: 'string' },
                        qrCodeDataUrl: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/2fa/verify': {
      post: {
        operationId: 'verifyTwoFactor',
        tags: ['User'],
        summary: 'Complete 2FA setup',
        description:
          'Verifies a TOTP code to finalize 2FA setup. Returns backup codes, which no other answer shows. Ends every other session of the account, as POST /auth/logout-all does, and revokes every trusted device. If that fails, two-factor authentication is on all the same: the answer is still 200 with the backup codes, and `otherSessionsEnded` is false. Rate limited: 20 req/user per 15 min.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('Verify2faRequest'),
        responses: {
          400: errorResponse(
            'The body failed schema validation, the pending setup has expired, or the code is wrong.',
          ),
          404: { $ref: '#/components/responses/NotFound' },
          409: errorResponse(
            'Two-factor authentication is already enabled; a concurrent confirmation won.',
          ),
          200: {
            description: '2FA enabled with backup codes',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'object',
                      properties: {
                        backupCodes: {
                          type: 'array',
                          items: { type: 'string' },
                        },
                        otherSessionsEnded: {
                          type: 'boolean',
                          enum: [false],
                          description:
                            'Present only when the other sessions or the trusted devices could not all be ended. End them with POST /auth/logout-all.',
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/2fa': {
      delete: {
        operationId: 'disableTwoFactor',
        tags: ['User'],
        summary: 'Disable 2FA',
        description:
          'Disables two-factor authentication. Requires the password and a current TOTP code (not a backup code). Ends every other session of the account, as POST /auth/logout-all does, and revokes every trusted device. ' +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('Disable2faRequest'),
        responses: {
          400: errorResponse(
            'The body failed schema validation, two-factor authentication is not enabled, or the code is wrong.',
          ),
          404: { $ref: '#/components/responses/NotFound' },
          200: successResponse('2FA disabled'),
          401: { $ref: '#/components/responses/Unauthorized' },
          403: SECOND_FACTOR_LOCKED,
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/2fa/regenerate-backup-codes': {
      post: {
        operationId: 'regenerateBackupCodes',
        tags: ['User'],
        summary: 'Regenerate 2FA backup codes',
        description:
          'Replaces every backup code with a fresh set, returned once. Requires the password and a current TOTP code (not a backup code), and two-factor authentication must be enabled. ' +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('ReauthenticateWithCodeRequest'),
        responses: {
          200: jsonEnvelope(
            'The new backup codes',
            {
              type: 'object',
              properties: { backupCodes: { type: 'array', items: { type: 'string' } } },
            },
            { message: { type: 'string', example: 'Backup codes regenerated' } },
          ),
          400: { $ref: '#/components/responses/ValidationError' },
          401: { $ref: '#/components/responses/Unauthorized' },
          403: SECOND_FACTOR_LOCKED,
          404: { $ref: '#/components/responses/NotFound' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/sessions': {
      get: {
        operationId: 'listSessions',
        tags: ['User'],
        summary: 'List active sessions',
        description:
          'Returns the live sessions of the authenticated user, newest first: a session that has expired is not listed.',
        security: [{ bearerAuth: [] }],
        responses: {
          200: {
            description: 'Active sessions',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'array',
                      items: { $ref: '#/components/schemas/SessionInfo' },
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/sessions/{id}': {
      delete: {
        operationId: 'revokeSession',
        tags: ['User'],
        summary: 'Revoke session',
        description:
          'Ends the session a listed ID belongs to, whatever it has renewed to since the list was read. 404 when it is already over.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        responses: {
          200: successResponse('Session revoked'),
          401: { $ref: '#/components/responses/Unauthorized' },
          404: { $ref: '#/components/responses/NotFound' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/trusted-devices': {
      get: {
        operationId: 'listTrustedDevices',
        tags: ['User'],
        summary: 'List trusted devices',
        description:
          'Returns the devices allowed to skip the 2FA step at login for the authenticated user. The server-only token hash is never returned.',
        security: [{ bearerAuth: [] }],
        responses: {
          200: {
            description: 'Trusted devices',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'array',
                      items: { $ref: '#/components/schemas/TrustedDeviceInfo' },
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
      delete: {
        operationId: 'revokeAllTrustedDevices',
        tags: ['User'],
        summary: 'Revoke all trusted devices',
        description:
          'Revokes every trusted device for the authenticated user. Each device must complete 2FA again on its next login.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          200: successResponse('All trusted devices revoked'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/trusted-devices/{id}': {
      delete: {
        operationId: 'revokeTrustedDevice',
        tags: ['User'],
        summary: 'Revoke trusted device',
        description:
          'Revokes a specific trusted device by its id. The device must complete 2FA again on its next login.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        parameters: [ID_PATH_PARAM],
        responses: {
          200: successResponse('Trusted device revoked'),
          401: { $ref: '#/components/responses/Unauthorized' },
          404: { $ref: '#/components/responses/NotFound' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/user/audit-log': {
      get: {
        operationId: 'getAuditLog',
        tags: ['User'],
        summary: 'Get audit log',
        description: 'Returns paginated audit log entries for the authenticated user.',
        security: [{ bearerAuth: [] }],
        parameters: [
          ...LOG_PAGE_PARAMS,
          {
            name: 'action',
            in: 'query',
            schema: { type: 'string', description: 'Filter by audit action type' },
          },
        ],
        responses: {
          200: pageEnvelope('Audit log entries', '#/components/schemas/AuditLogEntry'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },

    // -- Tools --
    '/tools/check-password-breach': {
      post: {
        operationId: 'checkPasswordBreach',
        tags: ['Tools'],
        summary: 'Check password breach (HIBP)',
        description:
          "Checks if a password hash prefix has been found in data breaches using the Have I Been Pwned k-anonymity API. A prefix the shared range cache cannot answer is fetched from Have I Been Pwned and charged to the account's breach fetch budget; when that budget is spent, a stale cached range is served if there is one, and otherwise the request is refused with 429.",
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('CheckBreachRequest'),
        responses: {
          200: {
            description: 'Breach check result',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'string',
                      description:
                        'The Have I Been Pwned range for the submitted prefix: newline-separated `SUFFIX:COUNT` rows, with the count-0 padding rows removed. The client matches the remaining 35 characters of its own SHA-1 hash against these rows locally, so the server never learns which suffix — if any — matched.',
                      example:
                        '0018A45C4D1DEF81644B54AB7F969B88D65:1\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2',
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          400: { $ref: '#/components/responses/ValidationError' },
          429: BREACH_LOOKUP_REFUSED,
          '5XX': errorResponse(
            'Have I Been Pwned could not be reached and no earlier copy of the range is cached: the lookup failed, and is never reported as safe.',
          ),
        },
      },
    },
    '/tools/check-password-breach/batch': {
      post: {
        operationId: 'checkPasswordBreachBatch',
        tags: ['Tools'],
        summary: 'Check password breaches in bulk (HIBP)',
        description:
          "Checks several password hash prefixes against Have I Been Pwned in one request, preserving k-anonymity (only the first 5 hex chars of each SHA-1 hash are sent; the client deduplicates its passwords first). The server serves warm results from its per-process cache and fans the rest out to HIBP with bounded concurrency. The response maps each resolved prefix to its HIBP range text and reports any prefixes whose lookup failed under `errors`, so the client can mark those passwords as not-checked rather than not-breached. Every prefix the server has to fetch is charged to the account's breach fetch budget; a request that runs out of it is refused whole with 429 and `Retry-After`.",
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('CheckBreachBatchRequest'),
        responses: {
          200: {
            description: 'Batched breach check result',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'object',
                      additionalProperties: { type: 'string' },
                      description: 'Map of hash prefix to its HIBP range text.',
                    },
                    errors: {
                      type: 'array',
                      items: { type: 'string' },
                      description: 'Prefixes whose lookup failed (reported, not silently dropped).',
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          400: { $ref: '#/components/responses/ValidationError' },
          429: BREACH_LOOKUP_REFUSED,
        },
      },
    },
    '/tools/export': {
      post: {
        operationId: 'exportVault',
        tags: ['Tools'],
        summary: 'Export vault',
        description: `Exports every live vault item (not the trash) and every folder, still encrypted, as a JSON file attachment (\`Content-Disposition: attachment\`). Rows never carry the account id (\`userId\`) or the version counter (\`__v\`); each keeps its \`_id\`, which every format-v2 field is sealed to. Streamed as it is read from the database (chunked; no \`Content-Length\`), under the same send deadline as the backup download. Refused with 413, before the first byte, when the export would exceed EXPORT_MAX_SIZE_MB. Rate limited: 10 req/user per 15 min + ${PASSWORD_VERIFY_LIMIT}, one budget per account shared by every request that re-checks the master password.${HEAVY_RESPONSE_ADMISSION}`,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['authHash'],
                properties: {
                  format: { type: 'string', enum: ['json'], default: 'json' },
                  authHash: { type: 'string', minLength: 1, maxLength: 100 },
                  portableFormat: {
                    type: 'string',
                    enum: ['bitwarden-json', 'bitwarden-csv', 'chrome-csv'],
                    description:
                      'Audit metadata only. Records which portable plaintext format the browser produced from this response. The server does not branch on it; the response body is identical whether or not it is sent.',
                  },
                },
              },
            },
          },
        },
        responses: {
          200: {
            description: 'Export data (JSON)',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'object',
                      properties: {
                        items: {
                          type: 'array',
                          items: { $ref: '#/components/schemas/VaultItemResponse' },
                        },
                        exportedAt: {
                          type: 'string',
                          format: 'date-time',
                          description:
                            'Declared by earlier revisions of this document; never sent. The export time is `metadata.exportDate`.',
                        },
                        folders: {
                          type: 'array',
                          items: { $ref: '#/components/schemas/FolderResponse' },
                        },
                        metadata: {
                          type: 'object',
                          properties: {
                            exportDate: { type: 'string', format: 'date-time' },
                            version: { type: 'string', description: 'The server release.' },
                            itemCount: { type: 'integer' },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          400: { $ref: '#/components/responses/ValidationError' },
          401: { $ref: '#/components/responses/Unauthorized' },
          404: { $ref: '#/components/responses/NotFound' },
          409: HEAVY_RESPONSE_BUSY,
          413: errorResponse('The export would exceed EXPORT_MAX_SIZE_MB. Nothing is sent.'),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/tools/import': {
      post: {
        operationId: 'importVault',
        tags: ['Tools'],
        summary: 'Import vault items',
        description:
          'Executes already-decided import operations. The client parses the source export (Bitwarden, LastPass, KeePass, Chrome, Firefox, 1Password, generic CSV, or a native H-Vault export), resolves conflicts against its own decrypted vault, and encrypts every item locally before calling this endpoint; the server never sees plaintext, never parses the source format, and performs no matching of its own. Identity is computed in the browser from decrypted content — a login matches on its site and username, every other type on its exact content — and is neither transmitted nor stored, so `conflictStrategy` arrives already applied. The server validates ownership, field lengths and the per-account item cap, then applies exactly the `inserts` and `updates` it was given, under a per-user lock and (where the topology supports it) one transaction. Max 10,000 operations per request (large imports are split into several sequential requests by the client, which cannot change the outcome). The storage quota is checked for the request as a whole, before any row is written: ' +
          VAULT_QUOTA_NOTE +
          ' Rate limited by `importLimiter`: 60 req/user per 15 min.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('ImportRequest'),
        responses: {
          201: {
            description: 'Import result',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: {
                      type: 'object',
                      properties: {
                        insertedCount: { type: 'integer' },
                        updatedCount: { type: 'integer' },
                        insertedIds: {
                          type: 'array',
                          items: { type: 'string' },
                          description:
                            'The id each insert was stored under, in the order the inserts were sent, so a client that derived ids from `idNonce` can confirm every row landed where its fields were sealed.',
                        },
                      },
                    },
                    message: { type: 'string' },
                  },
                },
              },
            },
          },
          400: {
            description:
              'The body failed schema validation (a missing or malformed ciphertext field, tag or `passwordHistory` entry rejects the whole request); an update names an item that does not exist, is in the trash, or is not yours; the same id appears twice; a field is over-length; or the import would exceed the per-account item cap. Nothing is written.',
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          409: staleVaultKeyConflict(
            'The same status, carrying no `data`, also reports a vault-key rotation in flight, another import for this account already running, an insert whose `idNonce` derives an id that is already stored (nothing is inserted), and an item an update targeted having been modified or removed mid-request. Under `skip` and `overwrite`, re-running the import is safe: the client re-resolves against the current vault and sends only what is left. Under `keep_both` nothing is ever matched, so a re-run inserts the rows that already landed a second time.' +
              RESEAL_LOCK_BUSY +
              ACCOUNT_BODY_BUSY,
          ),
          ...ACCOUNT_BODY_REFUSALS,
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },

    // -- Backup --
    '/backup/setup': {
      post: {
        operationId: 'setupBackup',
        tags: ['Backup'],
        summary: 'Setup backup encryption',
        description:
          'Configures the backup encryption key (BWK). The client generates and encrypts the BWK before sending. ' +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('BackupSetupRequest'),
        responses: {
          200: successResponse('Backup configured'),
          400: { $ref: '#/components/responses/ValidationError' },
          401: BACKUP_KEY_PROOF_REFUSED,
          404: { $ref: '#/components/responses/NotFound' },
          409: staleVaultKeyConflict(
            "The wrapper this request stores is the account's vault key sealed under the backup " +
              'key, so it is guarded like any other write derived from that key. The same status, ' +
              'carrying no `data`, is also how a vault-key rotation that is currently in progress ' +
              'is reported; that one is retried unchanged once it finishes.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/settings': {
      put: {
        operationId: 'updateBackupSettings',
        tags: ['Backup'],
        summary: 'Update backup settings',
        description:
          'Updates the backup schedule and switch. Rate limited: 60 req/user per minute. A body that carries `backupEmails` is refused with 400 naming PUT /backup/recipients, and nothing in it is stored.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('BackupSettingsRequest'),
        responses: {
          200: {
            description: 'Backup settings updated',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    data: { type: 'object' },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          400: { $ref: '#/components/responses/ValidationError' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/recipients': {
      put: {
        operationId: 'updateBackupRecipients',
        tags: ['Backup'],
        summary: 'Replace the backup recipients',
        description:
          "Replaces where mailed backups go. Requires the master-password proof. The account's own address is confirmed at once and an address that has already confirmed stays confirmed; every other address is stored unconfirmed and is emailed a single-use confirmation link (valid 24 hours), and receives no backup until it follows it. Confirmation emails count toward the account's daily limit of 30 backup emails; any not sent now are sent hourly. Saving the list is also how suspended addresses are approved again. " +
          PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('BackupRecipientsRequest'),
        responses: {
          200: jsonEnvelope(
            'Recipients saved',
            { $ref: '#/components/schemas/BackupRecipientsResponse' },
            { message: { type: 'string' } },
          ),
          400: { $ref: '#/components/responses/ValidationError' },
          401: { $ref: '#/components/responses/Unauthorized' },
          404: { $ref: '#/components/responses/NotFound' },
          409: errorResponse(
            'The recipients changed while this update was being saved (a confirmation or a suspension landed in between). Nothing was stored; reload and retry.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/recipients/confirm': {
      post: {
        operationId: 'confirmBackupRecipient',
        tags: ['Backup'],
        summary: 'Confirm a backup recipient address',
        description:
          'Called by the page a confirmation link opens (the token travels in the URL fragment). Needs no session: the token is the whole credential, bound to one account, one address and that address\'s current state, and it works once. A password reset, a password change or "log out everywhere" invalidates every link already sent. Rate limited: 20 req/IP per 15 min.',
        requestBody: jsonRequestBody('ConfirmBackupRecipientRequest'),
        responses: {
          200: successResponse('Address confirmed (the body names no account)'),
          403: { $ref: '#/components/responses/Forbidden' },
          400: errorResponse(
            'The token is invalid, expired, already used, superseded, or its address is no longer waiting to confirm. All of these are answered the same way.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/trigger': {
      post: {
        operationId: 'triggerBackup',
        tags: ['Backup'],
        summary: 'Trigger backup now',
        description: `Creates and emails an encrypted backup immediately, to the CONFIRMED recipients only (with no recipients at all, to the account address; never to it as a stand-in for recipients that have not confirmed). Every recipient counts toward the account's daily limit of 30 backup emails. Rate limited: 10 req/user per 15 min.${HEAVY_RESPONSE_ADMISSION}`,
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          400: errorResponse('Backup encryption has not been set up yet.'),
          404: { $ref: '#/components/responses/NotFound' },
          409: errorResponse(
            'A backup is already in progress for this account, or this account already has a backup download, a mailed backup or an export in progress (no `data`); or nothing was sent because no recipient has confirmed yet (the run is recorded as failed and the account address is told, at most once until the recipients change or a backup is delivered, within the daily limit), or because sending to every confirmed recipient would go over the daily limit of 30 backup emails (a run is claimed whole, never part-sent); or ' +
              BACKUP_KEYS_UNSETTLED +
              ' (the run is recorded as failed, nothing is mailed, no `data`).',
          ),
          413: errorResponse('The backup would exceed BACKUP_MAX_SIZE_MB. Nothing is sent.'),
          200: successResponse('Backup triggered'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/download': {
      get: {
        operationId: 'downloadBackup',
        tags: ['Backup'],
        summary: 'Download backup',
        description: `Downloads the account's encrypted backup. Its rows never carry the account id (\`userId\`) or the version counter (\`__v\`); each keeps the \`_id\` a restore matches on. Streamed as it is read from the database (chunked; no \`Content-Length\`). The size is decided before the first byte, so an oversized backup is a whole 413. A client that has not taken the file by an absolute deadline (its estimated size at 128 KiB/s, plus 30 s) is cut off, and a failure after the first byte ends the connection rather than appending an error, so a truncated file is never mistaken for a whole one. The keys in the file are read before its first row and checked again after its last: if they changed meanwhile, the file is refused with 409 while nothing has been sent, and cut off before its end afterwards. The download is recorded (\`backup_download\` with \`completed\`) whether or not it finished. \`HEAD\` is refused with 405, because it would record a backup that was never sent. It carries no document: a browser-built full backup reads this download first and adds every document's stored ciphertext to it. Rate limited: 10 req/user per 15 min.${HEAVY_RESPONSE_ADMISSION}`,
        security: [{ bearerAuth: [] }],
        responses: {
          400: errorResponse('Backup encryption has not been set up yet.'),
          404: { $ref: '#/components/responses/NotFound' },
          409: errorResponse(
            `${HEAVY_RESPONSE_BUSY_TEXT} Or ${BACKUP_KEYS_UNSETTLED} (no \`data\`, nothing is recorded).`,
          ),
          413: errorResponse('The backup would exceed BACKUP_MAX_SIZE_MB. Nothing is sent.'),
          200: {
            description:
              'Encrypted backup file, sent as `application/json` with `Content-Disposition: attachment; filename="hvault-backup-<timestamp>.enc"`: a JSON document whose rows are ciphertext. `application/octet-stream` is kept from earlier revisions of this document and is never sent.',
            content: {
              'application/json': {
                schema: { type: 'object', additionalProperties: true },
              },
              'application/octet-stream': {
                schema: { type: 'string', format: 'binary' },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/history': {
      get: {
        operationId: 'getBackupHistory',
        tags: ['Backup'],
        summary: 'Backup history',
        description: 'Returns paginated backup history log.',
        security: [{ bearerAuth: [] }],
        parameters: [...LOG_PAGE_PARAMS],
        responses: {
          200: pageEnvelope('Backup log entries', '#/components/schemas/BackupLogEntry'),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/change-password': {
      put: {
        operationId: 'changeBackupPassword',
        tags: ['Backup'],
        summary: 'Change backup password',
        description: 'Re-encrypts the BWK with a new backup password. ' + PASSWORD_VERIFY_BUDGET,
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('BackupChangePasswordRequest'),
        responses: {
          200: successResponse('Backup password changed'),
          400: { $ref: '#/components/responses/ValidationError' },
          401: BACKUP_KEY_PROOF_REFUSED,
          404: { $ref: '#/components/responses/NotFound' },
          409: staleVaultKeyConflict(
            "Re-keying backup encryption re-seals the account's vault key under a new backup " +
              'key, so it is guarded like any other write derived from that key. The same status, ' +
              'carrying no `data`, is also how a vault-key rotation that is currently in progress ' +
              'is reported; that one is retried unchanged once it finishes.',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/backup/restore': {
      post: {
        operationId: 'restoreBackup',
        tags: ['Backup'],
        summary: 'Restore from backup',
        description:
          'Restores vault items and folders from an encrypted backup file. Supports skip, overwrite, and keep_both conflict strategies. A browser-built full backup carries documents as well; the browser restores those through the document upload routes, filing them with the `folderIdMap` this answer returns. ' +
          PASSWORD_VERIFY_LARGE_BODY_BUDGET +
          ' Each server process admits at most one restore or key rotation per account at a time, and a few in total; a request past the process budget waits for a slot before its body is read.',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('RestoreBackupRequest'),
        responses: {
          200: {
            description: 'Backup restored',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    success: { type: 'boolean', example: true },
                    message: { type: 'string' },
                    data: {
                      type: 'object',
                      properties: {
                        itemsRestored: { type: 'integer' },
                        itemsSkipped: { type: 'integer' },
                        foldersRestored: { type: 'integer' },
                        foldersSkipped: { type: 'integer' },
                        itemSkipReasons: {
                          type: 'array',
                          description:
                            'One entry per item not stored as requested: `itemId` (the item’s `_id` in the file; without a valid one, `unknown` for `invalid_item_type` and `missing_encryption_fields`, and an id the server made up otherwise) and a machine-readable `reason` such as `conflict_skipped`, `invalid_item_type`, `missing_encryption_fields`, or `storage_limit` (no room left in the account storage quota, or under the item limit once another request took the last place; the rest of the restore goes on).',
                          items: {
                            type: 'object',
                            properties: { itemId: { type: 'string' }, reason: { type: 'string' } },
                          },
                        },
                        folderSkipReasons: {
                          type: 'array',
                          description:
                            'One entry per folder not stored as requested: `folderId` and a machine-readable `reason` such as `conflict_skipped`, or `storage_limit` (no room left in the account storage quota, or under the folder limit once another request took the last place; when the folder in the backup matched one the account already has, overwrite or keep both, its items are restored into that folder, and only a folder that would have been new leaves them unfiled).',
                          items: {
                            type: 'object',
                            properties: {
                              folderId: { type: 'string' },
                              reason: { type: 'string' },
                            },
                          },
                        },
                        folderIdMap: {
                          type: 'array',
                          description:
                            "Which of this account's folders each backup folder became: the folder it matched, the one it overwrote, or the one the restore created for it. A backup folder that could not be stored and matched nothing is absent. Added in 0.22.0.",
                          items: {
                            type: 'object',
                            properties: {
                              backupId: { type: 'string' },
                              folderId: { type: 'string' },
                            },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          401: { $ref: '#/components/responses/Unauthorized' },
          400: { $ref: '#/components/responses/ValidationError' },
          409: staleVaultKeyConflict(
            'A restore never replaces the vault key, which is exactly why the generation matters here: the rows arrive already re-encrypted under whichever key the client held, so a rotation that commits in between would strand every one of them. The same status, carrying no `data`, also reports a vault-key rotation currently in progress; a backup carrying a field sealed to its row (an IV beginning `v2:`), which only a client that could not open it sends unchanged and which a restore under a fresh id would leave unreadable; and, before the body is read, a restore or key rotation this account already has in flight.' +
              RESEAL_LOCK_BUSY +
              ' It also answers an overwrite whose row other requests kept changing while the restore saved it (three attempts); the rows restored before it stay restored.',
          ),
          ...LARGE_BODY_REFUSALS,
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/releases/status': {
      get: {
        operationId: 'getReleaseStatus',
        tags: ['Releases'],
        summary: 'Get the running version and release-notes state',
        description:
          'The version this server runs, how many releases this account has not yet read the notes of, whether they open by themselves, and, for accounts in the update audience only, what the server last learned about newer releases. Rate limited: 60 req/user per minute (shared).',
        security: [{ bearerAuth: [] }],
        responses: {
          200: jsonEnvelope('Release status', { $ref: '#/components/schemas/ReleaseStatus' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/releases/notes': {
      get: {
        operationId: 'listReleaseNotes',
        tags: ['Releases'],
        summary: 'List the release notes',
        description:
          'Every release up to the running version, newest first, as this account may read them: administrator-only items are left out for accounts outside the update audience, and a release left with no highlight to show is left out whole. Rate limited: 60 req/user per minute (shared).',
        security: [{ bearerAuth: [] }],
        responses: {
          200: jsonEnvelope('Release notes', { $ref: '#/components/schemas/ReleaseNotesList' }),
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/releases/seen': {
      post: {
        operationId: 'markReleaseNotesSeen',
        tags: ['Releases'],
        summary: 'Acknowledge the release notes',
        description:
          'Records that this account read the notes up to `version`. Moves forward only and never past the running version. Rate limited: 60 req/user per minute (shared).',
        security: [{ bearerAuth: [], csrfToken: [] }],
        requestBody: jsonRequestBody('MarkReleaseNotesSeenRequest'),
        responses: {
          200: jsonEnvelope('The stored watermark', {
            $ref: '#/components/schemas/ReleaseNotesSeen',
          }),
          400: { $ref: '#/components/responses/ValidationError' },
          401: { $ref: '#/components/responses/Unauthorized' },
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
    '/releases/update-check': {
      post: {
        operationId: 'checkForUpdateNow',
        tags: ['Releases'],
        summary: 'Check GitHub for a newer release now',
        description:
          'For accounts in the update audience. Asks GitHub at most once every five minutes, whoever calls it, and otherwise answers from the stored state. Rate limited: 60 req/user per minute (shared).',
        security: [{ bearerAuth: [], csrfToken: [] }],
        responses: {
          200: jsonEnvelope('The update status', {
            $ref: '#/components/schemas/UpdateCheckResult',
          }),
          401: { $ref: '#/components/responses/Unauthorized' },
          403: errorResponse(
            "The account is not one of this server's administrators for release news",
          ),
          409: errorResponse(
            'Update checks are turned off on this server (UPDATE_CHECK_ENABLED=false)',
          ),
          429: { $ref: '#/components/responses/RateLimited' },
        },
      },
    },
  },
};
