import { z } from '../zod.js';
import {
  objectIdSchema,
  optionalVaultKeyVersionSchema,
  paginationSchema,
  requireOneWrapperIv,
  rowIdNonceSchema,
  sentVaultKeyBindingSchema,
} from './common.js';
import { documentKeyRewrapSchema } from './document.js';
import {
  ITEM_TYPES,
  CUSTOM_FIELD_TYPES,
  URI_MATCH_TYPES,
  NOTE_FORMATS,
  MAX_TAGS_PER_ITEM,
  MAX_BULK_OPERATIONS,
  PASSWORD_HISTORY_MAX,
  MAX_ENCRYPTED_NAME_LENGTH,
  MAX_ENCRYPTED_DATA_LENGTH,
  MAX_NOTE_CONTENT_LENGTH,
  MAX_LOGIN_BACKUP_CODES,
  MAX_LOGIN_BACKUP_CODE_LENGTH,
  MAX_LOGIN_USERNAME_LENGTH,
  MAX_LOGIN_PASSWORD_LENGTH,
  MAX_LOGIN_TOTP_LENGTH,
  MAX_URI_LENGTH,
  MAX_URIS_PER_ITEM,
  MAX_CUSTOM_FIELD_NAME_LENGTH,
  MAX_CUSTOM_FIELDS_PER_ITEM,
  MAX_SECRET_DESCRIPTION_LENGTH,
  MAX_CARD_CARDHOLDER_NAME_LENGTH,
  MAX_CARD_BRAND_LENGTH,
  MAX_CARD_NUMBER_LENGTH,
  MAX_CARD_EXP_MONTH_LENGTH,
  MAX_CARD_EXP_YEAR_LENGTH,
  MAX_CARD_CVV_LENGTH,
  MAX_IDENTITY_NAME_LENGTH,
  MAX_IDENTITY_EMAIL_LENGTH,
  MAX_IDENTITY_PHONE_LENGTH,
  MAX_IDENTITY_PHONES,
  MAX_IDENTITY_PHONE_LABEL_LENGTH,
  MAX_IDENTITY_COMPANY_LENGTH,
  MAX_IDENTITY_SSN_LENGTH,
  MAX_IDENTITY_PASSPORT_LENGTH,
  MAX_ADDRESS_STREET_LENGTH,
  MAX_ADDRESS_CITY_LENGTH,
  MAX_ADDRESS_STATE_LENGTH,
  MAX_ADDRESS_ZIP_LENGTH,
  MAX_ADDRESS_COUNTRY_LENGTH,
  MAX_ADDRESS_DELIVERY_NOTES_LENGTH,
  MAX_DOCUMENTS_PER_ROTATION,
  MAX_FIELD_IV_LENGTH,
  MAX_FOLDERS_PER_USER,
  MAX_ITEMS_PER_USER,
  MAX_WRAPPED_VAULT_KEY_LENGTH,
  MAX_VAULT_KEY_IV_LENGTH,
  MAX_VAULT_KEY_TAG_LENGTH,
} from '../constants/index.js';
import type { ItemType } from '../constants/index.js';
import { normalizeUri } from '../utils/index.js';

/**
 * The retained previous passwords of one item, as a write envelope carries them.
 *
 * ONE definition, shared by every WRITE envelope that carries one
 * (`updateVaultItemSchema` and the items leg of `bulkReEncryptSchema` are the
 * same payload, and a second copy is a second place for `PASSWORD_HISTORY_MAX` or
 * a ciphertext bound to drift). The response schema below deliberately does NOT
 * use it: it validates a raw server response before decryption, where the rule is
 * "shaped like a string" rather than "produced by this client", and tightening it
 * would make an older row unreadable rather than merely unverified.
 *
 * No write envelope names a `searchHash` any more (F-12): the keyed hash of the
 * name is not stored, and an older client that still sends one has it dropped
 * here, by Zod's default for an undeclared key, before any handler sees it.
 */
const passwordHistoryWriteSchema = z
  .array(
    z.object({
      encryptedPassword: z.string().min(1).max(MAX_ENCRYPTED_DATA_LENGTH),
      iv: z.string().min(1).max(24),
      tag: z.string().min(1).max(32),
      // Accept both UTC (Z) and timezone offsets (+05:00) for consistency with expiresAt
      changedAt: z.iso.datetime({ offset: true }),
    }),
  )
  .max(PASSWORD_HISTORY_MAX)
  .optional();

export const createVaultItemSchema = z.object({
  itemType: z.enum(ITEM_TYPES),
  folderId: objectIdSchema.optional(),
  tags: z.array(z.string().trim().min(1).max(50)).max(MAX_TAGS_PER_ITEM).default([]),
  favorite: z.boolean().default(false),
  encryptedData: z.string().min(1).max(MAX_ENCRYPTED_DATA_LENGTH),
  dataIv: z.string().min(1).max(24),
  dataTag: z.string().min(1).max(32),
  encryptedName: z.string().min(1).max(MAX_ENCRYPTED_NAME_LENGTH),
  nameIv: z.string().min(1).max(24),
  nameTag: z.string().min(1).max(32),
  // The nonce the new row's id is derived from, so the six ciphertext fields above
  // can be bound to that id before the row exists. See `rowIdNonceSchema`.
  idNonce: rowIdNonceSchema.optional(),
  // The vault-key generation the six ciphertext fields above were sealed under.
  // See `optionalVaultKeyVersionSchema`.
  vaultKeyVersion: optionalVaultKeyVersionSchema,
});

export const updateVaultItemSchema = z
  .object({
    folderId: objectIdSchema.nullable().optional(),
    tags: z.array(z.string().trim().min(1).max(50)).max(MAX_TAGS_PER_ITEM).optional(),
    favorite: z.boolean().optional(),
    encryptedData: z.string().min(1).max(MAX_ENCRYPTED_DATA_LENGTH).optional(),
    dataIv: z.string().min(1).max(24).optional(),
    dataTag: z.string().min(1).max(32).optional(),
    encryptedName: z.string().min(1).max(MAX_ENCRYPTED_NAME_LENGTH).optional(),
    nameIv: z.string().min(1).max(24).optional(),
    nameTag: z.string().min(1).max(32).optional(),
    passwordHistory: passwordHistoryWriteSchema,
    // The vault-key generation any ciphertext in this update was sealed under.
    // See `optionalVaultKeyVersionSchema`.
    vaultKeyVersion: optionalVaultKeyVersionSchema,
  })
  .refine(
    (data) => {
      const hasData = data.encryptedData !== undefined;
      const hasDataIv = data.dataIv !== undefined;
      const hasDataTag = data.dataTag !== undefined;
      return hasData === hasDataIv && hasDataIv === hasDataTag;
    },
    { message: 'encryptedData, dataIv, and dataTag must all be provided together or all omitted' },
  )
  .refine(
    (data) => {
      const hasName = data.encryptedName !== undefined;
      const hasNameIv = data.nameIv !== undefined;
      const hasNameTag = data.nameTag !== undefined;
      return hasName === hasNameIv && hasNameIv === hasNameTag;
    },
    { message: 'encryptedName, nameIv, and nameTag must all be provided together or all omitted' },
  );

export const listVaultItemsSchema = paginationSchema.extend({
  itemType: z.enum(ITEM_TYPES).optional(),
  folderId: objectIdSchema.optional(),
  // z.stringbool() parses canonical string booleans ("true"/"false", "1"/"0",
  // etc.) from query params so ?favorite=false / ?trash=false mean what they
  // say. z.coerce.boolean() (== Boolean(input)) treats any non-empty string as
  // true, inverting these filters. It is intentionally stricter: a non-canonical
  // value (e.g. ?trash=maybe) is rejected rather than silently coerced. An
  // absent param still yields undefined via .optional().
  favorite: z.stringbool().optional(),
  trash: z.stringbool().optional(),
  sortBy: z.enum(['createdAt', 'updatedAt', 'itemType', 'favorite']).default('updatedAt'),
  sortOrder: z.enum(['asc', 'desc']).default('desc'),
});

export const listTrashSchema = paginationSchema.extend({
  sortBy: z.enum(['deletedAt', 'createdAt', 'updatedAt', 'itemType']).default('deletedAt'),
  sortOrder: z.enum(['asc', 'desc']).default('desc'),
});

export const bulkDeleteSchema = z.object({
  ids: z.array(objectIdSchema).min(1).max(MAX_BULK_OPERATIONS),
});

export const bulkMoveSchema = z.object({
  ids: z.array(objectIdSchema).min(1).max(MAX_BULK_OPERATIONS),
  folderId: objectIdSchema.nullable(),
});

/** Collects the ids that appear more than once in one leg of a rotation payload. */
function duplicateIds(entries: { id: string }[]): string[] {
  const seen = new Set<string>();
  const repeated = new Set<string>();
  for (const entry of entries) {
    if (seen.has(entry.id)) {
      repeated.add(entry.id);
    }
    seen.add(entry.id);
  }
  return [...repeated];
}

/** Adds one issue per leg that names a row twice, at that leg's path. */
function refuseRepeatedIds(ctx: z.RefinementCtx, legs: Record<string, { id: string }[]>): void {
  for (const [leg, entries] of Object.entries(legs)) {
    const repeated = duplicateIds(entries);
    if (repeated.length > 0) {
      ctx.addIssue({
        code: 'custom',
        path: [leg],
        message: `${leg} contains duplicate ids: ${repeated.join(', ')}`,
      });
    }
  }
}

export const bulkReEncryptSchema = z
  .object({
    authHash: z.string().min(1).max(100),
    idempotencyKey: z.uuid().optional(),
    items: z
      .array(
        z.object({
          id: objectIdSchema,
          encryptedName: z.string().min(1).max(MAX_ENCRYPTED_NAME_LENGTH),
          nameIv: z.string().min(1).max(24),
          nameTag: z.string().min(1).max(32),
          encryptedData: z.string().min(1).max(MAX_ENCRYPTED_DATA_LENGTH),
          dataIv: z.string().min(1).max(24),
          dataTag: z.string().min(1).max(32),
          passwordHistory: passwordHistoryWriteSchema,
          /**
           * The IVs the row carried when this client READ it, sent back as a
           * precondition: every ciphertext write mints fresh IVs, so a row whose
           * stored IVs differ was rewritten (an edit on another device or tab)
           * after the enumeration this payload was built from, and rotating it
           * would overwrite that edit with the older content. The server refuses
           * such a rotation with a 409 and writes nothing. Both or neither (see
           * below); optional so an older page keeps rotating as it always did.
           */
          priorNameIv: z.string().min(1).max(MAX_FIELD_IV_LENGTH).optional(),
          priorDataIv: z.string().min(1).max(MAX_FIELD_IV_LENGTH).optional(),
        }),
      )
      .min(0)
      .max(10_000),
    folders: z
      .array(
        z.object({
          id: objectIdSchema,
          encryptedName: z.string().min(1).max(MAX_ENCRYPTED_NAME_LENGTH),
          nameIv: z.string().min(1).max(24),
          nameTag: z.string().min(1).max(32),
          /** The name IV the folder carried when this client read it; see the items leg. */
          priorNameIv: z.string().min(1).max(MAX_FIELD_IV_LENGTH).optional(),
        }),
      )
      .max(1000)
      .optional()
      .default([]),
    /**
     * The documents leg: one rewrapped DEK per document, active and trashed alike.
     *
     * Optional with a `[]` default for the same reason `folders` is: a client that
     * predates the document store, or an account on a server with no storage
     * configured, sends nothing and rotates exactly as it did before.
     *
     * The cap is `MAX_DOCUMENTS_PER_ROTATION` and NOT the per-user ceiling, and
     * the difference is load-bearing: the server checks the document count only
     * when a transfer is opened, so an account can finish
     * `MAX_CONCURRENT_DOCUMENT_UPLOADS_PER_USER - 1` rows past the advertised
     * limit. The handler's completeness check requires this payload to name EVERY
     * row the account holds, so a cap at the advertised limit would leave such an
     * account unable to rotate at all — too long for this schema and too short for
     * the coverage check, at the same time. That constant's own comment carries the
     * derivation.
     */
    documents: z
      .array(documentKeyRewrapSchema)
      .max(MAX_DOCUMENTS_PER_ROTATION)
      .optional()
      .default([]),
    newEncryptedVaultKey: z.string().min(1).max(200),
    newVaultKeyIv: z.string().min(1).max(24).optional(),
    newVaultKeyTag: z.string().min(1).max(32),
    newVaultKeyBinding: sentVaultKeyBindingSchema.optional(),
    /**
     * Abandon an interrupted rotation's stored key instead of finishing it.
     *
     * While `User.pendingEncryptedVaultKey` is set, the server accepts only a
     * rotation that commits THAT wrapper — the crash left rows sealed under it and
     * nothing else anywhere stores it, so a rotation to any other key would strand
     * them for ever behind a 200. This flag is the explicit, opt-in way to say so
     * deliberately, and exists because finishing can fail for good (a wrapper
     * that no longer opens the rows it was moving). A master-password change is
     * not such a case: it carries the wrapper across under the new MEK, or is
     * refused. Without an escape, such an account could never rotate its vault
     * key again.
     *
     * Optional and absent-means-false, so an older client cannot discard a key by
     * accident, and so adding it is not a breaking change on the wire.
     */
    discardPendingVaultKey: z.boolean().optional(),
    /**
     * Re-seal every row under the SAME vault key instead of rotating to a new one.
     *
     * The format backfill: it runs the whole rotation machinery (the fence, the
     * lock, the completeness check, crash recovery) but stores no new key, moves
     * no generation and writes no pending wrapper, because the key does not
     * change. The three `newVaultKey*` fields must then equal the account's
     * STORED wrapper, and `vaultKeyVersion` and `idempotencyKey` are required: a re-seal sealed under a
     * key another session has since rotated away would otherwise store every row
     * under a retired key behind a 200.
     */
    reseal: z.boolean().optional(),
    /**
     * The vault-field format the sending client understands. `2` says it can read
     * and write fields bound to their row. A rotation that carries a bound field
     * WITHOUT this is refused: only a client that could not open that field would
     * send it back unchanged, and it would then be left under the retired key.
     */
    vaultFieldFormat: z.literal(2).optional(),
    // The vault-key generation this request rotates FROM (a re-seal's: the one its
    // ciphertext was sealed under). Checked for EVERY rotation, and refused when
    // superseded or, once the account has rotated, absent; required when `reseal`
    // is set (below). Optional on the wire only so the schema stays non-breaking.
    vaultKeyVersion: optionalVaultKeyVersionSchema,
  })
  /**
   * No leg may name the same row twice.
   *
   * The handler checks COVERAGE by comparing distinct ids against the account's
   * row count, and a repeat would otherwise let a payload reach the right
   * cardinality while leaving a row behind: `[A, A, B]` against `{A, B, C}` passes
   * the missing-id abort, because every id it names does exist and is owned. A
   * paginated enumeration that double-reads a page under a concurrent write emits
   * exactly that, so this rejects a buggy client before it rejects a hostile one.
   * Refusing it here, at 400, also keeps the handler's own check a pure coverage
   * question rather than two questions wearing one status code.
   */
  .superRefine((data, ctx) => {
    requireOneWrapperIv(ctx, 'newVaultKeyIv', data.newVaultKeyIv, data.newVaultKeyBinding);
    if (data.reseal === true && data.vaultKeyVersion === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['vaultKeyVersion'],
        message: 'A re-seal must name the vault-key generation it was sealed under',
      });
    }
    // And its idempotency key: besides making a retry safe, it is what makes the
    // re-seal's commit a real write to the account on every attempt, so a key
    // replaced underneath it is a write conflict rather than an unseen change.
    if (data.reseal === true && data.idempotencyKey === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['idempotencyKey'],
        message: 'A re-seal must carry an idempotency key',
      });
    }
    if (data.reseal === true && data.discardPendingVaultKey === true) {
      ctx.addIssue({
        code: 'custom',
        path: ['discardPendingVaultKey'],
        message: 'A re-seal cannot abandon an interrupted rotation',
      });
    }
    // An item's two prior IVs are one precondition: a half pair would pin the
    // write on one field while the other changed unseen.
    data.items.forEach((item, index) => {
      if ((item.priorNameIv === undefined) !== (item.priorDataIv === undefined)) {
        ctx.addIssue({
          code: 'custom',
          path: ['items', index, item.priorNameIv === undefined ? 'priorNameIv' : 'priorDataIv'],
          message: 'priorNameIv and priorDataIv must be sent together or not at all',
        });
      }
    });
    refuseRepeatedIds(ctx, { items: data.items, folders: data.folders, documents: data.documents });
  });

/**
 * `POST /vault/items/purge-unreadable`: the owner permanently deleting the entries
 * no key the account stores can open (the ones a master password reset leaves
 * behind).
 *
 * The server cannot tell which rows those are (it never holds a key), so the
 * owner's client names them after checking each one, and every name carries the
 * IVs the row had when it was judged: the server deletes a row only while its
 * stored IVs are still those, so a row re-sealed, recovered or edited since the
 * check (each mints fresh IVs) is kept. The wrapper is the one the client judged
 * readability under, and the deletion is refused unless it is still the account's
 * (a reset replaces the key without moving `vaultKeyVersion`, so the generation
 * cannot prove it). Strict objects: an unexpected key is refused, never stripped.
 */
export const purgeUnreadableSchema = z
  .strictObject({
    authHash: z.string().min(1).max(100),
    encryptedVaultKey: z.string().min(1).max(MAX_WRAPPED_VAULT_KEY_LENGTH),
    vaultKeyIv: z.string().min(1).max(MAX_VAULT_KEY_IV_LENGTH),
    vaultKeyTag: z.string().min(1).max(MAX_VAULT_KEY_TAG_LENGTH),
    items: z
      .array(
        z.strictObject({
          id: objectIdSchema,
          nameIv: z.string().min(1).max(MAX_FIELD_IV_LENGTH),
          dataIv: z.string().min(1).max(MAX_FIELD_IV_LENGTH),
        }),
      )
      .max(MAX_ITEMS_PER_USER),
    folders: z
      .array(
        z.strictObject({
          id: objectIdSchema,
          nameIv: z.string().min(1).max(MAX_FIELD_IV_LENGTH),
        }),
      )
      .max(MAX_FOLDERS_PER_USER),
  })
  .superRefine((data, ctx) => {
    if (data.items.length + data.folders.length === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['items'],
        message: 'Name at least one entry or folder to delete',
      });
    }
    refuseRepeatedIds(ctx, { items: data.items, folders: data.folders });
  });

// ---------------------------------------------------------------------------
// API response validation schemas (pre-decryption shape check)
// ---------------------------------------------------------------------------

/**
 * Validates the shape of a vault item response from the API before attempting
 * decryption. Catches malformed responses (missing fields, partial corruption)
 * early with a clear error instead of a cryptic decryption failure.
 *
 * `userId` is intentionally absent — the server strips it from every response
 * shape (toJSON transform + `.select('-userId')` projections) because the
 * authenticated session already determines the owner. Schema validation must
 * not require a field the API does not send.
 */
export const vaultItemResponseSchema = z.object({
  _id: z.string().min(1),
  itemType: z.enum(ITEM_TYPES),
  folderId: z.string().optional(),
  tags: z.array(z.string()),
  favorite: z.boolean(),
  encryptedData: z.string().min(1),
  dataIv: z.string().min(1),
  dataTag: z.string().min(1),
  encryptedName: z.string().min(1),
  nameIv: z.string().min(1),
  nameTag: z.string().min(1),
  passwordHistory: z
    .array(
      z.object({
        encryptedPassword: z.string().min(1),
        iv: z.string().min(1),
        tag: z.string().min(1),
        changedAt: z.string().min(1),
      }),
    )
    .optional(),
  createdAt: z.string().min(1),
  updatedAt: z.string().min(1),
  deletedAt: z.string().optional(),
});

/**
 * Validates the shape of a folder response from the API before attempting
 * decryption.
 *
 * `userId` is intentionally absent for the same reason as
 * {@link vaultItemResponseSchema}.
 */
export const folderResponseSchema = z.object({
  _id: z.string().min(1),
  encryptedName: z.string().min(1),
  nameIv: z.string().min(1),
  nameTag: z.string().min(1),
  parentId: z.string().optional(),
  icon: z.string().optional(),
  color: z.string().optional(),
  sortOrder: z.number(),
  createdAt: z.string().min(1),
  updatedAt: z.string().min(1),
});

// ---------------------------------------------------------------------------
// Decrypted vault item data schemas (client-side validation after decryption)
//
// EVERY schema below runs in STRIP mode: an unknown key is silently dropped from
// the parsed output rather than rejected. That is `z.object()`'s default and is
// relied on as an invariant, not an accident — see `addressSchema` for the case
// where it is what keeps a field off a whole item type. These declarations used
// to append a redundant `.strip()` to say so; zod documents that call as
// unnecessary ("This is the default behavior"), so it now lives here as one
// statement instead of six identical ones.
//
// Because they run on every DECRYPT (`vaultStore.decryptItem`) AND, since the
// client-side pre-flight was added, on every WRITE (`vaultStore.createItem` /
// `updateItem`), a rejection is user-visible in both directions: on the way out it
// degrades the item to the "could not be fully decoded" notice, and on the way in
// it blocks the save with a message. Keep them permissive about FORMAT and strict
// about LENGTH.
// ---------------------------------------------------------------------------

const customFieldSchema = z.object({
  name: z.string().min(1).max(MAX_CUSTOM_FIELD_NAME_LENGTH),
  value: z.string().max(MAX_NOTE_CONTENT_LENGTH),
  type: z.enum(CUSTOM_FIELD_TYPES),
});

/**
 * The message `isValidUriLength` reports, exported so the editor's own mirror of
 * this schema cannot word it differently.
 */
export const URI_TOO_LONG_MESSAGE = `URI must be ${String(MAX_URI_LENGTH)} characters or fewer, counting the https:// that a bare domain is given`;

/**
 * Does this URI fit `MAX_URI_LENGTH` once the transform below has run?
 *
 * The ONE definition of the URI length bound, in the same spirit as
 * `isValidIdentityEmail`/`isValidIdentityPhone`: `VaultItemForm`'s local mirror of
 * this schema calls it too, so the editor and the store cannot disagree about
 * which values are storable.
 *
 * The length is measured AFTER normalization, and that is the whole point. It used
 * to be measured before, as `z.string().max(MAX_URI_LENGTH)` on the input, so a bare
 * domain of exactly `MAX_URI_LENGTH` characters parsed happily into a
 * `MAX_URI_LENGTH + 8` one — a value this very schema then rejected on the way back
 * in, leaving the item editable exactly once. The overhead is also measured per
 * value rather than assumed: `normalizeUri` adds eight characters to a bare domain,
 * six to a protocol-relative one and none to a value that already carries a scheme,
 * so a flat subtraction would refuse values that are perfectly storable.
 *
 * Safe to call on either side of the transform: `normalizeUri` is idempotent.
 */
export function isValidUriLength(uri: string, match: string): boolean {
  return (match === 'regex' ? uri : normalizeUri(uri)).length <= MAX_URI_LENGTH;
}

const uriEntrySchema = z
  .object({
    // Deliberately unbounded HERE; the bound is the post-transform one below.
    // `normalizeUri` only ever prepends, so an output within the cap implies an
    // input within it, and there is no second, looser boundary to drift.
    uri: z.string(),
    match: z.enum(URI_MATCH_TYPES),
  })
  .transform((entry) => ({
    ...entry,
    // Auto-prepend https:// to bare domains (skip regex match type — those are patterns)
    uri: entry.match === 'regex' ? entry.uri : normalizeUri(entry.uri),
  }))
  .refine((entry) => isValidUriLength(entry.uri, entry.match), {
    message: URI_TOO_LONG_MESSAGE,
    path: ['uri'],
  })
  .refine(
    (entry) => {
      // Skip protocol validation for regex match type — the URI is a pattern, not a URL
      if (entry.match === 'regex') return true;
      return !entry.uri || /^(https?:|mailto:)/i.test(entry.uri);
    },
    { message: 'URI must start with http://, https://, or mailto:', path: ['uri'] },
  )
  .refine(
    (entry) => {
      if (entry.match !== 'regex') return true;
      try {
        // eslint-disable-next-line security/detect-non-literal-regexp -- intentional: validating user regex compiles
        new RegExp(entry.uri);
        return true;
      } catch {
        return false;
      }
    },
    { message: 'Invalid regular expression pattern', path: ['uri'] },
  );

export const loginDataSchema = z.object({
  username: z.string().max(MAX_LOGIN_USERNAME_LENGTH).optional().default(''),
  password: z.string().max(MAX_LOGIN_PASSWORD_LENGTH).optional().default(''),
  uris: z.array(uriEntrySchema).max(MAX_URIS_PER_ITEM).optional().default([]),
  totp: z.string().max(MAX_LOGIN_TOTP_LENGTH).optional(),
  // 2FA recovery codes for the THIRD-PARTY account this login belongs to — not
  // this vault's own account-level codes (see BACKUP_CODES_COUNT).
  //
  // Deliberately PERMISSIVE: length caps only. No charset rule, no `.min(1)`,
  // no `.transform()` and no `.catch()`. This schema runs on every DECRYPT
  // (`vaultStore.decryptItem`), and a failure there stamps `_validationError`
  // on the item, which `isUndecodableData` degrades to the read-only "could not
  // be fully decoded" notice — so one odd code would cost the user UI access to
  // the item's PASSWORD. Format strictness therefore lives at INPUT time, in
  // `parseBackupCodes` (utils/backupCodes.ts), the same split that already
  // strips blank custom-field names in `VaultItemForm`.
  //
  // `.transform()` is banned because it is the exact mechanism of the old
  // `uris` bug: a transform that GROWS the value after the length check stored
  // an over-cap value that then failed on decrypt (see `clampUri`). `.catch()`
  // is banned because it is the opposite of fail-soft: `_validationError`
  // preserves the ciphertext, whereas a `.catch([])` would show a normal,
  // editable login whose next save destroys the codes for good.
  //
  // `.optional()` with NO `.default([])`, unlike `uris`/`customFields`: a
  // default is what makes the type views dereference an absent array and throw
  // (see the UndecodableNotice docblock), it would inject `backupCodes: []` into
  // every existing login's parsed data, and it turns a correct defensive guard
  // into a lint-flagged redundant condition.
  backupCodes: z
    .array(z.string().max(MAX_LOGIN_BACKUP_CODE_LENGTH))
    .max(MAX_LOGIN_BACKUP_CODES)
    .optional(),
  notes: z.string().max(MAX_NOTE_CONTENT_LENGTH).optional(),
  customFields: z.array(customFieldSchema).max(MAX_CUSTOM_FIELDS_PER_ITEM).optional().default([]),
});

export const secretDataSchema = z.object({
  value: z.string().max(MAX_NOTE_CONTENT_LENGTH).optional().default(''),
  description: z.string().max(MAX_SECRET_DESCRIPTION_LENGTH).optional(),
  expiresAt: z
    .string()
    .max(100)
    .refine(
      (val) =>
        // eslint-disable-next-line security/detect-unsafe-regex -- anchored ISO 8601 regex whose backtracking is linear (one unbounded \d+); not bounded by .max(100), since zod 4 runs refines past a failed check
        /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})?)?$/.test(val),
      { message: 'expiresAt must be a valid ISO 8601 date or datetime string' },
    )
    .refine(
      (val) => {
        const datePart = val.split('T')[0] ?? val;
        const [year, month, day] = datePart.split('-').map(Number) as [number, number, number];
        // Built by MUTATION, never `new Date(Date.UTC(year, …))`. `Date.UTC` applies
        // the two-digit-year legacy rule and maps a year in 0-99 to 1900-1999, so the
        // comparison below failed for every first-century date and the schema refused
        // dates the editor's own message ("between 0001-01-01 and 9999-12-31")
        // advertises as valid. `combineExpiry` in `VaultItemForm` already avoids this
        // exact trap the same way; this is the other half of it.
        const date = new Date(0);
        date.setUTCFullYear(year, month - 1, day);
        return (
          date.getUTCFullYear() === year &&
          date.getUTCMonth() === month - 1 &&
          date.getUTCDate() === day
        );
      },
      { message: 'expiresAt must be a valid calendar date' },
    )
    .refine(
      // The ISO regex above only constrains the SHAPE of the time part, so
      // impossible components (T99:99:99) pass it, and the calendar refine only
      // inspects the date half. Delegate the time half to the Date parser, which
      // rejects out-of-range hours/minutes/seconds for an ISO 8601 string.
      (val) => !val.includes('T') || !Number.isNaN(new Date(val).getTime()),
      { message: 'expiresAt must have a valid time component' },
    )
    .optional(),
  customFields: z.array(customFieldSchema).max(MAX_CUSTOM_FIELDS_PER_ITEM).optional().default([]),
});

export const noteDataSchema = z.object({
  content: z.string().max(MAX_NOTE_CONTENT_LENGTH).optional().default(''),
  format: z.enum(NOTE_FORMATS).optional().default('markdown'),
  // `.optional()` with NO `.default([])`, unlike the three older owners of this key.
  // Every stored note predates it, and a default would inject `customFields: []` into
  // each one's parsed data: its import content hash would move (so re-importing the
  // file it came from would duplicate it) and the N-1 fixture would gain a key it
  // never stored. Absent and empty therefore stay distinct here, and the editor
  // writes `undefined`, never `[]`, for a note with no fields.
  customFields: z.array(customFieldSchema).max(MAX_CUSTOM_FIELDS_PER_ITEM).optional(),
});

/**
 * The postal-address sub-shape, shared by a CARD's `billingAddress` and used as
 * the base of an IDENTITY's `address`.
 *
 * `street2` is the WHATWG `address-line2` peer of `street` (Bitwarden names the
 * same pair `address1`/`address2`), so both share one bound.
 *
 * This BASE shape deliberately carries no delivery instructions, and STRIP mode
 * (see the section header above) is what makes "delivery notes are identity-only"
 * an INVARIANT rather than a UI convention: a `deliveryNotes` key inside a card's
 * `billingAddress` is dropped on read-back, so it can never be stored, exported,
 * or displayed on a card.
 */
const addressSchema = z.object({
  street: z.string().max(MAX_ADDRESS_STREET_LENGTH).optional().default(''),
  street2: z.string().max(MAX_ADDRESS_STREET_LENGTH).optional().default(''),
  city: z.string().max(MAX_ADDRESS_CITY_LENGTH).optional().default(''),
  state: z.string().max(MAX_ADDRESS_STATE_LENGTH).optional().default(''),
  zip: z.string().max(MAX_ADDRESS_ZIP_LENGTH).optional().default(''),
  country: z.string().max(MAX_ADDRESS_COUNTRY_LENGTH).optional().default(''),
});

/**
 * An IDENTITY's address: {@link addressSchema} plus the free-text courier
 * instructions a shipping address carries and a billing address has no meaning
 * for ("leave with the concierge", "ring twice").
 *
 * Derived with `.extend()` rather than declared separately so the two shapes can
 * never drift and the identity shape is provably a superset of the base.
 */
const identityAddressSchema = addressSchema.extend({
  deliveryNotes: z.string().max(MAX_ADDRESS_DELIVERY_NOTES_LENGTH).optional().default(''),
});

export const cardDataSchema = z.object({
  cardholderName: z.string().max(MAX_CARD_CARDHOLDER_NAME_LENGTH).optional().default(''),
  number: z.string().max(MAX_CARD_NUMBER_LENGTH).optional().default(''),
  expMonth: z.string().max(MAX_CARD_EXP_MONTH_LENGTH).optional().default(''),
  expYear: z.string().max(MAX_CARD_EXP_YEAR_LENGTH).optional().default(''),
  cvv: z.string().max(MAX_CARD_CVV_LENGTH).optional().default(''),
  brand: z.string().max(MAX_CARD_BRAND_LENGTH).optional(),
  notes: z.string().max(MAX_NOTE_CONTENT_LENGTH).optional(),
  billingAddress: addressSchema.optional(),
  // Optional with no default, for the reason `noteDataSchema.customFields` gives.
  customFields: z.array(customFieldSchema).max(MAX_CUSTOM_FIELDS_PER_ITEM).optional(),
});

/**
 * True when `value` is an acceptable identity email address. An EMPTY string is
 * acceptable — the field is optional and the form defaults it to `''`.
 *
 * Exported because `VaultItemForm`'s lenient input schema has to enforce the SAME
 * predicate: a local check that admits what this one rejects (a quoted local
 * part, say) lets the value through the form, past encryption, and into a stored
 * blob that fails `identityDataSchema` on the next decrypt — which degrades the
 * whole identity to the "could not be fully decoded" notice. One function, two
 * call sites, and each side keeps its own user-facing message.
 */
export function isValidIdentityEmail(value: string): boolean {
  return !value || z.email().safeParse(value).success;
}

/**
 * True when `value` is an acceptable identity phone number: an optional single
 * LEADING `+`, at least one digit somewhere, and nothing outside digits, spaces,
 * parentheses, dots and hyphens. An empty string is acceptable.
 *
 * Exported for the same reason as {@link isValidIdentityEmail}. The form's own
 * regex used to admit a `+` in the middle (`12+34`) and a punctuation-only value
 * with no digit at all (`(.)`), both of which this rejects.
 */
export function isValidIdentityPhone(value: string): boolean {
  return !value || /^\+?(?=.*\d)[\d\s().-]+$/.test(value);
}

export const identityDataSchema = z.object({
  firstName: z.string().max(MAX_IDENTITY_NAME_LENGTH).optional().default(''),
  lastName: z.string().max(MAX_IDENTITY_NAME_LENGTH).optional().default(''),
  email: z
    .string()
    .max(MAX_IDENTITY_EMAIL_LENGTH)
    .refine(isValidIdentityEmail, { message: 'Invalid email address' })
    .optional(),
  phone: z
    .string()
    .max(MAX_IDENTITY_PHONE_LENGTH)
    .refine(isValidIdentityPhone, { message: 'Invalid phone number' })
    .optional(),
  // Every phone number the identity holds, first one included, once there is more
  // than one or any of them has a label. The first row's number is ALSO written to
  // `phone` above, so a reader that knows only `phone` (an older tab, an export
  // format with one phone slot, an import's content match) still sees it.
  //
  // `.optional()` with NO default, deliberately: a default would add a key to
  // every stored identity on decrypt, which moves the import content hash and the
  // previous-release fixture. A row's number is required (the editor strips blank
  // rows before it writes), and both bounds are the editor's own input bounds.
  phones: z
    .array(
      z.object({
        label: z.string().max(MAX_IDENTITY_PHONE_LABEL_LENGTH).optional(),
        number: z
          .string()
          .min(1)
          .max(MAX_IDENTITY_PHONE_LENGTH)
          .refine(isValidIdentityPhone, { message: 'Invalid phone number' }),
      }),
    )
    .max(MAX_IDENTITY_PHONES)
    .optional(),
  address: identityAddressSchema.optional(),
  company: z.string().max(MAX_IDENTITY_COMPANY_LENGTH).optional(),
  ssn: z.string().max(MAX_IDENTITY_SSN_LENGTH).optional(),
  passport: z.string().max(MAX_IDENTITY_PASSPORT_LENGTH).optional(),
  notes: z.string().max(MAX_NOTE_CONTENT_LENGTH).optional(),
  customFields: z.array(customFieldSchema).max(MAX_CUSTOM_FIELDS_PER_ITEM).optional().default([]),
});

/**
 * Map of item types to their decrypted data Zod schemas.
 * Used by the client to validate data after decryption.
 */
export const vaultItemDataSchemas: Record<ItemType, z.ZodType> = {
  login: loginDataSchema,
  secret: secretDataSchema,
  note: noteDataSchema,
  card: cardDataSchema,
  identity: identityDataSchema,
};
