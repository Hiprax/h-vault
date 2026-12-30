/**
 * The two requests that name every row, or many rows, of a vault at once: a rotation (or
 * re-seal) and the deletion of unreadable entries.
 *
 * Apart from `vault.ts` because the browser's first load needs that file, for the shape of
 * a decrypted entry, and none of these: only the server parses them.
 */
import { z } from '../zod.js';
import {
  objectIdSchema,
  optionalVaultKeyVersionSchema,
  requireOneWrapperIv,
  sentVaultKeyBindingSchema,
} from './common.js';
import { documentKeyRewrapSchema } from './document.js';
import { passwordHistoryWriteSchema } from './vault.js';
import {
  MAX_ENCRYPTED_NAME_LENGTH,
  MAX_ENCRYPTED_DATA_LENGTH,
  MAX_DOCUMENTS_PER_ROTATION,
  MAX_FIELD_IV_LENGTH,
  MAX_FOLDERS_PER_USER,
  MAX_ITEMS_PER_USER,
  MAX_WRAPPED_VAULT_KEY_LENGTH,
  MAX_VAULT_KEY_IV_LENGTH,
  MAX_VAULT_KEY_TAG_LENGTH,
} from '../constants/index.js';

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
