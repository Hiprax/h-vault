import { z } from '../zod.js';
import {
  MAX_VAULT_KEY_EPOCH_LENGTH,
  MAX_VAULT_KEY_IV_LENGTH,
  MAX_VAULT_KEY_TAG_LENGTH,
  MAX_WRAPPED_VAULT_KEY_LENGTH,
  PAGINATION_DEFAULTS,
  ROW_ID_NONCE_PATTERN,
  VAULT_KEY_EPOCH_PATTERN,
  VAULT_KEY_FORMAT,
} from '../constants/index.js';

export const objectIdSchema = z
  .string()
  .regex(/^[0-9a-fA-F]{24}$/, 'Invalid ObjectId')
  .transform((v) => v.toLowerCase());

export const paginationSchema = z.object({
  page: z.coerce.number().int().min(1).default(PAGINATION_DEFAULTS.PAGE),
  limit: z.coerce
    .number()
    .int()
    .min(1)
    .max(PAGINATION_DEFAULTS.MAX_LIMIT)
    .default(PAGINATION_DEFAULTS.LIMIT),
});

/**
 * The vault-key generation the caller believes it wrapped this request's
 * ciphertext under — a CLAIM the client makes, never an echo of something the
 * server said.
 *
 * `User.vaultKeyVersion` is `$inc`ed once per completed vault-key rotation, so
 * it names which vault key an account is currently on. A second session that
 * was holding the previous key can still decrypt, and therefore still happily
 * encrypt, for as long as it has not noticed the rotation; the row it writes is
 * not in the set the rotation re-encrypted, so once the new key commits that row
 * is permanently undecryptable and the session that wrote it is never told.
 * Naming the generation turns that silent, unrecoverable loss into a retryable
 * 409 carrying the current number.
 *
 * OPTIONAL ON THE WIRE, AND THAT IS NOT THE SAME AS OPTIONAL IN EFFECT. Making
 * it required would be a breaking request-schema change, which the release this
 * lands in does not account for. The server closes the gap at the other end:
 * `assertVaultKeyVersion` (server `utils/controllerHelpers.ts`) refuses a write
 * that omits the field whenever the account has rotated at least once, so the
 * only caller the omission still serves is one whose account has never rotated
 * and therefore cannot be holding a superseded key.
 *
 * `completeDocumentUploadSchema` deliberately does NOT use this: a document
 * completion is a newer contract with no compatibility debt, so its version is
 * required outright.
 */
export const optionalVaultKeyVersionSchema = z.number().int().min(0).optional();

/**
 * What a BOUND vault-key wrapper is sealed with, as every answer and backup file names
 * it. A reader that ignored a malformed one would treat the wrapper as unbound, so it
 * is parsed with this and refused when it does not fit.
 */
export const vaultKeyBindingSchema = z.object({
  epochId: z
    .string()
    .max(MAX_VAULT_KEY_EPOCH_LENGTH, { abort: true })
    .regex(VAULT_KEY_EPOCH_PATTERN, 'Invalid vault key epoch'),
  generation: z.number().int().min(0),
});

/**
 * The binding as a REQUEST carries it: with the wrapper's IV INSIDE it, and the plain
 * IV field left out. A server drops the fields it does not know, so one older than the
 * binding (a rolling restart, a downgrade while browsers still run the newer app)
 * would store a wrapper that also had its plain IV without the binding, and nothing
 * would open it again. Without the plain IV that server refuses the request.
 */
export const sentVaultKeyBindingSchema = vaultKeyBindingSchema.extend({
  iv: z.string().min(1).max(MAX_VAULT_KEY_IV_LENGTH),
});

/**
 * What `POST /auth/verify-unlock` answers with once the password is proved: the
 * account's CURRENT wrapped vault key and the generation it names.
 *
 * The unlock derives the vault key from this rather than from the copy the
 * browser cached at sign-in. A rotation made in another session re-wraps a NEW
 * key under the same master key and signs nothing out, so the cached copy still
 * opens there — onto the superseded key, which opens no row the rotation
 * rewrote. Bounds are the request side's for the same three fields (`registerSchema`).
 *
 * Here and not beside the request schemas in `auth.ts`, because it is the one schema of
 * that endpoint group the browser parses: a value import from there would put every one
 * of them into the first load.
 */
export const verifyUnlockResultSchema = z.object({
  encryptedVaultKey: z.string().min(1).max(MAX_WRAPPED_VAULT_KEY_LENGTH),
  vaultKeyIv: z.string().min(1).max(MAX_VAULT_KEY_IV_LENGTH),
  vaultKeyTag: z.string().min(1).max(MAX_VAULT_KEY_TAG_LENGTH),
  vaultKeyBinding: vaultKeyBindingSchema.optional(),
  vaultKeyVersion: z.number().int().min(0),
});

/** Sent by a client that opens bound wrappers; see `VAULT_KEY_FORMAT`. */
export const vaultKeyFormatSchema = z.literal(VAULT_KEY_FORMAT).optional();

/**
 * Adds an issue unless a sent wrapper names its IV exactly once: in the plain field
 * (`iv`) or inside its binding. `field` is the plain field's name.
 */
export function requireOneWrapperIv(
  ctx: z.RefinementCtx,
  field: string,
  iv: string | undefined,
  binding: z.infer<typeof sentVaultKeyBindingSchema> | undefined,
): void {
  if ((iv === undefined) !== (binding === undefined)) return;
  ctx.addIssue({
    code: 'custom',
    path: [field],
    message:
      iv === undefined
        ? 'A wrapped vault key must carry its IV'
        : 'A bound vault key carries its IV only inside its binding',
  });
}

/**
 * The nonce a create sends so that both sides can derive the new row's id before
 * it exists (`deriveRowId`; the layout is on `ROW_ID_DERIVATION_PREFIX`).
 *
 * Lower-case only, with NO transform, unlike `objectIdSchema`: the nonce is hashed
 * as sent, and the browser has already derived the id from its own spelling, so a
 * server that normalised it would store the row under an id the browser did not
 * seal to. Optional on every create, which keeps the addition non-breaking; a
 * create without one gets a server-minted id, exactly as before.
 */
export const rowIdNonceSchema = z.string().regex(ROW_ID_NONCE_PATTERN, 'Invalid row id nonce');
