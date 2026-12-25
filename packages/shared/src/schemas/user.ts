import { z } from '../zod.js';
import {
  THEMES,
  AUDIT_ACTIONS,
  AUDIT_LOG_PAGE_LIMIT,
  AUDIT_LOG_MAX_LIMIT,
  BACKUP_HISTORY_PAGE_LIMIT,
  BACKUP_HISTORY_MAX_LIMIT,
  MAX_BACKUP_EMAILS,
  MAX_RESTORE_DATA_LENGTH,
  MAX_IMPORT_ITEMS,
  MAX_ITEMS_PER_USER,
  MAX_FOLDERS_PER_USER,
  MAX_TAGS_PER_ITEM,
  MAX_ENCRYPTED_NAME_LENGTH,
  MAX_ENCRYPTED_DATA_LENGTH,
  MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH,
  PASSWORD_HISTORY_MAX,
  ITEM_TYPES,
  HIBP_BATCH_MAX_PREFIXES,
  CLIPBOARD_CLEAR_MIN_SECONDS,
  CLIPBOARD_CLEAR_MAX_SECONDS,
  AUTO_LOCK_MIN_MINUTES,
  AUTO_LOCK_MAX_MINUTES,
  DEFAULT_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  SECURITY_NOTIFICATION_PREFERENCE_EVENTS,
  type SecurityNotificationPreferenceEvent,
} from '../constants/index.js';
import { objectIdSchema, optionalVaultKeyVersionSchema, rowIdNonceSchema } from './common.js';

/**
 * How many characters of a class the generator must guarantee, counting only the
 * classes that are switched ON.
 *
 * Restricted to enabled classes deliberately. The per-field defaults are applied
 * INDEPENDENTLY of the class booleans, so `parse({ numbers: false })` yields
 * `{ numbers: false, minNumbers: 1 }` — a shape this schema has produced since
 * the field existed and which is therefore already persisted. A rule that
 * required a positive minimum to have its class enabled would make the schema
 * reject its own output. Counting only enabled classes is self-consistent and
 * semantically right: the generator never sees a disabled class, so a minimum on
 * one is inert rather than unsatisfiable.
 */
function requiredCharacters(options: {
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  minUppercase: number;
  minLowercase: number;
  minNumbers: number;
  minSymbols: number;
}): number {
  return (
    (options.uppercase ? options.minUppercase : 0) +
    (options.lowercase ? options.minLowercase : 0) +
    (options.numbers ? options.minNumbers : 0) +
    (options.symbols ? options.minSymbols : 0)
  );
}

export const passwordGenOptionsSchema = z
  .object({
    length: z
      .number()
      .int()
      .min(MIN_PASSWORD_LENGTH)
      .max(MAX_PASSWORD_LENGTH)
      .default(DEFAULT_PASSWORD_LENGTH),
    uppercase: z.boolean().default(true),
    lowercase: z.boolean().default(true),
    numbers: z.boolean().default(true),
    symbols: z.boolean().default(true),
    excludeAmbiguous: z.boolean().default(false),
    // `minNumbers` and `minSymbols` keep their default of 1. Mongoose
    // materialises this subdocument at account creation, so that value is
    // already persisted on every existing account; changing it here would move
    // stored data, not preserve it. The two newer fields default to 0 because
    // nothing is stored for them and imposing a constraint nobody chose would be
    // a behaviour change with no mandate.
    //
    // None of the four carries a maximum, and that is a decision rather than an
    // omission: narrowing an accepted request range is a breaking OpenAPI change
    // (`audit:openapi` runs `oasdiff breaking --fail-on WARN`) and would demand
    // a MAJOR version bump. `MAX_PASSWORD_CLASS_MINIMUM` is applied by the
    // generator and by the settings read path, which clamp rather than reject.
    minUppercase: z.number().int().min(0).default(0),
    minLowercase: z.number().int().min(0).default(0),
    minNumbers: z.number().int().min(0).default(1),
    minSymbols: z.number().int().min(0).default(1),
  })
  // Cross-field invariant: a password cannot carry more required characters than
  // it has positions. This is the first line of defense; the User model carries
  // the same check as a defense-in-depth backstop. The refinement runs after
  // defaults are applied, so every operand is a concrete number here.
  .refine((o) => o.length >= requiredCharacters(o), {
    message: 'Password length must be at least the sum of the required character minimums',
    path: ['length'],
  })
  // A generator with no character class to draw from has nothing to generate.
  .refine((o) => o.uppercase || o.lowercase || o.numbers || o.symbols, {
    message: 'At least one character type must be enabled',
    path: ['lowercase'],
  });

/**
 * Which security emails an owner wants (F-26), as a PARTIAL map: only the events
 * named are changed, anything else is left as stored. A key that is not one of the
 * events an owner may choose (the two mandatory notices included) is refused.
 */
export const notificationPreferencesSchema = z.strictObject(
  // A named key per event rather than a record, so every key a request can carry
  // is visible to whatever walks the schema (the request logger's mask list is
  // derived that way).
  Object.fromEntries(
    SECURITY_NOTIFICATION_PREFERENCE_EVENTS.map((event) => [event, z.boolean().optional()]),
  ) as Record<SecurityNotificationPreferenceEvent, z.ZodOptional<z.ZodBoolean>>,
);

/**
 * `PUT /user/notifications`: the same map, with the master-password proof that
 * turning a critical notice off requires.
 */
export const updateNotificationPreferencesSchema = z.object({
  authHash: z.string().min(1).max(100),
  notifications: notificationPreferencesSchema,
});

export const updateSettingsSchema = z.object({
  autoLockTimeout: z
    .number()
    .int()
    .min(AUTO_LOCK_MIN_MINUTES)
    .max(AUTO_LOCK_MAX_MINUTES)
    .optional(),
  // Opt-in "lock as soon as the tab is hidden", and how long to wait first.
  // Bounded by the same constants as `autoLockTimeout` because the client arms a
  // real timer from whatever the profile response carries — the same reason
  // `clipboardClearTimeout` is bounded, and the reason these bounds are named
  // constants rather than inline literals: the wire schema and the client's
  // `useAutoLock` deadline model must clamp against identical numbers.
  lockOnHidden: z.boolean().optional(),
  lockOnHiddenDelay: z
    .number()
    .int()
    .min(AUTO_LOCK_MIN_MINUTES)
    .max(AUTO_LOCK_MAX_MINUTES)
    .optional(),
  clipboardClearTimeout: z
    .number()
    .int()
    .min(CLIPBOARD_CLEAR_MIN_SECONDS)
    .max(CLIPBOARD_CLEAR_MAX_SECONDS)
    .optional(),
  defaultPasswordLength: z
    .number()
    .int()
    .min(MIN_PASSWORD_LENGTH)
    .max(MAX_PASSWORD_LENGTH)
    .optional(),
  defaultPasswordOptions: passwordGenOptionsSchema.optional(),
  theme: z.enum(THEMES).optional(),
  language: z.string().min(2).max(10).optional(),
  // Whether the release notes open by themselves after an update (default
  // `SHOW_RELEASE_NOTES_DEFAULT`). Turning it off only stops the automatic
  // opening; the notes stay one click away.
  showReleaseNotes: z.boolean().optional(),
  // Security emails (F-26). This route takes no password, so it may turn any of
  // them ON and the optional ones off; turning a critical one off is refused here
  // and done through `PUT /user/notifications` with the master password.
  notifications: notificationPreferencesSchema.optional(),
});

export const setup2faSchema = z.object({
  password: z.string().min(1).max(500),
});

export const verify2faSchema = z.object({
  code: z
    .string()
    .min(6)
    .max(6)
    .refine((val) => /^\d{6}$/.test(val), { message: 'TOTP code must be exactly 6 digits' }),
});

export const disable2faSchema = z.object({
  code: z
    .string()
    .min(6)
    .max(16)
    .refine((val) => /^[a-zA-Z0-9]+$/.test(val), {
      message: 'Code must contain only alphanumeric characters',
    }),
  password: z.string().min(1).max(500),
});

export const regenerateBackupCodesSchema = z.object({
  password: z.string().min(1).max(500),
  code: z
    .string()
    .min(6)
    .max(16)
    .refine((val) => /^[a-zA-Z0-9]+$/.test(val), {
      message: 'Code must contain only alphanumeric characters',
    })
    .optional(),
});

export const checkBreachSchema = z.object({
  hashPrefix: z.string().regex(/^[0-9a-fA-F]{5}$/),
});

// Batched breach check: the client sends the 5-char SHA-1 prefixes of its unique
// passwords (deduplicated client-side, k-anonymity preserved — only prefixes ever
// leave the device), and the server proxies each to HIBP once. Bounded by
// HIBP_BATCH_MAX_PREFIXES so one request's HIBP fan-out stays finite; the client
// splits larger vaults across several requests.
export const checkBreachBatchSchema = z.object({
  hashPrefixes: z
    .array(z.string().regex(/^[0-9a-fA-F]{5}$/))
    .min(1)
    .max(HIBP_BATCH_MAX_PREFIXES),
});

export const backupSetupSchema = z
  .object({
    authHash: z.string().min(1).max(100),
    encryptedBWK: z.string().min(1).max(500),
    bwkIv: z.string().min(1).max(24),
    bwkTag: z.string().min(1).max(32),
    bwkSalt: z.string().min(1).max(64),
    bwkEncryptedVaultKey: z.string().min(1).max(500).optional(),
    bwkVaultKeyIv: z.string().min(1).max(24).optional(),
    bwkVaultKeyTag: z.string().min(1).max(32).optional(),
    // `bwkEncryptedVaultKey` is the account's VAULT KEY, wrapped under the backup
    // key instead of under the MEK — the copy a CROSS-ACCOUNT restore unwraps. A
    // session on a superseded generation that configures backup encryption
    // replaces the re-wrap the rotation performed and stores the old key, and
    // nothing fails until somebody restores a later backup into another account
    // and every row fails to decrypt. See `optionalVaultKeyVersionSchema`.
    vaultKeyVersion: optionalVaultKeyVersionSchema,
  })
  .superRefine((data, ctx) => {
    const hasKey = data.bwkEncryptedVaultKey !== undefined;
    const hasIv = data.bwkVaultKeyIv !== undefined;
    const hasTag = data.bwkVaultKeyTag !== undefined;
    if (!(hasKey === hasIv && hasIv === hasTag)) {
      ctx.addIssue({
        code: 'custom',
        message:
          'bwkEncryptedVaultKey, bwkVaultKeyIv, and bwkVaultKeyTag must all be provided together or all omitted',
      });
    }
  });

/**
 * The sentence a `PUT /backup/settings` body carrying `backupEmails` is refused
 * with. Exported so the server's docs and tests quote the one wording.
 */
export const BACKUP_RECIPIENTS_MOVED_MESSAGE =
  'Backup recipients are changed with PUT /api/v1/backup/recipients, which requires your master password.';

/**
 * One backup recipient address, as every recipient route accepts it. No `.trim()`:
 * the address format is checked first and refuses surrounding space, so a trim
 * after it could never change a value (the client trims before sending).
 */
const backupRecipientEmailSchema = z.email().max(254).toLowerCase();

export const backupSettingsSchema = z.object({
  enabled: z.boolean().optional(),
  scheduleHour: z.number().int().min(0).max(23).optional(),
  // REFUSED, never silently stripped. The recipient list moved to
  // `PUT /backup/recipients`, behind the master-password proof, because where a
  // mailed backup goes is where the whole vault leaves the server. Dropping the
  // key from this schema would not refuse it: strip mode would discard it, an
  // older tab's combined save (`{enabled, scheduleHour, backupEmails}`) would
  // answer 200, and the user would believe recipients were saved that never
  // were. So the key stays declared and any value at all is a 400 whose message
  // names the route to use instead.
  //
  // Refused for being PRESENT, whatever it holds, and never read: declared as an
  // array it would be walked entry by entry, one issue for each bad one, only to be
  // refused all the same.
  backupEmails: z
    .transform((_value, ctx) => {
      ctx.addIssue({ code: 'custom', message: BACKUP_RECIPIENTS_MOVED_MESSAGE });
      return z.NEVER;
    })
    .optional(),
});

/**
 * `PUT /backup/recipients`: the whole recipient list, and the master-password
 * proof that has to accompany any change to it. Every address other than the
 * account's own verified one is stored unconfirmed and is mailed a confirmation
 * link; none receives a backup before following it.
 */
export const backupRecipientsSchema = z.object({
  authHash: z.string().min(1).max(100),
  backupEmails: z.array(backupRecipientEmailSchema).max(MAX_BACKUP_EMAILS),
});

/** `POST /backup/recipients/confirm`: the token from a recipient's confirmation link. */
export const confirmBackupRecipientSchema = z.object({
  token: z.string().min(1).max(2000),
});

export const backupChangePasswordSchema = z
  .object({
    password: z.string().min(1).max(500),
    newEncryptedBWK: z.string().min(1).max(500),
    newBwkIv: z.string().min(1).max(24),
    newBwkTag: z.string().min(1).max(32),
    newBwkSalt: z.string().min(1).max(64),
    newBwkEncryptedVaultKey: z.string().min(1).max(500).optional(),
    newBwkVaultKeyIv: z.string().min(1).max(24).optional(),
    newBwkVaultKeyTag: z.string().min(1).max(32).optional(),
    // Same wrapper, same reason as `backupSetupSchema`: re-keying backup
    // encryption re-seals the account's vault key, so the request has to say
    // which vault key it sealed.
    vaultKeyVersion: optionalVaultKeyVersionSchema,
  })
  .refine(
    (data) => {
      const hasKey = data.newBwkEncryptedVaultKey !== undefined;
      const hasIv = data.newBwkVaultKeyIv !== undefined;
      const hasTag = data.newBwkVaultKeyTag !== undefined;
      return hasKey === hasIv && hasIv === hasTag;
    },
    {
      message:
        'newBwkEncryptedVaultKey, newBwkVaultKeyIv, and newBwkVaultKeyTag must all be provided together or all omitted',
    },
  );

export const deleteAccountSchema = z.object({
  password: z.string().min(1).max(500),
  code: z
    .string()
    .min(6)
    .max(16)
    .refine((val) => /^[a-zA-Z0-9]+$/.test(val), {
      message: 'Code must contain only alphanumeric characters',
    })
    .optional(),
});

export const auditLogQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(AUDIT_LOG_MAX_LIMIT).default(AUDIT_LOG_PAGE_LIMIT),
  action: z.enum(AUDIT_ACTIONS).optional(),
});

export const backupHistorySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce
    .number()
    .int()
    .min(1)
    .max(BACKUP_HISTORY_MAX_LIMIT)
    .default(BACKUP_HISTORY_PAGE_LIMIT),
});

export const restoreBackupSchema = z.object({
  conflictStrategy: z.enum(['skip', 'overwrite', 'keep_both']).default('skip'),
  data: z.string().min(1).max(MAX_RESTORE_DATA_LENGTH),
  // A restore NEVER replaces the caller's vault key. The client re-encrypts every
  // backup row to this account's current vault key before sending, so restore is a
  // plain, unprivileged add of rows already under the account's key — no vault-key
  // adoption and no master-password re-auth are accepted here.
  //
  // Which is exactly why the generation matters here as much as on a create: the
  // rows arrive sealed under whichever vault key the client re-encrypted them
  // with, and a rotation that commits between that re-encryption and this request
  // strands every one of them. See `optionalVaultKeyVersionSchema`.
  vaultKeyVersion: optionalVaultKeyVersionSchema,
});

/**
 * An array of at most `max` objects, its LENGTH checked before any element is.
 *
 * The elements are first taken as `unknown` (references only), the length is
 * checked, and only an array within it is piped on to have each element checked as
 * an object: a pipe whose first stage failed never runs its second. The Zod this
 * project uses (4.6.7) gives a plain `z.array(row).max(max)` the same order, an
 * oversized array failing before any element is parsed; here the order is spelled
 * out, so it does not rest on that. Read entry by entry, a 25 MiB array of `null`
 * would leave an issue object for each of its millions of entries.
 *
 * For rows checked as bare objects ONLY. The second stage keeps nothing a row schema
 * would do, so an array whose rows have fields to check (an import's, a rotation's)
 * carries `.max()` on itself instead. What a restored row holds is judged row by row,
 * by the server's `utils/restoreRow.ts`.
 */
const boundedRows = (max: number) =>
  z
    .array(z.unknown())
    .max(max)
    .pipe(z.array(z.looseObject({})));

/**
 * The SKELETON of the backup file a restore carries as its `data` string, checked
 * after `JSON.parse` and before anything else (the rotation fence, the vault-key
 * lock, the counts): the payload is an object, and `items`/`folders`, when present,
 * are arrays of objects of a bounded length.
 *
 * Every object is LOOSE on purpose, and the server keeps the payload it PARSED, not
 * this schema's output. Zod 4's plain `z.object({})` strips every key it does not
 * name, so a strict skeleton would hand the restore empty rows and drop the
 * `backupEncryption` block; the fields of each row are the restore's own allowlists'
 * business, row by row, exactly as before.
 */
export const backupPayloadSchema = z.looseObject({
  version: z.union([z.number(), z.string()]).optional(),
  exportDate: z.string().optional(),
  items: boundedRows(MAX_ITEMS_PER_USER).optional(),
  folders: boundedRows(MAX_FOLDERS_PER_USER).optional(),
});

export const exportSchema = z.object({
  // Export is JSON-only. The server serializes the encrypted vault as JSON and
  // ignores any other format, so the schema accepts only 'json' to keep the
  // request contract honest (CSV is an import-only format — see importSchema).
  format: z.literal('json').default('json'),
  authHash: z.string().min(1).max(100),
  // AUDIT METADATA ONLY. When the client is producing a portable plaintext
  // export (Bitwarden JSON/CSV or Chrome CSV, generated entirely in the
  // browser from this endpoint's ciphertext response), it names the target
  // format here so the server can record a distinct `export_plaintext` audit
  // action. The server MUST NOT branch on the value — it mirrors how
  // `format`/`conflictStrategy` are audit-only on import — and the response
  // body is byte-identical whether or not this field is present.
  portableFormat: z.enum(['bitwarden-json', 'bitwarden-csv', 'chrome-csv']).optional(),
});

// ---------------------------------------------------------------------------
// Import wire contract
// ---------------------------------------------------------------------------
// An import carries explicit `operations` — `inserts` plus `updates`, where each
// update names the `_id` it targets. Conflict resolution happens on the CLIENT
// (the match key for a login is its site and username, both of which live inside
// the encrypted blob, so the server physically cannot compute it), which makes
// the server a validated EXECUTOR: it validates ownership, caps and field
// lengths but makes no matching decisions of its own.
//
// The former `data` envelope — a JSON string of encrypted items the server
// de-duplicated by name and by a keyed name hash — has been removed. It is the defect this
// contract replaces (ten accounts on one site collapsed into one), so it is not
// accepted in any form; an old client is rejected by this schema.

/**
 * A password-history entry carried on an import operation. Bounded in the schema
 * (not just by the model validators, which fire only under `runValidators`)
 * because `assertImportFieldLengths` walks only top-level string fields and would
 * not catch an oversized nested history array. The per-entry caps mirror
 * `models/VaultItem.ts` (`encryptedPassword` maxlength
 * `MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH`, iv 24, tag 32).
 */
export const importPasswordHistoryEntrySchema = z.object({
  encryptedPassword: z.string().min(1).max(MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH),
  iv: z.string().min(1).max(24),
  tag: z.string().min(1).max(32),
  // Accept both UTC (Z) and timezone offsets (+05:00), matching vault.ts.
  changedAt: z.iso.datetime({ offset: true }),
});

/**
 * One encrypted item to INSERT. This mirrors the item shape the server maps
 * through its fixed `ALLOWED_ITEM_FIELDS` projection. It carries no keyed hash of
 * the name (F-12): nothing stores one, and a row from an older client that still
 * sends `searchHash` has it dropped here like any other undeclared key, so that
 * client keeps working.
 *
 * `passwordHistory` is optional and carried for one reason: re-importing a
 * native H-Vault export must not erase the history of an item it restores.
 * Dropping it would lose the previous passwords of every item recreated from an
 * export — the exact silent loss the overwrite path takes care to prevent.
 */
export const importInsertItemSchema = z.object({
  itemType: z.enum(ITEM_TYPES),
  encryptedName: z.string().min(1).max(MAX_ENCRYPTED_NAME_LENGTH),
  nameIv: z.string().min(1).max(24),
  nameTag: z.string().min(1).max(32),
  encryptedData: z.string().min(1).max(MAX_ENCRYPTED_DATA_LENGTH),
  dataIv: z.string().min(1).max(24),
  dataTag: z.string().min(1).max(32),
  tags: z.array(z.string().trim().min(1).max(50)).max(MAX_TAGS_PER_ITEM).default([]),
  favorite: z.boolean().default(false),
  folderId: objectIdSchema.optional(),
  passwordHistory: z.array(importPasswordHistoryEntrySchema).max(PASSWORD_HISTORY_MAX).optional(),
  // The nonce the inserted row's id is derived from, so its fields can be bound to
  // that id before it exists. See `rowIdNonceSchema`.
  idNonce: rowIdNonceSchema.optional(),
});

/**
 * One existing item to UPDATE in place. Carries `id` (reusing the shared
 * `objectIdSchema` — a case-insensitive hex ObjectId with a lowercase transform),
 * the six ciphertext fields and an optional bounded `passwordHistory`; an older
 * client's `searchHash` is dropped, as on an insert. It deliberately does NOT carry
 * `tags`/`favorite`/`folderId`: an import updates content only and must not
 * silently reorganize an existing vault.
 */
export const importUpdateItemSchema = z.object({
  id: objectIdSchema,
  encryptedName: z.string().min(1).max(MAX_ENCRYPTED_NAME_LENGTH),
  nameIv: z.string().min(1).max(24),
  nameTag: z.string().min(1).max(32),
  encryptedData: z.string().min(1).max(MAX_ENCRYPTED_DATA_LENGTH),
  dataIv: z.string().min(1).max(24),
  dataTag: z.string().min(1).max(32),
  passwordHistory: z.array(importPasswordHistoryEntrySchema).max(PASSWORD_HISTORY_MAX).optional(),
});

/** What an import of too many entries, or of none, is refused with. */
const IMPORT_COUNT_MESSAGE = `operations must contain between 1 and ${String(MAX_IMPORT_ITEMS)} items`;

/**
 * The structured import payload: explicit `inserts` and `updates`. Both default
 * to `[]` so a caller may send only one kind. The combined length bound (1..
 * `MAX_IMPORT_ITEMS`) is enforced on `importSchema` itself, so it can produce a
 * clear message when `operations` carries no work at all.
 *
 * Each list ALSO carries that maximum itself. The combined bound is a refinement,
 * which runs only after every entry has been parsed, so on its own it limits
 * what is accepted and not the work. An array's own `.max()` is judged before its first entry
 * is read.
 */
export const importOperationsSchema = z
  .object({
    inserts: z
      .array(importInsertItemSchema)
      .max(MAX_IMPORT_ITEMS, IMPORT_COUNT_MESSAGE)
      .default([]),
    updates: z
      .array(importUpdateItemSchema)
      .max(MAX_IMPORT_ITEMS, IMPORT_COUNT_MESSAGE)
      .default([]),
  })
  // Two inserts naming one nonce would derive one id: the second insert collides
  // with the first, and on a server without transactions the first is already
  // stored by then. Refused here, at 400, before anything is written.
  .superRefine((operations, ctx) => {
    const seen = new Set<string>();
    for (const [index, insert] of operations.inserts.entries()) {
      if (insert.idNonce === undefined) continue;
      if (seen.has(insert.idNonce)) {
        ctx.addIssue({
          code: 'custom',
          path: ['inserts', index, 'idNonce'],
          message: 'inserts contain a repeated idNonce',
        });
      }
      seen.add(insert.idNonce);
    }
  });

export const importSchema = z
  .object({
    // Zero-knowledge import: the browser parses the source file, converts each
    // entry to a vault item, encrypts it with the vault key, and sends
    // already-encrypted items. The server never parses plaintext and never
    // encrypts. `format` and `conflictStrategy` are audit-only metadata that
    // record which source the user imported from and which strategy the client
    // applied; the server acts on neither (resolution already happened on the
    // client). `csv`/`json` cover generic CSV and native H-Vault exports.
    format: z.enum([
      'bitwarden',
      'lastpass',
      'keepass',
      'chrome',
      'firefox',
      'onepassword',
      'csv',
      'json',
    ]),
    conflictStrategy: z.enum(['skip', 'overwrite', 'keep_both']).optional().default('skip'),
    // Explicit inserts/updates the server validates and executes.
    operations: importOperationsSchema,
    // The vault-key generation every ciphertext field in `operations` was sealed
    // under. It sits on the REQUEST envelope rather than inside `operations`,
    // beside `inserts` and `updates`, because it is a property of the request as a
    // whole and not one of the work items — the same place
    // `completeDocumentUploadSchema` puts it. See
    // `optionalVaultKeyVersionSchema`.
    vaultKeyVersion: optionalVaultKeyVersionSchema,
  })
  // The combined item count must be in range: neither list is over its own cap here,
  // but the two together may be, or both may be empty. There is no byte cap on the
  // structured shape: the real server-side byte bound is the 2 MB body parser
  // the route mounts (server `middleware/accountBodyAdmission.ts`) plus this count
  // cap — the client's size-based batching is a convention on top (PLAN.md §1.7).
  .refine(
    (val) => {
      const total = val.operations.inserts.length + val.operations.updates.length;
      return total >= 1 && total <= MAX_IMPORT_ITEMS;
    },
    {
      message: IMPORT_COUNT_MESSAGE,
      path: ['operations'],
    },
  );
