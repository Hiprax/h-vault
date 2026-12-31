import type { z } from 'zod';
import type {
  sentVaultKeyBindingSchema,
  vaultKeyBindingSchema,
  verifyUnlockResultSchema,
} from '../schemas/common.js';
import type {
  registerSchema,
  createInvitationSchema,
  loginSchema,
  login2faSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  verifyEmailSchema,
  changePasswordSchema,
  unlockAccountSchema,
  verifyUnlockSchema,
  resendVerificationSchema,
} from '../schemas/auth.js';
import type {
  createVaultItemSchema,
  updateVaultItemSchema,
  listVaultItemsSchema,
  listTrashSchema,
  bulkDeleteSchema,
  bulkMoveSchema,
  loginDataSchema,
  secretDataSchema,
  noteDataSchema,
  cardDataSchema,
  identityDataSchema,
} from '../schemas/vault.js';
import type { bulkReEncryptSchema, purgeUnreadableSchema } from '../schemas/vaultBulk.js';
import type {
  createFolderSchema,
  updateFolderSchema,
  deleteFolderQuerySchema,
  reorderFolderSchema,
} from '../schemas/folder.js';
import type {
  updateSettingsSchema,
  updateNotificationPreferencesSchema,
  passwordGenOptionsSchema,
  checkBreachSchema,
  checkBreachBatchSchema,
  backupSetupSchema,
  backupSettingsSchema,
  backupRecipientsSchema,
  confirmBackupRecipientSchema,
  backupChangePasswordSchema,
  restoreBackupSchema,
  auditLogQuerySchema,
  backupHistorySchema,
  exportSchema,
  importSchema,
  importInsertItemSchema,
  importUpdateItemSchema,
  importOperationsSchema,
  setup2faSchema,
  verify2faSchema,
  disable2faSchema,
  regenerateBackupCodesSchema,
  deleteAccountSchema,
} from '../schemas/user.js';
import type {
  completeDocumentUploadSchema,
  documentMetaSchema,
  documentPartParamsSchema,
  documentResponseSchema,
  documentSegmentParamsSchema,
  documentUploadResponseSchema,
  documentUsageResponseSchema,
  initDocumentUploadResponseSchema,
  initDocumentUploadSchema,
  listDocumentTrashSchema,
  listDocumentsSchema,
  updateDocumentSchema,
} from '../schemas/document.js';
import type { paginationSchema } from '../schemas/common.js';
import type {
  ItemType,
  AuditAction,
  BackupRecipientState,
  BackupStatus,
  ErrorCode,
  ReleaseAudience,
  ReleaseChangeKind,
  ReleaseIcon,
  RegistrationMode,
  SecurityNotificationPreferences,
  Theme,
} from '../constants/index.js';
import type {
  markReleaseNotesSeenSchema,
  releaseNoteViewSchema,
  releaseNotesDataSchema,
  releaseNotesSeenDataSchema,
  releaseStatusDataSchema,
  updateCheckDataSchema,
  updateStatusSchema,
} from '../schemas/releases.js';

// Auth types
export type RegisterInput = z.infer<typeof registerSchema>;
export type CreateInvitationInput = z.infer<typeof createInvitationSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
export type Login2faInput = z.infer<typeof login2faSchema>;
export type ForgotPasswordInput = z.infer<typeof forgotPasswordSchema>;
export type ResetPasswordInput = z.infer<typeof resetPasswordSchema>;
export type VerifyEmailInput = z.infer<typeof verifyEmailSchema>;
export type ChangePasswordInput = z.infer<typeof changePasswordSchema>;
export type UnlockAccountInput = z.infer<typeof unlockAccountSchema>;
export type VerifyUnlockInput = z.infer<typeof verifyUnlockSchema>;
export type VerifyUnlockResult = z.infer<typeof verifyUnlockResultSchema>;
export type ResendVerificationInput = z.infer<typeof resendVerificationSchema>;

// 2FA types
export type Setup2faInput = z.infer<typeof setup2faSchema>;
export type Verify2faInput = z.infer<typeof verify2faSchema>;
export type Disable2faInput = z.infer<typeof disable2faSchema>;
export type RegenerateBackupCodesInput = z.infer<typeof regenerateBackupCodesSchema>;
export type DeleteAccountInput = z.infer<typeof deleteAccountSchema>;

// Vault types
export type CreateVaultItemInput = z.infer<typeof createVaultItemSchema>;
export type UpdateVaultItemInput = z.infer<typeof updateVaultItemSchema>;
export type ListVaultItemsInput = z.infer<typeof listVaultItemsSchema>;
export type ListTrashInput = z.infer<typeof listTrashSchema>;
export type BulkDeleteInput = z.infer<typeof bulkDeleteSchema>;
export type BulkMoveInput = z.infer<typeof bulkMoveSchema>;
export type BulkReEncryptInput = z.infer<typeof bulkReEncryptSchema>;
export type PurgeUnreadableInput = z.infer<typeof purgeUnreadableSchema>;

/** What `POST /vault/items/purge-unreadable` answers in `data`. */
export interface PurgeUnreadableResult {
  /** Item rows deleted. */
  deletedItems: number;
  /** Folder rows deleted (their contents moved to the folder's parent). */
  deletedFolders: number;
  /** Named items kept: gone already, another account's, or rewritten since the check. */
  skippedItems: number;
  /** Named folders kept, for the same reasons. */
  skippedFolders: number;
}

// Folder types
export type CreateFolderInput = z.infer<typeof createFolderSchema>;
export type UpdateFolderInput = z.infer<typeof updateFolderSchema>;
export type DeleteFolderQuery = z.infer<typeof deleteFolderQuerySchema>;
export type ReorderFolderInput = z.infer<typeof reorderFolderSchema>;

// User/Settings types
export type UpdateSettingsInput = z.infer<typeof updateSettingsSchema>;
export type UpdateNotificationPreferencesInput = z.infer<
  typeof updateNotificationPreferencesSchema
>;
export type PasswordGenOptions = z.infer<typeof passwordGenOptionsSchema>;
export type CheckBreachInput = z.infer<typeof checkBreachSchema>;
export type CheckBreachBatchInput = z.infer<typeof checkBreachBatchSchema>;
export type BackupSetupInput = z.infer<typeof backupSetupSchema>;
export type BackupSettingsInput = z.infer<typeof backupSettingsSchema>;
export type BackupRecipientsInput = z.infer<typeof backupRecipientsSchema>;
export type ConfirmBackupRecipientInput = z.infer<typeof confirmBackupRecipientSchema>;
export type BackupChangePasswordInput = z.infer<typeof backupChangePasswordSchema>;
export type RestoreBackupInput = z.infer<typeof restoreBackupSchema>;
export type AuditLogQueryInput = z.infer<typeof auditLogQuerySchema>;
export type BackupHistoryInput = z.infer<typeof backupHistorySchema>;
export type ExportInput = z.infer<typeof exportSchema>;
export type ImportInput = z.infer<typeof importSchema>;
export type ImportInsertItem = z.infer<typeof importInsertItemSchema>;
export type ImportUpdateItem = z.infer<typeof importUpdateItemSchema>;
export type ImportOperations = z.infer<typeof importOperationsSchema>;
export type PaginationInput = z.infer<typeof paginationSchema>;

// Document store types.
//
// Every one of these is the schema's OUTPUT type, which is the shape a controller
// or a store holds after `safeParse` has succeeded — note that the two params
// types therefore carry `partNumber` and `index` as NUMBERS, because the path
// schemas parse the string the router hands them.
export type DocumentMeta = z.infer<typeof documentMetaSchema>;
export type InitDocumentUploadInput = z.infer<typeof initDocumentUploadSchema>;
export type CompleteDocumentUploadInput = z.infer<typeof completeDocumentUploadSchema>;
export type UpdateDocumentInput = z.infer<typeof updateDocumentSchema>;
export type ListDocumentsInput = z.infer<typeof listDocumentsSchema>;
export type ListDocumentTrashInput = z.infer<typeof listDocumentTrashSchema>;
export type DocumentPartParams = z.infer<typeof documentPartParamsSchema>;
export type DocumentSegmentParams = z.infer<typeof documentSegmentParamsSchema>;
export type DocumentResponse = z.infer<typeof documentResponseSchema>;
export type DocumentUploadResponse = z.infer<typeof documentUploadResponseSchema>;
export type InitDocumentUploadResponse = z.infer<typeof initDocumentUploadResponseSchema>;
export type DocumentUsageResponse = z.infer<typeof documentUsageResponseSchema>;

// API response types
export type ApiResponse<T> =
  | { success: true; data: T; message?: string }
  | { success: false; error: { code: ErrorCode; message: string } };

export type PaginatedResponse<T> =
  | {
      success: true;
      data: T[];
      message?: string;
      pagination: {
        page: number;
        limit: number;
        total: number;
        totalPages: number;
      };
    }
  | { success: false; error: { code: ErrorCode; message: string } };

// Auth response types — discriminated union prevents impossible states
export interface TwoFactorRequiredLoginResponse {
  twoFactorRequired: true;
  tempToken: string;
}

/**
 * What a bound vault-key wrapper was sealed with, as every answer and backup file names
 * it (`vaultKeyBindingSchema`). Absent beside an unbound wrapper.
 */
export type VaultKeyBinding = z.infer<typeof vaultKeyBindingSchema>;

/**
 * The binding as a request carries it and the server stores it: with the IV of the
 * wrapper it belongs to. A stored one counts only while that IV is the stored IV.
 */
export type StoredVaultKeyBinding = z.infer<typeof sentVaultKeyBindingSchema>;

export interface SuccessfulLoginResponse {
  accessToken: string;
  encryptedVaultKey: string;
  vaultKeyIv: string;
  vaultKeyTag: string;
  vaultKeyBinding?: VaultKeyBinding;
  kdfIterations: number;
  kdfAlgorithm: 'PBKDF2-SHA256';
  /**
   * Which vault key the wrapped key above IS — the account's `vaultKeyVersion`
   * at the moment this response was built.
   *
   * A rotation revokes no session and refreshes no key in a session already
   * running, so a client has no way to notice that the key it decrypted at
   * sign-in has been superseded. This number travels with the key it names so
   * that anything binding data to the vault key can say WHICH vault key it
   * bound to, rather than asking the server what the current one is and
   * receiving an answer about a key it does not hold.
   *
   * OPTIONAL because a server that predates the field sends nothing, and
   * because reading a missing value as `0` is what the server itself does for
   * an account created before the column existed. Read it as `?? 0`; never
   * forward it undefined.
   */
  vaultKeyVersion?: number;
}

export type LoginResponse = TwoFactorRequiredLoginResponse | SuccessfulLoginResponse;

export interface RegisterResponse {
  emailSent: boolean;
}

export interface EmailStatusResponse {
  emailSent: boolean;
}

// Vault item interfaces (server-side document shapes).
// Note: `userId` is omitted because the API strips it from responses — the
// authenticated session already identifies the owner. See
// `vaultItemResponseSchema` for the runtime validation counterpart.
export interface IVaultItemResponse {
  _id: string;
  itemType: ItemType;
  folderId?: string | undefined;
  tags: string[];
  favorite: boolean;
  encryptedData: string;
  dataIv: string;
  dataTag: string;
  encryptedName: string;
  nameIv: string;
  nameTag: string;
  passwordHistory?: IPasswordHistoryEntry[] | undefined;
  createdAt: string;
  updatedAt: string;
  deletedAt?: string | undefined;
}

export interface IPasswordHistoryEntry {
  encryptedPassword: string;
  iv: string;
  tag: string;
  changedAt: string;
}

// Folder response (see `IVaultItemResponse` for `userId` omission rationale).
export interface IFolderResponse {
  _id: string;
  encryptedName: string;
  nameIv: string;
  nameTag: string;
  parentId?: string | undefined;
  icon?: string | undefined;
  color?: string | undefined;
  sortOrder: number;
  createdAt: string;
  updatedAt: string;
}

// Vault export payload (the `data` field of the `POST /tools/export` envelope).
// The server streams encrypted items/folders under `EXPORTED_ROW_PROJECTION`
// (no `userId`, `__v`, `sourceRefId` or `searchHash`); the encrypted blobs are
// opaque to the client. The Settings export writes only the allowlisted subset
// built by `client/src/services/export/nativeExport.ts`, and the plaintext
// export decrypts these rows, which is why both timestamps stay on the wire.
export interface IExportMetadata {
  exportDate: string;
  version: string;
  itemCount: number;
}

export interface ExportResponse {
  items: IVaultItemResponse[];
  folders: IFolderResponse[];
  metadata: IExportMetadata;
}

// User profile response
export interface IUserProfile {
  _id: string;
  email: string;
  emailVerified: boolean;
  twoFactorEnabled: boolean;
  // Wrapped-vault-key material. These are opaque ciphertext (AES-256-GCM under
  // the MEK), never secrets, and `GET /user/profile` returns them at runtime
  // because they are not `select: false` on the User model. They are required
  // here so a cold-start "remember me" resume can seed `encryptedVaultKeyData`
  // and drive the Unlock screen without a fresh login (see
  // `services/auth/sessionResume.ts`).
  encryptedVaultKey: string;
  vaultKeyIv: string;
  vaultKeyTag: string;
  vaultKeyBinding?: VaultKeyBinding;
  kdfIterations: number;
  kdfAlgorithm: 'PBKDF2-SHA256';
  encryptionVersion: number;
  /**
   * The account's current vault-key generation. See
   * {@link SuccessfulLoginResponse.vaultKeyVersion} — this is the same number,
   * naming the same wrapped key, for the cold-start resume that recovers the
   * key material from the profile instead of from a sign-in.
   *
   * Optional for one more reason here than there: this endpoint reads the user
   * with `.lean()`, so an account created before the column existed genuinely
   * yields nothing at all rather than the schema default.
   */
  vaultKeyVersion?: number;
  /**
   * Whether a crashed vault key rotation is still outstanding on this account.
   *
   * The server derives it from the presence of the pending wrapper below, not from
   * the `rotationInProgress` write fence: the fence says "do not write right now"
   * and is lowered by the next login, while the wrapper says "a rotation was left
   * half-done" and survives until one COMMITS.
   *
   * Optional because a client may be talking to a server that predates the field,
   * and absence must read as "no" — offering to finish a rotation that cannot be
   * confirmed is the wrong direction to fail in.
   */
  interruptedRotation?: boolean;
  /**
   * The in-flight vault key of an interrupted rotation, wrapped under this
   * account's MEK. Sent ONLY while {@link IUserProfile.interruptedRotation} is
   * true, and opaque to the server exactly as `encryptedVaultKey` is.
   *
   * Some rows are already sealed under this key and nothing else anywhere stores
   * it, so a client that finishes the rotation must unwrap THIS key and re-drive
   * `bulkReEncrypt` with it rather than mint a fresh one.
   */
  pendingEncryptedVaultKey?: string;
  pendingVaultKeyIv?: string;
  pendingVaultKeyTag?: string;
  pendingVaultKeyBinding?: VaultKeyBinding;
  /**
   * Whether this account may mint invitations to register: the server's
   * `REGISTRATION_MODE` is `invite` and the account is listed in
   * `REGISTRATION_INVITERS`. Optional (an older server sends none, which reads as
   * "no"); the minting endpoint decides it again.
   */
  canInvite?: boolean;
  /**
   * The bytes this account's vault items and folders occupy, trashed ones
   * included, as the storage quota counts them; `null` until the counter has been
   * installed (an account that has not written since the quota arrived).
   */
  vaultBytes?: number | null;
  /** The storage quota in bytes (`VAULT_STORAGE_QUOTA_MB_PER_USER`). */
  vaultQuotaBytes?: number;
  settings: IUserSettings;
  createdAt: string;
  updatedAt: string;
}

export interface IUserSettings {
  /** Idle minutes before the vault locks. */
  autoLockTimeout: number;
  /**
   * Opt-in: also lock once the tab has been hidden for `lockOnHiddenDelay`
   * minutes, independently of idle time. Off by default — `autoLockTimeout`
   * alone governs unless the user asks for more.
   */
  lockOnHidden: boolean;
  /** Minutes the tab must stay hidden before locking, when `lockOnHidden` is on. */
  lockOnHiddenDelay: number;
  clipboardClearTimeout: number;
  defaultPasswordLength: number;
  defaultPasswordOptions: PasswordGenOptions;
  theme: Theme;
  language: string;
  /** Whether the release notes open by themselves after an update. */
  showReleaseNotes: boolean;
  /** Which security emails the owner receives (F-26): every event they may choose. */
  notifications: SecurityNotificationPreferences;
  backup: IBackupSettings;
}

/**
 * One backup recipient as the server reports it. Never carries the entry's
 * confirmation nonce: only the mailed link does, inside a signed token.
 */
export interface IBackupRecipient {
  email: string;
  state: BackupRecipientState;
  /** When the address confirmed (or was recognised as the account's own); null while it has not. */
  confirmedAt: string | null;
  /**
   * Whether the owner has approved this address with the master password since
   * it last changed state. False for an address carried over from before
   * recipients were confirmed, and for a suspended one: both wait for the owner.
   */
  approved: boolean;
}

export interface IBackupSettings {
  enabled: boolean;
  scheduleHour: number;
  /**
   * @deprecated Always empty. The recipients are {@link backupRecipients}; this
   * field stays in the response only so older clients reading it keep working.
   */
  backupEmails?: string[];
  /** Where mailed backups go, and whether each address has confirmed. */
  backupRecipients?: IBackupRecipient[];
  encryptedBWK?: string;
  bwkIv?: string;
  bwkTag?: string;
  bwkSalt?: string;
  bwkEncryptedVaultKey?: string;
  bwkVaultKeyIv?: string;
  bwkVaultKeyTag?: string;
  lastBackupAt?: string;
  lastBackupStatus?: BackupStatus;
  isConfigured: boolean;
}

// Session info
export interface ISessionInfo {
  _id: string;
  deviceInfo: {
    userAgent: string;
    ip: string;
    fingerprint: string;
  };
  createdAt: string;
  expiresAt: string;
  current: boolean;
}

// Trusted device info (a device allowed to skip the 2FA step at login).
// The server-only `tokenHash` is never included.
export interface ITrustedDeviceInfo {
  _id: string;
  deviceInfo: {
    userAgent: string;
    ip: string;
    fingerprint: string;
  };
  createdAt: string;
  lastUsedAt?: string;
  expiresAt: string;
}

// Audit log entry
export interface IAuditLogEntry {
  _id: string;
  action: AuditAction;
  metadata?: Record<string, unknown>;
  ipAddress: string;
  userAgent: string;
  timestamp: string;
  /**
   * How many events the row stands for: 1, except for a coalesced row. The
   * sign-in attempts made during a password lockout are counted into one row a
   * minute (its time is the first attempt's); an uninterrupted run of identical
   * metadata-only edits of one item or folder by one actor (same address and user
   * agent, each within a minute of the last) is counted into one row (its time is
   * the latest edit's). Absent on rows written before the field existed (read as 1).
   */
  count?: number;
}

// Backup restore response
export interface IItemSkipReason {
  /**
   * The item's `_id` in the backup file. Without a valid one it is `unknown` for
   * `invalid_item_type` and `missing_encryption_fields`, and an id the server made up
   * for every other reason.
   */
  itemId: string;
  /**
   * Why the item was not stored as-requested:
   * - `invalid_item_type` — itemType is not a recognized enum value
   * - `missing_encryption_fields` — required ciphertext/iv/tag fields absent
   * - `conflict_skipped` — already exists, conflictStrategy was `skip`
   * - `trashed_auto_restored` — item existed in trash and was auto-restored
   *   regardless of the conflictStrategy. Surfaced so the client can warn the
   *   user that their `skip` selection did not apply to trashed entries.
   * - `invalid_item_data` — the item passed the structural checks but a
   *   persistence-layer validator rejected it (e.g. an over-length encrypted
   *   field, or an un-castable field such as a malformed passwordHistory
   *   `changedAt` in a tampered/legacy backup), or a list in it is longer than
   *   its limit or a single value is a list or an object. The item is skipped instead of
   *   aborting the whole restore. Note: `_id` duplicate-key collisions no longer
   *   occur here — non-owned items are inserted with a fresh server-minted `_id`,
   *   so a backup's foreign/duplicate `_id` can never collide.
   * - `storage_limit` — storing the item would take the account past its vault
   *   storage quota (`VAULT_STORAGE_QUOTA_MB_PER_USER`), or past the item limit
   *   when another request took the last place while the restore ran (the limit
   *   is decided per row, atomically). The rest of the restore goes on: a later
   *   row may fit, or shrink an existing one.
   */
  reason:
    | 'invalid_item_type'
    | 'missing_encryption_fields'
    | 'conflict_skipped'
    | 'trashed_auto_restored'
    | 'invalid_item_data'
    | 'storage_limit';
}

export interface IFolderSkipReason {
  folderId: string;
  /**
   * Why the folder was not stored as-requested:
   * - `conflict_skipped` — already exists, conflictStrategy was `skip`.
   * - `invalid_folder_data` — the folder passed the structural checks but a
   *   persistence-layer validator rejected it (e.g. a missing/over-length
   *   required field or an un-castable field), or a single value in it is a list or
   *   an object. The folder is skipped instead of
   *   aborting the whole restore, mirroring the item loop's `invalid_item_data`.
   *   Note: non-owned folders are inserted with a fresh server-minted `_id`, so a
   *   backup's foreign/duplicate `_id` never collides, and folders have no other
   *   unique index, so E11000 only reaches this skip path in a rare race.
   * - `storage_limit` — storing the folder would take the account past its vault
   *   storage quota, or past the folder limit when another request took the last
   *   place while the restore ran. When the backup's folder matched one the account already has
   *   (an overwrite, or the duplicate a keep-both would have added), the items the
   *   backup filed in it are restored into that existing folder; only a folder
   *   that would have been new leaves them unfiled.
   */
  reason: 'conflict_skipped' | 'invalid_folder_data' | 'storage_limit';
}

export interface IRestoreBackupResponse {
  itemsRestored: number;
  itemsSkipped: number;
  foldersRestored: number;
  foldersSkipped: number;
  itemSkipReasons: IItemSkipReason[];
  folderSkipReasons: IFolderSkipReason[];
  /**
   * Which of this account's folders each backup folder became: the folder it
   * matched, the one it overwrote, or the one the restore created for it. A backup
   * folder that could not be stored and matched nothing is absent. A full backup's
   * documents are filed through this; optional, because a server before 0.22.0
   * does not send it.
   */
  folderIdMap?: { backupId: string; folderId: string }[];
}

// Backup file structure (generated by server, optionally signed by client)
export interface IBackupFile {
  version: string;
  exportDate: string;
  items: Record<string, unknown>[];
  folders: Record<string, unknown>[];
  encryptedVaultKey?: string;
  vaultKeyIv?: string;
  vaultKeyTag?: string;
  vaultKeyBinding?: VaultKeyBinding;
  backupEncryption?: {
    encryptedBWK?: string;
    bwkIv?: string;
    bwkTag?: string;
    bwkSalt?: string;
    bwkEncryptedVaultKey?: string;
    bwkVaultKeyIv?: string;
    bwkVaultKeyTag?: string;
  };
  metadata: {
    itemCount: number;
    folderCount: number;
  };
  /**
   * How many documents the account held when the backup was taken, and their
   * total plaintext size.
   *
   * Documents are deliberately NOT part of this server-built backup: their bytes
   * cannot fit a ~25 MiB JSON document, and metadata without bytes would restore
   * rows pointing at objects that do not exist. (A browser-built full backup wraps
   * this document together with every document's stored bytes, and checks its
   * document list against this count.) This breadcrumb is what stops a restored
   * account from silently looking complete — the restore surfaces it as "this
   * backup was taken from an account holding N documents; documents are not part
   * of a backup".
   *
   * OPTIONAL, and that is load-bearing in both directions: a backup written by a
   * server that predates the document store has no such field and must still
   * restore, and a client that predates it must still parse a payload that has
   * one. Its ABSENCE means "written by an older server"; a zeroed summary means
   * "written by a server that has the feature, from an account with no documents".
   */
  documentSummary?: {
    count: number;
    totalBytes: number;
  };
  /** HMAC-SHA256 integrity signature computed client-side using BWK. Optional for backward compatibility with older backups. */
  integrity?: string;
}

// Backup log entry
export interface IBackupLogEntry {
  _id: string;
  status: BackupStatus;
  fileSizeBytes?: number;
  itemCount?: number;
  errorMessage?: string;
  sentTo: string[];
  timestamp: string;
}

// Refresh token (server-side document)
export interface IRefreshToken {
  _id: string;
  userId: string;
  tokenHash: string;
  familyId: string;
  deviceInfo: {
    userAgent: string;
    ip: string;
    fingerprint: string;
  };
  expiresAt: string;
  usedAt?: string;
  createdAt: string;
}

// Full user document interface (server-side)
export interface IUser {
  _id: string;
  email: string;
  emailVerified: boolean;
  authHash: string;
  encryptedVaultKey: string;
  vaultKeyIv: string;
  vaultKeyTag: string;
  vaultKeyBinding?: StoredVaultKeyBinding;
  kdfIterations: number;
  kdfAlgorithm: 'PBKDF2-SHA256';
  encryptionVersion: number;
  twoFactorEnabled: boolean;
  twoFactorSecret?: string;
  pendingTwoFactorSecret?: string;
  pendingTwoFactorExpiry?: string;
  backupCodes?: string[];
  failedLoginAttempts: number;
  lockoutUntil?: string;
  lastRotationKey?: string;
  lastRotationAt?: string;
  rotationInProgress?: boolean;
  pendingEncryptedVaultKey?: string;
  pendingVaultKeyIv?: string;
  pendingVaultKeyTag?: string;
  pendingVaultKeyBinding?: StoredVaultKeyBinding;
  lastTotpTimestamp?: number;
  deletionPending?: boolean;
  passwordChangedAt?: string;
  settings: IUserSettings;
  createdAt: string;
  updatedAt: string;
}

// Decrypted data shapes (client-side only) — derived from Zod schemas to
// prevent manual interface drift. `z.output` gives the post-parse shape
// (with defaults applied), so fields with `.optional().default()` are
// non-optional in the output type.
// Note: `name` is NOT part of the encrypted data blob — it is encrypted
// separately as `encryptedName` and lives on the vault item envelope.
export type ILoginData = z.output<typeof loginDataSchema>;
export type ISecretData = z.output<typeof secretDataSchema>;
export type INoteData = z.output<typeof noteDataSchema>;
export type ICardData = z.output<typeof cardDataSchema>;
export type IIdentityData = z.output<typeof identityDataSchema>;

/**
 * The postal-address sub-shape shared by a card's billing address and used as the
 * base of an identity's address. Anchored on the CARD, which uses the base
 * `addressSchema`, so this type can never silently acquire an identity-only field.
 */
export type IAddress = NonNullable<ICardData['billingAddress']>;

/**
 * An identity's address: {@link IAddress} plus the free-text courier instructions
 * only an identity carries. Structurally a superset, so it is assignable wherever
 * only the shared fields are read.
 */
export type IIdentityAddress = NonNullable<IIdentityData['address']>;

// Public (unauthenticated) server configuration surfaced via GET /config.
// Contains only non-sensitive, operator-tunable values the client needs before
// authentication: the File Encryption tool's client-side size cap, and whether
// the document store is available at all.
//
// Mirrors `publicConfigDataSchema`, which is the runtime half of this contract.
export interface PublicConfig {
  fileEncryption: {
    maxSizeMB: number;
  };
  /**
   * The document store's advertisement, in three states the client must tell
   * apart: ABSENT (a server older than the feature), present with
   * `enabled: false` (this server, no object storage configured), or present with
   * `enabled: true` and the numbers.
   *
   * Optional on purpose. A current client must still be able to read an older
   * server's config, which is the N-1 compatibility the `upgrade` gate checks.
   */
  documents?: {
    enabled: boolean;
    maxSizeMB?: number;
    chunkPlaintextBytes?: number;
    maxDocuments?: number;
    quotaMB?: number;
    /** Advisory only — the server sees ciphertext and cannot enforce it. */
    allowedExtensions?: string[];
  };
  /**
   * Who may register here (`REGISTRATION_MODE`). Optional for the same N-1 reason
   * as `documents`: an older server sends none, and the client then shows the
   * form it always showed.
   */
  registration?: {
    mode: RegistrationMode;
  };
  /**
   * The operator's custom-field limit (`CUSTOM_FIELDS_LIMIT`): how many custom
   * fields the item editor allows an entry and an import keeps. Optional for the
   * same N-1 reason; absent means `DEFAULT_CUSTOM_FIELDS_LIMIT`. Advisory only: the
   * fields are inside the ciphertext, so the server cannot count them.
   */
  vault?: {
    customFieldsLimit: number;
  };
}

/** What `POST /auth/invitations` answers: the link to hand over, once. */
export interface CreatedInvitation {
  link: string;
  expiresAt: string;
}

// Health check
export interface HealthCheckResponse {
  status: 'ok' | 'error';
  timestamp: string;
  database: 'connected' | 'disconnected';
}

// 2FA setup
export interface TwoFactorSetupResponse {
  secret: string;
  otpauthUri: string;
  qrCodeDataUrl: string;
}

export interface TwoFactorVerifyResponse {
  backupCodes: string[];
}

// ── Release notes and update status ──────────────────────────────────

/**
 * One release's notes as the server AUTHORS them (`content/releaseNotes.ts`):
 * the closed lists are enforced by the types here and again by the content test.
 * What travels to the browser is {@link ReleaseNoteView}, whose codes are plain
 * strings so an older tab tolerates a newer server.
 */
export interface ReleaseNote {
  readonly version: string;
  /** `YYYY-MM-DD`, equal to the release's CHANGELOG heading. */
  readonly date: string;
  readonly title: string;
  readonly summary: string;
  readonly highlights: readonly {
    readonly icon: ReleaseIcon;
    readonly title: string;
    readonly body: string;
    readonly audience?: ReleaseAudience;
  }[];
  readonly changes: readonly {
    readonly kind: ReleaseChangeKind;
    readonly text: string;
    readonly audience?: ReleaseAudience;
  }[];
}

/** One release's notes as a viewer receives them. */
export type ReleaseNoteView = z.infer<typeof releaseNoteViewSchema>;
/** What the server knows about newer releases (update audience only). */
export type UpdateStatus = z.infer<typeof updateStatusSchema>;
/** `GET /releases/status`. */
export type ReleaseStatus = z.infer<typeof releaseStatusDataSchema>;
/** `GET /releases/notes`. */
export type ReleaseNotesList = z.infer<typeof releaseNotesDataSchema>;
/** Body of `POST /releases/seen`. */
export type MarkReleaseNotesSeenInput = z.infer<typeof markReleaseNotesSeenSchema>;
/** `POST /releases/seen`. */
export type ReleaseNotesSeen = z.infer<typeof releaseNotesSeenDataSchema>;
/** `POST /releases/update-check`. */
export type UpdateCheckResult = z.infer<typeof updateCheckDataSchema>;
