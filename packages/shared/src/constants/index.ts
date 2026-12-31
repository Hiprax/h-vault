export const APP_NAME = 'H-Vault';
export { APP_VERSION } from '../generated/version.js';

export const KDF_ITERATIONS = 600_000;
export const KDF_ALGORITHM = 'PBKDF2-SHA256' as const;
export const ENCRYPTION_VERSION = 1;
export const VAULT_KEY_BITS = 256;
export const MEK_BITS = 256;
export const AUTH_KEY_BITS = 256;
export const IV_BYTES = 12;
export const SALT_BYTES = 32;

export const BCRYPT_ROUNDS = 12;
export const REFRESH_TOKEN_EXPIRY_DAYS = 7;
export const AUTO_LOCK_TIMEOUT_MINUTES = 15;
// Bounds for the user-configurable `autoLockTimeout` and `lockOnHiddenDelay`
// settings. Exported so the wire schema (`updateSettingsSchema`) and the client's
// `useAutoLock` deadline model read the SAME numbers instead of restating them.
export const AUTO_LOCK_MIN_MINUTES = 1;
export const AUTO_LOCK_MAX_MINUTES = 1440;

// Defaults for the OPT-IN "lock as soon as the tab is hidden" control.
//
// Hidden-tab locking used to be unconditional and on a hardcoded
// `Math.min(30_000, autoLockTimeout / 2)` — so with any realistic setting it was
// a flat 30 seconds, and minimising the browser briefly locked the vault no
// matter what the user had configured. It is now a setting the user turns on,
// with a delay they choose, and it is OFF by default: `autoLockTimeout` alone
// governs unless the user asks for more. The idle deadline keeps running while
// the tab is hidden either way (nothing generates activity events there), so a
// hidden tab still locks on schedule with this off.
export const LOCK_ON_HIDDEN_DEFAULT = false;
export const LOCK_ON_HIDDEN_DELAY_MINUTES = 1;

// Whether the release notes open by themselves on the first visit after the
// server is updated. On by default: the notes are how a user learns that a
// behaviour they rely on changed. The user can turn it off; the notes then stay
// one click away, behind the version in the sidebar.
export const SHOW_RELEASE_NOTES_DEFAULT = true;

export const CLIPBOARD_CLEAR_SECONDS = 30;
// Bounds for the user-configurable `clipboardClearTimeout` setting. Exported so
// the wire schema (`updateSettingsSchema`) and the client-side erase scheduler
// clamp against the SAME numbers: the scheduler arms a real timer from whatever
// the profile response carries, so a malformed or hostile value (0, NaN,
// Infinity) would otherwise erase a freshly copied secret immediately.
export const CLIPBOARD_CLEAR_MIN_SECONDS = 5;
export const CLIPBOARD_CLEAR_MAX_SECONDS = 300;
export const TRASH_AUTO_PURGE_DAYS = 30;
export const MAX_LOGIN_ATTEMPTS = 10;

// ---------------------------------------------------------------------------
// Device proofs (the `__hv_device` cookie)
// ---------------------------------------------------------------------------
//
// A browser that completed an authentication holds a proof for that account, and
// a password lockout never brakes a login that presents one: a lockout exists to
// slow GUESSING, and the owner's own browsers are not guessing.

/** How long a proof minted at a completed sign-in lasts. */
export const DEVICE_PROOF_DAYS = 30;
/** How long the single-use proof the unlock link hands its browser lasts. */
export const UNLOCK_DEVICE_PROOF_MINUTES = 10;
/**
 * Wrong passwords a proof survives inside {@link DEVICE_PROOF_FAILURE_WINDOW_MINUTES}.
 * The failure that reaches it revokes the proof: one typo must not burn a device,
 * and five must.
 */
export const MAX_DEVICE_PROOF_FAILURES = 5;
export const DEVICE_PROOF_FAILURE_WINDOW_MINUTES = 15;
/** Proofs one account may hold; the oldest are evicted past it. */
export const MAX_DEVICE_PROOFS_PER_USER = 50;

// ---------------------------------------------------------------------------
// Credential-attempt rate limiting
// ---------------------------------------------------------------------------
//
// These two are the SINGLE source of truth for the server's `authLimiter`
// (`middleware/rateLimiter.ts`), which imports them rather than restating the
// numbers inline. There is deliberately no per-account (per-e-mail) sign-in limit:
// keyed on the submitted address, it let anyone refuse the owner's correct
// password on every device; the account lockout brakes guessing across addresses
// instead, inside the handler.
//
// They bound CREDENTIAL ATTEMPTS ONLY — deliberate, human-initiated tries at a
// password or an email link: register, login, the 2FA step, forgot-password and
// resend-verification. Session-maintenance traffic the APP issues on its own
// (`/auth/refresh`, `/auth/verify-unlock`) must NEVER be counted here, and is
// not: it has its own limiters. Mounting `authLimiter` on those two was a real,
// shipped defect — a single open tab spends ~3 refreshes per 15-minute window at
// `JWT_ACCESS_EXPIRY=5m`, and every vault unlock spent 2 more, so ordinary use
// drained the budget and the user's NEXT LOGIN was 429'd on its first attempt,
// with no way back in until the window rolled over.
export const LOGIN_RATE_LIMIT_WINDOW_MINUTES = 15;
// Per-IP ceiling. A 2FA sign-in costs two (`/login` then `/login/2fa`), so this
// is ~10 complete sign-ins per window from one address — enough headroom for a
// household or an office behind one NAT, while still far below anything useful
// for guessing. The precise anti-brute-force controls are elsewhere: the
// `MAX_LOGIN_ATTEMPTS` account lockout and the progressive per-email delay.
export const LOGIN_RATE_LIMIT_MAX_PER_IP = 20;
// Per-ACCOUNT ceiling on the requests that re-check the master password, per
// LOGIN_RATE_LIMIT_WINDOW_MINUTES: changing it, 2FA setup, disable and new
// backup codes, deleting the account, export, a vault key rotation, deleting
// unreadable entries, backup setup, restore, password and recipients, security
// email preferences and minting an invitation all share ONE budget. Every request
// counts, successful ones included (the two 30 MB routes rely on that to bound
// how often one account can send them). Ten is 960 guesses a day for someone
// holding a stolen session, below the 1,440 the unlock screen already allows
// (5 per 5 minutes), and enough for a person doing several protected things in a
// row. Raised from 5 in 0.19.0; the server's `passwordVerifyLimiter` enforces it.
export const PASSWORD_VERIFY_RATE_LIMIT_MAX = 10;
// The one sentence every route that re-checks the master password answers a
// WRONG proof with (a 401). Such a 401 is only ever produced after the session
// was accepted, so the client recognises this exact sentence and reports it as a
// typo instead of refreshing the session and sending the same proof again, which
// cost the shared budget above a second attempt. Any other 401 is still treated
// as a possibly expired session.
export const MASTER_PASSWORD_PROOF_REFUSED_MESSAGE = 'Current password is incorrect';
export const BACKUP_CODES_COUNT = 8;
export const DEFAULT_PASSWORD_LENGTH = 20;

// The generated-password length bounds. Named because four places have to agree
// on them and nothing forced them to: the wire schema, the settings schema, the
// generator's length slider and the OpenAPI description string.
export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 128;

/**
 * The largest per-class minimum the generator will honour, e.g. "at least this
 * many digits".
 *
 * A COST bound, and deliberately NOT a wire bound. The generator counts the
 * valid passwords for a given policy with a dynamic program whose state space is
 * the product of `(minimum + 1)` over the four character classes, so this caps
 * it at `(MAX_PASSWORD_LENGTH + 1) * 6^4` states. Measured on a four-core
 * desktop: 73 ms to build the table at this value and 438 ms at 10, against
 * 0.07 ms to generate once it is built and memoised.
 *
 * It is enforced where that cost is paid, by the generator's spec builder, by
 * the settings read path and by the stepper controls. It is NOT enforced in
 * `passwordGenOptionsSchema`, because narrowing an accepted request range is a
 * breaking OpenAPI change that `audit:openapi` grades at `--fail-on WARN`, and
 * it would demand a MAJOR version bump for a field no client has ever sent. A
 * larger stored value is clamped on read rather than rejected.
 *
 * Five covers every password policy in the wild with headroom. Minimums only
 * ever REDUCE entropy, so there is no security argument for a larger cap.
 */
export const MAX_PASSWORD_CLASS_MINIMUM = 5;
export const MAX_TAGS_PER_ITEM = 20;
export const MAX_TAG_LENGTH = 50;

/**
 * The bounds of a wrapped vault key as the server stores and returns it: the
 * vault key sealed under the master key (`encryptedVaultKey`), and that seal's
 * IV and tag. The request schemas carry the same numbers inline; these name them
 * for the answer an unlock derives its key from (`verifyUnlockResultSchema`).
 */
export const MAX_WRAPPED_VAULT_KEY_LENGTH = 200;
export const MAX_VAULT_KEY_IV_LENGTH = 24;
export const MAX_VAULT_KEY_TAG_LENGTH = 32;
/**
 * The vault-key wrapper format a client that opens BOUND wrappers names at sign-in,
 * second factor and unlock. A bound wrapper is sealed with its epoch and generation
 * as additional data, so a client that does not know them cannot open it: without
 * this number such an account is told to reload instead of that its password is wrong.
 */
export const VAULT_KEY_FORMAT = 2;
/**
 * The epoch of a vault-key binding: 16 random bytes in base64url, or `legacy`, the
 * fixed epoch every account whose wrapper was never bound belongs to. Neither may
 * contain the `|` that separates the parts of the additional data.
 */
export const VAULT_KEY_EPOCH_PATTERN = /^(?:legacy|[A-Za-z0-9_-]{22})$/;
export const MAX_VAULT_KEY_EPOCH_LENGTH = 22;
/**
 * The longest IV a sealed vault field carries on the wire: twelve random bytes in
 * base64, behind the `v2:` marker of a field bound to its row. The bound the
 * existing field schemas spell inline as `.max(24)`; named here for the fields
 * that echo an IV back to the server as a precondition (a rotation's `prior*Iv`,
 * the unreadable-entry purge's `nameIv`/`dataIv`).
 */
export const MAX_FIELD_IV_LENGTH = 24;
export const MAX_BULK_OPERATIONS = 100;
export const PASSWORD_HISTORY_MAX = 10;
export const LOCKOUT_DURATION_MINUTES = 30;
export const AUDIT_LOG_PAGE_LIMIT = 20;
export const AUDIT_LOG_MAX_LIMIT = 100;
// The BACKUP history's page bounds, and they are the AUDIT log's on purpose.
// `swagger.ts` documents both log endpoints from ONE `pageParams(100, 20)` call,
// because how a log is paged is one decision rather than two. Written as bare
// literals in the schema, the backup half had drifted to 30/30 — so the server
// refused, with a 400, requests its own published contract permits. Naming them
// here is what stops that happening again.
export const BACKUP_HISTORY_PAGE_LIMIT = 20;
export const BACKUP_HISTORY_MAX_LIMIT = 100;
export const MAX_FOLDER_NESTING_DEPTH = 50;
export const MAX_IMPORT_ITEMS = 10_000;
export const MAX_SESSIONS = 50;
export const MAX_TRUSTED_DEVICES = 10;
export const AUTH_TAG_BYTES = 16;
export const MAX_BACKUP_EMAILS = 10;
// How many emails the backup feature may send on behalf of ONE account in one UTC
// day: every mailed backup (one per recipient), every recipient confirmation and
// every "backup not sent" notice to the owner. A request-rate limiter bounds a
// burst, not a day, and each of these is a message the server writes to an
// address on the account's behalf, so the day is what has to be bounded. Counted
// by a per-account day counter claimed before each send, never by log rows.
export const MAX_BACKUP_MAILS_PER_USER_PER_DAY = 30;
// The security events the account owner is emailed about (F-26). Every one of them
// is something the owner would want to know happened to the account WITHOUT having
// to open the audit log, and most of them are exactly what an intruder would rather
// the owner did not learn. Two identical notices in a row are sent at most once an
// hour (`SECURITY_NOTIFICATION_INTERVAL_MINUTES`).
export const SECURITY_NOTIFICATION_EVENTS = [
  // The correct master password was presented from a browser that has not signed
  // in before, during a password lockout. The sign-in was refused like every other
  // (the answer and the audit entry are the same as for a wrong password), so this
  // email is the only place the owner learns that the guessing found the password.
  'locked_sign_in_correct_password',
  'password_reset',
  'password_changed',
  'two_factor_enabled',
  'two_factor_disabled',
  'backup_codes_regenerated',
  'trusted_device_granted',
  'device_proof_revoked',
  'second_factor_lockout',
  'backup_recipients_changed',
  'backup_recipients_suspended',
  'token_reuse_detected',
  'backup_not_sent',
  'account_deletion_requested',
  // Some of the notices above were turned off: the last one the owner gets about
  // them, so whoever silenced them (it takes the master password) cannot do it
  // unseen.
  'security_notices_turned_off',
] as const;
// The events that are ALWAYS mailed and are not a preference at all: one about an
// account that is being erased, and one about the preferences themselves.
export const MANDATORY_SECURITY_NOTIFICATION_EVENTS = [
  'account_deletion_requested',
  'security_notices_turned_off',
] as const satisfies readonly (typeof SECURITY_NOTIFICATION_EVENTS)[number][];
// The events an owner may choose not to be mailed about (every event but the
// mandatory two), stored under `settings.notifications`.
export const SECURITY_NOTIFICATION_PREFERENCE_EVENTS = [
  'locked_sign_in_correct_password',
  'password_reset',
  'password_changed',
  'two_factor_enabled',
  'two_factor_disabled',
  'backup_codes_regenerated',
  'trusted_device_granted',
  'device_proof_revoked',
  'second_factor_lockout',
  'backup_recipients_changed',
  'backup_recipients_suspended',
  'token_reuse_detected',
  'backup_not_sent',
] as const satisfies readonly (typeof SECURITY_NOTIFICATION_EVENTS)[number][];
// The preferences that can be turned OFF only with the master password
// (`PUT /user/notifications`): each event is either the sign that someone holds the
// password (or a stolen session) or a change only someone holding it could make,
// so a stolen session that could silence them would erase its own trail.
// `PUT /user/settings`, which takes no password, may turn any of them back ON.
export const CRITICAL_SECURITY_NOTIFICATION_EVENTS = [
  'locked_sign_in_correct_password',
  'password_reset',
  'password_changed',
  // Turning two-factor ON is critical too: someone holding the password and a
  // session could otherwise silence it and enrol their own authenticator unseen.
  'two_factor_enabled',
  'two_factor_disabled',
  'second_factor_lockout',
  'backup_recipients_changed',
  'token_reuse_detected',
] as const satisfies readonly (typeof SECURITY_NOTIFICATION_PREFERENCE_EVENTS)[number][];
// The shortest gap between two IDENTICAL notices in a row to the same account.
export const SECURITY_NOTIFICATION_INTERVAL_MINUTES = 60;
export type SecurityNotificationEvent = (typeof SECURITY_NOTIFICATION_EVENTS)[number];
export type SecurityNotificationPreferenceEvent =
  (typeof SECURITY_NOTIFICATION_PREFERENCE_EVENTS)[number];
/** Whether the owner is emailed about each event they may choose: absent means yes. */
export type SecurityNotificationPreferences = Record<SecurityNotificationPreferenceEvent, boolean>;
// Where a backup recipient stands. `pending`: the owner approved the address with
// the master password (or it was carried over from before recipients were
// confirmed, in which case the owner has NOT yet approved it) and the address has
// not confirmed. `confirmed`: the address followed its confirmation link, or it is
// the account's own verified address. `suspended`: a password reset, a password
// change or "log out everywhere" happened since; it receives nothing until the
// owner approves the list again with the master password.
export const BACKUP_RECIPIENT_STATES = ['pending', 'confirmed', 'suspended'] as const;
export type BackupRecipientState = (typeof BACKUP_RECIPIENT_STATES)[number];
export const MAX_ITEMS_PER_USER = 10_000;
export const MAX_FOLDERS_PER_USER = 500;
export const MAX_SORT_ORDER = 10_000;
export const MAX_ENCRYPTED_NAME_LENGTH = 1_000;
// The longest item NAME, in UTF-8 bytes, whose ciphertext fits
// `MAX_ENCRYPTED_NAME_LENGTH`. Derived, never restated: a name is sealed with
// AES-GCM, whose ciphertext is exactly as long as the plaintext's UTF-8 bytes (the
// tag is stored apart), and stored as padded base64, which is `4 * ceil(n / 3)`
// characters for `n` bytes. The editor refuses a longer name with a message on the
// Name control instead of letting the store's size pre-flight refuse it in a toast
// after the work of encrypting it. Bytes, not characters: an accented letter is two
// bytes and most emoji four, so a character count either refuses names that fit or
// admits names that do not.
export const MAX_ITEM_NAME_BYTES = Math.floor(MAX_ENCRYPTED_NAME_LENGTH / 4) * 3;
export const MAX_ENCRYPTED_DATA_LENGTH = 500_000;
export const MAX_NOTE_CONTENT_LENGTH = 50_000;
export const MAX_RESTORE_DATA_LENGTH = 26_214_400;

// Bounds for a LOGIN ITEM's `backupCodes`: the 2FA recovery codes issued by the
// THIRD-PARTY account that login belongs to. Unrelated to BACKUP_CODES_COUNT
// above, which is how many codes H-Vault mints for its OWN account-level 2FA.
//
// 50 codes: real sets are far smaller (Google issues 10, GitHub 16, Microsoft a
// single recovery key), so 50 covers several regenerated batches kept side by
// side and is never the binding limit, while still refusing a pasted document.
// 128 chars: errs generous on purpose. A cap that is too small rejects a real
// code, which costs the user their account recovery; a cap that is too large
// costs only bytes. 128 clears every shape in the wild — a 25-char Microsoft
// recovery key, a 40-char 1Password Secret Key, the 88-char base64 of a 64-byte
// key — with room to spare.
export const MAX_LOGIN_BACKUP_CODES = 50;
export const MAX_LOGIN_BACKUP_CODE_LENGTH = 128;
// Ceiling on the RAW text the backup-code parser will tokenize. The worst
// legitimate paste is MAX_LOGIN_BACKUP_CODES * (MAX_LOGIN_BACKUP_CODE_LENGTH + 6)
// once array quoting is counted, so this leaves roughly 3x headroom; past it the
// parser rejects in constant time instead of scanning a whole pasted page.
export const MAX_LOGIN_BACKUP_CODES_INPUT_LENGTH = 20_000;

// Per-field plaintext ceilings for the DECRYPTED item-data schemas
// (`schemas/vault.ts`). Named rather than inline for the same reason the address
// bounds below are: THREE places must agree on each number — the stored schema,
// `VaultItemForm`'s lenient input schema, and the import clamp in
// `services/import/itemBuilders.ts`. An input cap looser than the stored cap
// stores a value the schema later REJECTS, and a rejected value degrades the
// WHOLE item to the "could not be fully decoded" notice; an input cap with no
// visible error message makes Save a dead button. Every value below is the
// literal the field already carried, so nothing about validation changes.
export const MAX_LOGIN_USERNAME_LENGTH = 500;
export const MAX_LOGIN_PASSWORD_LENGTH = 10_000;
export const MAX_LOGIN_TOTP_LENGTH = 500;
// The stored ciphertext of ONE retained previous password: the base64 length of
// the largest password a login can hold, at the worst case of three UTF-8 bytes
// per UTF-16 code unit (AES-GCM ciphertext is as long as its plaintext; the tag
// is stored apart). Derived, never restated, so a raised password bound raises
// this with it: a history cap below it refuses the password change itself.
export const MAX_ENCRYPTED_PASSWORD_HISTORY_LENGTH =
  4 * Math.ceil((MAX_LOGIN_PASSWORD_LENGTH * 3) / 3);
// Measured POST-transform, on the value that is actually STORED: `uriEntrySchema`
// prepends a scheme to a bare domain and only then applies this bound, through the
// exported `isValidUriLength` that `VaultItemForm` calls too. It used to be measured
// on the input, so a bare domain of exactly this length parsed into a value eight
// characters longer that the same schema then rejected on read-back — an item the
// editor could open and never save again. `clampUri` (itemBuilders.ts) has always
// computed the bound this way and is now simply in agreement with the schema.
export const MAX_URI_LENGTH = 2_048;
export const MAX_URIS_PER_ITEM = 100;
export const MAX_CUSTOM_FIELD_NAME_LENGTH = 500;
export const MAX_CUSTOM_FIELDS_PER_ITEM = 100;
// The operator's custom-field limit (`CUSTOM_FIELDS_LIMIT`, advertised by
// `GET /config` as `vault.customFieldsLimit`): how many custom fields the item editor
// lets an entry have, and how many an import keeps. It is NOT the stored bound:
// `MAX_CUSTOM_FIELDS_PER_ITEM` above runs on every decrypt, so lowering THAT would
// turn every existing entry with more fields into the "could not be fully decoded"
// notice. The limit therefore lives between these two and never above the stored
// cap. Advisory: custom fields are inside the ciphertext, so the server cannot count
// them and only the client enforces this.
export const DEFAULT_CUSTOM_FIELDS_LIMIT = 30;
export const MIN_CUSTOM_FIELDS_LIMIT = 1;
export const MAX_SECRET_DESCRIPTION_LENGTH = 10_000;
export const MAX_CARD_CARDHOLDER_NAME_LENGTH = 300;
export const MAX_CARD_BRAND_LENGTH = 50;
// The four card scalars that were still inline literals in `cardDataSchema`. They
// are named now because a third consumer arrived: the import's `clampNotesAndFields`
// bounds each of them, and a clamp that disagrees with the schema by one character
// is exactly the drift that discards a whole card at validation. The values are the
// literals the schema already carried, so nothing about validation changes. They are
// deliberately far wider than the item form's own rules (12-19 digits, `1`-`12`, a
// two- or four-digit year, 3-4 CVV digits), because an IMPORTED card is not required to be
// well formed — the vault's job there is to store what the source file held.
export const MAX_CARD_NUMBER_LENGTH = 30;
export const MAX_CARD_EXP_MONTH_LENGTH = 2;
export const MAX_CARD_EXP_YEAR_LENGTH = 4;
export const MAX_CARD_CVV_LENGTH = 4;
// Shared by an identity's `firstName` and `lastName`, which hold the same kind of
// value and could only drift as two numbers.
export const MAX_IDENTITY_NAME_LENGTH = 200;
// 254 is the RFC 5321 ceiling on a whole address (a 64-char local part plus `@`
// plus a 253-char domain cannot all be maximal at once).
export const MAX_IDENTITY_EMAIL_LENGTH = 254;
export const MAX_IDENTITY_PHONE_LENGTH = 30;
// An identity's phone numbers beyond the first, as rows of an optional label and a
// number. Ten rows in all, the first of which is mirrored into the single `phone`
// field every older reader and every import understands. The label bound is the one
// the editor's input enforces too, so the form can never write a value the stored
// schema refuses on the next decrypt.
export const MAX_IDENTITY_PHONES = 10;
export const MAX_IDENTITY_PHONE_LABEL_LENGTH = 50;
export const MAX_IDENTITY_COMPANY_LENGTH = 300;
// A national identification number and a passport number. Both are SECRETS: the
// item form masks them behind a reveal control and `getItemSubtitle` must never
// put either on a vault-list row. The caps are generous against the widest real
// formats (a US SSN is 11 chars with dashes; an ICAO passport number is 9, but
// several states issue longer national-ID strings).
export const MAX_IDENTITY_SSN_LENGTH = 20;
export const MAX_IDENTITY_PASSPORT_LENGTH = 50;

// Bounds for the postal-address sub-shape shared by a CARD's billing address and
// an IDENTITY's address (`addressSchema` in schemas/vault.ts). Named rather than
// inline because THREE places must agree on them: the stored schema, the item
// form's lenient input schema, and the import clamp. A clamp that mirrors a
// literal it cannot see is one edit away from admitting a value the stored schema
// rejects, and a stored value the schema rejects degrades the WHOLE item to the
// "could not be fully decoded" notice. The five values below are the literals
// those fields already carried, so nothing about validation changes.
//
// `street` and `street2` share ONE bound on purpose: they are the WHATWG
// `address-line1`/`address-line2` peers (Bitwarden names the same pair
// `address1`/`address2`) and hold the same kind of value, so two numbers for one
// concept could only drift.
export const MAX_ADDRESS_STREET_LENGTH = 500;
export const MAX_ADDRESS_CITY_LENGTH = 200;
export const MAX_ADDRESS_STATE_LENGTH = 200;
export const MAX_ADDRESS_ZIP_LENGTH = 20;
export const MAX_ADDRESS_COUNTRY_LENGTH = 100;
// Free-text courier instructions on an IDENTITY's address only ("leave with the
// concierge"), never on a card's billing address. 1,000 rather than the 250 that
// Amazon's Shipping API transmits to a driver's device: 250 is the ceiling of what
// a courier will ACT on, whereas this is the user's own stored copy, which they
// paste into whatever checkout form is in front of them. A cap that is too small
// silently truncates a real value; one that is too large costs only bytes, the
// same trade MAX_LOGIN_BACKUP_CODE_LENGTH resolves the same way. Raising a stored
// cap later is safe; lowering one is not.
export const MAX_ADDRESS_DELIVERY_NOTES_LENGTH = 1_000;

// Per-request byte budget the CLIENT batches an import against. It is a client
// convention, not a server bound: the structured `operations` body is bounded
// server-side by the route's 2 MB body parser and by MAX_IMPORT_ITEMS.
export const MAX_IMPORT_DATA_LENGTH = 1_048_576;
// Client-side raw-import-file ceiling. Import parsing + encryption happen in the
// browser, and the encrypted payload is split into batches each kept under
// MAX_IMPORT_DATA_LENGTH before upload, so the raw file itself may be larger than
// a single request body. This guards the browser from an unbounded FileReader
// read; the real per-user ceiling stays MAX_ITEMS_PER_USER.
export const MAX_IMPORT_FILE_SIZE_BYTES = 8_388_608;

// Maximum number of 5-char SHA-1 hash prefixes the breach-check batch endpoint
// accepts (and the client sends) per request. It bounds the server's per-request
// HIBP fan-out and is the divisor the batch rate-limit budget is sized against,
// so a full-vault breach scan never exhausts the limiter mid-scan.
export const HIBP_BATCH_MAX_PREFIXES = 100;

/**
 * How many breach ranges fetched ON DEMAND (`source: 'hibp'`) the shared range
 * cache keeps. Past it the oldest-fetched are evicted, hourly by the maintenance
 * job and after every 500th range a server process inserts in between. Ranges imported
 * by the seed command (`source: 'seed'`) are never counted against it and never
 * evicted by it: seeding the whole corpus is the operator's deliberate choice.
 *
 * Arithmetic: a padding-stripped range is ~800-900 `SUFFIX:COUNT` rows of ~40
 * bytes, about 36 KB (measured), so 20,000 ranges are about 720 MB of range text
 * before storage compression. That is ~2% of the 1,048,576 possible prefixes,
 * which is ample for the prefixes one instance's accounts actually hold, while
 * no account can grow the collection toward the full ~37 GB corpus.
 */
export const HIBP_ONDEMAND_MAX_ROWS = 20_000;

/** Full cold-cache breach scans of the largest vault one day's budget fits. */
const HIBP_FULL_SCANS_PER_DAY = 3;

/**
 * How many breach ranges one account may make the server fetch from HIBP per
 * window (`HIBP_MISS_BUDGET_WINDOW_MINUTES`): lookups the shared cache could not
 * answer. Ranges the cache already holds are free. Past it both breach endpoints
 * answer 429 with `Retry-After` until the window resets.
 *
 * Derived, not chosen: one full breach scan of the largest vault an account may
 * hold, every item with a distinct password, on a cache that holds none of its
 * prefixes, needs `MAX_ITEMS_PER_USER` fetches, and it must fit one window or a
 * legitimate scan is refused part-way (the same invariant `breachBatchLimiter`
 * is sized by). Written as a number, not as an alias of `MAX_ITEMS_PER_USER`;
 * the shared and server tests fail the moment the two differ. It is a third of
 * the prefixes that limiter lets through per window, so it is what bounds one
 * account's outbound lookups.
 */
export const HIBP_MAX_MISSES_PER_USER_PER_WINDOW = 10_000;

/** The window `HIBP_MAX_MISSES_PER_USER_PER_WINDOW` is counted over. */
export const HIBP_MISS_BUDGET_WINDOW_MINUTES = 15;

/**
 * How many breach ranges one account may make the server fetch from HIBP per
 * day: three full cold-cache scans of the largest vault. The window budget above
 * bounds a burst; without this one an account could keep it spent round the
 * clock (96 windows, ~960,000 fetches a day). Past it both breach endpoints
 * answer 429 with a `Retry-After` of up to a day; the client waits out at most one
 * window of it and otherwise reports those passwords as not checked.
 */
export const HIBP_MAX_MISSES_PER_USER_PER_DAY = MAX_ITEMS_PER_USER * HIBP_FULL_SCANS_PER_DAY;

// File Encryption tool (client-side, account-agnostic). The size cap is a
// client-enforced guardrail (the file is encrypted in the browser and never
// uploaded, so the server cannot enforce it); this value is the fallback used
// when the operator-configured limit from GET /config is unreachable.
export const MAX_FILE_ENCRYPTION_SIZE_MB = 100;
// Filename hint for encrypted output. The authoritative format marker lives
// inside the container (the crypto package's magic bytes); this is only a
// download-name suffix.
export const FILE_ENCRYPTION_FILE_EXTENSION = '.enc';

// ---------------------------------------------------------------------------
// Document store
//
// Bounds for the encrypted document store. Every one of them has THREE readers
// that have to agree: the browser that seals a document, the server that
// validates and stores the ciphertext, and the test that pins the boundary. They
// are named here rather than written inline in a schema or a controller because
// the server never sees a document's name, type, tags or bytes, so a
// disagreement between the two sides cannot be diagnosed later by looking at the
// stored data: it presents as a file that uploaded and will not open.
// ---------------------------------------------------------------------------

// The AES-GCM tag length of one document segment, and of the sealed metadata
// blob. Deliberately its own constant rather than an alias of AUTH_TAG_BYTES:
// this one is a parameter of the STORED container format, frozen for the life of
// every document already in a bucket, whereas AUTH_TAG_BYTES describes the
// account cryptography and is free to move if that ever changes cipher. They
// hold the same value today because both are AES-256-GCM.
export const DOCUMENT_TAG_BYTES = 16;
// One crypto segment is one uploaded part is one downloaded range: the three
// chunkings are the same number, so there is no mapping table between them that
// could be wrong. 8 MiB satisfies three independent constraints at once: it is
// above S3's 5 MiB floor for a non-final multipart part; it is an exact multiple
// of 1 MiB, which engines that re-serialise an object's block list per block
// need, and it is uniform, which engines such as Cloudflare R2 require; and it
// keeps one buffered part small enough that MAX_IN_FLIGHT_PART_UPLOADS of them
// fit inside a modest container memory limit.
export const DOCUMENT_CIPHERTEXT_CHUNK_BYTES = 8_388_608;
// The plaintext one segment holds: the ciphertext chunk MINUS one tag, which is
// what makes every non-final uploaded part exactly DOCUMENT_CIPHERTEXT_CHUNK_BYTES
// and segment `i` start at `i * DOCUMENT_CIPHERTEXT_CHUNK_BYTES`. It must never be
// "rounded" up to a whole 8 MiB: that makes each non-final part 8 MiB plus 16
// bytes, the parts stop being uniform, and every segment boundary after the first
// is off by a growing multiple of 16 bytes. A test pins it as this subtraction
// rather than as its own literal for exactly that reason. Decryption reads
// `chunkPlaintextBytes` from the stored row and never from this constant, so
// changing it later cannot mis-frame a document that already exists.
export const DOCUMENT_PLAINTEXT_CHUNK_BYTES = 8_388_592;
// Per-stream HKDF salt, 32 bytes like SALT_BYTES, and the 7-byte nonce prefix
// that precedes the 4-byte big-endian segment index and the 1-byte last-segment
// flag inside each 12-byte GCM IV. Both are stored in PLAINTEXT on the row (a
// salt is not a secret), and both are covered by the segment's own
// authentication: substituting either one makes the segment fail to decrypt.
export const DOCUMENT_STREAM_SALT_BYTES = 32;
export const DOCUMENT_NONCE_PREFIX_BYTES = 7;

// Per-user ceiling on stored documents, trashed ones included. Half of
// MAX_ITEMS_PER_USER on purpose: a document row is far heavier than a vault item
// (it owns an object in the bucket and a metadata blob), and the binding limit an
// operator actually tunes is the byte quota, not the count. This one exists so a
// runaway client cannot mint rows without bound.
export const MAX_DOCUMENTS_PER_USER = 5_000;
// Ceiling on the segments of ONE document, which also bounds the part ledger the
// server keeps for an upload and the number of range reads a download costs. At
// DOCUMENT_PLAINTEXT_CHUNK_BYTES per segment this is far above the largest
// configurable document, so the size cap binds first in every real
// configuration; this is the structural guard that keeps a hostile
// `declaredChunkCount` from asking the server to hold an unbounded ledger.
export const MAX_DOCUMENT_CHUNK_COUNT = 10_000;
// How many staging uploads one user may hold open at once. Three is enough for a
// person dragging in a handful of files while one large transfer runs, and low
// enough that the quota arithmetic (committed bytes plus in-flight declared
// bytes) cannot be inflated by opening uploads that are never completed.
export const MAX_CONCURRENT_DOCUMENT_UPLOADS_PER_USER = 3;
// How many documents ONE ROTATION payload may name, which is deliberately NOT
// `MAX_DOCUMENTS_PER_USER`.
//
// The count is checked when a transfer is OPENED and never again
// (`documentController`'s init: `documentCount >= MAX_DOCUMENTS_PER_USER`), and a
// transfer already open commits whatever the count does afterwards. So an account
// at `MAX_DOCUMENTS_PER_USER - 1` may open a transfer, then another, then a third
// — each reading a count that still fits, because only a COMPLETION moves it —
// and all three commit. The highest number of rows an account can actually hold is
// therefore `MAX_DOCUMENTS_PER_USER + MAX_CONCURRENT_DOCUMENT_UPLOADS_PER_USER - 1`,
// and a fourth transfer cannot be opened until it is back under the limit.
//
// That "and a fourth cannot be opened" is the whole derivation, and it is a
// property of the SERVER rather than of arithmetic. TWO things in
// `documentController`'s init establish it, and either one alone is not enough:
//
//   1. The per-user `document-init:<userId>` JobLock. The concurrency check is
//      itself a read followed by a write, so unserialized, N simultaneous opens
//      all read zero live transfers and all commit — the overshoot has no bound
//      at all, and an account carried past this constant can never rotate its
//      vault key again.
//   2. The ORDER of the two counts: live transfers first, committed documents
//      second. A completion holds a DIFFERENT lock (per upload) and can land
//      between them, so reading documents first pairs a count taken before three
//      completions with a live-transfer count of zero taken after them — both
//      pass, and the account finishes on exactly this constant, leaving the
//      slack described below at zero.
//
// Anything that removes that lock, or swaps those two reads, invalidates the
// number below rather than merely the comment above it.
//
// A rotation must name EVERY row the account holds — the handler compares
// distinct ids against an UNFILTERED `countDocuments`, because a trashed document
// is sealed under the same vault key as an active one. So a wire cap set to the
// advertised limit locks such an account out of rotating its vault key for ever,
// in both directions at once: too long for the schema (400) and too short for the
// coverage check (409), with permanently deleting documents the only way out.
//
// The extra unit of slack over the reachable maximum is deliberate. This cap
// bounds a request BODY; it enforces nothing, because `assertRotationCoversEveryRow`
// is what decides whether a rotation is legitimate. An over-generous cap therefore
// admits nothing extra, while a cap one row short bricks a vault key — so the
// asymmetry is resolved in favour of slack, and the slack is named rather than
// accidental.
export const MAX_DOCUMENTS_PER_ROTATION =
  MAX_DOCUMENTS_PER_USER + MAX_CONCURRENT_DOCUMENT_UPLOADS_PER_USER;
// Parts the SERVER buffers concurrently, PER WORKER PROCESS, across all users:
// the semaphore the part handler takes before its body parser runs. Four parts at
// DOCUMENT_CIPHERTEXT_CHUNK_BYTES is 32 MiB of buffered ciphertext per process,
// which fits the Docker deployment's single node process inside its 1 GB memory
// limit. A pm2 deployment runs two instances and has no memory limit of its own,
// so its ceiling is 64 MiB across the pair. Raising this raises that product, so
// it is a memory budget before it is a throughput knob.
export const MAX_IN_FLIGHT_PART_UPLOADS = 4;
// ONE IDENTITY's share of the budget above, and the reason it exists is not
// fairness in the abstract: the slot is taken BEFORE the body parser runs, so a
// request that declares a Content-Length and then sends nothing holds one without
// spending a byte, a valid upload id or a single unit of quota. Without a share,
// MAX_IN_FLIGHT_PART_UPLOADS such requests from ONE account hold the whole
// process budget for as long as the server will wait for a body, and every other
// account's part uploads queue behind them.
//
// Three, because that is what a CONFORMING client can have in flight at once and
// not one more: a transfer sends its parts sequentially, and
// MAX_CONCURRENT_DOCUMENT_UPLOADS_PER_USER is how many transfers the server lets
// one account hold open. So the refusal is unreachable for the browser this
// application ships, and reachable only by a client doing something it was never
// able to do.
//
// It must stay strictly BELOW MAX_IN_FLIGHT_PART_UPLOADS, which is what makes the
// guarantee "one identity can never take every slot" true rather than aspirational
// — raising MAX_CONCURRENT_DOCUMENT_UPLOADS_PER_USER therefore means raising the
// process budget too, and that product is memory (see above).
export const MAX_IN_FLIGHT_PART_UPLOADS_PER_USER = 3;

// Requests the SERVER admits concurrently, PER WORKER PROCESS, across all users,
// to the two routes that accept a 30 MB JSON body: POST /backup/restore and POST
// /vault/items/bulk-reencrypt. The slot is taken before that body is read and held
// until the handler has finished with it, so this is the number of whole large
// operations resident at once. Like MAX_IN_FLIGHT_PART_UPLOADS it is a MEMORY
// budget before it is a throughput knob. What it is sized against:
//
//   * under the app's `mem_limit: 1g` Node picks a V8 HEAP ceiling of 560 MB
//     (docker-compose.yml, beside that limit);
//   * what ONE body costs does not follow from its length. An ordinary 26 MB restore
//     grows the process by 111-143 MB and a 10,000-item rotation by 67-126 MB
//     (scripts/ci/lib/resource-budgets.mjs), but many small values in the same length
//     cost far more, so the structure guard (server/src/utils/jsonStructure.ts)
//     bounds their number BEFORE the parse;
//   * measured when those bounds were chosen: two bodies at them (a 29 MB rotation
//     and a 26 MB restore) beside 300 small and 20 account-sized requests at theirs,
//     all at once, were answered by one process with 560 MB of heap, which peaked at
//     718 MB resident. The `smoke` gate sends a mix of this kind
//     (scripts/ci/lib/hostile-bodies.mjs).
//
// So raise it only with that measurement repeated. Two is also the floor, not only
// the ceiling: with the per-user share below at one, a budget of one would let a
// single account hold all of it.
export const MAX_IN_FLIGHT_LARGE_BODY_REQUESTS = 2;
// ONE IDENTITY's share of the budget above: a second concurrent large-body request
// from an account that already has one in flight is REFUSED, not queued. Without
// it, two requests that declare a Content-Length and then send nothing hold every
// slot for as long as the server will wait for a body, and every other account's
// restore and key rotation waits behind them. It bounds ONE account: two accounts
// can still hold both slots that way, each for up to the server's whole-request
// receive deadline.
//
// One, because two can never both proceed: both handlers take the per-account
// vault-rotation lock, so the second of two concurrent requests (two tabs, say)
// was already refused with 409, after its 30 MB had been parsed. The share refuses the
// same request with the same status before a byte of it is read. It must stay
// strictly BELOW MAX_IN_FLIGHT_LARGE_BODY_REQUESTS, for the same reason the part
// share must.
export const MAX_IN_FLIGHT_LARGE_BODY_REQUESTS_PER_USER = 1;

// The largest JSON body the server parses, on the two routes above, in bytes. The
// browser reads it too: a rotation's request holds every entry of the vault, so the
// page measures it and refuses one the server would, before anything is sent.
//
// NOT MAX_RESTORE_DATA_LENGTH (25 MiB) rounded up. A restore posts
// `{ conflictStrategy, data: JSON.stringify(backupData) }`, so the backup document
// travels as a JSON STRING value and every `"` inside it is escaped to `\"` on the
// wire. A quote-dense backup (thousands of small items, each carrying a full password
// history) is ~6-7% quotes, which inflates a body whose inner `data` is still within
// the 25 MiB schema cap to well over 26 MB: a 413 from the parser before Zod ever sees
// it, i.e. a backup the app produced but could not restore. 30 MB keeps ~20% headroom
// over the inner cap and still sits below nginx's `client_max_body_size 32m`, so a
// genuinely oversized payload is refused by the app with a structured JSON error rather
// than by the proxy with an opaque one. A full key rotation re-encrypts every item and
// folder in one request and is comparable in size to a full backup, so it shares the
// number. Raising it reopens the memory product above, and the rotation it would admit
// also has to fit in the database's cache as one transaction (docker-compose.yml,
// `hvault-db`).
export const LARGE_JSON_BODY_LIMIT_BYTES = 30 * 1024 * 1024;

// Requests carrying between 64 KB and 2 MB, PER WORKER PROCESS, across all users: an
// import batch, a large entry created or updated, a purge of unreadable entries. The
// slot is taken after sign-in, before the body is read, and only by a request whose
// body is over 64 KB (or declares no length), so an ordinary save never needs one.
// A MEMORY budget like the ones above, and it was proven WITH them: twelve of the
// densest bodies those routes parse, beside two of the densest 30 MB ones, fit in one
// process under the 560 MB heap (`scripts/ci/lib/hostile-bodies.mjs`).
export const MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS = 12;
// ONE account's share: a request past it is refused with 409, not queued. Three, so
// two tabs saving a large note beside a running import are all served. It must stay
// strictly BELOW the budget, for the same reason the other shares must.
export const MAX_IN_FLIGHT_ACCOUNT_BODY_REQUESTS_PER_USER = 3;

// Heavy RESPONSES the server builds concurrently, PER WORKER PROCESS, across all
// users: a backup download, a backup mailed on demand, a vault export, and the
// scheduled backup job (which takes the same slots). Each reads a whole vault of
// up to 25 MB; nine concurrent downloads of a 22 MB vault measured a 564 MB peak
// against the app's `mem_limit: 1g`. Two is the floor for the same reason the
// large-body budget's is: with the per-user share below at one, a budget of one
// would let one account hold all of it. A request past the budget WAITS (its body,
// if any, is at most the 64 KB default cap and already read); a request past the
// share is refused with 409.
export const MAX_IN_FLIGHT_HEAVY_RESPONSES = 2;
// One account's share of the budget above. Strictly below it, so one account can
// never hold every slot.
export const MAX_IN_FLIGHT_HEAVY_RESPONSES_PER_USER = 1;

// List pages (`GET /vault/items`, `/vault/items/trash`, `/documents`,
// `/documents/trash`) the server sends concurrently, PER WORKER PROCESS, across all
// users. A page is sent a few rows at a time, so what one unfinished page holds is
// those rows, about 3.6 MB of the largest the app writes: forty of them are about 144 MB. A budget of
// their own, never the heavy responses' one above: two slow readers would hold that
// one, and with it every other account's vault. A request past this budget waits a
// few seconds and is then answered 503, as one past the share below is at once.
export const MAX_IN_FLIGHT_LIST_READS = 40;
// One account's share of the budget above: twice the four list walks (items, trash,
// documents, document trash) one tab can have running at once.
export const MAX_IN_FLIGHT_LIST_READS_PER_USER = 8;

// The slowest sustained uplink this deployment stands behind, in bytes per second
// (128 KiB/s is about 1 Mbit/s). It is not a throttle and nothing measures against
// it: it is the DIVISOR that turns a byte budget into a deadline, and it is named
// once because two deadlines are derived from it and they must not drift apart.
//
//   * the server's whole-request receive deadline, from the largest body any route
//     accepts (30 MB, the backup-restore and key-rotation parser): 240 seconds;
//   * the part route's own body deadline, from one sealed segment
//     (DOCUMENT_CIPHERTEXT_CHUNK_BYTES): 64 seconds. That one is only the DEFAULT
//     of the server's `DOCUMENT_PART_BODY_TIMEOUT_MS` setting, which an operator
//     whose users upload over slow links may raise (never past the whole-request
//     deadline), so the derivation lives in the server's config beside it.
//
// The second is the tighter one on purpose. A part upload holds one of
// MAX_IN_FLIGHT_PART_UPLOADS slots from before its body is read, so the time the
// server is prepared to wait for THAT body is the time one account can deny a slot
// to everybody else. A restore or rotation body also holds a slot from before it is
// read (MAX_IN_FLIGHT_LARGE_BODY_REQUESTS), but the deadline for it IS the
// whole-request one: that deadline was derived from exactly this body, so a
// route-scoped copy would restate the same number. What bounds one account's hold
// there is its share of one slot, not a tighter clock.
export const MIN_SUSTAINED_UPLOAD_BYTES_PER_SECOND = 128 * 1024;

// Plaintext metadata bounds. These live inside the ENCRYPTED metadata blob, so
// they are enforced by a shared schema that runs in both directions (on the
// browser's write pre-flight and again on read), never by the server, which sees
// only the sealed bytes.
//
// 255 for the name (the original name shares it) and the MIME type, measured in
// UTF-16 code units, because that is what a Zod `.max()` counts. 255 units is
// exactly NTFS's own filename limit;
// ext4 bounds a filename at 255 BYTES instead, so a name of 255 multi-byte
// characters is legal here and may still be shortened by the browser when it
// writes the download to such a filesystem. That is the right trade for a store
// whose names are ciphertext to the server: the bound protects the metadata blob,
// and the filesystem gets the last word on its own directory entry. The longest
// registered MIME type is comfortably shorter than this.
export const MAX_DOCUMENT_NAME_LENGTH = 255;
export const MAX_DOCUMENT_MIME_LENGTH = 255;
// The lowercased segment after the last dot of the name. 32 is generous against
// every real extension (`markdown`, `properties`, `sqlite3`) without admitting a
// second filename in disguise.
export const MAX_DOCUMENT_EXT_LENGTH = 32;
// The user's own note about a document. Five times shorter than
// MAX_NOTE_CONTENT_LENGTH because it annotates a file rather than being the
// content itself, and because it is sealed into a blob whose own bound is
// MAX_ENCRYPTED_DOCUMENT_META_LENGTH below.
export const MAX_DOCUMENT_NOTE_LENGTH = 10_000;
// Tags per document, matching MAX_TAGS_PER_ITEM so the two tag pickers behave the
// same way. Each tag is bounded by MAX_TAG_LENGTH, which is the one definition of
// how long a tag may be anywhere in this application.
export const MAX_DOCUMENT_TAGS = 20;
// The provenance labels the upload panel's optional transforms record inside the
// metadata blob: `transform.tool` (the package that rewrote the bytes) and
// `transform.toolVersion` (its exact version). ONE bound for both, because they
// are the same kind of value and a package name and a semver are both short; 64
// units is generous against `prettier`/`jsonrepair` and a version string, and
// narrow enough that the pair costs at most 384 of the metadata budget's bytes
// (measured: the whole worst-case blob is 36_254 bytes of the 38_400 below).
// They are the only two free-text fields in the blob that no user types, so the
// bound exists to keep a hostile or buggy writer from spending the budget here
// rather than to accommodate anyone.
export const MAX_DOCUMENT_TRANSFORM_LABEL_LENGTH = 64;
// The metadata blob's `capturedAt`, an ISO 8601 instant in UTC.
//
// A bound is needed here even though the field also carries an ISO format check,
// because ISO 8601's fractional-second component is one-or-more digits with no
// upper bound: measured, a bare datetime check accepts a 30,021-character instant,
// and a blob whose every other field is minimal would then have most of the byte
// budget available to spend on one timestamp. 40 units holds the longest instant
// anyone can legitimately produce with room to spare — `Date.prototype.toISOString`
// emits 24 (`2026-08-31T12:34:56.789Z`) and nanosecond precision reaches 30 — while
// being far too short to be worth abusing. Only a `Z` instant is accepted, so no
// allowance is made for a `+HH:MM` offset.
export const MAX_DOCUMENT_TIMESTAMP_LENGTH = 40;
// The metadata blob is bounded in TWO named steps, because the two sides measure
// different things and only one of them is a byte count.
//
// MAX_DOCUMENT_META_JSON_BYTES bounds the UTF-8 BYTES of the serialized metadata
// JSON, which is what the browser actually seals. Every field bound above is a Zod
// `.max()` over UTF-16 CODE UNITS, and one code unit costs up to 3 UTF-8 bytes
// (Cyrillic 2, CJK 3; an astral character is 2 units and 4 bytes, so 2 per unit),
// so the worst case a real user can write is three times the code-unit budget:
// (255 + 255 + 255 + 32 + 10_000 + 20 * 50) * 3 = 35_391 bytes (the name, the
// original name, the MIME type, the extension, the note and the tags), plus the
// 64-character hex digest and the JSON structure itself. 37.5 KiB covers
// 35_391 + 64 and leaves about 2.9 KiB for the keys, the numbers, the timestamp and
// the transform record. It was 36 KiB until the original name joined the blob in
// 0.19.0, and a stored blob only ever gets smaller than the bound, so raising it
// leaves every existing document as it was.
// MEASURED against the real schema rather than estimated: every string field at its
// bound in 3-byte characters, both hex digests, an ISO instant, the three framing
// numbers and the transform record serialize to 36_254 bytes, so 2_146 bytes are
// spare and the budget provably admits a metadata object whose every field is
// individually legal (`document-schema.test.ts` builds that object and asserts it,
// which is what turns a new field or a raised field bound into a red test rather
// than a document that refuses to seal). It deliberately does NOT cover a value
// made of code units `JSON.stringify` ESCAPES, each of which costs six bytes: a
// control character (`\u0007`) or a lone surrogate (`\ud800`, which is how a name
// truncated mid-surrogate-pair by an upstream tool arrives). Sizing for those
// would nearly triple every stored blob to serve input no human wrote, and the
// refusal is loud rather than lossy.
//
// MAX_ENCRYPTED_DOCUMENT_META_LENGTH bounds the STORED string, which is base64 of
// the ciphertext and therefore pure ASCII. AES-GCM ciphertext is exactly as long
// as its plaintext, and the tag lives in its own column, so this is exactly the
// base64 expansion of the byte budget: 38_400 / 3 * 4. A test pins that
// derivation, because a stored bound that is merely "about right" is what refuses
// a document whose every field is individually legal, on the write pre-flight,
// with the file already chosen. A CODE-UNIT count is the wrong shape for either
// number, which is why neither of them is one.
export const MAX_DOCUMENT_META_JSON_BYTES = 38_400;
export const MAX_ENCRYPTED_DOCUMENT_META_LENGTH = 51_200;

// Ceiling past which the upload panel's optional format and repair transforms are
// unavailable. Both run in the browser and hold the whole document plus its
// reformatted copy in memory, and a formatter is superlinear on pathological
// input, so this is a responsiveness budget rather than a correctness one: past
// it the file still uploads, untransformed.
export const MAX_FORMATTABLE_SIZE_BYTES = 5_242_880;

/**
 * A frozen lookup table keyed by a FILE EXTENSION, with no prototype.
 *
 * Every table this builds is read as `TABLE[extension]`, and `extension` is
 * whatever follows the last dot of a name that was chosen by whoever handed the
 * user the file. On an ordinary object literal that lookup walks the prototype
 * chain, so `'constructor'` answers the `Object` FUNCTION and `'__proto__'`
 * answers `Object.prototype` — neither of which is nullish, so the `?? fallback`
 * every reader writes never fires and a value that is not a member of the table's
 * own value type escapes into code that was typed as though it could not.
 *
 * Measured, before this existed: a document named `notes.constructor` was offered
 * a preview, and the mode posted into the sandbox was a function, which structured
 * clone refuses — the `postMessage` threw inside the host's handshake handler
 * AFTER the window listener and the handshake deadline had already been torn
 * down, so the viewer sat on its spinner for ever with no fallback and nothing to
 * report. That is the one outcome the whole preview protocol is built never to
 * have.
 *
 * Fixed at the DATA rather than at each reader, because the readers are the
 * problem: there are seven of these tables across two packages, `sniff.ts` reads
 * two of them directly, and a guard is a discipline every future call site has to
 * remember. A null prototype makes the inherited names simply absent, so every
 * present and future `TABLE[ext] ?? fallback` is correct by construction.
 * `Object.create(null)` for exactly this hazard is already the house pattern —
 * `packages/client/src/services/import/identity.ts` uses it so a `__proto__` key
 * is hashed as data.
 *
 * Nothing else changes: `Object.keys`, `Object.entries`, `Object.freeze` and
 * spread all behave identically on a null-prototype object, and every reader of
 * these tables either indexes them or iterates them.
 */
export function extensionTable<T>(entries: Record<string, T>): Readonly<Record<string, T>> {
  return Object.freeze(Object.assign(Object.create(null) as Record<string, T>, entries));
}

// The vocabulary of the two in-browser transforms: which extensions each one
// understands, and which of them REPAIR can be offered for.
//
// It sits here, beside PREVIEW_MODES and shaped like it, because the same
// question is asked by two different programs and their answers have to agree.
// The application asks it to decide whether a checkbox is offered at all and, if
// not, which reason to show; the isolated sandbox document asks it to pick a
// Prettier parser and a plugin set. Two copies would diverge the day someone
// teaches one of them about a new extension, and the symptom would be a checkbox
// that is offered and then fails, or a file that could have been formatted and
// silently was not.
//
// The KEY is what `documentExtension` returns: the lowercased segment after the
// LAST dot. The VALUE is the SYNTAX rather than the extension, because that is
// what actually decides handling: `.json`, `.jsonc` and `.json5` differ only in
// which Prettier parser reads them, while `.jsonl` and `.ndjson` are a different
// shape entirely (one document PER LINE, repaired and formatted line by line, so
// a record may never be broken across lines).
export const TRANSFORM_SYNTAX_NAMES = ['json', 'jsonl', 'markdown', 'yaml'] as const;
export type TransformSyntax = (typeof TRANSFORM_SYNTAX_NAMES)[number];

export const TRANSFORM_SYNTAXES: Readonly<Record<string, TransformSyntax>> = extensionTable({
  json: 'json',
  jsonc: 'json',
  json5: 'json',
  jsonl: 'jsonl',
  ndjson: 'jsonl',
  md: 'markdown',
  markdown: 'markdown',
  yaml: 'yaml',
  yml: 'yaml',
});

// Repair is the JSON family and NOTHING else, and the omissions are decisions
// rather than gaps. A heuristic that guessed at YAML indentation would change
// meaning silently, which is the one failure mode a repair tool must never have;
// and Markdown has no parse failure to repair, because every byte of it is
// already valid Markdown. Both still get a PARSE CHECK through the formatter, so
// a broken YAML is reported rather than uploaded blindly.
export const REPAIRABLE_TRANSFORM_SYNTAXES: readonly TransformSyntax[] = Object.freeze([
  'json',
  'jsonl',
]);

// The ONE free-text field a transform FAILURE carries across the port: ONE line
// of the offending document, which is what makes "line 4, column 12" actionable.
// It is bounded because it is displayed in the application's chrome, and an
// unbounded string chosen by the least-trusted component in the system is a
// denial-of-service on the very panel that has to explain what went wrong. (The
// failure's SENTENCE is not a field at all: the frame sends a code and the
// application words it, so there is no tool wording to bound.)
export const MAX_TRANSFORM_EXCERPT_LENGTH = 200;

// The two tool versions a transform records as provenance, sealed into the
// document's encrypted metadata as the only record of what rewrote the bytes.
//
// Written down rather than read at runtime, and that is a deliberate trade with
// a gate behind it. `jsonrepair` publishes no version at all; Prettier publishes
// one on its standalone module but does not declare it in `standalone.d.ts`, so
// reading it would take a cast and a fallback branch that nothing can reach.
// `packages/client/tests/document-format.test.ts` reads both packages' own
// `package.json` and asserts they agree with these, so a dependency bump that
// forgets them is a failing test rather than a metadata record that quietly
// describes the wrong software.
//
// HERE rather than beside the engine, because BOTH programs need them: the
// sandbox's engine stamps its reply with them, and the application refuses any
// reply whose labels are not exactly what its own request can produce (see
// `transformToolLabels`). A label the frame chose would be shown beside the
// upload button and sealed into the document for good.
export const JSONREPAIR_VERSION = '3.15.0';
export const PRETTIER_VERSION = '3.10.1';

// HKDF `info` prefixes, concatenated with the document id to bind every derived
// key to ONE document: the stream key, the metadata key and the DEK wrapping key.
// The trailing `|` is a separator that cannot appear in a 24-character hex
// ObjectId, so no two (prefix, id) pairs can produce the same info string. These
// are FORMAT constants: changing one makes every document already stored under it
// undecryptable, which is why a committed known-answer vector pins them.
export const DOCUMENT_STREAM_INFO_PREFIX = 'hvault/doc/stream/v1|';
export const DOCUMENT_META_INFO_PREFIX = 'hvault/doc/meta/v1|';
export const DOCUMENT_DEK_WRAP_INFO_PREFIX = 'hvault/doc/dek-wrap/v1|';

// Vault-field ciphertext format v2: an item's name, its data, each of its
// password-history entries and a folder's name, sealed under the vault key with
// AES-GCM additional data that names WHICH row and WHICH field the bytes belong
// to. Format v1 (every field written before v2 existed) carries no additional
// data, so a v1 triple opens wherever a server chooses to place it.
//
// The additional data is `VAULT_FIELD_AAD_PREFIX + role + '|' + rowId`, and for
// `item.data` only, `VAULT_FIELD_AAD_PREFIX + 'item.data|' + itemType + '|' +
// rowId`. The role and the item type come from closed lists without a `|`, and
// the row id is 24 hex characters, so no two bindings concatenate to the same
// bytes. The item type is bound into the data and nowhere else because it
// decides which schema the data is read under, and it is immutable after create.
//
// The marker prefixes the stored IV STRING, never the ciphertext. `:` is outside
// the base64 alphabet, so no v1 IV can start with it; and the IV is the one
// field with room for it: every IV bound is 24 characters against a 16-character
// value, while the ciphertext bounds are exact and v1 rows already sit on them.
//
// FORMAT constants: changing one makes every v2 field already stored
// undecryptable, which is why a committed known-answer vector pins them.
export const VAULT_FIELD_AAD_PREFIX = 'hvault/vault-field/v2|';
export const VAULT_FIELD_V2_IV_MARKER = 'v2:';
export const VAULT_FIELD_ROLES = [
  'item.name',
  'item.data',
  'item.password-history',
  'folder.name',
] as const;
export type VaultFieldRole = (typeof VAULT_FIELD_ROLES)[number];

// ---------------------------------------------------------------------------
// ROW IDS KNOWN BEFORE THE ROW EXISTS
// ---------------------------------------------------------------------------
// A format-v2 field is bound to its row's id, so a row the client CREATES has to
// know that id before anything is sealed. The client sends a nonce and both
// sides derive the id from it and from the caller's own user id:
//
//   _id = nonce[0..8] || hex(SHA-256(ROW_ID_DERIVATION_PREFIX || userId || "|" || nonce))[0..16]
//
// The first eight hex characters are the nonce's own seconds timestamp, so the id
// is still a well-formed ObjectId that sorts roughly by creation time. The other
// sixteen are bound to the caller's user id, which is the point of deriving rather
// than accepting an id: a caller cannot name an id another account's row already
// has (and so cannot probe whether one exists), and cannot occupy the id a
// server-minted row will get later. The nonce is 40 lower-case hex characters:
// eight of timestamp and thirty-two of randomness.
//
// FORMAT constant: the derivation is computed independently on both sides, so a
// change on one side alone makes every created row unreadable. Pinned by a vector.
export const ROW_ID_DERIVATION_PREFIX = 'hvault/row-id/v1|';
export const ROW_ID_NONCE_PATTERN = /^[0-9a-f]{40}$/;

// ---------------------------------------------------------------------------
// DOCUMENT PREVIEW
// ---------------------------------------------------------------------------
// The application decides WHETHER a preview is offered; the isolated sandbox
// document decides HOW to render it. Both read the numbers and the map below,
// and neither restates them, because the two answers have to agree: an app that
// offers a preview for a type the sandbox has no renderer for shows the user an
// empty rectangle, and an app that declines one the sandbox could render shows a
// needless download button.
// ---------------------------------------------------------------------------

// The seven ways a stored document can be presented. `none` is a first-class
// answer rather than the absence of one: it is what the detail view reads to say
// "download to view" with a reason, and PREVIEW_MODES names it explicitly for
// the types this project has deliberately DECIDED not to render (PDF), as
// distinct from the ones it simply does not recognise.
export const PREVIEW_MODE_NAMES = [
  'image',
  'text',
  'code',
  'markdown',
  'html',
  'media',
  'none',
] as const;
export type PreviewMode = (typeof PREVIEW_MODE_NAMES)[number];

// The size past which a document is download-only.
//
// A MEMORY budget before it is a UI one, and the multiplier is what makes it
// small: the application holds the whole decrypted plaintext, the channel hands
// the SAME buffer to the sandbox, and a renderer then builds its own
// representation on top of it, so the peak is a small multiple of the file. 25
// MiB keeps that comfortably inside a tab on a modest machine, and it is the
// same number this project already lives with for a backup restore
// (MAX_RESTORE_DATA_LENGTH), so an operator meets one figure rather than two.
export const MAX_PREVIEW_BYTES = 26_214_400;
// Lines past which the text renderer truncates, with a notice and the byte count
// rather than silently. A single-line 25 MiB file is one DOM text node and is
// fine; 50,000 SEPARATE lines is 50,000 nodes, and it is the node count rather
// than the byte count that stops a tab responding.
export const MAX_PREVIEW_TEXT_LINES = 50_000;

// The widest a previewed delimited file is rendered, in columns.
//
// The row cap above is not a node budget on its own: a table's node count is
// rows TIMES columns, and the width of a CSV is decided by the file rather than
// by the reader. A 25 MiB line of nothing but commas is comfortably under
// MAX_PREVIEW_BYTES and asks for twenty-six million cells in one row, which
// stops the tab before it can show anything at all. Real delimited data is a
// few dozen columns wide, so this is a bound on the pathological case and not a
// limit anybody's spreadsheet meets. Fields past it are COUNTED and not kept,
// exactly as rows past the row cap are, so the notice can name the real width.
export const MAX_PREVIEW_TABLE_COLUMNS = 1_000;
// The total number of cells a previewed delimited file may render.
//
// The column cap alone still permits 50,000 x 1,000, so the product needs its
// own ceiling, and it is set by what the page waits for: laying out 250,000 cells
// alone took 1.3 s in Chromium and Firefox and 2.4 s in WebKit, while a file of
// 100,000 is read, built and drawn in 0.8 to 1.7 s. Past it, ROWS are dropped
// rather than columns, because a table missing its right-hand columns is
// unreadable while one missing its later rows is simply shorter — and the reader
// is told which of the two happened.
export const MAX_PREVIEW_TABLE_CELLS = 100_000;

// Extension to render mode. The lookup key is what `documentExtension` returns:
// the LOWERCASED segment after the LAST dot of the decrypted name. A name with
// no dot, and a name whose only dot is leading, therefore has no extension and
// resolves to `none` — `Dockerfile`, `Makefile`, `.bashrc` and `.env` are all
// download-only, which is a decision rather than an oversight (recognising them
// needs a second lookup keyed by whole filename, i.e. a second source of truth
// for one question).
//
// Two consequences worth stating rather than discovering. UPLOADING is not
// restricted by this map at all: every type uploads, and a type absent here is
// simply download-only. And a `code` preview is NOT redacted in any way, which
// is correct for a store whose whole content is sensitive by definition, but it
// does mean a previewed `prod.env` shows its secrets on screen exactly as a
// revealed password field would. (`prod.env` has the extension `env`; the file
// `.env` has none, and is download-only, by the rule above.)
//
// ADDING AN EXTENSION HERE IS CHEAP AND SAFE, and that property should govern
// the decision: every text-family renderer emits text nodes and executes
// nothing, and an extension with no matching highlighter language degrades to
// plain text. The worst outcome of a generous list is an unhighlighted preview;
// the worst outcome of a stingy one is a needless download. Membership is pinned
// by a test so an addition is a visible edit rather than a silent one.
export const PREVIEW_MODES: Readonly<Record<string, PreviewMode>> = extensionTable({
  // Raster and vector images, all through `<img>`. SVG is NEVER inlined: an
  // `<img>` cannot run the script an inline SVG can.
  png: 'image',
  jpg: 'image',
  jpeg: 'image',
  gif: 'image',
  webp: 'image',
  avif: 'image',
  bmp: 'image',
  ico: 'image',
  svg: 'image',

  // Plain and tabular text, rendered as text nodes with no language grammar.
  txt: 'text',
  text: 'text',
  log: 'text',
  csv: 'text',
  tsv: 'text',

  // Highlightable source and structured data. Shell scripts and configuration
  // files are deliberately included: they are among the things a person most
  // often stores and most wants to read without downloading.
  sh: 'code',
  bash: 'code',
  zsh: 'code',
  fish: 'code',
  ps1: 'code',
  bat: 'code',
  cmd: 'code',
  py: 'code',
  rb: 'code',
  pl: 'code',
  lua: 'code',
  sql: 'code',
  r: 'code',
  js: 'code',
  mjs: 'code',
  cjs: 'code',
  ts: 'code',
  tsx: 'code',
  jsx: 'code',
  c: 'code',
  h: 'code',
  cpp: 'code',
  hpp: 'code',
  cs: 'code',
  java: 'code',
  kt: 'code',
  go: 'code',
  rs: 'code',
  php: 'code',
  swift: 'code',
  diff: 'code',
  patch: 'code',
  conf: 'code',
  cfg: 'code',
  properties: 'code',
  env: 'code',
  service: 'code',
  json: 'code',
  jsonc: 'code',
  json5: 'code',
  jsonl: 'code',
  ndjson: 'code',
  yaml: 'code',
  yml: 'code',
  toml: 'code',
  xml: 'code',
  ini: 'code',

  // Markdown through remark/rehype with the sanitizer's GitHub-derived schema,
  // so a README renders the way GitHub renders one.
  md: 'markdown',
  markdown: 'markdown',
  mdown: 'markdown',
  mkd: 'markdown',

  // Stored HTML through the SAME sanitizing pipeline. Never assigned to an
  // element's innerHTML: the sanitized tree becomes DOM nodes directly, because
  // serialising it back to a string and re-parsing it is the mutation-XSS shape.
  html: 'html',
  htm: 'html',
  xhtml: 'html',

  // Audio and video through `<video controls>` / `<audio controls>`, from a blob
  // URL the sandbox mints itself (one minted by the application would not
  // resolve in an opaque origin).
  mp4: 'media',
  m4v: 'media',
  webm: 'media',
  ogv: 'media',
  mp3: 'media',
  m4a: 'media',
  aac: 'media',
  wav: 'media',
  flac: 'media',
  opus: 'media',
  ogg: 'media',
  oga: 'media',

  // Named, and DECIDED. A PDF renderer is a large third-party parser with a
  // documented history of executing attacker JavaScript in its host page
  // (CVE-2024-4367 in pdf.js), it is the only renderer that would have needed a
  // worker and a WebAssembly module the isolated document cannot load by URL,
  // and carrying it would have forced `connect-src` and `worker-src` open for
  // every other format too. Listing it as `none` rather than omitting it is what
  // lets the interface say "PDFs are download-only" instead of "unrecognised
  // type".
  pdf: 'none',
});

/**
 * One leading-byte signature: the bytes a format begins with, with `null` for
 * "any byte here".
 *
 * ---------------------------------------------------------------------------
 * WHY A WILDCARD AND NOT AN OFFSET
 * ---------------------------------------------------------------------------
 *
 * This interface used to carry an `offset` instead, so that `ftyp` could be
 * declared "at byte 4 of an MP4". That shape could not express the format it was
 * written for. WebP is `RIFF`, then a four-byte length, then `WEBP` — a
 * CONJUNCTION of two constraints — while a GIF is `GIF87a` OR `GIF89a`, an
 * ALTERNATION. A flat list of `{offset, bytes}` has exactly one operator, and
 * whichever one is chosen the other format is handled wrongly: read as
 * alternatives, every RIFF container matches both `webp` and `wav`, so the
 * sniffer cannot answer "what does this file actually look like" for either;
 * read as a conjunction, no GIF is ever recognised, because no file is both
 * GIF87a and GIF89a.
 *
 * A wildcard collapses that to one operator. Every value below is a list of
 * ALTERNATIVES, each of which is a run of bytes anchored at byte 0, and a
 * "signature at byte 4" is written as four wildcards followed by the marker.
 * That is also the notation this feature's design uses for it (`RIFF....WEBP`).
 *
 * The change pays for itself immediately on the ISO base-media family. Written
 * with an offset, `ftyp` at byte 4 is four printable ASCII bytes and nothing
 * constrains the first four; written from byte 0, the leading byte is the top
 * octet of the box's big-endian size, which is `0x00` for every conformant file
 * (an `ftyp` box is tens of bytes, and both special sizes — 0 for
 * "to end of file" and 1 for "64-bit size follows" — also start `0x00`). Pinning
 * it costs nothing and is what stops a CSV whose first cells are `col,ftyp`
 * being reported as a video.
 */
export interface PreviewSignature {
  /**
   * The bytes, from byte 0. `null` matches any byte at that position.
   *
   * A signature must not begin or end with a wildcard: a leading one is an
   * offset written the long way, and a trailing one constrains nothing at all.
   * `packages/shared/tests/constants.test.ts` asserts both.
   */
  readonly bytes: readonly (number | null)[];
}

// What a file's first bytes must look like for its extension's claim to be
// believed. The sandbox compares them before rendering anything, and a mismatch
// refuses the preview and says what the file actually looks like.
//
// Deliberately PARTIAL, and its keys are a strict SUBSET of PREVIEW_MODES's: a
// check can only exist for a format that HAS an unambiguous magic number. Text,
// markdown, HTML, source code, SVG and INI have none, and inventing one for them
// would refuse legitimate files.
//
// THE TABLE IS READ IN TWO DIRECTIONS, and the second is why `pdf` has a row
// despite being a `none` mode that is never previewed. Forwards, it CONFIRMS a
// claim: a `.png` whose bytes are not a PNG is refused. Backwards, it IDENTIFIES
// an impostor: bytes that positively match some other format's signature are how
// a PDF renamed `.md` is refused instead of being handed to the markdown parser.
// A row here is therefore not dead weight merely because its own mode is never
// rendered — it is the vocabulary the sniffer answers "what IS this" in.
//
// Every value is a list of ALTERNATIVES: a format may have more than one legal
// opening (GIF87a and GIF89a; an MP3 with an ID3 tag and one without). Within an
// alternative, every non-wildcard byte must match.
export const PREVIEW_MAGIC_BYTES: Readonly<Record<string, readonly PreviewSignature[]>> =
  extensionTable({
    png: [{ bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] }],
    jpg: [{ bytes: [0xff, 0xd8, 0xff] }],
    jpeg: [{ bytes: [0xff, 0xd8, 0xff] }],
    // 'GIF87a' and 'GIF89a'.
    gif: [
      { bytes: [0x47, 0x49, 0x46, 0x38, 0x37, 0x61] },
      { bytes: [0x47, 0x49, 0x46, 0x38, 0x39, 0x61] },
    ],
    // 'RIFF', a four-byte little-endian length, then 'WEBP'. The length is the
    // wildcard run, and the pair is ONE alternative: 'RIFF' alone is also a WAV,
    // an AVI and half a dozen other containers.
    webp: [
      {
        bytes: [0x52, 0x49, 0x46, 0x46, null, null, null, null, 0x57, 0x45, 0x42, 0x50],
      },
    ],
    bmp: [{ bytes: [0x42, 0x4d] }],
    ico: [{ bytes: [0x00, 0x00, 0x01, 0x00] }],
    // ISO base media: a big-endian box size, then 'ftyp', then the major brand.
    // The leading 0x00 is the size's top octet — see PreviewSignature above for
    // why it is safe to pin and what it buys.
    //
    // THREE brands, because requiring exactly 'avif' refuses real files: 'avis'
    // is the major brand of an AVIF image sequence, and 'mif1' is the MIAF
    // compatibility brand that encoders in the wild emit for still AVIF. Being
    // wrong in this direction refuses a picture the browser would have shown, so
    // the list errs towards admitting; a file that is admitted and then will not
    // decode is reported by the renderer, which is a better answer than a
    // refusal that names the wrong reason.
    avif: [
      { bytes: [0x00, null, null, null, 0x66, 0x74, 0x79, 0x70, 0x61, 0x76, 0x69, 0x66] },
      { bytes: [0x00, null, null, null, 0x66, 0x74, 0x79, 0x70, 0x61, 0x76, 0x69, 0x73] },
      { bytes: [0x00, null, null, null, 0x66, 0x74, 0x79, 0x70, 0x6d, 0x69, 0x66, 0x31] },
    ],
    mp4: [{ bytes: [0x00, null, null, null, 0x66, 0x74, 0x79, 0x70] }],
    m4v: [{ bytes: [0x00, null, null, null, 0x66, 0x74, 0x79, 0x70] }],
    m4a: [{ bytes: [0x00, null, null, null, 0x66, 0x74, 0x79, 0x70] }],
    // Matroska/WebM EBML header.
    webm: [{ bytes: [0x1a, 0x45, 0xdf, 0xa3] }],
    // 'OggS'.
    ogg: [{ bytes: [0x4f, 0x67, 0x67, 0x53] }],
    oga: [{ bytes: [0x4f, 0x67, 0x67, 0x53] }],
    ogv: [{ bytes: [0x4f, 0x67, 0x67, 0x53] }],
    opus: [{ bytes: [0x4f, 0x67, 0x67, 0x53] }],
    // 'ID3' for a tagged file, or a bare MPEG audio frame sync.
    //
    // The sync is eleven set bits: 0xFF, then a byte whose top three bits are
    // set, whose next two encode the MPEG version and whose next two encode the
    // layer. Only the SIX Layer III combinations are listed — MPEG-1 (0xFA,
    // 0xFB), MPEG-2 (0xF2, 0xF3) and MPEG-2.5 (0xE2, 0xE3), with the low bit
    // being the CRC flag. Listing only 0xFB, as this table did, refuses every
    // untagged MPEG-2 file and every CRC-protected one.
    //
    // Do NOT "simplify" this to "0xFF followed by anything >= 0xE0". That admits
    // 0xFF 0xFE, which is the UTF-16LE byte-order mark Windows PowerShell writes
    // at the head of every redirected .log and .txt, and a genuine text file
    // would then be reported as an MP3.
    mp3: [
      { bytes: [0x49, 0x44, 0x33] },
      { bytes: [0xff, 0xfb] },
      { bytes: [0xff, 0xfa] },
      { bytes: [0xff, 0xf3] },
      { bytes: [0xff, 0xf2] },
      { bytes: [0xff, 0xe3] },
      { bytes: [0xff, 0xe2] },
    ],
    // 'RIFF', a four-byte little-endian length, then 'WAVE' — the same shape as
    // WebP and for the same reason.
    wav: [
      {
        bytes: [0x52, 0x49, 0x46, 0x46, null, null, null, null, 0x57, 0x41, 0x56, 0x45],
      },
    ],
    // 'fLaC'. A file that some Windows taggers produce carries an ID3v2 header in
    // front of this, and is refused: that is a DECISION rather than an oversight,
    // because such a file is not conformant and browsers do not decode it either,
    // so admitting it would trade a clear refusal for a silent failure to play.
    flac: [{ bytes: [0x66, 0x4c, 0x61, 0x43] }],
    // '%PDF-'. Never previewed — `pdf` is a `none` mode — and present for the
    // BACKWARDS direction described above: this row is what lets a PDF renamed
    // `.md` be refused by name.
    pdf: [{ bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] }],
  });

export const ITEM_TYPES = ['login', 'secret', 'note', 'card', 'identity'] as const;
export type ItemType = (typeof ITEM_TYPES)[number];

export const THEMES = ['light', 'dark', 'system'] as const;
export type Theme = (typeof THEMES)[number];

export const URI_MATCH_TYPES = ['domain', 'exact', 'startsWith', 'regex'] as const;
export type UriMatchType = (typeof URI_MATCH_TYPES)[number];

export const CUSTOM_FIELD_TYPES = ['text', 'hidden', 'boolean'] as const;
export type CustomFieldType = (typeof CUSTOM_FIELD_TYPES)[number];

export const NOTE_FORMATS = ['markdown', 'plaintext'] as const;
export type NoteFormat = (typeof NOTE_FORMATS)[number];

export const AUDIT_ACTIONS = [
  'login',
  'login_failed',
  'logout',
  'password_change',
  'password_verification_failed',
  '2fa_enable',
  '2fa_disable',
  'item_create',
  'item_update',
  'item_delete',
  'item_restore',
  'export',
  'export_plaintext',
  'import',
  'session_revoke',
  'vault_lock',
  'vault_unlock',
  'backup_triggered',
  'backup_sent',
  'backup_failed',
  'backup_restored',
  'backup_password_changed',
  'folder_create',
  'folder_update',
  'folder_delete',
  'folder_reorder',
  'account_unlock',
  'account_delete',
  'backup_setup',
  'backup_settings_update',
  'backup_download',
  'trash_auto_purge',
  '2fa_backup_codes_regenerated',
  // Spending one of those codes. A backup code is a RECOVERY credential — issued
  // in a batch, kept where the authenticator app is not — so its use is a thing
  // the account owner needs to see, and it used to produce a server log line and
  // nothing else. It is its own action rather than a field on the `login` row
  // because the audit log's UI renders the action and never the metadata, so a
  // marker alone would be invisible to the only person it is written for; the
  // `login` row carries `backupCode` as well, for anything reading the API.
  '2fa_backup_code_used',
  'rotation_recovery',
  'deletion_cleanup',
  // The system row recording that `tokenCleanup` erased an account whose address
  // was never verified within `UNVERIFIED_ACCOUNT_TTL_DAYS` (F-21). Written with
  // `userId: null` and the address masked, like the other two erasure records.
  'unverified_account_reaped',
  'settings_update',
  'email_verified',
  'registration',
  'trusted_device_grant',
  'trusted_device_revoke',
  'trusted_device_rejected',
  // A refresh token presented again after it was rotated: the cookie was copied,
  // so the token's whole family, every trusted device and every device proof are
  // revoked. The strongest compromise signal the server has, so it is a security
  // row the owner can read; it carries what was revoked and the revoked family's
  // device, never the token. Written at most once per family (the family is gone
  // after the first detection).
  'token_reuse_detected',
  // A device proof (the `__hv_device` cookie) revoked because wrong passwords
  // presented with it reached its budget. Only a browser that once signed in can
  // write it, so it is not stranger-writable.
  'device_proof_revoked',
  // The document store's five mutations, and deliberately only five. There is no
  // download action: no read is audited anywhere in this codebase, and one
  // download is many segment requests, so auditing it would bury every other row
  // in the log a user actually reads. The trash auto-purge cron reuses
  // `trash_auto_purge` rather than adding a sixth, because it is the same
  // scheduled operation reaching a second collection.
  'document_create',
  'document_update',
  'document_delete',
  'document_restore',
  'document_purge',
  // An inviting account minting an invitation to register (REGISTRATION_MODE=
  // invite). Security, not activity: it is how an account lets another one in.
  'invitation_create',
  // Where mailed backups go. Each is a change to where the whole vault leaves the
  // server, so all three are security rows: the owner approving the recipient list
  // with the master password, a recipient confirming its address through the
  // mailed link, and a password reset, password change or "log out everywhere"
  // suspending every third-party recipient until the owner approves them again.
  'backup_recipients_update',
  'backup_recipient_confirmed',
  'backup_recipients_suspended',
  // The owner permanently deleting the entries no key the account stores can
  // open (left behind by a master password reset), with the master password. One
  // row per request, carrying the counts; security, because it is an irreversible
  // bulk deletion.
  'unreadable_entries_purged',
] as const;
export type AuditAction = (typeof AUDIT_ACTIONS)[number];

/**
 * The audit actions an UNAUTHENTICATED request can write into somebody else's
 * log: a failed sign-in (including every attempt during a lockout), a rejected
 * trusted-device cookie, and an unlock by the emailed link. They are capped per
 * account at {@link MAX_STRANGER_AUDIT_ROWS_PER_USER}, trimmed oldest first, so a
 * stranger cannot grow an account's log without bound or push the owner's own
 * history out of it: every other action is untouched by that cap.
 */
export const STRANGER_WRITABLE_AUDIT_ACTIONS = [
  'login_failed',
  'trusted_device_rejected',
  'account_unlock',
] as const satisfies readonly AuditAction[];
export const MAX_STRANGER_AUDIT_ROWS_PER_USER = 5_000;

/**
 * How many ACTIVITY-class audit rows (what an account did to its own items,
 * folders, documents and backups) one account keeps. Past it the oldest are
 * trimmed, hourly by the maintenance job and on every hundredth insert of the
 * account in between. SECURITY-class rows are never counted against it and never
 * removed by it: a session that floods edits can push its own old edits out of
 * the log, never a sign-in, a password change or a 2FA event.
 */
export const MAX_ACTIVITY_AUDIT_ROWS_PER_USER = 100_000;

/**
 * The most one audit row's `metadata` may take, in stored (BSON) bytes. The two
 * caps above bound how many rows an account can add; this bounds how large each
 * one's details can be, whatever a request or a file supplied. Larger metadata is
 * replaced by the item or folder it names and `truncated: true` (`auditService.ts`). The
 * largest row the application writes on purpose is a full list of backup recipients
 * at the longest address accepted, all of them reinstated: under 5.5 KB.
 */
export const AUDIT_METADATA_MAX_BYTES = 8_192;

/**
 * How recent an account's newest audit row must be for an identical
 * metadata-only edit (same action, same item or folder, same address, same user
 * agent) to be counted into it instead of written as a row of its own. The row's
 * timestamp moves to the latest edit, so the window slides.
 */
export const AUDIT_COALESCE_WINDOW_MS = 60_000;

export const BACKUP_STATUSES = ['success', 'failed'] as const;
export type BackupStatus = (typeof BACKUP_STATUSES)[number];

export const ERROR_CODES = {
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  INVALID_CREDENTIALS: 'INVALID_CREDENTIALS',
  ACCOUNT_LOCKED: 'ACCOUNT_LOCKED',
  EMAIL_NOT_VERIFIED: 'EMAIL_NOT_VERIFIED',
  TOKEN_EXPIRED: 'TOKEN_EXPIRED',
  TOKEN_INVALID: 'TOKEN_INVALID',
  TOKEN_REUSE_DETECTED: 'TOKEN_REUSE_DETECTED',
  UNAUTHORIZED: 'UNAUTHORIZED',
  FORBIDDEN: 'FORBIDDEN',
  NOT_FOUND: 'NOT_FOUND',
  CONFLICT: 'CONFLICT',
  RATE_LIMIT: 'RATE_LIMIT',
  TWO_FA_REQUIRED: 'TWO_FA_REQUIRED',
  TWO_FA_INVALID: 'TWO_FA_INVALID',
  TWO_FA_ALREADY_ENABLED: 'TWO_FA_ALREADY_ENABLED',
  TWO_FA_NOT_ENABLED: 'TWO_FA_NOT_ENABLED',
  INTERNAL_ERROR: 'INTERNAL_ERROR',
  BACKUP_TOO_LARGE: 'BACKUP_TOO_LARGE',
  BACKUP_NOT_CONFIGURED: 'BACKUP_NOT_CONFIGURED',
  IMPORT_PARSE_ERROR: 'IMPORT_PARSE_ERROR',
  ENCRYPTION_ERROR: 'ENCRYPTION_ERROR',
  DECRYPTION_ERROR: 'DECRYPTION_ERROR',
  EMAIL_MISMATCH: 'EMAIL_MISMATCH',
} as const;
export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

export const PAGINATION_DEFAULTS = {
  PAGE: 1,
  LIMIT: 50,
  MAX_LIMIT: 200,
} as const;

// ── Release notes and update checks ──────────────────────────────────

/**
 * A release version as this project names them: MAJOR.MINOR.PATCH, digits only,
 * no leading zero, at most six digits a part, and no prerelease or build suffix
 * (the release pipeline refuses to cut one, see `scripts/ci/lib/version.mjs`).
 *
 * The ONE definition, read by `parseReleaseVersion`, by every wire schema that
 * carries a version, and by the server's release-notes content test. Anything it
 * refuses is refused everywhere; nothing downstream is left to interpret "1.2",
 * "v1.2.3" or "1.2.3-rc.1" in its own way.
 */
export const RELEASE_VERSION_PATTERN = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;
/** The longest string that can match {@link RELEASE_VERSION_PATTERN}, with room to spare. */
export const MAX_RELEASE_VERSION_LENGTH = 20;

/**
 * What a release-notes item describes. Mirrors the CHANGELOG headings, with
 * `Changed` split in two: `improved` is the same thing done better, `changed` is
 * behaviour a user will notice is different.
 */
export const RELEASE_CHANGE_KINDS = ['added', 'improved', 'changed', 'fixed', 'security'] as const;
export type ReleaseChangeKind = (typeof RELEASE_CHANGE_KINDS)[number];

/** The closed set of pictures a release-notes highlight may carry. */
export const RELEASE_ICONS = [
  'sparkles',
  'shield',
  'key',
  'lock',
  'file',
  'folder',
  'clock',
  'bell',
  'gauge',
  'eye',
  'scan',
  'note',
  'upload',
  'download',
  'refresh',
  'server',
  'palette',
  'search',
  'wrench',
  'smartphone',
  'mail',
  'clipboard',
  'timer',
  'database',
] as const;
export type ReleaseIcon = (typeof RELEASE_ICONS)[number];

/**
 * Who a release-notes item is for. `administrators` marks what only the person
 * running the server acts on (configuration, deployment, logs); those items are
 * withheld from accounts outside the update audience.
 */
export const RELEASE_AUDIENCES = ['everyone', 'administrators'] as const;
export type ReleaseAudience = (typeof RELEASE_AUDIENCES)[number];

/**
 * What the server can say about newer releases:
 *
 *  - `current`   a recent check found nothing newer than this server;
 *  - `available` a recent check found a newer release;
 *  - `unknown`   no recent successful check, so nothing is claimed either way;
 *  - `disabled`  the operator turned the check off.
 *
 * `current` is never inferred from silence: a check that last succeeded long ago
 * reads as `unknown`, because "you are up to date" is a claim, not a default.
 */
export const UPDATE_STATES = ['current', 'available', 'unknown', 'disabled'] as const;
export type UpdateState = (typeof UPDATE_STATES)[number];

// Bounds on one release-notes entry. Every text has a MINIMUM as well as a
// maximum and every list at least one element, so an entry that has lost its
// content is refused rather than rendered as an empty card.
export const MIN_RELEASE_TITLE_LENGTH = 3;
export const MAX_RELEASE_TITLE_LENGTH = 90;
export const MIN_RELEASE_SUMMARY_LENGTH = 10;
export const MAX_RELEASE_SUMMARY_LENGTH = 400;
export const MIN_RELEASE_HIGHLIGHT_TITLE_LENGTH = 3;
export const MAX_RELEASE_HIGHLIGHT_TITLE_LENGTH = 70;
export const MIN_RELEASE_TEXT_LENGTH = 10;
export const MAX_RELEASE_TEXT_LENGTH = 320;
export const MIN_RELEASE_HIGHLIGHTS = 1;
export const MAX_RELEASE_HIGHLIGHTS = 4;
export const MIN_RELEASE_CHANGES = 1;
export const MAX_RELEASE_CHANGES = 16;
/**
 * The longest kind, icon or update-state code the client accepts. Those travel
 * as bounded STRINGS rather than as enums, so a tab still running the previous
 * release can read a newer server's notes: an unknown code gets a neutral
 * fallback instead of failing the whole response.
 */
export const MAX_RELEASE_WIRE_CODE_LENGTH = 32;
/** The most entries one release-notes response may carry. */
export const MAX_RELEASE_NOTES_LISTED = 500;
/** The longest release link the client accepts. */
export const MAX_RELEASE_URL_LENGTH = 300;

// ── Registration ─────────────────────────────────────────────────────

/**
 * Who may create an account on a server, set by the operator's
 * `REGISTRATION_MODE`:
 *
 *  - `open`    anyone who can reach the server (the default, kept for
 *              compatibility; the server warns about it at boot in production);
 *  - `invite`  only an address holding an invitation minted for it, by the
 *              operator's CLI or by an account listed in `REGISTRATION_INVITERS`;
 *  - `closed`  nobody.
 *
 * Published on `GET /config` so the register page can say which one applies
 * before the form is filled.
 */
export const REGISTRATION_MODES = ['open', 'invite', 'closed'] as const;
export type RegistrationMode = (typeof REGISTRATION_MODES)[number];

/** How long an invitation stays usable after it is minted, in days. */
export const INVITATION_TTL_DAYS = 7;

/**
 * Invitations one inviting account may mint in any 24 hours. Minting is the one
 * way an account can let another account in, and each invitee can be an inviter
 * only if the operator lists it, so this bounds how fast one listed account can
 * add others.
 */
export const MAX_INVITATIONS_PER_INVITER_PER_DAY = 10;

/**
 * Random bytes in an invitation token. Carried base64url-encoded (43 characters)
 * in the fragment of the link the inviter hands over.
 */
export const INVITATION_TOKEN_BYTES = 32;

/** The longest invitation token the register schema accepts, with room to spare. */
export const MAX_INVITATION_TOKEN_LENGTH = 128;

/** The most addresses `REGISTRATION_INVITERS` may list. */
export const MAX_REGISTRATION_INVITERS = 10;
