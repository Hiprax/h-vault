/**
 * The wire schemas' BOUNDS, FORMATS, PAIRED FIELDS and MESSAGES.
 *
 * Every case in this file was chosen by the mutation oracle rather than by
 * reading the code and imagining what might break: `test:mutation` reported 400
 * surviving mutants in `packages/shared/src`, and each `describe` below answers
 * one class of them. That provenance matters, because it is what distinguishes
 * these assertions from the ones the suite already had — `schemas.test.ts`
 * proves the schemas ACCEPT what they should, and almost every survivor here is
 * a schema quietly accepting something it should refuse.
 *
 * The four classes, and the defect each one would let ship:
 *
 *  1. AN UNANCHORED FORMAT. `/^#[0-9a-fA-F]{6}$/` with either anchor removed still
 *     matches every valid colour, so no existing test noticed — while
 *     `"#ff00AA; drop"` becomes an acceptable `color`. Anchors, length and
 *     character class are asserted per format, from BOTH ends.
 *  2. A BOUND THAT MOVED. `.max(100)` reads identically to `.min(100)` from any
 *     test that only ever sends a 40-character value. Each bound is probed AT
 *     the limit (must pass) and ONE PAST it (must fail) — the pair is what pins
 *     the number, since either half alone is satisfied by a mutant.
 *  3. A PAIRED-FIELD REFINE THAT ALWAYS RETURNS TRUE. The ciphertext trios exist
 *     so an update can never store a name with someone else's IV; nothing
 *     asserted the refine, so replacing its body with `true` changed no test.
 *  4. A CUSTOM MESSAGE REPLACED BY ZOD'S DEFAULT. These are what an operator and
 *     an end user actually read when a request is refused, and the fields that
 *     carry one (icon, colour, TOTP code, expiry) carry it because the default
 *     says nothing useful.
 *
 * Two survivor classes are deliberately NOT here, because they are not missing
 * assertions: see the `EQUIV-MUTANT` entries in `.testfortress/suppressions.json`
 * for `emailSchema`'s `.trim()` and its TLD refine, both of which sit downstream
 * of a `z.email()` that already rejects every input they would.
 */
import { describe, it, expect } from 'vitest';
import { z } from 'zod';
import {
  changePasswordSchema,
  emailSchema,
  loginSchema,
  login2faSchema,
  registerSchema,
  resetPasswordSchema,
} from '../src/schemas/auth.js';
import { verifyUnlockResultSchema } from '../src/schemas/common.js';
import {
  createFolderSchema,
  updateFolderSchema,
  reorderFolderSchema,
  deleteFolderQuerySchema,
} from '../src/schemas/folder.js';
import {
  BACKUP_RECIPIENTS_MOVED_MESSAGE,
  checkBreachSchema,
  checkBreachBatchSchema,
  disable2faSchema,
  importSchema,
  backupSettingsSchema,
  backupSetupSchema,
  backupChangePasswordSchema,
  restoreBackupSchema,
  updateNotificationPreferencesSchema,
  verify2faSchema,
} from '../src/schemas/user.js';
import {
  bulkDeleteSchema,
  createVaultItemSchema,
  updateVaultItemSchema,
} from '../src/schemas/vault.js';
import { bulkReEncryptSchema, purgeUnreadableSchema } from '../src/schemas/vaultBulk.js';
import {
  ENCRYPTION_VERSION,
  HIBP_BATCH_MAX_PREFIXES,
  MAX_BULK_OPERATIONS,
  MAX_ENCRYPTED_NAME_LENGTH,
  MAX_FIELD_IV_LENGTH,
  MAX_FOLDERS_PER_USER,
  MAX_IMPORT_ITEMS,
  MAX_ITEMS_PER_USER,
  MAX_TAGS_PER_ITEM,
  MAX_TAG_LENGTH,
} from '../src/constants/index.js';

const hex = (n: number, char = 'a') => char.repeat(n);
const OID = hex(24, '1');
const chars = (n: number) => 'x'.repeat(n);

/** A minimal payload each schema accepts, so a case changes exactly one thing. */
const validRegister = {
  email: 'user@example.com',
  authHash: chars(40),
  encryptedVaultKey: chars(80),
  vaultKeyIv: chars(16),
  vaultKeyTag: chars(24),
  kdfIterations: 600_000,
  kdfAlgorithm: 'PBKDF2-SHA256',
};
const validFolder = { encryptedName: chars(20), nameIv: chars(16), nameTag: chars(24) };
const validItem = {
  itemType: 'login',
  encryptedData: chars(50),
  dataIv: chars(16),
  dataTag: chars(24),
  ...validFolder,
};
const validChangePassword = {
  currentAuthHash: chars(40),
  newAuthHash: chars(40),
  newEncryptedVaultKey: chars(80),
  newVaultKeyIv: chars(16),
  newVaultKeyTag: chars(24),
};
const validImport = {
  format: 'json' as const,
  operations: { inserts: [validItem], updates: [] },
};
const validRestore = { data: chars(64) };
const validBackupSetup = {
  authHash: chars(20),
  encryptedBWK: chars(40),
  bwkIv: chars(16),
  bwkTag: chars(24),
  bwkSalt: chars(24),
};
const validBackupChangePassword = {
  password: chars(20),
  newEncryptedBWK: chars(40),
  newBwkIv: chars(16),
  newBwkTag: chars(24),
  newBwkSalt: chars(24),
};

/** What an import of too many entries, or of none, is refused with. */
const IMPORT_COUNT_SENTENCE = `operations must contain between 1 and ${String(MAX_IMPORT_ITEMS)} items`;

/** `safeParse`, reported as the issue list a caller would actually see. */
const issues = (schema: z.ZodType, value: unknown) => {
  const result = schema.safeParse(value);
  return result.success
    ? []
    : result.error.issues.map((i) => ({ path: i.path.join('.'), m: i.message }));
};
const accepts = (schema: z.ZodType, value: unknown) => schema.safeParse(value).success;

describe('formats are anchored at both ends, and to their character class', () => {
  /**
   * Every case is a string that a HALF-anchored or class-widened pattern would
   * accept. The `valid` value proves the case is about the pattern rather than
   * about some other field, which is the half a mutant satisfies for free.
   */
  const FORMATS: {
    name: string;
    parse: (value: string) => boolean;
    valid: string;
    rejected: [string, string][];
  }[] = [
    {
      name: 'createFolderSchema.icon',
      parse: (icon) => accepts(createFolderSchema, { ...validFolder, icon }),
      valid: 'folder-icon_2',
      rejected: [
        ['folder icon', 'an interior space'],
        ['../etc/passwd', 'path separators'],
        ['icon\n', 'a trailing newline (the `$` anchor)'],
        ['<script>', 'markup'],
      ],
    },
    {
      name: 'updateFolderSchema.icon',
      parse: (icon) => accepts(updateFolderSchema, { icon }),
      valid: 'folder-icon_2',
      rejected: [
        ['folder icon', 'an interior space'],
        ['icon\n', 'a trailing newline'],
        ['<script>', 'markup'],
      ],
    },
    {
      name: 'createFolderSchema.color',
      parse: (color) => accepts(createFolderSchema, { ...validFolder, color }),
      valid: '#ff00AA',
      rejected: [
        ['#ff00AA extra', 'a suffix'],
        ['x#ff00AA', 'a prefix'],
        ['#ff0', 'the three-digit form this schema does not accept'],
        ['#ff00AAA', 'seven digits'],
        ['ff00AA', 'no leading #'],
        ['#gg00AA', 'a non-hex digit'],
      ],
    },
    {
      name: 'updateFolderSchema.color',
      parse: (color) => accepts(updateFolderSchema, { color }),
      valid: '#ff00AA',
      rejected: [
        ['#ff00AA extra', 'a suffix'],
        ['#ff0', 'the three-digit form'],
        ['#gg00AA', 'a non-hex digit'],
      ],
    },
    {
      name: 'verify2faSchema.code',
      parse: (code) => accepts(verify2faSchema, { code }),
      valid: '123456',
      rejected: [
        ['12345a', 'a letter where the authenticator only ever sends digits'],
        ['12 456', 'an interior space'],
        ['１２３４５６', 'full-width digits, which `\\d` must not match'],
      ],
    },
    {
      name: 'disable2faSchema.code',
      parse: (code) => accepts(disable2faSchema, { code, password: 'pw' }),
      valid: 'abc123XYZ',
      rejected: [
        ['abc-123', 'a hyphen'],
        ['abc 123', 'an interior space'],
        ['abc123!', 'punctuation (the `$` anchor)'],
        ['!abc123', 'a leading symbol (the `^` anchor)'],
      ],
    },
    {
      name: 'checkBreachSchema.hashPrefix',
      parse: (hashPrefix) => accepts(checkBreachSchema, { hashPrefix }),
      valid: 'A1B2C',
      rejected: [
        ['A1B2', 'four characters — HIBP takes exactly five'],
        ['A1B2C3', 'six characters'],
        ['A1B2C ', 'a trailing space'],
        [' A1B2C', 'a leading space'],
        ['A1B2Z', 'a non-hex character'],
      ],
    },
  ];

  it.each(FORMATS)('$name', ({ parse, valid, rejected }) => {
    expect(parse(valid), `the valid value must still be accepted`).toBe(true);
    for (const [value, why] of rejected) {
      expect(parse(value), `must reject ${JSON.stringify(value)}: ${why}`).toBe(false);
    }
  });

  it('rejects a batch prefix that is out of format, wherever it sits in the array', () => {
    // The array's own element schema, which a per-element mutant would silently
    // widen: the FIRST element is the one a naive test checks.
    expect(accepts(checkBreachBatchSchema, { hashPrefixes: ['A1B2C', 'D3E4F'] })).toBe(true);
    expect(accepts(checkBreachBatchSchema, { hashPrefixes: ['A1B2C', 'D3E4'] })).toBe(false);
    expect(accepts(checkBreachBatchSchema, { hashPrefixes: ['A1B2C', 'D3E4FA'] })).toBe(false);
    expect(accepts(checkBreachBatchSchema, { hashPrefixes: ['A1B2C', 'D3E4Z'] })).toBe(false);
  });
});

describe('bounds hold at the limit and refuse one past it', () => {
  /**
   * Both halves are required. "101 characters is rejected" alone is satisfied by
   * a mutant that rejects everything; "100 characters is accepted" alone is
   * satisfied by one that accepts everything. The pair pins the number.
   */
  const BOUNDS: { name: string; at: () => boolean; past: () => boolean }[] = [
    {
      name: 'registerSchema.authHash max 100',
      at: () => accepts(registerSchema, { ...validRegister, authHash: chars(100) }),
      past: () => accepts(registerSchema, { ...validRegister, authHash: chars(101) }),
    },
    {
      // The master-password proof that turning a critical security email off
      // requires (F-26): a bound that moved would refuse every real proof.
      name: 'updateNotificationPreferencesSchema.authHash max 100',
      at: () =>
        accepts(updateNotificationPreferencesSchema, {
          authHash: chars(100),
          notifications: { password_reset: false },
        }),
      past: () =>
        accepts(updateNotificationPreferencesSchema, {
          authHash: chars(101),
          notifications: { password_reset: false },
        }),
    },
    {
      name: 'registerSchema.encryptedVaultKey max 200',
      at: () => accepts(registerSchema, { ...validRegister, encryptedVaultKey: chars(200) }),
      past: () => accepts(registerSchema, { ...validRegister, encryptedVaultKey: chars(201) }),
    },
    {
      name: 'registerSchema.vaultKeyIv max 24',
      at: () => accepts(registerSchema, { ...validRegister, vaultKeyIv: chars(24) }),
      past: () => accepts(registerSchema, { ...validRegister, vaultKeyIv: chars(25) }),
    },
    {
      name: 'registerSchema.vaultKeyTag max 32',
      at: () => accepts(registerSchema, { ...validRegister, vaultKeyTag: chars(32) }),
      past: () => accepts(registerSchema, { ...validRegister, vaultKeyTag: chars(33) }),
    },
    {
      name: 'registerSchema.kdfIterations min 500k',
      at: () => accepts(registerSchema, { ...validRegister, kdfIterations: 500_000 }),
      past: () => accepts(registerSchema, { ...validRegister, kdfIterations: 499_999 }),
    },
    {
      name: 'registerSchema.kdfIterations max 10M',
      at: () => accepts(registerSchema, { ...validRegister, kdfIterations: 10_000_000 }),
      past: () => accepts(registerSchema, { ...validRegister, kdfIterations: 10_000_001 }),
    },
    {
      name: 'registerSchema.encryptionVersion min 1',
      at: () => accepts(registerSchema, { ...validRegister, encryptionVersion: 1 }),
      past: () => accepts(registerSchema, { ...validRegister, encryptionVersion: 0 }),
    },
    {
      name: 'registerSchema.encryptionVersion max ENCRYPTION_VERSION',
      at: () =>
        accepts(registerSchema, { ...validRegister, encryptionVersion: ENCRYPTION_VERSION }),
      past: () =>
        accepts(registerSchema, { ...validRegister, encryptionVersion: ENCRYPTION_VERSION + 1 }),
    },
    {
      name: 'loginSchema.deviceInfo.userAgent max 512',
      at: () =>
        accepts(loginSchema, {
          email: 'u@e.com',
          authHash: 'a',
          deviceInfo: { userAgent: chars(512) },
        }),
      past: () =>
        accepts(loginSchema, {
          email: 'u@e.com',
          authHash: 'a',
          deviceInfo: { userAgent: chars(513) },
        }),
    },
    {
      name: 'loginSchema.deviceInfo.fingerprint max 128',
      at: () =>
        accepts(loginSchema, {
          email: 'u@e.com',
          authHash: 'a',
          deviceInfo: { fingerprint: chars(128) },
        }),
      past: () =>
        accepts(loginSchema, {
          email: 'u@e.com',
          authHash: 'a',
          deviceInfo: { fingerprint: chars(129) },
        }),
    },
    {
      name: 'login2faSchema.tempToken max 2000',
      at: () => accepts(login2faSchema, { tempToken: chars(2000), code: '123456' }),
      past: () => accepts(login2faSchema, { tempToken: chars(2001), code: '123456' }),
    },
    {
      name: 'login2faSchema.code max 16',
      at: () => accepts(login2faSchema, { tempToken: 't', code: chars(16) }),
      past: () => accepts(login2faSchema, { tempToken: 't', code: chars(17) }),
    },
    {
      name: 'login2faSchema.code min 6',
      at: () => accepts(login2faSchema, { tempToken: 't', code: chars(6) }),
      past: () => accepts(login2faSchema, { tempToken: 't', code: chars(5) }),
    },
    {
      name: 'resetPasswordSchema.newAuthHash max 100',
      at: () =>
        accepts(resetPasswordSchema, {
          token: 't',
          email: 'u@e.com',
          newAuthHash: chars(100),
          newEncryptedVaultKey: 'k',
          newVaultKeyIv: 'i',
          newVaultKeyTag: 'g',
        }),
      past: () =>
        accepts(resetPasswordSchema, {
          token: 't',
          email: 'u@e.com',
          newAuthHash: chars(101),
          newEncryptedVaultKey: 'k',
          newVaultKeyIv: 'i',
          newVaultKeyTag: 'g',
        }),
    },
    {
      name: 'changePasswordSchema.newEncryptedVaultKey max 200',
      at: () =>
        accepts(changePasswordSchema, {
          currentAuthHash: 'c',
          newAuthHash: 'n',
          newEncryptedVaultKey: chars(200),
          newVaultKeyIv: 'i',
          newVaultKeyTag: 'g',
        }),
      past: () =>
        accepts(changePasswordSchema, {
          currentAuthHash: 'c',
          newAuthHash: 'n',
          newEncryptedVaultKey: chars(201),
          newVaultKeyIv: 'i',
          newVaultKeyTag: 'g',
        }),
    },
    ...(
      [
        ['newPendingEncryptedVaultKey', 200],
        ['newPendingVaultKeyIv', 24],
        ['newPendingVaultKeyTag', 32],
      ] as const
    ).map(([field, max]) => ({
      name: `changePasswordSchema.${field} max ${String(max)}`,
      at: () =>
        accepts(changePasswordSchema, {
          currentAuthHash: 'c',
          newAuthHash: 'n',
          newEncryptedVaultKey: 'k',
          newVaultKeyIv: 'i',
          newVaultKeyTag: 'g',
          [field]: chars(max),
        }),
      past: () =>
        accepts(changePasswordSchema, {
          currentAuthHash: 'c',
          newAuthHash: 'n',
          newEncryptedVaultKey: 'k',
          newVaultKeyIv: 'i',
          newVaultKeyTag: 'g',
          [field]: chars(max + 1),
        }),
    })),
    {
      name: 'updateFolderSchema.icon max 50',
      at: () => accepts(updateFolderSchema, { icon: chars(50) }),
      past: () => accepts(updateFolderSchema, { icon: chars(51) }),
    },
    {
      name: 'createFolderSchema.icon max 50',
      at: () => accepts(createFolderSchema, { ...validFolder, icon: chars(50) }),
      past: () => accepts(createFolderSchema, { ...validFolder, icon: chars(51) }),
    },
    {
      name: 'createVaultItemSchema.encryptedName max MAX_ENCRYPTED_NAME_LENGTH',
      at: () =>
        accepts(createVaultItemSchema, {
          ...validItem,
          encryptedName: chars(MAX_ENCRYPTED_NAME_LENGTH),
        }),
      past: () =>
        accepts(createVaultItemSchema, {
          ...validItem,
          encryptedName: chars(MAX_ENCRYPTED_NAME_LENGTH + 1),
        }),
    },
    {
      name: 'createVaultItemSchema.dataIv max 24',
      at: () => accepts(createVaultItemSchema, { ...validItem, dataIv: chars(24) }),
      past: () => accepts(createVaultItemSchema, { ...validItem, dataIv: chars(25) }),
    },
    {
      name: 'createVaultItemSchema.dataTag max 32',
      at: () => accepts(createVaultItemSchema, { ...validItem, dataTag: chars(32) }),
      past: () => accepts(createVaultItemSchema, { ...validItem, dataTag: chars(33) }),
    },
    {
      name: 'createVaultItemSchema.tags — element length',
      at: () => accepts(createVaultItemSchema, { ...validItem, tags: [chars(MAX_TAG_LENGTH)] }),
      past: () =>
        accepts(createVaultItemSchema, { ...validItem, tags: [chars(MAX_TAG_LENGTH + 1)] }),
    },
    {
      name: 'createVaultItemSchema.tags — array length',
      at: () =>
        accepts(createVaultItemSchema, {
          ...validItem,
          tags: Array.from({ length: MAX_TAGS_PER_ITEM }, (_, i) => `t${String(i)}`),
        }),
      past: () =>
        accepts(createVaultItemSchema, {
          ...validItem,
          tags: Array.from({ length: MAX_TAGS_PER_ITEM + 1 }, (_, i) => `t${String(i)}`),
        }),
    },
    {
      name: 'bulkDeleteSchema.ids max MAX_BULK_OPERATIONS',
      at: () => accepts(bulkDeleteSchema, { ids: Array<string>(MAX_BULK_OPERATIONS).fill(OID) }),
      past: () =>
        accepts(bulkDeleteSchema, { ids: Array<string>(MAX_BULK_OPERATIONS + 1).fill(OID) }),
    },
    {
      name: 'bulkDeleteSchema.ids min 1',
      at: () => accepts(bulkDeleteSchema, { ids: [OID] }),
      past: () => accepts(bulkDeleteSchema, { ids: [] }),
    },
    {
      name: 'checkBreachBatchSchema.hashPrefixes max HIBP_BATCH_MAX_PREFIXES',
      at: () =>
        accepts(checkBreachBatchSchema, {
          hashPrefixes: Array<string>(HIBP_BATCH_MAX_PREFIXES).fill('A1B2C'),
        }),
      past: () =>
        accepts(checkBreachBatchSchema, {
          hashPrefixes: Array<string>(HIBP_BATCH_MAX_PREFIXES + 1).fill('A1B2C'),
        }),
    },
    {
      name: 'checkBreachBatchSchema.hashPrefixes min 1',
      at: () => accepts(checkBreachBatchSchema, { hashPrefixes: ['A1B2C'] }),
      past: () => accepts(checkBreachBatchSchema, { hashPrefixes: [] }),
    },
  ];

  it.each(BOUNDS)('$name', ({ at, past }) => {
    expect(at(), 'the value AT the bound must be accepted').toBe(true);
    expect(past(), 'the value one PAST the bound must be refused').toBe(false);
  });

  it.each(['newPendingEncryptedVaultKey', 'newPendingVaultKeyIv', 'newPendingVaultKeyTag'])(
    'changePasswordSchema refuses an EMPTY %s, which would carry no wrapper at all',
    (field) => {
      const base = {
        currentAuthHash: 'c',
        newAuthHash: 'n',
        newEncryptedVaultKey: 'k',
        newVaultKeyIv: 'i',
        newVaultKeyTag: 'g',
      };
      expect(accepts(changePasswordSchema, { ...base, [field]: 'x' })).toBe(true);
      expect(accepts(changePasswordSchema, { ...base, [field]: '' })).toBe(false);
    },
  );
});

describe('the ciphertext trios are all-or-nothing', () => {
  /**
   * The refine that survived as `true`. A partial update — a new `encryptedName`
   * with the OLD `nameIv` — is how a vault item becomes permanently
   * undecryptable, and the trio rule is the only thing standing in front of it.
   */
  const NAME_TRIO = { encryptedName: chars(20), nameIv: chars(16), nameTag: chars(24) };
  const DATA_TRIO = { encryptedData: chars(50), dataIv: chars(16), dataTag: chars(24) };

  it('accepts a complete trio and an absent one, on both schemas', () => {
    expect(accepts(updateFolderSchema, NAME_TRIO)).toBe(true);
    expect(accepts(updateFolderSchema, { sortOrder: 3 })).toBe(true);
    expect(accepts(updateVaultItemSchema, { ...NAME_TRIO, ...DATA_TRIO })).toBe(true);
    expect(accepts(updateVaultItemSchema, { favorite: true })).toBe(true);
  });

  it.each([
    ['encryptedName alone', { encryptedName: chars(20) }],
    ['nameIv alone', { nameIv: chars(16) }],
    ['nameTag alone', { nameTag: chars(24) }],
    ['name without its tag', { encryptedName: chars(20), nameIv: chars(16) }],
    ['iv and tag without the name', { nameIv: chars(16), nameTag: chars(24) }],
  ])('refuses a folder update carrying %s', (_name, patch) => {
    const reported = issues(updateFolderSchema, patch);
    expect(reported).toHaveLength(1);
    expect(reported[0]?.m).toBe(
      'encryptedName, nameIv, and nameTag must all be provided together or all omitted',
    );
  });

  it.each([
    ['encryptedData alone', { encryptedData: chars(50) }],
    ['data without its tag', { encryptedData: chars(50), dataIv: chars(16) }],
    ['dataTag alone', { dataTag: chars(24) }],
  ])('refuses an item update carrying %s', (_name, patch) => {
    const reported = issues(updateVaultItemSchema, patch);
    expect(reported.map((i) => i.m)).toContain(
      'encryptedData, dataIv, and dataTag must all be provided together or all omitted',
    );
  });

  it.each([
    ['encryptedName alone', { encryptedName: chars(20) }],
    ['name without its iv', { encryptedName: chars(20), nameTag: chars(24) }],
  ])('refuses an item update carrying %s', (_name, patch) => {
    const reported = issues(updateVaultItemSchema, patch);
    expect(reported.map((i) => i.m)).toContain(
      'encryptedName, nameIv, and nameTag must all be provided together or all omitted',
    );
  });

  it('counts the import operations across BOTH lists, at the cap and one past it', () => {
    // The refine reads `inserts.length + updates.length`, and the survivor was
    // `<=` becoming `<`: an off-by-one nobody would ever notice from a payload
    // of three items.
    const insert = {
      itemType: 'login' as const,
      encryptedData: chars(10),
      dataIv: chars(12),
      dataTag: chars(16),
      encryptedName: chars(10),
      nameIv: chars(12),
      nameTag: chars(16),
    };
    const update = {
      id: 'A'.repeat(24),
      encryptedData: chars(10),
      dataIv: chars(12),
      dataTag: chars(16),
      encryptedName: chars(10),
      nameIv: chars(12),
      nameTag: chars(16),
    };
    const build = (inserts: number, updates: number) => ({
      format: 'json' as const,
      conflictStrategy: 'skip' as const,
      operations: {
        inserts: Array.from({ length: inserts }, () => insert),
        updates: Array.from({ length: updates }, () => update),
      },
    });
    expect(accepts(importSchema, build(MAX_IMPORT_ITEMS, 0))).toBe(true);
    expect(accepts(importSchema, build(0, MAX_IMPORT_ITEMS))).toBe(true);
    expect(accepts(importSchema, build(MAX_IMPORT_ITEMS - 1, 1))).toBe(true);
    // Neither list is over its own cap here, so only the count of both refuses it.
    expect(issues(importSchema, build(MAX_IMPORT_ITEMS, 1))).toEqual([
      { path: 'operations', m: IMPORT_COUNT_SENTENCE },
    ]);
    expect(issues(importSchema, build(0, 0))).toEqual([
      { path: 'operations', m: IMPORT_COUNT_SENTENCE },
    ]);
    // One list over the cap on its own is refused on that list, once.
    expect(issues(importSchema, build(MAX_IMPORT_ITEMS + 1, 0))).toEqual([
      { path: 'operations.inserts', m: IMPORT_COUNT_SENTENCE },
    ]);
    expect(issues(importSchema, build(0, MAX_IMPORT_ITEMS + 1))).toEqual([
      { path: 'operations.updates', m: IMPORT_COUNT_SENTENCE },
    ]);
  });
});

describe('an oversized array is refused for its length, without reading its entries', () => {
  /**
   * Every entry below is one the schema refuses, so an answer of ONE issue can only
   * come from a check made before the entries were read. The count is compared
   * first and on its own, because an entry that IS read leaves issues behind, and
   * printing hundreds of thousands of them is not a readable failure.
   */
  it.each(['inserts', 'updates'])('an import whose %s hold 200,000 empty objects', (list) => {
    const empty = Array.from({ length: 200_000 }, () => ({}));
    const reported = issues(importSchema, { format: 'json', operations: { [list]: empty } });

    expect(reported.length).toBe(1);
    expect(reported[0]).toEqual({ path: `operations.${list}`, m: IMPORT_COUNT_SENTENCE });
  });

  it('the retired backupEmails, whatever it holds and however much of it', () => {
    const numbers = Array.from({ length: 10_000 }, (_, index) => index);
    const reported = issues(backupSettingsSchema, { enabled: true, backupEmails: numbers });

    expect(reported.length).toBe(1);
    expect(reported[0]).toEqual({ path: 'backupEmails', m: BACKUP_RECIPIENTS_MOVED_MESSAGE });
  });

  it('while an import within the cap still has every field of every entry checked', () => {
    const entry = {
      encryptedData: chars(10),
      dataIv: chars(12),
      dataTag: chars(16),
      encryptedName: chars(10),
      nameIv: chars(12),
      nameTag: chars(16),
    };
    const { nameIv: _nameIv, ...withoutNameIv } = entry;
    const insert = { ...entry, itemType: 'login' };
    const update = { ...entry, id: 'A'.repeat(24) };
    const parse = (inserts: unknown[], updates: unknown[]) =>
      importSchema.safeParse({ format: 'json', operations: { inserts, updates } });

    // One bad entry of each list, reported at its own index and field.
    const refused = parse(
      [insert, { ...withoutNameIv, itemType: 'login' }],
      [update, update, { ...update, id: 'not-an-id' }],
    );
    expect(refused.error?.issues.map((issue) => issue.path.join('.'))).toEqual([
      'operations.inserts.1.nameIv',
      'operations.updates.2.id',
    ]);

    // And a good one is stored as the schema shapes it: the id in lower case, the
    // defaults filled in, a key no field declares gone.
    const accepted = parse(
      [{ ...insert, userId: 'intruder' }],
      [{ ...update, userId: 'intruder' }],
    );
    expect(accepted.data?.operations).toEqual({
      inserts: [{ ...insert, tags: [], favorite: false }],
      updates: [{ ...update, id: 'a'.repeat(24) }],
    });
  });
});

describe('a refused request says which rule refused it', () => {
  /**
   * Zod substitutes its own generic text when a custom message is removed, so
   * every case here is a survivor whose only effect was to replace a sentence a
   * person reads with "Invalid string". The message is the contract for anything
   * the API cannot fix on the user's behalf.
   */
  it.each([
    [
      'folder icon',
      () => issues(createFolderSchema, { ...validFolder, icon: 'not an icon' }),
      'Icon must contain only alphanumeric characters, hyphens, and underscores',
    ],
    [
      'folder icon, on update',
      () => issues(updateFolderSchema, { icon: 'not an icon' }),
      'Icon must contain only alphanumeric characters, hyphens, and underscores',
    ],
    [
      'folder colour',
      () => issues(createFolderSchema, { ...validFolder, color: 'red' }),
      'Color must be a valid hex color code (e.g. #ff0000)',
    ],
    [
      'folder colour, on update',
      () => issues(updateFolderSchema, { color: 'red' }),
      'Color must be a valid hex color code (e.g. #ff0000)',
    ],
    [
      'TOTP code',
      () => issues(verify2faSchema, { code: 'abcdef' }),
      'TOTP code must be exactly 6 digits',
    ],
    [
      '2FA disable code',
      () => issues(disable2faSchema, { code: 'abc-def', password: 'pw' }),
      'Code must contain only alphanumeric characters',
    ],
    [
      '2FA login code',
      () => issues(login2faSchema, { tempToken: 't', code: 'abc-def' }),
      'Code must contain only alphanumeric characters',
    ],
  ])('names the rule for %s', (_case, run, message) => {
    const reported = run();
    expect(reported.map((i) => i.m)).toContain(message);
  });
});

describe('vaultKeyVersion is carried, bounded, and never silently dropped', () => {
  /**
   * The field the server's `assertVaultKeyVersion` guard reads. It is OPTIONAL on
   * the wire — making it required would be a breaking request-schema change — so
   * the assertion that matters is not that a good value is accepted but that it
   * SURVIVES the parse.
   *
   * These schemas are in Zod's default STRIP mode, so a schema that never
   * declared the field would still `parse` a body carrying one, quietly, and hand
   * the guard `undefined`. The guard fails CLOSED on `undefined`, so the symptom
   * of dropping this one line is not a missing check: it is every write refused
   * with a 409 for every account that has ever rotated its vault key, with the
   * number the client needs sitting in a request the server threw away. Hence
   * `parse(...).vaultKeyVersion` rather than `accepts(...)` for the positive half.
   *
   * The negative halves pin the two things a mutated bound would let through: a
   * negative generation (no account has one; `$inc` starts at 0) and a
   * non-integer (a generation is a counter, and `1.5` is the shape a float-typed
   * client sends when it has lost precision).
   */
  const CARRIERS: {
    name: string;
    parse: (value: unknown) => unknown;
    accepts: (value: unknown) => boolean;
  }[] = [
    {
      name: 'changePasswordSchema',
      parse: (vaultKeyVersion) =>
        changePasswordSchema.parse({ ...validChangePassword, vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) =>
        accepts(changePasswordSchema, { ...validChangePassword, vaultKeyVersion }),
    },
    {
      name: 'createVaultItemSchema',
      parse: (vaultKeyVersion) =>
        createVaultItemSchema.parse({ ...validItem, vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) =>
        accepts(createVaultItemSchema, { ...validItem, vaultKeyVersion }),
    },
    {
      name: 'updateVaultItemSchema',
      parse: (vaultKeyVersion) => updateVaultItemSchema.parse({ vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) => accepts(updateVaultItemSchema, { vaultKeyVersion }),
    },
    {
      name: 'createFolderSchema',
      parse: (vaultKeyVersion) =>
        createFolderSchema.parse({ ...validFolder, vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) =>
        accepts(createFolderSchema, { ...validFolder, vaultKeyVersion }),
    },
    {
      name: 'updateFolderSchema',
      parse: (vaultKeyVersion) => updateFolderSchema.parse({ vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) => accepts(updateFolderSchema, { vaultKeyVersion }),
    },
    {
      name: 'importSchema',
      parse: (vaultKeyVersion) =>
        importSchema.parse({ ...validImport, vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) => accepts(importSchema, { ...validImport, vaultKeyVersion }),
    },
    {
      name: 'restoreBackupSchema',
      parse: (vaultKeyVersion) =>
        restoreBackupSchema.parse({ ...validRestore, vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) =>
        accepts(restoreBackupSchema, { ...validRestore, vaultKeyVersion }),
    },
    {
      // The wrapper these two store is the account's VAULT KEY sealed under the
      // backup key, so they carry the generation for the same reason every other
      // write derived from that key does. Both wrap their object in a refinement,
      // which is exactly the shape in which a field added to the wrong side of
      // the `.superRefine(...)` / `.refine(...)` call would be silently stripped.
      name: 'backupSetupSchema',
      parse: (vaultKeyVersion) =>
        backupSetupSchema.parse({ ...validBackupSetup, vaultKeyVersion }).vaultKeyVersion,
      accepts: (vaultKeyVersion) =>
        accepts(backupSetupSchema, { ...validBackupSetup, vaultKeyVersion }),
    },
    {
      name: 'backupChangePasswordSchema',
      parse: (vaultKeyVersion) =>
        backupChangePasswordSchema.parse({ ...validBackupChangePassword, vaultKeyVersion })
          .vaultKeyVersion,
      accepts: (vaultKeyVersion) =>
        accepts(backupChangePasswordSchema, { ...validBackupChangePassword, vaultKeyVersion }),
    },
  ];

  it.each(CARRIERS)('$name carries a generation of 0 through to the handler', ({ parse }) => {
    // Zero is the generation of an account that has never rotated, and it is the
    // one value a truthiness check would drop.
    expect(parse(0)).toBe(0);
  });

  it.each(CARRIERS)('$name carries a large generation through to the handler', ({ parse }) => {
    expect(parse(4_294_967_296)).toBe(4_294_967_296);
  });

  it.each(CARRIERS)('$name leaves an absent generation absent, not zero', ({ name, parse }) => {
    // `undefined` and `0` mean opposite things to the guard: `0` is "this account
    // has never rotated", `undefined` is "this client cannot say", which is
    // refused on a rotated account. A `.default(0)` here would silently convert
    // every fail-closed refusal into a permitted write.
    expect(parse(undefined), name).toBeUndefined();
  });

  it.each(CARRIERS)('$name refuses a negative generation', ({ accepts: takes }) => {
    expect(takes(-1)).toBe(false);
  });

  it.each(CARRIERS)('$name refuses a non-integer generation', ({ accepts: takes }) => {
    expect(takes(1.5)).toBe(false);
  });

  it.each(CARRIERS)('$name refuses a generation that is not a number', ({ accepts: takes }) => {
    // A client that sends the number as a string, or sends an explicit `null`
    // where it meant "absent", must be refused rather than coerced: `Number(null)`
    // is 0, which is the one value that reads as "never rotated".
    expect(takes('1')).toBe(false);
    expect(takes(null)).toBe(false);
  });
});

describe('defaults are applied, because an absent field is not an empty one', () => {
  it('defaults a folder sortOrder to 0 and a delete action to move', () => {
    const folder = createFolderSchema.parse(validFolder);
    expect(folder.sortOrder).toBe(0);
    expect(deleteFolderQuerySchema.parse({}).action).toBe('move');
    // …and still refuses a value outside the enum, which a `.default()` moved
    // onto the wrong branch would silently accept.
    expect(accepts(deleteFolderQuerySchema, { action: 'shred' })).toBe(false);
    expect(accepts(reorderFolderSchema, {})).toBe(false);
  });

  it('defaults an item to no tags, not favourite, and rejects a non-boolean favourite', () => {
    const item = createVaultItemSchema.parse(validItem);
    expect(item.tags).toEqual([]);
    expect(item.favorite).toBe(false);
    expect(accepts(createVaultItemSchema, { ...validItem, favorite: 'true' })).toBe(false);
  });

  it('defaults deviceInfo strings to empty and rememberMe to false', () => {
    const login = loginSchema.parse({ email: 'u@e.com', authHash: 'a', deviceInfo: {} });
    expect(login.rememberMe).toBe(false);
    expect(login.deviceInfo).toEqual({ userAgent: '', fingerprint: '' });
    // An absent `deviceInfo` stays absent rather than becoming an empty object:
    // the server distinguishes "no device information" from "blank device
    // information" when it records a session.
    expect(loginSchema.parse({ email: 'u@e.com', authHash: 'a' }).deviceInfo).toBeUndefined();
  });

  it('lower-cases an email but keeps the address itself', () => {
    // `.toLowerCase()` is the one transform in `emailSchema` that changes a value
    // that reaches it — the PBKDF2 salt is the email, so a case difference is a
    // permanently different vault key.
    expect(emailSchema.parse('User@Example.COM')).toBe('user@example.com');
  });
});

describe('verifyUnlockResultSchema: the live wrapper an unlock derives the vault key from', () => {
  /**
   * The unlock screen opens the vault key from this answer, so a malformed one
   * must be REFUSED (the screen then reads the profile instead) rather than handed
   * to the key derivation. Each bound is probed at the limit and one past it, and
   * the generation is refused as a negative or a fraction: it names which key the
   * wrapper is, and a session recording a wrong one sends it with every write.
   */
  const live = {
    encryptedVaultKey: chars(80),
    vaultKeyIv: chars(16),
    vaultKeyTag: chars(24),
    vaultKeyVersion: 3,
  };

  it('keeps all four fields of a well-formed answer', () => {
    expect(verifyUnlockResultSchema.parse(live)).toEqual(live);
  });

  it.each([
    ['encryptedVaultKey', 200],
    ['vaultKeyIv', 24],
    ['vaultKeyTag', 32],
  ] as const)('holds %s at %i characters and refuses one more, or none', (field, max) => {
    expect(accepts(verifyUnlockResultSchema, { ...live, [field]: chars(max) })).toBe(true);
    expect(accepts(verifyUnlockResultSchema, { ...live, [field]: chars(max + 1) })).toBe(false);
    expect(accepts(verifyUnlockResultSchema, { ...live, [field]: '' })).toBe(false);
  });

  it('accepts generation 0 and refuses a negative, a fraction or an absent generation', () => {
    expect(accepts(verifyUnlockResultSchema, { ...live, vaultKeyVersion: 0 })).toBe(true);
    expect(accepts(verifyUnlockResultSchema, { ...live, vaultKeyVersion: -1 })).toBe(false);
    expect(accepts(verifyUnlockResultSchema, { ...live, vaultKeyVersion: 1.5 })).toBe(false);
    const { vaultKeyVersion: _omitted, ...withoutGeneration } = live;
    expect(accepts(verifyUnlockResultSchema, withoutGeneration)).toBe(false);
  });
});

describe('a rotation names the IVs each row carried when it was read', () => {
  /**
   * `priorNameIv`/`priorDataIv` are the precondition the server pins every row
   * write on, so an edit saved elsewhere after the page read the vault refuses
   * the rotation instead of being overwritten. A half pair would pin one field
   * while the other changed unseen, so it is refused here, before any work.
   */
  const rotation = (item: Record<string, unknown>, folder: Record<string, unknown> = {}) => ({
    authHash: chars(64),
    items: [
      {
        id: OID,
        encryptedName: chars(20),
        nameIv: chars(16),
        nameTag: chars(24),
        encryptedData: chars(40),
        dataIv: chars(16),
        dataTag: chars(24),
        ...item,
      },
    ],
    folders: [
      {
        id: hex(24, '2'),
        encryptedName: chars(20),
        nameIv: chars(16),
        nameTag: chars(24),
        ...folder,
      },
    ],
    newEncryptedVaultKey: chars(80),
    newVaultKeyIv: chars(16),
    newVaultKeyTag: chars(24),
  });

  it('keeps both item priors and the folder prior when they are sent', () => {
    const parsed = bulkReEncryptSchema.parse(
      rotation({ priorNameIv: 'v2:n', priorDataIv: 'v2:d' }, { priorNameIv: 'v2:f' }),
    );
    expect(parsed.items[0]).toMatchObject({ priorNameIv: 'v2:n', priorDataIv: 'v2:d' });
    expect(parsed.folders[0]).toMatchObject({ priorNameIv: 'v2:f' });
  });

  it('accepts a row with no priors at all, as an older page sends it', () => {
    const parsed = bulkReEncryptSchema.parse(rotation({}));
    expect(parsed.items[0]).not.toHaveProperty('priorNameIv');
    expect(parsed.folders[0]).not.toHaveProperty('priorNameIv');
  });

  it.each([
    ['priorNameIv', { priorNameIv: 'v2:n' }, 'priorDataIv'],
    ['priorDataIv', { priorDataIv: 'v2:d' }, 'priorNameIv'],
  ] as const)('refuses an item that sends only %s, naming the missing half', (_, half, missing) => {
    const result = bulkReEncryptSchema.safeParse(rotation(half));
    expect(result.success).toBe(false);
    expect(result.error?.issues.map(({ path, message }) => ({ path, message }))).toEqual([
      {
        path: ['items', 0, missing],
        message: 'priorNameIv and priorDataIv must be sent together or not at all',
      },
    ]);
  });

  it.each(['priorNameIv', 'priorDataIv'] as const)(
    'holds item %s at MAX_FIELD_IV_LENGTH and refuses one more, or none',
    (field) => {
      const pair = { priorNameIv: chars(8), priorDataIv: chars(8) };
      expect(
        accepts(bulkReEncryptSchema, rotation({ ...pair, [field]: chars(MAX_FIELD_IV_LENGTH) })),
      ).toBe(true);
      expect(
        accepts(
          bulkReEncryptSchema,
          rotation({ ...pair, [field]: chars(MAX_FIELD_IV_LENGTH + 1) }),
        ),
      ).toBe(false);
      expect(accepts(bulkReEncryptSchema, rotation({ ...pair, [field]: '' }))).toBe(false);
    },
  );

  it('holds a folder prior at MAX_FIELD_IV_LENGTH and refuses one more', () => {
    expect(
      accepts(bulkReEncryptSchema, rotation({}, { priorNameIv: chars(MAX_FIELD_IV_LENGTH) })),
    ).toBe(true);
    expect(
      accepts(bulkReEncryptSchema, rotation({}, { priorNameIv: chars(MAX_FIELD_IV_LENGTH + 1) })),
    ).toBe(false);
  });
});

describe('purgeUnreadableSchema: what the owner may ask to delete for good', () => {
  const purge = (overrides: Record<string, unknown> = {}) => ({
    authHash: chars(64),
    encryptedVaultKey: chars(80),
    vaultKeyIv: chars(16),
    vaultKeyTag: chars(24),
    items: [{ id: OID, nameIv: chars(16), dataIv: chars(16) }],
    folders: [{ id: hex(24, '2'), nameIv: chars(16) }],
    ...overrides,
  });
  const itemRows = (n: number) =>
    Array.from({ length: n }, (_, i) => ({
      id: i.toString(16).padStart(24, '0'),
      nameIv: chars(16),
      dataIv: chars(16),
    }));
  const folderRows = (n: number) =>
    Array.from({ length: n }, (_, i) => ({
      id: i.toString(16).padStart(24, '0'),
      nameIv: chars(16),
    }));

  it('keeps every field of a well-formed request', () => {
    expect(purgeUnreadableSchema.parse(purge())).toEqual(purge());
  });

  it('accepts a request naming only items, or only folders', () => {
    expect(accepts(purgeUnreadableSchema, purge({ folders: [] }))).toBe(true);
    expect(accepts(purgeUnreadableSchema, purge({ items: [] }))).toBe(true);
  });

  it('refuses a request naming nothing at all', () => {
    expect(issues(purgeUnreadableSchema, purge({ items: [], folders: [] }))).toEqual([
      { path: 'items', m: 'Name at least one entry or folder to delete' },
    ]);
  });

  it('holds the items leg at MAX_ITEMS_PER_USER and the folders leg at MAX_FOLDERS_PER_USER', () => {
    expect(accepts(purgeUnreadableSchema, purge({ items: itemRows(MAX_ITEMS_PER_USER) }))).toBe(
      true,
    );
    expect(accepts(purgeUnreadableSchema, purge({ items: itemRows(MAX_ITEMS_PER_USER + 1) }))).toBe(
      false,
    );
    expect(
      accepts(purgeUnreadableSchema, purge({ folders: folderRows(MAX_FOLDERS_PER_USER) })),
    ).toBe(true);
    expect(
      accepts(purgeUnreadableSchema, purge({ folders: folderRows(MAX_FOLDERS_PER_USER + 1) })),
    ).toBe(false);
  });

  it.each([
    ['encryptedVaultKey', 200],
    ['vaultKeyIv', 24],
    ['vaultKeyTag', 32],
  ] as const)(
    'holds the wrapper field %s at %i characters and refuses one more, or none',
    (field, max) => {
      expect(accepts(purgeUnreadableSchema, purge({ [field]: chars(max) }))).toBe(true);
      expect(accepts(purgeUnreadableSchema, purge({ [field]: chars(max + 1) }))).toBe(false);
      expect(accepts(purgeUnreadableSchema, purge({ [field]: '' }))).toBe(false);
    },
  );

  it('holds every row IV at MAX_FIELD_IV_LENGTH and refuses one more', () => {
    const at = chars(MAX_FIELD_IV_LENGTH);
    const over = chars(MAX_FIELD_IV_LENGTH + 1);
    expect(
      accepts(purgeUnreadableSchema, purge({ items: [{ id: OID, nameIv: at, dataIv: at }] })),
    ).toBe(true);
    expect(
      accepts(purgeUnreadableSchema, purge({ items: [{ id: OID, nameIv: over, dataIv: at }] })),
    ).toBe(false);
    expect(
      accepts(purgeUnreadableSchema, purge({ items: [{ id: OID, nameIv: at, dataIv: over }] })),
    ).toBe(false);
    expect(accepts(purgeUnreadableSchema, purge({ folders: [{ id: OID, nameIv: over }] }))).toBe(
      false,
    );
  });

  it('refuses a leg that names the same row twice', () => {
    const row = { id: OID, nameIv: chars(16), dataIv: chars(16) };
    expect(issues(purgeUnreadableSchema, purge({ items: [row, row] }))).toEqual([
      { path: 'items', m: `items contains duplicate ids: ${OID}` },
    ]);
    const folder = { id: OID, nameIv: chars(16) };
    expect(issues(purgeUnreadableSchema, purge({ folders: [folder, folder] }))).toEqual([
      { path: 'folders', m: `folders contains duplicate ids: ${OID}` },
    ]);
  });

  it('names every row a leg repeats, once each', () => {
    const [first, second, single] = [OID, hex(24, '2'), hex(24, '3')].map((id) => ({
      id,
      nameIv: chars(16),
      dataIv: chars(16),
    }));
    const items = [first, second, first, single, second, first];
    expect(issues(purgeUnreadableSchema, purge({ items }))).toEqual([
      { path: 'items', m: `items contains duplicate ids: ${OID}, ${hex(24, '2')}` },
    ]);
  });

  it('refuses an unexpected key at the top or in a row instead of stripping it', () => {
    expect(accepts(purgeUnreadableSchema, purge({ vaultKeyVersion: 3 }))).toBe(false);
    expect(
      accepts(
        purgeUnreadableSchema,
        purge({ items: [{ id: OID, nameIv: chars(16), dataIv: chars(16), deletedAt: null }] }),
      ),
    ).toBe(false);
  });

  it('refuses a request without the master-password proof or with a malformed id', () => {
    const { authHash: _omitted, ...withoutProof } = purge();
    expect(accepts(purgeUnreadableSchema, withoutProof)).toBe(false);
    expect(
      accepts(purgeUnreadableSchema, purge({ items: [{ id: 'nope', nameIv: 'a', dataIv: 'b' }] })),
    ).toBe(false);
  });
});
