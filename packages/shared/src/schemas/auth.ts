import { z } from '../zod.js';
import { ENCRYPTION_VERSION, MAX_INVITATION_TOKEN_LENGTH } from '../constants/index.js';
import {
  optionalVaultKeyVersionSchema,
  requireOneWrapperIv,
  sentVaultKeyBindingSchema,
  vaultKeyFormatSchema,
} from './common.js';

export const emailSchema = z
  .email()
  .max(254)
  .toLowerCase()
  .trim()
  .refine(
    // Require a TLD-like dot in the domain. Zod's z.email() accepts `user@host`
    // (no dot) which is technically valid per RFC 5322 but is overwhelmingly the
    // result of a typo. For a zero-knowledge product where the email is the
    // PBKDF2 salt, a typo permanently locks the user out — so we add a "must
    // have a TLD" guard. Implementation: split on `@` (at most once), then
    // verify the host has at least one interior dot with non-empty labels on
    // either side. No regex backtracking risk.
    (v) => {
      const at = v.lastIndexOf('@');
      if (at === -1) return false;
      const host = v.slice(at + 1);
      if (host.length === 0 || host.startsWith('.') || host.endsWith('.')) return false;
      const labels = host.split('.');
      if (labels.length < 2) return false;
      return labels.every((label) => label.length > 0 && !/[\s@]/.test(label));
    },
    'Must be a valid email address',
  );

/**
 * An invitation token as the link carries it: base64url, bounded. The server
 * compares a keyed hash of it, so the exact length is not a secret, only a bound.
 */
export const invitationTokenSchema = z
  .string()
  .min(1)
  .max(MAX_INVITATION_TOKEN_LENGTH)
  .regex(/^[A-Za-z0-9_-]+$/, 'Invalid invitation');

/**
 * A wrapper a request carries is either unbound (its plain IV field) or bound (the IV
 * inside its binding), never both and never neither: see `sentVaultKeyBindingSchema`.
 */
const newWrapperHasOneIv = (
  data: {
    newVaultKeyIv?: string | undefined;
    newVaultKeyBinding?: z.infer<typeof sentVaultKeyBindingSchema> | undefined;
  },
  ctx: z.RefinementCtx,
): void => {
  requireOneWrapperIv(ctx, 'newVaultKeyIv', data.newVaultKeyIv, data.newVaultKeyBinding);
};

export const registerSchema = z
  .object({
    email: emailSchema,
    authHash: z.string().min(1).max(100),
    encryptedVaultKey: z.string().min(1).max(200),
    vaultKeyIv: z.string().min(1).max(24).optional(),
    vaultKeyTag: z.string().min(1).max(32),
    vaultKeyBinding: sentVaultKeyBindingSchema.optional(),
    kdfIterations: z.number().int().min(500_000).max(10_000_000),
    kdfAlgorithm: z.literal('PBKDF2-SHA256'),
    encryptionVersion: z.number().int().min(1).max(ENCRYPTION_VERSION).default(ENCRYPTION_VERSION),
    // The invitation a registration presents on a server whose REGISTRATION_MODE is
    // `invite`. Optional because the other two modes ignore it, and base64url because
    // that is the only alphabet a minted token uses: anything else cannot be one, so
    // it is refused here rather than hashed and looked up.
    invitationToken: invitationTokenSchema.optional(),
  })
  .superRefine((data, ctx) => {
    requireOneWrapperIv(ctx, 'vaultKeyIv', data.vaultKeyIv, data.vaultKeyBinding);
  });

export const loginSchema = z.object({
  email: emailSchema,
  authHash: z.string().min(1).max(100),
  // Opt-in "remember me on this device". It extends the refresh-token horizon to
  // REFRESH_TOKEN_REMEMBER_DAYS and, for a 2FA account, lets the device skip the
  // 2FA step on future logins. It is carried into the SIGNED 2FA temp token so the
  // 2FA step reads it from the verified token rather than a client-supplied field
  // (login2faSchema deliberately has no rememberMe). Defaults to false, so an
  // absent field reproduces today's standard-session behaviour exactly.
  rememberMe: z.boolean().default(false),
  vaultKeyFormat: vaultKeyFormatSchema,
  deviceInfo: z
    .object({
      userAgent: z.string().max(512).default(''),
      fingerprint: z.string().max(128).default(''),
    })
    .optional(),
});

export const login2faSchema = z.object({
  tempToken: z.string().min(1).max(2000),
  code: z
    .string()
    .min(6)
    .max(16)
    .refine((val) => /^[a-zA-Z0-9]+$/.test(val), {
      message: 'Code must contain only alphanumeric characters',
    }),
  vaultKeyFormat: vaultKeyFormatSchema,
  deviceInfo: z
    .object({
      userAgent: z.string().max(512).default(''),
      fingerprint: z.string().max(128).default(''),
    })
    .optional(),
});

export const forgotPasswordSchema = z.object({
  email: emailSchema,
});

export const resetPasswordSchema = z
  .object({
    token: z.string().min(1).max(2000),
    email: emailSchema,
    newAuthHash: z.string().min(1).max(100),
    newEncryptedVaultKey: z.string().min(1).max(200),
    newVaultKeyIv: z.string().min(1).max(24).optional(),
    newVaultKeyTag: z.string().min(1).max(32),
    newVaultKeyBinding: sentVaultKeyBindingSchema.optional(),
  })
  .superRefine(newWrapperHasOneIv);

export const verifyEmailSchema = z.object({
  token: z.string().min(1).max(2000),
});

export const changePasswordSchema = z
  .object({
    currentAuthHash: z.string().min(1).max(100),
    newAuthHash: z.string().min(1).max(100),
    newEncryptedVaultKey: z.string().min(1).max(200),
    newVaultKeyIv: z.string().min(1).max(24).optional(),
    newVaultKeyTag: z.string().min(1).max(32),
    newVaultKeyBinding: sentVaultKeyBindingSchema.optional(),
    // The generation this new wrapper supersedes — the one the session believes
    // the account is on. A change of master password rewraps the vault key ITSELF,
    // so a wrapper built from a key a rotation has already replaced overwrites the
    // only copy of the live one and costs the whole vault. `resetPasswordSchema`
    // deliberately carries no version: a reset MINTS a fresh vault key and accepts
    // that everything under the old one is gone, so there is no generation to
    // supersede. See `optionalVaultKeyVersionSchema`.
    vaultKeyVersion: optionalVaultKeyVersionSchema,
    /**
     * The INTERRUPTED rotation's vault key, re-wrapped under the new MEK.
     *
     * A crashed sequential rotation leaves a second key on the account:
     * `User.pendingEncryptedVaultKey`, the key it was moving to, wrapped under the
     * master-encryption key in force at the time. Every row the rotation had
     * already re-sealed is readable only with THAT key, and nothing else anywhere
     * stores it — which is why login crash-recovery keeps it and `GET /user/profile`
     * reports it as `interruptedRotation`.
     *
     * A master-password change re-wraps the LIVE vault key under the new MEK. If it
     * leaves the pending wrapper alone, that wrapper is still sealed under a MEK
     * nobody can derive any more: "Finish Rotation" can never open it again and the
     * rows behind it are lost for good, silently, at the moment the password
     * changes. So the two wrappers move together or not at all.
     *
     * Optional on the wire because almost no account has one. The server refuses
     * the change when the account HAS a pending wrapper and the request does not
     * carry its replacement, and ignores a replacement offered for an account that
     * has none — it must never write a wrapper for a rotation that is not
     * outstanding, because that is what `bulkReEncrypt`'s outstanding-rotation
     * guard reads, and inventing one would block every future rotation.
     */
    newPendingEncryptedVaultKey: z.string().min(1).max(200).optional(),
    newPendingVaultKeyIv: z.string().min(1).max(24).optional(),
    newPendingVaultKeyTag: z.string().min(1).max(32).optional(),
    newPendingVaultKeyBinding: sentVaultKeyBindingSchema.optional(),
  })
  .superRefine((data, ctx) => {
    newWrapperHasOneIv(data, ctx);
    // Only BOTH places is refused here. A pending wrapper that is incomplete, its IV
    // included, is the handler's to refuse, with the remedy it names.
    if (data.newPendingVaultKeyBinding !== undefined && data.newPendingVaultKeyIv !== undefined) {
      requireOneWrapperIv(
        ctx,
        'newPendingVaultKeyIv',
        data.newPendingVaultKeyIv,
        data.newPendingVaultKeyBinding,
      );
    }
  });

export const unlockAccountSchema = z.object({
  token: z.string().min(1).max(2000),
});

export const verifyUnlockSchema = z.object({
  authHash: z.string().min(1).max(100),
  vaultKeyFormat: vaultKeyFormatSchema,
});

export const resendVerificationSchema = z.object({
  email: emailSchema,
});

/**
 * `POST /auth/invitations`: an inviting account mints an invitation for one
 * address. `authHash` is the master-password proof every operation that lets data
 * or access leave the account carries.
 */
export const createInvitationSchema = z.object({
  authHash: z.string().min(1).max(100),
  email: emailSchema,
});
