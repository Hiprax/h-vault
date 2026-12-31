/**
 * The request schemas of release 0.23.2 that carry a wrapped vault key, copied
 * from that tag (`git show v0.23.2:packages/shared/src/schemas/{auth,vault,document}.ts`)
 * with every bound written as the number it had there.
 *
 * They stand for a server of that release in a rolling restart, or after a
 * downgrade, while browsers already run a newer app. Such a server drops a field
 * it does not know, so what matters is what it does with a wrapper in the newer
 * form: it must REFUSE it, never store it without the binding it was sealed with.
 *
 * Recorded, never updated: a change made here to follow the current schemas would
 * make the comparison one of a schema with itself.
 */
import { z } from '../../src/zod.js';

const objectId = z
  .string()
  .regex(/^[0-9a-fA-F]{24}$/, 'Invalid ObjectId')
  .transform((v) => v.toLowerCase());
const vaultKeyVersion = z.number().int().min(0).optional();
const iv = z.string().min(1).max(24);
const tag = z.string().min(1).max(32);
const authHash = z.string().min(1).max(100);
const wrappedKey = z.string().min(1).max(200);
const name = z.string().min(1).max(1_000);
const data = z.string().min(1).max(500_000);

const email = z
  .email()
  .max(254)
  .toLowerCase()
  .trim()
  .refine((v) => {
    const at = v.lastIndexOf('@');
    if (at === -1) return false;
    const host = v.slice(at + 1);
    if (host.length === 0 || host.startsWith('.') || host.endsWith('.')) return false;
    const labels = host.split('.');
    if (labels.length < 2) return false;
    return labels.every((label) => label.length > 0 && !/[\s@]/.test(label));
  }, 'Must be a valid email address');

export const register0232 = z.object({
  email,
  authHash,
  encryptedVaultKey: wrappedKey,
  vaultKeyIv: iv,
  vaultKeyTag: tag,
  kdfIterations: z.number().int().min(500_000).max(10_000_000),
  kdfAlgorithm: z.literal('PBKDF2-SHA256'),
  encryptionVersion: z.number().int().min(1).max(1).default(1),
  invitationToken: z
    .string()
    .min(1)
    .max(128)
    .regex(/^[A-Za-z0-9_-]+$/, 'Invalid invitation')
    .optional(),
});

export const resetPassword0232 = z.object({
  token: z.string().min(1).max(2000),
  email,
  newAuthHash: authHash,
  newEncryptedVaultKey: wrappedKey,
  newVaultKeyIv: iv,
  newVaultKeyTag: tag,
});

export const changePassword0232 = z.object({
  currentAuthHash: authHash,
  newAuthHash: authHash,
  newEncryptedVaultKey: wrappedKey,
  newVaultKeyIv: iv,
  newVaultKeyTag: tag,
  vaultKeyVersion,
  newPendingEncryptedVaultKey: wrappedKey.optional(),
  newPendingVaultKeyIv: iv.optional(),
  newPendingVaultKeyTag: tag.optional(),
});

function refuseRepeatedIds(ctx: z.RefinementCtx, legs: Record<string, { id: string }[]>): void {
  for (const [leg, entries] of Object.entries(legs)) {
    if (new Set(entries.map((entry) => entry.id)).size !== entries.length) {
      ctx.addIssue({ code: 'custom', path: [leg], message: `${leg} contains duplicate ids` });
    }
  }
}

export const bulkReEncrypt0232 = z
  .object({
    authHash,
    idempotencyKey: z.uuid().optional(),
    items: z
      .array(
        z.object({
          id: objectId,
          encryptedName: name,
          nameIv: iv,
          nameTag: tag,
          encryptedData: data,
          dataIv: iv,
          dataTag: tag,
          passwordHistory: z
            .array(
              z.object({
                encryptedPassword: data,
                iv,
                tag,
                changedAt: z.iso.datetime({ offset: true }),
              }),
            )
            .max(10)
            .optional(),
          priorNameIv: iv.optional(),
          priorDataIv: iv.optional(),
        }),
      )
      .min(0)
      .max(10_000),
    folders: z
      .array(
        z.object({
          id: objectId,
          encryptedName: name,
          nameIv: iv,
          nameTag: tag,
          priorNameIv: iv.optional(),
        }),
      )
      .max(1000)
      .optional()
      .default([]),
    documents: z
      .array(
        z.object({
          id: objectId,
          encryptedDek: z.string().min(1).max(200),
          dekIv: iv,
          dekTag: tag,
        }),
      )
      .max(5_003)
      .optional()
      .default([]),
    newEncryptedVaultKey: wrappedKey,
    newVaultKeyIv: iv,
    newVaultKeyTag: tag,
    discardPendingVaultKey: z.boolean().optional(),
    reseal: z.boolean().optional(),
    vaultFieldFormat: z.literal(2).optional(),
    vaultKeyVersion,
  })
  .superRefine((body, ctx) => {
    if (body.reseal === true && body.vaultKeyVersion === undefined) {
      ctx.addIssue({ code: 'custom', path: ['vaultKeyVersion'], message: 'required by a re-seal' });
    }
    if (body.reseal === true && body.idempotencyKey === undefined) {
      ctx.addIssue({ code: 'custom', path: ['idempotencyKey'], message: 'required by a re-seal' });
    }
    if (body.reseal === true && body.discardPendingVaultKey === true) {
      ctx.addIssue({
        code: 'custom',
        path: ['discardPendingVaultKey'],
        message: 'not in a re-seal',
      });
    }
    body.items.forEach((item, index) => {
      if ((item.priorNameIv === undefined) !== (item.priorDataIv === undefined)) {
        ctx.addIssue({ code: 'custom', path: ['items', index], message: 'one prior IV of two' });
      }
    });
    refuseRepeatedIds(ctx, {
      items: body.items,
      folders: body.folders,
      documents: body.documents,
    });
  });
