import { Router } from 'express';
import { authenticate } from '../middleware/auth.js';
import { validate } from '../middleware/validate.js';
import {
  heavyOpLimiter,
  breachCheckLimiter,
  breachBatchLimiter,
  passwordVerifyLimiter,
  importLimiter,
} from '../middleware/rateLimiter.js';
import {
  holdHeavyResponseSlot,
  holdingHeavyResponseSlot,
} from '../middleware/heavyResponseAdmission.js';
import {
  holdAccountBodySlot,
  holdingAccountBodySlot,
  parseAccountJsonBody,
} from '../middleware/accountBodyAdmission.js';
import { sanitizeRequestBody } from '../middleware/sanitizeBody.js';
import {
  checkBreachSchema,
  checkBreachBatchSchema,
  exportSchema,
  importSchema,
} from '@hvault/shared';
import {
  checkPasswordBreach,
  checkPasswordBreachBatch,
  exportVault,
  importVault,
} from '../controllers/toolsController.js';

const router = Router();

// All tools routes require authentication
router.use(authenticate);

router.post(
  '/check-password-breach',
  breachCheckLimiter,
  validate(checkBreachSchema, 'body'),
  checkPasswordBreach,
);
router.post(
  '/check-password-breach/batch',
  breachBatchLimiter,
  validate(checkBreachBatchSchema, 'body'),
  checkPasswordBreachBatch,
);
// A heavy response like the backup download: one slot after the limiters and the
// validation, kept until the response has closed and the handler has settled.
router.post(
  '/export',
  heavyOpLimiter,
  passwordVerifyLimiter,
  holdHeavyResponseSlot,
  validate(exportSchema, 'body'),
  holdingHeavyResponseSlot(exportVault),
);
// A batch may be up to 2 MB, so it is parsed here, after the limiter and an admission
// slot (`middleware/accountBodyAdmission.ts`), never by the default parser.
router.post(
  '/import',
  importLimiter,
  holdAccountBodySlot,
  parseAccountJsonBody,
  sanitizeRequestBody,
  validate(importSchema, 'body'),
  holdingAccountBodySlot(importVault),
);

export default router;
