import { lazy, Suspense } from 'react';
import { loadVaultKeyFloor } from '../../lib/lazyVaultKeyFloor';
import type { VaultKeyRollbackError } from '../../services/auth/unlockFailures';

const RestoredServerOffer = lazy(async () => ({
  default: (await loadVaultKeyFloor()).RestoredServerOffer,
}));

interface RollbackOfferProps {
  /** What the last attempt was refused with, or `null`. */
  refusal: VaultKeyRollbackError | null;
  onAccepted: () => void;
}

/** What a refused sign-in or unlock offers under its error line, when there is anything. */
export function RollbackOffer({ refusal, onAccepted }: RollbackOfferProps) {
  if (!refusal?.accept) return null;
  return (
    <Suspense fallback={null}>
      <RestoredServerOffer accept={refusal.accept} onAccepted={onAccepted} />
    </Suspense>
  );
}
