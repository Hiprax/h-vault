import { useState } from 'react';
import { Button } from '../ui/Button';

/** Outside the component, so that it runs when the line appears and never again. */
const focusOnArrival = (line: HTMLElement | null): void => {
  line?.focus();
};

interface RestoredServerOfferProps {
  /** Takes the vault key the server presents for the newest one, on this device. */
  accept: () => Promise<void>;
  /** Once that is done: the refusal it answered no longer applies. */
  onAccepted: () => void;
}

/**
 * The way back into a vault whose server was restored from an earlier backup.
 *
 * Only the person at this device can take it, and only here: the server can neither
 * trigger it nor fill it in, because a server that lies would. So it asks first, and says
 * what a "yes" gives up.
 */
export function RestoredServerOffer({ accept, onAccepted }: RestoredServerOfferProps) {
  const [step, setStep] = useState<'offered' | 'asking' | 'backed-out' | 'accepted'>('offered');
  const [busy, setBusy] = useState(false);

  if (step === 'accepted') {
    return (
      // The button that had the focus is gone; this says what to do next.
      <p
        ref={focusOnArrival}
        tabIndex={-1}
        role="status"
        className="text-sm text-[hsl(var(--foreground))]"
      >
        Confirmed. Enter your master password again to open the restored vault.
      </p>
    );
  }

  if (step !== 'asking') {
    return (
      <Button
        type="button"
        variant="outline"
        className="w-full"
        // The button that had the focus is gone when somebody backs out.
        autoFocus={step === 'backed-out'}
        onClick={() => {
          setStep('asking');
        }}
      >
        My server was restored from a backup
      </Button>
    );
  }

  const confirm = async (): Promise<void> => {
    setBusy(true);
    await accept();
    setStep('accepted');
    onAccepted();
  };

  return (
    <div
      role="group"
      aria-labelledby="restored-server-question"
      aria-describedby="restored-server-warning"
      className="space-y-3 rounded-md border border-[hsl(var(--input))] p-4 text-sm text-[hsl(var(--foreground))]"
    >
      <p id="restored-server-question" className="font-medium">
        Was your server really restored from an earlier backup?
      </p>
      <p id="restored-server-warning">
        Confirm only if you did this, or the person who runs the server told you so. This device
        then accepts the older vault, without what was saved after that backup. If nobody restored
        anything, do not confirm: the server may be showing you an old copy.
      </p>
      <div className="flex gap-2">
        <Button type="button" variant="outline" loading={busy} onClick={() => void confirm()}>
          Yes, it was restored
        </Button>
        <Button
          type="button"
          autoFocus
          disabled={busy}
          onClick={() => {
            setStep('backed-out');
          }}
        >
          Cancel
        </Button>
      </div>
    </div>
  );
}
