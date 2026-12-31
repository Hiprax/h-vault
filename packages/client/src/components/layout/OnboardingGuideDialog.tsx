import { useRef, useState } from 'react';
import { Shield, Lock, Clock, ArrowRight, X, KeyRound } from 'lucide-react';
import { useInlineDialog } from '../ui/Dialog';

interface Step {
  title: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
}

const steps: Step[] = [
  {
    title: 'Welcome to H-Vault',
    description:
      'H-Vault is a secure password manager designed to keep your credentials, notes, and sensitive data safe. Let us walk you through the key concepts.',
    icon: Shield,
  },
  {
    title: 'Zero-Knowledge Architecture',
    description:
      'Your entries are encrypted and decrypted entirely on your device. The server never sees your master password, nor the names and contents of your entries in readable form. Someone who copies its database cannot read them without your master password, or your backup password if you have set up encrypted backups.',
    icon: Lock,
  },
  {
    title: 'Your Master Password',
    description:
      'Your master password is the key to your vault, and it never leaves your device. If you lose it, your data cannot be recovered, unless you have already set up encrypted backups and still know the backup password. Choose a strong, memorable password and keep it safe.',
    icon: KeyRound,
  },
  {
    title: 'Auto-Lock Protection',
    description:
      'H-Vault automatically locks after a period of inactivity to protect your data. You can configure the timeout in Settings. You can also lock manually with Ctrl+L at any time.',
    icon: Clock,
  },
  {
    title: "You're All Set!",
    description:
      'Start by creating your first vault item. Use the "+" button or press Ctrl+N to add passwords, secure notes, cards, identities, or secrets. Use Ctrl+K to quickly search your vault.',
    icon: ArrowRight,
  },
];

/**
 * The first-run guide itself. Loaded on demand by `OnboardingGuide`, which decides
 * whether it is shown at all; `onClose` is every way out of it, finishing included.
 */
export default function OnboardingGuideDialog({ onClose }: { onClose: () => void }) {
  const [currentStep, setCurrentStep] = useState(0);
  const dialogRef = useRef<HTMLDivElement>(null);

  useInlineDialog(dialogRef, true, onClose);

  const handleNext = () => {
    if (currentStep < steps.length - 1) {
      setCurrentStep((s) => s + 1);
    } else {
      onClose();
    }
  };

  const handleBack = () => {
    if (currentStep > 0) {
      setCurrentStep((s) => s - 1);
    }
  };

  const step = steps[currentStep] ?? steps[0];
  if (!step) return null;
  const Icon = step.icon;
  const isLast = currentStep === steps.length - 1;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="w-full max-w-md rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-6 shadow-lg"
        role="dialog"
        aria-modal="true"
        aria-label="Welcome to H-Vault"
      >
        {/* Close button */}
        <div className="flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))] transition-colors"
            aria-label="Close onboarding"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Icon + content */}
        <div className="flex flex-col items-center text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-full bg-[hsl(var(--primary)/0.1)]">
            <Icon className="h-7 w-7 text-[hsl(var(--primary))]" />
          </div>
          <h2 className="mt-4 text-lg font-semibold text-[hsl(var(--card-foreground))]">
            {step.title}
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-[hsl(var(--muted-foreground))]">
            {step.description}
          </p>
        </div>

        {/* Step indicator */}
        <div className="mt-6 flex items-center justify-center gap-1.5">
          {steps.map((_, i) => (
            <div
              key={i}
              className={`h-1.5 rounded-full transition-all ${
                i === currentStep ? 'w-6 bg-[hsl(var(--primary))]' : 'w-1.5 bg-[hsl(var(--muted))]'
              }`}
            />
          ))}
        </div>

        {/* Navigation */}
        <div className="mt-6 flex items-center justify-between">
          <button
            type="button"
            onClick={handleBack}
            disabled={currentStep === 0}
            className="rounded-md px-4 py-2 text-sm font-medium text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))] transition-colors disabled:opacity-0"
          >
            Back
          </button>
          <button
            type="button"
            onClick={handleNext}
            className="inline-flex items-center gap-2 rounded-md bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 transition-opacity"
          >
            {isLast ? 'Get Started' : 'Next'}
            {!isLast && <ArrowRight className="h-4 w-4" />}
          </button>
        </div>
      </div>
    </div>
  );
}
