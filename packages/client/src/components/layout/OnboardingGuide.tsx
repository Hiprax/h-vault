import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { useUIStore } from '../../stores/uiStore';
import { ErrorBoundary } from './ErrorBoundary';

const OnboardingGuideDialog = lazy(() => import('./OnboardingGuideDialog'));

const ONBOARDING_KEY = 'hvault_onboarding_completed';

/**
 * What a failed load of the guide leaves behind: nothing on screen, and nothing
 * waiting for it. The guide is NOT recorded as completed, because it was never
 * shown, so it is offered again once the page is reloaded.
 */
function GuideLoadFailed({ onFailed }: { onFailed: () => void }) {
  useEffect(onFailed, [onFailed]);
  return null;
}

/**
 * Shows the first-run guide to a browser that has not finished it yet.
 *
 * Only this decision is in the initial payload. The guide is seen once per browser,
 * so the guide and the dialog code it needs are fetched when it is due.
 */
export function OnboardingGuide() {
  const [visible, setVisible] = useState(false);

  const handleClose = useCallback(() => {
    localStorage.setItem(ONBOARDING_KEY, 'true');
    setVisible(false);
  }, []);

  const handleLoadFailed = useCallback(() => {
    setVisible(false);
  }, []);

  useEffect(() => {
    const completed = localStorage.getItem(ONBOARDING_KEY);
    if (!completed) {
      setVisible(true);
    }
  }, []);

  // Tell the rest of the shell while the guide is due, from before its code has
  // arrived, so the release notes wait for it instead of opening on top of it.
  useEffect(() => {
    useUIStore.getState().setOnboardingActive(visible);
    return () => {
      useUIStore.getState().setOnboardingActive(false);
    };
  }, [visible]);

  if (!visible) return null;

  return (
    <ErrorBoundary fallback={<GuideLoadFailed onFailed={handleLoadFailed} />}>
      <Suspense fallback={null}>
        <OnboardingGuideDialog onClose={handleClose} />
      </Suspense>
    </ErrorBoundary>
  );
}
