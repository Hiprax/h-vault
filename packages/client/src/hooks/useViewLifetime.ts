import { useCallback, useLayoutEffect, useRef } from 'react';

/**
 * Whether the view that called this is still on screen, asked at the moment a
 * slow request finishes.
 *
 * A delete or a restore that ends by moving to the list must not do so when the
 * reader has already gone somewhere else. Call this in the component that stands
 * for the whole view of ONE item, keyed by its id, and above the lookup of that
 * item: a delete can take the item out of the store before its request handler
 * goes on (a permanent one always does), so anything rendered only while the
 * item exists may be gone by then, and would call an ordinary delete "left".
 *
 * A LAYOUT effect, because it is undone within the commit that replaces the view.
 * Router navigations are transitions, and a passive effect may be undone later
 * than the new screen appears. Set in the effect body rather than as the ref's
 * initial value, so an effect that is run, undone and run again ends up true.
 */
export function useViewLifetime(): () => boolean {
  const showing = useRef(false);
  useLayoutEffect(() => {
    showing.current = true;
    return () => {
      showing.current = false;
    };
  }, []);
  return useCallback(() => showing.current, []);
}
