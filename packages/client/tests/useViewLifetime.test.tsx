import { describe, it, expect } from 'vitest';
import { renderHook } from '@testing-library/react';
import { StrictMode } from 'react';
import { useViewLifetime } from '../src/hooks/useViewLifetime';

describe('useViewLifetime', () => {
  it('is true only from the moment the view is on screen until it is gone', () => {
    const whileRendering: boolean[] = [];
    // StrictMode runs the effect, undoes it and runs it again.
    const { result, rerender, unmount } = renderHook(
      () => {
        const isShowing = useViewLifetime();
        whileRendering.push(isShowing());
        return isShowing;
      },
      { wrapper: StrictMode },
    );

    // A render React may still throw away is not a view anyone sees.
    expect(whileRendering[0]).toBe(false);
    expect(result.current()).toBe(true);
    rerender();
    expect(result.current()).toBe(true);
    unmount();
    expect(result.current()).toBe(false);
  });
});
