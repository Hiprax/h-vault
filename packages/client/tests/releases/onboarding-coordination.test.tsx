/**
 * The first-run guide tells the shell while it is due, which is what makes "What's
 * new" wait for it instead of opening on top of it. Its code is fetched on demand, so
 * that has to hold before the guide is on screen, and to end if it never gets there.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { OnboardingGuide } from '../../src/components/layout/OnboardingGuide';
import { useUIStore } from '../../src/stores/uiStore';
import { loadBeforeTests } from '../support/loadBeforeTests';
import { held } from '../support/restoringSession';

const COMPLETED_KEY = 'hvault_onboarding_completed';
const DIALOG_MODULE = '../../src/components/layout/OnboardingGuideDialog';
const guide = { name: 'Welcome to H-Vault' };

const loadDialog = () => import('../../src/components/layout/OnboardingGuideDialog');

loadBeforeTests(loadDialog);

beforeEach(() => {
  localStorage.clear();
  useUIStore.setState({ onboardingActive: false });
});

afterEach(cleanup);

/** The guide of a page just opened, whose dialog code arrives as `load` says. */
async function guideWhoseCodeComes(load: () => Promise<unknown>) {
  vi.resetModules();
  vi.doMock(DIALOG_MODULE, load);
  const [layout, ui] = await Promise.all([
    import('../../src/components/layout/OnboardingGuide'),
    import('../../src/stores/uiStore'),
  ]);
  return { Guide: layout.OnboardingGuide, active: () => ui.useUIStore.getState().onboardingActive };
}

describe('OnboardingGuide and the release notes', () => {
  it('is reported active while it is showing, and inactive once closed', async () => {
    render(<OnboardingGuide />);
    expect(await screen.findByRole('dialog', guide)).toBeInTheDocument();
    expect(useUIStore.getState().onboardingActive).toBe(true);
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(useUIStore.getState().onboardingActive).toBe(false);
    expect(localStorage.getItem(COMPLETED_KEY)).toBe('true');
  });

  it('is never reported active once the guide was completed', () => {
    localStorage.setItem(COMPLETED_KEY, 'true');
    render(<OnboardingGuide />);
    expect(useUIStore.getState().onboardingActive).toBe(false);
  });

  it('is reported inactive when the shell unmounts it mid-way', async () => {
    const view = render(<OnboardingGuide />);
    expect(await screen.findByRole('dialog', guide)).toBeInTheDocument();
    expect(useUIStore.getState().onboardingActive).toBe(true);
    view.unmount();
    expect(useUIStore.getState().onboardingActive).toBe(false);
  });

  describe('with the guide’s code still to come', () => {
    afterEach(async () => {
      vi.doUnmock(DIALOG_MODULE);
      vi.resetModules();
      vi.restoreAllMocks();
      // The reset forgot the dialog loaded above, and the order of the tests is
      // shuffled: without this, a test outside this block could wait for it on a clock.
      await loadDialog();
    });

    it('is reported active before the guide is on screen', async () => {
      const code = held<unknown>();
      const { Guide, active } = await guideWhoseCodeComes(() => code.promise);
      // Read before anything waits for it on a clock; only its arrival is left to come.
      const dialog = await vi.importActual(DIALOG_MODULE);

      render(<Guide />);
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(active()).toBe(true);

      code.resolve(dialog);
      expect(await screen.findByRole('dialog', guide)).toBeInTheDocument();
      expect(active()).toBe(true);
    });

    it('is reported inactive when the shell unmounts it before its code arrives', async () => {
      const { Guide, active } = await guideWhoseCodeComes(() => new Promise(() => undefined));

      const view = render(<Guide />);
      expect(active()).toBe(true);
      view.unmount();
      expect(active()).toBe(false);
      expect(localStorage.getItem(COMPLETED_KEY)).toBeNull();
    });

    it('stops holding the release notes back when it cannot be fetched, and is offered again', async () => {
      // React and the error boundary both report the failed load.
      vi.spyOn(console, 'error').mockImplementation(() => undefined);
      const { Guide, active } = await guideWhoseCodeComes(() =>
        Promise.reject(new Error('chunk failed')),
      );

      render(
        <>
          <p>The rest of the page</p>
          <Guide />
        </>,
      );
      expect(active()).toBe(true);

      await waitFor(() => {
        expect(active()).toBe(false);
      });
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(screen.getByText('The rest of the page')).toBeInTheDocument();
      expect(localStorage.getItem(COMPLETED_KEY)).toBeNull();
    });
  });
});
