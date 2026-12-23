/**
 * UI Zustand store.
 *
 * Manages theme preference, sidebar visibility, and the command palette.
 * The theme preference is persisted to localStorage. On every theme change,
 * the appropriate CSS class is applied to <html> so Tailwind's `dark:` variant
 * and any other theme selectors work correctly.
 */

import { isAxiosError } from 'axios';
import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { OfflineCacheErrorType } from '../services/offlineCache';
import { sessionEpoch } from '../lib/sessionEpoch';
import { staleVaultKeyVersion } from '../services/api/staleVaultKey';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/**
 * Why this tab signed itself out, when it was neither the user here nor an expired
 * session: `account-switched` when the browser's shared sign-in now belongs to another
 * account, `signed-out-elsewhere` when another tab of this account ended the session.
 */
export type SignedOutReason = 'account-switched' | 'signed-out-elsewhere';

type ThemeValue = 'light' | 'dark' | 'system';

interface UIState {
  theme: ThemeValue;
  sidebarOpen: boolean;
  sidebarCollapsed: boolean;
  commandPaletteOpen: boolean;
  /**
   * `null` while the offline cache is healthy; otherwise WHY it is not, so the
   * warning can say something the user can act on. A bare boolean was the
   * previous shape and it threw away the only part of the failure that differs
   * between "free some storage" and "your browser is blocking this".
   *
   * ONE slot, written by BOTH of `vaultStore`'s cache writes (items and folders),
   * last write wins. That is deliberate rather than unnoticed: every cause this
   * discriminant carries is a condition of the ORIGIN or of the one database both
   * writes share (quota, blocked site data, no IndexedDB at all, another tab
   * holding it on a different version), and both writes go through one
   * `openDatabase()` against that database, whose stores are created together, so
   * there is no steady state in which one succeeds and the other fails. The
   * reachable cost is a banner that clears one fetch early during a transient
   * failure and returns on the next write; the alternative is two banners for one
   * condition.
   */
  offlineCacheError: OfflineCacheErrorType | null;
  /**
   * The vault-key generation the SERVER last reported when it refused a write
   * from this session, or `null` while no such refusal has been seen.
   *
   * It is the number the server said it is on, never the number this session
   * holds. Whether the session is still stale is DERIVED by comparing the two —
   * see {@link isHoldingSupersededVaultKey} — so nothing has to remember to
   * clear this: a re-login or a rotation driven from this tab moves
   * `authStore.vaultKeyVersion` onto the same number and the notice goes away
   * on its own. A flag would have needed a clear at every one of those points,
   * and the one that got missed would leave a permanent "reload" banner in
   * front of a session that was perfectly healthy.
   *
   * Not persisted (`partialize` keeps theme and sidebar only): a reload or a lock
   * ends in an unlock that loads the account's live wrapper, so surviving one
   * would be exactly wrong. A live unlock also clears it outright.
   */
  staleVaultKeyVersion: number | null;
  /**
   * Whether this session found an INTERRUPTED vault-key rotation behind rows it
   * could not open: its key is the account's, but a crashed sequential rotation
   * left entries sealed under the key it was moving to, which only Settings,
   * Finish Rotation can carry across. Raised and cleared by `heldVaultKey.ts`
   * from the profile it reads; also cleared by a live unlock, by any profile the
   * Settings page stores that reports no interruption, by a committed rotation,
   * and by logout.
   * Not persisted: it describes what the last profile read said.
   */
  interruptedRotationNotice: boolean;
  /**
   * Whether this session found rows that no key the account stores opens, with
   * its own key proved to be the account's and no interrupted rotation to blame:
   * the entries a master password reset leaves behind. It shows the "Review" link
   * on the decryption banner, which leads to Settings, Unreadable entries. Raised by
   * `heldVaultKey.ts` and by a check that finds such rows; cleared by a clean
   * check, a live unlock and logout. Not persisted.
   */
  unreadableEntriesNotice: boolean;
  /**
   * Whether the first-run guide is on screen, or its code is still being fetched. The
   * release notes wait while it is, so two modals never open on top of each other; they
   * open once it closes, or once it turns out that it cannot be fetched. Not persisted:
   * it describes this page as it is now.
   */
  onboardingActive: boolean;
  /**
   * Set as this tab signs itself out, and taken by the sign-in page, which says it once
   * and clears it. Not persisted: it explains the page the person is looking at.
   */
  signedOutReason: SignedOutReason | null;

  setTheme: (theme: ThemeValue) => void;
  toggleSidebar: () => void;
  toggleSidebarCollapsed: () => void;
  toggleCommandPalette: () => void;
  setOfflineCacheError: (error: OfflineCacheErrorType | null) => void;
  setStaleVaultKeyVersion: (vaultKeyVersion: number | null) => void;
  setInterruptedRotationNotice: (shown: boolean) => void;
  setUnreadableEntriesNotice: (shown: boolean) => void;
  setOnboardingActive: (active: boolean) => void;
  setSignedOutReason: (reason: SignedOutReason | null) => void;
}

// ---------------------------------------------------------------------------
// Theme helpers
// ---------------------------------------------------------------------------

/**
 * Resolve the effective theme (light or dark) taking into account the
 * operating system preference when the user has chosen "system".
 *
 * Exported because the document sandbox needs the RESOLVED value and cannot
 * derive it: it is a separate document with an opaque origin, it is told the
 * theme over a message port, and it must not resolve `'system'` for itself in
 * some way this application would disagree with — a preview that disagreed with
 * the chrome around it would look broken rather than themed.
 */
export function resolveEffectiveTheme(theme: ThemeValue): 'light' | 'dark' {
  if (theme !== 'system') {
    return theme;
  }
  if (typeof window === 'undefined') {
    return 'light';
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

/**
 * Apply the resolved theme to the document root element by toggling the
 * `dark` class and setting a `data-theme` attribute.
 */
function applyThemeToDocument(theme: ThemeValue): void {
  if (typeof document === 'undefined') {
    return;
  }
  const effective = resolveEffectiveTheme(theme);
  const root = document.documentElement;

  if (effective === 'dark') {
    root.classList.add('dark');
  } else {
    root.classList.remove('dark');
  }
  root.setAttribute('data-theme', effective);
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

export const useUIStore = create<UIState>()(
  persist(
    (set) => ({
      theme: 'system',
      sidebarOpen: true,
      sidebarCollapsed: false,
      commandPaletteOpen: false,
      offlineCacheError: null,
      staleVaultKeyVersion: null,
      interruptedRotationNotice: false,
      unreadableEntriesNotice: false,
      onboardingActive: false,
      signedOutReason: null,

      setTheme: (theme: ThemeValue): void => {
        applyThemeToDocument(theme);
        set({ theme });
      },

      toggleSidebar: (): void => {
        set((state) => ({ sidebarOpen: !state.sidebarOpen }));
      },

      toggleSidebarCollapsed: (): void => {
        set((state) => ({ sidebarCollapsed: !state.sidebarCollapsed }));
      },

      toggleCommandPalette: (): void => {
        set((state) => ({ commandPaletteOpen: !state.commandPaletteOpen }));
      },

      setOfflineCacheError: (error: OfflineCacheErrorType | null): void => {
        set({ offlineCacheError: error });
      },

      setStaleVaultKeyVersion: (vaultKeyVersion: number | null): void => {
        set({ staleVaultKeyVersion: vaultKeyVersion });
      },

      setUnreadableEntriesNotice: (shown: boolean): void => {
        set({ unreadableEntriesNotice: shown });
      },
      setInterruptedRotationNotice: (shown: boolean): void => {
        set({ interruptedRotationNotice: shown });
      },

      setOnboardingActive: (active: boolean): void => {
        set({ onboardingActive: active });
      },

      setSignedOutReason: (reason: SignedOutReason | null): void => {
        set({ signedOutReason: reason });
      },
    }),
    {
      name: 'hvault-ui',
      partialize: (state) => ({
        theme: state.theme,
        sidebarCollapsed: state.sidebarCollapsed,
      }),
      onRehydrateStorage: () => {
        return (state) => {
          // Apply the persisted theme on initial load
          if (state) {
            applyThemeToDocument(state.theme);
          }
        };
      },
    },
  ),
);

// ---------------------------------------------------------------------------
// Listen for OS theme changes when user has selected "system"
// ---------------------------------------------------------------------------

if (typeof window !== 'undefined') {
  const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
  mediaQuery.addEventListener('change', () => {
    const { theme } = useUIStore.getState();
    if (theme === 'system') {
      applyThemeToDocument('system');
    }
  });
}

// ---------------------------------------------------------------------------
// The superseded-vault-key notice
// ---------------------------------------------------------------------------

/**
 * Records a write refused because this session's vault key has been superseded,
 * and reports whether that is what the rejection was.
 *
 * Called from the catch of every write that seals ciphertext under the vault
 * key. The rejection is RE-THROWN by those callers: this only notes the
 * condition for the application chrome, and a caller that swallowed the error
 * would be telling the user their change was saved when it was refused.
 *
 * ## What it must never do
 *
 * It must never adopt the number as this session's own generation, and it must
 * never trigger a re-read of the vault key. This application is built on the
 * premise that the server is untrusted, so a 409 carrying a number is the
 * server ASKING this session to move to a key it did not choose. Everything in
 * memory was decrypted under the current key, and re-deriving mid-session is a
 * decision about the whole session rather than about one save — which is the
 * same reason `documentsStore` uses its one rewrap key for a single completion
 * and throws it away. The remedy is therefore to start again from one consistent
 * starting point: signing in (the banner's button), or an unlock, which derives
 * the vault key from the live wrapper `verify-unlock` answers with. (A session
 * whose READS fail for this reason locks itself to that end; `heldVaultKey.ts`.)
 *
 * ## Whose refusal it is
 *
 * An answer can arrive after its session ended, and the number in it is then the
 * PREVIOUS account's. Signing out has already cleared this notice, so recording it
 * would put an undismissable "reload" over a session in which every save works.
 * `_hvEpoch` is the session a request was made in; an error that names none is the
 * current session's. A lock and an unlock are the same session: there the notice goes by
 * itself once the unlock brings back the version it names.
 *
 * Returns `true` when the rejection was this refusal, recorded or not, so a caller can
 * tell it apart from an ordinary failure without parsing the error twice.
 */
export function noteStaleVaultKey(error: unknown): boolean {
  const version = staleVaultKeyVersion(error);
  if (version === null) return false;
  const madeIn = isAxiosError(error) ? error.config?._hvEpoch : undefined;
  if (madeIn === undefined || madeIn === sessionEpoch()) {
    useUIStore.getState().setStaleVaultKeyVersion(version);
  }
  return true;
}

/**
 * Whether this session is still holding a vault key the account has replaced.
 *
 * `recorded` is what the server last said it was on; `current` is what this
 * session believes it holds (`authStore.vaultKeyVersion`). Equal means the
 * session has since caught up — by logging in again, or by driving a rotation
 * of its own — and there is nothing left to warn about.
 *
 * Exported rather than inlined into the layout so the notice's CONDITION is one
 * testable expression rather than a fragment of JSX.
 */
export function isHoldingSupersededVaultKey(recorded: number | null, current: number): boolean {
  return recorded !== null && recorded !== current;
}
