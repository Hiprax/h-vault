import { useEffect, useState } from 'react';
import {
  AUTO_LOCK_TIMEOUT_MINUTES,
  AUTO_LOCK_MIN_MINUTES,
  AUTO_LOCK_MAX_MINUTES,
  CLIPBOARD_CLEAR_SECONDS,
  LOCK_ON_HIDDEN_DEFAULT,
  LOCK_ON_HIDDEN_DELAY_MINUTES,
  DEFAULT_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  MAX_PASSWORD_CLASS_MINIMUM,
  type PasswordGenOptions,
} from '@hvault/shared';
import { getProfileApi } from '../services/api/userApi';
import { useAuthStore } from '../stores/authStore';

interface UserSettings {
  autoLockTimeout: number;
  lockOnHidden: boolean;
  lockOnHiddenDelay: number;
  clipboardClearTimeout: number;
  theme: string;
  /**
   * The generator policy this account last saved.
   *
   * Clamped on the way in, like every other value here. Nothing narrows these
   * on the wire, deliberately, so a stored policy can legitimately sit outside
   * the range the generator can work with, and the generator's own spec builder
   * clamps again. Two layers rather than one because the value is also read
   * before any fetch lands.
   */
  defaultPasswordOptions: PasswordGenOptions;
}

// Every default is the SHARED constant, never a literal repeated here. These
// values are also the server-side model defaults, so a divergence would mean the
// UI silently arms a different timer than the account is actually configured for
// until the profile fetch lands — and the fallbacks used to be hardcoded `15` and
// `30` in two client files with nothing asserting they tracked the source.
const DEFAULT_SETTINGS: UserSettings = {
  autoLockTimeout: AUTO_LOCK_TIMEOUT_MINUTES,
  lockOnHidden: LOCK_ON_HIDDEN_DEFAULT,
  lockOnHiddenDelay: LOCK_ON_HIDDEN_DELAY_MINUTES,
  clipboardClearTimeout: CLIPBOARD_CLEAR_SECONDS,
  theme: 'system',
  defaultPasswordOptions: {
    length: DEFAULT_PASSWORD_LENGTH,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
    excludeAmbiguous: false,
    minUppercase: 0,
    minLowercase: 0,
    // 1, matching what the server model has materialised on every account since
    // this subdocument existed. Zero here would silently disagree with storage.
    minNumbers: 1,
    minSymbols: 1,
  },
};

/** Keep a stored class minimum inside the range the generator can work with. */
function clampClassMinimum(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 0;
  return Math.min(MAX_PASSWORD_CLASS_MINIMUM, Math.round(value));
}

function clampGenOptions(raw: unknown): PasswordGenOptions {
  const fallback = DEFAULT_SETTINGS.defaultPasswordOptions;
  if (typeof raw !== 'object' || raw === null) return fallback;
  const value = raw as Partial<Record<keyof PasswordGenOptions, unknown>>;
  const bool = (key: keyof PasswordGenOptions, or: boolean): boolean =>
    typeof value[key] === 'boolean' ? value[key] : or;
  const length =
    typeof value.length === 'number' && Number.isFinite(value.length)
      ? Math.min(MAX_PASSWORD_LENGTH, Math.max(MIN_PASSWORD_LENGTH, Math.round(value.length)))
      : fallback.length;

  return {
    length,
    uppercase: bool('uppercase', true),
    lowercase: bool('lowercase', true),
    numbers: bool('numbers', true),
    symbols: bool('symbols', true),
    excludeAmbiguous: bool('excludeAmbiguous', false),
    minUppercase: clampClassMinimum(value.minUppercase),
    minLowercase: clampClassMinimum(value.minLowercase),
    minNumbers: value.minNumbers === undefined ? 1 : clampClassMinimum(value.minNumbers),
    minSymbols: value.minSymbols === undefined ? 1 : clampClassMinimum(value.minSymbols),
  };
}

/**
 * Keep a minutes value inside the bounds `updateSettingsSchema` enforces on the
 * way in, falling back to `fallback` for anything outside them.
 *
 * The wire is validated on write, so this should never fire — but these numbers
 * are multiplied into `setTimeout` deadlines, and the failure mode of a bad one is
 * silent rather than loud: `NaN` compares false against every deadline test, so an
 * auto-lock the user had configured would simply never fire. Clamping is the same
 * defence `clipboardClearTimeout` already carries, and for the same reason.
 */
function clampMinutes(value: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  if (value < AUTO_LOCK_MIN_MINUTES || value > AUTO_LOCK_MAX_MINUTES) return fallback;
  return value;
}

const SETTINGS_INVALIDATION_KEY = '__hv_settings_invalidated';

// Same-tab notification listeners
type SettingsListener = () => void;
const settingsListeners = new Set<SettingsListener>();

/** Told that {@link cachedSettings} has just been filled. */
const answerListeners = new Set<() => void>();

export function onSettingsInvalidated(listener: SettingsListener): () => void {
  settingsListeners.add(listener);
  return () => {
    settingsListeners.delete(listener);
  };
}

// User-scoped cache: keyed by user ID to prevent cross-user data leakage
// when switching accounts in the same browser session.
let cachedSettings: UserSettings | null = null;
let cachedForUserId: string | null = null;
// Another tab has saved since: the values above are the last ones known, and are read
// again. They are kept until then, because a read that fails must not put the DEFAULT
// auto-lock time in place of the shorter one this account may have asked for.
let outdated = false;
// In-flight request dedup: while a fetch is running, all consumers wait for its
// answer instead of each firing their own GET /profile. A single vault
// item detail renders many CopyFields (and a TotpDisplay), each calling this
// hook — without this guard they would all hit the API on a cold cache.
//
// It is also what makes an answer CURRENT: only the fetch on record may fill the
// cache, so whatever resets this also discards the answer still on its way.
let inFlight: Promise<void> | null = null;

/** Discard the answer still on its way, and have every mounted consumer ask again. */
function askAgain(): void {
  inFlight = null;
  for (const listener of settingsListeners) {
    listener();
  }
}

// Another tab changed the settings. ONE listener for the page rather than one per
// consumer: each of those would discard the fetch the one before it had just started,
// one request per consumer for a single change. It also hears a change made while this
// tab is locked and no consumer is mounted, so the unlock reads the new values.
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event) => {
    if (event.key !== SETTINGS_INVALIDATION_KEY) return;
    outdated = true;
    askAgain();
  });
}

/**
 * Returns the user's settings. Fetches from the API on first call
 * and caches the result for the session. Listens for invalidation signals —
 * same-tab (`clearSettingsCache()`, e.g. a SettingsPage save) and cross-tab
 * (the `storage` event) — and re-fetches on either, so every consumer
 * re-renders with the new value.
 *
 * The cache is scoped to the current user ID. When the authenticated
 * user changes (e.g., logout + login as a different user), the stale
 * cache is automatically discarded.
 */
export function useUserSettings(): UserSettings {
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated);
  const isLocked = useAuthStore((s) => s.isLocked);
  const userId = useAuthStore((s) => s.user?.userId ?? null);

  // Invalidate cache when the user changes (different user or logged out).
  // Also drop any in-flight fetch so the new user does not dedup against — and
  // receive — the previous user's settings.
  if (userId !== cachedForUserId) {
    cachedSettings = null;
    cachedForUserId = userId;
    inFlight = null;
  }

  const [settings, setSettings] = useState(cachedSettings ?? DEFAULT_SETTINGS);

  useEffect(() => {
    // Every answer reaches every mounted consumer, whichever of them asked: one whose
    // own request failed would otherwise keep the old values, and `useAutoLock` with
    // them, although a later request brought the account's.
    const adopt = () => {
      if (cachedSettings) setSettings(cachedSettings);
    };
    answerListeners.add(adopt);

    // `askAgain()` has already dropped the in-flight fetch before notifying us, so the
    // first consumer starts ONE new fetch and the rest share it. Without this
    // subscription an ALREADY-MOUNTED consumer would keep rendering the old value: the
    // cold-cache effect below does not re-run for it.
    const unsubscribe = onSettingsInvalidated(() => {
      // Read the auth state live rather than closing over it: `clearSettingsCache()`
      // notifies its listeners synchronously, and `logout()` calls it after it has
      // already nulled the session — a stale closure would fire a doomed GET /profile.
      const { isAuthenticated: authed, isLocked: locked } = useAuthStore.getState();
      if (authed && !locked) fetchSettings();
    });

    return () => {
      answerListeners.delete(adopt);
      unsubscribe();
    };
  }, []);

  useEffect(() => {
    if (!isAuthenticated || isLocked) return;
    // The answer to another component's request can land after this one rendered and
    // before it could listen.
    if (cachedSettings) setSettings(cachedSettings);
    if (!cachedSettings || outdated) fetchSettings();
    // `userId` because the reset above has discarded the previous id's fetch.
  }, [isAuthenticated, isLocked, userId]);

  return settings;
}

/** The account's settings as the server has them now, or `null` when it did not say. */
async function readSettings(): Promise<UserSettings | null> {
  try {
    const res = await getProfileApi();
    const result = res.data;
    if (!result.success) return null;
    const settings = result.data.settings;
    // Clamped, not merely read. These values arm REAL timers — the auto-lock
    // deadline and the clipboard erase — and they arrive over the wire, so a
    // malformed or hostile one must not be armed verbatim. `clampMinutes`
    // rejects NaN and out-of-range values by falling back to the shared
    // default, matching the bounds `updateSettingsSchema` enforces on write.
    // (Absent fields are already filled in server-side, in `getProfile`'s
    // `withSettingsDefaults`, so the declared types are honest here.)
    return {
      autoLockTimeout: clampMinutes(settings.autoLockTimeout, DEFAULT_SETTINGS.autoLockTimeout),
      lockOnHidden: settings.lockOnHidden,
      lockOnHiddenDelay: clampMinutes(
        settings.lockOnHiddenDelay,
        DEFAULT_SETTINGS.lockOnHiddenDelay,
      ),
      clipboardClearTimeout: settings.clipboardClearTimeout,
      theme: settings.theme,
      defaultPasswordOptions: clampGenOptions(settings.defaultPasswordOptions),
    };
  } catch {
    // Every consumer keeps what it has.
    return null;
  }
}

/**
 * Fetch settings from the API and populate the module-level cache.
 *
 * In-flight dedup: if a fetch is already running, no other is started, so
 * concurrent first-mount consumers (e.g. the many CopyFields in a vault item
 * detail) share a single GET /profile instead of each issuing their own. The
 * answer is handed to every mounted consumer.
 *
 * An answer counts only while its fetch is still the one on record. A sign-out, an
 * account switch or a save has replaced that record by then, and the answer belongs to
 * the previous account, or to the time before the save.
 */
function fetchSettings(): void {
  if (inFlight) return;

  const pending: Promise<void> = readSettings().then((settings) => {
    if (inFlight !== pending) return;
    inFlight = null;
    if (settings === null) return;
    cachedSettings = settings;
    outdated = false;
    for (const adopt of answerListeners) adopt();
  });
  inFlight = pending;
}

/**
 * Clear the cached settings and broadcast to other tabs so they re-fetch as
 * soon as they hear of it, or once unlocked (similar to CSRF invalidation).
 */
export function clearSettingsCache() {
  try {
    localStorage.setItem(SETTINGS_INVALIDATION_KEY, Date.now().toString());
  } catch {
    // localStorage may be unavailable — ignore
  }
  // This tab never receives its own `storage` event.
  cachedSettings = null;
  askAgain();
}
