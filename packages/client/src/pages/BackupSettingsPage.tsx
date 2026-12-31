import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useNavigate } from 'react-router';
import { isAxiosError } from 'axios';
import type zxcvbnType from 'zxcvbn';
import { getZxcvbn } from '../lib/lazyZxcvbn';
import {
  ArrowLeft,
  Download,
  Upload,
  Clock,
  Mail,
  Shield,
  Play,
  History,
  CheckCircle,
  XCircle,
  Loader2,
  Key,
  Plus,
  X,
  Database,
} from 'lucide-react';
import { cn, getApiErrorMessage } from '../lib/utils';
import { downloadText } from '../lib/download';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '../components/ui/Card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../components/ui/Dialog';
import { useToast } from '../components/ui/Toast';
import { useBeforeUnloadWarning } from '../hooks/useBeforeUnloadWarning';
import { getProfileApi } from '../services/api/userApi';
import { api } from '../services/api/client';
import {
  downloadBackupApi,
  getBackupHistoryApi,
  updateBackupRecipientsApi,
} from '../services/api/backupApi';
import { Pagination } from '../components/ui/Pagination';
import { liveWrapperOf, openRawVaultKey } from '../services/crypto/accountVaultKey';
import { cryptoService } from '../services/crypto/cryptoService';
import { useAuthStore } from '../stores/authStore';
import { noteStaleVaultKey } from '../stores/uiStore';
import { loadVaultKeyFloor } from '../lib/lazyVaultKeyFloor';
import { judgeHeldKey } from '../lib/masterPasswordProof';
import { isVaultKeyRefusal } from '../services/auth/unlockFailures';
import { resolveBackupSignature, type BackupSignatureVerdict } from '../lib/backupSignature';
import { SessionOwnershipError, isSessionOwnershipError } from '../lib/sessionOwnership';
import {
  completeBwkWrapper,
  hasBackupKeyCopy,
  sameBwkWrapper,
  unwrapBwk,
  type BwkWrapper,
} from '../services/crypto/backupKeyCopy';
import { MAX_BACKUP_EMAILS } from '@hvault/shared';
import type {
  IBackupLogEntry,
  IBackupRecipient,
  IRestoreBackupResponse,
  VaultKeyBinding,
} from '@hvault/shared';
import { BackupOptionsGuide } from '../components/backup/BackupOptionsGuide';
import { BackupPasswordPrompt } from '../components/backup/BackupPasswordPrompt';
import {
  DocumentRestoreStatus,
  FULL_RESTORE_PAUSE_STATEMENT,
  documentRestoreSummary,
  type DocumentRestoreState,
} from '../components/backup/DocumentRestoreStatus';
import { FullBackupPanel } from '../components/backup/FullBackupPanel';
import { useDocumentsConfig } from '../hooks/useDocumentsConfig';
import { refreshInBackground } from '../lib/backgroundRefresh';
import {
  checkAccountKeys,
  checkFileKeys,
  type BackupKeyRefusal,
} from '../services/backup/backupFileKeys';
import { isFullBackupFile } from '../services/backup/fullBackupMagic';
import { loadFullBackupJob } from '../services/backup/loadFullBackupJob';
import {
  buildRestorePayload,
  isVaultBackup,
  type VaultBackupContents,
} from '../services/backup/vaultRestorePayload';
import {
  openRestoreFolders,
  openRestoreItems,
  type OpenedItemFields,
  type RestoreKeyCandidate,
  type RestoreRow,
} from '../services/backup/openRestoreRows';
import type { OpenedFullBackup } from '../services/backup/fullBackupFormat';
import { documentsMutationGeneration } from '../stores/documentsStore';
import { useVaultStore } from '../stores/vaultStore';

/** A backup key change refused here, because this tab's vault key predates a reset. */
const KEY_FROM_BEFORE_RESET_MESSAGE =
  'This tab still holds the vault key from before a password reset, so nothing was changed. Sign out, sign in again, then try again.';

/**
 * This tab's vault key sealed under `bwk`: the copy a restore into another account
 * opens, with the version of the key it holds. Throws, so that nothing is sent, when
 * there is no key to copy, when the account cannot be read, or when the account has
 * another key now.
 *
 * `mek` comes from the master password just typed, not from the session: a password
 * changed elsewhere leaves the session's behind but keeps the vault key. A wrong
 * password, which opens nothing, and a rotation made elsewhere are left to the server,
 * which refuses both. A reset is the case it cannot see, since that replaces the key and
 * leaves the version alone.
 *
 * Key and version come from ONE `getState()`: the version names the key the copy is made
 * from, and a pair taken from two reads could name a combination that never existed.
 */
async function sealHeldKeyForBackup(
  bwk: ArrayBuffer,
  mek: CryptoKey,
  email: string,
): Promise<{
  copy: { encrypted: string; iv: string; tag: string };
  vaultKeyVersion: number;
}> {
  const { vaultKey, vaultKeyVersion } = useAuthStore.getState();
  if (!vaultKey) throw new Error('Vault is locked');
  const floor = await loadVaultKeyFloor();
  const { verdict } = await floor.lookTwice(
    async () => {
      const { data: account } = await getProfileApi();
      if (!account.success) throw new Error('The account could not be read');
      return account.data;
    },
    (account) => judgeHeldKey(vaultKey, vaultKeyVersion, account, mek, email),
  );
  if (verdict === 'replaced') throw new Error(KEY_FROM_BEFORE_RESET_MESSAGE);
  return { copy: await cryptoService.encryptVaultKeyWithBWK(vaultKey, bwk), vaultKeyVersion };
}

/**
 * A vault key a backup carries, or `null` when it does not open. Whether it IS the live
 * key is decided once, here, from its raw bytes, which are zeroed on every way out.
 */
async function backupKeyCandidate(
  source: RestoreKeyCandidate['source'],
  open: () => Promise<ArrayBuffer>,
  liveKey: CryptoKey,
): Promise<RestoreKeyCandidate | null> {
  try {
    const raw = await open();
    try {
      const key = await cryptoService.importVaultKey(raw);
      return { source, key, isLive: await cryptoService.vaultKeyEqualsRaw(liveKey, raw) };
    } finally {
      cryptoService.clearKey(raw);
    }
  } catch {
    return null;
  }
}

/**
 * The keys a restore tries on each row, in order: what the file's master-key wrapper
 * holds, what its backup copy holds, then the live key. A key that is the live one is
 * listed once, wherever it was found first.
 */
function restoreCandidates(
  masterKey: RestoreKeyCandidate | null,
  copyKey: RestoreKeyCandidate | null,
  liveKey: CryptoKey,
): RestoreKeyCandidate[] {
  const candidates: RestoreKeyCandidate[] = [];
  const live: RestoreKeyCandidate = { source: 'live', key: liveKey, isLive: true };
  for (const candidate of [masterKey, copyKey, live]) {
    if (candidate === null) continue;
    if (candidate.isLive && candidates.some((earlier) => earlier.isLive)) continue;
    candidates.push(candidate);
  }
  return candidates;
}

/**
 * Seal a restored item under this account's key, unbound: the server may store it under
 * a fresh id. The row is written only once both fields are sealed, so a failure leaves
 * it whole for the caller to drop.
 */
async function resealRestoredItem(
  item: Record<string, unknown>,
  fields: OpenedItemFields,
  liveKey: CryptoKey,
): Promise<void> {
  const data = await cryptoService.encryptData(fields.data, liveKey);
  const name = await cryptoService.encryptData(fields.name, liveKey);
  item.encryptedData = data.encrypted;
  item.dataIv = data.iv;
  item.dataTag = data.tag;
  item.encryptedName = name.encrypted;
  item.nameIv = name.iv;
  item.nameTag = name.tag;
  if (fields.history === null) return;
  const history: Record<string, unknown>[] = [];
  for (const { password, changedAt } of fields.history) {
    try {
      const sealed = await cryptoService.encryptData(password, liveKey);
      history.push({
        encryptedPassword: sealed.encrypted,
        iv: sealed.iv,
        tag: sealed.tag,
        changedAt,
      });
    } catch {
      // One previous password must not drop the whole item: only it is left out.
    }
  }
  item.passwordHistory = history;
}

/** {@link resealRestoredItem} for a folder, whose one sealed field is its name. */
async function resealRestoredFolder(
  folder: Record<string, unknown>,
  name: string,
  liveKey: CryptoKey,
): Promise<void> {
  const sealed = await cryptoService.encryptData(name, liveKey);
  folder.encryptedName = sealed.encrypted;
  folder.nameIv = sealed.iv;
  folder.nameTag = sealed.tag;
}

/**
 * The rows to send, sealed again where they must be, and how many were dropped: those no
 * key opened, and one whose sealing failed. A backup restores what it can.
 */
async function restorableRows<Fields>(
  rows: AsyncIterable<RestoreRow<Fields>>,
  reseal: (row: Record<string, unknown>, fields: Fields) => Promise<void>,
): Promise<{ kept: Record<string, unknown>[]; dropped: number }> {
  const kept: Record<string, unknown>[] = [];
  let dropped = 0;
  for await (const { row, opened } of rows) {
    if (opened === null) {
      dropped += 1;
      continue;
    }
    try {
      if (opened.reseal !== null) await reseal(row, opened.reseal);
      kept.push(row);
    } catch {
      dropped += 1;
    }
  }
  return { kept, dropped };
}

/** The session a restore or a download was started from: who it is for, and its keys. */
interface OwnerSession {
  userId: string | undefined;
  email: string | undefined;
  vaultKey: CryptoKey | null;
  mek: CryptoKey | null;
  vaultKeyVersion: number;
  generation: number;
}

/**
 * Read the session in ONE snapshot: the generation names the key every row is sealed
 * under, and a pair taken from two could name a combination that never existed.
 */
function captureOwnerSession(): OwnerSession {
  const { user, vaultKey, mek, vaultKeyVersion } = useAuthStore.getState();
  return {
    userId: user?.userId,
    email: user?.email,
    vaultKey,
    mek,
    vaultKeyVersion,
    generation: documentsMutationGeneration(),
  };
}

/**
 * Whether the session that started the work is still the one on screen.
 *
 * The documents store's generation is what says so first: only a lock and a sign-out
 * move it, and a sign-out moves it BEFORE the request it waits for, while the vault key
 * and the user id are dropped only after it.
 */
function isSameSession(session: OwnerSession): boolean {
  return (
    session.generation === documentsMutationGeneration() &&
    session.userId === useAuthStore.getState().user?.userId
  );
}

/** The same session, still holding the very key the restore was started under. */
function stillOwnsRestore(session: OwnerSession): boolean {
  return isSameSession(session) && session.vaultKey === useAuthStore.getState().vaultKey;
}

const MIN_BACKUP_PASSWORD_SCORE = 3;

/** Why a restore needs an answer before it runs. */
type UnverifiedRestoreReason = Extract<BackupSignatureVerdict, { kind: 'unconfirmed' }>['reason'];

const strengthLabels: Record<number, string> = {
  0: 'Very weak',
  1: 'Weak',
  2: 'Fair',
  3: 'Strong',
  4: 'Very strong',
};

const strengthColors: Record<number, string> = {
  0: 'bg-red-500',
  1: 'bg-orange-500',
  2: 'bg-yellow-500',
  3: 'bg-green-500',
  4: 'bg-emerald-500',
};

/**
 * Rows per page in the history card.
 *
 * Deliberately smaller than the server's own default of 20: this is a Card inside
 * a settings page that already scrolls a long way, and thirty rows made it about
 * two thousand pixels tall — which is the complaint that started this. Ten is a
 * screenful. The server's default is a decision about an API with no client; this
 * is a decision about a card.
 */
const HISTORY_PAGE_SIZE = 10;

/**
 * How a recipient address on the list stands, in words and a colour. An address
 * typed in but not saved yet has no server state at all.
 */
function recipientStatus(
  email: string,
  recipients: readonly IBackupRecipient[],
): { label: string; className: string } {
  const recipient = recipients.find((entry) => entry.email === email);
  if (!recipient) {
    return { label: 'Not saved yet', className: 'text-[hsl(var(--muted-foreground))]' };
  }
  if (recipient.state === 'confirmed') {
    return { label: 'Confirmed', className: 'text-green-700 dark:text-green-400' };
  }
  if (recipient.state === 'suspended') {
    return { label: 'Suspended', className: 'text-red-700 dark:text-red-400' };
  }
  return recipient.approved
    ? { label: 'Waiting for confirmation', className: 'text-amber-700 dark:text-amber-400' }
    : { label: 'Needs your approval', className: 'text-amber-700 dark:text-amber-400' };
}

export default function BackupSettingsPage() {
  const navigate = useNavigate();
  const { toast } = useToast();
  const [loading, setLoading] = useState(true);
  const [backupEnabled, setBackupEnabled] = useState(false);
  const [scheduleHour, setScheduleHour] = useState(3);
  // The list being edited, and the list as the server last reported it (with each
  // address's confirmation state). They differ until the edit is saved.
  const [backupEmails, setBackupEmails] = useState<string[]>([]);
  const [recipients, setRecipients] = useState<IBackupRecipient[]>([]);
  const [recipientsMasterPassword, setRecipientsMasterPassword] = useState('');
  const [savingRecipients, setSavingRecipients] = useState(false);
  const [newEmailInput, setNewEmailInput] = useState('');
  const [isConfigured, setIsConfigured] = useState(false);
  /** Whether the account stores a copy of a vault key under its backup key. */
  const [backupKeyCopyStored, setBackupKeyCopyStored] = useState(false);
  const [backupPassword, setBackupPassword] = useState('');
  const [confirmBackupPassword, setConfirmBackupPassword] = useState('');
  const [setupMasterPassword, setSetupMasterPassword] = useState('');
  const [history, setHistory] = useState<IBackupLogEntry[]>([]);
  const [historyPage, setHistoryPage] = useState(1);
  const [historyTotalPages, setHistoryTotalPages] = useState(1);
  const [historyTotal, setHistoryTotal] = useState<number | null>(null);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState(false);
  const [historyReload, setHistoryReload] = useState(0);
  const [triggering, setTriggering] = useState(false);
  const [saving, setSaving] = useState(false);
  const [settingUpEncryption, setSettingUpEncryption] = useState(false);

  const [downloading, setDownloading] = useState(false);
  const [showDownloadPassword, setShowDownloadPassword] = useState(false);
  const [downloadBackupPassword, setDownloadBackupPassword] = useState('');
  // The Full Backup panel, which is never open beside the download prompt.
  const [showFullBackup, setShowFullBackup] = useState(false);
  const [fullBackupRunning, setFullBackupRunning] = useState(false);
  const fullBackupButtonRef = useRef<HTMLButtonElement>(null);
  // Display only: whether this server stores documents at all.
  const documentsConfig = useDocumentsConfig();
  const [changingBackupPassword, setChangingBackupPassword] = useState(false);

  // Change backup password state
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [newBackupPassword, setNewBackupPassword] = useState('');
  const [changeBackupCurrentPassword, setChangeBackupCurrentPassword] = useState('');
  const [zxcvbnFn, setZxcvbnFn] = useState<typeof zxcvbnType | null>(null);

  useEffect(() => {
    void getZxcvbn().then((fn) => setZxcvbnFn(() => fn));
  }, []);

  const backupPasswordStrength = useMemo(
    () => (backupPassword && zxcvbnFn ? zxcvbnFn(backupPassword) : null),
    [backupPassword, zxcvbnFn],
  );
  const newBackupPasswordStrength = useMemo(
    () => (newBackupPassword && zxcvbnFn ? zxcvbnFn(newBackupPassword) : null),
    [newBackupPassword, zxcvbnFn],
  );

  // Restore state
  const [showRestore, setShowRestore] = useState(false);
  const [restorePassword, setRestorePassword] = useState('');
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restoring, setRestoring] = useState(false);
  const [restoreConflictStrategy, setRestoreConflictStrategy] = useState<
    'skip' | 'overwrite' | 'keep_both'
  >('skip');
  // Claimed synchronously by the Restore click, before its first await, so a
  // double click cannot start two restores.
  const restoreBusyRef = useRef(false);
  const restoreOpenerRef = useRef<HTMLButtonElement>(null);
  // A full backup's documents phase: its progress and Stop, then what it did.
  const [documentRestore, setDocumentRestore] = useState<DocumentRestoreState | null>(null);
  const documentRestoreControllerRef = useRef<AbortController | null>(null);
  // Whether the restore asking to be confirmed is a full backup's, for the dialog's words.
  const [confirmingFullBackup, setConfirmingFullBackup] = useState(false);

  // Restoring a file this client could not authenticate is gated on an explicit
  // answer, driven by a promise the restore flow awaits — the same shape the
  // import-overwrite confirmation uses on the Settings page, and for the same
  // reason: by the time the prompt appears the decision is already computed, and
  // the answer decides only whether it is carried out.
  const [unverifiedRestore, setUnverifiedRestore] = useState<UnverifiedRestoreReason | null>(null);
  const unverifiedRestoreResolverRef = useRef<((confirmed: boolean) => void) | null>(null);
  /**
   * Whether this page is still on screen.
   *
   * Load-bearing, and a resolver ref alone is NOT enough. The cleanup below can
   * only settle a resolver that has already been registered, and the restore
   * flow registers one late — after a profile read and up to two 600k-iteration
   * derivations, which is seconds. An auto-lock landing inside that window
   * unmounts the page while the ref is still null, and the flow then registers a
   * resolver nothing can ever reach: the promise never settles, `handleRestore`
   * never reaches its `finally`, and both unwrapped backup wrapping keys stay in
   * memory for the life of the tab with no outcome reported to anyone. Checking
   * the flag at registration time is what closes that window.
   */
  const mountedRef = useRef(true);

  const requestUnverifiedRestoreConfirmation = useCallback(
    (reason: UnverifiedRestoreReason): Promise<boolean> => {
      if (!mountedRef.current) return Promise.resolve(false);
      return new Promise<boolean>((resolve) => {
        unverifiedRestoreResolverRef.current = resolve;
        setUnverifiedRestore(reason);
      });
    },
    [],
  );

  const answerUnverifiedRestore = useCallback((confirmed: boolean) => {
    setUnverifiedRestore(null);
    const resolve = unverifiedRestoreResolverRef.current;
    unverifiedRestoreResolverRef.current = null;
    resolve?.(confirmed);
  }, []);

  // Settle a pending answer if this page goes away while the prompt is open — an
  // auto-lock unmounts it through ProtectedRoute. Left unanswered, the awaiting
  // restore would never reach its `finally`, holding the unwrapped backup
  // wrapping key live for the rest of the tab's life and reporting no outcome at
  // all. The state setter is skipped (there is nothing left to render). Someone who
  // only left the page still sees the toast, because the toast provider outlives the
  // route; after a lock or a sign-out the restore says nothing.
  //
  // The flag is lowered in the SAME cleanup, so a prompt asked for after this
  // point is declined immediately rather than registering a resolver into the
  // void. Two halves of one guarantee: this settles the answer already pending,
  // the flag settles every answer asked for from now on.
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const resolve = unverifiedRestoreResolverRef.current;
      unverifiedRestoreResolverRef.current = null;
      resolve?.(false);
      // Leaving the page stops restoring a full backup's documents; the toast,
      // which outlives the route, then says how far it got.
      documentRestoreControllerRef.current?.abort('left');
    };
  }, []);

  useEffect(() => {
    const load = async () => {
      try {
        const profileRes = await getProfileApi();
        const profileResult = profileRes.data;
        if (!profileResult.success) throw new Error('Failed to load profile');
        const backup = profileResult.data.settings.backup;
        setBackupEnabled(backup.enabled);
        setScheduleHour(backup.scheduleHour);
        const stored = backup.backupRecipients ?? [];
        setRecipients(stored);
        setBackupEmails(stored.map((entry) => entry.email));
        setIsConfigured(backup.isConfigured);
        setBackupKeyCopyStored(hasBackupKeyCopy(backup));
      } catch {
        toast({ title: 'Failed to load backup settings', type: 'error' });
      } finally {
        setLoading(false);
      }
    };
    void load();
  }, [toast]);

  // The history reads on its OWN schedule, not with the page's settings. It is
  // keyed on the page number and on a reload token, and the token is what makes
  // "read page one again" a single request: `setHistoryPage(1)` alone is a no-op
  // when the reader is already on page one, and calling the fetch directly as
  // well would fire two requests when they are on page three.
  useEffect(() => {
    let cancelled = false;
    setHistoryLoading(true);
    setHistoryError(false);
    void getBackupHistoryApi({ page: historyPage, limit: HISTORY_PAGE_SIZE })
      .then((res) => {
        if (cancelled) return;
        const result = res.data;
        if (!result.success) throw new Error('Failed to load backup history');
        setHistory(result.data);
        setHistoryTotalPages(result.pagination.totalPages);
        setHistoryTotal(result.pagination.total);
      })
      .catch(() => {
        // Reported IN the card rather than as a toast, and reported at all — the
        // silent `catch {}` this replaces made a broken endpoint look exactly
        // like an account that has never run a backup, which is the one reading a
        // reader must never be given. Everything else on this page still works.
        if (!cancelled) setHistoryError(true);
      })
      .finally(() => {
        if (!cancelled) setHistoryLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [historyPage, historyReload]);

  /** Re-read the history from its FIRST page, where a newly written row is. */
  const refreshHistory = useCallback(() => {
    setHistoryPage(1);
    setHistoryReload((n) => n + 1);
  }, []);

  const handleSetupEncryption = useCallback(async () => {
    if (!backupPassword || backupPassword !== confirmBackupPassword) {
      toast({ title: 'Passwords do not match', type: 'error' });
      return;
    }
    if (!backupPasswordStrength || backupPasswordStrength.score < MIN_BACKUP_PASSWORD_SCORE) {
      toast({
        title: 'Backup password is too weak. Please choose a stronger password.',
        type: 'error',
      });
      return;
    }
    const user = useAuthStore.getState().user;
    if (!user?.email || !setupMasterPassword) {
      toast({ title: 'Master password is required', type: 'error' });
      return;
    }
    setSettingUpEncryption(true);
    let salt: ArrayBuffer | undefined;
    let bek: CryptoKey | undefined;
    let bwk: ArrayBuffer | undefined;
    let authKey: ArrayBuffer | undefined;
    let typedMek: CryptoKey | undefined;
    try {
      // Derive authHash from master password for server-side verification
      const derived = await cryptoService.deriveKeys(setupMasterPassword, user.email);
      authKey = derived.authKey;
      typedMek = derived.masterEncryptionKey;
      const authHash = cryptoService.getAuthHash(authKey);

      // Generate random salt
      salt = cryptoService.generateSalt();
      // Derive BEK from backup password + salt
      bek = await cryptoService.deriveBEK(backupPassword, salt);
      // Generate random BWK
      bwk = cryptoService.generateBWK();
      // Encrypt BWK with BEK
      const encryptedBWK = await cryptoService.encryptBWK(bwk, bek);

      const { copy, vaultKeyVersion } = await sealHeldKeyForBackup(bwk, typedMek, user.email);

      await api.post('/backup/setup', {
        authHash,
        encryptedBWK: encryptedBWK.encrypted,
        bwkIv: encryptedBWK.iv,
        bwkTag: encryptedBWK.tag,
        bwkSalt: cryptoService.arrayBufferToBase64(salt),
        vaultKeyVersion,
        bwkEncryptedVaultKey: copy.encrypted,
        bwkVaultKeyIv: copy.iv,
        bwkVaultKeyTag: copy.tag,
      });
      setIsConfigured(true);
      setBackupPassword('');
      setConfirmBackupPassword('');
      setSetupMasterPassword('');
      toast({ title: 'Backup encryption configured', type: 'success' });
    } catch (err) {
      // The wrapper this request stores is the account's vault key sealed under
      // the backup key, so the server refuses it on a superseded generation like
      // any other write derived from that key. Raise the app-wide notice, exactly
      // as the restore driver above does: nothing on this page refreshes
      // `authStore.vaultKeyVersion`, so without it a retry would resend the same
      // stale number for ever, and the server's own remedy sentence — reload —
      // would never reach the user.
      noteStaleVaultKey(err);
      toast({
        title: 'Failed to setup backup encryption',
        description: getApiErrorMessage(err, 'An unexpected error occurred. Please try again.'),
        type: 'error',
      });
    } finally {
      setSettingUpEncryption(false);
      if (authKey) cryptoService.clearKey(authKey);
      if (typedMek) await cryptoService.clearCryptoKey(typedMek);
      if (salt) cryptoService.clearKey(salt);
      if (bwk) cryptoService.clearKey(bwk);
      if (bek) await cryptoService.clearCryptoKey(bek);
    }
  }, [backupPassword, confirmBackupPassword, backupPasswordStrength, setupMasterPassword, toast]);

  const handleSave = useCallback(async () => {
    setSaving(true);
    try {
      // The recipients are NOT part of this save: they change only with the
      // master password, through the recipients' own save below.
      await api.put('/backup/settings', {
        enabled: backupEnabled,
        scheduleHour,
      });
      toast({ title: 'Backup settings saved', type: 'success' });
    } catch (err: unknown) {
      toast({
        title: 'Failed to save backup settings',
        description: getApiErrorMessage(err, 'An unexpected error occurred. Please try again.'),
        type: 'error',
      });
    } finally {
      setSaving(false);
    }
  }, [backupEnabled, scheduleHour, toast]);

  // Whether saving the recipients would change anything on the server: the list
  // was edited, or an address on it is waiting for the owner (suspended by a
  // password change or sign-out everywhere, or carried over from an older version).
  const recipientsNeedSaving = useMemo(() => {
    const saved = recipients.map((entry) => entry.email);
    const edited =
      saved.length !== backupEmails.length || saved.some((email, i) => email !== backupEmails[i]);
    const awaitingOwner = recipients.some(
      (entry) => entry.state === 'suspended' || (entry.state === 'pending' && !entry.approved),
    );
    return edited || awaitingOwner;
  }, [recipients, backupEmails]);

  const handleSaveRecipients = useCallback(async () => {
    const user = useAuthStore.getState().user;
    if (!user?.email || !recipientsMasterPassword) {
      toast({ title: 'Master password is required to change backup recipients', type: 'error' });
      return;
    }
    setSavingRecipients(true);
    let authKey: ArrayBuffer | undefined;
    try {
      const derived = await cryptoService.deriveKeys(recipientsMasterPassword, user.email);
      authKey = derived.authKey;
      const res = await updateBackupRecipientsApi({
        authHash: cryptoService.getAuthHash(authKey),
        backupEmails,
      });
      if (!res.data.success) throw new Error('Failed to save backup recipients');
      const { recipients: saved, confirmationsSent, confirmationsPending } = res.data.data;
      setRecipients(saved);
      setBackupEmails(saved.map((entry) => entry.email));
      setRecipientsMasterPassword('');
      const sentNote =
        confirmationsSent > 0
          ? ` Confirmation email sent to ${String(confirmationsSent)} address${confirmationsSent === 1 ? '' : 'es'}.`
          : '';
      const pendingNote =
        confirmationsPending > 0 ? ` ${String(confirmationsPending)} more will be sent later.` : '';
      toast({ title: `Backup recipients saved.${sentNote}${pendingNote}`, type: 'success' });
    } catch (err: unknown) {
      toast({
        title: 'Failed to save backup recipients',
        description: getApiErrorMessage(err, 'An unexpected error occurred. Please try again.'),
        type: 'error',
      });
    } finally {
      setSavingRecipients(false);
      if (authKey) cryptoService.clearKey(authKey);
    }
  }, [recipientsMasterPassword, backupEmails, toast]);

  const handleTriggerBackup = useCallback(async () => {
    setTriggering(true);
    try {
      const res = await api.post<{
        success: boolean;
        message: string;
        data: {
          emailSent?: boolean;
          emailsSent?: number;
          emailsFailed?: number;
          failedEmails?: string[];
        };
      }>('/backup/trigger');
      const { emailSent, emailsFailed, failedEmails } = res.data.data;
      if (emailSent === false) {
        toast({
          title: res.data.message || 'Backup created but email delivery failed',
          type: 'warning',
        });
      } else if (emailsFailed && emailsFailed > 0) {
        toast({
          title: `${res.data.message}. Failed: ${failedEmails?.join(', ') ?? 'unknown'}`,
          type: 'warning',
        });
      } else {
        toast({ title: 'Backup triggered successfully', type: 'success' });
      }
    } catch (err: unknown) {
      // A 4xx is shown as the server wrote it: "no recipient has confirmed yet" and
      // "this backup would go over the daily email limit" each name what to do next.
      toast({
        title: 'Failed to trigger backup',
        description: getApiErrorMessage(err, 'An unexpected error occurred. Please try again.'),
        type: 'error',
      });
    } finally {
      setTriggering(false);
      // In the `finally`: the server writes a `BackupLog` row on every path that
      // reaches it, including the ones that then report a partial email failure,
      // so a trigger that threw afterwards must still read the row back.
      refreshHistory();
    }
  }, [refreshHistory, toast]);

  const handleDownload = useCallback(async () => {
    if (!downloadBackupPassword) {
      setShowFullBackup(false);
      setShowDownloadPassword(true);
      return;
    }
    // Whose backup this is, before the first `await`: deriving the backup key and building
    // the file take a while, and the vault can lock, or another account sign in, meanwhile.
    const owner = captureOwnerSession();
    const notify = (message: Parameters<typeof toast>[0]): void => {
      if (isSameSession(owner)) toast(message);
    };
    const refuse = (refusal: BackupKeyRefusal): void => {
      notify({
        title: 'Failed to download backup',
        description: `${refusal.message} Nothing was saved.`,
        type: 'error',
      });
    };
    setDownloading(true);
    let decryptedBwk: ArrayBuffer | undefined;
    let requested = false;
    try {
      // Fetch profile to get backup encryption metadata
      const profileRes = await getProfileApi();
      const profileResult = profileRes.data;
      if (!profileResult.success) throw new Error('Failed to load profile');
      const backup = profileResult.data.settings.backup;
      // Through the SAME two helpers the restore path uses. They were extracted
      // because this completeness test and this derive-and-unwrap sequence
      // existed twice and the two copies drifted; leaving one copy behind would
      // have made that justification false the day it was written.
      const wrapper = backup.isConfigured ? completeBwkWrapper(backup) : null;
      if (!wrapper) {
        notify({ title: 'Backup encryption is not configured', type: 'error' });
        return;
      }

      decryptedBwk = (await unwrapBwk(wrapper, downloadBackupPassword)) ?? undefined;
      if (!decryptedBwk) {
        notify({ title: 'Incorrect backup password', type: 'error' });
        return;
      }

      // The next request answers for whoever is signed in when it is sent.
      if (!isSameSession(owner)) return;

      // Download backup JSON from server
      requested = true;
      const res = await downloadBackupApi();
      const backupJson = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);

      // Canonicalize: parse and re-serialize to ensure the HMAC is computed
      // over the exact same form that restore will reproduce via JSON.parse +
      // delete integrity + JSON.stringify. This prevents mismatches caused by
      // server vs client JSON serialization differences.
      const backupObj = JSON.parse(backupJson) as Record<string, unknown>;

      // Signed only when the keys in the file are the ones this session and this
      // password hold, and only once the account has been read again: a file that no
      // restore could open must never be saved as a good one.
      const fileRefusal = await checkFileKeys(backupObj, owner, wrapper);
      if (fileRefusal !== null) {
        refuse(fileRefusal);
        return;
      }
      const accountRefusal = checkAccountKeys(
        (await getProfileApi()).data,
        backupObj,
        owner.vaultKeyVersion,
      );
      if (accountRefusal !== null) {
        refuse(accountRefusal);
        return;
      }

      // Compute HMAC-SHA256 over the canonical form using BWK
      const hmac = await cryptoService.computeBackupHmac(JSON.stringify(backupObj), decryptedBwk);

      // Add integrity field and re-serialize for download
      backupObj.integrity = hmac;
      const signedJson = JSON.stringify(backupObj);

      // The last moment a lock or a sign-out could have landed: like a full backup, a
      // download whose session ended saves nothing.
      if (!isSameSession(owner)) return;

      // Download the signed backup file
      downloadText(
        signedJson,
        `hvault-backup-${new Date().toISOString().split('T')[0]}.enc`,
        'application/json',
      );

      toast({ title: 'Backup downloaded with integrity signature', type: 'success' });
      setShowDownloadPassword(false);
      setDownloadBackupPassword('');
    } catch (err: unknown) {
      // A 4xx is shown as the server wrote it: it names what to do next (finish an
      // interrupted rotation, wait for one that is running). Nothing else says why.
      const status = isAxiosError(err) ? err.response?.status : undefined;
      notify({
        title: 'Failed to download backup',
        ...(isVaultKeyRefusal(err) || (status !== undefined && status >= 400 && status < 500)
          ? { description: getApiErrorMessage(err) }
          : {}),
        type: 'error',
      });
    } finally {
      if (decryptedBwk) cryptoService.clearKey(decryptedBwk);
      setDownloading(false);
      // The server writes its own history row for a download, a failed one when it
      // was cut off part-way, so the list is read again whatever came back.
      if (requested) refreshHistory();
    }
  }, [downloadBackupPassword, refreshHistory, toast]);

  const handleRestore = useCallback(async () => {
    if (!restoreFile || !restorePassword) return;
    if (restoreBusyRef.current) return;
    restoreBusyRef.current = true;

    // Whose restore this is, before the first `await`: everything below takes seconds,
    // and the vault can lock, or another account sign in, during any of it.
    const owner = captureOwnerSession();
    // What the restore has to say is said to its own session only.
    const notify = (message: Parameters<typeof toast>[0]): void => {
      if (isSameSession(owner)) toast(message);
    };
    let requestSent = false;

    setRestoring(true);
    try {
      // A full backup (`.hvbackup`) is told apart by its first eight bytes, BEFORE
      // the size check: it is as large as the documents it carries, and only its
      // vault part is bounded like a vault backup. Everything else takes the vault
      // backup's path exactly as it always has, and never loads the full backup's
      // code.
      const full = await isFullBackupFile(restoreFile);
      setConfirmingFullBackup(full);
      // A full backup's documents phase has its controller from HERE, before the
      // seconds of key derivation, re-encryption and the vault POST: leaving the
      // page at any point after this aborts it ('left'), so it never starts on a
      // page nobody is looking at.
      const documentsController = full ? new AbortController() : null;
      documentRestoreControllerRef.current = documentsController;

      // Client-side file size validation (25 MB, the most a restore accepts)
      const MAX_RESTORE_FILE_SIZE = 25 * 1024 * 1024;
      if (!full && restoreFile.size > MAX_RESTORE_FILE_SIZE) {
        notify({
          title: 'Backup file too large',
          description: `Maximum file size is 25 MB. Selected file is ${String(Math.ceil(restoreFile.size / (1024 * 1024)))} MB.`,
          type: 'error',
        });
        return;
      }

      // A full backup's container is read (slices only: its header, footer and
      // table of contents, under the reader's rules) and its vault part is then
      // restored by the code below, unchanged; its documents follow once the vault
      // restore succeeded.
      const job = full ? await loadFullBackupJob() : null;
      const opened: OpenedFullBackup | null = job
        ? await job.openFullBackupFile(restoreFile)
        : null;

      // Parse the backup file first: whether it is one at all is settled before the
      // account is read, a key is derived or anything is sent. Any other file stays here.
      const parsed: unknown = opened ? opened.manifest.vault : JSON.parse(await restoreFile.text());
      if (!isVaultBackup(parsed)) {
        notify({
          title: 'This file is not an H-Vault backup',
          description: 'A backup holds a list of items, of folders, or both. Nothing was restored.',
          type: 'error',
        });
        return;
      }
      const backupData = parsed as VaultBackupContents & {
        encryptedVaultKey?: string;
        vaultKeyIv?: string;
        vaultKeyTag?: string;
        vaultKeyBinding?: VaultKeyBinding;
        backupEncryption?: {
          encryptedBWK?: string;
          bwkIv?: string;
          bwkTag?: string;
          bwkSalt?: string;
          bwkEncryptedVaultKey?: string;
          bwkVaultKeyIv?: string;
          bwkVaultKeyTag?: string;
        };
        documentSummary?: { count?: number; totalBytes?: number };
      };

      // The two places a backup wrapping key can come from, and BOTH are unwrapped
      // wherever this password opens them, because the two jobs below want
      // DIFFERENT ones and a single "winner" gets one of them wrong:
      //
      //  - the integrity signature must be checked against the ACCOUNT's key, the
      //    only key material here that the file did not supply. Preferring the
      //    file's block — which is what this used to do — let anyone handing you a
      //    file plus "its" backup password supply the message AND the key that
      //    authenticates it, so a verified signature proved only self-consistency;
      //  - the file's own `bwkEncryptedVaultKey` is sealed under the FILE's key by
      //    construction, so nothing else can ever open it, and plumbing the
      //    account's key there would drop every row of a cross-account restore.
      //
      // For a same-account restore with an unchanged backup password the two
      // blocks are byte-identical — the server copies the account's block into
      // every download — so the second derivation is skipped and this path costs
      // the one 600k-iteration PBKDF2 it has always cost.
      const fileWrapper = completeBwkWrapper(backupData.backupEncryption);

      // Reading a large file takes a while too. Past this point the account on screen
      // is asked for its backup key, and the password typed above is tried on it.
      if (!stillOwnsRestore(owner)) throw new SessionOwnershipError('stale');

      let accountWrapper: BwkWrapper | null = null;
      try {
        const profileRes = await getProfileApi();
        const profileResult = profileRes.data;
        if (!profileResult.success) throw new Error('Failed to load profile');
        const backup = profileResult.data.settings.backup;
        accountWrapper = backup.isConfigured ? completeBwkWrapper(backup) : null;
      } catch (err) {
        // The account's block is the TRUST ANCHOR, not the only key source, and
        // this read is unconditional now where it used to be a fallback. A profile
        // that will not load must therefore not take a self-describing file's
        // restore down with it: it costs the restore its anchor, which the verdict
        // below already answers by asking the user, and nothing more. When the
        // file carries no block of its own the profile IS the only key source and
        // the failure stays fatal, exactly as before.
        if (!fileWrapper) throw err;
      }

      if (!accountWrapper && !fileWrapper) {
        notify({
          title: 'Backup encryption is not configured and backup file has no encryption metadata',
          type: 'error',
        });
        return;
      }

      // Unwrapped backup wrapping keys, declared out here so `finally` zeroes them
      // on every exit. The raw password never leaves the client (zero-knowledge).
      let accountBwk: ArrayBuffer | null = null;
      let fileBwk: ArrayBuffer | null = null;
      // The vault keys the backup carries, used ONLY to open its rows and documents.
      // Declared out here so `finally` lets go of every one of them.
      const backupKeys: RestoreKeyCandidate[] = [];
      try {
        accountBwk = accountWrapper ? await unwrapBwk(accountWrapper, restorePassword) : null;
        fileBwk = !fileWrapper
          ? null
          : accountWrapper && sameBwkWrapper(fileWrapper, accountWrapper)
            ? // Identical blocks are the same key. Deriving it a second time would
              // double the cost of the common case to learn nothing.
              accountBwk
            : await unwrapBwk(fileWrapper, restorePassword);

        // The key the REST of this handler uses, and it is the FILE's on purpose:
        // the only thing left to unwrap with it is the file's own wrapped vault
        // key. It falls back to the account's for a file that carried no block,
        // where the two are the same key anyway.
        const decryptedBwk = fileBwk ?? accountBwk;
        if (!decryptedBwk) {
          notify({ title: 'Incorrect backup password', type: 'error' });
          return;
        }

        // Strip the integrity field and re-serialize to recover the payload that
        // was signed. Built ONLY when there is a signature to check it against:
        // a restore may carry up to MAX_RESTORE_DATA_LENGTH (~25 MiB), and an
        // unsigned file would otherwise allocate that whole string for nothing.
        // `resolveBackupSignature` returns on a null signature before it reads
        // this argument, so the empty string is never looked at.
        //
        // A full backup's signature is its table of contents', which the reader
        // already split from the payload it covers; an unsigned full backup does
        // not exist (the reader refuses one).
        const signature = opened
          ? opened.signature
          : typeof backupData.integrity === 'string'
            ? backupData.integrity
            : null;
        let signedPayload = opened ? opened.signedPayload : '';
        if (!opened && signature !== null) {
          const dataForHmac = { ...backupData };
          delete dataForHmac.integrity;
          signedPayload = JSON.stringify(dataForHmac);
        }
        // The typed password has done its job: both keys it opens are unwrapped.
        // A full restore can run for a long time, so it is not kept that long.
        if (opened) setRestorePassword('');
        const verdict = await resolveBackupSignature(
          signature,
          signedPayload,
          [
            // ACCOUNT FIRST: the order is the control, not a preference. The
            // file's key is offered only when it is a different key, so a
            // signature that the account's key already verified is never
            // re-checked against material the file supplied.
            ...(accountBwk ? [{ source: 'account' as const, bwk: accountBwk }] : []),
            ...(fileBwk && fileBwk !== accountBwk
              ? [{ source: 'file' as const, bwk: fileBwk }]
              : []),
          ],
          job
            ? (data, hmac, bwk) => job.verifyFullBackupManifest(data, hmac, bwk)
            : (data, hmac, bwk) => cryptoService.verifyBackupHmac(data, hmac, bwk),
        );

        if (verdict.kind === 'refused') {
          // Deliberately NOT an accusation of tampering. A signature no available
          // key agrees with is equally a file signed under a backup password other
          // than the one entered, and nothing here can tell those two apart.
          notify({
            title: 'This backup’s integrity signature does not match its contents.',
            description:
              'It may have been modified after it was downloaded, or it may be signed under a different backup password than the one you entered. Nothing was restored.',
            type: 'error',
          });
          return;
        }

        if (verdict.kind === 'unconfirmed') {
          // LEGACY ALLOWANCE, dated 2026-09-22. Restoring a file this client could
          // not authenticate happens only behind this answer, and it is allowed at
          // all only because two legitimate cases land here: a backup downloaded
          // before the signature existed, and a backup from another account (or
          // from before the backup password was changed), whose signature can only
          // ever be checked against key material the file itself carries. When
          // every supported backup carries a signature verifiable against the
          // restoring account, delete this branch and let `refused` cover it.
          const vaultKeyAtPrompt = useAuthStore.getState().vaultKey;
          const confirmed = await requestUnverifiedRestoreConfirmation(verdict.reason);
          if (!confirmed) {
            notify({ title: 'Restore cancelled. Nothing was changed.', type: 'info' });
            return;
          }
          // The answer has no time limit, so re-check the key before acting on one
          // that may be minutes old. A lock unmounts this page (which answers the
          // prompt for the user), but a rotation started on the Settings page and
          // finishing here does not, and it deserves its own sentence.
          if (useAuthStore.getState().vaultKey !== vaultKeyAtPrompt) {
            notify({
              title: 'Your vault key changed while the restore was waiting to be confirmed.',
              description: 'Nothing was restored. Reload the page and start the restore again.',
              type: 'error',
            });
            return;
          }
        }

        // Recover the vault keys the backup carries, then open each row with the first
        // one that fits and RE-ENCRYPT what is not under THIS account's current vault
        // key. We never adopt (replace) the account's vault key: doing so would render
        // the account's own pre-existing items (encrypted under the current key, and
        // not present in the backup) permanently undecryptable. Re-encryption
        // touches only the backup rows, so existing data is never endangered and
        // no privileged key-replacement / master-password re-auth is required.
        //
        // The keys are the ones captured when Restore was pressed, never a second
        // read: after an account change, a second read would re-seal this backup
        // under the NEW account's key, readable there. If they are no longer the
        // session's, or it holds none to seal under, the restore stops here.
        const { mek, vaultKey: liveKey, vaultKeyVersion: currentVaultKeyVersion } = owner;
        if (liveKey === null || !stillOwnsRestore(owner)) throw new SessionOwnershipError('stale');

        // The same account under the same master password: its master key opens the
        // wrapper. Not so for another account's backup, or one from before a password
        // change or a reset.
        const { encryptedVaultKey, vaultKeyIv, vaultKeyTag, vaultKeyBinding } = backupData;
        const wrapped = Boolean(mek && encryptedVaultKey && vaultKeyIv && vaultKeyTag);
        const masterKey =
          mek && encryptedVaultKey && vaultKeyIv && vaultKeyTag
            ? await backupKeyCandidate(
                'master-wrapper',
                () =>
                  openRawVaultKey(
                    liveWrapperOf({ encryptedVaultKey, vaultKeyIv, vaultKeyTag, vaultKeyBinding }),
                    mek,
                  ),
                liveKey,
              )
            : null;
        // The copy under the FILE's backup key, opened whether or not the wrapper was:
        // after a reset the two hold different keys, and the rows need both.
        const { bwkEncryptedVaultKey, bwkVaultKeyIv, bwkVaultKeyTag } =
          backupData.backupEncryption ?? {};
        const copyKey =
          bwkEncryptedVaultKey && bwkVaultKeyIv && bwkVaultKeyTag
            ? await backupKeyCandidate(
                'backup-copy',
                () =>
                  cryptoService.decryptVaultKeyWithBWK(
                    bwkEncryptedVaultKey,
                    bwkVaultKeyIv,
                    bwkVaultKeyTag,
                    decryptedBwk,
                  ),
                liveKey,
              )
            : null;
        if (masterKey) backupKeys.push(masterKey);
        if (copyKey) backupKeys.push(copyKey);
        if (wrapped && backupKeys.length === 0) {
          notify({
            title: bwkEncryptedVaultKey
              ? 'Could not recover the backup’s vault key. Items may fail to decrypt.'
              : 'Could not recover the backup’s vault key. If restoring another account’s backup, items may fail to decrypt.',
            type: 'warning',
          });
        }

        // The wrapping keys have no job left: the signature is judged and the
        // backup's vault key recovered. Zeroed now rather than in the `finally`,
        // because a full backup's documents can take a long time to restore.
        if (accountBwk) cryptoService.clearKey(accountBwk);
        if (fileBwk && fileBwk !== accountBwk) cryptoService.clearKey(fileBwk);
        accountBwk = null;
        fileBwk = null;

        // Open each row, and seal again those that are not already as they must be
        // stored. Rows no key opens are dropped, so a partial or foreign backup restores
        // what it can rather than failing wholesale.
        const candidates = restoreCandidates(masterKey, copyKey, liveKey);
        const rows: Parameters<typeof buildRestorePayload>[1] = {
          items: undefined,
          folders: undefined,
        };
        let filteredCount = 0;
        if (backupData.items) {
          const items = await restorableRows(
            openRestoreItems(backupData.items, candidates),
            (item, fields) => resealRestoredItem(item, fields, liveKey),
          );
          rows.items = items.kept;
          filteredCount = items.dropped;
        }
        let filteredFolderCount = 0;
        if (backupData.folders) {
          const folders = await restorableRows(
            openRestoreFolders(backupData.folders, candidates),
            (folder, name) => resealRestoredFolder(folder, name, liveKey),
          );
          rows.folders = folders.kept;
          filteredFolderCount = folders.dropped;
        }

        // Abort if everything was filtered out
        const keptCount = (rows.items ?? []).length + (rows.folders ?? []).length;
        if (keptCount === 0 && filteredCount + filteredFolderCount > 0) {
          notify({
            title: `All items and folders failed decryption. The backup may use a different encryption key.`,
            type: 'error',
          });
          return;
        }

        // The rows, field by field, with the file's version and date. Neither the keys the
        // file carries nor anything else it holds is part of the request.
        const data = buildRestorePayload(backupData, rows);

        // The account's vault key is never replaced (the backup rows were
        // re-encrypted to the current key above), so no vault-key adoption and no
        // master-password re-auth are sent — restore is a plain, unprivileged
        // add of rows already under this account's key.
        //
        // The last moment this can still be stopped, so ownership is checked once
        // more with nothing awaited before the send: re-encrypting a large backup
        // takes long enough for a lock, a sign-out or a departure to land in it. The
        // request carries whatever bearer the store holds when it is dispatched, and
        // rows sealed for one account but stored under another open for nobody.
        if (!stillOwnsRestore(owner) || !mountedRef.current) {
          throw new SessionOwnershipError('stale');
        }
        requestSent = true;
        const restoreResponse = await api.post<{
          success: boolean;
          data: Partial<Pick<IRestoreBackupResponse, 'itemSkipReasons' | 'folderSkipReasons'>> &
            Pick<
              IRestoreBackupResponse,
              | 'itemsRestored'
              | 'itemsSkipped'
              | 'foldersRestored'
              | 'foldersSkipped'
              | 'folderIdMap'
            >;
        }>('/backup/restore', {
          conflictStrategy: restoreConflictStrategy,
          data,
          // Every row above is sealed under the live key, captured when
          // the restore started. The server checks this immediately before
          // its first write, so a rotation that commits while a large backup is
          // being re-encrypted refuses the restore instead of storing rows
          // sealed under a key the account has already replaced.
          vaultKeyVersion: currentVaultKeyVersion,
        });

        // The rows are stored. If the session that sent them ended meanwhile, nothing
        // more is done for it: no result shown, no list re-read, no document uploaded
        // under whichever session is on screen now. A page that was merely left goes
        // on, so the documents phase can report that it was.
        if (!isSameSession(owner)) return;

        const trashedAutoRestoredCount = (restoreResponse.data.data.itemSkipReasons ?? []).filter(
          (r) => r.reason === 'trashed_auto_restored',
        ).length;
        // Rows the server had no room for in the account's storage quota. The rest
        // of the restore went on, so the account now holds PART of the backup.
        const itemsOverQuota = (restoreResponse.data.data.itemSkipReasons ?? []).filter(
          (r) => r.reason === 'storage_limit',
        ).length;
        const foldersOverQuota = (restoreResponse.data.data.folderSkipReasons ?? []).filter(
          (r) => r.reason === 'storage_limit',
        ).length;

        const totalFiltered = filteredCount + filteredFolderCount;
        if (totalFiltered > 0) {
          toast({
            title: `Backup restored. ${String(totalFiltered)} undecryptable item(s)/folder(s) were skipped.`,
            type: 'warning',
          });
        } else if (trashedAutoRestoredCount > 0 && restoreConflictStrategy !== 'overwrite') {
          // Trashed items are auto-restored regardless of conflict strategy —
          // surface this so the user knows their `skip`/`keep_both` selection
          // did not apply to those entries.
          toast({
            title: `Backup restored. ${String(trashedAutoRestoredCount)} trashed item(s) were auto-restored regardless of the conflict strategy.`,
            type: 'warning',
          });
        } else if (itemsOverQuota + foldersOverQuota === 0) {
          toast({ title: 'Backup restored successfully', type: 'success' });
        }

        // Its OWN notice, whichever branch above was taken: a partial restore is
        // true alongside any of them, and the remedy (make room, then restore
        // again) has a trap worth naming, since with "keep both" a second run
        // stores another copy of everything the first one did restore.
        if (itemsOverQuota + foldersOverQuota > 0) {
          toast({
            title: `Storage limit reached: ${String(itemsOverQuota)} item(s) and ${String(foldersOverQuota)} folder(s) were not restored.`,
            description:
              'Everything else in the backup was restored. Items filed in a folder you already have went into that folder; items filed in a new folder that could not be added were restored without a folder. Delete items or folders, or empty the trash, to make room before restoring again; with "keep both", a second restore adds another copy of everything already restored.',
            type: 'warning',
          });
        }

        // Documents are not part of a vault backup, so a restored account can look
        // complete while every file the account held is missing. The breadcrumb
        // the server writes into the payload is the only way to say so, and it is
        // raised as its OWN notice rather than folded into the result toast above:
        // it is true regardless of which of those three branches was taken. It is
        // raised LAST so it is the notice sitting on top of the stack, because it
        // is the one that tells the user they are not finished. Absent on a backup
        // written by a server that predates the document store, and zero on one
        // from an account that held none — neither says anything worth
        // interrupting for.
        //
        // A full backup carries its documents, so it says what happened to them
        // instead, once they are restored below.
        const documentsLeftBehind = opened ? 0 : (backupData.documentSummary?.count ?? 0);
        if (documentsLeftBehind > 0) {
          toast({
            title: `This backup was taken from an account holding ${String(documentsLeftBehind)} document(s); documents are not part of a backup.`,
            description: 'Re-upload them from the Documents page to restore them.',
            type: 'warning',
          });
        }

        if (opened && documentsController && job) {
          // The vault rows are in: the folders the documents are filed into exist
          // now, and the Documents page's rail reads them from the vault store.
          const vault = useVaultStore.getState();
          refreshInBackground(vault.fetchFolders());
          refreshInBackground(vault.fetchItems());

          setDocumentRestore({ kind: 'running', progress: null });
          const report = await job.restoreFullBackupDocuments({
            backup: opened,
            // ONE key for every document, unlike the rows: the file's own, from its
            // wrapper, else from its copy. A full backup holds only documents that opened
            // under the vault key its wrapper carried, so a copy of another key opens
            // none of them; they are then reported as not restored.
            backupVaultKey: (masterKey ?? copyKey)?.key ?? liveKey,
            folderIdMap: restoreResponse.data.data.folderIdMap,
            conflictStrategy: restoreConflictStrategy,
            signal: documentsController.signal,
            onProgress: (progress) => {
              setDocumentRestore({ kind: 'running', progress });
            },
          });
          setDocumentRestore({ kind: 'done', report });
          toast({
            title: documentRestoreSummary(report),
            type:
              report.stopped ||
              report.notRestored.length > 0 ||
              report.leftOutOfBackup > 0 ||
              report.missingFromBackup > 0
                ? 'warning'
                : 'success',
          });
        }

        setShowRestore(false);
        setRestoreFile(null);
        setRestorePassword('');
        setRestoreConflictStrategy('skip');
      } finally {
        // Both wrapping keys, and each buffer only once: when the two blocks were
        // identical `fileBwk` IS `accountBwk`, and the identity check is what keeps
        // that legible rather than relying on a second zeroing being harmless.
        if (accountBwk) cryptoService.clearKey(accountBwk);
        if (fileBwk && fileBwk !== accountBwk) cryptoService.clearKey(fileBwk);
        for (const { key } of backupKeys) await cryptoService.clearCryptoKey(key);
      }
    } catch (err) {
      // The session that asked has ended. Neither the failure nor the generation it may
      // carry is about the session now on screen: recorded below, that number would
      // put a "reload to continue" notice over a session that saves fine.
      if (!isSameSession(owner)) return;
      // Stopped before anything was sent, in a session that is still here: the page was
      // left, or this session's own key was replaced.
      if (!requestSent && isSessionOwnershipError(err)) {
        toast({ title: 'Restore cancelled. Nothing was changed.', type: 'info' });
        return;
      }
      // A vault-key rotation committed elsewhere while this restore was being
      // prepared. Raise the app-wide notice, then report the failure as usual:
      // nothing was restored, nothing is retried, and no key is re-derived —
      // reloading is the remedy, because adopting a generation the server named
      // is a decision about the whole session rather than about one restore.
      noteStaleVaultKey(err);
      // Surface the server's specific error (e.g. an incorrect backup password
      // caught client-side, or a persistence-layer rejection) instead of a
      // generic failure toast.
      toast({
        title: 'Failed to restore backup',
        description: getApiErrorMessage(err, 'An unexpected error occurred. Please try again.'),
        type: 'error',
      });
    } finally {
      setRestoring(false);
      restoreBusyRef.current = false;
      documentRestoreControllerRef.current = null;
    }
  }, [
    restoreFile,
    restorePassword,
    restoreConflictStrategy,
    requestUnverifiedRestoreConfirmation,
    toast,
  ]);

  const stopDocumentRestore = useCallback(() => {
    documentRestoreControllerRef.current?.abort('stopped');
  }, []);

  useBeforeUnloadWarning(documentRestore?.kind === 'running');

  const handleChangeBackupPassword = useCallback(async () => {
    if (!newBackupPassword || !changeBackupCurrentPassword) return;
    if (!newBackupPasswordStrength || newBackupPasswordStrength.score < MIN_BACKUP_PASSWORD_SCORE) {
      toast({
        title: 'Backup password is too weak. Please choose a stronger password.',
        type: 'error',
      });
      return;
    }
    const user = useAuthStore.getState().user;
    if (!user?.email) {
      toast({ title: 'User not found', type: 'error' });
      return;
    }
    setChangingBackupPassword(true);
    let newSalt: ArrayBuffer | undefined;
    let newBek: CryptoKey | undefined;
    let newBwk: ArrayBuffer | undefined;
    let authKey: ArrayBuffer | undefined;
    let typedMek: CryptoKey | undefined;
    try {
      // Derive authHash from master password (same as login/change-password flow)
      const derived = await cryptoService.deriveKeys(changeBackupCurrentPassword, user.email);
      authKey = derived.authKey;
      typedMek = derived.masterEncryptionKey;
      const authHash = cryptoService.getAuthHash(authKey);

      // Generate new salt
      newSalt = cryptoService.generateSalt();
      // Derive new BEK from new password + salt
      newBek = await cryptoService.deriveBEK(newBackupPassword, newSalt);
      // Generate new BWK
      newBwk = cryptoService.generateBWK();
      // Encrypt new BWK with new BEK
      const encryptedBWK = await cryptoService.encryptBWK(newBwk, newBek);

      const { copy, vaultKeyVersion } = await sealHeldKeyForBackup(newBwk, typedMek, user.email);

      await api.put('/backup/change-password', {
        password: authHash,
        newEncryptedBWK: encryptedBWK.encrypted,
        newBwkIv: encryptedBWK.iv,
        newBwkTag: encryptedBWK.tag,
        newBwkSalt: cryptoService.arrayBufferToBase64(newSalt),
        vaultKeyVersion,
        newBwkEncryptedVaultKey: copy.encrypted,
        newBwkVaultKeyIv: copy.iv,
        newBwkVaultKeyTag: copy.tag,
      });
      toast({ title: 'Backup password changed', type: 'success' });
      setShowChangePassword(false);
      setNewBackupPassword('');
      setChangeBackupCurrentPassword('');
    } catch (err) {
      // Same wrapper, same refusal, same remedy as the setup driver above.
      noteStaleVaultKey(err);
      toast({
        title: 'Failed to change backup password',
        description: getApiErrorMessage(err, 'An unexpected error occurred. Please try again.'),
        type: 'error',
      });
    } finally {
      setChangingBackupPassword(false);
      if (authKey) cryptoService.clearKey(authKey);
      if (typedMek) await cryptoService.clearCryptoKey(typedMek);
      if (newSalt) cryptoService.clearKey(newSalt);
      if (newBwk) cryptoService.clearKey(newBwk);
      if (newBek) await cryptoService.clearCryptoKey(newBek);
    }
  }, [newBackupPassword, newBackupPasswordStrength, changeBackupCurrentPassword, toast]);

  const handleAddEmail = useCallback(() => {
    const trimmed = newEmailInput.trim().toLowerCase();
    if (!trimmed) return;
    if (backupEmails.includes(trimmed)) {
      toast({ title: 'Email already added', type: 'error' });
      return;
    }
    if (backupEmails.length >= MAX_BACKUP_EMAILS) {
      toast({ title: `Maximum ${String(MAX_BACKUP_EMAILS)} backup emails allowed`, type: 'error' });
      return;
    }
    setBackupEmails([...backupEmails, trimmed]);
    setNewEmailInput('');
  }, [newEmailInput, backupEmails, toast]);

  const handleRemoveEmail = useCallback(
    (index: number) => {
      setBackupEmails(backupEmails.filter((_, i) => i !== index));
    },
    [backupEmails],
  );

  const inputClass =
    'w-full rounded-md border border-[hsl(var(--input))] bg-[hsl(var(--background))] px-3 py-2 text-sm text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground))] focus:outline-none focus:ring-2 focus:ring-[hsl(var(--ring))]';

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <Loader2 className="h-8 w-8 animate-spin text-[hsl(var(--primary))]" />
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div className="flex items-center gap-4">
        <button
          type="button"
          onClick={() => void navigate('/settings')}
          className="rounded-md p-2 text-[hsl(var(--muted-foreground))] hover:bg-[hsl(var(--accent))] transition-colors"
          aria-label="Back to settings"
        >
          <ArrowLeft className="h-5 w-5" />
        </button>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-[hsl(var(--foreground))]">
          <Shield className="h-6 w-6" /> Backup Settings
        </h1>
      </div>

      {/* Setup encryption */}
      {!isConfigured && (
        <Card className="border-yellow-300 dark:border-yellow-700">
          <CardHeader>
            <CardTitle>Setup Backup Encryption</CardTitle>
            <CardDescription>
              Set a backup encryption password to enable encrypted backups. This password is
              separate from your master password.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div>
              <label htmlFor="backup-password" className="sr-only">
                Backup encryption password
              </label>
              <input
                id="backup-password"
                type="password"
                value={backupPassword}
                onChange={(e) => setBackupPassword(e.target.value)}
                placeholder="Backup encryption password"
                className={inputClass}
                autoComplete="new-password"
              />
            </div>
            {backupPasswordStrength && (
              <div className="space-y-1.5">
                <div className="flex h-1.5 w-full gap-1">
                  {[0, 1, 2, 3, 4].map((i) => (
                    <div
                      key={i}
                      className={cn(
                        'h-full flex-1 rounded-full transition-colors',
                        i <= backupPasswordStrength.score
                          ? strengthColors[backupPasswordStrength.score]
                          : 'bg-[hsl(var(--muted))]',
                      )}
                    />
                  ))}
                </div>
                <p className="text-xs text-[hsl(var(--muted-foreground))]">
                  {strengthLabels[backupPasswordStrength.score]}
                  {backupPasswordStrength.score < MIN_BACKUP_PASSWORD_SCORE &&
                    ' — Minimum "Strong" required'}
                </p>
              </div>
            )}
            <div>
              <label htmlFor="confirm-backup-password" className="sr-only">
                Confirm backup password
              </label>
              <input
                id="confirm-backup-password"
                type="password"
                value={confirmBackupPassword}
                onChange={(e) => setConfirmBackupPassword(e.target.value)}
                placeholder="Confirm backup password"
                className={inputClass}
                autoComplete="new-password"
              />
            </div>
            <div>
              <label htmlFor="setup-master-password" className="sr-only">
                Current master password
              </label>
              <input
                id="setup-master-password"
                type="password"
                value={setupMasterPassword}
                onChange={(e) => setSetupMasterPassword(e.target.value)}
                placeholder="Current master password"
                className={inputClass}
                autoComplete="current-password"
              />
            </div>
            <button
              type="button"
              onClick={() => void handleSetupEncryption()}
              disabled={
                settingUpEncryption ||
                !backupPassword ||
                !confirmBackupPassword ||
                !setupMasterPassword ||
                !backupPasswordStrength ||
                backupPasswordStrength.score < MIN_BACKUP_PASSWORD_SCORE
              }
              className="rounded-md bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 disabled:opacity-50"
            >
              {settingUpEncryption ? 'Setting Up...' : 'Setup Encryption'}
            </button>
          </CardContent>
        </Card>
      )}

      {/* Configuration */}
      <Card>
        <CardHeader>
          <CardTitle>Backup Configuration</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <BackupOptionsGuide />

          {/* Auto-backup toggle */}
          <div className="flex items-center justify-between">
            <div>
              <p
                id="auto-backup-label"
                className="text-sm font-medium text-[hsl(var(--foreground))]"
              >
                Auto-backup
              </p>
              <p
                id="auto-backup-description"
                className="text-xs text-[hsl(var(--muted-foreground))]"
              >
                Send encrypted backup daily via email
              </p>
              {!isConfigured && (
                <p className="text-xs text-[hsl(var(--destructive))]">
                  Set up backup encryption first
                </p>
              )}
            </div>
            {/* `aria-labelledby`, not a duplicated `aria-label`: the switch's only
                content is the sliding knob, so it reached a screen reader as an
                unnamed control, and the words that name it are already on screen
                two elements away. Pointing at them means the spoken name and the
                visible one cannot drift (WCAG 2.5.3), which a hand-written label
                does not guarantee. `disabled` alone does not excuse the omission:
                the account that has not set up backup encryption yet is exactly
                the one being told what this control is for. */}
            <button
              type="button"
              onClick={() => setBackupEnabled(!backupEnabled)}
              disabled={!isConfigured}
              role="switch"
              aria-checked={backupEnabled}
              aria-labelledby="auto-backup-label"
              aria-describedby="auto-backup-description"
              className={cn(
                'relative h-6 w-11 rounded-full transition-colors disabled:opacity-50',
                backupEnabled ? 'bg-[hsl(var(--primary))]' : 'bg-[hsl(var(--muted))]',
              )}
            >
              <span
                className={cn(
                  'absolute left-0.5 top-0.5 h-5 w-5 rounded-full bg-white transition-transform',
                  backupEnabled && 'translate-x-5',
                )}
              />
            </button>
          </div>

          {/* Schedule hour. A real `<label htmlFor>` rather than the `<span>` that
              used to sit here: this is the one field on the page with neither a
              label nor a placeholder, so it was the one field with no accessible
              name at all — and a bare number spinner is precisely the control a
              reader cannot guess from context. */}
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-[hsl(var(--muted-foreground))]" />
              <label
                htmlFor="backup-schedule-hour"
                className="text-sm text-[hsl(var(--foreground))]"
              >
                Schedule (UTC hour)
              </label>
            </div>
            <input
              id="backup-schedule-hour"
              type="number"
              min={0}
              max={23}
              value={scheduleHour}
              onChange={(e) => setScheduleHour(Number(e.target.value))}
              className={cn(inputClass, 'w-20')}
            />
          </div>

          {/* Backup recipients */}
          <div>
            <div className="mb-1 flex items-center gap-2">
              <Mail className="h-4 w-4 text-[hsl(var(--muted-foreground))]" />
              <span className="text-sm text-[hsl(var(--foreground))]">Backup Recipients</span>
              <span className="text-xs text-[hsl(var(--muted-foreground))]">
                ({String(backupEmails.length)}/{String(MAX_BACKUP_EMAILS)})
              </span>
            </div>
            {backupEmails.length > 0 && (
              <div className="mb-2 space-y-1">
                {backupEmails.map((email, index) => (
                  <div
                    key={email}
                    className="flex items-center justify-between rounded-md border border-[hsl(var(--border))] px-3 py-1.5"
                  >
                    <span className="flex min-w-0 flex-col">
                      <span className="truncate text-sm text-[hsl(var(--foreground))]">
                        {email}
                      </span>
                      <span className={cn('text-xs', recipientStatus(email, recipients).className)}>
                        {recipientStatus(email, recipients).label}
                      </span>
                    </span>
                    <button
                      type="button"
                      onClick={() => handleRemoveEmail(index)}
                      className="ml-2 rounded p-0.5 text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--destructive))]"
                      aria-label={`Remove ${email}`}
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
            {backupEmails.length < MAX_BACKUP_EMAILS && (
              <div className="flex gap-2">
                <input
                  type="email"
                  value={newEmailInput}
                  onChange={(e) => setNewEmailInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      handleAddEmail();
                    }
                  }}
                  placeholder="Add backup email"
                  className={inputClass}
                />
                <button
                  type="button"
                  onClick={handleAddEmail}
                  disabled={!newEmailInput.trim()}
                  className="inline-flex items-center gap-1 rounded-md bg-[hsl(var(--primary))] px-3 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 disabled:opacity-50"
                >
                  <Plus className="h-4 w-4" /> Add
                </button>
              </div>
            )}
            <p className="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
              With no recipients listed, backups go to your account email. Every other address
              receives a backup only after it confirms, by following the link emailed to it. After a
              password reset, a password change or signing out everywhere, other addresses are
              suspended until you save the list again.
            </p>
            <div className="mt-3 space-y-2">
              <label
                htmlFor="recipients-master-password"
                className="block text-sm text-[hsl(var(--foreground))]"
              >
                Master password (required to change recipients)
              </label>
              <input
                id="recipients-master-password"
                type="password"
                autoComplete="current-password"
                value={recipientsMasterPassword}
                onChange={(e) => setRecipientsMasterPassword(e.target.value)}
                placeholder="Master password to save recipients"
                className={inputClass}
              />
              <button
                type="button"
                onClick={() => void handleSaveRecipients()}
                disabled={savingRecipients || !recipientsNeedSaving || !recipientsMasterPassword}
                className="rounded-md bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 disabled:opacity-50"
              >
                {savingRecipients ? 'Saving...' : 'Save Recipients'}
              </button>
            </div>
          </div>

          {/* Action buttons */}
          <div className="flex flex-wrap gap-3 pt-2">
            <button
              type="button"
              onClick={() => void handleSave()}
              disabled={saving}
              className="rounded-md bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 disabled:opacity-50"
            >
              {saving ? 'Saving...' : 'Save Settings'}
            </button>
            <button
              type="button"
              onClick={() => void handleTriggerBackup()}
              disabled={triggering || !isConfigured}
              title={!isConfigured ? 'Set up backup encryption first' : undefined}
              className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--input))] px-4 py-2 text-sm font-medium text-[hsl(var(--foreground))] hover:bg-[hsl(var(--accent))] disabled:opacity-50"
            >
              <Play className="h-4 w-4" /> {triggering ? 'Triggering...' : 'Backup Now'}
            </button>
            <button
              type="button"
              onClick={() => void handleDownload()}
              disabled={downloading || !isConfigured || fullBackupRunning}
              title={!isConfigured ? 'Set up backup encryption first' : undefined}
              className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--input))] px-4 py-2 text-sm font-medium text-[hsl(var(--foreground))] hover:bg-[hsl(var(--accent))] disabled:opacity-50"
            >
              {downloading ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Download className="h-4 w-4" />
              )}
              {downloading ? 'Downloading...' : 'Download Latest'}
            </button>
            <button
              type="button"
              ref={fullBackupButtonRef}
              onClick={() => {
                setShowDownloadPassword(false);
                setDownloadBackupPassword('');
                setShowFullBackup(true);
              }}
              disabled={!isConfigured || documentsConfig?.enabled !== true || fullBackupRunning}
              title={!isConfigured ? 'Set up backup encryption first' : undefined}
              className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--input))] px-4 py-2 text-sm font-medium text-[hsl(var(--foreground))] hover:bg-[hsl(var(--accent))] disabled:opacity-50"
            >
              <Database className="h-4 w-4" /> Full Backup
            </button>
          </div>
          {isConfigured && documentsConfig?.enabled === false && (
            <p className="text-xs text-[hsl(var(--muted-foreground))]">
              Full Backup needs a server that stores documents. This one does not, so Download
              Latest already saves everything this account holds.
            </p>
          )}

          {/* Download backup password prompt */}
          {showDownloadPassword && (
            <BackupPasswordPrompt
              description="Enter your backup password to sign the download with an integrity signature."
              value={downloadBackupPassword}
              onChange={setDownloadBackupPassword}
              onSubmit={() => void handleDownload()}
              onCancel={() => {
                setShowDownloadPassword(false);
                setDownloadBackupPassword('');
              }}
              submitLabel="Download"
              busyLabel="Downloading..."
              busy={downloading}
              inputClass={inputClass}
            />
          )}

          {showFullBackup && (
            <FullBackupPanel
              inputClass={inputClass}
              onClose={() => {
                setShowFullBackup(false);
                // The panel's control that had the focus is gone; give it back here.
                fullBackupButtonRef.current?.focus();
              }}
              onRunningChange={setFullBackupRunning}
              onFinished={refreshHistory}
            />
          )}
        </CardContent>
      </Card>

      {/* Restore from backup */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Upload className="h-5 w-5" /> Restore from Backup
          </CardTitle>
        </CardHeader>
        <CardContent>
          {showRestore ? (
            <div className="space-y-4">
              <div>
                {/* `htmlFor`/`id`, because a `<label>` that is merely NEXT TO an
                    input labels nothing: the file picker had no accessible name,
                    and it is the control the whole panel exists for. */}
                <label
                  htmlFor="restore-backup-file"
                  className="mb-1 block text-sm font-medium text-[hsl(var(--foreground))]"
                >
                  Backup File
                </label>
                <input
                  id="restore-backup-file"
                  type="file"
                  onChange={(e) => setRestoreFile(e.target.files?.[0] ?? null)}
                  className="block w-full text-sm text-[hsl(var(--foreground))] file:mr-4 file:rounded-md file:border-0 file:bg-[hsl(var(--primary))] file:px-4 file:py-2 file:text-sm file:font-medium file:text-[hsl(var(--primary-foreground))]"
                  accept=".enc,.hvbackup"
                />
              </div>
              <div>
                <label htmlFor="restore-password" className="sr-only">
                  Backup encryption password for restore
                </label>
                <input
                  id="restore-password"
                  type="password"
                  value={restorePassword}
                  onChange={(e) => setRestorePassword(e.target.value)}
                  placeholder="Backup encryption password"
                  className={inputClass}
                />
              </div>
              <div>
                <label className="mb-1 block text-sm font-medium text-[hsl(var(--foreground))]">
                  Conflict Strategy
                </label>
                <p className="mb-2 text-xs text-[hsl(var(--muted-foreground))]">
                  How to handle items that already exist in your vault
                </p>
                <div className="flex flex-col gap-2">
                  {(
                    [
                      ['skip', 'Skip', 'Keep existing items and documents, skip duplicates'],
                      [
                        'overwrite',
                        'Overwrite',
                        'Replace existing items, and the details of existing documents, with backup data',
                      ],
                      [
                        'keep_both',
                        'Keep Both',
                        'Keep existing items and documents, and add copies from the backup',
                      ],
                    ] as const
                  ).map(([value, label, description]) => (
                    <label key={value} className="flex items-start gap-2 cursor-pointer">
                      <input
                        type="radio"
                        name="restore-conflict-strategy"
                        value={value}
                        checked={restoreConflictStrategy === value}
                        onChange={() => setRestoreConflictStrategy(value)}
                        className="mt-0.5"
                      />
                      <div>
                        <span className="text-sm font-medium text-[hsl(var(--foreground))]">
                          {label}
                        </span>
                        <p className="text-xs text-[hsl(var(--muted-foreground))]">{description}</p>
                      </div>
                    </label>
                  ))}
                </div>
              </div>
              <p className="text-xs text-[hsl(var(--muted-foreground))]">
                {FULL_RESTORE_PAUSE_STATEMENT}
              </p>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setShowRestore(false)}
                  disabled={restoring}
                  className="rounded-md px-3 py-2 text-sm text-[hsl(var(--foreground))] hover:bg-[hsl(var(--accent))] disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => void handleRestore()}
                  disabled={restoring || !restoreFile || !restorePassword}
                  className="rounded-md bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 disabled:opacity-50"
                >
                  {restoring ? 'Restoring...' : 'Restore'}
                </button>
              </div>
            </div>
          ) : (
            <button
              ref={restoreOpenerRef}
              type="button"
              onClick={() => setShowRestore(true)}
              className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--input))] px-4 py-2 text-sm font-medium text-[hsl(var(--foreground))] hover:bg-[hsl(var(--accent))]"
            >
              <Upload className="h-4 w-4" /> Restore from File
            </button>
          )}
          {/* Mounted from the first render and only its words change, so the start and
              the end of a full restore's documents phase are announced. */}
          <p role="status" data-testid="document-restore-announcement" className="sr-only">
            {documentRestore === null
              ? ''
              : documentRestore.kind === 'running'
                ? 'Restoring the documents of a full backup. Keep this page open until it finishes.'
                : 'Restoring the documents of a full backup has ended.'}
          </p>
          {documentRestore && (
            <DocumentRestoreStatus
              state={documentRestore}
              onStop={stopDocumentRestore}
              onDismiss={() => {
                setDocumentRestore(null);
                // The summary that had the focus is gone; the form's opener takes it.
                restoreOpenerRef.current?.focus();
              }}
            />
          )}
        </CardContent>
      </Card>

      {/* Unverified-restore confirmation — nothing is sent until this is answered.
          Rendered OUTSIDE the restore panel on purpose: closing the panel would
          otherwise unmount the prompt with no answer, stranding the awaiting
          restore holding the unwrapped backup wrapping key and reporting nothing.
          The primary button is deliberately not called "Restore": two suites and
          two E2E specs already click a control by that exact name. */}
      <Dialog
        open={unverifiedRestore !== null}
        onOpenChange={(open) => {
          if (!open) answerUnverifiedRestore(false);
        }}
      >
        <DialogContent className="max-w-md" onClose={() => answerUnverifiedRestore(false)}>
          <DialogHeader>
            <DialogTitle>Restore a backup that could not be verified</DialogTitle>
            <DialogDescription>
              {unverifiedRestore === 'self_signed'
                ? 'This file’s integrity signature could only be checked against key material the file itself carries, so it shows that the file agrees with itself and nothing about where the file came from. A backup from another account, or one taken before you changed your backup password, looks exactly like this.'
                : 'This file carries no integrity signature at all, so there is no way to tell whether it is still the file that was written. A backup that arrived by email is never signed — the server assembles it and has no backup password to sign with — and backups written before signing existed look the same way.'}
            </DialogDescription>
          </DialogHeader>
          <ul className="list-disc space-y-1 pl-5 text-sm text-[hsl(var(--foreground))]">
            <li>
              Its entries are added to your vault and sealed under this account&apos;s vault key, so
              anything altered in the file since it was written is restored as the file says it.
            </li>
            <li>
              Your existing entries are replaced only if you chose <strong>Overwrite</strong>.
            </li>
            {confirmingFullBackup && <li>Its documents are added to your account the same way.</li>}
            <li>Continue only if you know where this file came from.</li>
          </ul>
          <DialogFooter>
            <button
              type="button"
              onClick={() => answerUnverifiedRestore(false)}
              className="rounded-md px-3 py-2 text-sm text-[hsl(var(--foreground))] hover:bg-[hsl(var(--accent))]"
            >
              Cancel Restore
            </button>
            <button
              type="button"
              onClick={() => answerUnverifiedRestore(true)}
              className="rounded-md bg-[hsl(var(--primary))] px-3 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90"
            >
              Restore Unverified Backup
            </button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Change backup password */}
      {isConfigured && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Key className="h-5 w-5" /> Change Backup Password
            </CardTitle>
          </CardHeader>
          <CardContent>
            {showChangePassword ? (
              <div className="space-y-4">
                {/*
                  Changing the backup password re-seals the CURRENT vault key under
                  a new backup key, replacing the copy stored now. After a master
                  password reset that copy may be the only key that still opens
                  the entries the reset left unreadable, so say so before it goes.
                */}
                {backupKeyCopyStored && (
                  <p className="text-xs text-[hsl(var(--muted-foreground))]">
                    This replaces the copy of your vault key your backup holds. If a master password
                    reset left entries you cannot open, recover them first under Settings,
                    Unreadable Entries.
                  </p>
                )}
                <div>
                  <label htmlFor="change-backup-current-password" className="sr-only">
                    Current master password
                  </label>
                  <input
                    id="change-backup-current-password"
                    type="password"
                    value={changeBackupCurrentPassword}
                    onChange={(e) => setChangeBackupCurrentPassword(e.target.value)}
                    placeholder="Current master password"
                    className={inputClass}
                    autoComplete="current-password"
                  />
                </div>
                <div>
                  <label htmlFor="new-backup-password" className="sr-only">
                    New backup password
                  </label>
                  <input
                    id="new-backup-password"
                    type="password"
                    value={newBackupPassword}
                    onChange={(e) => setNewBackupPassword(e.target.value)}
                    placeholder="New backup password"
                    className={inputClass}
                    autoComplete="new-password"
                  />
                </div>
                {newBackupPasswordStrength && (
                  <div className="space-y-1.5">
                    <div className="flex h-1.5 w-full gap-1">
                      {[0, 1, 2, 3, 4].map((i) => (
                        <div
                          key={i}
                          className={cn(
                            'h-full flex-1 rounded-full transition-colors',
                            i <= newBackupPasswordStrength.score
                              ? strengthColors[newBackupPasswordStrength.score]
                              : 'bg-[hsl(var(--muted))]',
                          )}
                        />
                      ))}
                    </div>
                    <p className="text-xs text-[hsl(var(--muted-foreground))]">
                      {strengthLabels[newBackupPasswordStrength.score]}
                      {newBackupPasswordStrength.score < MIN_BACKUP_PASSWORD_SCORE &&
                        ' — Minimum "Strong" required'}
                    </p>
                  </div>
                )}
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setShowChangePassword(false)}
                    className="rounded-md px-3 py-2 text-sm text-[hsl(var(--foreground))] hover:bg-[hsl(var(--accent))]"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleChangeBackupPassword()}
                    disabled={
                      changingBackupPassword ||
                      !changeBackupCurrentPassword ||
                      !newBackupPassword ||
                      !newBackupPasswordStrength ||
                      newBackupPasswordStrength.score < MIN_BACKUP_PASSWORD_SCORE
                    }
                    className="rounded-md bg-[hsl(var(--primary))] px-4 py-2 text-sm font-medium text-[hsl(var(--primary-foreground))] hover:opacity-90 disabled:opacity-50"
                  >
                    {changingBackupPassword ? 'Changing...' : 'Change Password'}
                  </button>
                </div>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setShowChangePassword(true)}
                className="text-sm text-[hsl(var(--primary))] hover:underline"
              >
                Change backup encryption password
              </button>
            )}
          </CardContent>
        </Card>
      )}

      {/* Backup history */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <History className="h-5 w-5" /> Backup History
          </CardTitle>
          <CardDescription>
            {historyTotal === null
              ? 'Every backup and download, newest first'
              : `${String(historyTotal)} ${historyTotal === 1 ? 'entry' : 'entries'}, newest first`}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {historyLoading ? (
            <div
              role="status"
              className="flex items-center justify-center gap-2 py-6 text-sm text-[hsl(var(--muted-foreground))]"
            >
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading backup history…
            </div>
          ) : historyError ? (
            <div className="flex flex-col items-center gap-2 py-6 text-center">
              <p role="alert" className="text-sm text-[hsl(var(--destructive))]">
                Backup history could not be loaded.
              </p>
              <button
                type="button"
                onClick={refreshHistory}
                className="rounded-md border border-[hsl(var(--input))] px-3 py-1.5 text-sm text-[hsl(var(--foreground))] transition-colors hover:bg-[hsl(var(--accent))]"
              >
                Retry
              </button>
            </div>
          ) : history.length === 0 ? (
            <p className="py-6 text-center text-sm text-[hsl(var(--muted-foreground))]">
              No backup history
            </p>
          ) : (
            <div className="space-y-2">
              {/* No `.slice()` here: the SERVER decides the page size, and slicing
                  on top of it was what made everything past the first page
                  unreachable. */}
              {history.map((entry) => (
                <div
                  key={entry._id}
                  className="flex items-center justify-between rounded-lg border border-[hsl(var(--border))] p-3"
                >
                  <div className="flex items-center gap-3">
                    {entry.status === 'success' ? (
                      <CheckCircle className="h-5 w-5 text-green-500" />
                    ) : (
                      <XCircle className="h-5 w-5 text-red-500" />
                    )}
                    <div>
                      <span
                        className={cn(
                          'inline-flex rounded-full px-2 py-0.5 text-xs font-medium',
                          entry.status === 'success'
                            ? 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300'
                            : 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300',
                        )}
                      >
                        {entry.status}
                      </span>
                      <p className="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
                        {new Date(entry.timestamp).toLocaleString()}
                        {entry.itemCount != null && ` \u00B7 ${String(entry.itemCount)} items`}
                        {entry.fileSizeBytes != null &&
                          ` \u00B7 ${(entry.fileSizeBytes / 1024).toFixed(1)} KB`}
                      </p>
                      {entry.errorMessage && (
                        <p className="mt-0.5 text-xs text-[hsl(var(--destructive))]">
                          {entry.errorMessage}
                        </p>
                      )}
                    </div>
                  </div>
                  <span className="text-xs text-[hsl(var(--muted-foreground))]">
                    {entry.sentTo.join(', ')}
                  </span>
                </div>
              ))}
              {historyTotalPages > 1 && (
                <Pagination
                  page={historyPage}
                  totalPages={historyTotalPages}
                  label="backup history entries"
                  onPageChange={setHistoryPage}
                  {...(historyTotal === null ? {} : { total: historyTotal })}
                  className="pt-2"
                />
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
