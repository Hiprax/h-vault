/**
 * Opening the rows of a backup file, each under the first key that opens it.
 *
 * One backup can hold rows sealed under two vault keys. After a master password reset
 * the account's new entries are under the new key while everything from before it stays
 * under the old one, whose only copy is the one the backup password opens; and a copy
 * left behind by an older version may open neither. So a restore offers every key the
 * file and the session can provide, in a fixed order, and each row is opened on its own:
 *
 *   1. `master-wrapper`: the vault key wrapped in the file under the master key;
 *   2. `backup-copy`: the vault key wrapped in the file under the file's backup key;
 *   3. `live`: the vault key this session holds.
 *
 * AES-GCM refuses a wrong key, so trying another one can add a row and never change one.
 *
 * This module only OPENS. It never seals (a restored row is sealed unbound, and
 * `BackupSettingsPage` is one of the two places allowed to do that) and never decides
 * which key the account uses: a backup's key is read with, never adopted.
 *
 * Not `vaultRows.ts`'s readers, which carry a stored row across a rotation: there one
 * unreadable previous password refuses the row, because carrying it across half-opened
 * would lose it. A restore keeps the row and leaves out that one entry, and its rows are
 * unvalidated file content.
 */
import type { ItemType } from '@hvault/shared';
import {
  decryptVaultField,
  isBoundField,
  type VaultFieldBinding,
  type VaultFieldCiphertext,
} from '../crypto/vaultField.js';

/** A vault key the rows of a backup may be sealed under. */
export interface RestoreKeyCandidate {
  readonly source: 'master-wrapper' | 'backup-copy' | 'live';
  readonly key: CryptoKey;
  /** Its bytes are the live vault key's, wherever it was read from. */
  readonly isLive: boolean;
}

/** An item's plaintext, for the caller to seal again. */
export interface OpenedItemFields {
  data: string;
  name: string;
  /**
   * The previous passwords that opened, or `null` when the row carries no list of them.
   * NOT an empty list: a restore that overwrites an entry would store it and erase the
   * previous passwords the account still has.
   */
  history: { password: string; changedAt: unknown }[] | null;
}

/** One row of the file, and what opening it came to: `null` when no candidate opened it. */
export interface RestoreRow<Fields> {
  row: Record<string, unknown>;
  opened: {
    openedBy: RestoreKeyCandidate['source'];
    /**
     * The plaintext to seal under the live key before the row is sent, or `null` when
     * the row is already sealed as it must be stored and travels as it is.
     */
    reseal: Fields | null;
  } | null;
}

/** One sealed field of a row, or `null` when any of its three parts is missing. */
function sealedField(
  row: Record<string, unknown>,
  names: readonly [encrypted: string, iv: string, tag: string],
): VaultFieldCiphertext | null {
  const [encrypted, iv, tag] = names.map((name) => row[name]);
  return typeof encrypted === 'string' &&
    typeof iv === 'string' &&
    typeof tag === 'string' &&
    encrypted !== '' &&
    iv !== '' &&
    tag !== ''
    ? { encrypted, iv, tag }
    : null;
}

/** The row's OWN recorded id: a bound field was sealed to the row it was backed up from. */
function recordedId(row: Record<string, unknown>): string {
  return typeof row._id === 'string' ? row._id : '';
}

/** A row's entries of previous passwords, malformed ones left out, or `null` for no list. */
function historyEntries(
  history: unknown,
): { field: VaultFieldCiphertext; changedAt: unknown }[] | null {
  if (!Array.isArray(history)) return null;
  return (history as unknown[]).flatMap((entry) => {
    if (typeof entry !== 'object' || entry === null) return [];
    const record = entry as Record<string, unknown>;
    const field = sealedField(record, ['encryptedPassword', 'iv', 'tag']);
    return field === null ? [] : [{ field, changedAt: record.changedAt }];
  });
}

/** Open every one of `fields` under the first candidate that opens them all. */
async function openUnderFirstKey(
  fields: readonly (readonly [VaultFieldCiphertext, VaultFieldBinding])[],
  candidates: readonly RestoreKeyCandidate[],
): Promise<{ candidate: RestoreKeyCandidate; plaintexts: string[] } | null> {
  for (const candidate of candidates) {
    try {
      const plaintexts: string[] = [];
      for (const [field, binding] of fields) {
        plaintexts.push(await decryptVaultField(field, binding, candidate.key));
      }
      return { candidate, plaintexts };
    } catch {
      // Not this key, or not a field any key opens: the next one is tried all the same.
    }
  }
  return null;
}

/** Open one item, or report that no candidate does. */
async function openItem(
  row: Record<string, unknown>,
  candidates: readonly RestoreKeyCandidate[],
): Promise<RestoreRow<OpenedItemFields>['opened']> {
  const data = sealedField(row, ['encryptedData', 'dataIv', 'dataTag']);
  const name = sealedField(row, ['encryptedName', 'nameIv', 'nameTag']);
  if (data === null || name === null) return null;
  const rowId = recordedId(row);
  const found = await openUnderFirstKey(
    [
      [data, { role: 'item.data', rowId, itemType: row.itemType as ItemType }],
      [name, { role: 'item.name', rowId }],
    ],
    candidates,
  );
  if (found === null) return null;

  const { source: openedBy, key, isLive } = found.candidate;
  const entries = historyEntries(row.passwordHistory);
  // A bound field is sealed to the id of the row it was backed up from, and the server
  // decides the restored row's id (a row this account does not own, or a `keep_both`
  // copy, gets a fresh one). So a row with ANY bound field, a previous password
  // included, is sealed again even when it is under the live key already.
  const bound =
    isBoundField(data.iv) ||
    isBoundField(name.iv) ||
    (entries ?? []).some((entry) => isBoundField(entry.field.iv));
  if (isLive && !bound) return { openedBy, reseal: null };

  let history: OpenedItemFields['history'] = null;
  if (entries !== null) {
    history = [];
    for (const { field, changedAt } of entries) {
      try {
        const password = await decryptVaultField(
          field,
          { role: 'item.password-history', rowId },
          key,
        );
        history.push({ password, changedAt });
      } catch {
        // One unreadable previous password must not drop an entry whose current one
        // is fine: only it is left out.
      }
    }
  }
  const [dataText, nameText] = found.plaintexts as [string, string];
  return { openedBy, reseal: { data: dataText, name: nameText, history } };
}

/** Open one folder, or report that no candidate does. */
async function openFolder(
  row: Record<string, unknown>,
  candidates: readonly RestoreKeyCandidate[],
): Promise<RestoreRow<string>['opened']> {
  const name = sealedField(row, ['encryptedName', 'nameIv', 'nameTag']);
  if (name === null) return null;
  const found = await openUnderFirstKey(
    [[name, { role: 'folder.name', rowId: recordedId(row) }]],
    candidates,
  );
  if (found === null) return null;
  const { source: openedBy, isLive } = found.candidate;
  if (isLive && !isBoundField(name.iv)) return { openedBy, reseal: null };
  const [nameText] = found.plaintexts as [string];
  return { openedBy, reseal: nameText };
}

/**
 * The items of a backup, opened one at a time and in order, so a whole vault is never
 * held in the clear at once.
 */
export async function* openRestoreItems(
  rows: readonly Record<string, unknown>[],
  candidates: readonly RestoreKeyCandidate[],
): AsyncGenerator<RestoreRow<OpenedItemFields>> {
  for (const row of rows) yield { row, opened: await openItem(row, candidates) };
}

/** The folders of a backup, opened the same way; what is sealed again is the name. */
export async function* openRestoreFolders(
  rows: readonly Record<string, unknown>[],
  candidates: readonly RestoreKeyCandidate[],
): AsyncGenerator<RestoreRow<string>> {
  for (const row of rows) yield { row, opened: await openFolder(row, candidates) };
}
