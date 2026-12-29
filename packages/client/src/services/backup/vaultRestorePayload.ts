/**
 * What a restore sends to the server: the fields it reads, each one named.
 *
 * The file is whatever the user picked. It used to be sent almost whole, so the
 * wrong file, a readable export of another program among them, travelled to a server
 * that must never see readable secrets, and was then reported as restored. So a file
 * without a list of items or folders is refused before anything else happens, and of any
 * other only the version, the date and the fields named below leave the browser.
 */
import {
  RESTORED_FOLDER_FIELDS,
  RESTORED_HISTORY_FIELDS,
  RESTORED_ITEM_FIELDS,
} from '@hvault/shared';

type Row = Record<string, unknown>;

/** A parsed file with the two lists a backup is made of: at least one, and nothing else in their place. */
export interface VaultBackupContents {
  items?: Row[];
  folders?: Row[];
  [key: string]: unknown;
}

/**
 * Is `parsed` a vault backup at all? It is an object, it holds `items` or `folders`, and
 * whichever it holds is a list. An empty list is one: an empty vault has a backup too.
 */
export function isVaultBackup(parsed: unknown): parsed is VaultBackupContents {
  if (typeof parsed !== 'object' || parsed === null) return false;
  const { items, folders } = parsed as Row;
  const given = [items, folders].filter((list) => list !== undefined);
  return given.length > 0 && given.every(Array.isArray);
}

/** `source`'s own values of `fields`, an absent one left absent. */
function pick(source: Row, fields: readonly string[]): Row {
  return Object.fromEntries(
    fields.filter((field) => Object.hasOwn(source, field)).map((field) => [field, source[field]]),
  );
}

/** An item as it is sent. Its previous passwords are rows of their own, so they are picked from too. */
function itemToSend(item: Row): Row {
  const { passwordHistory, ...sent } = pick(item, ['_id', ...RESTORED_ITEM_FIELDS]);
  if (!Array.isArray(passwordHistory)) return sent;
  return {
    ...sent,
    // An entry that is no record cannot be opened by anybody: it alone is left out, as
    // it is when the row is sealed again.
    passwordHistory: (passwordHistory as unknown[])
      .filter(
        (entry): entry is Row =>
          typeof entry === 'object' && entry !== null && !Array.isArray(entry),
      )
      .map((entry) => pick(entry, RESTORED_HISTORY_FIELDS)),
  };
}

/**
 * The `data` of a restore request. `rows` are the file's rows as they are to be stored,
 * opened and sealed again where they had to be; a list the file did not have stays absent.
 *
 * Each row keeps its `_id`: the server matches it to the account's own row by it, and
 * without it every strategy would store the whole vault a second time.
 */
export function buildRestorePayload(
  file: VaultBackupContents,
  rows: { items: Row[] | undefined; folders: Row[] | undefined },
): string {
  const { version, exportDate } = file;
  return JSON.stringify({
    ...(typeof version === 'number' || typeof version === 'string' ? { version } : {}),
    ...(typeof exportDate === 'string' ? { exportDate } : {}),
    ...(rows.items ? { items: rows.items.map(itemToSend) } : {}),
    ...(rows.folders
      ? { folders: rows.folders.map((row) => pick(row, ['_id', ...RESTORED_FOLDER_FIELDS])) }
      : {}),
  });
}
