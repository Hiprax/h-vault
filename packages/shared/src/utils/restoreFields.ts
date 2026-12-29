/**
 * The fields a restore reads from each row of a backup file, besides its `_id`.
 *
 * ONE definition for both ends. The server stores nothing outside these lists, and the
 * browser sends nothing outside them: a file is picked by hand, so it may be a backup
 * with something added to it, or hold text its owner never meant to upload. A field
 * added to a model reaches a restore only when it is named here.
 *
 * `_id` is in neither list because it is never stored as given: it is what a row is
 * matched to the account's own by.
 *
 * `searchHash` is left out on purpose: a backup written by an earlier release carries a
 * keyed hash of each row's name, and nothing stores one any more (F-12).
 */
export const RESTORED_FOLDER_FIELDS = [
  'encryptedName',
  'nameIv',
  'nameTag',
  'parentId',
  'icon',
  'color',
  'sortOrder',
] as const;

/** As {@link RESTORED_FOLDER_FIELDS}, of a vault item. */
export const RESTORED_ITEM_FIELDS = [
  'encryptedData',
  'dataIv',
  'dataTag',
  'encryptedName',
  'nameIv',
  'nameTag',
  'itemType',
  'tags',
  'favorite',
  'folderId',
  'passwordHistory',
] as const;

/** Every field of one entry of an item's `passwordHistory`. */
export const RESTORED_HISTORY_FIELDS = ['encryptedPassword', 'iv', 'tag', 'changedAt'] as const;
