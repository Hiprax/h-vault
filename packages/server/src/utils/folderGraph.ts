import mongoose from 'mongoose';
import { MAX_FOLDER_NESTING_DEPTH, MAX_FOLDERS_PER_USER } from '@hvault/shared';
import { Folder } from '../models/Folder.js';

/**
 * Shared folder-graph helpers.
 *
 * Two questions, asked in two ways. A single folder being created or moved asks the
 * DATABASE for that folder's ancestors (`getAncestorChain`, `hasCycle`): one query,
 * whatever the account holds. A restore has written many folders at once and must find
 * every cycle among them, so it reads all the parents ONCE and walks them in memory
 * (`cycleClosingFolders`); one ancestor query per folder there costs minutes.
 */

/**
 * Retrieves the full ancestor chain of a folder in a single DB query using
 * `$graphLookup`.  This replaces the previous N+1-query approach that issued
 * one `findOne` per ancestor level (up to 50 sequential queries in the worst
 * case).
 *
 * `$graphLookup` is cycle-safe: it terminates at `maxDepth` and never revisits a
 * node, so a genuine cycle among the user's folders surfaces as the folder
 * appearing in its OWN ancestor chain (see `hasCycle`).
 *
 * `maxDepth` bounds the recursion. It defaults to `MAX_FOLDER_NESTING_DEPTH`,
 * which is what the depth/circular-reference guards in `folderController` need
 * (a chain that reaches the nesting cap is treated as over-deep). The cycle
 * detector overrides it (see `hasCycle`) because a cycle's start node only
 * reappears in its own ancestor set at recursion depth `cycleLength - 1`, so a
 * cap of 50 would miss any cycle of 52+ folders.
 */
export async function getAncestorChain(
  folderId: string,
  userId: string,
  maxDepth: number = MAX_FOLDER_NESTING_DEPTH,
): Promise<{ ancestorIds: string[]; depth: number }> {
  const result = await Folder.aggregate<{
    ancestors: { _id: mongoose.Types.ObjectId }[];
  }>([
    {
      $match: {
        _id: new mongoose.Types.ObjectId(folderId),
        userId: new mongoose.Types.ObjectId(userId),
      },
    },
    {
      $graphLookup: {
        from: 'folders',
        startWith: '$parentId',
        connectFromField: 'parentId',
        connectToField: '_id',
        as: 'ancestors',
        maxDepth,
        restrictSearchWithMatch: { userId: new mongoose.Types.ObjectId(userId) },
      },
    },
    { $project: { 'ancestors._id': 1 } },
  ]);

  if (!result[0]) {
    return { ancestorIds: [], depth: 0 };
  }

  const ancestorIds = result[0].ancestors.map((a) => a._id.toString());
  // depth = ancestor count + 1 (the folder itself)
  return { ancestorIds, depth: ancestorIds.length + 1 };
}

/**
 * Self-membership cycle predicate: returns `true` iff `folderId` appears in its
 * OWN ancestor chain — the only reliable signal of a real cycle among the
 * user's folders. Because `$graphLookup` is cycle-safe, a genuine `A → B → A`
 * (or longer) loop surfaces as the folder being one of its own ancestors.
 *
 * DELIBERATELY NOT a `depth >= MAX_FOLDER_NESTING_DEPTH` check: a legitimate
 * ACYCLIC chain can reach the maximum nesting depth without being cyclic, and
 * flagging it would wrongly detach a valid maximum-depth leaf. Callers that
 * need to reject an over-deep-but-acyclic re-parent (e.g. `updateFolder`) apply
 * their own depth guard on top of this predicate.
 *
 * The ancestor traversal is bounded by `MAX_FOLDERS_PER_USER`, NOT by
 * `MAX_FOLDER_NESTING_DEPTH`: a cycle's start node only re-enters its own
 * ancestor set at recursion depth `cycleLength - 1`, and a restore writes folders
 * directly, bypassing the nesting-depth guard, so chains far longer than 50 can be
 * stored and one re-parent can then close a cycle as long. A cycle can involve
 * at most every folder the user owns, so a cap of `MAX_FOLDERS_PER_USER`
 * guarantees the start node is reached for ANY real cycle. For acyclic data the
 * traversal still stops at the real root well before the cap, so the higher
 * ceiling costs nothing in the common case.
 */
export async function hasCycle(folderId: string, userId: string): Promise<boolean> {
  const { ancestorIds } = await getAncestorChain(folderId, userId, MAX_FOLDERS_PER_USER);
  return ancestorIds.includes(folderId);
}

/** A folder as `cycleClosingFolders` reads it: its id, and its parent's when it has one. */
export interface FolderParent {
  _id: mongoose.Types.ObjectId;
  parentId?: mongoose.Types.ObjectId | null | undefined;
}

/**
 * Of every cycle among `folders`, the ONE folder whose parent closes it: clearing the
 * parent of each folder returned leaves no cycle, and no other folder needs to change.
 *
 * Each folder has one parent, so walking up from any of them reaches a root, a folder
 * an earlier walk already settled, or a folder of this same walk; only the last is a
 * cycle, and the folder just left is the one that closes it. A folder that merely HANGS
 * OFF a cycle is on the walk too but is never met twice, so it is never returned. Every
 * folder is passed once, so the cost is one step per folder.
 */
export function cycleClosingFolders(
  folders: readonly FolderParent[],
): { _id: mongoose.Types.ObjectId; parentId: mongoose.Types.ObjectId }[] {
  const byId = new Map(folders.map((folder) => [String(folder._id), folder]));
  /** Which walk reached a folder first. */
  const reachedBy = new Map<FolderParent, FolderParent>();
  const closing: ReturnType<typeof cycleClosingFolders> = [];
  for (const start of folders) {
    let current: FolderParent | undefined = start;
    while (current !== undefined && !reachedBy.has(current)) {
      reachedBy.set(current, start);
      const { _id, parentId }: FolderParent = current;
      if (!parentId) break;
      current = byId.get(String(parentId));
      if (current !== undefined && reachedBy.get(current) === start) {
        closing.push({ _id, parentId });
      }
    }
  }
  return closing;
}
