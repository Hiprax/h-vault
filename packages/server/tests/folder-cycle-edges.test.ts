/**
 * SEC-07: which parents a restore clears to break the folder cycles of a backup.
 *
 * `cycleClosingFolders` decides it in memory, from one read of every folder's parent.
 * Every way of giving up to five folders a parent is tried, against a judgement made
 * from the parent map alone: follow the parents until one repeats or there is none.
 */
import mongoose from 'mongoose';
import { describe, expect, it } from 'vitest';
import { MAX_FOLDERS_PER_USER } from '@hvault/shared';
import { cycleClosingFolders, type FolderParent } from '../src/utils/folderGraph.js';

const idOf = (index: number): mongoose.Types.ObjectId =>
  new mongoose.Types.ObjectId(index.toString(16).padStart(24, '0'));

/** `parents[i]` is the index of folder i's parent, or `null` for a root. */
const foldersOf = (parents: readonly (number | null)[]): FolderParent[] =>
  parents.map((parent, i) =>
    parent === null ? { _id: idOf(i) } : { _id: idOf(i), parentId: idOf(parent) },
  );

/** The folders on a cycle, one sorted list per cycle, read off the parent map. */
function cyclesOf(parents: readonly (number | null)[]): number[][] {
  const cycles = new Map<string, number[]>();
  for (let start = 0; start < parents.length; start += 1) {
    const walked = [start];
    let at = parents[start] ?? null;
    while (at !== null && !walked.includes(at)) {
      walked.push(at);
      at = parents[at] ?? null;
    }
    if (at === start) {
      const members = walked.sort((a, b) => a - b);
      cycles.set(members.join(), members);
    }
  }
  return [...cycles.values()];
}

const brokenIndexes = (parents: readonly (number | null)[]): number[] =>
  cycleClosingFolders(foldersOf(parents)).map(({ _id, parentId }) => {
    const index = parseInt(String(_id), 16);
    // The parent that was read goes with it: the write is conditional on it.
    expect(String(parentId)).toBe(String(idOf(parents[index]!)));
    return index;
  });

/** Every parent map of `size` folders. */
function* everyForest(size: number): Generator<(number | null)[]> {
  for (let code = 0; code < (size + 1) ** size; code += 1) {
    yield Array.from({ length: size }, (_, i) => {
      const digit = Math.floor(code / (size + 1) ** i) % (size + 1);
      return digit === size ? null : digit;
    });
  }
}

describe('the folders whose parent closes a cycle', () => {
  it.each([1, 2, 3, 4, 5])(
    'are exactly one of each cycle, for every way to nest %i folders',
    (size) => {
      let cyclic = 0;
      for (const parents of everyForest(size)) {
        const cycles = cyclesOf(parents);
        const broken = brokenIndexes(parents);
        const context = JSON.stringify(parents);
        // One from each cycle, and none that is not on one.
        expect(broken, context).toHaveLength(cycles.length);
        for (const members of cycles) {
          expect(
            broken.filter((index) => members.includes(index)),
            context,
          ).toHaveLength(1);
        }
        const after = parents.map((parent, i) => (broken.includes(i) ? null : parent));
        expect(cyclesOf(after), context).toEqual([]);
        if (cycles.length > 0) cyclic += 1;
      }
      expect(cyclic).toBeGreaterThan(0);
    },
  );

  it('include none of a chain as long as an account can hold', () => {
    const chain = Array.from({ length: MAX_FOLDERS_PER_USER }, (_, i) => (i === 0 ? null : i - 1));
    expect(brokenIndexes(chain)).toEqual([]);
    // Read in the other order, each walk is the whole chain rather than one step.
    expect(cycleClosingFolders(foldersOf(chain).reverse())).toEqual([]);
  });

  it('are one of a cycle that holds every folder of an account', () => {
    const ring = Array.from({ length: MAX_FOLDERS_PER_USER }, (_, i) =>
      i === 0 ? MAX_FOLDERS_PER_USER - 1 : i - 1,
    );
    expect(brokenIndexes(ring)).toHaveLength(1);
  });

  it('are none where a parent is null, absent, or a folder that is not there', () => {
    expect(
      cycleClosingFolders([
        { _id: idOf(1), parentId: null },
        { _id: idOf(2), parentId: undefined },
        { _id: idOf(3) },
        { _id: idOf(4), parentId: idOf(9) },
      ]),
    ).toEqual([]);
    expect(cycleClosingFolders([])).toEqual([]);
  });
});
