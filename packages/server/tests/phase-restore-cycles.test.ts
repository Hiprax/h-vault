import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import mongoose from 'mongoose';
import request from 'supertest';
import app from '../src/app.js';
import { Folder } from '../src/models/Folder.js';
import {
  createTestUser,
  authHeader,
  getCsrf,
  seedFolder,
  dbBackupPayload,
  rawFolders,
} from './helpers.js';
import type { TestUser } from './helpers.js';

// ─────────────────────────────────────────────────────────────────────────────
// A tampered/corrupt backup can plant a MULTI-folder cycle among the restored
// folders (A.parentId=B, B.parentId=A, or a longer A→B→C→A loop). The self-parent
// guard only catches a 1-cycle; a 2+-folder cycle leaves every folder pointing at
// a real, existing folder, so neither the dangling cleanup nor the self-parent
// guard touches it. `restoreBackup` therefore runs a GLOBAL cycle-break pass over the
// parent of every folder, read once (never depth>=max): it clears exactly ONE
// edge per cycle, leaving the folders as an acyclic child→parent chain, and leaves
// non-cyclic trees — including a legitimate maximum-depth chain — untouched.
// ─────────────────────────────────────────────────────────────────────────────

async function restore(agent: request.Agent, token: string, body: Record<string, unknown>) {
  const { token: csrfToken, cookie: csrfCookie } = await getCsrf(agent);
  return agent
    .post('/api/v1/backup/restore')
    .set('Authorization', authHeader(token))
    .set('x-csrf-token', csrfToken)
    .set('Cookie', csrfCookie)
    .send(body);
}

function byName(docs: Record<string, unknown>[], name: string): Record<string, unknown> {
  const found = docs.find((d) => d.encryptedName === name);
  if (!found) throw new Error(`no doc with encryptedName ${name}`);
  return found;
}

/** Number of folders that still carry a parentId (i.e. surviving parent edges). */
function parentedCount(folders: Record<string, unknown>[]): number {
  return folders.filter((f) => f.parentId != null).length;
}

/**
 * Walks the parentId pointers of every folder and returns true if ANY of them
 * loops (a node revisited while ascending). Detects self-loops and multi-folder
 * cycles alike, independent of how the server finds them.
 */
function hasAnyCycle(folders: Record<string, unknown>[]): boolean {
  const parentOf = new Map<string, string | undefined>();
  for (const f of folders) {
    parentOf.set(String(f._id), f.parentId != null ? String(f.parentId) : undefined);
  }
  for (const start of parentOf.keys()) {
    const seen = new Set<string>();
    let cur: string | undefined = start;
    while (cur !== undefined) {
      if (seen.has(cur)) return true;
      seen.add(cur);
      cur = parentOf.get(cur);
    }
  }
  return false;
}

describe('Backup restore — multi-folder cycle break (tampered backups)', () => {
  let userA: TestUser;
  let userB: TestUser;
  let agent: request.Agent;

  beforeEach(async () => {
    agent = request(app);
    userA = await createTestUser();
    userB = await createTestUser();
  });

  it('(a) fresh-insert 2-folder cycle → exactly one edge broken, both folders persist, no loop', async () => {
    const fA = await seedFolder(userA.id, { encryptedName: 'A' });
    const fB = await seedFolder(userA.id, { encryptedName: 'B' });
    const payload = await dbBackupPayload(userA.id);
    // Tamper: A.parentId=B, B.parentId=A (a 2-cycle among the backup rows).
    byName(payload.folders, 'A').parentId = String(fB._id);
    byName(payload.folders, 'B').parentId = String(fA._id);

    const res = await restore(agent, userB.accessToken, {
      conflictStrategy: 'skip',
      data: JSON.stringify(payload),
    });

    expect(res.status).toBe(200);
    expect(res.body.data.foldersRestored).toBe(2);

    const bFolders = await rawFolders(userB.id);
    expect(bFolders).toHaveLength(2);
    // Exactly ONE edge survives — the pair became an acyclic child→parent chain,
    // not two detached roots.
    expect(parentedCount(bFolders)).toBe(1);
    expect(hasAnyCycle(bFolders)).toBe(false);

    // A's own tree was never cyclic and is untouched.
    const aFolders = await rawFolders(userA.id);
    expect(hasAnyCycle(aFolders)).toBe(false);
    expect(byName(aFolders, 'A').parentId).toBeUndefined();
    expect(byName(aFolders, 'B').parentId).toBeUndefined();
  });

  it('(b) fresh-insert 3-folder cycle A→B→C→A → broken (one edge cleared), no loop', async () => {
    const fA = await seedFolder(userA.id, { encryptedName: 'A' });
    const fB = await seedFolder(userA.id, { encryptedName: 'B' });
    const fC = await seedFolder(userA.id, { encryptedName: 'C' });
    const payload = await dbBackupPayload(userA.id);
    byName(payload.folders, 'A').parentId = String(fB._id);
    byName(payload.folders, 'B').parentId = String(fC._id);
    byName(payload.folders, 'C').parentId = String(fA._id);

    const res = await restore(agent, userB.accessToken, {
      conflictStrategy: 'skip',
      data: JSON.stringify(payload),
    });

    expect(res.status).toBe(200);
    expect(res.body.data.foldersRestored).toBe(3);

    const bFolders = await rawFolders(userB.id);
    expect(bFolders).toHaveLength(3);
    // A 3-cycle loses exactly one edge → two edges remain (an acyclic chain).
    expect(parentedCount(bFolders)).toBe(2);
    expect(hasAnyCycle(bFolders)).toBe(false);
  });

  it('(c) PRE-EXISTING overwrite 2-cycle broken by the GLOBAL sweep', async () => {
    // Both folders already belong to the restorer and are restored via overwrite
    // (matched by owned _id, keeping their original _ids). This exercises the
    // GLOBAL cycle-break sweep breaking a cycle among PRE-EXISTING owned folders —
    // the case the self-parent guard and dangling cleanup cannot touch.
    const fA = await seedFolder(userB.id, { encryptedName: 'A' });
    const fB = await seedFolder(userB.id, { encryptedName: 'B' });
    const payload = await dbBackupPayload(userB.id);
    byName(payload.folders, 'A').parentId = String(fB._id);
    byName(payload.folders, 'B').parentId = String(fA._id);

    const res = await restore(agent, userB.accessToken, {
      conflictStrategy: 'overwrite',
      data: JSON.stringify(payload),
    });

    expect(res.status).toBe(200);
    expect(res.body.data.foldersRestored).toBe(2);

    const bFolders = await rawFolders(userB.id);
    expect(bFolders).toHaveLength(2);
    // Owned rows keep their original _ids (overwrite in place, no re-mint).
    expect(bFolders.map((f) => String(f._id)).sort()).toEqual(
      [String(fA._id), String(fB._id)].sort(),
    );
    expect(parentedCount(bFolders)).toBe(1);
    expect(hasAnyCycle(bFolders)).toBe(false);
  });

  it('(d) non-cyclic 3-level tree is untouched by the cycle-break sweep', async () => {
    const root = await seedFolder(userA.id, { encryptedName: 'root' });
    const mid = await seedFolder(userA.id, { encryptedName: 'mid', parentId: root._id });
    await seedFolder(userA.id, { encryptedName: 'leaf', parentId: mid._id });
    const payload = await dbBackupPayload(userA.id);

    const res = await restore(agent, userB.accessToken, {
      conflictStrategy: 'skip',
      data: JSON.stringify(payload),
    });

    expect(res.status).toBe(200);
    expect(res.body.data.foldersRestored).toBe(3);

    const bFolders = await rawFolders(userB.id);
    const newRoot = byName(bFolders, 'root');
    const newMid = byName(bFolders, 'mid');
    const newLeaf = byName(bFolders, 'leaf');
    // Every edge preserved — the sweep must not clear any valid parentId.
    expect(newRoot.parentId).toBeUndefined();
    expect(String(newMid.parentId)).toBe(String(newRoot._id));
    expect(String(newLeaf.parentId)).toBe(String(newMid._id));
    expect(parentedCount(bFolders)).toBe(2);
    expect(hasAnyCycle(bFolders)).toBe(false);
  });

  it('(d-depth) a legitimate maximum-depth (50) acyclic chain is left fully intact', async () => {
    // MAX_FOLDER_NESTING_DEPTH is 50. A chain of 50 folders puts the deepest
    // leaf at computed depth 50 — i.e. `depth >= MAX_FOLDER_NESTING_DEPTH` is
    // TRUE for it. A depth-based cycle predicate would wrongly detach that leaf;
    // the self-membership predicate correctly leaves the whole acyclic chain
    // untouched. This is the regression guard for that distinction.
    const CHAIN = 50;
    let prevId: unknown = null;
    for (let i = 0; i < CHAIN; i++) {
      const overrides: Record<string, unknown> = { encryptedName: `d${String(i)}` };
      if (prevId !== null) overrides.parentId = prevId;
      const f = await seedFolder(userA.id, overrides);
      prevId = f._id;
    }
    const payload = await dbBackupPayload(userA.id);

    const res = await restore(agent, userB.accessToken, {
      conflictStrategy: 'skip',
      data: JSON.stringify(payload),
    });

    expect(res.status).toBe(200);
    expect(res.body.data.foldersRestored).toBe(CHAIN);

    const bFolders = await rawFolders(userB.id);
    expect(bFolders).toHaveLength(CHAIN);
    // Every folder but the root retains its parent — nothing detached.
    expect(parentedCount(bFolders)).toBe(CHAIN - 1);
    expect(hasAnyCycle(bFolders)).toBe(false);
    // The deepest leaf specifically still has a parent (would be null if a
    // depth>=max predicate had fired on it).
    expect(byName(bFolders, `d${String(CHAIN - 1)}`).parentId).not.toBeUndefined();
  });

  it('(long-cycle) a cycle LONGER than the folder-nesting cap (55 folders) is still broken', async () => {
    // Regression guard: the cycle detector must traverse deep enough to catch a
    // cycle whose length exceeds MAX_FOLDER_NESTING_DEPTH (50). A start node
    // re-enters its own ancestor set only at recursion depth `cycleLength - 1`,
    // so a detector capped at 50 would MISS any 52+-folder cycle and leave it
    // persisted. The restore path bypasses depth validation, so a tampered
    // backup can plant such a cycle (folder count is capped only at 500).
    const N = 55;
    const seeded: Record<string, unknown>[] = [];
    for (let i = 0; i < N; i++) {
      seeded.push(await seedFolder(userA.id, { encryptedName: `c${String(i)}` }));
    }
    const payload = await dbBackupPayload(userA.id);
    // Tamper: c_i.parentId = c_{(i+1) % N} — one big cycle over all N folders.
    for (let i = 0; i < N; i++) {
      byName(payload.folders, `c${String(i)}`).parentId = String(seeded[(i + 1) % N]!._id);
    }

    const res = await restore(agent, userB.accessToken, {
      conflictStrategy: 'skip',
      data: JSON.stringify(payload),
    });

    expect(res.status).toBe(200);
    expect(res.body.data.foldersRestored).toBe(N);

    const bFolders = await rawFolders(userB.id);
    expect(bFolders).toHaveLength(N);
    // Exactly one edge broken → N-1 edges remain, and no loop survives.
    expect(parentedCount(bFolders)).toBe(N - 1);
    expect(hasAnyCycle(bFolders)).toBe(false);
  });

  it('two independent 2-cycles each lose exactly one edge', async () => {
    const fA = await seedFolder(userA.id, { encryptedName: 'A' });
    const fB = await seedFolder(userA.id, { encryptedName: 'B' });
    const fC = await seedFolder(userA.id, { encryptedName: 'C' });
    const fD = await seedFolder(userA.id, { encryptedName: 'D' });
    const payload = await dbBackupPayload(userA.id);
    // Cycle 1: A↔B. Cycle 2: C↔D.
    byName(payload.folders, 'A').parentId = String(fB._id);
    byName(payload.folders, 'B').parentId = String(fA._id);
    byName(payload.folders, 'C').parentId = String(fD._id);
    byName(payload.folders, 'D').parentId = String(fC._id);

    const res = await restore(agent, userB.accessToken, {
      conflictStrategy: 'skip',
      data: JSON.stringify(payload),
    });

    expect(res.status).toBe(200);
    expect(res.body.data.foldersRestored).toBe(4);

    const bFolders = await rawFolders(userB.id);
    expect(bFolders).toHaveLength(4);
    // Each 2-cycle keeps exactly one edge → two edges total across both pairs.
    expect(parentedCount(bFolders)).toBe(2);
    expect(hasAnyCycle(bFolders)).toBe(false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// SEC-07: what breaking the cycles COSTS. The pass once asked the database for each
// folder's ancestors and started over after every edge it cleared, so one restore of
// 499 folders ran for minutes, past the five-minute lock that keeps other writers
// out. The calls are counted on the driver's collection, never timed.
// ─────────────────────────────────────────────────────────────────────────────

/** Calls that read the collection. */
const READS = new Set([
  'find',
  'findOne',
  'aggregate',
  '$graphLookup',
  'countDocuments',
  'distinct',
]);

/** Every call `run` makes on the `folders` collection, in order: its method, or `$graphLookup`. */
async function folderCalls(run: () => Promise<void>): Promise<string[]> {
  const calls: string[] = [];
  mongoose.set('debug', (collection: string, method: string, ...args: unknown[]) => {
    if (collection !== 'folders') return;
    calls.push(JSON.stringify(args).includes('$graphLookup') ? '$graphLookup' : method);
  });
  try {
    await run();
  } finally {
    mongoose.set('debug', false);
  }
  return calls;
}

/**
 * `count` folders in groups of four: f0 → f1 → f2, and f3 hanging off f0. With
 * `cyclic`, f2 → f0 closes a loop of three; without, f2 is a root. What does not fill a
 * group is a root.
 */
function groupedFolders(count: number, cyclic: boolean): Record<string, unknown>[] {
  const ids = Array.from({ length: count }, () => new mongoose.Types.ObjectId().toString());
  const grouped = count - (count % 4);
  return ids.map((_id, i) => {
    const start = i - (i % 4);
    const parent = [start + 1, start + 2, cyclic ? start : undefined, start][i % 4];
    return {
      _id,
      encryptedName: `f${String(i)}`,
      nameIv: 'iv',
      nameTag: 'tag',
      sortOrder: 0,
      ...(i < grouped && parent !== undefined ? { parentId: ids[parent] } : {}),
    };
  });
}

describe('Backup restore: breaking cycles costs one write, however many there are (SEC-07)', () => {
  let user: TestUser;
  let agent: request.Agent;

  beforeEach(async () => {
    agent = request(app);
    user = await createTestUser();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each([12, 499])(
    'reads the folders as often for %i folders full of cycles as for none, and writes once',
    async (count) => {
      const straight = await createTestUser();
      const restoreInto = (account: TestUser, cyclic: boolean) => async () => {
        const res = await restore(agent, account.accessToken, {
          conflictStrategy: 'skip',
          data: JSON.stringify({ items: [], folders: groupedFolders(count, cyclic) }),
        });
        expect(res.status).toBe(200);
        expect(res.body.data.foldersRestored).toBe(count);
      };

      const without = await folderCalls(restoreInto(straight, false));
      const withCycles = await folderCalls(restoreInto(user, true));

      const reads = (calls: string[]) => calls.filter((method) => READS.has(method));
      expect(reads(without).length).toBeGreaterThan(0);
      expect(reads(withCycles)).toEqual(reads(without));
      expect(withCycles).not.toContain('$graphLookup');
      expect(without).not.toContain('bulkWrite');
      expect(withCycles.filter((method) => method === 'bulkWrite')).toHaveLength(1);
      expect(withCycles).toHaveLength(without.length + 1);

      // One edge per cycle, and every folder hanging off one still hangs off it.
      const groups = Math.floor(count / 4);
      const folders = await rawFolders(user.id);
      expect(folders).toHaveLength(count);
      expect(hasAnyCycle(folders)).toBe(false);
      expect(parentedCount(folders)).toBe(groups * 3);
      const named = new Map(folders.map((folder) => [folder.encryptedName, folder]));
      for (let start = 0; start < groups * 4; start += 4) {
        const loop = [0, 1, 2].map((i) => named.get(`f${String(start + i)}`)!);
        expect(parentedCount(loop)).toBe(2);
        expect(String(named.get(`f${String(start + 3)}`)!.parentId)).toBe(String(loop[0]!._id));
      }
      // The same folders without the loops keep every parent they had.
      expect(parentedCount(await rawFolders(straight.id))).toBe(groups * 3);
    },
    120_000,
  );

  it('leaves a folder alone that another request moved out of the cycle meanwhile', async () => {
    const home = await seedFolder(user.id, { encryptedName: 'home' });
    const bystander = await createTestUser();
    const theirs = await seedFolder(bystander.id, { encryptedName: 'theirs' });
    const original = Folder.bulkWrite.bind(Folder) as (...args: unknown[]) => Promise<unknown>;
    let moved: string | undefined;
    vi.spyOn(Folder, 'bulkWrite').mockImplementation((async (...args: unknown[]) => {
      const [write] = args[0] as { updateOne: { filter: Record<string, unknown> } }[];
      const { filter } = write!.updateOne;
      expect(String(filter.userId)).toBe(user.id);
      moved = String(filter._id);
      await Folder.updateOne({ _id: moved }, { $set: { parentId: home._id } });
      return original(...args);
    }) as never);

    const res = await restore(agent, user.accessToken, {
      conflictStrategy: 'skip',
      data: JSON.stringify({ items: [], folders: groupedFolders(4, true) }),
    });

    expect(res.status).toBe(200);
    expect(moved).toBeDefined();
    const folders = await rawFolders(user.id);
    expect(String(folders.find((f) => String(f._id) === moved)!.parentId)).toBe(String(home._id));
    // The move is what broke the loop, so nothing else lost its parent.
    expect(parentedCount(folders)).toBe(4);
    expect(hasAnyCycle(folders)).toBe(false);
    expect((await rawFolders(bystander.id)).map((f) => String(f._id))).toEqual([
      String(theirs._id),
    ]);
  });
});
