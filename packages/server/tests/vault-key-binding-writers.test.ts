/**
 * Every write that replaces a wrapped vault key stores, or clears, the binding with
 * the wrapper it belongs to, in one update; and once the stored wrapper is bound, a
 * client that only knows the unbound form can no longer replace it.
 *
 * Why the refusal: a bound wrapper is what lets a browser notice that a server is
 * showing it an older vault. An unbound one written over it by a page that was never
 * reloaded would undo that for the account, and dropping the bound PENDING wrapper of
 * an interrupted rotation would lose the only key of the rows already re-encrypted.
 *
 * Both topologies: a rotation, a password change and a reset each commit through a
 * transaction on a replica set and by another write path without one. The bound
 * wrappers an account starts with are planted (`support/boundWrapper.ts`).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import request from 'supertest';
import app from '../src/app.js';
import { User } from '../src/models/User.js';
import { VaultItem } from '../src/models/VaultItem.js';
import { AuditLog } from '../src/models/AuditLog.js';
import { RefreshToken } from '../src/models/RefreshToken.js';
import { supportsTransactions } from '../src/utils/transactionSupport.js';
import {
  createTestUser,
  deriveTestPurposeKey,
  generateStateHash,
  getCsrf,
  seedItem,
  type TestUser,
} from './helpers.js';
import { useReplicaSetConnection } from './mongoHarness.js';
import { openText, generateKey } from './recovery/vaultFormat.js';
import { createCryptoAccount, rowsSealedUnder } from './support/backupCoherence.js';
import {
  EPOCH,
  LIVE,
  PENDING,
  asStored,
  onTheWire,
  opaque,
  openBoundKey,
  plant,
  sealBoundKey,
  storedKeys,
} from './support/boundWrapper.js';
import { gate, untilParked } from './support/parking.js';
import { settleTrackedJobs } from './support/trackedJobs.js';
import { apiCall } from './support/vaultQuotaApi.js';

const OUTDATED = /^Reload and accept the update, or close every H-Vault tab\./;
const OUTDATED_RESET = /^Reload, accept the update, then open the link in your e-mail again\./;

const live = opaque('live');
const pending = opaque('pending');
const next = opaque('next');
const nextPending = opaque('next-pending');
const NEXT = { epochId: EPOCH, generation: 5 };
const NEXT_PENDING = { epochId: EPOCH, generation: 6 };
const STALE_IV = 'the-iv-of-an-earlier-wrapper';

function defineWriterCases(transactional: boolean): void {
  let user: TestUser;

  beforeEach(async () => {
    expect(supportsTransactions(mongoose.connection)).toBe(transactional);
    user = await createTestUser();
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await settleTrackedJobs();
  });

  const changePassword = (fields: Record<string, unknown>): Promise<request.Response> =>
    apiCall(user, 'put', '/user/change-password', {
      currentAuthHash: user.rawPassword,
      newAuthHash: 'new-auth-hash',
      vaultKeyVersion: 0,
      ...fields,
    });

  const rotate = (fields: Record<string, unknown>): Promise<request.Response> =>
    apiCall(user, 'post', '/vault/items/bulk-reencrypt', {
      authHash: user.rawPassword,
      idempotencyKey: crypto.randomUUID(),
      items: [],
      folders: [],
      documents: [],
      vaultKeyVersion: 0,
      ...fields,
    });

  async function resetLink(): Promise<string> {
    const stored = await User.findById(user.id).select('+authHash').lean();
    return jwt.sign(
      {
        userId: user.id,
        purpose: 'password_reset',
        stateHash: generateStateHash(stored!.authHash),
      },
      deriveTestPurposeKey('password_reset'),
      { algorithm: 'HS256', expiresIn: '1h' },
    );
  }

  async function reset(token: string, fields: Record<string, unknown>): Promise<request.Response> {
    const agent = request(app);
    const csrf = await getCsrf(agent);
    return agent
      .post('/api/v1/auth/reset-password')
      .set('x-csrf-token', csrf.token)
      .set('Cookie', csrf.cookie)
      .send({ token, email: user.email, newAuthHash: 'new-auth-hash', ...fields });
  }

  /** Everything a refusal must leave as it was. */
  const account = async () => {
    const row = (await User.findById(user.id).select('+authHash').lean())!;
    return {
      keys: await storedKeys(user.id),
      authHash: row.authHash,
      version: row.vaultKeyVersion,
      fence: row.rotationInProgress ?? false,
      passwordChangedAt: row.passwordChangedAt.getTime(),
      sessions: await RefreshToken.countDocuments({ userId: user.id }),
      audits: await AuditLog.countDocuments({ userId: user.id }),
    };
  };

  function expectRefused(res: request.Response, message = OUTDATED): void {
    expect(res.status, JSON.stringify(res.body)).toBe(409);
    expect(res.body.message).toMatch(message);
    expect((res.body.message as string).length).toBeLessThan(200);
    // A `data.vaultKeyVersion` tells a client to rewrap and send the same form again.
    expect(res.body.data).toBeUndefined();
  }

  /** Holds the request that hashes a new password: its proof is done, nothing is written. */
  function parkHash(): { parked: Promise<void>; release: () => void } {
    const real = bcrypt.hash.bind(bcrypt) as (data: string, rounds: number) => Promise<string>;
    const arrived = gate();
    const held = gate();
    vi.spyOn(bcrypt, 'hash').mockImplementation((async (data: string, rounds: number) => {
      arrived.open();
      await held.opened;
      return real(data, rounds);
    }) as never);
    return { parked: arrived.opened, release: held.open };
  }

  describe('an unbound wrapper over a bound one', () => {
    beforeEach(() => plant(user.id, 'live', live, LIVE));

    it.each([
      ['a password change', undefined, () => changePassword(onTheWire('live', next))],
      ['a rotation', undefined, () => rotate(onTheWire('live', next))],
      // Also from a page that is behind in both ways: reloading cures both, retrying
      // with the newer number would send the same form again.
      ['a rotation that names a superseded generation', 4, () => rotate(onTheWire('live', next))],
      [
        'a password change that names a superseded generation',
        4,
        () => changePassword(onTheWire('live', next)),
      ],
    ])('is refused in %s, and nothing moves', async (_name, vaultKeyVersion, send) => {
      if (vaultKeyVersion) await User.updateOne({ _id: user.id }, { $set: { vaultKeyVersion } });
      const before = await account();

      expectRefused(await send());

      const after = await account();
      expect(after).toEqual(before);
      expect(after.keys).toEqual({ ...asStored('live', live, LIVE) });
    });

    it('is refused in a reset, whose link still works afterwards in the bound form', async () => {
      const token = await resetLink();
      const before = await account();

      expectRefused(await reset(token, onTheWire('live', next)), OUTDATED_RESET);
      expect(await account()).toEqual(before);

      const fresh = { epochId: 'zyxwvutsrqponmlkjihgfe', generation: 0 };
      const res = await reset(token, onTheWire('live', next, fresh));
      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', next, fresh));
    });
  });

  describe('an outdated client on an interrupted rotation whose wrapper is bound', () => {
    // What a standalone server leaves behind: the live wrapper is still unbound.
    beforeEach(async () => {
      await plant(user.id, 'live', live);
      await plant(user.id, 'pending', pending, PENDING);
    });

    it.each([
      [
        'a password change that carries no pending wrapper',
        () => changePassword(onTheWire('live', next)),
      ],
      [
        'a password change that carries the pending wrapper unbound',
        () => changePassword({ ...onTheWire('live', next), ...onTheWire('pending', nextPending) }),
      ],
      [
        'a password change that binds only the live wrapper',
        () =>
          changePassword({
            ...onTheWire('live', next, NEXT),
            ...onTheWire('pending', nextPending),
          }),
      ],
      [
        'a Finish that sends the wrapper without its binding',
        () => rotate(onTheWire('live', pending)),
      ],
      ['a Discard', () => rotate({ ...onTheWire('live', next), discardPendingVaultKey: true })],
    ])('is refused in %s, and the only key of the moved rows stays', async (_name, send) => {
      const before = await account();

      expectRefused(await send());

      expect(await account()).toEqual(before);
      expect(before.keys).toEqual({
        ...asStored('live', live),
        ...asStored('pending', pending, PENDING),
      });
    });

    it('is refused in a reset', async () => {
      const token = await resetLink();
      const before = await account();

      expectRefused(await reset(token, onTheWire('live', next)), OUTDATED_RESET);

      expect(await account()).toEqual(before);
    });
  });

  describe('the plain wrapper a request only names, and does not store', () => {
    beforeEach(() => plant(user.id, 'live', live, LIVE));

    it('is accepted for a re-seal of a bound account, which keeps its binding', async () => {
      const res = await rotate({ ...onTheWire('live', live), reseal: true, vaultFieldFormat: 2 });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', live, LIVE));
    });

    it('is accepted for a purge of unreadable entries, which keeps its binding', async () => {
      const item = await seedItem(user.id);
      const res = await apiCall(user, 'post', '/vault/items/purge-unreadable', {
        authHash: user.rawPassword,
        encryptedVaultKey: live.encrypted,
        vaultKeyIv: live.iv,
        vaultKeyTag: live.tag,
        items: [{ id: String(item['_id']), nameIv: item['nameIv'], dataIv: item['dataIv'] }],
        folders: [],
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(res.body.data).toMatchObject({ deletedItems: 1, skippedItems: 0 });
      expect(await storedKeys(user.id)).toEqual(asStored('live', live, LIVE));
    });
  });

  describe('a wrapper in the bound form', () => {
    it('is stored by a password change with its binding, the live and the pending one', async () => {
      await plant(user.id, 'live', live, LIVE);
      await plant(user.id, 'pending', pending, PENDING);

      const res = await changePassword({
        ...onTheWire('live', next, NEXT),
        ...onTheWire('pending', nextPending, NEXT_PENDING),
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual({
        ...asStored('live', next, NEXT),
        ...asStored('pending', nextPending, NEXT_PENDING),
      });
    });

    it('is stored by a password change over unbound wrappers too', async () => {
      await plant(user.id, 'pending', pending);

      const res = await changePassword({
        ...onTheWire('live', next, NEXT),
        ...onTheWire('pending', nextPending, NEXT_PENDING),
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual({
        ...asStored('live', next, NEXT),
        ...asStored('pending', nextPending, NEXT_PENDING),
      });
    });

    it('offered for a rotation that is not outstanding is ignored, its binding too', async () => {
      const res = await changePassword({
        ...onTheWire('live', next, NEXT),
        ...onTheWire('pending', nextPending, NEXT_PENDING),
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', next, NEXT));
    });

    it('is stored by a rotation, and by a Discard, which drops the abandoned binding', async () => {
      await plant(user.id, 'live', live, LIVE);
      expect((await rotate(onTheWire('live', next, NEXT))).status).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', next, NEXT));

      await plant(user.id, 'pending', pending, PENDING);
      const res = await rotate({
        ...onTheWire('live', nextPending, NEXT_PENDING),
        discardPendingVaultKey: true,
        vaultKeyVersion: 1,
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', nextPending, NEXT_PENDING));
    });

    it('makes the reset drop an interrupted rotation’s wrapper together with its binding', async () => {
      await plant(user.id, 'live', live, LIVE);
      await plant(user.id, 'pending', pending, PENDING);

      const res = await reset(await resetLink(), onTheWire('live', next, NEXT));

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', next, NEXT));
    });
  });

  describe('a password change that carries an interrupted rotation', () => {
    const OTHER_EPOCH = 'Zz-yXwVuTsRqPoNm_lKjIh';

    // Finish goes on only from a pending key that follows the live one, so any other pair
    // would leave the entries that rotation had already re-encrypted without a way back.
    it.each<[string, typeof NEXT | undefined, typeof NEXT | undefined]>([
      ['a bound live key and an unbound pending one', NEXT, undefined],
      ['an unbound live key and a bound pending one', undefined, NEXT_PENDING],
      ['the generation of the live key', NEXT, NEXT],
      ['a generation below the live key', NEXT, PENDING],
      ['another epoch', NEXT, { ...NEXT_PENDING, epochId: OTHER_EPOCH }],
    ])('is refused with %s, and changes nothing', async (_name, forLive, forPending) => {
      // Unbound as stored: what an outdated page is told does not come first here.
      await plant(user.id, 'live', live);
      await plant(user.id, 'pending', pending);
      const before = await account();

      const res = await changePassword({
        ...onTheWire('live', next, forLive),
        ...onTheWire('pending', nextPending, forPending),
      });

      expectRefused(res, /^Reload the page and try again\./);
      expect(await account()).toEqual(before);
      // The lock is free again: the pair that does belong together is stored at once.
      const again = await changePassword({
        ...onTheWire('live', next, NEXT),
        ...onTheWire('pending', nextPending, NEXT_PENDING),
      });
      expect(again.status, JSON.stringify(again.body)).toBe(200);
    });

    it('is told to reload the app, not of the pair, when it is too old for the account', async () => {
      await plant(user.id, 'live', live, LIVE);
      await plant(user.id, 'pending', pending, PENDING);

      expectRefused(
        await changePassword({
          ...onTheWire('live', next, NEXT),
          ...onTheWire('pending', nextPending),
        }),
      );
    });

    it('stores two unbound keys, the pair an older page sends', async () => {
      await plant(user.id, 'pending', pending);

      const res = await changePassword({
        ...onTheWire('live', next),
        ...onTheWire('pending', nextPending),
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual({
        ...asStored('live', next),
        ...asStored('pending', nextPending),
      });
    });

    it('is not judged by a pending key offered for no interrupted rotation', async () => {
      const res = await changePassword({
        ...onTheWire('live', next, NEXT),
        ...onTheWire('pending', nextPending, PENDING),
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', next, NEXT));
    });
  });

  it('a Finish that sends the bound pending wrapper back verbatim commits it, binding and all', async () => {
    const owner = await createCryptoAccount({ items: 1, folders: 1 });
    user = owner.user;
    const target = await generateKey();
    const wrapper = await sealBoundKey(target.raw, owner.mek, PENDING);
    await plant(user.id, 'pending', wrapper, PENDING);

    const res = await rotate({
      ...(await rowsSealedUnder(owner, target.key)),
      ...onTheWire('live', wrapper, PENDING),
    });

    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(await storedKeys(user.id)).toEqual(asStored('live', wrapper, PENDING));
    const profile = await apiCall(user, 'get', '/user/profile');
    expect(profile.body.data.vaultKeyBinding).toEqual(PENDING);
    expect(profile.body.data).not.toHaveProperty('pendingVaultKeyBinding');
    expect(profile.body.data.interruptedRotation).toBe(false);
    // And it is the key the stored row opens under.
    expect(await openBoundKey(wrapper, owner.mek, PENDING)).toEqual(target.raw);
    const row = (await VaultItem.findOne({ userId: user.id }).lean())!;
    expect(
      await openText(
        { encrypted: row.encryptedName, iv: row.nameIv, tag: row.nameTag },
        target.key,
      ),
    ).toBe('Item 0');
  });

  describe('a request that names part of the pending wrapper and not the whole of it', () => {
    // Taken for a Finish, it would put a wrapper nothing opens in the place of the only
    // copy of the key that the interrupted rotation's rows are sealed under.
    const OUTSTANDING = /^An interrupted vault key rotation is still outstanding\. Finish it/;

    it.each([
      ['another ciphertext', PENDING, { ...pending, encrypted: 'other-key' }, PENDING],
      ['another IV', PENDING, { ...pending, iv: 'other-iv' }, PENDING],
      ['another tag', PENDING, { ...pending, tag: 'other-tag' }, PENDING],
      ['another generation', PENDING, pending, NEXT_PENDING],
      ['another epoch', PENDING, pending, { ...PENDING, epochId: 'legacy' }],
      ['a binding the stored one does not have', undefined, pending, PENDING],
      ['another IV, both unbound', undefined, { ...pending, iv: 'other-iv' }, undefined],
      ['another tag, both unbound', undefined, { ...pending, tag: 'other-tag' }, undefined],
    ])('is no Finish and changes nothing: %s', async (_case, stored, sent, binding) => {
      await plant(user.id, 'pending', pending, stored);
      const before = await account();

      const res = await rotate(onTheWire('live', sent, binding));

      expectRefused(res, OUTSTANDING);
      expect(await account()).toEqual(before);
    });

    it('is a Finish in the plain form beside a binding that belongs to another wrapper', async () => {
      // The profile names no binding for it, so the plain form IS the whole wrapper.
      await plant(user.id, 'pending', pending, PENDING, STALE_IV);

      const res = await rotate(onTheWire('live', pending));

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', pending));
    });
  });

  describe('a binding an older server left beside another wrapper', () => {
    beforeEach(() => plant(user.id, 'live', live, LIVE, STALE_IV));

    it.each([
      ['a password change', () => changePassword(onTheWire('live', next))],
      ['a rotation', () => rotate(onTheWire('live', next))],
      ['a reset', async () => reset(await resetLink(), onTheWire('live', next))],
    ])('does not refuse %s, which clears it', async (_name, send) => {
      const res = await send();

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', next));
    });

    it('is cleared beside a pending wrapper as well', async () => {
      await plant(user.id, 'live', live);
      await plant(user.id, 'pending', pending, PENDING, STALE_IV);

      const res = await changePassword({
        ...onTheWire('live', next),
        ...onTheWire('pending', nextPending),
      });

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual({
        ...asStored('live', next),
        ...asStored('pending', nextPending),
      });
    });

    it('is no obstacle to a reset when it names no IV at all beside no pending wrapper', async () => {
      // Two missing fields are equal to MongoDB's `$eq`: read carelessly, an account
      // with a leftover, IV-less pending binding would count as bound for ever.
      await plant(user.id, 'live', live);
      await User.collection.updateOne(
        { _id: new mongoose.Types.ObjectId(user.id) },
        { $set: { pendingVaultKeyBinding: { ...PENDING } } },
      );

      const res = await reset(await resetLink(), onTheWire('live', next));

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await storedKeys(user.id)).toEqual(asStored('live', next));
    });
  });

  describe('when another device binds the wrapper while an older page’s request is held', () => {
    it.each([
      ['live', live, LIVE],
      ['pending', pending, PENDING],
    ] as const)(
      'a reset is refused with its link intact and no session ended (%s)',
      async (slot, wrapper, binding) => {
        const token = await resetLink();
        const hash = parkHash();
        const held = reset(token, onTheWire('live', next));
        await untilParked(hash.parked, held, 'reset');

        await plant(user.id, slot, wrapper, binding);
        const before = await account();
        hash.release();

        expectRefused(await held, OUTDATED_RESET);
        expect(await account()).toEqual(before);
        const res = await reset(token, onTheWire('live', next, NEXT));
        expect(res.status, JSON.stringify(res.body)).toBe(200);
      },
    );

    it('a reset is refused by its own write as well, not only by a look before it', async () => {
      const token = await resetLink();
      const real = User.updateOne.bind(User) as (...args: unknown[]) => Promise<unknown>;
      let planted = 0;
      vi.spyOn(User, 'updateOne').mockImplementation((async (
        filter: unknown,
        update: { $set?: Record<string, unknown> },
        ...rest: unknown[]
      ) => {
        if (update.$set?.['authHash'] !== undefined && planted === 0) {
          planted += 1;
          await plant(user.id, 'live', live, LIVE);
        }
        return real(filter, update, ...rest);
      }) as never);

      expectRefused(await reset(token, onTheWire('live', next)), OUTDATED_RESET);

      expect(planted).toBe(1);
      expect(await storedKeys(user.id)).toEqual(asStored('live', live, LIVE));
      const res = await reset(token, onTheWire('live', next, NEXT));
      expect(res.status, JSON.stringify(res.body)).toBe(200);
    });

    it('but a reset whose link died meanwhile is a dead link, bound wrapper or not', async () => {
      const hash = parkHash();
      const held = reset(await resetLink(), onTheWire('live', next));
      await untilParked(hash.parked, held, 'reset');

      await plant(user.id, 'live', live, LIVE);
      await User.updateOne({ _id: user.id }, { $set: { authHash: 'moved-by-another-request' } });
      hash.release();
      const res = await held;

      expect([res.status, res.body.message]).toEqual([400, 'TOKEN_INVALID']);
      expect(await storedKeys(user.id)).toEqual(asStored('live', live, LIVE));
    });

    it('a password change is refused', async () => {
      const hash = parkHash();
      const held = changePassword(onTheWire('live', next));
      await untilParked(hash.parked, held, 'password change');

      await plant(user.id, 'live', live, LIVE);
      const before = await account();
      hash.release();

      expectRefused(await held);
      expect(await account()).toEqual(before);
    });
  });
}

describe('wrapped vault keys and their bindings (standalone)', () => {
  defineWriterCases(false);

  it('a rotation stores the key it is moving to WITH its binding before it rewrites a row', async () => {
    // Without it, a crash here would leave a wrapper that nothing can open and rows
    // already sealed under the key inside it.
    const owner = await createCryptoAccount({ items: 1, folders: 0 });
    const target = await generateKey();
    const wrapper = await sealBoundKey(target.raw, owner.mek, NEXT);
    const real = VaultItem.updateOne.bind(VaultItem) as (...args: unknown[]) => unknown;
    const during: Record<string, unknown>[] = [];
    vi.spyOn(VaultItem, 'updateOne').mockImplementation((async (...args: unknown[]) => {
      during.push(await storedKeys(owner.user.id));
      return real(...args);
    }) as never);

    const res = await apiCall(owner.user, 'post', '/vault/items/bulk-reencrypt', {
      authHash: owner.user.rawPassword,
      idempotencyKey: crypto.randomUUID(),
      ...(await rowsSealedUnder(owner, target.key)),
      ...onTheWire('live', wrapper, NEXT),
      vaultKeyVersion: 0,
    });

    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(during).toHaveLength(1);
    expect(during[0]).toMatchObject(asStored('pending', wrapper, NEXT));
    expect(await storedKeys(owner.user.id)).toEqual(asStored('live', wrapper, NEXT));
  });

  it('a rotation in the unbound form clears a binding left beside an earlier pending wrapper', async () => {
    const user = await createTestUser();
    await seedItem(user.id);
    await User.collection.updateOne(
      { _id: new mongoose.Types.ObjectId(user.id) },
      { $set: { pendingVaultKeyBinding: { ...PENDING, iv: 'an-older-iv' } } },
    );
    const real = VaultItem.updateOne.bind(VaultItem) as (...args: unknown[]) => unknown;
    const during: Record<string, unknown>[] = [];
    vi.spyOn(VaultItem, 'updateOne').mockImplementation((async (...args: unknown[]) => {
      during.push(await storedKeys(user.id));
      return real(...args);
    }) as never);
    const item = (await VaultItem.findOne({ userId: user.id }).lean())!;

    const res = await apiCall(user, 'post', '/vault/items/bulk-reencrypt', {
      authHash: user.rawPassword,
      items: [
        {
          id: String(item._id),
          encryptedName: 'n',
          nameIv: 'ni',
          nameTag: 'nt',
          encryptedData: 'd',
          dataIv: 'di',
          dataTag: 'dt',
        },
      ],
      folders: [],
      ...onTheWire('live', next),
      vaultKeyVersion: 0,
    });

    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(during[0]).toMatchObject(asStored('pending', next));
    expect(during[0]).not.toHaveProperty('pendingVaultKeyBinding');
    expect(await storedKeys(user.id)).toEqual(asStored('live', next));
  });
});

describe('wrapped vault keys and their bindings (replica set)', () => {
  useReplicaSetConnection();
  defineWriterCases(true);
});
