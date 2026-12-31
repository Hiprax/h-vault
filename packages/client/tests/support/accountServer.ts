/**
 * A server that keeps ONE account the way the real one does, for tests of what the app
 * stores and of what opens afterwards.
 *
 * The body of a sign-in, a registration, a reset, a password change and a rotation goes
 * through the schema the real server parses it with, and a wrapped vault key is stored
 * from what that leaves: the IV of a bound one out of its binding. So a body of another
 * shape is refused here, and a wrapper that lost its binding on the way opens nothing.
 * What the real server refuses beyond the shape (an unbound key over a bound one, a pair
 * that could not be finished, an outdated client) is not modelled:
 * `vault-key-binding-writers.test.ts` of the server has that. It answers through `vaultKeyApp`, whose screens and
 * transport these tests use.
 */
import { AxiosError, type AxiosResponse } from 'axios';
import {
  bulkReEncryptSchema,
  changePasswordSchema,
  loginSchema,
  registerSchema,
  resetPasswordSchema,
  type BulkReEncryptInput,
  type StoredVaultKeyBinding,
} from '@hvault/shared';
import { accessTokenFor } from './accessTokens';
import type { Binding } from './boundWrapper';
import { account as app } from './vaultKeyApp';

type Row = Record<string, unknown>;
type Config = AxiosResponse['config'];

export interface StoredWrapper {
  encrypted: string;
  iv: string;
  tag: string;
  binding: Binding | undefined;
}

export interface StoredAccount {
  userId: string;
  email: string;
  authHash: string;
  live: StoredWrapper;
  pending: StoredWrapper | null;
  version: number;
  items: Row[];
  folders: Row[];
  backup: Row;
}

/** The account as stored. A copy taken now and put back later is a server gone back. */
export let stored: StoredAccount;
/** What was sent to change the account, in order. */
let sent: { url: string; body: Row }[] = [];
/** Runs when such a request arrives, before anything of it is stored. */
let onArrival: ((url: string, body: Row) => Promise<void> | void) | null = null;
/** How many entries the next rotation rewrites before it breaks off; `null` for all. */
let breakOffAfter: number | null = null;

export const store = (next: StoredAccount): void => {
  stored = structuredClone(next);
};
export const whenAsked = (run: typeof onArrival): void => {
  onArrival = run;
};
export const breakOffNextRotation = (entries: number): void => {
  breakOffAfter = entries;
};

const answer = (config: Config, data: unknown): AxiosResponse =>
  ({
    data: {
      success: true,
      data,
      pagination: {
        page: 1,
        limit: 100,
        total: Array.isArray(data) ? data.length : 0,
        totalPages: 1,
      },
    },
    status: 200,
    statusText: 'OK',
    headers: {},
    config,
  }) as AxiosResponse;

function refuse(config: Config, status: number, message: string, data?: unknown): never {
  throw new AxiosError(`Request failed: ${String(status)}`, 'ERR_BAD_REQUEST', config, undefined, {
    status,
    statusText: '',
    data: { success: false, message, statusCode: status, ...(data ? { data } : {}) },
    headers: {},
    config,
  });
}

/** A wrapper from either form a request may carry it in. */
function wrapper(
  encrypted: string,
  tag: string,
  iv: string | undefined,
  binding: StoredVaultKeyBinding | undefined,
): StoredWrapper {
  if (!binding) return { encrypted, tag, iv: iv!, binding: undefined };
  const { iv: ownIv, ...rest } = binding;
  return { encrypted, tag, iv: ownIv, binding: rest };
}

const newLive = (body: {
  newEncryptedVaultKey: string;
  newVaultKeyTag: string;
  newVaultKeyIv?: string | undefined;
  newVaultKeyBinding?: StoredVaultKeyBinding | undefined;
}): StoredWrapper =>
  wrapper(
    body.newEncryptedVaultKey,
    body.newVaultKeyTag,
    body.newVaultKeyIv,
    body.newVaultKeyBinding,
  );

const liveFields = () => ({
  encryptedVaultKey: stored.live.encrypted,
  vaultKeyIv: stored.live.iv,
  vaultKeyTag: stored.live.tag,
  ...(stored.live.binding ? { vaultKeyBinding: stored.live.binding } : {}),
  vaultKeyVersion: stored.version,
});

const profile = () => ({
  _id: stored.userId,
  email: stored.email,
  emailVerified: true,
  twoFactorEnabled: false,
  ...liveFields(),
  interruptedRotation: stored.pending !== null,
  ...(stored.pending && {
    pendingEncryptedVaultKey: stored.pending.encrypted,
    pendingVaultKeyIv: stored.pending.iv,
    pendingVaultKeyTag: stored.pending.tag,
    ...(stored.pending.binding ? { pendingVaultKeyBinding: stored.pending.binding } : {}),
  }),
  kdfIterations: 600_000,
  settings: {
    autoLockTimeout: 15,
    lockOnHidden: false,
    lockOnHiddenDelay: 1,
    clipboardClearTimeout: 30,
    theme: 'system',
    backup: { enabled: false, scheduleHour: 3, isConfigured: false, ...stored.backup },
  },
});

const signedIn = () => ({
  accessToken: accessTokenFor(stored.userId),
  ...liveFields(),
  kdfIterations: 600_000,
  kdfAlgorithm: 'PBKDF2-SHA256',
});

function rewrite(rows: Row[], sentRows: readonly (Row & { id: string })[]): Row[] {
  return rows.map((row) => {
    const next = sentRows.find(({ id }) => id === row._id);
    if (!next) return row;
    const { id: _id, priorNameIv: _name, priorDataIv: _data, ...fields } = next;
    return { ...row, ...fields };
  });
}

function rotate(config: Config, body: BulkReEncryptInput): unknown {
  if (body.vaultKeyVersion !== stored.version) {
    refuse(config, 409, 'rotated elsewhere', { vaultKeyVersion: stored.version });
  }
  const next = newLive(body);
  const finishes = stored.pending?.encrypted === next.encrypted;
  if (stored.pending && !finishes && !body.discardPendingVaultKey) {
    refuse(config, 409, 'an interrupted rotation is outstanding');
  }
  const items = body.items as (Row & { id: string })[];
  if (breakOffAfter !== null) {
    stored.pending = next;
    stored.items = rewrite(stored.items, items.slice(0, breakOffAfter));
    breakOffAfter = null;
    refuse(config, 500, 'Internal Server Error');
  }
  stored.items = rewrite(stored.items, items);
  stored.folders = rewrite(stored.folders, (body.folders ?? []) as (Row & { id: string })[]);
  stored.live = next;
  stored.pending = null;
  stored.version += 1;
  return { updatedCount: items.length };
}

function changePassword(config: Config, body: Row): null {
  const change = changePasswordSchema.parse(body);
  if (change.currentAuthHash !== stored.authHash)
    refuse(config, 401, 'Current password is incorrect');
  if (change.vaultKeyVersion !== stored.version) {
    refuse(config, 409, 'rotated elsewhere', { vaultKeyVersion: stored.version });
  }
  if (stored.pending) {
    const { newPendingEncryptedVaultKey: encrypted, newPendingVaultKeyTag: tag } = change;
    if (!encrypted || !tag) refuse(config, 409, 'the interrupted rotation was not carried');
    stored.pending = wrapper(
      encrypted!,
      tag!,
      change.newPendingVaultKeyIv,
      change.newPendingVaultKeyBinding,
    );
  }
  stored.live = newLive(change);
  stored.authHash = change.newAuthHash;
  return null;
}

/** The answers to what changes the account; the rest are reads. */
const WRITES: Record<string, (config: Config, body: Row) => unknown> = {
  '/auth/register': (_config, body) => {
    const sentAccount = registerSchema.parse(body);
    const { encryptedVaultKey, vaultKeyTag, vaultKeyIv, vaultKeyBinding } = sentAccount;
    store({
      userId: '65a1b2c3d4e5f60718293a4b',
      email: sentAccount.email,
      authHash: sentAccount.authHash,
      live: wrapper(encryptedVaultKey, vaultKeyTag, vaultKeyIv, vaultKeyBinding),
      pending: null,
      version: 0,
      items: [],
      folders: [],
      backup: {},
    });
    return { emailSent: true };
  },
  '/auth/reset-password': (_config, body) => {
    const reset = resetPasswordSchema.parse(body);
    stored.live = newLive(reset);
    stored.pending = null;
    stored.authHash = reset.newAuthHash;
    return null;
  },
  '/user/change-password': changePassword,
  '/vault/items/bulk-reencrypt': (config, body) => rotate(config, bulkReEncryptSchema.parse(body)),
  '/backup/setup': () => null,
  '/backup/restore': () => ({
    itemsRestored: 1,
    itemsSkipped: 0,
    foldersRestored: 0,
    foldersSkipped: 0,
  }),
};

const READS: Record<string, (config: Config) => unknown> = {
  '/auth/login': (config) => {
    const { authHash } = loginSchema.parse(JSON.parse(config.data as string));
    return authHash === stored.authHash ? signedIn() : refuse(config, 401, 'Invalid credentials');
  },
  '/auth/verify-unlock': liveFields,
  '/user/profile': profile,
  '/vault/items': () => stored.items,
  '/folders': () => stored.folders,
};

async function respond(url: string, config: Config): Promise<AxiosResponse> {
  const write = WRITES[url];
  if (!write) return answer(config, structuredClone(READS[url]!(config)));
  const body = JSON.parse(config.data as string) as Row;
  sent.push({ url, body });
  await onArrival?.(url, body);
  return answer(config, write(config, body));
}

/** Puts this server behind the app. Call after `installVaultKeyApp`. */
export function installAccountServer(): void {
  sent = [];
  onArrival = null;
  breakOffAfter = null;
  app.answer = (config) => {
    const url = config.url ?? '';
    return url in WRITES || url in READS ? respond(url, config) : undefined;
  };
}

/** The bodies sent to `url`, in order. */
export const bodiesTo = (url: string): Row[] =>
  sent.filter((request) => request.url === url).map(({ body }) => body);
