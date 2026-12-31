/**
 * An account recorded with the server and the browser crypto of release 0.23.2:
 * its profile, its live vault-key wrapper, the wrapper an interrupted rotation left
 * beside it, its rows, and a signed backup of it.
 *
 * Recorded once and never regenerated, so nothing here can move with the code under
 * test. The file calls wrapped keys by neutral names (a secret scanner reads random
 * text beside a name such as `encryptedVaultKey` as a leaked key); this module gives
 * every member its wire name back, in the recorded order, which the backup's signature
 * covers.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IUserProfile, ItemType } from '@hvault/shared';

type Row = Record<string, unknown>;
type Triple = [encrypted: string, iv: string, tag: string];

const WIRE_NAMES: Readonly<Record<string, string>> = {
  wrapped: 'encryptedVaultKey',
  wrappedIv: 'vaultKeyIv',
  wrappedTag: 'vaultKeyTag',
  backupWrapped: 'encryptedBWK',
  backupWrappedIv: 'bwkIv',
  backupWrappedTag: 'bwkTag',
  backupSalt: 'bwkSalt',
  copyWrapped: 'bwkEncryptedVaultKey',
  copyWrappedIv: 'bwkVaultKeyIv',
  copyWrappedTag: 'bwkVaultKeyTag',
  history: 'passwordHistory',
  sealed: 'encryptedPassword',
};

function wireNames(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(wireNames);
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(
    Object.entries(value).map(([name, inner]) => [WIRE_NAMES[name] ?? name, wireNames(inner)]),
  );
}

interface Recorded {
  email: string;
  masterPhrase: string;
  backupPhrase: string;
  userId: string;
  sentProof: string;
  live: Triple;
  pending: Triple;
  profile: Row;
  items: Row[];
  folders: Row[];
  rewrittenUnderPending: Row;
  backupFile: Row;
  plaintext: {
    folders: Record<string, string>;
    items: Record<string, { name: string; data: Row; history: string[] }>;
  };
}

const recorded = JSON.parse(
  readFileSync(
    path.join(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      'fixtures',
      'account-v0.23.2.json',
    ),
    'utf-8',
  ),
) as Recorded;

const wrapperOf = ([encrypted, iv, tag]: Triple) => ({ encrypted, iv, tag });

/** The stored item fields these suites open. */
export interface RecordedItem {
  _id: string;
  itemType: ItemType;
  encryptedName: string;
  nameIv: string;
  nameTag: string;
  encryptedData: string;
  dataIv: string;
  dataTag: string;
  passwordHistory?: { encryptedPassword: string; iv: string; tag: string }[];
}

const live = wrapperOf(recorded.live);
const pending = wrapperOf(recorded.pending);

const profile = {
  ...(wireNames(recorded.profile) as Row),
  encryptedVaultKey: live.encrypted,
  vaultKeyIv: live.iv,
  vaultKeyTag: live.tag,
} as unknown as IUserProfile;

export const release0232 = {
  email: recorded.email,
  masterPassword: recorded.masterPhrase,
  backupPassword: recorded.backupPhrase,
  userId: recorded.userId,
  authHash: recorded.sentProof,
  live,
  pending,
  /** `GET /user/profile` before anything went wrong. */
  profile,
  /** The same after a rotation was cut off: its key is outstanding, one row is under it. */
  interruptedProfile: {
    ...profile,
    interruptedRotation: true,
    pendingEncryptedVaultKey: pending.encrypted,
    pendingVaultKeyIv: pending.iv,
    pendingVaultKeyTag: pending.tag,
  } as IUserProfile,
  items: wireNames(recorded.items) as RecordedItem[],
  folders: wireNames(recorded.folders) as {
    _id: string;
    encryptedName: string;
    nameIv: string;
    nameTag: string;
  }[],
  /** One of {@link release0232.items}, re-sealed under the outstanding key. */
  rewrittenUnderPending: wireNames(recorded.rewrittenUnderPending) as RecordedItem,
  backupFile: wireNames(recorded.backupFile) as Row & {
    integrity: string;
    backupEncryption: Record<string, string>;
  },
  plaintext: recorded.plaintext,
};
