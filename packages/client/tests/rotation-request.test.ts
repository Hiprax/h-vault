// @vitest-environment node
/**
 * The page measures a rotation's request the way the server does and refuses one the
 * server would: the byte limit both read is one shared constant, and the server's own
 * tests send a body of exactly that size and one byte more.
 */
import { describe, expect, it } from 'vitest';
import { LARGE_JSON_BODY_LIMIT_BYTES, type BulkReEncryptInput } from '@hvault/shared';
import { describeOversizedRequest } from '../src/services/vault/rotationRequest';

/** A request whose JSON is exactly `bytes` long, padded with `filler` in one field. */
function requestOf(bytes: number, filler = 'x'): BulkReEncryptInput {
  const build = (encryptedData: string): BulkReEncryptInput => ({
    authHash: 'proof',
    items: [
      {
        id: '64b000000000000000000001',
        encryptedName: 'n',
        nameIv: 'i',
        nameTag: 't',
        encryptedData,
        dataIv: 'i',
        dataTag: 't',
      },
    ],
    folders: [],
    documents: [],
    newEncryptedVaultKey: 'k',
    newVaultKeyIv: 'i',
    newVaultKeyTag: 't',
  });
  const room = bytes - Buffer.byteLength(JSON.stringify(build('')));
  const width = Buffer.byteLength(filler);
  const request = build(filler.repeat(Math.floor(room / width)) + 'x'.repeat(room % width));
  expect(Buffer.byteLength(JSON.stringify(request))).toBe(bytes);
  return request;
}

describe('describeOversizedRequest', () => {
  it('lets a request of exactly the limit through', () => {
    expect(describeOversizedRequest(requestOf(LARGE_JSON_BODY_LIMIT_BYTES))).toBeNull();
  });

  it('refuses one byte more, and never shows it as the limit itself', () => {
    expect(describeOversizedRequest(requestOf(LARGE_JSON_BODY_LIMIT_BYTES + 1))).toEqual({
      reason:
        'your vault takes 30.1 MB to send and the server accepts at most 30 MB, so nothing was changed.',
      remedy:
        'Delete entries you no longer need and empty the trash, or shorten long notes, then try again. Entries in the trash and earlier passwords count too.',
    });
  });

  it('counts bytes, not characters', () => {
    const request = requestOf(33 * 1024 * 1024, '漢');

    expect(JSON.stringify(request).length).toBeLessThan(LARGE_JSON_BODY_LIMIT_BYTES);
    expect(describeOversizedRequest(request)?.reason).toBe(
      'your vault takes 33.0 MB to send and the server accepts at most 30 MB, so nothing was changed.',
    );
  });
});
