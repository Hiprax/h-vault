/**
 * The size check of a rotation's request, or a re-seal's.
 *
 * Such a request carries every entry of the vault in one body, and the server refuses a
 * body over `LARGE_JSON_BODY_LIMIT_BYTES` while it is still arriving: 30 MB sent for a
 * refusal that says nothing of the vault. How large the body is can only be known once
 * every entry is sealed again, so the page builds the request and asks here before it
 * sends anything.
 */
import { LARGE_JSON_BODY_LIMIT_BYTES, type BulkReEncryptInput } from '@hvault/shared';

const BYTES_PER_MB = 1024 * 1024;

/**
 * Why `request` cannot be sent and what to do about it, or `null` when it can. The size
 * is counted in bytes of the JSON the API client sends, and shown rounded UP: a request
 * just over the limit must not read as one of exactly 30 MB.
 */
export function describeOversizedRequest(
  request: BulkReEncryptInput,
): { reason: string; remedy: string } | null {
  const bytes = new TextEncoder().encode(JSON.stringify(request)).byteLength;
  if (bytes <= LARGE_JSON_BODY_LIMIT_BYTES) return null;
  const size = (Math.ceil((bytes / BYTES_PER_MB) * 10) / 10).toFixed(1);
  const limit = String(LARGE_JSON_BODY_LIMIT_BYTES / BYTES_PER_MB);
  return {
    reason: `your vault takes ${size} MB to send and the server accepts at most ${limit} MB, so nothing was changed.`,
    remedy:
      'Delete entries you no longer need and empty the trash, or shorten long notes, then try again. Entries in the trash and earlier passwords count too.',
  };
}
