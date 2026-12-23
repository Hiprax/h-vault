import { isAxiosError, type AxiosResponse } from 'axios';
import type {
  ApiResponse,
  IBackupLogEntry,
  IBackupRecipient,
  PaginatedResponse,
} from '@hvault/shared';
import { api } from './client';

/**
 * The backup endpoints, as typed wrappers.
 *
 * DELIBERATELY INCOMPLETE, and this note is the record of that. The history read,
 * the download and the two recipient calls live here; `/backup/setup`, `/backup/settings`,
 * `/backup/trigger`, `/backup/restore` and `/backup/change-password` are still
 * inline `api.*` calls inside `BackupSettingsPage`, with two more in
 * `SettingsPage`. They belong here too — `api-contract.test.ts` pins the exact
 * verb, URL and parameter shape for the modules in this directory against a
 * mirror of the real route table, and an inline call gets none of that — but
 * moving them all inside a pagination fix would have been that many more blocks of
 * changed code to justify for no user-visible gain. Move them when you next have
 * a reason to touch one.
 *
 * The history read is here BECAUSE its inline form was the bug: it was typed as
 * `api.get<{ data: IBackupLogEntry[] }>`, a hand-written shape that simply
 * omitted `pagination` — so the compiler could never have pointed out that the
 * page was discarding it, and the section silently showed only its first page for
 * as long as it has existed.
 */
export interface BackupHistoryParams {
  page?: number;
  limit?: number;
}

export function getBackupHistoryApi(
  params?: BackupHistoryParams,
): Promise<AxiosResponse<PaginatedResponse<IBackupLogEntry>>> {
  return api.get('/backup/history', { params });
}

/**
 * The vault backup, as the TEXT the server sent: a caller signs or embeds those bytes.
 *
 * Asking for text means Axios parses no body, a refusal's included, so the sentence a
 * refusal carries ("Finish the interrupted vault key rotation in Settings, …") would
 * reach nobody. A 4xx body is parsed here, on the same error, so `getApiErrorMessage`
 * reads it as it does everywhere else. A 5xx is redacted and says nothing, so it is
 * left alone.
 */
export async function downloadBackupApi(signal?: AbortSignal): Promise<AxiosResponse<string>> {
  try {
    return await api.get<string>('/backup/download', {
      responseType: 'text',
      ...(signal ? { signal } : {}),
    });
  } catch (error) {
    if (isAxiosError(error) && error.response && error.response.status < 500) {
      error.response.data = parsedRefusal(error.response.data);
    }
    throw error;
  }
}

/** The JSON object in `body`, or `body` itself when it is not the text of one. */
function parsedRefusal(body: unknown): unknown {
  if (typeof body !== 'string') return body;
  try {
    const parsed: unknown = JSON.parse(body);
    return typeof parsed === 'object' && parsed !== null ? parsed : body;
  } catch {
    return body;
  }
}

/** What `PUT /backup/recipients` answers with. */
export interface BackupRecipientsResult {
  recipients: IBackupRecipient[];
  /** Confirmation emails sent by this request. */
  confirmationsSent: number;
  /** Confirmations still owed (the daily email limit, or the mail relay); the server sends them later. */
  confirmationsPending: number;
}

/**
 * Replaces where mailed backups go. `authHash` is the master-password proof the
 * server requires for this change; every address other than the account's own is
 * stored unconfirmed and is emailed a confirmation link.
 */
export function updateBackupRecipientsApi(data: {
  authHash: string;
  backupEmails: string[];
}): Promise<AxiosResponse<ApiResponse<BackupRecipientsResult>>> {
  return api.put('/backup/recipients', data);
}

/** A recipient confirming its address with the token from its link. Needs no session. */
export function confirmBackupRecipientApi(data: {
  token: string;
}): Promise<AxiosResponse<ApiResponse<null>>> {
  return api.post('/backup/recipients/confirm', data);
}
