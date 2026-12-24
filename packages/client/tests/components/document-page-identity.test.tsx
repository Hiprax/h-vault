/**
 * One route element serves every document id, so moving from one document to
 * another by a history jump must start the second one afresh, and a delete or
 * restore that finishes late must not move a reader who has already left.
 *
 * The page, the detail view and the store are real. The network calls, the
 * verified read, the save and the toasts are replaced, and so are the store's edit,
 * restore and list-read actions in the tests that hold or observe one. A delete
 * always goes through the store's own action, because removing the row is what
 * takes the detail view off the page before the handler that asked for it has
 * finished.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, act, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router';
import React, { StrictMode } from 'react';
import { DOCUMENT_PLAINTEXT_CHUNK_BYTES } from '@hvault/shared';
import type { DocumentMeta, DocumentResponse } from '@hvault/shared';
import { completeSandboxHandshake } from '../support/sandboxHandshake';

const harness = vi.hoisted(() => ({
  toast: vi.fn(),
  getDocumentsConfig: vi.fn(),
  readDocumentPlaintext: vi.fn(),
  saveDocument: vi.fn(),
  deleteDocumentApi: vi.fn(),
  purgeDocumentApi: vi.fn(),
}));

vi.mock('../../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));

vi.mock('../../src/lib/logger', () => ({
  logger: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));

vi.mock('../../src/services/api/configApi', () => ({
  getDocumentsConfig: harness.getDocumentsConfig,
}));

vi.mock('../../src/services/api/documentsApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/services/api/documentsApi')>()),
  deleteDocumentApi: harness.deleteDocumentApi,
  purgeDocumentApi: harness.purgeDocumentApi,
}));

vi.mock('../../src/components/ui/Toast', () => ({
  useToast: () => ({ toast: harness.toast, dismiss: vi.fn(), update: vi.fn() }),
  ToastProvider: ({ children }: { children: React.ReactNode }) =>
    React.createElement(React.Fragment, null, children),
  Toaster: () => null,
}));

vi.mock('../../src/services/documents/download', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/services/documents/download')>()),
  readDocumentPlaintext: harness.readDocumentPlaintext,
  saveDocument: harness.saveDocument,
}));

import { useDocumentsStore, type DecryptedDocument } from '../../src/stores/documentsStore';
import { useVaultStore } from '../../src/stores/vaultStore';
import DocumentPage from '../../src/pages/DocumentPage';

const A = '66c0f1a2b3c4d5e6f7a8b9a0';
const B = '66c0f1a2b3c4d5e6f7a8b9b0';

const pristineDocuments = useDocumentsStore.getState();
const pristineVault = useVaultStore.getState();

function makeDocument(
  id: string,
  meta: Partial<DocumentMeta> = {},
  row: Partial<DecryptedDocument> = {},
): DecryptedDocument {
  const raw: DocumentResponse = {
    _id: id,
    favorite: false,
    encryptedDek: 'ZGVr',
    dekIv: 'aXY=',
    dekTag: 'dGFn',
    streamSalt: 'c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdHNhbHQ=',
    noncePrefix: 'AQIDBAUGBw==',
    encryptedMeta: 'bWV0YQ==',
    metaIv: 'bWV0YWl2',
    metaTag: 'bWV0YXRhZw==',
    chunkPlaintextBytes: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
    chunkCount: 1,
    ciphertextBytes: 2048 + 16,
    plaintextBytes: 2048,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-02-03T00:00:00.000Z',
  };
  return {
    id,
    favorite: false,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-02-03T00:00:00.000Z',
    meta: {
      name: id === A ? 'alpha.pdf' : 'bravo.pdf',
      mime: 'application/pdf',
      ext: 'pdf',
      plaintextBytes: 2048,
      sha256: 'a'.repeat(64),
      chunkPlaintextBytes: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
      chunkCount: 1,
      tags: [],
      capturedAt: '2026-01-01T00:00:00.000Z',
      ...meta,
    },
    _raw: raw,
    ...row,
  };
}

/** Controls that live beside the routes, so they work from any screen. */
function Controls() {
  const navigate = useNavigate();
  const location = useLocation();
  return (
    <div>
      <button type="button" onClick={() => void navigate(-2)}>
        jump back two
      </button>
      <button type="button" onClick={() => void navigate('/documents')}>
        go to list
      </button>
      <button type="button" onClick={() => void navigate(`/documents/${A}`)}>
        go to A
      </button>
      <button type="button" onClick={() => void navigate('/vault')}>
        go to vault
      </button>
      <output data-testid="path">{location.pathname}</output>
      <output data-testid="entry">{location.key}</output>
    </div>
  );
}

/** Mount the route at A with B two entries behind it, as a history jump needs. */
function renderAtA(inStrictMode = false): void {
  const tree = (
    <MemoryRouter
      initialEntries={[`/documents/${B}`, '/documents', `/documents/${A}`]}
      initialIndex={2}
    >
      <Controls />
      <Routes>
        <Route path="/documents/:id" element={<DocumentPage />} />
        <Route path="/documents" element={<div data-testid="list-route" />} />
        <Route path="/vault" element={<div data-testid="vault-route" />} />
      </Routes>
    </MemoryRouter>
  );
  render(inStrictMode ? <StrictMode>{tree}</StrictMode> : tree);
}

async function openA(inStrictMode = false): Promise<void> {
  renderAtA(inStrictMode);
  await screen.findByRole('heading', { level: 1, name: /^alpha/ });
}

const path = () => screen.getByTestId('path').textContent;
const entry = () => screen.getByTestId('entry').textContent;

async function jumpToB(): Promise<void> {
  await act(async () => {
    fireEvent.click(screen.getByText('jump back two'));
    await Promise.resolve();
  });
  expect(path()).toBe(`/documents/${B}`);
}

/** A promise the test settles itself. */
function held() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

/** Ask for the delete, then dismiss the dialog while the request is running. */
async function confirmDeleteThenDismiss(confirm: 'Move to trash' | 'Delete forever') {
  fireEvent.click(
    screen.getByRole('button', {
      name: confirm === 'Move to trash' ? 'Delete' : /delete forever/i,
    }),
  );
  const dialog = await screen.findByRole('dialog');
  fireEvent.click(within(dialog).getByRole('button', { name: confirm }));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  expect(screen.queryByRole('dialog')).toBeNull();
}

async function settle(release: () => unknown): Promise<void> {
  await act(async () => {
    release();
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  harness.getDocumentsConfig.mockResolvedValue({
    enabled: true,
    maxSizeMB: 100,
    chunkPlaintextBytes: DOCUMENT_PLAINTEXT_CHUNK_BYTES,
    maxDocuments: 5000,
    quotaMB: 2048,
    allowedExtensions: [],
  });
  harness.deleteDocumentApi.mockResolvedValue(undefined);
  harness.purgeDocumentApi.mockResolvedValue(undefined);
  harness.readDocumentPlaintext.mockResolvedValue({
    meta: {},
    bytes: new Uint8Array(new TextEncoder().encode('# Hello')),
  });
  useDocumentsStore.setState(pristineDocuments, true);
  useVaultStore.setState(pristineVault, true);
  useVaultStore.setState({ fetchFolders: vi.fn().mockResolvedValue(undefined) });
  useDocumentsStore.setState({ documents: [makeDocument(A), makeDocument(B)] });
});

afterEach(() => {
  cleanup();
});

describe('a history jump from one document to another', () => {
  it("drops the first document's open edit draft, and Save on the second writes its own values", async () => {
    const updateDocumentMeta = vi.fn().mockResolvedValue(undefined);
    useDocumentsStore.setState({ updateDocumentMeta });
    await openA();
    fireEvent.click(screen.getByRole('button', { name: /edit details/i }));
    fireEvent.change(await screen.findByLabelText(/^name/i), { target: { value: 'draft of A' } });

    await jumpToB();

    expect(screen.queryByRole('dialog')).toBeNull();
    expect(updateDocumentMeta).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: /edit details/i }));
    expect(await screen.findByLabelText(/^name/i)).toHaveValue('bravo');
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      await Promise.resolve();
    });
    expect(updateDocumentMeta.mock.calls).toEqual([
      [B, { name: 'bravo.pdf', tags: [], note: null }],
    ]);
  });

  it.each([
    ['an active', false],
    ['a trashed', true],
  ])('drops an open delete confirmation before %s document can be deleted', async (_l, trashed) => {
    if (trashed) {
      useDocumentsStore.setState({
        documents: [makeDocument(A)],
        trashDocuments: [makeDocument(B, {}, { deletedAt: '2026-02-04T00:00:00.000Z' })],
        trashLoaded: true,
      });
    }
    await openA();
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(document.body.style.overflow).toBe('hidden');

    await jumpToB();

    expect(document.body.style.overflow).toBe('');
    expect(screen.getByRole('heading', { level: 1, name: 'bravo.pdf' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(harness.deleteDocumentApi).not.toHaveBeenCalled();
    expect(harness.purgeDocumentApi).not.toHaveBeenCalled();
  });

  it("ends the first document's download, as leaving its page always has", async () => {
    harness.saveDocument.mockReturnValue(new Promise(() => undefined));
    await openA();
    fireEvent.click(screen.getByRole('button', { name: /^download/i }));
    const { signal } = harness.saveDocument.mock.calls[0]![1] as { signal: AbortSignal };
    expect(signal.aborted).toBe(false);

    await jumpToB();

    expect(signal.aborted).toBe(true);
    expect(harness.toast).not.toHaveBeenCalled();
  });

  it('keeps an edit draft when the same document is replaced in the list', async () => {
    await openA();
    fireEvent.click(screen.getByRole('button', { name: /edit details/i }));
    fireEvent.change(await screen.findByLabelText(/^name/i), { target: { value: 'draft of A' } });

    act(() => {
      useDocumentsStore.setState({
        documents: [makeDocument(A, {}, { favorite: true }), makeDocument(B)],
      });
    });

    expect(screen.getByLabelText(/^name/i)).toHaveValue('draft of A');
  });
});

describe('a document reached by a jump that neither list holds', () => {
  it('is read, instead of being reported as not found', async () => {
    const fetchDocuments = vi.fn(async () => {
      await Promise.resolve();
      useDocumentsStore.setState({ documents: [makeDocument(A), makeDocument(B)] });
    });
    const fetchTrash = vi.fn().mockResolvedValue(undefined);
    useDocumentsStore.setState({ documents: [makeDocument(A)], fetchDocuments, fetchTrash });
    await openA();
    expect(fetchDocuments).not.toHaveBeenCalled();

    await jumpToB();

    expect(await screen.findByRole('heading', { level: 1, name: 'bravo.pdf' })).toBeInTheDocument();
    expect(fetchDocuments).toHaveBeenCalledTimes(1);
    expect(fetchTrash).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('document-not-found')).toBeNull();
  });

  it("does not inherit the first document's load error, and going back reads it again", async () => {
    useDocumentsStore.setState({
      documents: [],
      fetchDocuments: vi.fn().mockRejectedValueOnce(new Error('storage is unavailable')),
      fetchTrash: vi.fn().mockResolvedValue(undefined),
    });
    renderAtA();
    expect(await screen.findByTestId('document-load-error')).toBeInTheDocument();
    const fetchDocuments = vi.fn().mockResolvedValue(undefined);
    useDocumentsStore.setState({ fetchDocuments });

    await jumpToB();

    expect(screen.queryByTestId('document-load-error')).toBeNull();
    expect(screen.getByTestId('document-not-found')).toBeInTheDocument();
    expect(fetchDocuments).toHaveBeenCalledTimes(1);

    await act(async () => {
      fireEvent.click(screen.getByText('go to A'));
      await Promise.resolve();
    });
    expect(screen.queryByTestId('document-load-error')).toBeNull();
    expect(fetchDocuments).toHaveBeenCalledTimes(2);
  });
});

describe('a delete or restore the reader waits for', () => {
  // With the trash read, the row moves to it and the detail view stays. When the
  // trash could not be read, or has not been yet, the row leaves both lists and
  // the view is gone before the handler that asked for the delete goes on.
  it.each([
    { trashLoaded: false, inStrictMode: false },
    { trashLoaded: false, inStrictMode: true },
    { trashLoaded: true, inStrictMode: false },
  ])('returns to the list after a delete (%o)', async ({ trashLoaded, inStrictMode }) => {
    useDocumentsStore.setState({ trashLoaded });
    await openA(inStrictMode);
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    await act(async () => {
      fireEvent.click(
        within(screen.getByRole('dialog')).getByRole('button', { name: 'Move to trash' }),
      );
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(useDocumentsStore.getState().documents.map((doc) => doc.id)).toEqual([B]);
    expect(path()).toBe('/documents');
    expect(screen.queryByTestId('document-not-found')).toBeNull();
  });

  it('returns to the list after a permanent delete', async () => {
    useDocumentsStore.setState({ documents: [], trashDocuments: [makeDocument(A)] });
    await openA();
    fireEvent.click(screen.getByRole('button', { name: /delete forever/i }));
    await act(async () => {
      fireEvent.click(
        within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete forever' }),
      );
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(useDocumentsStore.getState().trashDocuments).toEqual([]);
    expect(path()).toBe('/documents');
  });

  it('returns to the whole list after a restore', async () => {
    useDocumentsStore.setState({
      documents: [],
      trashDocuments: [makeDocument(A)],
      showTrash: true,
      restoreDocument: vi.fn().mockResolvedValue(undefined),
    });
    await openA();
    await settle(() => fireEvent.click(screen.getByRole('button', { name: /restore/i })));

    expect(path()).toBe('/documents');
    expect(useDocumentsStore.getState().showTrash).toBe(false);
  });
});

describe('a delete or restore that finishes after the reader has left', () => {
  it.each(['go to list', 'go to vault'])('does not navigate after "%s"', async (where) => {
    const request = held();
    harness.deleteDocumentApi.mockReturnValue(request.promise);
    await openA();
    await confirmDeleteThenDismiss('Move to trash');
    fireEvent.click(screen.getByText(where));
    const arrived = { path: path(), entry: entry() };

    await settle(request.release);

    expect({ path: path(), entry: entry() }).toEqual(arrived);
    expect(harness.toast).toHaveBeenCalledWith({
      title: 'Document moved to trash',
      type: 'success',
    });
  });

  it('does not navigate after a permanent delete', async () => {
    const request = held();
    harness.purgeDocumentApi.mockReturnValue(request.promise);
    useDocumentsStore.setState({ documents: [], trashDocuments: [makeDocument(A)] });
    await openA();
    await confirmDeleteThenDismiss('Delete forever');
    fireEvent.click(screen.getByText('go to list'));
    const arrived = entry();

    await settle(request.release);

    expect(entry()).toBe(arrived);
    expect(harness.toast.mock.calls).toEqual([
      [{ title: 'Document permanently deleted', type: 'success' }],
    ]);
  });

  it('leaves the reader on the second document', async () => {
    const request = held();
    harness.deleteDocumentApi.mockReturnValue(request.promise);
    await openA();
    await confirmDeleteThenDismiss('Move to trash');
    await jumpToB();

    await settle(request.release);

    expect(path()).toBe(`/documents/${B}`);
    expect(screen.getByRole('heading', { level: 1, name: 'bravo.pdf' })).toBeInTheDocument();
    expect(harness.deleteDocumentApi.mock.calls).toEqual([[A]]);
    expect(harness.toast).toHaveBeenCalledTimes(1);
  });

  it('keeps the filter chosen since, when a restore finishes', async () => {
    const request = held();
    useDocumentsStore.setState({
      documents: [makeDocument(B)],
      trashDocuments: [makeDocument(A)],
      restoreDocument: vi.fn(() => request.promise),
    });
    await openA();
    fireEvent.click(screen.getByRole('button', { name: /restore/i }));
    fireEvent.click(screen.getByText('go to list'));
    act(() => {
      useDocumentsStore.getState().setSelectedFolder('folder-1');
    });
    const arrived = entry();

    await settle(request.release);

    expect(entry()).toBe(arrived);
    expect(useDocumentsStore.getState().selectedFolder).toBe('folder-1');
    expect(harness.toast).toHaveBeenCalledWith({ title: 'Document restored', type: 'success' });
  });
});

describe('the preview of the second document', () => {
  const frame = () => document.querySelector('iframe');
  const markdown = { mime: 'text/markdown', ext: 'md' };

  beforeEach(() => {
    useDocumentsStore.setState({
      documents: [
        makeDocument(A, { ...markdown, name: 'alpha.md' }),
        makeDocument(B, { ...markdown, name: 'bravo.md' }),
      ],
    });
  });

  it("does not inherit the first document's failure banner", async () => {
    harness.readDocumentPlaintext.mockRejectedValueOnce(new Error('segment 2 did not verify'));
    await openA();
    await waitFor(() => {
      expect(screen.getByTestId('document-download-to-view')).toHaveTextContent(
        /segment 2 did not verify/,
      );
    });

    await jumpToB();

    await waitFor(() => {
      expect(frame()).not.toBeNull();
    });
    expect(screen.queryByTestId('document-download-to-view')).toBeNull();
  });

  it('opens in a new frame, and not in full screen', async () => {
    await openA();
    await waitFor(() => {
      expect(frame()).not.toBeNull();
    });
    const first = frame();
    fireEvent.click(screen.getByRole('button', { name: /full screen/i }));
    expect(screen.getByTestId('document-content')).toHaveAttribute('role', 'dialog');

    await jumpToB();

    // Read once the second frame is up: the panel cannot be full screen over a
    // spinner, so an earlier check would pass whatever was carried over.
    await waitFor(() => {
      expect(frame()).not.toBeNull();
    });
    expect(screen.getByTestId('document-content')).not.toHaveAttribute('role');
    expect(document.body.style.overflow).toBe('');
    // Element identity: a reused element would keep the first document's port.
    expect(frame()).not.toBe(first);
    expect(harness.readDocumentPlaintext.mock.calls.map(([id]) => id as string)).toEqual([A, B]);
  });

  it("does not offer a link of the first document's", async () => {
    await openA();
    await waitFor(() => {
      expect(frame()).not.toBeNull();
    });
    // The frame's listener is registered by an effect after the frame appears.
    await act(async () => {
      await Promise.resolve();
    });
    let port!: MessagePort;
    act(() => {
      port = completeSandboxHandshake().host;
    });
    await act(async () => {
      port.postMessage({ kind: 'link', href: 'https://example.com/from-a' });
      await Promise.resolve();
    });
    expect(await screen.findByTestId('document-link-origin')).toHaveTextContent(
      'https://example.com',
    );

    await jumpToB();

    expect(screen.queryByTestId('document-link-origin')).toBeNull();
    await waitFor(() => {
      expect(frame()).not.toBeNull();
    });
  });
});
