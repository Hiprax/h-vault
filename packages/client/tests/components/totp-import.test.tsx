import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { AxiosError } from 'axios';
import { SessionOwnershipError } from '../../src/lib/sessionOwnership';

/**
 * The import flow, driven through the PASTE path.
 *
 * jsdom has no camera and no QR decoder, and neither is what this file is about:
 * the decoder has its own cross-library test and the camera has its own suite.
 * What belongs here is everything AFTER a code is read, which is where the
 * product rules live. Above all: nothing is attached to a login automatically.
 */

vi.mock('../../src/hooks/useUserSettings', () => ({
  useUserSettings: () => ({
    autoLockTimeout: 15,
    clipboardClearTimeout: 30,
    theme: 'system',
    defaultPasswordOptions: {
      length: 20,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: false,
      minUppercase: 0,
      minLowercase: 0,
      minNumbers: 1,
      minSymbols: 1,
    },
  }),
  clearSettingsCache: vi.fn(),
}));

const mockCopySecret = vi.fn().mockResolvedValue(undefined);
vi.mock('../../src/services/clipboard/clipboardService', () => ({
  copySecretToClipboard: (...args: unknown[]) => mockCopySecret(...args),
  eraseCopiedSecretNow: vi.fn(),
}));

const mockNavigate = vi.fn();
vi.mock('react-router', async () => {
  const actual = await vi.importActual<typeof import('react-router')>('react-router');
  return { ...actual, useNavigate: () => mockNavigate };
});

const mockToast = vi.fn();
vi.mock('../../src/components/ui/Toast', () => ({
  useToast: () => ({ toast: mockToast }),
}));

const mockCreateItem = vi.fn().mockResolvedValue(undefined);
const mockUpdateItem = vi.fn().mockResolvedValue(undefined);
const mockFetchItems = vi.fn().mockResolvedValue(undefined);
const vaultState = {
  items: [] as unknown[],
  createItem: mockCreateItem,
  updateItem: mockUpdateItem,
  fetchItems: mockFetchItems,
};
vi.mock('../../src/stores/vaultStore', () => ({
  useVaultStore: Object.assign(
    (selector: (state: typeof vaultState) => unknown) => selector(vaultState),
    { getState: () => vaultState },
  ),
}));

const mockStartUpload = vi.fn().mockResolvedValue('doc-1');
vi.mock('../../src/stores/documentsStore', async (importOriginal) => ({
  // The REAL class, because the flow tells a cancellation apart with
  // `instanceof`, and a stand-in would let that check pass against itself.
  UploadCancelledError: (await importOriginal<typeof import('../../src/stores/documentsStore')>())
    .UploadCancelledError,
  useDocumentsStore: { getState: () => ({ startUpload: mockStartUpload }) },
}));

const mockFreshConfig = vi.fn().mockResolvedValue({ enabled: true });
vi.mock('../../src/services/api/configApi', () => ({
  readDocumentsConfigFresh: () => mockFreshConfig(),
}));

// The camera never starts in these tests; the paste path needs no frame at all.
vi.mock('../../src/services/totpImport/qrSandbox', () => ({
  openQrScanner: vi.fn(() => ({ scan: vi.fn(), close: vi.fn() })),
}));

const { TotpImportFlow } = await import('../../src/components/tools/TotpImportFlow');
const { endScanSession } = await import('../../src/services/totpImport/heldSecrets');
const { heldSecretCount } = await import('../../src/services/totpImport/scanSession');
const { parseTotpValue } = await import('../../src/lib/totp');

/**
 * A two-account export, produced by the independent encoder rather than by the
 * reader under test.
 */
const { encodeMigrationUri } = await import('../support/migrationEncoder');
const EXPORT_URI = encodeMigrationUri({
  entries: [
    {
      secret: Uint8Array.from([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]),
      name: 'Acme:alice@example.com',
      issuer: 'Acme',
      algorithm: 1,
      digits: 1,
      type: 2,
    },
    {
      secret: Uint8Array.from([0x21, 0xde, 0xad, 0xbe, 0xef, 0x48, 0x65, 0x6c, 0x6c, 0x6f]),
      name: 'Globex:bob@example.com',
      issuer: 'Globex',
      algorithm: 2,
      digits: 2,
      type: 2,
    },
  ],
  version: 1,
  batchSize: 1,
  batchIndex: 0,
  batchId: 1234,
});

async function renderFlow() {
  const result = render(
    <MemoryRouter>
      <TotpImportFlow onStartOver={vi.fn()} />
    </MemoryRouter>,
  );
  await act(async () => {
    await Promise.resolve();
  });
  return result;
}

async function readExportRaw(uri: string) {
  const disclosure = screen.queryByText(/Paste an export link instead/i);
  if (disclosure !== null) fireEvent.click(disclosure);
  fireEvent.change(screen.getByLabelText('Export link'), { target: { value: uri } });
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: /read link/i }));
  });
}

async function readExport(uri = EXPORT_URI) {
  fireEvent.click(screen.getByText(/Paste an export link instead/i));
  fireEvent.change(screen.getByLabelText('Export link'), { target: { value: uri } });
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: /read link/i }));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  vaultState.items = [];
  endScanSession();
});

afterEach(() => {
  endScanSession();
});

describe('reading an export', () => {
  it('shows every account it read, by issuer and account name', async () => {
    await renderFlow();
    await readExport();

    expect(await screen.findByText('Acme')).toBeInTheDocument();
    expect(screen.getByText('alice@example.com')).toBeInTheDocument();
    expect(screen.getByText('Globex')).toBeInTheDocument();
    expect(screen.getByText(/2 accounts read from your export/)).toBeInTheDocument();
  });

  it('badges only what is not the default, so a badge means something', async () => {
    await renderFlow();
    await readExport();

    // The second account is SHA256 with eight digits; the first is the plain
    // default and carries no badge at all.
    expect(await screen.findByText('SHA256')).toBeInTheDocument();
    expect(screen.getByText('8 digits')).toBeInTheDocument();
    expect(screen.queryByText('SHA1')).not.toBeInTheDocument();
  });

  it('warns that nothing is saved and that the phone should keep its accounts', async () => {
    await renderFlow();
    await readExport();

    expect(await screen.findByText(/Nothing here is saved yet/)).toBeInTheDocument();
    expect(screen.getByText(/until a code here matches the one on your phone/)).toBeInTheDocument();
  });

  it('says so when the link cannot be read, rather than failing silently', async () => {
    await renderFlow();
    await readExport('otpauth-migration://offline?data=!!!!');

    expect(await screen.findByText(/not a readable export link/i)).toBeInTheDocument();
  });

  it('keeps no secret anywhere in the rendered DOM while the keys are hidden', async () => {
    // The keys live in a module-level map and are rendered only on request, so
    // the tree a devtools panel would show carries none of them.
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    // The first account's key, base32 of `Hello!` + DEADBEEF.
    expect(document.body.textContent).not.toContain('JBSWY3DPEHPK3PXP');
    expect(document.body.innerHTML).not.toContain('JBSWY3DPEHPK3PXP');
  });

  it('reveals a key only when asked', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    const [reveal] = screen.getAllByRole('button', { name: /show key/i });
    await act(async () => {
      fireEvent.click(reveal!);
    });
    expect(document.body.textContent).toContain('JBSWY3DPEHPK3PXP');
  });
});

describe('a batched export', () => {
  function partUri(index: number, name: string) {
    return encodeMigrationUri({
      entries: [
        {
          secret: Uint8Array.from([index, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
          name: `${name}:user@example.com`,
          issuer: name,
        },
      ],
      version: 1,
      batchSize: 2,
      batchIndex: index,
      batchId: 99,
    });
  }

  it('collects both parts and only then shows the accounts', async () => {
    // The regression this guards: the decode handler is captured ONCE by the
    // camera loop, so reading the collected set out of a closure would judge
    // part two against an empty set and the export would never complete.
    await renderFlow();
    await readExportRaw(partUri(0, 'First'));

    expect(screen.getByText(/Part 1 of 2 captured/)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing here is saved yet/)).not.toBeInTheDocument();

    await readExportRaw(partUri(1, 'Second'));

    expect(await screen.findByText(/Nothing here is saved yet/)).toBeInTheDocument();
    expect(screen.getByText('First')).toBeInTheDocument();
    expect(screen.getByText('Second')).toBeInTheDocument();
  });

  it('counts a re-scan of the same part as no progress', async () => {
    await renderFlow();
    await readExportRaw(partUri(0, 'First'));
    await readExportRaw(partUri(0, 'First'));

    expect(screen.getByText(/Already read that one\. 1 of 2 captured/)).toBeInTheDocument();
  });

  it('refuses a part from a different export rather than mixing two sets', async () => {
    await renderFlow();
    await readExportRaw(partUri(0, 'First'));

    const foreign = encodeMigrationUri({
      entries: [{ secret: Uint8Array.from([9, 9, 9, 9, 9, 9, 9, 9, 9, 9]), name: 'Other' }],
      version: 1,
      batchSize: 2,
      batchIndex: 1,
      batchId: 4242,
    });
    await readExportRaw(foreign);

    expect(screen.getByText(/belongs to a different export/)).toBeInTheDocument();
  });
});

describe('placing a code', () => {
  it('creates a new login carrying the full otpauth URI, not a bare secret', async () => {
    // A bare secret would silently lose the algorithm and digit count, and for
    // the SHA256 account that means codes that never match.
    await renderFlow();
    await readExport();
    await screen.findByText('Globex');

    const buttons = screen.getAllByRole('button', { name: /new login/i });
    await act(async () => {
      fireEvent.click(buttons[1]!);
    });

    expect(mockCreateItem).toHaveBeenCalledTimes(1);
    const [itemType, name, data] = mockCreateItem.mock.calls[0] as [
      string,
      string,
      Record<string, unknown>,
    ];
    expect(itemType).toBe('login');
    expect(name).toBe('Globex');
    expect(String(data.totp)).toContain('algorithm=SHA256');
    expect(String(data.totp)).toContain('digits=8');
  });

  it.each([
    ['a 60-second period', 'period=60', { period: '60', digits: '6', algorithm: 'SHA1' }],
    ['seven digits', 'digits=7', { period: '30', digits: '7', algorithm: 'SHA1' }],
    [
      'eight digits, SHA512 and a 45-second period',
      'digits=8&algorithm=SHA512&period=45',
      { period: '45', digits: '8', algorithm: 'SHA512' },
    ],
  ])('stores a single account code with %s exactly as scanned', async (_label, query, want) => {
    // A code stored with another period or digit count shows numbers the site
    // refuses, and nothing on the way says so.
    await renderFlow();
    await readExportRaw(
      `otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&${query}`,
    );
    await screen.findByText('Acme');
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /new login/i }));
    });

    expect(mockCreateItem).toHaveBeenCalledTimes(1);
    const [, , data] = mockCreateItem.mock.calls[0] as [string, string, { totp: string }];
    const stored = parseTotpValue(data.totp);
    if (!stored.ok) throw new Error('the stored code does not parse');
    expect({
      period: String(stored.value.period),
      digits: String(stored.value.digits),
      algorithm: stored.value.algorithm,
    }).toEqual(want);
    expect(stored.value.secret).toBe('JBSWY3DPEHPK3PXP');
  });

  it('never attaches anything to an existing login on its own', async () => {
    // The product rule this feature is shaped around: a code on the wrong
    // account is worse than a code not imported.
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    expect(mockUpdateItem).not.toHaveBeenCalled();
  });
});

describe('the key itself', () => {
  it('copies the KEY only when that button is pressed, through the shared guard', async () => {
    // The default copy on a card is the six-digit code. Copying the key is a
    // separate, deliberate action, and it still goes through the one erase
    // deadline rather than touching the clipboard directly.
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /Copy key for Acme/ })[0]!);
    });

    expect(mockCopySecret).toHaveBeenCalledTimes(1);
    expect(String(mockCopySecret.mock.calls[0]?.[0])).toMatch(/^[A-Z2-7]+$/);
    // The configured clear timeout, in milliseconds, not a hardcoded default.
    expect(mockCopySecret.mock.calls[0]?.[1]).toBe(30_000);
  });

  it('shows the key as copied, then puts the copy icon back after two seconds', async () => {
    // The revert is a timer, and it used to be covered only when some other test
    // happened to outlive it: a coverage figure that moved with the machine's
    // speed. Driven here on a faked clock, so it runs on every machine.
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');
    const button = screen.getAllByRole('button', { name: /Copy key for Acme/ })[0]!;
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      await act(async () => {
        fireEvent.click(button);
      });
      expect(mockCopySecret).toHaveBeenCalledTimes(1);
      expect(button.querySelector('.lucide-check')).not.toBeNull();
      expect(button.querySelector('.lucide-copy')).toBeNull();

      act(() => {
        vi.advanceTimersByTime(1999);
      });
      expect(button.querySelector('.lucide-check')).not.toBeNull();

      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(button.querySelector('.lucide-check')).toBeNull();
      expect(button.querySelector('.lucide-copy')).not.toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('reports a refused clipboard write rather than claiming the key was copied', async () => {
    mockCopySecret.mockRejectedValueOnce(new Error('refused'));
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /Copy key for Acme/ })[0]!);
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to copy', type: 'error' }) as unknown as Record<
          string,
          unknown
        >,
      );
    });
  });

  it('says so when the key has already been torn down', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    endScanSession();
    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /Copy key for Acme/ })[0]!);
    });

    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'error' }) as unknown as Record<string, unknown>,
    );
    expect(mockCopySecret).not.toHaveBeenCalled();
  });

  it('hides the key again once revealed', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    const reveal = screen.getAllByRole('button', { name: /show key/i })[0]!;
    await act(async () => {
      fireEvent.click(reveal);
    });
    expect(document.body.textContent).toContain('JBSWY3DPEHPK3PXP');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /hide key/i })[0]!);
    });
    expect(document.body.textContent).not.toContain('JBSWY3DPEHPK3PXP');
  });
});

describe('a single account code, not a full export', () => {
  it('reads an ordinary otpauth link and lists it', async () => {
    // Worth accepting: the decoder is already here, and it is what a user tries
    // next once they have scanned their Google export.
    await renderFlow();
    await readExportRaw(
      'otpauth://totp/GitHub:dev@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
    );

    expect(await screen.findByText('GitHub')).toBeInTheDocument();
    expect(screen.getByText('dev@example.com')).toBeInTheDocument();
  });

  it('keeps an eight-digit link at eight digits', async () => {
    await renderFlow();
    await readExportRaw('otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&digits=8&algorithm=SHA512');
    expect(await screen.findByText('8 digits')).toBeInTheDocument();
    expect(screen.getByText('SHA512')).toBeInTheDocument();
  });

  it('says so when the code is not an authenticator code at all', async () => {
    await renderFlow();
    await readExportRaw('https://example.com/not-a-code');
    expect(screen.getByText(/not an authenticator code this app can read/)).toBeInTheDocument();
  });
});

describe('attaching to a login the user picks', () => {
  const EXISTING = {
    id: 'item-1',
    name: 'Acme account',
    itemType: 'login',
    data: { username: 'alice@example.com', password: 'p', uris: [], customFields: [] },
  };

  async function openPickerAndChoose() {
    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /add to a login/i })[0]!);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('option', { name: /Acme account/ }));
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /add code/i }));
    });
  }

  it('writes the code onto the chosen item and nowhere else', async () => {
    vaultState.items = [EXISTING];
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await openPickerAndChoose();

    expect(mockUpdateItem).toHaveBeenCalledTimes(1);
    const [id, itemType, name, data] = mockUpdateItem.mock.calls[0] as [
      string,
      string,
      string,
      Record<string, unknown>,
    ];
    expect(id).toBe('item-1');
    expect(itemType).toBe('login');
    expect(name).toBe('Acme account');
    expect(String(data.totp)).toContain('otpauth://totp/');
    // Everything else on the item survives: this is a merge, not a replacement.
    expect(data.username).toBe('alice@example.com');
    expect(data.password).toBe('p');
    expect(await screen.findByText('Added to Acme account')).toBeInTheDocument();
  });

  it('preserves an existing code in a custom field, which is the undo', async () => {
    vaultState.items = [
      { ...EXISTING, data: { ...EXISTING.data, totp: 'JBSWY3DPEHPK3PXPJBSWY3DPEB' } },
    ];
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await openPickerAndChoose();

    const data = (mockUpdateItem.mock.calls[0] as unknown[])[3] as Record<string, unknown>;
    const fields = data.customFields as { name: string; value: string; type: string }[];
    expect(fields).toContainEqual({
      name: 'Previous TOTP',
      value: 'JBSWY3DPEHPK3PXPJBSWY3DPEB',
      type: 'hidden',
    });
  });

  it('reports a write that failed rather than claiming success', async () => {
    vaultState.items = [EXISTING];
    mockUpdateItem.mockRejectedValueOnce(new Error('nope'));
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await openPickerAndChoose();

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'error' }) as unknown as Record<string, unknown>,
      );
    });
    expect(screen.queryByText('Added to Acme account')).not.toBeInTheDocument();
  });

  it('closes the picker when the dialog itself is dismissed', async () => {
    // Escape is the dialog's own close, which goes through a different path than
    // the Cancel button: the dialog tells the page it closed, rather than the
    // page deciding to close it.
    vaultState.items = [EXISTING];
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /add to a login/i })[0]!);
    });
    expect(screen.getByText(/Choose the login that/)).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(document, { key: 'Escape' });
    });

    expect(screen.queryByText(/Choose the login that/)).not.toBeInTheDocument();
    expect(mockUpdateItem).not.toHaveBeenCalled();
  });

  it('closes the picker without writing anything on cancel', async () => {
    vaultState.items = [EXISTING];
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /add to a login/i })[0]!);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }));
    });

    expect(mockUpdateItem).not.toHaveBeenCalled();
  });
});

describe('when a write fails', () => {
  it('reports a failed login creation rather than marking the card done', async () => {
    mockCreateItem.mockRejectedValueOnce(new Error('nope'));
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /new login/i })[0]!);
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'error' }) as unknown as Record<string, unknown>,
      );
    });
    expect(screen.queryByText('Added to Acme')).not.toBeInTheDocument();
  });

  it('says nothing, and marks nothing as added, when a new login was dropped because its session ended', async () => {
    mockCreateItem.mockRejectedValueOnce(new SessionOwnershipError('stale'));
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /new login/i })[0]!);
    });

    expect(mockCreateItem).toHaveBeenCalledTimes(1);
    expect(mockToast).not.toHaveBeenCalled();
    expect(screen.queryByText('Added to Acme')).not.toBeInTheDocument();
    // The code is still there to be added again.
    expect(screen.getAllByRole('button', { name: /new login/i })).toHaveLength(2);
  });

  it('reports a failed document save', async () => {
    mockStartUpload.mockRejectedValueOnce(new Error('nope'));
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /save all to documents/i }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'error' }) as unknown as Record<string, unknown>,
      );
    });
  });
});

describe('leaving the page', () => {
  it('discards every decoded key on "Start over"', async () => {
    const onStartOver = vi.fn();
    render(
      <MemoryRouter>
        <TotpImportFlow onStartOver={onStartOver} />
      </MemoryRouter>,
    );
    await act(async () => {
      await Promise.resolve();
    });
    await readExport();
    await screen.findByText('Acme');
    expect(heldSecretCount()).toBeGreaterThan(0);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /start over/i }));
    });

    // The keys are zeroed BEFORE the page is told to remount, so there is no
    // window in which the old set is still readable.
    expect(heldSecretCount()).toBe(0);
    expect(onStartOver).toHaveBeenCalled();
  });

  it('leaves the vault when done', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^done$/i }));
    });
    expect(mockNavigate).toHaveBeenCalledWith('/vault');
  });

  it('zeroes the keys when the page unmounts, however it is left', async () => {
    const { unmount } = render(
      <MemoryRouter>
        <TotpImportFlow onStartOver={vi.fn()} />
      </MemoryRouter>,
    );
    await act(async () => {
      await Promise.resolve();
    });
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      unmount();
    });

    // An in-SPA route change away from the tool unmounts it, so this is the path
    // that covers navigating away as well as closing the tab.
    expect(heldSecretCount()).toBe(0);
  });

  it('refuses a part that clashes with one already read', async () => {
    await renderFlow();
    const first = encodeMigrationUri({
      entries: [{ secret: Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]), name: 'A:a' }],
      batchSize: 2,
      batchIndex: 0,
      batchId: 55,
    });
    const clashing = encodeMigrationUri({
      entries: [{ secret: Uint8Array.from([9, 9, 9, 9, 9, 9, 9, 9, 9, 9]), name: 'B:b' }],
      batchSize: 2,
      batchIndex: 0,
      batchId: 55,
    });
    await readExportRaw(first);
    await readExportRaw(clashing);

    expect(screen.getByText(/does not match the ones already read/)).toBeInTheDocument();
  });

  it('zeroes the keys when the tab goes away', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');
    expect(heldSecretCount()).toBeGreaterThan(0);

    // `pagehide` is the terminal event a browser guarantees, where `unload` is
    // not fired at all on a mobile tab discard.
    await act(async () => {
      window.dispatchEvent(new Event('pagehide'));
    });
    expect(heldSecretCount()).toBe(0);
  });

  it('says so when a key has gone between opening the picker and confirming', async () => {
    vaultState.items = [
      {
        id: 'item-1',
        name: 'Acme account',
        itemType: 'login',
        data: { username: 'a', password: 'p', uris: [], customFields: [] },
      },
    ];
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /add to a login/i })[0]!);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('option', { name: /Acme account/ }));
    });

    // A lock landing while the picker is open is the realistic way here.
    endScanSession();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /add code/i }));
    });

    expect(mockUpdateItem).not.toHaveBeenCalled();
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'That key is no longer available' }) as unknown as Record<
        string,
        unknown
      >,
    );
  });

  it('says so when a key has gone before an action uses it', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    endScanSession();
    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: /new login/i })[0]!);
    });
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'That key is no longer available' }) as unknown as Record<
        string,
        unknown
      >,
    );
    expect(mockCreateItem).not.toHaveBeenCalled();
  });
});

describe('saving to Documents', () => {
  it('writes one otpauth URI per line, as plain text', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /save all to documents/i }));
    });

    await waitFor(() => {
      expect(mockStartUpload).toHaveBeenCalledTimes(1);
    });
    const call = mockStartUpload.mock.calls[0]?.[0] as { source: Blob; mime: string; name: string };
    expect(call.mime).toBe('text/plain');
    expect(call.name).toMatch(/^google-authenticator-import-\d{4}-\d{2}-\d{2}\.txt$/);
    const text = await call.source.text();
    expect(text).toContain('otpauth://totp/');
    expect(text.split('\n').filter((line) => line.startsWith('otpauth://'))).toHaveLength(2);
    // The file says what it is, in the file.
    expect(text).toContain('Anyone who reads this file can generate');
  });

  it('records the generated name as the original name, and says where to follow a registered upload', async () => {
    let commit = (): void => {};
    mockStartUpload.mockImplementationOnce((input: { onRegistered?: (id: string) => void }) => {
      input.onRegistered?.('up-1');
      return new Promise<string>((resolve) => {
        commit = () => {
          resolve('doc-1');
        };
      });
    });
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /save all to documents/i }));
    });

    const call = mockStartUpload.mock.calls[0]?.[0] as { name: string; originalName?: string };
    expect(call.originalName).toBe(call.name);
    expect(mockToast).toHaveBeenCalledWith({
      title: 'Saving the codes to Documents. You can follow the upload on the Documents page.',
      type: 'info',
    });
    // Registered is not stored: the button stays disabled, says where the codes
    // are going, and no success is claimed yet.
    const saving = screen.getByRole('button', { name: 'Saving to Documents' });
    expect(saving).toBeDisabled();
    expect(mockToast).not.toHaveBeenCalledWith(
      expect.objectContaining({ type: 'success' }) as unknown as Record<string, unknown>,
    );

    await act(async () => {
      commit();
      await Promise.resolve();
    });
    expect(mockToast).toHaveBeenCalledWith({ title: `Saved as "${call.name}"`, type: 'success' });
    expect(screen.getByRole('button', { name: 'Save all to Documents' })).toBeEnabled();
    expect(mockStartUpload).toHaveBeenCalledTimes(1);
  });

  it('says where to follow the upload once, even when the upload is started again under a new id', async () => {
    mockStartUpload.mockImplementationOnce((input: { onRegistered?: (id: string) => void }) => {
      input.onRegistered?.('up-1');
      input.onRegistered?.('up-2');
      return Promise.resolve('doc-1');
    });
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /save all to documents/i }));
    });

    const notices = mockToast.mock.calls.filter(
      ([toast]) => (toast as { type: string }).type === 'info',
    );
    expect(notices).toEqual([
      [
        {
          title: 'Saving the codes to Documents. You can follow the upload on the Documents page.',
          type: 'info',
        },
      ],
    ]);
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'success' }) as unknown as Record<string, unknown>,
    );
  });

  it('stores the codes once when the button is pressed twice before it can disable itself', async () => {
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');
    const button = screen.getByRole('button', { name: /save all to documents/i });

    // Two clicks inside ONE act: React has not re-rendered between them, so the
    // button is still enabled for the second, exactly as a fast double click is.
    await act(async () => {
      button.click();
      button.click();
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'success' }) as unknown as Record<string, unknown>,
      );
    });
    expect(mockFreshConfig).toHaveBeenCalledTimes(1);
    expect(mockStartUpload).toHaveBeenCalledTimes(1);
  });

  it('says nothing when the upload is cancelled by a lock, and offers the button again', async () => {
    const { UploadCancelledError } = await import('../../src/stores/documentsStore');
    mockStartUpload.mockRejectedValueOnce(new UploadCancelledError());
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /save all to documents/i }));
    });

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Save all to Documents' })).toBeEnabled();
    });
    expect(mockStartUpload).toHaveBeenCalledTimes(1);
    expect(mockToast).not.toHaveBeenCalled();
  });

  it('says in words that the server could not be reached, never "Network Error"', async () => {
    mockStartUpload.mockRejectedValueOnce(new AxiosError('Network Error', AxiosError.ERR_NETWORK));
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /save all to documents/i }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Could not reach the server. Check your connection and try again.',
        type: 'error',
      });
    });
    expect(mockToast).toHaveBeenCalledTimes(1);
  });

  it('refuses rather than pretending, when the server has no document storage', async () => {
    mockFreshConfig.mockResolvedValueOnce(null);
    await renderFlow();
    await readExport();
    await screen.findByText('Acme');

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /save all to documents/i }));
    });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'error' }) as unknown as Record<string, unknown>,
      );
    });
    expect(mockStartUpload).not.toHaveBeenCalled();
  });
});

describe('loading the vault the attach picker reads', () => {
  it('reads the vault on a cold load of the page, when the list is empty', async () => {
    vaultState.items = [];

    await renderFlow();

    expect(mockFetchItems).toHaveBeenCalledTimes(1);
  });

  it('a refused cold load leaves the picker empty and rejects nothing unhandled', async () => {
    // A PLAIN function, never a `vi.fn`: Vitest subscribes to every promise a
    // mock returns, which would handle this rejection for the page.
    vaultState.items = [];
    let loads = 0;
    vaultState.fetchItems = (() => {
      loads += 1;
      return Promise.reject(new Error('Request failed with status code 429'));
    }) as unknown as typeof mockFetchItems;
    const unhandled: unknown[] = [];
    const listener = (reason: unknown) => unhandled.push(reason);
    process.on('unhandledRejection', listener);
    try {
      await renderFlow();
      await new Promise((resolve) => setTimeout(resolve, 0));
      await new Promise((resolve) => setTimeout(resolve, 0));
    } finally {
      process.off('unhandledRejection', listener);
      vaultState.fetchItems = mockFetchItems;
    }

    expect(loads).toBe(1);
    expect(unhandled).toEqual([]);
    expect(mockToast).not.toHaveBeenCalled();
  });

  it('does not re-read an already loaded vault on every visit', async () => {
    // The store applies every write to the list it holds, so a loaded list is
    // current; re-reading every page on each visit spent the account's list budget.
    vaultState.items = [{ id: 'login-1', itemType: 'login', name: 'Loaded', data: {} }];

    await renderFlow();

    expect(mockFetchItems).not.toHaveBeenCalled();
  });
});
