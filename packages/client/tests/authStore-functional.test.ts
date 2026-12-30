/**
 * Functional tests for authStore actions: register, login, verify2fa, unlock.
 *
 * These tests exercise the actual store actions (not just state shape) by
 * calling the action methods and verifying the resulting state transitions
 * and mock call sequences.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

// ---------------------------------------------------------------------------
// Polyfill matchMedia -- jsdom does not implement it but the uiStore module
// references it at the top level when first imported.
// ---------------------------------------------------------------------------

vi.hoisted(() => {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  });
});

// ---------------------------------------------------------------------------
// Mocks -- must be declared before importing the stores
// ---------------------------------------------------------------------------

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));

vi.mock('../src/services/crypto/cryptoService', () => ({
  cryptoService: {
    deriveKeys: vi.fn(),
    getAuthHash: vi.fn().mockReturnValue('mock-auth-hash'),
    generateVaultKey: vi.fn(),
    importVaultKey: vi.fn(),
    encryptVaultKey: vi.fn(),
    decryptVaultKey: vi.fn(),
    encryptData: vi.fn(),
    decryptData: vi.fn(),
    clearKey: vi.fn(),
    clearCryptoKey: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/api/authApi', () => ({
  registerApi: vi.fn(),
  loginApi: vi.fn(),
  login2faApi: vi.fn(),
  logoutApi: vi.fn(),
  lockApi: vi.fn().mockResolvedValue({ data: { success: true } }),
}));

vi.mock('../src/services/api/vaultApi', () => ({
  listItemsApi: vi.fn(),
  createItemApi: vi.fn(),
  updateItemApi: vi.fn(),
  deleteItemApi: vi.fn(),
  permanentDeleteApi: vi.fn(),
  emptyTrashApi: vi.fn(),
  restoreItemApi: vi.fn(),
  listFoldersApi: vi.fn(),
  createFolderApi: vi.fn(),
  updateFolderApi: vi.fn(),
  deleteFolderApi: vi.fn(),
  listTrashApi: vi.fn(),
}));

vi.mock('../src/services/offlineCache', async (importOriginal) => ({
  // Spread the real module so exports it grows (the error class, the
  // classifier) stay real; only the IndexedDB-backed singleton is faked.
  ...(await importOriginal<typeof import('../src/services/offlineCache')>()),
  offlineCache: {
    setUser: vi.fn().mockResolvedValue(undefined),
    cacheItems: vi.fn().mockResolvedValue(undefined),
    cacheFolders: vi.fn().mockResolvedValue(undefined),
    getCachedItems: vi.fn().mockResolvedValue([]),
    getCachedFolders: vi.fn().mockResolvedValue([]),
    clear: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../src/services/api/client', () => ({
  clearCsrfToken: vi.fn(),
  // A sign-out with no usable token asks for one first. Here the server cannot be reached;
  // what follows from each answer is in `api-session-ownership.test.ts`.
  performTokenRefresh: () => Promise.reject(new Error('Network Error')),
}));

// The documents store is a COLLABORATOR here, not the unit under test: what
// `clearStore()` does — abort every controller, zero every document key, fire the
// per-upload abort — is pinned in `documents-store.test.ts`, against the real
// store. What belongs to THIS file is the one thing only `authStore` decides:
// WHEN it is called, relative to everything else lock and logout do.
const mockDocumentsClearStore = vi.fn();
/** State sampled at the instant the documents teardown ran. */
let teardownSnapshot: {
  vaultKey: unknown;
  mek: unknown;
  isLocked: boolean;
  accessToken: unknown;
} | null = null;
vi.mock('../src/stores/documentsStore', () => ({
  useDocumentsStore: {
    getState: () => ({ clearStore: mockDocumentsClearStore }),
  },
}));

const mockClearHealthResults = vi.fn().mockResolvedValue(undefined);
vi.mock('../src/services/health/healthResultsDb', () => ({
  clearHealthResults: (...args: unknown[]) => mockClearHealthResults(...args),
}));

const mockLoggerWarn = vi.fn();
vi.mock('../src/lib/logger', () => ({
  logger: {
    error: vi.fn(),
    warn: (...args: unknown[]) => mockLoggerWarn(...args),
    info: vi.fn(),
    debug: vi.fn(),
  },
}));

vi.mock('../src/hooks/useUserSettings', () => ({
  clearSettingsCache: vi.fn(),
}));

vi.mock('@hvault/shared', async () => {
  const actual = await vi.importActual<Record<string, unknown>>('@hvault/shared');
  return {
    ...actual,
    KDF_ITERATIONS: 600_000,
    KDF_ALGORITHM: 'PBKDF2',
    ENCRYPTION_VERSION: 1,
  };
});

// ---------------------------------------------------------------------------
// Imports (after mocks)
// ---------------------------------------------------------------------------

import { endScanSession } from '../src/services/totpImport/heldSecrets';
import { heldSecretCount, holdEntries } from '../src/services/totpImport/scanSession';
import { ERROR_CODES } from '@hvault/shared';
import { useAuthStore } from '../src/stores/authStore.js';
import {
  StoredVaultKeyUnreadableError,
  UnlockSessionChangedError,
} from '../src/services/auth/unlockFailures.js';
import { useUIStore } from '../src/stores/uiStore.js';
import { cryptoService } from '../src/services/crypto/cryptoService.js';
import {
  registerApi,
  loginApi,
  login2faApi,
  lockApi,
  logoutApi,
} from '../src/services/api/authApi.js';
import { offlineCache, OfflineCacheError } from '../src/services/offlineCache.js';
import { clearCsrfToken } from '../src/services/api/client';
import { clearSettingsCache } from '../src/hooks/useUserSettings';
import {
  copySecretToClipboard,
  __resetClipboardGuardForTests,
  getClipboardGuardState,
} from '../src/services/clipboard/clipboardService.js';
import { accessTokenFor } from './support/accessTokens.js';
import { HeldClipboard, startUnsettledCopy, UNSETTLED_COPIES } from './heldClipboard.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const mockMek = {} as CryptoKey;
const mockAuthKey = new ArrayBuffer(32);
const mockVaultKeyBuffer = new ArrayBuffer(32);
const mockVaultKeyCK = {} as CryptoKey;

const authInitialState = {
  accessToken: null,
  user: null,
  isAuthenticated: false,
  isLocked: false,
  vaultKey: null,
  mek: null,
  encryptedVaultKeyData: null,
  kdfIterations: 600_000,
  twoFactorRequired: false,
  tempToken: null,
  _2faTimeoutId: null,
  _rememberMe: false,
  isLoading: false,
};

/** Build a valid JWT-like string with a given `sub` claim. */
function buildMockJwt(sub: string): string {
  const header = btoa(JSON.stringify({ alg: 'HS256' }));
  const payload = btoa(JSON.stringify({ sub }));
  return `${header}.${payload}.mock-signature`;
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ ...authInitialState });
  teardownSnapshot = null;
  mockDocumentsClearStore.mockImplementation(() => {
    const { vaultKey, mek, isLocked, accessToken } = useAuthStore.getState();
    // The FIRST teardown of a transition: a sign-out makes a second one once the
    // server has answered, which says nothing about what the first one found.
    teardownSnapshot ??= { vaultKey, mek, isLocked, accessToken };
  });

  // Default mock implementations
  vi.mocked(cryptoService.deriveKeys).mockResolvedValue({
    masterEncryptionKey: mockMek,
    authKey: mockAuthKey,
  });
  vi.mocked(cryptoService.generateVaultKey).mockReturnValue(mockVaultKeyBuffer);
  vi.mocked(cryptoService.importVaultKey).mockResolvedValue(mockVaultKeyCK);
  vi.mocked(cryptoService.encryptVaultKey).mockResolvedValue({
    encrypted: 'encrypted-vk',
    iv: 'vk-iv',
    tag: 'vk-tag',
  });
  vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
});

// ===========================================================================
// register
// ===========================================================================

describe('authStore.register', () => {
  it('should derive keys, generate vault key, encrypt it, and call registerApi', async () => {
    vi.mocked(registerApi).mockResolvedValue({
      data: { success: true, data: { emailSent: true } },
    } as never);

    const result = await useAuthStore.getState().register('user@example.com', 'Master123!');

    // Should return emailSent status
    expect(result).toEqual({ emailSent: true });

    // deriveKeys called with password and email
    expect(cryptoService.deriveKeys).toHaveBeenCalledWith('Master123!', 'user@example.com');

    // getAuthHash called with the authKey
    expect(cryptoService.getAuthHash).toHaveBeenCalledWith(mockAuthKey);

    // generateVaultKey called
    expect(cryptoService.generateVaultKey).toHaveBeenCalled();

    // importVaultKey called with generated raw vault key
    expect(cryptoService.importVaultKey).toHaveBeenCalledWith(mockVaultKeyBuffer);
    // Raw vault key cleared after import
    expect(cryptoService.clearKey).toHaveBeenCalledWith(mockVaultKeyBuffer);
    // encryptVaultKey called with imported CryptoKey, MEK and the epoch the account starts in
    expect(cryptoService.encryptVaultKey).toHaveBeenCalledTimes(1);
    const [key, mek, additionalData] = vi.mocked(cryptoService.encryptVaultKey).mock.calls[0]!;
    expect([key, mek]).toEqual([mockVaultKeyCK, mockMek]);
    const { vaultKeyBinding } = vi.mocked(registerApi).mock.calls[0]![0];
    expect(vaultKeyBinding?.epochId).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(new TextDecoder().decode(additionalData)).toBe(
      `hvault/vault-key/v2|${String(vaultKeyBinding?.epochId)}|0`,
    );

    // registerApi called with full payload
    expect(registerApi).toHaveBeenCalledWith({
      email: 'user@example.com',
      authHash: 'mock-auth-hash',
      encryptedVaultKey: 'encrypted-vk',
      vaultKeyBinding: { epochId: vaultKeyBinding?.epochId, generation: 0, iv: 'vk-iv' },
      vaultKeyTag: 'vk-tag',
      kdfIterations: 600_000,
      kdfAlgorithm: 'PBKDF2',
      encryptionVersion: 1,
    });
  });

  it('sends the invitation when one is given, and only then', async () => {
    vi.mocked(registerApi).mockResolvedValue({
      data: { success: true, data: { emailSent: true } },
    } as never);

    await useAuthStore.getState().register('user@example.com', 'Master123!', 'invite-token_1');
    expect(registerApi).toHaveBeenLastCalledWith(
      expect.objectContaining({ email: 'user@example.com', invitationToken: 'invite-token_1' }),
    );

    await useAuthStore.getState().register('user@example.com', 'Master123!');
    expect(vi.mocked(registerApi).mock.lastCall?.[0]).not.toHaveProperty('invitationToken');
  });

  it('should return emailSent: false when server reports email failure', async () => {
    vi.mocked(registerApi).mockResolvedValue({
      data: { success: true, data: { emailSent: false } },
    } as never);

    const result = await useAuthStore.getState().register('user@example.com', 'Master123!');
    expect(result).toEqual({ emailSent: false });
  });

  it('should clear vault key and auth key after successful registration', async () => {
    vi.mocked(registerApi).mockResolvedValue({
      data: { success: true, data: { emailSent: true } },
    } as never);

    await useAuthStore.getState().register('user@example.com', 'Master123!');

    // clearKey should have been called for raw vaultKey and authKey
    expect(cryptoService.clearKey).toHaveBeenCalledWith(mockVaultKeyBuffer);
    expect(cryptoService.clearKey).toHaveBeenCalledWith(mockAuthKey);
    // clearCryptoKey should have been called for imported vault CryptoKey and MEK
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockVaultKeyCK);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockMek);
  });

  it('should NOT set authenticated state after registration', async () => {
    vi.mocked(registerApi).mockResolvedValue({
      data: { success: true, data: { emailSent: true } },
    } as never);

    await useAuthStore.getState().register('user@example.com', 'Master123!');

    const state = useAuthStore.getState();
    expect(state.isAuthenticated).toBe(false);
    expect(state.user).toBeNull();
    expect(state.accessToken).toBeNull();
    expect(state.vaultKey).toBeNull();
    expect(state.mek).toBeNull();
  });

  it('should propagate errors from deriveKeys', async () => {
    vi.mocked(cryptoService.deriveKeys).mockRejectedValue(new Error('Derive failed'));

    await expect(
      useAuthStore.getState().register('user@example.com', 'Master123!'),
    ).rejects.toThrow('Derive failed');

    // registerApi should NOT have been called
    expect(registerApi).not.toHaveBeenCalled();
  });

  it('should propagate errors from registerApi', async () => {
    vi.mocked(registerApi).mockRejectedValue(new Error('Network error'));

    await expect(
      useAuthStore.getState().register('user@example.com', 'Master123!'),
    ).rejects.toThrow('Network error');
  });

  it('should propagate errors from encryptVaultKey', async () => {
    vi.mocked(cryptoService.encryptVaultKey).mockRejectedValue(new Error('Encrypt failed'));

    await expect(
      useAuthStore.getState().register('user@example.com', 'Master123!'),
    ).rejects.toThrow('Encrypt failed');

    expect(registerApi).not.toHaveBeenCalled();
  });
});

// ===========================================================================
// login
// ===========================================================================

describe('authStore.login', () => {
  const mockAccessToken = buildMockJwt('user-123');

  const mockLoginResponse = {
    data: {
      success: true,
      data: {
        accessToken: mockAccessToken,
        encryptedVaultKey: 'enc-vk',
        vaultKeyIv: 'vk-iv',
        vaultKeyTag: 'vk-tag',
        kdfIterations: 600_000,
        kdfAlgorithm: 'PBKDF2-SHA256',
      },
    },
  };

  it('should derive keys, call loginApi, decrypt vault key, and set authenticated state', async () => {
    vi.mocked(loginApi).mockResolvedValue(mockLoginResponse as never);
    const decryptedVaultKey = new ArrayBuffer(32);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(decryptedVaultKey);

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    // Verify key derivation
    expect(cryptoService.deriveKeys).toHaveBeenCalledWith('Master123!', 'user@example.com');
    expect(cryptoService.getAuthHash).toHaveBeenCalledWith(mockAuthKey);

    // Auth key should be cleared after getting the hash
    expect(cryptoService.clearKey).toHaveBeenCalledWith(mockAuthKey);

    // loginApi called with correct payload (fingerprint is a 16-char hex hash).
    // rememberMe defaults to false and is always sent explicitly.
    expect(loginApi).toHaveBeenCalledWith({
      email: 'user@example.com',
      authHash: 'mock-auth-hash',
      rememberMe: false,
      deviceInfo: {
        userAgent: navigator.userAgent,
        fingerprint: expect.stringMatching(/^[0-9a-f]{16}$/) as string,
      },
    });

    // Vault key decryption and import
    expect(cryptoService.decryptVaultKey).toHaveBeenCalledWith(
      'enc-vk',
      'vk-iv',
      'vk-tag',
      mockMek,
    );
    expect(cryptoService.importVaultKey).toHaveBeenCalledWith(decryptedVaultKey);
    expect(cryptoService.clearKey).toHaveBeenCalledWith(decryptedVaultKey);

    // Verify final state — vaultKey is the imported CryptoKey, not the raw ArrayBuffer
    const state = useAuthStore.getState();
    expect(state.accessToken).toBe(mockAccessToken);
    expect(state.user).toEqual({ userId: 'user-123', email: 'user@example.com' });
    expect(state.isAuthenticated).toBe(true);
    expect(state.isLocked).toBe(false);
    expect(state.vaultKey).toBe(mockVaultKeyCK);
    expect(state.mek).toBe(mockMek);
    expect(state.encryptedVaultKeyData).toEqual({
      encrypted: 'enc-vk',
      iv: 'vk-iv',
      tag: 'vk-tag',
    });
    expect(state.kdfIterations).toBe(600_000);
    expect(state.twoFactorRequired).toBe(false);
    expect(state.tempToken).toBeNull();
    expect(state.isLoading).toBe(false);
  });

  it('records the vault key generation the response delivered, beside the key itself', async () => {
    // The join the whole rotation guard rests on. `authStore` is the only place
    // that knows WHICH vault key this session holds; an upload sends that number
    // so the server can tell a superseded key from the current one. A rotated
    // account is served here (generation 2, not 0) precisely so that dropping
    // this line cannot pass as a default.
    vi.mocked(loginApi).mockResolvedValue({
      data: {
        success: true,
        data: { ...mockLoginResponse.data.data, vaultKeyVersion: 2 },
      },
    } as never);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    const state = useAuthStore.getState();
    expect(state.vaultKeyVersion).toBe(2);
    // It names the key that arrived with it, so the two must be set together.
    expect(state.encryptedVaultKeyData).toEqual({
      encrypted: 'enc-vk',
      iv: 'vk-iv',
      tag: 'vk-tag',
    });
  });

  it('records generation 0 when the server does not publish one at all', async () => {
    // A server older than the field. Zero is the safe reading: it can only make a
    // later upload look BEHIND, which is refused and recovered from, never
    // current, which would commit under a key nothing could unwrap.
    vi.mocked(loginApi).mockResolvedValue(mockLoginResponse as never);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    useAuthStore.setState({ vaultKeyVersion: 9 });

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    expect(useAuthStore.getState().vaultKeyVersion).toBe(0);
  });

  it('should handle 2FA required flow', async () => {
    const mock2faResponse = {
      data: {
        success: true,
        data: {
          twoFactorRequired: true,
          tempToken: 'temp-token-123',
        },
      },
    };
    vi.mocked(loginApi).mockResolvedValue(mock2faResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    const state = useAuthStore.getState();
    expect(state.twoFactorRequired).toBe(true);
    expect(state.tempToken).toBe('temp-token-123');
    expect(state.mek).toBe(mockMek);
    expect(state.isLoading).toBe(false);

    // Should store email for the 2FA verification flow
    expect(state.user).toEqual({ userId: '', email: 'user@example.com' });

    // Should NOT set authenticated state
    expect(state.isAuthenticated).toBe(false);
    expect(state.accessToken).toBeNull();
    expect(state.vaultKey).toBeNull();

    // decryptVaultKey should NOT have been called (no vault key data yet)
    expect(cryptoService.decryptVaultKey).not.toHaveBeenCalled();
  });

  it('should prevent concurrent login calls via isLoading guard', async () => {
    // Set isLoading to true to simulate an in-progress login
    useAuthStore.setState({ isLoading: true });

    vi.mocked(loginApi).mockResolvedValue(mockLoginResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    // deriveKeys should NOT have been called because the guard returned early
    expect(cryptoService.deriveKeys).not.toHaveBeenCalled();
    expect(loginApi).not.toHaveBeenCalled();
  });

  it('should clear isLoading on error', async () => {
    vi.mocked(loginApi).mockRejectedValue(new Error('Login failed'));

    await expect(useAuthStore.getState().login('user@example.com', 'Master123!')).rejects.toThrow(
      'Login failed',
    );

    expect(useAuthStore.getState().isLoading).toBe(false);
  });

  it('should clear isLoading on deriveKeys error', async () => {
    vi.mocked(cryptoService.deriveKeys).mockRejectedValue(new Error('Derive failed'));

    await expect(useAuthStore.getState().login('user@example.com', 'Master123!')).rejects.toThrow(
      'Derive failed',
    );

    expect(useAuthStore.getState().isLoading).toBe(false);
    expect(loginApi).not.toHaveBeenCalled();
  });

  it('should clear isLoading on decryptVaultKey error', async () => {
    vi.mocked(loginApi).mockResolvedValue(mockLoginResponse as never);
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('Decrypt failed'));

    await expect(useAuthStore.getState().login('user@example.com', 'Master123!')).rejects.toThrow(
      'Decrypt failed',
    );

    expect(useAuthStore.getState().isLoading).toBe(false);
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('should parse userId from JWT sub claim', async () => {
    const customToken = buildMockJwt('custom-user-456');
    const responseWithCustomToken = {
      data: {
        success: true,
        data: {
          ...mockLoginResponse.data.data,
          accessToken: customToken,
        },
      },
    };
    vi.mocked(loginApi).mockResolvedValue(responseWithCustomToken as never);

    await useAuthStore.getState().login('test@example.com', 'Password1!');

    expect(useAuthStore.getState().user?.userId).toBe('custom-user-456');
    expect(useAuthStore.getState().user?.email).toBe('test@example.com');
  });

  it('should store the 2FA MEK cleanup timeout ID when 2FA is required', async () => {
    const mock2faResponse = {
      data: {
        success: true,
        data: {
          twoFactorRequired: true,
          tempToken: 'temp-token-123',
        },
      },
    };
    vi.mocked(loginApi).mockResolvedValue(mock2faResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    const state = useAuthStore.getState();
    expect(state._2faTimeoutId).not.toBeNull();
  });

  it('should set isLoading to true during execution', async () => {
    let loadingDuringExecution = false;

    vi.mocked(loginApi).mockImplementation(async () => {
      // Check isLoading state during API call
      loadingDuringExecution = useAuthStore.getState().isLoading;
      return mockLoginResponse as never;
    });

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    expect(loadingDuringExecution).toBe(true);
    expect(useAuthStore.getState().isLoading).toBe(false);
  });
});

// ===========================================================================
// verify2fa
// ===========================================================================

describe('authStore.verify2fa', () => {
  const mockAccessToken = buildMockJwt('user-2fa-789');

  const mock2faSuccessResponse = {
    data: {
      success: true,
      data: {
        accessToken: mockAccessToken,
        encryptedVaultKey: 'enc-vk-2fa',
        vaultKeyIv: 'vk-iv-2fa',
        vaultKeyTag: 'vk-tag-2fa',
        kdfIterations: 600_000,
        kdfAlgorithm: 'PBKDF2-SHA256',
      },
    },
  };

  beforeEach(() => {
    // Simulate the state after login returned a 2FA-required response:
    // tempToken and mek are set, but user is not authenticated.
    useAuthStore.setState({
      ...authInitialState,
      twoFactorRequired: true,
      tempToken: 'temp-token-123',
      mek: mockMek,
      user: { userId: '', email: 'user@example.com' },
    });
  });

  it('should call login2faApi and set authenticated state on success', async () => {
    vi.mocked(login2faApi).mockResolvedValue(mock2faSuccessResponse as never);
    const decryptedVaultKey = new ArrayBuffer(32);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(decryptedVaultKey);

    await useAuthStore.getState().verify2fa('123456');

    // login2faApi called with correct payload (fingerprint is a 16-char hex hash)
    expect(login2faApi).toHaveBeenCalledWith({
      tempToken: 'temp-token-123',
      code: '123456',
      deviceInfo: {
        userAgent: navigator.userAgent,
        fingerprint: expect.stringMatching(/^[0-9a-f]{16}$/) as string,
      },
    });

    // Vault key decryption
    expect(cryptoService.decryptVaultKey).toHaveBeenCalledWith(
      'enc-vk-2fa',
      'vk-iv-2fa',
      'vk-tag-2fa',
      mockMek,
    );

    // Verify final state
    const state = useAuthStore.getState();
    expect(state.accessToken).toBe(mockAccessToken);
    expect(state.user).toEqual({ userId: 'user-2fa-789', email: 'user@example.com' });
    expect(state.isAuthenticated).toBe(true);
    expect(state.isLocked).toBe(false);
    expect(state.vaultKey).toBe(mockVaultKeyCK);
    expect(state.mek).toBe(mockMek);
    expect(state.encryptedVaultKeyData).toEqual({
      encrypted: 'enc-vk-2fa',
      iv: 'vk-iv-2fa',
      tag: 'vk-tag-2fa',
    });
    expect(state.twoFactorRequired).toBe(false);
    expect(state.tempToken).toBeNull();
    expect(state.isLoading).toBe(false);
  });

  it('records the vault key generation on this leg too', async () => {
    // A separate response builder on the server and a separate `set` here, so the
    // pairing has to be asserted twice or half the sign-ins in the product record
    // nothing and every upload from them pays the recovery round trip.
    vi.mocked(login2faApi).mockResolvedValue({
      data: {
        success: true,
        data: { ...mock2faSuccessResponse.data.data, vaultKeyVersion: 3 },
      },
    } as never);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));

    await useAuthStore.getState().verify2fa('123456');

    const state = useAuthStore.getState();
    expect(state.vaultKeyVersion).toBe(3);
    expect(state.encryptedVaultKeyData).toEqual({
      encrypted: 'enc-vk-2fa',
      iv: 'vk-iv-2fa',
      tag: 'vk-tag-2fa',
    });
  });

  it('should throw if no tempToken is available', async () => {
    useAuthStore.setState({ tempToken: null });

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toThrow(
      'No pending 2FA session',
    );

    expect(login2faApi).not.toHaveBeenCalled();
    expect(useAuthStore.getState().isLoading).toBe(false);
  });

  it('should throw if no mek is available', async () => {
    useAuthStore.setState({ mek: null });

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toThrow(
      'Master encryption key is not available',
    );

    expect(login2faApi).not.toHaveBeenCalled();
    expect(useAuthStore.getState().isLoading).toBe(false);
  });

  it('should prevent concurrent 2FA verification calls via isLoading guard', async () => {
    useAuthStore.setState({ isLoading: true });

    await useAuthStore.getState().verify2fa('123456');

    // login2faApi should NOT have been called
    expect(login2faApi).not.toHaveBeenCalled();
  });

  it('should clear isLoading on login2faApi error', async () => {
    vi.mocked(login2faApi).mockRejectedValue(new Error('Invalid TOTP'));

    await expect(useAuthStore.getState().verify2fa('000000')).rejects.toThrow('Invalid TOTP');

    expect(useAuthStore.getState().isLoading).toBe(false);
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('should clear isLoading on decryptVaultKey error', async () => {
    vi.mocked(login2faApi).mockResolvedValue(mock2faSuccessResponse as never);
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(new Error('Decrypt error'));

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toThrow('Decrypt error');

    expect(useAuthStore.getState().isLoading).toBe(false);
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('should use the user email from state when setting authenticated user', async () => {
    useAuthStore.setState({
      user: { userId: '', email: 'specific-user@example.com' },
    });
    vi.mocked(login2faApi).mockResolvedValue(mock2faSuccessResponse as never);

    await useAuthStore.getState().verify2fa('123456');

    expect(useAuthStore.getState().user?.email).toBe('specific-user@example.com');
    expect(useAuthStore.getState().user?.userId).toBe('user-2fa-789');
  });

  it('should handle missing user in state gracefully (empty email)', async () => {
    useAuthStore.setState({ user: null });
    vi.mocked(login2faApi).mockResolvedValue(mock2faSuccessResponse as never);

    await useAuthStore.getState().verify2fa('123456');

    // When user is null, email defaults to empty string via user?.email ?? ''
    expect(useAuthStore.getState().user?.email).toBe('');
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
  });

  it('should cancel the 2FA MEK cleanup timeout on successful verification', async () => {
    vi.mocked(login2faApi).mockResolvedValue(mock2faSuccessResponse as never);

    // Simulate a pending 2FA timeout (as set by the login action)
    const mockTimeoutId = setTimeout(() => {}, 300_000);
    useAuthStore.setState({ _2faTimeoutId: mockTimeoutId });

    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');

    await useAuthStore.getState().verify2fa('123456');

    expect(clearTimeoutSpy).toHaveBeenCalledWith(mockTimeoutId);
    expect(useAuthStore.getState()._2faTimeoutId).toBeNull();

    clearTimeoutSpy.mockRestore();
    clearTimeout(mockTimeoutId);
  });

  it('should set _2faTimeoutId to null after successful verification', async () => {
    vi.mocked(login2faApi).mockResolvedValue(mock2faSuccessResponse as never);

    useAuthStore.setState({ _2faTimeoutId: setTimeout(() => {}, 300_000) });

    await useAuthStore.getState().verify2fa('123456');

    expect(useAuthStore.getState()._2faTimeoutId).toBeNull();
  });

  // -------------------------------------------------------------------------
  // The 2FA failure envelope, and what the client is allowed to read from it.
  //
  // Every case below is built from the envelope the API ACTUALLY emits:
  // `createErrorMiddleware` (`app.ts`) writes a FLAT
  // `{ success, message, statusCode, statusText }`, where `message` is the
  // machine-readable `ERROR_CODES` constant. There is no nested
  // `data.error.code` anywhere on the wire, and an earlier version of these
  // three tests fabricated one — which is why the MEK-teardown branch read as
  // covered while being dead for every real Axios failure.
  //
  // `serverRefusal` exists so that fabricating a shape the server cannot emit
  // takes a deliberate edit rather than a copy-paste.
  // -------------------------------------------------------------------------

  /** The exact four-field refusal `POST /auth/2fa/login` puts on the wire. */
  async function serverRefusal(
    status: number,
    code: string,
    statusText: string,
  ): Promise<import('axios').AxiosError> {
    const { AxiosError } = await import('axios');
    return new AxiosError(
      `Request failed with status code ${String(status)}`,
      String(status),
      undefined,
      undefined,
      {
        status,
        data: { success: false, message: code, statusCode: status, statusText },
        statusText,
        headers: {},
        config: {} as never,
      },
    );
  }

  it('clears the MEK immediately when the temp token is dead (401 TOKEN_INVALID)', async () => {
    // `login2fa` answers an expired, malformed, purpose-mismatched or
    // device-mismatched temp token with TOKEN_INVALID — resubmitting the code
    // cannot fix any of them, and the abandon timer was the only reaper, so the
    // master-password-derived MEK must not be left resident for five minutes.
    const axiosError = await serverRefusal(401, ERROR_CODES.TOKEN_INVALID, 'Unauthorized');
    vi.mocked(login2faApi).mockRejectedValue(axiosError);

    const mockTimeoutId = setTimeout(() => {}, 300_000);
    useAuthStore.setState({ _2faTimeoutId: mockTimeoutId });

    // The original Axios rejection is re-thrown unchanged, so the caller can
    // read the status and message it needs to decide what to show.
    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toBe(axiosError);

    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockMek);
    const state = useAuthStore.getState();
    expect(state.mek).toBeNull();
    expect(state.twoFactorRequired).toBe(false);
    expect(state.tempToken).toBeNull();
    expect(state._2faTimeoutId).toBeNull();
    expect(state.isLoading).toBe(false);
    // Negative: a dead 2FA session must not leave a half-signed-in store behind.
    expect(state.isAuthenticated).toBe(false);
    expect(state.accessToken).toBeNull();

    clearTimeout(mockTimeoutId);
  });

  it('clears the MEK immediately when the account locked mid-flow (403 ACCOUNT_LOCKED)', async () => {
    // A lockout that lands between the password step and the 2FA step: the temp
    // token is spent as far as this flow is concerned, and only a fresh sign-in
    // can recover, so the MEK goes now rather than on the abandon timer.
    const axiosError = await serverRefusal(403, ERROR_CODES.ACCOUNT_LOCKED, 'Forbidden');
    vi.mocked(login2faApi).mockRejectedValue(axiosError);

    const mockTimeoutId = setTimeout(() => {}, 300_000);
    useAuthStore.setState({ _2faTimeoutId: mockTimeoutId });

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toBe(axiosError);

    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockMek);
    const state = useAuthStore.getState();
    expect(state.mek).toBeNull();
    expect(state.twoFactorRequired).toBe(false);
    expect(state.tempToken).toBeNull();
    expect(state._2faTimeoutId).toBeNull();

    clearTimeout(mockTimeoutId);
  });

  it('KEEPS the MEK and the abandon timer on a wrong code (401 TWO_FA_INVALID)', async () => {
    // The whole point of the split: a mistyped code is correctable on the same
    // temp token, so the MEK stays and the five-minute reaper stays armed.
    const axiosError = await serverRefusal(401, 'TWO_FA_INVALID', 'Unauthorized');
    vi.mocked(login2faApi).mockRejectedValue(axiosError);

    const mockTimeoutId = setTimeout(() => {}, 300_000);
    useAuthStore.setState({ _2faTimeoutId: mockTimeoutId });

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toBe(axiosError);

    const state = useAuthStore.getState();
    expect(state.mek).toBe(mockMek);
    expect(state.isLoading).toBe(false);
    // Negatives: nothing was torn down, so the user can simply retype the code.
    expect(cryptoService.clearCryptoKey).not.toHaveBeenCalled();
    expect(state.twoFactorRequired).toBe(true);
    expect(state.tempToken).toBe('temp-token-123');
    expect(state._2faTimeoutId).toBe(mockTimeoutId);

    clearTimeout(mockTimeoutId);
  });

  it('KEEPS the MEK and the abandon timer on a 500 — the session was never judged', async () => {
    // A 5xx says nothing about the temp token. Tearing the flow down here would
    // make a restarting container cost the user their whole sign-in.
    const axiosError = await serverRefusal(500, 'Internal Server Error', 'Internal Server Error');
    vi.mocked(login2faApi).mockRejectedValue(axiosError);

    const mockTimeoutId = setTimeout(() => {}, 300_000);
    useAuthStore.setState({ _2faTimeoutId: mockTimeoutId });

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toBe(axiosError);

    const state = useAuthStore.getState();
    expect(state.mek).toBe(mockMek);
    expect(cryptoService.clearCryptoKey).not.toHaveBeenCalled();
    expect(state.twoFactorRequired).toBe(true);
    expect(state._2faTimeoutId).toBe(mockTimeoutId);

    clearTimeout(mockTimeoutId);
  });

  it('KEEPS the MEK and the abandon timer on a network error with no response', async () => {
    const { AxiosError } = await import('axios');
    // No `response` at all: offline, DNS, a dropped connection. Identical
    // treatment to the 500, and the case the nested-envelope read could never
    // have distinguished either.
    const axiosError = new AxiosError('Network Error', 'ERR_NETWORK');
    vi.mocked(login2faApi).mockRejectedValue(axiosError);

    const mockTimeoutId = setTimeout(() => {}, 300_000);
    useAuthStore.setState({ _2faTimeoutId: mockTimeoutId });

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toBe(axiosError);

    const state = useAuthStore.getState();
    expect(state.mek).toBe(mockMek);
    expect(cryptoService.clearCryptoKey).not.toHaveBeenCalled();
    expect(state.twoFactorRequired).toBe(true);
    expect(state._2faTimeoutId).toBe(mockTimeoutId);

    clearTimeout(mockTimeoutId);
  });

  it('should clear MEK and cancel the timer when post-verification crypto fails (non-Axios)', async () => {
    // Drive login() into the 2FA-required branch so a REAL abandon-cleanup
    // timer is scheduled and MEK is stored (mirrors production).
    vi.mocked(loginApi).mockResolvedValue({
      data: { success: true, data: { twoFactorRequired: true, tempToken: 'temp-token-123' } },
    } as never);
    await useAuthStore.getState().login('user@example.com', 'Master123!');
    expect(useAuthStore.getState()._2faTimeoutId).not.toBeNull();
    expect(useAuthStore.getState().mek).toBe(mockMek);

    // Server accepts the code, but the post-verification vault-key decrypt
    // throws a plain (non-Axios) Error — e.g. AES-GCM tag mismatch.
    vi.mocked(login2faApi).mockResolvedValue(mock2faSuccessResponse as never);
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(
      new Error('Failed to decrypt vault key.'),
    );

    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toThrow(
      'Failed to decrypt vault key.',
    );

    // MEK must not linger with the reaper already gone.
    const state = useAuthStore.getState();
    expect(state.mek).toBeNull();
    expect(state._2faTimeoutId).toBeNull();
    expect(state.twoFactorRequired).toBe(false);
    expect(state.tempToken).toBeNull();
    expect(state.isLoading).toBe(false);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockMek);
  });

  it('should clear MEK when the access-token JWT is malformed (non-Axios parse error)', async () => {
    vi.mocked(loginApi).mockResolvedValue({
      data: { success: true, data: { twoFactorRequired: true, tempToken: 'temp-token-123' } },
    } as never);
    await useAuthStore.getState().login('user@example.com', 'Master123!');

    // Decrypt succeeds, but the returned access token has no payload segment,
    // so parseAccessTokenUserId throws a plain Error.
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    vi.mocked(login2faApi).mockResolvedValue({
      data: {
        success: true,
        data: { ...mock2faSuccessResponse.data.data, accessToken: 'not-a-jwt' },
      },
    } as never);

    // A malformed access token is reported as the store's generic
    // 'Authentication error', never as a raw parse/decode error: the JWT is
    // untrusted input and its shape must not reach the UI.
    await expect(useAuthStore.getState().verify2fa('123456')).rejects.toThrow(
      new Error('Authentication error'),
    );

    const state = useAuthStore.getState();
    expect(state.mek).toBeNull();
    expect(state._2faTimeoutId).toBeNull();
    expect(state.isAuthenticated).toBe(false);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockMek);
  });
});

// ===========================================================================
// unlock
// ===========================================================================

describe('authStore.unlock', () => {
  const encryptedVaultKeyData = {
    encrypted: 'enc-vk-stored',
    iv: 'vk-iv-stored',
    tag: 'vk-tag-stored',
    binding: undefined,
  };

  beforeEach(() => {
    // Simulate locked state after a session reload:
    // user and encryptedVaultKeyData are persisted, but vaultKey and mek are gone.
    useAuthStore.setState({
      ...authInitialState,
      user: { userId: 'user-123', email: 'user@example.com' },
      isAuthenticated: true,
      isLocked: true,
      encryptedVaultKeyData,
    });
  });

  it('should derive keys from stored email and decrypt vault key', async () => {
    const decryptedVaultKey = new ArrayBuffer(32);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(decryptedVaultKey);

    await useAuthStore.getState().unlock('Master123!');

    // deriveKeys called with the master password and the stored user email
    expect(cryptoService.deriveKeys).toHaveBeenCalledWith('Master123!', 'user@example.com');

    // Auth key should be cleared immediately after derivation
    expect(cryptoService.clearKey).toHaveBeenCalledWith(mockAuthKey);

    // decryptVaultKey called with stored encrypted data and derived MEK
    expect(cryptoService.decryptVaultKey).toHaveBeenCalledWith(
      'enc-vk-stored',
      'vk-iv-stored',
      'vk-tag-stored',
      mockMek,
    );
  });

  it('should set vaultKey and mek but NOT change isLocked', async () => {
    const decryptedVaultKey = new ArrayBuffer(32);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(decryptedVaultKey);

    await useAuthStore.getState().unlock('Master123!');

    const state = useAuthStore.getState();
    expect(state.vaultKey).toBe(mockVaultKeyCK);
    expect(state.mek).toBe(mockMek);

    // isLocked should remain true -- ProtectedRoute handles clearing it
    // after the access token has been refreshed.
    expect(state.isLocked).toBe(true);
  });

  it('should throw if user email is not available', async () => {
    useAuthStore.setState({ user: null });

    await expect(useAuthStore.getState().unlock('Master123!')).rejects.toThrow(
      'Cannot unlock: user email is not available',
    );

    expect(cryptoService.deriveKeys).not.toHaveBeenCalled();
  });

  it('should throw if user exists but email is empty', async () => {
    useAuthStore.setState({ user: { userId: 'user-123', email: '' } });

    await expect(useAuthStore.getState().unlock('Master123!')).rejects.toThrow(
      'Cannot unlock: user email is not available',
    );

    expect(cryptoService.deriveKeys).not.toHaveBeenCalled();
  });

  it('should throw if encryptedVaultKeyData is not available', async () => {
    useAuthStore.setState({ encryptedVaultKeyData: null });

    await expect(useAuthStore.getState().unlock('Master123!')).rejects.toThrow(
      'Cannot unlock: encrypted vault key data is not available',
    );

    expect(cryptoService.deriveKeys).not.toHaveBeenCalled();
  });

  it('should propagate decryptVaultKey errors (e.g., wrong password)', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(
      new Error('Decryption failed: invalid key'),
    );

    await expect(useAuthStore.getState().unlock('WrongPassword!')).rejects.toThrow(
      'Decryption failed: invalid key',
    );
  });

  it('should propagate deriveKeys errors', async () => {
    vi.mocked(cryptoService.deriveKeys).mockRejectedValue(new Error('Key derivation error'));

    await expect(useAuthStore.getState().unlock('Master123!')).rejects.toThrow(
      'Key derivation error',
    );

    expect(cryptoService.decryptVaultKey).not.toHaveBeenCalled();
  });

  it('should not modify other state fields', async () => {
    const decryptedVaultKey = new ArrayBuffer(32);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(decryptedVaultKey);

    await useAuthStore.getState().unlock('Master123!');

    const state = useAuthStore.getState();
    // These should remain from the pre-unlock state
    expect(state.user).toEqual({ userId: 'user-123', email: 'user@example.com' });
    expect(state.isAuthenticated).toBe(true);
    expect(state.accessToken).toBeNull();
    expect(state.encryptedVaultKeyData).toEqual(encryptedVaultKeyData);
    expect(state.twoFactorRequired).toBe(false);
    expect(state.tempToken).toBeNull();
  });
});

describe('authStore.unlock — the live wrapper verify-unlock answers with', () => {
  // The cached wrapper is the one this browser was handed at sign-in. A rotation
  // made in another session re-wraps a NEW key under the same master key, so the
  // cached one still opens — onto the superseded key, under which no row can be
  // read. The live wrapper is the account's current one.
  const cached = {
    encrypted: 'enc-vk-cached',
    iv: 'vk-iv-cached',
    tag: 'vk-tag-cached',
    binding: undefined,
  };
  const live = {
    encryptedVaultKey: 'enc-vk-live',
    vaultKeyIv: 'vk-iv-live',
    vaultKeyTag: 'vk-tag-live',
    vaultKeyVersion: 4,
  };

  beforeEach(() => {
    useAuthStore.setState({
      ...authInitialState,
      user: { userId: 'user-123', email: 'user@example.com' },
      isAuthenticated: true,
      isLocked: true,
      encryptedVaultKeyData: cached,
      vaultKeyVersion: 3,
    });
    useUIStore.getState().setStaleVaultKeyVersion(null);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
  });

  it('derives from the live wrapper, never the cached one, and records it with its generation', async () => {
    await useAuthStore.getState().unlock('Master123!', undefined, live);

    expect(cryptoService.decryptVaultKey).toHaveBeenCalledTimes(1);
    expect(cryptoService.decryptVaultKey).toHaveBeenCalledWith(
      'enc-vk-live',
      'vk-iv-live',
      'vk-tag-live',
      mockMek,
    );
    const state = useAuthStore.getState();
    expect(state.vaultKey).toBe(mockVaultKeyCK);
    expect(state.mek).toBe(mockMek);
    // The number names the blob the key came from, so both move together.
    expect(state.encryptedVaultKeyData).toEqual({
      encrypted: 'enc-vk-live',
      iv: 'vk-iv-live',
      tag: 'vk-tag-live',
    });
    expect(state.vaultKeyVersion).toBe(4);
    // Still locked: ProtectedRoute lifts it once a token is in hand.
    expect(state.isLocked).toBe(true);
  });

  it('unlocks from a live wrapper even when this browser cached none', async () => {
    useAuthStore.setState({ encryptedVaultKeyData: null });

    await useAuthStore.getState().unlock('Master123!', undefined, live);

    expect(useAuthStore.getState().vaultKey).toBe(mockVaultKeyCK);
    expect(useAuthStore.getState().encryptedVaultKeyData?.encrypted).toBe('enc-vk-live');
  });

  it('keeps the cached wrapper and its generation when no live one is offered', async () => {
    await useAuthStore.getState().unlock('Master123!');

    expect(cryptoService.decryptVaultKey).toHaveBeenCalledWith(
      'enc-vk-cached',
      'vk-iv-cached',
      'vk-tag-cached',
      mockMek,
    );
    expect(useAuthStore.getState().encryptedVaultKeyData).toEqual(cached);
    expect(useAuthStore.getState().vaultKeyVersion).toBe(3);
  });

  it('refuses a live wrapper that will not open, without falling back to the cached one', async () => {
    vi.mocked(cryptoService.decryptVaultKey).mockRejectedValue(
      new Error('Failed to decrypt vault key.'),
    );

    await expect(
      useAuthStore.getState().unlock('Master123!', undefined, live),
    ).rejects.toBeInstanceOf(StoredVaultKeyUnreadableError);

    // ONE attempt: the cached wrapper is the superseded key, and opening it would
    // put this session back on exactly the key the fix exists to retire.
    expect(cryptoService.decryptVaultKey).toHaveBeenCalledTimes(1);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockMek);
    const state = useAuthStore.getState();
    expect(state.vaultKey).toBeNull();
    expect(state.mek).toBeNull();
    expect(state.encryptedVaultKeyData).toEqual(cached);
    expect(state.vaultKeyVersion).toBe(3);
  });

  it.each([
    [
      'another account is now signed in',
      { user: { userId: 'user-999', email: 'other@example.com' } },
    ],
    ['the session is no longer authenticated', { isAuthenticated: false }],
    ['the vault was unlocked by something else meanwhile', { isLocked: false }],
  ])('writes nothing when %s', async (_case, change) => {
    // Each condition alone ends the unlock: any one of them means the store is no
    // longer the locked session this unlock began for.
    vi.mocked(cryptoService.decryptVaultKey).mockImplementation(async () => {
      useAuthStore.setState(change);
      return new ArrayBuffer(32);
    });

    await expect(
      useAuthStore.getState().unlock('Master123!', undefined, live),
    ).rejects.toBeInstanceOf(UnlockSessionChangedError);

    expect(useAuthStore.getState().vaultKey).toBeNull();
    expect(useAuthStore.getState().encryptedVaultKeyData).toEqual(cached);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockVaultKeyCK);
  });

  it('writes nothing when the session ended while the key was being opened', async () => {
    // Another tab signed out (the cross-tab logout clears this store) between the
    // derivation and the final write. Writing then would re-persist a wrapper into
    // a signed-out browser and leave a vault key resident with no session.
    vi.mocked(cryptoService.decryptVaultKey).mockImplementation(async () => {
      useAuthStore.setState({ user: null, isAuthenticated: false, isLocked: false });
      return new ArrayBuffer(32);
    });

    await expect(
      useAuthStore.getState().unlock('Master123!', undefined, live),
    ).rejects.toBeInstanceOf(UnlockSessionChangedError);

    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockVaultKeyCK);
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledWith(mockMek);
    const state = useAuthStore.getState();
    expect(state.vaultKey).toBeNull();
    expect(state.mek).toBeNull();
    expect(state.encryptedVaultKeyData).toEqual(cached);
  });

  it('clears the interrupted-rotation notice on a live unlock, which reads the account as it now is', async () => {
    // Another session may have finished the rotation; the next failing read
    // raises the notice again if it still applies.
    useUIStore.setState({ interruptedRotationNotice: true });
    await useAuthStore.getState().unlock('Master123!');
    expect(useUIStore.getState().interruptedRotationNotice).toBe(true);

    useAuthStore.setState({ vaultKey: null, mek: null, isLocked: true });
    await useAuthStore.getState().unlock('Master123!', undefined, live);
    expect(useUIStore.getState().interruptedRotationNotice).toBe(false);
  });

  it('clears the unreadable-entries review on a live unlock only', async () => {
    useUIStore.setState({ unreadableEntriesNotice: true });
    await useAuthStore.getState().unlock('Master123!');
    expect(useUIStore.getState().unreadableEntriesNotice).toBe(true);

    useAuthStore.setState({ vaultKey: null, mek: null, isLocked: true });
    await useAuthStore.getState().unlock('Master123!', undefined, live);
    expect(useUIStore.getState().unreadableEntriesNotice).toBe(false);
  });

  it('clears a stale-key notice recorded under an older generation, but only on a live unlock', async () => {
    // A refused write recorded generation 4; the account has since moved on, and
    // the session now holds its current key, so the "sign in again" notice would
    // otherwise sit, undismissable, over a session in which every save works.
    useUIStore.getState().setStaleVaultKeyVersion(4);
    await useAuthStore.getState().unlock('Master123!');
    expect(useUIStore.getState().staleVaultKeyVersion).toBe(4);

    useAuthStore.setState({ vaultKey: null, mek: null, isLocked: true });
    await useAuthStore.getState().unlock('Master123!', undefined, { ...live, vaultKeyVersion: 5 });
    expect(useUIStore.getState().staleVaultKeyVersion).toBeNull();
  });
});

describe('authStore.lock — the reason a vault locked itself', () => {
  beforeEach(() => {
    useAuthStore.setState({
      ...authInitialState,
      user: { userId: 'user-123', email: 'user@example.com' },
      isAuthenticated: true,
      isLocked: false,
      vaultKey: mockVaultKeyCK,
      mek: mockMek,
      encryptedVaultKeyData: { encrypted: 'e', iv: 'i', tag: 't', binding: undefined },
    });
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
  });

  it('records the reason with the lock, and a successful unlock clears it', async () => {
    await useAuthStore.getState().lock('vault-key-replaced');
    expect(useAuthStore.getState().isLocked).toBe(true);
    expect(useAuthStore.getState().lockReason).toBe('vault-key-replaced');

    await useAuthStore.getState().unlock('Master123!');
    expect(useAuthStore.getState().lockReason).toBeNull();
  });

  it('gives an ordinary lock no reason', async () => {
    await useAuthStore.getState().lock();
    expect(useAuthStore.getState().lockReason).toBeNull();
  });

  it('clears the reason on logout', async () => {
    await useAuthStore.getState().lock('vault-key-replaced');
    await useAuthStore.getState().logout();
    expect(useAuthStore.getState().lockReason).toBeNull();
  });

  it('clears the unreadable-entries review on logout, but not on a lock', async () => {
    useUIStore.setState({ unreadableEntriesNotice: true });
    await useAuthStore.getState().lock();
    expect(useUIStore.getState().unreadableEntriesNotice).toBe(true);

    await useAuthStore.getState().logout();
    expect(useUIStore.getState().unreadableEntriesNotice).toBe(false);
  });

  it('persists exactly the non-secret session fields, never a key or the lock reason', async () => {
    await useAuthStore.getState().lock('vault-key-replaced');
    const persisted = useAuthStore.persist.getOptions().partialize?.(useAuthStore.getState());
    expect(Object.keys(persisted ?? {}).sort()).toEqual([
      'encryptedVaultKeyData',
      'isAuthenticated',
      'kdfIterations',
      'user',
      'vaultKeyVersion',
    ]);
  });
});

// ---------------------------------------------------------------------------
// L29: Swallowed catch blocks log in dev mode
// ---------------------------------------------------------------------------

describe('L29 — swallowed catch blocks log warnings in dev mode', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useAuthStore.setState(authInitialState);
  });

  it('logs a warning when offlineCache.clear fails during lock', async () => {
    const cacheError = new Error('IndexedDB error');
    vi.mocked(offlineCache.clear).mockRejectedValueOnce(cacheError);

    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(mockLoggerWarn).toHaveBeenCalledWith(
      'Failed to clear offline cache during lock',
      cacheError,
    );
    // Lock should still succeed
    expect(useAuthStore.getState().isLocked).toBe(true);
  });

  /**
   * Scoping the offline database to the account signing in, and what happens when
   * the browser refuses.
   *
   * The ORDER is the security property. `setUser(userId)` renames the database this
   * session will read and write; `clear()` empties it. Reversed, the clear would
   * empty the PREVIOUS account's database and leave this account's stale ciphertext
   * in place — which is the cross-user leak the pair exists to prevent — and no
   * assertion anywhere pinned it. It is pinned here by invocation order rather than
   * by two separate `toHaveBeenCalled`s, which hold in either order.
   *
   * The failure arm is asserted for a reason of its own: this scoping is BEST
   * EFFORT, so a browser that refuses IndexedDB entirely must not cost the user
   * their sign-in. Three files used to reach this arm by accident, because their
   * `offlineCache` double simply had no `setUser` and calling `undefined` threw;
   * completing those doubles left the arm covered by nothing at all, which is what
   * this case replaces.
   */
  it('scopes the offline cache to the new account before clearing it, and signs in anyway if that fails', async () => {
    vi.mocked(loginApi).mockResolvedValue({
      data: {
        success: true,
        data: {
          accessToken: buildMockJwt('user-123'),
          encryptedVaultKey: 'enc-vk',
          vaultKeyIv: 'vk-iv',
          vaultKeyTag: 'vk-tag',
          kdfIterations: 600_000,
          kdfAlgorithm: 'PBKDF2-SHA256',
        },
      },
    } as never);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    expect(offlineCache.setUser).toHaveBeenCalledWith('user-123');
    expect(vi.mocked(offlineCache.setUser).mock.invocationCallOrder[0]).toBeLessThan(
      vi.mocked(offlineCache.clear).mock.invocationCallOrder[0]!,
    );

    // Now the browser refuses. The sign-in must still complete, and the failure
    // must be reported rather than swallowed in silence.
    useAuthStore.setState(authInitialState);
    vi.clearAllMocks();
    const scopeError = new Error('IndexedDB unavailable');
    vi.mocked(offlineCache.setUser).mockRejectedValueOnce(scopeError);

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    expect(mockLoggerWarn).toHaveBeenCalledWith(
      'Failed to clear offline cache during login',
      scopeError,
    );
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
    expect(useAuthStore.getState().user?.userId).toBe('user-123');
    expect(useAuthStore.getState().vaultKey).not.toBeNull();
    // And the negative: a refusal to SCOPE must not go on to wipe whatever
    // database the session was already pointing at.
    expect(offlineCache.clear).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// T24: lock() / logout() wipe the OS clipboard when a secret was copied.
// useClipboardGuard's visibility/pagehide listeners never fire while the lock
// screen is shown in a still-visible tab, so the store must wipe imperatively.
// ---------------------------------------------------------------------------

describe('T24 — clipboard is wiped on lock / logout', () => {
  const writeText = vi.fn().mockResolvedValue(undefined);

  beforeEach(() => {
    vi.clearAllMocks();
    useAuthStore.setState({ ...authInitialState });
    __resetClipboardGuardForTests();
    writeText.mockClear();
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      writable: true,
      configurable: true,
    });
  });

  it('lock() clears the clipboard when sensitive data was copied', async () => {
    await copySecretToClipboard('s3cret', 30_000);
    writeText.mockClear();
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(writeText).toHaveBeenCalledWith('');
    expect(useAuthStore.getState().isLocked).toBe(true);
  });

  it('lock() does NOT touch the clipboard when nothing was copied', async () => {
    // clipboard left clean
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(writeText).not.toHaveBeenCalled();
  });

  it('logout() clears the clipboard when sensitive data was copied', async () => {
    await copySecretToClipboard('s3cret', 30_000);
    writeText.mockClear();
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    expect(writeText).toHaveBeenCalledWith('');
  });

  // Ordering, not just occurrence: logout must erase BEFORE the network call, the
  // way lock() secures local state first. Asserting only that the erase happened
  // somewhere during logout() passes identically with the old post-await ordering,
  // which left the secret on the clipboard for the whole 5s logout timeout on a
  // stalled connection.
  it('logout() erases the clipboard BEFORE awaiting the logout API', async () => {
    await copySecretToClipboard('s3cret', 30_000);
    writeText.mockClear();

    let releaseLogoutApi: () => void = () => {};
    vi.mocked(logoutApi).mockReturnValue(
      new Promise<void>((resolve) => {
        releaseLogoutApi = resolve;
      }) as never,
    );

    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    const logoutPromise = useAuthStore.getState().logout();
    // The request is still in flight, and the clipboard is already erased.
    await Promise.resolve();
    expect(writeText).toHaveBeenCalledWith('');
    expect(logoutApi).toHaveBeenCalled();

    releaseLogoutApi();
    await logoutPromise;
  });
});

// A lock or a logout can also arrive while a copy is still being written, or is
// queued behind the erase of an earlier secret. The value then reaches the
// clipboard AFTER the vault has closed, so the erase has to follow it there.
describe.each(UNSETTLED_COPIES)('lock / logout while a %s copy is unsettled', (kind) => {
  let clipboard: HeldClipboard;

  /** `clearAllMocks` keeps implementations, so a held one would outlive its test. */
  function answerAtOnce(): void {
    vi.mocked(lockApi).mockResolvedValue({ data: { success: true } } as never);
    vi.mocked(logoutApi).mockResolvedValue(undefined as never);
  }

  beforeEach(() => {
    vi.useFakeTimers();
    __resetClipboardGuardForTests();
    clipboard = new HeldClipboard().install();
    answerAtOnce();
    useAuthStore.setState({
      ...authInitialState,
      accessToken: 'access-token',
      isAuthenticated: true,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });
  });

  afterEach(() => {
    answerAtOnce();
    __resetClipboardGuardForTests();
    vi.useRealTimers();
  });

  it('lock() closes the vault at once and erases the copy as soon as it lands', async () => {
    let atLockApi: unknown = null;
    vi.mocked(lockApi).mockImplementation(() => {
      const { isLocked, vaultKey, mek } = useAuthStore.getState();
      atLockApi = { isLocked, vaultKey, mek };
      return Promise.resolve({ data: { success: true } }) as never;
    });
    const copy = await startUnsettledCopy(clipboard, kind);

    await useAuthStore.getState().lock();
    // Local state was secured before the request, and neither waited for the copy.
    expect(atLockApi).toEqual({ isLocked: true, vaultKey: null, mek: null });
    expect(clipboard.writes).toEqual(copy.writesBefore);

    // An auto-lock deadline can fire on a vault that is already locked.
    await useAuthStore.getState().lock();
    await copy.land();
    expect(clipboard.writes).toEqual([...copy.writesLanded, '']);
    expect(clipboard.contents).toBe('');
    expect(getClipboardGuardState().pending).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    expect(useAuthStore.getState()).toMatchObject({ isLocked: true, isAuthenticated: true });
  });

  it('logout() erases the copy as soon as it lands, without waiting for the server', async () => {
    let answer: () => void = () => {};
    let atLogoutApi: unknown = null;
    vi.mocked(logoutApi).mockImplementation(() => {
      const { accessToken, isAuthenticated } = useAuthStore.getState();
      atLogoutApi = { accessToken, isAuthenticated };
      return new Promise<void>((resolve) => {
        answer = resolve;
      }) as never;
    });
    const copy = await startUnsettledCopy(clipboard, kind);

    const loggedOut = useAuthStore.getState().logout();
    // The server is asked first, while the token is still there to send.
    expect(atLogoutApi).toEqual({ accessToken: 'access-token', isAuthenticated: true });
    expect(clipboard.writes).toEqual(copy.writesBefore);

    await copy.land();
    expect(clipboard.writes).toEqual([...copy.writesLanded, '']);
    expect(clipboard.contents).toBe('');
    // All of that while the request was still unanswered.
    expect(useAuthStore.getState().isAuthenticated).toBe(true);

    answer();
    await loggedOut;
    expect(useAuthStore.getState()).toMatchObject({
      isAuthenticated: false,
      accessToken: null,
      vaultKey: null,
      mek: null,
    });
    // A second sign-out finds nothing left to erase. It has no token to send, so
    // the held answer above is not asked for again.
    await useAuthStore.getState().logout();
    expect(clipboard.writes).toEqual([...copy.writesLanded, '']);
    expect(getClipboardGuardState().pending).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Phase 5.2: bounded timeout + secure-first ordering for lock() / logout().
// A stalled/black-holed lock or logout network call must NOT leave the vault
// unlocked with resident key material.
// ---------------------------------------------------------------------------

describe('Phase 5.2 — lock/logout secure state before the network call', () => {
  const writeText = vi.fn().mockResolvedValue(undefined);

  beforeEach(() => {
    vi.clearAllMocks();
    useAuthStore.setState({ ...authInitialState });
    __resetClipboardGuardForTests();
    writeText.mockClear();
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      writable: true,
      configurable: true,
    });
    // Restore the default resolving lock/logout mocks (cleared above).
    vi.mocked(lockApi).mockResolvedValue({ data: { success: true } } as never);
    vi.mocked(logoutApi).mockResolvedValue(undefined as never);
  });

  it('lock() secures local state even when lockApi never resolves', async () => {
    // A stalled network call: lockApi hangs forever.
    vi.mocked(lockApi).mockReturnValue(new Promise<never>(() => {}) as never);
    await copySecretToClipboard('s3cret', 30_000);
    writeText.mockClear();

    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    // lock() resolves without awaiting the hung network call.
    await useAuthStore.getState().lock();

    const state = useAuthStore.getState();
    expect(state.isLocked).toBe(true);
    expect(state.vaultKey).toBeNull();
    expect(state.mek).toBeNull();
    // Clipboard wiped, key material zeroed, offline cache cleared.
    expect(writeText).toHaveBeenCalledWith('');
    expect(cryptoService.clearCryptoKey).toHaveBeenCalledTimes(2);
    expect(offlineCache.clear).toHaveBeenCalled();
  });

  it('lock() fires lockApi best-effort with a bounded per-call timeout', async () => {
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    // Called with the bounded 5s timeout (not zero/undefined).
    expect(lockApi).toHaveBeenCalledWith(5000);
  });

  it('lock() does NOT call lockApi when there is no access token', async () => {
    useAuthStore.setState({
      accessToken: null,
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(lockApi).not.toHaveBeenCalled();
    expect(useAuthStore.getState().isLocked).toBe(true);
  });

  it('logout() waits five seconds for logoutApi and no longer', async () => {
    vi.useFakeTimers();
    try {
      vi.mocked(logoutApi).mockReturnValue(new Promise<never>(() => {}) as never);
      useAuthStore.setState({
        accessToken: accessTokenFor('user-1'),
        isAuthenticated: true,
        isLocked: false,
        vaultKey: {} as CryptoKey,
        mek: {} as CryptoKey,
      });

      const signingOut = useAuthStore.getState().logout();
      const { signal } = vi.mocked(logoutApi).mock.calls[0]![0];
      await vi.advanceTimersByTimeAsync(4_999);
      expect(signal.aborted).toBe(false);
      expect(useAuthStore.getState().isAuthenticated).toBe(true);

      await vi.advanceTimersByTimeAsync(1);
      await signingOut;
      expect(signal.aborted).toBe(true);
      expect(useAuthStore.getState()).toMatchObject({ accessToken: null, isAuthenticated: false });
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('logout() still clears state when logoutApi rejects (timeout/abort)', async () => {
    vi.mocked(logoutApi).mockRejectedValue(new Error('timeout of 5000ms exceeded') as never);

    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    const state = useAuthStore.getState();
    expect(state.accessToken).toBeNull();
    expect(state.isAuthenticated).toBe(false);
    expect(state.vaultKey).toBeNull();
    expect(state.mek).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Encrypted Vault Health snapshot is cleared on logout ONLY (never on lock —
// it is encrypted at rest under the vault key and must survive refresh/auto-lock).
// ---------------------------------------------------------------------------

describe('logout clears the encrypted Vault Health snapshot (lock does not)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useAuthStore.setState({ ...authInitialState });
    vi.mocked(logoutApi).mockResolvedValue(undefined as never);
    vi.mocked(lockApi).mockResolvedValue({ data: { success: true } } as never);
  });

  it('logout() clears health results for the logged-in user', async () => {
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      user: { userId: 'user-123', email: 'user@example.com' },
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    expect(mockClearHealthResults).toHaveBeenCalledWith('user-123');
  });

  it('lock() does NOT clear health results', async () => {
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      user: { userId: 'user-123', email: 'user@example.com' },
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(mockClearHealthResults).not.toHaveBeenCalled();
  });

  it('logout() completes and logs when clearing health results rejects', async () => {
    mockClearHealthResults.mockRejectedValueOnce(new Error('idb boom'));
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      user: { userId: 'user-123', email: 'user@example.com' },
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    localStorage.removeItem('__hv_logout_event');

    await useAuthStore.getState().logout();

    expect(mockClearHealthResults).toHaveBeenCalledWith('user-123');
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
    expect(mockLoggerWarn).toHaveBeenCalledWith(
      'Failed to clear health results during logout',
      expect.any(Error),
    );
    // A sign-out AWAITS the clear, and the rest of it must not depend on how that
    // ends. Asserting only that logout returned would pass even if these were
    // skipped, leaving the next session with a stale settings cache, a CSRF token
    // bound to a dead session, and other tabs never told to wipe their state.
    expect(clearSettingsCache).toHaveBeenCalled();
    expect(clearCsrfToken).toHaveBeenCalled();
    expect(localStorage.getItem('__hv_logout_event')).not.toBeNull();
  });

  it('logout() still resets the offline cache scope when clearing the cache fails', async () => {
    // A refused clear is a realistic outcome (another tab on a different version
    // holding the database is refused as a `version_conflict`), and the reset
    // used to sit in the same `try` as the clear: one refusal left the module
    // pointing at the signed-out account's database for whatever ran next.
    const refusal = new OfflineCacheError('held by another tab', 'version_conflict');
    vi.mocked(offlineCache.clear).mockRejectedValueOnce(refusal);
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      user: { userId: 'user-123', email: 'user@example.com' },
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    expect(mockLoggerWarn).toHaveBeenCalledWith(
      'Failed to clear offline cache during logout',
      refusal,
    );
    expect(offlineCache.setUser).toHaveBeenCalledTimes(1);
    expect(offlineCache.setUser).toHaveBeenCalledWith(null);
    // The reset follows the clear attempt, never precedes it: reset first, and the
    // clear would empty the unscoped database instead of this account's.
    expect(vi.mocked(offlineCache.clear).mock.invocationCallOrder[0]).toBeLessThan(
      vi.mocked(offlineCache.setUser).mock.invocationCallOrder[0]!,
    );
    // And the rest of the teardown still ran.
    expect(mockClearHealthResults).toHaveBeenCalledWith('user-123');
    expect(clearCsrfToken).toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// Remember-me cold-start hint (localStorage['__hv_remember']).
//
// The hint is a bare marker written at BOTH points a login can complete — the
// non-2FA branch of login() and verify2fa() — cleared by any non-remembered
// login, removed on logout, and preserved across lock(). It never carries
// session or key material.
// ---------------------------------------------------------------------------

describe('remember-me cold-start hint (__hv_remember)', () => {
  const REMEMBER_KEY = '__hv_remember';
  const nonTwoFaResponse = {
    data: {
      success: true,
      data: {
        accessToken: buildMockJwt('remember-user'),
        encryptedVaultKey: 'enc-vk',
        vaultKeyIv: 'vk-iv',
        vaultKeyTag: 'vk-tag',
        kdfIterations: 600_000,
        kdfAlgorithm: 'PBKDF2-SHA256',
      },
    },
  };
  const twoFaRequiredResponse = {
    data: {
      success: true,
      data: { twoFactorRequired: true, tempToken: 'temp-token-remember' },
    },
  };
  const twoFaSuccessResponse = {
    data: {
      success: true,
      data: {
        accessToken: buildMockJwt('remember-2fa-user'),
        encryptedVaultKey: 'enc-vk-2fa',
        vaultKeyIv: 'vk-iv-2fa',
        vaultKeyTag: 'vk-tag-2fa',
        kdfIterations: 600_000,
        kdfAlgorithm: 'PBKDF2-SHA256',
      },
    },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    useAuthStore.setState({ ...authInitialState });
    localStorage.removeItem(REMEMBER_KEY);
    vi.mocked(cryptoService.deriveKeys).mockResolvedValue({
      masterEncryptionKey: mockMek,
      authKey: mockAuthKey,
    });
    vi.mocked(cryptoService.importVaultKey).mockResolvedValue(mockVaultKeyCK);
    vi.mocked(cryptoService.decryptVaultKey).mockResolvedValue(new ArrayBuffer(32));
    vi.mocked(logoutApi).mockResolvedValue(undefined as never);
    vi.mocked(lockApi).mockResolvedValue({ data: { success: true } } as never);
  });

  afterEach(() => {
    localStorage.removeItem(REMEMBER_KEY);
  });

  it('writes the hint when a non-2FA login is remembered', async () => {
    vi.mocked(loginApi).mockResolvedValue(nonTwoFaResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!', true);

    expect(useAuthStore.getState().isAuthenticated).toBe(true);
    expect(localStorage.getItem(REMEMBER_KEY)).toBe('1');
  });

  it('clears a stale hint when a non-2FA login is NOT remembered', async () => {
    localStorage.setItem(REMEMBER_KEY, '1');
    vi.mocked(loginApi).mockResolvedValue(nonTwoFaResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!', false);

    expect(localStorage.getItem(REMEMBER_KEY)).toBeNull();
  });

  it('defaults to a non-remembered login when rememberMe is omitted', async () => {
    localStorage.setItem(REMEMBER_KEY, '1');
    vi.mocked(loginApi).mockResolvedValue(nonTwoFaResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!');

    expect(loginApi).toHaveBeenCalledWith(expect.objectContaining({ rememberMe: false }) as never);
    expect(localStorage.getItem(REMEMBER_KEY)).toBeNull();
  });

  it('stashes rememberMe across the 2FA step and writes the hint only in verify2fa', async () => {
    vi.mocked(loginApi).mockResolvedValue(twoFaRequiredResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!', true);

    // Stashed transiently, but the hint is NOT written yet — a 2FA login has
    // not completed at this point.
    expect(useAuthStore.getState()._rememberMe).toBe(true);
    expect(localStorage.getItem(REMEMBER_KEY)).toBeNull();

    vi.mocked(login2faApi).mockResolvedValue(twoFaSuccessResponse as never);
    await useAuthStore.getState().verify2fa('123456');

    expect(useAuthStore.getState().isAuthenticated).toBe(true);
    expect(localStorage.getItem(REMEMBER_KEY)).toBe('1');
    // The transient flag is reset once consumed.
    expect(useAuthStore.getState()._rememberMe).toBe(false);
  });

  it('clears a stale hint through verify2fa when a 2FA login is NOT remembered', async () => {
    localStorage.setItem(REMEMBER_KEY, '1');
    vi.mocked(loginApi).mockResolvedValue(twoFaRequiredResponse as never);

    await useAuthStore.getState().login('user@example.com', 'Master123!', false);
    expect(useAuthStore.getState()._rememberMe).toBe(false);

    vi.mocked(login2faApi).mockResolvedValue(twoFaSuccessResponse as never);
    await useAuthStore.getState().verify2fa('123456');

    expect(localStorage.getItem(REMEMBER_KEY)).toBeNull();
  });

  it('removes the hint on logout', async () => {
    localStorage.setItem(REMEMBER_KEY, '1');
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      user: { userId: 'user-123', email: 'user@example.com' },
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    expect(localStorage.getItem(REMEMBER_KEY)).toBeNull();
  });

  it('preserves the hint across lock() (a lock is not a logout)', async () => {
    localStorage.setItem(REMEMBER_KEY, '1');
    useAuthStore.setState({
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(useAuthStore.getState().isLocked).toBe(true);
    expect(localStorage.getItem(REMEMBER_KEY)).toBe('1');
  });

  it('does not persist the transient _rememberMe flag', async () => {
    vi.mocked(loginApi).mockResolvedValue(twoFaRequiredResponse as never);
    await useAuthStore.getState().login('user@example.com', 'Master123!', true);

    // Allow any queued persist write to flush before inspecting it.
    await new Promise((resolve) => setTimeout(resolve, 0));

    const persisted = (await import('../src/stores/encryptedStorage.js')).encryptedStorage;
    const setItemMock = vi.mocked(persisted.setItem);
    // The persist middleware writes on set(), so at least one write must have
    // happened during login — the assertion below is not vacuous.
    expect(setItemMock).toHaveBeenCalled();
    // Whatever the persist middleware wrote, it must never include _rememberMe.
    const persistedPayloads = setItemMock.mock.calls.map((call) => String(call[1])).join('');
    expect(persistedPayloads).not.toContain('_rememberMe');
    expect(persistedPayloads).not.toContain('rememberMe');
  });

  it('swallows a localStorage failure when writing the hint', async () => {
    vi.mocked(loginApi).mockResolvedValue(nonTwoFaResponse as never);
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });

    // The login must still succeed even though persisting the hint threw.
    await expect(
      useAuthStore.getState().login('user@example.com', 'Master123!', true),
    ).resolves.toBeUndefined();
    expect(useAuthStore.getState().isAuthenticated).toBe(true);

    setItemSpy.mockRestore();
  });
});

// ---------------------------------------------------------------------------
// The document session is torn down by lock() and by logout(), each at the point
// its own ordering demands.
//
// The two orderings are deliberately opposite. `lock()` secures local state
// FIRST, before any I/O, so a black-holed connection can never leave the vault
// unlocked with resident key material. `logout()` INVERTS that — it awaits the
// server call first, so the Axios interceptor can still read the access token and
// send a valid Bearer header — which means everything after that await is hostage
// to the connection. So the document teardown belongs inside the block in one and
// ahead of the await in the other, and putting it in the "matching" place in both
// would be wrong in exactly one of them.
// ---------------------------------------------------------------------------

describe('document session teardown on lock and logout', () => {
  beforeEach(() => {
    vi.mocked(lockApi).mockResolvedValue({ data: { success: true } } as never);
    vi.mocked(logoutApi).mockResolvedValue(undefined as never);
    // Restored per case, not just cleared: one case below replaces this with a
    // promise it releases by hand, and `clearAllMocks` resets a mock's CALLS but
    // keeps its implementation — so without this, a case that failed before its
    // release would hang every later case in the file behind a promise nobody
    // will ever settle.
    vi.mocked(cryptoService.clearCryptoKey).mockResolvedValue(undefined);
  });

  it('lock() tears the document session down with the vault key ALREADY null', async () => {
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(1);
    // The ordering property `lock()` exists to hold, observed from inside the
    // teardown itself rather than inferred from the end state: by the time the
    // documents session is ended, the vault is already locked and its keys are
    // already gone from the store.
    expect(teardownSnapshot).toEqual({
      vaultKey: null,
      mek: null,
      isLocked: true,
      // A lock keeps the session alive, which is what lets the per-upload abort
      // this teardown fires carry a Bearer header at all.
      accessToken: 'access-token',
    });
  });

  it('lock() tears the document session down even when the audit call never resolves', async () => {
    // A stalled or black-holed connection. The whole point of securing local state
    // first is that this cannot leave document keys resident.
    vi.mocked(lockApi).mockReturnValue(new Promise<never>(() => {}) as never);
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(1);
    expect(useAuthStore.getState().isLocked).toBe(true);
  });

  it('lock() tears the document session down BEFORE it zeroes the key material', async () => {
    // The other direction of the same ordering. The snapshot case above catches
    // the teardown being moved EARLIER, before the state is secured; this one
    // catches it being moved LATER, out of the secure-local-state-first block and
    // behind an await. `clearCryptoKey` is the first thing `lock()` awaits after
    // the teardown, so stalling it freezes `lock()` at exactly that point.
    let releaseZeroing: () => void = () => {};
    vi.mocked(cryptoService.clearCryptoKey).mockReturnValue(
      new Promise<void>((resolve) => {
        releaseZeroing = resolve;
      }),
    );
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    const lockPromise = useAuthStore.getState().lock();
    await Promise.resolve();

    expect(cryptoService.clearCryptoKey).toHaveBeenCalled();
    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(1);

    releaseZeroing();
    await lockPromise;
    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(1);
  });

  it('logout() tears the document session down BEFORE the awaited server call', async () => {
    let releaseLogoutApi: () => void = () => {};
    vi.mocked(logoutApi).mockReturnValue(
      new Promise<void>((resolve) => {
        releaseLogoutApi = resolve;
      }) as never,
    );
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    const logoutPromise = useAuthStore.getState().logout();
    await Promise.resolve();

    // The request is still in flight and the documents session is already over.
    // Left below the await, a stalled logout would keep every document key
    // resident and every transfer running for the whole five-second timeout — on
    // the one path where the user has explicitly asked to end the session.
    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(1);
    expect(logoutApi).toHaveBeenCalled();

    releaseLogoutApi();
    await logoutPromise;
    // And once more with the rest of the teardown: the app stays usable while the
    // request is out, and an upload begun then must not outlive the session either.
    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(2);
  });

  it('logout() tears it down while the access token can still be attached', async () => {
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    // The reason `logout()` inverts `lock()`'s ordering in the first place: the
    // per-upload abort the teardown fires goes through the shared Axios instance,
    // whose request interceptor reads the token out of this store. Moving the
    // teardown after the state reset would leave every abandoned transfer holding
    // its quota until the collector reclaimed it an hour later.
    expect(teardownSnapshot?.accessToken).toBe('access-token');
    expect(useAuthStore.getState().accessToken).toBeNull();
  });

  it('logout() still tears the document session down when the server call fails', async () => {
    vi.mocked(logoutApi).mockRejectedValue(new Error('timeout'));
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    // Before the request and again after it failed; see the case above.
    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(2);
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it('a logout with no access token still ends the document session', async () => {
    useAuthStore.setState({ isAuthenticated: true, vaultKey: {} as CryptoKey });

    await useAuthStore.getState().logout();

    // The server call is skipped entirely on this path; the local teardown is not.
    expect(logoutApi).not.toHaveBeenCalled();
    expect(mockDocumentsClearStore).toHaveBeenCalledTimes(2);
  });
});

// ===========================================================================
// Authenticator-import keys are torn down with everything else
// ===========================================================================

describe('authStore — scanned TOTP keys', () => {
  beforeEach(() => {
    endScanSession();
  });

  /**
   * The REAL scan session here, not a spy.
   *
   * What matters is not that a function was called but that the bytes are gone,
   * and these are the plainest secret this application ever holds: an unwrapped
   * TOTP key, useful to anyone who reads it. Asserting the zeroing directly is
   * the difference between pinning the guarantee and pinning a call site that
   * could later stop delivering it.
   */
  function heldKey() {
    const secret = Uint8Array.from([7, 7, 7, 7, 7, 7, 7, 7, 7, 7]);
    holdEntries([
      {
        type: 'totp',
        secret,
        name: 'alice',
        issuer: 'Acme',
        algorithm: 'SHA1',
        digits: 6,
        counter: null,
      },
    ]);
    return secret;
  }

  it('zeroes them on lock', async () => {
    const secret = heldKey();
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().lock();

    expect([...secret]).toEqual(Array<number>(10).fill(0));
    expect(heldSecretCount()).toBe(0);
  });

  it('zeroes them on logout', async () => {
    const secret = heldKey();
    useAuthStore.setState({
      accessToken: 'access-token',
      isAuthenticated: true,
      isLocked: false,
      vaultKey: {} as CryptoKey,
      mek: {} as CryptoKey,
    });

    await useAuthStore.getState().logout();

    expect([...secret]).toEqual(Array<number>(10).fill(0));
    expect(heldSecretCount()).toBe(0);
  });
});
