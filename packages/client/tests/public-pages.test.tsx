/**
 * The pages a signed-out visitor opens by address, through the real route table and
 * the real page modules. Every other suite renders the forms directly or replaces the
 * pages with stubs, so a route wired to the wrong page went unnoticed below the
 * browser tests.
 */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InternalAxiosRequestConfig } from 'axios';
import { api } from '../src/services/api/client';
import { useAuthStore } from '../src/stores/authStore';
import { loadBeforeTests } from './support/loadBeforeTests';

vi.mock('../src/stores/encryptedStorage', () => ({
  encryptedStorage: {
    getItem: vi.fn().mockResolvedValue(null),
    setItem: vi.fn().mockResolvedValue(undefined),
    removeItem: vi.fn(),
  },
}));
// Registers a service worker, which jsdom does not have.
vi.mock('../src/components/layout/ReloadPrompt', () => ({ ReloadPrompt: () => null }));

loadBeforeTests(
  () => import('../src/App'),
  () => import('../src/pages/LoginPage'),
  () => import('../src/pages/ForgotPasswordPage'),
);

const requested: string[] = [];

beforeEach(() => {
  requested.length = 0;
  api.defaults.adapter = (config: InternalAxiosRequestConfig) => {
    requested.push(`${config.method ?? ''} ${config.url ?? ''}`);
    return Promise.reject(new Error('these pages ask the server nothing when they open'));
  };
  expect(useAuthStore.getState().isAuthenticated).toBe(false);
});

async function openAddress(path: string): Promise<void> {
  window.history.pushState({}, '', path);
  const { App } = await import('../src/App');
  render(<App />);
}

/** The one main heading of the screen, which names the page. */
async function expectPage(heading: string): Promise<void> {
  await waitFor(() => {
    expect(screen.getAllByRole('heading', { level: 1 }).map((h) => h.textContent)).toEqual([
      heading,
    ]);
  });
}

describe('a signed-out visitor', () => {
  it('gets the sign-in form at /login', async () => {
    await openAddress('/login');

    await expectPage('Welcome Back');
    expect(screen.getByLabelText('Master Password')).toHaveAttribute('type', 'password');
    expect(screen.getByRole('button', { name: 'Sign In' })).toBeEnabled();
    expect(window.location.pathname).toBe('/login');
    expect(requested).toEqual([]);
  });

  it('gets the reset form at /forgot-password, which asks for no password', async () => {
    await openAddress('/forgot-password');

    await expectPage('Forgot Password');
    expect(screen.getByRole('button', { name: 'Send Reset Link' })).toBeEnabled();
    expect(screen.queryByLabelText('Master Password')).toBeNull();
    expect(window.location.pathname).toBe('/forgot-password');
    expect(requested).toEqual([]);
  });

  it('goes from the sign-in form to the reset form and back', async () => {
    await openAddress('/login');
    await expectPage('Welcome Back');

    fireEvent.click(screen.getByRole('link', { name: 'Forgot password?' }));
    await expectPage('Forgot Password');
    expect(window.location.pathname).toBe('/forgot-password');

    fireEvent.click(screen.getByRole('link', { name: 'Back to sign in' }));
    await expectPage('Welcome Back');
    expect(window.location.pathname).toBe('/login');
    expect(requested).toEqual([]);
  });
});
