/**
 * A copy of the server's sources for a test that runs one of its commands in a
 * child process.
 *
 * The configuration loads the `.env` at the repository root, a path it resolves
 * from its own module URL. Run from the checkout, a child would therefore read a
 * developer's real `.env`; run from this copy, it finds an empty one.
 */
import { cpSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { REPO_ROOT, createTestTempDir } from '../tempDir.js';

/**
 * Lays out a temporary repository root holding the server's `src` and `scripts`,
 * the installed `node_modules` and an empty `.env`. Returns the server package's
 * directory in it.
 */
export function stageServer(prefix: string): string {
  const root = createTestTempDir(prefix);
  const server = path.join(root, 'packages', 'server');
  mkdirSync(server, { recursive: true });
  for (const dir of ['src', 'scripts']) {
    cpSync(path.join(REPO_ROOT, 'packages', 'server', dir), path.join(server, dir), {
      recursive: true,
    });
  }
  symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(root, 'node_modules'), 'junction');
  writeFileSync(
    path.join(server, 'package.json'),
    `${JSON.stringify({ name: '@hvault/server-staged', private: true, type: 'module' })}\n`,
  );
  writeFileSync(path.join(root, '.env'), '');
  return server;
}

/**
 * The environment every such child starts from: what Node needs to run, and
 * nothing of the worker's, which carries every secret `vitest.config.ts` pins.
 */
export function childBaseEnv(home: string): Record<string, string> {
  return { PATH: process.env['PATH'] ?? '', HOME: home, TZ: 'UTC', LANG: 'C.UTF-8' };
}
