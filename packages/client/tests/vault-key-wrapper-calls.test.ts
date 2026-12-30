// @vitest-environment node
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

/**
 * The account's vault key is wrapped and unwrapped in ONE module.
 *
 * A wrapper may be bound to its epoch and generation, and a caller that opens or
 * seals one with the bare primitive type-checks, lints clean and works on every
 * unbound account: it fails only on a bound one, where the vault then looks lost.
 * `accountVaultKey.ts` is where the binding is honoured, so nothing else may reach
 * past it. The backup's own copy of the key (`...WithBWK`) is another wrapper, under
 * another key, and is not bound.
 *
 * Opening it is not enough either: a server can present an earlier wrapper that opens as
 * well as the newest. The floor module is where that is judged, so a caller that opens the
 * account's wrapper without it would use an older key and say nothing.
 */
const SRC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src');

function filesCalling(pattern: RegExp, dir = SRC): string[] {
  return readdirSync(dir)
    .flatMap((entry) => {
      const full = path.join(dir, entry);
      if (statSync(full).isDirectory()) return filesCalling(pattern, full);
      if (!/\.tsx?$/.test(entry)) return [];
      const code = readFileSync(full, 'utf-8')
        // Only where a comment can start: `accept="image/*"` opens none.
        .replace(/(^|[\s{(,;])\/\*[\s\S]*?\*\//g, '$1')
        .replace(/(^|\s)\/\/.*$/gm, '$1');
      return pattern.test(code) ? [path.relative(SRC, full).split(path.sep).join('/')] : [];
    })
    .sort();
}

describe('the account vault key', () => {
  it('is wrapped, opened and minted only through accountVaultKey', () => {
    // Any mention, not only a call: an alias of the method would call it all the same.
    expect(filesCalling(/\b(?:encrypt|decrypt|rotate)VaultKey\b/)).toEqual([
      'services/crypto/accountVaultKey.ts',
      'services/crypto/cryptoService.ts',
    ]);
  });

  it('is opened and compared only where an older one is refused', () => {
    expect(filesCalling(/\b(?:openVaultKey|holdsAccountVaultKey)\b/)).toEqual([
      'services/crypto/accountVaultKey.ts',
      'services/crypto/vaultKeyFloor.ts',
    ]);
    // The page opens the wrapper inside a backup FILE with it, which is as old as the file.
    expect(filesCalling(/\bopenRawVaultKey\b/)).toEqual([
      'pages/BackupSettingsPage.tsx',
      'services/crypto/accountVaultKey.ts',
    ]);
  });

  it('reaches the check for an older one only through its lazy loader', () => {
    // A static import would put the whole module into the first load.
    expect(
      filesCalling(
        /from\s+'[^']*\/vaultKeyFloor(?:\.js)?'|import\('[^']*\/vaultKeyFloor(?:\.js)?'\)/,
      ),
    ).toEqual(['lib/lazyVaultKeyFloor.ts']);
  });

  it('has a scan that sees what it must catch', () => {
    // An empty walk or a broken pattern would otherwise pass the check above.
    expect(filesCalling(/\bdecryptVaultKeyWithBWK\b/)).toContain('pages/BackupSettingsPage.tsx');
  });
});
