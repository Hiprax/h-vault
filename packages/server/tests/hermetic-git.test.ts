/**
 * `scripts/ci/lib/hermetic-git.mjs`: the environment every throwaway repository's
 * git runs under (the server suites' fixtures and `verify:selftest`'s workspace).
 *
 * The suites that USE it assert the isolation against whatever this machine's git
 * configuration happens to be, which proves nothing on a machine that has none.
 * These cases build a hostile configuration of their own, in a temp `HOME` and
 * `XDG_CONFIG_HOME`, plus the three ways a parent process leaks into a child (a
 * `git -c` carried in `GIT_CONFIG_PARAMETERS`, a hook's `GIT_DIR`, the ref in
 * `HVAULT_DIFF_BASE`), so each one fails on any machine the moment the helper stops
 * hiding one of them.
 */
import { afterAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { resolveDiffBase } from '../../../scripts/ci/lib/diff-base.mjs';
import { gitConfigScopes, hermeticGitEnv } from '../../../scripts/ci/lib/hermetic-git.mjs';

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

/**
 * A temp world whose system and global git configuration are hostile, whatever
 * this machine's own are: its own system file (`GIT_CONFIG_SYSTEM`, which also
 * keeps the machine's `/etc/gitconfig` out, so the scopes git lists are the same
 * on a developer machine with none and on a CI runner with one) sets
 * `core.excludesFile`, `~/.gitconfig` turns tag signing on and names a user, the
 * XDG file turns on `core.autocrlf`, and the inherited environment carries a
 * parent's `git -c commit.gpgSign=true`. `GIT_DIR` is added only by the case about
 * it, because with it set no git command reaches `repo` at all.
 */
function hostileWorld(options: { gitDir?: boolean } = {}) {
  const root = mkdtempSync(path.join(tmpdir(), 'hv-hermetic-git-'));
  dirs.push(root);
  const home = path.join(root, 'home');
  const xdg = path.join(root, 'xdg');
  const repo = path.join(root, 'repo');
  const elsewhere = path.join(root, 'elsewhere.git');
  const system = path.join(root, 'system-gitconfig');
  mkdirSync(path.join(xdg, 'git'), { recursive: true });
  mkdirSync(home);
  mkdirSync(repo);
  writeFileSync(system, `[core]\n\texcludesFile = ${path.join(root, 'hostile-excludes')}\n`);
  writeFileSync(
    path.join(home, '.gitconfig'),
    '[tag]\n\tgpgSign = true\n[user]\n\tname = leaked\n',
  );
  writeFileSync(path.join(xdg, 'git', 'config'), '[core]\n\tautocrlf = true\n');
  const base: NodeJS.ProcessEnv = {
    PATH: process.env['PATH'],
    HOME: home,
    XDG_CONFIG_HOME: xdg,
    GIT_CONFIG_SYSTEM: system,
    KEEP_ME: 'kept',
    GIT_CONFIG_PARAMETERS: "'commit.gpgsign'='true'",
    ...(options.gitDir ? { GIT_DIR: elsewhere } : {}),
  };
  return { repo, elsewhere, base };
}

const git = (cwd: string, env: NodeJS.ProcessEnv, ...args: string[]) =>
  spawnSync('git', args, { cwd, env, encoding: 'utf-8' });

describe('hermeticGitEnv', () => {
  it('hides the system, global and XDG configuration and a parent git -c, leaving only the repository', () => {
    const { repo, base } = hostileWorld();
    const env = hermeticGitEnv(base);
    execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo, env });

    // The premise, so a green result means something: inherited as-is, git in this
    // world DOES see the hostile system and global files and the parent's -c setting.
    const leaky = gitConfigScopes(repo, base);
    expect(leaky).toContain('system');
    expect(leaky).toContain('global');
    expect(leaky).toContain('command');
    expect(git(repo, base, 'config', '--get', 'tag.gpgsign').stdout.trim()).toBe('true');

    // Hermetic: nothing but what `git init` wrote.
    expect(new Set(gitConfigScopes(repo, env))).toEqual(new Set(['local']));
    // Negative: none of the hostile settings is visible (`--get` exits 1 on unset).
    for (const key of [
      'core.excludesfile',
      'tag.gpgsign',
      'commit.gpgsign',
      'core.autocrlf',
      'user.name',
    ]) {
      const read = git(repo, env, 'config', '--get', key);
      expect({ key, status: read.status, value: read.stdout }).toEqual({
        key,
        status: 1,
        value: '',
      });
    }
  });

  it("drops a hook's location variables, so git cannot reach another repository", () => {
    // Inherited as-is, `git init` honours GIT_DIR and initialises ELSEWHERE, leaving
    // the intended directory untouched: the overwrite githooks(5) warns about.
    const leaky = hostileWorld({ gitDir: true });
    execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: leaky.repo, env: leaky.base });
    expect(existsSync(leaky.elsewhere)).toBe(true);
    expect(existsSync(path.join(leaky.repo, '.git'))).toBe(false);

    const world = hostileWorld({ gitDir: true });
    execFileSync('git', ['init', '-q', '-b', 'main'], {
      cwd: world.repo,
      env: hermeticGitEnv(world.base),
    });
    expect(existsSync(path.join(world.repo, '.git'))).toBe(true);
    expect(existsSync(world.elsewhere)).toBe(false);
  });

  it('drops the ref a parent run compares with, which names a commit of the real repository', () => {
    const { repo, base } = hostileWorld();
    base['HVAULT_DIFF_BASE'] = 'f'.repeat(40);
    const env = hermeticGitEnv(base);
    execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo, env });
    const identity = ['-c', 'user.name=t', '-c', 'user.email=t@example.test'];
    execFileSync('git', [...identity, 'commit', '-q', '--allow-empty', '-m', 'base'], {
      cwd: repo,
      env,
    });
    const run = (args: string[]): string | null => {
      const result = git(repo, env, ...args);
      return result.status === 0 ? result.stdout.trim() : null;
    };

    // The premise: with the parent's ref, a per-change gate cannot run here at all.
    expect(() => resolveDiffBase({ git: run, requested: base['HVAULT_DIFF_BASE'] })).toThrow(
      /none of f{40} resolves to a commit/,
    );
    // Hermetic: the fixture's own trunk is what the gate compares with.
    expect(env).not.toHaveProperty('HVAULT_DIFF_BASE');
    expect(resolveDiffBase({ git: run, requested: env['HVAULT_DIFF_BASE'] }).ref).toBe('main');
    // Negative: the caller's environment still holds it (a copy is returned).
    expect(base['HVAULT_DIFF_BASE']).toBe('f'.repeat(40));
  });

  it('names the author and the committer itself, so git never asks the OS account who it is', () => {
    // An account without a display name (a hosted CI runner's) has no name to give:
    // every git command that needs one then ends with "Committer identity unknown".
    const { repo, base } = hostileWorld();
    base['GIT_AUTHOR_NAME'] = 'inherited';
    base['GIT_COMMITTER_EMAIL'] = 'inherited@example.test';
    const env = hermeticGitEnv(base);
    execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo, env });
    // git refuses to guess here, which is what an account without a name amounts to.
    execFileSync('git', ['config', 'user.useConfigOnly', 'true'], { cwd: repo, env });

    // The premise: without the identity, this repository cannot be committed to.
    const nameless = Object.fromEntries(
      Object.entries(env).filter(([key]) => !/^GIT_(AUTHOR|COMMITTER)_/.test(key)),
    );
    expect(git(repo, nameless, 'commit', '-q', '--allow-empty', '-m', 'x').status).toBe(128);

    const committed = git(repo, env, 'commit', '-q', '--allow-empty', '-m', 'x');
    expect({ status: committed.status, stderr: committed.stderr }).toEqual({
      status: 0,
      stderr: '',
    });
    expect(git(repo, env, 'log', '-1', '--format=%an <%ae>|%cn <%ce>').stdout.trim()).toBe(
      'Fixture <fixture@example.invalid>|Fixture <fixture@example.invalid>',
    );
  });

  it('keeps every other variable, adds only its own overrides, and leaves the base untouched', () => {
    const { base } = hostileWorld({ gitDir: true });
    const before = { ...base };
    const env = hermeticGitEnv(base);

    expect(env['KEEP_ME']).toBe('kept');
    expect(env['HOME']).toBe(base['HOME']);
    expect(env['PATH']).toBe(base['PATH']);
    expect(
      Object.keys(env)
        .filter((key) => key.startsWith('GIT_'))
        .sort(),
    ).toEqual([
      'GIT_AUTHOR_EMAIL',
      'GIT_AUTHOR_NAME',
      'GIT_COMMITTER_EMAIL',
      'GIT_COMMITTER_NAME',
      'GIT_CONFIG_GLOBAL',
      'GIT_CONFIG_NOSYSTEM',
    ]);
    expect(env['GIT_CONFIG_GLOBAL']).toBe('/dev/null');
    expect(env['GIT_CONFIG_NOSYSTEM']).toBe('1');
    // Negative: the caller's environment is not mutated (a copy is returned).
    expect(base).toEqual(before);
  });
});

describe('gitConfigScopes', () => {
  it('reports one scope per configuration entry, in the order git lists them', () => {
    const { repo, base } = hostileWorld();
    execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo, env: hermeticGitEnv(base) });
    const entries = git(repo, base, 'config', '--list').stdout.trim().split('\n');
    const scopes = gitConfigScopes(repo, base);

    expect(scopes).toHaveLength(entries.length);
    // git reads its files in a fixed order (git-config(1), FILES): system, global (the
    // XDG file, then ~/.gitconfig), the repository's own, and the parent's -c last.
    // This world owns every one of them, so the order is exact on any machine.
    const runs = scopes.filter((scope, index) => scope !== scopes[index - 1]);
    expect(runs).toEqual(['system', 'global', 'local', 'command']);
    expect(scopes.filter((scope) => scope === 'system')).toHaveLength(1);
    expect(scopes.filter((scope) => scope === 'global')).toHaveLength(3);
    expect(scopes.filter((scope) => scope === 'command')).toHaveLength(1);
  });
});
