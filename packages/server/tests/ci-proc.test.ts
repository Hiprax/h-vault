/**
 * Regression tests for the local-pipeline process helpers.
 *
 * `scripts/ci/lib/proc.mjs` is the load-bearing runner behind every `npm run ci`
 * gate and the pre-push hook. On win32 it must spawn npm through a shell (npm is
 * a `.cmd` shim), and Node 24 emits DEP0190 when an args array is combined with
 * `shell: true`. `resolveSpawn` pre-joins the args into the command string on
 * that path so the warning never fires while the command line stays byte-for-byte
 * identical. These tests pin that behaviour, since the helper otherwise has no
 * coverage of its spawn shape.
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { cpSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, it, expect } from 'vitest';
import { failingStdout, slowStream } from './stdoutPreload.js';
import { REPO_ROOT, createTestTempDir } from './tempDir.js';
import { extractRelease } from '../../../scripts/ci/changelog-extract.mjs';
import {
  resolveSpawn,
  assertShellSafeArgs,
  runExe,
  TIMEOUT_EXIT,
} from '../../../scripts/ci/lib/proc.mjs';

// The exact npm arg arrays the pipeline passes through `runNpm` (GATES in
// scripts/ci/local-ci.mjs). Every one must fold losslessly into a shell string.
const GATE_ARGS: readonly (readonly string[])[] = [
  ['run', 'build'],
  ['run', 'lint:report'],
  ['run', 'format:check'],
  ['run', 'type-check'],
  ['run', 'test:unit'],
  ['run', 'test:integration'],
  ['run', 'audit:prod'],
  ['run', 'test:e2e', '--', '--forbid-only', '--retries=2'],
];

describe('resolveSpawn (DEP0190 shell-join)', () => {
  it('pre-joins args into the command and empties the args array when shell is true', () => {
    expect(resolveSpawn('npm', ['run', 'build'], true)).toEqual({
      command: 'npm run build',
      args: [],
    });
  });

  it('produces the same final command line Node would build for the e2e gate', () => {
    expect(resolveSpawn('npm', GATE_ARGS.at(-1) as string[], true).command).toBe(
      'npm run test:e2e -- --forbid-only --retries=2',
    );
  });

  it('keeps args verbatim when shell is false (POSIX npm + every runExe)', () => {
    expect(resolveSpawn('npm', ['run', 'build'], false)).toEqual({
      command: 'npm',
      args: ['run', 'build'],
    });
  });

  it('does not join when shell is true but there are no args', () => {
    expect(resolveSpawn('npm', [], true)).toEqual({ command: 'npm', args: [] });
  });

  it('folds every real gate arg array losslessly (join round-trips by space split)', () => {
    for (const args of GATE_ARGS) {
      const resolved = resolveSpawn('npm', args as string[], true);
      expect(resolved.args).toEqual([]);
      expect(resolved.command.split(' ')).toEqual(['npm', ...args]);
    }
  });
});

describe('assertShellSafeArgs', () => {
  it('accepts every real gate arg array', () => {
    // Every argument the pipeline actually spawns passes the allowlist. If
    // this ever fails it names the offending gate rather than reporting an
    // anonymous "expected function not to throw".
    for (const args of GATE_ARGS) {
      assertShellSafeArgs(args as string[]);
    }

    expect(GATE_ARGS.length).toBeGreaterThan(0);
  });

  it('rejects an argument containing whitespace', () => {
    expect(() => assertShellSafeArgs(['run', 'a b'])).toThrow(/unsafe argument/);
  });

  it.each(['a&b', 'a|b', 'a<b', 'a>b', 'a^b', 'a%b', 'a(b', 'a)b', 'a"b'])(
    'rejects a cmd.exe metacharacter argument (%s)',
    (bad) => {
      expect(() => assertShellSafeArgs([bad])).toThrow(/unsafe argument/);
    },
  );

  it('makes resolveSpawn throw rather than silently mis-execute an unsafe join', () => {
    expect(() => resolveSpawn('npm', ['run', 'a b'], true)).toThrow(/unsafe argument/);
  });
});

describe('the wall-clock deadline (runExe timeoutMs)', () => {
  /**
   * `test:fuzz` exists to prove that untrusted input never HANGS a parser, and a
   * hang is the one failure an exit code cannot report: a wedged process
   * produces none at all. So the deadline has to kill the child and return a
   * verdict of its own, and these tests pin both halves — that it fires, and
   * that it stays out of the way when it should.
   */
  it('kills a child that outlives its deadline and reports 124, never 0', async () => {
    // A child that would otherwise never exit. `TIMEOUT_EXIT` is 124, what
    // `timeout(1)` reports, and it is deliberately outside the range any tool in
    // this pipeline returns on its own — which is what lets the caller tell "this
    // hung" apart from "this failed".
    const started = Date.now();
    const code = await runExe(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
      timeoutMs: 300,
    });
    expect(code).toBe(TIMEOUT_EXIT);
    expect(code).not.toBe(0);
    // It really killed it rather than waiting for a child that was going to exit
    // anyway: an unbounded interval never ends on its own.
    expect(Date.now() - started).toBeLessThan(10_000);
  });

  it('leaves a child that finishes in time completely alone', async () => {
    // The other direction matters just as much: a deadline that fired early
    // would turn every slow-but-healthy gate into a phantom hang.
    expect(await runExe(process.execPath, ['-e', 'process.exit(0)'], { timeoutMs: 30_000 })).toBe(
      0,
    );
    expect(await runExe(process.execPath, ['-e', 'process.exit(3)'], { timeoutMs: 30_000 })).toBe(
      3,
    );
  });
});

describe('leaving with everything written (exitAfterOutput)', () => {
  /**
   * `process.exit()` drops whatever a pipe has not taken yet. How much a pipe
   * takes at once is the machine's business: Linux hands out 4 or 8 KB pipes
   * instead of 64 KB once an account holds many of them, and the gate listing is
   * longer than that. The reader then got the first part of a document and exit 0.
   */
  const PROC_URL = pathToFileURL(path.join(REPO_ROOT, 'scripts', 'ci', 'lib', 'proc.mjs')).href;

  /** Runs `body` as a module that has the helper, with stdout as `nodeArgs` make it. */
  const script = (body: string, nodeArgs: string[] = []): SpawnSyncReturns<string> =>
    spawnSync(
      process.execPath,
      [
        ...nodeArgs,
        '--input-type=module',
        '-e',
        `import { exitAfterOutput } from ${JSON.stringify(PROC_URL)};\n${body}`,
      ],
      { encoding: 'utf-8', maxBuffer: 16_000_000 },
    );

  it.each(['stdout', 'stderr'] as const)(
    'hands every byte written to %s to a pipe, then exits with the code it was given',
    (name) => {
      const run = script(
        `process.${name}.write('x'.repeat(4_000_000));
         await exitAfterOutput(3);
         process.${name}.write('ran on');`,
      );
      expect(run.status).toBe(3);
      expect(run[name].length).toBe(4_000_000);
      expect(run[name]).not.toContain('ran on');
      expect(run[name === 'stdout' ? 'stderr' : 'stdout']).toBe('');
    },
  );

  const TWO_WRITES = `process.stdout.write('first');
    process.stdout.write('second');
    await exitAfterOutput(0);`;

  it('treats a reader that has gone as the end of the output, not as a crash', () => {
    // What `… --list | head -1` does.
    const run = script(TWO_WRITES, failingStdout('EPIPE'));
    expect(run.stderr).toBe('');
    expect(run.status).toBe(0);
  });

  it('never reports success when a write failed for any other reason', () => {
    const run = script(TWO_WRITES, failingStdout('ENOSPC'));
    expect(run.status).toBe(1);
    expect(run.stderr).toContain('write ENOSPC');
  });
});

describe('what a pipeline script prints reaches its reader whole', () => {
  /** Runs `scripts/ci/<args>` of the checkout `root`, with stdout as `nodeArgs` make it. */
  const run = (
    args: string[],
    nodeArgs: string[] = [],
    root = REPO_ROOT,
  ): SpawnSyncReturns<string> => {
    const [script = '', ...rest] = args;
    return spawnSync(
      process.execPath,
      [...nodeArgs, path.join(root, 'scripts', 'ci', script), ...rest],
      // A gate the caller's shell skips must not be skipped in here.
      { env: { ...process.env, HVAULT_SKIP_GATES: '' }, encoding: 'utf-8' },
    );
  };

  const manifest = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as {
    version: string;
  };

  it.each([
    ['the gate table as JSON', ['local-ci.mjs', '--list', '--json'], 'ratchet-full'],
    ['the gate table for a person', ['local-ci.mjs', '--list'], 'ratchet-full'],
    ["a release's changelog section", ['changelog-extract.mjs', manifest.version], '### '],
  ])('%s', (_what, args, held) => {
    const slow = run(args, slowStream('stdout'));
    const direct = run(args);
    expect(slow.status).toBe(0);
    expect(slow.stderr).toBe('');
    expect(slow.stdout).toBe(direct.stdout);
    // Something the text is known to hold, so the two are not equal by being empty.
    expect(slow.stdout).toContain(held);
  });

  it('fails when a disk that fills up takes only part of the release notes', () => {
    // The release workflow writes them with `> release-notes.md` and publishes
    // what is there. A file size limit cuts a write the way a full disk does: the
    // first call takes what fits and reports no error.
    const changelog = readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf-8');
    const long = [...changelog.matchAll(/^## \[(\d+\.\d+\.\d+)\]/gm)]
      .map((heading) => heading[1] ?? '')
      .find((version) => (extractRelease(changelog, version) ?? '').length > 4096);
    const notes = path.join(createTestTempDir('hv-notes-'), 'release-notes.md');
    const extract = (limit: string): SpawnSyncReturns<string> =>
      spawnSync(
        'sh',
        [
          '-c',
          `ulimit -f ${limit}; exec "$0" scripts/ci/changelog-extract.mjs "$1" > "$2"`,
          process.execPath,
          String(long),
          notes,
        ],
        { cwd: REPO_ROOT, encoding: 'utf-8' },
      );

    // Two blocks: 1 or 2 KB, depending on the shell.
    const cut = extract('2');
    expect(statSync(notes).size).toBeLessThan(4096);
    expect(cut.status).toBe(1);
    expect(cut.stderr).toContain('EFBIG');

    const whole = extract('unlimited');
    expect(whole.status).toBe(0);
    expect(whole.stderr).toBe('');
    expect(readFileSync(notes, 'utf-8')).toBe(
      `${String(extractRelease(changelog, String(long)))}\n`,
    );
  });

  describe('the JSON verdict of a run', () => {
    /**
     * A copy of the runner alone, whose Node floor is `node`. A run in the real
     * checkout rewrites `.testfortress/reports/summary.json`, which belongs to
     * whatever pipeline run this suite is part of.
     */
    const runnerCopy = (node: string): string => {
      const root = createTestTempDir('hv-runner-copy-');
      for (const entry of ['scripts/ci', '.testfortress/verify.json']) {
        cpSync(path.join(REPO_ROOT, entry), path.join(root, entry), { recursive: true });
      }
      writeFileSync(path.join(root, 'package.json'), JSON.stringify({ engines: { node } }));
      return root;
    };

    it.each([
      // `engines` is the cheapest gate there is; the copy has no build, which
      // `mutation-diff` needs before it can start.
      ['passed', '>=1.0.0', 'engines', 0, 'pass', 'Pipeline passed'],
      ['failed', '>=999.0.0', 'engines', 1, 'fail', 'Pipeline failed'],
      ['could not run', '>=1.0.0', 'mutation-diff', 2, 'error', 'could not run every gate'],
    ])('that %s, with its exit code', (_what, node, id, exitCode, status, sentence) => {
      const slow = run(
        ['local-ci.mjs', `--only=${id}`, '--json'],
        slowStream('stdout'),
        runnerCopy(node),
      );
      expect(slow.status).toBe(exitCode);
      expect(slow.stderr).toContain(sentence);
      expect(JSON.parse(slow.stdout)).toMatchObject({
        exitCode,
        counts: { pass: 0, fail: 0, skip: 0, error: 0, [status]: 1 },
        tasks: [{ id, status }],
      });
    });

    it('keeps its exit code when the reader has gone', () => {
      const gone = run(
        ['local-ci.mjs', '--only=engines', '--json'],
        failingStdout('EPIPE'),
        runnerCopy('>=1.0.0'),
      );
      expect(gone.stderr).toContain('Pipeline passed');
      expect(gone.stderr).not.toContain('EPIPE');
      expect(gone.status).toBe(0);
    });
  });
});
