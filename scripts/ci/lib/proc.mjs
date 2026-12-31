/**
 * Process helpers for the local pipeline.
 *
 * Two Windows facts shape every function here:
 *
 *   1. `npm`/`npx` are `.cmd` shims. Since the fix for CVE-2024-27980, Node
 *      refuses to spawn a `.cmd` without `shell: true` (it throws EINVAL), so
 *      npm has to go through a shell on win32 — and only on win32, because a
 *      POSIX shell would brace-expand glob arguments (`*.{ts,tsx}`) before the
 *      tool ever sees them.
 *   2. Real executables (`docker`, `git`, `node`) spawn fine without a shell on
 *      every platform, and skipping the shell keeps their arguments verbatim.
 *
 * Hence the split: `runNpm` vs `runExe`/`captureExe`. Nothing here interpolates
 * user input into a command line, so there is no injection surface. On the
 * `shell: true` (win32 npm) path the args are pre-joined into the command string
 * by `resolveSpawn` (to sidestep Node 24's DEP0190), which is safe only while
 * every argument stays a trusted, space-free literal — `assertShellSafeArgs`
 * enforces exactly that.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createWriteStream } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const isWindows = process.platform === 'win32';

/** Repository root, resolved from this file rather than from `process.cwd()`. */
export const repoRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
);

/**
 * Characters that a `cmd.exe` command line would re-interpret (metacharacters)
 * or that would silently re-tokenise a pre-joined argument (whitespace).
 */
const SHELL_UNSAFE = /[\s"&|<>^%()]/;

/**
 * Throws if any argument cannot be safely folded into a single shell command
 * string. See `resolveSpawn` for why this invariant is load-bearing.
 */
export function assertShellSafeArgs(args) {
  for (const arg of args) {
    if (SHELL_UNSAFE.test(arg)) {
      throw new Error(
        `proc: refusing to shell-join unsafe argument ${JSON.stringify(arg)} — ` +
          'pipeline arguments must be trusted, space-free, metacharacter-free literals',
      );
    }
  }
}

/**
 * Resolves the exact `(command, args)` pair handed to `spawn`.
 *
 * DEP0190: Node 24 warns — and internally concatenates the args WITHOUT escaping
 * (space-separated only) — when an args array is combined with `shell: true`.
 * The shell path therefore pre-joins the arguments into the command string here
 * and hands `spawn` an EMPTY args array. That is byte-for-byte the command line
 * Node would have built internally, minus the deprecation warning (the warning's
 * trigger is `shell && args.length > 0`, which an empty array no longer meets).
 *
 * The non-shell path (POSIX npm and every `runExe`) keeps its args verbatim,
 * preserving both the no-brace-expansion behaviour documented at the top of this
 * file and `runExe`'s verbatim-argument contract.
 *
 * The join is lossless ONLY because every argument the pipeline passes is a
 * trusted, space-free, metacharacter-free literal (see the GATES array in
 * `local-ci.mjs`). `assertShellSafeArgs` enforces that invariant so a future
 * argument with a space or a `cmd.exe` metacharacter fails loudly here instead
 * of being silently re-tokenised — or silently reopening the very injection
 * surface DEP0190 exists to flag, now with no warning to catch it.
 */
export function resolveSpawn(command, args, shell) {
  if (shell && args.length > 0) {
    assertShellSafeArgs(args);
    return { command: [command, ...args].join(' '), args: [] };
  }
  return { command, args };
}

/**
 * The exit code a child gets when it blows its wall-clock deadline.
 *
 * 124 is what `timeout(1)` reports, so it reads correctly in a transcript, and
 * it is outside the range any tool here returns on its own — which is what lets
 * a caller tell "this hung" apart from "this failed".
 */
export const TIMEOUT_EXIT = 124;

/** Strips ANSI so a transcript on disk is text a parser can read. */
const ANSI_PATTERN = new RegExp(`${String.fromCharCode(27)}\\[[0-?]*[ -/]*[@-~]`, 'g');

/**
 * Runs a command, streaming stdout/stderr straight to the terminal.
 *
 * With `logFile` set it TEES instead: the child's output still reaches the
 * terminal (or `sink`, which the pipeline points at stderr in `--json` mode so
 * stdout carries nothing but the JSON document), and a colour-stripped copy is
 * written to the file — that copy is the gate's report artifact.
 *
 * Teeing costs the child its TTY, which is why `FORCE_COLOR` is set when the
 * destination IS a terminal: without it every tool here (vitest, eslint,
 * prettier, playwright) would drop colour the moment the pipeline started
 * recording, and a developer would pay for the report in readability.
 *
 * `timeoutMs` puts a wall-clock deadline on the child. A gate whose subject can
 * HANG — a parser fed an attacker-chosen file, a drill waiting on a container —
 * cannot detect that with an exit code, because a wedged process produces none.
 * On expiry the child is killed and the promise resolves with
 * {@link TIMEOUT_EXIT}, which is a FAILURE and never a skip: `SIGKILL` rather
 * than `SIGTERM` because the thing being killed is by definition not responding,
 * and a terminate that is politely ignored leaves the gate hung after all.
 *
 * `cwd` defaults to the repository root, which is what every gate wants: the
 * pipeline's own location, not whatever directory the developer happened to be
 * standing in. The one caller that overrides it is the clean room, which runs
 * the whole gauntlet inside a temporary worktree — a gate that could only ever
 * measure THIS checkout could not distrust it.
 *
 * @returns {Promise<number>} the exit code (127 when the binary is missing, 124
 *   when the deadline expired)
 */
function stream(command, args, { shell = false, env = {}, logFile, sink, timeoutMs, cwd } = {}) {
  return new Promise((resolve) => {
    const spawnTarget = resolveSpawn(command, args, shell);
    const out = sink ?? process.stdout;
    const teeing = Boolean(logFile);
    const colorful = teeing && out.isTTY === true && !process.env['NO_COLOR'];

    const child = spawn(spawnTarget.command, spawnTarget.args, {
      cwd: cwd ?? repoRoot,
      stdio: teeing ? ['inherit', 'pipe', 'pipe'] : 'inherit',
      shell,
      env: {
        ...process.env,
        ...(colorful ? { FORCE_COLOR: '1' } : {}),
        ...env,
      },
    });

    const log = teeing ? createWriteStream(logFile) : null;
    if (teeing) {
      for (const source of [child.stdout, child.stderr]) {
        source?.on('data', (chunk) => {
          out.write(chunk);
          log?.write(chunk.toString('utf8').replace(ANSI_PATTERN, ''));
        });
      }
    }

    let settled = false;
    /** @type {NodeJS.Timeout | undefined} */
    let deadline;
    const finish = (code) => {
      if (settled) return;
      settled = true;
      if (deadline) clearTimeout(deadline);
      // Close the transcript before resolving: the caller checks immediately
      // afterwards that the report exists, and an unflushed stream would make a
      // gate that ran look like a gate that wrote nothing.
      if (log)
        log.end(() => {
          resolve(code);
        });
      else resolve(code);
    };

    child.on('error', () => {
      finish(127);
    });
    child.on('close', (code, signal) => {
      // A signal-terminated child (Ctrl-C) reports code === null.
      finish(code ?? (signal ? 130 : 1));
    });

    if (typeof timeoutMs === 'number' && timeoutMs > 0) {
      deadline = setTimeout(() => {
        child.kill('SIGKILL');
        // Resolved here rather than waiting for `close`, because a child that
        // ignored the kill (an unkillable descendant holding the pipe open) would
        // otherwise leave the gate hung on the very deadline meant to end it.
        finish(TIMEOUT_EXIT);
      }, timeoutMs);
      // The timer must not keep the runner alive on its own: every other gate
      // exits as soon as its child does.
      deadline.unref?.();
    }
  });
}

/** Runs an npm script. Goes through cmd.exe on Windows; never on POSIX. */
export function runNpm(args, options = {}) {
  return stream('npm', args, { ...options, shell: isWindows });
}

/** Runs a real executable (docker, git, node) with its arguments passed verbatim. */
export function runExe(command, args, options = {}) {
  return stream(command, args, { ...options, shell: false });
}

/**
 * Runs an executable and captures its output instead of streaming it.
 *
 * @returns {{ status: number, stdout: string, stderr: string, ok: boolean }}
 */
export function captureExe(command, args, { env = {}, input } = {}) {
  const result = spawnSync(command, args, {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, ...env },
    ...(input === undefined ? {} : { input }),
  });
  const status = result.error ? 127 : (result.status ?? 1);
  return {
    status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? (result.error ? result.error.message : ''),
    ok: status === 0,
  };
}

/**
 * Runs an npm script and captures its output.
 *
 * The npm counterpart to `captureExe`, and it exists for the same reason the
 * `runNpm`/`runExe` split does: npm is a `.cmd` shim on Windows and cannot be
 * spawned without a shell there. Gates use it to invoke a CLI-only tool through
 * the npm script that names it, so package.json stays the one place a tool's
 * invocation is declared — a gate that spawned `node_modules/.bin/<tool>`
 * directly would make that dependency look unused to the `deadcode` gate, which
 * can only see imports and scripts.
 *
 * @returns {{ status: number, stdout: string, stderr: string, ok: boolean }}
 */
export function captureNpm(args, { env = {} } = {}) {
  const spawnTarget = resolveSpawn('npm', args, isWindows);
  const result = spawnSync(spawnTarget.command, spawnTarget.args, {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    shell: isWindows,
    env: { ...process.env, ...env },
  });
  const status = result.error ? 127 : (result.status ?? 1);
  return {
    status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? (result.error ? result.error.message : ''),
    ok: status === 0,
  };
}

/** True when `command --version` (or the given probe args) succeeds. */
export function hasExe(command, probeArgs = ['--version']) {
  return captureExe(command, probeArgs).ok;
}

/**
 * Exits with `code` once everything already written to stdout and stderr has
 * been handed over.
 *
 * `process.exit()` drops what a pipe has not taken yet, and says nothing: the
 * reader gets the first part of a document and the exit code of a complete one.
 * A pipe takes 64 KB at once on a quiet Linux machine, but only 4 or 8 KB once
 * the account holds many of them, and the gate table is longer than that.
 *
 * A reader that has gone (`--list | head -1`) is the end of the output, not an
 * error. A write still pending here that fails for any other reason is thrown, so
 * that `code` cannot report a success. Under `> file` that is a disk with no room
 * at all: when one fills up during a write, Node takes the part that fitted for
 * the whole.
 */
export async function exitAfterOutput(code) {
  await Promise.all(
    [process.stdout, process.stderr].map(
      (stream) =>
        new Promise((resolve, reject) => {
          const settle = (error) => {
            if (error && error.code !== 'EPIPE') reject(error);
            else resolve();
          };
          stream.once('error', settle);
          stream.write('', settle);
        }),
    ),
  );
  process.exit(code);
}
