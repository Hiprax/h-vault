#!/usr/bin/env node
/**
 * Secret scanner — the single source of truth for both git hooks and both gates.
 *
 *   pre-commit:   secret-scan.mjs --staged           the bytes this commit will contain
 *   audit:secrets (T0): secret-scan.mjs --report     every tracked AND untracked-not-ignored file
 *   audit:secrets:full (T1): --all --history --report  the above, plus every blob in git history
 *
 * The three modes share one pattern list, so they can never drift apart, and they
 * answer three different questions.
 *
 * The working-tree pass is the one a staged-only scan cannot replace: a secret
 * that slipped in before the hook existed, or that was committed with the hook
 * bypassed (see "Escape hatches" in CONTRIBUTING.md), is invisible to it forever
 * after — and so is every file that has not been staged yet, which is why the
 * enumeration includes untracked-not-ignored files rather than the index alone.
 *
 * The history pass answers a question with a different remedy. A secret in
 * history is ALREADY COMPROMISED: it is in every clone and every fork, and no
 * later commit takes it back. Rotate the credential; a history rewrite is
 * optional cleanup afterwards, never the fix.
 *
 * Ignored files are never read, so an untracked `.env` holding real credentials
 * is not a finding — it is the intended way to hold them.
 *
 * Text is read whatever its size. A binary file is not, and every one is named, in
 * the output and in the report, so that "no secrets" never covers a file nobody
 * looked at. The paths in `EXCLUDED` below are not read either, in any of the modes.
 * What a matching line holds is never printed or stored, only where it is: this
 * output ends up in logs, scrollback and pasted issues.
 *
 * A line holding `secret-scan:allow` is skipped, for the rare true negative.
 */
import { spawnSync } from 'node:child_process';
import { lstatSync, readFileSync, readlinkSync } from 'node:fs';
import path from 'node:path';
import { captureExe, repoRoot } from './lib/proc.mjs';
import { writeJsonReport } from './lib/reports.mjs';
import { evaluateDenominator } from './lib/scan-denominator.mjs';
import { color, symbol } from './lib/ui.mjs';

/** What one git call may hand over. Past it the child is killed, which is a failure here. */
const MAX_GIT_OUTPUT_BYTES = 1024 * 1024 * 1024;
const ALLOW_MARKER = 'secret-scan:allow';

/**
 * High-signal patterns first: a provider-shaped credential is a finding on its
 * own. The generic assignment rule is last and deliberately the narrowest one —
 * it is the rule that produces false positives, so it demands a quoted value of
 * real length and rejects anything that looks like a placeholder.
 */
const RULES = [
  { id: 'private-key', re: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { id: 'aws-access-key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'aws-secret', re: /\baws_secret_access_key\s*[=:]\s*['"]?[A-Za-z0-9/+=]{40}/i },
  { id: 'github-token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  // Fine-grained PATs are a separate prefix from the classic gh*_ tokens above.
  { id: 'github-fine-grained-pat', re: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  { id: 'npm-token', re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { id: 'slack-token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  // Both Stripe live secret prefixes: `sk_live_` (secret) and `rk_live_` (restricted).
  { id: 'stripe-live-key', re: /\b[sr]k_live_[0-9a-zA-Z]{16,}\b/ },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  {
    id: 'hardcoded-credential',
    // The key list is deliberately NOT just "secret". This is a secret manager:
    // `secret` is one of its five vault item types, so `secret: 'bg-red-100 ...'`
    // in a Tailwind class map is ordinary domain code. A rule that fires on the
    // bare word is a rule that gets switched off within a week — so only
    // unambiguous credential identifiers qualify.
    re: /\b(?:password|passwd|client[_-]?secret|secret[_-]?key|private[_-]?key|api[_-]?key|access[_-]?token|auth[_-]?token|jwt[_-]?secret|session[_-]?secret)\s*[:=]\s*['"]([^'"]{8,})['"]/i,
    isSpurious: (value) =>
      // Config templates, fixtures and docs describe credentials; they do not carry them.
      /^(?:\$|<|\{|%|\.\.\.)|(?:change[_-]?me|your[_-]|example|placeholder|dummy|sample|redacted|xxx+|\*{3,}|test|dev-|fake|noop|none|null|undefined)/i.test(
        value,
      ) ||
      // No credential contains a space. A phrase does — CSS class lists, prose,
      // and template copy all land here.
      /\s/.test(value),
  },
];

/**
 * Paths whose whole job is to contain credential-shaped strings. Each entry is
 * a liability, so each one is here because the alternative is a scanner nobody
 * can leave switched on.
 */
const EXCLUDED = [
  /(^|\/)\.env\.example$/,
  /(^|\/)tests?\//,
  /(^|\/)__tests__\//,
  /(^|\/)e2e\//, // Playwright fixtures register accounts with literal passwords.
  /\.test\.(?:ts|tsx|js|mjs|cjs)$/,
  /\.spec\.(?:ts|tsx|js|mjs|cjs)$/,
  /(^|\/)README\.md$/,
  /(^|\/)CONTRIBUTING\.md$/,
  /(^|\/)SECURITY\.md$/,
  /(^|\/)docker\/nginx\/.*\.example\.conf$/,
  /(^|\/)package-lock\.json$/,
  /(^|\/)scripts\/ci\/secret-scan\.mjs$/, // Contains the patterns themselves.
  /(^|\/)\.husky\//,
];

/** `file` for a line of output: a name may hold a line break, or steer a terminal. */
const shown = (file) =>
  file.replace(/\p{Cc}/gu, (char) => `\\x${char.charCodeAt(0).toString(16).padStart(2, '0')}`);

const isExcluded = (file) => EXCLUDED.some((pattern) => pattern.test(file));

/** A file with a NUL byte in its head is binary; regexing it is meaningless. */
function isBinary(buffer) {
  return buffer.subarray(0, 8192).includes(0);
}

const staged = process.argv.includes('--staged');
// `--history` adds every blob in every reachable commit. `--all` is accepted as
// its companion and is what the whole-tree scan is already doing, so it changes
// nothing on its own; both are spelled out in the T1 command because the pair is
// what a reader expects "the full scan" to say.
const withHistory = process.argv.includes('--history');
// `--report` writes the findings to `.testfortress/reports/` as well as printing
// them: `secrets.json` for the working-tree scan, `secrets-full.json` when
// history is included. Two names on purpose — one report shared by two
// registered tasks means the second run silently overwrites the first's
// evidence. The pre-commit hook passes neither, since a hook run is about one
// commit rather than about the tree's recorded state.
const writeReport = process.argv.includes('--report');

function filesToScan() {
  // Untracked-but-not-ignored files are IN, and that is the whole point of the
  // `--others --exclude-standard` pair: a scan of the index alone is blind to
  // every file that has not been staged yet, which on this project is most new
  // work (nothing here is staged until a commit is actually being made). The
  // same enumeration backs the integrity scanner, for the same reason. Ignored
  // files stay out, so an untracked `.env` holding real credentials is still not
  // a finding — that is the intended way to hold them.
  //
  // `-z`: without it git QUOTES a name that is not ASCII, and a file by the quoted
  // name does not exist. `--no-renames` and `d`: every staged file that is not a
  // deletion, however git would describe the change.
  const args = staged
    ? ['diff', '--cached', '--name-only', '--no-renames', '--diff-filter=d', '-z']
    : ['ls-files', '--cached', '--others', '--exclude-standard', '-z'];

  const result = captureExe('git', args);
  if (!result.ok) {
    console.error(`${symbol.fail} secret-scan: git ${args.join(' ')} failed`);
    process.exit(1);
  }
  const enumerated = [...new Set(result.stdout.split('\0').filter(Boolean))];
  // BOTH halves escape, because the denominator needs both. A scan that read
  // nothing because it was handed nothing is a different fact from a scan that
  // read nothing because everything it was handed was excluded, and only one of
  // those is a broken scanner. See `lib/scan-denominator.mjs`.
  return {
    files: enumerated.filter((file) => !isExcluded(file)),
    excluded: enumerated.filter((file) => isExcluded(file)),
  };
}

/** Ends the run. "No secrets" may not be said over a history that was not read. */
function historyNotScanned(reason) {
  nameSkippedBinaries();
  console.error(`${symbol.fail} secret-scan: history was NOT scanned: ${reason}`);
  process.exit(1);
}

/**
 * Every blob in every reachable commit, as `{ oid, file, content }`.
 *
 * A secret that reached history is ALREADY COMPROMISED: it is in every clone and
 * every fork, and deleting the file in a later commit removes nothing. The
 * remedy is rotation — revoke the credential — and only then, optionally, a
 * history rewrite. That is why this is a separate, slower task rather than
 * something the fast gate does: its finding asks for a different action.
 *
 * Objects are read in ONE `git cat-file --batch` pass with a Buffer pipe. A
 * per-object `git show` would be thousands of processes, and a utf8 pipe would
 * corrupt binary blobs before `isBinary` ever got to reject them.
 */
function historyBlobs() {
  // A GIT FAILURE IS A FAILURE, NOT AN EMPTY HISTORY. Going on with nothing would
  // print "no secrets found" over a scan that never happened — a killed child
  // (maxBuffer), a corrupt pack, a broken git. The genuinely-empty case needs no
  // special handling: git exits 0 with empty output in a repository with no commits
  // (verified), and the `wanted.size === 0` return below covers it.
  const read = (args, input) => {
    const result = spawnSync('git', args, {
      cwd: repoRoot,
      input,
      maxBuffer: MAX_GIT_OUTPUT_BYTES,
    });
    if (result.status === 0) return result.stdout;
    return historyNotScanned(
      `git ${args[0]} failed (status ${String(result.status)}): ` +
        String(result.error?.message ?? result.stderr).slice(0, 300),
    );
  };

  /** oid -> a non-excluded path it was stored at. */
  const wanted = new Map();
  const want = (oid, file) => {
    if (!isExcluded(file) && !wanted.has(oid)) wanted.set(oid, file);
  };
  for (const line of read(['rev-list', '--objects', '--all']).toString('utf8').split('\n')) {
    const separator = line.indexOf(' ');
    if (separator < 0) continue; // a commit: no path, no content to scan
    // Without a path: the root tree of a commit, or what a tag points to directly.
    want(line.slice(0, separator), line.slice(separator + 1).trim() || '(no path)');
  }
  // That names every object once, by ONE of its paths. If it is an excluded one, the
  // blob may still have had another, so every path of every change is asked as well.
  // The options that a git configuration could change are all spelled out.
  const changes = ['log', '--all', '--root', '--raw', '--no-renames', '--no-abbrev'];
  changes.push('--diff-merges=separate', '--no-show-signature', '--format=', '-z');
  const fields = read(changes).toString('utf8').split('\0');
  // In pairs, `:<mode> <mode> <oid> <oid> <status>` and the path, which may look like
  // the former. One empty field is left after the last pair.
  for (let index = 0; index + 1 < fields.length; index += 2) {
    const record = /^\s*:\d+ (\d+) [0-9a-f]+ ([0-9a-f]+) ([A-Z])$/.exec(fields[index]);
    if (!record) historyNotScanned('git log answered with something that is not a change');
    const [, mode, oid, status] = record;
    // Nothing is left of a deletion, and a submodule's object is in another repository.
    if (status !== 'D' && mode !== '160000') want(oid, fields[index + 1]);
  }
  if (wanted.size === 0) return [];

  const buffer = read(['cat-file', '--batch'], `${[...wanted.keys()].join('\n')}\n`);
  const out = [];
  let position = 0;
  while (position < buffer.length) {
    const newline = buffer.indexOf(0x0a, position);
    if (newline < 0) break;
    const [oid, type, size] = buffer.subarray(position, newline).toString('utf8').split(' ');
    // `<oid> missing`: listed, and git cannot give it, which a corrupt object is too.
    if (size === undefined) {
      historyNotScanned(`git has no readable object ${oid} (${shown(wanted.get(oid))})`);
    }
    if (type !== 'blob') {
      // A tree: not scannable text.
      position = newline + 1 + Number(size) + 1;
      continue;
    }
    const start = newline + 1;
    const end = start + Number(size);
    out.push({ oid, file: wanted.get(oid), content: buffer.subarray(start, end) });
    position = end + 1;
  }
  return out;
}

/**
 * Reads what will actually be scanned: the bytes, or `null` for a file that is no
 * longer there. THROWS when it is there and cannot be read.
 *
 * In --staged mode this is the STAGED blob, not the file on disk. With partial
 * staging (`git add -p`) the two differ, and reading the working tree would both
 * miss a secret that was staged then edited out, and falsely flag one that exists
 * only in the unstaged remainder — the hook must judge exactly the bytes the commit
 * will contain. `cat-file` rather than `show`, which may convert what it prints, and
 * `:0:`, so that no file name can be taken for git's own syntax.
 */
function readContent(file) {
  if (staged) {
    const result = spawnSync('git', ['cat-file', 'blob', `:0:${file}`], {
      cwd: repoRoot,
      maxBuffer: MAX_GIT_OUTPUT_BYTES,
    });
    if (result.status !== 0) {
      throw new Error(String(result.error?.message ?? result.stderr).trim());
    }
    return result.stdout;
  }
  const onDisk = path.join(repoRoot, file);
  try {
    // A link is what git stores for it, the path it points to. Following it would read
    // a file that is ignored, or fail on a directory.
    if (lstatSync(onDisk).isSymbolicLink()) return Buffer.from(readlinkSync(onDisk));
    return readFileSync(onDisk);
  } catch (error) {
    // Deleted but still in the index, or gone since git listed it (a rebase, a
    // rebuild): there is nothing to scan. A name that is not UTF-8 did not survive
    // the decoding, so that no file has it says nothing.
    const isGone = error.code === 'ENOENT' || error.code === 'ENOTDIR';
    if (isGone && !file.includes('\uFFFD')) return null;
    throw error;
  }
}

const findings = [];

/**
 * Whether `line` holds anything `rule` is about. EVERY match is judged, not the first:
 * a bundle is one line, and a placeholder at its start says nothing about the rest.
 */
function matches(rule, line) {
  if (!rule.re.test(line)) return false;
  if (!rule.isSpurious) return true;
  const every = line.matchAll(new RegExp(rule.re, `${rule.re.flags}g`));
  return every.some((match) => !rule.isSpurious(match[1] ?? ''));
}

/** Every binary that was met and therefore not scanned, by the same origin. */
const binaries = [];
/** Files that are there and could not be read. */
const unreadable = [];

/**
 * Scans one blob's text, appending any finding with the origin the caller names.
 * Answers whether it was scanned: a binary is recorded instead.
 */
function scanBuffer(buffer, origin) {
  if (isBinary(buffer)) {
    binaries.push(origin);
    return false;
  }

  let line = 0;
  for (let start = 0; start < buffer.length;) {
    const lineBreak = buffer.indexOf(0x0a, start);
    const end = lineBreak < 0 ? buffer.length : lineBreak;
    const text = buffer.toString('utf8', start, end);
    start = end + 1;
    line += 1;
    if (text.includes(ALLOW_MARKER)) continue;

    // Where it is, and nothing of what the line holds: the scanner's own output would
    // become the next place the secret leaks (a log, a pasted issue).
    const rule = RULES.find((candidate) => matches(candidate, text));
    if (rule) findings.push({ ...origin, line, rule: rule.id });
  }
  return true;
}

/**
 * The DENOMINATOR, recorded and floored.
 *
 * A finding count is meaningless without it: one over-broad `EXCLUDED` pattern,
 * or a `git ls-files` that returns nothing, and the gate is green having read no
 * bytes at all. Zero scanned files is therefore a failure — but "zero scanned"
 * has several causes and not all of them are that failure, so the verdict is
 * `lib/scan-denominator.mjs`'s to give rather than a bare `=== 0`. The counts go
 * into the report so a later run can be compared with this one. A file is counted
 * once its text was scanned, never because it was opened.
 */
let filesScanned = 0;
let bytesScanned = 0;

const enumeration = filesToScan();

for (const file of enumeration.files) {
  try {
    const buffer = readContent(file);
    if (buffer === null || !scanBuffer(buffer, { file, where: 'working-tree' })) continue;
    filesScanned++;
    bytesScanned += buffer.length;
  } catch (error) {
    unreadable.push(`${file}: ${error.message}`);
  }
}

if (unreadable.length > 0) {
  nameSkippedBinaries();
  console.error(
    `${symbol.fail} secret-scan: ${String(unreadable.length)} file(s) could not be read, so ` +
      `nobody knows what they hold:`,
  );
  for (const reason of unreadable) console.error(`    ${shown(reason)}`);
  process.exit(1);
}

const denominator = evaluateDenominator({
  staged,
  enumerated: enumeration.files.length + enumeration.excluded.length,
  excluded: enumeration.excluded.map(shown),
  binary: binaries.map((binary) => binary.file),
  scanned: filesScanned,
});

/** Says which files the verdict does not cover, whatever the verdict is. */
function nameSkippedBinaries() {
  if (binaries.length === 0) return;
  console.log(`${symbol.skip} secret-scan: ${String(binaries.length)} binary file(s) not scanned:`);
  for (const { file, object } of binaries) {
    console.log(
      `    ${shown(file)}${object === undefined ? '' : color.gray(` (history ${object})`)}`,
    );
  }
}

if (!denominator.ok) {
  nameSkippedBinaries();
  console.error(`${symbol.fail} secret-scan: ${denominator.message}`);
  process.exit(1);
}

let blobsScanned = 0;
if (withHistory) {
  for (const blob of historyBlobs()) {
    const origin = { file: blob.file, where: 'history', object: blob.oid };
    if (scanBuffer(blob.content, origin)) blobsScanned++;
  }
}

/** The commits a historical blob is reachable from, so rotation has a date to work with. */
function commitsHolding(oid) {
  const result = captureExe('git', [
    'log',
    '--all',
    '--format=%h %ad',
    '--date=short',
    `--find-object=${oid}`,
  ]);
  return result.ok ? result.stdout.trim().split('\n').filter(Boolean).slice(0, 5) : [];
}

for (const finding of findings) {
  if (finding.where === 'history') finding.commits = commitsHolding(finding.object);
}

if (writeReport) {
  writeJsonReport(withHistory ? 'secrets-full.json' : 'secrets.json', {
    scannedAt: new Date().toISOString(),
    mode: staged ? 'staged' : withHistory ? 'tree+history' : 'tree',
    // What was actually read. "0 findings" over 0 files is not a clean tree.
    filesEnumerated: enumeration.files.length + enumeration.excluded.length,
    filesExcluded: enumeration.excluded.length,
    filesScanned,
    bytesScanned,
    blobsScanned: withHistory ? blobsScanned : undefined,
    binariesSkipped: binaries,
    rules: RULES.map((rule) => rule.id),
    findings,
  });
}

nameSkippedBinaries();

if (findings.length > 0) {
  console.error(color.red(`\n${symbol.fail} Possible secrets detected:\n`));
  for (const finding of findings) {
    const where =
      finding.where === 'history' ? ` ${color.gray(`(history ${finding.object})`)}` : '';
    console.error(
      `  ${color.cyan(`${shown(finding.file)}:${String(finding.line)}`)}  ${color.yellow(`[${finding.rule}]`)}${where}`,
    );
    for (const commit of finding.commits ?? []) console.error(`      ${color.gray(commit)}`);
  }
  console.error(
    color.gray(
      `\n  Remove the secret, or append "${ALLOW_MARKER}" to the line if it is genuinely not one.`,
    ),
  );
  if (findings.some((finding) => finding.where === 'history')) {
    console.error(
      color.gray(
        '  A finding in HISTORY is already compromised: it is in every clone and every fork, and\n' +
          '  no later commit takes it back. ROTATE the credential first; rewriting history is\n' +
          '  optional cleanup afterwards, never the fix.\n',
      ),
    );
  }
  process.exit(1);
}

console.log(
  color.green(
    `${symbol.pass} secret-scan: ${denominator.message}` +
      (withHistory ? ` + ${String(blobsScanned)} historical blob(s)` : ''),
  ),
);
