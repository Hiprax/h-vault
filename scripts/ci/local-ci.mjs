#!/usr/bin/env node
/**
 * The pipeline. It runs on this machine, before `git push`, instead of on a
 * hosted runner after it.
 *
 * Every gate below is one job or step from the GitHub Actions workflow this
 * replaced, and each carries a `ci:` note naming what it stands in for — so the
 * next person can see at a glance that nothing was quietly dropped when the
 * workflow was deleted. Two gates (`secrets`, `format`) have no CI ancestor at
 * all; they are cheap, they catch things the old pipeline did not, and running
 * locally is what made them affordable.
 *
 *   npm run ci                      run everything (this is what pre-push runs)
 *   npm run ci -- --list            show the gates and what each replaces
 *   npm run ci -- --only=lint,test  run a subset
 *   npm run ci -- --bail            stop at the first failure
 *
 * Three escape hatches exist, and they are documented in CONTRIBUTING.md under
 * "Escape hatches" rather than here. That is deliberate: this file DEFINES the
 * gates, and a ready-to-paste bypass command sitting in it is indistinguishable
 * — to a reader and to the integrity scan alike — from a gate documenting how to
 * defeat itself. The hatches themselves are unchanged; only the copy moved.
 *
 * A gate exits 78 to report itself SKIPPED rather than passed — used when the
 * tooling it needs is genuinely absent (see sast-gate.mjs). A skip is always
 * printed in the summary; the one thing this runner will not do is quietly
 * pretend a check ran.
 *
 * ---------------------------------------------------------------------------
 * Tiers, aggregation, reports
 * ---------------------------------------------------------------------------
 *
 *   npm run verify:fast             T0 only — 90 s, met on an idle machine only
 *   npm run ci                      T0 + T1 — the whole push gate
 *   npm run verify:full             T0 + T1 + T2 — before a release
 *
 * Every gate carries a `tier`, and the same tier is declared for the same task
 * in `.testfortress/verify.json`. The two are cross-checked on every run and a
 * disagreement is a hard "could not run": a manifest that has stopped describing
 * reality is worse than none, because everything reading it still believes it.
 *
 * The runner AGGREGATES by default: every selected gate runs, every failure is
 * reported, and only then does it exit non-zero. Stopping at the first failure
 * costs a round trip per failure. `--bail` restores fail-fast. A gate whose
 * `dependsOn` gate failed is reported SKIPPED rather than run, because a broken
 * build cannot teach anyone anything new by also failing the type-check, the
 * tests and six minutes of E2E.
 *
 * Exit codes are a contract, not decoration:
 *
 *   0   every selected gate passed (or legitimately skipped)
 *   1   at least one gate FAILED — the code is broken
 *   2   no gate failed, but at least one COULD NOT RUN (missing prerequisite,
 *       manifest drift, an unknown gate id, a gate that passed without writing
 *       the report it declares). The verdict is unknown, which is a different
 *       problem from a known-bad one, and an agent must be able to tell them
 *       apart.
 *
 *   npm run ci -- --json            one JSON document on stdout, nothing else
 *
 * Note that `npm run` prints its own two-line banner to stdout before the script
 * starts, so a machine consumer wants `npm run --silent ci -- --json`, or
 * `node scripts/ci/local-ci.mjs --json`, or simply
 * `.testfortress/reports/summary.json`, which every run writes regardless.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { runNpm, runExe, repoRoot, hasExe, exitAfterOutput } from './lib/proc.mjs';
import {
  color,
  symbol,
  heading,
  stepStart,
  note,
  warn,
  summary,
  formatDuration,
} from './lib/ui.mjs';
import {
  TIER_SELECTOR,
  blockingDependency,
  resolveExitCode,
  resolveTiers,
  selectGates,
  tierBudgetSeconds,
} from './lib/tiers.mjs';
import {
  MANIFEST_REL,
  clearReports,
  ensureReportDir,
  loadManifest,
  missingReports,
  reportList,
  reportPath,
  validateManifest,
  writeJsonReport,
} from './lib/reports.mjs';

const SKIP_EXIT = 78;
const EXIT_FAILED = 1;
const EXIT_CANNOT_RUN = 2;

const pkg = JSON.parse(readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));

/**
 * Enforces the Node floor the project actually supports.
 *
 * This is what remains of the old Node 22 + 24 CI matrix. The matrix itself is
 * not reproduced: the repo pins Node 24 (.nvmrc, `node:24-alpine3.25` in every
 * production image), and `engines.node` was tightened to `>=24` to match — so the
 * old 22 leg tested a runtime nothing here ships on, and standing a second
 * toolchain up on every push would cost more than it defends. Enforcing `engines`
 * keeps the floor honest.
 *
 * It returns its transcript as well as its exit code: this gate runs in-process,
 * so there is no child output to tee, and without the transcript it would be the
 * one gate that declares a report it cannot write.
 */
function checkEngines() {
  const lines = [];
  const record = (text, render) => {
    lines.push(text);
    render(text);
  };

  const range = pkg.engines?.node ?? '';
  const required = /^>=\s*(\d+)\.(\d+)\.(\d+)$/.exec(range);
  if (!required) {
    record(`cannot interpret engines.node (${range}) — skipping the version check`, warn);
    return { code: 0, output: lines.join('\n') };
  }

  const current = process.versions.node.split('.').map(Number);
  const floor = [Number(required[1]), Number(required[2]), Number(required[3])];
  const below =
    current[0] < floor[0] ||
    (current[0] === floor[0] && current[1] < floor[1]) ||
    (current[0] === floor[0] && current[1] === floor[1] && current[2] < floor[2]);

  if (below) {
    const message = `Node ${process.versions.node} is below the required ${range}`;
    lines.push(message);
    console.error(color.red(`      ${message}`));
    return { code: 1, output: lines.join('\n') };
  }
  record(`Node ${process.versions.node} satisfies ${range}`, note);

  try {
    const pinned = readFileSync(path.join(repoRoot, '.nvmrc'), 'utf8').trim();
    if (pinned && Number(pinned.split('.')[0]) !== current[0]) {
      record(
        `.nvmrc pins Node ${pinned}, you are on ${process.versions.node} — production images use Node ${pinned}`,
        warn,
      );
    }
  } catch {
    // No .nvmrc is not an error.
  }
  return { code: 0, output: lines.join('\n') };
}

/**
 * Prerequisites a gate needs from the WORLD rather than from the code.
 *
 * Declared per gate and checked immediately before it runs, so the runner can
 * say "docker is not on PATH" instead of letting the gate fail with a connection
 * error that reads like a code bug — the failure mode that gets a gate deleted.
 */
const PREREQUISITES = {
  docker: {
    label: 'the docker CLI',
    ok: () => hasExe('docker', ['version', '--format', '{{.Client.Version}}']),
    fix: 'start Docker — or, if you cannot, see "Escape hatches" in CONTRIBUTING.md',
  },
  // Two external linters, each declared rather than probed inside its gate: a
  // configuration gate that quietly passed because the binary was absent would be
  // indistinguishable from one that checked and found nothing, and "could not
  // run" (exit 2) is the honest verdict for a tool that is not there.
  actionlint: {
    label: 'the actionlint binary',
    ok: () => hasExe('actionlint', ['-version']),
    fix: 'install actionlint — https://github.com/rhysd/actionlint/releases',
  },
  hadolint: {
    label: 'the hadolint binary',
    ok: () => hasExe('hadolint', ['--version']),
    fix: 'install hadolint — https://github.com/hadolint/hadolint/releases',
  },
  // The breaking-change comparison. Declared for the same reason as the two
  // above: a release-policy gate that quietly passed because the differ was
  // absent would report "this change breaks nobody" having compared nothing.
  oasdiff: {
    label: 'the oasdiff binary',
    ok: () => hasExe('oasdiff', ['--version']),
    fix: 'install oasdiff — https://github.com/oasdiff/oasdiff/releases',
  },
  // Patch coverage is computed by diff-cover, and a coverage gate that quietly
  // passed because the tool was absent would be worse than no gate at all: it
  // would report "every changed line is covered" having looked at none of them.
  'diff-cover': {
    label: 'the diff-cover binary',
    ok: () => hasExe('diff-cover'),
    fix: 'install diff-cover 10.4.1, the version release.yml pins — uv tool install diff-cover==10.4.1 (or a venv from scripts/ci/requirements-diff-cover.txt, see CONTRIBUTING.md)',
  },
  // The two security scanners. Declared, never probed inside the gate alone and
  // never skippable: a secret scan or an advisory scan that quietly passed
  // because its scanner was absent would report "nothing found" having looked at
  // nothing, so a missing one is "could not run" (exit 2), exactly like the
  // linters above. Each hint names the version the release workflow installs,
  // because a different scanner version reports a different set of findings and
  // the counts are ratcheted.
  gitleaks: {
    label: 'the gitleaks binary',
    ok: () => hasExe('gitleaks', ['version']),
    fix: 'install gitleaks 8.30.1, the version release.yml pins — https://github.com/gitleaks/gitleaks/releases (gitleaks_8.30.1_linux_x64.tar.gz)',
  },
  'osv-scanner': {
    label: 'the osv-scanner binary',
    ok: () => hasExe('osv-scanner', ['--version']),
    fix: 'install osv-scanner 2.8.1, the version release.yml pins — https://github.com/google/osv-scanner/releases (osv-scanner_linux_amd64)',
  },
  'build:shared': {
    label: 'a built @hvault/shared (packages/shared/dist)',
    ok: () => {
      try {
        readFileSync(path.join(repoRoot, 'packages', 'shared', 'dist', 'index.d.ts'));
        return true;
      } catch {
        return false;
      }
    },
    // T0 deliberately excludes `build` (18 s against a 90 s budget the tier
    // meets only on an idle machine — see `lib/tiers.mjs` for the measured
    // bimodal figure), so verify:fast consumes the shared build rather than
    // producing it. `npm run ci` runs the build gate first and satisfies this on
    // its own.
    fix: 'npm run build:shared',
  },
  // The smoke gate runs the EMITTED JavaScript, so it needs both halves of the
  // artifact on disk — the server's `dist/` and the client bundle it serves as
  // its SPA shell. Declared rather than probed inside the gate, so a missing
  // build reads as "could not run" instead of as a broken artifact.
  'build:server': {
    label: 'a built server (packages/server/dist/server.js)',
    ok: () => existsSync(path.join(repoRoot, 'packages', 'server', 'dist', 'server.js')),
    fix: 'npm run build',
  },
  'build:client': {
    label: 'a built client bundle (packages/client/dist/index.html)',
    ok: () => existsSync(path.join(repoRoot, 'packages', 'client', 'dist', 'index.html')),
    fix: 'npm run build',
  },
};

// `canSkip` marks the only gate allowed to report itself SKIPPED via exit 78.
// The sentinel is honoured from that gate ALONE: if some other tool (npm,
// vitest, eslint) ever happened to exit 78 (EX_CONFIG), an unmarked gate treats
// it as the failure it is, not as a skip — so a real failure can never
// masquerade as "tooling unavailable" and let a broken push through.
//
// `task` is the canonical name this gate implements, and it is the key that ties
// the gate to its entry in `.testfortress/verify.json`. `log` is where the gate's
// transcript is teed; when a gate's declared report IS that transcript, the two
// names are the same file.
/** @type {{id: string, task: string, tier: 0|1|2, title: string, ci: string, log?: string,
 *          dependsOn?: string[], requires?: string[], canSkip?: boolean,
 *          run: (options: {logFile: string, sink: NodeJS.WritableStream}) =>
 *            Promise<number|{code: number, output: string}> | number | {code: number, output: string}}[]} */
const GATES = [
  {
    id: 'engines',
    task: 'engines',
    tier: 0,
    title: 'Node version',
    ci: 'replaces the Node 22/24 matrix floor',
    run: checkEngines,
  },
  {
    id: 'secrets',
    task: 'audit:secrets',
    tier: 0,
    title: 'Secret scan (tracked + untracked-not-ignored files)',
    ci: 'new — the old pipeline never scanned the repo',
    run: (options) => runExe(process.execPath, ['scripts/ci/secret-scan.mjs', '--report'], options),
  },
  {
    id: 'build',
    task: 'build',
    tier: 1,
    title: 'Build (shared → server → client)',
    ci: 'ci job · Build',
    run: (options) => runNpm(['run', 'build'], options),
  },
  {
    id: 'lint',
    task: 'lint',
    tier: 0,
    title: 'Lint (ESLint + eslint-plugin-security)',
    ci: 'ci job · Lint  +  sast job (static analysis baseline)',
    run: (options) => runNpm(['run', 'lint:report'], options),
  },
  {
    id: 'format',
    task: 'format:check',
    tier: 0,
    title: 'Format check (Prettier)',
    ci: 'new — pre-commit only formatted files it happened to see',
    log: 'format.log',
    run: (options) => runNpm(['run', 'format:check'], options),
  },
  {
    id: 'type-check',
    task: 'typecheck',
    tier: 0,
    title: 'Type check (all packages)',
    ci: 'ci job · Type check',
    log: 'tsc.log',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runNpm(['run', 'type-check'], options),
  },
  {
    id: 'integrity',
    task: 'audit:integrity',
    tier: 0,
    title: 'Integrity scan (markers vs the suppression ledger)',
    ci: 'new — no hosted pipeline ever checked whether a gate had been weakened',
    run: (options) => runExe(process.execPath, ['scripts/ci/integrity-scan.mjs'], options),
  },
  {
    id: 'ratchet',
    task: 'audit:ratchet',
    tier: 0,
    // Registered immediately after `integrity`, and that position in this array
    // is load-bearing rather than cosmetic: gates run in array order, the cheap
    // tier's numbers come from the report the scan has just written, and moving
    // this above `integrity` would have it read the PREVIOUS run's artifact —
    // which the ratchet would then reject as stale, correctly but confusingly.
    title: 'Ratchet (cheap fields: suppressions, fingerprints, task list)',
    ci: 'new — nothing stopped a threshold from being lowered to reach green',
    run: (options) =>
      runExe(process.execPath, ['scripts/ci/ratchet-check.mjs', '--tier', '0'], options),
  },
  {
    id: 'test',
    task: 'test:unit',
    tier: 1,
    title: 'Unit tests + coverage thresholds (shared, client)',
    ci: 'ci job · Test (the hermetic half)',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runNpm(['run', 'test:unit'], options),
  },
  {
    id: 'test-integration',
    task: 'test:integration',
    tier: 1,
    title: 'Integration tests + coverage thresholds (server, real mongod)',
    ci: 'ci job · Test (the half that spawns a database)',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runNpm(['run', 'test:integration'], options),
  },
  {
    id: 'storage',
    task: 'test:storage',
    // TIER 1, and unlike every other container-dependent gate here. The
    // reasoning is worth stating, because "it needs Docker" is the argument that
    // would otherwise park it beside `deploy` in the release tier:
    //
    //   * what it proves is a SILENT TOTAL-LOSS class. The engine stores a short
    //     middle part without complaint (measured), which moves every later
    //     segment boundary by the shortfall and makes the document permanently
    //     unopenable — and nothing announces it. The server is the only thing
    //     refusing one, so the refusal belongs on every push rather than before
    //     a release.
    //   * it is CHEAP: one 6 MiB container and a handful of API calls, measured
    //     at ~5 s end to end, against a 12-minute tier budget.
    //   * Docker was ALREADY a push-tier prerequisite — `audit:image` is Tier 1
    //     and declares it — so this adds no new requirement to a push, and a
    //     missing daemon is reported as COULD NOT RUN rather than as a failure.
    //
    // Its files run HERE and nowhere else: the base server config excludes
    // `tests/storage/**` so the ordinary suite never tries to start a container.
    // `gate-surface.test.ts` asserts every file in that directory is claimed
    // here, so a case cannot fall between the two configs and be run by neither.
    tier: 1,
    title: 'The storage port against the real engine in a container (conformance)',
    ci: 'new — no hosted job ever ran this application against a real object store',
    dependsOn: ['build'],
    requires: ['docker', 'build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/storage-gate.mjs'], options),
  },
  {
    id: 'security',
    task: 'test:security',
    tier: 1,
    // Runs a NAMED SUBSET of the server suite a second time, and that is
    // deliberate rather than duplicated work. `test:integration` proves the
    // server behaves; this proves one specific class of thing — that no user
    // can reach another's row — and it is the gate a reviewer points at when
    // an endpoint is added. Naming the files is not a committed test FILTER:
    // nothing is narrowed, because `test:integration` has no `include` of its
    // own and still runs all of them. The membership itself is guarded by
    // `gate-surface.test.ts`, which asserts every file in `SECURITY_SUITE`
    // exists — vitest only errors on an EMPTY match, so a list that has gone
    // stale in part would otherwise shrink this gate in silence.
    title: 'Cross-user authorization matrix (route table, real mongod)',
    ci: 'new — no hosted job ever checked the route surface for IDOR',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runNpm(['run', 'test:security'], options),
  },
  {
    id: 'observability',
    task: 'test:observability',
    tier: 1,
    // The same shape as `security`, and deliberately so: a named subset of the
    // server suite, re-run as its own gate because "no secret leaves through a
    // log line, an audit row or an error body" is a claim someone has to be able
    // to point at when a controller starts logging something new. Nothing is
    // narrowed — `test:integration` still runs all four files — and the
    // membership itself is guarded by `gate-surface.test.ts`, because vitest
    // only errors on an EMPTY match and would let a half-stale list shrink this
    // gate in silence.
    title: 'Log, audit-row and error-body redaction (real mongod)',
    ci: 'new — no hosted job ever checked what the server says about itself',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runNpm(['run', 'test:observability'], options),
  },
  {
    id: 'property',
    task: 'test:property',
    tier: 1,
    // SIX runs, not one: the three property suites, each in UTC and again in
    // America/New_York. The second zone is not thoroughness for its own sake —
    // `combineExpiry`'s repeated-hour branch is structurally unreachable where
    // there is no DST transition, so the UTC leg alone cannot tell the fixed
    // implementation from the broken one (measured: an instant comparison keeps
    // the UTC leg entirely green and turns the DST leg red).
    //
    // The property files ALSO run inside `test` and `test-integration`, like the
    // security and observability subsets: nothing is narrowed here, and the task
    // carries `countsTests: false` so the same tests are not ratcheted twice.
    title: 'Property-based invariants (crypto, schemas, expiry, folder graph) in 2 timezones',
    ci: 'new — no hosted job ever generated its own inputs',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/property-gate.mjs'], options),
  },
  {
    id: 'snapshot',
    task: 'test:snapshot',
    tier: 1,
    // The export serializers write files ANOTHER password manager parses, and
    // this is the only gate that compares one byte for byte against a golden a
    // human verified against that application's documented import format. The
    // existing per-serializer suites assert properties of the output; none of
    // them notices a reordered row, a `null` that became `""`, or a field that
    // quietly stopped being emitted — and a user finds out at the moment they
    // are leaving, which is the worst possible moment.
    //
    // The file also runs inside `test`, like every other named subset here, so
    // nothing is narrowed and the task carries `countsTests: false`.
    title: 'Export wire formats vs their verified goldens, and the export/import round trip',
    ci: 'new — no hosted job ever checked what leaves this application',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runNpm(['run', 'test:snapshot'], options),
  },
  {
    id: 'fuzz',
    task: 'test:fuzz',
    // TIER 2, and the FIRST gate in this table to sit there. That is a
    // deliberate, visible decision rather than a gate quietly parked out of the
    // push path: both fuzz suites ALSO run inside `test` and `test-integration`
    // on every push, because neither package narrows its include set — so the
    // assertions are on the push gate and only the named, separately-reported
    // and deadline-bounded RUN is held back for `verify:full`. What T2 buys is
    // the wall-clock deadline: killing a wedged parser is a minute-scale
    // operation and does not belong in a hook someone is waiting on.
    tier: 2,
    title: 'Untrusted-file fuzzing (7 import parsers, backup restore) under a deadline',
    ci: 'new — no hosted job ever fed this application a hostile file',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/fuzz-gate.mjs'], options),
  },
  {
    id: 'resource',
    task: 'test:resource',
    // TIER 2, and unlike `fuzz` this one is not also covered by the push tier:
    // `vitest.config.ts` excludes `tests/resource/**` outright, so these files
    // run here and nowhere else. That is deliberate and it is the cost of what
    // they measure. Each scenario builds a vault at MAX_ITEMS_PER_USER and times
    // an operation over it, so the suite is a minute of wall clock against a
    // 12-minute push budget — and, worse, its numbers are only meaningful in a
    // process running nothing else, while the push tier runs three workers at
    // once on a four-core machine. Measured under that contention a budget is a
    // coin toss, and a coin toss is a gate someone eventually deletes.
    //
    // Nothing that ran before now runs nowhere: this is a new directory, and
    // `gate-surface.test.ts` asserts every file in it is claimed here, so a
    // scenario cannot fall between the two vitest configs.
    tier: 2,
    title: 'Volume and memory budgets over a full vault (10,000 items)',
    ci: 'new — no hosted job ever asked this application what a full vault costs',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/resource-gate.mjs'], options),
  },
  {
    id: 'upgrade',
    task: 'test:upgrade',
    // TIER 2, on the `fuzz` model rather than the `resource` one: both of its
    // files ALSO run inside `test-integration` on every push, because the base
    // server config does not narrow its include set — so the assertions are on
    // the push gate, and what T2 buys is the named, separately-reported run and
    // a wall-clock deadline. The deadline matters here for the same reason it
    // does for `fuzz`: the configuration half boots a real child process per
    // case, and "an operator gets a reason rather than a restart loop" is one of
    // the things it asserts, so a boot that HANGS has to be reportable as a
    // failure rather than as a slow machine.
    //
    // It sits beside `resource` because it answers the other question nobody had
    // asked of a shipped release: not what a full vault costs, but whether the
    // last one's vault can still be opened at all.
    tier: 2,
    title: 'The previous release’s vault and .env, read by this one (v0.7.0 → HEAD)',
    ci: 'new — no hosted job ever upgraded this application',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/upgrade-gate.mjs'], options),
  },
  {
    id: 'recovery',
    task: 'test:recovery',
    // TIER 2, on the `fuzz`/`upgrade` model rather than the `resource` one: both
    // of its files ALSO run inside `test-integration` on every push, because the
    // base server config does not narrow its include set — so the assertions are
    // on the push gate, and what T2 buys is the named, separately-reported run
    // and a wall-clock deadline.
    //
    // The deadline is not decoration here. This is the only gate that spawns
    // processes in order to KILL them, and the two ways that goes wrong — a
    // child that never reaches its injection point, and a mongod still holding
    // locks for the transaction an abandoned process left open — both present as
    // a hang rather than as a red assertion. A gate that can hang is a gate
    // someone eventually disables, so a hang is reported as the failure it is.
    //
    // It sits beside `upgrade` because it answers the third question nobody had
    // asked of a shipped release: not what a full vault costs, nor whether the
    // last release's vault still opens, but whether this one survives the day
    // the server does not.
    tier: 2,
    title: 'Recovery drills (backup restored onto a second mongod; a process killed mid-write)',
    ci: 'new — no hosted job ever restored a backup or killed this application mid-write',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/recovery-gate.mjs'], options),
  },
  {
    id: 'dst',
    task: 'test:dst',
    // TIER 2, and it sits beside `recovery` because it is the same shape: a
    // named, separately-reported re-run of suites that ALSO run on every push,
    // narrowing nothing. What it buys is the one thing the push tier structurally
    // cannot give — a different clock.
    //
    // `test:property` already runs its three property suites in
    // America/New_York, and that covers `combineExpiry`'s repeated-hour branch
    // alone. Everything else this application renders about time — a secret's
    // expiry countdown, the vault-health "last checked" label, every stored
    // datetime — is computed in LOCAL time, and until this gate existed ~7,400 of
    // the repository's tests had only ever been executed where local time and UTC
    // are the same thing. An assertion that is right by coincidence is
    // indistinguishable from one that is right.
    tier: 2,
    title: 'The whole suite, once, in a timezone that observes DST (America/New_York)',
    ci: 'new — no hosted job ever ran this application on a clock that changes',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/dst-gate.mjs'], options),
  },
  {
    id: 'smoke',
    task: 'test:smoke',
    tier: 1,
    // The only gate that runs the JavaScript this project actually ships.
    // `build` proves it compiles, `e2e` drives the SOURCES through the dev
    // server, and `docker` builds the images without ever starting one — so a
    // defect in the emitted tree (a missing file, an import that only resolved
    // through the TypeScript path map, a production-only branch of the config
    // schema) had no gate in front of it until this one. It is deliberately one
    // journey, not a suite (the exhaustive assertions live in
    // `test-integration` and `e2e`), and then the hostile request bodies of
    // `lib/hostile-bodies.mjs`, which only a process with production's heap can
    // be judged by. The bodies are most of its ~30 s.
    title: 'Boot the built artifact in production mode and complete one vault journey',
    ci: 'new — no hosted job ever started the thing this repository emits',
    dependsOn: ['build'],
    requires: ['build:server', 'build:client'],
    run: (options) => runExe(process.execPath, ['scripts/ci/smoke-gate.mjs'], options),
  },
  {
    id: 'bundle',
    task: 'audit:bundle',
    tier: 1,
    // T1 rather than T2, and next to `smoke` rather than beside the volume
    // budgets, because it is about the artifact the `build` gate immediately
    // above has just produced and it costs milliseconds. The regression it
    // catches — a deliberately lazy library (zxcvbn, Argon2id, the file
    // encryption tool) becoming a static import — is a one-line change that
    // every other gate accepts, so catching it on the push rather than at the
    // release is the whole point.
    title: 'Client bundle budgets (initial payload and per-chunk ceilings)',
    ci: 'new — the 850 kB chunkSizeWarningLimit only ever printed a warning',
    dependsOn: ['build'],
    requires: ['build:client'],
    run: (options) => runExe(process.execPath, ['scripts/ci/bundle-gate.mjs'], options),
  },
  {
    id: 'audit',
    task: 'audit:deps',
    tier: 1,
    title: 'Dependency audit (production)',
    ci: 'ci job · Audit production dependencies',
    log: 'deps.log',
    run: (options) => runNpm(['run', 'audit:prod'], options),
  },
  {
    id: 'osv',
    task: 'audit:deps:osv',
    tier: 1,
    // Beside `audit` and not instead of it: that gate reads npm's own feed for
    // the PRODUCTION tree, this one reads OSV for every package in the lockfile,
    // dev tooling included, because a compromised build or test dependency runs
    // on the machine that holds the release credentials.
    title: 'Dependency vulnerabilities (osv-scanner, lockfile)',
    ci: 'new — no advisory feed beyond npm audit ever read the lockfile',
    requires: ['osv-scanner'],
    run: (options) => runExe(process.execPath, ['scripts/ci/osv-gate.mjs'], options),
  },
  {
    id: 'licenses',
    task: 'audit:licenses',
    tier: 1,
    title: 'Licence allowlist (production dependency tree)',
    ci: 'new — nothing ever checked what this ships under',
    run: (options) => runExe(process.execPath, ['scripts/ci/license-gate.mjs'], options),
  },
  {
    id: 'secrets-full',
    task: 'audit:secrets:full',
    tier: 1,
    // The T0 gate reads the working tree; this one adds every blob in every
    // reachable commit. It is a separate task rather than a flag on the first
    // because its finding asks for a different action: a secret in history is
    // already compromised, so the remedy is rotation, not deletion.
    title: 'Secret scan (working tree + full git history)',
    ci: 'new — the old pipeline never scanned the repo, let alone its history',
    run: (options) =>
      runExe(
        process.execPath,
        ['scripts/ci/secret-scan.mjs', '--all', '--history', '--report'],
        options,
      ),
  },
  {
    id: 'gitleaks',
    task: 'audit:secrets:gitleaks',
    tier: 1,
    // The same history, read by a different rule set: `secrets-full` runs this
    // project's own eleven patterns, this gate gitleaks' corpus of several
    // hundred provider-specific rules. Its allowlist is `.gitleaksignore`, one
    // commit-pinned fingerprint per line, each line a ledgered suppression.
    title: 'Secret scan (gitleaks, full git history)',
    ci: "new — no provider-specific secret rule set ever read this repository's history",
    requires: ['gitleaks'],
    run: (options) => runExe(process.execPath, ['scripts/ci/gitleaks-gate.mjs'], options),
  },
  {
    id: 'deadcode',
    task: 'deadcode',
    tier: 1,
    title: 'Unused code + duplication (knip, jscpd)',
    ci: 'new — no hosted job ever looked for code nothing reaches',
    // knip resolves `@hvault/shared` through the package's `main`, so an unbuilt
    // shared package makes every cross-package import look unresolved.
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/deadcode-gate.mjs'], options),
  },
  {
    id: 'config',
    task: 'audit:config',
    tier: 1,
    title: 'Config lint (actionlint, hadolint, spectral)',
    ci: 'new — the workflow, the Dockerfiles and the OpenAPI document were unlinted',
    // The OpenAPI document is built from source at gate time, and swagger.ts
    // imports APP_VERSION from the shared package.
    dependsOn: ['build'],
    requires: ['build:shared', 'actionlint', 'hadolint'],
    run: (options) => runExe(process.execPath, ['scripts/ci/config-gate.mjs'], options),
  },
  {
    id: 'openapi',
    task: 'audit:openapi',
    tier: 1,
    title: 'OpenAPI compatibility (oasdiff vs the committed snapshot)',
    ci: 'new — nothing ever compared the served contract against the last release',
    // Deliberately NOT a fourth leg of `config`. That gate asks whether the
    // document is well-formed; this asks whether shipping it would break a
    // client, which is release policy — and `verify:selftest` plants one defect
    // per registered task, so sharing a task with `config` would have meant
    // proving either the actionlint leg or this one, never both.
    //
    // It builds the document itself rather than reading the copy `config` leaves
    // in the report directory, so `--only=openapi` checks the same thing a full
    // run does.
    dependsOn: ['build'],
    requires: ['build:shared', 'oasdiff'],
    run: (options) => runExe(process.execPath, ['scripts/ci/openapi-gate.mjs'], options),
  },
  {
    id: 'e2e',
    task: 'test:e2e',
    tier: 1,
    title: 'E2E (Playwright, Chromium + a Firefox leg)',
    ci: 'e2e job',
    dependsOn: ['build'],
    // `docker` is APPENDED to the shared build rather than replacing it, and both
    // halves are load-bearing. The suite still imports `@hvault/shared` for its
    // constants, so a gate declaring only `docker` would report a missing shared
    // build as a broken browser journey. And `e2e/start-server.ts` now stands the
    // real object-storage engine up in a container before it spawns the dev
    // server: without it the server answers `documents: { enabled: false }`, the
    // client hides the whole section, and the document specs plus nine of the
    // accessibility views fail with symptoms that say nothing about the code. A
    // DECLARED prerequisite that is absent is reported as COULD NOT RUN (exit 2),
    // which is the honest verdict for a machine with no daemon; a discovered one
    // would be a red gate blaming this application for Docker.
    requires: ['build:shared', 'docker'],
    // --forbid-only mirrors the CI config's `forbidOnly: !!process.env.CI`, but CI
    // is deliberately NOT set: that would also flip `reuseExistingServer` off and
    // make the gate fail outright whenever a dev server already holds the client
    // dev port (5173 by default — see vite.config.helpers' resolveDevPort).
    // The reporters come from playwright.config.ts, which pairs `list` with the
    // JUnit report this gate declares and pins the HTML reporter to `open:
    // 'never'` — the default would launch a browser on failure and hang the hook.
    //
    // There is deliberately NO `--retries` flag here. A retry turns a flaky test
    // into a green one, which is the same as deleting the bug report it was: the
    // two genuine failures this gate's former retry count concealed are recorded
    // in e2e/helpers.ts. A spec that only passes on the second attempt is telling
    // you something about the code or the harness, and the gate's job is to let
    // it.
    run: (options) => runNpm(['run', 'test:e2e', '--', '--forbid-only'], options),
  },
  {
    id: 'a11y',
    task: 'test:a11y',
    tier: 1,
    // The same shape as `security`, `observability`, `property` and `snapshot`:
    // a named subset of a suite that already runs, re-run under its own name so
    // that "this application is operable by keyboard and free of moderate,
    // serious and critical machine-detectable accessibility defects" is a claim
    // with a report behind it. Both specs also run inside `e2e` on every push — `playwright.config.ts`
    // narrows nothing — so the task carries `countsTests: false` and the tier
    // buys separate evidence rather than separate coverage.
    //
    // It runs AFTER `e2e`, and that order is worth keeping: both drive the same
    // dev server, and Playwright reuses one that is already listening, so the
    // second run does not pay for Vite's cold transform of every route chunk.
    title: 'Accessibility (axe over forty-one views, plus the keyboard invariants)',
    ci: 'new — no hosted job ever checked whether this application can be used without a mouse',
    dependsOn: ['build'],
    // `docker` for the same reason `e2e` carries it, and it is not optional here
    // either: `playwright.a11y.config.ts` spreads the base config's `webServer`
    // (`gate-surface.test.ts` asserts the two are equal), so this gate boots the
    // very same `e2e/start-server.ts` and its nine document views need the engine
    // that harness starts.
    requires: ['build:shared', 'docker'],
    run: (options) => runExe(process.execPath, ['scripts/ci/a11y-gate.mjs'], options),
  },
  {
    id: 'sandbox',
    task: 'test:sandbox',
    tier: 1,
    // The one browser run against the BUILT artifact. `e2e` and `a11y` drive the
    // dev server, which serves `/sandbox.html` with no policy at all, and `smoke`
    // asserts the policy over HTTP without an engine to enforce it — so this is
    // the only push-tier place a policy that is right on the wire and breaks a
    // renderer (a refused `blob:` source, a refused `data:` image, a module
    // refused across the opaque origin) can be seen. It boots what `smoke` boots,
    // plus the storage engine the previews need.
    //
    // It runs AFTER `e2e` and `a11y`, because all three drive Playwright and the
    // browser run below cannot share a machine with another one without making
    // a PBKDF2 step a coin toss; it runs on its own mongod and its own port, so
    // nothing either earlier gate left listening is adopted.
    title: 'The isolated render document in a real browser, under the built artifact’s own headers',
    ci: 'new — no job ever rendered a preview under the policy production sends',
    dependsOn: ['build'],
    // `build:server` and `build:client` for the reason `smoke` carries them (the
    // artifact IS the subject), `build:shared` because that artifact and the
    // index bootstrap both resolve `@hvault/shared` to its build at run time, and
    // `docker` for the reason `e2e` carries it:
    // without the storage engine the document store is off and every preview
    // fails for a reason that says nothing about the policy. Any one missing is
    // COULD NOT RUN, never red.
    requires: ['build:shared', 'build:server', 'build:client', 'docker'],
    run: (options) =>
      runExe(process.execPath, ['--import', 'tsx', 'scripts/ci/sandbox-gate.mjs'], options),
  },
  {
    id: 'docker',
    task: 'audit:image',
    tier: 1,
    title: 'Container build + compose + Nginx config',
    ci: 'docker-build job · image builds, nginx -t, compose config',
    requires: ['docker'],
    run: (options) => runExe(process.execPath, ['scripts/ci/docker-gate.mjs'], options),
  },
  {
    id: 'deploy',
    task: 'test:deploy',
    // TIER 2, and the second gate to sit there. It is the heaviest thing in the
    // repository — it builds the images, stands six containers up from nothing,
    // restarts them and rotates a database credential — so it belongs to
    // `verify:full` and the release, not to a hook someone is waiting on. What
    // it proves is not covered anywhere else at any tier: `audit:image` builds
    // the images without running one, and the E2E suite drives the sources
    // through a dev server rather than the deployment.
    //
    // It runs AFTER `docker`, and that order is load-bearing rather than
    // cosmetic: the image gate builds the same four images from the same
    // context, so by the time the drill's `up --build` runs, every layer it
    // needs is already in the builder's cache.
    tier: 2,
    title: 'Deployment clean room (compose stack from nothing, through its single port)',
    ci: 'new — no hosted job ever ran the stack this project deploys',
    requires: ['docker'],
    run: (options) => runExe(process.execPath, ['scripts/ci/deploy-drill.mjs'], options),
  },
  {
    id: 'flake',
    task: 'test:flake',
    // TIER 2, and placed here — after every other suite gate and immediately
    // before the oracle — because it is the second-longest thing in this
    // repository: ten complete runs of all three package suites plus the whole
    // Playwright suite three times over, measured at 84 minutes.
    //
    // It is the gate that measures the property every OTHER gate quietly assumes.
    // A suite whose verdict depends on the order it happened to run in is not a
    // gate, and nothing here could see that: the suites shuffle on every push,
    // but with one pinned seed, so every push takes the SAME shuffled order.
    // This gate is the only thing that varies it.
    //
    // What it reports is a RATE, not a property. Ten clean runs bound the
    // per-run flake rate near one in ten; they do not establish zero, and the
    // report says so in its own `bound` field rather than leaving a reader to
    // overstate it. `flake.runs` is ratcheted upward so the sample can never
    // quietly shrink, and `flake.failures` downward so a failure can never
    // quietly be normalised — the pair is what makes the number a gate instead
    // of a statistic.
    tier: 2,
    title: 'Ten shuffled parallel runs of the whole suite, plus the E2E suite three times over',
    ci: 'new — nothing has ever asked whether this suite gives the same answer twice',
    dependsOn: ['build'],
    // `docker` because of the Playwright leg, and it is DECLARED rather than
    // discovered even though the ten vitest runs need no daemon. The gate's claim
    // is "ten runs of every suite plus the E2E suite three times over", and
    // `e2e/start-server.ts` stands the object-storage engine up in a container —
    // so on a machine with no daemon this gate cannot make that claim at all, and
    // "could not run" is the honest verdict rather than a red run reporting a
    // flake rate measured over the suites that happened to work.
    requires: ['build:shared', 'docker'],
    run: (options) => runExe(process.execPath, ['scripts/ci/flake-run.mjs'], options),
  },
  {
    id: 'mutation',
    task: 'test:mutation',
    // TIER 2, and the only gate here whose runtime is measured in HOURS. It is
    // also the only one that audits the other gates: coverage proves a line ran,
    // and nothing else in this repository proves a line was ASSERTED. Stryker
    // changes the production code — a bound, an operator, a whole block — and
    // asks whether any of the 7,463 tests notices.
    //
    // It runs AFTER `deploy` and BEFORE `ratchet-full`, and the second half of
    // that is load-bearing: `ratchet-full` compares `mutation.overall`,
    // `mutation.totalMutants` and the measured file set, and its own freshness
    // rule rejects a report older than the newest source file. Ordered after it,
    // the ratchet would read a report about a different tree — or, on a push
    // where this gate does not run at all, defer the fields to this gate, which
    // is exactly what `DEFERRABLE` in `ratchet-check.mjs` describes.
    tier: 2,
    title: 'Mutation testing (Stryker over the declared logic scope, three legs)',
    ci: 'new — nothing has ever asked whether these tests assert anything',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/mutation-gate.mjs'], options),
  },
  {
    id: 'mutation-diff',
    task: 'test:mutation:diff',
    // TIER 1: the cheap half of the oracle above, split off so that it runs on
    // every push while the campaign keeps its own floor at tier 2. Coverage
    // proves the lines this change touched RAN; this proves they are ASSERTED.
    // It mutates only the mutants the change owns, from scratch, within each
    // leg's committed sample budget — see the gate's own docblock for why a
    // budget and not a deadline bounds it.
    //
    // Its cost is dominated by each touched leg's DRY RUN over the tests related
    // to the changed files, not by the mutants: measured, a change to one widely
    // imported server file costs about six minutes before its first mutant, and
    // a shared-only change well under a minute. A change touching no production
    // line starts no Stryker at all.
    tier: 1,
    title: 'Mutation testing of the lines this change touched (Stryker, per leg, from scratch)',
    ci: 'new — nothing asked whether the lines a change adds are asserted until the campaign ran',
    dependsOn: ['build'],
    requires: ['build:shared'],
    run: (options) => runExe(process.execPath, ['scripts/ci/mutation-diff-gate.mjs'], options),
  },
  {
    id: 'sast',
    task: 'audit:sast',
    tier: 1,
    title: 'SAST (CodeQL security-and-quality)',
    ci: 'sast job · CodeQL',
    canSkip: true, // exits 78 when the CodeQL CLI is not installed
    run: (options) => runExe(process.execPath, ['scripts/ci/sast-gate.mjs'], options),
  },
  {
    id: 'coverage',
    task: 'coverage:check',
    tier: 1,
    // Placed here — after every suite, immediately before the ratchet — because
    // both halves of its subject are produced by gates above it: the LCOV and
    // Cobertura documents come from `test` and `test-integration`, and the
    // `coverage.diff` number it measures is read by `ratchet-full` below.
    //
    // It is NOT a second copy of the vitest thresholds. Those already fail a
    // package that drops below its configured floor, and they are a whole-tree
    // AVERAGE: a new module landing with no tests at all moves the client's
    // 98.69% by hundredths, so the suite stays green while the code written
    // today is the code nothing asserts. This gate asks the question that
    // scales — is what you just changed covered? — and closes the hole that
    // question has on its own, which is that a file in no coverage report is
    // indistinguishable from a file that does not exist.
    title: 'Coverage floors per package, and 100% of the production lines this change touched',
    ci: 'new — a whole-tree percentage cannot see an untested module arriving',
    dependsOn: ['build', 'test', 'test-integration'],
    requires: ['diff-cover'],
    run: (options) => runNpm(['run', 'coverage:check'], options),
  },
  {
    id: 'ratchet-full',
    task: 'audit:ratchet:full',
    tier: 1,
    // LAST on purpose. It compares every measured field — coverage
    // denominators, the measured file set, test counts, warning counts — and
    // every one of those artifacts is produced by a gate above it. Run earlier,
    // it would be reading the previous run's numbers about a tree that has since
    // changed, which is precisely what its own freshness rule exists to reject.
    title: 'Ratchet (every measured field, against baseline.json)',
    ci: 'new — a percentage whose denominator can shrink is not a gate',
    dependsOn: ['build', 'test', 'test-integration', 'security'],
    run: (options) => runNpm(['run', 'audit:ratchet:full'], options),
  },
];

// ---------------------------------------------------------------------------
// Argument / environment handling
// ---------------------------------------------------------------------------

const args = process.argv.slice(2);
const flag = (name) => args.some((arg) => arg === `--${name}`);
const value = (name) => {
  const found = args.find((arg) => arg.startsWith(`--${name}=`));
  return found ? found.slice(name.length + 3) : '';
};

const asList = (raw) =>
  raw
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);

const only = asList(value('only'));
const skip = new Set([...asList(value('skip')), ...asList(process.env['HVAULT_SKIP_GATES'] ?? '')]);
// Aggregation is now the default, so the old `--continue` asks for what already
// happens. It is still accepted and ignored rather than rejected, because it is
// in people's shell history and failing a run over a redundant flag helps nobody.
const bail = flag('bail');
const asJson = flag('json');
const isHook = value('hook') !== '';

// In --json mode stdout carries exactly one thing: the JSON document. Every
// human line — this runner's own and every child's — is redirected to stderr,
// which keeps the run watchable without corrupting the payload.
const sink = asJson ? process.stderr : process.stdout;
if (asJson) {
  console.log = console.error;
}

const tierArg = value('tier') || '1';
const tiers = resolveTiers(tierArg);

const fatal = (lines) => {
  for (const line of lines) console.error(color.red(line));
  process.exit(EXIT_CANNOT_RUN);
};

if (!tiers) {
  fatal([`Unknown tier: ${tierArg}`, `Known tiers: ${Object.keys(TIER_SELECTOR).join(', ')}`]);
}

const unknown = [...only, ...skip].filter((id) => !GATES.some((gate) => gate.id === id));
if (unknown.length > 0) {
  fatal([
    `Unknown gate(s): ${unknown.join(', ')}`,
    color.gray(`Known gates: ${GATES.map((gate) => gate.id).join(', ')}`),
  ]);
}

// Every name a gate `requires` must be a prerequisite this runner can probe.
// Checked before anything else, including the listing below, because an
// undeclared name used to surface only when that gate was reached, as a
// TypeError rather than as "could not run" — the one way a missing tool could
// be reported as something it is not.
const undeclaredPrerequisites = GATES.flatMap((gate) =>
  (gate.requires ?? [])
    .filter((name) => !Object.hasOwn(PREREQUISITES, name))
    .map((name) => `${gate.id} requires "${name}"`),
);
if (undeclaredPrerequisites.length > 0) {
  fatal([
    `${symbol.fail} prerequisite(s) no PREREQUISITES entry can probe: ${undeclaredPrerequisites.join(', ')}`,
  ]);
}

// `--list --json` reports the runner's OWN gate table and reads no manifest.
// That independence is the point: it is the other half of the drift check, so
// whatever compares the two — a person, a test — is comparing two sources and
// not one source with itself.
if (flag('list') && asJson) {
  process.stdout.write(
    `${JSON.stringify(
      GATES.map((gate) => ({
        id: gate.id,
        task: gate.task,
        tier: gate.tier,
        title: gate.title,
        ci: gate.ci,
        canSkip: gate.canSkip === true,
        dependsOn: gate.dependsOn ?? [],
        requires: gate.requires ?? [],
        // Each name resolved against the table above, so a reader of the
        // listing sees what will be checked and how to satisfy it.
        prerequisites: (gate.requires ?? []).map((name) => ({
          name,
          label: PREREQUISITES[name].label,
          fix: PREREQUISITES[name].fix,
        })),
        log: gate.log ?? `${gate.id}.log`,
      })),
      null,
      2,
    )}\n`,
  );
  await exitAfterOutput(0);
}

// ---------------------------------------------------------------------------
// The manifest is load-bearing: it is checked, not merely shipped
// ---------------------------------------------------------------------------

const { manifest, error: manifestError } = loadManifest();
if (manifestError) fatal([`${symbol.fail} ${manifestError}`]);

const manifestProblems = validateManifest(manifest, GATES);
if (manifestProblems.length > 0) {
  fatal([
    `${symbol.fail} ${MANIFEST_REL} and the gate table disagree:`,
    ...manifestProblems.map((problem) => `  - ${problem}`),
  ]);
}

/** The manifest owns the gate criterion and the declared report; the gate owns how to run it. */
const taskOf = (gate) => manifest.tasks[gate.task];
const reportsOf = (gate) => reportList(taskOf(gate).report);
const logOf = (gate) => gate.log ?? `${gate.id}.log`;

if (flag('list')) {
  console.log(color.bold('\n  Local pipeline gates\n'));
  for (const gate of GATES) {
    console.log(
      `  ${color.cyan(gate.id.padEnd(17))} ${color.gray(`T${String(gate.tier)}`)}  ${gate.title}`,
    );
    console.log(`  ${' '.repeat(17)}     ${color.gray(gate.ci)}`);
    console.log(
      `  ${' '.repeat(17)}     ${color.gray(`${gate.task} → ${reportsOf(gate).join(', ')}`)}\n`,
    );
  }
  await exitAfterOutput(0);
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

const selected = selectGates(GATES, { only, tiers });

ensureReportDir();
for (const gate of selected) {
  // Reports from an earlier run would make "did this gate write its report?"
  // pass for a gate that wrote nothing.
  clearReports([...reportsOf(gate), logOf(gate)]);
}

heading(
  isHook
    ? 'Local pipeline (pre-push) — this replaces GitHub Actions CI'
    : 'Local pipeline — this replaces GitHub Actions CI',
);
note(
  `${only.length > 0 ? `only ${only.join(', ')}` : `tier ${tiers.map((tier) => `T${String(tier)}`).join(' + ')}`} · ${bail ? 'bail' : 'aggregate'}`,
);
if (isHook) {
  // A pointer, not a paste-ready bypass. Someone who genuinely cannot run a gate
  // will read three lines of CONTRIBUTING.md; someone looking for the quickest
  // way past a red gate should not be handed it by the gate runner itself.
  note('a gate you genuinely cannot run: see "Escape hatches" in CONTRIBUTING.md');
}

const results = [];
const started = Date.now();
const statusOf = (id) => results.find((result) => result.id === id)?.status;

/** Canonical task names whose artifacts this run has produced, in order. */
const completed = [];

const record = (gate, status, durationMs, detail) => {
  results.push({ id: gate.id, task: gate.task, status, durationMs, detail });
  // A gate that ran and FAILED measured its subject just as truly as one that
  // passed; a skipped or unrunnable one measured nothing.
  if (status === 'pass' || status === 'fail') completed.push(gate.task);
};

for (const [index, gate] of selected.entries()) {
  if (skip.has(gate.id)) {
    record(gate, 'skip', 0, 'HVAULT_SKIP_GATES');
    continue;
  }

  // Only a dependency that actually BROKE cascades. A dependency the operator
  // skipped on purpose (`HVAULT_SKIP_GATES=build`, because they just built) must
  // not silently take four more gates down with it — the `requires` check below
  // is what catches a build that is genuinely missing.
  const brokenDependency = blockingDependency(gate.dependsOn ?? [], statusOf);
  if (brokenDependency) {
    record(gate, 'skip', 0, `not reached — ${brokenDependency} did not pass`);
    continue;
  }

  const unmet = (gate.requires ?? []).filter((name) => !PREREQUISITES[name]?.ok());
  if (unmet.length > 0) {
    const first = PREREQUISITES[unmet[0]];
    stepStart(index + 1, selected.length, gate.title);
    console.error(color.red(`      cannot run: ${gate.id} needs ${first.label}`));
    note(`fix: ${first.fix}`);
    record(gate, 'error', 0, `missing prerequisite: ${unmet.join(', ')}`);
    if (bail) break;
    continue;
  }

  stepStart(index + 1, selected.length, gate.title);
  note(gate.ci);

  const gateStarted = Date.now();
  const outcome = await gate.run({
    logFile: reportPath(logOf(gate)),
    sink,
    // Which canonical tasks have already produced an artifact IN THIS RUN.
    // `report.mjs` needs it because it decides "was this measured?" from
    // `summary.json`, which is only written once the run has finished — so a
    // gate that runs report generation mid-run (`audit:ratchet:full`) would
    // otherwise be judging this run's fresh artifacts against the PREVIOUS
    // run's list of what ran, and on a first-ever run against no list at all.
    env: { HVAULT_COMPLETED_TASKS: completed.join(',') },
  });
  const durationMs = Date.now() - gateStarted;
  const code = typeof outcome === 'number' ? outcome : outcome.code;
  // An in-process gate has no child to tee, so it hands back its transcript.
  if (typeof outcome === 'object') {
    writeTranscript(gate, outcome.output);
  }

  if (code === SKIP_EXIT && gate.canSkip) {
    record(gate, 'skip', durationMs, 'tooling unavailable');
    continue;
  }

  const missing = missingReports(reportsOf(gate));

  if (code !== 0) {
    record(gate, 'fail', durationMs, `exit ${String(code)}`);
    console.log(
      color.red(`\n  ${symbol.fail} ${gate.id} failed after ${formatDuration(durationMs)}`),
    );
    if (missing.length > 0)
      note(`(no ${missing.join(', ')} written — the gate did not get that far)`);
    if (bail) break;
    continue;
  }

  // A gate that passes without leaving the evidence it declares is not a gate
  // anything downstream can check, so it is "could not run", never a pass.
  if (missing.length > 0) {
    record(gate, 'error', durationMs, `passed but wrote no ${missing.join(', ')}`);
    console.error(
      color.red(
        `\n  ${symbol.fail} ${gate.id} passed but wrote no ${missing.join(', ')} — its report contract is broken`,
      ),
    );
    if (bail) break;
    continue;
  }

  record(gate, 'pass', durationMs);
  console.log(color.green(`  ${symbol.pass} ${gate.id} passed in ${formatDuration(durationMs)}`));
}

// Gates never reached because an earlier one failed are reported, not omitted.
for (const gate of selected) {
  if (!results.some((result) => result.id === gate.id)) {
    results.push({
      id: gate.id,
      task: gate.task,
      status: 'skip',
      durationMs: 0,
      detail: 'not reached',
    });
  }
}

const durationMs = Date.now() - started;
const exitCode = resolveExitCode(results);
// Recorded, and reported below, but deliberately NOT enforced: see the comment on
// TIER_BUDGET_SECONDS for why a wall-clock gate on a contributor's laptop would
// buy nothing except a bypassed hook.
const budgetSeconds = tierBudgetSeconds(tiers);

const payload = {
  version: 1,
  runner: 'scripts/ci/local-ci.mjs',
  startedAt: new Date(started).toISOString(),
  durationMs,
  budgetSeconds,
  tiers,
  bail,
  exitCode,
  counts: {
    pass: results.filter((result) => result.status === 'pass').length,
    fail: results.filter((result) => result.status === 'fail').length,
    skip: results.filter((result) => result.status === 'skip').length,
    error: results.filter((result) => result.status === 'error').length,
  },
  tasks: selected.map((gate) => {
    const result = results.find((entry) => entry.id === gate.id);
    return {
      task: gate.task,
      id: gate.id,
      status: result.status,
      durationMs: result.durationMs,
      gate: taskOf(gate).gate,
      report: reportsOf(gate).map((name) => `${manifest.reportDir}/${name}`),
      summary: result.detail ?? `exit 0 in ${formatDuration(result.durationMs)}`,
    };
  }),
};

writeJsonReport('summary.json', payload);
// The warning counts are derived from the artifacts this run just produced, so
// they are generated after it, not by it.
await import('./report.mjs');

summary(results);
console.log(
  color.gray(
    budgetSeconds === null
      ? `  total ${formatDuration(durationMs)} (tier ${String(Math.max(...tiers))}: no budget)\n`
      : `  total ${formatDuration(durationMs)} of a ${formatDuration(budgetSeconds * 1000)} ` +
          `tier-${String(Math.max(...tiers))} budget` +
          `${durationMs > budgetSeconds * 1000 ? ' — OVER' : ''}\n`,
  ),
);

if (asJson) {
  process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
}

if (exitCode === EXIT_FAILED) {
  console.error(color.red(`${symbol.fail} Pipeline failed — push aborted.\n`));
  await exitAfterOutput(EXIT_FAILED);
}
if (exitCode === EXIT_CANNOT_RUN) {
  console.error(color.red(`${symbol.fail} Pipeline could not run every gate — verdict unknown.\n`));
  await exitAfterOutput(EXIT_CANNOT_RUN);
}

console.log(color.green(`${symbol.pass} Pipeline passed.\n`));
await exitAfterOutput(0);

/** In-process gates hand back their output; give it the same transcript file a child would get. */
function writeTranscript(gate, output) {
  writeFileSync(reportPath(logOf(gate)), `${output}\n`, 'utf8');
}
