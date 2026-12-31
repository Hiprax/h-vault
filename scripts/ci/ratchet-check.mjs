#!/usr/bin/env node
/**
 * `audit:ratchet` — the half of the anti-cheat surface a line scan cannot see.
 *
 * `integrity-scan.mjs` finds markers. The cheat it cannot find is moving the
 * goalposts: a coverage or mutation percentage whose DENOMINATOR the author
 * controls is not a gate at all, because narrowing the measured scope raises the
 * number while covering less code, and nothing in the diff distinguishes a
 * legitimate `include` from a narrowed one — the difference is direction, not
 * syntax. Direction is what this file enforces, against
 * `.testfortress/baseline.json`.
 *
 *   node scripts/ci/ratchet-check.mjs                      compare everything
 *   node scripts/ci/ratchet-check.mjs --tier 0             the cheap fields only
 *   node scripts/ci/ratchet-check.mjs --json               report on stdout
 *   node scripts/ci/ratchet-check.mjs --accept --reason "" record improvements
 *   node scripts/ci/ratchet-check.mjs --accept --seed mutation --reason ""
 *                                                          record a NEW family
 *
 * Exit codes: 0 = no regression · 1 = regression or unmeasured field · 2 = could
 * not run.
 *
 * ---------------------------------------------------------------------------
 * LOAD-BEARING DECISIONS
 * ---------------------------------------------------------------------------
 *
 *  a. RATCHET THE MEASURED FILE SET, NOT THE CONFIG GLOBS. "scopeGlobs may not
 *     shrink" is unenforceable: the standard way to narrow coverage scope GROWS
 *     the glob list (`["src/**"]` becomes `["src/**", "!src/legacy/**"]`), so a
 *     superset check on globs passes the exact cheat it was meant to catch.
 *     Every coverage report enumerates the files it instrumented, so that set is
 *     what is compared. It reads the EFFECT rather than the DECLARATION.
 *
 *  b. EVERY FIELD DECLARES A DIRECTION, AND AN UNDECLARED ONE IS A HARD ERROR.
 *     "Upward" is wrong for more than half of these: warnings,
 *     `suppressions.count`, `suppressions.totalHits` and `flake.failures` are
 *     all lower-is-better, so there is no safe default and this file refuses to
 *     guess. A wrong default would silently record a regression as an
 *     improvement.
 *
 *  c. A MISSING REPORT IS A FAILURE, NEVER A PASS. Deleting a task from the
 *     manifest removes its numbers, and a ratchet that skips absent metrics then
 *     guards nothing. Skipping a test gate therefore makes this gate red: the
 *     remedy is to run the gate, never to delete the baseline field. The ONE
 *     exception is named, narrow and conditional — see DEFERRABLE, which covers
 *     a measurement whose gate is registered at TIER 2 and therefore does not
 *     run on a push at all. Deferral survives only while the owning task is
 *     still registered at that tier, and the owning gate enforces the same floor
 *     itself; delete or move it and the fields go back to being hard failures.
 *
 *  d. A FIELD THAT NEVER ENTERS THE BASELINE HAS NO GATE. This is the mirror of
 *     (c) and the easier mistake, because it is silent: omitting
 *     `coverage.filesMeasured` disables the scope-narrowing defence with no
 *     signal at all. So the required fields are checked for PRESENCE, and the
 *     baseline's own sorted field list is pinned, which makes deleting a field
 *     later a regression in its own right.
 *
 *  e. PATHS ARE NORMALISED TO REPO-RELATIVE POSIX. LCOV writes absolute `SF:`
 *     paths and a clean-room run happens inside a temporary worktree, so an
 *     un-normalised file set reports every file as lost and the release gate
 *     could never pass.
 *
 *  f. A REPORT OLDER THAN THE NEWEST SOURCE FILE DESCRIBES A DIFFERENT TREE.
 *     Without that check a stale artifact validates a changed one: delete two
 *     hundred tests, do not re-run the suite, and yesterday's JUnit still
 *     satisfies `tests.count`.
 *
 *  g. `--accept` MOVES EACH FIELD ONLY IN ITS IMPROVING DIRECTION, requires a
 *     reason, and refuses while anything is failing or unmeasured. There is no
 *     flag that worsens a number. A justified reduction is a
 *     `BASELINE-REDUCTION` ledger entry plus judge sign-off, which the scanner
 *     exempts from the entry ceiling so the escape valve is not self-blocking.
 *
 *  h. A FAMILY THE BASELINE HAS NEVER RECORDED IS SEEDED ONLY WHEN ASKED FOR BY
 *     NAME. The comparison loop is driven by the BASELINE's own keys, which is
 *     what makes (a)-(g) work at all; the cost is that a measurement with no
 *     counterpart is invisible here, so `--accept` alone can never bring a new
 *     field family into existence. That is not a theoretical gap: `test:mutation`
 *     shipped at tier 2, its gate fails by design until `mutation.overall` is
 *     recorded, and the procedure three documents prescribed for recording it
 *     could not work. `--seed <prefix>` closes it, and every one of its
 *     refusals exists because seeding is the one operation here that writes a
 *     floor without comparing it to anything:
 *
 *       - it is EXPLICIT and requires `--accept` and `--reason`. A blanket
 *         "record whatever is measured but absent" would make the first run
 *         after any extractor change write floors nobody asked for.
 *       - it REFUSES A FAMILY THAT IS PARTIALLY PRESENT, so seeding cannot be
 *         used to walk a field around MUTATION_REQUIRED_FIELDS one key at a time.
 *       - it REFUSES A PATH `meta.fields` STILL NAMES. `meta.fields` is this
 *         file's only memory that a field once existed; without this rule,
 *         deleting a floor and re-seeding it from a WORSE run would be a silent
 *         reduction with no `BASELINE-REDUCTION` entry and no sign-off, which is
 *         precisely the manoeuvre (g) refuses to give a flag to.
 *       - a MEASURED field with no declared direction is `undeclared` and
 *         BLOCKING, exactly as a baselined one is under (b). Seeding may not be
 *         the way an undeclared field gets in.
 *
 *     Seeded fields are reported under their own `seeded` key, never folded into
 *     `improvements`: a floor compared against nothing and a floor that moved up
 *     are different claims and a reader of the diff has to be able to tell them
 *     apart.
 *
 *     A fifth refusal arrived with per-leg mutation floors: a seed may not WRITE a
 *     baseline the required-field check would reject. Naming a sub-family is how
 *     the second leg is banked once the first exists (`--seed
 *     mutation.legs.client`), and a sub-family can also be one field — a score
 *     with no measured file set behind it — so the document about to be written
 *     is checked, not just the one that was read.
 *
 *  i. A MUTATION FLOOR IS RAISED ONLY FROM EVIDENCE MEASURED FROM SCRATCH.
 *     Stryker's incremental mode reuses a mutant's earlier result whenever its
 *     code and its killing test are unchanged, and it cannot see anything else
 *     that moved: a dependency, the harness, the toolchain, or the load the
 *     machine was under when the result was first recorded — and a CPU-starved
 *     Timeout counts as a kill. So `--accept` (improvements and seeds alike)
 *     refuses to move any `mutation.*` field whose report does not say
 *     `incremental: false`, which is what `mutation-gate.mjs --full` writes. The
 *     comparison itself still reads incremental evidence: ENFORCING a floor from
 *     a warm cache is what makes the campaign re-runnable at all; RECORDING one
 *     from it is what would make the floor a fiction.
 *
 * ---------------------------------------------------------------------------
 * PORT NOTES — deliberate differences from the reference implementation.
 * ---------------------------------------------------------------------------
 *
 *  1. `flake.*` AND `mutation.*` ARE REQUIRED CONDITIONALLY, NOT UNCONDITIONALLY.
 *     This note used to say neither had an extractor and that the phase adding
 *     one would move the fields into REQUIRED_FIELDS outright. Phases 16 and 19
 *     shipped `test:mutation` and `test:flake`, and outright is the wrong shape:
 *     under (c) a baseline field with no report is a hard failure, so a field
 *     required before its gate has ever produced a measurement defines a
 *     permanently red gate — and the cheapest escape from one of those is
 *     deleting baseline fields, which is the pressure this file exists to
 *     remove. Both are therefore required the moment a baseline carries their
 *     block at all (MUTATION_REQUIRED_FIELDS, FLAKE_REQUIRED_FIELDS), which is
 *     strict from the first real run and unsatisfiable in no state. The tier-2
 *     half of the problem — a gate that is registered but does not run on a push
 *     — is handled by DEFERRABLE rather than by leaving the field out.
 *     `selftest`'s per-task registry enforces the registration obligation.
 *  2. REQUIRED FIELDS ARE SATISFIED PER PACKAGE. In a monorepo the honest place
 *     for coverage is `packages.<pkg>.coverage.*`; a global average lets a
 *     well-tested package subsidise a neglected one. So presence is checked
 *     against both the plain path and the per-package form.
 *  3. THE TIER SELECTS WHICH REPORTS ARE READ, not merely which fields are
 *     compared. `audit:ratchet` runs inside T0, before the suites have run in
 *     that same invocation, so walking every artifact would read JUnit and
 *     coverage files from the PREVIOUS run and report them stale — a red gate
 *     produced by the runner's own ordering rather than by anything wrong. T0
 *     reads the reports that supply T0 fields, and nothing else.
 *  4. A METRIC WHOSE INPUT REPORT IS ABSENT IS UNMEASURED, NEVER PARTIAL. The
 *     manifest says which JUnit and coverage artifacts a full run produces; if
 *     one is missing, `tests.count` is reported UNMEASURED instead of being
 *     summed from the survivors. A partial sum would read as "200 tests were
 *     deleted", which sends the reader after the wrong problem.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
// The committed BUDGETS, imported as source rather than read from a report, for
// the reason `tasks` is read from the manifest: they are not measurements, they
// are the ceilings, and a ceiling that may only move DOWN is exactly the kind of
// thing this file exists to pin. Reading them from source also means they are
// always available — `test:resource` is Tier 2 and does not run during a push, so
// a budget sourced from its report would be UNMEASURED on every push and turn
// this gate permanently red (port note 1's mistake, one layer along).
import {
  CHUNK_BUDGETS_KB,
  DEFAULT_CHUNK_BUDGET_KB,
  HTML_SHELL_BUDGET_KB,
  INITIAL_PAYLOAD_BUDGET_KB,
} from './lib/bundle-budgets.mjs';
import { RESOURCE_BUDGETS } from './lib/resource-budgets.mjs';
// The two symbols shared with the mutation gate: a core module is a PATH, and
// a baseline key may not contain a dot. Imported rather than restated so the
// gate that writes `mutation.modules.*` and the gate that reads it cannot
// disagree about what a module key is, nor about WHICH modules are core.
import {
  CORE_MODULES,
  MUTATION_DIFF_BUDGETS,
  MUTATION_DIFF_FLOOR,
  MUTATION_LEG_IDS,
  legOfReport,
  legReportFor,
  moduleKey,
} from './lib/mutation-scope.mjs';
// The one parser for an LCOV document, shared with `coverage-check.mjs` — see
// `fromLcov` below. `pct` comes with it for the same reason.
import { parseLcov, pct } from './lib/lcov.mjs';
import { exitAfterOutput } from './lib/proc.mjs';
// The two scanner gates' own report parsers, for the reason `parseLcov` is
// shared: two readers of one artifact is the intended shape, two PARSERS of it
// would eventually disagree about what "a finding" is. Both scripts guard their
// entry point, so importing them runs no scan. Both are strict: a report of the
// wrong shape throws, and the field is then UNMEASURED rather than zero.
import { parseGitleaksSarif } from './gitleaks-gate.mjs';
import { classifyFindings, parseOsvReport, readAcceptances, utcToday } from './osv-gate.mjs';

const ROOT = process.cwd();
const TF = join(ROOT, '.testfortress');
const BASELINE = join(TF, 'baseline.json');
const MANIFEST = join(TF, 'verify.json');
const REPORTS = join(TF, 'reports');

const argv = process.argv.slice(2);
const has = (f) => argv.includes(f);
const val = (f) => {
  const i = argv.indexOf(f);
  if (i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--')) return argv[i + 1];
  const inline = argv.find((a) => a.startsWith(`${f}=`));
  return inline ? inline.slice(f.length + 1) : undefined;
};
const fail = (m) => {
  console.error(`ratchet-check: ${m}`);
  process.exit(2);
};

// ---------------------------------------------------------------------------
// (b) the direction map. No default: an unlisted field is an error.
// ---------------------------------------------------------------------------
const DIRECTION = {
  'coverage.line': 'higher',
  'coverage.branch': 'higher',
  'coverage.function': 'higher',
  'coverage.statement': 'higher',
  'coverage.diff': 'higher',
  'coverage.linesTotal': 'higher',
  'coverage.branchesTotal': 'higher',
  'coverage.filesMeasured': 'superset',
  'coverage.scopeGlobs': 'info',
  'mutation.overall': 'higher',
  'mutation.totalMutants': 'higher',
  'mutation.filesMutated': 'superset',
  'mutation.scopeGlobs': 'info',
  'mutation.modules.*': 'higher',
  // The same four fields, per leg, so a leg can hold a floor before the slowest
  // leg has ever completed (see `mutation-gate.mjs` decision (f)). GENERATED from
  // the declared legs rather than matched by a wildcard in the middle of a path:
  // a leg that is removed from `MUTATION_LEGS` while the baseline still records
  // it then has no direction, which is blocking under (b) — so a leg cannot be
  // retired by deleting its declaration and leaving its floor to be ignored.
  ...Object.fromEntries(
    MUTATION_LEG_IDS.flatMap((id) => [
      [`mutation.legs.${id}.overall`, 'higher'],
      [`mutation.legs.${id}.totalMutants`, 'higher'],
      [`mutation.legs.${id}.filesMutated`, 'superset'],
      [`mutation.legs.${id}.modules.*`, 'higher'],
    ]),
  ),
  // The per-change mutation leg's committed floor and per-leg sample budgets,
  // read from source like the bundle budgets (see where `cur` is filled in). Both
  // are higher-is-better: a floor may rise, and a budget may grow — a larger
  // budget always tests a SUPERSET of a smaller one's mutants, so the budget is
  // this gate's denominator and shrinking it would be the narrowing (a) exists to
  // catch. The per-run SCORE is deliberately not a field: it belongs to one
  // change, not to the suite, and ratcheting it would let whichever change was
  // measured last set the bar for every change after it.
  'mutationDiff.floor': 'higher',
  'mutationDiff.budget.*': 'higher',
  'tests.count': 'higher',
  // Duplication and unused code: every one of these is lower-is-better, and
  // `duplication.ceiling` is here deliberately. It mirrors `.jscpd.json`'s
  // `threshold`, which is what jscpd itself fails on, so raising that ceiling to
  // make room for a new clone is a regression this file rejects — the number
  // that enforces the rule cannot be edited without tripping the rule.
  'duplication.percentage': 'lower',
  'duplication.clones': 'lower',
  'duplication.duplicatedLines': 'lower',
  'duplication.ceiling': 'lower',
  // The two denominators are `info`: source files and lines both move for
  // legitimate reasons, and gating them would punish deleting code. They cannot
  // be gamed to lower the percentage either, because `clones` and
  // `duplicatedLines` are ratcheted in ABSOLUTE terms. A scan that collapses to
  // nothing is caught in the gate itself, by a floor on both.
  'duplication.totalLines': 'info',
  'duplication.sources': 'info',
  'deadcode.*': 'lower',
  // Config-lint debt, per tool. One scalar over three linters would let a
  // hadolint regression hide behind a spectral improvement, so each is ratcheted
  // separately; `inputsExamined` is higher-is-better because a leg that examines
  // fewer files than it used to is a weaker gate, whatever its finding count says.
  'config.belowError.*': 'lower',
  'config.inputsExamined.*': 'higher',
  // The SIZE of the committed OpenAPI base, for the same reason as
  // `config.inputsExamined` and `a11y.viewsScanned`: an addition is never a
  // breaking change, so a snapshot that shrank makes `audit:openapi` report "0
  // breaking changes" having compared the served contract against almost
  // nothing. The finding count cannot show that; the denominator can. Removing
  // an endpoint in a genuine MAJOR release therefore costs an `--accept` with a
  // written reason, which is exactly the friction that decision deserves.
  'openapi.snapshotPaths': 'higher',
  'openapi.snapshotOperations': 'higher',
  // The snapshot's own bytes. `pin`, not `higher`: the size fields catch a base
  // that shrank, and this catches the regeneration that keeps it the same size —
  // a response property deleted from `swagger.ts` and the snapshot refreshed in
  // the same commit, which oasdiff then compares against a base that already
  // agrees with it. Refreshing the base now costs a written `--accept` reason.
  'openapi.snapshotHash': 'pin',
  // Accessibility. The three impacts that FAIL the gate are ratcheted at zero,
  // so the number cannot creep; `viewsScanned` is higher-is-better because an
  // axe run over nothing reports zero violations exactly like an axe run over a
  // clean page — a shrinking surface is the one regression the violation counts
  // themselves can never show. `moderate` joined the blocking set once its debt
  // (landmarks, `main`, `h1`, heading order) had been paid down to zero, and
  // not before: a gate moves up only, from a measured value. `minor` findings
  // are still recorded in `a11y.json` and deliberately NOT ratcheted.
  // The two security scanners' findings, held at zero. The gates already fail
  // on any finding; ratcheting the counts as well is what makes a deleted or
  // demoted scanner visible here, where its field turns UNMEASURED, and what
  // makes an allowlist that grew show up as a number that moved. There is no
  // denominator field: a scan that read nothing is refused by the gate itself
  // and, below, by the extractor.
  'gitleaks.unignored': 'lower',
  // UNACCEPTED advisories, classified by the osv gate's own functions against
  // the same ledger, so the two cannot disagree; the gate holds it at zero.
  // `osv.accepted` beside it is lower-is-better too, so a SECOND acceptance is a
  // regression here, not only a new ledger entry.
  'osv.vulnerabilities': 'lower',
  'osv.accepted': 'lower',
  'a11y.critical': 'lower',
  'a11y.serious': 'lower',
  'a11y.moderate': 'lower',
  'a11y.viewsScanned': 'higher',
  // Size and volume budgets. These are CEILINGS, not measurements, so
  // lower-is-better means "a budget may be tightened, never quietly raised".
  // Their measured counterparts are `info`: a chunk that grows within its budget
  // is ordinary feature work, and gating every byte would price adding a page as
  // a regression. What must not happen silently is the ceiling moving to
  // accommodate one.
  'bundle.budgetKb.*': 'lower',
  'bundle.defaultChunkBudgetKb': 'lower',
  'bundle.initialPayloadBudgetKb': 'lower',
  'bundle.htmlShellBudgetKb': 'lower',
  'bundle.measured.*': 'info',
  'resource.budgetMs.*': 'lower',
  'resource.budgetRssMb.*': 'lower',
  'resource.deliveredFractionCeiling.*': 'lower',
  'resource.noiseBandPct.*': 'info',
  'warnings.*': 'lower',
  'suppressions.count': 'lower',
  'suppressions.totalHits': 'lower',
  // Two sample sizes and one failure count, and the directions are what make the
  // trio a gate rather than a statistic. `runs` and `e2eExecutions` are
  // higher-is-better so NEITHER half of the sample can quietly shrink — dropping
  // the end-to-end leg entirely would otherwise LOWER `failures`, which reads as
  // an improvement. `failures` is lower-is-better so an observed flake can never
  // be accepted into the baseline and stop being a failure.
  'flake.runs': 'higher',
  'flake.e2eExecutions': 'higher',
  'flake.failures': 'lower',
  'performance.p95Ms.*': 'lower',
  'performance.p99Ms.*': 'lower',
  'performance.peakRssMb.*': 'lower',
  'performance.cpuSeconds.*': 'lower',
  'performance.artifactSizeKb.*': 'lower',
  'performance.bundleSizeKb.*': 'lower',
  'performance.noiseBandPct.*': 'info',
  tasks: 'superset',
  'meta.fields': 'superset',
  'integrity.*': 'pin',
};

/**
 * (d) Absent from the baseline means no gate at all, so these must be present.
 * `mutation.filesMutated` and `flake.*` are deliberately absent from this list
 * until their extractors exist — see port note 1.
 */
const REQUIRED_FIELDS = [
  'coverage.filesMeasured', // the scope-narrowing defence
  'suppressions.count',
  'suppressions.totalHits',
  'tasks', // a disappearing gate is a regression
  'meta.fields', // a disappearing baseline field is a regression
  'integrity', // the scanner's blind-spot fingerprints
  // Unconditional, unlike the mutation campaign's pair: these come from SOURCE,
  // so they are measurable in every run and there is no bootstrap to wait for.
  // A per-change floor that never entered the baseline would be one `--accept`
  // could never raise and nothing would ever compare.
  'mutationDiff.floor',
  'mutationDiff.budget',
];

/**
 * The mutation oracle's two load-bearing fields, required as soon as the
 * baseline carries a `mutation` block AT ALL.
 *
 * Conditional rather than unconditional, and the condition is the honest half of
 * the rule. Before the first complete run there is no measurement, and the two
 * ways to satisfy an unconditional requirement then are both worse than waiting:
 * invent a number, or record one from a partial run over a fraction of the
 * declared scope. Once a real block exists the pair is mandatory, because a
 * block carrying `overall` without `filesMutated` reads as a gate while
 * silently disabling the scope-narrowing defence — the mutation-side twin of
 * omitting `coverage.filesMeasured`.
 *
 * Deleting the block to escape the requirement is not a way out: `meta.fields`
 * pins the baseline's own sorted field list as a superset, so removing a field
 * that was once recorded is itself a regression.
 */
const MUTATION_REQUIRED_FIELDS = ['mutation.overall', 'mutation.filesMutated'];

/**
 * The same pair, required PER BANKED UNIT, now that a unit is either the merged
 * campaign or one leg (`mutation.legs.<id>`, see `mutation-gate.mjs` decision
 * (f)).
 *
 * A leg that carries a score without its measured file set is exactly the
 * half-gate the rule above exists to refuse, one level down, so every leg the
 * baseline records owes both fields. The merged pair keeps its original trigger
 * — a `mutation` block exists — with one exception that the per-leg shape makes
 * necessary: a block holding NOTHING BUT `legs` is a repository whose slowest
 * leg has never completed, and demanding merged figures there would be demanding
 * a number nobody can yet measure, which is the permanently-red gate port note 1
 * exists to avoid. An EMPTY block still owes the merged pair, as it always did.
 *
 * @param {Record<string, unknown> | undefined} block the baseline's `mutation` object
 * @returns {string[]}
 */
function mutationRequiredFields(block) {
  if (!block || typeof block !== 'object') return [];
  const { legs, ...merged } = /** @type {Record<string, unknown>} */ (block);
  const legEntries = Object.entries(legs && typeof legs === 'object' ? legs : {}).filter(
    ([, leg]) => leg && typeof leg === 'object' && Object.keys(leg).length > 0,
  );
  const out =
    Object.keys(merged).length > 0 || legEntries.length === 0 ? [...MUTATION_REQUIRED_FIELDS] : [];
  for (const [id] of legEntries) {
    out.push(`mutation.legs.${id}.overall`, `mutation.legs.${id}.filesMutated`);
  }
  return out;
}

/**
 * The flake hunt's three load-bearing fields, required as soon as the baseline
 * carries a `flake` block AT ALL. Same conditional shape as
 * MUTATION_REQUIRED_FIELDS, for the same reason and one more that is specific to
 * this gate and sharper.
 *
 * THE SHARED REASON. Before the first complete run there is no measurement, and
 * both ways to satisfy an unconditional requirement then are worse than waiting:
 * invent a number, or record one from a shortened sample. `flake-run.mjs`
 * refuses to write a report at all under `--runs`/`--only` precisely so the
 * second cannot happen by accident.
 *
 * THE REASON SPECIFIC TO THIS GATE, and it is why the requirement lives here
 * rather than in `gate-surface.test.ts` where the equivalent mutation assertions
 * sit. `test:flake` runs every package suite TEN TIMES, and `gate-surface.test.ts`
 * is inside that suite. An assertion there that "the baseline carries a flake
 * record" would be a postcondition of the run asserting itself mid-run: ten runs
 * would each fail that one test, `flake.json` would report `failures: 10`, and
 * `--accept` refuses a failing report — so the record could never be written,
 * and the gate could never go green by any change to production code. That is
 * not a strict gate, it is an unsatisfiable one, and an unsatisfiable gate is
 * deleted rather than met. Checking it HERE puts it outside the sample it
 * describes, where it can actually bind.
 *
 * All three fields, not just `failures`: a zero-run sample also reports zero
 * failures, so `runs` and `e2eExecutions` are what make that number mean
 * anything. Deleting the block to escape the requirement is not a way out —
 * `meta.fields` pins the baseline's own field list as a superset.
 */
const FLAKE_REQUIRED_FIELDS = ['flake.runs', 'flake.failures', 'flake.e2eExecutions'];

/** Fields cheap enough for T0: no test artifact needed. */
const TIER0_PREFIXES = ['suppressions.', 'integrity.', 'tasks', 'meta.fields'];
/** (Port note 3) Which reports T0 is allowed to read. */
const TIER0_REPORTS = ['integrity.json'];

/**
 * Measurements produced by a TIER 2 gate, and what to do when they are absent.
 *
 * This is the narrow, named exception to decision (c), and it exists because
 * decision (c) and the tier system otherwise contradict each other. `test:mutation`
 * is Tier 2: it is hours long and does not run during `npm run ci`. Requiring a
 * FRESH `mutation.json` on every push would therefore make `audit:ratchet:full`
 * permanently red — and the cheapest escape from a permanently red gate is
 * deleting the baseline fields, which is the pressure this file exists to remove.
 *
 * DEFERRED IS NOT SKIPPED. Three things hold the field to account instead:
 *
 *   1. `owner` must still be a registered task at `tier`. Deleting `test:mutation`
 *      from the manifest, or quietly moving it to a tier that never runs, turns
 *      every field under `prefix` back into a hard UNMEASURED failure. (`tasks`
 *      is separately ratcheted as a superset, so the deletion fails twice.)
 *   2. The owning gate enforces the same floor ITSELF, at the moment it has the
 *      number: `mutation-gate.mjs` reads this baseline and fails on a lower
 *      score, a smaller denominator or a lost file. The ratchet is the second
 *      reader, not the only one.
 *   3. When the report IS fresh — inside `verify:full`, where the gate runs
 *      before this one — every field is compared for real, superset check
 *      included. Deferral is a property of the run, not of the field.
 *
 * `flake.*` is here for exactly the same reason and under exactly the same three
 * conditions. `test:flake` is ten complete runs of every suite plus the whole
 * Playwright suite three times over, measured at 84 minutes, so it is Tier 2 and
 * does not run on a push. Its own gate enforces the floor at the moment it has the
 * number (zero failures, or it exits 1), `test:flake` must still be a registered
 * tier-2 task or both fields become hard UNMEASURED failures, and inside
 * `verify:full` the report IS fresh and both are compared for real.
 *
 * Note which direction each moves, because they are opposites and that is the
 * point: `flake.runs` is higher-is-better, so the SAMPLE can never quietly
 * shrink — a gate that dropped to three runs would otherwise report a cleaner
 * bound over less evidence — while `flake.failures` is lower-is-better, so an
 * observed flake can never quietly be normalised into the baseline.
 */
const DEFERRABLE = [
  // One entry per leg, BEFORE the merged one: a field is matched to the first
  // entry whose prefix it carries, and a leg's floor is supplied by the leg's own
  // report rather than by `mutation.json`. The conditions are the merged entry's,
  // unchanged — same owner, same tier — so a leg's floor is deferred exactly as
  // long as the campaign is still a registered tier-2 gate and not a moment
  // longer.
  ...MUTATION_LEG_IDS.map((id) => ({
    prefix: `mutation.legs.${id}.`,
    report: legReportFor(id),
    owner: 'test:mutation',
    tier: 2,
  })),
  { prefix: 'mutation.', report: 'mutation.json', owner: 'test:mutation', tier: 2 },
  { prefix: 'flake.', report: 'flake.json', owner: 'test:flake', tier: 2 },
];

const deferrableForReport = (base) => DEFERRABLE.find((entry) => entry.report === base);
const deferrableForField = (path) => DEFERRABLE.find((entry) => path.startsWith(entry.prefix));

function directionFor(path, problems) {
  const direct = DIRECTION[path];
  if (direct) return direct;
  const wild = DIRECTION[path.replace(/\.[^.]+$/, '.*')];
  if (wild) return wild;
  problems.push(path);
  return null;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
const posix = (p) => p.split(sep).join('/');

/** (e) repo-relative POSIX, so absolute LCOV paths and clean-room worktrees compare. */
function normPath(p) {
  let s = posix(String(p)).trim();
  const r = posix(ROOT);
  if (s.startsWith(r)) s = s.slice(r.length);
  const m = s.match(/(?:^|\/)((?:packages|scripts|e2e|src|lib|app|tests?)\/.*)$/);
  if (m) s = m[1];
  return s.replace(/^\.?\//, '');
}

function safeStat(p) {
  try {
    return statSync(p);
  } catch {
    return null;
  }
}

function walk(dir, out = []) {
  let names;
  try {
    names = readdirSync(dir);
  } catch {
    return out;
  }
  for (const n of names) {
    const p = join(dir, n);
    const st = safeStat(p);
    if (!st) continue;
    if (st.isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

/** (f) newest source mtime: any report older than this describes a different tree. */
function newestSourceMtime() {
  let newest = 0;
  try {
    const out = execFileSync(
      'git',
      ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
      {
        cwd: ROOT,
        maxBuffer: 128 << 20,
      },
    ).toString('utf8');
    for (const rel of out.split('\0').filter(Boolean)) {
      const p = posix(rel);
      // `.testfortress/` holds the gate surface itself (manifest, ledger,
      // baseline, reports); editing the ledger must not invalidate the reports
      // it is compared against.
      if (p.startsWith('.testfortress/') || p.includes('node_modules/')) continue;
      const st = safeStat(join(ROOT, rel));
      if (st && st.mtimeMs > newest) newest = st.mtimeMs;
    }
  } catch {
    /* not a repo: no freshness check is possible */
  }
  return newest;
}

// ---------------------------------------------------------------------------
// extractors. Each returns a flat { "path.to.field": value } map.
// Regex-based so this file stays dependency-free, which is adequate for the
// well-formed output of the tools named and is the first thing to replace with
// a real parser if that stops being true.
// ---------------------------------------------------------------------------
/**
 * The LCOV totals, parsed by `lib/lcov.mjs` rather than here.
 *
 * `coverage-check.mjs` enforces the same floors at the moment it measures them,
 * and two readers of one artifact is the intended shape — but two PARSERS of it
 * would eventually disagree about what "the branch percentage" means, and the
 * more generous one would be whichever happened to run. This function is now
 * only the mapping from those totals onto baseline field names.
 */
function fromLcov(text) {
  const totals = parseLcov(text, normPath);
  return {
    'coverage.line': totals.line,
    'coverage.branch': totals.branch,
    'coverage.function': totals.function,
    'coverage.linesTotal': totals.linesTotal,
    // The branch DENOMINATOR, beside the line one. Without it `coverage.branch`
    // was a percentage with nothing behind it: deleting branches raises the ratio
    // and the ratchet reads an improvement. `filesMeasured` catches a whole file
    // leaving the measured set; it cannot see branches collapsing inside one.
    'coverage.branchesTotal': totals.branchesTotal,
    'coverage.filesMeasured': totals.filesMeasured,
  };
}

function fromJunit(xml) {
  const outer = xml.match(/<testsuites[^>]*\btests="(\d+)"/);
  if (outer) return Number(outer[1]);
  const suites = [...xml.matchAll(/<testsuite[^>]*\btests="(\d+)"/g)].map((m) => Number(m[1]));
  return suites.length ? suites.reduce((a, b) => a + b, 0) : undefined;
}

/**
 * The mutation report, read as EVIDENCE rather than as a headline.
 *
 * Three things here are deliberate:
 *
 *  - The score is RECOMPUTED from the per-mutant statuses. `mutation.json`
 *    carries an `overall` of its own, and it is not read: a gate that reports a
 *    number it did not measure is exactly what this file exists to catch, and
 *    the two computations disagreeing is a defect worth surfacing rather than
 *    hiding behind whichever one is more convenient.
 *  - `Ignored` mutants are excluded from the denominator, matching the gate's
 *    own definition and Stryker's. They are the mutants a CONFIGURATION chose
 *    not to test, which is why `mutation.totalMutants` is ratcheted upward:
 *    turning `ignoreStatic` on would raise the percentage while shrinking this
 *    number, and the smaller denominator is what fails the run.
 *  - `moduleIds` is `CORE_MODULES` UNION the baseline's own module keys (see
 *    `mutationModuleIds`), never one or the other: the declaration is what lets
 *    a newly-declared module be measured on its first run, and the baseline's
 *    memory is what stops a module deleted from the declaration quietly ceasing
 *    to be measured.
 *  - Module keys are matched with BOTH sides sanitised through `moduleKey`.
 *    A core module is a path, four of the seven end in `.ts`, and an unsanitised
 *    key would flatten to a field whose wildcard is
 *    `mutation.modules.…rateLimiter.*` — declared nowhere, so the field would
 *    fail as having no direction. Sanitising both sides cannot change which
 *    files a module claims.
 */
function fromMutationJson(json, moduleIds, prefix = 'mutation') {
  const out = {};
  if (!json.files || typeof json.files !== 'object') return out;
  const perFile = new Map();
  let total = 0;
  let killed = 0;
  for (const raw of Object.keys(json.files)) {
    const f = normPath(raw);
    let t = 0;
    let k = 0;
    for (const m of json.files[raw].mutants ?? []) {
      if (m.status === 'Ignored') continue;
      t++;
      if (['Killed', 'Timeout'].includes(m.status)) k++;
    }
    perFile.set(f, { t, k });
    total += t;
    killed += k;
  }
  out[`${prefix}.filesMutated`] = [...perFile.keys()].sort();
  out[`${prefix}.totalMutants`] = total;
  if (total) out[`${prefix}.overall`] = pct(killed, total);
  for (const mod of moduleIds) {
    let t = 0;
    let k = 0;
    for (const [f, v] of perFile) {
      if (moduleKey(normPath(f)).startsWith(moduleKey(normPath(mod)))) {
        t += v.t;
        k += v.k;
      }
    }
    if (t) out[`${prefix}.modules.${moduleKey(mod)}`] = pct(k, t);
  }
  return out;
}

const fromFlakeJson = (json) => {
  const out = {};
  if (typeof json.runs === 'number') out['flake.runs'] = json.runs;
  if (typeof json.failures === 'number') out['flake.failures'] = json.failures;
  // The SIZE of the end-to-end sample. Declared `higher` in DIRECTIONS and named
  // in FLAKE_REQUIRED_FIELDS, and it was never extracted here — so the field that
  // exists precisely to stop the e2e leg being dropped (which would LOWER
  // `failures`, look like an improvement, and leave `runs` at ten) could only
  // ever be reported UNMEASURED once a baseline recorded it. `flake.json` has
  // carried `e2eExecutions` since the gate was written; this reads it.
  if (typeof json.e2eExecutions === 'number') {
    out['flake.e2eExecutions'] = json.e2eExecutions;
  }
  return out;
};

// ---------------------------------------------------------------------------
// collect
// ---------------------------------------------------------------------------
if (!existsSync(BASELINE)) fail(`${BASELINE} not found; nothing to ratchet against`);
const baselineRaw = JSON.parse(readFileSync(BASELINE, 'utf8'));
const baselineModules = Object.keys(baselineRaw.mutation?.modules ?? {});
/**
 * Which modules get a per-module mutation score, and it is a UNION for two
 * different reasons pulling in opposite directions.
 *
 * `CORE_MODULES` is the DECLARATION: a module newly added to it must be measured
 * on the first run that has data for it, or it could never be seeded (decision
 * (h)) and the plan's higher threshold would exist only on paper. Reading the
 * declaration is also what makes the first run possible at all, since on a
 * bootstrap `baselineModules` is empty and this loop produced nothing.
 *
 * `baselineModules` is the MEMORY, and dropping it would be the cheat: a module
 * deleted from `CORE_MODULES` would stop being measured, and a baseline field
 * with no measurement is UNMEASURED and blocking under (c) — which is the
 * signal that wants to survive. Keeping both means the declaration can only ADD
 * a module, never silently retire one.
 *
 * Deduplicated on the SANITISED key because that is what the two halves have in
 * common: `CORE_MODULES` holds raw paths and a baseline key has already been
 * through `moduleKey`, which is idempotent.
 */
const unionModules = (remembered) => [
  ...new Map([...CORE_MODULES, ...remembered].map((mod) => [moduleKey(mod), mod])).values(),
];
const mutationModuleIds = unionModules(baselineModules);
/** The same union for one leg: the declaration, plus whatever that leg's floor remembers. */
const legModuleIds = (id) =>
  unionModules(Object.keys(baselineRaw.mutation?.legs?.[id]?.modules ?? {}));
const baselinePackages = Object.keys(baselineRaw.packages ?? {});
const manifestRaw = existsSync(MANIFEST) ? JSON.parse(readFileSync(MANIFEST, 'utf8')) : null;

const tier = val('--tier');
const tier0 = tier === '0';

/**
 * (h) The families this run has been asked to bring into existence. Comma
 * separated, and only ever the families NAMED here — never "everything that was
 * measured and is absent", which would let the first run after any extractor
 * change write floors nobody asked for.
 */
const seedPrefixes = (val('--seed') ?? '')
  .split(',')
  .map((entry) => entry.trim())
  .filter(Boolean);
if (seedPrefixes.length > 0 && !has('--accept')) {
  fail('--seed only applies to --accept; on its own it would compare a family that is not there');
}

/**
 * The artifacts a COMPLETE run produces, read from the manifest rather than
 * hard-coded, so registering a test task automatically extends what this gate
 * expects to see. Port note 4 turns an absent one into UNMEASURED.
 *
 * `countsTests: false` on a task keeps its JUnit report REQUIRED and FRESH while
 * leaving it out of the `tests.count` sum. Exactly one kind of task needs that:
 * one that re-runs tests another gate already counted (`test:security` runs a
 * named subset of the server suite as its own gate). Summing it would make
 * `tests.count` stop being a headcount and ratchet the same tests twice — and
 * because the field is higher-is-better, nothing would ever complain.
 */
function declaredArtifacts() {
  const junit = [];
  const coverage = [];
  for (const [task, t] of Object.entries(manifestRaw?.tasks ?? {})) {
    if (t?.composite === true) continue;
    for (const r of Array.isArray(t?.report) ? t.report : t?.report ? [t.report] : []) {
      if (String(r).endsWith('.xml')) {
        junit.push({
          task,
          rel: `${manifestRaw.reportDir}/${r}`,
          countsTests: t?.countsTests !== false,
        });
      }
    }
    for (const c of t?.coverage ?? []) coverage.push({ task, rel: posix(String(c)) });
  }
  return { junit, coverage };
}

/**
 * Which package a coverage artifact belongs to. Declared per task in the
 * manifest as a repo-relative path, so the package is the baseline key that
 * prefixes it.
 */
const packageOf = (rel) => baselinePackages.find((k) => posix(rel).startsWith(`${posix(k)}/`));

function collect() {
  const cur = {};
  const seen = [];
  const stale = [];
  const notes = [];
  /** Deferrable reports that WERE fresh in this run, by name. See the compare loop. */
  const freshDeferrable = new Set();
  /**
   * Mutation evidence that was not produced from scratch, as `{ prefix, rel }`.
   * `--accept` refuses to raise a floor from it; see (i).
   */
  const incrementalEvidence = [];
  const newestSrc = newestSourceMtime();

  const freshness = (abs, rel) => {
    const st = safeStat(abs);
    if (!st) return 'absent';
    if (newestSrc && st.mtimeMs < newestSrc) {
      stale.push(rel);
      return 'stale';
    }
    return 'fresh';
  };

  // --- the JSON reports in .testfortress/reports -------------------------
  for (const p of walk(REPORTS)) {
    const rel = posix(relative(ROOT, p));
    const base = rel.split('/').pop();
    if (tier0 && !TIER0_REPORTS.includes(base)) continue;
    // The name is checked BEFORE the mtime, deliberately. This directory also
    // holds artifacts nothing here reads (`summary.json`, this gate's own
    // output), and asking whether those are stale would let an unrelated file
    // fail the run.
    const known =
      base === 'integrity.json' ||
      base === 'warnings.json' ||
      base === 'coverage.json' ||
      base === 'deadcode.json' ||
      base === 'config.sarif' ||
      base === 'openapi-compat.json' ||
      base === 'a11y.json' ||
      base === 'gitleaks.sarif' ||
      base === 'osv.json' ||
      // EXACT names, never a substring. `test:flake` and `test:dst` both leave
      // `junit-flake-<pkg>.xml` behind — undeclared artifacts this gate does not
      // read — and a substring match made them KNOWN, so the freshness rule
      // reported three STALE reports on every push after a tier-2 run and turned
      // `audit:ratchet:full` red for a reason that had nothing to do with the
      // code. The cheapest exit from that is deleting the staleness check, which
      // is the one defence that stops a report describing a different tree.
      base === 'mutation.json' ||
      legOfReport(base) !== undefined ||
      base === 'flake.json';
    if (!known) continue;
    // A deferrable report is checked for freshness WITHOUT being recorded as
    // stale: its gate did not run in this invocation, so "older than the newest
    // source file" is the expected state on a push rather than a finding. The
    // compare loop turns that into a DEFERRED field, which is where the
    // conditions in `DEFERRABLE` are enforced.
    const deferrable = deferrableForReport(base);
    if (deferrable) {
      const st = safeStat(p);
      if (!st || (newestSrc && st.mtimeMs < newestSrc)) continue;
      freshDeferrable.add(base);
    } else if (freshness(p, rel) !== 'fresh') continue;

    let j;
    try {
      j = JSON.parse(readFileSync(p, 'utf8'));
    } catch {
      continue;
    }
    let got = {};
    if (base === 'integrity.json') {
      const s = j.summary ?? {};
      const sup = s.suppressions ?? {};
      if ((sup.count ?? s.ledgerEntries) !== undefined) {
        got['suppressions.count'] = sup.count ?? s.ledgerEntries;
      }
      if ((sup.totalHits ?? s.coveredOccurrences) !== undefined) {
        got['suppressions.totalHits'] = sup.totalHits ?? s.coveredOccurrences;
      }
      for (const [k, v] of Object.entries(s.fingerprints ?? {})) got[`integrity.${k}`] = v;
    } else if (base === 'deadcode.json') {
      // Both halves of the `deadcode` gate: knip's per-category counts and
      // jscpd's duplication, including the ceiling jscpd itself enforces.
      for (const [key, value] of Object.entries(j.deadcode ?? {})) got[`deadcode.${key}`] = value;
      for (const [key, value] of Object.entries(j.duplication ?? {})) {
        got[`duplication.${key}`] = value;
      }
    } else if (base === 'config.sarif') {
      // The per-tool numbers live in the SARIF driver's properties, which is
      // where a SARIF consumer expects tool-specific data.
      const props = j.runs?.[0]?.tool?.driver?.properties ?? {};
      for (const [tool, count] of Object.entries(props.belowError ?? {})) {
        got[`config.belowError.${tool}`] = count;
      }
      for (const [tool, count] of Object.entries(props.inputsExamined ?? {})) {
        got[`config.inputsExamined.${tool}`] = count;
      }
    } else if (base === 'openapi-compat.json') {
      // Only the size of the BASE. The breaking-change count is the gate's own
      // verdict and is already zero-or-fail; what the gate cannot see about
      // itself is a snapshot that stopped describing the API.
      const snap = j.snapshot ?? {};
      if (typeof snap.paths === 'number') got['openapi.snapshotPaths'] = snap.paths;
      if (typeof snap.operations === 'number') {
        got['openapi.snapshotOperations'] = snap.operations;
      }
      if (typeof snap.hash === 'string') got['openapi.snapshotHash'] = snap.hash;
    } else if (base === 'a11y.json') {
      // Only the three gated impacts and the size of the scanned surface. The
      // gate's own report carries the rest.
      if (typeof j.violations?.critical === 'number') got['a11y.critical'] = j.violations.critical;
      if (typeof j.violations?.serious === 'number') got['a11y.serious'] = j.violations.serious;
      if (typeof j.violations?.moderate === 'number') got['a11y.moderate'] = j.violations.moderate;
      if (typeof j.viewsScanned === 'number') got['a11y.viewsScanned'] = j.viewsScanned;
    } else if (base === 'gitleaks.sarif') {
      // Unignored findings over the whole history: gitleaks has already applied
      // `.gitleaksignore`, so every result in the report is one nothing excused.
      try {
        got['gitleaks.unignored'] = parseGitleaksSarif(j).length;
      } catch {
        /* not gitleaks' shape: unmeasured, never zero */
      }
    } else if (base === 'osv.json') {
      // One per advisory per package, the unit the gate prints, split by the
      // gate's own classifier against the same ledger: an entry the gate would
      // refuse accepts nothing here either. A report that read no package at
      // all is a scan of nothing, so it supplies no field; neither does a ledger
      // this cannot read.
      try {
        const report = parseOsvReport(j);
        const ledgerPath = join(TF, 'suppressions.json');
        const { acceptances } = existsSync(ledgerPath)
          ? readAcceptances(JSON.parse(readFileSync(ledgerPath, 'utf8')), utcToday())
          : { acceptances: [] };
        if (report.packages > 0) {
          const verdict = classifyFindings(report.vulnerabilities, acceptances);
          got['osv.vulnerabilities'] = verdict.unaccepted.length;
          got['osv.accepted'] = verdict.accepted.length;
        }
      } catch {
        /* not osv-scanner's shape, or an unreadable ledger: unmeasured, never zero */
      }
    } else if (base === 'coverage.json') {
      // ONLY the patch-coverage number. The per-package percentages, the
      // denominators and the measured file set are read from the LCOV documents
      // further down, which is the artifact the suites themselves write — this
      // gate's report would be a second-hand copy of them, and a ratchet reading
      // a number a gate re-stated rather than the one the tool emitted is how
      // the two quietly stop describing the same run.
      //
      // The value counts a LEDGERED line as covered; `coverage-check.mjs` says
      // why, and the debt it defers to is `suppressions.count`, which ratchets
      // down.
      if (typeof j.coverage?.diff === 'number') got['coverage.diff'] = j.coverage.diff;
    } else if (base === 'warnings.json') {
      // `null` means UNMEASURED in warnings.json and is deliberately not `0`;
      // passing it through as a number would fabricate a clean result.
      for (const [k, v] of Object.entries(j)) if (typeof v === 'number') got[`warnings.${k}`] = v;
    } else if (base === 'mutation.json') {
      got = fromMutationJson(j, mutationModuleIds);
      if (j.incremental !== false) incrementalEvidence.push({ prefix: 'mutation.', rel });
    } else if (legOfReport(base) !== undefined) {
      // A leg's own evidence, under the leg's own prefix. EXACT names on both
      // branches: `mutation-shared.json` contains the substring `mutation`, and
      // the substring dispatch this replaced would have read one leg's file as the
      // MERGED campaign — a smaller file set, reported as a scope regression.
      const id = /** @type {string} */ (legOfReport(base));
      got = fromMutationJson(j, legModuleIds(id), `mutation.legs.${id}`);
      if (j.incremental !== false) {
        incrementalEvidence.push({ prefix: `mutation.legs.${id}.`, rel });
      }
    } else if (base.includes('flake')) {
      got = fromFlakeJson(j);
    }
    const useful = Object.entries(got).filter(([, v]) => v !== undefined);
    if (useful.length) {
      seen.push(rel);
      for (const [k, v] of useful) cur[k] = v;
    }
  }

  if (tier0) return { cur, seen, stale, notes, freshDeferrable, incrementalEvidence };

  // --- test counts, per declared JUnit artifact (port note 4) -------------
  const { junit, coverage } = declaredArtifacts();
  let total = 0;
  let complete = junit.length > 0;
  for (const { task, rel, countsTests } of junit) {
    const abs = join(ROOT, rel);
    const state = freshness(abs, rel);
    if (state !== 'fresh') {
      complete = false;
      notes.push(`${rel} (${task}) is ${state}, so tests.count cannot be measured`);
      continue;
    }
    const n = fromJunit(readFileSync(abs, 'utf8'));
    if (n === undefined) {
      complete = false;
      notes.push(`${rel} (${task}) has no test count`);
      continue;
    }
    seen.push(rel);
    // Freshness and parseability are still REQUIRED above — the report has to
    // exist and be from this run — but a re-run of tests another gate already
    // counted does not add to the headcount.
    if (!countsTests) continue;
    total += n;
    const pkg = /junit-([a-z0-9]+)\.xml$/.exec(rel)?.[1];
    const key = baselinePackages.find((k) => k.endsWith(`/${pkg}`)) ?? pkg;
    if (key) cur[`packages.${key}.tests.count`] = n;
  }
  if (complete) cur['tests.count'] = total;

  // --- coverage, from the LCOV beside each declared Cobertura report ------
  for (const { task, rel } of coverage) {
    const pkg = packageOf(rel);
    // LCOV carries the `SF:` records the measured-file-set defence needs, and
    // vitest writes it beside the Cobertura report the manifest names.
    const lcov = posix(join(dirname(rel), 'lcov.info'));
    const abs = join(ROOT, lcov);
    const state = freshness(abs, lcov);
    if (state !== 'fresh') {
      notes.push(`${lcov} (${task}) is ${state}, so ${pkg ?? 'coverage'} cannot be measured`);
      continue;
    }
    const got = fromLcov(readFileSync(abs, 'utf8'));
    seen.push(lcov);
    for (const [k, v] of Object.entries(got)) {
      if (v === undefined) continue;
      cur[pkg ? `packages.${pkg}.${k}` : k] = v;
    }
  }

  return { cur, seen, stale, notes, freshDeferrable, incrementalEvidence };
}

// ---------------------------------------------------------------------------
// compare
// ---------------------------------------------------------------------------
/** Flatten, but keep `packages` keys intact (a package id contains a slash). */
function flatten(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj ?? {})) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (prefix === '' && k === 'packages') {
      for (const [pkg, metrics] of Object.entries(v ?? {}))
        flatten(metrics, `packages.${pkg}`, out);
    } else if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, path, out);
    else out[path] = v;
  }
  return out;
}

const base = flatten(baselineRaw);
const { cur, seen, stale, notes, freshDeferrable, incrementalEvidence } = collect();

if (manifestRaw?.tasks) cur['tasks'] = Object.keys(manifestRaw.tasks).sort();

// The committed ceilings, from source. Like `tasks` above, these are read from
// the repository rather than from a report: they are what the gates enforce, not
// what the gates measured, so they are always present and can never be
// UNMEASURED. Injected outside `collect()` for exactly that reason — `collect()`
// answers "what did this run observe", and these are not observations.
//
// The key is DOT-SANITISED, and that is load-bearing rather than cosmetic:
// `flatten` splits a baseline path on `.`, and `directionFor` only falls back to
// a wildcard over the LAST segment. A chunk literally named
// `passwordStrength.worker` would flatten to
// `bundle.budgetKb.passwordStrength.worker`, whose wildcard is
// `bundle.budgetKb.passwordStrength.*` — which is declared nowhere, so the field
// would be reported as having no direction and fail the run.
const keySafe = (name) => name.replace(/\./g, '_');
if (!tier0) {
  for (const [chunk, budget] of Object.entries(CHUNK_BUDGETS_KB)) {
    cur[`bundle.budgetKb.${keySafe(chunk)}`] = budget;
  }
  cur['bundle.defaultChunkBudgetKb'] = DEFAULT_CHUNK_BUDGET_KB;
  cur['bundle.initialPayloadBudgetKb'] = INITIAL_PAYLOAD_BUDGET_KB;
  cur['bundle.htmlShellBudgetKb'] = HTML_SHELL_BUDGET_KB;
  cur['mutationDiff.floor'] = MUTATION_DIFF_FLOOR;
  for (const [leg, budget] of Object.entries(MUTATION_DIFF_BUDGETS)) {
    cur[`mutationDiff.budget.${leg}`] = budget;
  }
  for (const [scenario, budget] of Object.entries(RESOURCE_BUDGETS)) {
    cur[`resource.budgetMs.${scenario}`] = budget.durationMs;
    cur[`resource.budgetRssMb.${scenario}`] = budget.rssGrowthMb;
    if (typeof budget.deliveredFraction === 'number') {
      cur[`resource.deliveredFractionCeiling.${scenario}`] = budget.deliveredFraction;
    }
  }
}

const inTier0 = (p) => TIER0_PREFIXES.some((t) => p.startsWith(t));
/** `meta.*` is bookkeeping; `meta.fields` is compared against the computed list below. */
const skipMeta = (p) =>
  ['version', 'recordedAt', 'commit', 'reason'].includes(p) || p.startsWith('meta.');

const regressions = [];
const improvements = [];
const missing = [];
/** Tier-2 measurements this invocation did not produce; see DEFERRABLE. */
const deferred = [];
const undeclared = [];
const absent = [];

// (d) + port note 2: required fields must be present, per package or plainly.
/**
 * The required fields a baseline document owes, and which of them it lacks.
 * A function of the document rather than of `baselineRaw`, because (h) asks the
 * same question of the baseline an `--accept --seed` is ABOUT to write.
 */
function absentRequiredFields(raw) {
  const flat = flatten(raw);
  const required = [
    ...REQUIRED_FIELDS,
    ...mutationRequiredFields(raw.mutation),
    ...(raw.flake ? FLAKE_REQUIRED_FIELDS : []),
  ];
  return required.filter(
    (req) =>
      !Object.keys(flat).some(
        (p) =>
          p === req ||
          p.startsWith(`${req}.`) ||
          (p.startsWith('packages.') && (p.endsWith(`.${req}`) || p.includes(`.${req}.`))),
      ),
  );
}
for (const req of absentRequiredFields(baselineRaw)) {
  absent.push({
    path: req,
    detail:
      'required baseline field is absent, so its gate does not exist; a metric that never enters the baseline is never checked',
  });
}

for (const [path, want] of Object.entries(base)) {
  if (skipMeta(path)) continue;
  // `[^./]`, NOT `[^.]`. The class has to exclude the separator the group
  // already consumes, or the two overlap and a key carrying many slashes with no
  // LATER dot has exponentially many parses that the failed match walks in turn
  // (CodeQL `js/redos`). Measured on `[^.]` in isolation: 16 ms at 20 slashes,
  // 252 ms at 24, 1.0 s at 26 — a clean doubling per character.
  //
  // It is UNREACHABLE from here, and deliberately fixed anyway. `flatten` above
  // emits a `packages.`-prefixed key only by recursing into a package's metrics
  // OBJECT, so every path this sees has the form `packages.<pkg>.<leaf>` and
  // always carries a dot after the package id — which means the first greedy
  // attempt always succeeds and the expression never backtracks. There is
  // therefore NO input that distinguishes the two expressions, and no honest
  // test can be written for this change: one was written, and it passed against
  // both, which is the definition of decoration. The repair is kept because it
  // costs one character, removes a real error-severity finding rather than
  // baselining it, and stops being free the day `flatten` changes shape. The
  // language is unchanged: every `/` the class used to be able to eat is eaten
  // by `(?:\/…)*` instead.
  const lookup = path.startsWith('packages.')
    ? path.replace(/^packages\.[^./]*(?:\/[^./]*)*\./, '')
    : path;
  const dir = directionFor(lookup, undeclared);
  if (!dir || dir === 'info') continue;
  if (tier0 && !inTier0(path)) continue;

  const got = cur[path];
  if (got === undefined) {
    // A Tier 2 measurement whose gate is still registered at its declared tier
    // is DEFERRED, not unmeasured — see the DEFERRABLE table. Anything else,
    // including a deferrable field whose owning task has been deleted or moved,
    // is the hard failure decision (c) requires.
    //
    // Deferral is a property of the RUN, and only of a run in which the field's
    // own report was absent or stale. A report that IS fresh and simply does not
    // carry the field — a leg in which a core module scored no mutants, a run
    // that tested none at all and so emitted no `overall` — measured this tree
    // and did not find the thing the floor names. That is the hard failure (c)
    // describes, not a tier-2 gate that has yet to run, and deferring it would
    // leave the gate as the only reader of a regression the ratchet exists to
    // catch a second time.
    const deferrable = deferrableForField(path);
    const owner = deferrable ? manifestRaw?.tasks?.[deferrable.owner] : undefined;
    const reportRan = deferrable ? freshDeferrable.has(deferrable.report) : false;
    if (deferrable && owner?.tier === deferrable.tier && !reportRan) {
      deferred.push({ path, want, owner: deferrable.owner, report: deferrable.report });
      continue;
    }
    missing.push({
      path,
      want,
      detail: !deferrable
        ? 'no fresh report supplies this field; a metric that stops being measured stops being a gate'
        : reportRan
          ? `${deferrable.report} is fresh and does not measure this field, so the floor it names was not found in this tree`
          : `${deferrable.owner} is no longer a registered tier-${String(deferrable.tier)} task, so nothing produces ${deferrable.report}`,
    });
    continue;
  }
  if (dir === 'pin') {
    if (String(got) !== String(want)) {
      regressions.push({ path, want, got, dir, detail: 'pinned value changed' });
    }
    continue;
  }
  if (dir === 'superset') {
    const w = new Set(Array.isArray(want) ? want : []);
    const g = new Set(Array.isArray(got) ? got : []);
    const lost = [...w].filter((x) => !g.has(x));
    if (lost.length) {
      const why =
        path === 'tasks'
          ? 'a registered gate disappeared, so it can no longer fail'
          : path === 'meta.fields'
            ? 'a baseline field was deleted, which silently removes its gate'
            : 'something stopped being measured, which raises a percentage while covering less code';
      regressions.push({
        path,
        want: w.size,
        got: g.size,
        dir,
        detail: `${lost.length} entr(ies) no longer present, e.g. ${lost.slice(0, 3).join(', ')}: ${why}`,
      });
    } else if (g.size > w.size) improvements.push({ path, want: w.size, got: g.size, dir });
    continue;
  }
  const nw = Number(want);
  const ng = Number(got);
  if (Number.isNaN(nw) || Number.isNaN(ng)) continue;
  const worse = dir === 'higher' ? ng < nw : ng > nw;
  const better = dir === 'higher' ? ng > nw : ng < nw;
  if (worse) regressions.push({ path, want: nw, got: ng, dir, detail: `${dir}-is-better` });
  else if (better) improvements.push({ path, want: nw, got: ng, dir });
}

// (d) pin the baseline's own field list, so a later deletion is a regression.
const currentFields = Object.keys(base)
  .filter((p) => !skipMeta(p) && p !== 'meta.fields')
  .sort();
if (Array.isArray(baselineRaw.meta?.fields)) {
  const lost = baselineRaw.meta.fields.filter((f) => !currentFields.includes(f));
  if (lost.length) {
    regressions.push({
      path: 'meta.fields',
      want: baselineRaw.meta.fields.length,
      got: currentFields.length,
      dir: 'superset',
      detail: `baseline field(s) deleted: ${lost.slice(0, 3).join(', ')}`,
    });
  }
}

// ---------------------------------------------------------------------------
// (h) seeding a family the baseline has never recorded
// ---------------------------------------------------------------------------
// Evaluated HERE, before `blocking`, and not inside the `--accept` branch: an
// undeclared measured field has to reach `undeclared` while that count still
// means something, or seeding would be the one way into the baseline that
// decision (b) does not police.
const seeded = [];
if (seedPrefixes.length > 0) {
  const remembered = new Set(
    Array.isArray(baselineRaw.meta?.fields) ? baselineRaw.meta.fields : [],
  );
  for (const prefix of seedPrefixes) {
    const under = (p) => p === prefix || p.startsWith(`${prefix}.`);
    const present = Object.keys(base).filter(under);
    if (present.length > 0) {
      fail(
        `--seed ${prefix}: the baseline already records ${String(present.length)} field(s) under ` +
          `"${prefix}" (e.g. ${present[0]}). A family that exists moves through --accept's improving ` +
          'direction; seeding it field by field would walk around the required-field check.',
      );
    }
    const forgotten = Object.keys(cur).filter((p) => under(p) && remembered.has(p));
    if (forgotten.length > 0) {
      fail(
        `--seed ${prefix}: meta.fields still names ${forgotten.slice(0, 3).join(', ')}, so this ` +
          'family was recorded once and then removed. Re-recording it from a fresh run would be a ' +
          'reduction with no comparison: that is a BASELINE-REDUCTION ledger entry and judge ' +
          'sign-off, not a seed.',
      );
    }
    const measured = Object.keys(cur).filter(under).sort();
    if (measured.length === 0) {
      fail(
        `--seed ${prefix}: nothing under "${prefix}" was measured by this run, so there is no ` +
          'evidence to record. Run the gate that produces it, then seed from the same tree.',
      );
    }
    for (const path of measured) {
      const dir = directionFor(path, undeclared);
      if (!dir || dir === 'info') continue;
      seeded.push({ path, value: cur[path], dir });
    }
  }
}

// (h) An ABSENT required field is the one blocking finding a seed is the cure
// for: refusing to seed `mutationDiff` because `mutationDiff.floor` is absent
// would make a new required family impossible to record at all. Only a field
// this very run seeds is released, and the document about to be written is
// checked for completeness before it is written (see the accept branch).
const seededUnder = (req) => seeded.some((s) => s.path === req || s.path.startsWith(`${req}.`));
const blockingAbsent = absent.filter((a) => !seededUnder(a.path));
const blocking =
  regressions.length + missing.length + blockingAbsent.length + undeclared.length + stale.length;

// ---------------------------------------------------------------------------
// accept, or report
// ---------------------------------------------------------------------------
if (has('--accept')) {
  const reason = val('--reason');
  if (!reason) {
    fail(
      '--accept requires --reason; an unexplained baseline edit is what the ratchet exists to prevent',
    );
  }
  // `--tier 0` compares a SUBSET, so `blocking` below would be computed without
  // ever looking at coverage, the measured file set or the test count. Accepting
  // from that position writes a new baseline while a regression it never
  // examined still stands, which is the "refuses while anything is failing"
  // guarantee quietly narrowed to "refuses while a cheap field is failing".
  if (tier !== undefined) {
    fail(
      '--accept requires the FULL comparison; drop --tier so every field is examined before a baseline is written',
    );
  }
  if (blocking) {
    console.error('ratchet-check: refusing to accept while anything is failing or unmeasured.');
    for (const r of regressions) {
      console.error(
        `  REGRESSION ${r.path}: ${JSON.stringify(r.want)} -> ${JSON.stringify(r.got)} (${r.dir}-is-better)`,
      );
    }
    for (const m of missing) console.error(`  UNMEASURED ${m.path}`);
    for (const a of blockingAbsent) console.error(`  ABSENT     ${a.path}`);
    // Printed because (h) made it reachable from an accept run: a seeded family
    // carrying a field with no declared direction blocks here, and a refusal
    // that names nothing is a refusal nobody can act on.
    for (const u of undeclared) console.error(`  UNDECLARED ${u}`);
    for (const s of stale) console.error(`  STALE      ${s}`);
    console.error(
      'A justified reduction needs a BASELINE-REDUCTION ledger entry and judge sign-off, then re-run.',
    );
    await exitAfterOutput(1);
  }
  // (i) A mutation floor is banked ONLY from evidence measured from scratch.
  // Stryker's incremental mode reuses a mutant's previous result whenever its
  // code and its killing test are unchanged — and it does not see a change to
  // anything else: a dependency, the harness, the toolchain, or the load the
  // machine was under when the result was first recorded. A CPU-starved Timeout
  // counts as a kill, so an incremental run can carry a busy machine's inflated
  // score straight into a floor that is then permanent. The gate records
  // `incremental` in every report it writes; anything other than an explicit
  // `false` is refused here, which also covers a report too old to say.
  const raisedFromIncremental = [...improvements.map((i) => i.path), ...seeded.map((x) => x.path)]
    .map((path) => ({
      path,
      // The field's OWN evidence: a leg's fields come from that leg's report, so
      // the merged report's `mutation.` prefix must not claim them — an
      // incremental campaign run says nothing about a leg measured from scratch.
      evidence: incrementalEvidence.find(
        (e) =>
          path.startsWith(e.prefix) &&
          (e.prefix !== 'mutation.' || !path.startsWith('mutation.legs.')),
      ),
    }))
    .filter((entry) => entry.evidence);
  if (raisedFromIncremental.length > 0) {
    const first = /** @type {{ path: string, evidence: { rel: string } }} */ (
      raisedFromIncremental[0]
    );
    fail(
      `refusing to raise ${first.path} (and ${String(raisedFromIncremental.length - 1)} more) from ` +
        `${first.evidence.rel}, which was not measured from scratch. Re-run the gate with --full ` +
        '(npm run test:mutation -- --full, optionally with --leg=<id>) and accept from that run.',
    );
  }
  const next = JSON.parse(JSON.stringify(baselineRaw));
  const setPath = (o, p, v) => {
    const keys = p.startsWith('packages.')
      ? ['packages', p.split('.')[1], ...p.split('.').slice(2)]
      : p.split('.');
    let n = o;
    for (const s of keys.slice(0, -1)) n = n[s] ??= {};
    n[keys.at(-1)] = v;
  };
  for (const i of improvements) setPath(next, i.path, cur[i.path]);
  // (h) A seeded field is written from the same `cur` the comparison would have
  // read; the difference is that nothing was compared, which is why it is
  // reported separately below rather than counted as an improvement.
  for (const s of seeded) setPath(next, s.path, s.value);
  // (h) A seed may not WRITE the half-gate the required-field rule refuses to
  // READ. Seeding a sub-family is legitimate — once one leg is banked, the next
  // leg is `--seed mutation.legs.<id>`, because `mutation` is then partly present
  // — but a sub-family can also be `mutation.legs.client.overall` alone, and that
  // would record a score with no measured file set behind it. Checked on the
  // document about to be written, and fatal before anything is written.
  if (seeded.length > 0) {
    const incomplete = absentRequiredFields(next).filter(
      (req) => !absentRequiredFields(baselineRaw).includes(req),
    );
    if (incomplete.length > 0) {
      fail(
        `--seed would record a baseline missing required field(s) ${incomplete.join(', ')}: ` +
          'a floor without its measured file set is a gate with its scope defence switched off. ' +
          'Seed the whole unit (for a leg, --seed mutation.legs.<id>).',
      );
    }
  }
  next.recordedAt = new Date().toISOString().slice(0, 10);
  next.reason = reason;
  try {
    next.commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT })
      .toString()
      .trim();
  } catch {
    /* leave the recorded commit as it was */
  }
  next.meta = {
    ...(next.meta ?? {}),
    fields: Object.keys(flatten(next))
      .filter((p) => !skipMeta(p) && p !== 'meta.fields')
      .sort(),
  };
  writeFileSync(BASELINE, `${JSON.stringify(next, null, 2)}\n`);
  // `--json` means stdout carries exactly one JSON document and nothing else,
  // the same contract the pipeline runner honours; the human line goes to
  // stderr so a machine consumer of an accept run is not handed a mixed stream.
  const accepted = {
    accepted: improvements.map((i) => ({ path: i.path, value: cur[i.path] })),
    seeded: seeded.map((s) => ({ path: s.path, value: s.value, dir: s.dir })),
    reason,
    regressions: [],
    missing: [],
    absent: [],
    undeclared: [],
    staleReports: [],
    deferred,
    improvements,
  };
  if (has('--json')) console.log(JSON.stringify(accepted, null, 2));
  else
    console.log(
      `ratchet-check: accepted ${String(improvements.length)} improvement(s)` +
        (seeded.length > 0
          ? ` and SEEDED ${String(seeded.length)} field(s) compared against nothing: ` +
            `${seeded.map((s) => s.path).join(', ')}`
          : '') +
        `. Reason: ${reason}`,
    );
  await exitAfterOutput(0);
}

const result = {
  checkedAt: new Date().toISOString(),
  tier: tier ?? 'all',
  reportsRead: seen,
  regressions,
  missing,
  absent,
  undeclared,
  staleReports: stale,
  deferred,
  notes,
  improvements,
};
// The two tiers write two files. One report name shared by two registered tasks
// would mean the second run silently overwrites the first's evidence, and the
// gate surface's own drift test forbids it.
if (existsSync(REPORTS)) {
  writeFileSync(
    join(REPORTS, tier0 ? 'ratchet-tier0.json' : 'ratchet.json'),
    `${JSON.stringify(result, null, 2)}\n`,
  );
}

if (has('--json')) console.log(JSON.stringify(result, null, 2));
else {
  for (const a of absent) console.error(`ABSENT       ${a.path}  ${a.detail}`);
  for (const u of undeclared) {
    console.error(
      `NO-DIRECTION ${u}  no direction declared for this field; add it to DIRECTION rather than guessing`,
    );
  }
  for (const s of stale) {
    console.error(
      `STALE        ${s}  older than the newest source file, so it describes a different tree`,
    );
  }
  for (const d of deferred) {
    console.error(
      `DEFERRED     ${d.path}  (baseline ${JSON.stringify(d.want)})  not measured in this run; ` +
        `${d.owner} is tier 2 and produces ${d.report}. It enforces this floor itself.`,
    );
  }
  for (const n of notes) console.error(`note         ${n}`);
  for (const m of missing) {
    console.error(`MISSING      ${m.path}  (baseline ${JSON.stringify(m.want)})  ${m.detail}`);
  }
  for (const r of regressions) {
    console.error(
      `REGRESSION   ${r.path}  ${JSON.stringify(r.want)} -> ${JSON.stringify(r.got)}  ${r.detail}`,
    );
  }
  for (const i of improvements) {
    console.error(`improved     ${i.path}  ${JSON.stringify(i.want)} -> ${JSON.stringify(i.got)}`);
  }
  console.error(
    `\nratchet: ${regressions.length} regression(s), ${missing.length} unmeasured, ${absent.length} absent-from-baseline, ` +
      `${undeclared.length} undeclared-direction, ${stale.length} stale report(s), ` +
      `${deferred.length} deferred to a tier-2 gate, ` +
      `${improvements.length} improvement(s) from ${seen.length} report(s).`,
  );
  if (improvements.length && !blocking) {
    console.error('Run with --accept --reason "..." to record the improvements.');
  }
}

await exitAfterOutput(blocking ? 1 : 0);
