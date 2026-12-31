# Contributing to H-Vault

Thanks for considering a contribution. H-Vault is a password manager, so the bar for
correctness is higher than usual — this document is short, but the parts about the
pipeline and about tests are not optional.

**Found a security vulnerability? Do not open an issue or a PR.** Follow
[SECURITY.md](SECURITY.md) and report it privately.

## Getting set up

You need **Node 24+** (pinned in `.nvmrc`), **Docker** (for the development MongoDB and
object storage, and for the gates that start containers: `e2e`, `a11y`, `sandbox`, `storage` and
`docker`, and in the release tier `deploy` and `flake`), and **two Playwright
browsers** — the end-to-end gate declares a Chromium project over every spec and a Firefox
project over the clipboard and auto-lock specs, and a browser that is not installed fails
those specs outright rather than reporting "could not run":

```bash
npx playwright install --with-deps chromium firefox
```

```bash
git clone https://github.com/Hiprax/h-vault.git
cd h-vault
npm install                                   # installs all workspaces
cp .env.example .env                          # then set the three required secrets
docker compose -f docker-compose.dev.yml up -d hvault-db hvault-s3   # MongoDB + object storage only
npm run build:shared                          # shared must be built before server/client
npm run dev                                   # http://localhost:5173
```

`packages/shared` is a build-time dependency of both other packages. If the server or
client fails to resolve `@hvault/shared`, you skipped `npm run build:shared`.

TypeScript is installed twice, on purpose. `@typescript/native` is TypeScript 7, the native
compiler: it owns `tsc` and runs every build and `npm run type-check`. The package name
`typescript` is an alias for the TypeScript 6 API, which the linter's type-aware rules and a few
server suites import, because TypeScript 7 ships no JavaScript API. Leave both as they are:
`packages/server/tests/toolchain-resolution.test.ts` fails if `tsc` stops being TypeScript 7 or
`typescript` leaves the range the linter supports. Vitest is held at 4.1.x for a similar reason:
the mutation runner has to select each test by the name Vitest matches, and the same test file
pins that naming. Runner 10.1 joins names with `' > '` on Vitest 5 (older runners selected no test
inside a `describe` block there, so every mutant "survived"), but that is not yet proven on this
repository's suites, so the test also fails on a Vitest 5 upgrade until it is revisited.

Dependency install scripts have a recorded review policy: the root `package.json` `allowScripts`
field approves each one pinned to the version that was reviewed, and denies the rest. When a
dependency bump moves one of the approved packages to a new version, `npm install` names it as
not yet covered; read what its script does, then record the decision with
`npm approve-scripts <pkg>` or `npm deny-scripts <pkg>` rather than editing the field by hand.
`npm approve-scripts --allow-scripts-pending` lists anything still outstanding.

The dev stack also brings up the object storage the document store writes to, on
`127.0.0.1:3900` with fixed development credentials. A host-run `npm run dev` does not pick
those up on its own — the document store stays off until you add them to `.env`, which is
why `.env.example` ships them empty:

```bash
S3_ENDPOINT=http://127.0.0.1:3900
S3_BUCKET=hvault-documents
S3_ACCESS_KEY_ID=hvaultdev
S3_SECRET_ACCESS_KEY=dev-only-not-a-real-secret-key!!
```

All four or none: a partial set disables the feature with a warning. The values are the
literals in `docker-compose.dev.yml`, and the endpoint is `127.0.0.1` rather than
`hvault-s3` because your server is on the host, not inside the stack's network.

The client dev server binds **5173** (Vite's default) and the API binds 5000. If 5173 is
taken on your machine, override it through the process environment — Playwright's E2E
config reads the same variable, so both move together:

```bash
VITE_PORT=5180 npm run dev
```

Set it in your shell, not in `.env`: Vite does not load the root `.env`. On Windows, if a
dev port fails with `EACCES` rather than `EADDRINUSE`, the OS has reserved it (Hyper-V /
WSL2 / Docker claim dynamic ranges); list them with
`netsh int ipv4 show excludedportrange protocol=tcp` and pick a port outside them.

## The pipeline runs on your machine, not on a runner

There is **no CI workflow that tests your code**. The `pre-push` hook runs the entire
pipeline locally — thirty-three gates including the full test suite, the export-format
goldens, patch coverage on the lines you changed, a smoke run of the built artifact, a
browser rendering every document preview under that artifact's own headers, the
browser bundle's size budgets, the storage port against a real object-storage engine in a
container, container builds with Trivy scanning, two security scanners (gitleaks over every
commit in the history, osv-scanner over every package in the lockfile), and a static-analysis
pass (CodeQL where its CLI is installed, otherwise Semgrep CE or OpenGrep, with the gate
naming the engine that answered) — and refuses the push if any of them fail. A
commit pushed without one of the escape hatches below has passed every T0 and T1 gate, and the
release workflow runs the same `npm run ci` again before it publishes. Eight further gates sit in the
release tier: `fuzz`, whose suites still run inside the ordinary test gates on every push
so that only the separately-reported, deadline-bounded run is held back; `resource`, the
volume and memory budgets, which builds ten-thousand-item vaults and therefore both takes
a minute and needs a machine that is not running three other workers for its numbers to
mean anything; `upgrade`, which reads a vault and a `.env` written by the previous release
and, like `fuzz`, keeps its assertions on the push tier while the named, deadline-bounded
run waits for a release; `recovery`, which restores a backup onto a second database and
kills a real server process mid-write, and which needs its deadline more than any other
gate because it spawns processes in order to kill them; `dst`, which re-runs the whole
suite in `America/New_York` because everything this application renders about time is
computed in local time and every other gate runs where local time and UTC are the same
thing; `deploy`, the deployment clean room, which stands the whole Compose stack up from
nothing and is far too heavy for a hook — its fast sibling `smoke` covers the built
artifact on every push; `flake`, ten complete runs of every suite in ten different
shuffled orders plus the Playwright suite three times over, measured at 84 and 79 minutes
on two separate runs; and `mutation`, the oracle, which re-runs the suite once per mutant.
`mutation` is measured in DAYS on a four-core machine, not in hours: its `shared` leg takes
17m14s from scratch, but 41 % of the `server` leg's roughly 12,900 mutants are static — a static mutant has no
per-test coverage, so it is run against the whole suite, and that suite boots a real mongod
per file. Measured at about one mutant per minute per runner, which is 120-130 hours for
that leg alone. Plan for it, and never make it cheap by narrowing what it mutates or by
raising its concurrency: the first shrinks the score's denominator and the second turns
slow tests into timeouts, which Stryker counts as kills.
All eight run in `npm run verify:full`.

`mutation` is split rather than postponed, which is the rule for every expensive gate here.
Its cheap half, `mutation-diff`, runs on every push at T1: it mutates only the lines your
change touched (against the same merge base `coverage` uses), from scratch, and fails below
a committed 85%. A change that owns more mutants than a leg's committed budget is tested on
a sample keyed to the merge base, always including every changed file, and the report says
so. Its cost is mostly the dry run over the tests related to the files you changed: under a
minute for a `shared` change, several minutes once a widely imported server or client module
is involved. On top of that, a static mutant (module-scope code: a Zod bound, a route table, a
message constant) that you leave SURVIVING re-runs every test related to its file, so the
assertion that kills it also makes the gate faster. A survivor it names is a line whose
behaviour no test pins: write the assertion, or, if no test can kill it, add a dated
`EQUIV-MUTANT` entry to the suppression ledger for that file. The campaign itself banks a floor per leg, and a floor is recorded only from a
from-scratch run: `npm run test:mutation -- --leg=<id> --full`, then `npm run audit:ratchet:full`,
then `node scripts/ci/ratchet-check.mjs --accept --seed mutation.legs.<id> --reason "..."` (the
very first leg of all is `--seed mutation`). Today only the `shared` leg is banked (88.64% of
2,633 mutants); `client` (about 20 hours from scratch) and `server` (120-130 hours) are not, so
`test:mutation`, and with it `npm run verify:full`, exits 1 naming them UNBANKED until an operator
banks each in an idle window.

The gates are grouped into tiers by how long they take, so there is something worth
running at every point in the loop:

```bash
npm run verify:fast               # the fast tier (T0): engines, secrets, lint, format, types, integrity, ratchet
npm run ci                        # everything the pre-push hook runs (T0 + T1)
npm run verify:full               # the above plus the release tier (T0 + T1 + T2)
npm run ci:local                  # all of it again, from a fresh worktree at HEAD (clean room)
npm run ci -- --list              # the gates, their tiers, and what each one replaces
npm run ci -- --only=lint,test    # a subset, while iterating
npm run ci -- --bail              # stop at the first failure instead of running them all
npm run ci -- --json              # one JSON document describing the run
```

Tiers are **cumulative** — `verify` is a superset of `verify:fast`, and `verify:full` of both — so
a gate cannot be demoted out of the push gate by moving it down a tier. Each has a stated budget on
the reference machine: **T0 90 s**, **T1 12 minutes**, **T2 unbounded**. Those are design budgets
rather than gates, because the wall clock of your laptop is not a property of this repository and
failing a push over it would only teach people to reach for `--no-verify`. They are still measured:
every run records `budgetSeconds` beside its own `durationMs` in `summary.json` and prints the
comparison. The numbers live in `scripts/ci/lib/tiers.mjs`. If you add a gate to T0, re-measure, and
know before you start that there is very little left to spend. The measurement splits
by what else the machine was doing: on an idle four-core box it is
**1m 18s**, five runs spanning a single second, which is twelve seconds inside
the 90 s budget; on the same four cores running unrelated work it is
**1m 19s to 2m 44s**. The runner says which on every run. `lint` and `format` are 61 s of
the idle 78 s and 1m 42s to 2m 00s of a busy run — more than the whole budget between
them — so that is where any new gate's time would have to come from. `type-check` is 13
to 32 s only because every tsc invocation keeps incremental build information in
`.cache/tsbuildinfo/`; a cold run — a fresh clone, or the clean room — measures about
1m 24s instead.

The obvious way to buy that back has already been tried and rejected: ESLint's
`concurrency: 'auto'` measured 4-4 on wall clock over eight interleaved pairs of runs
while costing +37.5 % CPU and +0.95 GB of peak memory in every one of them, because
`projectService: true` makes each worker thread build its own TypeScript program. It is
backwards for this tier twice over — the extra CPU only turns into wall clock when cores
are idle, which is when the tier already fits, and it costs most when the machine is
busy, which is the only time the tier needs help. The measurement is recorded beside the
constructor in `scripts/ci/lint-gate.mjs`, so please read it before spending an afternoon
reproducing it.

The runner **aggregates by default**: it runs every selected gate and reports all the
failures, rather than costing you a round trip per failure. A gate whose dependency
failed is reported as not reached rather than run again to fail the same way.

Exit codes carry meaning. `0` is a pass, `1` means a gate failed, and `2` means a gate
**could not run** — a missing prerequisite, a misconfiguration, or a gate that passed
without writing the report it promises. Treat a `2` as "we do not know yet", never as a
soft pass.

Every gate leaves a machine-readable report in `.testfortress/reports/` (JUnit XML for
the suites, SARIF for lint, JSON for the secret scan, and each gate's transcript beside
them). `.testfortress/verify.json` is the registry: for each gate, its canonical name,
the command that runs it, its tier, its criterion and its report. The pipeline checks
itself against that file on every run and refuses to start if the two disagree, so a
gate can never quietly stop being the thing the registry says it is.

`verify:fast` deliberately does not build; it consumes `packages/shared/dist` rather
than producing it. Run `npm run build:shared` once after a clean checkout — the runner
will tell you so if you forget.

Run `npm run ci` before you open a pull request.

### Fifteen gates whose failure asks for something specific

Most gates tell you what to fix. These fifteen are worth reading before you meet them,
because the obvious way past each of them is the wrong one.

- **`coverage`** holds each package to the line, branch and function coverage already
  recorded for it, and requires **100% coverage of the production lines your change
  touches**. The package percentages are an average over thousands of lines, so a new
  module with no tests at all barely moves them; this is the gate that notices. Three
  things are worth knowing before you meet it. First, **branch coverage is the thin
  metric**: it sits only a few points above the 90% threshold in server and client (the
  current floors are in `.testfortress/baseline.json`), so a handful of uncovered
  `if`/`??`/`?.`/default-parameter arms in one new module will fail the run. Budget branch
  tests, not just line tests. Second, a changed production file that appears in **no**
  coverage report fails the gate by name, because a file nothing measured is otherwise
  indistinguishable from a file that does not exist, and it would read as 100% patch
  coverage over zero lines. Third, the **only** way to ship an uncovered line is a dated,
  owned, expiring `COV-DIFF-EXEMPT` entry in `.testfortress/suppressions.json` naming that
  file and bounding how many lines it excuses — there is no pragma, no ignore file and no
  `--fail-under` to lower, and the entry stops excusing anything the day it expires. It
  needs `diff-cover` on your `PATH` (`uv tool install diff-cover==10.4.1`, or
  `pipx install diff-cover==10.4.1`); without it the gate reports **could not run** rather than
  passing quietly. The release workflow installs the exact, hash-locked set in
  `scripts/ci/requirements-diff-cover.txt`; installing from that file (see "Refreshing the
  release workflow's pins" below) gives you the same version it runs.

- **`deadcode`** runs `knip` (unused files, exports, exported types and dependencies, plus
  dependencies used without being declared) and `jscpd` (duplication). The answer to a
  finding is to **delete the code** — or to drop the `export` keyword when a symbol is only
  used inside its own module, or to declare a dependency that is genuinely used. Neither
  `knip.jsonc` nor `.jscpd.json` has an ignore list, and adding one is not an option: an
  ignore entry is how a dead-code gate goes green without a line being removed.
- **The duplication ceiling in `.jscpd.json` is the measured value and only ever falls.**
  `.testfortress/baseline.json` records the same number with a lower-is-better direction,
  so raising the ceiling to make room for a new clone fails the `ratchet-full` gate.
- **`config`** lints the release workflow (`actionlint`), the three Dockerfiles (`hadolint`) and
  the OpenAPI document that `packages/server/src/config/swagger.ts` builds (`spectral`). It
  fails on error-level findings; everything below that is counted into
  `warnings.audit:config` in the baseline, where it can be paid down and cannot grow. It
  needs `actionlint` and `hadolint` on your `PATH`; without them the gate reports **could
  not run** rather than passing quietly.
- **`openapi`** asks a different question from `config`: not whether the OpenAPI document is
  well-formed, but whether shipping it would break somebody's client. `oasdiff` compares the
  document the server generates against `packages/server/openapi.snapshot.json` — the
  committed contract of the release that snapshot names — and a breaking change fails unless
  the root `package.json` MAJOR has been raised in the same commit. Removing a field from a
  response breaks no type and fails no test, which is exactly why it needs its own gate.
  **The snapshot moves only in the same commit as the version it describes**; refreshing it
  on its own erases the evidence of whatever it was about to be compared against. It needs
  `oasdiff` on your `PATH`; without it the gate reports **could not run**.
- **`security`** runs the cross-user authorization matrix. It reads the real Express router
  stack and compares it against `packages/server/tests/support/routeTable.ts`, which
  classifies every route: its method and path, whether the path carries an id the caller
  must own, whether authentication and CSRF apply, and which rate limiters are mounted.
  **Adding an endpoint fails this gate until the route is classified there** — that is the
  point of it, because the cross-user coverage it replaced was written per endpoint by hand
  and a new route silently got none. Classifying a route as taking an owned id then fails
  the matrix until the route is given a scenario. Neither deleting a row nor dropping a file
  from `SECURITY_SUITE` is an answer to a red run here; both are how this gate stops
  checking the thing it exists to check.
- **`e2e`** and **`a11y`** drive Playwright against a stack `e2e/start-server.ts` starts
  from nothing: the dev server, an in-memory MongoDB on the standard port, and the same
  pinned object-storage engine, in a container. **Both declare the `docker` CLI**, and
  the reason is worth stating because it is not obvious from the gate names: with no
  engine the server reports `documents: { enabled: false }`, the client hides the whole
  section, and the document journeys plus nine of the forty-one scanned accessibility views
  fail with symptoms that say nothing about the code. Without a daemon both report **could
  not run** rather than passing quietly. `flake` inherits the same requirement, because
  the Playwright suite is three of the runs it makes. **`a11y` blocks on every axe finding
  graded moderate, serious or critical**, so a new page needs a `<main>` (inside
  `AppLayout` it has one; a full-screen page uses `StandalonePage`), exactly one `h1`, and
  headings that step down one level at a time; only minor findings are recorded without
  failing the run.
- **`sandbox`** renders every document preview in a real browser against the BUILT
  artifact in production mode — the one browser run in which `/sandbox.html` arrives
  under its own Content-Security-Policy, because the dev server `e2e` and `a11y` drive
  sends none. It needs the `docker` CLI for the same storage engine, and a build. A red
  run names the preview that broke, and three things are asserted about each frame: it
  was served under exactly ONE policy equal to `packages/server/src/config/sandboxCsp.ts`,
  its renderer finished (audio reached its metadata, an image decoded), and the engine
  raised no policy violation except images a document names by address (the hostile corpus's
  third-party images, and this server's own address, which F-10 gave no image source). **Never answer a
  refused `blob:`, `data:` or module source by widening the policy**, and never by
  weakening the violation check: read the violation the report names, then decide whether
  the renderer or the policy changed. The same specs run again behind the Compose stack's
  Nginx inside `deploy`.
- **`storage`** runs the storage port against the real object-storage engine, in a
  container, on a loopback port — the same `StorageProvider` contract the in-memory double
  passes on every other gate, plus the cases only a real engine can answer. Read a red run
  here as a disagreement between the double and the engine, and **the double is the
  suspect**: everything else in the push tier asserts against it, so a belief encoded there
  is a belief the rest of the suite cannot question. The one answer that is never right is
  to relax a server-side rule until the engine's behaviour is acceptable — the gate's
  headline case is that the engine STORES a non-final part that is one byte short, which
  moves every later segment boundary and makes the document permanently unopenable, so the
  server's refusal is the only thing there is. It needs the `docker` CLI; without it the
  gate reports **could not run** rather than passing quietly, exactly like `docker` and
  `deploy`.
- **`property`** runs the property-based suites, which GENERATE their inputs, once in
  `UTC` and once in `America/New_York`. A failure names a counterexample and the seed that
  reproduces it. **The fix is never to narrow the generator.** Shrink the counterexample,
  decide whether the code or the property is wrong, and commit that exact case as a named
  regression test beside the property — the suite then only ever gains cases. A generator
  constraint is legitimate only when the excluded inputs are ones the property genuinely
  does not claim anything about, and it carries a comment saying which and why. The two
  timezones are not interchangeable: `combineExpiry`'s repeated-hour branch cannot be
  reached in a zone with no daylight-saving transition, so the second leg is the only
  thing standing between that fix and a silent regression.
- **`flake`** runs every suite ten times, each in a different shuffled order derived from
  the one pinned seed, and the Playwright suite three times over with retries pinned off.
  Its verdict is a **rate**, and the report says what that rate licenses you to claim: ten
  clean runs bound the per-run flake probability near one in ten, they do not establish
  zero. **A red run here is a bug report about the code or the harness, never noise.** The
  three things that look like fixes and are not: a `retries` count (which reports that a
  test passed eventually — the pipeline used to carry `--retries=2` and it concealed two
  genuine failures, recorded in `e2e/helpers.ts`), a raised timeout (which converts a race
  into a slower race), and pinning the suite to one worker (which hides shared state
  instead of finding it). The two real answers are to fix it at its cause, or — if you
  genuinely cannot yet — to quarantine that one test in its own task with a dated,
  expiring `kind: quarantine` entry in `.testfortress/suppressions.json`. **Quarantine is
  a thirty-day loan, not a graveyard**: the test still runs, in its own tier, with its own
  report, and a flaky test is never deleted. Both numbers are ratcheted and they move in
  opposite directions — `flake.runs` upward, so the sample can never quietly shrink, and
  `flake.failures` downward, so an observed flake can never quietly be normalised.
- **`dst`** re-runs every suite in `America/New_York`. A test that passes in UTC and fails
  here has an undeclared dependency on the machine's timezone, and the answer is to make
  the assertion state which zone it means — the harness exports `zoneFacts(RUN_TZ)` for
  exactly that. **Pinning the gate back to UTC is not an answer**; it is the gate deleting
  itself. Note what it adds over `property`, which also runs two zones: that gate's config
  includes `tests/property/**` and nothing else, so until this one existed roughly 7,400 of
  this repository's tests had only ever been executed where local time and UTC agree.
- **`secrets-full`** scans the working tree and **every blob in git history**. A finding in
  history is already compromised: it is in every clone and every fork, and no later commit
  takes it back. **Rotate the credential first.** Rewriting history is optional cleanup
  afterwards, never the fix. The scanner says where a match is and never prints or stores the
  text of the line. Outside its exclusion list, text files are read whatever their size; binary
  files are not, and each one is named.
- **`gitleaks`** reads the same history with gitleaks' own rule set, several hundred
  provider-specific patterns, so a real finding is answered the same way: rotate first. A
  finding that is genuinely a test fixture is allowlisted in exactly one way: its
  commit-pinned fingerprint (`<commit>:<file>:<rule>:<line>`, which the gate prints) on its
  own line in `.gitleaksignore`, plus an entry in `.testfortress/suppressions.json`
  (rule `IGNORE-FILE-GITLEAKS`) saying what the line is. The entry's symbol is either that
  exact fingerprint, or, for several findings in one file at one commit, the prefix
  `<commit>:<file>:<rule>:` ending at the colon before the line number, with `maxHits` equal
  to the number of lines it covers; any other symbol (a bare rule, commit or path) is
  refused, because it could excuse a finding nobody has read.
  An inline `gitleaks:allow` comment, a `.gitleaks.toml`, a fingerprint without its commit
  and a `GITLEAKS_CONFIG` variable are all refused or ignored, because each would excuse a
  line nobody reviewed. Do not quote the flagged value in the ledger's `reason`: once
  committed, that text is a new finding. Describe it instead (its first four characters and
  its length). It needs `gitleaks` 8.30.1 (the version `release.yml` pins) on your `PATH`
  and a full clone; without either the gate exits 2, **could not run**, and it is never
  reported as skipped (only `sast` may be).
- **`osv`** asks the OSV database about every package in `package-lock.json`, development
  tooling included, and fails on any advisory of any severity. **Upgrade the package**, or
  the dependency that pulls it in, until the version leaves the lockfile; an
  `osv-scanner.toml` is deliberately not honoured. Only an advisory with **no fixed
  release** may be accepted, and only by a `VULN-ACCEPT` entry in
  `.testfortress/suppressions.json` whose symbol is exactly `<advisory id> <name>@<version>`,
  `file` `package-lock.json`, `maxHits` equal to the findings it excuses (1 for a single package version), a reviewer, real calendar dates and an expiry at
  most thirty days out, one entry per advisory. The gate re-checks every one of
  those itself and goes red on an entry that no longer excuses anything, so an acceptance is
  re-read monthly and removed the day a fix ships. It needs `osv-scanner` 2.4.0 (the version `release.yml` pins) on your
  `PATH` and network access to the OSV database; without either the gate exits 2, **could
  not run**, and it is never reported as skipped.

### Escape hatches

Three exist, in increasing order of bluntness. They live here, in prose, rather than in
the scripts that define the gates: a bypass command written inside a gate-defining file
is indistinguishable, to a reader and to the integrity scan alike, from that gate
documenting its own defeat. The hatches themselves are unchanged and still work.

| Hatch                               | Effect                                                                                                  |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `HVAULT_SKIP_GATES=docker,e2e`      | Skips the named gates for one run. Every other gate still runs, and the skip is printed in the summary. |
| Passing `--no-verify` to `git push` | Skips the pre-push hook entirely, so nothing is checked.                                                |
| `HUSKY=0` in the environment        | Disables every hook, including pre-commit. The bluntest of the three.                                   |

The first is the one to reach for: it is scoped, it is visible in the run summary, and it
leaves every other gate in place. **Say so in the pull request description
whenever you use any of them**, and name the gate you skipped and why. A skipped gate is
a claim someone else now has to check.

None of them is a way to land work that does not pass. If a gate is wrong, fix the gate;
if the code is wrong, fix the code. See the next section.

### Refreshing the release workflow's pins

`.github/workflows/release.yml` pins everything it fetches itself. Each action it uses is
named by a full 40-character commit SHA, with the release it corresponds to in a trailing
`# vX.Y.Z` comment. Each binary it downloads is checked against a SHA-256 committed in the
`sha256sum --check` line that follows the download (the line above that check names the
checksum file the hash came from). `diff-cover` and every package it imports come from the
hash-locked `scripts/ci/requirements-diff-cover.txt`. None of these moves on its own. A
new upstream release changes nothing here until someone edits the pin, which is the point:
a moved tag or a replaced release asset can no longer reach the job. The cost is that
refreshing a pin is a deliberate edit, done like this. (What the gauntlet itself pulls in
without a hash committed here, such as the browsers and the Alpine packages, is listed in
SECURITY.md; those are not pins this procedure moves.)

- **An action.** Resolve the tag to the commit it points at, with read-only calls:

  ```bash
  gh api repos/actions/checkout/git/ref/tags/v7.0.1 --jq '.object.type + " " + .object.sha'
  git ls-remote https://github.com/actions/checkout 'refs/tags/v7.0.1' 'refs/tags/v7.0.1^{}'
  ```

  If the type is `commit`, that SHA is the pin. If it is `tag`, the tag is annotated:
  `.object.sha` names the tag OBJECT, not a commit. Follow it with
  `gh api repos/actions/checkout/git/tags/<that sha> --jq .object.sha`; that result, which
  is also the `^{}` line of `git ls-remote`, is the pin. Both calls must agree. Replace
  every occurrence of the action (one action is pinned one way everywhere) and update the
  comment. Moving to a new MAJOR is a dependency upgrade: read its release notes first.

- **The runner image.** Every job names it outright (`runs-on: ubuntu-26.04`), never a
  `*-latest` label, so the image changes only with an edit here; the one job that builds
  the ARM images runs on the same release's native ARM image, `ubuntu-26.04-arm`.
  `local-pipeline.test.ts` refuses a `*-latest` label, two Ubuntu releases, the ARM label on
  any other job, and an `actions/checkout` or `actions/setup-node` release still on the
  Node 20 runtime. The pinned `actionlint` predates both labels, so `.github/actionlint.yaml`
  declares them, and only them (the same test holds the file to the labels the jobs use).
  Moving to another release: try it first on a throwaway branch with
  `gh workflow run release.yml --ref <branch> -f stage_images=true`, then change every job
  and that file together, and delete the file once an `actionlint` release knows the labels.

- **An image the release pulls by digest.** The BuildKit the image jobs build with (in
  `release.yml`), the Trivy scanner (`TRIVY_IMAGE` in `scripts/ci/lib/trivy.mjs`, which the
  docker gate uses too) and the Dockerfile frontend (the `# syntax=` line of
  `docker/Dockerfile` and `docker/mongo.Dockerfile`, which a test holds equal) are each a
  `tag@sha256:<index digest>`. Take a release at least two weeks old, then read the
  multi-platform index digest from the registry, and from a second registry where the
  publisher mirrors it, before you move the pin; the two must agree:

  ```bash
  docker buildx imagetools inspect aquasec/trivy:<version>              # Digest: sha256:...
  docker buildx imagetools inspect ghcr.io/aquasecurity/trivy:<version>
  ```

  Check the new index still lists `linux/amd64` and `linux/arm64`. A new scanner can report
  different findings, so re-run `npm run ci:docker` before committing.

- **The four base images.** Node and Nginx (`docker/Dockerfile`), MongoDB
  (`docker/mongo.Dockerfile` and `docker-compose.dev.yml`, always together) and Garage
  (`docker/garage.Dockerfile` and both compose files, always together) are pinned the same way,
  and their digest alone does not tell you that a pin is current. When a publisher drops a
  tag, the registry keeps answering with its last build, so inspecting it reports the same
  digest for ever and the pin looks up to date while security releases pass it by. For each
  image, therefore, also:
  - compare the version **inside** the image with the vendor's newest release of that line;
  - check that the publisher still builds that variant (its list of supported tags), and
    move to one it does build if not.

  ```bash
  docker run --rm --entrypoint node  <node reference>   --version     # nodejs.org/en/blog
  docker run --rm --entrypoint mongod <mongo reference> --version     # MongoDB 8.0 release notes
  docker run --rm --entrypoint nginx <nginx reference>  -v            # nginx.org/en/CHANGES-1.30
  docker run --rm --entrypoint /garage <garage reference> --version   # Garage's releases
  ```

  A security release is taken without waiting two weeks. `docker-hardening.test.ts` holds a
  floor for Node's Alpine variant and for Nginx, and a list of superseded MongoDB digests:
  raise the floor, or add the digest you replace, in the same commit. MongoDB's image is
  built but not scanned by `npm run ci:docker`, so its release notes are the only warning.
  Garage cannot be downgraded after some upgrades: read its release notes first. Then run
  `npm run ci -- --only=build,docker,smoke,sandbox,deploy`; only `deploy` starts the stack on
  the new images.

- **A downloaded binary.** Change its `*_VERSION` and its checksum line together; a
  version bumped alone fails the checksum on purpose. Take the hash from the checksum file
  the project publishes beside the asset (its URL is the comment above the check). Then
  confirm it two more ways: against GitHub's own digest,
  `gh api repos/<owner>/<repo>/releases/tags/v<version> --jq '.assets[] | "\(.name) \(.digest)"'`,
  and against `sha256sum` of a copy you downloaded yourself. All three must agree, or the
  pin does not move. Never compute a hash from a download alone. Never copy one from
  anywhere but the release itself. Move the version, in the same commit, everywhere a
  contributor is told to install it: README's prerequisites table and its version-check
  block, the install hint in `scripts/ci/local-ci.mjs` `PREREQUISITES`, and, for `gitleaks`
  and `osv-scanner`, the `INSTALL_HINT` in the gate's own script
  (`scripts/ci/gitleaks-gate.mjs`, `scripts/ci/osv-gate.mjs`). `local-pipeline.test.ts`
  holds the README prerequisites table equal to the workflow for every tool, but the
  version-check block and the install hints only for `gitleaks`, `osv-scanner` and
  `diff-cover`: for `actionlint`, `hadolint` and `oasdiff`, nothing catches a stale line in
  README's version-check block, so move it by hand. A new scanner version can report different findings, so re-run its gate
  and `npm run audit:ratchet` before committing.
- **`diff-cover`.** Edit the version in `scripts/ci/requirements-diff-cover.in`. Then
  regenerate the locked file, which pins every dependency and every hash:

  ```bash
  uvx --from pip-tools pip-compile --generate-hashes --strip-extras --no-emit-index-url \
    --output-file=scripts/ci/requirements-diff-cover.txt scripts/ci/requirements-diff-cover.in
  ```

  Dry-run the workflow's own install in a throwaway virtual environment before committing,
  ideally on the Python the runner uses:

  ```bash
  python3 -m venv /tmp/dc && /tmp/dc/bin/pip install --require-hashes --no-deps \
    --only-binary=:all: -r scripts/ci/requirements-diff-cover.txt && /tmp/dc/bin/pip check
  ```

  Then update every `diff-cover==` spelling to the new version (README, this file, and the
  install hint in `scripts/ci/local-ci.mjs`); `local-pipeline.test.ts` holds them equal to
  the lock.

  Do not install it through `pipx install --pip-args=...`. pipx passes the package as a
  positional requirement, which carries no hash, and in hash-checking mode pip refuses the
  whole install.

`packages/server/tests/local-pipeline.test.ts` holds the workflow to this shape. It fails
on any of the following: a `uses:` that is not a commit SHA with its comment, one action
pinned two ways, a download not followed by its checksum, a `pip install` without
`--require-hashes`, a requirement without a hash, or a lock that no longer matches its
`.in`. `npm run audit:config` runs `actionlint` over the result.

## You may not make a gate pass by weakening it

This is the one rule with no exceptions. No `.skip`, `.only` or deleted test to reach
green; no neutered exit code, discarded error output or `--if-present`; no `@ts-ignore`,
`as any` or `eslint-disable` to silence a diagnostic; no lowered threshold, widened
exclusion, added retry or blanket snapshot update. When a test and the code disagree, the
code is the suspect.

Three gates enforce it rather than trusting it:

- **`integrity`** scans every tracked and untracked file for those markers and fails
  unless each one is gone or recorded in `.testfortress/suppressions.json` with an owner,
  a reason, an expiry and the exact rule it excuses. Some of them cannot be recorded at
  all: inside a file that DEFINES a gate — `package.json`, the manifest, anything under
  `scripts/ci/` or `.husky/` — a neutered exit code, a committed test filter, a strictness
  downgrade, a tautology, a swallowed failure or a hook bypass is a defect to fix.
  Documentation is exempt, which is why this file can name the patterns it forbids.
- **`ratchet`** compares the gated numbers against `.testfortress/baseline.json`. Each
  field has a direction: coverage, test counts and the measured file set may only rise;
  warnings and suppressions may only fall. Moving a number needs
  `node scripts/ci/ratchet-check.mjs --accept --reason "..."`, which moves each field only
  in its improving direction and refuses while anything is failing or unmeasured. Recording a
  family the baseline has never carried is a different act and needs
  `--accept --seed <family> --reason "..."`, because it writes a floor with nothing to compare
  it against; it refuses a half-present family and refuses any path `meta.fields` still names.
- **`npm run verify:selftest`** plants one defect per registered gate in a throw-away copy
  of the tree and requires every gate to go red — for a reason its own report attributes to
  that defect, so a gate that fails for an unrelated reason is reported `unproven` rather
  than counted. A gate whose prerequisite is missing on your machine is reported `blocked`
  and counted separately, never as proven. **Adding a gate obliges you to add its
  defect-injection case** to `scripts/ci/lib/selftest-defects.mjs` in the same change; a
  registered gate without one is a hard error naming it.

If a gate genuinely cannot be met, the honest move is a dated, expiring ledger entry that
says so — never a quiet edit to the gate. Know what one costs before you write it:

- **It expires**, at most 90 days out, and 30 for a type-checker or linter suppression. When the
  date passes, `integrity` fails. An entry buys time; it never buys permission.
- **It is pinned to one occurrence** — the exact rule id (never the looser `kind`, which several
  rules share), the file, a `symbol` anchor, and at most three hits. Move the code and the anchor
  stops matching, which is a failure rather than a silent renewal.
- **It lowers a ceiling you will have to live under.** `suppressions.count` and
  `suppressions.totalHits` are ratcheted downward, so today's total becomes tomorrow's limit: an
  entry removed cannot be spent again on something else without an explicit, reasoned `--accept`.
- **It needs an owner, a reason and approval**, and the reason has to be an argument. "Flaky" is
  not one; "the JWT `iat` has one-second precision, so this wait buys a strictly later second, and
  the injectable clock removes it" is.

Five things cannot be written down at all inside a gate-defining file, and coverage or mutation
**scope** cannot be written down anywhere — that one is policed by the ratchet's absolute
denominators and measured file sets, because a percentage whose denominator can shrink is not a
gate.

## What a good change looks like

- **Tests are required** for any behavior change. Every package enforces coverage
  thresholds (90% on all four metrics for `server` and `client`; `shared` is stricter),
  and the `test` gate fails the push if a change drops below them. Test the behavior, not
  the implementation: assertions that cannot fail are worse than no test at all. Test
  files are type-checked too — `npm run type-check` covers each package's `tests/` and the
  Playwright specs in `e2e/`, under the same strictness as the shipped source, so a
  fixture with a wrong or missing field is a compiler error rather than a silent pass.
- **Update the docs in the same change.** `README.md` for anything user-facing, and
  `CHANGELOG.md` for anything a user or operator could notice — add a bullet under
  `## [Unreleased]` using the Keep a Changelog categories (`Added`, `Changed`,
  `Deprecated`, `Removed`, `Fixed`, `Security`). A `docs-sync` test asserts that parts of
  the README stay in step with the code, so it will tell you if you missed one.
- **Nothing from a stored document may be parsed in the app's origin.** Every parser that
  touches an uploaded file — the markdown pipeline, the HTML sanitizer, the highlighter,
  Prettier, the JSON repairer — lives under `packages/client/src/sandbox/`, which is built
  by its **own** Vite config into `sandbox-assets/` and runs inside an `<iframe
sandbox="allow-scripts">` with an opaque origin and its own `connect-src 'none'` policy
  (which does not cover WebRTC, so never describe the frame as cut off from the network).
  Two rules follow, and both fail quietly rather than loudly if you break them. The two
  module graphs must share no chunk, so never import an app module from `src/sandbox/` or a
  sandbox module from the app — the separate build is what makes that structural, and a
  shared chunk would either be blocked by CORS in the frame or silently leave the app's
  measured bundle. And `allow-same-origin` must never be added beside `allow-scripts`: the
  pair lets the framed document remove its own sandbox, which is the entire boundary.
  [SECURITY.md](SECURITY.md) explains why.
- **Touching crypto, auth, or the backup/restore path?** Say so explicitly in the PR
  description and explain why the change is safe. These paths carry the whole product;
  they are reviewed on the assumption that a subtle mistake there is unrecoverable for a
  user.
- **Formatting and linting are automatic.** Prettier and ESLint (with
  `eslint-plugin-security`) run on staged files via `lint-staged` in `pre-commit`, and the
  pipeline enforces `--max-warnings=0`. Don't fight the formatter; run `npm run format`.

## Commits and pull requests

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `perf:`, `build:`). This is a
convention, not a hook. Release notes no longer come from the commit history — they are
the `CHANGELOG.md` section for the version being released — so the place to write for
users is that entry, and a clear subject line is for the people reading `git log`.

1. Fork, and branch from `main` (`git checkout -b feat/my-feature`).
2. Make the change, with tests and docs.
3. `npm run ci` — green.
4. Open a pull request describing **what** changed and **why**, and how you verified it.

The release workflow is the only workflow in the repository and the only thing that spends
Actions minutes. It runs `npm run ci` on a clean checkout first, and tags and publishes only
if that passes — the local run before your push is not a substitute, because the escape
hatches above mean an unchecked commit can reach `main`.

A push to `main` releases only when the root `package.json` version has been bumped and
`CHANGELOG.md` has a matching `## [X.Y.Z]` section; that section becomes the Release body.
An ordinary push publishes nothing and says so.

A release also publishes the **images**: after the gauntlet, the workflow builds
`hvault-app`, `hvault-web` and `hvault-bootstrap` for `linux/amd64` and `linux/arm64`, each on
its own native runner, scans and runs them, tags one multi-platform index per image on
`ghcr.io/hiprax` with the version, and attests their provenance. The git tag and the Release
come only after an anonymous client can pull every one of them. `scripts/ci/lib/images.mjs` is
the one list of published images, and `scripts/ci/release-images.mjs` does the work; the
workflow only calls it.

- **Rehearse a change to the image build** before it ships: push a branch and run
  `gh workflow run release.yml --ref <branch> -f stage_images=true`. It runs the gauntlet,
  builds, scans and smoke-tests both platforms and pushes the images by digest only. It tags
  nothing and releases nothing, from any branch; a dispatch tags and releases only from `main`.
- **A NEW image** (one `lib/images.mjs` gains) gets its package created by its first push from
  the workflow, and a package the workflow's `GITHUB_TOKEN` creates takes the repository's
  visibility, so here it is public from that push, rehearsal digests included. A package
  pushed any other way (by hand, with a personal token), or created in a private fork, starts
  **private**: the release then stops before tagging, naming the package's settings page, until
  it is made public there ("Change visibility"; there is no way back to private).
- **An interrupted release** (the tag pushed, the Release missing) heals with "Re-run failed
  jobs" on that run, or by dispatching the workflow on the tag itself
  (`gh workflow run release.yml --ref vX.Y.Z`), which re-runs the gauntlet at that commit and
  checks that the published images name it. If a newer advisory now stops that gauntlet, publish
  the Release by hand from the curated section:
  `node scripts/ci/changelog-extract.mjs X.Y.Z > notes.md` then
  `gh release create vX.Y.Z --verify-tag --notes-file notes.md`.

A release also needs its **in-app release notes**: one entry at the top of
`packages/server/src/content/releaseNotes.ts`, with the same version and date as the new
`CHANGELOG.md` heading. That is what users see in "What's new" the first time they sign in
after the update, so it is written for them rather than for developers: what changed for the
person using the app, in plain words, with no environment variables, file paths or gate
names. Anything only the person running the server acts on (a setting, a deployment step, a
log) goes in an item marked `audience: 'administrators'`, which is shown only to the
server's administrators. The text is plain (no Markdown, no links), and a release either
gives everyone at least one highlight and one change or is entirely for administrators.
`packages/server/tests/release-notes-content.test.ts` enforces every one of those rules,
and fails the push when a released version has no entry, so a release cannot ship without
its notes. Released entries are never deleted or re-dated; fixing their wording is fine.

## Project layout

```text
packages/shared   # Zod schemas, TypeScript types, constants — built first
packages/server   # Express 5 API, Mongoose models, background jobs
packages/client   # React 19 SPA, Web Crypto, Zustand stores
  src/sandbox/    #   the isolated document every stored file is rendered in — SEPARATE build
e2e/              # Playwright specs
scripts/ci/       # the local pipeline (this repo's real CI)
docker/           # Dockerfile targets, internal + system Nginx configs, storage engine config
```

## Reporting bugs and requesting features

Open an issue with the matching template. For a bug, the version, the deployment mode
(Docker / PM2 / dev), and the exact reproduction steps are what make it actionable. If
you are unsure whether something is a bug or a security issue, treat it as a security
issue and report it privately.
