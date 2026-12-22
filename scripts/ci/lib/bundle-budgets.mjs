/**
 * The committed size budgets for the client bundle.
 *
 * `vite.config.ts` sets `chunkSizeWarningLimit` to 850 kB and nothing enforces
 * it: a warning during a build nobody reads is not a gate, and the measured
 * lazy `main` chunk is already ~800 KiB. Meanwhile three of this application's
 * deliberate architectural decisions are invisible to every other check —
 * zxcvbn (~400 kB), Argon2id/hash-wasm and the file-encryption tool all land in
 * DYNAMIC chunks on purpose, and a single static import moves any of them into
 * the initial payload with nothing turning red.
 *
 * These numbers are what makes that regression fail. They are ceilings with
 * headroom, not targets: the question each answers is "did something large move
 * into a chunk it does not belong in", which is a step change, not a drift.
 *
 * ONE definition, shared by `scripts/ci/bundle-gate.mjs` (which enforces them)
 * and `scripts/ci/ratchet-check.mjs` (which pins them, direction `lower`, so a
 * ceiling can be tightened but never quietly raised).
 *
 * Two TypeScript suites also import this file directly, which is why both
 * package test configs set `allowJs`: `packages/client/tests/vite-config.test.ts`
 * pins the sandbox build's `chunkSizeWarningLimit` to `lowlight`, and
 * `packages/server/tests/gate-surface.test.ts` exercises `chunkBaseName`. They
 * read the real keys, so renaming one fails at type-check instead of silently
 * comparing an advisory against `undefined`.
 */

/** Chunk names are `<base>-<hash>.js`; budgets are keyed by `<base>`. */
export const CHUNK_BUDGETS_KB = {
  /**
   * The lazily-loaded application chunk. Measured at ~800 KiB; 850 is the figure
   * `vite.config.ts` already warns at, so this makes that warning binding rather
   * than inventing a second number. zxcvbn arriving here would put it at ~1.2 MB.
   */
  main: 850,
  /**
   * The password-strength worker, which is where zxcvbn is SUPPOSED to be — it
   * carries the whole dictionary. Measured at ~800 KiB. The budget exists so the
   * worker itself cannot silently absorb something else too.
   */
  'passwordStrength.worker': 850,
  /** React and the router. Measured at ~218 KiB. */
  'vendor-react': 280,
  /**
   * hash-wasm's `dist/index.esm.js`, the Argon2id/BLAKE2b engine the file tool
   * loads lazily. Measured at ~210 KiB. NOT the `@hiprax/crypto` browser build,
   * which is ~1.7 KiB of entry and lands in `fileCryptoService` (no entry here, so
   * the default budget applies): the container-format code is found in that chunk,
   * and only hash-wasm's markers in this one.
   */
  'index.esm': 280,
  /** The item form, the largest single component. Measured at ~171 KiB. */
  VaultItemForm: 230,
  /** Axios, zod and the other shared runtime. Measured at ~154 KiB. */
  'vendor-core': 220,

  // -------------------------------------------------------------------------
  // The document sandbox (dist/sandbox-assets/), a SECOND build with its own
  // module graph.
  // -------------------------------------------------------------------------
  //
  // Its renderers are DYNAMICALLY IMPORTED PER MODE, which is what makes each
  // one a chunk at all — Rollup splits at a dynamic-import boundary and nowhere
  // else — and is also what the numbers below are protecting: a static import in
  // `src/sandbox/sandbox.ts` would collapse the whole set into the entry, so
  // opening a `.txt` would download the markdown pipeline and 890 KiB of syntax
  // grammars. Every one of these was MEASURED from a real build.
  //
  // Only the chunks that need more than `DEFAULT_CHUNK_BUDGET_KB` have an entry,
  // plus the ones held at or below it on purpose: the entry chunk, `pipeline`,
  // and the two markup renderers whose parser moved to `vendor-parse5`. The rest — `decode`, `dom`, `image`,
  // `media`, `text`, `rehype-highlight`, `hast-util-to-dom`, all measured under
  // 20 KiB — sit under the default ceiling, which is itself far below anything
  // that could arrive there by accident.

  /**
   * The sandbox's entry chunk: the protocol, the sniffer and the mode switch.
   * Measured at ~8 KiB, and held DELIBERATELY TIGHT rather than at the default.
   *
   * This is the one number that catches the regression the split exists to
   * prevent, at the moment it happens rather than after it has been shipped: a
   * renderer imported statically instead of dynamically lands here, and the
   * smallest of them would already breach this.
   *
   * It also covers `sandbox.css`, which shares the base name and is measured at
   * ~5 KiB; the gate checks each file against the ceiling separately.
   */
  sandbox: 24,
  /**
   * highlight.js's common language set, reached through `lowlight`. Measured at
   * ~887 KiB, and by a wide margin the largest thing this document can load.
   *
   * It is loaded ON DEMAND twice over: `renderers/text.ts` imports it only for an
   * extension its table maps to a real grammar, and the markdown pipeline imports
   * it only for a document that actually contains a fenced block with a declared
   * language. A README with no code never fetches it.
   */
  lowlight: 960,
  /** remark, micromark and the markdown-to-hast pipeline, without parse5. Measured at ~112 KiB. */
  markdown: 128,
  /** `rehype-parse`, which reads a stored `.html` file, without parse5. Measured at ~11 KiB. */
  html: 24,
  /**
   * parse5 and its entity tables, the ONE copy both markup renderers share.
   * Measured at ~160 KiB. Named by `sandboxManualChunks`, whose pattern also
   * matches a nested install, so a second copy (what two parse5 majors in the tree
   * used to cost) lands in this same chunk and breaches this ceiling.
   */
  'vendor-parse5': 192,
  /** The sanitize/highlight/to-DOM tail both markup renderers share. Measured at ~28 KiB. */
  pipeline: 48,

  // -------------------------------------------------------------------------
  // Prettier, inside the sandbox, ONE CHUNK PER SYNTAX
  // -------------------------------------------------------------------------
  //
  // The upload panel's optional format-and-repair transforms run in the same
  // isolated document, which is why Prettier is here and not in a Web Worker: a
  // worker is same-origin, so a parser bug inside one could `fetch` this
  // application's API with the httpOnly refresh cookie attached.
  //
  // FOUR chunks rather than one, and these four numbers are what keeps it that
  // way. `sandboxManualChunks` in `packages/client/vite.config.helpers.ts`
  // splits them and the per-type dynamic imports in
  // `src/sandbox/transform/formatEngine.ts` are what makes each one load on
  // demand: formatting a README fetches the core and the Markdown plugin and
  // neither of the other two. Collapse the split — one plugin list, one static
  // import — and a single chunk of ~1 MB appears in place of all four, which is
  // exactly the step change these ceilings exist to catch.
  //
  // Every number MEASURED from a real build, then given headroom.

  /** `prettier/standalone` plus the `estree` printer, needed by every syntax. Measured at ~285 KiB. */
  'vendor-prettier-core': 320,
  /** The `babel` parser, which reads the whole JSON family. Measured at ~309 KiB. */
  'vendor-prettier-json': 344,
  /** The Markdown plugin. Measured at ~266 KiB. */
  'vendor-prettier-markdown': 300,
  /** The YAML plugin. Measured at ~138 KiB. */
  'vendor-prettier-yaml': 160,
};

/**
 * The ceiling for every chunk without an entry above.
 *
 * Set from the largest unlisted chunk (SettingsPage, ~88 KiB) with room for the
 * routes still to come. A new lazy route that lands here without needing an
 * entry of its own is the normal case; one that needs 128 KiB is a decision
 * worth writing down.
 */
export const DEFAULT_CHUNK_BUDGET_KB = 128;

/**
 * What a first-time visitor downloads before anything renders: `index.html`, the
 * entry module, every `modulepreload` it declares, and every stylesheet it links.
 *
 * This is the number that actually describes the application's start-up cost, and
 * the one a static import of a lazy library moves. Measured at ~580 KiB
 * (uncompressed; the stack serves this gzipped).
 */
export const INITIAL_PAYLOAD_BUDGET_KB = 700;

/**
 * A PER-DOCUMENT ceiling on an HTML shell, applied to EACH of the two documents
 * the client build emits: `index.html` (measured at ~1 KiB) and `sandbox.html`
 * (~2 KiB, most of it the comment explaining what the isolated document is).
 *
 * Per-document rather than a total, deliberately: a shell is not an asset store,
 * and that claim is about each document on its own. `bundle-gate.mjs` reports
 * their SUM as `measured.htmlShellKb` — a record, not a second gate.
 */
export const HTML_SHELL_BUDGET_KB = 8;

/**
 * `main-4aSwR9SA.js` → `main`. The trailing segment is the content hash.
 *
 * EXACTLY eight characters, not "eight or more". Rolldown's hash alphabet is
 * base64url, so it contains `-` and `_` — `vendor-core-1-AcZIh1.js` has a hash of
 * `1-AcZIh1` — and a `{8,}` quantifier over a class containing `-` swallows the
 * chunk name too, reducing both `vendor-core` and `vendor-react` to `vendor`.
 * Measured: it did, and the two then shared one budget.
 *
 * It lives HERE, beside the budgets it resolves keys for, rather than in
 * `bundle-gate.mjs`, because `gate-surface.test.ts` pins the strip and a gate
 * SCRIPT is not importable: `bundle-gate.mjs` reads the built client at module
 * scope and `process.exit(2)`s when it is absent, so importing it from a test
 * killed the whole server suite on any tree without `packages/client/dist`
 * (measured: `Test Files 1 failed`, `Tests no tests`, dying at the import), and
 * rewrote another task's report on every run that did have one.
 */
export function chunkBaseName(fileName) {
  return fileName.replace(/\.(?:js|css)$/, '').replace(/-[A-Za-z0-9_-]{8}$/, '');
}
