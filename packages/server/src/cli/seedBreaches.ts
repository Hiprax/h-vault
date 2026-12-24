#!/usr/bin/env node
/**
 * Opt-in full-corpus breach seed (compiled entry point).
 *
 * Imports the HIBP Pwned Passwords corpus into the `pwned_range_cache`
 * collection so password-breach lookups can be answered entirely from the local
 * database (offline / zero-third-party-dependency operation). This is HEAVY:
 * ~1,048,576 range requests, tens of GB transferred, ~15-25 GB on disk after
 * WiredTiger compression. It is idempotent and resumable — safe to re-run.
 *
 * Lives under `src/` (not `scripts/`) so `tsc` compiles it to
 * `dist/cli/seedBreaches.js`, letting it run in the production image with only
 * production dependencies — that image has no `npm` and no `tsx`.
 *
 * Usage (all forms accept the same flags):
 *   --concurrency=24            max concurrent outbound HIBP fetches
 *   --from=00000 --to=00FFF     seed only a slice of the prefix space
 *   --force                     refetch every prefix, even cached ones
 *   --stale-days=30             refresh entries older than 30 days
 *
 *   Compiled (production image / any node runtime, from the repo root or container workdir):
 *     node packages/server/dist/cli/seedBreaches.js [flags]
 *
 *   Inside the production Docker stack (the app image has no npm or tsx):
 *     docker compose exec hvault-app node packages/server/dist/cli/seedBreaches.js [flags]
 *
 *   Local development (dev deps present) — the `seed-breaches` package script:
 *     node --import tsx src/cli/seedBreaches.ts [flags]
 *
 * Requires MONGODB_URI (or a root .env).
 *
 * Everything it does is `runSeedBreachesCli`'s (`cli/seedBreachesCli.ts`, which
 * also states the exit statuses); the suite drives that directly.
 */
import { consoleIo } from './cliIo.js';
import { runSeedBreachesCli } from './seedBreachesCli.js';

process.exitCode = await runSeedBreachesCli(process.argv.slice(2), consoleIo);
