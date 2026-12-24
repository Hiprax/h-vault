import { beforeAll } from 'vitest';

/**
 * A guard against a load that never ends, not an expectation about its speed: a
 * busy machine has needed more than fifteen seconds for one page.
 */
const MODULE_LOAD_LIMIT_MS = 180_000;

/**
 * Loads the modules a file imports inside its tests, before the first of them runs.
 *
 * The first `await import()` of a page transforms everything the page reaches, and
 * how long that takes depends on how busy the machine is. Inside a test it counts
 * against that test's own limit, and when it did not fit, every later render of one
 * file stayed empty too: one slow load failed a hundred tests. The tests still
 * import the module themselves; its code is ready by then.
 *
 * Call it at the top level of the file: inside a `describe` it protects that block
 * only, and the order of the blocks is shuffled.
 */
export function loadBeforeTests(...loaders: (() => Promise<unknown>)[]): void {
  beforeAll(async () => {
    await Promise.all(loaders.map((load) => load()));
  }, MODULE_LOAD_LIMIT_MS);
}
