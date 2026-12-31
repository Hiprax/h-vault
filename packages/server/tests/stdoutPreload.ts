/**
 * Node arguments that change how a child's output streams behave, for the tests of
 * what a pipeline script prints before it exits.
 *
 * What they imitate cannot be asked for portably: a pipe smaller than the output,
 * a reader that has gone, a full disk. Each returns the arguments that preload it.
 */
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createTestTempDir } from './tempDir.js';

function preload(source: string): string[] {
  const file = path.join(createTestTempDir('hv-stdout-'), 'preload.mjs');
  writeFileSync(file, source);
  return ['--import', pathToFileURL(file).href];
}

/**
 * Like a full pipe: each write is taken one turn of the event loop later, on its
 * own (without `_writev` nothing joins the writes that are waiting).
 */
export function slowStream(name: 'stdout' | 'stderr'): string[] {
  return preload(
    `const stream = process.${name};
     const take = stream._write.bind(stream);
     stream._writev = null;
     stream._write = (chunk, encoding, done) => {
       setImmediate(() => take(chunk, encoding, done));
     };`,
  );
}

/** Every write to stdout fails: `EPIPE` when the reader has gone, `ENOSPC` with no room at all. */
export function failingStdout(code: string): string[] {
  return preload(
    `process.stdout._writev = null;
     process.stdout._write = (chunk, encoding, done) => {
       setImmediate(done, Object.assign(new Error(${JSON.stringify(`write ${code}`)}), { code: ${JSON.stringify(code)} }));
     };`,
  );
}
