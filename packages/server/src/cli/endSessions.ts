#!/usr/bin/env node
/**
 * The entry point of the operator's command that ends sessions. Everything it does is
 * `runEndSessionsCli`'s (`cli/endSessionsCli.ts`), which the suite drives directly.
 */
import { consoleIo } from './cliIo.js';
import { runEndSessionsCli } from './endSessionsCli.js';

process.exitCode = await runEndSessionsCli(process.argv.slice(2), consoleIo);
