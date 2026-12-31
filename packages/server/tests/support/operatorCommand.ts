/**
 * What every operator command's suite needs: an output it can read, a process that
 * looks unconnected, and the command's own entry point run as a program would be.
 */
import { expect, vi, type MockInstance } from 'vitest';
import mongoose from 'mongoose';
import type { CliIo } from '../../src/cli/cliIo.js';

export interface CapturedIo extends CliIo {
  out: string[];
  err: string[];
}

export function captureIo(): CapturedIo {
  const out: string[] = [];
  const err: string[] = [];
  return {
    out,
    err,
    log: (message) => out.push(message),
    error: (message) => err.push(message),
  };
}

/**
 * Runs `work` in a process that says it has no connection. Only the state is faked:
 * the work itself runs on the suite's live connection, so what a test can assert is
 * the decision to open and to close one.
 */
export async function withoutConnection(
  work: (spies: { connect: MockInstance; disconnect: MockInstance }) => Promise<void>,
): Promise<void> {
  const connect = vi.spyOn(mongoose, 'connect').mockResolvedValue(mongoose);
  const disconnect = vi.spyOn(mongoose, 'disconnect').mockResolvedValue();
  const state = vi
    .spyOn(mongoose.connection, 'readyState', 'get')
    .mockReturnValue(mongoose.ConnectionStates.disconnected);
  try {
    await work({ connect, disconnect });
  } finally {
    state.mockRestore();
    connect.mockRestore();
    disconnect.mockRestore();
  }
}

/**
 * Loads an entry point with `args` behind the interpreter and the script, which are not
 * arguments of the command, and returns the exit code it set and what it wrote to stderr.
 */
export async function runEntryPoint(
  load: () => Promise<unknown>,
  args: readonly string[],
): Promise<{ exitCode: typeof process.exitCode; errors: string[] }> {
  const savedArgv = process.argv;
  const savedExitCode = process.exitCode;
  const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  process.argv = ['node', 'command.js', ...args];
  try {
    await load();
    return {
      exitCode: process.exitCode,
      errors: error.mock.calls.map((call) => String(call[0])),
    };
  } finally {
    process.argv = savedArgv;
    process.exitCode = savedExitCode;
    error.mockRestore();
  }
}

/** Every row of `collections` as the database stores it, for a before and after. */
export async function storedRows(
  collections: readonly string[],
): Promise<Record<string, unknown[]>> {
  const rows: Record<string, unknown[]> = {};
  for (const name of collections) {
    rows[name] = await mongoose.connection.collection(name).find({}).sort({ _id: 1 }).toArray();
  }
  expect(Object.values(rows).flat().length, 'nothing to compare').toBeGreaterThan(0);
  return rows;
}
