import mongoose from 'mongoose';
import { config } from '../config/index.js';

/**
 * Runs an operator command's work with a database connection, and returns its result.
 * Connects only when the process is not connected already, and closes only a connection
 * it opened, whether the work succeeds or throws.
 */
export async function withDatabase<T>(
  work: () => Promise<T>,
  options: mongoose.ConnectOptions = {},
): Promise<T> {
  const openedHere = mongoose.connection.readyState !== mongoose.ConnectionStates.connected;
  if (openedHere) {
    await mongoose.connect(config.MONGODB_URI, { serverSelectionTimeoutMS: 10_000, ...options });
  }
  try {
    return await work();
  } finally {
    if (openedHere) await mongoose.disconnect();
  }
}
