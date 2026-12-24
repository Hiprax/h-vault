/** Where an operator command writes: its results to `log`, everything that went wrong to `error`. */
export interface CliIo {
  log: (message: string) => void;
  error: (message: string) => void;
}

/** The terminal: results to stdout, everything that went wrong to stderr. */
export const consoleIo: CliIo = {
  log: (message) => {
    console.log(message);
  },
  error: (message) => {
    console.error(message);
  },
};
