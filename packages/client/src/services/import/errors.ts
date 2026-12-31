/** Thrown when a source file cannot be parsed into vault items; its message is shown as it is. */
export class ImportParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ImportParseError';
  }
}
