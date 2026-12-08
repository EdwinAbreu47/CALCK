export class CalckError extends Error {
  constructor(public readonly code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "CalckError";
  }
}
