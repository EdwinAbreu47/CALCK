import { CalckError } from "./errors.js";

export class CalckToken {
  constructor(
    public readonly sessionId: string,
    public readonly epoch: number,
    public readonly seq: number,
    public readonly sig: string
  ) {}

  toCompactString(): string {
    return `CALCK1.${this.sessionId}.${this.epoch}.${this.seq}.${this.sig}`;
  }

  static parse(raw: string): CalckToken {
    const parts = raw.trim().split(".");
    if (parts.length !== 5 || parts[0] !== "CALCK1") {
      throw new CalckError("INVALID_TOKEN_FORMAT", "expected CALCK1.<session_id>.<epoch>.<seq>.<sig>");
    }
    const [, sessionId, epochStr, seqStr, sig] = parts;
    if (!sessionId || !sig) {
      throw new CalckError("INVALID_TOKEN_FORMAT", "empty session_id or sig");
    }
    const epoch = Number(epochStr);
    const seq = Number(seqStr);
    if (!Number.isInteger(epoch) || !Number.isInteger(seq) || epoch < 1 || seq < 1) {
      throw new CalckError("INVALID_TOKEN_FORMAT", "invalid epoch or seq");
    }
    return new CalckToken(sessionId, epoch, seq, sig);
  }
}
