import { buildCanonicalPayload, computePrevSigHash } from "./canonical.js";
import { deriveEpochKey, sha256Hex, signHmacB64Url, verifyHmacB64Url } from "./crypto.js";
import { CalckError } from "./errors.js";
import { CalckToken } from "./token.js";

export class CalckSession {
  public epoch = 1;
  public highestSeq = 0;
  public seenSeqs = new Set<number>();
  public lastSig: string | undefined = undefined;

  constructor(
    public readonly sessionId: string,
    public kReq: Uint8Array,
    public readonly kEpoch: Uint8Array,
    public readonly windowSize = 5
  ) {}

  rotateEpoch(): number {
    this.epoch += 1;
    this.kReq = deriveEpochKey(this.kEpoch, this.sessionId, this.epoch);
    this.highestSeq = 0;
    this.seenSeqs.clear();
    this.lastSig = undefined;
    return this.epoch;
  }

  signRequest(
    timestampUtcUnix: number,
    method: string,
    path: string,
    sortedQueryString: string,
    body: Uint8Array
  ): { token: CalckToken; canonicalPayload: string } {
    const seq = this.highestSeq + 1;
    const bodyHash = sha256Hex(body);
    const prevHash = computePrevSigHash(this.sessionId, seq, this.lastSig);
    const canonicalPayload = buildCanonicalPayload(
      this.sessionId,
      this.epoch,
      seq,
      timestampUtcUnix,
      method,
      path,
      sortedQueryString,
      bodyHash,
      prevHash
    );
    const sig = signHmacB64Url(this.kReq, canonicalPayload);
    this.highestSeq = seq;
    this.seenSeqs.add(seq);
    this.lastSig = sig;
    return { token: new CalckToken(this.sessionId, this.epoch, seq, sig), canonicalPayload };
  }

  verifyRequest(
    token: CalckToken,
    timestampUtcUnix: number,
    method: string,
    path: string,
    sortedQueryString: string,
    body: Uint8Array,
    prevSigHashOverride?: string
  ): void {
    if (token.sessionId !== this.sessionId) {
      throw new CalckError("INVALID_TOKEN_FORMAT", "session_id mismatch");
    }
    if (token.epoch !== this.epoch) {
      throw new CalckError("EPOCH_MISMATCH", `expected ${this.epoch}, got ${token.epoch}`);
    }
    if (this.seenSeqs.has(token.seq)) {
      throw new CalckError("REPLAY_DETECTED", `seq ${token.seq} already seen`);
    }
    if (this.highestSeq >= this.windowSize && token.seq <= this.highestSeq - this.windowSize) {
      throw new CalckError("OUT_OF_WINDOW", `seq ${token.seq} outside sliding window`);
    }

    const bodyHash = sha256Hex(body);
    const prevHash =
      prevSigHashOverride ?? computePrevSigHash(this.sessionId, token.seq, this.lastSig);
    const payload = buildCanonicalPayload(
      this.sessionId,
      token.epoch,
      token.seq,
      timestampUtcUnix,
      method,
      path,
      sortedQueryString,
      bodyHash,
      prevHash
    );
    if (!verifyHmacB64Url(this.kReq, payload, token.sig)) {
      throw new CalckError("INVALID_SIGNATURE");
    }

    this.seenSeqs.add(token.seq);
    if (token.seq > this.highestSeq) {
      this.highestSeq = token.seq;
      this.lastSig = token.sig;
    }
  }
}
