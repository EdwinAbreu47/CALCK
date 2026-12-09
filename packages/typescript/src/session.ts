import { buildCanonicalPayload, computePrevSigHash } from "./canonical.js";
import {
  deriveEpochKey,
  sha256Hex,
  signHmacB64Url,
  signHmacB64UrlWithCryptoKey,
  verifyHmacB64Url,
} from "./crypto.js";
import { CalckError } from "./errors.js";
import { CalckToken } from "./token.js";

function isValidSha256Hex(value: string): boolean {
  return value.length === 64 && /^[0-9a-f]{64}$/.test(value);
}

export class CalckSession {
  public epoch = 1;
  public highestSeq = 0;
  public seenSeqs = new Set<number>();
  public lastSig: string | undefined = undefined;
  public recentSigs = new Map<number, string>();
  public pendingPrevHashes = new Map<number, string>();

  constructor(
    public readonly sessionId: string,
    public kReq: Uint8Array,
    public readonly kEpoch: Uint8Array,
    public readonly windowSize = 5,
    public readonly maxClockSkew?: number
  ) {}

  rotateEpoch(): number {
    this.epoch += 1;
    this.kReq = deriveEpochKey(this.kEpoch, this.sessionId, this.epoch);
    this.highestSeq = 0;
    this.seenSeqs.clear();
    this.lastSig = undefined;
    this.recentSigs.clear();
    this.pendingPrevHashes.clear();
    return this.epoch;
  }

  private pruneWindow(): void {
    if (this.highestSeq >= this.windowSize) {
      const minKeep = this.highestSeq - this.windowSize + 1;
      for (const s of this.seenSeqs) {
        if (s < minKeep) this.seenSeqs.delete(s);
      }
      for (const s of this.recentSigs.keys()) {
        if (s < minKeep) this.recentSigs.delete(s);
      }
      for (const s of this.pendingPrevHashes.keys()) {
        if (s < minKeep) this.pendingPrevHashes.delete(s);
      }
    }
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
    this.recentSigs.set(seq, sig);
    this.lastSig = sig;
    this.pruneWindow();
    return { token: new CalckToken(this.sessionId, this.epoch, seq, sig), canonicalPayload };
  }

  async signRequestWithCryptoKey(
    key: CryptoKey,
    timestampUtcUnix: number,
    method: string,
    path: string,
    sortedQueryString: string,
    body: Uint8Array
  ): Promise<{ token: CalckToken; canonicalPayload: string }> {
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
    this.highestSeq = seq;
    this.seenSeqs.add(seq);
    const sig = await signHmacB64UrlWithCryptoKey(key, canonicalPayload);
    this.recentSigs.set(seq, sig);
    this.lastSig = sig;
    this.pruneWindow();
    return { token: new CalckToken(this.sessionId, this.epoch, seq, sig), canonicalPayload };
  }

  verifyRequest(
    token: CalckToken,
    timestampUtcUnix: number,
    method: string,
    path: string,
    sortedQueryString: string,
    body: Uint8Array,
    prevSigHashOverride?: string,
    nowUtcUnix?: number,
    expectedBodyHash?: string
  ): void {
    if (token.sessionId !== this.sessionId) {
      throw new CalckError("INVALID_TOKEN_FORMAT", "session_id mismatch");
    }
    if (token.seq < 1) {
      throw new CalckError("INVALID_TOKEN_FORMAT", "seq must be >= 1");
    }
    if (token.epoch !== this.epoch) {
      throw new CalckError("EPOCH_MISMATCH", `expected ${this.epoch}, got ${token.epoch}`);
    }
    if (this.maxClockSkew !== undefined) {
      const now = nowUtcUnix ?? Math.floor(Date.now() / 1000);
      if (Math.abs(now - timestampUtcUnix) > this.maxClockSkew) {
        throw new CalckError("TIMESTAMP_EXPIRED");
      }
    }
    if (this.seenSeqs.has(token.seq)) {
      throw new CalckError("REPLAY_DETECTED", `seq ${token.seq} already seen`);
    }
    if (this.highestSeq >= this.windowSize && token.seq <= this.highestSeq - this.windowSize) {
      throw new CalckError("OUT_OF_WINDOW", `seq ${token.seq} outside sliding window`);
    }

    const bodyHash = sha256Hex(body);
    if (expectedBodyHash !== undefined && expectedBodyHash.toLowerCase() !== bodyHash) {
      throw new CalckError("BODY_HASH_MISMATCH");
    }

    let recordedPending: [number, string] | undefined;
    let prevHash: string;
    if (token.seq === 1) {
      prevHash = computePrevSigHash(this.sessionId, 1, undefined);
    } else if (this.recentSigs.has(token.seq - 1)) {
      prevHash = sha256Hex(new TextEncoder().encode(this.recentSigs.get(token.seq - 1)!));
    } else if (prevSigHashOverride !== undefined) {
      const normalized = prevSigHashOverride.toLowerCase();
      if (!isValidSha256Hex(normalized)) {
        throw new CalckError("INVALID_SIGNATURE");
      }
      const minWindow = Math.max(0, this.highestSeq - this.windowSize) + 1;
      if (token.seq - 1 < minWindow || this.seenSeqs.has(token.seq - 1)) {
        throw new CalckError("INVALID_SIGNATURE");
      }
      recordedPending = [token.seq - 1, normalized];
      prevHash = normalized;
    } else {
      prevHash = computePrevSigHash(this.sessionId, token.seq, this.lastSig);
    }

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

    const expectedPending = this.pendingPrevHashes.get(token.seq);
    if (expectedPending !== undefined) {
      const actualHash = sha256Hex(new TextEncoder().encode(token.sig));
      if (actualHash !== expectedPending) {
        throw new CalckError("INVALID_SIGNATURE");
      }
      this.pendingPrevHashes.delete(token.seq);
    }
    if (recordedPending !== undefined) {
      this.pendingPrevHashes.set(recordedPending[0], recordedPending[1]);
    }

    this.seenSeqs.add(token.seq);
    this.recentSigs.set(token.seq, token.sig);
    if (token.seq > this.highestSeq) {
      this.highestSeq = token.seq;
      this.lastSig = token.sig;
    }
    this.pruneWindow();
  }
}
