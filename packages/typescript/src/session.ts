import { buildCanonicalPayload, computePrevSigHash } from "./canonical.js";
import {
  deriveEpochKey,
  fromBase64UrlNoPad,
  sha256Hex,
  signHmacB64Url,
  signHmacB64UrlWithCryptoKey,
  toBase64UrlNoPad,
  verifyHmacB64Url,
} from "./crypto.js";
import { CalckError } from "./errors.js";
import { CalckToken } from "./token.js";

function isValidSha256Hex(value: string): boolean {
  return value.length === 64 && /^[0-9a-f]{64}$/.test(value);
}

function mapToRecord(map: Map<number, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of map.entries()) {
    out[String(k)] = v;
  }
  return out;
}

function recordToMap(rec?: Record<string, string>): Map<number, string> {
  const map = new Map<number, string>();
  if (!rec) return map;
  for (const [k, v] of Object.entries(rec)) {
    map.set(Number(k), v);
  }
  return map;
}

export interface SerializedPrevEpochState {
  epoch: number;
  kReq: string;
  highestSeq: number;
  seenSeqs: number[];
  lastSig?: string;
  recentSigs: Record<string, string>;
  graceRemaining: number;
}

export interface SerializedCalckSession {
  sessionId: string;
  kReq: string;
  kEpoch: string;
  windowSize: number;
  maxClockSkew?: number;
  epochGraceWindow: number;
  epoch: number;
  highestSeq: number;
  seenSeqs: number[];
  lastSig?: string;
  recentSigs: Record<string, string>;
  pendingPrevHashes: Record<string, string>;
  prevEpoch?: SerializedPrevEpochState;
}

export interface PrevEpochState {
  epoch: number;
  kReq: Uint8Array;
  highestSeq: number;
  seenSeqs: Set<number>;
  lastSig?: string;
  recentSigs: Map<number, string>;
  graceRemaining: number;
}

export class CalckSession {
  public epoch = 1;
  public highestSeq = 0;
  public seenSeqs = new Set<number>();
  public lastSig: string | undefined = undefined;
  public recentSigs = new Map<number, string>();
  public pendingPrevHashes = new Map<number, string>();
  public prevEpoch: PrevEpochState | undefined = undefined;

  constructor(
    public readonly sessionId: string,
    public kReq: Uint8Array,
    public readonly kEpoch: Uint8Array,
    public readonly windowSize = 64,
    public readonly maxClockSkew?: number,
    public readonly epochGraceWindow = 5
  ) {}

  rotateEpoch(): number {
    if (this.epochGraceWindow > 0) {
      this.prevEpoch = {
        epoch: this.epoch,
        kReq: this.kReq,
        highestSeq: this.highestSeq,
        seenSeqs: new Set(this.seenSeqs),
        lastSig: this.lastSig,
        recentSigs: new Map(this.recentSigs),
        graceRemaining: this.epochGraceWindow,
      };
    } else {
      this.prevEpoch = undefined;
    }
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
    if (this.maxClockSkew !== undefined) {
      const now = nowUtcUnix ?? Math.floor(Date.now() / 1000);
      if (Math.abs(now - timestampUtcUnix) > this.maxClockSkew) {
        throw new CalckError("TIMESTAMP_EXPIRED");
      }
    }

    const bodyHash = sha256Hex(body);
    if (expectedBodyHash !== undefined && expectedBodyHash.toLowerCase() !== bodyHash) {
      throw new CalckError("BODY_HASH_MISMATCH");
    }

    // Auto-promote to epoch + 1 on valid seq == 1
    if (token.epoch === this.epoch + 1 && token.seq === 1) {
      const nextKReq = deriveEpochKey(this.kEpoch, this.sessionId, token.epoch);
      const prevHash = computePrevSigHash(this.sessionId, 1, undefined);
      const payload = buildCanonicalPayload(
        this.sessionId,
        token.epoch,
        1,
        timestampUtcUnix,
        method,
        path,
        sortedQueryString,
        bodyHash,
        prevHash
      );
      if (verifyHmacB64Url(nextKReq, payload, token.sig)) {
        this.rotateEpoch();
        this.seenSeqs.add(1);
        this.recentSigs.set(1, token.sig);
        this.highestSeq = 1;
        this.lastSig = token.sig;
        return;
      }
      throw new CalckError("EPOCH_MISMATCH", `expected ${this.epoch}, got ${token.epoch}`);
    }

    // Handle in-flight requests from previous epoch during grace window
    if (token.epoch !== this.epoch) {
      const prev = this.prevEpoch;
      if (prev && token.epoch === prev.epoch && prev.graceRemaining > 0) {
        if (prev.seenSeqs.has(token.seq)) {
          throw new CalckError("REPLAY_DETECTED", `seq ${token.seq} already seen`);
        }
        if (prev.highestSeq >= this.windowSize && token.seq <= prev.highestSeq - this.windowSize) {
          throw new CalckError("OUT_OF_WINDOW", `seq ${token.seq} outside sliding window`);
        }
        let prevHash: string;
        if (token.seq === 1) {
          prevHash = computePrevSigHash(this.sessionId, 1, undefined);
        } else if (prev.recentSigs.has(token.seq - 1)) {
          prevHash = sha256Hex(new TextEncoder().encode(prev.recentSigs.get(token.seq - 1)!));
        } else if (prevSigHashOverride !== undefined) {
          const norm = prevSigHashOverride.toLowerCase();
          if (!isValidSha256Hex(norm)) {
            throw new CalckError("INVALID_SIGNATURE");
          }
          prevHash = norm;
        } else {
          prevHash = computePrevSigHash(this.sessionId, token.seq, prev.lastSig);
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
        if (!verifyHmacB64Url(prev.kReq, payload, token.sig)) {
          throw new CalckError("INVALID_SIGNATURE");
        }
        prev.seenSeqs.add(token.seq);
        prev.recentSigs.set(token.seq, token.sig);
        if (token.seq > prev.highestSeq) {
          prev.highestSeq = token.seq;
          prev.lastSig = token.sig;
        }
        prev.graceRemaining -= 1;
        if (prev.graceRemaining <= 0) {
          this.prevEpoch = undefined;
        }
        return;
      }
      throw new CalckError("EPOCH_MISMATCH", `expected ${this.epoch}, got ${token.epoch}`);
    }

    if (this.seenSeqs.has(token.seq)) {
      throw new CalckError("REPLAY_DETECTED", `seq ${token.seq} already seen`);
    }
    if (this.highestSeq >= this.windowSize && token.seq <= this.highestSeq - this.windowSize) {
      throw new CalckError("OUT_OF_WINDOW", `seq ${token.seq} outside sliding window`);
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

  toJSON(): SerializedCalckSession {
    return {
      sessionId: this.sessionId,
      kReq: toBase64UrlNoPad(this.kReq),
      kEpoch: toBase64UrlNoPad(this.kEpoch),
      windowSize: this.windowSize,
      ...(this.maxClockSkew !== undefined ? { maxClockSkew: this.maxClockSkew } : {}),
      epochGraceWindow: this.epochGraceWindow,
      epoch: this.epoch,
      highestSeq: this.highestSeq,
      seenSeqs: Array.from(this.seenSeqs).sort((a, b) => a - b),
      ...(this.lastSig !== undefined ? { lastSig: this.lastSig } : {}),
      recentSigs: mapToRecord(this.recentSigs),
      pendingPrevHashes: mapToRecord(this.pendingPrevHashes),
      ...(this.prevEpoch !== undefined
        ? {
            prevEpoch: {
              epoch: this.prevEpoch.epoch,
              kReq: toBase64UrlNoPad(this.prevEpoch.kReq),
              highestSeq: this.prevEpoch.highestSeq,
              seenSeqs: Array.from(this.prevEpoch.seenSeqs).sort((a, b) => a - b),
              ...(this.prevEpoch.lastSig !== undefined ? { lastSig: this.prevEpoch.lastSig } : {}),
              recentSigs: mapToRecord(this.prevEpoch.recentSigs),
              graceRemaining: this.prevEpoch.graceRemaining,
            },
          }
        : {}),
    };
  }

  static fromJSON(data: SerializedCalckSession): CalckSession {
    const sess = new CalckSession(
      data.sessionId,
      fromBase64UrlNoPad(data.kReq),
      fromBase64UrlNoPad(data.kEpoch),
      data.windowSize ?? 64,
      data.maxClockSkew,
      data.epochGraceWindow ?? 5
    );
    sess.epoch = data.epoch ?? 1;
    sess.highestSeq = data.highestSeq ?? 0;
    sess.seenSeqs = new Set(data.seenSeqs ?? []);
    sess.lastSig = data.lastSig;
    sess.recentSigs = recordToMap(data.recentSigs);
    sess.pendingPrevHashes = recordToMap(data.pendingPrevHashes);
    if (data.prevEpoch) {
      sess.prevEpoch = {
        epoch: data.prevEpoch.epoch,
        kReq: fromBase64UrlNoPad(data.prevEpoch.kReq),
        highestSeq: data.prevEpoch.highestSeq,
        seenSeqs: new Set(data.prevEpoch.seenSeqs ?? []),
        lastSig: data.prevEpoch.lastSig,
        recentSigs: recordToMap(data.prevEpoch.recentSigs),
        graceRemaining: data.prevEpoch.graceRemaining,
      };
    }
    return sess;
  }
}
