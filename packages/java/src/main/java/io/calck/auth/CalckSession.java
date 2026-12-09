package io.calck.auth;

import java.util.HashSet;
import java.util.Set;

public class CalckSession {
    public record SignedRequest(CalckToken token, String canonicalPayload) {}

    private final String sessionId;
    private long epoch = 1;
    private byte[] kReq;
    private final byte[] kEpoch;
    private final long windowSize;
    private long highestSeq = 0;
    private final Set<Long> seenSeqs = new HashSet<>();
    private String lastSig = null;

    public CalckSession(String sessionId, byte[] kReq, byte[] kEpoch) {
        this(sessionId, kReq, kEpoch, 5);
    }

    public CalckSession(String sessionId, byte[] kReq, byte[] kEpoch, long windowSize) {
        this.sessionId = sessionId;
        this.kReq = kReq;
        this.kEpoch = kEpoch;
        this.windowSize = windowSize;
    }

    public long rotateEpoch() {
        epoch += 1;
        kReq = CalckCrypto.deriveEpochKey(kEpoch, sessionId, epoch);
        highestSeq = 0;
        seenSeqs.clear();
        lastSig = null;
        return epoch;
    }

    public SignedRequest signRequest(long timestampUtcUnix, String method, String path, String sortedQueryString, byte[] body) {
        long seq = highestSeq + 1;
        String bodyHash = CalckCrypto.sha256Hex(body);
        String prevHash = CalckCanonical.computePrevSigHash(sessionId, seq, lastSig);
        String payload = CalckCanonical.buildCanonicalPayload(
                sessionId, epoch, seq, timestampUtcUnix, method, path, sortedQueryString, bodyHash, prevHash);
        String sig = CalckCrypto.signHmacB64Url(kReq, payload);
        highestSeq = seq;
        seenSeqs.add(seq);
        lastSig = sig;
        return new SignedRequest(new CalckToken(sessionId, epoch, seq, sig), payload);
    }

    public void verifyRequest(CalckToken token, long timestampUtcUnix, String method, String path, String sortedQueryString, byte[] body) {
        verifyRequest(token, timestampUtcUnix, method, path, sortedQueryString, body, null);
    }

    public void verifyRequest(CalckToken token, long timestampUtcUnix, String method, String path, String sortedQueryString, byte[] body, String prevSigHashOverride) {
        if (!token.sessionId().equals(sessionId)) {
            throw new CalckException("INVALID_TOKEN_FORMAT", "session_id mismatch");
        }
        if (token.epoch() != epoch) {
            throw new CalckException("EPOCH_MISMATCH", "expected " + epoch + ", got " + token.epoch());
        }
        if (seenSeqs.contains(token.seq())) {
            throw new CalckException("REPLAY_DETECTED", "seq " + token.seq() + " already seen");
        }
        if (highestSeq >= windowSize && token.seq() <= highestSeq - windowSize) {
            throw new CalckException("OUT_OF_WINDOW", "seq " + token.seq() + " outside sliding window");
        }
        String bodyHash = CalckCrypto.sha256Hex(body);
        String prevHash = prevSigHashOverride != null
                ? prevSigHashOverride
                : CalckCanonical.computePrevSigHash(sessionId, token.seq(), lastSig);
        String payload = CalckCanonical.buildCanonicalPayload(
                sessionId, token.epoch(), token.seq(), timestampUtcUnix, method, path, sortedQueryString, bodyHash, prevHash);
        if (!CalckCrypto.verifyHmacB64Url(kReq, payload, token.sig())) {
            throw new CalckException("INVALID_SIGNATURE");
        }
        seenSeqs.add(token.seq());
        if (token.seq() > highestSeq) {
            highestSeq = token.seq();
            lastSig = token.sig();
        }
    }
}
