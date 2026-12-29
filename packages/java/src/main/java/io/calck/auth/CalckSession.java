package io.calck.auth;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class CalckSession {
    public record SignedRequest(CalckToken token, String canonicalPayload) {}

    private final String sessionId;
    private long epoch = 1;
    private byte[] kReq;
    private final byte[] kEpoch;
    private final long windowSize;
    private final Long maxClockSkew;
    private final long epochGraceWindow;
    private long highestSeq = 0;
    private final Set<Long> seenSeqs = new HashSet<>();
    private final Map<Long, String> recentSigs = new HashMap<>();
    private final Map<Long, String> pendingPrevHashes = new HashMap<>();
    private String lastSig = null;

    private static final class PrevEpochState {
        long epoch;
        byte[] kReq;
        long highestSeq;
        Set<Long> seenSeqs;
        Map<Long, String> recentSigs;
        String lastSig;
        long graceRemaining;
    }
    private PrevEpochState prevEpoch = null;

    public CalckSession(String sessionId, byte[] kReq, byte[] kEpoch) {
        this(sessionId, kReq, kEpoch, 64, null, 5);
    }

    public CalckSession(String sessionId, byte[] kReq, byte[] kEpoch, long windowSize) {
        this(sessionId, kReq, kEpoch, windowSize, null, 5);
    }

    public CalckSession(String sessionId, byte[] kReq, byte[] kEpoch, long windowSize, Long maxClockSkew) {
        this(sessionId, kReq, kEpoch, windowSize, maxClockSkew, 5);
    }

    public CalckSession(String sessionId, byte[] kReq, byte[] kEpoch, long windowSize, Long maxClockSkew, long epochGraceWindow) {
        this.sessionId = sessionId;
        this.kReq = kReq;
        this.kEpoch = kEpoch;
        this.windowSize = windowSize;
        this.maxClockSkew = maxClockSkew;
        this.epochGraceWindow = epochGraceWindow;
    }

    private static boolean isValidSha256Hex(String s) {
        if (s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private void pruneWindow() {
        if (highestSeq >= windowSize) {
            long minKeep = highestSeq - windowSize + 1;
            seenSeqs.removeIf(s -> s < minKeep);
            recentSigs.keySet().removeIf(s -> s < minKeep);
            pendingPrevHashes.keySet().removeIf(s -> s < minKeep);
        }
    }

    public long rotateEpoch() {
        if (epochGraceWindow > 0) {
            PrevEpochState prev = new PrevEpochState();
            prev.epoch = epoch;
            prev.kReq = kReq;
            prev.highestSeq = highestSeq;
            prev.seenSeqs = new HashSet<>(seenSeqs);
            prev.recentSigs = new HashMap<>(recentSigs);
            prev.lastSig = lastSig;
            prev.graceRemaining = epochGraceWindow;
            this.prevEpoch = prev;
        } else {
            this.prevEpoch = null;
        }
        epoch += 1;
        kReq = CalckCrypto.deriveEpochKey(kEpoch, sessionId, epoch);
        highestSeq = 0;
        seenSeqs.clear();
        recentSigs.clear();
        pendingPrevHashes.clear();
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
        recentSigs.put(seq, sig);
        lastSig = sig;
        pruneWindow();
        return new SignedRequest(new CalckToken(sessionId, epoch, seq, sig), payload);
    }

    public void verifyRequest(CalckToken token, long timestampUtcUnix, String method, String path, String sortedQueryString, byte[] body) {
        verifyRequest(token, timestampUtcUnix, method, path, sortedQueryString, body, null, null, null);
    }

    public void verifyRequest(CalckToken token, long timestampUtcUnix, String method, String path, String sortedQueryString, byte[] body, String prevSigHashOverride) {
        verifyRequest(token, timestampUtcUnix, method, path, sortedQueryString, body, prevSigHashOverride, null, null);
    }

    public void verifyRequest(
            CalckToken token,
            long timestampUtcUnix,
            String method,
            String path,
            String sortedQueryString,
            byte[] body,
            String prevSigHashOverride,
            Long nowUtcUnix,
            String expectedBodyHash) {
        if (!token.sessionId().equals(sessionId)) {
            throw new CalckException("INVALID_TOKEN_FORMAT", "session_id mismatch");
        }
        if (token.seq() < 1) {
            throw new CalckException("INVALID_TOKEN_FORMAT", "seq must be >= 1");
        }
        if (maxClockSkew != null) {
            long now = nowUtcUnix != null ? nowUtcUnix : Instant.now().getEpochSecond();
            if (Math.abs(now - timestampUtcUnix) > maxClockSkew) {
                throw new CalckException("TIMESTAMP_EXPIRED");
            }
        }
        String bodyHash = CalckCrypto.sha256Hex(body);
        if (expectedBodyHash != null && !expectedBodyHash.equalsIgnoreCase(bodyHash)) {
            throw new CalckException("BODY_HASH_MISMATCH");
        }

        if (token.epoch() == epoch + 1 && token.seq() == 1) {
            byte[] nextKReq = CalckCrypto.deriveEpochKey(kEpoch, sessionId, token.epoch());
            String pHash = CalckCanonical.computePrevSigHash(sessionId, 1, null);
            String pPayload = CalckCanonical.buildCanonicalPayload(
                    sessionId, token.epoch(), 1, timestampUtcUnix, method, path, sortedQueryString, bodyHash, pHash);
            if (CalckCrypto.verifyHmacB64Url(nextKReq, pPayload, token.sig())) {
                rotateEpoch();
                seenSeqs.add(1L);
                recentSigs.put(1L, token.sig());
                highestSeq = 1;
                lastSig = token.sig();
                return;
            }
            throw new CalckException("EPOCH_MISMATCH", "expected " + epoch + ", got " + token.epoch());
        }

        if (token.epoch() != epoch) {
            if (prevEpoch != null && token.epoch() == prevEpoch.epoch && prevEpoch.graceRemaining > 0) {
                if (prevEpoch.seenSeqs.contains(token.seq())) {
                    throw new CalckException("REPLAY_DETECTED", "seq " + token.seq() + " already seen");
                }
                if (prevEpoch.highestSeq >= windowSize && token.seq() <= prevEpoch.highestSeq - windowSize) {
                    throw new CalckException("OUT_OF_WINDOW", "seq " + token.seq() + " outside sliding window");
                }
                String pHash;
                if (token.seq() == 1) {
                    pHash = CalckCanonical.computePrevSigHash(sessionId, 1, null);
                } else if (prevEpoch.recentSigs.containsKey(token.seq() - 1)) {
                    pHash = CalckCrypto.sha256Hex(prevEpoch.recentSigs.get(token.seq() - 1).getBytes(StandardCharsets.UTF_8));
                } else if (prevSigHashOverride != null) {
                    String norm = prevSigHashOverride.toLowerCase(Locale.ROOT);
                    if (!isValidSha256Hex(norm)) {
                        throw new CalckException("INVALID_SIGNATURE");
                    }
                    pHash = norm;
                } else {
                    pHash = CalckCanonical.computePrevSigHash(sessionId, token.seq(), prevEpoch.lastSig);
                }
                String pPayload = CalckCanonical.buildCanonicalPayload(
                        sessionId, token.epoch(), token.seq(), timestampUtcUnix, method, path, sortedQueryString, bodyHash, pHash);
                if (!CalckCrypto.verifyHmacB64Url(prevEpoch.kReq, pPayload, token.sig())) {
                    throw new CalckException("INVALID_SIGNATURE");
                }
                prevEpoch.seenSeqs.add(token.seq());
                prevEpoch.recentSigs.put(token.seq(), token.sig());
                if (token.seq() > prevEpoch.highestSeq) {
                    prevEpoch.highestSeq = token.seq();
                    prevEpoch.lastSig = token.sig();
                }
                prevEpoch.graceRemaining -= 1;
                if (prevEpoch.graceRemaining <= 0) {
                    prevEpoch = null;
                }
                return;
            }
            throw new CalckException("EPOCH_MISMATCH", "expected " + epoch + ", got " + token.epoch());
        }

        if (seenSeqs.contains(token.seq())) {
            throw new CalckException("REPLAY_DETECTED", "seq " + token.seq() + " already seen");
        }
        if (highestSeq >= windowSize && token.seq() <= highestSeq - windowSize) {
            throw new CalckException("OUT_OF_WINDOW", "seq " + token.seq() + " outside sliding window");
        }

        Long pendingSeq = null;
        String pendingHash = null;
        String prevHash;
        if (token.seq() == 1) {
            prevHash = CalckCanonical.computePrevSigHash(sessionId, 1, null);
        } else if (recentSigs.containsKey(token.seq() - 1)) {
            prevHash = CalckCrypto.sha256Hex(recentSigs.get(token.seq() - 1).getBytes(StandardCharsets.UTF_8));
        } else if (prevSigHashOverride != null) {
            String normalized = prevSigHashOverride.toLowerCase(Locale.ROOT);
            if (!isValidSha256Hex(normalized)) {
                throw new CalckException("INVALID_SIGNATURE");
            }
            long minWindow = highestSeq > windowSize ? highestSeq - windowSize + 1 : 1;
            if (token.seq() - 1 < minWindow || seenSeqs.contains(token.seq() - 1)) {
                throw new CalckException("INVALID_SIGNATURE");
            }
            pendingSeq = token.seq() - 1;
            pendingHash = normalized;
            prevHash = normalized;
        } else {
            prevHash = CalckCanonical.computePrevSigHash(sessionId, token.seq(), lastSig);
        }

        String payload = CalckCanonical.buildCanonicalPayload(
                sessionId, token.epoch(), token.seq(), timestampUtcUnix, method, path, sortedQueryString, bodyHash, prevHash);
        if (!CalckCrypto.verifyHmacB64Url(kReq, payload, token.sig())) {
            throw new CalckException("INVALID_SIGNATURE");
        }

        String expectedPending = pendingPrevHashes.get(token.seq());
        if (expectedPending != null) {
            String actualHash = CalckCrypto.sha256Hex(token.sig().getBytes(StandardCharsets.UTF_8));
            if (!actualHash.equals(expectedPending)) {
                throw new CalckException("INVALID_SIGNATURE");
            }
            pendingPrevHashes.remove(token.seq());
        }
        if (pendingSeq != null) {
            pendingPrevHashes.put(pendingSeq, pendingHash);
        }

        seenSeqs.add(token.seq());
        recentSigs.put(token.seq(), token.sig());
        if (token.seq() > highestSeq) {
            highestSeq = token.seq();
            lastSig = token.sig();
        }
        pruneWindow();
    }

    public record PrevEpochSnapshot(
            long epoch,
            byte[] kReq,
            long highestSeq,
            Set<Long> seenSeqs,
            Map<Long, String> recentSigs,
            String lastSig,
            long graceRemaining) {}

    public record SessionState(
            String sessionId,
            byte[] kReq,
            byte[] kEpoch,
            long windowSize,
            Long maxClockSkew,
            long epochGraceWindow,
            long epoch,
            long highestSeq,
            Set<Long> seenSeqs,
            Map<Long, String> recentSigs,
            Map<Long, String> pendingPrevHashes,
            String lastSig,
            PrevEpochSnapshot prevEpoch) {}

    public SessionState exportState() {
        PrevEpochSnapshot prevSnap = null;
        if (prevEpoch != null) {
            prevSnap = new PrevEpochSnapshot(
                    prevEpoch.epoch,
                    prevEpoch.kReq.clone(),
                    prevEpoch.highestSeq,
                    new HashSet<>(prevEpoch.seenSeqs),
                    new HashMap<>(prevEpoch.recentSigs),
                    prevEpoch.lastSig,
                    prevEpoch.graceRemaining);
        }
        return new SessionState(
                sessionId,
                kReq.clone(),
                kEpoch.clone(),
                windowSize,
                maxClockSkew,
                epochGraceWindow,
                epoch,
                highestSeq,
                new HashSet<>(seenSeqs),
                new HashMap<>(recentSigs),
                new HashMap<>(pendingPrevHashes),
                lastSig,
                prevSnap);
    }

    public static CalckSession fromState(SessionState state) {
        CalckSession sess = new CalckSession(
                state.sessionId(),
                state.kReq().clone(),
                state.kEpoch().clone(),
                state.windowSize(),
                state.maxClockSkew(),
                state.epochGraceWindow());
        sess.epoch = state.epoch();
        sess.highestSeq = state.highestSeq();
        sess.seenSeqs.addAll(state.seenSeqs());
        sess.recentSigs.putAll(state.recentSigs());
        sess.pendingPrevHashes.putAll(state.pendingPrevHashes());
        sess.lastSig = state.lastSig();
        if (state.prevEpoch() != null) {
            PrevEpochState prev = new PrevEpochState();
            prev.epoch = state.prevEpoch().epoch();
            prev.kReq = state.prevEpoch().kReq().clone();
            prev.highestSeq = state.prevEpoch().highestSeq();
            prev.seenSeqs = new HashSet<>(state.prevEpoch().seenSeqs());
            prev.recentSigs = new HashMap<>(state.prevEpoch().recentSigs());
            prev.lastSig = state.prevEpoch().lastSig();
            prev.graceRemaining = state.prevEpoch().graceRemaining();
            sess.prevEpoch = prev;
        }
        return sess;
    }
}
