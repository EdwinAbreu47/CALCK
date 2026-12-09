using System.Text;

namespace Calck.Auth;

public class CalckSession
{
    public string SessionId { get; }
    public ulong Epoch { get; private set; } = 1;
    public byte[] KReq { get; private set; }
    public byte[] KEpoch { get; }
    public ulong WindowSize { get; }
    public ulong? MaxClockSkew { get; }
    public ulong HighestSeq { get; private set; }
    private readonly HashSet<ulong> _seenSeqs = new();
    private readonly Dictionary<ulong, string> _recentSigs = new();
    private readonly Dictionary<ulong, string> _pendingPrevHashes = new();
    private string? _lastSig;

    public CalckSession(string sessionId, byte[] kReq, byte[] kEpoch, ulong windowSize = 5, ulong? maxClockSkew = null)
    {
        SessionId = sessionId;
        KReq = kReq;
        KEpoch = kEpoch;
        WindowSize = windowSize;
        MaxClockSkew = maxClockSkew;
    }

    private static bool IsValidSha256Hex(string s) =>
        s.Length == 64 && s.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));

    private void PruneWindow()
    {
        if (HighestSeq >= WindowSize)
        {
            var minKeep = HighestSeq - WindowSize + 1;
            _seenSeqs.RemoveWhere(s => s < minKeep);
            foreach (var k in _recentSigs.Keys.Where(k => k < minKeep).ToList())
                _recentSigs.Remove(k);
            foreach (var k in _pendingPrevHashes.Keys.Where(k => k < minKeep).ToList())
                _pendingPrevHashes.Remove(k);
        }
    }

    public ulong RotateEpoch()
    {
        Epoch += 1;
        KReq = CalckCrypto.DeriveEpochKey(KEpoch, SessionId, Epoch);
        HighestSeq = 0;
        _seenSeqs.Clear();
        _recentSigs.Clear();
        _pendingPrevHashes.Clear();
        _lastSig = null;
        return Epoch;
    }

    public (CalckToken Token, string CanonicalPayload) SignRequest(
        ulong timestampUtcUnix,
        string method,
        string path,
        string sortedQueryString,
        byte[] body)
    {
        var seq = HighestSeq + 1;
        var bodyHash = CalckCrypto.Sha256Hex(body);
        var prevHash = CalckCanonical.ComputePrevSigHash(SessionId, seq, _lastSig);
        var payload = CalckCanonical.BuildCanonicalPayload(
            SessionId, Epoch, seq, timestampUtcUnix, method, path, sortedQueryString, bodyHash, prevHash);
        var sig = CalckCrypto.SignHmacB64Url(KReq, payload);
        HighestSeq = seq;
        _seenSeqs.Add(seq);
        _recentSigs[seq] = sig;
        _lastSig = sig;
        PruneWindow();
        return (new CalckToken(SessionId, Epoch, seq, sig), payload);
    }

    public void VerifyRequest(
        CalckToken token,
        ulong timestampUtcUnix,
        string method,
        string path,
        string sortedQueryString,
        byte[] body,
        string? prevSigHashOverride = null,
        ulong? nowUtcUnix = null,
        string? expectedBodyHash = null)
    {
        if (token.SessionId != SessionId)
            throw new CalckException("INVALID_TOKEN_FORMAT", "session_id mismatch");
        if (token.Seq < 1)
            throw new CalckException("INVALID_TOKEN_FORMAT", "seq must be >= 1");
        if (token.Epoch != Epoch)
            throw new CalckException("EPOCH_MISMATCH", $"expected {Epoch}, got {token.Epoch}");
        if (MaxClockSkew is ulong skew)
        {
            var now = nowUtcUnix ?? (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var diff = now >= timestampUtcUnix ? now - timestampUtcUnix : timestampUtcUnix - now;
            if (diff > skew)
                throw new CalckException("TIMESTAMP_EXPIRED");
        }
        if (_seenSeqs.Contains(token.Seq))
            throw new CalckException("REPLAY_DETECTED", $"seq {token.Seq} already seen");
        if (HighestSeq >= WindowSize && token.Seq <= HighestSeq - WindowSize)
            throw new CalckException("OUT_OF_WINDOW", $"seq {token.Seq} outside sliding window");

        var bodyHash = CalckCrypto.Sha256Hex(body);
        if (expectedBodyHash is not null && !string.Equals(expectedBodyHash, bodyHash, StringComparison.OrdinalIgnoreCase))
            throw new CalckException("BODY_HASH_MISMATCH");

        (ulong PrevSeq, string PendingHash)? recordedPending = null;
        string prevHash;
        if (token.Seq == 1)
        {
            prevHash = CalckCanonical.ComputePrevSigHash(SessionId, 1, null);
        }
        else if (_recentSigs.TryGetValue(token.Seq - 1, out var prevSig))
        {
            prevHash = CalckCrypto.Sha256Hex(Encoding.UTF8.GetBytes(prevSig));
        }
        else if (prevSigHashOverride is not null)
        {
            var normalized = prevSigHashOverride.ToLowerInvariant();
            if (!IsValidSha256Hex(normalized))
                throw new CalckException("INVALID_SIGNATURE");
            var minWindow = HighestSeq > WindowSize ? HighestSeq - WindowSize + 1 : 1;
            if (token.Seq - 1 < minWindow || _seenSeqs.Contains(token.Seq - 1))
                throw new CalckException("INVALID_SIGNATURE");
            recordedPending = (token.Seq - 1, normalized);
            prevHash = normalized;
        }
        else
        {
            prevHash = CalckCanonical.ComputePrevSigHash(SessionId, token.Seq, _lastSig);
        }

        var payload = CalckCanonical.BuildCanonicalPayload(
            SessionId, token.Epoch, token.Seq, timestampUtcUnix, method, path, sortedQueryString, bodyHash, prevHash);

        if (!CalckCrypto.VerifyHmacB64Url(KReq, payload, token.Sig))
            throw new CalckException("INVALID_SIGNATURE");

        if (_pendingPrevHashes.TryGetValue(token.Seq, out var expectedPending))
        {
            var actualHash = CalckCrypto.Sha256Hex(Encoding.UTF8.GetBytes(token.Sig));
            if (actualHash != expectedPending)
                throw new CalckException("INVALID_SIGNATURE");
            _pendingPrevHashes.Remove(token.Seq);
        }
        if (recordedPending is { } pending)
            _pendingPrevHashes[pending.PrevSeq] = pending.PendingHash;

        _seenSeqs.Add(token.Seq);
        _recentSigs[token.Seq] = token.Sig;
        if (token.Seq > HighestSeq)
        {
            HighestSeq = token.Seq;
            _lastSig = token.Sig;
        }
        PruneWindow();
    }
}
