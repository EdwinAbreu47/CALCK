using System.Text;
using System.Text.Json;

namespace Calck.Auth;

public class CalckSession
{
    public string SessionId { get; }
    public ulong Epoch { get; private set; } = 1;
    public byte[] KReq { get; private set; }
    public byte[] KEpoch { get; }
    public ulong WindowSize { get; }
    public ulong? MaxClockSkew { get; }
    public ulong EpochGraceWindow { get; }
    public ulong HighestSeq { get; private set; }
    private readonly HashSet<ulong> _seenSeqs = new();
    private readonly Dictionary<ulong, string> _recentSigs = new();
    private readonly Dictionary<ulong, string> _pendingPrevHashes = new();
    private string? _lastSig;

    private sealed class PrevEpochState
    {
        public ulong Epoch;
        public byte[] KReq = Array.Empty<byte>();
        public ulong HighestSeq;
        public HashSet<ulong> SeenSeqs = new();
        public Dictionary<ulong, string> RecentSigs = new();
        public string? LastSig;
        public ulong GraceRemaining;
    }
    private PrevEpochState? _prevEpoch;

    public CalckSession(string sessionId, byte[] kReq, byte[] kEpoch, ulong windowSize = 64, ulong? maxClockSkew = null, ulong epochGraceWindow = 5)
    {
        SessionId = sessionId;
        KReq = kReq;
        KEpoch = kEpoch;
        WindowSize = windowSize;
        MaxClockSkew = maxClockSkew;
        EpochGraceWindow = epochGraceWindow;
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
        if (EpochGraceWindow > 0)
        {
            _prevEpoch = new PrevEpochState
            {
                Epoch = Epoch,
                KReq = KReq,
                HighestSeq = HighestSeq,
                SeenSeqs = new HashSet<ulong>(_seenSeqs),
                RecentSigs = new Dictionary<ulong, string>(_recentSigs),
                LastSig = _lastSig,
                GraceRemaining = EpochGraceWindow,
            };
        }
        else
        {
            _prevEpoch = null;
        }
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
        if (MaxClockSkew is ulong skew)
        {
            var now = nowUtcUnix ?? (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var diff = now >= timestampUtcUnix ? now - timestampUtcUnix : timestampUtcUnix - now;
            if (diff > skew)
                throw new CalckException("TIMESTAMP_EXPIRED");
        }

        var bodyHash = CalckCrypto.Sha256Hex(body);
        if (expectedBodyHash is not null && !string.Equals(expectedBodyHash, bodyHash, StringComparison.OrdinalIgnoreCase))
            throw new CalckException("BODY_HASH_MISMATCH");

        if (token.Epoch == Epoch + 1 && token.Seq == 1)
        {
            var nextKReq = CalckCrypto.DeriveEpochKey(KEpoch, SessionId, token.Epoch);
            var pHash = CalckCanonical.ComputePrevSigHash(SessionId, 1, null);
            var pPayload = CalckCanonical.BuildCanonicalPayload(
                SessionId, token.Epoch, 1, timestampUtcUnix, method, path, sortedQueryString, bodyHash, pHash);
            if (CalckCrypto.VerifyHmacB64Url(nextKReq, pPayload, token.Sig))
            {
                RotateEpoch();
                _seenSeqs.Add(1);
                _recentSigs[1] = token.Sig;
                HighestSeq = 1;
                _lastSig = token.Sig;
                return;
            }
            throw new CalckException("EPOCH_MISMATCH", $"expected {Epoch}, got {token.Epoch}");
        }

        if (token.Epoch != Epoch)
        {
            if (_prevEpoch is not null && token.Epoch == _prevEpoch.Epoch && _prevEpoch.GraceRemaining > 0)
            {
                if (_prevEpoch.SeenSeqs.Contains(token.Seq))
                    throw new CalckException("REPLAY_DETECTED", $"seq {token.Seq} already seen");
                if (_prevEpoch.HighestSeq >= WindowSize && token.Seq <= _prevEpoch.HighestSeq - WindowSize)
                    throw new CalckException("OUT_OF_WINDOW", $"seq {token.Seq} outside sliding window");
                string pHash;
                if (token.Seq == 1)
                    pHash = CalckCanonical.ComputePrevSigHash(SessionId, 1, null);
                else if (_prevEpoch.RecentSigs.TryGetValue(token.Seq - 1, out var pSig))
                    pHash = CalckCrypto.Sha256Hex(Encoding.UTF8.GetBytes(pSig));
                else if (prevSigHashOverride is not null)
                {
                    var norm = prevSigHashOverride.ToLowerInvariant();
                    if (!IsValidSha256Hex(norm))
                        throw new CalckException("INVALID_SIGNATURE");
                    pHash = norm;
                }
                else
                    pHash = CalckCanonical.ComputePrevSigHash(SessionId, token.Seq, _prevEpoch.LastSig);

                var pPayload = CalckCanonical.BuildCanonicalPayload(
                    SessionId, token.Epoch, token.Seq, timestampUtcUnix, method, path, sortedQueryString, bodyHash, pHash);
                if (!CalckCrypto.VerifyHmacB64Url(_prevEpoch.KReq, pPayload, token.Sig))
                    throw new CalckException("INVALID_SIGNATURE");
                _prevEpoch.SeenSeqs.Add(token.Seq);
                _prevEpoch.RecentSigs[token.Seq] = token.Sig;
                if (token.Seq > _prevEpoch.HighestSeq)
                {
                    _prevEpoch.HighestSeq = token.Seq;
                    _prevEpoch.LastSig = token.Sig;
                }
                _prevEpoch.GraceRemaining -= 1;
                if (_prevEpoch.GraceRemaining == 0)
                    _prevEpoch = null;
                return;
            }
            throw new CalckException("EPOCH_MISMATCH", $"expected {Epoch}, got {token.Epoch}");
        }

        if (_seenSeqs.Contains(token.Seq))
            throw new CalckException("REPLAY_DETECTED", $"seq {token.Seq} already seen");
        if (HighestSeq >= WindowSize && token.Seq <= HighestSeq - WindowSize)
            throw new CalckException("OUT_OF_WINDOW", $"seq {token.Seq} outside sliding window");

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

    private sealed class PrevEpochSnapshot
    {
        public ulong Epoch { get; set; }
        public string KReq { get; set; } = "";
        public ulong HighestSeq { get; set; }
        public List<ulong> SeenSeqs { get; set; } = new();
        public Dictionary<ulong, string> RecentSigs { get; set; } = new();
        public string? LastSig { get; set; }
        public ulong GraceRemaining { get; set; }
    }

    private sealed class SessionSnapshot
    {
        public string SessionId { get; set; } = "";
        public string KReq { get; set; } = "";
        public string KEpoch { get; set; } = "";
        public ulong WindowSize { get; set; } = 64;
        public ulong? MaxClockSkew { get; set; }
        public ulong EpochGraceWindow { get; set; } = 5;
        public ulong Epoch { get; set; } = 1;
        public ulong HighestSeq { get; set; }
        public List<ulong> SeenSeqs { get; set; } = new();
        public Dictionary<ulong, string> RecentSigs { get; set; } = new();
        public Dictionary<ulong, string> PendingPrevHashes { get; set; } = new();
        public string? LastSig { get; set; }
        public PrevEpochSnapshot? PrevEpoch { get; set; }
    }

    public string ToJson()
    {
        var snap = new SessionSnapshot
        {
            SessionId = SessionId,
            KReq = Convert.ToBase64String(KReq),
            KEpoch = Convert.ToBase64String(KEpoch),
            WindowSize = WindowSize,
            MaxClockSkew = MaxClockSkew,
            EpochGraceWindow = EpochGraceWindow,
            Epoch = Epoch,
            HighestSeq = HighestSeq,
            SeenSeqs = _seenSeqs.OrderBy(x => x).ToList(),
            RecentSigs = new Dictionary<ulong, string>(_recentSigs),
            PendingPrevHashes = new Dictionary<ulong, string>(_pendingPrevHashes),
            LastSig = _lastSig,
            PrevEpoch = _prevEpoch is null ? null : new PrevEpochSnapshot
            {
                Epoch = _prevEpoch.Epoch,
                KReq = Convert.ToBase64String(_prevEpoch.KReq),
                HighestSeq = _prevEpoch.HighestSeq,
                SeenSeqs = _prevEpoch.SeenSeqs.OrderBy(x => x).ToList(),
                RecentSigs = new Dictionary<ulong, string>(_prevEpoch.RecentSigs),
                LastSig = _prevEpoch.LastSig,
                GraceRemaining = _prevEpoch.GraceRemaining,
            },
        };
        return JsonSerializer.Serialize(snap);
    }

    public static CalckSession FromJson(string json)
    {
        var snap = JsonSerializer.Deserialize<SessionSnapshot>(json)
            ?? throw new CalckException("INVALID_SESSION_STATE", "failed to deserialize session");
        var sess = new CalckSession(
            snap.SessionId,
            Convert.FromBase64String(snap.KReq),
            Convert.FromBase64String(snap.KEpoch),
            snap.WindowSize,
            snap.MaxClockSkew,
            snap.EpochGraceWindow)
        {
            Epoch = snap.Epoch,
            HighestSeq = snap.HighestSeq,
            _lastSig = snap.LastSig,
        };
        foreach (var s in snap.SeenSeqs) sess._seenSeqs.Add(s);
        foreach (var kv in snap.RecentSigs) sess._recentSigs[kv.Key] = kv.Value;
        foreach (var kv in snap.PendingPrevHashes) sess._pendingPrevHashes[kv.Key] = kv.Value;
        if (snap.PrevEpoch is not null)
        {
            sess._prevEpoch = new PrevEpochState
            {
                Epoch = snap.PrevEpoch.Epoch,
                KReq = Convert.FromBase64String(snap.PrevEpoch.KReq),
                HighestSeq = snap.PrevEpoch.HighestSeq,
                SeenSeqs = new HashSet<ulong>(snap.PrevEpoch.SeenSeqs),
                RecentSigs = new Dictionary<ulong, string>(snap.PrevEpoch.RecentSigs),
                LastSig = snap.PrevEpoch.LastSig,
                GraceRemaining = snap.PrevEpoch.GraceRemaining,
            };
        }
        return sess;
    }
}
