namespace Calck.Auth;

public class CalckSession
{
    public string SessionId { get; }
    public ulong Epoch { get; private set; } = 1;
    public byte[] KReq { get; private set; }
    public byte[] KEpoch { get; }
    public ulong WindowSize { get; }
    public ulong HighestSeq { get; private set; }
    private readonly HashSet<ulong> _seenSeqs = new();
    private string? _lastSig;

    public CalckSession(string sessionId, byte[] kReq, byte[] kEpoch, ulong windowSize = 5)
    {
        SessionId = sessionId;
        KReq = kReq;
        KEpoch = kEpoch;
        WindowSize = windowSize;
    }

    public ulong RotateEpoch()
    {
        Epoch += 1;
        KReq = CalckCrypto.DeriveEpochKey(KEpoch, SessionId, Epoch);
        HighestSeq = 0;
        _seenSeqs.Clear();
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
        _lastSig = sig;
        return (new CalckToken(SessionId, Epoch, seq, sig), payload);
    }

    public void VerifyRequest(
        CalckToken token,
        ulong timestampUtcUnix,
        string method,
        string path,
        string sortedQueryString,
        byte[] body,
        string? prevSigHashOverride = null)
    {
        if (token.SessionId != SessionId)
            throw new CalckException("INVALID_TOKEN_FORMAT", "session_id mismatch");
        if (token.Epoch != Epoch)
            throw new CalckException("EPOCH_MISMATCH", $"expected {Epoch}, got {token.Epoch}");
        if (_seenSeqs.Contains(token.Seq))
            throw new CalckException("REPLAY_DETECTED", $"seq {token.Seq} already seen");
        if (HighestSeq >= WindowSize && token.Seq <= HighestSeq - WindowSize)
            throw new CalckException("OUT_OF_WINDOW", $"seq {token.Seq} outside sliding window");

        var bodyHash = CalckCrypto.Sha256Hex(body);
        var prevHash = prevSigHashOverride ?? CalckCanonical.ComputePrevSigHash(SessionId, token.Seq, _lastSig);
        var payload = CalckCanonical.BuildCanonicalPayload(
            SessionId, token.Epoch, token.Seq, timestampUtcUnix, method, path, sortedQueryString, bodyHash, prevHash);

        if (!CalckCrypto.VerifyHmacB64Url(KReq, payload, token.Sig))
            throw new CalckException("INVALID_SIGNATURE");

        _seenSeqs.Add(token.Seq);
        if (token.Seq > HighestSeq)
        {
            HighestSeq = token.Seq;
            _lastSig = token.Sig;
        }
    }
}
