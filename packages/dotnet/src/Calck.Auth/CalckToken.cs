namespace Calck.Auth;

public sealed record CalckToken(string SessionId, ulong Epoch, ulong Seq, string Sig)
{
    public string ToCompactString() => $"CALCK1.{SessionId}.{Epoch}.{Seq}.{Sig}";

    public static CalckToken Parse(string raw)
    {
        var parts = raw.Trim().Split('.');
        if (parts.Length != 5 || parts[0] != "CALCK1")
            throw new CalckException("INVALID_TOKEN_FORMAT", "expected CALCK1.<session_id>.<epoch>.<seq>.<sig>");
        if (string.IsNullOrEmpty(parts[1]) || string.IsNullOrEmpty(parts[4]))
            throw new CalckException("INVALID_TOKEN_FORMAT", "empty session_id or sig");
        if (!ulong.TryParse(parts[2], out var epoch) || !ulong.TryParse(parts[3], out var seq))
            throw new CalckException("INVALID_TOKEN_FORMAT", "invalid epoch or seq");
        return new CalckToken(parts[1], epoch, seq, parts[4]);
    }
}
