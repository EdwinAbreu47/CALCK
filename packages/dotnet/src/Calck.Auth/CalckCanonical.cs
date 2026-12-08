using System.Text;

namespace Calck.Auth;

public static class CalckCanonical
{
    public static string Rfc3986Encode(string input)
    {
        var bytes = Encoding.UTF8.GetBytes(input);
        var sb = new StringBuilder(bytes.Length);
        foreach (var b in bytes)
        {
            if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
                || b == '-' || b == '.' || b == '_' || b == '~')
            {
                sb.Append((char)b);
            }
            else
            {
                sb.Append($"%{b:X2}");
            }
        }
        return sb.ToString();
    }

    public static string CanonicalizeQuery(IEnumerable<(string Key, string Value)> parameters)
    {
        var list = parameters
            .Select(p => (Key: Rfc3986Encode(p.Key), Value: Rfc3986Encode(p.Value)))
            .ToList();
        if (list.Count == 0) return string.Empty;
        list.Sort((a, b) =>
        {
            var cmp = string.CompareOrdinal(a.Key, b.Key);
            return cmp != 0 ? cmp : string.CompareOrdinal(a.Value, b.Value);
        });
        return string.Join("&", list.Select(p => $"{p.Key}={p.Value}"));
    }

    public static string ComputePrevSigHash(string sessionId, ulong seq, string? prevSig = null)
    {
        if (seq == 1)
            return CalckCrypto.Sha256Hex(Encoding.UTF8.GetBytes(sessionId));
        return CalckCrypto.Sha256Hex(Encoding.UTF8.GetBytes(prevSig ?? string.Empty));
    }

    public static string BuildCanonicalPayload(
        string sessionId,
        ulong epoch,
        ulong seq,
        ulong timestampUtcUnix,
        string method,
        string path,
        string sortedQueryString,
        string bodySha256Hex,
        string prevSigSha256Hex)
    {
        var canonicalPath = string.IsNullOrEmpty(path) ? "/" : path;
        return string.Join("\n", new[]
        {
            "calck-v1",
            sessionId,
            epoch.ToString(),
            seq.ToString(),
            timestampUtcUnix.ToString(),
            method.ToUpperInvariant(),
            canonicalPath,
            sortedQueryString,
            bodySha256Hex,
            prevSigSha256Hex
        });
    }
}
