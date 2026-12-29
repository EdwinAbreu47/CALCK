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

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1
    };

    private static string PercentDecodePlus(string input)
    {
        var bytes = new List<byte>(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (c == '+')
            {
                bytes.Add((byte)' ');
            }
            else if (c == '%' && i + 2 < input.Length)
            {
                int hi = HexVal(input[i + 1]);
                int lo = HexVal(input[i + 2]);
                if (hi >= 0 && lo >= 0)
                {
                    bytes.Add((byte)((hi << 4) | lo));
                    i += 2;
                    continue;
                }
                bytes.AddRange(Encoding.UTF8.GetBytes("%"));
            }
            else if (c < 0x80)
            {
                bytes.Add((byte)c);
            }
            else
            {
                bytes.AddRange(Encoding.UTF8.GetBytes(new[] { c }));
            }
        }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }

    public static string CanonicalizeRawQuery(string rawQuery)
    {
        if (string.IsNullOrEmpty(rawQuery)) return string.Empty;
        var trimmed = rawQuery.StartsWith('?') ? rawQuery[1..] : rawQuery;
        if (trimmed.Length == 0) return string.Empty;
        var pairs = new List<(string Key, string Value)>();
        foreach (var part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = part.IndexOf('=');
            if (idx >= 0)
                pairs.Add((PercentDecodePlus(part[..idx]), PercentDecodePlus(part[(idx + 1)..])));
            else
                pairs.Add((PercentDecodePlus(part), string.Empty));
        }
        return CanonicalizeQuery(pairs);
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
