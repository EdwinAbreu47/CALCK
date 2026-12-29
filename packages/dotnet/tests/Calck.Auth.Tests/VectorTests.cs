using System.Text;
using System.Text.Json;
using Calck.Auth;
using Xunit;

namespace Calck.Auth.Tests;

public class VectorTests
{
    private static Dictionary<string, JsonElement> LoadVectors()
    {
        var dir = AppContext.BaseDirectory;
        var root = Path.GetFullPath(Path.Combine(dir, "..", "..", "..", "..", "..", "..", "..", "vectors", "vectors_v1.json"));
        using var doc = JsonDocument.Parse(File.ReadAllText(root));
        return doc.RootElement.GetProperty("vectors")
            .EnumerateArray()
            .ToDictionary(v => v.GetProperty("id").GetString()!, v => v.Clone());
    }

    [Fact]
    public void All_V1_Vectors_Pass()
    {
        var vecs = LoadVectors();

        // 1. handshake_x25519
        var v1 = vecs["handshake_x25519"];
        var shared = CalckCrypto.X25519SharedSecret(
            Convert.FromHexString(v1.GetProperty("client_private_hex").GetString()!),
            Convert.FromHexString(v1.GetProperty("server_public_hex").GetString()!)
        );
        Assert.Equal(v1.GetProperty("expected_shared_secret_hex").GetString(), Convert.ToHexStringLower(shared));

        // 2. hkdf_initial_keys
        var v2 = vecs["hkdf_initial_keys"];
        var (kReq, kEpoch) = CalckCrypto.DeriveInitialKeys(
            Convert.FromHexString(v2.GetProperty("shared_secret_hex").GetString()!),
            Convert.FromHexString(v2.GetProperty("challenge_nonce_hex").GetString()!)
        );
        Assert.Equal(v2.GetProperty("expected_k_req_hex").GetString(), Convert.ToHexStringLower(kReq));
        Assert.Equal(v2.GetProperty("expected_k_epoch_hex").GetString(), Convert.ToHexStringLower(kEpoch));

        // 3, 4, 5. Chained requests
        var v3 = vecs["request_seq_1"];
        var sessionId = v3.GetProperty("session_id").GetString()!;
        var client = new CalckSession(sessionId, kReq, kEpoch);
        var server = new CalckSession(sessionId, kReq, kEpoch);

        foreach (var vid in new[] { "request_seq_1", "request_seq_2", "request_seq_3" })
        {
            var v = vecs[vid];
            var q = v.TryGetProperty("raw_query_params", out var rawQ)
                ? CalckCanonical.CanonicalizeQuery(rawQ.EnumerateArray().Select(p => (p[0].GetString()!, p[1].GetString()!)))
                : v.GetProperty("sorted_query_string").GetString()!;
            Assert.Equal(v.GetProperty("sorted_query_string").GetString(), q);

            var ts = v.GetProperty("timestamp").GetUInt64();
            var method = v.GetProperty("method").GetString()!;
            var path = v.GetProperty("path").GetString()!;
            var body = Encoding.UTF8.GetBytes(v.GetProperty("body_utf8").GetString()!);

            var (tok, payload) = client.SignRequest(ts, method, path, q, body);
            Assert.Equal(v.GetProperty("expected_canonical_payload").GetString(), payload);
            Assert.Equal(v.GetProperty("expected_sig").GetString(), tok.Sig);
            Assert.Equal(v.GetProperty("expected_token").GetString(), tok.ToCompactString());
            server.VerifyRequest(tok, ts, method, path, q, body);
        }

        // 6. epoch_rotation
        var v6 = vecs["epoch_rotation"];
        var nextEp = client.RotateEpoch();
        server.RotateEpoch();
        Assert.Equal(v6.GetProperty("epoch").GetUInt64(), nextEp);
        Assert.Equal(
            v6.GetProperty("expected_k_req_next_hex").GetString(),
            Convert.ToHexStringLower(CalckCrypto.DeriveEpochKey(kEpoch, sessionId, nextEp))
        );
        var (tokEp, payloadEp) = client.SignRequest(
            v6.GetProperty("timestamp").GetUInt64(),
            v6.GetProperty("method").GetString()!,
            v6.GetProperty("path").GetString()!,
            v6.GetProperty("sorted_query_string").GetString()!,
            Encoding.UTF8.GetBytes(v6.GetProperty("body_utf8").GetString()!)
        );
        Assert.Equal(v6.GetProperty("expected_canonical_payload").GetString(), payloadEp);
        Assert.Equal(v6.GetProperty("expected_token").GetString(), tokEp.ToCompactString());
        server.VerifyRequest(
            tokEp,
            v6.GetProperty("timestamp").GetUInt64(),
            v6.GetProperty("method").GetString()!,
            v6.GetProperty("path").GetString()!,
            v6.GetProperty("sorted_query_string").GetString()!,
            Encoding.UTF8.GetBytes(v6.GetProperty("body_utf8").GetString()!)
        );

        // 7. replay_rejected
        var v7 = vecs["replay_rejected"];
        var replayEx = Assert.Throws<CalckException>(() =>
            server.VerifyRequest(
                CalckToken.Parse(v7.GetProperty("token").GetString()!),
                v6.GetProperty("timestamp").GetUInt64(),
                v6.GetProperty("method").GetString()!,
                v6.GetProperty("path").GetString()!,
                v6.GetProperty("sorted_query_string").GetString()!,
                Encoding.UTF8.GetBytes(v6.GetProperty("body_utf8").GetString()!)
            ));
        Assert.Equal(v7.GetProperty("expected_error_code").GetString(), replayEx.Code);

        // 8. tampered_body_rejected
        var v8 = vecs["tampered_body_rejected"];
        var freshC = new CalckSession(sessionId, kReq, kEpoch);
        var freshS = new CalckSession(sessionId, kReq, kEpoch);
        var (tokT, _) = freshC.SignRequest(1700000020, "POST", "/api/v1/transfer", "", Encoding.UTF8.GetBytes(v8.GetProperty("signed_body_utf8").GetString()!));
        var tamperEx = Assert.Throws<CalckException>(() =>
            freshS.VerifyRequest(tokT, 1700000020, "POST", "/api/v1/transfer", "", Encoding.UTF8.GetBytes(v8.GetProperty("tampered_body_utf8").GetString()!)));
        Assert.Equal(v8.GetProperty("expected_error_code").GetString(), tamperEx.Code);
    }

    [Fact]
    public void SessionToJsonFromJsonRoundtrip()
    {
        var kReq = Enumerable.Repeat((byte)0x11, 32).ToArray();
        var kEpoch = Enumerable.Repeat((byte)0x22, 32).ToArray();
        var client = new CalckSession("sess_net_ser", kReq, kEpoch);
        var server = new CalckSession("sess_net_ser", kReq, kEpoch);

        var (t1, _) = client.SignRequest(1700000001, "POST", "/api/pay", "", Encoding.UTF8.GetBytes("{}"));
        server.VerifyRequest(t1, 1700000001, "POST", "/api/pay", "", Encoding.UTF8.GetBytes("{}"));

        client = CalckSession.FromJson(client.ToJson());
        server = CalckSession.FromJson(server.ToJson());

        var (t2, _) = client.SignRequest(1700000002, "GET", "/api/pay", "", Array.Empty<byte>());
        Assert.Equal(2UL, t2.Seq);
        server.VerifyRequest(t2, 1700000002, "GET", "/api/pay", "", Array.Empty<byte>());

        var (t3InFlight, _) = client.SignRequest(1700000003, "GET", "/api/inflight", "", Array.Empty<byte>());
        client.RotateEpoch();
        server.RotateEpoch();

        client = CalckSession.FromJson(client.ToJson());
        server = CalckSession.FromJson(server.ToJson());
        Assert.Equal(2UL, client.Epoch);
        Assert.Equal(2UL, server.Epoch);

        var (tEp2, _) = client.SignRequest(1700000004, "POST", "/api/next", "", Encoding.UTF8.GetBytes("ok"));
        server.VerifyRequest(tEp2, 1700000004, "POST", "/api/next", "", Encoding.UTF8.GetBytes("ok"));
        server.VerifyRequest(t3InFlight, 1700000003, "GET", "/api/inflight", "", Array.Empty<byte>());
    }

    [Fact]
    public void CanonicalizeRawQueryMatchesSharedVectors()
    {
        var vectorsPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "..", "..", "vectors", "vectors_v1.json"));
        using var doc = JsonDocument.Parse(File.ReadAllText(vectorsPath));
        foreach (var v in doc.RootElement.GetProperty("raw_query_vectors").EnumerateArray())
        {
            var raw = v.GetProperty("raw_query").GetString()!;
            var expected = v.GetProperty("expected_canonical_query").GetString()!;
            Assert.Equal(expected, CalckCanonical.CanonicalizeRawQuery(raw));
        }
    }

    [Fact]
    public void DefaultWindow64Handles25OutOfOrderRequests()
    {
        var kReq = Enumerable.Repeat((byte)0x11, 32).ToArray();
        var kEpoch = Enumerable.Repeat((byte)0x22, 32).ToArray();
        var client = new CalckSession("sess_net_burst", kReq, kEpoch);
        var server = new CalckSession("sess_net_burst", kReq, kEpoch);
        Assert.Equal(64UL, server.WindowSize);

        var reqs = new List<(ulong Idx, CalckToken Token, string PrevHash)>();
        for (ulong i = 0; i < 25; i++)
        {
            var (tok, payload) = client.SignRequest(1700000000 + i, "GET", "/api/burst", "", Array.Empty<byte>());
            var prevHash = payload.Split('\n')[9];
            reqs.Add((i, tok, prevHash));
        }

        reqs.Reverse();
        foreach (var r in reqs)
        {
            server.VerifyRequest(r.Token, 1700000000 + r.Idx, "GET", "/api/burst", "", Array.Empty<byte>(), r.PrevHash);
        }
    }
}
