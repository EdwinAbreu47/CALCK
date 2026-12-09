using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Calck.Auth;

public static class CalckCrypto
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger A24 = new(121665);

    public static string Sha256Hex(byte[] data)
    {
        var hash = SHA256.HashData(data);
        return Convert.ToHexStringLower(hash);
    }

    public static (byte[] PrivateKey, byte[] PublicKey) GenerateX25519Keypair()
    {
        var priv = RandomNumberGenerator.GetBytes(32);
        var basePoint = new byte[32];
        basePoint[0] = 9;
        var pub = X25519SharedSecret(priv, basePoint);
        return (priv, pub);
    }

    /// <summary>RFC 7748 X25519 scalar multiplication (32-byte raw keys).</summary>
    public static byte[] X25519SharedSecret(byte[] privateKey, byte[] remotePublicKey)
    {
        var k = new byte[32];
        Array.Copy(privateKey, k, 32);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;

        var u = new byte[32];
        Array.Copy(remotePublicKey, u, 32);
        u[31] &= 127;

        var scalar = new BigInteger(k, isUnsigned: true, isBigEndian: false);
        var uCoord = new BigInteger(u, isUnsigned: true, isBigEndian: false) % P;

        BigInteger x1 = uCoord, x2 = 1, z2 = 0, x3 = uCoord, z3 = 1;
        BigInteger swap = 0;

        for (int t = 254; t >= 0; t--)
        {
            BigInteger kt = (scalar >> t) & 1;
            swap ^= kt;
            if (swap != 0)
            {
                (x2, x3) = (x3, x2);
                (z2, z3) = (z3, z2);
            }
            swap = kt;

            var A = (x2 + z2) % P;
            var AA = (A * A) % P;
            var B = (x2 - z2 + P) % P;
            var BB = (B * B) % P;
            var E = (AA - BB + P) % P;
            var C = (x3 + z3) % P;
            var D = (x3 - z3 + P) % P;
            var DA = (D * A) % P;
            var CB = (C * B) % P;
            x3 = ((DA + CB) % P);
            x3 = (x3 * x3) % P;
            var diff = (DA - CB + P) % P;
            z3 = (x1 * ((diff * diff) % P)) % P;
            x2 = (AA * BB) % P;
            z2 = (E * ((AA + A24 * E) % P)) % P;
        }

        if (swap != 0)
        {
            (x2, x3) = (x3, x2);
            (z2, z3) = (z3, z2);
        }

        var z2Inv = BigInteger.ModPow(z2, P - 2, P);
        var res = (x2 * z2Inv) % P;
        var raw = res.ToByteArray(isUnsigned: true, isBigEndian: false);
        var output = new byte[32];
        Array.Copy(raw, output, Math.Min(raw.Length, 32));
        return output;
    }

    public static byte[] HkdfSha256_32(byte[] ikm, byte[] salt, byte[] info)
    {
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, info);
    }

    public static (byte[] KReq, byte[] KEpoch) DeriveInitialKeys(byte[] sharedSecret, byte[] challengeNonce)
    {
        var kReq = HkdfSha256_32(sharedSecret, challengeNonce, Encoding.UTF8.GetBytes("calck-v1-req"));
        var kEpoch = HkdfSha256_32(sharedSecret, challengeNonce, Encoding.UTF8.GetBytes("calck-v1-epoch"));
        return (kReq, kEpoch);
    }

    public static byte[] DeriveEpochKey(byte[] kEpoch, string sessionId, ulong epochNumber)
    {
        return HkdfSha256_32(
            kEpoch,
            Encoding.UTF8.GetBytes(sessionId),
            Encoding.UTF8.GetBytes($"calck-v1-epoch-{epochNumber}")
        );
    }

    public static string SignHmacB64Url(byte[] kReq, string canonicalPayload)
    {
        var mac = HMACSHA256.HashData(kReq, Encoding.UTF8.GetBytes(canonicalPayload));
        return Convert.ToBase64String(mac).Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    public static bool VerifyHmacB64Url(byte[] kReq, string canonicalPayload, string sigB64Url)
    {
        var expected = SignHmacB64Url(kReq, canonicalPayload);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(expected),
            Encoding.ASCII.GetBytes(sigB64Url)
        );
    }
}
