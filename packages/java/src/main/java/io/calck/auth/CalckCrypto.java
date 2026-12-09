package io.calck.auth;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.*;
import java.util.Arrays;
import java.util.Base64;

public final class CalckCrypto {
    private CalckCrypto() {}

    public record InitialKeys(byte[] kReq, byte[] kEpoch) {}
    public record KeyPairBytes(byte[] privateKey, byte[] publicKey) {}

    public static KeyPairBytes generateX25519Keypair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
            KeyPair kp = kpg.generateKeyPair();
            XECPrivateKey priv = (XECPrivateKey) kp.getPrivate();
            XECPublicKey pub = (XECPublicKey) kp.getPublic();
            byte[] privBytes = priv.getScalar().orElseThrow();
            byte[] be = pub.getU().toByteArray();
            byte[] pubLe = new byte[32];
            for (int i = 0; i < be.length && i < 32; i++) {
                pubLe[i] = be[be.length - 1 - i];
            }
            return new KeyPairBytes(privBytes, pubLe);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 keygen failed", e);
        }
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] x25519SharedSecret(byte[] privateKey32, byte[] remotePublic32) {
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");
            PrivateKey priv = kf.generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, privateKey32));
            // XECPublicKeySpec expects little-endian unsigned BigInteger u-coordinate with MSB cleared
            byte[] uBytes = Arrays.copyOf(remotePublic32, 32);
            uBytes[31] &= 0x7F;
            byte[] be = new byte[32];
            for (int i = 0; i < 32; i++) be[i] = uBytes[31 - i];
            PublicKey pub = kf.generatePublic(new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, be)));
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(priv);
            ka.doPhase(pub, true);
            return ka.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 failed", e);
        }
    }

    public static byte[] hkdfSha256_32(byte[] ikm, byte[] salt, byte[] info) {
        try {
            Mac extractMac = Mac.getInstance("HmacSHA256");
            extractMac.init(new SecretKeySpec(salt, "HmacSHA256"));
            byte[] prk = extractMac.doFinal(ikm);

            Mac expandMac = Mac.getInstance("HmacSHA256");
            expandMac.init(new SecretKeySpec(prk, "HmacSHA256"));
            expandMac.update(info);
            expandMac.update((byte) 0x01);
            return Arrays.copyOf(expandMac.doFinal(), 32);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static InitialKeys deriveInitialKeys(byte[] sharedSecret, byte[] challengeNonce) {
        byte[] kReq = hkdfSha256_32(sharedSecret, challengeNonce, "calck-v1-req".getBytes(StandardCharsets.UTF_8));
        byte[] kEpoch = hkdfSha256_32(sharedSecret, challengeNonce, "calck-v1-epoch".getBytes(StandardCharsets.UTF_8));
        return new InitialKeys(kReq, kEpoch);
    }

    public static byte[] deriveEpochKey(byte[] kEpoch, String sessionId, long epochNumber) {
        return hkdfSha256_32(
                kEpoch,
                sessionId.getBytes(StandardCharsets.UTF_8),
                ("calck-v1-epoch-" + epochNumber).getBytes(StandardCharsets.UTF_8)
        );
    }

    public static String signHmacB64Url(byte[] kReq, String canonicalPayload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(kReq, "HmacSHA256"));
            byte[] raw = mac.doFinal(canonicalPayload.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean verifyHmacB64Url(byte[] kReq, String canonicalPayload, String sigB64Url) {
        String expected = signHmacB64Url(kReq, canonicalPayload);
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.US_ASCII),
                sigB64Url.getBytes(StandardCharsets.US_ASCII)
        );
    }
}
