import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";

export function sha256Hex(data: Uint8Array): string {
  return bytesToHex(sha256(data));
}

export function generateX25519Keypair(): { privateKey: Uint8Array; publicKey: Uint8Array } {
  const privateKey = x25519.utils.randomPrivateKey();
  const publicKey = x25519.getPublicKey(privateKey);
  return { privateKey, publicKey };
}

export function x25519SharedSecret(privateKey: Uint8Array, remotePublicKey: Uint8Array): Uint8Array {
  return x25519.getSharedSecret(privateKey, remotePublicKey);
}

export function hkdfSha25632(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array): Uint8Array {
  return hkdf(sha256, ikm, salt, info, 32);
}

export function deriveInitialKeys(
  sharedSecret: Uint8Array,
  challengeNonce: Uint8Array
): { kReq: Uint8Array; kEpoch: Uint8Array } {
  const kReq = hkdfSha25632(sharedSecret, challengeNonce, utf8ToBytes("calck-v1-req"));
  const kEpoch = hkdfSha25632(sharedSecret, challengeNonce, utf8ToBytes("calck-v1-epoch"));
  return { kReq, kEpoch };
}

export function deriveEpochKey(
  kEpoch: Uint8Array,
  sessionId: string,
  epochNumber: number | bigint
): Uint8Array {
  return hkdfSha25632(
    kEpoch,
    utf8ToBytes(sessionId),
    utf8ToBytes(`calck-v1-epoch-${epochNumber}`)
  );
}

export function toBase64UrlNoPad(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64UrlNoPad(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function signHmacB64Url(kReq: Uint8Array, canonicalPayload: string): string {
  const mac = hmac(sha256, kReq, utf8ToBytes(canonicalPayload));
  return toBase64UrlNoPad(mac);
}

export function verifyHmacB64Url(
  kReq: Uint8Array,
  canonicalPayload: string,
  sigB64Url: string
): boolean {
  const expected = signHmacB64Url(kReq, canonicalPayload);
  if (expected.length !== sigB64Url.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ sigB64Url.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Imports raw `kReq` bytes as a non-extractable WebCrypto HMAC-SHA256 key (`extractable = false`).
 * Once imported, JavaScript / XSS cannot read the raw key material back out of the CryptoKey.
 */
export async function importNonExtractableHmacKey(rawKReq: Uint8Array): Promise<CryptoKey> {
  const copy = new Uint8Array(rawKReq);
  return globalThis.crypto.subtle.importKey(
    "raw",
    copy,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
}

export async function signHmacB64UrlWithCryptoKey(
  key: CryptoKey,
  canonicalPayload: string
): Promise<string> {
  const data = new Uint8Array(utf8ToBytes(canonicalPayload));
  const sigBuf = await globalThis.crypto.subtle.sign("HMAC", key, data);
  return toBase64UrlNoPad(new Uint8Array(sigBuf));
}
