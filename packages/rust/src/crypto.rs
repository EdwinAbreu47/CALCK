use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

/// Generates a fresh 32-byte raw X25519 keypair (private, public).
pub fn generate_x25519_keypair() -> ([u8; 32], [u8; 32]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

/// Computes lowercase hex SHA-256 of the given bytes (64 characters).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Computes X25519 32-byte raw shared secret from local private key and remote public key.
pub fn x25519_shared_secret(private_key: &[u8; 32], remote_public_key: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private_key);
    let public = PublicKey::from(*remote_public_key);
    secret.diffie_hellman(&public).to_bytes()
}

/// Derives a 32-byte key using HKDF-SHA256.
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

/// Derives initial (K_req, K_epoch) from X25519 shared secret and 32-byte challenge_nonce.
pub fn derive_initial_keys(shared_secret: &[u8; 32], challenge_nonce: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let k_req = hkdf_sha256_32(shared_secret, challenge_nonce, b"calck-v1-req");
    let k_epoch = hkdf_sha256_32(shared_secret, challenge_nonce, b"calck-v1-epoch");
    (k_req, k_epoch)
}

/// Derives the next K_req for epoch rotation.
pub fn derive_epoch_key(k_epoch: &[u8; 32], session_id: &str, epoch_number: u64) -> [u8; 32] {
    let info = format!("calck-v1-epoch-{}", epoch_number);
    hkdf_sha256_32(k_epoch, session_id.as_bytes(), info.as_bytes())
}

/// Signs a UTF-8 canonical payload using HMAC-SHA256 and encodes as Base64URL without padding.
pub fn sign_hmac_b64url(k_req: &[u8; 32], canonical_payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(k_req).expect("HMAC accepts any key length");
    mac.update(canonical_payload.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// Verifies a Base64URL-encoded HMAC-SHA256 signature in constant time.
pub fn verify_hmac_b64url(k_req: &[u8; 32], canonical_payload: &str, sig_b64url: &str) -> bool {
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig_b64url) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(k_req).expect("HMAC accepts any key length");
    mac.update(canonical_payload.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}
