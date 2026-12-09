pub mod canonical;
pub mod crypto;
pub mod error;
pub mod session;
pub mod token;

pub use canonical::{build_canonical_payload, canonicalize_query, compute_prev_sig_hash, rfc3986_encode};
pub use crypto::{
    derive_epoch_key, derive_initial_keys, generate_x25519_keypair, hkdf_sha256_32, sha256_hex,
    sign_hmac_b64url, verify_hmac_b64url, x25519_shared_secret,
};
pub use error::CalckError;
pub use session::CalckSession;
pub use token::CalckToken;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc3986_query_sorting() {
        let q = canonicalize_query(&[("b", "hello world"), ("a", "1/2"), ("a", "0")]);
        assert_eq!(q, "a=0&a=1%2F2&b=hello%20world");
    }

    #[test]
    fn test_session_sign_verify_and_replay() {
        let k_req = [0x11u8; 32];
        let k_epoch = [0x22u8; 32];
        let mut client = CalckSession::new("sess-1", k_req, k_epoch);
        let mut server = CalckSession::new("sess-1", k_req, k_epoch);

        let (t1, _) = client.sign_request(1700000000, "POST", "/api/v1/pay", "", b"{\"amt\":10}");
        assert!(server
            .verify_request(&t1, 1700000000, "POST", "/api/v1/pay", "", b"{\"amt\":10}", None)
            .is_ok());

        // Replay must fail
        let err = server
            .verify_request(&t1, 1700000000, "POST", "/api/v1/pay", "", b"{\"amt\":10}", None)
            .unwrap_err();
        assert_eq!(err, CalckError::ReplayDetected(1));
    }
}
