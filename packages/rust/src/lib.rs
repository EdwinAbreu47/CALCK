pub mod canonical;
pub mod crypto;
pub mod error;
pub mod session;
pub mod token;

pub use canonical::{
    build_canonical_payload, canonicalize_query, canonicalize_raw_query, compute_prev_sig_hash,
    rfc3986_encode,
};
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

    #[test]
    fn test_verify_request_enforces_max_clock_skew() {
        let mut client = CalckSession::new("sess-skew", [0x11u8; 32], [0x22u8; 32]);
        let mut server = CalckSession::new("sess-skew", [0x11u8; 32], [0x22u8; 32]);
        server.max_clock_skew = Some(60);

        // Old timestamp (2023) must be rejected by verify_request() against SystemTime::now()
        let (t_old, _) = client.sign_request(1700000000, "GET", "/ping", "", b"");
        let err = server
            .verify_request(&t_old, 1700000000, "GET", "/ping", "", b"", None)
            .unwrap_err();
        assert_eq!(err, CalckError::TimestampExpired);
    }

    #[test]
    fn test_prev_epoch_grace_ttl_and_pending_prev_hashes() {
        let mut client = CalckSession::new("sess-grace", [0x11u8; 32], [0x22u8; 32]);
        let mut server = CalckSession::new("sess-grace", [0x11u8; 32], [0x22u8; 32]);
        server.epoch_grace_ttl_seconds = Some(30);

        let (t1, _) = client.sign_request(1700000000, "GET", "/1", "", b"");
        let (t2, p2) = client.sign_request(1700000001, "GET", "/2", "", b"");
        let (t3, p3) = client.sign_request(1700000002, "GET", "/3", "", b"");
        let (t4, _) = client.sign_request(1700000003, "GET", "/4", "", b"");

        server
            .verify_request_at(&t1, 1700000000, "GET", "/1", "", b"", None, Some(1700000002), None)
            .unwrap();
        let h3 = p3.lines().nth(9).unwrap();
        server
            .verify_request_at(&t3, 1700000002, "GET", "/3", "", b"", Some(h3), Some(1700000002), None)
            .unwrap();

        // Rotate epoch before seq 2 arrives
        server.rotate_epoch_at(Some(1700000005));

        // Forged seq 2 with mismatched signature must fail pending_prev_hashes check
        let mut bad_t2 = t2.clone();
        bad_t2.sig = "A".repeat(43);
        let h2 = p2.lines().nth(9).unwrap();
        let err_bad = server
            .verify_request_at(&bad_t2, 1700000001, "GET", "/2", "", b"", Some(h2), Some(1700000010), None)
            .unwrap_err();
        assert_eq!(err_bad, CalckError::InvalidSignature);

        // Valid seq 2 succeeds inside TTL
        server
            .verify_request_at(&t2, 1700000001, "GET", "/2", "", b"", Some(h2), Some(1700000010), None)
            .unwrap();

        // After grace TTL expires (1700000005 + 30 < 1700000040), seq 4 is rejected
        let err_exp = server
            .verify_request_at(&t4, 1700000003, "GET", "/4", "", b"", None, Some(1700000040), None)
            .unwrap_err();
        assert_eq!(
            err_exp,
            CalckError::EpochMismatch {
                expected: 2,
                got: 1,
            }
        );
        assert!(server.prev_epoch.is_none());
    }

    #[test]
    fn test_session_serde_roundtrip_sign_and_rotate() {
        let mut client = CalckSession::new("sess-serde", [0x11u8; 32], [0x22u8; 32]);
        let mut server = CalckSession::new("sess-serde", [0x11u8; 32], [0x22u8; 32]);

        // sign -> serialize -> deserialize -> sign -> verify
        let (t1, _) = client.sign_request(1700000001, "POST", "/api/pay", "", b"{}");
        server
            .verify_request(&t1, 1700000001, "POST", "/api/pay", "", b"{}", None)
            .unwrap();

        let client_json = serde_json::to_string(&client).unwrap();
        let server_json = serde_json::to_string(&server).unwrap();
        let mut client: CalckSession = serde_json::from_str(&client_json).unwrap();
        let mut server: CalckSession = serde_json::from_str(&server_json).unwrap();

        let (t2, _) = client.sign_request(1700000002, "GET", "/api/pay", "", b"");
        assert_eq!(t2.seq, 2);
        assert_eq!(t2.epoch, 1);
        server
            .verify_request(&t2, 1700000002, "GET", "/api/pay", "", b"", None)
            .unwrap();

        // rotate_epoch -> serialize -> deserialize -> verify (new epoch + in-flight prev_epoch)
        let (t3_inflight, _) = client.sign_request(1700000003, "GET", "/api/inflight", "", b"");
        client.rotate_epoch_at(Some(1700000004));
        server.rotate_epoch_at(Some(1700000004));

        let client: CalckSession =
            serde_json::from_str(&serde_json::to_string(&client).unwrap()).unwrap();
        let mut server: CalckSession =
            serde_json::from_str(&serde_json::to_string(&server).unwrap()).unwrap();
        let mut client = client;
        assert_eq!(client.epoch, 2);
        assert_eq!(server.epoch, 2);

        let (t_ep2, _) = client.sign_request(1700000005, "POST", "/api/next", "", b"ok");
        assert_eq!(t_ep2.epoch, 2);
        assert_eq!(t_ep2.seq, 1);
        server
            .verify_request_at(&t_ep2, 1700000005, "POST", "/api/next", "", b"ok", None, Some(1700000005), None)
            .unwrap();
        server
            .verify_request_at(&t3_inflight, 1700000003, "GET", "/api/inflight", "", b"", None, Some(1700000005), None)
            .unwrap();
    }

    #[test]
    fn test_canonicalize_raw_query_shared_vectors() {
        let json_str = include_str!("../../../vectors/vectors_v1.json");
        let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
        let vectors = parsed["raw_query_vectors"].as_array().unwrap();
        assert!(!vectors.is_empty());
        for v in vectors {
            let raw = v["raw_query"].as_str().unwrap();
            let expected = v["expected_canonical_query"].as_str().unwrap();
            assert_eq!(canonicalize_raw_query(raw), expected, "id={}", v["id"]);
        }
    }

    #[test]
    fn test_default_window_64_out_of_order_burst() {
        let mut client = CalckSession::new("sess-burst-64", [0x11u8; 32], [0x22u8; 32]);
        let mut server = CalckSession::new("sess-burst-64", [0x11u8; 32], [0x22u8; 32]);
        assert_eq!(server.window_size, 64);

        let mut reqs = Vec::new();
        for i in 0..25u64 {
            let (tok, payload) = client.sign_request(1700000000 + i, "GET", "/api/burst", "", b"");
            let prev_hash = payload.lines().nth(9).unwrap().to_string();
            reqs.push((i, tok, prev_hash));
        }

        // Verify in reverse order (25 down to 1) using default window_size=64
        for (i, tok, prev_hash) in reqs.into_iter().rev() {
            server
                .verify_request(&tok, 1700000000 + i, "GET", "/api/burst", "", b"", Some(&prev_hash))
                .unwrap();
        }
    }
}
