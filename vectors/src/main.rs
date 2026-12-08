use std::fs;
use std::path::Path;

use calck_core::{
    canonicalize_query, derive_epoch_key, derive_initial_keys, sha256_hex, x25519_shared_secret,
    CalckError, CalckSession,
};
use serde::Serialize;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Serialize)]
struct VectorSuite {
    version: &'static str,
    description: &'static str,
    vectors: Vec<serde_json::Value>,
}

fn main() {
    // Deterministic X25519 keypairs
    let client_priv_bytes = [0x41u8; 32];
    let server_priv_bytes = [0x42u8; 32];
    let client_pub_bytes = PublicKey::from(&StaticSecret::from(client_priv_bytes)).to_bytes();
    let server_pub_bytes = PublicKey::from(&StaticSecret::from(server_priv_bytes)).to_bytes();

    let shared_secret = x25519_shared_secret(&client_priv_bytes, &server_pub_bytes);
    let challenge_nonce = [0x99u8; 32];
    let session_id = "sess_calck_v1_demo_001";

    // 1. handshake_x25519
    let v1 = serde_json::json!({
        "id": "handshake_x25519",
        "description": "X25519 shared secret derivation (32-byte raw)",
        "client_private_hex": hex::encode(client_priv_bytes),
        "client_public_hex": hex::encode(client_pub_bytes),
        "server_private_hex": hex::encode(server_priv_bytes),
        "server_public_hex": hex::encode(server_pub_bytes),
        "expected_shared_secret_hex": hex::encode(shared_secret),
    });

    // 2. hkdf_initial_keys
    let (k_req, k_epoch) = derive_initial_keys(&shared_secret, &challenge_nonce);
    let v2 = serde_json::json!({
        "id": "hkdf_initial_keys",
        "description": "HKDF-SHA256 derivation of K_req and K_epoch using challenge_nonce as salt",
        "shared_secret_hex": hex::encode(shared_secret),
        "challenge_nonce_hex": hex::encode(challenge_nonce),
        "expected_k_req_hex": hex::encode(k_req),
        "expected_k_epoch_hex": hex::encode(k_epoch),
    });

    let mut client = CalckSession::new(session_id, k_req, k_epoch);
    let mut server = CalckSession::new(session_id, k_req, k_epoch);

    // 3. request_seq_1
    let body1 = b"{\"action\":\"login\",\"device\":\"web\"}";
    let (tok1, payload1) = client.sign_request(1700000001, "POST", "/api/v1/session", "", body1);
    server
        .verify_request(&tok1, 1700000001, "POST", "/api/v1/session", "", body1, None)
        .expect("seq 1 must verify");
    let v3 = serde_json::json!({
        "id": "request_seq_1",
        "description": "First chained request (seq=1, prev_sig_sha256_hex = sha256(session_id))",
        "session_id": session_id,
        "k_req_hex": hex::encode(k_req),
        "epoch": tok1.epoch,
        "seq": tok1.seq,
        "timestamp": 1700000001u64,
        "method": "POST",
        "path": "/api/v1/session",
        "sorted_query_string": "",
        "body_utf8": String::from_utf8_lossy(body1),
        "body_sha256_hex": sha256_hex(body1),
        "prev_sig_sha256_hex": sha256_hex(session_id.as_bytes()),
        "expected_canonical_payload": payload1,
        "expected_sig": tok1.sig,
        "expected_token": tok1.to_compact_string(),
        "expected_valid": true,
    });

    // 4. request_seq_2
    let body2 = b"";
    let (tok2, payload2) = client.sign_request(1700000002, "GET", "/api/v1/profile", "", body2);
    server
        .verify_request(&tok2, 1700000002, "GET", "/api/v1/profile", "", body2, None)
        .expect("seq 2 must verify");
    let v4 = serde_json::json!({
        "id": "request_seq_2",
        "description": "Second chained request (seq=2, chained to seq=1 signature)",
        "session_id": session_id,
        "k_req_hex": hex::encode(k_req),
        "epoch": tok2.epoch,
        "seq": tok2.seq,
        "timestamp": 1700000002u64,
        "method": "GET",
        "path": "/api/v1/profile",
        "sorted_query_string": "",
        "body_utf8": "",
        "body_sha256_hex": sha256_hex(body2),
        "prev_sig_sha256_hex": sha256_hex(tok1.sig.as_bytes()),
        "expected_canonical_payload": payload2,
        "expected_sig": tok2.sig,
        "expected_token": tok2.to_compact_string(),
        "expected_valid": true,
    });

    // 5. request_seq_3 (RFC 3986 query sorting)
    let raw_params = [("z", "hello world"), ("a", "1/2"), ("a", "0")];
    let sorted_q = canonicalize_query(&raw_params);
    let body3 = b"{\"amount\":250}";
    let (tok3, payload3) = client.sign_request(1700000003, "PUT", "/api/v1/orders", &sorted_q, body3);
    server
        .verify_request(&tok3, 1700000003, "PUT", "/api/v1/orders", &sorted_q, body3, None)
        .expect("seq 3 must verify");
    let v5 = serde_json::json!({
        "id": "request_seq_3",
        "description": "Third chained request (seq=3, RFC 3986 query sorting)",
        "session_id": session_id,
        "k_req_hex": hex::encode(k_req),
        "epoch": tok3.epoch,
        "seq": tok3.seq,
        "timestamp": 1700000003u64,
        "method": "PUT",
        "path": "/api/v1/orders",
        "raw_query_params": [["z", "hello world"], ["a", "1/2"], ["a", "0"]],
        "sorted_query_string": sorted_q,
        "body_utf8": String::from_utf8_lossy(body3),
        "body_sha256_hex": sha256_hex(body3),
        "prev_sig_sha256_hex": sha256_hex(tok2.sig.as_bytes()),
        "expected_canonical_payload": payload3,
        "expected_sig": tok3.sig,
        "expected_token": tok3.to_compact_string(),
        "expected_valid": true,
    });

    // 6. epoch_rotation
    let next_epoch = client.rotate_epoch();
    server.rotate_epoch();
    let k_req_next = derive_epoch_key(&k_epoch, session_id, next_epoch);
    let body_ep = b"{\"rotated\":true}";
    let (tok_ep, payload_ep) = client.sign_request(1700000010, "POST", "/api/v1/refresh", "", body_ep);
    server
        .verify_request(&tok_ep, 1700000010, "POST", "/api/v1/refresh", "", body_ep, None)
        .expect("epoch 2 seq 1 must verify");
    let v6 = serde_json::json!({
        "id": "epoch_rotation",
        "description": "Epoch rotation deriving K_req_next and signing epoch=2, seq=1",
        "session_id": session_id,
        "k_epoch_hex": hex::encode(k_epoch),
        "epoch": next_epoch,
        "expected_k_req_next_hex": hex::encode(k_req_next),
        "seq": tok_ep.seq,
        "timestamp": 1700000010u64,
        "method": "POST",
        "path": "/api/v1/refresh",
        "sorted_query_string": "",
        "body_utf8": String::from_utf8_lossy(body_ep),
        "body_sha256_hex": sha256_hex(body_ep),
        "prev_sig_sha256_hex": sha256_hex(session_id.as_bytes()),
        "expected_canonical_payload": payload_ep,
        "expected_sig": tok_ep.sig,
        "expected_token": tok_ep.to_compact_string(),
        "expected_valid": true,
    });

    // 7. replay_rejected (re-submitting tok_ep)
    let replay_err = server
        .verify_request(&tok_ep, 1700000010, "POST", "/api/v1/refresh", "", body_ep, None)
        .unwrap_err();
    assert_eq!(replay_err, CalckError::ReplayDetected(1));
    let v7 = serde_json::json!({
        "id": "replay_rejected",
        "description": "Re-submitting an already processed seq must be rejected with REPLAY_DETECTED",
        "token": tok_ep.to_compact_string(),
        "expected_valid": false,
        "expected_error_code": replay_err.code(),
    });

    // 8. tampered_body_rejected
    let mut fresh_client = CalckSession::new(session_id, k_req, k_epoch);
    let mut fresh_server = CalckSession::new(session_id, k_req, k_epoch);
    let (tok_tamper, _) = fresh_client.sign_request(1700000020, "POST", "/api/v1/transfer", "", b"{\"amt\":100}");
    let tamper_err = fresh_server
        .verify_request(
            &tok_tamper,
            1700000020,
            "POST",
            "/api/v1/transfer",
            "",
            b"{\"amt\":999999}",
            None,
        )
        .unwrap_err();
    assert_eq!(tamper_err, CalckError::InvalidSignature);
    let v8 = serde_json::json!({
        "id": "tampered_body_rejected",
        "description": "Modifying request body after signing must fail HMAC verification with INVALID_SIGNATURE",
        "token": tok_tamper.to_compact_string(),
        "signed_body_utf8": "{\"amt\":100}",
        "tampered_body_utf8": "{\"amt\":999999}",
        "expected_valid": false,
        "expected_error_code": tamper_err.code(),
    });

    let suite = VectorSuite {
        version: "calck-v1",
        description: "Official CAP Auth Lock (CALCK) v1 test vectors generated by calck-core (Rust)",
        vectors: vec![v1, v2, v3, v4, v5, v6, v7, v8],
    };

    let out_path = Path::new("vectors/vectors_v1.json");
    let json_str = serde_json::to_string_pretty(&suite).expect("serialize vectors");
    fs::write(out_path, json_str).expect("write vectors/vectors_v1.json");
    println!("Generated {} vectors in {}", suite.vectors.len(), out_path.display());
}
