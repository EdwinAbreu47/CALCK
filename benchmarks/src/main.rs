use std::time::Instant;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use calck_core::CalckSession;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn jwt_sign(secret: &[u8; 32], claims_json: &str) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
    let payload_b64 = URL_SAFE_NO_PAD.encode(claims_json.as_bytes());
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{}.{}", signing_input, sig_b64)
}

fn jwt_verify(secret: &[u8; 32], token: &str) -> bool {
    let Some((signing_input, sig_b64)) = token.rsplit_once('.') else {
        return false;
    };
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

fn main() {
    const ITERS: u64 = 100_000;
    let key = [0x11u8; 32];
    let k_epoch = [0x22u8; 32];
    let body = b"{\"action\":\"transfer\",\"amount\":250}";
    let claims = r#"{"sub":"sess_calck_v1_demo_001","iat":1700000001,"exp":1700003601}"#;

    // Warmup + token sizes
    let mut calck_client = CalckSession::new("sess_calck_v1_demo_001", key, k_epoch);
    let (sample_calck, _) = calck_client.sign_request(1700000001, "POST", "/api/v1/transfer", "", body);
    let calck_token_len = sample_calck.to_compact_string().len();

    let sample_jwt = jwt_sign(&key, claims);
    let jwt_token_len = sample_jwt.len();

    // 1. CALCK Sign
    let mut c_sign = CalckSession::new("sess_calck_v1_demo_001", key, k_epoch);
    let t0 = Instant::now();
    let mut tokens = Vec::with_capacity(ITERS as usize);
    for i in 0..ITERS {
        let (tok, _) = c_sign.sign_request(1700000001 + i, "POST", "/api/v1/transfer", "", body);
        tokens.push(tok);
    }
    let calck_sign_elapsed = t0.elapsed();

    // 2. CALCK Verify
    let mut c_server = CalckSession::new("sess_calck_v1_demo_001", key, k_epoch);
    let t1 = Instant::now();
    for (i, tok) in tokens.iter().enumerate() {
        c_server
            .verify_request(tok, 1700000001 + i as u64, "POST", "/api/v1/transfer", "", body, None)
            .unwrap();
    }
    let calck_verify_elapsed = t1.elapsed();

    // 3. JWT Sign
    let t2 = Instant::now();
    let mut jwts = Vec::with_capacity(ITERS as usize);
    for _ in 0..ITERS {
        jwts.push(jwt_sign(&key, claims));
    }
    let jwt_sign_elapsed = t2.elapsed();

    // 4. JWT Verify
    let t3 = Instant::now();
    for tok in &jwts {
        assert!(jwt_verify(&key, tok));
    }
    let jwt_verify_elapsed = t3.elapsed();

    println!("=== CALCK v1 vs JWT (HS256) Benchmark ({} iterations) ===", ITERS);
    println!("Token Size  | CALCK: {} bytes | JWT: {} bytes", calck_token_len, jwt_token_len);
    println!(
        "CALCK Sign  | {:?} ({:.0} ops/sec, {:.0} ns/op)",
        calck_sign_elapsed,
        ITERS as f64 / calck_sign_elapsed.as_secs_f64(),
        calck_sign_elapsed.as_nanos() as f64 / ITERS as f64
    );
    println!(
        "JWT   Sign  | {:?} ({:.0} ops/sec, {:.0} ns/op)",
        jwt_sign_elapsed,
        ITERS as f64 / jwt_sign_elapsed.as_secs_f64(),
        jwt_sign_elapsed.as_nanos() as f64 / ITERS as f64
    );
    println!(
        "CALCK Verify| {:?} ({:.0} ops/sec, {:.0} ns/op)",
        calck_verify_elapsed,
        ITERS as f64 / calck_verify_elapsed.as_secs_f64(),
        calck_verify_elapsed.as_nanos() as f64 / ITERS as f64
    );
    println!(
        "JWT   Verify| {:?} ({:.0} ops/sec, {:.0} ns/op)",
        jwt_verify_elapsed,
        ITERS as f64 / jwt_verify_elapsed.as_secs_f64(),
        jwt_verify_elapsed.as_nanos() as f64 / ITERS as f64
    );
}
