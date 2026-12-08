use crate::crypto::sha256_hex;

/// Percent-encodes a string according to RFC 3986 unreserved characters:
/// A-Z, a-z, 0-9, '-', '.', '_', '~'. All other bytes become %XX (uppercase).
pub fn rfc3986_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

/// Canonicalizes query parameters by RFC 3986 encoding and sorting by (key, value).
pub fn canonicalize_query(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (rfc3986_encode(k), rfc3986_encode(v)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&")
}

/// Computes `prev_sig_sha256_hex`:
/// - If `seq == 1`: `sha256_hex(session_id.as_bytes())`
/// - If `seq > 1`: `sha256_hex(prev_sig.as_bytes())`
pub fn compute_prev_sig_hash(session_id: &str, seq: u64, prev_sig: Option<&str>) -> String {
    if seq == 1 {
        sha256_hex(session_id.as_bytes())
    } else {
        sha256_hex(prev_sig.unwrap_or("").as_bytes())
    }
}

/// Builds the strict 10-line `\n`-separated UTF-8 `canonical_payload`.
#[allow(clippy::too_many_arguments)]
pub fn build_canonical_payload(
    session_id: &str,
    epoch: u64,
    seq: u64,
    timestamp_utc_unix: u64,
    method: &str,
    path: &str,
    sorted_query_string: &str,
    body_sha256_hex: &str,
    prev_sig_sha256_hex: &str,
) -> String {
    let canonical_path = if path.is_empty() { "/" } else { path };
    format!(
        "calck-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        session_id,
        epoch,
        seq,
        timestamp_utc_unix,
        method.to_ascii_uppercase(),
        canonical_path,
        sorted_query_string,
        body_sha256_hex,
        prev_sig_sha256_hex
    )
}
