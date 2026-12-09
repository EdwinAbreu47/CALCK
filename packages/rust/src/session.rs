use std::collections::{HashMap, HashSet};

use crate::canonical::{build_canonical_payload, compute_prev_sig_hash};
use crate::crypto::{derive_epoch_key, sha256_hex, sign_hmac_b64url, verify_hmac_b64url};
use crate::error::CalckError;
use crate::token::CalckToken;

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Stateful CALCK v1 session supporting sliding window replay protection,
/// bounded out-of-order signature ring buffer, and epoch rotation.
#[derive(Debug, Clone)]
pub struct CalckSession {
    pub session_id: String,
    pub epoch: u64,
    pub k_req: [u8; 32],
    pub k_epoch: [u8; 32],
    pub window_size: u64,
    pub highest_seq: u64,
    pub seen_seqs: HashSet<u64>,
    pub last_sig: Option<String>,
    pub recent_sigs: HashMap<u64, String>,
    pub pending_prev_hashes: HashMap<u64, String>,
    pub max_clock_skew: Option<u64>,
}

impl CalckSession {
    pub fn new(session_id: impl Into<String>, k_req: [u8; 32], k_epoch: [u8; 32]) -> Self {
        Self {
            session_id: session_id.into(),
            epoch: 1,
            k_req,
            k_epoch,
            window_size: 5,
            highest_seq: 0,
            seen_seqs: HashSet::new(),
            last_sig: None,
            recent_sigs: HashMap::new(),
            pending_prev_hashes: HashMap::new(),
            max_clock_skew: None,
        }
    }

    /// Rotates to `epoch + 1`, deriving `K_req_next` and resetting the sequence window.
    pub fn rotate_epoch(&mut self) -> u64 {
        self.epoch += 1;
        self.k_req = derive_epoch_key(&self.k_epoch, &self.session_id, self.epoch);
        self.highest_seq = 0;
        self.seen_seqs.clear();
        self.last_sig = None;
        self.recent_sigs.clear();
        self.pending_prev_hashes.clear();
        self.epoch
    }

    fn prune_window(&mut self) {
        if self.highest_seq >= self.window_size {
            let min_keep = self.highest_seq - self.window_size + 1;
            self.seen_seqs.retain(|&s| s >= min_keep);
            self.recent_sigs.retain(|&s, _| s >= min_keep);
            self.pending_prev_hashes.retain(|&s, _| s >= min_keep);
        }
    }

    /// Signs a request and advances `highest_seq` / `last_sig` on the client side.
    pub fn sign_request(
        &mut self,
        timestamp_utc_unix: u64,
        method: &str,
        path: &str,
        sorted_query_string: &str,
        body: &[u8],
    ) -> (CalckToken, String) {
        let seq = self.highest_seq + 1;
        let body_hash = sha256_hex(body);
        let prev_hash = compute_prev_sig_hash(&self.session_id, seq, self.last_sig.as_deref());
        let payload = build_canonical_payload(
            &self.session_id,
            self.epoch,
            seq,
            timestamp_utc_unix,
            method,
            path,
            sorted_query_string,
            &body_hash,
            &prev_hash,
        );
        let sig = sign_hmac_b64url(&self.k_req, &payload);
        self.highest_seq = seq;
        self.seen_seqs.insert(seq);
        self.recent_sigs.insert(seq, sig.clone());
        self.last_sig = Some(sig.clone());
        self.prune_window();

        let token = CalckToken {
            session_id: self.session_id.clone(),
            epoch: self.epoch,
            seq,
            sig,
        };
        (token, payload)
    }

    /// Verifies an incoming request token against the session's epoch, sliding window, and HMAC.
    pub fn verify_request(
        &mut self,
        token: &CalckToken,
        timestamp_utc_unix: u64,
        method: &str,
        path: &str,
        sorted_query_string: &str,
        body: &[u8],
        prev_sig_hash_override: Option<&str>,
    ) -> Result<(), CalckError> {
        self.verify_request_at(
            token,
            timestamp_utc_unix,
            method,
            path,
            sorted_query_string,
            body,
            prev_sig_hash_override,
            None,
            None,
        )
    }

    /// Full verification supporting wall-clock skew check (`TIMESTAMP_EXPIRED`),
    /// `X-Calck-Body-Hash` check (`BODY_HASH_MISMATCH`), and out-of-order `prev_sig` ring buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_request_at(
        &mut self,
        token: &CalckToken,
        timestamp_utc_unix: u64,
        method: &str,
        path: &str,
        sorted_query_string: &str,
        body: &[u8],
        prev_sig_hash_override: Option<&str>,
        now_utc_unix: Option<u64>,
        expected_body_hash: Option<&str>,
    ) -> Result<(), CalckError> {
        if token.session_id != self.session_id {
            return Err(CalckError::InvalidTokenFormat("session_id mismatch".into()));
        }
        if token.seq == 0 {
            return Err(CalckError::InvalidTokenFormat("seq must be >= 1".into()));
        }
        if token.epoch != self.epoch {
            return Err(CalckError::EpochMismatch {
                expected: self.epoch,
                got: token.epoch,
            });
        }
        if let (Some(skew), Some(now)) = (self.max_clock_skew, now_utc_unix) {
            if now.abs_diff(timestamp_utc_unix) > skew {
                return Err(CalckError::TimestampExpired);
            }
        }
        if self.seen_seqs.contains(&token.seq) {
            return Err(CalckError::ReplayDetected(token.seq));
        }
        if self.highest_seq >= self.window_size && token.seq <= self.highest_seq - self.window_size {
            return Err(CalckError::OutOfWindow(token.seq));
        }

        let body_hash = sha256_hex(body);
        if let Some(hdr_body_hash) = expected_body_hash {
            if !hdr_body_hash.eq_ignore_ascii_case(&body_hash) {
                return Err(CalckError::BodyHashMismatch);
            }
        }

        let mut recorded_pending: Option<(u64, String)> = None;
        let prev_hash = if token.seq == 1 {
            compute_prev_sig_hash(&self.session_id, 1, None)
        } else if let Some(prev_sig) = self.recent_sigs.get(&(token.seq - 1)) {
            sha256_hex(prev_sig.as_bytes())
        } else if let Some(override_hash) = prev_sig_hash_override {
            let normalized = override_hash.to_ascii_lowercase();
            if !is_valid_sha256_hex(&normalized) {
                return Err(CalckError::InvalidSignature);
            }
            // Only allow provisional override when seq - 1 is within the active window and unseen.
            let min_window = self.highest_seq.saturating_sub(self.window_size) + 1;
            if token.seq - 1 < min_window || self.seen_seqs.contains(&(token.seq - 1)) {
                return Err(CalckError::InvalidSignature);
            }
            recorded_pending = Some((token.seq - 1, normalized.clone()));
            normalized
        } else {
            compute_prev_sig_hash(&self.session_id, token.seq, self.last_sig.as_deref())
        };

        let payload = build_canonical_payload(
            &self.session_id,
            token.epoch,
            token.seq,
            timestamp_utc_unix,
            method,
            path,
            sorted_query_string,
            &body_hash,
            &prev_hash,
        );

        if !verify_hmac_b64url(&self.k_req, &payload, &token.sig) {
            return Err(CalckError::InvalidSignature);
        }

        if let Some(expected_hash) = self.pending_prev_hashes.get(&token.seq) {
            if sha256_hex(token.sig.as_bytes()) != *expected_hash {
                return Err(CalckError::InvalidSignature);
            }
            self.pending_prev_hashes.remove(&token.seq);
        }
        if let Some((prev_seq, pending_hash)) = recorded_pending {
            self.pending_prev_hashes.insert(prev_seq, pending_hash);
        }

        self.seen_seqs.insert(token.seq);
        self.recent_sigs.insert(token.seq, token.sig.clone());
        if token.seq > self.highest_seq {
            self.highest_seq = token.seq;
            self.last_sig = Some(token.sig.clone());
        }
        self.prune_window();
        Ok(())
    }
}
