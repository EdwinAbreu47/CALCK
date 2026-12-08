use std::collections::HashSet;

use crate::canonical::{build_canonical_payload, compute_prev_sig_hash};
use crate::crypto::{derive_epoch_key, sha256_hex, sign_hmac_b64url, verify_hmac_b64url};
use crate::error::CalckError;
use crate::token::CalckToken;

/// Stateful CALCK v1 session supporting sliding window replay protection and epoch rotation.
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
        }
    }

    /// Rotates to `epoch + 1`, deriving `K_req_next` and resetting the sequence window.
    pub fn rotate_epoch(&mut self) -> u64 {
        self.epoch += 1;
        self.k_req = derive_epoch_key(&self.k_epoch, &self.session_id, self.epoch);
        self.highest_seq = 0;
        self.seen_seqs.clear();
        self.last_sig = None;
        self.epoch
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
        self.last_sig = Some(sig.clone());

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
        if token.session_id != self.session_id {
            return Err(CalckError::InvalidTokenFormat("session_id mismatch".into()));
        }
        if token.epoch != self.epoch {
            return Err(CalckError::EpochMismatch {
                expected: self.epoch,
                got: token.epoch,
            });
        }
        if self.seen_seqs.contains(&token.seq) {
            return Err(CalckError::ReplayDetected(token.seq));
        }
        if self.highest_seq >= self.window_size && token.seq <= self.highest_seq - self.window_size {
            return Err(CalckError::OutOfWindow(token.seq));
        }

        let body_hash = sha256_hex(body);
        let prev_hash = match prev_sig_hash_override {
            Some(h) => h.to_string(),
            None => compute_prev_sig_hash(&self.session_id, token.seq, self.last_sig.as_deref()),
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

        self.seen_seqs.insert(token.seq);
        if token.seq > self.highest_seq {
            self.highest_seq = token.seq;
            self.last_sig = Some(token.sig.clone());
        }
        Ok(())
    }
}
