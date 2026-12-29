use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::canonical::{build_canonical_payload, compute_prev_sig_hash};
use crate::crypto::{derive_epoch_key, sha256_hex, sign_hmac_b64url, verify_hmac_b64url};
use crate::error::CalckError;
use crate::token::CalckToken;

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn current_unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrevEpochState {
    pub epoch: u64,
    pub k_req: [u8; 32],
    pub highest_seq: u64,
    pub seen_seqs: HashSet<u64>,
    pub last_sig: Option<String>,
    pub recent_sigs: HashMap<u64, String>,
    pub pending_prev_hashes: HashMap<u64, String>,
    pub grace_remaining: u64,
    pub grace_expires_at: Option<u64>,
}

/// Stateful CALCK v1 session supporting sliding window replay protection,
/// bounded out-of-order signature ring buffer, and graceful epoch rotation.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub epoch_grace_window: u64,
    pub epoch_grace_ttl_seconds: Option<u64>,
    pub prev_epoch: Option<PrevEpochState>,
}

impl CalckSession {
    pub fn new(session_id: impl Into<String>, k_req: [u8; 32], k_epoch: [u8; 32]) -> Self {
        Self {
            session_id: session_id.into(),
            epoch: 1,
            k_req,
            k_epoch,
            window_size: 64,
            highest_seq: 0,
            seen_seqs: HashSet::new(),
            last_sig: None,
            recent_sigs: HashMap::new(),
            pending_prev_hashes: HashMap::new(),
            max_clock_skew: None,
            epoch_grace_window: 5,
            epoch_grace_ttl_seconds: Some(60),
            prev_epoch: None,
        }
    }

    /// Rotates to `epoch + 1`, snapshotting the previous epoch into the grace window.
    pub fn rotate_epoch(&mut self) -> u64 {
        self.rotate_epoch_at(Some(current_unix_ts()))
    }

    /// Rotates to `epoch + 1` using an explicit UTC timestamp for the grace TTL deadline.
    pub fn rotate_epoch_at(&mut self, now_utc_unix: Option<u64>) -> u64 {
        if self.epoch_grace_window > 0 {
            let grace_expires_at = self
                .epoch_grace_ttl_seconds
                .map(|ttl| now_utc_unix.unwrap_or_else(current_unix_ts).saturating_add(ttl));
            self.prev_epoch = Some(PrevEpochState {
                epoch: self.epoch,
                k_req: self.k_req,
                highest_seq: self.highest_seq,
                seen_seqs: std::mem::take(&mut self.seen_seqs),
                last_sig: self.last_sig.take(),
                recent_sigs: std::mem::take(&mut self.recent_sigs),
                pending_prev_hashes: std::mem::take(&mut self.pending_prev_hashes),
                grace_remaining: self.epoch_grace_window,
                grace_expires_at,
            });
        } else {
            self.prev_epoch = None;
            self.seen_seqs.clear();
            self.last_sig = None;
            self.recent_sigs.clear();
            self.pending_prev_hashes.clear();
        }
        self.epoch += 1;
        self.k_req = derive_epoch_key(&self.k_epoch, &self.session_id, self.epoch);
        self.highest_seq = 0;
        self.epoch
    }

    fn prune_maps(
        window_size: u64,
        highest_seq: u64,
        seen_seqs: &mut HashSet<u64>,
        recent_sigs: &mut HashMap<u64, String>,
        pending_prev_hashes: &mut HashMap<u64, String>,
    ) {
        if highest_seq >= window_size {
            let min_keep = highest_seq - window_size + 1;
            seen_seqs.retain(|&s| s >= min_keep);
            recent_sigs.retain(|&s, _| s >= min_keep);
            pending_prev_hashes.retain(|&s, _| s >= min_keep);
        }
    }

    fn prune_window(&mut self) {
        Self::prune_maps(
            self.window_size,
            self.highest_seq,
            &mut self.seen_seqs,
            &mut self.recent_sigs,
            &mut self.pending_prev_hashes,
        );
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
    /// When `max_clock_skew` is `Some(...)`, wall-clock time (`SystemTime::now()`) is enforced.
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
        let now = self.max_clock_skew.map(|_| current_unix_ts());
        self.verify_request_at(
            token,
            timestamp_utc_unix,
            method,
            path,
            sorted_query_string,
            body,
            prev_sig_hash_override,
            now,
            None,
        )
    }

    /// Full verification supporting explicit wall-clock skew check (`TIMESTAMP_EXPIRED`),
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
        if let Some(skew) = self.max_clock_skew {
            let now = now_utc_unix.unwrap_or_else(current_unix_ts);
            if now.abs_diff(timestamp_utc_unix) > skew {
                return Err(CalckError::TimestampExpired);
            }
        }
        let body_hash = sha256_hex(body);
        if let Some(hdr_body_hash) = expected_body_hash {
            if !hdr_body_hash.eq_ignore_ascii_case(&body_hash) {
                return Err(CalckError::BodyHashMismatch);
            }
        }

        // Auto-promote to epoch + 1 if seq == 1 verifies with derived K_req_next.
        if token.epoch == self.epoch + 1 && token.seq == 1 {
            let next_k_req = derive_epoch_key(&self.k_epoch, &self.session_id, token.epoch);
            let prev_hash = compute_prev_sig_hash(&self.session_id, 1, None);
            let payload = build_canonical_payload(
                &self.session_id,
                token.epoch,
                1,
                timestamp_utc_unix,
                method,
                path,
                sorted_query_string,
                &body_hash,
                &prev_hash,
            );
            if verify_hmac_b64url(&next_k_req, &payload, &token.sig) {
                self.rotate_epoch_at(Some(now_utc_unix.unwrap_or_else(current_unix_ts)));
                self.seen_seqs.insert(1);
                self.recent_sigs.insert(1, token.sig.clone());
                self.highest_seq = 1;
                self.last_sig = Some(token.sig.clone());
                return Ok(());
            }
            return Err(CalckError::EpochMismatch {
                expected: self.epoch,
                got: token.epoch,
            });
        }

        // Handle in-flight requests from the previous epoch during the grace window.
        if token.epoch != self.epoch {
            if let Some(prev) = self.prev_epoch.as_mut() {
                if token.epoch == prev.epoch && prev.grace_remaining > 0 {
                    if let Some(expires_at) = prev.grace_expires_at {
                        let now = now_utc_unix.unwrap_or_else(current_unix_ts);
                        if now > expires_at {
                            self.prev_epoch = None;
                            return Err(CalckError::EpochMismatch {
                                expected: self.epoch,
                                got: token.epoch,
                            });
                        }
                    }
                    if prev.seen_seqs.contains(&token.seq) {
                        return Err(CalckError::ReplayDetected(token.seq));
                    }
                    if prev.highest_seq >= self.window_size
                        && token.seq <= prev.highest_seq - self.window_size
                    {
                        return Err(CalckError::OutOfWindow(token.seq));
                    }
                    let mut recorded_prev_pending: Option<(u64, String)> = None;
                    let prev_hash = if token.seq == 1 {
                        compute_prev_sig_hash(&self.session_id, 1, None)
                    } else if let Some(s) = prev.recent_sigs.get(&(token.seq - 1)) {
                        sha256_hex(s.as_bytes())
                    } else if let Some(ov) = prev_sig_hash_override {
                        let norm = ov.to_ascii_lowercase();
                        if !is_valid_sha256_hex(&norm) {
                            return Err(CalckError::InvalidSignature);
                        }
                        let min_window = prev.highest_seq.saturating_sub(self.window_size) + 1;
                        if token.seq - 1 < min_window || prev.seen_seqs.contains(&(token.seq - 1)) {
                            return Err(CalckError::InvalidSignature);
                        }
                        recorded_prev_pending = Some((token.seq - 1, norm.clone()));
                        norm
                    } else {
                        compute_prev_sig_hash(&self.session_id, token.seq, prev.last_sig.as_deref())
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
                    if !verify_hmac_b64url(&prev.k_req, &payload, &token.sig) {
                        return Err(CalckError::InvalidSignature);
                    }
                    if let Some(expected_hash) = prev.pending_prev_hashes.get(&token.seq) {
                        if sha256_hex(token.sig.as_bytes()) != *expected_hash {
                            return Err(CalckError::InvalidSignature);
                        }
                        prev.pending_prev_hashes.remove(&token.seq);
                    }
                    if let Some((prev_seq, pending_hash)) = recorded_prev_pending {
                        prev.pending_prev_hashes.insert(prev_seq, pending_hash);
                    }
                    prev.seen_seqs.insert(token.seq);
                    prev.recent_sigs.insert(token.seq, token.sig.clone());
                    if token.seq > prev.highest_seq {
                        prev.highest_seq = token.seq;
                        prev.last_sig = Some(token.sig.clone());
                    }
                    Self::prune_maps(
                        self.window_size,
                        prev.highest_seq,
                        &mut prev.seen_seqs,
                        &mut prev.recent_sigs,
                        &mut prev.pending_prev_hashes,
                    );
                    prev.grace_remaining -= 1;
                    if prev.grace_remaining == 0 {
                        self.prev_epoch = None;
                    }
                    return Ok(());
                }
            }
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
