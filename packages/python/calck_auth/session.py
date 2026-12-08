from .canonical import build_canonical_payload, compute_prev_sig_hash
from .crypto import derive_epoch_key, sha256_hex, sign_hmac_b64url, verify_hmac_b64url
from .errors import (
    EpochMismatchError,
    InvalidSignatureError,
    InvalidTokenFormatError,
    OutOfWindowError,
    ReplayDetectedError,
)
from .token import CalckToken


class CalckSession:
    def __init__(self, session_id: str, k_req: bytes, k_epoch: bytes, window_size: int = 5):
        self.session_id = session_id
        self.epoch = 1
        self.k_req = k_req
        self.k_epoch = k_epoch
        self.window_size = window_size
        self.highest_seq = 0
        self.seen_seqs: set[int] = set()
        self.last_sig: str | None = None

    def rotate_epoch(self) -> int:
        self.epoch += 1
        self.k_req = derive_epoch_key(self.k_epoch, self.session_id, self.epoch)
        self.highest_seq = 0
        self.seen_seqs.clear()
        self.last_sig = None
        return self.epoch

    def sign_request(
        self,
        timestamp_utc_unix: int,
        method: str,
        path: str,
        sorted_query_string: str,
        body: bytes,
    ) -> tuple[CalckToken, str]:
        seq = self.highest_seq + 1
        body_hash = sha256_hex(body)
        prev_hash = compute_prev_sig_hash(self.session_id, seq, self.last_sig)
        payload = build_canonical_payload(
            self.session_id, self.epoch, seq, timestamp_utc_unix,
            method, path, sorted_query_string, body_hash, prev_hash
        )
        sig = sign_hmac_b64url(self.k_req, payload)
        self.highest_seq = seq
        self.seen_seqs.add(seq)
        self.last_sig = sig
        return CalckToken(self.session_id, self.epoch, seq, sig), payload

    def verify_request(
        self,
        token: CalckToken,
        timestamp_utc_unix: int,
        method: str,
        path: str,
        sorted_query_string: str,
        body: bytes,
        prev_sig_hash_override: str | None = None,
    ) -> None:
        if token.session_id != self.session_id:
            raise InvalidTokenFormatError("session_id mismatch")
        if token.epoch != self.epoch:
            raise EpochMismatchError(self.epoch, token.epoch)
        if token.seq in self.seen_seqs:
            raise ReplayDetectedError(token.seq)
        if self.highest_seq >= self.window_size and token.seq <= self.highest_seq - self.window_size:
            raise OutOfWindowError(token.seq)

        body_hash = sha256_hex(body)
        prev_hash = (
            prev_sig_hash_override
            if prev_sig_hash_override is not None
            else compute_prev_sig_hash(self.session_id, token.seq, self.last_sig)
        )
        payload = build_canonical_payload(
            self.session_id, token.epoch, token.seq, timestamp_utc_unix,
            method, path, sorted_query_string, body_hash, prev_hash
        )
        if not verify_hmac_b64url(self.k_req, payload, token.sig):
            raise InvalidSignatureError()

        self.seen_seqs.add(token.seq)
        if token.seq > self.highest_seq:
            self.highest_seq = token.seq
            self.last_sig = token.sig
