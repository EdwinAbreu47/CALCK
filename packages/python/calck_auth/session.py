import base64
import time

from .canonical import build_canonical_payload, compute_prev_sig_hash
from .crypto import derive_epoch_key, sha256_hex, sign_hmac_b64url, verify_hmac_b64url
from .errors import (
    BodyHashMismatchError,
    EpochMismatchError,
    InvalidSignatureError,
    InvalidTokenFormatError,
    OutOfWindowError,
    ReplayDetectedError,
    TimestampExpiredError,
)
from .token import CalckToken


def _is_valid_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


class CalckSession:
    def __init__(
        self,
        session_id: str,
        k_req: bytes,
        k_epoch: bytes,
        window_size: int = 64,
        max_clock_skew: int | None = None,
        epoch_grace_window: int = 5,
        epoch_grace_ttl_seconds: int | None = 60,
    ):
        self.session_id = session_id
        self.epoch = 1
        self.k_req = k_req
        self.k_epoch = k_epoch
        self.window_size = window_size
        self.max_clock_skew = max_clock_skew
        self.epoch_grace_window = epoch_grace_window
        self.epoch_grace_ttl_seconds = epoch_grace_ttl_seconds
        self.highest_seq = 0
        self.seen_seqs: set[int] = set()
        self.last_sig: str | None = None
        self.recent_sigs: dict[int, str] = {}
        self.pending_prev_hashes: dict[int, str] = {}
        self.prev_epoch: dict | None = None

    def rotate_epoch(self, now_utc_unix: int | None = None) -> int:
        if self.epoch_grace_window > 0:
            now = int(time.time()) if now_utc_unix is None else now_utc_unix
            grace_expires_at = (
                now + self.epoch_grace_ttl_seconds
                if self.epoch_grace_ttl_seconds is not None
                else None
            )
            self.prev_epoch = {
                "epoch": self.epoch,
                "k_req": self.k_req,
                "highest_seq": self.highest_seq,
                "seen_seqs": set(self.seen_seqs),
                "last_sig": self.last_sig,
                "recent_sigs": dict(self.recent_sigs),
                "pending_prev_hashes": dict(self.pending_prev_hashes),
                "grace_remaining": self.epoch_grace_window,
                "grace_expires_at": grace_expires_at,
            }
        else:
            self.prev_epoch = None
        self.epoch += 1
        self.k_req = derive_epoch_key(self.k_epoch, self.session_id, self.epoch)
        self.highest_seq = 0
        self.seen_seqs.clear()
        self.last_sig = None
        self.recent_sigs.clear()
        self.pending_prev_hashes.clear()
        return self.epoch

    @staticmethod
    def _prune_maps(
        window_size: int,
        highest_seq: int,
        seen_seqs: set[int],
        recent_sigs: dict[int, str],
        pending_prev_hashes: dict[int, str],
    ) -> tuple[set[int], dict[int, str], dict[int, str]]:
        if highest_seq >= window_size:
            min_keep = highest_seq - window_size + 1
            return (
                {s for s in seen_seqs if s >= min_keep},
                {s: sig for s, sig in recent_sigs.items() if s >= min_keep},
                {s: h for s, h in pending_prev_hashes.items() if s >= min_keep},
            )
        return seen_seqs, recent_sigs, pending_prev_hashes

    def _prune_window(self) -> None:
        self.seen_seqs, self.recent_sigs, self.pending_prev_hashes = self._prune_maps(
            self.window_size,
            self.highest_seq,
            self.seen_seqs,
            self.recent_sigs,
            self.pending_prev_hashes,
        )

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
        self.recent_sigs[seq] = sig
        self.last_sig = sig
        self._prune_window()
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
        now_utc_unix: int | None = None,
        expected_body_hash: str | None = None,
    ) -> None:
        if token.session_id != self.session_id:
            raise InvalidTokenFormatError("session_id mismatch")
        if token.seq < 1:
            raise InvalidTokenFormatError("seq must be >= 1")
        now = int(time.time()) if now_utc_unix is None else now_utc_unix
        if self.max_clock_skew is not None:
            if abs(now - timestamp_utc_unix) > self.max_clock_skew:
                raise TimestampExpiredError()

        body_hash = sha256_hex(body)
        if expected_body_hash is not None and expected_body_hash.lower() != body_hash:
            raise BodyHashMismatchError()

        # Auto-promote to epoch + 1 on valid seq == 1
        if token.epoch == self.epoch + 1 and token.seq == 1:
            next_k_req = derive_epoch_key(self.k_epoch, self.session_id, token.epoch)
            prev_hash = compute_prev_sig_hash(self.session_id, 1, None)
            payload = build_canonical_payload(
                self.session_id, token.epoch, 1, timestamp_utc_unix,
                method, path, sorted_query_string, body_hash, prev_hash
            )
            if verify_hmac_b64url(next_k_req, payload, token.sig):
                self.rotate_epoch(now_utc_unix=now)
                self.seen_seqs.add(1)
                self.recent_sigs[1] = token.sig
                self.highest_seq = 1
                self.last_sig = token.sig
                return
            raise EpochMismatchError(self.epoch, token.epoch)

        # In-flight previous epoch within grace window
        if token.epoch != self.epoch:
            prev = self.prev_epoch
            if prev is not None and token.epoch == prev["epoch"] and prev["grace_remaining"] > 0:
                grace_expires_at = prev.get("grace_expires_at")
                if grace_expires_at is not None and now > grace_expires_at:
                    self.prev_epoch = None
                    raise EpochMismatchError(self.epoch, token.epoch)
                if token.seq in prev["seen_seqs"]:
                    raise ReplayDetectedError(token.seq)
                if prev["highest_seq"] >= self.window_size and token.seq <= prev["highest_seq"] - self.window_size:
                    raise OutOfWindowError(token.seq)
                recorded_prev_pending: tuple[int, str] | None = None
                if token.seq == 1:
                    prev_hash = compute_prev_sig_hash(self.session_id, 1, None)
                elif (token.seq - 1) in prev["recent_sigs"]:
                    prev_hash = sha256_hex(prev["recent_sigs"][token.seq - 1].encode("utf-8"))
                elif prev_sig_hash_override is not None:
                    norm = prev_sig_hash_override.lower()
                    if not _is_valid_sha256_hex(norm):
                        raise InvalidSignatureError()
                    min_window = max(0, prev["highest_seq"] - self.window_size) + 1
                    if (token.seq - 1) < min_window or (token.seq - 1) in prev["seen_seqs"]:
                        raise InvalidSignatureError()
                    recorded_prev_pending = (token.seq - 1, norm)
                    prev_hash = norm
                else:
                    prev_hash = compute_prev_sig_hash(self.session_id, token.seq, prev["last_sig"])
                payload = build_canonical_payload(
                    self.session_id, token.epoch, token.seq, timestamp_utc_unix,
                    method, path, sorted_query_string, body_hash, prev_hash
                )
                if not verify_hmac_b64url(prev["k_req"], payload, token.sig):
                    raise InvalidSignatureError()
                prev_pending = prev.setdefault("pending_prev_hashes", {})
                if token.seq in prev_pending:
                    if sha256_hex(token.sig.encode("utf-8")) != prev_pending[token.seq]:
                        raise InvalidSignatureError()
                    del prev_pending[token.seq]
                if recorded_prev_pending is not None:
                    prev_pending[recorded_prev_pending[0]] = recorded_prev_pending[1]
                prev["seen_seqs"].add(token.seq)
                prev["recent_sigs"][token.seq] = token.sig
                if token.seq > prev["highest_seq"]:
                    prev["highest_seq"] = token.seq
                    prev["last_sig"] = token.sig
                prev["seen_seqs"], prev["recent_sigs"], prev["pending_prev_hashes"] = self._prune_maps(
                    self.window_size,
                    prev["highest_seq"],
                    prev["seen_seqs"],
                    prev["recent_sigs"],
                    prev_pending,
                )
                prev["grace_remaining"] -= 1
                if prev["grace_remaining"] <= 0:
                    self.prev_epoch = None
                return
            raise EpochMismatchError(self.epoch, token.epoch)

        if token.seq in self.seen_seqs:
            raise ReplayDetectedError(token.seq)
        if self.highest_seq >= self.window_size and token.seq <= self.highest_seq - self.window_size:
            raise OutOfWindowError(token.seq)

        recorded_pending: tuple[int, str] | None = None
        if token.seq == 1:
            prev_hash = compute_prev_sig_hash(self.session_id, 1, None)
        elif (token.seq - 1) in self.recent_sigs:
            prev_hash = sha256_hex(self.recent_sigs[token.seq - 1].encode("utf-8"))
        elif prev_sig_hash_override is not None:
            normalized = prev_sig_hash_override.lower()
            if not _is_valid_sha256_hex(normalized):
                raise InvalidSignatureError()
            min_window = max(0, self.highest_seq - self.window_size) + 1
            if (token.seq - 1) < min_window or (token.seq - 1) in self.seen_seqs:
                raise InvalidSignatureError()
            recorded_pending = (token.seq - 1, normalized)
            prev_hash = normalized
        else:
            prev_hash = compute_prev_sig_hash(self.session_id, token.seq, self.last_sig)

        payload = build_canonical_payload(
            self.session_id, token.epoch, token.seq, timestamp_utc_unix,
            method, path, sorted_query_string, body_hash, prev_hash
        )
        if not verify_hmac_b64url(self.k_req, payload, token.sig):
            raise InvalidSignatureError()

        if token.seq in self.pending_prev_hashes:
            if sha256_hex(token.sig.encode("utf-8")) != self.pending_prev_hashes[token.seq]:
                raise InvalidSignatureError()
            del self.pending_prev_hashes[token.seq]
        if recorded_pending is not None:
            self.pending_prev_hashes[recorded_pending[0]] = recorded_pending[1]

        self.seen_seqs.add(token.seq)
        self.recent_sigs[token.seq] = token.sig
        if token.seq > self.highest_seq:
            self.highest_seq = token.seq
            self.last_sig = token.sig
        self._prune_window()

    def to_dict(self) -> dict:
        prev_serialized = None
        if self.prev_epoch is not None:
            p = self.prev_epoch
            prev_serialized = {
                "epoch": p["epoch"],
                "k_req": base64.b64encode(p["k_req"]).decode("ascii"),
                "highest_seq": p["highest_seq"],
                "seen_seqs": sorted(p["seen_seqs"]),
                "last_sig": p["last_sig"],
                "recent_sigs": {str(k): v for k, v in p["recent_sigs"].items()},
                "pending_prev_hashes": {
                    str(k): v for k, v in p.get("pending_prev_hashes", {}).items()
                },
                "grace_remaining": p["grace_remaining"],
                "grace_expires_at": p.get("grace_expires_at"),
            }
        return {
            "session_id": self.session_id,
            "k_req": base64.b64encode(self.k_req).decode("ascii"),
            "k_epoch": base64.b64encode(self.k_epoch).decode("ascii"),
            "window_size": self.window_size,
            "max_clock_skew": self.max_clock_skew,
            "epoch_grace_window": self.epoch_grace_window,
            "epoch_grace_ttl_seconds": self.epoch_grace_ttl_seconds,
            "epoch": self.epoch,
            "highest_seq": self.highest_seq,
            "seen_seqs": sorted(self.seen_seqs),
            "last_sig": self.last_sig,
            "recent_sigs": {str(k): v for k, v in self.recent_sigs.items()},
            "pending_prev_hashes": {str(k): v for k, v in self.pending_prev_hashes.items()},
            "prev_epoch": prev_serialized,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CalckSession":
        sess = cls(
            data["session_id"],
            base64.b64decode(data["k_req"]),
            base64.b64decode(data["k_epoch"]),
            window_size=int(data.get("window_size", 64)),
            max_clock_skew=data.get("max_clock_skew"),
            epoch_grace_window=int(data.get("epoch_grace_window", 5)),
            epoch_grace_ttl_seconds=data.get("epoch_grace_ttl_seconds", 60),
        )
        sess.epoch = int(data.get("epoch", 1))
        sess.highest_seq = int(data.get("highest_seq", 0))
        sess.seen_seqs = set(data.get("seen_seqs", []))
        sess.last_sig = data.get("last_sig")
        sess.recent_sigs = {int(k): v for k, v in data.get("recent_sigs", {}).items()}
        sess.pending_prev_hashes = {int(k): v for k, v in data.get("pending_prev_hashes", {}).items()}
        if data.get("prev_epoch"):
            p = data["prev_epoch"]
            sess.prev_epoch = {
                "epoch": int(p["epoch"]),
                "k_req": base64.b64decode(p["k_req"]),
                "highest_seq": int(p["highest_seq"]),
                "seen_seqs": set(p.get("seen_seqs", [])),
                "last_sig": p.get("last_sig"),
                "recent_sigs": {int(k): v for k, v in p.get("recent_sigs", {}).items()},
                "pending_prev_hashes": {
                    int(k): v for k, v in p.get("pending_prev_hashes", {}).items()
                },
                "grace_remaining": int(p["grace_remaining"]),
                "grace_expires_at": p.get("grace_expires_at"),
            }
        return sess
