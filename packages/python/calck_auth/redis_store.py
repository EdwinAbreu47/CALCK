"""Distributed Redis session store with atomic Lua CAS and immediate revocation for CALCK v1."""

from __future__ import annotations

import base64
import json
from typing import Any

from .canonical import canonicalize_query
from .drf import CalckAuthentication
from .errors import CalckError
from .session import CalckSession
from .token import CalckToken

_SAVE_CAS_LUA = """
local key = KEYS[1]
local expected_ver = tonumber(ARGV[1])
local payload = ARGV[2]
local ttl = tonumber(ARGV[3])
local cur = redis.call('GET', key)
if not cur then
  return 0
end
local decoded = cjson.decode(cur)
if tonumber(decoded['version'] or 0) ~= expected_ver then
  return 0
end
redis.call('SET', key, payload, 'EX', ttl)
return 1
"""


class RedisCalckStore:
    """Stores CalckSession state in Redis with optimistic CAS + immediate revocation."""

    def __init__(self, redis_client: Any, prefix: str = "calck:sess:", ttl_seconds: int = 43200):
        self.redis = redis_client
        self.prefix = prefix
        self.ttl_seconds = ttl_seconds
        self._cas_script = self.redis.register_script(_SAVE_CAS_LUA)

    def _key(self, session_id: str) -> str:
        return f"{self.prefix}{session_id}"

    def _serialize(self, session: CalckSession, version: int, extra: dict | None = None) -> str:
        prev_serialized = None
        if session.prev_epoch is not None:
            p = session.prev_epoch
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
        payload = dict(extra or {})
        payload.update(
            {
                "version": version,
                "k_req": base64.b64encode(session.k_req).decode("ascii"),
                "k_epoch": base64.b64encode(session.k_epoch).decode("ascii"),
                "epoch": session.epoch,
                "highest_seq": session.highest_seq,
                "seen_seqs": sorted(session.seen_seqs),
                "last_sig": session.last_sig,
                "recent_sigs": {str(k): v for k, v in session.recent_sigs.items()},
                "pending_prev_hashes": {str(k): v for k, v in session.pending_prev_hashes.items()},
                "prev_epoch": prev_serialized,
            }
        )
        return json.dumps(payload)

    def create_session(self, session: CalckSession, extra: dict | None = None) -> bool:
        """Creates a new session in Redis using SET NX so revoked/existing keys are not overwritten."""
        payload = self._serialize(session, version=1, extra=extra)
        return bool(self.redis.set(self._key(session.session_id), payload, ex=self.ttl_seconds, nx=True))

    def load(self, session_id: str, max_clock_skew: int | None = 60) -> tuple[CalckSession, int, dict] | None:
        raw = self.redis.get(self._key(session_id))
        if not raw:
            return None
        data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        sess = CalckSession(
            session_id,
            base64.b64decode(data["k_req"]),
            base64.b64decode(data["k_epoch"]),
            max_clock_skew=max_clock_skew,
        )
        sess.epoch = int(data["epoch"])
        sess.highest_seq = int(data["highest_seq"])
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
        return sess, int(data.get("version", 0)), data

    def save(self, session: CalckSession, expected_version: int, extra: dict | None = None) -> bool:
        payload = self._serialize(session, version=expected_version + 1, extra=extra)
        ok = self._cas_script(
            keys=[self._key(session.session_id)],
            args=[expected_version, payload, self.ttl_seconds],
        )
        return bool(ok)

    def revoke_session(self, session_id: str) -> int:
        """Immediately revokes a session across all backend nodes."""
        return int(self.redis.delete(self._key(session_id)))


class RedisCalckAuthentication(CalckAuthentication):
    """DRF authenticator backed by RedisCalckStore with CAS retries."""

    store: RedisCalckStore | None = None
    max_clock_skew: int | None = 60

    def authenticate(self, request):
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if not auth_header.startswith("CALCK1.") or self.store is None:
            return None
        try:
            token = CalckToken.parse(auth_header)
            for _ in range(3):
                loaded = self.store.load(token.session_id, max_clock_skew=self.max_clock_skew)
                if loaded is None:
                    return None
                session, version, extra = loaded
                ts = int(request.META.get("HTTP_X_CALCK_TS", "0"))
                params = [(k, v) for k, vals in request.GET.lists() for v in vals]
                sorted_q = canonicalize_query(params)
                session.verify_request(
                    token,
                    ts,
                    request.method,
                    request.path,
                    sorted_q,
                    request.body,
                    prev_sig_hash_override=request.META.get("HTTP_X_CALCK_PREV_HASH"),
                    expected_body_hash=request.META.get("HTTP_X_CALCK_BODY_HASH"),
                )
                if self.store.save(session, version, extra=extra):
                    return (session, token)
            raise CalckError("REPLAY_DETECTED", "concurrent session state conflict")
        except CalckError as exc:
            from rest_framework.exceptions import AuthenticationFailed

            raise AuthenticationFailed(str(exc)) from exc
