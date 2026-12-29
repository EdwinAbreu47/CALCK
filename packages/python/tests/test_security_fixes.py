import json
import unittest

from calck_auth import CalckError, CalckSession, canonicalize_raw_query
from calck_auth.redis_store import _SAVE_CAS_LUA, RedisCalckStore


class _FakeRedis:
    """Minimal in-memory Redis mock supporting get, set(ex, nx), delete, and _SAVE_CAS_LUA."""

    def __init__(self):
        self.data: dict[str, bytes] = {}
        self.ttls: dict[str, int] = {}

    def get(self, key: str):
        return self.data.get(key)

    def set(self, key: str, value: str, ex: int | None = None, nx: bool = False):
        if nx and key in self.data:
            return False
        self.data[key] = value.encode("utf-8") if isinstance(value, str) else value
        if ex is not None:
            self.ttls[key] = ex
        return True

    def delete(self, key: str) -> int:
        if key in self.data:
            del self.data[key]
            self.ttls.pop(key, None)
            return 1
        return 0

    def register_script(self, script_text: str):
        assert "if not cur then" in script_text

        def _run(keys, args):
            key = keys[0]
            expected_ver = int(args[0])
            payload = args[1]
            ttl = int(args[2])
            raw = self.data.get(key)
            if raw is None:
                return 0
            cur = json.loads(raw.decode("utf-8"))
            if int(cur.get("version", 0)) != expected_ver:
                return 0
            self.set(key, payload, ex=ttl)
            return 1

        return _run


class SecurityFixesTests(unittest.TestCase):
    def test_redis_save_does_not_resurrect_revoked_session(self):
        redis = _FakeRedis()
        store = RedisCalckStore(redis, ttl_seconds=3600)
        sess = CalckSession("sess_rev", b"\x11" * 32, b"\x22" * 32)

        assert "_SAVE_CAS_LUA" in globals() or _SAVE_CAS_LUA
        self.assertTrue(store.create_session(sess))
        self.assertFalse(store.create_session(sess))  # SET NX prevents overwrite

        loaded = store.load("sess_rev")
        self.assertIsNotNone(loaded)
        loaded_sess, ver, extra = loaded

        # Concurrent revocation happens between load() and save()
        self.assertEqual(store.revoke_session("sess_rev"), 1)
        self.assertFalse(store.save(loaded_sess, ver, extra=extra))
        self.assertIsNone(store.load("sess_rev"))

    def test_prev_epoch_grace_ttl_expires(self):
        client = CalckSession("sess_ttl", b"\x11" * 32, b"\x22" * 32, epoch_grace_ttl_seconds=30)
        server = CalckSession("sess_ttl", b"\x11" * 32, b"\x22" * 32, epoch_grace_ttl_seconds=30)

        t1, _ = client.sign_request(1700000000, "GET", "/a", "", b"")
        server.verify_request(t1, 1700000000, "GET", "/a", "", b"", now_utc_unix=1700000000)

        # In-flight request signed before rotation
        t2_inflight, _ = client.sign_request(1700000001, "GET", "/b", "", b"")

        client.rotate_epoch(now_utc_unix=1700000010)
        server.rotate_epoch(now_utc_unix=1700000010)

        # After 31s (> 30s grace TTL), prev_epoch must be rejected even with grace_remaining > 0
        with self.assertRaises(CalckError) as ctx:
            server.verify_request(t2_inflight, 1700000001, "GET", "/b", "", b"", now_utc_unix=1700000041)
        self.assertEqual(ctx.exception.code, "EPOCH_MISMATCH")
        self.assertIsNone(server.prev_epoch)

    def test_prev_epoch_checks_pending_prev_hashes(self):
        client = CalckSession("sess_grace_ooo", b"\x11" * 32, b"\x22" * 32, epoch_grace_ttl_seconds=60)
        server = CalckSession("sess_grace_ooo", b"\x11" * 32, b"\x22" * 32, epoch_grace_ttl_seconds=60)

        t1, _ = client.sign_request(1700000000, "GET", "/1", "", b"")
        t2, p2 = client.sign_request(1700000001, "GET", "/2", "", b"")
        t3, p3 = client.sign_request(1700000002, "GET", "/3", "", b"")

        server.verify_request(t1, 1700000000, "GET", "/1", "", b"", now_utc_unix=1700000002)
        # seq 3 arrives before seq 2, recording pending_prev_hashes[2]
        server.verify_request(
            t3, 1700000002, "GET", "/3", "", b"",
            prev_sig_hash_override=p3.split("\n")[9],
            now_utc_unix=1700000002,
        )

        # Epoch rotates before seq 2 arrives
        server.rotate_epoch(now_utc_unix=1700000005)

        # Forged seq 2 with different signature must fail pending_prev_hashes check
        bad_t2 = type(t2)(t2.session_id, t2.epoch, t2.seq, "A" * 43)
        with self.assertRaises(CalckError) as ctx:
            server.verify_request(
                bad_t2, 1700000001, "GET", "/2", "", b"",
                prev_sig_hash_override=p2.split("\n")[9],
                now_utc_unix=1700000010,
            )
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        # Real seq 2 must succeed inside grace window
        server.verify_request(
            t2, 1700000001, "GET", "/2", "", b"",
            prev_sig_hash_override=p2.split("\n")[9],
            now_utc_unix=1700000010,
        )

    def test_session_to_dict_from_dict_roundtrip(self):
        client = CalckSession("sess_py_ser", b"\x11" * 32, b"\x22" * 32)
        server = CalckSession("sess_py_ser", b"\x11" * 32, b"\x22" * 32)

        t1, _ = client.sign_request(1700000001, "POST", "/api/pay", "", b"{}")
        server.verify_request(t1, 1700000001, "POST", "/api/pay", "", b"{}")

        client = CalckSession.from_dict(json.loads(json.dumps(client.to_dict())))
        server = CalckSession.from_dict(json.loads(json.dumps(server.to_dict())))

        t2, _ = client.sign_request(1700000002, "GET", "/api/pay", "", b"")
        self.assertEqual(t2.seq, 2)
        server.verify_request(t2, 1700000002, "GET", "/api/pay", "", b"")

        t3_inflight, _ = client.sign_request(1700000003, "GET", "/api/inflight", "", b"")
        client.rotate_epoch(now_utc_unix=1700000004)
        server.rotate_epoch(now_utc_unix=1700000004)

        client = CalckSession.from_dict(json.loads(json.dumps(client.to_dict())))
        server = CalckSession.from_dict(json.loads(json.dumps(server.to_dict())))
        self.assertEqual(client.epoch, 2)
        self.assertEqual(server.epoch, 2)

        t_ep2, _ = client.sign_request(1700000005, "POST", "/api/next", "", b"ok")
        server.verify_request(t_ep2, 1700000005, "POST", "/api/next", "", b"ok", now_utc_unix=1700000005)
        server.verify_request(t3_inflight, 1700000003, "GET", "/api/inflight", "", b"", now_utc_unix=1700000005)

    def test_canonicalize_raw_query_shared_vectors(self):
        from pathlib import Path
        vectors_path = Path(__file__).resolve().parents[3] / "vectors" / "vectors_v1.json"
        data = json.loads(vectors_path.read_text(encoding="utf-8"))
        for v in data["raw_query_vectors"]:
            self.assertEqual(canonicalize_raw_query(v["raw_query"]), v["expected_canonical_query"], v["id"])

    def test_default_window_64_out_of_order_burst(self):
        client = CalckSession("sess_py_burst", b"\x11" * 32, b"\x22" * 32)
        server = CalckSession("sess_py_burst", b"\x11" * 32, b"\x22" * 32)
        self.assertEqual(server.window_size, 64)

        reqs = []
        for i in range(25):
            tok, payload = client.sign_request(1700000000 + i, "GET", "/api/burst", "", b"")
            prev_hash = payload.split("\n")[9]
            reqs.append((i, tok, prev_hash))

        for i, tok, prev_hash in reversed(reqs):
            server.verify_request(tok, 1700000000 + i, "GET", "/api/burst", "", b"", prev_sig_hash_override=prev_hash)


if __name__ == "__main__":
    unittest.main()
