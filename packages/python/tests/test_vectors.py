import json
from pathlib import Path
import pytest

from calck_auth import (
    CalckError,
    CalckSession,
    CalckToken,
    canonicalize_query,
    derive_epoch_key,
    derive_initial_keys,
    x25519_shared_secret,
)

VECTORS_PATH = Path(__file__).resolve().parents[3] / "vectors" / "vectors_v1.json"


def load_vectors():
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    return {v["id"]: v for v in data["vectors"]}


def test_all_v1_vectors():
    vecs = load_vectors()

    # 1. handshake_x25519
    v1 = vecs["handshake_x25519"]
    shared = x25519_shared_secret(
        bytes.fromhex(v1["client_private_hex"]),
        bytes.fromhex(v1["server_public_hex"]),
    )
    assert shared.hex() == v1["expected_shared_secret_hex"]

    # 2. hkdf_initial_keys
    v2 = vecs["hkdf_initial_keys"]
    k_req, k_epoch = derive_initial_keys(
        bytes.fromhex(v2["shared_secret_hex"]),
        bytes.fromhex(v2["challenge_nonce_hex"]),
    )
    assert k_req.hex() == v2["expected_k_req_hex"]
    assert k_epoch.hex() == v2["expected_k_epoch_hex"]

    # 3, 4, 5. Chained requests
    v3 = vecs["request_seq_1"]
    client = CalckSession(v3["session_id"], k_req, k_epoch)
    server = CalckSession(v3["session_id"], k_req, k_epoch)

    for vid in ("request_seq_1", "request_seq_2", "request_seq_3"):
        v = vecs[vid]
        q = canonicalize_query([tuple(p) for p in v["raw_query_params"]]) if "raw_query_params" in v else v["sorted_query_string"]
        assert q == v["sorted_query_string"]
        tok, payload = client.sign_request(
            v["timestamp"], v["method"], v["path"], q, v["body_utf8"].encode("utf-8")
        )
        assert payload == v["expected_canonical_payload"]
        assert tok.sig == v["expected_sig"]
        assert tok.to_compact_string() == v["expected_token"]
        server.verify_request(tok, v["timestamp"], v["method"], v["path"], q, v["body_utf8"].encode("utf-8"))

    # 6. epoch_rotation
    v6 = vecs["epoch_rotation"]
    next_ep = client.rotate_epoch()
    server.rotate_epoch()
    assert next_ep == v6["epoch"]
    assert derive_epoch_key(k_epoch, v6["session_id"], next_ep).hex() == v6["expected_k_req_next_hex"]
    tok_ep, payload_ep = client.sign_request(
        v6["timestamp"], v6["method"], v6["path"], v6["sorted_query_string"], v6["body_utf8"].encode("utf-8")
    )
    assert payload_ep == v6["expected_canonical_payload"]
    assert tok_ep.to_compact_string() == v6["expected_token"]
    server.verify_request(
        tok_ep, v6["timestamp"], v6["method"], v6["path"], v6["sorted_query_string"], v6["body_utf8"].encode("utf-8")
    )

    # 7. replay_rejected
    v7 = vecs["replay_rejected"]
    with pytest.raises(CalckError) as exc_replay:
        server.verify_request(
            CalckToken.parse(v7["token"]),
            v6["timestamp"], v6["method"], v6["path"], v6["sorted_query_string"], v6["body_utf8"].encode("utf-8")
        )
    assert exc_replay.value.code == v7["expected_error_code"]

    # 8. tampered_body_rejected
    v8 = vecs["tampered_body_rejected"]
    fresh_c = CalckSession(v3["session_id"], k_req, k_epoch)
    fresh_s = CalckSession(v3["session_id"], k_req, k_epoch)
    tok_t, _ = fresh_c.sign_request(1700000020, "POST", "/api/v1/transfer", "", v8["signed_body_utf8"].encode("utf-8"))
    with pytest.raises(CalckError) as exc_tamper:
        fresh_s.verify_request(tok_t, 1700000020, "POST", "/api/v1/transfer", "", v8["tampered_body_utf8"].encode("utf-8"))
    assert exc_tamper.value.code == v8["expected_error_code"]
