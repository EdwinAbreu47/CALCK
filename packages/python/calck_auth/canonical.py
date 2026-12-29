from urllib.parse import quote, unquote_plus
from .crypto import sha256_hex


def rfc3986_encode(value: str) -> str:
    return quote(value, safe="-._~")


def canonicalize_query(params: list[tuple[str, str]]) -> str:
    if not params:
        return ""
    encoded = sorted((rfc3986_encode(k), rfc3986_encode(v)) for k, v in params)
    return "&".join(f"{k}={v}" for k, v in encoded)


def canonicalize_raw_query(raw_query: str) -> str:
    trimmed = raw_query[1:] if raw_query.startswith("?") else raw_query
    if not trimmed:
        return ""
    pairs: list[tuple[str, str]] = []
    for part in trimmed.split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            pairs.append((unquote_plus(k), unquote_plus(v)))
        else:
            pairs.append((unquote_plus(part), ""))
    return canonicalize_query(pairs)


def compute_prev_sig_hash(session_id: str, seq: int, prev_sig: str | None = None) -> str:
    if seq == 1:
        return sha256_hex(session_id.encode("utf-8"))
    return sha256_hex((prev_sig or "").encode("utf-8"))


def build_canonical_payload(
    session_id: str,
    epoch: int,
    seq: int,
    timestamp_utc_unix: int,
    method: str,
    path: str,
    sorted_query_string: str,
    body_sha256_hex: str,
    prev_sig_sha256_hex: str,
) -> str:
    canonical_path = path if path else "/"
    return "\n".join([
        "calck-v1",
        session_id,
        str(epoch),
        str(seq),
        str(timestamp_utc_unix),
        method.upper(),
        canonical_path,
        sorted_query_string,
        body_sha256_hex,
        prev_sig_sha256_hex,
    ])
