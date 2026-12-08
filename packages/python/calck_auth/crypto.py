import base64
import hashlib
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def x25519_shared_secret(private_key_bytes: bytes, remote_public_bytes: bytes) -> bytes:
    priv = X25519PrivateKey.from_private_bytes(private_key_bytes)
    pub = X25519PublicKey.from_public_bytes(remote_public_bytes)
    return priv.exchange(pub)


def hkdf_sha256_32(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    ).derive(ikm)


def derive_initial_keys(shared_secret: bytes, challenge_nonce: bytes) -> tuple[bytes, bytes]:
    k_req = hkdf_sha256_32(shared_secret, challenge_nonce, b"calck-v1-req")
    k_epoch = hkdf_sha256_32(shared_secret, challenge_nonce, b"calck-v1-epoch")
    return k_req, k_epoch


def derive_epoch_key(k_epoch: bytes, session_id: str, epoch_number: int) -> bytes:
    info = f"calck-v1-epoch-{epoch_number}".encode("utf-8")
    return hkdf_sha256_32(k_epoch, session_id.encode("utf-8"), info)


def sign_hmac_b64url(k_req: bytes, canonical_payload: str) -> str:
    digest = hmac.new(k_req, canonical_payload.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_hmac_b64url(k_req: bytes, canonical_payload: str, sig_b64url: str) -> bool:
    expected = sign_hmac_b64url(k_req, canonical_payload)
    return hmac.compare_digest(expected, sig_b64url)
