"""RSA + AES-256-GCM authenticated encryption for supip heartbeats.

Key bundle format:
- server.pem: Server RSA private key + Client RSA public key
- client.pem: Client RSA private key + Server RSA public key

Wire envelope (compact JSON, ~900 bytes total):
  {"v":1,"k":"<b64url>","n":"<b64url>","c":"<b64url>","s":"<b64url>"}
where:
  k = RSA-OAEP(SHA-256) encrypted 32-byte AES key (encrypted with server public key)
  n = 12-byte AES-GCM nonce
  c = AES-256-GCM ciphertext + 16-byte tag of compact UTF-8 JSON payload
  s = RSA-PSS(SHA-256) signature over b"supip:v1:" + k + n + c (signed with client private key)
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROTOCOL_VERSION = 1
SIGN_DOMAIN = b"supip:v1:"

_PEM_BLOCK_RE = re.compile(
    rb"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----",
    re.DOTALL,
)


class CryptoError(Exception):
    """Raised when encryption, decryption, or signature verification fails."""


@dataclass(frozen=True)
class KeyBundle:
    """Pair of keys required by one endpoint (own private key + peer public key)."""

    private_key: rsa.RSAPrivateKey
    peer_public_key: rsa.RSAPublicKey


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def generate_keypairs(key_size: int = 2048) -> tuple[bytes, bytes]:
    """Generate (server_pem, client_pem) bundle bytes."""
    server_priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    client_priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)

    def _dump_priv(key: rsa.RSAPrivateKey) -> bytes:
        return key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def _dump_pub(key: rsa.RSAPublicKey) -> bytes:
        return key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    server_pem = (
        b"# supip SERVER key bundle (keep secret on Linux server)\n"
        + _dump_priv(server_priv)
        + _dump_pub(client_priv.public_key())
    )
    client_pem = (
        b"# supip CLIENT key bundle (keep secret on Windows/Linux clients)\n"
        + _dump_priv(client_priv)
        + _dump_pub(server_priv.public_key())
    )
    return server_pem, client_pem


def load_key_bundle(path: str) -> KeyBundle:
    """Load a combined PEM bundle containing one RSA private key and one RSA public key."""
    with open(path, "rb") as f:
        raw = f.read()

    blocks = _PEM_BLOCK_RE.findall(raw)
    priv_key = None
    pub_key = None
    for block in blocks:
        if b"PRIVATE KEY" in block:
            key = serialization.load_pem_private_key(block, password=None)
            if not isinstance(key, rsa.RSAPrivateKey):
                raise CryptoError("Expected an RSA private key")
            priv_key = key
        elif b"PUBLIC KEY" in block:
            key = serialization.load_pem_public_key(block)
            if not isinstance(key, rsa.RSAPublicKey):
                raise CryptoError("Expected an RSA public key")
            pub_key = key

    if priv_key is None or pub_key is None:
        raise CryptoError(
            f"Key file '{path}' must contain both an RSA PRIVATE KEY and peer RSA PUBLIC KEY"
        )
    return KeyBundle(private_key=priv_key, peer_public_key=pub_key)


def load_separate_keys(private_path: str, peer_public_path: str) -> KeyBundle:
    """Load separate private and peer-public PEM files."""
    with open(private_path, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None)
    with open(peer_public_path, "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    if not isinstance(priv, rsa.RSAPrivateKey) or not isinstance(pub, rsa.RSAPublicKey):
        raise CryptoError("Both keys must be RSA keys")
    return KeyBundle(private_key=priv, peer_public_key=pub)


def encrypt_and_sign(payload: dict[str, Any], bundle: KeyBundle) -> bytes:
    """Encrypt a JSON-serializable dict with peer RSA public key and sign with own RSA private key."""
    plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    aes_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, SIGN_DOMAIN)

    enc_key = bundle.peer_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    sign_input = SIGN_DOMAIN + enc_key + nonce + ciphertext
    signature = bundle.private_key.sign(
        sign_input,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    envelope = {
        "v": PROTOCOL_VERSION,
        "k": _b64e(enc_key),
        "n": _b64e(nonce),
        "c": _b64e(ciphertext),
        "s": _b64e(signature),
    }
    return json.dumps(envelope, separators=(",", ":")).encode("ascii")


def verify_and_decrypt(raw_body: bytes, bundle: KeyBundle) -> tuple[dict[str, Any], str]:
    """Verify RSA-PSS signature, decrypt payload, and return (payload_dict, nonce_b64)."""
    try:
        envelope = json.loads(raw_body.decode("utf-8"))
        if not isinstance(envelope, dict) or envelope.get("v") != PROTOCOL_VERSION:
            raise CryptoError("Unsupported envelope version")
        nonce_b64 = envelope["n"]
        enc_key = _b64d(envelope["k"])
        nonce = _b64d(nonce_b64)
        ciphertext = _b64d(envelope["c"])
        signature = _b64d(envelope["s"])
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError(f"Malformed envelope: {exc}") from exc

    sign_input = SIGN_DOMAIN + enc_key + nonce + ciphertext
    try:
        bundle.peer_public_key.verify(
            signature,
            sign_input,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise CryptoError("Invalid RSA signature") from exc

    try:
        aes_key = bundle.private_key.decrypt(
            enc_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, SIGN_DOMAIN)
        payload = json.loads(plaintext.decode("utf-8"))
        if not isinstance(payload, dict):
            raise CryptoError("Payload must be a JSON object")
        return payload, nonce_b64
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError(f"Decryption failed: {exc}") from exc
