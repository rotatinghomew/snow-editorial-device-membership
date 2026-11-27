"""本地可核验的密码原语（EC P-256 + AES-256-GCM + HKDF + ECDSA）。"""
from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDH,
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canonical import b64d, b64e, canonical

CURVE = ec.SECP256R1()


def generate_private_key() -> EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def public_pem(public_key: EllipticCurvePublicKey) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def private_pem(private_key: EllipticCurvePrivateKey) -> str:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def load_public_pem(text: str) -> EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(text.encode("ascii"))
    assert isinstance(key, EllipticCurvePublicKey)
    return key


def load_private_pem(text: str) -> EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(text.encode("ascii"), password=None)
    assert isinstance(key, EllipticCurvePrivateKey)
    return key


def sign(private_key: EllipticCurvePrivateKey, obj: object) -> str:
    """对规范化对象做 ECDSA-SHA256 签名，返回 base64。"""
    der = private_key.sign(canonical(obj), ec.ECDSA(hashes.SHA256()))
    return b64e(der)


def verify(public_key: EllipticCurvePublicKey, obj: object, signature: str) -> bool:
    try:
        public_key.verify(b64d(signature), canonical(obj), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def ecdh_shared(private_key: EllipticCurvePrivateKey,
                peer_public: EllipticCurvePublicKey) -> bytes:
    return private_key.exchange(ECDH(), peer_public)


def _hkdf(shared: bytes, context: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=None, info=context
    ).derive(shared)


def random_dek() -> bytes:
    return os.urandom(32)


def encrypt(dek: bytes, plaintext: str, aad: object) -> dict:
    """AES-256-GCM 加密，AAD 为规范化对象。"""
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), canonical(aad))
    return {"nonce": b64e(nonce), "ciphertext": b64e(ciphertext)}


def decrypt(dek: bytes, box: dict, aad: object) -> str:
    plaintext = AESGCM(dek).decrypt(
        b64d(box["nonce"]), b64d(box["ciphertext"]), canonical(aad)
    )
    return plaintext.decode("utf-8")


@dataclass(frozen=True)
class WrappedKey:
    """面向单个设备的 DEK 封装。"""

    device_id: str
    ephemeral_public: str          # 临时 ECDH 公钥（PEM）
    wrapped: str                   # base64(密钥密文)
    nonce: str
    context: object                # 参与 KDF 与 AAD 的上下文

    def to_json(self) -> dict:
        return {
            "device_id": self.device_id,
            "ephemeral_public": self.ephemeral_public,
            "wrapped": self.wrapped,
            "nonce": self.nonce,
            "context": self.context,
        }

    @classmethod
    def from_json(cls, data: dict) -> "WrappedKey":
        return cls(
            device_id=data["device_id"],
            ephemeral_public=data["ephemeral_public"],
            wrapped=data["wrapped"],
            nonce=data["nonce"],
            context=data["context"],
        )


def wrap_dek(dek: bytes, recipient_public: EllipticCurvePublicKey,
             device_id: str, context: object) -> WrappedKey:
    """用一次性 ECDH + HKDF 派生 KEK，GCM 封装 DEK。"""
    ephemeral = generate_private_key()
    shared = ecdh_shared(ephemeral, recipient_public)
    kek = _hkdf(shared, canonical(context))
    nonce = os.urandom(12)
    wrapped = AESGCM(kek).encrypt(nonce, dek, canonical(context))
    return WrappedKey(
        device_id=device_id,
        ephemeral_public=public_pem(ephemeral.public_key()),
        wrapped=b64e(wrapped),
        nonce=b64e(nonce),
        context=context,
    )


def unwrap_dek(device_private: EllipticCurvePrivateKey, item: WrappedKey) -> bytes:
    ephemeral_public = load_public_pem(item.ephemeral_public)
    shared = ecdh_shared(device_private, ephemeral_public)
    kek = _hkdf(shared, canonical(item.context))
    return AESGCM(kek).decrypt(b64d(item.nonce), b64d(item.wrapped),
                               canonical(item.context))
