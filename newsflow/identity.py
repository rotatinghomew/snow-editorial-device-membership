"""编辑室身份体系：编辑室 CA、设备凭证与人员账号证明。

设计要点：

- 每个编辑室持有一个根 CA（仅演练用合成密钥），为自己的人员账号和设备背书；
- 设备的加密身份（ECDH 公钥）与签名身份各自独立生成，再由编辑室 CA
  绑定到「设备—使用人—有效期」，设备加密身份不随使用人变化而更换；
- 人员离开素材组或设备退役由名单（roster）表达，凭证本身可核对。
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable

from . import crypto
from .canonical import canonical, digest
from .crypto import (
    EllipticCurvePrivateKey,
    load_private_pem,
    load_public_pem,
    private_pem,
    public_pem,
    sign,
    verify,
)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{os.urandom(6).hex()}"


@dataclass(frozen=True)
class StudioPublic:
    """可对外分发的编辑室公开身份。"""

    studio_id: str
    ca_public_pem: str

    def ca_public(self):
        return load_public_pem(self.ca_public_pem)


@dataclass
class Studio:
    """编辑室（含私有 CA 密钥，仅演练环境）。"""

    studio_id: str
    ca_private: EllipticCurvePrivateKey

    @classmethod
    def create(cls, studio_id: str) -> "Studio":
        return cls(studio_id, crypto.generate_private_key())

    def public(self) -> StudioPublic:
        return StudioPublic(self.studio_id, public_pem(self.ca_private.public_key()))

    def attest_person(self, person_id: str, valid_from: int,
                      valid_until: int) -> "PersonCredential":
        document = {
            "attestation_id": _new_id("att"),
            "studio_id": self.studio_id,
            "person_id": person_id,
            "from": valid_from,
            "until": valid_until,
        }
        return PersonCredential(document, sign(self.ca_private, document))

    def issue_device(self, device_id: str, subject_person: str,
                     valid_from: int, valid_until: int,
                     cert_label: str | None = None) -> "DeviceIdentity":
        signing_key = crypto.generate_private_key()
        encryption_key = crypto.generate_private_key()
        document = {
            "credential_id": _new_id("dev"),
            "studio_id": self.studio_id,
            "device_id": device_id,
            "subject": subject_person,
            "cert_label": cert_label or device_id,
            "signing_public": public_pem(signing_key.public_key()),
            "encryption_public": public_pem(encryption_key.public_key()),
            "from": valid_from,
            "until": valid_until,
        }
        credential = DeviceCredential(document, sign(self.ca_private, document))
        return DeviceIdentity(
            credential=credential,
            signing_private=signing_key,
            encryption_private=encryption_key,
        )


@dataclass(frozen=True)
class PersonCredential:
    document: dict
    signature: str

    def to_json(self) -> dict:
        return {"document": self.document, "signature": self.signature}

    @classmethod
    def from_json(cls, data: dict) -> "PersonCredential":
        return cls(data["document"], data["signature"])

    @property
    def person_id(self) -> str:
        return self.document["person_id"]


@dataclass(frozen=True)
class DeviceCredential:
    """CA 签名的设备持有证明（公开材料）。"""

    document: dict
    signature: str

    def to_json(self) -> dict:
        return {"document": self.document, "signature": self.signature}

    @classmethod
    def from_json(cls, data: dict) -> "DeviceCredential":
        return cls(data["document"], data["signature"])

    @property
    def device_id(self) -> str:
        return self.document["device_id"]

    @property
    def subject(self) -> str:
        return self.document["subject"]

    @property
    def studio_id(self) -> str:
        return self.document["studio_id"]

    def signing_public(self):
        return load_public_pem(self.document["signing_public"])

    def encryption_public(self):
        return load_public_pem(self.document["encryption_public"])


@dataclass
class DeviceIdentity:
    """编辑电脑持有的完整设备身份（含私有材料）。"""

    credential: DeviceCredential
    signing_private: EllipticCurvePrivateKey
    encryption_private: EllipticCurvePrivateKey

    @property
    def device_id(self) -> str:
        return self.credential.device_id

    def to_bundle(self) -> dict:
        return {
            "credential": self.credential.to_json(),
            "signing_private": private_pem(self.signing_private),
            "encryption_private": private_pem(self.encryption_private),
        }

    @classmethod
    def from_bundle(cls, data: dict) -> "DeviceIdentity":
        return cls(
            credential=DeviceCredential.from_json(data["credential"]),
            signing_private=load_private_pem(data["signing_private"]),
            encryption_private=load_private_pem(data["encryption_private"]),
        )


class IdentityRegistry:
    """素材台侧保存的各编辑室公开身份与已登记凭证。"""

    def __init__(self) -> None:
        self._studios: dict[str, StudioPublic] = {}
        self._persons: dict[str, PersonCredential] = {}
        self._devices: dict[str, DeviceCredential] = {}

    def register_studio(self, studio: StudioPublic) -> None:
        self._studios[studio.studio_id] = studio

    def register_person(self, credential: PersonCredential) -> None:
        self._verify_studio_signature(credential.document, credential.signature,
                                      credential.document["studio_id"])
        self._persons[credential.person_id] = credential

    def register_device(self, credential: DeviceCredential) -> None:
        doc = credential.document
        self._verify_studio_signature(doc, credential.signature, doc["studio_id"])
        self._devices[doc["device_id"]] = credential

    def _verify_studio_signature(self, document: dict, signature: str,
                                 studio_id: str) -> None:
        studio = self._studios.get(studio_id)
        if studio is None:
            raise ValueError(f"未登记的编辑室：{studio_id}")
        if not verify(studio.ca_public(), document, signature):
            raise ValueError("编辑室 CA 签名核验失败")

    def device(self, device_id: str) -> DeviceCredential:
        if device_id not in self._devices:
            raise KeyError(f"未登记设备：{device_id}")
        return self._devices[device_id]

    def person_known(self, person_id: str) -> bool:
        return person_id in self._persons

    def check_device_credential(self, device_id: str, at: int) -> DeviceCredential:
        """核对设备凭证签名与有效期。"""
        credential = self.device(device_id)
        doc = credential.document
        if not (doc["from"] <= at < doc["until"]):
            raise PermissionError(f"设备 {device_id} 凭证在 {at} 时刻不在有效期内")
        return credential

    def verify_device_signature(self, device_id: str, message: object,
                                signature: str) -> bool:
        return verify(self.device(device_id).signing_public(), message, signature)

    def device_encryption_public(self, device_id: str):
        return self.device(device_id).encryption_public()

    def all_devices(self) -> Iterable[DeviceCredential]:
        return self._devices.values()

    def devices_for_person(self, person_id: str) -> list[str]:
        return [d.device_id for d in self._devices.values()
                if d.subject == person_id]

    def fingerprint(self) -> str:
        """已登记身份事实的摘要，便于台账引用。"""
        return digest({
            "studios": sorted(self._studios),
            "persons": sorted(self._persons),
            "devices": sorted(self._devices),
        })


def assert_owned_by(credential: DeviceCredential, person_id: str) -> None:
    """设备凭证上的使用人必须与声称的人员一致。"""
    if credential.subject != person_id:
        raise PermissionError(
            f"设备 {credential.device_id} 登记使用人是 {credential.subject}，"
            f"不是 {person_id}"
        )


def canonical_identity_bundle(identity: DeviceIdentity) -> bytes:
    return canonical(identity.credential.to_json())
