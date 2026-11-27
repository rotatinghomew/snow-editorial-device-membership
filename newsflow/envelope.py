"""发布信封：稿件正文的混合加密封装与核验。

信封结构（公开可见，但正文与 DEK 均为密文）：

- manifest：稿件标识、版本、稿段明文摘要、当次接收范围与名单快照，
  由素材台签名，回答「哪台获准设备、依据哪份名单、对应哪个稿件版本」；
- parts：每个稿段独立 DEK 的 AES-GCM 密文；
- wrapped_keys：逐设备的 DEK 封装，只有设备自己的 ECDH 私钥能解封。

中转端只能转发整个信封，无法取得正文或任何私有解密材料。
DEK 明文只保存在素材台的发布台账（archive.PublishLedger）中，
历史补封从台账取 DEK，绝不重发旧正文。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from . import crypto
from .canonical import digest
from .identity import DeviceIdentity, IdentityRegistry
from .roster import RecipientPlan, Roster


@dataclass(frozen=True)
class Envelope:
    envelope_id: str
    manifest: dict
    manifest_signature: str
    parts: dict
    wrapped_keys: list[dict]

    def to_json(self) -> dict:
        return {
            "envelope_id": self.envelope_id,
            "manifest": self.manifest,
            "manifest_signature": self.manifest_signature,
            "parts": self.parts,
            "wrapped_keys": self.wrapped_keys,
        }

    @classmethod
    def from_json(cls, data: dict) -> "Envelope":
        return cls(
            envelope_id=data["envelope_id"],
            manifest=data["manifest"],
            manifest_signature=data["manifest_signature"],
            parts=data["parts"],
            wrapped_keys=data["wrapped_keys"],
        )


class EnvelopeError(PermissionError):
    pass


def build_envelope(envelope_id: str, article: str, revision: int,
                   texts: dict[str, str], plan: RecipientPlan,
                   registry: IdentityRegistry, archive_signing_key,
                   publish_ledger: "PublishLedgerHandle | None" = None,
                   submitted_by: dict | None = None) -> Envelope:
    """素材台按接收计划封装一篇稿件的允许发布稿段。

    publish_ledger 若提供，则把每个稿段的 DEK 登记进去供历史补封使用。
    """
    part_bundles: dict[str, dict] = {}
    wrapped: list[dict] = []
    for part, text in texts.items():
        recipients = plan.allowed_devices(part)
        if not recipients:
            # 没有任何设备同时满足各方允许：该稿段本次不封装
            continue
        dek = crypto.random_dek()
        part_record = {
            "article": article,
            "revision": revision,
            "part": part,
            "plaintext_digest": digest(text),
        }
        part_bundles[part] = {
            "record": part_record,
            "box": crypto.encrypt(dek, text, part_record),
        }
        if publish_ledger is not None:
            publish_ledger.record_dek(envelope_id, article, revision, part, dek)
        for device_id in recipients:
            context = {
                "purpose": "newsflow.dek.v1",
                "envelope_id": envelope_id,
                "article": article,
                "revision": revision,
                "part": part,
                "device_id": device_id,
                "roster_id": plan.roster_id,
                "part_record_digest": digest(part_record),
            }
            public = registry.device_encryption_public(device_id)
            wrapped_key = crypto.wrap_dek(dek, public, device_id, context)
            wrapped.append(wrapped_key.to_json())
    manifest = {
        "envelope_id": envelope_id,
        "article": article,
        "revision": revision,
        "topic": plan.topic,
        "roster_id": plan.roster_id,
        "plan": plan.to_json(),
        "part_records": {p: b["record"] for p, b in part_bundles.items()},
        "submitted_by": submitted_by,
    }
    signature = crypto.sign(archive_signing_key, manifest)
    return Envelope(
        envelope_id=envelope_id,
        manifest=manifest,
        manifest_signature=signature,
        parts=part_bundles,
        wrapped_keys=wrapped,
    )


class PublishLedgerHandle:
    """发布台账接口（实际实现见 archive.PublishLedger）。"""

    def record_dek(self, envelope_id: str, article: str, revision: int,
                   part: str, dek: bytes) -> None:
        raise NotImplementedError


def verify_manifest(envelope: Envelope, archive_public_key) -> dict:
    """核验素材台签名与名单一致性，返回清单。"""
    if not crypto.verify(archive_public_key, envelope.manifest,
                         envelope.manifest_signature):
        raise EnvelopeError("信封清单签名核验失败")
    plan_facts = envelope.manifest["plan"]
    if plan_facts.get("roster_id") != envelope.manifest["roster_id"]:
        raise EnvelopeError("名单快照与清单不一致")
    return envelope.manifest


def open_envelope(envelope: Envelope, device: DeviceIdentity,
                  registry: IdentityRegistry, archive_public_key,
                  roster: Roster) -> dict[str, str]:
    """设备端打开信封：逐段证明身份、解封 DEK、验正文完整性。"""
    verify_manifest(envelope, archive_public_key)
    device_id = device.device_id

    # 凭证本身要在当前时间可核验；退役/过期设备不能取得解密能力，
    # 离线只是暂时不可达，授权仍在，恢复连接后可正常打开已收到的信封
    registry.check_device_credential(device_id, roster.at)
    if roster.device_status(device_id) in ("retired", "expired"):
        raise EnvelopeError(f"设备 {device_id} 已停止，不能取得解密能力")

    by_device: dict[tuple[str, str], dict] = {}
    for item in envelope.wrapped_keys:
        if item["device_id"] == device_id:
            by_device[(item["context"]["part"],
                       item["context"]["part_record_digest"])] = item
    if not by_device:
        raise EnvelopeError(
            f"接收范围不含设备 {device_id}：没有属于它的 DEK 封装"
        )

    opened: dict[str, str] = {}
    for part, bundle in envelope.parts.items():
        record = bundle["record"]
        key_item = by_device.get((part, digest(record)))
        if key_item is None:
            continue  # 该稿段未授权给本设备
        wrapped = crypto.WrappedKey.from_json(key_item)
        # 上下文里的名单必须与当前核验所据名单一致
        if wrapped.context["roster_id"] != envelope.manifest["roster_id"]:
            raise EnvelopeError("DEK 封装所据名单与信封清单不一致")
        dek = crypto.unwrap_dek(device.encryption_private, wrapped)
        text = crypto.decrypt(dek, bundle["box"], record)
        if digest(text) != record["plaintext_digest"]:
            raise EnvelopeError(f"稿段 {part} 正文摘要不匹配")
        opened[part] = text
    return opened


@dataclass(frozen=True)
class HistorySupplement:
    """历史稿补封：不重发旧正文，只把已发布稿段的 DEK 补封给新获准设备。"""

    supplement_id: str
    article: str
    revision: int
    roster_id: str
    grants: dict
    manifest: dict
    manifest_signature: str
    wrapped_keys: list[dict]

    def to_json(self) -> dict:
        return {
            "supplement_id": self.supplement_id,
            "article": self.article,
            "revision": self.revision,
            "roster_id": self.roster_id,
            "grants": self.grants,
            "manifest": self.manifest,
            "manifest_signature": self.manifest_signature,
            "wrapped_keys": self.wrapped_keys,
        }

    @classmethod
    def from_json(cls, data: dict) -> "HistorySupplement":
        return cls(**data)


def build_history_supplement(supplement_id: str, original: Envelope,
                             device_id: str, allowed_parts: Iterable[str],
                             registry: IdentityRegistry, roster: Roster,
                             archive_signing_key,
                             ledger: PublishLedgerHandle) -> HistorySupplement:
    """依据历史授权决定，把旧信封里的既有 DEK 补封给替补设备。"""
    grants = roster.history_authorization(
        original.manifest["article"], device_id, list(allowed_parts))
    actually_allowed = [p for p in allowed_parts if grants[p]["allowed"]]
    if not actually_allowed:
        raise EnvelopeError("没有任何稿段获得历史授权，不能补封")
    registry.check_device_credential(device_id, roster.at)

    wrapped: list[dict] = []
    wrapped_records: list[dict] = []
    for part in actually_allowed:
        record = original.manifest["part_records"][part]
        wrapped_records.append(record)
        context = {
            "purpose": "newsflow.history-dek.v1",
            "supplement_id": supplement_id,
            "article": original.manifest["article"],
            "revision": original.manifest["revision"],
            "part": part,
            "device_id": device_id,
            "roster_id": roster.roster_id,
            "part_record_digest": digest(record),
        }
        dek = ledger.lookup_dek(original.envelope_id, part)
        public = registry.device_encryption_public(device_id)
        wrapped.append(crypto.wrap_dek(dek, public, device_id, context).to_json())
    manifest = {
        "supplement_id": supplement_id,
        "article": original.manifest["article"],
        "revision": original.manifest["revision"],
        "device_id": device_id,
        "roster_id": roster.roster_id,
        "history_grants": {p: grants[p] for p in actually_allowed},
        "part_records": wrapped_records,
        "source_envelope_id": original.envelope_id,
    }
    return HistorySupplement(
        supplement_id=supplement_id,
        article=original.manifest["article"],
        revision=original.manifest["revision"],
        roster_id=roster.roster_id,
        grants={p: grants[p] for p in actually_allowed},
        manifest=manifest,
        manifest_signature=crypto.sign(archive_signing_key, manifest),
        wrapped_keys=wrapped,
    )


def open_history_supplement(supplement: HistorySupplement, original: Envelope,
                            device: DeviceIdentity, registry: IdentityRegistry,
                            archive_public_key, roster: Roster) -> dict[str, str]:
    """替补设备凭历史补封读取旧稿；旧稿正文必须来自原始信封。"""
    if not crypto.verify(archive_public_key, supplement.manifest,
                         supplement.manifest_signature):
        raise EnvelopeError("历史补封签名核验失败")
    if supplement.manifest["source_envelope_id"] != original.envelope_id:
        raise EnvelopeError("补封与原信封不匹配")
    device_id = device.device_id
    registry.check_device_credential(device_id, roster.at)
    if roster.device_status(device_id) in ("retired", "expired"):
        raise EnvelopeError(f"设备 {device_id} 已停止，不能补领历史稿")
    opened: dict[str, str] = {}
    for item in supplement.wrapped_keys:
        if item["device_id"] != device_id:
            continue
        wrapped = crypto.WrappedKey.from_json(item)
        part = wrapped.context["part"]
        dek = crypto.unwrap_dek(device.encryption_private, wrapped)
        bundle = original.parts[part]
        text = crypto.decrypt(dek, bundle["box"], bundle["record"])
        if digest(text) != bundle["record"]["plaintext_digest"]:
            raise EnvelopeError(f"历史稿段 {part} 摘要不匹配")
        opened[part] = text
    if not opened:
        raise EnvelopeError("补封中没有属于本设备的封装")
    return opened
