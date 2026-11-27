"""中转端：只交接封装对象，不接触正文与任何解密私有材料。

中转端能看到的只有信封 ID、收件设备标识和密文字节；它报的
「传输成功」只是送达事实，不构成已为合法设备解密的依据。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .envelope import Envelope, HistorySupplement
from .identity import IdentityRegistry


@dataclass(frozen=True)
class RelayReceipt:
    envelope_ref: str
    recipient_device: str
    state: str
    delivered_at: int

    def to_json(self) -> dict:
        return {
            "envelope_ref": self.envelope_ref,
            "recipient_device": self.recipient_device,
            "state": self.state,
            "delivered_at": self.delivered_at,
        }


class RelayRejection(PermissionError):
    pass


class Relay:
    """内存中的封装对象交接站（可导出只含密文的交接记录）。"""

    def __init__(self, registry: IdentityRegistry) -> None:
        self._registry = registry
        # envelope_id -> 信封（仅密文）
        self._envelopes: dict[str, Envelope] = {}
        self._supplements: dict[str, HistorySupplement] = {}
        # envelope_id -> set(recipient_device)
        self._recipients: dict[str, set[str]] = {}
        self._receipts: list[RelayReceipt] = []
        self._fetches: list[dict] = []

    # ---- 入站 -----------------------------------------------------------

    def accept(self, envelope: Envelope, recipient_devices: list[str],
               now: int) -> list[RelayReceipt]:
        """素材台把封装对象与当次接收范围交给中转端。"""
        for device_id in recipient_devices:
            self._registry.device(device_id)  # 设备须已登记
        self._envelopes[envelope.envelope_id] = envelope
        self._recipients[envelope.envelope_id] = set(recipient_devices)
        receipts = []
        for device_id in recipient_devices:
            receipt = RelayReceipt(
                envelope_ref=envelope.envelope_id,
                recipient_device=device_id,
                state="delivered",
                delivered_at=now,
            )
            self._receipts.append(receipt)
            receipts.append(receipt)
        return receipts

    def accept_supplement(self, supplement: HistorySupplement, now: int) -> RelayReceipt:
        self._supplements[supplement.supplement_id] = supplement
        receipt = RelayReceipt(
            envelope_ref=supplement.supplement_id,
            recipient_device=supplement.manifest["device_id"],
            state="delivered",
            delivered_at=now,
        )
        self._receipts.append(receipt)
        return receipt

    # ---- 出站 -----------------------------------------------------------

    def fetch(self, envelope_id: str, device_id: str, signature: str,
              now: int) -> Envelope:
        """设备凭签名请求取件；中转端核对请求者即收件设备。

        中转端不做任何授权决定，只确认「这台设备是该封装的收件方」，
        并且全程看不到明文。
        """
        message = {"action": "fetch", "envelope_id": envelope_id,
                   "device_id": device_id, "at": now}
        if not self._registry.verify_device_signature(device_id, message, signature):
            raise RelayRejection("取件请求的设备签名核验失败")
        recipients = self._recipients.get(envelope_id)
        if recipients is None or device_id not in recipients:
            raise RelayRejection(f"设备 {device_id} 不是 {envelope_id} 的收件方")
        self._fetches.append({"envelope_id": envelope_id,
                              "device_id": device_id, "at": now})
        return self._envelopes[envelope_id]

    def fetch_supplement(self, supplement_id: str, device_id: str,
                         signature: str, now: int) -> HistorySupplement:
        message = {"action": "fetch-supplement", "supplement_id": supplement_id,
                   "device_id": device_id, "at": now}
        if not self._registry.verify_device_signature(device_id, message, signature):
            raise RelayRejection("补封取件请求的设备签名核验失败")
        supplement = self._supplements.get(supplement_id)
        if supplement is None or supplement.manifest["device_id"] != device_id:
            raise RelayRejection("补封收件方不匹配")
        return supplement

    # ---- 审计与自证 -----------------------------------------------------

    def receipts(self) -> list[RelayReceipt]:
        """交接事实：只有封装对象引用与设备标识。"""
        return list(self._receipts)

    def export_ledger(self, path: str | Path) -> None:
        """导出中转记录。字段中不存在正文或私钥材料。"""
        data = {
            "envelopes": [
                {
                    "envelope_id": envelope.envelope_id,
                    "recipient_devices": sorted(
                        self._recipients[envelope.envelope_id]),
                    "part_ciphertext_digests": [
                        hashlib.sha256(
                            json.dumps(bundle["box"], sort_keys=True).encode()
                        ).hexdigest()
                        for bundle in envelope.parts.values()
                    ],
                    "wrapped_key_count": len(envelope.wrapped_keys),
                }
                for envelope in self._envelopes.values()
            ],
            "receipts": [r.to_json() for r in self._receipts],
            "fetches": list(self._fetches),
        }
        Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2),
                              encoding="utf-8")

    def assert_no_plaintext(self) -> None:
        """自证：中转端持有的全部对象里没有任何稿段明文或私钥材料。"""
        for envelope in self._envelopes.values():
            for bundle in envelope.parts.values():
                if set(bundle) != {"record", "box"}:
                    raise AssertionError("中转端信封结构出现越界字段")
                if "plaintext" in bundle:
                    raise AssertionError("中转端不得保存明文")
        for supplement in self._supplements.values():
            for item in supplement.wrapped_keys:
                if set(item) != {"device_id", "ephemeral_public", "wrapped",
                                  "nonce", "context"}:
                    raise AssertionError("补封结构出现越界字段")
