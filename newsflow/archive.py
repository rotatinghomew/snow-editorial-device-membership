"""素材台：受理交稿、按名单封装发布、管理历史授权与审计台账。"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from . import crypto
from .canonical import digest
from .envelope import (
    Envelope,
    EnvelopeError,
    HistorySupplement,
    build_envelope,
    build_history_supplement,
)
from .identity import IdentityRegistry
from .relay import Relay
from .roster import Roster


class SubmissionError(PermissionError):
    pass


class ContentConflictError(SubmissionError):
    """同一 client_ref 重送却指向另一份内容。"""


@dataclass(frozen=True)
class Submission:
    client_ref: str
    article: str
    claimed_revision: int
    topic: str
    person: str
    device_id: str
    parts: dict
    content_digest: str
    signature: str
    received_at: int
    record_id: str | None = None


@dataclass(frozen=True)
class SubmissionReceipt:
    accepted: bool
    reason: str
    article: str
    revision: int
    client_ref: str
    content_digest: str
    record_id: str | None = None


@dataclass
class PublishLedger:
    """素材台私有台账：保存发布信封对应的 DEK 与领取事实。"""

    # (envelope_id, part) -> dek bytes
    _deks: dict[tuple[str, str], bytes] = field(default_factory=dict)
    # envelope_id -> 领取回执列表
    _claims: list[dict] = field(default_factory=list)

    def record_dek(self, envelope_id: str, article: str, revision: int,
                   part: str, dek: bytes) -> None:
        self._deks[(envelope_id, part)] = dek

    def lookup_dek(self, envelope_id: str, part: str) -> bytes:
        try:
            return self._deks[(envelope_id, part)]
        except KeyError:
            raise EnvelopeError(f"发布台账没有 {envelope_id}/{part} 的 DEK")

    def record_claim(self, envelope_id: str, device_id: str,
                     opened_parts: list[str], roster_id: str, at: int) -> None:
        self._claims.append({
            "envelope_id": envelope_id,
            "device_id": device_id,
            "opened_parts": sorted(opened_parts),
            "roster_id": roster_id,
            "at": at,
        })

    def claims(self) -> list[dict]:
        return list(self._claims)

    def devices_for_envelope(self, envelope_id: str) -> list[dict]:
        return [c for c in self._claims if c["envelope_id"] == envelope_id]


class Archive:
    def __init__(self, registry: IdentityRegistry, relay: Relay) -> None:
        self._registry = registry
        self._relay = relay
        self.signing_key = crypto.generate_private_key()
        self.ledger = PublishLedger()
        self._submissions: dict[str, Submission] = {}
        self._accepted: dict[tuple[str, int], Submission] = {}
        self._envelopes: dict[tuple[str, int], Envelope] = {}
        self._supplements: list[HistorySupplement] = []
        self._next_record = 0

    @property
    def public_key(self):
        return self.signing_key.public_key()

    def _new_record_id(self) -> str:
        self._next_record += 1
        return f"accept-{self._next_record:04d}"

    # ---- 交稿受理 -------------------------------------------------------

    def accept_submission(self, request: dict, signature: str,
                          roster: Roster, now: int) -> SubmissionReceipt:
        """按当前名单受理一次交稿。

        人员/设备/专题的委派与设备登记全部以当前名单快照为准；
        离线期间写的草稿只有在重连时仍持有编辑授权的身份才能办理。
        """
        person = request["person"]
        device_id = request["device_id"]
        article = request["article"]
        claimed_revision = request["claimed_revision"]
        client_ref = request["client_ref"]
        parts = request["parts"]
        topic = request["topic"]
        content_digest = digest({"article": article,
                                 "claimed_revision": claimed_revision,
                                 "parts": parts})

        if not self._registry.person_known(person):
            raise SubmissionError(f"人员 {person} 没有编辑室账号证明")
        credential = self._registry.check_device_credential(device_id, now)
        if not self._registry.verify_device_signature(device_id, request, signature):
            raise SubmissionError("交稿请求的设备签名核验失败")
        if credential.subject != person:
            raise SubmissionError(
                f"设备 {device_id} 登记使用人 {credential.subject} 与交稿人不符")

        # 幂等：同一 client_ref 重送，内容必须逐字节指向同一份
        previous = self._submissions.get(client_ref)
        if previous is not None:
            if previous.content_digest != content_digest:
                raise ContentConflictError(
                    f"client_ref {client_ref} 已指向 {previous.content_digest}，"
                    f"不能改投 {content_digest}")
            return SubmissionReceipt(
                accepted=previous.record_id is not None,
                reason="重复提交，内容一致" if previous.record_id
                else "重复提交仍在受理中",
                article=article, revision=claimed_revision,
                client_ref=client_ref, content_digest=content_digest,
                record_id=previous.record_id,
            )
        self._submissions[client_ref] = Submission(
            client_ref=client_ref, article=article,
            claimed_revision=claimed_revision, topic=topic, person=person,
            device_id=device_id, parts=parts, content_digest=content_digest,
            signature=signature, received_at=now,
        )

        allowed, reason = roster.submission_authorization(person, device_id, topic)
        if not allowed:
            return SubmissionReceipt(
                accepted=False, reason=reason, article=article,
                revision=claimed_revision, client_ref=client_ref,
                content_digest=content_digest)

        # 版本归属：同一 article+revision 只能受理一份内容
        key = (article, claimed_revision)
        if key in self._accepted:
            held = self._accepted[key]
            if held.content_digest == content_digest:
                return SubmissionReceipt(
                    accepted=True, reason="该版本已受理，内容一致",
                    article=article, revision=claimed_revision,
                    client_ref=client_ref, content_digest=content_digest,
                    record_id=held.record_id)
            raise ContentConflictError(
                f"稿件 {article} 修订 {claimed_revision} 已由 "
                f"{held.device_id} 的 {held.client_ref} 受理")

        record_id = self._new_record_id()
        self._submissions[client_ref] = replace(
            self._submissions[client_ref], record_id=record_id)
        self._accepted[key] = self._submissions[client_ref]
        return SubmissionReceipt(
            accepted=True, reason="已由素材台受理", article=article,
            revision=claimed_revision, client_ref=client_ref,
            content_digest=content_digest, record_id=record_id)

    def accepted_submissions(self) -> list[Submission]:
        return list(self._accepted.values())

    # ---- 发布 -----------------------------------------------------------

    def publish(self, article: str, revision: int, texts: dict[str, str],
                roster: Roster, now: int, envelope_id: str | None = None
                ) -> tuple[Envelope, dict]:
        """按当前名单规划接收范围并封装，交给中转端。"""
        plan = roster.plan_recipients(article, revision)
        envelope_id = envelope_id or f"env-{article}-r{revision}"
        held = self._accepted.get((article, revision))
        submitted_by = None
        if held is not None:
            submitted_by = {
                "person": held.person,
                "device_id": held.device_id,
                "client_ref": held.client_ref,
                "content_digest": held.content_digest,
            }
        envelope = build_envelope(
            envelope_id, article, revision, texts, plan,
            self._registry, self.signing_key,
            publish_ledger=self.ledger, submitted_by=submitted_by)
        recipients = sorted({
            item["device_id"] for item in envelope.wrapped_keys
        })
        receipts = self._relay.accept(envelope, recipients, now)
        self._envelopes[(article, revision)] = envelope
        return envelope, {
            "plan": plan.to_json(),
            "relay_receipts": [r.to_json() for r in receipts],
            "sealed_parts": sorted(envelope.parts),
            "withheld_parts": sorted(p for p in texts if p not in envelope.parts),
        }

    def envelope(self, article: str, revision: int) -> Envelope:
        return self._envelopes[(article, revision)]

    # ---- 打开回执与审计 -------------------------------------------------

    def record_opened(self, envelope: Envelope, device_id: str,
                      opened_parts: list[str], roster: Roster, now: int) -> dict:
        """登记真实打开回执（来自编辑端），区别于中转送达。"""
        self.ledger.record_claim(
            envelope.envelope_id, device_id, opened_parts,
            envelope.manifest["roster_id"], now)
        return {
            "envelope_id": envelope.envelope_id,
            "recipient_device": device_id,
            "opened_parts": sorted(opened_parts),
            "roster_id": envelope.manifest["roster_id"],
            "observed_at": now,
        }

    def audit_batch(self, article: str, revision: int) -> dict:
        """主管核查：哪批获准设备领取了什么，以及所据名单。"""
        envelope = self._envelopes[(article, revision)]
        return {
            "article": article,
            "revision": revision,
            "envelope_id": envelope.envelope_id,
            "roster_id": envelope.manifest["roster_id"],
            "planned": envelope.manifest["plan"],
            "claims": self.ledger.devices_for_envelope(envelope.envelope_id),
        }

    # ---- 历史授权补封 ---------------------------------------------------

    def issue_history_supplement(self, original: Envelope, device_id: str,
                                 requested_parts: list[str], roster: Roster,
                                 now: int,
                                 supplement_id: str | None = None
                                 ) -> HistorySupplement:
        supplement_id = supplement_id or (
            f"hist-{original.envelope_id}-{device_id}")
        supplement = build_history_supplement(
            supplement_id, original, device_id, requested_parts,
            self._registry, roster, self.signing_key, self.ledger)
        self._relay.accept_supplement(supplement, now)
        self._supplements.append(supplement)
        return supplement

    def history_status(self, article: str, device_id: str,
                       parts: list[str], roster: Roster) -> dict:
        """供编辑端查询历史稿各段卡在哪一方。"""
        return roster.history_authorization(article, device_id, parts)
