"""编辑电脑端：本地稿库、离线草稿、交稿、同步领稿与续编。

本地稿库只增不删：名单收紧只影响领取新稿和交稿受理，不会把已经
取到的稿件从电脑上抹掉。草稿区分三种状态：

- local-draft：离线或尚未受理的本地草稿；
- pending-resubmit：交稿被当前名单驳回，等待换用仍有授权的身份重交；
- accepted：已经由指定编辑室/素材台受理。
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from . import crypto
from .archive import SubmissionReceipt
from .envelope import (
    Envelope,
    HistorySupplement,
    open_envelope,
    open_history_supplement,
)
from .identity import DeviceIdentity
from .roster import Roster

DRAFT = "local-draft"
PENDING = "pending-resubmit"
ACCEPTED = "accepted"


@dataclass
class LocalArticle:
    article: str
    topic: str
    revision: int
    parts: dict
    client_ref: str
    status: str = DRAFT
    last_receipt: dict | None = None

    def to_json(self) -> dict:
        return self.__dict__.copy()


@dataclass
class OpenedCopy:
    article: str
    revision: str
    envelope_id: str
    roster_id: str
    parts: dict
    topic: str = ""
    source: str = "envelope"


class EditorClient:
    def __init__(self, identity: DeviceIdentity, vault_dir: str | Path) -> None:
        self.identity = identity
        self.vault = Path(vault_dir)
        self.vault.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.vault, 0o700)
        except OSError:
            pass
        self._drafts_path = self.vault / "drafts.json"
        self._library_path = self.vault / "library.json"
        self._bundle_path = self.vault / "device_bundle.json"
        self._drafts: dict[str, LocalArticle] = {}
        self._library: dict[str, OpenedCopy] = {}
        self._load()
        if not self._bundle_path.exists():
            self._bundle_path.write_text(
                json.dumps(identity.to_bundle(), ensure_ascii=False, indent=2),
                encoding="utf-8")
            os.chmod(self._bundle_path, 0o600)

    @property
    def device_id(self) -> str:
        return self.identity.device_id

    @property
    def person_id(self) -> str:
        return self.identity.credential.subject

    # ---- 持久化（本地文件，不被名单更新删除） ---------------------------

    def _load(self) -> None:
        if self._drafts_path.exists():
            for row in json.loads(self._drafts_path.read_text("utf-8")):
                article = LocalArticle(**row)
                self._drafts[article.client_ref] = article
        if self._library_path.exists():
            for row in json.loads(self._library_path.read_text("utf-8")):
                self._library[row["envelope_id"] + "|" + str(row["revision"])] = \
                    OpenedCopy(**row)

    def _save_drafts(self) -> None:
        self._drafts_path.write_text(
            json.dumps([d.to_json() for d in self._drafts.values()],
                       ensure_ascii=False, indent=2),
            encoding="utf-8")
        os.chmod(self._drafts_path, 0o600)

    def _save_library(self) -> None:
        self._library_path.write_text(
            json.dumps([c.__dict__ for c in self._library.values()],
                       ensure_ascii=False, indent=2),
            encoding="utf-8")
        os.chmod(self._library_path, 0o600)

    # ---- 草稿与续编 -----------------------------------------------------

    def write_draft(self, article: str, topic: str, revision: int,
                    parts: dict[str, str], client_ref: str | None = None
                    ) -> LocalArticle:
        client_ref = client_ref or f"C-{os.urandom(5).hex()}"
        draft = LocalArticle(article=article, topic=topic, revision=revision,
                             parts=dict(parts), client_ref=client_ref)
        self._drafts[client_ref] = draft
        self._save_drafts()
        return draft

    def revise_draft(self, client_ref: str, revision: int,
                     changes: dict[str, str]) -> LocalArticle:
        """在本地草稿或已领取稿件基础上续编。"""
        if client_ref in self._drafts:
            draft = self._drafts[client_ref]
            draft.revision = revision
            draft.parts.update(changes)
            draft.status = DRAFT
            draft.last_receipt = None
            self._save_drafts()
            return draft
        raise KeyError(f"本地没有草稿 {client_ref}")

    def continue_from_library(self, article: str, new_revision: int,
                              changes: dict[str, str],
                              client_ref: str | None = None) -> LocalArticle:
        """基于已领取的旧稿续编出新草稿（旧稿保留不动）。"""
        prior = next((c for c in self._library.values()
                      if c.article == article), None)
        if prior is None:
            raise KeyError(f"本地稿库没有 {article}，无法续编")
        parts = dict(prior.parts)
        parts.update(changes)
        return self.write_draft(article, prior.topic, new_revision, parts,
                                client_ref)

    def list_drafts(self) -> list[LocalArticle]:
        return list(self._drafts.values())

    def library(self) -> list[OpenedCopy]:
        return list(self._library.values())

    # ---- 交稿 -----------------------------------------------------------

    def build_submission(self, draft: LocalArticle) -> tuple[dict, str]:
        request = {
            "person": self.person_id,
            "device_id": self.device_id,
            "article": draft.article,
            "claimed_revision": draft.revision,
            "topic": draft.topic,
            "client_ref": draft.client_ref,
            "parts": draft.parts,
        }
        return request, crypto.sign(self.identity.signing_private, request)

    def handle_receipt(self, draft: LocalArticle,
                       receipt: SubmissionReceipt) -> LocalArticle:
        """根据受理结果更新草稿状态；本地草稿始终保留。"""
        draft.last_receipt = {
            "accepted": receipt.accepted,
            "reason": receipt.reason,
            "record_id": receipt.record_id,
        }
        draft.status = ACCEPTED if receipt.accepted else PENDING
        self._save_drafts()
        return draft

    def resubmit_as(self, old_ref: str, new_identity: "EditorClient",
                    revision: int | None = None) -> LocalArticle:
        """用另一台仍有授权的设备身份重新交同一份草稿。"""
        old = self._drafts[old_ref]
        if old.status == ACCEPTED:
            raise ValueError("已受理稿件不需要重交")
        return new_identity.write_draft(
            old.article, old.topic, revision or old.revision,
            dict(old.parts), client_ref=f"C-{os.urandom(5).hex()}")

    # ---- 领稿 -----------------------------------------------------------

    def fetch_envelope(self, relay, envelope_id: str, now: int) -> Envelope:
        message = {"action": "fetch", "envelope_id": envelope_id,
                   "device_id": self.device_id, "at": now}
        signature = crypto.sign(self.identity.signing_private, message)
        return relay.fetch(envelope_id, self.device_id, signature, now)

    def open(self, envelope: Envelope, registry, archive_public_key,
             roster: Roster) -> OpenedCopy:
        parts = open_envelope(envelope, self.identity, registry,
                              archive_public_key, roster)
        copy = OpenedCopy(
            article=envelope.manifest["article"],
            revision=envelope.manifest["revision"],
            envelope_id=envelope.envelope_id,
            roster_id=envelope.manifest["roster_id"],
            parts=parts,
            topic=envelope.manifest["topic"],
        )
        self._library[f"{envelope.envelope_id}|{copy.revision}"] = copy
        self._save_library()
        return copy

    def fetch_and_open_history(self, relay, supplement_id: str,
                               original: Envelope, registry,
                               archive_public_key, roster: Roster,
                               now: int) -> OpenedCopy:
        message = {"action": "fetch-supplement", "supplement_id": supplement_id,
                   "device_id": self.device_id, "at": now}
        signature = crypto.sign(self.identity.signing_private, message)
        supplement_raw = relay.fetch_supplement(
            supplement_id, self.device_id, signature, now)
        supplement = supplement_raw if isinstance(
            supplement_raw, HistorySupplement) \
            else HistorySupplement.from_json(supplement_raw)
        parts = open_history_supplement(
            supplement, original, self.identity, registry,
            archive_public_key, roster)
        copy = OpenedCopy(
            article=supplement.article,
            revision=f"r{supplement.revision}@hist",
            envelope_id=supplement.supplement_id,
            roster_id=supplement.roster_id,
            parts=parts,
            source="history-supplement",
        )
        key = f"{supplement.supplement_id}|{copy.revision}"
        self._library[key] = copy
        self._save_library()
        return copy
