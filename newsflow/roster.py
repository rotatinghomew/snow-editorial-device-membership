"""授权名单：从合作方来件构建可核对的人员、设备与稿段授权。

名单是纯数据视图：它不持有任何私钥，只表达「谁、凭哪台设备、在什么
时间、对哪篇稿件的哪些稿段持有授权」。信封与受理逻辑全部以名单快照
为准，快照带有规范摘要，可被接收端核对。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .canonical import canonical, digest

AUTHOR_ROLES = ("author", "co-author")
REVIEW_ROLE = "review"
SUBMITTABLE_ROLES = AUTHOR_ROLES + (REVIEW_ROLE,)


@dataclass(frozen=True)
class Topic:
    topic: str
    contributors: tuple[str, ...]
    separate_parts: tuple[str, ...]
    joint_parts: tuple[str, ...]


@dataclass(frozen=True)
class DeviceState:
    device_id: str
    studio_id: str
    subject: str
    valid_from: int
    valid_until: int
    observed: int


@dataclass(frozen=True)
class DeviceChange:
    device_id: str
    state: str            # offline | retired
    at: int
    observed: int


@dataclass(frozen=True)
class Appointment:
    record_id: str
    topic: str
    person: str
    role: str
    devices: tuple[str, ...]
    observed: int


@dataclass(frozen=True)
class Grant:
    record_id: str
    studio_id: str
    article: str
    revision: int
    parts: tuple[str, ...]
    devices: tuple[str, ...]
    observed: int


@dataclass(frozen=True)
class ManuscriptMeta:
    record_id: str
    article: str
    revision: int
    topic: str
    parts: tuple[str, ...]
    predecessor: str | None
    observed: int


@dataclass(frozen=True)
class HistoryRequest:
    record_id: str
    article: str
    device: str
    parts: tuple[str, ...]
    observed: int


@dataclass(frozen=True)
class HistoryDecision:
    record_id: str
    studio_id: str
    article: str
    device: str
    parts: tuple[str, ...]
    decision: str        # allow | unknown | deny
    observed: int


class RosterError(KeyError):
    pass


class RosterBuilder:
    """逐条吃合作方来件，生成某一时刻的名单快照。"""

    def __init__(self) -> None:
        self.topics: dict[str, Topic] = {}
        self.topic_records: dict[str, str] = {}  # 来件记录 ID -> topic 名
        self.devices: dict[str, DeviceState] = {}
        self.changes: list[DeviceChange] = []
        self.appointments: list[Appointment] = []
        self.grants: list[Grant] = []
        self.manuscripts: dict[str, ManuscriptMeta] = {}
        self.history_requests: list[HistoryRequest] = []
        self.history_decisions: list[HistoryDecision] = []

    def ingest(self, record: dict) -> None:
        payload = record["payload"]
        kind = record["kind"]
        observed = record["observed"]
        if kind == "topic":
            self.topics[payload["topic"]] = Topic(
                topic=payload["topic"],
                contributors=tuple(payload["contributors"]),
                separate_parts=tuple(payload["separate_parts"]),
                joint_parts=tuple(payload["joint_parts"]),
            )
            self.topic_records[record["record_id"]] = payload["topic"]
        elif kind == "device":
            self.devices[payload["device"]] = DeviceState(
                device_id=payload["device"],
                studio_id=payload["issuer"],
                subject=payload["subject"],
                valid_from=payload["from"],
                valid_until=payload["until"],
                observed=observed,
            )
        elif kind == "device-change":
            self.changes.append(DeviceChange(
                device_id=payload["device"] if "device" in payload
                else record["relates_to"][0],
                state=payload["state"],
                at=payload["at"],
                observed=observed,
            ))
        elif kind == "appointment":
            self.appointments.append(Appointment(
                record_id=record["record_id"],
                topic=self.topic_records.get(record["relates_to"][0],
                                             record["relates_to"][0]),
                person=payload["person"],
                role=payload["role"],
                devices=tuple(payload["devices"]),
                observed=observed,
            ))
        elif kind == "manuscript":
            predecessor = next(
                (ref for ref in record["relates_to"]
                 if ref in self.manuscripts
                 and self.manuscripts[ref].article == payload["article"]),
                None,
            )
            topic_ref = next(
                (ref for ref in record["relates_to"]
                 if ref in self.topic_records), None)
            if topic_ref is not None:
                topic = self.topic_records[topic_ref]
            elif predecessor is not None:
                topic = self.manuscripts[predecessor].topic
            else:
                topic = record["relates_to"][0]
            self.manuscripts[record["record_id"]] = ManuscriptMeta(
                record_id=record["record_id"],
                article=payload["article"],
                revision=payload["revision"],
                topic=topic,
                parts=tuple(payload["parts"].keys()),
                predecessor=predecessor,
                observed=observed,
            )
        elif kind in ("grant", "history-grant"):
            if kind == "grant":
                manuscript_ref = record["relates_to"][0]
                meta = self.manuscripts[manuscript_ref]
                self.grants.append(Grant(
                    record_id=record["record_id"],
                    studio_id=record["source"],
                    article=meta.article,
                    revision=meta.revision,
                    parts=tuple(payload["parts"]),
                    devices=tuple(d for d in record["relates_to"][1:]),
                    observed=observed,
                ))
            else:
                request = next(
                    (r for r in self.history_requests
                     if r.record_id == record["relates_to"][0]),
                    None,
                )
                article = request.article if request else payload.get("article", "")
                self.history_decisions.append(HistoryDecision(
                    record_id=record["record_id"],
                    studio_id=record["source"],
                    article=article,
                    device=payload["device"],
                    parts=tuple(payload["parts"]),
                    decision=payload["decision"],
                    observed=observed,
                ))
        elif kind == "history-request":
            article = self.manuscripts[record["relates_to"][0]].article
            self.history_requests.append(HistoryRequest(
                record_id=record["record_id"],
                article=article,
                device=payload["device"],
                parts=tuple(payload["parts"]),
                observed=observed,
            ))
        # delivery / opened / submit 不属于授权名单，由其他模块处理

    @classmethod
    def from_observations(cls, records: Iterable[dict]) -> "RosterBuilder":
        builder = cls()
        for record in records:
            builder.ingest(record)
        return builder

    def register_manuscript(self, record_id: str, article: str, revision: int,
                            topic: str, parts: Iterable[str], observed: int,
                            predecessor: str | None = None) -> None:
        """登记一篇合成稿件（演练扩展或测试用）。"""
        self.manuscripts[record_id] = ManuscriptMeta(
            record_id=record_id, article=article, revision=revision,
            topic=topic, parts=tuple(parts), predecessor=predecessor,
            observed=observed)

    def register_grant(self, record_id: str, studio_id: str, article: str,
                       revision: int, parts: Iterable[str],
                       devices: Iterable[str], observed: int) -> None:
        """登记一条供稿许可（演练扩展或测试用）。"""
        self.grants.append(Grant(
            record_id=record_id, studio_id=studio_id, article=article,
            revision=revision, parts=tuple(parts), devices=tuple(devices),
            observed=observed))

    def snapshot(self, at: int) -> "Roster":
        return Roster(self, at)


@dataclass
class Roster:
    builder: RosterBuilder
    at: int
    _id: str | None = field(default=None, compare=False)

    # ---- 基础查询 -------------------------------------------------------

    @property
    def roster_id(self) -> str:
        if self._id is None:
            self._id = digest(self._facts())
        return self._id

    def _facts(self) -> dict:
        return {
            "at": self.at,
            "topics": [t.__dict__ for t in self.builder.topics.values()],
            "devices": [d.__dict__ for d in self.builder.devices.values()],
            "changes": [c.__dict__ for c in self._changes_by_at()],
            "appointments": [a.__dict__ for a in self.builder.appointments
                             if a.observed <= self.at],
            "grants": [g.__dict__ for g in self.builder.grants
                       if g.observed <= self.at],
            "manuscripts": [m.__dict__ for m in self.builder.manuscripts.values()
                            if m.observed <= self.at],
            "history_requests": [r.__dict__ for r in self.builder.history_requests
                                 if r.observed <= self.at],
            "history_decisions": [d.__dict__ for d in self.builder.history_decisions
                                  if d.observed <= self.at],
        }

    def _changes_by_at(self) -> list[DeviceChange]:
        return [c for c in self.builder.changes if c.at <= self.at]

    def topic(self, topic: str) -> Topic:
        try:
            return self.builder.topics[topic]
        except KeyError:
            raise RosterError(f"未登记专题：{topic}")

    def manuscript(self, article: str, revision: int) -> ManuscriptMeta:
        for meta in self.builder.manuscripts.values():
            if meta.article == article and meta.revision == revision \
                    and meta.observed <= self.at:
                return meta
        raise RosterError(f"名单中没有稿件 {article} 修订 {revision}")

    def device_state(self, device_id: str) -> DeviceState:
        if device_id not in self.builder.devices:
            raise RosterError(f"未登记设备：{device_id}")
        return self.builder.devices[device_id]

    def device_status(self, device_id: str) -> str:
        """返回 active / offline / retired / expired。"""
        state = self.device_state(device_id)
        latest = "active"
        for change in self._changes_by_at():
            if change.device_id == device_id:
                latest = change.state
        if latest == "active" and not (state.valid_from <= self.at < state.valid_until):
            return "expired"
        return latest

    def is_active(self, device_id: str) -> bool:
        """退役、过期都不再获准；离线只是暂时不可达，授权仍在。"""
        return self.device_status(device_id) in ("active", "offline")

    def active_appointments(self, person: str) -> list[Appointment]:
        return [a for a in self.builder.appointments
                if a.observed <= self.at and a.person == person]

    def appointment_for(self, person: str, topic: str) -> Appointment | None:
        matches = [a for a in self.active_appointments(person)
                   if a.topic == topic]
        return matches[-1] if matches else None

    # ---- 交稿授权 -------------------------------------------------------

    def submission_authorization(self, person: str, device_id: str,
                                 topic: str) -> tuple[bool, str]:
        """判断当前名单下该人员能否凭该设备向专题交稿。"""
        appointment = self.appointment_for(person, topic)
        if appointment is None:
            return False, f"{person} 当前不受派于专题 {topic}"
        if appointment.role not in SUBMITTABLE_ROLES:
            return False, f"角色 {appointment.role} 不允许交稿"
        if device_id not in appointment.devices:
            return False, (f"设备 {device_id} 不在 {person} 于专题 {topic} "
                           f"的登记设备 {list(appointment.devices)} 中")
        status = self.device_status(device_id)
        if status in ("retired", "expired"):
            return False, f"设备 {device_id} 已{ '退役' if status == 'retired' else '过有效期'}"
        state = self.device_state(device_id)
        if state.subject != person:
            return False, (f"设备 {device_id} 登记使用人为 {state.subject}，"
                           f"与交稿人 {person} 不符")
        return True, appointment.role

    # ---- 稿段归属与接收范围 ---------------------------------------------

    def part_owners(self, topic: str, part: str) -> tuple[str, ...]:
        """判断稿段由哪一方维护发布允许。联合稿段属于全部供稿编辑室。"""
        topic_info = self.topic(topic)
        if part in topic_info.joint_parts:
            return tuple(topic_info.contributors)
        # 优先用已出现的 grant 来源推断，其次按命名前缀
        owners = {g.studio_id for g in self.builder.grants
                  if part in g.parts and g.observed <= self.at}
        if owners:
            return tuple(sorted(owners))
        for studio in topic_info.contributors:
            prefix = studio.split("-")[-1] + "-"
            if part.startswith(prefix):
                return (studio,)
        raise RosterError(f"无法判断稿段 {part} 的归属编辑室")

    def _grants_for(self, article: str, revision: int) -> list[Grant]:
        return [g for g in self.builder.grants
                if g.article == article and g.revision == revision
                and g.observed <= self.at]

    def plan_recipients(self, article: str, revision: int) -> "RecipientPlan":
        """按当次名单计算每台设备对每个稿段的获准情况与缺件单。"""
        meta = self.manuscript(article, revision)
        grants = self._grants_for(article, revision)
        per_part: dict[str, dict[str, dict]] = {}
        for part in meta.parts:
            owners = self.part_owners(meta.topic, part)
            per_device: dict[str, dict] = {}
            candidate_devices = {d for g in grants for d in g.devices}
            for device_id in sorted(candidate_devices):
                missing: list[str] = []
                for owner in owners:
                    covered = any(
                        g.studio_id == owner and part in g.parts
                        and device_id in g.devices
                        for g in grants
                    )
                    if not covered:
                        missing.append(owner)
                if not missing and self.is_active(device_id):
                    per_device[device_id] = {"allowed": True, "missing": []}
                else:
                    reason = ("设备已停止，排除出接收范围"
                              if not missing and not self.is_active(device_id)
                              else "等待 " + "、".join(missing) + " 的发布允许")
                    per_device[device_id] = {
                        "allowed": False,
                        "missing": missing,
                        "reason": reason,
                    }
            per_part[part] = per_device
        return RecipientPlan(article=article, revision=revision,
                             topic=meta.topic, roster_id=self.roster_id,
                             per_part=per_part)

    # ---- 历史稿授权 -----------------------------------------------------

    def history_authorization(self, article: str, device_id: str,
                              parts: Iterable[str]) -> dict[str, dict]:
        """历史读取必须由有权确认历史授权的一侧显式决定。

        只有全部归属编辑室都给出 allow 才放行；unknown/deny/缺失都算未获准，
        并指出卡在哪一方。新设备没有任何历史决定时不会自动取得读取权。
        """
        result: dict[str, dict] = {}
        decisions = [d for d in self.builder.history_decisions
                     if d.article == article and d.device == device_id
                     and d.observed <= self.at]
        for part in parts:
            owners = self.part_owners(
                self._topic_of_article(article), part)
            missing: list[str] = []
            denied_by: list[str] = []
            for owner in owners:
                latest = [d for d in decisions
                          if d.studio_id == owner and part in d.parts]
                if not latest:
                    missing.append(owner)
                elif latest[-1].decision != "allow":
                    denied_by.append(f"{owner}({latest[-1].decision})")
            allowed = not missing and not denied_by and self.is_active(device_id)
            result[part] = {
                "allowed": allowed,
                "missing": missing,
                "denied_by": denied_by,
            }
        return result

    def _topic_of_article(self, article: str) -> str:
        for meta in self.builder.manuscripts.values():
            if meta.article == article:
                return meta.topic
        raise RosterError(f"未知稿件：{article}")


@dataclass(frozen=True)
class RecipientPlan:
    """一次发布的接收设备范围（逐稿段、逐设备）。"""

    article: str
    revision: int
    topic: str
    roster_id: str
    per_part: dict[str, dict[str, dict]]

    def allowed_devices(self, part: str) -> list[str]:
        return [d for d, row in self.per_part[part].items() if row["allowed"]]

    def all_devices(self) -> list[str]:
        devices = {d for rows in self.per_part.values() for d in rows}
        return sorted(devices)

    def parts_for_device(self, device_id: str) -> tuple[list[str], list[dict]]:
        allowed = [part for part, rows in self.per_part.items()
                   if rows.get(device_id, {}).get("allowed")]
        shortage = [
            {"part": part, **rows[device_id]}
            for part, rows in self.per_part.items()
            if device_id in rows and not rows[device_id]["allowed"]
        ]
        return allowed, shortage

    def to_json(self) -> dict:
        return {
            "article": self.article,
            "revision": self.revision,
            "topic": self.topic,
            "roster_id": self.roster_id,
            "per_part": self.per_part,
        }

    def canonical_facts(self) -> bytes:
        return canonical(self.to_json())
