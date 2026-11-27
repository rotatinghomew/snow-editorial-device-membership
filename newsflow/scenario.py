"""把 data/observations.jsonl 的合成来件装配成可运行的演练环境。

夹具里的设备标签（cert_label）与 fixture_certs.py 生成的 OpenSSL
证书主题对应；本演练不依赖 X.509 链，而由编辑室 CA 在系统内直接
签发设备凭证，密钥全部在本机合成。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .archive import Archive
from .editor import EditorClient
from .identity import DeviceIdentity, IdentityRegistry, Studio
from .relay import Relay
from .roster import RosterBuilder

DATA_ROOT = Path(__file__).resolve().parent.parent / "data"


def load_observations(path: str | Path | None = None) -> list[dict]:
    path = Path(path) if path else DATA_ROOT / "observations.jsonl"
    import json
    with Path(path).open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


@dataclass
class Scenario:
    records: list[dict]
    studios: dict
    registry: IdentityRegistry
    relay: Relay
    archive: Archive
    devices: dict = field(default_factory=dict)          # device_id -> DeviceIdentity
    clients: dict = field(default_factory=dict)          # device_id -> EditorClient
    builder: RosterBuilder | None = None
    vault_root: Path | None = None

    def roster_at(self, at: int):
        assert self.builder is not None
        return self.builder.snapshot(at)

    def manuscript_texts(self, record_id: str) -> dict:
        record = next(r for r in self.records
                      if r["record_id"] == record_id and r["kind"] == "manuscript")
        return dict(record["payload"]["parts"])

    def manuscript_payload(self, record_id: str) -> dict:
        return next(r for r in self.records
                    if r["record_id"] == record_id and r["kind"] == "manuscript"
                    )["payload"]


def build_scenario(vault_root: str | Path | None = None,
                   records: list[dict] | None = None) -> Scenario:
    records = records if records is not None else load_observations()
    vault_root = Path(vault_root) if vault_root else None
    builder = RosterBuilder.from_observations(records)

    # 1) 编辑室 CA（hall-edit / west-edit 是夹具里的 issuer 名）
    studio_ids = sorted({r["payload"]["issuer"] for r in records
                         if r["kind"] == "device"})
    studios = {sid: Studio.create(sid) for sid in studio_ids}
    registry = IdentityRegistry()
    for studio in studios.values():
        registry.register_studio(studio.public())

    # 2) 人员账号证明（每个编辑室为自己的人证明账号）
    persons: dict[str, str] = {}
    for record in records:
        if record["kind"] != "device":
            continue
        payload = record["payload"]
        persons.setdefault(payload["subject"], payload["issuer"])
    for person, studio_id in persons.items():
        registry.register_person(
            studios[studio_id].attest_person(person, 0, 400))

    # 3) 设备凭证：加密身份与使用人独立登记，但由 CA 绑定
    devices: dict[str, DeviceIdentity] = {}
    for record in records:
        if record["kind"] != "device":
            continue
        payload = record["payload"]
        studio = studios[payload["issuer"]]
        identity = studio.issue_device(
            device_id=payload["device"],
            subject_person=payload["subject"],
            valid_from=payload["from"],
            valid_until=payload["until"],
            cert_label=payload["cert_label"],
        )
        devices[identity.device_id] = identity
        registry.register_device(identity.credential)

    relay = Relay(registry)
    archive = Archive(registry, relay)
    scenario = Scenario(
        records=records, studios=studios, registry=registry, relay=relay,
        archive=archive, devices=devices, builder=builder,
        vault_root=vault_root,
    )

    # 4) 每台设备一个本地稿库目录
    if vault_root is not None:
        vault_root = Path(vault_root)
        vault_root.mkdir(parents=True, exist_ok=True)
        for device_id, identity in devices.items():
            scenario.clients[device_id] = EditorClient(
                identity, vault_root / device_id)
    return scenario
