"""端到端演练：加密交稿、设备授权与旧稿接续。

在项目根目录运行：

    python3 demo.py

全程只使用合成公钥、虚构短文与本地编辑端，不接任何真实媒体服务。
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from newsflow.archive import ContentConflictError, SubmissionError
from newsflow.envelope import EnvelopeError
from newsflow.scenario import build_scenario


def line(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def show(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        vault_root = Path(tmp) / "vault"
        scenario = build_scenario(vault_root=vault_root)
        s = scenario
        registry, relay, archive = s.registry, s.relay, s.archive
        clients = s.clients

        line("0. 身份事实：编辑室 CA 为人员与设备背书，加密身份独立登记")
        for credential in registry.all_devices():
            doc = credential.document
            print(f"  {doc['device_id']:<7} 使用人={doc['subject']:<12} "
                  f"编辑室={doc['studio_id']:<10} 有效期=[{doc['from']},{doc['until']})")
        print("  名单初始摘要：", s.roster_at(5).roster_id[:24], "…")

        # ---- 阶段一：初稿发布（rev1，desk-j 仍在岗） --------------------
        line("1. 初稿 preview-11 r1：按当次获准设备范围封装（时刻 24）")
        roster24 = s.roster_at(24)
        texts1 = s.manuscript_texts("draft-11")
        env1, info1 = archive.publish(
            "preview-11", 1, texts1, roster24, 24, envelope_id="R-021")
        print("  封装稿段：", info1["sealed_parts"])
        print("  未满足双方允许而扣发：", info1["withheld_parts"] or "无")
        plan1 = info1["plan"]["per_part"]
        for part, rows in plan1.items():
            print(f"  稿段 {part:<14} 获准设备：",
                  [d for d, r in rows.items() if r["allowed"]],
                  " 缺件：", {d: r.get("missing") for d, r in rows.items()
                              if not r["allowed"]})

        line("2. 编辑端取件、核实来源设备与版本，并产生真实打开回执")
        for device_id in ("desk-j", "desk-w", "desk-h"):
            client = clients[device_id]
            try:
                fetched = client.fetch_envelope(relay, "R-021", 25)
                opened = client.open(fetched, registry, archive.public_key,
                                     roster24)
                archive.record_opened(fetched, device_id,
                                      sorted(opened.parts), roster24, 25)
                print(f"  {device_id} 打开稿段：{sorted(opened.parts)} "
                      f"（信封名单 {opened.roster_id[:12]}…）")
            except PermissionError as exc:
                print(f"  {device_id} 被拒：{exc}")
        print("  注意：中转端只有 delivered 事实，素材台台账以 opened 回执为准")

        # ---- 阶段二：名单收紧 -------------------------------------------
        line("3. desk-j 先离线（38）后退役（46）；名单摘要随之变化")
        print("  t=37 状态：", s.roster_at(37).device_status("desk-j"))
        print("  t=40 状态：", s.roster_at(40).device_status("desk-j"),
              "（离线仍保留授权，可继续在本机工作）")
        print("  t=47 状态：", s.roster_at(47).device_status("desk-j"),
              "（退役后不能取得新解密能力）")
        print("  新名单摘要：", s.roster_at(47).roster_id[:24], "…")

        line("4. 新修订 preview-11 r2：全新 DEK，退役设备不在接收范围（时刻 52）")
        roster52 = s.roster_at(52)
        texts2 = s.manuscript_texts("draft-12")
        env2, info2 = archive.publish(
            "preview-11", 2, texts2, roster52, 52, envelope_id="R-022")
        for part, rows in info2["plan"]["per_part"].items():
            print(f"  稿段 {part:<12} 获准：",
                  [d for d, r in rows.items() if r["allowed"]],
                  " 缺件：", {d: r.get("missing") for d, r in rows.items()
                              if not r["allowed"]})
        try:
            clients["desk-j"].fetch_envelope(relay, "R-022", 53)
        except PermissionError as exc:
            print("  desk-j 取新稿被拒：", exc)
        opened_p = clients["desk-p"].open(
            clients["desk-p"].fetch_envelope(relay, "R-022", 53),
            registry, archive.public_key, roster52)
        print("  desk-p 打开 r2：", sorted(opened_p.parts))

        line("5. 旧信封重发不构成新访问；已取稿件不随名单更新消失")
        try:
            clients["desk-j"].open(env1, registry, archive.public_key,
                                   s.roster_at(64))
        except EnvelopeError as exc:
            print("  desk-j 凭旧信封按新名单取解密能力被拒：", exc)
        print("  desk-j 本地稿库仍保留：",
              [(c.article, sorted(c.parts)) for c in clients["desk-j"].library()])

        # ---- 阶段三：历史授权补封 ---------------------------------------
        line("6. 替补设备 desk-p 申请旧稿：由有权确认历史授权的一侧逐段决定")
        roster65 = s.roster_at(65)
        status = archive.history_status(
            "preview-11", "desk-p", ["a-intro", "joint-lead"], roster65)
        show(status)
        supplement = archive.issue_history_supplement(
            env1, "desk-p", ["a-intro", "joint-lead"], roster65, 66)
        hist = clients["desk-p"].fetch_and_open_history(
            relay, supplement.supplement_id, env1, registry,
            archive.public_key, roster65, 67)
        print("  desk-p 经历史补封读到的旧稿段：", sorted(hist.parts),
              "（joint-lead 因 studio-b=unknown 继续等待）")

        # ---- 阶段四：离线草稿与重连交稿 ---------------------------------
        line("7. 离线草稿重连交稿：只有当前仍有编辑授权的身份可办理")
        roster69 = s.roster_at(69)
        j = clients["desk-j"]
        draft = j.write_draft(
            "preview-11", "alpine-notes", 2,
            {"a-intro": "一份从旧电脑找出的正文。"}, client_ref="C-16")
        request, signature = j.build_submission(draft)
        receipt = archive.accept_submission(request, signature, roster69, 69)
        j.handle_receipt(draft, receipt)
        print(f"  desk-j 交稿：accepted={receipt.accepted}，原因：{receipt.reason}")
        print("  本地草稿状态：", [(d.client_ref, d.status) for d in j.list_drafts()])

        h = clients["desk-h"]
        moved = j.resubmit_as("C-16", h)
        req_h, sig_h = h.build_submission(moved)
        receipt_h = archive.accept_submission(req_h, sig_h, roster69, 70)
        h.handle_receipt(moved, receipt_h)
        print(f"  换用 desk-h 重交：accepted={receipt_h.accepted}，"
              f"记录={receipt_h.record_id}，草稿状态={moved.status}")

        line("8. 同一合法提交重送不换内容；改投另一份内容会被拦截")
        replay = archive.accept_submission(req_h, sig_h, roster69, 71)
        print("  原样重放：", replay.accepted, "同一记录号：",
              replay.record_id == receipt_h.record_id)
        moved.parts["a-intro"] = "被调包的正文"
        req_bad, sig_bad = h.build_submission(moved)
        try:
            archive.accept_submission(req_bad, sig_bad, roster69, 72)
        except ContentConflictError as exc:
            print("  同 client_ref 改投被拒：", type(exc).__name__)
        forged = dict(req_h)
        forged["parts"] = {"a-intro": "伪造正文"}
        try:
            archive.accept_submission(forged, sig_h, roster69, 73)
        except SubmissionError as exc:
            print("  篡改请求体被设备签名挡住：", exc)

        # ---- 审计与中转自证 ---------------------------------------------
        line("9. 主管审计：哪批获准设备领取了什么、依据哪份名单")
        show(archive.audit_batch("preview-11", 1))

        line("10. 中转端自证：只有封装对象，没有正文与解密私有材料")
        relay.assert_no_plaintext()
        ledger_path = Path(tmp) / "relay_ledger.json"
        relay.export_ledger(ledger_path)
        blob = ledger_path.read_text(encoding="utf-8")
        print("  中转记录含稿段正文：",
              any(word in blob for word in ("入场后", "联采", "稿头")))
        print("  中转记录含 private 字段：", "private" in blob)
        print("  交接台账预览：")
        show(json.loads(blob))

        line("11. 本地稿库目录（只增不删，私钥文件 0600）")
        for device_id, client in clients.items():
            vault = client.vault
            files = sorted(p.name for p in vault.glob("*.json"))
            print(f"  {device_id}: {files}")


if __name__ == "__main__":
    main()
