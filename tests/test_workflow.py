"""端到端：交稿、按当次设备范围发布、领稿、续编、收紧、历史补封、审计。"""
import json
import tempfile
import unittest
from pathlib import Path

from newsflow.archive import ContentConflictError, SubmissionError
from newsflow.editor import ACCEPTED, PENDING
from newsflow.envelope import EnvelopeError
from newsflow.scenario import build_scenario


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.scenario = build_scenario(
            vault_root=Path(self._tmp.name) / "vault")
        self.s = self.scenario
        self.registry = self.s.registry
        self.relay = self.s.relay
        self.archive = self.s.archive

    def tearDown(self):
        self._tmp.cleanup()

    def _client(self, device_id):
        return self.s.clients[device_id]

    def _publish_rev1(self):
        roster = self.s.roster_at(24)
        envelope, info = self.archive.publish(
            "preview-11", 1, self.s.manuscript_texts("draft-11"),
            roster, 24, envelope_id="R-021")
        return roster, envelope, info

    # ---- 领稿与打开回执 -------------------------------------------------

    def test_recipient_devices_open_only_allowed_parts(self):
        roster, envelope, _ = self._publish_rev1()
        j = self._client("desk-j")
        opened_j = j.open(j.fetch_envelope(self.relay, "R-021", 25),
                          self.registry, self.archive.public_key, roster)
        self.assertEqual(set(opened_j.parts),
                         {"a-intro", "b-photo-note", "joint-lead"})
        self.archive.record_opened(envelope, "desk-j",
                                   sorted(opened_j.parts), roster, 25)

        w = self._client("desk-w")
        opened_w = w.open(w.fetch_envelope(self.relay, "R-021", 25),
                          self.registry, self.archive.public_key, roster)
        self.assertEqual(set(opened_w.parts), {"a-intro"})

        h = self._client("desk-h")
        opened_h = h.open(h.fetch_envelope(self.relay, "R-021", 25),
                          self.registry, self.archive.public_key, roster)
        self.assertEqual(set(opened_h.parts), {"b-photo-note"})

    def test_non_recipient_fetch_rejected(self):
        self._publish_rev1()
        p = self._client("desk-p")  # rev1 无任何 grant
        with self.assertRaises(PermissionError):
            p.fetch_envelope(self.relay, "R-021", 25)

    def test_relay_delivery_is_not_decryption_proof(self):
        roster, envelope, info = self._publish_rev1()
        # 中转端报了送达，但只有编辑端真实打开回执才进素材台台账
        self.assertEqual(self.archive.ledger.devices_for_envelope("R-021"), [])
        j = self._client("desk-j")
        opened = j.open(j.fetch_envelope(self.relay, "R-021", 25),
                        self.registry, self.archive.public_key, roster)
        self.archive.record_opened(envelope, "desk-j",
                                   sorted(opened.parts), roster, 25)
        claims = self.archive.ledger.devices_for_envelope("R-021")
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0]["device_id"], "desk-j")

    def test_envelope_carries_roster_that_receiver_can_check(self):
        roster, envelope, _ = self._publish_rev1()
        self.assertEqual(envelope.manifest["roster_id"], roster.roster_id)
        j = self._client("desk-j")
        fetched = j.fetch_envelope(self.relay, "R-021", 25)
        # 用另一份名单快照打开必须失败
        other_roster = self.s.roster_at(69)
        with self.assertRaises(EnvelopeError):
            j.open(fetched, self.registry, self.archive.public_key, other_roster)

    def test_receiver_can_identify_submitting_device_and_version(self):
        # 先由 desk-h 合法交稿，再发布；收稿端从 manifest 核实来源与版本
        roster = self.s.roster_at(69)
        h = self._client("desk-h")
        draft = h.write_draft(
            "preview-90", "open-practice", 1,
            {"a-intro": "可核实来源的合成短文。"}, client_ref="C-90")
        request, signature = h.build_submission(draft)
        receipt = self.archive.accept_submission(request, signature, roster, 69)
        self.assertTrue(receipt.accepted)
        # 在名单上登记新稿件与 studio-a 的发布允许
        self.s.builder.register_manuscript(
            "draft-90", "preview-90", 1, "open-practice",
            ["a-intro"], observed=69)
        self.s.builder.register_grant(
            "grant-90", "studio-a", "preview-90", 1, ["a-intro"],
            ["desk-h"], observed=69)
        roster = self.s.roster_at(69)
        envelope, _ = self.archive.publish(
            "preview-90", 1, draft.parts, roster, 70, envelope_id="R-090")
        manifest = envelope.manifest
        self.assertEqual(manifest["article"], "preview-90")
        self.assertEqual(manifest["revision"], 1)
        self.assertEqual(manifest["submitted_by"]["device_id"], "desk-h")
        self.assertEqual(manifest["submitted_by"]["person"], "editor-10")
        self.assertEqual(manifest["submitted_by"]["client_ref"], "C-90")
        # 稿段版本以明文摘要固定，密文改一个字节就无法通过核验
        from newsflow.canonical import digest
        self.assertEqual(
            manifest["part_records"]["a-intro"]["plaintext_digest"],
            digest("可核实来源的合成短文。"))
        import copy
        tampered = copy.deepcopy(envelope.to_json())
        box = tampered["parts"]["a-intro"]["box"]
        box["ciphertext"] = box["ciphertext"][:-2] + ("AA" if box["ciphertext"][-2:] != "AA" else "BB")
        from newsflow.envelope import Envelope
        with self.assertRaises(Exception):
            h.open(Envelope.from_json(tampered), self.registry,
                   self.archive.public_key, roster)

    # ---- 名单收紧与新版本 ----------------------------------------------

    def test_retired_device_cannot_receive_new_revision(self):
        self._publish_rev1()
        roster52 = self.s.roster_at(52)
        envelope2, info = self.archive.publish(
            "preview-11", 2, self.s.manuscript_texts("draft-12"),
            roster52, 52, envelope_id="R-022")
        # 旧设备拿不到新信封
        j = self._client("desk-j")
        with self.assertRaises(PermissionError):
            j.fetch_envelope(self.relay, "R-022", 53)
        # 仍有效的设备继续工作
        p = self._client("desk-p")
        opened = p.open(p.fetch_envelope(self.relay, "R-022", 53),
                        self.registry, self.archive.public_key, roster52)
        self.assertEqual(set(opened.parts), {"a-intro", "joint-lead"})
        # desk-h 对 joint-lead 缺 studio-a 的当次允许，封装里没有它的密钥
        joint_recipients = {
            item["device_id"] for item in envelope2.wrapped_keys
            if item["context"]["part"] == "joint-lead"
        }
        self.assertNotIn("desk-h", joint_recipients)
        self.assertIn("desk-p", joint_recipients)

    def test_old_envelope_cannot_carry_new_content(self):
        _, env1, _ = self._publish_rev1()
        roster52 = self.s.roster_at(52)
        env2, _ = self.archive.publish(
            "preview-11", 2, self.s.manuscript_texts("draft-12"),
            roster52, 52, envelope_id="R-022")
        # 两个版本的 DEK 封装彼此独立、信封 ID 不同
        self.assertNotEqual(env1.envelope_id, env2.envelope_id)
        contexts1 = {i["context"]["part"] + i["context"]["envelope_id"]
                     for i in env1.wrapped_keys}
        contexts2 = {i["context"]["part"] + i["context"]["envelope_id"]
                     for i in env2.wrapped_keys}
        self.assertTrue(contexts1.isdisjoint(contexts2))
        # 即便中转端保留旧送达事实，退役设备也无法凭旧信封解出新稿
        j = self._client("desk-j")
        with self.assertRaises(EnvelopeError):
            j.open(env2, self.registry, self.archive.public_key, roster52)

    def test_library_keeps_opened_copies_after_roster_tightens(self):
        roster, _, _ = self._publish_rev1()
        j = self._client("desk-j")
        j.open(j.fetch_envelope(self.relay, "R-021", 25),
               self.registry, self.archive.public_key, roster)
        self.assertTrue(j.library())
        # 名单更新后本地稿库不消失
        later = self.s.roster_at(69)
        self.assertEqual(len(j.library()), 1)
        self.assertEqual(set(j.library()[0].parts),
                         {"a-intro", "b-photo-note", "joint-lead"})
        self.assertTrue(later.roster_id)

    # ---- 离线草稿与重连交稿 --------------------------------------------

    def test_offline_draft_rejected_from_retired_device_then_resubmitted(self):
        roster = self.s.roster_at(69)
        j = self._client("desk-j")
        draft = j.write_draft(
            "preview-11", "alpine-notes", 2,
            {"a-intro": "一份从旧电脑找出的正文。"}, client_ref="C-16")
        request, signature = j.build_submission(draft)
        receipt = self.archive.accept_submission(request, signature, roster, 69)
        j.handle_receipt(draft, receipt)
        self.assertFalse(receipt.accepted)
        self.assertEqual(draft.status, PENDING)
        # 草稿仍保留在本地，可区分待重交与已接收
        self.assertEqual([d.status for d in j.list_drafts()], [PENDING])

        h = self._client("desk-h")
        new_draft = j.resubmit_as("C-16", h)
        request_h, signature_h = h.build_submission(new_draft)
        receipt_h = self.archive.accept_submission(request_h, signature_h,
                                                   roster, 70)
        h.handle_receipt(new_draft, receipt_h)
        self.assertTrue(receipt_h.accepted)
        self.assertEqual(new_draft.status, ACCEPTED)

    def test_resubmission_same_ref_cannot_point_to_other_content(self):
        roster = self.s.roster_at(69)
        h = self._client("desk-h")
        draft = h.write_draft("preview-77", "open-practice", 1,
                              {"a-intro": "原文"}, client_ref="C-77")
        request, signature = h.build_submission(draft)
        first = self.archive.accept_submission(request, signature, roster, 71)
        self.assertTrue(first.accepted)
        # 同内容重放：幂等，指向同一受理记录
        replay = self.archive.accept_submission(request, signature, roster, 72)
        self.assertTrue(replay.accepted)
        self.assertEqual(replay.record_id, first.record_id)
        # 改内容后同 client_ref：冲突
        draft.parts["a-intro"] = "被调包的正文"
        request2, signature2 = h.build_submission(draft)
        with self.assertRaises(ContentConflictError):
            self.archive.accept_submission(request2, signature2, roster, 73)

    def test_signature_blocks_forged_submission(self):
        roster = self.s.roster_at(69)
        h = self._client("desk-h")
        draft = h.write_draft("preview-78", "open-practice", 1,
                              {"a-intro": "原文"}, client_ref="C-78")
        request, signature = h.build_submission(draft)
        forged = dict(request)
        forged["parts"] = {"a-intro": "伪造正文"}
        with self.assertRaises(SubmissionError):
            self.archive.accept_submission(forged, signature, roster, 74)

    def test_revision_conflict_between_two_devices(self):
        roster = self.s.roster_at(69)
        h = self._client("desk-h")
        w = self._client("desk-w")
        d1 = h.write_draft("preview-88", "alpine-notes", 3,
                           {"a-intro": "甲稿"}, client_ref="C-88a")
        r1, s1 = h.build_submission(d1)
        self.assertTrue(self.archive.accept_submission(
            r1, s1, roster, 75).accepted)
        d2 = w.write_draft("preview-88", "alpine-notes", 3,
                           {"a-intro": "乙稿"}, client_ref="C-88b")
        r2, s2 = w.build_submission(d2)
        with self.assertRaises(ContentConflictError):
            self.archive.accept_submission(r2, s2, roster, 76)

    # ---- 历史授权补封 ---------------------------------------------------

    def test_history_supplement_requires_explicit_decisions(self):
        roster24, env1, _ = self._publish_rev1()
        j = self._client("desk-j")
        j.open(j.fetch_envelope(self.relay, "R-021", 25),
               self.registry, self.archive.public_key, roster24)
        roster65 = self.s.roster_at(65)
        p = self._client("desk-p")
        supplement = self.archive.issue_history_supplement(
            env1, "desk-p", ["a-intro", "joint-lead"], roster65, 66)
        opened = p.fetch_and_open_history(
            self.relay, supplement.supplement_id, env1, self.registry,
            self.archive.public_key, roster65, 67)
        # a-intro 双方 allow（joint 的 a 方也 allow，但 b 方 unknown）
        self.assertEqual(set(opened.parts), {"a-intro"})
        # 没有任何决定的新设备不能补封
        new_identity = self.s.studios["hall-edit"].issue_device(
            "desk-new", "editor-10", 0, 400)
        self.registry.register_device(new_identity.credential)
        with self.assertRaises(EnvelopeError):
            self.archive.issue_history_supplement(
                env1, "desk-new", ["a-intro"], roster65, 68)

    def test_supplement_never_republishes_plaintext(self):
        _, env1, _ = self._publish_rev1()
        roster52 = self.s.roster_at(52)
        env2, _ = self.archive.publish(
            "preview-11", 2, self.s.manuscript_texts("draft-12"),
            roster52, 52, envelope_id="R-022")
        roster65 = self.s.roster_at(65)
        supplement = self.archive.issue_history_supplement(
            env1, "desk-p", ["a-intro"], roster65, 66)
        exported = json.dumps(supplement.to_json(), ensure_ascii=False)
        self.assertNotIn("入场后看到工作人员", exported)
        # 补封必须配对原始信封才能打开
        p = self._client("desk-p")
        with self.assertRaises(EnvelopeError):
            p.fetch_and_open_history(
                self.relay, supplement.supplement_id, env2,
                self.registry, self.archive.public_key, roster65, 67)

    # ---- 审计与中转自证 -------------------------------------------------

    def test_audit_batch_shows_devices_parts_and_roster(self):
        roster, envelope, _ = self._publish_rev1()
        j = self._client("desk-j")
        opened = j.open(j.fetch_envelope(self.relay, "R-021", 25),
                        self.registry, self.archive.public_key, roster)
        self.archive.record_opened(envelope, "desk-j",
                                   sorted(opened.parts), roster, 25)
        audit = self.archive.audit_batch("preview-11", 1)
        self.assertEqual(audit["roster_id"], roster.roster_id)
        self.assertEqual(audit["claims"][0]["opened_parts"],
                         sorted(opened.parts))
        self.assertIn("per_part", audit["planned"])

    def test_relay_holds_only_ciphertext(self):
        self._publish_rev1()
        self.relay.assert_no_plaintext()
        ledger_path = Path(self._tmp.name) / "relay_ledger.json"
        self.relay.export_ledger(ledger_path)
        blob = ledger_path.read_text(encoding="utf-8")
        for secret in ("入场后看到工作人员", "联采团队联合稿头", "合成图样"):
            self.assertNotIn(secret, blob)
        self.assertNotIn("private", blob)

    def test_local_vault_files_persist_and_are_private(self):
        roster, _, _ = self._publish_rev1()
        j = self._client("desk-j")
        j.open(j.fetch_envelope(self.relay, "R-021", 25),
               self.registry, self.archive.public_key, roster)
        vault = Path(self._tmp.name) / "vault" / "desk-j"
        self.assertTrue((vault / "library.json").exists())
        self.assertTrue((vault / "device_bundle.json").exists())
        mode = (vault / "device_bundle.json").stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_envelope_survives_json_serialization_roundtrip(self):
        roster, envelope, _ = self._publish_rev1()
        # 模拟跨进程/跨磁盘交接：信封只以 JSON 密文形态移动
        restored = type(envelope).from_json(
            json.loads(json.dumps(envelope.to_json(), ensure_ascii=False)))
        j = self._client("desk-j")
        opened = j.open(restored, self.registry, self.archive.public_key, roster)
        self.assertEqual(opened.parts["a-intro"],
                         self.s.manuscript_texts("draft-11")["a-intro"])

    def test_offline_device_keeps_grant_until_retired(self):
        # desk-j 在 38 离线：该时刻名单仍把它视为可接收设备
        roster40 = self.s.roster_at(40)
        self.assertEqual(roster40.device_status("desk-j"), "offline")
        plan = roster40.plan_recipients("preview-11", 1)
        self.assertIn("desk-j", plan.allowed_devices("joint-lead"))
        # 退役后立即移出接收范围
        roster47 = self.s.roster_at(47)
        plan_after = roster47.plan_recipients("preview-11", 1)
        self.assertNotIn("desk-j", plan_after.allowed_devices("joint-lead"))
        self.assertFalse(plan_after.per_part["joint-lead"]["desk-j"]["allowed"])

    def test_offline_device_can_open_after_reconnect(self):
        # 在离线期间发布的信封，设备恢复连接后仍可凭有效授权打开
        roster40 = self.s.roster_at(40)
        envelope, _ = self.archive.publish(
            "preview-11", 1, self.s.manuscript_texts("draft-11"),
            roster40, 41, envelope_id="R-021-offline")
        j = self._client("desk-j")
        fetched = j.fetch_envelope(self.relay, "R-021-offline", 42)
        opened = j.open(fetched, self.registry, self.archive.public_key, roster40)
        self.assertIn("joint-lead", opened.parts)

    def test_device_bound_to_other_person_cannot_submit(self):
        roster = self.s.roster_at(30)
        # desk-w 登记给 editor-27，不能替 editor-10 交稿
        allowed, reason = roster.submission_authorization(
            "editor-10", "desk-w", "alpine-notes")
        self.assertFalse(allowed)
        self.assertIn("desk-w", reason)

    def test_history_supplement_refused_for_retired_device(self):
        _, env1, _ = self._publish_rev1()
        # 构造一条显式 allow 的历史决定，但设备此刻已退役：
        # 状态校验必须独立于历史决定生效
        builder = self.s.builder
        from newsflow.roster import HistoryDecision
        builder.history_decisions.append(HistoryDecision(
            record_id="history-allow-j", studio_id="studio-a",
            article="preview-11", device="desk-j",
            parts=("a-intro",), decision="allow", observed=60))
        roster_after = self.s.roster_at(69)
        self.assertTrue(
            roster_after.history_authorization(
                "preview-11", "desk-j", ["a-intro"])["a-intro"]["allowed"]
            is False)  # 退役使 is_active 为假，整体仍不允许
        with self.assertRaises(EnvelopeError):
            self.archive.issue_history_supplement(
                env1, "desk-j", ["a-intro"], roster_after, 70)

    def test_two_studio_parts_kept_separately_when_only_partial_allowed(self):
        # rev1 的 desk-w 只拿到 a 方稿段，b 方稿段以缺件单形式可见
        roster, _, _ = self._publish_rev1()
        plan = roster.plan_recipients("preview-11", 1)
        allowed, shortage = plan.parts_for_device("desk-w")
        self.assertEqual(allowed, ["a-intro"])
        self.assertEqual({row["part"] for row in shortage},
                         {"b-photo-note", "joint-lead"})
        for row in shortage:
            self.assertTrue(row["missing"])  # 每段都指得出卡在哪一方

    def test_continue_editing_from_opened_copy(self):
        roster, _, _ = self._publish_rev1()
        j = self._client("desk-j")
        opened = j.open(j.fetch_envelope(self.relay, "R-021", 25),
                        self.registry, self.archive.public_key, roster)
        original = dict(opened.parts)
        # 基于已领取的 r1 续编出 r2 草稿，旧稿在本地稿库保留不动
        new_draft = j.continue_from_library(
            "preview-11", 2, {"a-intro": "续编后的稿头。"})
        self.assertEqual(new_draft.parts["b-photo-note"],
                         original["b-photo-note"])  # 未改稿段保留
        self.assertEqual(new_draft.parts["a-intro"], "续编后的稿头。")
        self.assertEqual(j.library()[0].parts["a-intro"], original["a-intro"])
        # 续编草稿在退役后同样受当前名单约束
        request, signature = j.build_submission(new_draft)
        receipt = self.archive.accept_submission(
            request, signature, self.s.roster_at(69), 69)
        self.assertFalse(receipt.accepted)
        self.assertEqual(new_draft.client_ref in
                         [d.client_ref for d in j.list_drafts()], True)


if __name__ == "__main__":
    unittest.main()
