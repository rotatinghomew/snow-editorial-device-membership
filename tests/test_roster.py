"""授权名单：时间语义、设备退役、交稿授权、接收范围交集与历史授权。"""
import unittest

from newsflow.roster import RosterBuilder
from newsflow.scenario import load_observations


class RosterFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = load_observations()
        cls.builder = RosterBuilder.from_observations(cls.records)

    def test_device_lifecycle(self):
        self.assertEqual(self.builder.snapshot(37).device_status("desk-j"), "active")
        self.assertEqual(self.builder.snapshot(38).device_status("desk-j"), "offline")
        self.assertEqual(self.builder.snapshot(46).device_status("desk-j"), "retired")
        # 离线仍是有效授权设备；退役则不再获准
        self.assertTrue(self.builder.snapshot(40).is_active("desk-j"))
        self.assertFalse(self.builder.snapshot(46).is_active("desk-j"))

    def test_editor_can_serve_two_topics(self):
        roster = self.builder.snapshot(30)
        topics = {a.topic for a in roster.active_appointments("editor-10")}
        self.assertEqual(topics, {"alpine-notes", "open-practice"})

    def test_reviewer_can_submit_but_grants_govern_reading(self):
        roster = self.builder.snapshot(30)
        allowed, role = roster.submission_authorization(
            "reviewer-17", "desk-p", "alpine-notes")
        self.assertTrue(allowed)
        self.assertEqual(role, "review")
        plan = roster.plan_recipients("preview-11", 1)
        # rev1 没有任何 grant 指向 desk-p，审稿角色不自动获得读取权
        self.assertEqual(plan.allowed_devices("a-intro"), ["desk-j", "desk-w"])

    def test_submission_authorization_tracks_current_roster(self):
        early = self.builder.snapshot(30)
        self.assertTrue(early.submission_authorization(
            "editor-10", "desk-j", "alpine-notes")[0])
        later = self.builder.snapshot(69)
        allowed, reason = later.submission_authorization(
            "editor-10", "desk-j", "alpine-notes")
        self.assertFalse(allowed)
        self.assertIn("退役", reason)
        # 同编辑的另一台设备仍可工作
        self.assertTrue(later.submission_authorization(
            "editor-10", "desk-h", "alpine-notes")[0])

    def test_excluded_device_even_when_person_still_appointed(self):
        roster = self.builder.snapshot(69)
        # editor-10 仍任职，但 desk-j 已从其名下设备中排除
        self.assertIsNotNone(roster.appointment_for("editor-10", "alpine-notes"))
        self.assertFalse(roster.submission_authorization(
            "editor-10", "desk-j", "alpine-notes")[0])

    def test_rev1_recipient_plan_intersection(self):
        plan = self.builder.snapshot(20).plan_recipients("preview-11", 1)
        self.assertEqual(plan.allowed_devices("a-intro"), ["desk-j", "desk-w"])
        self.assertEqual(plan.allowed_devices("b-photo-note"),
                         ["desk-h", "desk-j"])
        self.assertEqual(plan.allowed_devices("joint-lead"), ["desk-j"])
        allowed, shortage = plan.parts_for_device("desk-w")
        self.assertEqual(allowed, ["a-intro"])
        self.assertEqual(shortage[0]["part"], "b-photo-note")
        self.assertIn("studio-b", shortage[0]["missing"])

    def test_rev2_tightened_roster_drops_retired_device(self):
        plan = self.builder.snapshot(52).plan_recipients("preview-11", 2)
        all_devices = set(plan.all_devices())
        self.assertNotIn("desk-j", all_devices)
        # joint-lead：a 方允许 desk-p/desk-w，b 方只允许 desk-h，交集为空
        self.assertEqual(plan.allowed_devices("joint-lead"), ["desk-p"])
        allowed, shortage = plan.parts_for_device("desk-h")
        self.assertEqual(allowed, [])
        self.assertTrue(any(row["part"] == "joint-lead" for row in shortage))

    def test_roster_ids_differ_after_update(self):
        before = self.builder.snapshot(45).roster_id
        after = self.builder.snapshot(47).roster_id
        self.assertNotEqual(before, after)

    def test_history_decisions_require_each_owner(self):
        roster = self.builder.snapshot(65)
        result = roster.history_authorization(
            "preview-11", "desk-p", ["a-intro", "joint-lead"])
        self.assertTrue(result["a-intro"]["allowed"])
        self.assertFalse(result["joint-lead"]["allowed"])
        self.assertEqual(result["joint-lead"]["denied_by"], ["studio-b(unknown)"])

    def test_new_device_has_no_implicit_history_access(self):
        roster = self.builder.snapshot(65)
        result = roster.history_authorization(
            "preview-11", "desk-brand-new", ["a-intro"])
        self.assertFalse(result["a-intro"]["allowed"])
        self.assertEqual(result["a-intro"]["missing"], ["studio-a"])

    def test_part_owner_inference(self):
        roster = self.builder.snapshot(20)
        self.assertEqual(roster.part_owners("alpine-notes", "a-intro"),
                         ("studio-a",))
        self.assertEqual(roster.part_owners("alpine-notes", "joint-lead"),
                         ("studio-a", "studio-b"))


if __name__ == "__main__":
    unittest.main()
