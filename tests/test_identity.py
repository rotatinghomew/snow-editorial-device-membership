"""身份与凭证：编辑室 CA、设备绑定、独立加密身份、有效期与人员核对。"""
import unittest

from newsflow.identity import (
    DeviceIdentity,
    IdentityRegistry,
    Studio,
    assert_owned_by,
)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.hall = Studio.create("hall-edit")
        self.west = Studio.create("west-edit")
        self.registry = IdentityRegistry()
        self.registry.register_studio(self.hall.public())
        self.registry.register_studio(self.west.public())
        self.registry.register_person(self.hall.attest_person("editor-10", 0, 400))

    def test_device_credential_ca_verifiable(self):
        identity = self.hall.issue_device("desk-h", "editor-10", 0, 400)
        self.registry.register_device(identity.credential)
        fetched = self.registry.device("desk-h")
        self.assertEqual(fetched.subject, "editor-10")
        self.assertTrue(self.registry.verify_device_signature(
            "desk-h", {"x": 1},
            self._sign(identity, {"x": 1})))

    @staticmethod
    def _sign(identity: DeviceIdentity, message):
        from newsflow import crypto
        return crypto.sign(identity.signing_private, message)

    def test_foreign_ca_credential_rejected(self):
        foreign = self.west.issue_device("desk-x", "editor-10", 0, 400)
        # west 已登记，签名本身有效；但换一台未登记 CA 签发的凭证要被拒
        rogue = Studio.create("rogue-edit")
        rogue_cred = rogue.issue_device("desk-r", "editor-10", 0, 400).credential
        with self.assertRaises(ValueError):
            self.registry.register_device(rogue_cred)
        # 正常 west 凭证可以登记
        self.registry.register_device(foreign.credential)
        self.assertEqual(self.registry.device("desk-x").studio_id, "west-edit")

    def test_signing_and_encryption_keys_are_independent(self):
        identity = self.hall.issue_device("desk-j", "editor-10", 0, 400)
        self.assertNotEqual(
            identity.credential.document["signing_public"],
            identity.credential.document["encryption_public"])
        bundle = identity.to_bundle()
        restored = DeviceIdentity.from_bundle(bundle)
        self.assertEqual(restored.device_id, "desk-j")

    def test_credential_validity_window(self):
        self.registry.register_device(
            self.hall.issue_device("desk-old", "editor-10", 0, 10).credential)
        self.registry.check_device_credential("desk-old", 5)
        with self.assertRaises(PermissionError):
            self.registry.check_device_credential("desk-old", 10)  # 含起不含止

    def test_device_binding_to_person(self):
        identity = self.hall.issue_device("desk-p", "reviewer-17", 0, 400)
        assert_owned_by(identity.credential, "reviewer-17")
        with self.assertRaises(PermissionError):
            assert_owned_by(identity.credential, "editor-10")

    def test_tampered_credential_fails(self):
        identity = self.hall.issue_device("desk-t", "editor-10", 0, 400)
        doc = dict(identity.credential.document)
        doc["subject"] = "intruder"
        from newsflow.identity import DeviceCredential
        tampered = DeviceCredential(doc, identity.credential.signature)
        with self.assertRaises(ValueError):
            self.registry.register_device(tampered)


if __name__ == "__main__":
    unittest.main()
