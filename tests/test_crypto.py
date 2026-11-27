"""密码原语与信封：AEAD、ECDH 封装、篡改检测、名单绑定。"""
import unittest

from newsflow import crypto


class CryptoPrimitiveTests(unittest.TestCase):
    def test_aead_roundtrip_and_aad_binding(self):
        dek = crypto.random_dek()
        aad = {"article": "a", "revision": 1}
        box = crypto.encrypt(dek, "合成短文", aad)
        self.assertEqual(crypto.decrypt(dek, box, aad), "合成短文")
        with self.assertRaises(Exception):
            crypto.decrypt(dek, box, {"article": "a", "revision": 2})

    def test_wrapped_key_only_recipient_can_unwrap(self):
        sender = crypto.generate_private_key()
        recipient = crypto.generate_private_key()
        other = crypto.generate_private_key()
        context = {"purpose": "test", "device_id": "desk-1"}
        dek = crypto.random_dek()
        item = crypto.wrap_dek(dek, recipient.public_key(), "desk-1", context)
        self.assertEqual(crypto.unwrap_dek(recipient, item), dek)
        with self.assertRaises(Exception):
            crypto.unwrap_dek(other, item)
        # 上下文被改也解不开
        changed = crypto.WrappedKey.from_json(item.to_json())
        object.__setattr__(changed, "context", {"purpose": "test",
                                                "device_id": "desk-2"})
        with self.assertRaises(Exception):
            crypto.unwrap_dek(recipient, changed)

    def test_signature_tamper_detection(self):
        key = crypto.generate_private_key()
        message = {"v": 1}
        signature = crypto.sign(key, message)
        self.assertTrue(crypto.verify(key.public_key(), message, signature))
        self.assertFalse(crypto.verify(key.public_key(), {"v": 2}, signature))


if __name__ == "__main__":
    unittest.main()
