"""
ExamVault | ExamLock Tests
---------------------------
Testing substitution and chaining integration
"""

import unittest

from app.crypto.examlock import (
    examlock_encrypt,
    examlock_decrypt,
)


class TestExamLock(unittest.TestCase):

    def setUp(self):
        self.key = b"examlock-test-key-32-bytes-long!"
        self.plaintext = b"ExamVault secure examination paper"

    def test_round_trip(self):
        ciphertext, nonce = examlock_encrypt(
            self.plaintext, self.key
        )

        recovered = examlock_decrypt(
            ciphertext, self.key, nonce
        )

        self.assertEqual(recovered, self.plaintext)

    def test_empty_plaintext(self):
        ciphertext, nonce = examlock_encrypt(b"", self.key)

        recovered = examlock_decrypt(
            ciphertext, self.key, nonce
        )

        self.assertEqual(recovered, b"")

    def test_single_block(self):
        plaintext = b"A" * 16

        ciphertext, nonce = examlock_encrypt(
            plaintext, self.key
        )

        self.assertEqual(
            examlock_decrypt(ciphertext, self.key, nonce),
            plaintext
        )

    def test_multiple_blocks(self):
        plaintext = b"A" * 100

        ciphertext, nonce = examlock_encrypt(
            plaintext, self.key
        )

        self.assertEqual(
            examlock_decrypt(ciphertext, self.key, nonce),
            plaintext
        )

    def test_different_keys_produce_different_results(self):
        key_two = b"another-examlock-key-32-bytes!!"

        ciphertext_one, _ = examlock_encrypt(
            self.plaintext, self.key
        )

        ciphertext_two, _ = examlock_encrypt(
            self.plaintext, key_two
        )

        self.assertNotEqual(ciphertext_one, ciphertext_two)

    def test_wrong_key_does_not_recover_plaintext(self):
        ciphertext, nonce = examlock_encrypt(
            self.plaintext, self.key
        )

        recovered = examlock_decrypt(
            ciphertext,
            b"wrong-examlock-key-32-bytes!!!",
            nonce
        )

        self.assertNotEqual(recovered, self.plaintext)

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            examlock_encrypt(self.plaintext, b"")

    def test_invalid_plaintext_type(self):
        with self.assertRaises(TypeError):
            examlock_encrypt("not bytes", self.key)


if __name__ == "__main__":
    unittest.main()