"""
ExamVault | Pipeline Tests
---------------------------
Testing combined ExamLock and AES-GCM protection
"""

import unittest

from cryptography.exceptions import InvalidTag

from app.crypto.pipeline import (
    encrypt_exam,
    decrypt_exam,
)


class TestCryptoPipeline(unittest.TestCase):

    def setUp(self):
        self.aes_key = b"A" * 32
        self.examlock_key = b"E" * 32
        self.plaintext = b"Confidential examination paper"
        self.aad = b"EXAM-101|CENTRE-01"

        self.encrypted, self.nonce = encrypt_exam(
            self.plaintext,
            self.aes_key,
            self.examlock_key,
            self.aad
        )

    def test_round_trip(self):
        recovered = decrypt_exam(
            self.encrypted,
            self.aes_key,
            self.examlock_key,
            self.nonce,
            self.aad
        )

        self.assertEqual(recovered, self.plaintext)

    def test_empty_plaintext(self):
        encrypted, nonce = encrypt_exam(
            b"",
            self.aes_key,
            self.examlock_key
        )

        recovered = decrypt_exam(
            encrypted,
            self.aes_key,
            self.examlock_key,
            nonce
        )

        self.assertEqual(recovered, b"")

    def test_large_plaintext(self):
        plaintext = b"ExamVault" * 1000

        encrypted, nonce = encrypt_exam(
            plaintext,
            self.aes_key,
            self.examlock_key
        )

        recovered = decrypt_exam(
            encrypted,
            self.aes_key,
            self.examlock_key,
            nonce
        )

        self.assertEqual(recovered, plaintext)

    def test_wrong_aes_key_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt_exam(
                self.encrypted,
                b"B" * 32,
                self.examlock_key,
                self.nonce,
                self.aad
            )

    def test_wrong_examlock_key_rejected(self):
        with self.assertRaises(ValueError):
            decrypt_exam(
                self.encrypted,
                self.aes_key,
                b"W" * 32,
                self.nonce,
                self.aad
            )

    def test_tampered_ciphertext_rejected(self):
        tampered = bytearray(self.encrypted)
        tampered[0] ^= 1

        with self.assertRaises(InvalidTag):
            decrypt_exam(
                bytes(tampered),
                self.aes_key,
                self.examlock_key,
                self.nonce,
                self.aad
            )

    def test_wrong_associated_data_rejected(self):
        with self.assertRaises(InvalidTag):
            decrypt_exam(
                self.encrypted,
                self.aes_key,
                self.examlock_key,
                self.nonce,
                b"EXAM-101|CENTRE-02"
            )

    def test_invalid_plaintext_type(self):
        with self.assertRaises(TypeError):
            encrypt_exam(
                "not bytes",
                self.aes_key,
                self.examlock_key
            )


if __name__ == "__main__":
    unittest.main()