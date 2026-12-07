import unittest

from cryptography.exceptions import InvalidTag
from app.crypto.aes_gcm import generate_key, encrypt, decrypt


class TestAESGCM(unittest.TestCase):

    def setUp(self):
        self.key = generate_key()
        self.plaintext = b"Confidential ExamVault examination paper"
        self.aad = b"exam-001|centre-001"

    def test_key_generation(self):
        self.assertEqual(len(self.key), 32)

    def test_encryption_decryption(self):
        ciphertext, nonce = encrypt(
            self.plaintext, self.key, self.aad
        )
        recovered = decrypt(
            ciphertext, self.key, nonce, self.aad
        )
        self.assertEqual(recovered, self.plaintext)

    def test_different_nonces(self):
        first, nonce1 = encrypt(self.plaintext, self.key)
        second, nonce2 = encrypt(self.plaintext, self.key)

        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(first, second)

    def test_wrong_key_rejected(self):
        ciphertext, nonce = encrypt(self.plaintext, self.key)

        with self.assertRaises(InvalidTag):
            decrypt(ciphertext, generate_key(), nonce)

    def test_tampered_ciphertext_rejected(self):
        ciphertext, nonce = encrypt(self.plaintext, self.key)
        modified = bytearray(ciphertext)
        modified[0] ^= 1

        with self.assertRaises(InvalidTag):
            decrypt(bytes(modified), self.key, nonce)

    def test_wrong_aad_rejected(self):
        ciphertext, nonce = encrypt(
            self.plaintext, self.key, self.aad
        )

        with self.assertRaises(InvalidTag):
            decrypt(
                ciphertext, self.key, nonce,
                b"exam-002|centre-001"
            )

    def test_invalid_key_rejected(self):
        with self.assertRaises(ValueError):
            encrypt(self.plaintext, b"short")

    def test_invalid_nonce_rejected(self):
        with self.assertRaises(ValueError):
            decrypt(b"ciphertext", self.key, b"short")


if __name__ == "__main__":
    unittest.main()