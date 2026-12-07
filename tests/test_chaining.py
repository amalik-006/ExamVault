import unittest

from app.crypto.chaining import (
    cross_feed_encrypt,
    cross_feed_decrypt,
    BLOCK_SIZE,
    NONCE_SIZE,
)


class TestCrossFeedChaining(unittest.TestCase):

    def setUp(self):
        self.key = b"examvault-chaining-test-key"
        self.nonce = bytes(range(NONCE_SIZE))

    def test_round_trip_single_block(self):
        original = b"ExamVault123456"
        encrypted, nonce = cross_feed_encrypt(
            original, self.key, self.nonce
        )
        recovered = cross_feed_decrypt(encrypted, self.key, nonce)
        self.assertEqual(recovered, original)

    def test_round_trip_multiple_blocks(self):
        original = b"ExamVault " * 20
        encrypted, nonce = cross_feed_encrypt(
            original, self.key, self.nonce
        )
        recovered = cross_feed_decrypt(encrypted, self.key, nonce)
        self.assertEqual(recovered, original)

    def test_round_trip_partial_block(self):
        original = b"Short message"
        encrypted, nonce = cross_feed_encrypt(
            original, self.key, self.nonce
        )
        recovered = cross_feed_decrypt(encrypted, self.key, nonce)
        self.assertEqual(recovered, original)

    def test_empty_data(self):
        encrypted, nonce = cross_feed_encrypt(
            b"", self.key, self.nonce
        )
        recovered = cross_feed_decrypt(encrypted, self.key, nonce)
        self.assertEqual(recovered, b"")

    def test_different_nonces_produce_different_ciphertext(self):
        original = b"Same examination paper"
        nonce_one = bytes(range(NONCE_SIZE))
        nonce_two = bytes(reversed(range(NONCE_SIZE)))

        encrypted_one, _ = cross_feed_encrypt(
            original, self.key, nonce_one
        )
        encrypted_two, _ = cross_feed_encrypt(
            original, self.key, nonce_two
        )

        self.assertNotEqual(encrypted_one, encrypted_two)

    def test_wrong_key_does_not_recover_original(self):
        original = b"ExamVault security test"
        encrypted, nonce = cross_feed_encrypt(
            original, self.key, self.nonce
        )

        recovered = cross_feed_decrypt(
            encrypted, b"incorrect-key", nonce
        )

        self.assertNotEqual(recovered, original)

    def test_invalid_nonce_rejected(self):
        with self.assertRaises(ValueError):
            cross_feed_encrypt(b"data", self.key, b"short")

    def test_empty_key_rejected(self):
        with self.assertRaises(ValueError):
            cross_feed_encrypt(b"data", b"", self.nonce)


if __name__ == "__main__":
    unittest.main()
