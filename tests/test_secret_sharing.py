"""
ExamVault | Secret Sharing Tests
---------------------------------
Testing 2-of-3 threshold reconstruction
"""

import unittest

from app.crypto.secret_sharing import (
    split_secret,
    reconstruct_secret,
    gf_multiply,
    gf_inverse,
)


# ── Test Suite ────────────────────────────────────

class TestSecretSharing(unittest.TestCase):

    def setUp(self):
        self.secret = b"ExamVault-256-bit-test-key!!"
        self.shares = split_secret(self.secret)

    def test_three_shares_generated(self):
        self.assertEqual(len(self.shares), 3)

    def test_share_coordinates(self):
        coordinates = [x for x, _ in self.shares]
        self.assertEqual(coordinates, [1, 2, 3])

    def test_first_two_reconstruct(self):
        recovered = reconstruct_secret(self.shares[:2])
        self.assertEqual(recovered, self.secret)

    def test_first_and_third_reconstruct(self):
        recovered = reconstruct_secret(
            [self.shares[0], self.shares[2]]
        )
        self.assertEqual(recovered, self.secret)

    def test_second_and_third_reconstruct(self):
        recovered = reconstruct_secret(self.shares[1:])
        self.assertEqual(recovered, self.secret)

    def test_all_three_reconstruct(self):
        recovered = reconstruct_secret(self.shares)
        self.assertEqual(recovered, self.secret)

    def test_single_share_rejected(self):
        with self.assertRaises(ValueError):
            reconstruct_secret([self.shares[0]])

    def test_duplicate_shares_rejected(self):
        with self.assertRaises(ValueError):
            reconstruct_secret(
                [self.shares[0], self.shares[0]]
            )

    def test_corrupted_extra_share_rejected(self):
        x, data = self.shares[2]
        corrupted = bytes([data[0] ^ 1]) + data[1:]

        with self.assertRaises(ValueError):
            reconstruct_secret([
                self.shares[0],
                self.shares[1],
                (x, corrupted)
            ])

    def test_empty_secret_rejected(self):
        with self.assertRaises(ValueError):
            split_secret(b"")

    def test_different_splits_produce_different_shares(self):
        another_split = split_secret(self.secret)
        self.assertNotEqual(self.shares, another_split)

    def test_field_inverse(self):
        for value in range(1, 256):
            self.assertEqual(
                gf_multiply(value, gf_inverse(value)),
                1
            )


if __name__ == "__main__":
    unittest.main()