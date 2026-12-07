"""
ExamVault | Key Management Tests
---------------------------------
Testing key generation, separation and recovery
"""

import unittest

from app.crypto.key_manager import (
    generate_key_material,
    restore_key_material,
)

# ── Test Suite ─────────────────────────────────────

class TestKeyManager(unittest.TestCase):

    def setUp(self):
        self.material = generate_key_material()

    def test_aes_key_length(self):
        self.assertEqual(len(self.material.aes_key), 32)

    def test_examlock_key_length(self):
        self.assertEqual(len(self.material.examlock_key), 32)

    def test_keys_are_separate(self):
        self.assertNotEqual(
            self.material.aes_key,
            self.material.examlock_key
        )

    def test_three_shares_generated(self):
        self.assertEqual(len(self.material.shares), 3)

    def test_two_shares_restore_keys(self):
        recovered = restore_key_material(
            self.material.shares[:2]
        )

        self.assertEqual(
            recovered.aes_key,
            self.material.aes_key
        )

        self.assertEqual(
            recovered.examlock_key,
            self.material.examlock_key
        )

    def test_alternate_pair_restores_keys(self):
        recovered = restore_key_material([
            self.material.shares[0],
            self.material.shares[2],
        ])

        self.assertEqual(
            recovered.aes_key,
            self.material.aes_key
        )

    def test_single_share_rejected(self):
        with self.assertRaises(ValueError):
            restore_key_material(
                [self.material.shares[0]]
            )

    def test_new_generation_produces_new_keys(self):
        another = generate_key_material()

        self.assertNotEqual(
            self.material.aes_key,
            another.aes_key
        )

if __name__ == "__main__":
    unittest.main()