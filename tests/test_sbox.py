import unittest

from app.crypto.sbox import (
    generate_sbox,
    generate_inverse_sbox,
    substitute,
    inverse_substitute,
)


class TestSBox(unittest.TestCase):

    def setUp(self):
        self.key = b"examvault-test-key"
        self.sbox = generate_sbox(self.key)
        self.inverse = generate_inverse_sbox(self.sbox)

    def test_sbox_is_bijective(self):
        self.assertEqual(sorted(self.sbox), list(range(256)))

    def test_same_key_same_sbox(self):
        self.assertEqual(self.sbox, generate_sbox(self.key))

    def test_different_keys_different_sboxes(self):
        self.assertNotEqual(self.sbox, generate_sbox(b"another-key"))

    def test_inverse_mapping(self):
        for value in range(256):
            self.assertEqual(self.inverse[self.sbox[value]], value)

    def test_substitution_round_trip(self):
        original = bytes(range(256))
        encrypted = substitute(original, self.sbox)
        recovered = inverse_substitute(encrypted, self.inverse)
        self.assertEqual(original, recovered)

    def test_empty_key_rejected(self):
        with self.assertRaises(ValueError):
            generate_sbox(b"")


if __name__ == "__main__":
    unittest.main()
