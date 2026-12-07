"""
ExamVault | ExamLock
---------------------
Experimental key-dependent substitution and cross-fed chaining
"""

import hmac
import hashlib

from app.crypto.sbox import (
    generate_sbox,
    generate_inverse_sbox,
    substitute,
    inverse_substitute,
)

from app.crypto.chaining import (
    cross_feed_encrypt,
    cross_feed_decrypt,
)


# ── Internal Key Separation ────────────────────────

def _derive_component_key(key: bytes, context: bytes) -> bytes:
    """Derive an independent key for an ExamLock component."""
    if not key:
        raise ValueError("ExamLock key cannot be empty")

    return hmac.new(key, context, hashlib.sha256).digest()


# ── ExamLock Encryption ────────────────────────────

def examlock_encrypt(
    plaintext: bytes,
    key: bytes
) -> tuple[bytes, bytes]:
    """
    Apply key-dependent substitution and cross-fed chaining.

    Returns:
        ciphertext, chaining_nonce
    """
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes")

    sbox_key = _derive_component_key(
        key, b"ExamLock-SBox-Key-v1"
    )

    chaining_key = _derive_component_key(
        key, b"ExamLock-Chaining-Key-v1"
    )

    sbox = generate_sbox(sbox_key)

    substituted = substitute(plaintext, sbox)

    ciphertext, nonce = cross_feed_encrypt(
        substituted,
        chaining_key
    )

    return ciphertext, nonce


# ── ExamLock Decryption ────────────────────────────

def examlock_decrypt(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes
) -> bytes:
    """Reverse cross-fed chaining and S-box substitution."""
    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    sbox_key = _derive_component_key(
        key, b"ExamLock-SBox-Key-v1"
    )

    chaining_key = _derive_component_key(
        key, b"ExamLock-Chaining-Key-v1"
    )

    substituted = cross_feed_decrypt(
        ciphertext,
        chaining_key,
        nonce
    )

    sbox = generate_sbox(sbox_key)
    inverse_sbox = generate_inverse_sbox(sbox)

    return inverse_substitute(
        substituted,
        inverse_sbox
    )