"""
ExamVault | Cryptographic Pipeline
-----------------------------------
Combines experimental ExamLock with AES-256-GCM protection
"""

import hashlib
import hmac

from cryptography.exceptions import InvalidTag

from app.crypto.examlock import (
    examlock_encrypt,
    examlock_decrypt,
)

from app.crypto.aes_gcm import (
    encrypt as aes_encrypt,
    decrypt as aes_decrypt,
)


# ── Package Configuration ──────────────────────────

MAGIC = b"EVP1"
CHAINING_NONCE_SIZE = 16
FINGERPRINT_SIZE = 32

HEADER_SIZE = len(MAGIC) + CHAINING_NONCE_SIZE + FINGERPRINT_SIZE


# ── Encryption Pipeline ─────────────────────────────

def encrypt_exam(
    plaintext: bytes,
    aes_key: bytes,
    examlock_key: bytes,
    associated_data: bytes = b"",
) -> tuple[bytes, bytes]:
    """
    Apply ExamLock transformation followed by AES-GCM encryption.

    Returns:
        encrypted_package, aes_nonce
    """
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes")

    if not isinstance(associated_data, bytes):
        raise TypeError("Associated data must be bytes")

    # Experimental ExamLock transformation
    transformed, chaining_nonce = examlock_encrypt(
        plaintext,
        examlock_key
    )

    # Experimental fingerprint of original plaintext
    fingerprint = hashlib.sha256(plaintext).digest()

    # Package the metadata with transformed data
    package = (
        MAGIC
        + chaining_nonce
        + fingerprint
        + transformed
    )

    # Trusted authenticated encryption layer
    encrypted_package, aes_nonce = aes_encrypt(
        package,
        aes_key,
        associated_data
    )

    return encrypted_package, aes_nonce


# ── Decryption Pipeline ─────────────────────────────

def decrypt_exam(
    encrypted_package: bytes,
    aes_key: bytes,
    examlock_key: bytes,
    aes_nonce: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """
    Verify AES-GCM authentication and reverse ExamLock.

    Returns:
        Original plaintext
    """

    if not isinstance(encrypted_package, bytes):
        raise TypeError("Encrypted package must be bytes")

    if not isinstance(associated_data, bytes):
        raise TypeError("Associated data must be bytes")

    # Authenticate and decrypt before processing anything else
    package = aes_decrypt(
        encrypted_package,
        aes_key,
        aes_nonce,
        associated_data
    )

    # Validate package structure
    if len(package) < HEADER_SIZE:
        raise ValueError("Invalid ExamVault package")

    if package[:len(MAGIC)] != MAGIC:
        raise ValueError("Invalid package format")

    # Extract protected metadata
    offset = len(MAGIC)

    chaining_nonce = package[
        offset:offset + CHAINING_NONCE_SIZE
    ]

    offset += CHAINING_NONCE_SIZE

    expected_fingerprint = package[
        offset:offset + FINGERPRINT_SIZE
    ]

    offset += FINGERPRINT_SIZE

    transformed = package[offset:]

    # Reverse the experimental ExamLock transformation
    plaintext = examlock_decrypt(
        transformed,
        examlock_key,
        chaining_nonce
    )

    # Verify experimental fingerprint
    actual_fingerprint = hashlib.sha256(plaintext).digest()

    if not hmac.compare_digest(
        actual_fingerprint,
        expected_fingerprint
    ):
        raise ValueError("ExamLock fingerprint verification failed")

    return plaintext