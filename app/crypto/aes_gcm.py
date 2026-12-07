import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32
NONCE_SIZE = 12

def generate_key() -> bytes:
    """Generate a secure 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)

def encrypt(
    plaintext: bytes,
    key: bytes,
    associated_data: bytes = b""
) -> tuple[bytes, bytes]:
    """Encrypt data using AES-256-GCM."""
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key")

    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)

    return ciphertext, nonce

def decrypt(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    associated_data: bytes = b""
) -> bytes:
    """Authenticate and decrypt AES-GCM ciphertext."""
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key")

    if len(nonce) != NONCE_SIZE:
        raise ValueError("AES-GCM requires a 12-byte nonce")

    aesgcm = AESGCM(key)

    return aesgcm.decrypt(
        nonce,
        ciphertext,
        associated_data
    )