"""
ExamVault | Cryptographic Key Management
-----------------------------------------
Master key generation, separation and recovery
"""

import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.crypto.secret_sharing import (
    split_secret,
    reconstruct_secret,
)


# ── Configuration ─────────────────────────────────

MASTER_KEY_SIZE = 32
AES_KEY_SIZE = 32
EXAMLOCK_KEY_SIZE = 32

AES_INFO = b"ExamVault-AES-256-GCM-v1"
EXAMLOCK_INFO = b"ExamVault-ExamLock-v1"


# ── Key Material Structure ─────────────────────────

@dataclass
class KeyMaterial:
    aes_key: bytes
    examlock_key: bytes
    shares: list[tuple[int, bytes]]


# ── Key Derivation ──────────────────────────────────

def _derive_key(master_key: bytes, context: bytes) -> bytes:
    """Derive an independent key using HKDF-SHA256."""

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=context,
    ).derive(master_key)


def _derive_key_material(
    master_key: bytes,
    shares: list[tuple[int, bytes]]
) -> KeyMaterial:
    """Derive separate AES and ExamLock keys."""

    return KeyMaterial(
        aes_key=_derive_key(master_key, AES_INFO),
        examlock_key=_derive_key(master_key, EXAMLOCK_INFO),
        shares=shares,
    )


# ── Key Generation ──────────────────────────────────

def generate_key_material() -> KeyMaterial:
    """Generate a master key and distribute its three shares."""

    master_key = secrets.token_bytes(MASTER_KEY_SIZE)

    shares = split_secret(master_key)

    return _derive_key_material(master_key, shares)


# ── Key Recovery ────────────────────────────────────

def restore_key_material(
    shares: list[tuple[int, bytes]]
) -> KeyMaterial:
    """Restore key material using at least two valid shares."""

    master_key = reconstruct_secret(shares)

    if len(master_key) != MASTER_KEY_SIZE:
        raise ValueError("Invalid master key length")

    return _derive_key_material(master_key, shares)