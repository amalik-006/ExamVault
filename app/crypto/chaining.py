import hashlib
import hmac
import secrets


BLOCK_SIZE = 16
NONCE_SIZE = 16
STATE_SIZE = 32


def _validate_inputs(data: bytes, key: bytes, nonce: bytes) -> None:
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes")

    if not key:
        raise ValueError("Key cannot be empty")

    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be {NONCE_SIZE} bytes")


def _initial_state(key: bytes, nonce: bytes) -> bytes:
    return hmac.new(
        key,
        b"ExamLock-Initial-State-v1" + nonce,
        hashlib.sha256
    ).digest()


def _generate_mask(key: bytes, state: bytes, counter: int) -> bytes:
    message = b"ExamLock-Block-Mask-v1" + state + counter.to_bytes(8, "big")

    return hmac.new(key, message, hashlib.sha256).digest()[:BLOCK_SIZE]


def _update_state(key: bytes, state: bytes, ciphertext: bytes, counter: int) -> bytes:
    message = (
        b"ExamLock-State-Update-v1"
        + state
        + counter.to_bytes(8, "big")
        + len(ciphertext).to_bytes(4, "big")
        + ciphertext
    )

    return hmac.new(key, message, hashlib.sha256).digest()


def cross_feed_encrypt(
    plaintext: bytes,
    key: bytes,
    nonce: bytes | None = None
) -> tuple[bytes, bytes]:
    """Apply experimental cross-fed block chaining."""
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_SIZE)

    _validate_inputs(plaintext, key, nonce)

    state = _initial_state(key, nonce)
    ciphertext = bytearray()

    for counter, start in enumerate(range(0, len(plaintext), BLOCK_SIZE)):
        block = plaintext[start:start + BLOCK_SIZE]
        mask = _generate_mask(key, state, counter)

        encrypted_block = bytes(
            value ^ mask[index]
            for index, value in enumerate(block)
        )

        ciphertext.extend(encrypted_block)
        state = _update_state(key, state, encrypted_block, counter)

    return bytes(ciphertext), nonce


def cross_feed_decrypt(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes
) -> bytes:
    """Reverse experimental cross-fed block chaining."""
    _validate_inputs(ciphertext, key, nonce)

    state = _initial_state(key, nonce)
    plaintext = bytearray()

    for counter, start in enumerate(range(0, len(ciphertext), BLOCK_SIZE)):
        block = ciphertext[start:start + BLOCK_SIZE]
        mask = _generate_mask(key, state, counter)

        decrypted_block = bytes(
            value ^ mask[index]
            for index, value in enumerate(block)
        )

        plaintext.extend(decrypted_block)
        state = _update_state(key, state, block, counter)

    return bytes(plaintext)
