import hashlib
import hmac


def deterministic_bytes(key: bytes, context: bytes, length: int) -> bytes:
    """Generate deterministic pseudorandom bytes using HMAC-SHA256."""
    if not key:
        raise ValueError("Key cannot be empty")

    if length < 0:
        raise ValueError("Length cannot be negative")

    output = bytearray()
    counter = 0

    while len(output) < length:
        message = context + counter.to_bytes(4, "big")
        block = hmac.new(key, message, hashlib.sha256).digest()
        output.extend(block)
        counter += 1

    return bytes(output[:length])
