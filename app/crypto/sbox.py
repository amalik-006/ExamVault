from app.crypto.deterministic import deterministic_bytes


def generate_sbox(key: bytes) -> list[int]:
    """Generate a deterministic, key-dependent bijective S-box."""
    if not key:
        raise ValueError("Key cannot be empty")

    values = list(range(256))
    random_bytes = deterministic_bytes(
        key,
        b"ExamLock-SBox-v1",
        256 * 4
    )

    # Fisher-Yates shuffle using deterministic pseudorandom values
    for i in range(255, 0, -1):
        offset = (255 - i) * 4
        random_value = int.from_bytes(
            random_bytes[offset:offset + 4],
            "big"
        )
        j = random_value % (i + 1)
        values[i], values[j] = values[j], values[i]

    return values


def generate_inverse_sbox(sbox: list[int]) -> list[int]:
    """Generate the inverse mapping of a bijective S-box."""
    if len(sbox) != 256 or set(sbox) != set(range(256)):
        raise ValueError("S-box must be a permutation of values 0–255")

    inverse = [0] * 256

    for original, substituted in enumerate(sbox):
        inverse[substituted] = original

    return inverse


def substitute(data: bytes, sbox: list[int]) -> bytes:
    """Apply S-box substitution to each byte."""
    if len(sbox) != 256 or set(sbox) != set(range(256)):
        raise ValueError("Invalid S-box")

    return bytes(sbox[value] for value in data)


def inverse_substitute(data: bytes, inverse_sbox: list[int]) -> bytes:
    """Reverse S-box substitution."""
    if len(inverse_sbox) != 256 or set(inverse_sbox) != set(range(256)):
        raise ValueError("Invalid inverse S-box")

    return bytes(inverse_sbox[value] for value in data)
