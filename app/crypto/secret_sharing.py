"""
ExamVault | Cryptographic Key Management
-----------------------------------------
Shamir Secret Sharing — 2-of-3 threshold scheme
"""

import secrets


# ── Configuration ─────────────────────────────────

THRESHOLD = 2
TOTAL_SHARES = 3
FIELD_POLYNOMIAL = 0x11B


# ── Finite Field Operations ────────────────────────

def gf_multiply(a: int, b: int) -> int:
    """Multiply two values in GF(256)."""
    result = 0

    while b:
        if b & 1:
            result ^= a

        a <<= 1

        if a & 0x100:
            a ^= FIELD_POLYNOMIAL

        b >>= 1

    return result


def gf_power(base: int, exponent: int) -> int:
    """Calculate powers in GF(256)."""
    result = 1

    while exponent:
        if exponent & 1:
            result = gf_multiply(result, base)

        base = gf_multiply(base, base)
        exponent >>= 1

    return result


def gf_inverse(value: int) -> int:
    """Find the multiplicative inverse in GF(256)."""
    if value == 0:
        raise ZeroDivisionError("Zero has no multiplicative inverse")

    return gf_power(value, 254)


def gf_divide(a: int, b: int) -> int:
    """Divide two values in GF(256)."""
    if b == 0:
        raise ZeroDivisionError("Division by zero")

    return gf_multiply(a, gf_inverse(b))


# ── Secret Distribution ───────────────────────────

def split_secret(
    secret: bytes
) -> list[tuple[int, bytes]]:
    """Split a secret into three shares using a 2-of-3 scheme."""

    if not isinstance(secret, bytes):
        raise TypeError("Secret must be bytes")

    if not secret:
        raise ValueError("Secret cannot be empty")

    coefficients = secrets.token_bytes(len(secret))

    shares = []

    for x in range(1, TOTAL_SHARES + 1):
        share_data = bytearray()

        for secret_byte, coefficient in zip(secret, coefficients):
            # f(x) = secret + coefficient * x
            value = secret_byte ^ gf_multiply(coefficient, x)
            share_data.append(value)

        shares.append((x, bytes(share_data)))

    return shares


# ── Secret Reconstruction ─────────────────────────

def _interpolate(
    shares: list[tuple[int, bytes]],
    target_x: int
) -> bytes:
    """Evaluate the sharing polynomial at a given x-coordinate."""

    length = len(shares[0][1])
    result = bytearray()

    for position in range(length):
        value = 0

        for i, (xi, yi) in enumerate(shares):
            numerator = 1
            denominator = 1

            for j, (xj, _) in enumerate(shares):
                if i != j:
                    numerator = gf_multiply(
                        numerator, target_x ^ xj
                    )
                    denominator = gf_multiply(
                        denominator, xi ^ xj
                    )

            basis = gf_divide(numerator, denominator)

            value ^= gf_multiply(yi[position], basis)

        result.append(value)

    return bytes(result)


def reconstruct_secret(
    shares: list[tuple[int, bytes]]
) -> bytes:
    """Reconstruct a secret using any two or three valid shares."""

    if not isinstance(shares, list):
        raise TypeError("Shares must be provided as a list")

    if len(shares) < THRESHOLD:
        raise ValueError("At least two shares are required")

    if len(shares) > TOTAL_SHARES:
        raise ValueError("At most three shares are allowed")

    for share in shares:
        if not isinstance(share, tuple) or len(share) != 2:
            raise ValueError("Invalid share format")

        x, data = share

        if not isinstance(x, int) or isinstance(x, bool):
            raise ValueError("Share coordinate must be an integer")

        if not 1 <= x <= 255:
            raise ValueError("Invalid share coordinate")

        if not isinstance(data, bytes):
            raise TypeError("Share data must be bytes")

        if not data:
            raise ValueError("Share data cannot be empty")

    coordinates = [x for x, _ in shares]

    if len(set(coordinates)) != len(coordinates):
        raise ValueError("Duplicate share coordinates")

    lengths = {len(data) for _, data in shares}

    if len(lengths) != 1:
        raise ValueError("All shares must have equal lengths")

    # Two shares define the degree-one polynomial
    selected_shares = shares[:THRESHOLD]

    # Check that any additional share belongs to the same polynomial
    for x, data in shares[THRESHOLD:]:
        expected = _interpolate(selected_shares, x)

        if expected != data:
            raise ValueError("Inconsistent or corrupted share detected")

    return _interpolate(selected_shares, 0)