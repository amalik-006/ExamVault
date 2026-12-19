import os

MASK = 0xffffffff

# Our own initial state values
INITIAL_STATE = [
    0x12345678,
    0x9abcdef0,
    0x13579bdf,
    0x2468ace0,
    0xfedcba98,
    0x87654321,
    0x11223344,
    0x55667788
]

# Our own substitution box
SBOX = [
    7, 12, 2, 10,
    15, 4, 1, 9,
    0, 14, 6, 11,
    3, 8, 13, 5
]


# Circular left rotation
def rotate_left(x, n):

    return ((x << n) | (x >> (32 - n))) & MASK


# Substitute every group of 4 bits
def substitute(x):

    result = 0

    for i in range(8):

        value = (x >> (i * 4)) & 15

        new_value = SBOX[value]

        result |= new_value << (i * 4)

    return result


# Our custom hashing algorithm
def vault_hash(data):

    state = INITIAL_STATE.copy()

    # Message padding
    length = len(data)

    data += b"\x80"

    while len(data) % 16 != 8:
        data += b"\x00"

    data += length.to_bytes(8, "big")

    # Process 16-byte blocks
    for i in range(0, len(data), 16):

        block = data[i:i + 16]

        words = []

        # Divide block into four 32-bit words
        for j in range(0, 16, 4):

            word = int.from_bytes(
                block[j:j + 4], "big"
            )

            words.append(word)

        old_state = state.copy()

        # Perform 16 rounds
        for r in range(16):

            new_state = []

            for j in range(8):

                # Combine state and message word
                x = state[j] ^ words[(j + r) % 4]

                # Add neighbouring state value
                x = (x + state[(j + 1) % 8]) & MASK

                # Apply substitution
                x = substitute(x)

                # Apply circular rotation
                shift = ((r + j) % 31) + 1

                x = rotate_left(x, shift)

                # Mix with another state variable
                x = x ^ state[(j + 3) % 8]

                # Add a round-dependent value
                x = (x + (r + 1) * (j + 1)) & MASK

                new_state.append(x)

            # Update all state variables
            state = new_state

            # Rearrange state variables
            state = state[1:] + state[:1]

        # Combine previous and current states
        for j in range(8):

            state[j] = (
                state[j] + old_state[j]
            ) & MASK

    # Combine eight 32-bit values
    result = b""

    for value in state:

        result += value.to_bytes(4, "big")

    return result

# Generate password hash
def hash_password(password, salt=None, rounds=1000):

    # Generate random salt
    if salt is None:

        salt = os.urandom(16)

    # Combine password and salt
    data = salt + password.encode()

    # Repeated hashing
    for i in range(rounds):

        data = vault_hash(
            data + salt + i.to_bytes(4, "big")
        )

    # Store salt, rounds and hash together
    return (
        salt.hex()
        + ":"
        + str(rounds)
        + ":"
        + data.hex()
    )
# Compare hashes
def compare_hashes(a, b):

    if len(a) != len(b):
        return False

    result = 0

    for i in range(len(a)):

        result |= ord(a[i]) ^ ord(b[i])

    return result == 0


# Verify password
def verify_password(password, stored_hash):

    salt, rounds, old_hash = stored_hash.split(":")

    salt = bytes.fromhex(salt)

    rounds = int(rounds)

    new_hash = hash_password(
        password, salt, rounds
    )

    new_hash = new_hash.split(":")[2]

    return compare_hashes(new_hash, old_hash)

if __name__ == "__main__":

    # Test custom hashing
    hash1 = vault_hash(b"Hello").hex()
    hash2 = vault_hash(b"hello").hex()

    print("Hash 1:", hash1)
    print("Hash 2:", hash2)

    print("Hash length:", len(hash1) * 4, "bits")

    # Test avalanche effect
    h1 = vault_hash(b"Hello")
    h2 = vault_hash(b"hello")

    different_bits = 0

    for i in range(len(h1)):

        difference = h1[i] ^ h2[i]

        different_bits += bin(difference).count("1")

    print("Different bits:", different_bits)

    print(
        "Avalanche percentage:",
        different_bits / 256 * 100
    )

    # Test password protection
    password = input("\nEnter password: ")

    stored = hash_password(password)

    print("\nStored password data:")
    print(stored)

    entered = input("\nEnter password again: ")

    if verify_password(entered, stored):

        print("Correct password")

    else:

        print("Incorrect password")