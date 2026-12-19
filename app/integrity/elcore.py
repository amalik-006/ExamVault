"""
elcore.py - ExamLock-Core (EL-Core): OUR OWN keyed permutation, generator and fingerprint.

No SHA, no HMAC, no AES inside this file. Everything is built from
  add (mod 2^64), rotate, XOR   and   a KEY-DEPENDENT S-BOX that we generate ourselves.

WHAT IS OURS
  1. The permutation P (4 x 64-bit words, 16 rounds). One round =
        two ARX "column" steps with different rotation amounts,
        a round constant injected into one addition,
        a byte-wise S-box layer on two of the four words (the pair alternates each round),
        a cross-feed rotation of the words (a,b,c,d) -> (b,c,d,a).
     Every step is a bijection, so P is a permutation.
  2. The key-dependent S-box: Fisher-Yates over 0..255 driven by an ARX-only variant
     of P (stage 1 of our key schedule). Different key -> different S-box.
  3. Round constants and start constants: fractional bits of sqrt(prime)
     ("nothing up my sleeve").
  4. ELStream  - key-driven random numbers; used to make the CENTRE-BOUND QUESTION ORDER.
  5. el_hash   - keyed, order-sensitive fingerprint; used for the variant fingerprint
                 and the per-question fingerprints (EL-FP).

HONEST STATUS
  * The mode is "sponge-like": absorb 16-byte blocks into 2 words (rate), keep 2 words
    (capacity), squeeze from the rate. That structure is public knowledge; the PERMUTATION,
    S-box generation, constants and how we use it are our own design.
  * ARX + S-box designs exist in the literature; we do NOT claim EL-Core is new to the world
    and we have NOT had it cryptanalysed. We test it statistically (tests/integrity/
    test_elcore.py: avalanche, key sensitivity, uniformity, collisions). It is an EDUCATIONAL,
    EXPERIMENTAL algorithm. The trusted layers (AES-GCM, HMAC audit chain) stay in place.
  * The 32-byte key passed in is derived from the master key with a standard KDF
    (common.derive_key); we did not invent the KDF.
"""
from functools import lru_cache
from math import isqrt

M64 = (1 << 64) - 1
ROUNDS = 16          # full permutation
KEY_ROUNDS = 24      # stage-1 (ARX only) used to build the S-box
RATE = 16            # bytes absorbed / squeezed per permutation
ROT = (19, 43, 7, 37)


def _primes(n):
    out, c = [], 2
    while len(out) < n:
        if all(c % p for p in out):
            out.append(c)
        c += 1
    return out


_P = _primes(40)
RC = [isqrt(p << 128) & M64 for p in _P[:32]]          # round constants
C0 = [isqrt(p << 128) & M64 for p in _P[32:36]]         # start constants
C1 = [isqrt(p << 128) & M64 for p in _P[36:40]]


def rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & M64


def _sub_word(w: int, table: bytes) -> int:
    return int.from_bytes(w.to_bytes(8, "little").translate(table), "little")


def _round(s, r, table):
    a, b, c, d = s
    a = (a + b) & M64
    d = rotl(d ^ a, ROT[0])
    c = (c + d) & M64
    b = rotl(b ^ c, ROT[1])
    a = (a + b + RC[r % 32]) & M64
    d = rotl(d ^ a, ROT[2])
    c = (c + d) & M64
    b = rotl(b ^ c, ROT[3])
    if table is not None:
        if r % 2 == 0:
            a, c = _sub_word(a, table), _sub_word(c, table)
        else:
            b, d = _sub_word(b, table), _sub_word(d, table)
    return [b, c, d, a]


def permute(state, table, rounds=ROUNDS):
    s = list(state)
    for r in range(rounds):
        s = _round(s, r, table)
    return s


# ------------------------------------------------------------ key schedule
def _key_words(key: bytes):
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("EL-Core key must be exactly 32 bytes")
    return [int.from_bytes(key[i * 8:(i + 1) * 8], "little") for i in range(4)]


@lru_cache(maxsize=64)
def keyed_sbox(key: bytes) -> bytes:
    """Stage 1: ARX-only permutation drives a Fisher-Yates shuffle -> key-dependent bijective S-box."""
    s = [k ^ c for k, c in zip(_key_words(key), C0)]
    s = permute(s, None, KEY_ROUNDS)
    buf, vals = [], list(range(256))
    def draw():
        nonlocal s, buf
        while not buf:
            s = permute(s, None, KEY_ROUNDS)
            buf = [s[0], s[1]]
        return buf.pop()
    def below(n):
        limit = (1 << 64) - ((1 << 64) % n)
        while True:
            x = draw()
            if x < limit:
                return x % n
    for i in range(255, 0, -1):
        j = below(i + 1)
        vals[i], vals[j] = vals[j], vals[i]
    return bytes(vals)


# ----------------------------------------------------------------- sponge
class ELSponge:
    def __init__(self, key: bytes, domain: bytes = b""):
        self.table = keyed_sbox(bytes(key))
        k = _key_words(bytes(key))
        s = [x ^ c for x, c in zip(k, C1)]
        s = permute(s, self.table)
        s = permute(s, self.table)
        self.s, self.buf, self.squeezing = s, bytearray(), False
        self.absorb(len(domain).to_bytes(8, "big") + domain)

    def _absorb_block(self, blk: bytes):
        self.s[0] ^= int.from_bytes(blk[:8], "little")
        self.s[1] ^= int.from_bytes(blk[8:], "little")
        self.s = permute(self.s, self.table)

    def absorb(self, data: bytes):
        if self.squeezing:
            raise ValueError("cannot absorb after squeezing")
        self.buf += data
        while len(self.buf) >= RATE:
            self._absorb_block(bytes(self.buf[:RATE]))
            del self.buf[:RATE]

    def absorb_framed(self, *parts: bytes):
        """Length-prefix every part so ('ab','c') and ('a','bc') differ."""
        for p in parts:
            if isinstance(p, str):
                p = p.encode()
            self.absorb(len(p).to_bytes(8, "big") + p)

    def _finish(self):
        pad = bytes(self.buf) + b"\x80"
        pad += b"\x00" * (RATE - len(pad))
        self.s[2] ^= 1                              # capacity flag: end of input
        self._absorb_block(pad)
        self.buf = bytearray()
        self.squeezing = True

    def squeeze(self, n: int) -> bytes:
        if not self.squeezing:
            self._finish()
        out = bytearray()
        while len(out) < n:
            out += self.s[0].to_bytes(8, "little") + self.s[1].to_bytes(8, "little")
            self.s = permute(self.s, self.table)
        return bytes(out[:n])


def el_hash(key: bytes, domain: bytes, *parts, out_len: int = 32) -> bytes:
    """Keyed, order-sensitive fingerprint of a list of parts."""
    sp = ELSponge(key, domain)
    sp.absorb_framed(*parts)
    return sp.squeeze(out_len)


# ----------------------------------------------------------------- stream
class ELStream:
    """Key-driven random numbers (same interface as common.PRFStream)."""

    def __init__(self, key: bytes, *label):
        self._sp = ELSponge(key, b"stream")
        self._sp.absorb_framed(*label)
        self._buf = b""

    def _next64(self) -> int:
        if len(self._buf) < 8:
            self._buf += self._sp.squeeze(16)
        x, self._buf = int.from_bytes(self._buf[:8], "big"), self._buf[8:]
        return x

    def randbelow(self, n: int) -> int:
        if n <= 0:
            raise ValueError("n must be positive")
        if n == 1:
            return 0
        limit = (1 << 64) - ((1 << 64) % n)
        while True:
            x = self._next64()
            if x < limit:
                return x % n

    def shuffled(self, seq):
        a = list(seq)
        for i in range(len(a) - 1, 0, -1):
            j = self.randbelow(i + 1)
            a[i], a[j] = a[j], a[i]
        return a
