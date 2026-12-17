"""
common.py - small shared helpers used by every module.

Design notes (useful for the viva):
* hmac_sha256() length-prefixes every part ("framing"). Without framing,
  HMAC(k, "ab"+"c") == HMAC(k, "a"+"bc") and an attacker could shift bytes
  between fields. Framing makes the encoding of the parts unambiguous.
* PRFStream turns a secret key into an unlimited deterministic stream of
  unbiased random numbers (HMAC-SHA256 in counter mode + rejection sampling).
  Same key + same label  ->  same permutation, which is exactly what we need
  to regenerate a centre's variant during a leak investigation.
"""
import hashlib
import hmac
import json
import re
import struct
import unicodedata

# ----------------------------------------------------------------- encoding
def canonical_json(obj) -> bytes:
    """Deterministic JSON bytes (sorted keys, no spaces) so hashes are stable."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key: bytes, *parts: bytes) -> bytes:
    """HMAC-SHA256 over length-prefixed parts."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("key must be bytes and at least 16 bytes long")
    mac = hmac.new(bytes(key), digestmod=hashlib.sha256)
    for p in parts:
        if isinstance(p, str):
            p = p.encode("utf-8")
        mac.update(struct.pack(">I", len(p)))
        mac.update(p)
    return mac.digest()


def ct_equal(a, b) -> bool:
    """Constant-time comparison (prevents timing side channels)."""
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)


def hkdf_sha256(ikm: bytes, *, salt: bytes = b"", info: bytes = b"",
                length: int = 32) -> bytes:
    """HKDF (RFC 5869). Used for KEY SEPARATION: one master secret ->
    independent sub-keys for fingerprints, watermarks, permutations, backups."""
    if length > 255 * 32:
        raise ValueError("length too large")
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def derive_key(master: bytes, purpose: str, length: int = 32) -> bytes:
    return hkdf_sha256(master, info=("examvault/" + purpose).encode(), length=length)


# --------------------------------------------------------------- randomness
class PRFStream:
    """Deterministic unbiased random numbers from (key, label)."""

    def __init__(self, key: bytes, *label: bytes):
        self._key = key
        self._label = [l.encode() if isinstance(l, str) else l for l in label]
        self._ctr = 0
        self._buf = b""

    def _refill(self):
        self._buf += hmac_sha256(self._key, *self._label, struct.pack(">Q", self._ctr))
        self._ctr += 1

    def randbelow(self, n: int) -> int:
        """Uniform integer in [0, n) using rejection sampling (no modulo bias)."""
        if n <= 0:
            raise ValueError("n must be positive")
        if n == 1:
            return 0
        limit = (1 << 64) - ((1 << 64) % n)
        while True:
            while len(self._buf) < 8:
                self._refill()
            x = int.from_bytes(self._buf[:8], "big")
            self._buf = self._buf[8:]
            if x < limit:
                return x % n

    def shuffled(self, seq):
        """Fisher-Yates shuffle (uniform over all permutations)."""
        a = list(seq)
        for i in range(len(a) - 1, 0, -1):
            j = self.randbelow(i + 1)
            a[i], a[j] = a[j], a[i]
        return a


# -------------------------------------------------------------------- text
ZW_CHARS = "\u200b\u200c\u200d\u2060\ufeff"
_ASCII_MARK = re.compile(r"\{\{WM:[A-Z2-7]+\}\}")
# the visible stamp printed on every page is also ignored when hashing text
_STAMP = re.compile(r"Centre [^\n\u2022|]*[\u2022|] Ref [0-9A-F\-]+")


def strip_marks(s: str) -> str:
    """Remove every watermark carrier (zero-width chars and ASCII markers)."""
    s = _STAMP.sub("", _ASCII_MARK.sub("", s))
    return "".join(ch for ch in s if ch not in ZW_CHARS)


def normalize_text(s: str) -> str:
    """Canonical form used for tags: NFC, no watermark chars, single spaces."""
    s = unicodedata.normalize("NFC", strip_marks(s))
    return re.sub(r"\s+", " ", s).strip()
