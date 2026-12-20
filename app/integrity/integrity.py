"""
integrity.py - SHA-256 checks, Merkle tree and keyed variant fingerprints.

* sha256_file / FileIntegrityStore : "has this stored file changed?" (ciphertexts,
  backups). Plain SHA-256 detects accidental or malicious change of a file whose
  digest was recorded earlier. It is NOT authentication by itself (anyone can
  recompute it) - real ciphertext authenticity comes from AES-GCM.
* Merkle tree (RFC 6962 style) over the questions of a variant: tells us exactly
  WHICH question changed, not just "something changed".
    - leaf and inner nodes are domain separated (0x00 / 0x01) -> no
      second-preimage trick of presenting an inner node as a leaf.
    - odd nodes are NOT duplicated (duplication makes different question lists
      share one root).
    - leaves are keyed (HMAC) so a stolen registry does not reveal question text.
* variant fingerprint = HMAC-SHA256(fp_key, exam, centre, variant, merkle_root).
  Keyed, so nobody can forge a fingerprint to frame another centre.
"""
import hashlib
import os
import time
from dataclasses import dataclass, field

from .common import canonical_json, ct_equal, hmac_sha256, normalize_text, sha256_hex
from .elcore import el_hash


# ------------------------------------------------------------------ files
def sha256_file(path, chunk=1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


class FileIntegrityStore:
    """Records SHA-256 of stored files at write time and re-checks them later."""

    def __init__(self, db):
        self.db = db

    def register(self, path) -> str:
        digest = sha256_file(path)
        with self.db.transaction():
            self.db.execute("DELETE FROM file_digests WHERE path=?", (str(path),))
            self.db.execute("INSERT INTO file_digests(path,sha256,size,created_ts) VALUES(?,?,?,?)",
                            (str(path), digest, os.path.getsize(path), time.time()))
        return digest

    def verify(self, path) -> dict:
        row = self.db.fetchone("SELECT sha256,size FROM file_digests WHERE path=?", (str(path),))
        if not row:
            return {"path": str(path), "ok": False, "reason": "no digest registered"}
        if not os.path.exists(path):
            return {"path": str(path), "ok": False, "reason": "file missing"}
        ok = ct_equal(sha256_file(path), row[0])
        return {"path": str(path), "ok": ok, "reason": "ok" if ok else "SHA-256 mismatch - file modified"}

    def verify_all(self) -> list:
        return [self.verify(r[0]) for r in self.db.fetchall("SELECT path FROM file_digests")]


# ----------------------------------------------------------------- merkle
def leaf_hash(fp_key: bytes, item: dict) -> bytes:
    return hmac_sha256(fp_key, b"\x00leaf", canonical_json(item))


def _node(l: bytes, r: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + l + r).digest()


def merkle_root(leaves: list) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2                      # largest power of two < n
    return _node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def question_item(q: dict) -> dict:
    """What gets hashed for one displayed question."""
    return {"qid": q["qid"], "text": normalize_text(q["text"]),
            "options": [normalize_text(o) for o in q.get("options", [])]}


def compute_leaves(fp_key: bytes, questions: list) -> list:
    return [leaf_hash(fp_key, question_item(q)) for q in questions]


def fingerprint(fp_key: bytes, exam_id: str, centre_id: str, variant_id: str, leaves: list) -> str:
    return hmac_sha256(fp_key, b"fingerprint", exam_id, centre_id, variant_id,
                       merkle_root(leaves)).hex()


def elfp_leaves(el_key: bytes, questions: list) -> list:
    """EL-FP (our own algorithm, elcore.py): one 16-byte fingerprint per displayed question.
    The position is part of the input, so moving a question changes its leaf."""
    return [el_hash(el_key, b"elfp-leaf", str(i + 1), canonical_json(question_item(q)), out_len=16)
            for i, q in enumerate(questions)]


def elfp_root(el_key: bytes, exam_id: str, centre_id: str, variant_id: str, leaves: list) -> str:
    return el_hash(el_key, b"elfp-root", exam_id, centre_id, variant_id, *leaves, out_len=32).hex()


def payload_digest(payload: bytes) -> str:
    """Plain SHA-256 of the exact payload (the 'expected integrity digest')."""
    return sha256_hex(payload)


@dataclass
class VerificationResult:
    ok: bool
    reason: str
    changed_positions: list = field(default_factory=list)   # 1-based positions

    def __str__(self):
        extra = f" (changed question positions: {self.changed_positions})" if self.changed_positions else ""
        return ("VERIFIED - " if self.ok else "INTEGRITY FAILURE - ") + self.reason + extra
