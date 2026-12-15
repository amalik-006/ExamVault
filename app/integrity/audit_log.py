"""
audit_log.py - HMAC hash-chained, tamper-evident audit log.

entry_hash(n) = HMAC(key, seq, ts, actor, action, details, prev_hash)
prev_hash(n)  = entry_hash(n-1)

Why HMAC and not a plain SHA-256 chain?
  A plain hash chain can be rebuilt from scratch by anyone who can write to the
  database (edit a row, recompute every later hash). With HMAC the attacker also
  needs the secret key, which must be stored OUTSIDE the database (env / vault).

Why checkpoints?
  A chain alone cannot detect deleted TAIL entries. export_checkpoint() saves
  (seq, head_hash) signed with HMAC to an external place (file, e-mail, print).
  verify(checkpoint=...) then detects truncation and full rewrites.

Fork prevention: prev_hash has a UNIQUE index, so two writers can never append
two different entries on top of the same parent.
"""
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .common import canonical_json, ct_equal, hmac_sha256, sha256_hex

GENESIS = sha256_hex(b"EXAMVAULT-GENESIS-v1")


@dataclass
class LogEntry:
    seq: int
    ts: str
    actor: str
    action: str
    details: dict
    prev_hash: str
    entry_hash: str


@dataclass
class VerifyResult:
    ok: bool
    checked: int
    valid_prefix: int                      # entries 1..valid_prefix are trustworthy
    problems: list = field(default_factory=list)

    def summary(self) -> str:
        if self.ok:
            return f"AUDIT LOG OK - {self.checked} entries verified"
        first = self.problems[0]
        return (f"AUDIT LOG TAMPERED - first problem at entry #{first['seq']}: "
                f"{first['problem']} (entries 1..{self.valid_prefix} still trusted)")


class AuditLog:
    def __init__(self, db, hmac_key: bytes):
        self.db, self._key = db, hmac_key

    # ------------------------------------------------------------- hashing
    def _hash(self, seq, ts, actor, action, details_json, prev_hash) -> str:
        return hmac_sha256(self._key, str(seq), ts, actor, action,
                           details_json, prev_hash).hex()

    # -------------------------------------------------------------- append
    def append(self, actor: str, action: str, details: dict | None = None,
               ts: str | None = None) -> LogEntry:
        details_json = canonical_json(details or {}).decode()
        ts = ts or datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        with self.db.transaction():
            row = self.db.fetchone(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
                + self.db.for_update)
            seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS)
            h = self._hash(seq, ts, actor, action, details_json, prev)
            self.db.execute(
                "INSERT INTO audit_log(seq,ts,actor,action,details,prev_hash,entry_hash)"
                " VALUES(?,?,?,?,?,?,?)", (seq, ts, actor, action, details_json, prev, h))
        return LogEntry(seq, ts, actor, action, json.loads(details_json), prev, h)

    # ---------------------------------------------------------------- read
    def entries(self, limit: int | None = None):
        sql = "SELECT seq,ts,actor,action,details,prev_hash,entry_hash FROM audit_log ORDER BY seq"
        if limit:
            sql += f" LIMIT {int(limit)}"
        return [LogEntry(r[0], r[1], r[2], r[3], json.loads(r[4]), r[5], r[6])
                for r in self.db.fetchall(sql)]

    def head(self):
        row = self.db.fetchone("SELECT seq, entry_hash, ts FROM audit_log ORDER BY seq DESC LIMIT 1")
        return {"seq": row[0], "head_hash": row[1], "ts": row[2]} if row else \
               {"seq": 0, "head_hash": GENESIS, "ts": None}

    # -------------------------------------------------------------- verify
    def verify(self, checkpoint: dict | None = None) -> VerifyResult:
        rows = self.db.fetchall(
            "SELECT seq,ts,actor,action,details,prev_hash,entry_hash FROM audit_log ORDER BY seq")
        problems, prev, expected_seq, valid_prefix = [], GENESIS, 1, None
        by_seq = {}
        for seq, ts, actor, action, details, prev_hash, entry_hash in rows:
            bad = []
            if seq != expected_seq:
                bad.append(f"sequence gap (expected #{expected_seq}, found #{seq}) - entry deleted or inserted")
            if not ct_equal(prev_hash, prev):
                bad.append("prev_hash does not link to previous entry - chain broken")
            recomputed = self._hash(seq, ts, actor, action, details, prev_hash)
            if not ct_equal(recomputed, entry_hash):
                bad.append("entry content does not match its HMAC - entry modified")
            for b in bad:
                problems.append({"seq": seq, "problem": b})
            if bad and valid_prefix is None:
                valid_prefix = expected_seq - 1
            by_seq[seq] = entry_hash
            prev, expected_seq = entry_hash, seq + 1
        if checkpoint is not None:
            problems += self._check_checkpoint(checkpoint, by_seq)
        if valid_prefix is None:
            # chain itself is consistent; a checkpoint "history rewritten" means we cannot
            # tell where, so trust nothing; truncation/forged checkpoint leave kept rows valid
            rewritten = any("rewritten" in p["problem"] for p in problems)
            valid_prefix = 0 if rewritten else len(rows)
        return VerifyResult(not problems, len(rows), max(valid_prefix, 0), problems)

    def _check_checkpoint(self, cp, by_seq):
        want = hmac_sha256(self._key, "ckpt", str(cp["seq"]), cp["head_hash"], str(cp["ts"])).hex()
        if not ct_equal(want, cp.get("mac", "")):
            return [{"seq": cp.get("seq", 0), "problem": "checkpoint signature invalid (checkpoint forged)"}]
        if cp["seq"] == 0:
            return []
        if cp["seq"] not in by_seq:
            return [{"seq": cp["seq"], "problem": "log is shorter than checkpoint - entries truncated"}]
        if not ct_equal(by_seq[cp["seq"]], cp["head_hash"]):
            return [{"seq": cp["seq"], "problem": "entry hash differs from checkpoint - history rewritten"}]
        return []

    # ---------------------------------------------------------- checkpoint
    def make_checkpoint(self) -> dict:
        h = self.head()
        mac = hmac_sha256(self._key, "ckpt", str(h["seq"]), h["head_hash"], str(h["ts"])).hex()
        return {**h, "mac": mac}

    def export_checkpoint(self, path) -> dict:
        cp = self.make_checkpoint()
        with open(path, "w") as f:
            json.dump(cp, f)
        return cp

    @staticmethod
    def load_checkpoint(path) -> dict:
        with open(path) as f:
            return json.load(f)
