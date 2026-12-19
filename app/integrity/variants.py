"""
variants.py - ExamLock part B/D: centre-bound question transposition, variant
identification and the variant registry.

Every centre receives the same exam but with
  * a different ORDER of questions        (transposition)
  * a different ORDER of MCQ options      (extra fingerprint capacity)
both derived from a secret key, so the order itself is a fingerprint that
survives photographs, re-typing and watermark removal.

Traceability design (the algorithmic part):
  Random permutations of n questions agree in about 1 position, but unlucky
  pairs can agree in many. We therefore reject candidates until every new
  variant differs from the original paper and from every already-issued variant
  in at least d_min positions (Hamming distance). A leaked fragment then points
  to ONE centre, not two. If the space gets crowded d_min is relaxed step by
  step and the achieved distance is recorded.

Interface with Adina (ExamLock chaining + AES-GCM):
  Variant.to_payload()  -> canonical JSON bytes that Adina encrypts
  Variant.metadata()    -> {"order": [...], "option_orders": {...}} must be stored
                           encrypted (pass protect/unprotect to VariantRegistry)
  Variant.answers       -> answer key for marking; NEVER put it in the payload
"""
import json
import math
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .common import canonical_json, ct_equal, derive_key
from .elcore import ELStream, el_hash
from .integrity import (VerificationResult, compute_leaves, elfp_leaves, elfp_root,
                        fingerprint, payload_digest)


class VariantCapacityError(Exception):
    pass


@dataclass(frozen=True)
class Question:
    qid: str
    text: str
    options: tuple = ()
    answer: int | None = None          # index into ORIGINAL options


@dataclass
class Variant:
    exam_id: str
    centre_id: str
    variant_id: str
    order: list                         # order[i] = original index shown at position i
    option_orders: dict                 # qid -> [original option index per shown slot]
    questions: list                     # displayed: [{"qid","text","options"}]
    fingerprint: str
    payload_digest: str
    leaves_hex: list
    answers: dict = field(default_factory=dict)    # qid -> shown option index
    min_distance: int = 0
    elfp_leaves: list = field(default_factory=list)   # EL-FP (own algorithm), hex
    elfp_root: str = ""

    def to_payload(self) -> bytes:
        return canonical_json({"v": 1, "exam_id": self.exam_id, "centre_id": self.centre_id,
                               "variant_id": self.variant_id, "questions": self.questions})

    def metadata(self) -> dict:
        return {"order": self.order, "option_orders": self.option_orders}


def hamming(a: list, b: list) -> int:
    return sum(1 for x, y in zip(a, b) if x != y)


def _build_variant(fp_key, el_key, exam_id, centre_id, vid, questions, order, option_orders, min_distance):
    shown = []
    for orig in order:
        q = questions[orig]
        opts = list(q.options)
        if q.qid in option_orders:
            opts = [q.options[j] for j in option_orders[q.qid]]
        shown.append({"qid": q.qid, "text": q.text, "options": opts})
    leaves = compute_leaves(fp_key, shown)
    answers = {q.qid: option_orders[q.qid].index(q.answer) if q.qid in option_orders else q.answer
               for q in questions if q.answer is not None}
    v = Variant(exam_id, centre_id, vid, list(order), {k: list(x) for k, x in option_orders.items()},
                shown, fingerprint(fp_key, exam_id, centre_id, vid, leaves), "",
                [l.hex() for l in leaves], answers, min_distance)
    v.payload_digest = payload_digest(v.to_payload())
    el = elfp_leaves(el_key, shown)
    v.elfp_leaves = [x.hex() for x in el]
    v.elfp_root = elfp_root(el_key, exam_id, centre_id, vid, el)
    return v


class VariantRegistry:
    """Stores issued variants. `protect`/`unprotect` let Adina's AES-GCM layer
    encrypt the sensitive metadata columns."""

    def __init__(self, db, protect=None, unprotect=None):
        self.db = db
        self._p = protect or (lambda s: s)
        self._u = unprotect or (lambda s: s)

    def save(self, v: Variant):
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO exam_variants(exam_id,centre_id,variant_id,fingerprint,payload_digest,"
                "order_json,option_json,leaves_json,created_ts) VALUES(?,?,?,?,?,?,?,?,?)",
                (v.exam_id, v.centre_id, v.variant_id, v.fingerprint, v.payload_digest,
                 self._p(json.dumps(v.order)), self._p(json.dumps(v.option_orders)),
                 self._p(json.dumps({"hmac": v.leaves_hex, "elfp": v.elfp_leaves, "elfp_root": v.elfp_root})),
                 datetime.now(timezone.utc).isoformat(timespec="seconds")))

    def _row(self, r):
        lv = json.loads(self._u(r[7]))
        if isinstance(lv, list):                       # rows written before EL-FP existed
            lv = {"hmac": lv, "elfp": None, "elfp_root": None}
        return {"exam_id": r[0], "centre_id": r[1], "variant_id": r[2], "fingerprint": r[3],
                "payload_digest": r[4], "order": json.loads(self._u(r[5])),
                "option_orders": json.loads(self._u(r[6])), "leaves": lv["hmac"],
                "elfp_leaves": lv["elfp"], "elfp_root": lv["elfp_root"]}

    _COLS = "exam_id,centre_id,variant_id,fingerprint,payload_digest,order_json,option_json,leaves_json"

    def get(self, exam_id, centre_id):
        r = self.db.fetchone(f"SELECT {self._COLS} FROM exam_variants WHERE exam_id=? AND centre_id=?",
                             (exam_id, centre_id))
        return self._row(r) if r else None

    def by_exam(self, exam_id):
        return [self._row(r) for r in self.db.fetchall(
            f"SELECT {self._COLS} FROM exam_variants WHERE exam_id=? ORDER BY centre_id", (exam_id,))]

    def by_variant_id(self, variant_id):
        rows = self.db.fetchall(f"SELECT {self._COLS} FROM exam_variants WHERE variant_id=?", (variant_id,))
        return [self._row(r) for r in rows]


class VariantGenerator:
    def __init__(self, master_key: bytes, registry: VariantRegistry,
                 d_min_ratio: float = 0.75, max_attempts: int = 400):
        self.fp_key = derive_key(master_key, "variant-fingerprint")
        self._order_key = derive_key(master_key, "variant-order")
        self._opt_key = derive_key(master_key, "variant-options")
        self._vid_key = derive_key(master_key, "variant-id")
        self._el_key = derive_key(master_key, "variant-elfp")
        self.registry, self.ratio, self.max_attempts = registry, d_min_ratio, max_attempts

    # ------------------------------------------------------------ helpers
    def _option_orders(self, exam_id, centre_id, questions):
        out = {}
        for q in questions:
            k = len(q.options)
            if k >= 2:
                s = ELStream(self._opt_key, exam_id, centre_id, q.qid)
                out[q.qid] = s.shuffled(range(k))
        return out

    def variant_id(self, exam_id, centre_id) -> str:
        return el_hash(self._vid_key, b"variant-id", exam_id, centre_id, out_len=8).hex().upper()

    # ----------------------------------------------------------- generate
    def generate(self, exam_id: str, centre_id: str, questions: list) -> Variant:
        n = len(questions)
        if n < 3:
            raise ValueError("need at least 3 questions to create distinguishable variants")
        if len({q.qid for q in questions}) != n:
            raise ValueError("question ids must be unique")
        if self.registry.get(exam_id, centre_id):
            raise ValueError(f"variant for centre {centre_id!r} already issued - use rebuild()")
        refs = [list(range(n))] + [e["order"] for e in self.registry.by_exam(exam_id)]
        if n < 20 and len(refs) > math.factorial(n):
            raise VariantCapacityError("more centres than possible orderings")
        need = max(1, math.ceil(self.ratio * n))
        for attempt in range(self.max_attempts):
            if attempt and attempt % 25 == 0 and need > 1:
                need -= 1                                   # relax slowly
            order = ELStream(self._order_key, exam_id, centre_id, str(attempt)).shuffled(range(n))
            dist = min(hamming(order, r) for r in refs)
            if dist >= need:
                v = _build_variant(self.fp_key, self._el_key, exam_id, centre_id, self.variant_id(exam_id, centre_id),
                                   questions, order, self._option_orders(exam_id, centre_id, questions), dist)
                self.registry.save(v)
                return v
        raise VariantCapacityError("could not find an ordering that is distinct enough")

    def rebuild(self, exam_id: str, centre_id: str, questions: list) -> Variant:
        """Re-create an issued variant from the stored (decrypted) metadata."""
        e = self.registry.get(exam_id, centre_id)
        if not e:
            raise KeyError("no such variant")
        return _build_variant(self.fp_key, self._el_key, exam_id, centre_id, e["variant_id"], questions,
                              e["order"], e["option_orders"], 0)

    # ------------------------------------------------------------- verify
    def verify_payload(self, exam_id: str, centre_id: str, payload: bytes) -> VerificationResult:
        stored = self.registry.get(exam_id, centre_id)
        if not stored:
            return VerificationResult(False, "variant not registered")
        try:
            doc = json.loads(payload.decode("utf-8"))
            qs = doc["questions"]
        except Exception:
            return VerificationResult(False, "payload is not a valid ExamLock document")
        if doc.get("exam_id") != exam_id or doc.get("centre_id") != centre_id:
            return VerificationResult(False, "payload belongs to a different exam/centre")
        leaves = compute_leaves(self.fp_key, qs)
        fp = fingerprint(self.fp_key, exam_id, centre_id, stored["variant_id"], leaves)
        el = elfp_leaves(self._el_key, qs)
        el_ok = True
        if stored.get("elfp_root"):
            el_ok = ct_equal(elfp_root(self._el_key, exam_id, centre_id, stored["variant_id"], el), stored["elfp_root"])
        if ct_equal(fp, stored["fingerprint"]) and ct_equal(payload_digest(payload), stored["payload_digest"]) and el_ok:
            return VerificationResult(True, "HMAC fingerprint, SHA-256 digest and EL-FP all match the issued variant")
        if len(qs) != len(stored["leaves"]):
            return VerificationResult(False, f"question count changed ({len(stored['leaves'])} -> {len(qs)})")
        changed = {i + 1 for i, l in enumerate(leaves) if not ct_equal(l.hex(), stored["leaves"][i])}
        if stored.get("elfp_leaves"):
            changed |= {i + 1 for i, l in enumerate(el) if not ct_equal(l.hex(), stored["elfp_leaves"][i])}
        return VerificationResult(False, "variant differs from the issued copy", sorted(changed))


def restore_original_order(payload: bytes, order: list, option_orders: dict) -> list:
    """Undo the transposition (used after Adina decrypts the payload)."""
    shown = json.loads(payload.decode("utf-8"))["questions"]
    original = [None] * len(order)
    for pos, orig_idx in enumerate(order):
        q = dict(shown[pos])
        perm = option_orders.get(q["qid"])
        if perm:
            opts = [None] * len(perm)
            for slot, orig_opt in enumerate(perm):
                opts[orig_opt] = q["options"][slot]
            q["options"] = opts
        original[orig_idx] = q
    return original
