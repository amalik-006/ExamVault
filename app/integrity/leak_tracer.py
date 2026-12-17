"""
leak_tracer.py - given a leaked paper, find which centre it came from.

Two INDEPENDENT evidence channels are combined:

  Channel A - watermark (watermark.py): fast and exact, but vanishes if the
              leaker photographs / re-types the paper or strips hidden marks.
  Channel B - question ORDER (this file): every centre's order of questions and
              of MCQ options is different. It survives photographs, re-typing and
              deliberate watermark removal, and works on FRAGMENTS (a few
              questions), because we only need the observed part of the order.

Channel B statistics (all exact, integer arithmetic):
  * absolute positions : number of observed questions found at the same position
                         as in the candidate variant ~ Binomial(M, 1/n) under chance
  * relative order     : number of concordant pairs among the observed questions;
                         under chance the inversion count follows the Mahonian
                         distribution (exact DP below). Works even if the leaker
                         renumbered the questions or leaked only a middle part.
  * option order       : per question, chance 1/k! that a random variant matches
Evidence is reported in BITS  (= -log2 P(a random unrelated variant would match
this well)). Because we test C centres, we subtract log2(C) (Bonferroni).
  >= 30 bits decisive | >= 15 strong | >= 8 moderate | else inconclusive.
"""
import math
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from functools import lru_cache

from .common import normalize_text, strip_marks
from .watermark import END_MARK, Watermarker

_QLABEL = re.compile(r"Question\s*(\d+)\s*\.", re.I)
_QLABEL_FALLBACK = re.compile(r"(?m)^[ \t]*(\d{1,3})[.)][ \t]+")
_OPTION = re.compile(r"^\(?([a-eA-E])[.)]\s*(.*)$")


# ------------------------------------------------------------- statistics
def binom_tail_bits(M: int, hits: int, base: int) -> float:
    """-log2 P(X >= hits), X ~ Binomial(M, 1/base), exact."""
    if hits <= 0 or M <= 0:
        return 0.0
    hits = min(hits, M)
    num = sum(math.comb(M, i) * (base - 1) ** (M - i) for i in range(hits, M + 1))
    return math.log2(base ** M) - math.log2(num)


@lru_cache(maxsize=64)
def _mahonian(M: int):
    """counts[d] = number of permutations of M items with exactly d inversions."""
    counts = [1]
    for m in range(2, M + 1):
        new = [0] * (len(counts) + m - 1)
        run = 0
        window = counts + [0] * (m - 1)
        for d in range(len(new)):          # new[d] = sum counts[d-m+1 .. d]
            run += window[d] if d < len(counts) else 0
            if d - m >= 0 and d - m < len(counts):
                run -= counts[d - m]
            new[d] = run
        counts = new
    return counts


def order_tail_bits(M: int, concordant: int) -> float:
    """-log2 P(random order has >= `concordant` concordant pairs) among M items."""
    if M < 2:
        return 0.0
    pairs = M * (M - 1) // 2
    inv = pairs - concordant                         # observed inversions
    counts = _mahonian(M)
    favourable = sum(counts[: inv + 1])              # P(inversions <= inv)
    return math.log2(math.factorial(M)) - math.log2(favourable)


# ---------------------------------------------------------------- parsing
@dataclass
class Block:
    label: int
    stem: str
    options: list


def parse_blocks(text: str) -> list:
    body = re.split(re.escape(END_MARK), text, maxsplit=1, flags=re.I)[0]
    marks = list(_QLABEL.finditer(body))
    if len(marks) < 2:
        marks = list(_QLABEL_FALLBACK.finditer(body))
    out = []
    for i, m in enumerate(marks):
        raw = body[m.end(): marks[i + 1].start() if i + 1 < len(marks) else len(body)]
        stem, opts = [], []
        for ln in (l.strip() for l in strip_marks(raw).splitlines()):
            if not ln:
                continue
            om = _OPTION.match(ln)
            if om:
                opts.append(om.group(2).strip())
            elif opts:
                opts[-1] += " " + ln
            else:
                stem.append(ln)
        out.append(Block(int(m.group(1)), normalize_text(" ".join(stem)), [normalize_text(o) for o in opts]))
    return out


def _tok(s):
    return set(re.findall(r"[a-z0-9]+", s.casefold()))


def similarity(a: str, b: str) -> float:
    ta, tb = _tok(a), _tok(b)
    jac = len(ta & tb) / max(1, len(ta | tb))
    return max(jac, SequenceMatcher(None, a.casefold(), b.casefold()).ratio())


# ---------------------------------------------------------------- results
@dataclass
class Candidate:
    centre_id: str
    variant_id: str
    bits: float
    pos_matches: int
    pair_concordant: int
    option_matches: int


@dataclass
class TraceResult:
    exam_id: str
    observed_questions: int
    candidates: list = field(default_factory=list)       # sorted best first
    verdict: str = "INCONCLUSIVE"
    order_centre: str | None = None
    watermark: object = None                              # WatermarkReport
    watermark_centre: str | None = None
    agree: bool | None = None
    content_changes: list = field(default_factory=list)   # [(position, similarity)]
    collusion: str | None = None
    notes: list = field(default_factory=list)

    @property
    def best(self):
        return self.candidates[0] if self.candidates else None

    def report(self) -> str:
        L = [f"=== LEAK TRACE REPORT  (exam {self.exam_id}) ===",
             f"Questions recognised in leaked copy: {self.observed_questions}"]
        if self.watermark:
            L.append("Watermark   : " + self.watermark.summary())
            if self.watermark_centre:
                L.append(f"              -> issued to centre {self.watermark_centre}")
        if self.best and self.observed_questions:
            b = self.best
            L.append(f"Order trace : centre {b.centre_id}  [{self.verdict}]  {b.bits:.1f} bits "
                     f"(positions {b.pos_matches}/{self.observed_questions}, "
                     f"ordered pairs {b.pair_concordant}, option orders {b.option_matches})")
            if len(self.candidates) > 1:
                s = self.candidates[1]
                L.append(f"              runner-up {s.centre_id}: {s.bits:.1f} bits")
        if self.agree is not None:
            L.append("Cross-check : " + ("watermark and question order AGREE" if self.agree
                                         else "watermark and question order DISAGREE - investigate"))
        if self.content_changes:
            L.append("Text changes: " + ", ".join(f"position {p} (similarity {s:.2f})" for p, s in self.content_changes))
        if self.collusion:
            L.append("Collusion   : " + self.collusion)
        L += ["Notes       : " + n for n in self.notes]
        return "\n".join(L)


# ------------------------------------------------------------------ tracer
class LeakTracer:
    def __init__(self, registry, watermarker: Watermarker):
        self.registry, self.wm = registry, watermarker

    # -- text of a PDF
    @staticmethod
    def pdf_text(path) -> str:
        from pypdf import PdfReader
        r = PdfReader(str(path))
        meta = (r.metadata.subject if r.metadata and r.metadata.subject else "") or ""
        return "\n".join((p.extract_text() or "") for p in r.pages) + "\n" + meta

    def trace_pdf(self, exam_id, path, bank):
        return self.trace(exam_id, self.pdf_text(path), bank)

    # -- map leaked blocks to bank questions
    def _match(self, blocks, bank, threshold=0.55):
        pairs = []
        for bi, b in enumerate(blocks):
            for qi, q in enumerate(bank):
                s = similarity(b.stem, normalize_text(q.text))
                if s >= threshold:
                    pairs.append((s, bi, qi))
        pairs.sort(reverse=True)
        used_b, used_q, match = set(), set(), {}
        for s, bi, qi in pairs:
            if bi not in used_b and qi not in used_q:
                used_b.add(bi); used_q.add(qi); match[bi] = (qi, s)
        return match

    def _option_order(self, block, q):
        k = len(q.options)
        if k < 2 or len(block.options) != k:
            return None
        idx = []
        for o in block.options:
            sims = [similarity(o, normalize_text(x)) for x in q.options]
            idx.append(max(range(k), key=sims.__getitem__))
        return tuple(idx) if len(set(idx)) == k else None

    # -- main entry
    def trace(self, exam_id: str, leaked_text: str, bank: list) -> TraceResult:
        res = TraceResult(exam_id, 0)
        stored = self.registry.by_exam(exam_id)
        if not stored:
            res.notes.append("no variants registered for this exam")
            return res
        # Channel A
        res.watermark = self.wm.analyze_text(leaked_text)
        if res.watermark.source.found:
            hit = [e for e in stored if e["variant_id"] == res.watermark.source.variant_id]
            res.watermark_centre = hit[0]["centre_id"] if hit else None
            if not hit:
                res.notes.append("watermark variant id is valid but not in this exam's registry")
        # Channel B
        blocks = parse_blocks(leaked_text)
        match = self._match(blocks, bank)
        res.observed_questions = len(match)
        for bi, (qi, s) in match.items():
            if normalize_text(bank[qi].text) != blocks[bi].stem:
                res.content_changes.append((blocks[bi].label, round(s, 2)))
        n = len(bank)
        obs = sorted(((bi, qi) for bi, (qi, _) in match.items()))          # appearance order
        M = len(obs)
        if M >= 2:
            cands = []
            for e in stored:
                pos_of = {bank[orig].qid: i + 1 for i, orig in enumerate(e["order"])}
                pos_hits = sum(1 for bi, qi in obs if pos_of[bank[qi].qid] == blocks[bi].label)
                seq_pos = [pos_of[bank[qi].qid] for bi, qi in obs]
                conc = sum(1 for i in range(M) for j in range(i + 1, M) if seq_pos[i] < seq_pos[j])
                abs_bits = binom_tail_bits(M, pos_hits, n)
                rel_bits = order_tail_bits(M, conc)
                opt_hits, observed_opts = 0, 0
                for bi, qi in obs:
                    q = bank[qi]
                    seen = self._option_order(blocks[bi], q)
                    if seen is not None:
                        observed_opts += 1
                        if q.qid in e["option_orders"] and tuple(e["option_orders"][q.qid]) == seen:
                            opt_hits += 1
                base = math.factorial(max((len(q.options) for q in bank), default=1)) if any(q.options for q in bank) else 1
                opt_bits = binom_tail_bits(observed_opts, opt_hits, base) if observed_opts else 0.0
                bits = max(abs_bits, rel_bits) + opt_bits - math.log2(len(stored))
                cands.append(Candidate(e["centre_id"], e["variant_id"], max(bits, 0.0), pos_hits, conc, opt_hits))
            cands.sort(key=lambda c: c.bits, reverse=True)
            res.candidates = cands
            b = cands[0]
            res.verdict = ("DECISIVE" if b.bits >= 30 else "STRONG" if b.bits >= 15
                           else "MODERATE" if b.bits >= 8 else "INCONCLUSIVE")
            if res.verdict != "INCONCLUSIVE":
                res.order_centre = b.centre_id
            res.collusion = self._collusion(cands, stored, bank, blocks, obs)
        else:
            res.notes.append("fewer than 2 questions recognised - order channel not usable")
        # cross-check
        if res.watermark_centre and res.order_centre:
            res.agree = res.watermark_centre == res.order_centre
        if res.watermark.integrity.mixed_sources:
            res.notes.append("hidden marks from several different copies found in one document")
        if res.watermark_centre is None and res.order_centre:
            res.notes.append("watermark missing/stripped but question order still identifies the source")
        return res

    # -- heuristic: a copy stitched from two centres' papers
    def _collusion(self, cands, stored, bank, blocks, obs):
        top = cands[:4]
        by_id = {e["centre_id"]: e for e in stored}
        cover = {}
        for c in top:
            pos_of = {bank[orig].qid: i + 1 for i, orig in enumerate(by_id[c.centre_id]["order"])}
            cover[c.centre_id] = {bi for bi, qi in obs if pos_of[bank[qi].qid] == blocks[bi].label}
        M = len(obs)
        if M < 6 or len(top) < 2:
            return None
        best = len(cover[top[0].centre_id]) / M
        for i in range(len(top)):
            for j in range(i + 1, len(top)):
                a, b = top[i].centre_id, top[j].centre_id
                union = len(cover[a] | cover[b]) / M
                if union >= 0.9 and best <= 0.75 and min(len(cover[a]), len(cover[b])) >= 3:
                    return (f"heuristic: positions are explained by combining copies of centres {a} and {b} "
                            f"({union:.0%} vs {best:.0%} for the best single centre) - possible collusion")
        return None
