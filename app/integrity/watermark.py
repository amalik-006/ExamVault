"""
watermark.py - dual-layer forensic watermark.

LAYER 1  "who received this copy?"  (source identification)
   * visible : page stamp  "Centre C-14 | Ref 2F07-A88E-..."   (deters casual leaking)
   * hidden  : [S1 | variant_id | tag] repeated at the start of EVERY question,
               so even a leaked fragment of one question still carries the ID.
LAYER 2  "was this copy edited?"   (integrity / tamper indication)
   * hidden  : one keyed tag per question  [I1 | variant_id | position | tag]
               tag = HMAC(key, variant_id, position, normalised question text)
               + a document tag in the footer covering all questions.
   Editing a question breaks ITS tag -> we know which question was changed.
   Stripping the mark from a question is also visible (other questions still
   carry theirs). Blocks carrying a different variant_id reveal a paper stitched
   together from several centres' copies (collusion indicator).

Carriers (same payload, two encodings):
   zw    : invisible zero-width Unicode characters inside the text
           (survives copy/paste, HTML, DOCX/TXT export)
   ascii : "{{WM:BASE32}}" drawn as white 1-pt text in the PDF
           (survives select-all/copy and PDF text extraction)

HONEST LIMITS: both carriers vanish when a paper is photographed, printed and
scanned, or re-typed. That is why the question ORDER (variants.py) is the
second, independent tracing channel - see leak_tracer.py.
Tags are 32-bit (4 bytes): enough for detecting accidental/casual tampering,
an attacker with ~2^32 attempts could guess one tag. Documented trade-off for
a compact invisible payload.
"""
import base64
import re
from dataclasses import dataclass, field

from .common import ct_equal, derive_key, hmac_sha256, normalize_text, strip_marks

ZW0, ZW1, ZWJ = "\u200b", "\u200c", "\u200d"
END_MARK = "=== END OF PAPER ==="
_ZW_RUN = re.compile(ZWJ + "([" + ZW0 + ZW1 + "]{40,})" + ZWJ)
_ASCII_RUN = re.compile(r"\{\{WM:([A-Z2-7]+)\}\}")
_QMARK = re.compile(r"Question\s*(\d+)\s*\.", re.I)


# ----------------------------------------------------------------- carriers
def zw_encode(blob: bytes) -> str:
    bits = "".join(f"{b:08b}" for b in blob)
    return ZWJ + "".join(ZW1 if c == "1" else ZW0 for c in bits) + ZWJ


def ascii_encode(blob: bytes) -> str:
    return "{{WM:" + base64.b32encode(blob).decode().rstrip("=") + "}}"


def find_blobs(raw: str) -> list:
    out = []
    for m in _ZW_RUN.finditer(raw):
        bits = "".join("1" if c == ZW1 else "0" for c in m.group(1))
        if len(bits) % 8 == 0:
            out.append(int(bits, 2).to_bytes(len(bits) // 8, "big"))
    for m in _ASCII_RUN.finditer(raw):
        s = m.group(1)
        try:
            out.append(base64.b32decode(s + "=" * (-len(s) % 8)))
        except Exception:
            pass
    return out


def _fmt_ref(vid: str) -> str:
    return "-".join(vid[i:i + 4] for i in range(0, 16, 4))


# ------------------------------------------------------------------ reports
@dataclass
class SourceFinding:
    found: bool
    variant_id: str | None = None
    votes: dict = field(default_factory=dict)
    note: str = ""


@dataclass
class IntegrityFinding:
    status: str                                   # INTACT / MODIFIED / PARTIAL_STRIP / NO_WATERMARK
    checked: int = 0
    modified_positions: list = field(default_factory=list)
    missing_positions: list = field(default_factory=list)
    mixed_sources: dict = field(default_factory=dict)   # variant_id -> positions
    footer: str = "n/a"                           # ok / missing / mismatch
    note: str = ""


@dataclass
class WatermarkReport:
    source: SourceFinding
    integrity: IntegrityFinding

    def summary(self) -> str:
        s, i = self.source, self.integrity
        a = f"Layer 1 (source): variant {s.variant_id}" if s.found else "Layer 1 (source): NOT FOUND"
        b = f"Layer 2 (integrity): {i.status}"
        if i.modified_positions:
            b += f", modified question positions {i.modified_positions}"
        if i.missing_positions and i.status != "NO_WATERMARK":
            b += f", marks missing at positions {i.missing_positions}"
        if i.mixed_sources:
            b += f", MIXED SOURCES {i.mixed_sources}"
        return a + " | " + b


# ------------------------------------------------------------- Watermarker
class Watermarker:
    def __init__(self, master_key: bytes):
        self._k = derive_key(master_key, "watermark")

    # ---- tags / blobs
    def _tag(self, n, *parts):
        return hmac_sha256(self._k, *parts)[:n]

    def l1_blob(self, vid: str) -> bytes:
        v = bytes.fromhex(vid)
        return b"S1" + v + self._tag(4, "L1", v)

    def q_blob(self, vid: str, pos: int, block_text: str) -> bytes:
        v = bytes.fromhex(vid)
        p = pos.to_bytes(2, "big")
        return b"I1" + v + p + self._tag(4, "L2q", v, p, normalize_text(block_text))

    def doc_blob(self, vid: str, block_texts: list) -> bytes:
        v = bytes.fromhex(vid)
        n = len(block_texts).to_bytes(2, "big")
        return b"D1" + v + n + self._tag(8, "L2d", v, n, self._body_tags(v, block_texts))

    def _body_tags(self, v: bytes, block_texts: list) -> bytes:
        return b"".join(self._tag(4, "L2q", v, (i + 1).to_bytes(2, "big"), normalize_text(t))
                        for i, t in enumerate(block_texts))

    # ---- rendering
    @staticmethod
    def _block(q, pos) -> str:
        lines = [q["text"]]
        for j, o in enumerate(q.get("options", [])):
            lines.append(f"  ({chr(97 + j)}) {o}")
        return "\n".join(lines)

    def render_text(self, variant, title: str, centre_label: str, carrier: str = "zw") -> str:
        enc = zw_encode if carrier == "zw" else ascii_encode
        out = [title, f"Exam: {variant.exam_id}", ""]
        blocks = []
        for pos, q in enumerate(variant.questions, start=1):
            block = self._block(q, pos)
            blocks.append(block)
            first, _, rest = block.partition("\n")
            marked = enc(self.l1_blob(variant.variant_id)) + first
            if rest:
                marked += "\n" + rest
            marked += enc(self.q_blob(variant.variant_id, pos, block))
            out.append(f"Question {pos}. {marked}")
            out.append("")
        out.append(END_MARK)
        stamp = f"Centre {centre_label} | Ref {_fmt_ref(variant.variant_id)}"
        out.append(stamp + enc(self.l1_blob(variant.variant_id)) +
                   enc(self.doc_blob(variant.variant_id, blocks)))
        return "\n".join(out)

    # ---- analysis
    def analyze_text(self, text: str) -> WatermarkReport:
        m_end = re.search(re.escape(END_MARK), text, re.I)
        body, footer = (text[:m_end.start()], text[m_end.start():]) if m_end else (text, "")
        # ---- layer 1: vote on valid source blobs anywhere in the text
        votes = {}
        for b in find_blobs(text):
            if b[:2] == b"S1" and len(b) == 14 and ct_equal(b[10:], self._tag(4, "L1", b[2:10])):
                votes[b[2:10].hex().upper()] = votes.get(b[2:10].hex().upper(), 0) + 1
        if votes:
            vid = max(votes, key=votes.get)
            note = "" if len(votes) == 1 else f"conflicting source marks present: {votes}"
            source = SourceFinding(True, vid, votes, note)
        else:
            source = SourceFinding(False, None, {}, "no valid source mark (stripped, re-typed or photographed?)")
        # ---- layer 2: per-question tags
        marks = list(_QMARK.finditer(body))
        blocks = []
        for i, m in enumerate(marks):
            raw = body[m.end(): marks[i + 1].start() if i + 1 < len(marks) else len(body)]
            blocks.append((int(m.group(1)), raw))
        modified, missing, good, mixed, texts = [], [], 0, {}, []
        for pos, raw in blocks:
            clean = normalize_text(raw)
            texts.append(clean)
            valid = [b for b in find_blobs(raw) if b[:2] == b"I1" and len(b) == 16]
            if not valid:
                missing.append(pos)
                continue
            b = valid[-1]
            vid_b = b[2:10].hex().upper()
            ok = ct_equal(b[12:], self._tag(4, "L2q", b[2:10], b[10:12], clean)) and \
                int.from_bytes(b[10:12], "big") == pos
            if not ok:
                modified.append(pos)
            else:
                good += 1
                mixed.setdefault(vid_b, []).append(pos)
        dominant = source.variant_id if source.found else (max(mixed, key=lambda k: len(mixed[k])) if mixed else None)
        mixed_sources = {k: v for k, v in mixed.items() if k != dominant} if len(mixed) > 1 else {}
        # footer check
        footer_state = "missing"
        for b in find_blobs(footer):
            if b[:2] == b"D1" and len(b) == 20:
                v, stored_n, stored_tag = b[2:10], b[10:12], b[12:]
                n = len(blocks).to_bytes(2, "big")
                good_tag = ct_equal(stored_tag, self._tag(8, "L2d", v, stored_n, self._body_tags(v, texts)))
                footer_state = "ok" if (good_tag and stored_n == n) else "mismatch"
        # status
        if not blocks:
            status, note = "NO_WATERMARK", "no question blocks recognised"
        elif good == 0 and not modified and not mixed:
            status, note = "NO_WATERMARK", "integrity marks absent on every question"
        elif modified:
            status, note = "MODIFIED", "question text no longer matches its tag"
        elif missing:
            status, note = "PARTIAL_STRIP", "some questions lost their mark while others kept it (likely edited)"
        elif footer_state in ("mismatch",):
            status, note = "MODIFIED", "document footer tag mismatch (questions added, removed or reordered)"
        else:
            status, note = "INTACT", "all question tags verified"
        if footer_state == "missing" and status == "INTACT":
            note += "; footer missing (cropped?)"
        integ = IntegrityFinding(status, len(blocks), modified, missing, mixed_sources, footer_state, note)
        return WatermarkReport(source, integ)

    # ---- PDF carrier
    def render_pdf(self, path, variant, title: str, centre_label: str):
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.utils import simpleSplit
        from reportlab.pdfgen import canvas

        c = canvas.Canvas(str(path), pagesize=A4)
        W, H = A4
        L, R, T, B = 50, 50, 60, 60
        c.setTitle(title)
        stamp = f"Centre {centre_label} | Ref {_fmt_ref(variant.variant_id)}"
        y = [H - T]

        def hidden(x, yy, blob):
            c.saveState(); c.setFillColorRGB(1, 1, 1); c.setFont("Helvetica", 1)
            c.drawString(x, yy, ascii_encode(blob)); c.restoreState()

        def new_page():
            c.setFont("Helvetica", 8); c.setFillGray(0.35)
            c.drawString(L, 30, stamp); c.setFillGray(0); c.showPage(); y[0] = H - T

        def line(text, font="Helvetica", size=10, indent=0, hid=None):
            if y[0] < B:
                new_page()
            c.setFont(font, size)
            c.drawString(L + indent, y[0], text)
            if hid:
                hidden(L + indent, y[0], hid)
            y[0] -= size + 4

        def para(text, indent=0, first_hidden=None, last_hidden=None, label=""):
            rows = simpleSplit(label + text, "Helvetica", 10, W - L - R - indent)
            for i, r in enumerate(rows):
                line(r, indent=indent,
                     hid=first_hidden if i == 0 else (last_hidden if i == len(rows) - 1 else None))
            return rows

        line(title, "Helvetica-Bold", 14); line(f"Exam: {variant.exam_id}"); y[0] -= 8
        blocks = []
        for pos, q in enumerate(variant.questions, start=1):
            block = self._block(q, pos)
            blocks.append(block)
            l1, l2 = self.l1_blob(variant.variant_id), self.q_blob(variant.variant_id, pos, block)
            line(f"Question {pos}.", "Helvetica-Bold", 10, hid=l1)
            para(q["text"], indent=12)
            for j, o in enumerate(q.get("options", [])):
                para(o, indent=24, label=f"({chr(97 + j)}) ")
            hidden(L, y[0] + 6, l2)          # integrity mark, right after the question block
            y[0] -= 8
        line(END_MARK, "Helvetica-Bold", 9)
        line(stamp, "Helvetica", 8)
        hidden(L, y[0] + 6, self.l1_blob(variant.variant_id))
        hidden(L, y[0] + 4, self.doc_blob(variant.variant_id, blocks))
        c.setSubject(ascii_encode(self.l1_blob(variant.variant_id)))   # metadata copy of layer 1
        c.setFont("Helvetica", 8); c.drawString(L, 30, stamp)
        c.save()

    def analyze_pdf(self, path) -> WatermarkReport:
        from pypdf import PdfReader
        r = PdfReader(str(path))
        text = "\n".join((p.extract_text() or "") for p in r.pages)
        meta = r.metadata.subject if r.metadata and r.metadata.subject else ""
        return self.analyze_text(text + "\n" + (meta or ""))
