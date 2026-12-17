import re
from app.integrity import *
from tests.integrity.helpers import make_bank, TOPICS


def paper(env, bank, centre="C7", exam="E1", carrier="zw", n_centres=10):
    for i in range(n_centres):
        if not env["reg"].get(exam, f"C{i}"):
            env["gen"].generate(exam, f"C{i}", bank)
    v = env["gen"].rebuild(exam, centre, bank)
    return v, env["wm"].render_text(v, "Biology Paper", centre, carrier)


def test_intact_paper(env, bank):
    v, t = paper(env, bank)
    r = env["wm"].analyze_text(t)
    assert r.source.variant_id == v.variant_id and r.integrity.status == "INTACT"
    assert r.integrity.footer == "ok"


def test_modified_question_localised(env, bank):
    v, t = paper(env, bank)
    victim = v.questions[8]["text"]
    r = env["wm"].analyze_text(t.replace(victim, victim.replace("best", "worst")))
    assert r.integrity.status == "MODIFIED" and r.integrity.modified_positions == [9]


def test_modified_option_detected(env, bank):
    v, t = paper(env, bank)
    r = env["wm"].analyze_text(t.replace("fourth choice on genes", "fourth choice on proteins", 1))
    assert r.integrity.status == "MODIFIED" and len(r.integrity.modified_positions) == 1


def test_whitespace_reflow_is_not_flagged(env, bank):
    v, t = paper(env, bank)
    assert env["wm"].analyze_text(t.replace(" the ", "   the \t ")).integrity.status == "INTACT"


def test_all_marks_stripped(env, bank):
    v, t = paper(env, bank)
    r = env["wm"].analyze_text(re.sub("[\u200b\u200c\u200d]", "", t))
    assert not r.source.found and r.integrity.status == "NO_WATERMARK"


def test_one_question_stripped_is_flagged(env, bank):
    v, t = paper(env, bank)
    parts = t.split("Question 5.")
    head, tail = parts[1].split("Question 6.", 1)
    t2 = parts[0] + "Question 5." + re.sub("[\u200b\u200c\u200d]", "", head) + "Question 6." + tail
    r = env["wm"].analyze_text(t2)
    assert r.integrity.status == "PARTIAL_STRIP" and r.integrity.missing_positions == [5]


def test_question_removed_or_reordered_caught_by_footer(env, bank):
    v, t = paper(env, bank)
    blocks = re.split(r"(?=Question \d+\.)", t)
    swapped = blocks[0] + blocks[2] + blocks[1] + "".join(blocks[3:])
    assert env["wm"].analyze_text(swapped).integrity.status == "MODIFIED"


def test_cropped_footer_noted(env, bank):
    v, t = paper(env, bank)
    r = env["wm"].analyze_text(t.split("=== END OF PAPER ===")[0])
    assert r.integrity.status == "INTACT" and r.integrity.footer == "missing"


def test_forged_source_mark_rejected(env, bank):
    v, t = paper(env, bank)
    from app.integrity.watermark import zw_encode
    fake = zw_encode(b"S1" + bytes.fromhex("0123456789ABCDEF") + b"\x00\x00\x00\x00")
    r = Watermarker(b"W" * 32).analyze_text(fake + "Question 1. hello")
    assert not r.source.found


def test_wrong_key_cannot_verify(env, bank):
    v, t = paper(env, bank)
    r = Watermarker(b"Z" * 32).analyze_text(t)
    assert not r.source.found and r.integrity.status in ("MODIFIED", "NO_WATERMARK")


def test_stitched_copy_reveals_mixed_sources(env, bank):
    vA, tA = paper(env, bank, "C1"); vB, tB = paper(env, bank, "C2")
    a = re.split(r"(?=Question \d+\.)", tA); b = re.split(r"(?=Question \d+\.)", tB)
    # first 10 question blocks from A, the rest from B (re-labelled by position, tags still say A / B)
    mixed = "".join(a[:11]) + "".join(b[11:])
    r = env["wm"].analyze_text(mixed)
    assert len(r.integrity.mixed_sources) == 1


def test_pdf_roundtrip_multipage(env, bank):
    big = make_bank(30)
    for i in range(4):
        env["gen"].generate("EP", f"C{i}", big)
    v = env["gen"].rebuild("EP", "C2", big)
    import tempfile, os
    p = os.path.join(tempfile.mkdtemp(), "paper.pdf")
    env["wm"].render_pdf(p, v, "Biology Paper", "C2")
    r = env["wm"].analyze_pdf(p)
    assert r.source.variant_id == v.variant_id and r.integrity.status == "INTACT", r.summary()
    assert env["tracer"].trace_pdf("EP", p, big).order_centre == "C2"


# ------------------------------------------------------------------ tracer
def test_trace_full_copy(env, bank):
    v, t = paper(env, bank)
    r = env["tracer"].trace("E1", t, bank)
    assert r.watermark_centre == "C7" and r.order_centre == "C7" and r.agree and r.verdict == "DECISIVE"


def test_trace_survives_watermark_removal(env, bank):
    v, t = paper(env, bank)
    r = env["tracer"].trace("E1", re.sub("[\u200b\u200c\u200d]", "", t), bank)
    assert r.watermark_centre is None and r.order_centre == "C7"


def test_trace_survives_retyping_and_light_edits(env, bank):
    v, t = paper(env, bank)
    plain = re.sub("[\u200b\u200c\u200d]", "", t).lower().replace("single best", "one best")
    r = env["tracer"].trace("E1", plain, bank)
    assert r.order_centre == "C7" and r.content_changes


def test_trace_fragment_of_five_questions(env, bank):
    v, t = paper(env, bank)
    plain = re.sub("[\u200b\u200c\u200d]", "", t)
    parts = re.split(r"(?=Question \d+\.)", plain)
    frag = "".join(parts[6:11])
    r = env["tracer"].trace("E1", frag, bank)
    assert r.order_centre == "C7" and r.observed_questions == 5


def test_trace_fragment_renumbered_uses_relative_order(env, bank):
    v, t = paper(env, bank)
    plain = re.sub("[\u200b\u200c\u200d]", "", t)
    parts = re.split(r"(?=Question \d+\.)", plain)[7:14]
    renum = "".join(re.sub(r"Question \d+\.", f"Question {i + 1}.", p) for i, p in enumerate(parts))
    r = env["tracer"].trace("E1", renum, bank)
    assert r.order_centre == "C7"


def test_trace_options_only_evidence_added(env, bank):
    v, t = paper(env, bank)
    r = env["tracer"].trace("E1", t, bank)
    assert r.best.option_matches == 20


def test_every_centre_is_identified_correctly(env, bank):
    for i in range(10):
        env["gen"].generate("E1", f"C{i}", bank)
    for i in range(10):
        v = env["gen"].rebuild("E1", f"C{i}", bank)
        txt = re.sub("[\u200b\u200c\u200d]", "", env["wm"].render_text(v, "P", f"C{i}"))
        assert env["tracer"].trace("E1", txt, bank).order_centre == f"C{i}"


def test_unrelated_document_is_inconclusive(env, bank):
    paper(env, bank)
    r = env["tracer"].trace("E1", "Question 1. Something about cats?\n(a) yes\n(b) no\nQuestion 2. Dogs?", bank)
    assert r.order_centre is None and r.verdict == "INCONCLUSIVE"


def test_unknown_exam(env, bank):
    r = env["tracer"].trace("NOPE", "Question 1. x", bank)
    assert "no variants" in r.notes[0]


def test_wrong_exam_bank_does_not_accuse(env, bank):
    v, t = paper(env, bank)
    other = [Question(f"X{i}", f"Totally different subject number {i} about astronomy and stars") for i in range(20)]
    r = env["tracer"].trace("E1", re.sub("[\u200b\u200c\u200d]", "", t), other)
    assert r.order_centre is None


def test_collusion_heuristic_flags_stitched_order(env, bank):
    for i in range(10):
        env["gen"].generate("E1", f"C{i}", bank)
    a, b = env["gen"].rebuild("E1", "C3", bank), env["gen"].rebuild("E1", "C8", bank)
    strip = lambda t: re.split(r"(?=Question \d+\.)", re.sub("[\u200b\u200c\u200d]", "", t))[1:]
    ta = strip(env["wm"].render_text(a, "P", "C3")); tb = strip(env["wm"].render_text(b, "P", "C8"))
    from_a = set(a.order[:10])                       # original indexes of the questions taken from A
    stitched = "".join(ta[:10]) + "".join(tb[pos] for pos in range(20) if b.order[pos] not in from_a)
    r = env["tracer"].trace("E1", stitched, bank)
    assert r.observed_questions == 20
    assert r.collusion is not None and "C3" in r.collusion and "C8" in r.collusion


def test_honest_copy_is_not_flagged_as_collusion(env, bank):
    v, t = paper(env, bank)
    assert env["tracer"].trace("E1", re.sub("[\u200b\u200c\u200d]", "", t), bank).collusion is None
