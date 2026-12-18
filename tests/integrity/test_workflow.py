"""
End-to-end tests: variants -> encrypt_exam -> storage -> release -> watermarked PDF.
Runs twice: with a small fake pipeline (always) and with Adina's real app.crypto
pipeline (skipped automatically if app/crypto/pipeline.py is not in this branch).
"""
import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.integrity import *
from tests.integrity.helpers import make_bank


# ------------------------------------------------------------ crypto backends
def _fake_enc(plaintext, aes_key, examlock_key, aad=b""):
    nonce = os.urandom(12)
    return AESGCM(aes_key).encrypt(nonce, plaintext, aad), nonce


def _fake_dec(package, aes_key, examlock_key, nonce, aad=b""):
    return AESGCM(aes_key).decrypt(nonce, package, aad)


@pytest.fixture(params=["fake", "real"])
def crypto(request):
    if request.param == "fake":
        return dict(enc=_fake_enc, dec=_fake_dec, keys=(os.urandom(32), os.urandom(32)))
    pytest.importorskip("app.crypto.pipeline")
    from app.crypto.key_manager import generate_key_material, restore_key_material
    km = generate_key_material()
    restored = restore_key_material(km.shares[:2])          # what the committee does
    return dict(enc=None, dec=None, keys=(restored.aes_key, restored.examlock_key))


@pytest.fixture
def wf(env, crypto, tmp_path):
    alerts = AlertManager(env["db"], env["audit"])
    w = ExamWorkflow(env["gen"], env["audit"], FileIntegrityStore(env["db"]), env["wm"],
                     tmp_path / "enc", alerts=alerts, encrypt_fn=crypto["enc"], decrypt_fn=crypto["dec"])
    w.alerts_ = alerts
    return w


@pytest.fixture
def published(wf, env, crypto, bank):
    aes, lock = crypto["keys"]
    info = wf.publish_exam("E1", bank, ["C1", "C2", "C3"], aes, lock)
    return info


def release(wf, crypto, centre, tmp_path, **kw):
    aes, lock = kw.pop("keys", crypto["keys"])
    return wf.release("E1", centre, aes, lock, tmp_path / f"{centre}.pdf", "Biology Paper", **kw)


# ----------------------------------------------------------------------- tests
def test_publish_stores_only_ciphertext_and_registers_digests(wf, env, published, bank, tmp_path):
    assert len(published) == 3 and len({p["variant_id"] for p in published}) == 3
    for p in published:
        raw = open(p["path"], "rb").read()
        assert b"osmosis" not in raw and b"Explain the role" not in raw
        assert wf.files.verify(p["path"])["ok"]
    actions = [e.action for e in env["audit"].entries()]
    assert actions.count("PAPER_ENCRYPTED") == 3 and "EXAM_PUBLISHED" in actions


def test_release_roundtrip_and_leak_trace(wf, env, crypto, published, bank, tmp_path):
    pdf = release(wf, crypto, "C2", tmp_path, actor="centre2", ip="10.0.0.2")
    assert pdf.exists() and not (tmp_path / "C2.pdf.part").exists()
    rep = env["wm"].analyze_pdf(pdf)
    assert rep.integrity.status == "INTACT"
    assert env["tracer"].trace_pdf("E1", pdf, bank).order_centre == "C2"
    last = env["audit"].entries()[-1]
    assert last.action == "PAPER_RELEASED" and last.details["centre_id"] == "C2"
    assert env["audit"].verify().ok


def test_each_centre_gets_its_own_order(wf, env, crypto, published, bank, tmp_path):
    a, b = release(wf, crypto, "C1", tmp_path), release(wf, crypto, "C3", tmp_path)
    assert env["tracer"].trace_pdf("E1", a, bank).order_centre == "C1"
    assert env["tracer"].trace_pdf("E1", b, bank).order_centre == "C3"


def _assert_blocked(wf, env, crypto, tmp_path, reason, centre="C1"):
    with pytest.raises(ReleaseError) as e:
        release(wf, crypto, centre, tmp_path, actor="u", ip="1.2.3.4")
    assert str(e.value) == "Paper could not be released"          # generic message
    assert not (tmp_path / f"{centre}.pdf").exists()
    failed = [x for x in env["audit"].entries() if x.action == "RELEASE_FAILED"]
    assert failed and failed[-1].details["reason"] == reason
    assert any(a.kind == "INTEGRITY_FAILURE" for a in wf.alerts_.open_alerts())
    assert env["audit"].verify().ok


def test_modified_package_blocked_by_digest(wf, env, crypto, published, tmp_path):
    p = published[0]["path"]
    raw = bytearray(open(p, "rb").read()); raw[40] ^= 1
    open(p, "wb").write(bytes(raw))
    _assert_blocked(wf, env, crypto, tmp_path, "FILE_DIGEST")


def test_attacker_who_also_fixes_the_digest_is_stopped_by_gcm(wf, env, crypto, published, tmp_path):
    p = published[0]["path"]
    raw = bytearray(open(p, "rb").read()); raw[40] ^= 1
    open(p, "wb").write(bytes(raw))
    wf.files.register(p)                                           # digest now matches the tampered file
    _assert_blocked(wf, env, crypto, tmp_path, "DECRYPTION_FAILED")


def test_modified_nonce_blocked(wf, env, crypto, published, tmp_path):
    n = published[0]["path"].replace(".evp", ".nonce")
    open(n, "w").write("00" * 12)
    _assert_blocked(wf, env, crypto, tmp_path, "DECRYPTION_FAILED")


def test_package_copied_into_another_centres_slot_fails_aad(wf, env, crypto, published, tmp_path):
    a, b = published[0]["path"], published[1]["path"]
    open(b, "wb").write(open(a, "rb").read())
    open(b.replace(".evp", ".nonce"), "w").write(open(a.replace(".evp", ".nonce")).read())
    wf.files.register(b)
    _assert_blocked(wf, env, crypto, tmp_path, "DECRYPTION_FAILED", centre="C2")


def test_wrong_key_blocked(wf, env, crypto, published, tmp_path):
    bad = (os.urandom(32), os.urandom(32))
    with pytest.raises(ReleaseError):
        release(wf, crypto, "C1", tmp_path, keys=bad)
    assert [e for e in env["audit"].entries() if e.action == "RELEASE_FAILED"][-1].details["reason"] == "DECRYPTION_FAILED"


def test_fingerprint_mismatch_after_decryption_blocked(env, crypto, bank, tmp_path):
    def tampering_dec(package, aes_key, examlock_key, nonce, aad=b""):
        doc = json.loads(_fake_dec(package, aes_key, examlock_key, nonce, aad))
        doc["questions"][3]["text"] += " (edited)"
        return json.dumps(doc).encode()
    aes = os.urandom(32)
    w = ExamWorkflow(env["gen"], env["audit"], FileIntegrityStore(env["db"]), env["wm"], tmp_path / "enc",
                     encrypt_fn=_fake_enc, decrypt_fn=tampering_dec)
    w.publish_exam("E1", bank, ["C1"], aes, aes)
    with pytest.raises(ReleaseError):
        w.release("E1", "C1", aes, aes, tmp_path / "x.pdf", "T")
    assert [e for e in env["audit"].entries() if e.action == "RELEASE_FAILED"][-1].details["reason"] == "FINGERPRINT_MISMATCH"


def test_fail_closed_when_audit_log_unavailable(wf, env, crypto, published, tmp_path, monkeypatch):
    real = env["audit"].append
    def broken(actor, action, details=None, ts=None):
        if action == "PAPER_RELEASED":
            raise RuntimeError("database down")
        return real(actor, action, details, ts)
    monkeypatch.setattr(env["audit"], "append", broken)
    with pytest.raises(ReleaseError):
        release(wf, crypto, "C1", tmp_path)
    assert not (tmp_path / "C1.pdf").exists() and not (tmp_path / "C1.pdf.part").exists()


def test_unknown_centre_and_bad_ids(wf, env, crypto, published, tmp_path):
    with pytest.raises(ReleaseError):
        release(wf, crypto, "C9", tmp_path)
    for bad in ("../x", "a/b", "", "C1;DROP", "x" * 65):
        with pytest.raises(ValueError):
            wf.release("E1", bad, *crypto["keys"], tmp_path / "x.pdf", "T")
        with pytest.raises(ValueError):
            wf.publish_exam("E1", [], [bad], *crypto["keys"])
    with pytest.raises(ValueError):
        wf.publish_exam("../E", [], ["C1"], *crypto["keys"])


def test_same_centre_cannot_be_published_twice(wf, env, crypto, published, bank):
    with pytest.raises(ValueError):
        wf.publish_exam("E1", bank, ["C1"], *crypto["keys"])


def test_verify_stored_feeds_dashboard(wf, env, crypto, published, tmp_path):
    assert all(r["ok"] for r in wf.verify_stored("E1"))
    open(published[1]["path"], "ab").write(b"x")
    res = wf.verify_stored("E1")
    assert [r["ok"] for r in res].count(False) == 1


def test_associated_data_binds_exam_centre_and_variant():
    assert make_aad("E1", "C1", "AA") != make_aad("E1", "C2", "AA")
    assert make_aad("E1", "C1", "AA") != make_aad("E2", "C1", "AA")
    assert make_aad("E1", "C1", "AA") != make_aad("E1", "C1", "BB")
