"""
Whole-system tests: Ahmed's Auth + Approvals, Adina's crypto and Aoun's integrity module, through ExamVaultService.
Password hashing is sped up for tests (fewer rounds); the code path is unchanged.
"""
import json
import os

import pytest

import app.auth.auth as auth_module
from app.auth.approvals import Approvals
from app.auth.auth import Auth
from app.auth.password import hash_password as real_hash
from app.distribution.service import ExamVaultService, create_auth_tables_sqlite
from app.integrity import *
from tests.integrity.helpers import make_bank

COMMITTEE = ["com1", "com2", "com3"]


@pytest.fixture
def sys_(tmp_path, monkeypatch):
    monkeypatch.setattr(auth_module, "hash_password", lambda pw: real_hash(pw, rounds=20))
    db = connect_sqlite()
    create_auth_tables_sqlite(db)
    audit = AuditLog(db, os.urandom(32))
    alerts = AlertManager(db, audit, cooldown=0)
    gen = VariantGenerator(os.urandom(32), VariantRegistry(db))
    wm = Watermarker(os.urandom(32))
    wf = ExamWorkflow(gen, audit, FileIntegrityStore(db), wm, tmp_path / "enc", alerts=alerts)
    honey = HoneytokenRegistry(db, alerts)
    auth = Auth(db)
    auth.rate_limit_count = 1000
    svc = ExamVaultService(auth, Approvals(auth), wf, audit, alerts, honey)
    for u, role, c in [("admin1", "admin", None), ("com1", "committee", None), ("com2", "committee", None),
                       ("com3", "committee", None), ("centre1", "centre", "C1"), ("centre2", "centre", "C2")]:
        assert auth.create_user(u, "StrongPass1!", role, c)
    S = dict(db=db, audit=audit, alerts=alerts, svc=svc, auth=auth, wf=wf, honey=honey,
             tracer=LeakTracer(gen.registry, wm), bank=make_bank(20), tmp=tmp_path)
    S["tok"] = lambda u: svc.login(u, "StrongPass1!")
    return S


def publish(S, exam="E1"):
    return S["svc"].publish_exam(S["tok"]("admin1"), exam, S["bank"], ["C1", "C2"], COMMITTEE)


def release(S, pub, who=("com1", "com2"), exam="E1"):
    for u in who:
        S["svc"].approve(S["tok"](u), exam, pub["shares"][u])
    return S["svc"].release_exam(S["tok"]("admin1"), exam)


def kinds(S):
    return [a.kind for a in S["alerts"].open_alerts()]


def test_full_happy_path_and_leak_trace(sys_):
    S = sys_
    pub = publish(S)
    assert set(pub["shares"]) == set(COMMITTEE) and len(pub["packages"]) == 2
    assert release(S, pub) is True
    pdf = S["svc"].download(S["tok"]("centre2"), "E1", S["tmp"] / "c2.pdf")
    assert pdf.exists()
    assert S["tracer"].trace_pdf("E1", pdf, S["bank"]).order_centre == "C2"
    assert S["audit"].verify().ok
    acts = [e.action for e in S["audit"].entries()]
    for a in ("LOGIN_SUCCESS", "PAPER_ENCRYPTED", "COMMITTEE_APPROVAL", "EXAM_RELEASED", "PAPER_RELEASED"):
        assert a in acts


def test_each_centre_gets_its_own_paper(sys_):
    S = sys_
    release(S, publish(S))
    a = S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "a.pdf")
    b = S["svc"].download(S["tok"]("centre2"), "E1", S["tmp"] / "b.pdf")
    assert S["tracer"].trace_pdf("E1", a, S["bank"]).order_centre == "C1"
    assert S["tracer"].trace_pdf("E1", b, S["bank"]).order_centre == "C2"


def test_release_needs_two_different_approvals(sys_):
    S = sys_
    pub = publish(S)
    assert S["svc"].approve(S["tok"]("com1"), "E1", pub["shares"]["com1"]) == {"approvals": 1, "needed": 2}
    with pytest.raises(PermissionError):
        S["svc"].release_exam(S["tok"]("admin1"), "E1")
    with pytest.raises(PermissionError):
        S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "x.pdf")
    assert {"INVALID_COMMITTEE_AUTH", "UNAUTHORIZED_DOWNLOAD"} <= set(kinds(S)) and not (S["tmp"] / "x.pdf").exists()


def test_same_member_cannot_approve_twice(sys_):
    S = sys_
    pub = publish(S)
    t = S["tok"]("com1")
    S["svc"].approve(t, "E1", pub["shares"]["com1"])
    with pytest.raises(PermissionError):
        S["svc"].approve(t, "E1", pub["shares"]["com1"])
    with pytest.raises(PermissionError):
        S["svc"].release_exam(S["tok"]("admin1"), "E1")


def test_a_share_that_belongs_to_someone_else_is_rejected(sys_):
    S = sys_
    pub = publish(S)
    with pytest.raises(PermissionError):
        S["svc"].approve(S["tok"]("com2"), "E1", pub["shares"]["com1"])         # com2 uses com1's share
    with pytest.raises(PermissionError):
        S["svc"].approve(S["tok"]("com2"), "E1", (2, bytes(32)))                # forged value
    assert "INVALID_COMMITTEE_AUTH" in kinds(S)
    assert release(S, pub, who=("com2", "com3")) is True                         # honest members still work


def test_roles_are_enforced_on_the_server(sys_):
    S = sys_
    pub = publish(S)
    with pytest.raises(PermissionError):                                          # centre tries to approve
        S["svc"].approve(S["tok"]("centre1"), "E1", pub["shares"]["com1"])
    with pytest.raises(PermissionError):                                          # committee tries to publish
        S["svc"].publish_exam(S["tok"]("com1"), "E2", S["bank"], ["C1"], COMMITTEE)
    with pytest.raises(PermissionError):                                          # committee tries to release
        S["svc"].release_exam(S["tok"]("com1"), "E1")
    with pytest.raises(PermissionError):
        S["svc"].download("not-a-token", "E1", S["tmp"] / "x.pdf")
    with pytest.raises(PermissionError):
        S["svc"].publish_exam(None, "E3", S["bank"], ["C1"], COMMITTEE)
    assert {"INVALID_COMMITTEE_AUTH", "ACCESS_DENIED"} <= set(kinds(S))


def test_publish_input_checks(sys_):
    S = sys_
    publish(S)
    with pytest.raises(ValueError):
        publish(S)                                                                # same exam twice
    with pytest.raises(ValueError):
        S["svc"].publish_exam(S["tok"]("admin1"), "E9", S["bank"], ["C1"], ["com1", "com1", "com2"])


def test_centre_cannot_ask_for_another_centres_paper(sys_):
    S = sys_
    release(S, publish(S))
    with pytest.raises(PermissionError):
        S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "x.pdf", requested_centre="C2")
    assert "CROSS_CENTRE_ACCESS" in kinds(S) and not (S["tmp"] / "x.pdf").exists()


def test_one_damaged_package_does_not_block_other_centres(sys_):
    S = sys_
    pub = publish(S)
    release(S, pub)
    p = pub["packages"][0]["path"]
    raw = bytearray(open(p, "rb").read()); raw[40] ^= 1; open(p, "wb").write(bytes(raw))
    with pytest.raises(ReleaseError):
        S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "a.pdf")
    assert "INTEGRITY_FAILURE" in kinds(S)
    assert S["svc"].download(S["tok"]("centre2"), "E1", S["tmp"] / "b.pdf").exists()


def test_keys_expire(sys_):
    S = sys_
    t = [1000.0]
    S["svc"].clock = lambda: t[0]
    S["svc"].key_ttl = 60
    release(S, publish(S))
    t[0] += 30
    S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "a.pdf")
    t[0] += 120
    with pytest.raises(PermissionError):
        S["svc"].download(S["tok"]("centre2"), "E1", S["tmp"] / "b.pdf")
    assert "KEYS_EXPIRED" in [e.action for e in S["audit"].entries()]


def test_close_exam_wipes_keys(sys_):
    S = sys_
    release(S, publish(S))
    S["svc"].close_exam(S["tok"]("admin1"), "E1")
    with pytest.raises(PermissionError):
        S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "a.pdf")


def test_failed_logins_alert_and_lockout(sys_):
    S = sys_
    for _ in range(5):
        assert S["svc"].login("centre1", "wrong-password", ip="9.9.9.9") is None
    assert S["svc"].login("centre1", "StrongPass1!", ip="9.9.9.9") is None        # locked by Ahmed's Auth
    assert "FAILED_LOGIN" in kinds(S)
    assert any(a.severity >= Severity.HIGH for a in S["alerts"].open_alerts())
    acts = [e.action for e in S["audit"].entries()]
    assert "LOGIN_FAILED" in acts and "ACCOUNT_LOCKED" in acts


def test_honeytoken_alert_and_silent_fake(sys_):
    S = sys_
    S["honey"].register("decoy-1", "/storage/FINAL_ANSWERS.pdf", "decoy")
    data = S["svc"].open_file(S["tok"]("centre1"), "/storage/FINAL_ANSWERS.pdf", ip="5.5.5.5")
    assert data.startswith(b"%PDF")
    crit = S["alerts"].open_alerts(Severity.CRITICAL)
    assert crit and crit[0].kind == "HONEYTOKEN_ACCESS" and crit[0].actor == "centre1"
    with pytest.raises(PermissionError):
        S["svc"].open_file(S["tok"]("centre1"), "/storage/real.pdf")


def test_shares_and_keys_never_stored(sys_):
    S = sys_
    pub = publish(S)
    release(S, pub)
    S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "a.pdf")
    needles = [v.hex() for _, v in pub["shares"].values()]
    dump = ""
    for t in ("audit_log", "alerts", "security_events", "exam_variants", "users", "sessions", "approvals", "examinations"):
        dump += json.dumps([list(map(str, r)) for r in S["db"].fetchall(f"SELECT * FROM {t}")])
    assert not any(n in dump for n in needles)
    for root, _, files in os.walk(S["tmp"] / "enc"):
        for f in files:
            raw = open(os.path.join(root, f), "rb").read()
            assert not any(bytes.fromhex(n) in raw for n in needles)


def test_audit_chain_and_dashboard_stay_valid(sys_):
    S = sys_
    pub = publish(S)
    release(S, pub)
    S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "a.pdf")
    with pytest.raises(PermissionError):
        S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "b.pdf", requested_centre="C2")
    assert S["audit"].verify().ok
    assert all(c.ok for c in integrity_report(S["audit"], S["wf"].files))
