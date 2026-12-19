"""
Whole-system tests: Ahmed's auth + Adina's crypto + Aoun's integrity, through ExamVaultService.
Password hashing is sped up for tests (fewer rounds); the real code path is unchanged.
"""
import json
import os

import pytest

import app.auth.auth as auth_module
from app.auth.auth import Auth
from app.auth.password import hash_password as real_hash
from app.distribution.service import ExamVaultService, create_auth_tables_sqlite
from app.integrity import *
from tests.integrity.helpers import make_bank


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
    svc = ExamVaultService(auth, wf, audit, alerts, honey)
    for u, role, c in [("admin1", "admin", None), ("com1", "committee", None), ("com2", "committee", None),
                       ("com3", "committee", None), ("centre1", "centre", "C1"), ("centre2", "centre", "C2")]:
        assert auth.create_user(u, "StrongPass1!", role, c)
    S = dict(db=db, audit=audit, alerts=alerts, svc=svc, auth=auth, wf=wf, honey=honey,
             tracer=LeakTracer(gen.registry, wm), bank=make_bank(20), tmp=tmp_path)
    S["tok"] = lambda u: svc.login(u, "StrongPass1!")
    return S


def publish(S):
    return S["svc"].publish_exam(S["tok"]("admin1"), "E1", S["bank"], ["C1", "C2"])


def release(S, pub, who=("com1", "com2")):
    shares = dict(zip(["com1", "com2", "com3"], pub["shares"]))
    r = None
    for u in who:
        r = S["svc"].submit_share(S["tok"](u), "E1", shares[u])
    return r


def kinds(S):
    return [a.kind for a in S["alerts"].open_alerts()]


def test_full_happy_path_and_leak_trace(sys_):
    S = sys_
    pub = publish(S)
    assert len(pub["shares"]) == 3 and len(pub["packages"]) == 2
    r = release(S, pub)
    assert r["released"] is True
    pdf = S["svc"].download(S["tok"]("centre2"), "E1", S["tmp"] / "c2.pdf")
    assert pdf.exists()
    assert S["tracer"].trace_pdf("E1", pdf, S["bank"]).order_centre == "C2"
    assert S["audit"].verify().ok
    acts = [e.action for e in S["audit"].entries()]
    for a in ("PAPER_ENCRYPTED", "SHARE_SUBMITTED", "EXAM_RELEASED_BY_COMMITTEE", "PAPER_RELEASED"):
        assert a in acts


def test_each_centre_gets_its_own_paper(sys_):
    S = sys_
    release(S, publish(S))
    a = S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "a.pdf")
    b = S["svc"].download(S["tok"]("centre2"), "E1", S["tmp"] / "b.pdf")
    assert S["tracer"].trace_pdf("E1", a, S["bank"]).order_centre == "C1"
    assert S["tracer"].trace_pdf("E1", b, S["bank"]).order_centre == "C2"


def test_one_share_is_not_enough(sys_):
    S = sys_
    pub = publish(S)
    assert release(S, pub, who=("com1",)) == {"released": False, "approvals": 1, "needed": 2}
    with pytest.raises(PermissionError):
        S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "x.pdf")
    assert "UNAUTHORIZED_DOWNLOAD" in kinds(S) and not (S["tmp"] / "x.pdf").exists()


def test_same_member_cannot_approve_twice(sys_):
    S = sys_
    pub = publish(S)
    t = S["tok"]("com1")
    S["svc"].submit_share(t, "E1", pub["shares"][0])
    with pytest.raises(PermissionError):
        S["svc"].submit_share(t, "E1", pub["shares"][0])
    assert "INVALID_COMMITTEE_AUTH" in kinds(S)


def test_roles_are_enforced_on_the_server(sys_):
    S = sys_
    pub = publish(S)
    with pytest.raises(PermissionError):                                   # centre tries to approve
        S["svc"].submit_share(S["tok"]("centre1"), "E1", pub["shares"][0])
    with pytest.raises(PermissionError):                                   # committee tries to publish
        S["svc"].publish_exam(S["tok"]("com1"), "E2", S["bank"], ["C1"])
    with pytest.raises(PermissionError):                                   # no session at all
        S["svc"].download("not-a-token", "E1", S["tmp"] / "x.pdf")
    with pytest.raises(PermissionError):
        S["svc"].publish_exam(None, "E3", S["bank"], ["C1"])
    assert {"INVALID_COMMITTEE_AUTH", "ACCESS_DENIED"} <= set(kinds(S))


def test_malformed_share_rejected(sys_):
    S = sys_
    publish(S)
    for bad in (None, "abc", (1, b"short"), (0, bytes(32)), (999, bytes(32)), (1, "x" * 32)):
        with pytest.raises(ValueError):
            S["svc"].submit_share(S["tok"]("com1"), "E1", bad)
    assert "INVALID_COMMITTEE_AUTH" in kinds(S)


def test_wrong_share_is_caught_at_once(sys_):
    S = sys_
    pub = publish(S)
    idx, val = pub["shares"][1]
    S["svc"].submit_share(S["tok"]("com1"), "E1", pub["shares"][0])
    with pytest.raises(ValueError):
        S["svc"].submit_share(S["tok"]("com2"), "E1", (idx, bytes(32)))       # right index, wrong value
    with pytest.raises(PermissionError):
        S["svc"].download(S["tok"]("centre1"), "E1", S["tmp"] / "x.pdf")      # still not released
    assert "KEY_CHECK_FAILED" in [e.action for e in S["audit"].entries()]
    # after the failed attempt the committee can try again with the correct shares
    assert release(S, pub, who=("com2", "com3"))["released"] is True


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
    assert S["svc"].login("centre1", "StrongPass1!", ip="9.9.9.9") is None            # locked by Ahmed's Auth
    assert "FAILED_LOGIN" in kinds(S)
    assert any(a.severity >= Severity.HIGH for a in S["alerts"].open_alerts())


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
    needles = [v.hex() for _, v in pub["shares"]]
    dump = ""
    for t in ("audit_log", "alerts", "security_events", "exam_variants", "users", "sessions"):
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
    checks = integrity_report(S["audit"], S["wf"].files)
    assert all(c.ok for c in checks)
