import json, pytest
from app.integrity import *
from tests.integrity.helpers import make_bank, TOPICS
from app.integrity.backup import key_from_passphrase
from app.integrity.dashboard import integrity_report, format_report


class Clock:
    def __init__(self): self.t = 1_000_000.0
    def __call__(self): return self.t
    def tick(self, s): self.t += s


@pytest.fixture
def am(env):
    clk = Clock()
    got = []
    m = AlertManager(env["db"], env["audit"], sinks=[got.append], cooldown=30, clock=clk)
    m.clk, m.got = clk, got
    return m


def test_failed_logins_tiers(am):
    assert am.report_event("FAILED_LOGIN", actor="ali", ip="1.1.1.1") is None
    assert am.report_event("FAILED_LOGIN", actor="ali") is None
    a = am.report_event("FAILED_LOGIN", actor="ali")
    assert a.severity == Severity.LOW
    am.clk.tick(31)                                   # past cooldown, still inside window
    am.report_event("FAILED_LOGIN", actor="ali")
    assert am.report_event("FAILED_LOGIN", actor="ali").severity == Severity.HIGH


def test_failed_logins_outside_window_do_not_add_up(am):
    for _ in range(2):
        am.report_event("FAILED_LOGIN", actor="bob")
        am.clk.tick(400)
    assert am.report_event("FAILED_LOGIN", actor="bob") is None


def test_users_counted_separately(am):
    for _ in range(2):
        am.report_event("FAILED_LOGIN", actor="u1"); am.report_event("FAILED_LOGIN", actor="u2")
    assert not am.open_alerts()


@pytest.mark.parametrize("kind,sev", [("CROSS_CENTRE_ACCESS", Severity.HIGH), ("UNAUTHORIZED_DOWNLOAD", Severity.MEDIUM),
                                      ("INVALID_COMMITTEE_AUTH", Severity.HIGH), ("INTEGRITY_FAILURE", Severity.CRITICAL)])
def test_immediate_rules(am, kind, sev):
    assert am.report_event(kind, actor="x", details={"k": 1}).severity == sev


def test_throttle_suppresses_floods_but_keeps_events(am, env):
    assert am.report_event("CROSS_CENTRE_ACCESS", actor="x")
    assert am.report_event("CROSS_CENTRE_ACCESS", actor="x") is None
    assert env["db"].fetchone("SELECT COUNT(*) FROM security_events")[0] == 2
    am.clk.tick(31)
    assert am.report_event("CROSS_CENTRE_ACCESS", actor="x")


def test_escalation_to_suspicious_activity(am):
    am.report_event("UNAUTHORIZED_DOWNLOAD", actor="eve")
    am.clk.tick(31); am.report_event("CROSS_CENTRE_ACCESS", actor="eve")
    am.clk.tick(31); am.report_event("INVALID_COMMITTEE_AUTH", actor="eve")
    kinds = [a.kind for a in am.open_alerts()]
    assert "SUSPICIOUS_ACTIVITY" in kinds


def test_alerts_are_written_to_audit_log_and_linked(am, env):
    a = am.report_event("HONEYTOKEN_ACCESS", actor="eve", ip="9.9.9.9", details={"resource": "x"})
    last = env["audit"].entries()[-1]
    assert last.action == "SECURITY_ALERT" and last.entry_hash == a.audit_hash
    assert env["audit"].verify().ok


def test_broken_sink_does_not_break_alerting(env):
    def bad(a): raise RuntimeError("smtp down")
    m = AlertManager(env["db"], env["audit"], sinks=[bad])
    assert m.report_event("HONEYTOKEN_ACCESS", actor="x") is not None


def test_acknowledge(am):
    a = am.report_event("CROSS_CENTRE_ACCESS", actor="x")
    am.acknowledge(a.id, "admin")
    assert not am.open_alerts()


def test_honeytoken_triggers_critical_alert(am, env):
    h = HoneytokenRegistry(env["db"], am)
    h.register("decoy-1", "/papers/FINAL_MDCAT_2026_ANSWERS.pdf", "decoy")
    assert h.touch("/papers/real.pdf", actor="u") is False and not am.open_alerts()
    assert h.touch("decoy-1", actor="mallory", ip="5.5.5.5", session_id="s1") is True
    assert h.touch("/papers/FINAL_MDCAT_2026_ANSWERS.pdf", actor="mallory2") is True       # by location too
    a = am.open_alerts(Severity.CRITICAL)
    assert a and a[0].actor == "mallory" and a[0].details["resource"] == "decoy-1"


# ------------------------------------------------------------------ backup
def test_backup_roundtrip(env, tmp_path):
    bm = BackupManager(b"B" * 32, env["audit"])
    env["audit"].append("a", "X")
    f = tmp_path / "paper.enc"; f.write_bytes(b"\x00\x01cipher")
    files = {"papers/paper.enc": f, **dump_tables(env["db"], ["audit_log", "alerts"])}
    m = bm.create(tmp_path / "b.evb", files)
    assert m["audit_head"]["seq"] >= 1
    assert bm.verify(tmp_path / "b.evb")["files"].keys() == files.keys()
    bm.restore(tmp_path / "b.evb", tmp_path / "out")
    assert (tmp_path / "out/papers/paper.enc").read_bytes() == b"\x00\x01cipher"
    assert json.loads((tmp_path / "out/db/audit_log.json").read_bytes())["rows"]


def test_backup_is_encrypted(env, tmp_path):
    bm = BackupManager(b"B" * 32)
    bm.create(tmp_path / "b.evb", {"a.txt": b"TOP SECRET QUESTION PAPER"})
    assert b"TOP SECRET" not in (tmp_path / "b.evb").read_bytes()


def test_backup_tamper_wrong_key_and_truncation(env, tmp_path):
    bm = BackupManager(b"B" * 32)
    p = tmp_path / "b.evb"; bm.create(p, {"a.txt": b"data" * 100})
    raw = bytearray(p.read_bytes())
    for pos in (3, 10, 30, 60, len(raw) - 1):          # header, salt, nonce, body, tag
        bad = bytearray(raw); bad[pos] ^= 1
        (tmp_path / "bad.evb").write_bytes(bytes(bad))
        with pytest.raises(BackupError):
            bm.verify(tmp_path / "bad.evb")
    with pytest.raises(BackupError):
        BackupManager(b"C" * 32).verify(p)
    (tmp_path / "t.evb").write_bytes(bytes(raw[:-20]))
    with pytest.raises(BackupError):
        bm.verify(tmp_path / "t.evb")
    with pytest.raises(BackupError):
        bm.verify(__file__)


def test_backup_rejects_path_traversal(tmp_path):
    bm = BackupManager(b"B" * 32)
    for bad in ("../evil.txt", "/etc/passwd", "a/../../b", "manifest.json"):
        with pytest.raises(BackupError):
            bm.create(tmp_path / "x.evb", {bad: b"x"})


def test_backup_unique_nonce_per_backup(tmp_path):
    bm = BackupManager(b"B" * 32)
    bm.create(tmp_path / "1.evb", {"a": b"x"}); bm.create(tmp_path / "2.evb", {"a": b"x"})
    r1, r2 = (tmp_path / "1.evb").read_bytes(), (tmp_path / "2.evb").read_bytes()
    assert r1[5:33] != r2[5:33] and r1 != r2


def test_passphrase_derivation(tmp_path):
    k1 = key_from_passphrase("correct horse", b"s" * 16)
    assert k1 == key_from_passphrase("correct horse", b"s" * 16) and k1 != key_from_passphrase("wrong", b"s" * 16)
    BackupManager(k1).create(tmp_path / "p.evb", {"a": b"x"})


# --------------------------------------------------------------- dashboard
def test_dashboard_green_then_red(env, tmp_path, am):
    env["audit"].append("a", "X")
    f = tmp_path / "paper.enc"; f.write_bytes(b"cipher")
    fs = FileIntegrityStore(env["db"]); fs.register(f)
    bm = BackupManager(b"B" * 32); bm.create(tmp_path / "b.evb", {"a": b"x"})
    cp = env["audit"].make_checkpoint()
    ok = integrity_report(env["audit"], fs, cp, [tmp_path / "b.evb"], bm, am)
    assert all(c.ok for c in ok), format_report(ok)
    f.write_bytes(b"CIPHER"); env["db"].execute("UPDATE audit_log SET actor='m' WHERE seq=1")
    raw = bytearray((tmp_path / "b.evb").read_bytes()); raw[-1] ^= 1; (tmp_path / "b.evb").write_bytes(bytes(raw))
    bad = integrity_report(env["audit"], fs, cp, [tmp_path / "b.evb"], bm, am)
    assert sum(not c.ok for c in bad) == 3 and "PROBLEM" in format_report(bad)
