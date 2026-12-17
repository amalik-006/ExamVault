import hashlib, json
from app.integrity import *
from tests.integrity.helpers import make_bank, TOPICS


def fill(audit, n=10):
    for i in range(n):
        audit.append(f"user{i % 3}", "ACTION", {"i": i})


def test_clean_log_verifies(env):
    fill(env["audit"])
    r = env["audit"].verify()
    assert r.ok and r.checked == 10 and r.valid_prefix == 10


def test_modified_entry_detected(env):
    a, db = env["audit"], env["db"]
    fill(a)
    db.execute("UPDATE audit_log SET actor='mallory' WHERE seq=5")
    r = a.verify()
    assert not r.ok and r.problems[0]["seq"] == 5 and r.valid_prefix == 4


def test_deleted_middle_entry_detected(env):
    a, db = env["audit"], env["db"]
    fill(a)
    db.execute("DELETE FROM audit_log WHERE seq=4")
    r = a.verify()
    assert not r.ok and any("gap" in p["problem"] for p in r.problems)


def test_attacker_recomputing_plain_sha256_fails(env):
    """DB-write attacker edits a row and rebuilds the chain WITHOUT the HMAC key."""
    a, db = env["audit"], env["db"]
    fill(a, 6)
    rows = db.fetchall("SELECT seq,ts,actor,action,details,prev_hash FROM audit_log ORDER BY seq")
    prev = rows[0][5]
    for seq, ts, actor, action, details, _ in rows:
        if seq == 3:
            actor = "mallory"
        h = hashlib.sha256(f"{seq}{ts}{actor}{action}{details}{prev}".encode()).hexdigest()
        db.execute("UPDATE audit_log SET actor=?, prev_hash=?, entry_hash=? WHERE seq=?" if False else
                   "UPDATE audit_log SET actor=?, entry_hash=? WHERE seq=?", (actor, h, seq))
        prev = h
    assert not a.verify().ok


def test_tail_truncation_needs_checkpoint(env):
    a, db = env["audit"], env["db"]
    fill(a)
    cp = a.make_checkpoint()
    db.execute("DELETE FROM audit_log WHERE seq>7")
    assert a.verify().ok                       # known limitation of any chain alone
    r = a.verify(cp)
    assert not r.ok and "truncated" in r.problems[0]["problem"] and r.valid_prefix == 7


def test_history_rewrite_caught_by_checkpoint(env, tmp_path):
    a, db = env["audit"], env["db"]
    fill(a)
    cp = a.export_checkpoint(tmp_path / "cp.json")
    db.execute("UPDATE audit_log SET details='{}' WHERE seq=10")
    assert not a.verify(AuditLog.load_checkpoint(tmp_path / "cp.json")).ok


def test_forged_checkpoint_rejected(env):
    a = env["audit"]
    fill(a)
    cp = a.make_checkpoint()
    cp["head_hash"] = "0" * 64
    r = a.verify(cp)
    assert not r.ok and "forged" in r.problems[-1]["problem"]


def test_chain_links_and_genesis(env):
    a = env["audit"]
    e1, e2 = a.append("x", "A"), a.append("x", "B")
    assert e2.prev_hash == e1.entry_hash and e1.seq == 1 and e2.seq == 2


def test_fork_prevented_by_unique_prev_hash(env):
    import sqlite3, pytest
    a, db = env["audit"], env["db"]
    e = a.append("x", "A")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO audit_log VALUES(2,'t','x','A','{}',?,?)", (e.prev_hash, "f" * 64))


def test_concurrent_appends_keep_chain_valid(env):
    import threading
    a = env["audit"]
    def work(k):
        for i in range(25):
            a.append(f"t{k}", "WRITE", {"i": i})
    ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    r = a.verify()
    assert r.ok and r.checked == 200
