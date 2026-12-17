"""
ExamVault - Integrity / Forensics demo (Aoun Abbas)
Run from the repo root:  python scripts/integrity_demo.py   (writes sample PDFs + backup into ./demo_out)
Maps to the project's Demonstrations 3-7 (before -> after).
"""
import json, os, re, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # repo root
from app.integrity import *
from app.integrity.alerts import ConsoleSink
from app.integrity.integrity import FileIntegrityStore

OUT = "demo_out"
shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
strip_zw = lambda t: re.sub("[\u200b\u200c\u200d]", "", t)


def banner(t):
    print("\n" + "=" * 78 + f"\n  {t}\n" + "=" * 78)


# ------------------------------------------------------------------ setup
TOPICS = "osmosis mitosis enzymes ribosome glycolysis photosynthesis diffusion homeostasis genetics ecology evolution immunity hormones neurons respiration digestion excretion circulation reproduction taxonomy".split()
bank = [Question(f"Q{i}", f"Explain the role of {TOPICS[i]} in living organisms and select the single best statement about it.",
                 (f"first choice about {TOPICS[i]}", "second choice relating to cells", "third choice on energy flow",
                  "fourth choice on genes"), i % 4) for i in range(20)]
db = connect_sqlite(os.path.join(OUT, "examvault.db"))
KEYS = dict(master=os.urandom(32), wm=os.urandom(32), audit=os.urandom(32), backup=os.urandom(32))
registry = VariantRegistry(db)
gen = VariantGenerator(KEYS["master"], registry)
wm = Watermarker(KEYS["wm"])
audit = AuditLog(db, KEYS["audit"])
alerts = AlertManager(db, audit, sinks=[ConsoleSink()])
honey = HoneytokenRegistry(db, alerts)
tracer = LeakTracer(registry, wm)
files = FileIntegrityStore(db)
backups = BackupManager(KEYS["backup"], audit)

audit.append("admin1", "PAPER_UPLOADED", {"exam": "MDCAT-DEMO", "questions": 20})
centres = [f"C-{n:02d}" for n in range(1, 13)]
variants = {c: gen.generate("MDCAT-DEMO", c, bank) for c in centres}
audit.append("system", "VARIANTS_GENERATED", {"centres": len(centres)})

# ============================================================ DEMO 3
banner("DEMO 3 - Centre-specific distribution")
for c in ("C-01", "C-02"):
    v = variants[c]
    print(f"  {c}: variant {v.variant_id}  question order (original numbers): {[o + 1 for o in v.order]}")
print(f"  Smallest difference between ANY two centres' orders: "
      f"{min(sum(a != b for a, b in zip(x.order, y.order)) for i, x in enumerate(variants.values()) for y in list(variants.values())[i + 1:])} of 20 positions")

# ============================================================ DEMO 4
banner("DEMO 4 - Integrity verification of a distributed paper")
v = variants["C-05"]
print("  BEFORE (plain SHA-256 only): a changed paper just gives 'different hash' - no idea WHERE.")
payload = v.to_payload()
print("  Unmodified :", gen.verify_payload("MDCAT-DEMO", "C-05", payload))
doc = json.loads(payload); doc["questions"][6]["text"] = doc["questions"][6]["text"].replace("best", "worst")
doc["questions"][14]["options"][2] = "an option the attacker inserted"
print("  AFTER (Merkle + keyed fingerprint):")
print("  Tampered   :", gen.verify_payload("MDCAT-DEMO", "C-05", json.dumps(doc).encode()))

# ============================================================ DEMO 5
banner("DEMO 5 - Dual-layer leak tracing")
txt = wm.render_text(variants["C-09"], "MDCAT Demo Paper", "C-09")
print("  Scenario A: leaked by copy-paste of the text (hidden marks still inside)")
print("  " + tracer.trace("MDCAT-DEMO", txt, bank).report().replace("\n", "\n  "))

print("\n  Scenario B: leaker strips every hidden mark AND leaks only 5 questions")
parts = re.split(r"(?=Question \d+\.)", strip_zw(txt))
print("  " + tracer.trace("MDCAT-DEMO", "".join(parts[8:13]), bank).report().replace("\n", "\n  "))

print("\n  Scenario C: leaker edits question 4 and leaves the marks in")
victim = variants["C-09"].questions[3]["text"]
print("  " + tracer.trace("MDCAT-DEMO", txt.replace(victim, victim.replace("single best", "single worst")), bank).report().replace("\n", "\n  "))

print("\n  Scenario D (BEFORE): identical copies for every centre -> every centre matches equally,")
print("  nobody can be accused. With ExamVault the runner-up above scored ~0 bits.")

print("\n  Scenario E: real PDF rendered for centre C-12, then analysed")
pdf = os.path.join(OUT, "paper_C-12.pdf")
wm.render_pdf(pdf, variants["C-12"], "MDCAT Demo Paper", "C-12")
print("  " + tracer.trace_pdf("MDCAT-DEMO", pdf, bank).report().replace("\n", "\n  "))

# ============================================================ DEMO 6
banner("DEMO 6 - Honeytoken detection -> alert -> audit log")
honey.register("decoy-001", "/storage/papers/MDCAT_2026_FINAL_ANSWERS.pdf", "decoy answer key")
print("  Normal file access        ->", honey.touch("/storage/papers/real_C-05.enc", actor="centre05"))
print("  Attacker opens the decoy  ->", honey.touch("/storage/papers/MDCAT_2026_FINAL_ANSWERS.pdf",
                                                  actor="intruder7", ip="10.0.0.99", session_id="sess-4411"))
alerts.report_event("CROSS_CENTRE_ACCESS", actor="centre05", ip="10.0.0.5", details={"asked": "C-06"})
for _ in range(5):
    alerts.report_event("FAILED_LOGIN", actor="committee2", ip="10.0.0.77")

# ============================================================ DEMO 7
banner("DEMO 7 - Audit log, file digests and backups: healthy vs attacked")
for a in alerts.open_alerts():
    alerts.acknowledge(a.id, "admin1")
enc = os.path.join(OUT, "paper_C-05.enc"); open(enc, "wb").write(os.urandom(256)); files.register(enc)
good_bk, bad_bk = os.path.join(OUT, "backup.evb"), os.path.join(OUT, "backup_tampered.evb")
backups.create(good_bk, {"papers/paper_C-05.enc": enc, **dump_tables(db, ["exam_variants"])})
cp = audit.make_checkpoint()
print("  HEALTHY SYSTEM")
print(format_report(integrity_report(audit, files, cp, [good_bk], backups, alerts)))

print("\n  ATTACK 1: someone edits one audit row")
orig_actor = db.fetchone("SELECT actor FROM audit_log WHERE seq=2")[0]
db.execute("UPDATE audit_log SET actor='nobody' WHERE seq=2")
print("   ", audit.verify(cp).summary())
db.execute("UPDATE audit_log SET actor=? WHERE seq=2", (orig_actor,))
print("    (row restored ->", audit.verify(cp).summary() + ")")

print("\n  ATTACK 2: someone deletes the LAST 3 audit rows (hides the latest actions)")
db.execute("DELETE FROM audit_log WHERE seq>?", (audit.head()["seq"] - 3,))
print("    hash chain alone  :", audit.verify().summary(), " <- cannot see it (known limit)")
print("    + saved checkpoint:", audit.verify(cp).summary())

print("\n  ATTACK 3: stored paper file modified + backup file corrupted (1 bit)")
open(enc, "ab").write(b"x")
raw = bytearray(open(good_bk, "rb").read()); raw[200] ^= 1; open(bad_bk, "wb").write(bytes(raw))
print(format_report(integrity_report(audit, files, cp, [bad_bk], backups, alerts)))
print("\nDemo finished. Sample files are in ./demo_out")
