"""
End-to-end demo: committee keys -> publish -> release -> leak trace -> attacks blocked.
Run from the repo root:  python scripts/exam_workflow_demo.py
"""
import os, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.crypto.key_manager import generate_key_material, restore_key_material
from app.integrity import *
from app.integrity.alerts import ConsoleSink
from tests.integrity.helpers import make_bank

OUT = "demo_out_workflow"
shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
hdr = lambda t: print("\n" + "=" * 70 + f"\n  {t}\n" + "=" * 70)

db = connect_sqlite(os.path.join(OUT, "ev.db"))
audit = AuditLog(db, os.urandom(32)); alerts = AlertManager(db, audit, sinks=[ConsoleSink()])
gen = VariantGenerator(os.urandom(32), VariantRegistry(db)); wm = Watermarker(os.urandom(32))
wf = ExamWorkflow(gen, audit, FileIntegrityStore(db), wm, os.path.join(OUT, "encrypted"), alerts=alerts)
tracer = LeakTracer(gen.registry, wm)
bank = make_bank(20)

hdr("1. Keys: 3 committee shares, any 2 rebuild the keys")
km = generate_key_material()
print("  shares issued:", len(km.shares))
try:
    restore_key_material(km.shares[:1]); print("  1 share  -> (unexpected) worked")
except Exception as e:
    print("  1 share  -> refused:", type(e).__name__)
keys = restore_key_material([km.shares[0], km.shares[2]])
print("  2 shares -> keys rebuilt:", keys.aes_key == km.aes_key and keys.examlock_key == km.examlock_key)

hdr("2. Publish: one encrypted package per centre")
info = wf.publish_exam("MDCAT-DEMO", bank, ["C-01", "C-02", "C-03"], keys.aes_key, keys.examlock_key, actor="admin1")
for i in info:
    print(f"  {i['centre_id']}  variant {i['variant_id']}  sha256 {i['sha256'][:16]}...")

hdr("3. Release to centre C-02 and trace the PDF")
pdf = wf.release("MDCAT-DEMO", "C-02", keys.aes_key, keys.examlock_key, os.path.join(OUT, "C-02.pdf"),
                 "MDCAT Demo Paper", actor="centre02", ip="10.0.0.2")
print("  PDF written:", pdf)
print("  " + tracer.trace_pdf("MDCAT-DEMO", pdf, bank).report().replace("\n", "\n  "))

hdr("4. Attacks (each one must be blocked, logged and alerted)")
p1 = info[0]["path"]
raw = bytearray(open(p1, "rb").read()); raw[40] ^= 1; open(p1, "wb").write(bytes(raw))
try:
    wf.release("MDCAT-DEMO", "C-01", keys.aes_key, keys.examlock_key, os.path.join(OUT, "x.pdf"), "T", actor="mallory", ip="6.6.6.6")
except ReleaseError as e:
    print("  tampered file   ->", e)
wf.files.register(p1)                                  # attacker also fixes the stored digest
try:
    wf.release("MDCAT-DEMO", "C-01", keys.aes_key, keys.examlock_key, os.path.join(OUT, "x.pdf"), "T", actor="mallory", ip="6.6.6.6")
except ReleaseError as e:
    print("  digest re-faked ->", e, "(stopped by AES-GCM)")
a, b = info[1]["path"], info[2]["path"]
open(b, "wb").write(open(a, "rb").read()); open(b.replace(".evp", ".nonce"), "w").write(open(a.replace(".evp", ".nonce")).read()); wf.files.register(b)
try:
    wf.release("MDCAT-DEMO", "C-03", keys.aes_key, keys.examlock_key, os.path.join(OUT, "y.pdf"), "T", actor="centre03")
except ReleaseError as e:
    print("  C-02 file in C-03 slot ->", e, "(AAD mismatch)")

hdr("5. Audit trail")
for e in audit.entries()[-6:]:
    print(f"  #{e.seq:<3} {e.action:<16} {e.actor:<10} {e.details.get('reason', e.details.get('centre_id', ''))}")
print("  " + audit.verify().summary())
