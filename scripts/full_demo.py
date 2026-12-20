"""
ExamVault - complete demonstration (auth + crypto + integrity/forensics together).
Run from the repo root:  python scripts/full_demo.py        (takes about 15 seconds: real password hashing)
"""
import contextlib, io, os, re, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.auth.approvals import Approvals
from app.auth.auth import Auth
from app.distribution.service import ExamVaultService, create_auth_tables_sqlite
from app.integrity import *
from app.integrity.alerts import ConsoleSink
from tests.integrity.helpers import make_bank

OUT = "demo_out_full"
shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
H = lambda t: print("\n" + "=" * 74 + f"\n  {t}\n" + "=" * 74)


def q(fn, *a, **k):                       # run Ahmed's Auth without its console noise
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **k)


def attempt(label, fn):
    try:
        fn(); print(f"  {label:<58} -> ALLOWED")
    except Exception as e:
        print(f"  {label:<58} -> BLOCKED ({type(e).__name__}: {e})")


db = connect_sqlite(os.path.join(OUT, "examvault.db")); create_auth_tables_sqlite(db)
audit = AuditLog(db, os.urandom(32)); alerts = AlertManager(db, audit, sinks=[ConsoleSink()], cooldown=0)
gen = VariantGenerator(os.urandom(32), VariantRegistry(db)); wm = Watermarker(os.urandom(32))
wf = ExamWorkflow(gen, audit, FileIntegrityStore(db), wm, os.path.join(OUT, "encrypted"), alerts=alerts)
honey = HoneytokenRegistry(db, alerts); auth = Auth(db); auth.rate_limit_count = 100
svc = ExamVaultService(auth, Approvals(auth), wf, audit, alerts, honey); tracer = LeakTracer(gen.registry, wm); bank = make_bank(20)

H("0. Setup: users with roles (passwords stored with our own salted hash)")
for u, r, c in [("admin1", "admin", None), ("com1", "committee", None), ("com2", "committee", None),
                ("com3", "committee", None), ("centre1", "centre", "C-01"), ("centre2", "centre", "C-02"),
                ("centre3", "centre", "C-03")]:
    q(auth.create_user, u, "StrongPass1!", r, c); print(f"  created {u:<8} role={r:<9} centre={c}")
T = {u: q(svc.login, u, "StrongPass1!") for u in ("admin1", "com1", "com2", "com3", "centre1", "centre2", "centre3")}
print("  everyone logged in, session tokens issued (stored only as hashes)")

H("1. Admin uploads the paper: one encrypted ExamLock + AES-GCM package per centre")
COMMITTEE = ["com1", "com2", "com3"]
pub = svc.publish_exam(T["admin1"], "MDCAT-2026", bank, ["C-01", "C-02", "C-03"], COMMITTEE)
for p in pub["packages"]:
    print(f"  {p['centre_id']}  variant {p['variant_id']}  sha256 {p['sha256'][:16]}...")
print(f"  {len(pub['shares'])} key shares returned to the admin, one assigned to each committee member (not stored anywhere)")
shares = pub["shares"]

H("2. BEFORE the committee approves: every shortcut is blocked")
attempt("centre1 downloads before release", lambda: svc.download(T["centre1"], "MDCAT-2026", f"{OUT}/x.pdf"))
attempt("centre1 tries to approve with a key share", lambda: svc.approve(T["centre1"], "MDCAT-2026", shares["com1"]))
attempt("committee member tries to upload a paper", lambda: svc.publish_exam(T["com1"], "X", bank, ["C-01"], COMMITTEE))
attempt("admin releases without any approval", lambda: svc.release_exam(T["admin1"], "MDCAT-2026"))
attempt("request with no session at all", lambda: svc.download("forged-token", "MDCAT-2026", f"{OUT}/x.pdf"))

H("3. Committee release: 2 different members with THEIR OWN shares are needed")
print("  com1 approves ->", q(svc.approve, T["com1"], "MDCAT-2026", shares["com1"]))
attempt("com1 approves a second time", lambda: q(svc.approve, T["com1"], "MDCAT-2026", shares["com1"]))
attempt("com2 tries com1's share", lambda: q(svc.approve, T["com2"], "MDCAT-2026", shares["com1"]))
attempt("admin releases with only 1 approval", lambda: svc.release_exam(T["admin1"], "MDCAT-2026"))
print("  com2 approves with its own share ->", q(svc.approve, T["com2"], "MDCAT-2026", shares["com2"]))
print("  admin releases the exam ->", q(svc.release_exam, T["admin1"], "MDCAT-2026"))

H("4. Centres download their own copy (centre id comes from the SESSION)")
for c, u in (("C-01", "centre1"), ("C-02", "centre2")):
    f = svc.download(T[u], "MDCAT-2026", f"{OUT}/paper_{c}.pdf", title="MDCAT 2026 Biology", ip="10.0.0.5")
    print(f"  {c}: {f}")
attempt("centre1 asks for centre C-02's paper (ID tampering)", lambda: svc.download(T["centre1"], "MDCAT-2026", f"{OUT}/y.pdf", requested_centre="C-02"))

H("5. A paper leaks: who did it?")
pdf = f"{OUT}/paper_C-02.pdf"
print("  (a) the leaked PDF as it is")
print("  " + tracer.trace_pdf("MDCAT-2026", pdf, bank).report().replace("\n", "\n  "))
text = LeakTracer.pdf_text(pdf)
stripped = re.sub(r"\{\{WM:[A-Z2-7]+\}\}", "", text)
frag = "".join(re.split(r"(?=Question\s*\d+\.)", stripped)[6:11])
print("\n  (b) leaker removed every hidden mark AND leaked only 5 questions")
print("  " + tracer.trace("MDCAT-2026", frag, bank).report().replace("\n", "\n  "))

H("6. Attack on stored data: one centre's package is modified")
p = pub["packages"][0]["path"]; raw = bytearray(open(p, "rb").read()); raw[40] ^= 1; open(p, "wb").write(bytes(raw))
attempt("centre1 downloads the modified package", lambda: svc.download(T["centre1"], "MDCAT-2026", f"{OUT}/z.pdf"))
attempt("centre3 downloads its own, untouched package", lambda: svc.download(T["centre3"], "MDCAT-2026", f"{OUT}/paper_C-03.pdf"))

H("7. Honeytoken and brute force")
honey.register("decoy-1", "/storage/MDCAT_2026_FINAL_ANSWERS.pdf", "decoy answer key")
data = svc.open_file(T["centre3"], "/storage/MDCAT_2026_FINAL_ANSWERS.pdf", ip="10.0.0.9")
print("  centre3 opens the decoy file -> gets a believable fake:", data[:9], "(alert raised silently)")
for _ in range(5):
    q(svc.login, "centre2", "guess", "10.0.0.77")
print("  5 wrong passwords for centre2 -> account locked by the auth module, alerts raised")

H("8. Audit log tamper detection and integrity dashboard")
cp = audit.make_checkpoint()
print("  " + audit.verify(cp).summary())
db.execute("UPDATE audit_log SET actor='nobody' WHERE seq=5")
print("  one row edited:", audit.verify(cp).summary())
print(format_report(integrity_report(audit, wf.files, cp, alerts=alerts)))

H("9. Alerts raised during this demo")
for a in alerts.open_alerts():
    print("  ", a.line())
print(f"\n  audit entries written: {audit.head()['seq']}")
