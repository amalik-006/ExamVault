"""
service.py - ExamVaultService: ONE flow that connects every module.

    auth + approvals (Ahmed)   ->   crypto (Adina)   ->   variants, watermark, leak tracing, audit, alerts (Aoun)

  1. publish_exam   (admin)      creates the exam, generates keys + 3 Shamir shares, assigns one share to each
                                 committee member (Approvals), stores one encrypted ExamLock+AES-GCM package per centre
                                 (ExamWorkflow). The shares are RETURNED to the admin, never stored.
  2. approve        (committee)  Approvals checks the share against the one assigned to that member.
  3. release_exam   (admin)      needs 2 DIFFERENT approvals; rebuilds the keys, checks that they really decrypt, keeps
                                 them in memory for `key_ttl` seconds only.
  4. download       (centre)     centre_id comes from the SESSION. Decrypt, verify the variant fingerprint, watermark, PDF.
  Every refusal writes an audit entry and an alert. Shares and keys are never written to the DB, audit log or alerts.
"""
import time

from app.crypto.key_manager import generate_key_material
from app.integrity.alerts import Kind
from app.integrity.workflow import ReleaseError

FAKE_DECOY = b"%PDF-1.4\n% FINAL ANSWER KEY - CONFIDENTIAL\n1 0 obj << /Type /Catalog >> endobj\n"

AUTH_TABLES_SQLITE = [
    """CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
       role TEXT NOT NULL, centre_id TEXT, failed_attempts INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS examinations(exam_id TEXT PRIMARY KEY, released INTEGER DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS approvals(exam_id TEXT, username TEXT, approved_at REAL NOT NULL,
       PRIMARY KEY(exam_id, username))""",
]


def create_auth_tables_sqlite(db):
    """For tests and demos on SQLite (MySQL uses app/auth/schema_mysql.sql)."""
    for s in AUTH_TABLES_SQLITE:
        db.execute(s).close()


class ExamVaultService:
    def __init__(self, auth, approvals, workflow, audit, alerts, honeytokens, key_ttl=1800, clock=time.time):
        self.auth, self.approvals, self.wf = auth, approvals, workflow
        self.audit, self.alerts, self.honey = audit, alerts, honeytokens
        self.key_ttl, self.clock = key_ttl, clock
        # Ahmed's components report into the same audit log and alert manager
        auth.alerts, auth.audit = alerts, audit
        approvals.audit = audit
        self._keys = {}                      # exam_id -> (KeyMaterial, expires_at), memory only

    # ------------------------------------------------------------ helpers
    def _event(self, kind, actor, ip, details):
        self.alerts.report_event(kind, actor=actor, ip=ip, details=details)

    def _user(self, token, role, ip, what):
        """Valid session + right role, otherwise audit + alert + PermissionError."""
        user = self.auth.get_user(token)
        if user is None:
            self.audit.append("anonymous", "ACCESS_DENIED", {"what": what, "why": "no valid session", "ip": ip})
            self._event(Kind.ACCESS_DENIED, None, ip, {"what": what, "why": "no valid session"})
            raise PermissionError("Invalid session")
        if user[1] != role:
            self.audit.append(user[0], "ACCESS_DENIED", {"what": what, "role": user[1], "needed": role, "ip": ip})
            kind = Kind.INVALID_COMMITTEE_AUTH if role == "committee" else Kind.ACCESS_DENIED
            self._event(kind, user[0], ip, {"what": what, "role": user[1], "needed": role})
            raise PermissionError("Access denied")
        return user

    def _live_keys(self, exam_id):
        item = self._keys.get(exam_id)
        if not item:
            return None
        if self.clock() > item[1]:
            del self._keys[exam_id]
            self.audit.append("system", "KEYS_EXPIRED", {"exam_id": exam_id})
            return None
        return item[0]

    # -------------------------------------------------------------- login
    def login(self, username, password, ip="local"):
        token = self.auth.login(username, password, ip)       # Auth writes its own audit entries and alerts
        return token

    def logout(self, token):
        self.auth.logout(token)

    # ------------------------------------------------------------ publish
    def publish_exam(self, token, exam_id, bank, centre_ids, committee, ip="local"):
        user = self._user(token, "admin", ip, "publish_exam")
        if len(committee) != 3 or len(set(committee)) != 3:
            raise ValueError("exactly three different committee members are needed")
        if not self.approvals.create_exam(token, exam_id):
            raise ValueError("exam already exists")
        km = generate_key_material()
        self.approvals.assign_shares(token, exam_id, dict(zip(committee, km.shares)))
        info = self.wf.publish_exam(exam_id, bank, centre_ids, km.aes_key, km.examlock_key, actor=user[0])
        # keys are not kept: only the shares are handed out, one per committee member
        return {"packages": info, "shares": dict(zip(committee, km.shares))}

    # ---------------------------------------------------------- committee
    def approve(self, token, exam_id, share, ip="local"):
        user = self._user(token, "committee", ip, "approve")
        try:
            ok = self.approvals.approve(token, exam_id, share)
        except Exception:
            ok = False
        if not ok:
            self.audit.append(user[0], "APPROVAL_REJECTED", {"exam_id": exam_id, "ip": ip})
            self._event(Kind.INVALID_COMMITTEE_AUTH, user[0], ip, {"exam_id": exam_id, "why": "approval rejected"})
            raise PermissionError("Approval rejected")
        return {"approvals": self.approvals.count_approvals(exam_id), "needed": self.approvals.required}

    def release_exam(self, token, exam_id, ip="local"):
        user = self._user(token, "admin", ip, "release_exam")
        if not self.approvals.is_authorized(exam_id):
            self.audit.append(user[0], "RELEASE_REFUSED", {"exam_id": exam_id, "why": "not enough approvals"})
            self._event(Kind.INVALID_COMMITTEE_AUTH, user[0], ip, {"exam_id": exam_id, "why": "not enough approvals"})
            raise PermissionError("Two committee approvals required")
        km = self.approvals.recover_keys(token, exam_id)
        if not self.wf.check_keys(exam_id, km.aes_key, km.examlock_key):
            self.audit.append("system", "KEY_CHECK_FAILED", {"exam_id": exam_id})
            self._event(Kind.INTEGRITY_FAILURE, user[0], ip, {"exam_id": exam_id, "why": "rebuilt keys do not work"})
            raise ValueError("Key check failed")
        with self.approvals.db.transaction():
            self.approvals.db.execute("UPDATE examinations SET released=1 WHERE exam_id=?", (exam_id,)).close()
        self._keys[exam_id] = (km, self.clock() + self.key_ttl)
        self.approvals.shares.pop(exam_id, None)                 # submitted shares wiped from memory
        self.audit.append(user[0], "EXAM_RELEASED", {"exam_id": exam_id, "key_valid_seconds": self.key_ttl})
        return True

    # ------------------------------------------------------------- centre
    def download(self, token, exam_id, out_pdf, title="Examination Paper", requested_centre=None, ip="local"):
        user = self._user(token, "centre", ip, "download")
        name, centre_id = user[0], user[2]
        if requested_centre is not None and requested_centre != centre_id:       # ID-tampering attempt
            self.audit.append(name, "CROSS_CENTRE_ATTEMPT", {"exam_id": exam_id, "own": centre_id,
                                                               "asked": requested_centre, "ip": ip})
            self._event(Kind.CROSS_CENTRE_ACCESS, name, ip, {"exam_id": exam_id, "asked": requested_centre})
            raise PermissionError("Access denied")
        km = self._live_keys(exam_id)
        if km is None:
            self.audit.append(name, "DOWNLOAD_BEFORE_RELEASE", {"exam_id": exam_id, "ip": ip})
            self._event(Kind.UNAUTHORIZED_DOWNLOAD, name, ip, {"exam_id": exam_id})
            raise PermissionError("Exam is not released")
        return self.wf.release(exam_id, centre_id, km.aes_key, km.examlock_key, out_pdf, title, actor=name, ip=ip)

    # ------------------------------------------------------------ honeytoken
    def open_file(self, token, resource, ip="local"):
        """Every file-serving path must call honeytokens.touch(). A decoy gets a believable fake."""
        user = self.auth.get_user(token)
        who = user[0] if user else None
        if self.honey.touch(resource, actor=who, ip=ip, session_id=(token or "")[:8]):
            return FAKE_DECOY                                  # the attacker is not told he was detected
        raise PermissionError("Access denied")

    def close_exam(self, token, exam_id, ip="local"):
        user = self._user(token, "admin", ip, "close_exam")
        self._keys.pop(exam_id, None)
        self.approvals.shares.pop(exam_id, None)
        self.audit.append(user[0], "EXAM_CLOSED", {"exam_id": exam_id})
