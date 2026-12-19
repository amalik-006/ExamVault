"""
service.py - ExamVaultService: the application layer that connects every module.

    auth (Ahmed)  +  crypto (Adina)  +  integrity / forensics (Aoun)

Flow
  1. admin.publish_exam()      -> keys + 3 Shamir shares are generated, one encrypted ExamLock+AES-GCM
                                  package per centre is stored, the shares are RETURNED (never stored).
  2. committee.submit_share()  -> each member submits their own share; two DIFFERENT members rebuild the
                                  keys, which then live in memory only (time limited).
  3. centre.download()         -> centre_id comes from the SESSION (never from the request), the paper is
                                  decrypted, verified, watermarked and written as a PDF.
  Every refusal produces an audit entry AND an alert (alerts.py); the audit log is HMAC hash-chained.

Shares and keys are never written to the database, the audit log or alerts.
"""
import time

from app.crypto.key_manager import generate_key_material, restore_key_material
from app.integrity.alerts import Kind
from app.integrity.workflow import ReleaseError

FAKE_DECOY = b"%PDF-1.4\n% FINAL ANSWER KEY - CONFIDENTIAL\n1 0 obj << /Type /Catalog >> endobj\n"

AUTH_TABLES_SQLITE = [
    """CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
       role TEXT NOT NULL, centre_id TEXT, failed_attempts INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at REAL NOT NULL)""",
]


def create_auth_tables_sqlite(db):
    """For tests and demos on SQLite (MySQL uses app/auth/schema_mysql.sql)."""
    for s in AUTH_TABLES_SQLITE:
        db.execute(s).close()


class ExamVaultService:
    def __init__(self, auth, workflow, audit, alerts, honeytokens, threshold=2, key_ttl=1800, clock=time.time):
        self.auth, self.wf, self.audit, self.alerts, self.honey = auth, workflow, audit, alerts, honeytokens
        self.threshold, self.key_ttl, self.clock = threshold, key_ttl, clock
        self._shares = {}       # exam_id -> {username: share}   (memory only)
        self._keys = {}         # exam_id -> (KeyMaterial, expires_at)  (memory only)
        self._members = {}      # exam_id -> committee usernames the shares were issued for (info only)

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
            del self._keys[exam_id]                         # key lifetime over
            self.audit.append("system", "KEYS_EXPIRED", {"exam_id": exam_id})
            return None
        return item[0]

    # -------------------------------------------------------------- login
    def login(self, username, password, ip="local"):
        token = self.auth.login(username, password, ip)
        if token is None:
            self.audit.append(username or "unknown", "LOGIN_FAILED", {"ip": ip})
            self._event(Kind.FAILED_LOGIN, username, ip, {})
        else:
            self.audit.append(username, "LOGIN_OK", {"ip": ip})
        return token

    def logout(self, token):
        user = self.auth.get_user(token)
        self.auth.logout(token)
        if user:
            self.audit.append(user[0], "LOGOUT", {})

    # ------------------------------------------------------------ publish
    def publish_exam(self, token, exam_id, bank, centre_ids, ip="local"):
        user = self._user(token, "admin", ip, "publish_exam")
        km = generate_key_material()
        info = self.wf.publish_exam(exam_id, bank, centre_ids, km.aes_key, km.examlock_key, actor=user[0])
        self._members[exam_id] = len(km.shares)
        # keys are not kept: only the shares are handed out (caller gives one to each committee member)
        return {"packages": info, "shares": list(km.shares)}

    # ---------------------------------------------------------- committee
    def submit_share(self, token, exam_id, share, ip="local"):
        user = self._user(token, "committee", ip, "submit_share")
        name = user[0]
        ok_shape = (isinstance(share, tuple) and len(share) == 2 and isinstance(share[0], int)
                    and isinstance(share[1], (bytes, bytearray)) and len(share[1]) == 32 and 1 <= share[0] <= 255)
        if not ok_shape:
            self.audit.append(name, "SHARE_REJECTED", {"exam_id": exam_id, "why": "malformed share", "ip": ip})
            self._event(Kind.INVALID_COMMITTEE_AUTH, name, ip, {"exam_id": exam_id, "why": "malformed share"})
            raise ValueError("Invalid share")
        got = self._shares.setdefault(exam_id, {})
        if name in got:
            self.audit.append(name, "SHARE_REJECTED", {"exam_id": exam_id, "why": "duplicate approval", "ip": ip})
            self._event(Kind.INVALID_COMMITTEE_AUTH, name, ip, {"exam_id": exam_id, "why": "duplicate approval"})
            raise PermissionError("This member has already approved")
        got[name] = (share[0], bytes(share[1]))
        self.audit.append(name, "SHARE_SUBMITTED", {"exam_id": exam_id, "approvals": len(got), "ip": ip})
        if len(got) < self.threshold:
            return {"released": False, "approvals": len(got), "needed": self.threshold}
        try:
            km = restore_key_material(list(got.values()))
        except Exception:
            self._shares[exam_id] = {}
            self.audit.append("system", "KEY_RESTORE_FAILED", {"exam_id": exam_id})
            self._event(Kind.INVALID_COMMITTEE_AUTH, name, ip, {"exam_id": exam_id, "why": "key restore failed"})
            raise ValueError("Key restore failed")
        if not self.wf.check_keys(exam_id, km.aes_key, km.examlock_key):      # wrong share somewhere
            self._shares[exam_id] = {}
            self.audit.append("system", "KEY_CHECK_FAILED", {"exam_id": exam_id, "approvers": sorted(got)})
            self._event(Kind.INVALID_COMMITTEE_AUTH, name, ip, {"exam_id": exam_id, "why": "rebuilt keys do not work"})
            raise ValueError("Key restore failed")
        self._keys[exam_id] = (km, self.clock() + self.key_ttl)
        self.audit.append("system", "EXAM_RELEASED_BY_COMMITTEE",
                          {"exam_id": exam_id, "approved_by": sorted(got), "key_valid_seconds": self.key_ttl})
        self._shares[exam_id] = {}                             # shares wiped from memory
        return {"released": True, "approvals": len(got), "needed": self.threshold}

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
        try:
            return self.wf.release(exam_id, centre_id, km.aes_key, km.examlock_key, out_pdf, title,
                                   actor=name, ip=ip)
        except ReleaseError:
            raise                                # details are already in the audit log and alerts

    # ------------------------------------------------------------ honeytoken
    def open_file(self, token, resource, ip="local"):
        """Every file-serving path must call honeytokens.touch(). A decoy gets a believable fake."""
        user = self.auth.get_user(token)
        who = user[0] if user else None
        if self.honey.touch(resource, actor=who, ip=ip, session_id=(token or "")[:8]):
            return FAKE_DECOY                                  # attacker is not told he was detected
        raise PermissionError("Access denied")

    def close_exam(self, token, exam_id, ip="local"):
        user = self._user(token, "admin", ip, "close_exam")
        self._keys.pop(exam_id, None)
        self._shares.pop(exam_id, None)
        self.audit.append(user[0], "EXAM_CLOSED", {"exam_id": exam_id})
