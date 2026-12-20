"""
alerts.py - automatic security alerts + honeytoken hook.

Other modules (Ahmed's login / download / committee code) simply call
    alerts.report_event(kind, actor=..., ip=..., details={...})
for EVERY security-relevant event. This module decides whether the event is
serious enough to raise an alert (single event, or threshold inside a time
window), stores the alert, writes it to the hash-chained audit log, and pushes
it to sinks (console, JSON-lines file, ...).

Rules (configurable):
  FAILED_LOGIN            3 in 10 min -> LOW,  5 in 10 min -> HIGH
  UNAUTHORIZED_DOWNLOAD   immediate MEDIUM
  CROSS_CENTRE_ACCESS     immediate HIGH   (centre asked for another centre's paper)
  INVALID_COMMITTEE_AUTH  immediate HIGH   (bad share / non-committee member)
  HONEYTOKEN_ACCESS       immediate CRITICAL (nothing legitimate ever touches a decoy)
  INTEGRITY_FAILURE       immediate CRITICAL (hash / tag / chain check failed)
  ACCESS_DENIED           immediate MEDIUM   (right user, wrong role / no valid session)
Escalation: 3 alerts of MEDIUM+ from the same actor within 15 min -> one extra
HIGH "SUSPICIOUS_ACTIVITY" alert.
Throttle: identical (kind, actor) alerts are suppressed for `cooldown` seconds so
an attacker cannot flood the inbox; the EVENT is still stored and audited.
"""
import json
import time
from dataclasses import dataclass, field
from enum import Enum, IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Kind(str, Enum):
    FAILED_LOGIN = "FAILED_LOGIN"
    UNAUTHORIZED_DOWNLOAD = "UNAUTHORIZED_DOWNLOAD"
    CROSS_CENTRE_ACCESS = "CROSS_CENTRE_ACCESS"
    INVALID_COMMITTEE_AUTH = "INVALID_COMMITTEE_AUTH"
    HONEYTOKEN_ACCESS = "HONEYTOKEN_ACCESS"
    INTEGRITY_FAILURE = "INTEGRITY_FAILURE"
    ACCESS_DENIED = "ACCESS_DENIED"
    SUSPICIOUS_ACTIVITY = "SUSPICIOUS_ACTIVITY"


@dataclass(frozen=True)
class Rule:
    tiers: tuple                    # ((count, severity), ...) ascending by count
    window: float = 0               # seconds (ignored when count == 1)


DEFAULT_RULES = {
    Kind.FAILED_LOGIN: Rule(((3, Severity.LOW), (5, Severity.HIGH)), 600),
    Kind.UNAUTHORIZED_DOWNLOAD: Rule(((1, Severity.MEDIUM),)),
    Kind.CROSS_CENTRE_ACCESS: Rule(((1, Severity.HIGH),)),
    Kind.INVALID_COMMITTEE_AUTH: Rule(((1, Severity.HIGH),)),
    Kind.HONEYTOKEN_ACCESS: Rule(((1, Severity.CRITICAL),)),
    Kind.INTEGRITY_FAILURE: Rule(((1, Severity.CRITICAL),)),
    Kind.ACCESS_DENIED: Rule(((1, Severity.MEDIUM),)),
}


@dataclass
class Alert:
    id: int
    ts: float
    kind: str
    severity: Severity
    actor: str | None
    ip: str | None
    message: str
    details: dict = field(default_factory=dict)
    audit_hash: str | None = None

    def line(self) -> str:
        t = time.strftime("%H:%M:%S", time.localtime(self.ts))
        return f"[{t}] {self.severity.name:<8} {self.kind}  actor={self.actor} ip={self.ip}  {self.message}"


class ConsoleSink:
    def __call__(self, alert: Alert):
        print("  ALERT>", alert.line())


class JsonlFileSink:
    def __init__(self, path):
        self.path = path

    def __call__(self, alert: Alert):
        with open(self.path, "a") as f:
            f.write(json.dumps({"id": alert.id, "ts": alert.ts, "kind": alert.kind,
                                "severity": alert.severity.name, "actor": alert.actor,
                                "ip": alert.ip, "message": alert.message,
                                "audit_hash": alert.audit_hash}) + "\n")


class AlertManager:
    def __init__(self, db, audit, rules=None, sinks=None, cooldown: float = 30.0, clock=time.time):
        self.db, self.audit, self.rules = db, audit, rules or DEFAULT_RULES
        self.sinks, self.cooldown, self.clock = list(sinks or []), cooldown, clock

    # ---------------------------------------------------------- main entry
    def report_event(self, kind, actor=None, ip=None, details=None):
        kind = Kind(kind)
        now = self.clock()
        who = actor or ip or "unknown"
        with self.db.transaction():
            self.db.execute("INSERT INTO security_events(ts,kind,actor,ip,details) VALUES(?,?,?,?,?)",
                            (now, kind.value, actor, ip, json.dumps(details or {}, sort_keys=True)))
        rule = self.rules.get(kind)
        if not rule:
            return None
        window = rule.window or 1
        count = self.db.fetchone(
            "SELECT COUNT(*) FROM security_events WHERE kind=? AND COALESCE(actor,ip,'unknown')=? AND ts>=?",
            (kind.value, who, now - window))[0]
        sev = None
        for need, s in rule.tiers:
            if count >= need:
                sev = s
        if sev is None:
            return None
        alert = self._raise(kind, sev, actor, ip,
                            f"{count} event(s) of this kind from {who}"
                            + (f" within {int(rule.window)}s" if rule.window else ""),
                            details, now)
        if alert:
            self._escalate(actor, ip, now)
        return alert

    # ------------------------------------------------------------ internals
    def _raise(self, kind, sev, actor, ip, message, details, now):
        who = actor or ip or "unknown"
        recent = self.db.fetchone(
            "SELECT id FROM alerts WHERE kind=? AND severity>=? AND COALESCE(actor,ip,'unknown')=? AND ts>=?",
            (kind.value if isinstance(kind, Kind) else kind, int(sev), who, now - self.cooldown))
        if recent:
            return None                                   # throttled
        kind_s = kind.value if isinstance(kind, Kind) else kind
        entry = self.audit.append("system", "SECURITY_ALERT",
                                  {"kind": kind_s, "severity": sev.name, "actor": actor, "ip": ip,
                                   "message": message, "details": details or {}})
        with self.db.transaction():
            cur = self.db.execute(
                "INSERT INTO alerts(ts,kind,severity,actor,ip,message,details,audit_hash) VALUES(?,?,?,?,?,?,?,?)",
                (now, kind_s, int(sev), actor, ip, message, json.dumps(details or {}, sort_keys=True),
                 entry.entry_hash))
            aid = cur.lastrowid
        a = Alert(aid, now, kind_s, sev, actor, ip, message, details or {}, entry.entry_hash)
        for sink in self.sinks:
            try:
                sink(a)
            except Exception:
                pass                                       # a broken sink must never block security logic
        return a

    def _escalate(self, actor, ip, now):
        who = actor or ip or "unknown"
        n = self.db.fetchone(
            "SELECT COUNT(*) FROM alerts WHERE severity>=? AND kind<>? AND COALESCE(actor,ip,'unknown')=? AND ts>=?",
            (int(Severity.MEDIUM), Kind.SUSPICIOUS_ACTIVITY.value, who, now - 900))[0]
        if n >= 3:
            self._raise(Kind.SUSPICIOUS_ACTIVITY, Severity.HIGH, actor, ip,
                        f"{n} serious alerts from {who} within 15 minutes - possible attack in progress",
                        {"alerts_in_window": n}, now)

    # ---------------------------------------------------------------- query
    def open_alerts(self, min_severity: Severity = Severity.LOW):
        rows = self.db.fetchall(
            "SELECT id,ts,kind,severity,actor,ip,message,details,audit_hash FROM alerts "
            "WHERE acknowledged=0 AND severity>=? ORDER BY id", (int(min_severity),))
        return [Alert(r[0], r[1], r[2], Severity(r[3]), r[4], r[5], r[6], json.loads(r[7] or "{}"), r[8])
                for r in rows]

    def acknowledge(self, alert_id: int, by: str):
        with self.db.transaction():
            self.db.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        self.audit.append(by, "ALERT_ACKNOWLEDGED", {"alert_id": alert_id})


class HoneytokenRegistry:
    """Decoy resources. Ahmed decides WHERE they live; this class records them and
    turns any access into a CRITICAL alert. Call touch() from every code path
    that serves files / records (download handler, file browser, API)."""

    def __init__(self, db, alerts: AlertManager):
        self.db, self.alerts = db, alerts

    def register(self, token_id: str, location: str, description: str = ""):
        with self.db.transaction():
            self.db.execute("INSERT INTO honeytokens(token_id,location,description,created_ts) VALUES(?,?,?,?)",
                            (token_id, location, description, time.time()))
        self.alerts.audit.append("system", "HONEYTOKEN_REGISTERED", {"token_id": token_id, "location": location})

    def is_honeytoken(self, resource: str) -> bool:
        return self.db.fetchone("SELECT 1 FROM honeytokens WHERE token_id=? OR location=?",
                                (resource, resource)) is not None

    def touch(self, resource: str, actor=None, ip=None, session_id=None):
        """Returns True if `resource` is a decoy (caller should then return a
        believable fake response and NOT reveal that it was detected)."""
        if not self.is_honeytoken(resource):
            return False
        self.alerts.report_event(Kind.HONEYTOKEN_ACCESS, actor=actor, ip=ip,
                                 details={"resource": resource, "session": session_id})
        return True
