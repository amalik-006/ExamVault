"""dashboard.py - one-call 'Verify Integrity' check (green/red) for the demo."""
import os
from dataclasses import dataclass

from .integrity import FileIntegrityStore


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


def integrity_report(audit, files: FileIntegrityStore | None = None, checkpoint=None,
                     backups=None, backup_mgr=None, alerts=None) -> list:
    checks = []
    r = audit.verify(checkpoint)
    checks.append(Check("Audit log hash chain", r.ok, r.summary()))
    if files is not None:
        for f in files.verify_all():
            checks.append(Check(f"File digest: {os.path.basename(f['path'])}", f["ok"], f["reason"]))
    if backup_mgr is not None:
        for b in backups or []:
            try:
                m = backup_mgr.verify(b)
                checks.append(Check(f"Backup: {os.path.basename(str(b))}", True, f"{len(m['files'])} files verified"))
            except Exception as e:
                checks.append(Check(f"Backup: {os.path.basename(str(b))}", False, str(e)))
    if alerts is not None:
        from .alerts import Severity
        crit = [a for a in alerts.open_alerts(Severity.HIGH)]
        checks.append(Check("Open HIGH/CRITICAL alerts", not crit, f"{len(crit)} unacknowledged"))
    return checks


def format_report(checks) -> str:
    lines = [f"  [{'PASS' if c.ok else 'FAIL'}] {c.name}: {c.detail}" for c in checks]
    verdict = "ALL CHECKS PASSED" if all(c.ok for c in checks) else "INTEGRITY PROBLEM DETECTED"
    return "\n".join(lines + [f"  ==> {verdict}"])
