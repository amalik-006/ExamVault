"""
workflow.py - glue between the integrity module and Adina's crypto pipeline.

PUBLISH  (admin uploads a paper)
   bank -> one variant per centre (variants.py)
        -> payload bytes -> encrypt_exam(payload, aes_key, examlock_key, aad)   [app/crypto/pipeline.py]
        -> package file + nonce file in storage/encrypted/<exam>/<centre>.evp / .nonce
        -> SHA-256 digest registered, audit entries written

RELEASE  (committee approved, keys rebuilt from 2 shares, a centre asks for its paper)
   digest check -> decrypt_exam(...) -> variant fingerprint check
        -> watermarked PDF -> audit entry
   Any failure: audit entry + INTEGRITY_FAILURE alert + a GENERIC ReleaseError.
   Fail closed: if the audit entry cannot be written, no PDF is handed out.

AAD = exam id + centre id + variant id. A package copied from centre A into centre B's
slot therefore fails AES-GCM authentication.

Keys are NEVER read from here: the caller passes them in (key_manager.restore_key_material
after two committee shares). `centre_id` for release() must come from the logged-in
session, never from the request (Ahmed's route).
"""
import json
import os
import re
from pathlib import Path
from types import SimpleNamespace

from .alerts import Kind
from .common import canonical_json

_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ReleaseError(Exception):
    """Deliberately vague. The reason goes to the audit log and alerts only."""


def make_aad(exam_id: str, centre_id: str, variant_id: str) -> bytes:
    return canonical_json({"v": 1, "exam": exam_id, "centre": centre_id, "variant": variant_id})


def _check_id(kind: str, value) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise ValueError(f"invalid {kind}: only letters, digits, '_' and '-' (max 64) are allowed")
    return value


def _write_atomic(path: Path, data: bytes):
    tmp = Path(str(path) + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class ExamWorkflow:
    def __init__(self, generator, audit, files, watermarker, storage_dir,
                 alerts=None, encrypt_fn=None, decrypt_fn=None):
        self.gen, self.audit, self.files, self.wm = generator, audit, files, watermarker
        self.root, self.alerts = Path(storage_dir), alerts
        self._enc, self._dec = encrypt_fn, decrypt_fn

    # ------------------------------------------------ crypto (lazy import)
    def _encrypt(self, *a):
        if self._enc is None:
            from app.crypto.pipeline import encrypt_exam
            self._enc = encrypt_exam
        return self._enc(*a)

    def _decrypt(self, *a):
        if self._dec is None:
            from app.crypto.pipeline import decrypt_exam
            self._dec = decrypt_exam
        return self._dec(*a)

    def _paths(self, exam_id, centre_id):
        base = self.root / _check_id("exam id", exam_id)
        c = _check_id("centre id", centre_id)
        return base / f"{c}.evp", base / f"{c}.nonce"

    # ------------------------------------------------------------ publish
    def publish_exam(self, exam_id, bank, centre_ids, aes_key, examlock_key, actor="admin"):
        _check_id("exam id", exam_id)
        for c in centre_ids:
            _check_id("centre id", c)
        out = []
        for centre_id in centre_ids:
            v = self.gen.generate(exam_id, centre_id, bank)
            package, nonce = self._encrypt(v.to_payload(), aes_key, examlock_key,
                                           make_aad(exam_id, centre_id, v.variant_id))
            pkg_path, nonce_path = self._paths(exam_id, centre_id)
            pkg_path.parent.mkdir(parents=True, exist_ok=True)
            _write_atomic(pkg_path, package)
            _write_atomic(nonce_path, nonce.hex().encode())
            digest = self.files.register(pkg_path)
            self.audit.append(actor, "PAPER_ENCRYPTED",
                              {"exam_id": exam_id, "centre_id": centre_id, "variant_id": v.variant_id,
                               "sha256": digest, "size": len(package)})
            out.append({"centre_id": centre_id, "variant_id": v.variant_id,
                        "path": str(pkg_path), "sha256": digest})
        self.audit.append(actor, "EXAM_PUBLISHED", {"exam_id": exam_id, "centres": len(out)})
        return out

    # ------------------------------------------------------------ release
    def _fail(self, exam_id, centre_id, actor, ip, reason, detail=""):
        details = {"exam_id": exam_id, "centre_id": centre_id, "reason": reason, "detail": str(detail)[:200]}
        try:
            self.audit.append(actor, "RELEASE_FAILED", details)
        except Exception:
            pass
        if self.alerts is not None:
            try:
                self.alerts.report_event(Kind.INTEGRITY_FAILURE, actor=actor, ip=ip, details=details)
            except Exception:
                pass
        raise ReleaseError("Paper could not be released")

    def release(self, exam_id, centre_id, aes_key, examlock_key, out_pdf, title,
                centre_label=None, actor="system", ip=None):
        _check_id("exam id", exam_id)
        _check_id("centre id", centre_id)
        stored = self.gen.registry.get(exam_id, centre_id)
        if stored is None:
            self._fail(exam_id, centre_id, actor, ip, "NO_VARIANT")
        pkg_path, nonce_path = self._paths(exam_id, centre_id)
        chk = self.files.verify(pkg_path)
        if not chk["ok"]:
            self._fail(exam_id, centre_id, actor, ip, "FILE_DIGEST", chk["reason"])
        try:
            package = pkg_path.read_bytes()
            nonce = bytes.fromhex(nonce_path.read_text().strip())
            payload = self._decrypt(package, aes_key, examlock_key, nonce,
                                    make_aad(exam_id, centre_id, stored["variant_id"]))
        except Exception as e:
            self._fail(exam_id, centre_id, actor, ip, "DECRYPTION_FAILED", type(e).__name__)
        res = self.gen.verify_payload(exam_id, centre_id, payload)
        if not res.ok:
            self._fail(exam_id, centre_id, actor, ip, "FINGERPRINT_MISMATCH", res.reason)
        doc = json.loads(payload.decode("utf-8"))
        variant = SimpleNamespace(exam_id=doc["exam_id"], variant_id=doc["variant_id"],
                                  questions=doc["questions"])
        out_pdf = Path(out_pdf)
        part = Path(str(out_pdf) + ".part")
        self.wm.render_pdf(part, variant, title, centre_label or centre_id)
        try:
            self.audit.append(actor, "PAPER_RELEASED", {"exam_id": exam_id, "centre_id": centre_id,
                                                        "variant_id": stored["variant_id"], "ip": ip})
        except Exception as e:                      # fail closed
            part.unlink(missing_ok=True)
            self._fail(exam_id, centre_id, actor, ip, "AUDIT_UNAVAILABLE", type(e).__name__)
        os.replace(part, out_pdf)
        return out_pdf

    # ------------------------------------------------------------- checks
    def check_keys(self, exam_id, aes_key, examlock_key) -> bool:
        """True if the keys decrypt at least one stored, digest-clean package of this exam.
        Used right after the committee rebuilt the keys, so a wrong share is caught immediately
        and nothing is written to the audit log by this check."""
        for e in self.gen.registry.by_exam(exam_id):
            pkg_path, nonce_path = self._paths(exam_id, e["centre_id"])
            try:
                if not self.files.verify(pkg_path)["ok"]:
                    continue
                self._decrypt(pkg_path.read_bytes(), aes_key, examlock_key,
                              bytes.fromhex(nonce_path.read_text().strip()),
                              make_aad(exam_id, e["centre_id"], e["variant_id"]))
                return True
            except Exception:
                continue
        return False

    def verify_stored(self, exam_id):
        """SHA-256 check of every stored package of an exam (feeds the dashboard)."""
        return [self.files.verify(self._paths(exam_id, e["centre_id"])[0])
                for e in self.gen.registry.by_exam(exam_id)]
