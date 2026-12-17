"""
backup.py - encrypted, integrity-checked backups.

File format  (.evb):
    MAGIC "EVB1" | version(1) | salt(16) | nonce(12) | AES-256-GCM(ciphertext+tag)
    AAD = MAGIC | version | salt          (header cannot be altered without detection)
    plaintext = gzip'd tar archive containing the files + manifest.json
    manifest = per-file SHA-256, creation time, audit-log head hash/seq

The backup key is derived with HKDF from a master key kept OUTSIDE the backup
location (or from a passphrase with scrypt). This module uses the standard
`cryptography` AES-GCM implementation: backups are NOT part of the custom
ExamLock cipher.

restore() refuses to write anything unless: GCM tag valid -> manifest hashes valid
-> file names safe (no path traversal). verify() does the same without writing.
"""
import hashlib
import io
import json
import os
import tarfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .common import canonical_json, hkdf_sha256, sha256_hex

MAGIC, VERSION = b"EVB1", b"\x01"


class BackupError(Exception):
    pass


def key_from_passphrase(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1,
                          maxmem=64 * 1024 * 1024, dklen=32)


def dump_tables(db, tables) -> dict:
    """Export DB tables as {filename: json-bytes} so they can go into a backup."""
    out = {}
    for t in tables:
        cur = db.execute(f"SELECT * FROM {t}")
        cols = [d[0] for d in cur.description]
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        cur.close()
        out[f"db/{t}.json"] = canonical_json({"table": t, "columns": cols, "rows": rows})
    return out


class BackupManager:
    def __init__(self, master_key: bytes, audit=None):
        if len(master_key) < 16:
            raise ValueError("master key too short")
        self._mk, self.audit = master_key, audit

    def _key(self, salt):
        return hkdf_sha256(self._mk, salt=salt, info=b"examvault/backup", length=32)

    # ------------------------------------------------------------- create
    def create(self, out_path, files: dict, actor="system") -> dict:
        """files: {archive_name: bytes | path-like}"""
        blobs = {}
        for name, src in files.items():
            self._check_name(name)
            blobs[name] = src if isinstance(src, (bytes, bytearray)) else Path(src).read_bytes()
        head = self.audit.head() if self.audit else None
        manifest = {"created": time.time(), "audit_head": head,
                    "files": {n: {"sha256": sha256_hex(b), "size": len(b)} for n, b in blobs.items()}}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, data in {**blobs, "manifest.json": canonical_json(manifest)}.items():
                ti = tarfile.TarInfo(name); ti.size = len(data); ti.mtime = int(manifest["created"])
                tar.addfile(ti, io.BytesIO(data))
        salt, nonce = os.urandom(16), os.urandom(12)
        header = MAGIC + VERSION + salt
        ct = AESGCM(self._key(salt)).encrypt(nonce, buf.getvalue(), header)
        Path(out_path).write_bytes(header + nonce + ct)
        if self.audit:
            self.audit.append(actor, "BACKUP_CREATED", {"file": str(out_path), "files": len(blobs),
                                                         "sha256": sha256_hex(header + nonce + ct)})
        return manifest

    # --------------------------------------------------------------- read
    @staticmethod
    def _check_name(name):
        p = Path(name)
        if p.is_absolute() or ".." in p.parts or not name or name == "manifest.json":
            raise BackupError(f"unsafe or reserved file name: {name!r}")

    def _open(self, path) -> tuple:
        raw = Path(path).read_bytes()
        if len(raw) < 4 + 1 + 16 + 12 + 16 or raw[:4] != MAGIC or raw[4:5] != VERSION:
            raise BackupError("not an ExamVault backup (bad header)")
        header, nonce, ct = raw[:21], raw[21:33], raw[33:]
        try:
            plain = AESGCM(self._key(header[5:21])).decrypt(nonce, ct, header)
        except InvalidTag:
            raise BackupError("backup is corrupted/modified or the key is wrong (GCM tag check failed)")
        files = {}
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tar:
            for m in tar.getmembers():
                if not m.isfile():
                    raise BackupError(f"unexpected archive member type: {m.name}")
                self._check_name(m.name) if m.name != "manifest.json" else None
                files[m.name] = tar.extractfile(m).read()
        if "manifest.json" not in files:
            raise BackupError("manifest missing")
        manifest = json.loads(files.pop("manifest.json"))
        for name, meta in manifest["files"].items():
            if name not in files or sha256_hex(files[name]) != meta["sha256"]:
                raise BackupError(f"file {name!r} does not match the manifest hash")
        if set(files) != set(manifest["files"]):
            raise BackupError("archive contains files that are not in the manifest")
        return manifest, files

    def verify(self, path) -> dict:
        manifest, _ = self._open(path)
        return manifest

    def restore(self, path, dest_dir, actor="system") -> dict:
        manifest, files = self._open(path)              # nothing is written before this passes
        dest = Path(dest_dir).resolve()
        for name, data in files.items():
            target = (dest / name).resolve()
            if dest not in target.parents:
                raise BackupError(f"path traversal blocked: {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        if self.audit:
            self.audit.append(actor, "BACKUP_RESTORED", {"file": str(path), "files": len(files)})
        return manifest
