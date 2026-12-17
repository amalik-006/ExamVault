"""
db.py - tiny DB-API wrapper so the same code runs on SQLite (tests/demo) and
MySQL (project stack).

NOTE: the SQLite path is fully tested. The MySQL path uses the standard
DB-API (pymysql / mysql-connector) and the DDL in schema_mysql.sql; it has not
been run against a live MySQL server in this environment.
"""
import sqlite3
import threading
from contextlib import contextmanager


class DB:
    def __init__(self, conn, dialect: str):
        if dialect not in ("sqlite", "mysql"):
            raise ValueError("dialect must be 'sqlite' or 'mysql'")
        self.conn, self.dialect = conn, dialect
        self.lock = threading.RLock()      # serialises writers inside one process

    # ---- queries (use ? placeholders everywhere; translated for MySQL) ----
    def _sql(self, sql):
        return sql.replace("?", "%s") if self.dialect == "mysql" else sql

    def execute(self, sql, params=()):
        cur = self.conn.cursor()
        cur.execute(self._sql(sql), tuple(params))
        return cur

    def fetchall(self, sql, params=()):
        cur = self.execute(sql, params)
        rows = cur.fetchall()
        cur.close()
        return rows

    def fetchone(self, sql, params=()):
        cur = self.execute(sql, params)
        row = cur.fetchone()
        cur.close()
        return row

    @property
    def for_update(self):
        return " FOR UPDATE" if self.dialect == "mysql" else ""

    @contextmanager
    def transaction(self):
        """Atomic write block. SQLite: BEGIN IMMEDIATE (takes the write lock up
        front). MySQL: normal transaction (+ SELECT ... FOR UPDATE by callers)."""
        with self.lock:
            if self.dialect == "sqlite":
                self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise

    def create_tables(self):
        stmts = SCHEMA_SQLITE if self.dialect == "sqlite" else SCHEMA_MYSQL
        for s in stmts:
            cur = self.conn.cursor()
            cur.execute(s)
            cur.close()
        self.conn.commit()


def connect_sqlite(path=":memory:") -> DB:
    conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    db = DB(conn, "sqlite")
    db.create_tables()
    return db


def connect_mysql(**kwargs) -> DB:        # pragma: no cover (needs a server)
    import pymysql
    conn = pymysql.connect(autocommit=False, **kwargs)
    db = DB(conn, "mysql")
    db.create_tables()
    return db


SCHEMA_SQLITE = [
    """CREATE TABLE IF NOT EXISTS audit_log(
         seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL,
         action TEXT NOT NULL, details TEXT NOT NULL,
         prev_hash TEXT NOT NULL UNIQUE, entry_hash TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS exam_variants(
         exam_id TEXT NOT NULL, centre_id TEXT NOT NULL, variant_id TEXT NOT NULL,
         fingerprint TEXT NOT NULL, payload_digest TEXT NOT NULL,
         order_json TEXT NOT NULL, option_json TEXT NOT NULL, leaves_json TEXT NOT NULL,
         created_ts TEXT NOT NULL,
         PRIMARY KEY(exam_id, centre_id), UNIQUE(exam_id, variant_id))""",
    """CREATE TABLE IF NOT EXISTS security_events(
         id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL,
         actor TEXT, ip TEXT, details TEXT)""",
    """CREATE TABLE IF NOT EXISTS alerts(
         id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL,
         severity INTEGER NOT NULL, actor TEXT, ip TEXT, message TEXT NOT NULL,
         details TEXT, audit_hash TEXT, acknowledged INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS honeytokens(
         token_id TEXT PRIMARY KEY, location TEXT NOT NULL, description TEXT,
         created_ts REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS file_digests(
         path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
         created_ts REAL NOT NULL)""",
]

SCHEMA_MYSQL = [
    """CREATE TABLE IF NOT EXISTS audit_log(
         seq BIGINT PRIMARY KEY, ts VARCHAR(40) NOT NULL, actor VARCHAR(120) NOT NULL,
         action VARCHAR(120) NOT NULL, details MEDIUMTEXT NOT NULL,
         prev_hash CHAR(64) NOT NULL UNIQUE, entry_hash CHAR(64) NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS exam_variants(
         exam_id VARCHAR(80) NOT NULL, centre_id VARCHAR(80) NOT NULL,
         variant_id VARCHAR(32) NOT NULL, fingerprint CHAR(64) NOT NULL,
         payload_digest CHAR(64) NOT NULL, order_json MEDIUMTEXT NOT NULL,
         option_json MEDIUMTEXT NOT NULL, leaves_json MEDIUMTEXT NOT NULL,
         created_ts VARCHAR(40) NOT NULL,
         PRIMARY KEY(exam_id, centre_id), UNIQUE KEY uq_variant(exam_id, variant_id))""",
    """CREATE TABLE IF NOT EXISTS security_events(
         id BIGINT AUTO_INCREMENT PRIMARY KEY, ts DOUBLE NOT NULL, kind VARCHAR(60) NOT NULL,
         actor VARCHAR(120), ip VARCHAR(64), details MEDIUMTEXT, KEY idx_ev(kind, actor, ts))""",
    """CREATE TABLE IF NOT EXISTS alerts(
         id BIGINT AUTO_INCREMENT PRIMARY KEY, ts DOUBLE NOT NULL, kind VARCHAR(60) NOT NULL,
         severity INT NOT NULL, actor VARCHAR(120), ip VARCHAR(64), message TEXT NOT NULL,
         details MEDIUMTEXT, audit_hash CHAR(64), acknowledged TINYINT NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS honeytokens(
         token_id VARCHAR(120) PRIMARY KEY, location VARCHAR(255) NOT NULL,
         description TEXT, created_ts DOUBLE NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS file_digests(
         path VARCHAR(500) PRIMARY KEY, sha256 CHAR(64) NOT NULL, size BIGINT NOT NULL,
         created_ts DOUBLE NOT NULL)""",
]
