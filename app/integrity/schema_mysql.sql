-- Tables owned by the Integrity / Forensics module (Aoun Abbas)
CREATE TABLE IF NOT EXISTS audit_log(
         seq BIGINT PRIMARY KEY, ts VARCHAR(40) NOT NULL, actor VARCHAR(120) NOT NULL,
         action VARCHAR(120) NOT NULL, details MEDIUMTEXT NOT NULL,
         prev_hash CHAR(64) NOT NULL UNIQUE, entry_hash CHAR(64) NOT NULL);

CREATE TABLE IF NOT EXISTS exam_variants(
         exam_id VARCHAR(80) NOT NULL, centre_id VARCHAR(80) NOT NULL,
         variant_id VARCHAR(32) NOT NULL, fingerprint CHAR(64) NOT NULL,
         payload_digest CHAR(64) NOT NULL, order_json MEDIUMTEXT NOT NULL,
         option_json MEDIUMTEXT NOT NULL, leaves_json MEDIUMTEXT NOT NULL,
         created_ts VARCHAR(40) NOT NULL,
         PRIMARY KEY(exam_id, centre_id), UNIQUE KEY uq_variant(exam_id, variant_id));

CREATE TABLE IF NOT EXISTS security_events(
         id BIGINT AUTO_INCREMENT PRIMARY KEY, ts DOUBLE NOT NULL, kind VARCHAR(60) NOT NULL,
         actor VARCHAR(120), ip VARCHAR(64), details MEDIUMTEXT, KEY idx_ev(kind, actor, ts));

CREATE TABLE IF NOT EXISTS alerts(
         id BIGINT AUTO_INCREMENT PRIMARY KEY, ts DOUBLE NOT NULL, kind VARCHAR(60) NOT NULL,
         severity INT NOT NULL, actor VARCHAR(120), ip VARCHAR(64), message TEXT NOT NULL,
         details MEDIUMTEXT, audit_hash CHAR(64), acknowledged TINYINT NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS honeytokens(
         token_id VARCHAR(120) PRIMARY KEY, location VARCHAR(255) NOT NULL,
         description TEXT, created_ts DOUBLE NOT NULL);

CREATE TABLE IF NOT EXISTS file_digests(
         path VARCHAR(500) PRIMARY KEY, sha256 CHAR(64) NOT NULL, size BIGINT NOT NULL,
         created_ts DOUBLE NOT NULL);
