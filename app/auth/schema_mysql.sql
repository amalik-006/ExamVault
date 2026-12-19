CREATE DATABASE IF NOT EXISTS examvault;
USE examvault;

-- Store user accounts
CREATE TABLE IF NOT EXISTS users (
    username VARCHAR(100) PRIMARY KEY,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin', 'committee', 'centre') NOT NULL,
    centre_id VARCHAR(80),
    failed_attempts INT DEFAULT 0,
    locked_until DOUBLE DEFAULT 0
);


-- Store active login sessions
CREATE TABLE IF NOT EXISTS sessions (
    token VARCHAR(64) PRIMARY KEY,
    username VARCHAR(100) NOT NULL,
    expires_at DOUBLE NOT NULL,

    FOREIGN KEY (username)
        REFERENCES users(username)
);


-- Store examination release status
CREATE TABLE IF NOT EXISTS examinations (
    exam_id VARCHAR(80) PRIMARY KEY,
    released BOOLEAN DEFAULT FALSE
);


-- Store committee approvals
CREATE TABLE IF NOT EXISTS approvals (
    exam_id VARCHAR(80),
    username VARCHAR(100),
    approved_at DOUBLE NOT NULL,

    PRIMARY KEY (exam_id, username),

    FOREIGN KEY (exam_id)
        REFERENCES examinations(exam_id),

    FOREIGN KEY (username)
        REFERENCES users(username)
);


-- Store encrypted examination papers
CREATE TABLE IF NOT EXISTS papers (
    exam_id VARCHAR(80),
    centre_id VARCHAR(80),
    ciphertext LONGBLOB NOT NULL,
    nonce BLOB NOT NULL,

    PRIMARY KEY (exam_id, centre_id),

    FOREIGN KEY (exam_id)
        REFERENCES examinations(exam_id)
);