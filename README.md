# ExamVault
### Secure Examination Paper Management and Leak Tracing

ExamVault is a security-focused examination paper management system designed to protect examination papers throughout their lifecycle, from upload and approval to controlled distribution among examination centres.

The project combines established cryptographic techniques with access control, integrity verification and forensic leak-tracing mechanisms.

---

## 1. Project Objectives

- Protect examination papers against unauthorized access.
- Securely store examination papers using authenticated encryption.
- Enforce controlled distribution through role-based access.
- Require committee authorization before releasing examination papers.
- Detect document modification and integrity violations.
- Identify the source of leaked examination papers.
- Detect suspicious resource access through honeytokens.

## 2. Security Features

| Component | Mechanism |
|---|---|
| Confidentiality | AES-256-GCM |
| Key Management | Shamir Secret Sharing (2-of-3) |
| Key Separation | HKDF-SHA256 |
| Experimental Encryption | ExamLock |
| Integrity Verification | SHA-256 and AES-GCM authentication |
| Authentication | bcrypt |
| Authorization | Role-Based Access Control |
| Forensic Tracing | Dual-layer watermarking |
| Intrusion Detection | Honeytokens |
| Auditability | Hash-chained audit logs |

## 3. ExamLock — Experimental Mechanism

ExamLock is a custom experimental transformation developed for ExamVault.

It combines:

1. Key-dependent S-box generation and byte substitution.
2. Reversible cross-fed block chaining.
3. Separate derived keys for individual transformation components.

ExamLock is not intended to replace established cryptographic algorithms. AES-256-GCM remains the trusted authenticated-encryption mechanism protecting examination data.

## 4. System Architecture

The proposed system consists of five major components:

1. **Authentication and Access Control**
   - User authentication
   - Role-based permissions
   - Committee approval
   - Restricted examination-centre access

2. **Cryptographic Protection and Key Management**
   - AES-256-GCM
   - Shamir 2-of-3 secret sharing
   - HKDF-based key derivation
   - ExamLock integration

3. **Integrity Verification and Forensic Tracing**
   - SHA-256 fingerprints
   - Dual-layer forensic watermarking
   - Centre-specific paper identification

4. **Audit Logging and Security Monitoring**
   - Hash-chained audit logs
   - Honeytoken monitoring
   - Suspicious activity alerts

5. **Secure Distribution and Storage**
   - Encrypted examination papers
   - Centre-specific distribution
   - Controlled access and downloads
   - Encrypted backups

## 5. Technology Stack

- Python 3.12+
- MySQL
- Cryptography library
- bcrypt
- Git and GitHub

## 6. Project Structure

```text
ExamVault/
│
├── app/
│   ├── auth/
│   ├── crypto/
│   │   ├── aes_gcm.py
│   │   ├── chaining.py
│   │   ├── deterministic.py
│   │   ├── examlock.py
│   │   ├── key_manager.py
│   │   ├── pipeline.py
│   │   ├── sbox.py
│   │   └── secret_sharing.py
│   │
│   ├── distribution/
│   └── integrity/
│
├── docs/
│   └── CRYPTO_INTEGRATION.md
│
├── storage/
│   ├── encrypted/
│   └── backups/
│
├── tests/
│
├── requirements.txt
├── README.md
└── .gitignore
```

## 7. Installation and Setup

### Requirements

- Python 3.12 or later
- pip
- Git

### Clone the repository

```bash
git clone https://github.com/amalik-006/ExamVault.git
cd ExamVault
```

### Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

## 8. Running Tests

Run the complete unit test suite:

```bash
python -m unittest discover -s tests -v
```

The current cryptographic implementation has **58 passing functional tests**.

This result verifies the tested implementation behaviour; it does not constitute formal cryptographic security validation.

## 9. Team Contributions

| Member | Responsibility |
|---|---|
| Adina Malik | Cryptographic protection, ExamLock and key management |
| Ahmed Abdullah | Authentication, access control and honeytoken detection |
| Aoun Abbas | Integrity verification, watermarking and forensic tracing |

Database integration and overall system integration will be coordinated across the team.

## 10. Current Development Status

### Implemented
- AES-256-GCM encryption and decryption
- Shamir Secret Sharing (2-of-3)
- HKDF-based key separation
- Key-dependent S-box generation
- Cross-fed chaining
- ExamLock transformation
- Combined cryptographic pipeline
- Cryptographic unit tests
- Cryptographic integration documentation