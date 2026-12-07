# ExamVault — Cryptographic Integration Guide

## 1. Overview

The cryptographic module provides:

- AES-256-GCM authenticated encryption
- Experimental ExamLock transformation
- Shamir Secret Sharing (2-of-3)
- HKDF-based key separation
- SHA-256 plaintext fingerprinting

The main entry point for encrypting and decrypting examination data is `app.crypto.pipeline`.

## 2. Key Generation

Generate cryptographic key material:

```python
from app.crypto.key_manager import generate_key_material

material = generate_key_material()

aes_key = material.aes_key
examlock_key = material.examlock_key
shares = material.shares
```

The key manager generates a random 32-byte master key and splits it into three Shamir shares.

It derives two independent operational keys using HKDF-SHA256:

- AES key for AES-256-GCM
- ExamLock key for the experimental transformation

At least two valid shares are required to reconstruct the master key.

**Important:** Shares must be distributed separately to authorized committee members. Do not store all shares together in a production deployment.

## 3. Encrypting an Examination Paper

Use the combined pipeline:

```python
from app.crypto.pipeline import encrypt_exam

encrypted_package, nonce = encrypt_exam(
    plaintext=paper_bytes,
    aes_key=aes_key,
    examlock_key=examlock_key,
    associated_data=b"EXAM-101|CENTRE-01"
)
```

The function returns:

- `encrypted_package`: AES-GCM-protected package
- `nonce`: AES-GCM nonce required for decryption

The package contains the ExamLock chaining nonce, SHA-256 fingerprint and transformed data before AES-GCM encryption.

## 4. Decrypting an Examination Paper

```python
from app.crypto.pipeline import decrypt_exam

original_paper = decrypt_exam(
    encrypted_package=encrypted_package,
    aes_key=aes_key,
    examlock_key=examlock_key,
    aes_nonce=nonce,
    associated_data=b"EXAM-101|CENTRE-01"
)
```

AES-GCM authentication is verified before ExamLock reversal.

The original plaintext is returned only after the fingerprint check succeeds.

## 5. Associated Data (AAD)

AAD binds encrypted data to contextual identifiers without encrypting those identifiers.

Example:

```python
aad = b"EXAM-101|CENTRE-01"
```

The same AAD must be supplied during encryption and decryption.

A mismatch causes AES-GCM authentication to fail.

Recommended identifiers:

- Exam ID
- Examination centre ID
- Distribution or version ID

The exact AAD format should be agreed upon by the integration team.

## 6. Committee Key Recovery

Two committee shares can reconstruct the master key:

```python
from app.crypto.key_manager import restore_key_material

recovered = restore_key_material([
    share_one,
    share_two
])

aes_key = recovered.aes_key
examlock_key = recovered.examlock_key
```

The application must enforce committee authorization before allowing this operation.

The key manager itself does not implement user authentication, role permissions or approval workflows.

## 7. Integration Responsibilities

### Authentication and Access Control
- Authenticate users.
- Enforce RBAC.
- Manage committee approvals.
- Ensure at least two authorized members approve key recovery.
- Restrict examination centres to their assigned papers.

### Integrity and Forensic Tracing
- Manage centre-specific paper variants.
- Implement forensic watermarking.
- Maintain integrity and audit records.
- Coordinate exam and centre identifiers used in AAD.

### Cryptographic Module
- Generate and manage cryptographic keys.
- Provide AES-GCM encryption/decryption.
- Provide ExamLock transformation and reversal.
- Provide Shamir key reconstruction functionality.

## 8. Security Limitations

- ExamLock is an experimental academic mechanism and is not independently security-reviewed.
- AES-256-GCM provides the trusted authenticated-encryption layer.
- SHA-256 fingerprinting is an additional consistency check, not a substitute for authentication.
- The current key manager returns all three shares together for prototype convenience. Production deployment must separate their custody.
- The current modules do not implement database storage, user authorization or secure committee-share delivery.
