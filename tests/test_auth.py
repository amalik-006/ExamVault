import pytest

from app.auth.password import (
    vault_hash,
    hash_password,
    verify_password
)

from app.auth.auth import Auth
from app.auth.approvals import Approvals


# Test 1: Hash length
def test_hash_length():

    result = vault_hash(b"ExamVault")

    assert len(result) == 32


# Test 2: Same input produces same hash
def test_hash_consistency():

    hash1 = vault_hash(b"ExamVault")
    hash2 = vault_hash(b"ExamVault")

    assert hash1 == hash2


# Test 3: Different inputs produce different hashes
def test_different_inputs():

    hash1 = vault_hash(b"ExamVault")
    hash2 = vault_hash(b"ExamVaulT")

    assert hash1 != hash2


# Test 4: Avalanche effect
def test_avalanche():

    hash1 = vault_hash(b"ExamVault")
    hash2 = vault_hash(b"ExamVaulT")

    difference = 0

    for a, b in zip(hash1, hash2):

        difference += bin(a ^ b).count("1")

    percentage = difference / 256 * 100

    assert 35 <= percentage <= 65


# Test 5: Correct password
def test_correct_password():

    stored = hash_password("password123")

    assert verify_password("password123", stored)


# Test 6: Incorrect password
def test_wrong_password():

    stored = hash_password("password123")

    assert not verify_password("wrong123", stored)


# Test 7: Password salting
def test_password_salt():

    hash1 = hash_password("password123")
    hash2 = hash_password("password123")

    assert hash1 != hash2


# Test 8: Rate limiting
def test_rate_limit():

    auth = Auth(None)

    for i in range(10):

        assert auth.rate_limit("test_ip")

    assert not auth.rate_limit("test_ip")


# Test 9: Different IP addresses
def test_different_ips():

    auth = Auth(None)

    for i in range(10):

        auth.rate_limit("ip1")

    assert not auth.rate_limit("ip1")

    assert auth.rate_limit("ip2")


# Test 10: Rate limit expiration
def test_rate_limit_expiration():

    import time

    auth = Auth(None)

    auth.requests["ip1"] = [
        time.time() - 61
    ] * 10

    assert auth.rate_limit("ip1")


# Test 11: Invalid session
def test_invalid_session():

    auth = Auth(None)

    assert auth.get_user(None) is None


# Test 12: Invalid role access
def test_invalid_role():

    auth = Auth(None)

    with pytest.raises(PermissionError):

        auth.require_role(None, "admin")


# Test 13: Share fingerprint consistency
def test_share_fingerprint():

    auth = Auth(None)
    approvals = Approvals(auth)

    share = (1, b"sample_share")

    assert approvals.fingerprint(share) == \
        approvals.fingerprint(share)


# Test 14: Different share fingerprints
def test_different_shares():

    auth = Auth(None)
    approvals = Approvals(auth)

    share1 = (1, b"sample_share")
    share2 = (2, b"sample_share")

    assert approvals.fingerprint(share1) != \
        approvals.fingerprint(share2)
