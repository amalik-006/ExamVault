import json, pytest
from app.integrity import *
from tests.integrity.helpers import make_bank, TOPICS
from app.integrity.variants import hamming, VariantCapacityError
from app.integrity.integrity import merkle_root, FileIntegrityStore
from app.integrity.leak_tracer import _mahonian, binom_tail_bits, order_tail_bits
import math


def test_centres_get_different_variants(env, bank):
    vs = [env["gen"].generate("E", f"C{i}", bank) for i in range(30)]
    assert len({tuple(v.order) for v in vs}) == 30
    assert len({v.variant_id for v in vs}) == 30
    assert len({v.fingerprint for v in vs}) == 30


def test_minimum_distance_between_all_variants(env, bank):
    vs = [env["gen"].generate("E", f"C{i}", bank) for i in range(30)]
    ident = list(range(20))
    assert min(hamming(v.order, ident) for v in vs) >= 15
    assert min(hamming(a.order, b.order) for i, a in enumerate(vs) for b in vs[i + 1:]) >= 12


def test_deterministic_rebuild_matches_original(env, bank):
    v = env["gen"].generate("E", "C1", bank)
    r = env["gen"].rebuild("E", "C1", bank)
    assert r.to_payload() == v.to_payload() and r.fingerprint == v.fingerprint


def test_restore_original_order_and_options(env, bank):
    v = env["gen"].generate("E", "C1", bank)
    restored = restore_original_order(v.to_payload(), v.order, v.option_orders)
    assert [q["qid"] for q in restored] == [q.qid for q in bank]
    assert all(r["options"] == list(b.options) for r, b in zip(restored, bank))


def test_answer_key_follows_shuffled_options(env, bank):
    v = env["gen"].generate("E", "C1", bank)
    shown = {q["qid"]: q for q in v.questions}
    for q in bank:
        assert shown[q.qid]["options"][v.answers[q.qid]] == q.options[q.answer]


def test_payload_contains_no_answers_or_metadata(env, bank):
    p = env["gen"].generate("E", "C1", bank).to_payload().decode()
    assert "answer" not in p and "order" not in p


def test_verify_payload_ok_and_localises_tampering(env, bank):
    g = env["gen"]
    v = g.generate("E", "C1", bank)
    assert g.verify_payload("E", "C1", v.to_payload()).ok
    doc = json.loads(v.to_payload())
    doc["questions"][4]["text"] += " (edited)"
    doc["questions"][11]["options"][0] = "changed"
    res = g.verify_payload("E", "C1", json.dumps(doc).encode())
    assert not res.ok and res.changed_positions == [5, 12]


def test_verify_detects_reorder_added_removed_and_wrong_centre(env, bank):
    g = env["gen"]
    v = g.generate("E", "C1", bank); g.generate("E", "C2", bank)
    doc = json.loads(v.to_payload())
    swapped = json.loads(v.to_payload()); swapped["questions"][0], swapped["questions"][1] = swapped["questions"][1], swapped["questions"][0]
    assert g.verify_payload("E", "C1", json.dumps(swapped).encode()).changed_positions == [1, 2]
    doc["questions"].pop()
    assert "count" in g.verify_payload("E", "C1", json.dumps(doc).encode()).reason
    assert not g.verify_payload("E", "C2", v.to_payload()).ok
    assert not g.verify_payload("E", "C1", b"not json").ok


def test_fingerprint_is_keyed_cannot_be_forged_without_key(env, bank):
    v = env["gen"].generate("E", "C1", bank)
    other = VariantGenerator(b"X" * 32, VariantRegistry(connect_sqlite()))
    f = other.generate("E", "C1", bank)
    assert f.fingerprint != v.fingerprint


def test_input_validation(env):
    with pytest.raises(ValueError):
        env["gen"].generate("E", "C", [Question("a", "t"), Question("b", "t")])
    with pytest.raises(ValueError):
        env["gen"].generate("E", "C", [Question("a", "t")] * 5)


def test_duplicate_centre_rejected(env, bank):
    env["gen"].generate("E", "C1", bank)
    with pytest.raises(ValueError):
        env["gen"].generate("E", "C1", bank)


def test_capacity_exhaustion_raises(env):
    qs = [Question(f"Q{i}", f"t{i}") for i in range(3)]
    with pytest.raises(VariantCapacityError):
        for i in range(10):                    # only 3! = 6 orderings exist
            env["gen"].generate("E", f"C{i}", qs)


def test_registry_protect_hook_encrypts_metadata(db, bank):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import os, base64
    k = AESGCM.generate_key(256); a = AESGCM(k)
    prot = lambda s: base64.b64encode((n := os.urandom(12)) + a.encrypt(n, s.encode(), None)).decode()
    unprot = lambda s: (lambda b: a.decrypt(b[:12], b[12:], None).decode())(base64.b64decode(s))
    reg = VariantRegistry(db, prot, unprot)
    g = VariantGenerator(b"M" * 32, reg)
    v = g.generate("E", "C1", bank)
    raw = db.fetchone("SELECT order_json FROM exam_variants")[0]
    assert "[" not in raw and reg.get("E", "C1")["order"] == v.order


def test_merkle_properties():
    a, b, c = b"a" * 32, b"b" * 32, b"c" * 32
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])        # no duplicate-leaf ambiguity
    assert merkle_root([a, b]) != merkle_root([b, a])
    assert merkle_root([a]) == a


def test_file_digest_store(db, tmp_path):
    f = tmp_path / "paper.bin"; f.write_bytes(b"ciphertext")
    s = FileIntegrityStore(db); s.register(f)
    assert s.verify(f)["ok"]
    f.write_bytes(b"ciphertexT")
    assert not s.verify(f)["ok"]
    f.unlink()
    assert s.verify(f)["reason"] == "file missing"


def test_statistics_exact():
    for M in range(1, 9):
        assert sum(_mahonian(M)) == math.factorial(M)
    assert order_tail_bits(5, 10) == pytest.approx(math.log2(120))     # only the identity order
    assert binom_tail_bits(1, 1, 20) == pytest.approx(math.log2(20))
    assert binom_tail_bits(10, 0, 20) == 0
