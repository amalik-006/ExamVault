"""
Statistical evidence for EL-Core (our own permutation / generator / fingerprint).
All keys and labels are FIXED, so these tests are deterministic (no flaky randomness).
"""
import json
import statistics as st

import pytest

from app.integrity.elcore import (ELSponge, ELStream, el_hash, keyed_sbox, permute)

KEY = bytes(range(32))
KEY2 = bytes(range(1, 33))


def bit_diff(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def lcg(seed):                       # tiny deterministic generator for test inputs only
    x = seed
    while True:
        x = (x * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        yield x


def rand_bytes(g, n):
    out = b""
    while len(out) < n:
        out += next(g).to_bytes(8, "big")
    return out[:n]


# ---------------------------------------------------------------- S-box
def test_sbox_is_a_bijection_and_depends_on_key():
    a, b = keyed_sbox(KEY), keyed_sbox(KEY2)
    assert sorted(a) == list(range(256)) and sorted(b) == list(range(256))
    assert a != b and a != bytes(range(256))
    assert sum(1 for x, y in zip(a, b) if x == y) < 12          # ~1 expected by chance


def test_key_must_be_32_bytes():
    for bad in (b"", b"short", bytes(31), bytes(33)):
        with pytest.raises(ValueError):
            el_hash(bad, b"d", b"x")


# ----------------------------------------------------------- permutation
def test_permutation_has_no_collisions_on_many_states():
    t = keyed_sbox(KEY)
    g = lcg(1)
    outs = {tuple(permute([next(g), next(g), next(g), next(g)], t)) for _ in range(5000)}
    assert len(outs) == 5000


def test_full_rounds_diffuse_better_than_one_round():
    t = keyed_sbox(KEY)
    g = lcg(2)
    def avalanche(rounds):
        r = []
        for _ in range(300):
            s = [next(g), next(g), next(g), next(g)]
            w, bit = next(g) % 4, next(g) % 64
            s2 = list(s); s2[w] ^= 1 << bit
            a, b = permute(s, t, rounds), permute(s2, t, rounds)
            r.append(sum(bin(x ^ y).count("1") for x, y in zip(a, b)) / 256)
        return st.mean(r)
    assert avalanche(1) < 0.20
    assert 0.48 < avalanche(16) < 0.52


# ------------------------------------------------------------- avalanche
def test_input_avalanche_close_to_50_percent():
    g, r = lcg(3), []
    for _ in range(400):
        m = bytearray(rand_bytes(g, 40))
        h1 = el_hash(KEY, b"t", bytes(m))
        i, b = next(g) % 40, next(g) % 8
        m[i] ^= 1 << b
        r.append(bit_diff(h1, el_hash(KEY, b"t", bytes(m))) / 256)
    assert 0.49 < st.mean(r) < 0.51 and min(r) > 0.35 and max(r) < 0.65


def test_key_avalanche_close_to_50_percent():
    g, r = lcg(4), []
    for _ in range(200):
        k = bytearray(rand_bytes(g, 32)); m = rand_bytes(g, 40)
        h1 = el_hash(bytes(k), b"t", m)
        k[next(g) % 32] ^= 1 << (next(g) % 8)
        r.append(bit_diff(h1, el_hash(bytes(k), b"t", m)) / 256)
    assert 0.49 < st.mean(r) < 0.51 and min(r) > 0.35 and max(r) < 0.65


def test_every_input_bit_position_changes_the_output():
    base = bytes(range(48))
    h0 = el_hash(KEY, b"t", base)
    for i in range(48):
        for b in range(8):
            m = bytearray(base); m[i] ^= 1 << b
            assert 80 < bit_diff(h0, el_hash(KEY, b"t", bytes(m))) < 176      # of 256 bits


def test_fingerprint_has_no_collisions():
    g = lcg(5)
    seen = {el_hash(KEY, b"c", rand_bytes(g, 24), out_len=16) for _ in range(20000)}
    assert len(seen) == 20000


# ------------------------------------------------- structure of the input
def test_order_framing_and_domain_separation():
    assert el_hash(KEY, b"d", b"a", b"b") != el_hash(KEY, b"d", b"b", b"a")        # order matters
    assert el_hash(KEY, b"d", b"ab", b"c") != el_hash(KEY, b"d", b"a", b"bc")      # framing
    assert el_hash(KEY, b"d1", b"x") != el_hash(KEY, b"d2", b"x")                  # domain
    assert el_hash(KEY, b"d", b"x") != el_hash(KEY, b"d", b"x", b"")               # empty part counts
    assert el_hash(KEY, b"d", b"x") != el_hash(KEY2, b"d", b"x")                   # key
    assert el_hash(KEY, b"d", b"x") == el_hash(KEY, b"d", b"x")                    # deterministic
    assert el_hash(KEY, b"d", b"x" * 15) != el_hash(KEY, b"d", b"x" * 16) != el_hash(KEY, b"d", b"x" * 17)


def test_output_length_is_respected_and_prefix_consistent():
    long = el_hash(KEY, b"d", b"msg", out_len=64)
    assert len(long) == 64 and long[:16] == el_hash(KEY, b"d", b"msg", out_len=16)


def test_cannot_absorb_after_squeeze():
    sp = ELSponge(KEY, b"d"); sp.absorb(b"x"); sp.squeeze(8)
    with pytest.raises(ValueError):
        sp.absorb(b"y")


# ------------------------------------------------------------- generator
def test_stream_is_deterministic_and_label_dependent():
    a = [ELStream(KEY, "e", "c1").randbelow(1000) for _ in range(1)]
    assert a == [ELStream(KEY, "e", "c1").randbelow(1000)]
    s1, s2, s3 = (ELStream(KEY, "e", "c1"), ELStream(KEY, "e", "c2"), ELStream(KEY2, "e", "c1"))
    x1, x2, x3 = ([s.randbelow(10 ** 9) for _ in range(8)] for s in (s1, s2, s3))
    assert x1 != x2 and x1 != x3 and x2 != x3


def test_monobit_balance_of_stream():
    sp = ELSponge(KEY, b"stream"); sp.absorb_framed(b"monobit")
    data = sp.squeeze(25000)                                   # 200,000 bits
    ones = sum(bin(b).count("1") for b in data) / (len(data) * 8)
    assert 0.495 < ones < 0.505


def chi_square(counts, expected):
    return sum((c - expected) ** 2 / expected for c in counts)


def test_randbelow_is_uniform():
    s = ELStream(KEY, "uniform")
    counts = [0] * 10
    for _ in range(20000):
        counts[s.randbelow(10)] += 1
    assert chi_square(counts, 2000) < 27.88                    # df=9, p=0.001


def test_all_24_orderings_of_4_items_equally_likely():
    counts = {}
    for i in range(24000):
        p = tuple(ELStream(KEY, "perm4", str(i)).shuffled(range(4)))
        counts[p] = counts.get(p, 0) + 1
    assert len(counts) == 24
    assert chi_square(list(counts.values()), 1000) < 49.73     # df=23, p=0.001


def test_every_item_equally_likely_at_position_zero_for_20_items():
    counts = [0] * 20
    for i in range(20000):
        counts[ELStream(KEY, "pos0", str(i)).shuffled(range(20))[0]] += 1
    assert chi_square(counts, 1000) < 43.82                    # df=19, p=0.001


def test_shuffle_is_always_a_permutation():
    for i in range(200):
        assert sorted(ELStream(KEY, "p", str(i)).shuffled(range(17))) == list(range(17))


# ------------------------------------------------ integration with variants
def test_elfp_registered_and_checked_in_verify(env, bank):
    from app.integrity import Question
    g = env["gen"]
    v = g.generate("E", "C1", bank)
    assert len(v.elfp_leaves) == 20 and len(v.elfp_root) == 64
    stored = env["reg"].get("E", "C1")
    assert stored["elfp_root"] == v.elfp_root and stored["elfp_leaves"] == v.elfp_leaves
    assert g.verify_payload("E", "C1", v.to_payload()).ok


def test_elfp_alone_detects_a_forged_registry_entry(env, bank):
    g, db = env["gen"], env["db"]
    v = g.generate("E", "C1", bank)
    row = json.loads(db.fetchone("SELECT leaves_json FROM exam_variants")[0])
    row["elfp_root"] = "0" * 64
    db.execute("UPDATE exam_variants SET leaves_json=?", (json.dumps(row),))
    assert not g.verify_payload("E", "C1", v.to_payload()).ok           # HMAC still matches, EL-FP does not


def test_elfp_localises_changed_questions(env, bank):
    g = env["gen"]
    v = g.generate("E", "C1", bank)
    doc = json.loads(v.to_payload())
    doc["questions"][2]["text"] += "!"; doc["questions"][9]["options"][1] = "x"
    r = g.verify_payload("E", "C1", json.dumps(doc).encode())
    assert not r.ok and r.changed_positions == [3, 10]


def test_old_registry_rows_without_elfp_still_verify(env, bank):
    g, db = env["gen"], env["db"]
    v = g.generate("E", "C1", bank)
    db.execute("UPDATE exam_variants SET leaves_json=?", (json.dumps(v.leaves_hex),))     # legacy format
    assert g.verify_payload("E", "C1", v.to_payload()).ok
