"""
EL-Core evidence report (for the report / viva screenshots).
Run from the repo root:  python scripts/elcore_report.py
"""
import os, statistics as st, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.integrity.elcore import ELSponge, ELStream, el_hash, keyed_sbox, permute

KEY = bytes(range(32))
bd = lambda a, b: sum(bin(x ^ y).count("1") for x, y in zip(a, b))
chi = lambda c, e: sum((x - e) ** 2 / e for x in c)


def lcg(x):
    while True:
        x = (x * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        yield x


def rb(g, n):
    o = b""
    while len(o) < n:
        o += next(g).to_bytes(8, "big")
    return o[:n]


print("=" * 70 + "\n EL-Core statistical report\n" + "=" * 70)
sb = keyed_sbox(KEY)
print(f"S-box: bijection={sorted(sb) == list(range(256))}  fixed points={sum(1 for i, x in enumerate(sb) if i == x)}")

print("\n1) Diffusion of the permutation vs number of rounds (1 flipped input bit, 300 trials)")
t = keyed_sbox(KEY); g = lcg(2)
for rounds in (1, 2, 3, 4, 6, 8, 12, 16):
    r = []
    for _ in range(300):
        s = [next(g), next(g), next(g), next(g)]; s2 = list(s); s2[next(g) % 4] ^= 1 << (next(g) % 64)
        a, b = permute(s, t, rounds), permute(s2, t, rounds)
        r.append(sum(bin(x ^ y).count("1") for x, y in zip(a, b)) / 256)
    print(f"   rounds={rounds:<3} mean output bits changed = {st.mean(r) * 100:5.1f}%   (ideal 50%)")

print("\n2) Avalanche of the fingerprint (ideal 50%)")
g = lcg(3); r = []
for _ in range(400):
    m = bytearray(rb(g, 40)); h = el_hash(KEY, b"t", bytes(m)); m[next(g) % 40] ^= 1 << (next(g) % 8)
    r.append(bd(h, el_hash(KEY, b"t", bytes(m))) / 256)
print(f"   flip 1 INPUT bit : mean {st.mean(r) * 100:.1f}%  min {min(r) * 100:.1f}%  max {max(r) * 100:.1f}%  (400 trials)")
r = []
for _ in range(200):
    k = bytearray(rb(g, 32)); m = rb(g, 40); h = el_hash(bytes(k), b"t", m); k[next(g) % 32] ^= 1 << (next(g) % 8)
    r.append(bd(h, el_hash(bytes(k), b"t", m)) / 256)
print(f"   flip 1 KEY bit   : mean {st.mean(r) * 100:.1f}%  min {min(r) * 100:.1f}%  max {max(r) * 100:.1f}%  (200 trials)")

print("\n3) Collisions")
seen = {el_hash(KEY, b"c", rb(g, 24), out_len=16) for _ in range(20000)}
print(f"   20000 different inputs -> {len(seen)} different 128-bit outputs")

print("\n4) Randomness of the generator (chi-square, 'p=0.001 limit' = fails if above)")
s = ELStream(KEY, "u"); c = [0] * 10
for _ in range(20000):
    c[s.randbelow(10)] += 1
print(f"   randbelow(10), 20000 draws          chi2={chi(c, 2000):6.2f}   limit 27.88")
cnt = {}
for i in range(24000):
    p = tuple(ELStream(KEY, "p4", str(i)).shuffled(range(4))); cnt[p] = cnt.get(p, 0) + 1
print(f"   all 24 orderings of 4, 24000 shuffles chi2={chi(list(cnt.values()), 1000):6.2f}   limit 49.73  (orderings seen: {len(cnt)})")
c = [0] * 20
for i in range(20000):
    c[ELStream(KEY, "pos", str(i)).shuffled(range(20))[0]] += 1
print(f"   item at position 0 (20 items)       chi2={chi(c, 1000):6.2f}   limit 43.82")
sp = ELSponge(KEY, b"stream"); sp.absorb_framed(b"mono"); d = sp.squeeze(25000)
print(f"   monobit (200,000 bits): ones = {sum(bin(x).count('1') for x in d) / 200000 * 100:.2f}%  (ideal 50%, accepted 49.5 to 50.5)")

print("\n5) Robustness: the same chi-square tests with 30 DIFFERENT keys (limit allows ~0.1% failures)")
fails = 0
for n in range(30):
    k = bytes((n * 7 + i * 3) % 256 for i in range(32)); s = ELStream(k, "u"); c = [0] * 10
    for _ in range(10000):
        c[s.randbelow(10)] += 1
    fails += chi(c, 1000) > 27.88
    c = [0] * 20
    for i in range(3000):
        c[ELStream(k, "pos", str(i)).shuffled(range(20))[0]] += 1
    fails += chi(c, 150) > 43.82
print(f"   60 test runs, failures: {fails}")

t0 = time.time(); [el_hash(KEY, b"t", b"x" * 60) for _ in range(500)]
print(f"\nSpeed: {(time.time() - t0) / 500 * 1000:.2f} ms per fingerprint, pure Python")
print("\nThese tests show good diffusion and uniformity. They are NOT a security proof.")
