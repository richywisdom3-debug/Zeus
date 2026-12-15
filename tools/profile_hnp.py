import cProfile
import pstats
import random
import sys

sys.path.insert(0, ".")

from zeus import ecdsa_engine as ec
from zeus import lattice as lat

curve = ec.CURVES["P-256"]
d = 0x00C0FFEE1234567890ABCDEF
rng = random.Random(5)
ts, us = [], []
for index in range(8):
    nonce = rng.randrange(1, 1 << 48)
    message = f"hnp {index}".encode()
    r, s = ec.sign(message, d, curve, k=nonce)
    z = ec._hash_int(message, curve)
    inverse = ec.inv_mod(s, curve.n)
    ts.append(r * inverse % curve.n)
    us.append(z * inverse % curve.n)

profile = cProfile.Profile()
profile.enable()
lat.solve_hnp(ts, us, curve.n, 48)
profile.disable()
stats = pstats.Stats(profile)
stats.sort_stats("tottime").print_stats(14)
