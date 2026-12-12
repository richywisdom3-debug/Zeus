"""Diagnose recover_public_key sign convention against the real key."""
from zeus import ecdsa_engine as ec

for name in ("secp256k1", "P-256"):
    curve = ec.CURVES[name]
    d = 0xFEEDFACE12345678
    Q = ec.public_key(d, curve)
    m = b"recover me"
    r, s = ec.sign(m, d, curve)
    z = ec._hash_int(m, curve)
    n = curve.n
    rin = ec.inv_mod(r, n)
    # SEC 1: Q = r^-1 (sR - zG)
    for prefix in (2, 3):
        try:
            R = ec.decode_public_key(bytes([prefix]) + r.to_bytes(curve.size, "big"), curve)
        except ValueError:
            continue
        q1 = ec.point_add(ec.scalar_mult((s * rin) % n, R, curve),
                          ec.negate(ec.scalar_mult((z * rin) % n, curve.G, curve), curve),
                          curve)
        q2 = ec.point_add(ec.scalar_mult((s * rin) % n, R, curve),
                          ec.scalar_mult((z * rin) % n, curve.G, curve), curve)
        print(f"{name} prefix={prefix} match_Q={q1 == Q} neg_G={q2 == Q} "
              f"R.x==r={R[0] % n == r}")
    print(f"{name} Q.x==  {Q[0]==ec.public_key(d, curve)[0]}  r={r==hex(0)}")
    rec = ec.recover_public_key(m, r, s, curve)
    print(f"{name} recovered==Q: {rec == Q}; both verify: "
          f"{ec.verify(m, rec, r, s, curve).valid}")
