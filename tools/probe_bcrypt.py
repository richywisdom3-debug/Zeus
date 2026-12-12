import bcrypt

h = bcrypt.hashpw(b"correct horse", bcrypt.gensalt(rounds=4))
print(repr(h), len(h))
for pref in (b"$2y$", b"$2a$", b"$2x$"):
    p = pref + h[4:]
    print(repr(p[:10]), end=" ")
    try:
        print(bcrypt.checkpw(b"correct horse", p))
    except Exception as exc:
        print(type(exc).__name__, exc)
