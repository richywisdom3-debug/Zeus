import sys
sys.path.insert(0, ".")
from zeus import password_security as pw

sha256 = "$5$rounds=5000$abcd$" + "." * 43
sha512 = "$6$rounds=5000$abcd$" + "." * 86
for value in (sha256, sha512):
    print(repr(value[:20]), len(value.split("$")[-1]))
    analysis = pw.identify_hash(value)
    print(" ->", analysis.algorithm, analysis.parameters)
print("regex sha256:", bool(pw._CRYPT_SHA256.match(sha256)))
print("regex sha512:", bool(pw._CRYPT_SHA512.match(sha512)))
