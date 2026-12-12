"""Trace the incremental LLL to locate the invariant break."""
from __future__ import annotations

import sys
from fractions import Fraction

sys.path.insert(0, ".")

from zeus.lattice import _fdot, _round_fraction, gram_schmidt

BASIS = [[-21, 26, 9, -39, -32, -20, 35, -35],
         [-2, -37, -6, 20, 36, 9, 14, 10],
         [33, 16, -23, 6, -28, -36, -23, 23]]


def main() -> None:
    reduced = [list(v) for v in BASIS]
    count = len(reduced)
    delta = Fraction(3, 4)
    stars = [None] * count
    mus = [None] * count
    stars[0] = [Fraction(v) for v in reduced[0]]
    mus[0] = []
    valid = 1

    def project(index):
        vector = [Fraction(v) for v in reduced[index]]
        row = []
        for j in range(index):
            norm = _fdot(stars[j], stars[j])
            coefficient = _fdot(vector, stars[j]) / norm
            row.append(coefficient)
            vector = [a - coefficient * b for a, b in zip(vector, stars[j])]
        stars[index] = vector
        mus[index] = row

    def ensure(index):
        nonlocal valid
        for position in range(valid, index + 1):
            project(position)
        valid = max(valid, index + 1)

    def norm(index):
        return _fdot(stars[index], stars[index])

    ensure(1)
    k = 1
    for step in range(60):
        row = mus[k]
        print(f"step {step:2d} k={k} mu={[str(x) for x in row]}")
        for j in range(k - 1, -1, -1):
            if abs(row[j]) <= Fraction(1, 2):
                continue
            factor = _round_fraction(row[j])
            reduced[k] = [a - factor * b for a, b in zip(reduced[k], reduced[j])]
            stars[k] = [a - factor * b for a, b in zip(stars[k], stars[j])]
            for index in range(j):
                row[index] -= factor * mus[j][index]
            row[j] -= factor
            valid = k + 1
            print(f"   reduced k={k} by j={j} factor={factor} -> {row}")
        left = norm(k)
        right = (delta - row[k - 1] ** 2) * norm(k - 1)
        if left >= right:
            k += 1
            if k >= count:
                print("done; final mu check")
                break
            ensure(k)
        else:
            print(f"   swap {k}<->{k-1} (left={float(left):.3f} right={float(right):.3f})")
            reduced[k], reduced[k - 1] = reduced[k - 1], reduced[k]
            valid = min(valid, k - 1)
            k = max(k - 1, 1)
            ensure(k)
    stars, mu = gram_schmidt(reduced)
    print("final mu", [[str(mu[i][j]) for j in range(i)] for i in range(count)])


if __name__ == "__main__":
    main()
