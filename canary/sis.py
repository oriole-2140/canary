"""SIS (Short Integer Solution) problems for the lattice rungs.

Builds a matrix A (n x m, mod q) from a public seed. A solution is a nonzero
integer vector x with A*x = 0 (mod q) and |x_i| <= beta for every entry.
Because A comes from a hash, nobody knows a solution in advance.
If (beta+1)^m > q^n, a solution exists by the pigeonhole principle.
"""
import hashlib


class SIS:
    def __init__(self, seed: bytes, n: int, m: int, q: int, beta: int):
        if (beta + 1) ** m <= q ** n:
            raise ValueError("parameters do not guarantee a solution exists")
        if not 0 < beta < q // 2:
            raise ValueError("beta out of range")
        self.seed, self.n, self.m, self.q, self.beta = seed, n, m, q, beta
        self.A = self._matrix()

    def _matrix(self):
        out, ctr, need = [], 0, self.n * self.m
        limit = (65536 // self.q) * self.q
        while len(out) < need:
            block = hashlib.shake_256(b"canary/sis/v1|" + self.seed + ctr.to_bytes(4, "big")).digest(4096)
            for k in range(0, len(block), 2):
                v = int.from_bytes(block[k:k + 2], "big")
                if v < limit:
                    out.append(v % self.q)
                    if len(out) == need:
                        break
            ctr += 1
        return [out[r * self.m:(r + 1) * self.m] for r in range(self.n)]

    def verify(self, x) -> bool:
        if not isinstance(x, list) or len(x) != self.m:
            return False
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in x):
            return False
        if all(v == 0 for v in x) or any(abs(v) > self.beta for v in x):
            return False
        return all(sum(a * v for a, v in zip(row, x)) % self.q == 0 for row in self.A)

    def brute_force(self):
        """Exhaustive search, for toy sizes only (tests and drills)."""
        import itertools
        rng = range(-self.beta, self.beta + 1)
        for x in itertools.product(rng, repeat=self.m):
            if self.verify(list(x)):
                return list(x)
        return None
