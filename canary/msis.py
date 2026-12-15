"""Module-SIS problems over the ML-DSA ring, for the module lattice rungs.

Ring R_q = Z_q[X]/(X^N + 1) with N = 256 and q = 8380417, the ring of ML-DSA (FIPS 204).
A public seed expands to a k x l matrix A of ring elements (k = 1: rank one, a quarter of
ML-DSA-44's rank 4). A solution is a nonzero vector z of l ring elements with
    A z = 0  in R_q^k   and   every coefficient |z_ij| <= beta.
Plain SIS rungs (sis.py) measure generic lattice reduction; these rungs keep the algebraic
structure that ML-DSA has, so an attack that exploits that structure would break them first.
If (beta+1)^(N l) > q^(N k), a solution exists by the pigeonhole principle (as for SIS).
Toy parameters (small N and q) are used in tests and drills.
"""
import hashlib
import itertools
import math

ML_DSA_Q, ML_DSA_N = 8380417, 256


class MSIS:
    def __init__(self, seed: bytes, N: int, q: int, k: int, l: int, beta: int):
        if l * N * math.log2(beta + 1) <= k * N * math.log2(q):
            raise ValueError("parameters do not guarantee a solution exists")
        if not 0 < beta < q // 2 or N & (N - 1):
            raise ValueError("bad parameters")
        self.seed, self.N, self.q, self.k, self.l, self.beta = seed, N, q, k, l, beta
        self.A = [[self._poly(i, j) for j in range(l)] for i in range(k)]

    def _poly(self, i: int, j: int) -> list[int]:
        """Uniform ring element by rejection sampling from SHAKE-128, as ML-DSA's ExpandA does."""
        bits = max(1, (self.q - 1).bit_length())
        nbytes, mask = (bits + 7) // 8, (1 << bits) - 1
        out, ctr = [], 0
        while len(out) < self.N:
            block = hashlib.shake_128(b"canary/msis/v1|" + self.seed + bytes([i, j]) + ctr.to_bytes(4, "big")).digest(4096)
            for t in range(0, len(block) - nbytes + 1, nbytes):
                v = int.from_bytes(block[t:t + nbytes], "little") & mask
                if v < self.q:
                    out.append(v)
                    if len(out) == self.N:
                        break
            ctr += 1
        return out

    # negacyclic product mod q through one big-integer multiplication (Kronecker substitution)
    def _mul(self, a: list[int], b: list[int]) -> list[int]:
        N, q = self.N, self.q
        w = (2 * q.bit_length() + N.bit_length() + 8 + 7) // 8           # bytes per slot, never overflows
        pa = int.from_bytes(b"".join(x.to_bytes(w, "little") for x in a), "little")
        pb = int.from_bytes(b"".join((x % q).to_bytes(w, "little") for x in b), "little")
        raw = (pa * pb).to_bytes(2 * N * w, "little")
        c = [int.from_bytes(raw[t * w:(t + 1) * w], "little") for t in range(2 * N)]
        return [(c[t] - c[t + N]) % q for t in range(N)]

    def residual(self, z) -> list[list[int]]:
        rows = []
        for i in range(self.k):
            acc = [0] * self.N
            for j in range(self.l):
                acc = [(x + y) % self.q for x, y in zip(acc, self._mul(self.A[i][j], z[j]))]
            rows.append(acc)
        return rows

    def verify(self, z) -> bool:
        if not isinstance(z, list) or len(z) != self.l:
            return False
        for p in z:
            if not isinstance(p, list) or len(p) != self.N:
                return False
            if not all(isinstance(v, int) and not isinstance(v, bool) and abs(v) <= self.beta for v in p):
                return False
        if all(v == 0 for p in z for v in p):
            return False
        return all(v == 0 for row in self.residual(z) for v in row)

    def brute_force(self):
        """Exhaustive search, for toy sizes only (tests and drills)."""
        rng = range(-self.beta, self.beta + 1)
        for flat in itertools.product(rng, repeat=self.l * self.N):
            z = [list(flat[j * self.N:(j + 1) * self.N]) for j in range(self.l)]
            if self.verify(z):
                return z
        return None
