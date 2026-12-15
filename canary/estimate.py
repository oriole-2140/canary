"""Attack-cost estimates for the lattice rungs (Core-SVP model).

The attack on SIS (6) is lattice reduction on the q-ary lattice
    L = { x in Z^d : A_d x = 0 (mod q) },  det(L) = q^n,
where A_d keeps d of the m columns (the others are set to zero). BKZ with block size b
finds a vector of Euclidean length about
    l(b, d) = delta(b)^d * q^(n/d)    (geometric series assumption; only useful while l < q)
with the root-Hermite factor
    delta(b) = ((b / (2 pi e)) * (pi b)^(1/b))^(1/(2(b-1))).
For the infinity-norm bound beta we treat the coordinates of that vector as Gaussian with
standard deviation l/sqrt(d), so one vector meets the bound with probability
    p = erf((beta + 1/2) / (sigma sqrt 2))^d.
A sieve in dimension b returns about 2^(0.2075 b) vectors of that length at no extra cost,
so the attack repeats max(1, 1 / (p * 2^(0.2075 b))) times. Its cost is
    classical: 2^(0.292 b) * repeats,   quantum: 2^(0.265 b) * repeats.
We minimise over b and d. This is the same model the Dilithium specification uses for its
Core-SVP numbers; it is a lower-bound style estimate (no memory cost, no polynomial factors).
`check_mldsa44()` reproduces the published block size for ML-DSA-44 as a sanity test.
"""
import math
from functools import lru_cache

C_CLASSICAL, C_QUANTUM, SIEVE_OUT = 0.292, 0.265, 0.2075


@lru_cache(maxsize=None)
def delta(b: int) -> float:
    if b <= 40:          # small blocks: interpolate from LLL (1.0219) to the asymptotic formula at 40
        d40 = ((40 / (2 * math.pi * math.e)) * (math.pi * 40) ** (1 / 40)) ** (1 / 78)
        return 1.0219 + (d40 - 1.0219) * (b - 2) / 38
    return ((b / (2 * math.pi * math.e)) * (math.pi * b) ** (1 / b)) ** (1 / (2 * (b - 1)))


def _log2_success(ell: float, d: int, beta: int) -> float:
    if ell <= beta:
        return 0.0
    sigma = ell / math.sqrt(d)
    pc = math.erf((beta + 0.5) / (sigma * math.sqrt(2)))
    return d * math.log2(pc) if pc > 0 else -math.inf


def sis_cost(n: int, m: int, q: int, beta: int, b_max: int = 1500) -> dict:
    """Cheapest (b, d) attack on SIS_{n,m,q,beta} in the infinity norm."""
    lq = math.log(q)
    best = None
    for b in range(2, b_max):
        ld = math.log(delta(b))
        # dimensions to try: around the GSA optimum, and the full width m
        d_opt = int(math.sqrt(n * lq / ld)) if ld > 0 else m
        cands = {min(m, max(n + 1, d)) for d in range(d_opt - 64, d_opt + 65, 4)} | {m}
        for d in sorted(cands):
            if d <= n:
                continue
            ell = math.exp(d * ld + n * lq / d)
            if ell >= q:          # reduction only returns the trivial q-vectors here
                continue
            lp = _log2_success(ell, d, beta)
            if lp == -math.inf:
                continue
            rep = max(0.0, -lp - SIEVE_OUT * b)
            c = C_CLASSICAL * b + rep
            if best is None or c < best["classical"]:
                best = {"b": b, "d": d, "classical": c, "quantum": C_QUANTUM * b + rep,
                        "log2_p": lp, "ell": ell}
        if best and C_CLASSICAL * b > best["classical"]:
            break
    if best is None:
        raise ValueError("no attack found below b_max")
    best["classical"], best["quantum"] = round(best["classical"], 1), round(best["quantum"], 1)
    return best


def check_mldsa44() -> dict:
    """ML-DSA-44 Module-SIS as an unstructured SIS: n = 4*256 rows, m = (4+4+1)*256 columns,
    q = 8380417, beta = 4*gamma2 + 2 with gamma2 = (q-1)/88. The specification reports b = 423
    (2^123 classical, 2^112 quantum Core-SVP)."""
    q = 8380417
    return sis_cost(1024, 9 * 256, q, 4 * ((q - 1) // 88) + 2)


def existence_ok(n: int, m: int, q: int, beta: int) -> bool:
    """Lemma 1: (beta+1)^m > q^n guarantees a solution."""
    return m * math.log2(beta + 1) > n * math.log2(q)
