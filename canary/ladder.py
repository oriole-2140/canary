"""Alarm ladder: bounty vaults made deliberately weak.

- Curve rungs: broken when someone submits the secret key d (d*G = Q) of a seed-derived point Q.
  Measures quantum capability. Canary itself does not use curves, so the effect is an external alarm (ecc_alarm).
- Lattice rungs: broken when someone submits a short solution to a seed-derived SIS instance.
  Measures lattice-attack capability from any source (AI, mathematics, quantum). The effect is a Canary phase change (alert, rescue).
- Module lattice rungs: the same over the ML-DSA ring Z_q[X]/(X^256+1) (Module-SIS of rank one), so an
  attack that exploits ML-DSA's algebraic structure breaks them before it breaks generic SIS.

Lattice rungs are calibrated with canary/estimate.py (Core-SVP model): each sits a fixed margin,
in bits, below the estimated cost of attacking ML-DSA-44 in the same model (whitepaper eq. 7).
The rung id gives its estimated classical cost, e.g. sis-74 is about 2^74 operations.
"""
from dataclasses import dataclass, field
from functools import lru_cache

from .ecc import CURVES, hash_to_point
from .estimate import check_mldsa44, sis_cost
from .msis import ML_DSA_N, ML_DSA_Q, MSIS
from .sis import SIS


@lru_cache(maxsize=None)
def _cost(n, m, q, beta):
    return sis_cost(n, m, q, beta)


def unstructured(rung) -> dict:
    """The rung as a plain SIS instance: a Module-SIS rung of rank k over a degree-N ring is
    SIS with N*k rows and N*l columns, which is how the best known attacks treat it."""
    if rung.kind == "msis":
        p = rung.sis
        return {"n": p["N"] * p["k"], "m": p["N"] * p["l"], "q": p["q"], "beta": p["beta"]}
    return rung.sis


def estimate(sis: dict) -> dict:
    """Estimated attack cost of a SIS rung and its margin below ML-DSA-44, in bits."""
    c = _cost(sis["n"], sis["m"], sis["q"], sis["beta"])
    ref = _ref()
    return {"b": c["b"], "classical": c["classical"], "quantum": c["quantum"],
            "margin": round(ref["classical"] - c["classical"], 1)}


@lru_cache(maxsize=None)
def _ref():
    return check_mldsa44()


@dataclass
class Rung:
    id: str
    kind: str                 # "ecc" | "sis" | "msis"
    label: str
    share_bp: int             # share of the vault paid when broken, in basis points
    effect: str | None = None  # None | "ecc_alarm" | "alert" | "rescue"
    curve: str | None = None
    sis: dict = field(default_factory=dict)

    def seed(self, chain_id: str) -> bytes:
        return f"canary/ladder/v1|{chain_id}|{self.id}".encode()

    def target(self, chain_id: str):
        if self.kind == "ecc":
            c = CURVES[self.curve]
            return c, hash_to_point(c, self.seed(chain_id))
        if self.kind == "msis":
            return MSIS(self.seed(chain_id), **self.sis)
        return SIS(self.seed(chain_id), **self.sis)

    def public(self, chain_id: str) -> dict:
        out = {"id": self.id, "kind": self.kind, "label": self.label, "share_bp": self.share_bp, "effect": self.effect}
        if self.kind == "ecc":
            c, Q = self.target(chain_id)
            out.update(curve=self.curve, bits=c.bits, Qx=hex(Q[0]), Qy=hex(Q[1]))
        else:
            out.update(self.sis)
            if self.kind == "msis":
                out["n"], out["m"] = self.sis["N"] * self.sis["k"], self.sis["N"] * self.sis["l"]
            if out["n"] >= 16:               # toy rungs are below the model's range
                out["est"] = estimate(unstructured(self))
        return out

    def check(self, chain_id: str, proof) -> bool:
        if self.kind == "ecc":
            c, Q = self.target(chain_id)
            try:
                d = int(proof, 16) if isinstance(proof, str) else int(proof)
            except (TypeError, ValueError, OverflowError):
                return False
            return 0 < d < c.n and c.mul(d, c.G) == Q
        return self.target(chain_id).verify(proof)


def _sis(n):
    return {"n": n, "m": 4 * n, "q": 3329, "beta": 7}


# Margins below ML-DSA-44 (about 2^122 in the same model) and the n that meets each one,
# found with scripts/calibrate.py:  64 -> n=94,  48 -> 115,  32 -> 135,  24 -> 146,  16 -> 156.
MARGINS = {"sis-58": 64, "sis-74": 48, "sis-89": 32, "sis-98": 24, "sis-105": 16, "sis-105b": 16,
           "msis-74": 48, "msis-98": 24, "msis-106": 16, "msis-106b": 16}


def _msis(beta):
    """Rank-one Module-SIS over the ML-DSA ring, 4 columns; beta sets the difficulty
    (scripts/calibrate.py: 48 -> beta=835, 24 -> 330, 16 -> 258)."""
    return {"N": ML_DSA_N, "q": ML_DSA_Q, "k": 1, "l": 4, "beta": beta}


MAIN_LADDER = [
    Rung("ecc-160", "ecc", "Elliptic curve 160-bit (secp160r1)", 800, None, curve="secp160r1"),
    Rung("ecc-192", "ecc", "Elliptic curve 192-bit (P-192)", 1200, "ecc_alarm", curve="secp192r1"),
    Rung("ecc-224", "ecc", "Elliptic curve 224-bit (P-224)", 1500, "ecc_alarm", curve="secp224r1"),
    Rung("ecc-256", "ecc", "Elliptic curve 256-bit (secp256k1, the Bitcoin curve)", 2500, "ecc_alarm", curve="secp256k1"),
    Rung("sis-58", "sis", "Lattice calibration rung, about 2^58 (n=94)", 300, None, sis=_sis(94)),
    Rung("sis-74", "sis", "Lattice calibration rung, about 2^74 (n=115)", 600, None, sis=_sis(115)),
    Rung("sis-89", "sis", "Lattice rung, about 2^89 (n=135), alert", 1000, "alert", sis=_sis(135)),
    Rung("sis-98", "sis", "Lattice rung, about 2^98 (n=146), alert", 1200, "alert", sis=_sis(146)),
    Rung("sis-105", "sis", "Lattice rung, about 2^105 (n=156), rescue", 2000, "rescue", sis=_sis(156)),
    Rung("sis-105b", "sis", "Lattice rung, about 2^105 (n=156, second seed), rescue", 2000, "rescue", sis=_sis(156)),
    Rung("msis-74", "msis", "Module lattice calibration rung over the ML-DSA ring, about 2^74", 600, None, sis=_msis(835)),
    Rung("msis-98", "msis", "Module lattice rung over the ML-DSA ring, about 2^98, alert", 1200, "alert", sis=_msis(330)),
    Rung("msis-106", "msis", "Module lattice rung over the ML-DSA ring, about 2^106, rescue", 2000, "rescue", sis=_msis(258)),
    Rung("msis-106b", "msis", "Module lattice rung over the ML-DSA ring, about 2^106 (second seed), rescue", 2000, "rescue", sis=_msis(258)),
]

# For tests and transition drills. Small enough to solve by hand.
TOY_LADDER = [
    Rung("toy-ecc", "ecc", "Toy elliptic curve", 1000, "ecc_alarm", curve="toy17"),
    Rung("toy-sis-a", "sis", "Toy lattice, alert", 1000, "alert", sis={"n": 1, "m": 3, "q": 7, "beta": 1}),
    Rung("toy-sis-b", "sis", "Toy lattice, rescue", 2000, "rescue", sis={"n": 1, "m": 4, "q": 11, "beta": 1}),
    Rung("toy-sis-c", "sis", "Toy lattice, rescue (second)", 2000, "rescue", sis={"n": 1, "m": 4, "q": 13, "beta": 1}),
    Rung("toy-msis", "msis", "Toy module lattice (N=2)", 1000, None, sis={"N": 2, "q": 5, "k": 1, "l": 3, "beta": 1}),
]


def solve_toy(rung: Rung, chain_id: str):
    """Solve a toy rung by exhaustive search (drills and tests only)."""
    if rung.kind == "ecc":
        c, Q = rung.target(chain_id)
        P = None
        for d in range(1, c.n):
            P = c.add(P, c.G)
            if P == Q:
                return hex(d)
        return None
    return rung.target(chain_id).brute_force()
