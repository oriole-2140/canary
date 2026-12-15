"""Recalibrate the lattice rungs: for each margin below ML-DSA-44, find the parameter whose
estimated Core-SVP cost is closest to the target. SIS rungs (q = 3329, m = 4n, beta = 7) vary n;
Module-SIS rungs over the ML-DSA ring (rank 1, 4 columns) vary beta.
Writes site/data/calibration.json.  Run: python scripts/calibrate.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from canary.estimate import check_mldsa44, existence_ok, sis_cost  # noqa: E402
from canary.msis import ML_DSA_Q  # noqa: E402
from canary.ladder import MAIN_LADDER, MARGINS  # noqa: E402


def main():
    ref = check_mldsa44()
    print(f"ML-DSA-44 in this model: b={ref['b']} (spec 423), 2^{ref['classical']} classical, 2^{ref['quantum']} quantum")
    rows = []
    for r in MAIN_LADDER:
        if r.kind not in ("sis", "msis"):
            continue
        target = ref["classical"] - MARGINS[r.id]
        if r.kind == "sis":
            n = min(range(40, 260), key=lambda k: abs(sis_cost(k, 4 * k, 3329, 7)["classical"] - target))
            dims, ok = (n, 4 * n, 3329, 7), n == r.sis["n"]
            param = f"n={n}"
        else:
            lo, hi = 55, 4000                      # cost falls as beta grows: bisect for the target
            while hi - lo > 1:
                mid = (lo + hi) // 2
                lo, hi = (mid, hi) if sis_cost(256, 1024, ML_DSA_Q, mid)["classical"] > target else (lo, mid)
            beta = min((lo, hi), key=lambda b: abs(sis_cost(256, 1024, ML_DSA_Q, b)["classical"] - target))
            dims, ok = (256, 1024, ML_DSA_Q, beta), beta == r.sis["beta"]
            param = f"beta={beta}"
        c = sis_cost(*dims)
        ok = ok and existence_ok(*dims)
        rows.append({"id": r.id, "kind": r.kind, "effect": r.effect, "margin": MARGINS[r.id], "target": round(target, 1),
                     "n": dims[0], "m": dims[1], "q": dims[2], "beta": dims[3], "b": c["b"],
                     "classical": c["classical"], "quantum": c["quantum"], "matches_ladder": ok})
        print(f"{r.id:<10} margin {MARGINS[r.id]:>2}  {param:<10} b={c['b']:<4} 2^{c['classical']:<6} quantum 2^{c['quantum']:<6} "
              f"{'ok' if ok else 'LADDER OUT OF DATE'}")
    out = {"reference": {"b": ref["b"], "classical": ref["classical"], "quantum": ref["quantum"], "spec_b": 423},
           "rungs": rows}
    with open(os.path.join(ROOT, "site", "data", "calibration.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    return out


if __name__ == "__main__":
    main()
