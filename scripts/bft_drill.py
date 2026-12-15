"""Consensus drill: four validators under different faults.

Writes site/data/bft.json and prints one line per scenario.
Run: python scripts/bft_drill.py
"""
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from canary.consensus import Network  # noqa: E402
from canary.ledger import COIN, validator_entry  # noqa: E402
from canary.wallet import Wallet  # noqa: E402

NAMES = ["v1", "v2", "v3", "v4"]


def W(n):
    return Wallet(n.encode().ljust(32, b"\0"), n)


def scenario(title, faults, heights=5, drop=None, max_rounds=8):
    vs = [W(n) for n in NAMES]
    g = {"chain_id": "canary-bft-drill", "time": 0, "ladder": "toy", "alloc": {}, "pot": 0,
         "validators": [validator_entry(v, 1, 100 * COIN) for v in vs]}
    net = Network(vs, g, {vs[i].address: k for i, k in faults.items()})
    for hr in drop or []:
        net.drop_precommits.add(hr)
    t0, rounds, committed = time.time(), [], 0
    for h in range(heights):
        blk = net.run_height(1000 + h, max_rounds)
        if blk is None:
            rounds.append(None)
            break
        committed += 1
        rounds.append(blk["cert"]["round"])
    ref = net.ref()
    tips = {n.chain.state.tip for n in net.nodes if n.fault in (None, "offline")}
    jailed = [next(v.name for v in vs if v.address == a) for a in ref.state.jailed]
    return {"title": title, "faults": {NAMES[i]: k for i, k in faults.items()}, "heights": heights,
            "committed": committed, "rounds": rounds, "replicas_agree": len(tips) == 1,
            "jailed": jailed, "vault": ref.state.pot / COIN, "power": ref.total_power(ref.state),
            "seconds_per_height": round((time.time() - t0) / max(1, len(rounds)), 2)}


def main():
    out = [
        scenario("All four honest", {}),
        scenario("One validator offline", {2: "offline"}, heights=8),
        scenario("Proposer sends an invalid block", {2: "invalid"}),
        scenario("Double-signing validator", {3: "equivocate"}, heights=8),
        scenario("Precommits of round 0 lost", {}, heights=1, drop=[(0, 0)]),
        scenario("Two of four offline", {0: "offline", 1: "offline"}, heights=1, max_rounds=4),
    ]
    for s in out:
        print(f"{s['title']:<34} committed {s['committed']}/{s['heights']}  rounds {s['rounds']}  "
              f"agree {s['replicas_agree']}  jailed {s['jailed']}  power {s['power']}")
    p = os.path.join(ROOT, "site", "data", "bft.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    return out


if __name__ == "__main__":
    main()
