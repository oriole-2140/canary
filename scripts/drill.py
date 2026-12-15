"""Transition drill: run normal -> alert -> rescue on the toy ladder.

Writes site/data/drill.json (drill record) and site/data/devnet.json (summary of a devnet with the real ladder).
Run: python scripts/drill.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary.ledger import COIN, Chain, TxError, make_claim, make_transfer  # noqa: E402
from canary.ladder import TOY_LADDER, solve_toy  # noqa: E402
from canary.wallet import Wallet  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site", "data")
T0 = 1_797_000_000


def W(n):
    return Wallet(n.encode().ljust(32, b"\0"), n)


def run_drill():
    val, alice, bob, carol, finder = W("validator"), W("alice"), W("bob"), W("carol"), W("finder")
    dave = Wallet(b"dave".ljust(32, b"\0"), "dave", hardened=True)
    g = {"chain_id": "canary-drill-1", "time": T0, "ladder": "toy",
         "alloc": {alice.address: 1000 * COIN, carol.address: 500 * COIN, dave.address: 200 * COIN},
         "pot": 10_000 * COIN, "validators": [{"address": val.address}]}
    c, log, t = Chain(g), [], [T0]

    def block(note):
        t[0] += 60
        b = c.produce(val, t[0])
        log.append({"height": b["height"], "phase": c.phase(), "ecc_alarm": c.ecc_alarm(), "note": note,
                    "alice": c.state.bal(alice.address) / COIN, "bob": c.state.bal(bob.address) / COIN,
                    "carol": c.state.bal(carol.address) / COIN, "pot": c.state.pot / COIN})

    def attempt(label, tx):
        try:
            c.add_tx(tx)
            return {"label": label, "ok": True}
        except TxError as e:
            return {"label": label, "ok": False, "why": str(e)}

    def claim(rid):
        rung = next(r for r in TOY_LADDER if r.id == rid)
        proof = solve_toy(rung, c.chain_id)
        cm, rv = make_claim(c.chain_id, rid, proof, finder.address, "salt-" + rid)
        c.add_tx(cm)
        block(f"{rid} broken: commit")
        c.add_tx(rv)
        block(f"{rid} broken: reveal, reward paid")

    n = {"alice": 0}

    def send(w, to, amt, mode):
        nonce = c.state.nonces.get(w.address, 0) + sum(1 for x in c.mempool if x.get("from") == w.address)
        return make_transfer(c.chain_id, w, to.address, amt * COIN, 10_000, nonce, mode)

    tries = []
    block("first block after genesis")
    tries.append({"phase": "normal", **attempt("Normal: send with the main key (ML-DSA) only", send(alice, bob, 100, "ml"))})
    tries.append({"phase": "normal", **attempt("Normal: hardened address dave sends with the main key only", send(dave, bob, 20, "ml"))})
    tries.append({"phase": "normal", **attempt("Normal: hardened address dave signs with both keys", send(dave, bob, 20, "both"))})
    block("normal-phase transfer")
    claim("toy-ecc")
    claim("toy-sis-a")
    tries.append({"phase": "alert", **attempt("Alert: send with the main key only", send(alice, bob, 50, "ml"))})
    tries.append({"phase": "alert", **attempt("Alert: sign with both keys", send(alice, bob, 50, "both"))})
    block("alert-phase transfer")
    claim("toy-sis-b")
    claim("toy-sis-c")
    tries.append({"phase": "rescue", **attempt("Rescue: send with the main key only (an attacker assumed to have broken lattices)", send(alice, bob, 10, "ml"))})
    tries.append({"phase": "rescue", **attempt("Rescue: carol, who never moved, recovers coins with the hash key", send(carol, bob, 499, "hash"))})
    block("rescue-phase transfer")
    del n
    return {"chain_id": c.chain_id, "timeline": log, "attempts": tries,
            "claims": c.state.claims, "final_phase": c.phase()}


def run_devnet():
    val, fau = W("validator"), W("faucet")
    users = [W(f"user{i}") for i in range(3)]
    g = {"chain_id": "canary-devnet-1", "time": T0, "ladder": "main",
         "alloc": {fau.address: 1_000_000 * COIN}, "pot": 5_000_000 * COIN,
         "validators": [{"address": val.address}]}
    c, t = Chain(g), T0
    for i in range(6):
        nonce = c.state.nonces.get(fau.address, 0)
        c.add_tx(make_transfer(c.chain_id, fau, users[i % 3].address, (i + 1) * 100 * COIN, 10_000, nonce, "ml"))
        t += 60
        c.produce(val, t)
    return c.snapshot()


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from bft_drill import main as run_bft
    bft = run_bft()
    _np = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site", "data", "net.json")
    net = json.load(open(_np, encoding="utf-8")) if os.path.exists(_np) else None   # from scripts/net_demo.py
    os.makedirs(OUT, exist_ok=True)
    d = run_drill()
    with open(os.path.join(OUT, "drill.json"), "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    s = run_devnet()
    with open(os.path.join(OUT, "devnet.json"), "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=1)
    with open(os.path.join(OUT, "data.js"), "w", encoding="utf-8") as f:
        f.write("window.CANARY_DATA=" + json.dumps({"devnet": s, "drill": d, "bft": bft, "net": net}, ensure_ascii=False) + ";\n")
    # Inline the data into the homepage so it opens as a single file
    page = os.path.join(os.path.dirname(OUT), "index.html")
    if os.path.exists(page):
        import re
        with open(page, encoding="utf-8") as f:
            html = f.read()
        blob = json.dumps({"devnet": s, "drill": d, "bft": bft, "net": net}, ensure_ascii=False).replace("</", "<\\/")
        html = re.sub(r"<!--DATA-->.*?<!--/DATA-->", lambda _: "<!--DATA--><script>window.CANARY_DATA=" + blob + ";</script><!--/DATA-->", html, flags=re.S)
        with open(page, "w", encoding="utf-8") as f:
            f.write(html)
    for a in d["attempts"]:
        print(("ACCEPT " if a["ok"] else "REJECT ") + a["label"] + ("" if a["ok"] else " -- " + a["why"]))
    print("final phase:", d["final_phase"], "| devnet height:", s["height"])
