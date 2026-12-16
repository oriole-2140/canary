import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary.alarm import alarm_status  # noqa: E402
from canary.ladder import MAIN_LADDER, TOY_LADDER, solve_toy  # noqa: E402
from canary.ledger import COIN, Chain, make_claim  # noqa: E402
from canary.wallet import Wallet  # noqa: E402


def W(n):
    return Wallet(n.encode().ljust(32, b"\0"), n)


def info_of(c):
    st = c.state
    return {"chain_id": c.chain_id, "height": st.height, "phase": c.phase(), "claims": dict(st.claims),
            "ecc_alarm": c.ecc_alarm()}


def test_alarm_status_reports_a_holding_ladder_and_then_the_fallen_rungs():
    val, finder = W("validator"), W("finder")
    t = 1_797_000_000
    c = Chain({"chain_id": "canary-alarm-1", "time": t, "ladder": "toy", "alloc": {}, "pot": 10_000 * COIN,
               "validators": [{"address": val.address}]})
    t += 60
    c.produce(val, t)

    s = alarm_status(info_of(c), "toy", now=t)
    assert s["phase"] == "normal" and s["fallen"] == [] and s["rungs_total"] == len(TOY_LADDER)
    assert s["vault_locked_bp"] == 10_000 and s["ecc_alarm"] is False
    assert all(r["state"] == "holding" for r in s["rungs"])
    assert s["updated"].endswith("Z")

    rung = next(r for r in TOY_LADDER if r.id == "toy-sis-a")             # an alert rung
    cm, rv = make_claim(c.chain_id, rung.id, solve_toy(rung, c.chain_id), finder.address, "salt")
    for tx in (cm, rv):
        c.add_tx(tx)
        t += 60
        c.produce(val, t)
    s = alarm_status(info_of(c), "toy", now=t)
    assert s["phase"] == "alert" and s["fallen"] == ["toy-sis-a"]
    row = next(r for r in s["rungs"] if r["id"] == "toy-sis-a")
    assert row["state"] == "fallen" and row["fallen_at_height"] == c.state.claims["toy-sis-a"]["height"]
    assert s["vault_locked_bp"] == 10_000 - 1000


def test_alarm_status_of_the_main_ladder_lists_every_rung_with_its_estimated_cost():
    s = alarm_status({"chain_id": "canary-testnet-1", "height": 7, "phase": "normal", "claims": {}}, "main", now=0)
    assert [r["id"] for r in s["rungs"]] == [r.id for r in MAIN_LADDER] and s["updated"] == "1970-01-01T00:00:00Z"
    assert next(r for r in s["rungs"] if r["id"] == "ecc-256")["bits"] == 256
    lat = next(r for r in s["rungs"] if r["id"] == "sis-98")
    assert 97 < lat["cost_log2"] < 99 and lat["kind"] == "lattice" and lat["effect"] == "alert"
