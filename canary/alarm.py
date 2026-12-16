"""Alarm status: the state of the alarm ladder as a small public document.

`alarm_status` turns a node's `query` reply (or `Chain.snapshot`) into the JSON that an alarm page or a
monitor reads. It states only what the chain records: which rungs have been claimed, in which block, and the
phase that follows. A rung's estimated cost is the calibration of canary/ladder.py, not a measurement.
"""
import time

from .ladder import MAIN_LADDER, TOY_LADDER

LADDERS = {"main": MAIN_LADDER, "toy": TOY_LADDER}
KINDS = {"ecc": "curve", "sis": "lattice", "msis": "module-lattice"}


def alarm_status(info: dict, ladder: str = "main", now: int | None = None) -> dict:
    """Build the status document from a node's info reply. `info` needs chain_id, height, phase, claims."""
    chain_id, claims = info["chain_id"], info.get("claims") or {}
    rungs = []
    for r in LADDERS[ladder]:
        pub = r.public(chain_id)
        row = {"id": r.id, "kind": KINDS[r.kind], "effect": r.effect or "calibration", "share_bp": r.share_bp}
        if r.kind == "ecc":
            row["bits"] = pub["bits"]
        elif "est" in pub:
            row["cost_log2"] = pub["est"]["classical"]
            row["margin_below_mldsa44"] = pub["est"]["margin"]
        c = claims.get(r.id)
        row["state"] = "fallen" if c else "holding"
        if c:
            row["fallen_at_height"] = c["height"]
        rungs.append(row)
    fallen = [r["id"] for r in rungs if r["state"] == "fallen"]
    left = 10_000                                  # each rung pays its share of what is still in the vault
    for r in rungs:
        if r["state"] == "fallen":
            left = left * (10_000 - r["share_bp"]) // 10_000
    return {
        "chain_id": chain_id,
        "height": info["height"],
        "phase": info["phase"],
        "ecc_alarm": bool(info.get("ecc_alarm")),
        "rungs_total": len(rungs),
        "fallen": fallen,
        "vault_locked_bp": left,
        "rungs": rungs,
        "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now if now is not None else time.time())),
    }
