"""Alarm status: the state of the alarm ladder as a small public document.

`alarm_status` turns a node's `query` reply (or `Chain.snapshot`) into the JSON that an alarm page or a
monitor reads. It states only what the chain records: which rungs have been claimed, in which block, and the
phase that follows. A rung's estimated cost is the calibration of canary/ladder.py, not a measurement.
"""
import time

from .ladder import MAIN_LADDER, TOY_LADDER

LADDERS = {"main": MAIN_LADDER, "toy": TOY_LADDER}
KINDS = {"ecc": "curve", "sis": "lattice", "msis": "module-lattice"}


def pace(rungs: list[dict], height: int, block_seconds: int = 60) -> dict:
    """How fast the ladder is falling. The signal is the time between falls and how little margin is left, not
    which rung fell: a short gap after a long one says the field is moving faster. Read from claims already on chain."""
    falls = sorted((r["fallen_at_height"], r["id"]) for r in rungs if r["state"] == "fallen")
    heights = [h for h, _ in falls]
    gaps = [b - a for a, b in zip(heights, heights[1:])]
    if not heights:
        trend = "none"
    elif len(gaps) < 2:
        trend = "too_few"
    else:                                          # the last gap against the one before it
        trend = "shrinking" if gaps[-1] * 2 <= gaps[-2] else "growing" if gaps[-1] >= gaps[-2] * 2 else "steady"
    lattice = [r for r in rungs if "margin_below_mldsa44" in r]
    holding = [r for r in lattice if r["state"] == "holding"]
    left = min(holding, key=lambda r: r["margin_below_mldsa44"]) if holding else None
    nxt = max(holding, key=lambda r: r["margin_below_mldsa44"]) if holding else None       # the easiest one left
    gone = [r for r in lattice if r["state"] == "fallen"]
    near = min(gone, key=lambda r: r["margin_below_mldsa44"]) if gone else None             # the closest any fall came
    return {
        "block_seconds": block_seconds,
        "falls": len(falls),
        "last_fall_height": heights[-1] if heights else None,
        "blocks_since_last_fall": height - heights[-1] if heights else None,
        "gaps_blocks": gaps,
        "trend": trend,                            # none | too_few | shrinking | steady | growing
        "buffer_bits": left["margin_below_mldsa44"] if left else 0,   # the hardest lattice rung still holding, below ML-DSA-44
        "buffer_rung": left["id"] if left else None,
        "closest_fall_bits": near["margin_below_mldsa44"] if near else None,
        "closest_fall_rung": near["id"] if near else None,
        "next_rung_bits": nxt["margin_below_mldsa44"] if nxt else None,
        "next_rung": nxt["id"] if nxt else None,
        "lattice_rungs_holding": len(holding),
    }


def alarm_status(info: dict, ladder: str = "main", now: int | None = None, block_seconds: int = 60) -> dict:
    """Build the status document from a node's info reply. `info` needs chain_id, height, phase, claims."""
    chain_id, claims = info["chain_id"], info.get("claims") or {}
    rungs = []
    for r in LADDERS[ladder]:
        pub = r.public(chain_id)
        row = {"id": r.id, "label": r.label, "kind": KINDS[r.kind], "effect": r.effect or "calibration",
               "share_bp": r.share_bp}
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
        "pace": pace(rungs, info["height"], block_seconds),
        "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now if now is not None else time.time())),
    }
