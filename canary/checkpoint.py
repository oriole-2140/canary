"""Checkpoints against long-range attacks.

Every block is certified by more than 2/3 of the voting power of the set that existed when it was
proposed, and a validator that signs two conflicting blocks loses its bond. That deterrent ends
when the bond is paid out: once validators have unbonded and been released, their old keys can
certify a complete alternative history from any early height at no cost. A node that follows the
chain live never switches to it (a committed block is final), but a node that starts from genesis,
or from a copy of the chain saved long ago, cannot tell the two histories apart. This is the
long-range attack, and no rule inside the ledger can detect it.

The defence is "weak subjectivity". A node trusts what it knows only for a trust period shorter
than the time unbonded stake stays slashable. Within that period every certificate it accepts is
signed by validators who would still lose their stake for a fork. A node whose knowledge is older
than that (or that has none) must be given a recent checkpoint, a (height, block hash) pair from
a source it trusts, such as several operators it knows or the project's signed site. Because
every block hash covers the previous one, the checkpoint fixes the entire history up to it: the
node downloads blocks, checks that they link to the checkpoint hash, and only then applies them.

Publication. A checkpoint is published as attestations: an operator signs (chain, height, hash)
with both keys of its address, ML-DSA-44 and SLH-DSA, so that breaking lattices alone does not let
anyone forge one. A node is configured with the addresses it trusts (independent operators: an
exchange, a block explorer, a university group, the project) and a threshold k. It accepts the
highest height that at least k distinct trusted operators signed for the same hash. If two trusted
operators sign different hashes at the same height, that is proof that one of them lies or was
compromised; the node refuses to choose and stops, naming both, rather than follow either.
"""
import json

from dilithium_py.ml_dsa import ML_DSA_44

from . import slh
from .ledger import Chain, TxError, canon
from .wallet import VERSIONS, address_of

MAIN_TRUST_PERIOD = 9 * 24 * 3600      # 9 days, about 2/3 of the 20,160-block unbonding period at one-minute blocks


class CheckpointError(Exception):
    pass


class ConflictError(CheckpointError):
    """Trusted operators signed different blocks at the same height."""


def parse(text: str) -> dict:
    """'HEIGHT:HASH' -> {"height", "hash"}."""
    h, _, digest = text.partition(":")
    if not h.isdigit() or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("checkpoint must look like HEIGHT:64-hex-hash")
    return {"height": int(h), "hash": digest}


def block_at(chain: Chain, height: int) -> dict | None:
    for b in chain.blocks[height - chain.blocks[0]["height"]:][:1] if chain.blocks else []:
        if b["height"] == height:
            return b
    return None


def of(chain: Chain, height: int | None = None) -> dict:
    """The checkpoint a trusted node would hand out for one of its blocks (its tip by default)."""
    b = block_at(chain, chain.state.height if height is None else height)
    return {"height": b["height"], "hash": b["hash"]}


def links_to(blocks: list, tip: str, height: int, cp: dict) -> bool:
    """True if `blocks` continue a chain whose tip is (height, tip) and end exactly at the checkpoint,
    each block naming the hash of the one before. Content is checked later, when the blocks are applied."""
    if not blocks or blocks[-1].get("height") != cp["height"] or blocks[-1].get("hash") != cp["hash"]:
        return False
    prev = tip
    for i, b in enumerate(blocks):
        if not isinstance(b, dict) or b.get("height") != height + 1 + i or b.get("prev") != prev:
            return False
        prev = b.get("hash")
    return True


def sync(genesis: dict, blocks: list, checkpoint: dict | None = None) -> Chain:
    """Replay a downloaded chain from genesis. With a checkpoint, refuse any history that does not
    pass through it, before applying a single block."""
    c = Chain(genesis)
    if checkpoint is not None:
        upto = [b for b in blocks if isinstance(b, dict) and isinstance(b.get("height"), int)
                and b["height"] <= checkpoint["height"]]
        if not links_to(upto, c.state.tip, c.state.height, checkpoint):
            raise TxError("chain does not pass through the checkpoint")
    for b in blocks:
        c.apply_block(b)
    return c


# ---------- published checkpoints ----------
def attest_msg(chain_id: str, cp: dict) -> bytes:
    return b"canary/checkpoint/v1|" + canon([chain_id, cp["height"], cp["hash"]])


def attest(wallet, chain_id: str, cp: dict) -> dict:
    """An operator's signed statement that block `cp` is part of chain `chain_id`."""
    msg = attest_msg(chain_id, cp)
    return {"chain": chain_id, "height": cp["height"], "hash": cp["hash"], "signer": wallet.address,
            "keys": wallet.keys(), "ml": wallet.sign_ml(msg), "slh": wallet.sign_hash(msg)}


def check_attestation(a, chain_id: str) -> bool:
    """Both signatures valid, by the keys the signer's address commits to, for this chain."""
    try:
        if a["chain"] != chain_id or not isinstance(a["height"], int) or isinstance(a["height"], bool):
            return False
        parse(f"{a['height']}:{a['hash']}")
        k = a["keys"]
        ml_pk, slh_pk, v = bytes.fromhex(k["ml"]), bytes.fromhex(k["slh"]), k.get("v", 1)
        if v not in VERSIONS or address_of(ml_pk, slh_pk, v) != a["signer"]:
            return False
        msg = attest_msg(chain_id, a)
        return bool(ML_DSA_44.verify(ml_pk, msg, bytes.fromhex(a["ml"]))) \
            and slh.verify(slh_pk, msg, bytes.fromhex(a["slh"]))
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def resolve(attestations: list, chain_id: str, trusted, threshold: int) -> dict:
    """The checkpoint a node should use: the highest (height, hash) signed by at least `threshold`
    distinct trusted operators. Raises ConflictError if trusted operators contradict each other, and
    CheckpointError if no block has enough signatures. Untrusted or invalid attestations are ignored."""
    trusted = set(trusted)
    if threshold < 1 or threshold > len(trusted):
        raise CheckpointError("threshold must be between 1 and the number of trusted operators")
    seen = {}                                      # height -> {hash -> set of signers}
    for a in attestations if isinstance(attestations, list) else []:
        if isinstance(a, dict) and isinstance(a.get("signer"), str) and a["signer"] in trusted and check_attestation(a, chain_id):
            seen.setdefault(a["height"], {}).setdefault(a["hash"], set()).add(a["signer"])
    for h, by_hash in sorted(seen.items()):
        if len(by_hash) > 1:
            who = "; ".join(f"{d[:12]}... by {', '.join(sorted(s))}" for d, s in sorted(by_hash.items()))
            raise ConflictError(f"trusted operators disagree at height {h}: {who}")
    good = [(h, d) for h, by_hash in seen.items() for d, s in by_hash.items() if len(s) >= threshold]
    if not good:
        raise CheckpointError(f"no block is signed by {threshold} trusted operators")
    h, d = max(good)
    return {"height": h, "hash": d}


def load_attestations(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data.get("attestations", []) if isinstance(data, dict) else data


def add_attestation(path: str, a: dict):
    """Append to (or create) a published checkpoint file, replacing an older statement by the same signer
    for the same height."""
    try:
        atts = load_attestations(path)
    except FileNotFoundError:
        atts = []
    atts = [x for x in atts if not (x.get("signer") == a["signer"] and x.get("height") == a["height"])] + [a]
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"attestations": atts}, f, indent=1)
