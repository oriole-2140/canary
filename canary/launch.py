"""Fair launch: open mining for distribution, BFT validators for security.

Bitcoin was distributed by anyone who ran the software from block 0, with no sale and no hidden
allocation. Canary keeps its BFT finality (a small proof-of-work chain is cheap to attack with
rented hash power) but hands out most new coins through open, memory-hard work:

- A `work` transaction names a recent block hash (`prev`, one of the last `work_window`), a
  recipient and a nonce. It is valid when scrypt(chain, prev, to, nonce) falls below
  2^256 / difficulty. It needs no signature: the hash covers the recipient, so a copied solution
  pays the same address, and a solution is accepted once.
- Each accepted solution is paid a fixed amount, R(h) * mine_bp / 10000 / work_target, so a
  proposer gains nothing by leaving other miners' work out. At most `work_max` per block.
- Every `retarget` blocks the difficulty moves toward `work_target` solutions per block, by at
  most a factor of four.
- R(h) = block_reward / 2^floor(h / halving). The proposer keeps the rest of R(h) plus fees.
  Coins nobody mined are never minted.

scrypt (N = 2^14, r = 8: 16 MiB per try on main) favours ordinary CPUs over GPU and ASIC farms in
the first years. A hash function loses only a square root to Grover's algorithm, so the puzzle
does not depend on the cryptography the ladder is watching.

`launch_genesis` builds a genesis with no premine: only the ladder vault and the published
initial validators (voting power 10 each, no stake). Its `anchor` field holds a public value (for example a
Bitcoin block hash) from the announced launch day, which proves the genesis was not made earlier.
"""
import hashlib

from .ledger import COIN, MAX_SUPPLY, canon, sha

WORK_SALT = b"canary/work/v1"
TWO256 = 1 << 256

# main-net parameters: 60-second blocks, halving every four years (Section 10 of the whitepaper)
BLOCKS_PER_HALVING = 2_103_840
MAIN_PARAMS = {
    "block_reward": 475 * MAX_SUPPLY // 1000 // BLOCKS_PER_HALVING,   # 2RB = 95% of supply over all halvings
    "halving": BLOCKS_PER_HALVING,
    "mine_bp": 8000,                          # 80% to miners, 20% to the proposing validator
    "work_target": 2, "work_max": 4, "work_window": 8, "retarget": 144,
    "work_n": 1 << 14, "difficulty": 1 << 10, "block_time": 60,
    "bft_time": True,                         # block time = weighted median of the precommit times
    "genesis_fade": 525_600,                  # first validators' unstaked power fades over one year
    "claim_window": 1440,                     # a ladder claim stays open for a day: an earlier commitment takes it over
}
# public testnet: the main rules and ladder on a shorter clock, so that staking, unbonding and the fade of
# genesis power can be watched within weeks. The trust period stays below the unbonding time (checkpoint.py).
TESTNET_PARAMS = dict(MAIN_PARAMS, unbond_blocks=1440, trust_period=16 * 3600, genesis_fade=10_080,
                      rescue_delay=60, claim_window=60)
NETWORKS = {"main": ("canary-1", MAIN_PARAMS), "testnet": ("canary-testnet-1", TESTNET_PARAMS)}
TOY_PARAMS = {"block_reward": 10 * COIN, "halving": 64, "mine_bp": 8000, "work_target": 2, "work_max": 4,
              "work_window": 8, "retarget": 4, "work_n": 16, "difficulty": 4, "genesis_fade": 16}
# voting power of each first validator. A bond may move less than a third of the total power per block,
# so one validator of power 1 could never be joined; with 10, newcomers of power 1-3 can bond at once.
GENESIS_POWER = 10
VAULT_SHARE = MAX_SUPPLY // 20                # 5% of supply, paid only for broken rungs


def work_hash(chain_id: str, prev: str, to: str, nonce: int, n: int) -> int:
    pw = canon([chain_id, prev, to, nonce])
    return int.from_bytes(hashlib.scrypt(pw, salt=WORK_SALT, n=n, r=8, p=1, maxmem=64 << 20, dklen=32), "big")


def meets(h: int, difficulty: int) -> bool:
    return h * difficulty < TWO256


def work_id(tx: dict) -> str:
    return sha(canon([tx.get("chain"), tx.get("prev"), tx.get("to"), tx.get("nonce")]))


def make_work(chain_id: str, prev: str, to: str, nonce: int) -> dict:
    return {"type": "work", "chain": chain_id, "prev": prev, "to": to, "nonce": nonce}


def solve(chain_id: str, prev: str, to: str, difficulty: int, n: int, start: int = 0, tries: int = 1 << 20):
    """Search nonces start, start+1, ...; returns a work transaction or None after `tries`."""
    for nonce in range(start, start + tries):
        if meets(work_hash(chain_id, prev, to, nonce, n), difficulty):
            return make_work(chain_id, prev, to, nonce)
    return None


def reward_at(height: int, block_reward: int, halving: int) -> int:
    if not halving:
        return block_reward
    k = height // halving
    return block_reward >> k if k < 64 else 0


def launch_genesis(chain_id: str, validators: list[str], time_: int, anchor: str, ladder: str = "main",
                   params: dict | None = None, power: int = GENESIS_POWER, network: str = "main") -> dict:
    """A genesis with nothing allocated except the ladder vault: every other coin is mined or earned.
    `validators` are the published addresses that run the first blocks (voting power `power`, no stake).
    The first block may not be stamped before `time_` + block_time: nodes started early wait for it."""
    p = dict(NETWORKS[network][1] if ladder == "main" else TOY_PARAMS)
    p.setdefault("bft_time", True)
    p.update(params or {})
    return {"chain_id": chain_id, "time": time_, "ladder": ladder, "anchor": anchor, "params": p,
            "pot": VAULT_SHARE, "alloc": {},
            "validators": [{"address": a, "power": power, "stake": 0} for a in validators]}


def schedule(params: dict, years: int = 24, block_seconds: int = 60) -> list[dict]:
    """Supply issued by the end of each four-year era if every block is mined at target."""
    r, out, total = params["block_reward"], [], VAULT_SHARE
    per_era = params["halving"]
    for era in range(years // 4):
        total = min(MAX_SUPPLY, total + (r >> era) * per_era)
        out.append({"year": 4 * (era + 1), "reward": (r >> era) / COIN, "supply": total / COIN,
                    "share": total / MAX_SUPPLY})
    return out


def mine_loop(host: str, port: int, to: str, chain_id: str, count: int = 0, batch: int = 64, log=print):
    """Ask a node for its newest block and difficulty, search `batch` nonces, send any solution, repeat.
    Runs until `count` solutions have been sent (0: forever)."""
    import asyncio
    import os
    import time

    from .net import request
    from .p2p import HandshakeError

    found, nonce, fails = 0, int.from_bytes(os.urandom(6), "big"), 0
    loop = asyncio.new_event_loop()          # one loop for the whole run: a new one per request can fail on a busy machine
    call = lambda m: loop.run_until_complete(request(port, m, host=host, chain_id=chain_id))   # noqa: E731
    try:
        while not count or found < count:
            try:
                info = call({"type": "query"})
                if not info or not info.get("mine_bp"):
                    raise SystemExit("this node's chain has no mining")
                tx = solve(chain_id, info["recent"][-1], to, info["difficulty"], info["work_n"], nonce, batch)
                nonce += batch
                if tx:
                    call({"type": "tx", "tx": tx})
                    found += 1
                    log(f"solution {found} on {tx['prev'][:12]}... (difficulty {info['difficulty']}, nonce {tx['nonce']})")
                fails = 0
            except (OSError, asyncio.TimeoutError, HandshakeError) as e:     # the node is busy, restarting or briefly unreachable
                fails += 1
                if fails >= 30:
                    raise SystemExit(f"giving up: no answer from {host}:{port} ({e.__class__.__name__})")
                log(f"no answer from the node ({e.__class__.__name__}); retrying")
                time.sleep(min(2.0 * fails, 20.0))
    finally:
        loop.close()
