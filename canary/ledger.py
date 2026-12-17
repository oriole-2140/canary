"""Canary ledger: accounts, transactions, blocks and phases (normal / alert / rescue).

Blocks are final once they carry a commit certificate: ML-DSA precommit signatures from
validators holding more than two thirds of the active voting power (Tendermint-style BFT;
see canary/consensus.py and canary/net.py). Anyone can become a validator by bonding stake
(voting power = bond / power_unit) and leave by unbonding; unbonded stake stays slashable
for unbond_blocks before it is paid out. Double-signing is punished with an evidence
transaction that jails the validator and moves its bond, including stake still unbonding,
to the ladder vault. Set changes made in block h take effect from block h+1, and the power
moved by bonding and unbonding in one block must stay below a third of the total.

New coins: the block reward halves every `halving` blocks; a share `mine_bp` of it is paid to open
proof-of-work solutions carried in the block (canary/launch.py) and the rest to the proposer.
"""
import copy
import hashlib
import json
import os

from dilithium_py.ml_dsa import ML_DSA_44

from . import slh
from .ladder import MAIN_LADDER, TOY_LADDER
from .wallet import ADDR_PREFIX, V_HARDENED, VERSIONS, address_of

COIN = 10 ** 8                      # 1 CNRY = 10^8 base units
MAX_SUPPLY = 100_000_000 * COIN
MEMPOOL_WORK = 32                   # pending work solutions kept (4 per block over the 8-block window)
MEMPOOL_MAX = 1000                  # pending transactions kept in all
MEMPOOL_COMMIT = 256                # ... of which commitments (they cost nothing to make)
MAX_BLOCK_TXS = 500                 # transactions in one block
MAX_BLOCK_COMMITS = 16              # commitments in one block (they need no signature and no fee)
MAX_LIVE_COMMITS = 20_000           # commitments kept; the oldest is dropped to make room, so spam cannot lock others out
WORK_CACHE = 4096                   # scrypt values remembered
LADDERS = {"main": MAIN_LADDER, "toy": TOY_LADDER}
PHASES = ("normal", "alert", "rescue")
PHASE_LABEL = {"normal": "Normal", "alert": "Alert", "rescue": "Rescue"}


class TxError(Exception):
    pass


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def tx_msg(tx: dict) -> bytes:
    body = {k: v for k, v in tx.items() if k != "sig"}
    return b"canary/tx/v1|" + canon(body)


def commit_of(rung: str, proof, to: str, salt: str) -> str:
    return sha(canon({"rung": rung, "proof": proof, "to": to, "salt": salt}))


def _int(v, name):
    if not isinstance(v, int) or isinstance(v, bool):
        raise TxError(f"{name} must be an integer")
    return v


class State:
    def __init__(self):
        self.balances: dict[str, int] = {}
        self.nonces: dict[str, int] = {}
        self.commits: dict[str, int] = {}
        self.claims: dict[str, dict] = {}
        self.validators: dict[str, int] = {}   # active validator -> voting power
        self.bonds: dict[str, int] = {}        # bonded stake, slashed into the vault
        self.jailed: dict[str, int] = {}       # validator -> height jailed
        self.unbonding: list[dict] = []        # {"addr", "amount", "release"}: slashable until paid out
        self.genesis_power: dict[str, int] = {}  # first validators' unstaked power at genesis (when it fades)
        self.gpow: dict[str, int] = {}         # ... and what is left of it now; included in `validators`
        self.keys: dict[str, dict] = {}        # validator address -> public keys, learned once from a bond,
                                               # a block's proposer or a vote in a last_commit; later votes
                                               # and blocks may leave them out (an address commits to its keys)
        self.moved = [-1, 0, 0]                # [height, power moved in that block, total power at its start]
        self.pot = 0
        self.reserved = 0                      # part of the vault already promised to claims still inside their window
        self.minted = 0
        self.difficulty = 1                    # work difficulty (canary/launch.py)
        self.recent: list[str] = []            # hashes a work solution may build on, newest last
        self.used: dict[str, int] = {}         # accepted work id -> height, while its block is recent
        self.wcount = 0                        # solutions since the last retarget
        self.height = -1
        self.tip = "0" * 64

    def bal(self, a):
        return self.balances.get(a, 0)


class Chain:
    def __init__(self, genesis: dict):
        self.genesis = genesis
        self.chain_id = genesis["chain_id"]
        p = genesis.get("params", {})
        self.block_reward = p.get("block_reward", 10 * COIN)
        self.min_fee = p.get("min_fee", 10_000)
        self.pot_bp = p.get("pot_bp", 2000)
        ladder = genesis.get("ladder", "main")
        self.rungs = {r.id: r for r in LADDERS[ladder]}
        # rescue needs this many broken rescue rungs, and the alert phase must have lasted this many blocks
        self.rescue_quorum = p.get("rescue_quorum", 2)
        self.rescue_delay = p.get("rescue_delay", 4320 if ladder == "main" else 1)
        # A revealed proof is public the moment it is broadcast, so a block proposer could copy it. A claim therefore
        # stays open for this many blocks after the first valid reveal: within the window, a reveal whose commitment
        # sits in a strictly earlier block takes the payout over. A copier's commitment can only be made after the
        # proof is public, so it is always later than the finder's. 0 pays at once.
        self.claim_window = p.get("claim_window", 0)
        # staking: voting power per bonded coin, minimum bond, how long unbonded stake stays slashable
        self.power_unit = p.get("power_unit", 100 * COIN)
        self.min_bond = p.get("min_bond", self.power_unit)
        self.unbond_blocks = p.get("unbond_blocks", 20160 if ladder == "main" else 3)
        self.max_validators = p.get("max_validators", 100)
        # weak subjectivity: how long (seconds) a node may trust what it knows before it needs a checkpoint;
        # shorter than the time unbonded stake stays slashable (canary/checkpoint.py)
        self.trust_period = p.get("trust_period", 9 * 24 * 3600 if ladder == "main" else 60)
        # fair launch (canary/launch.py): halving interval, miners' share and the work puzzle
        self.halving = p.get("halving", 0)
        self.mine_bp = p.get("mine_bp", 0)
        self.work_target = p.get("work_target", 2)
        self.work_max = p.get("work_max", 4)
        self.work_window = p.get("work_window", 8)
        self.retarget = p.get("retarget", 144)
        self.work_n = p.get("work_n", 1 << 14)
        # minimum seconds between block timestamps (the issuance schedule assumes 60 on the main network)
        self.block_time = p.get("block_time", 0)
        # BFT time: each block carries the previous block's certificate, and its timestamp is the
        # power-weighted median of the times in those precommits, so no single proposer sets the clock
        self.bft_time = bool(p.get("bft_time", False))
        # blocks over which the first validators' unstaked power fades to zero (0: it never fades);
        # it never fades faster than bonded stake replaces it, so the set always keeps its genesis power
        self.genesis_fade = p.get("genesis_fade", 0)
        # scrypt results already computed (a work solution is checked once, not on every mempool pass),
        # and an optional gate the network layer sets to ration fresh checks per peer
        self.work_cache: dict[tuple, int] = {}
        self.work_gate = None
        self.last_vals: dict[str, int] = {}     # the set that certified the last block (checks its last_commit)
        self.blocks: list[dict] = []
        self.mempool: list[dict] = []
        self.state = self._genesis_state()

    # ---------- phase ----------
    def phase(self, st: State | None = None) -> str:
        """Phase for the next block. One-way: it depends only on claims and a growing height."""
        st = st or self.state
        h = st.height + 1
        lattice = [c for r, c in st.claims.items() if self.rungs[r].effect in ("alert", "rescue")]
        if not lattice:
            return "normal"
        rescue = sum(1 for r in st.claims if self.rungs[r].effect == "rescue")
        h_alert = min(c["height"] for c in lattice)
        if rescue >= self.rescue_quorum and h - h_alert >= self.rescue_delay:
            return "rescue"
        return "alert"

    def ecc_alarm(self, st: State | None = None) -> bool:
        st = st or self.state
        return any(self.rungs[r].effect == "ecc_alarm" for r in st.claims)

    # ---------- genesis ----------
    def _genesis_state(self) -> State:
        st = State()
        for a, v in self.genesis.get("alloc", {}).items():
            st.balances[a] = st.bal(a) + _int(v, "alloc")
        st.pot = _int(self.genesis.get("pot", 0), "pot")
        for v in self.genesis["validators"]:
            power = _int(v.get("power", 1), "power")
            if power <= 0 or not str(v.get("address", "")).startswith(ADDR_PREFIX):
                raise ValueError("bad validator entry")
            st.validators[v["address"]] = power
            st.bonds[v["address"]] = _int(v.get("stake", 0), "stake")
            unstaked = power - st.bonds[v["address"]] // self.power_unit
            if self.genesis_fade and unstaked > 0:
                st.genesis_power[v["address"]] = st.gpow[v["address"]] = unstaked
        st.minted = sum(st.balances.values()) + st.pot + sum(st.bonds.values())
        if st.minted > MAX_SUPPLY:
            raise ValueError("genesis allocation exceeds maximum supply")
        st.tip = sha(canon(self.genesis))
        st.difficulty = _int(self.genesis.get("params", {}).get("difficulty", 1), "difficulty")
        st.recent = [st.tip]
        return st

    def next_time(self) -> int:
        """Earliest timestamp the next block may carry. Under BFT time, after the first block, the
        timestamp the next block must carry, from the certificate this node holds for its tip."""
        if self.bft_time and self.blocks:
            return self.median_time(self.blocks[-1]["cert"], self.last_vals)
        prev = self.blocks[-1]["time"] if self.blocks else self.genesis.get("time", 0)
        return prev + self.block_time if self.block_time else 0

    @staticmethod
    def median_time(cert: dict, vals: dict) -> int:
        """Power-weighted median of the precommit times: the earliest time by which more than half of the
        certificate's power had voted. With faulty power below 1/3 it lies between two honest clocks."""
        pts = sorted((v["time"], vals.get(v["validator"], 0)) for v in cert.get("votes", []))
        total, acc = sum(w for _, w in pts), 0
        for t, w in pts:
            acc += w
            if 2 * acc > total:
                return t
        raise TxError("empty certificate")

    def reward(self, height: int) -> int:
        from .launch import reward_at
        return reward_at(height, self.block_reward, self.halving)

    def work_pay(self, height: int) -> int:
        """What one accepted work solution earns at this height."""
        return self.reward(height) * self.mine_bp // 10000 // self.work_target

    # ---------- transactions ----------
    def _apply_tx(self, st: State, tx: dict, height: int):
        if not isinstance(tx, dict) or tx.get("chain") != self.chain_id:
            raise TxError("wrong chain id")
        t = tx.get("type")
        if t == "transfer":
            self._transfer(st, tx)
        elif t == "commit":
            c = tx.get("c")
            if not isinstance(c, str) or len(c) != 64:
                raise TxError("malformed commitment")
            if c in st.commits:
                raise TxError("commitment already exists")
            n = getattr(st, "_nc", (height, 0))
            n = n[1] if n[0] == height else 0
            if n >= MAX_BLOCK_COMMITS:
                raise TxError("too many commitments in this block")
            st._nc = (height, n + 1)
            if len(st.commits) >= MAX_LIVE_COMMITS:
                del st.commits[min(st.commits, key=lambda k: (st.commits[k], k))]
            st.commits[c] = height
        elif t == "reveal":
            self._reveal(st, tx, height)
        elif t == "evidence":
            self._evidence(st, tx, height)
        elif t in ("bond", "unbond"):
            self._stake(st, tx, height)
        elif t == "work":
            self._work(st, tx, height)
        else:
            raise TxError("unknown transaction type")

    def _transfer(self, st: State, tx: dict):
        fr, to = tx.get("from"), tx.get("to")
        amount, fee = _int(tx.get("amount"), "amount"), _int(tx.get("fee"), "fee")
        if not (isinstance(to, str) and to.startswith(ADDR_PREFIX) and len(to) == len(ADDR_PREFIX) + 40):
            raise TxError("malformed recipient address")
        if amount <= 0 or fee < self.min_fee:
            raise TxError("amount or fee too small")
        if st.bal(fr) < amount + fee:
            raise TxError("insufficient balance")
        self._auth(st, tx)
        st.balances[fr] = st.bal(fr) - amount - fee
        st.balances[to] = st.bal(to) + amount
        st._fees = getattr(st, "_fees", 0) + fee

    def _auth(self, st: State, tx: dict):
        """Keys, nonce and phase-dependent signatures of a signed transaction; bumps the nonce."""
        fr, nonce = tx.get("from"), _int(tx.get("nonce"), "nonce")
        try:
            ml_pk = bytes.fromhex(tx["keys"]["ml"])
            slh_pk = bytes.fromhex(tx["keys"]["slh"])
            ver = tx["keys"].get("v", 1)
        except (AttributeError, KeyError, TypeError, ValueError):
            raise TxError("malformed keys")
        if ver not in VERSIONS or isinstance(ver, bool):
            raise TxError("unknown address version")
        if address_of(ml_pk, slh_pk, ver) != fr:
            raise TxError("keys do not match the sending address")
        if nonce != st.nonces.get(fr, 0):
            raise TxError("wrong nonce")

        msg, sig, phase = tx_msg(tx), tx.get("sig") or {}, self.phase(st)
        has_ml, has_hash = "ml" in sig, "hash" in sig
        need = {"normal": has_ml, "alert": has_ml and has_hash, "rescue": has_hash}[phase]
        if ver == V_HARDENED and phase != "rescue" and not (has_ml and has_hash):
            raise TxError("a hardened address requires both ML-DSA and hash signatures")
        if not need:
            raise TxError({"normal": "the normal phase requires an ML-DSA signature",
                           "alert": "the alert phase requires both ML-DSA and hash signatures",
                           "rescue": "the rescue phase requires a hash signature"}[phase])
        if has_ml and phase != "rescue":
            try:
                ok = ML_DSA_44.verify(ml_pk, msg, bytes.fromhex(sig["ml"]))
            except Exception:
                ok = False
            if not ok:
                raise TxError("invalid ML-DSA signature")
        if has_hash:
            try:
                hs = bytes.fromhex(sig["hash"])
            except (TypeError, ValueError):
                hs = None
            if hs is None or not slh.verify(slh_pk, msg, hs):
                raise TxError("invalid hash signature")

        st.nonces[fr] = nonce + 1

    def _work(self, st: State, tx: dict, height: int):
        from .launch import meets, work_id
        if not self.mine_bp:
            raise TxError("this chain has no mining")
        to, prev, nonce = tx.get("to"), tx.get("prev"), tx.get("nonce")
        if not (isinstance(to, str) and to.startswith(ADDR_PREFIX) and len(to) == len(ADDR_PREFIX) + 40):
            raise TxError("malformed recipient address")
        if not isinstance(nonce, int) or isinstance(nonce, bool) or not 0 <= nonce < 1 << 63:
            raise TxError("malformed nonce")
        if set(tx) != {"type", "chain", "prev", "to", "nonce"}:
            raise TxError("malformed work")
        if prev not in st.recent:                     # checked before the expensive hash
            raise TxError("work must build on a recent block")
        wid = work_id(tx)
        if wid in st.used:
            raise TxError("work already paid")
        if getattr(st, "_works", 0) >= self.work_max:
            raise TxError("block already carries the maximum number of work solutions")
        if not meets(self.work_value(prev, to, nonce), st.difficulty):
            raise TxError("work does not meet the difficulty")
        pay = min(self.work_pay(height), MAX_SUPPLY - st.minted)
        st.balances[to] = st.bal(to) + pay
        st.minted += pay
        st.used[wid] = height
        st._works = getattr(st, "_works", 0) + 1

    def work_value(self, prev: str, to: str, nonce: int) -> int:
        """The scrypt value of a solution, computed at most once while it stays in the cache."""
        from .launch import work_hash
        key = (prev, to, nonce)
        if key not in self.work_cache:
            if self.work_gate is not None and not self.work_gate():
                raise TxError("work check budget exhausted")
            if len(self.work_cache) >= WORK_CACHE:
                self.work_cache.pop(next(iter(self.work_cache)))
            self.work_cache[key] = work_hash(self.chain_id, prev, to, nonce, self.work_n)
        return self.work_cache[key]

    def _close_work(self, st: State, height: int, block_hash: str):
        """After a block: remember its hash for new work, forget old ids, retarget the difficulty."""
        st.wcount += getattr(st, "_works", 0)
        st.recent = (st.recent + [block_hash])[-self.work_window:]
        st.used = {w: h for w, h in st.used.items() if h > height - self.work_window - 1}
        if self.mine_bp and (height + 1) % self.retarget == 0:
            want = self.retarget * self.work_target
            d = st.difficulty * max(st.wcount, 1) // want
            st.difficulty = max(1, min(st.difficulty * 4, max(st.difficulty // 4, d)))
            st.wcount = 0

    # ---------- staking ----------
    def _move(self, st: State, height: int, delta: int) -> list:
        """Bound the power moved by bonding and unbonding in one block (keeps 2/3 quorums overlapping).
        Pure: returns the new `moved` record, so a refused transaction leaves nothing behind."""
        mv = list(st.moved) if st.moved[0] == height else [height, 0, self.total_power(st)]
        mv[1] += abs(delta)
        if 3 * mv[1] >= mv[2]:
            raise TxError("too much voting power changes in one block; split it over several blocks")
        return mv

    def _stake(self, st: State, tx: dict, height: int):
        fr = tx.get("from")
        amount, fee = _int(tx.get("amount"), "amount"), _int(tx.get("fee"), "fee")
        if amount <= 0 or fee < self.min_fee:
            raise TxError("amount or fee too small")
        if st.bal(fr) < fee + (amount if tx["type"] == "bond" else 0):
            raise TxError("insufficient balance")
        if fr in st.jailed:
            raise TxError("a jailed validator cannot bond or unbond")
        bond = st.bonds.get(fr, 0)
        new = bond + amount if tx["type"] == "bond" else bond - amount
        if new < 0:
            raise TxError("unbond exceeds bonded stake")
        if 0 < new < self.min_bond:
            raise TxError("bond would fall below the minimum; unbond everything instead")
        if tx["type"] == "bond" and fr not in st.validators and len(st.validators) >= self.max_validators:
            raise TxError("validator set is full")
        old_power, new_power = st.validators.get(fr, 0), new // self.power_unit + st.gpow.get(fr, 0)
        if self.total_power(st) - old_power + new_power <= 0:
            raise TxError("cannot remove the last validator")
        moved = self._move(st, height, new_power - old_power)
        self._auth(st, tx)                    # last check: it bumps the nonce, so nothing may refuse after it
        st.moved = moved
        if tx["type"] == "bond":
            st.keys[fr] = _pubkeys(tx["keys"])
        st.balances[fr] = st.bal(fr) - fee
        if tx["type"] == "bond":
            st.balances[fr] -= amount
        else:
            st.unbonding.append({"addr": fr, "amount": amount, "release": height + self.unbond_blocks})
        if new:
            st.bonds[fr] = new
        else:
            st.bonds.pop(fr, None)
        if new_power:
            st.validators[fr] = new_power
        else:
            st.validators.pop(fr, None)
        st._fees = getattr(st, "_fees", 0) + fee

    def _settle(self, st: State, height: int):
        """Pay the claims whose window has closed."""
        for rid in sorted(st.claims):
            c = st.claims[rid]
            if c.get("pending") and height >= c["final"]:
                st.pot -= c["reward"]
                st.reserved -= c["reward"]
                st.balances[c["to"]] = st.bal(c["to"]) + c["reward"]
                c["pending"] = False

    def _release(self, st: State, height: int):
        self._settle(st, height)
        keep = []
        for u in st.unbonding:
            if u["release"] <= height:
                st.balances[u["addr"]] = st.bal(u["addr"]) + u["amount"]
            else:
                keep.append(u)
        st.unbonding = keep
        self._fade(st, height)

    def genesis_target(self, st: State, height: int) -> int:
        """Unstaked genesis power allowed at `height`: a linear fade G(1 - h/F), but never below G - B,
        where B is the power bonded stake provides, so the total never drops below G while it is replaced."""
        g = sum(st.genesis_power.values())
        staked = self.total_power(st) - sum(st.gpow.values())
        fade = g * (self.genesis_fade - min(height, self.genesis_fade)) // self.genesis_fade
        return max(fade, g - staked, 0)

    def _fade(self, st: State, height: int):
        """At the start of a block, lower the first validators' unstaked power toward the target, by at
        most a sixth of the total power, and count it as power moved in this block (see _move)."""
        if not st.gpow:
            return
        cur, total = sum(st.gpow.values()), self.total_power(st)
        step = min(cur - self.genesis_target(st, height), total // 6)
        if step <= 0:
            return
        new, g = cur - step, sum(st.genesis_power.values())
        # share `new` in proportion to each one's genesis power (largest remainder, ties by address)
        share = {a: p * new // g for a, p in st.genesis_power.items()}
        rest = sorted(st.genesis_power, key=lambda a: (-(st.genesis_power[a] * new % g), a))
        for a in rest[:new - sum(share.values())]:
            share[a] += 1
        for a, p in share.items():
            power = st.validators.get(a, 0) - st.gpow.get(a, 0) + p
            if power:
                st.validators[a] = power
            else:
                st.validators.pop(a, None)
            if p:
                st.gpow[a] = p
            else:
                st.gpow.pop(a, None)
        st.moved = [height, step, total]

    def _reveal(self, st: State, tx: dict, height: int):
        rung = self.rungs.get(tx.get("rung"))
        if rung is None:
            raise TxError("unknown ladder rung")
        held = st.claims.get(rung.id)
        if held is not None and not held.get("pending"):
            raise TxError("rung already broken")
        to, salt, proof = tx.get("to"), tx.get("salt"), tx.get("proof")
        if not (isinstance(to, str) and to.startswith(ADDR_PREFIX)) or not isinstance(salt, str):
            raise TxError("malformed reveal")
        c = commit_of(rung.id, proof, to, salt)
        h = st.commits.get(c)
        if h is None or h >= height:
            raise TxError("a commitment in an earlier block is required")
        if held is not None and h >= held["commit"]:
            raise TxError("rung already broken")             # an open claim yields only to an earlier commitment
        if not rung.check(self.chain_id, proof):
            raise TxError("invalid proof")
        del st.commits[c]
        if held is not None:
            held["to"], held["commit"] = to, h
            return
        reward = (st.pot - st.reserved) * rung.share_bp // 10000
        claim = {"to": to, "height": height, "reward": reward, "commit": h}
        if self.claim_window:
            claim["pending"], claim["final"] = True, height + self.claim_window
            st.reserved += reward
        else:
            st.pot -= reward
            st.balances[to] = st.bal(to) + reward
        st.claims[rung.id] = claim

    # ---------- validators and votes ----------
    @staticmethod
    def total_power(st: State) -> int:
        return sum(st.validators.values())

    def proposer_for(self, height: int, rnd: int, st: State | None = None) -> str:
        """Round proposer: a stake-weighted draw seeded by the previous block hash, height and round."""
        st = st or self.state
        vals = sorted(st.validators.items())
        x = int(sha(canon([st.tip, height, rnd])), 16) % self.total_power(st)
        for a, w in vals:
            if x < w:
                return a
            x -= w
        raise AssertionError("unreachable")

    def check_vote(self, st: State, v: dict) -> str:
        """Verify one signed vote; returns the validator address."""
        try:
            who = v["validator"]
            keys = v.get("keys") or (st.keys.get(who) if st is not None else None)
            if keys is None:
                raise TxError("unknown validator keys: the vote must carry them")
            ml_pk, slh_pk = bytes.fromhex(keys["ml"]), bytes.fromhex(keys["slh"])
            ok_addr = address_of(ml_pk, slh_pk, keys.get("v", 1)) == who
            t = v.get("time")
            if t is not None and (not isinstance(t, int) or isinstance(t, bool)):
                raise TypeError
            msg = vote_msg(self.chain_id, v["kind"], v["height"], v["round"], v["hash"], t)
            ok_sig = ok_addr and ML_DSA_44.verify(ml_pk, msg, bytes.fromhex(v["sig"]))
        except (KeyError, TypeError, ValueError, AttributeError):
            raise TxError("malformed vote")
        if v["kind"] not in ("prevote", "precommit"):
            raise TxError("malformed vote")
        if not ok_sig:
            raise TxError("invalid vote signature")
        return who

    def check_cert(self, st: State, b: dict):
        """A block is final when >2/3 of active power precommitted its hash in one round."""
        self._check_cert(st.validators, b.get("cert"), b["height"], b["hash"], st)

    def _check_cert(self, vals: dict, cert, height: int, block_hash: str, st: State | None = None):
        cert = cert if isinstance(cert, dict) else {}
        rnd, power, seen = cert.get("round"), 0, set()
        if not isinstance(rnd, int) or isinstance(rnd, bool) or rnd < 0:
            raise TxError("missing commit certificate")
        votes = cert.get("votes", [])
        if not isinstance(votes, list):
            raise TxError("malformed commit certificate")
        for v in votes:
            if not isinstance(v, dict) or (v.get("kind"), v.get("height"), v.get("round"), v.get("hash")) != \
                    ("precommit", height, rnd, block_hash):
                raise TxError("certificate vote for another block")
            if self.bft_time and not isinstance(v.get("time"), int):
                raise TxError("certificate vote without a time")
            who = self.check_vote(st or self.state, v)
            if who in seen or who not in vals:
                raise TxError("duplicate or inactive voter in certificate")
            seen.add(who)
            power += vals[who]
        if 3 * power <= 2 * sum(vals.values()):
            raise TxError("commit certificate below two thirds of voting power")

    def _evidence(self, st: State, tx: dict, height: int):
        a, b = tx.get("a"), tx.get("b")
        if not (isinstance(a, dict) and isinstance(b, dict)):
            raise TxError("malformed evidence")
        wa, wb = self.check_vote(st, a), self.check_vote(st, b)
        same = all(a.get(k) == b.get(k) for k in ("kind", "height", "round"))
        if wa != wb or not same or a.get("hash") == b.get("hash"):
            raise TxError("votes do not conflict")
        if wa in st.jailed:
            raise TxError("validator already jailed")
        if not isinstance(a.get("height"), int) or a["height"] < height - self.unbond_blocks:
            raise TxError("evidence too old")
        pending = [u for u in st.unbonding if u["addr"] == wa]
        if wa not in st.validators and not pending:
            raise TxError("nothing left to slash")
        if wa in st.validators and len(st.validators) == 1:
            raise TxError("cannot jail the last validator")
        st.validators.pop(wa, None)
        st.gpow.pop(wa, None)
        st.genesis_power.pop(wa, None)
        st.jailed[wa] = height
        st.pot += st.bonds.pop(wa, 0) + sum(u["amount"] for u in pending)
        st.unbonding = [u for u in st.unbonding if u["addr"] != wa]

    def add_tx(self, tx: dict):
        """Pre-validate against the next block before adding to the mempool."""
        if len(self.mempool) >= MEMPOOL_MAX:
            raise TxError("the mempool is full")
        if tx in self.mempool:
            raise TxError("already pending")
        kind = tx.get("type") if isinstance(tx, dict) else None
        if kind == "work" and sum(t.get("type") == "work" for t in self.mempool) >= MEMPOOL_WORK:
            raise TxError("enough work is already pending")
        if kind == "commit":                          # cheap: no state copy, no replay of the pool
            c = tx.get("c")
            if tx.get("chain") != self.chain_id or not isinstance(c, str) or len(c) != 64:
                raise TxError("malformed commitment")
            if c in self.state.commits or any(t.get("c") == c for t in self.mempool):
                raise TxError("commitment already exists")
            if sum(t.get("type") == "commit" for t in self.mempool) >= MEMPOOL_COMMIT:
                raise TxError("enough commitments are already pending")
            self.mempool.append(tx)
            return
        st = copy.deepcopy(self.state)
        self._release(st, st.height + 1)
        for t in self.mempool:
            try:
                self._apply_tx(st, t, st.height + 1)
            except TxError:
                pass
        self._apply_tx(st, tx, self.state.height + 1)
        self.mempool.append(tx)

    # ---------- blocks ----------
    @staticmethod
    def _header(b: dict) -> dict:
        keys = ("chain", "height", "prev", "time", "proposer", "txs_root") + (("lc_root",) if "lc_root" in b else ())
        return {k: b[k] for k in keys}

    def make_block(self, proposer, time_: int, extra: list | None = None) -> dict:
        st = copy.deepcopy(self.state)
        height, txs = st.height + 1, []
        self._release(st, height)
        for tx in list(extra or []) + self.mempool:
            if len(txs) >= MAX_BLOCK_TXS:
                break
            try:
                self._apply_tx(st, tx, height)
                txs.append(tx)
            except TxError:
                pass
        b = {"chain": self.chain_id, "height": height, "prev": self.state.tip, "time": time_,
             "proposer": proposer.address, "txs_root": sha(canon(txs)), "txs": txs}
        if proposer.address not in self.state.keys:
            b["proposer_keys"] = proposer.keys()
        if self.bft_time and self.blocks:          # the time comes from the previous block's precommits
            lc = self.blocks[-1]["cert"]
            b["last_commit"], b["lc_root"], b["time"] = lc, sha(canon(lc)), self.next_time()
        b["hash"] = sha(canon(self._header(b)))
        b["sig"] = proposer.sign_ml(bytes.fromhex(b["hash"]))
        return b

    def execute(self, b: dict) -> State:
        """Check a proposed block and return the state after it, without committing (no certificate needed)."""
        st = copy.deepcopy(self.state)
        if b.get("chain") != self.chain_id or b.get("height") != st.height + 1 or b.get("prev") != st.tip:
            raise TxError("block does not extend the chain")
        if not isinstance(b.get("txs"), list) or len(b["txs"]) > MAX_BLOCK_TXS:
            raise TxError("too many transactions in the block")
        if b.get("proposer") not in st.validators:
            raise TxError("not a validator")
        keys = b.get("proposer_keys") or st.keys.get(b["proposer"]) or {}
        ml_pk = bytes.fromhex(keys.get("ml", ""))
        if address_of(ml_pk, bytes.fromhex(keys.get("slh", "")), keys.get("v", 1)) != b["proposer"]:
            raise TxError("validator keys do not match")
        st.keys[b["proposer"]] = _pubkeys(keys)
        if b.get("txs_root") != sha(canon(b.get("txs", []))) or b.get("hash") != sha(canon(self._header(b))):
            raise TxError("block hash mismatch")
        if not ML_DSA_44.verify(ml_pk, bytes.fromhex(b["hash"]), bytes.fromhex(b.get("sig", ""))):
            raise TxError("invalid block signature")
        if self.bft_time and self.blocks:
            lc = b.get("last_commit")
            if b.get("lc_root") != sha(canon(lc)):
                raise TxError("block hash mismatch")
            self._check_cert(self.last_vals, lc, st.height, st.tip, self.state)
            for v in lc["votes"]:
                if v.get("keys"):
                    st.keys.setdefault(v["validator"], _pubkeys(v["keys"]))
            if b.get("time") != self.median_time(lc, self.last_vals):
                raise TxError("block time is not the median of the last commit")
            if b["time"] < self.blocks[-1]["time"] + self.block_time:
                raise TxError("block time too early")
        elif not isinstance(b.get("time"), int) or b["time"] < self.next_time():
            raise TxError("block time too early")
        st._fees, st._works = 0, 0
        self._release(st, b["height"])
        for tx in b["txs"]:
            self._apply_tx(st, tx, b["height"])
        fees = st._fees
        self._close_work(st, b["height"], b["hash"])
        del st._fees, st._works
        st.__dict__.pop("_nc", None)
        to_pot = fees * self.pot_bp // 10000
        r = self.reward(b["height"])
        mint = min(r - r * self.mine_bp // 10000, MAX_SUPPLY - st.minted)
        st.pot += to_pot
        st.balances[b["proposer"]] = st.bal(b["proposer"]) + fees - to_pot + mint
        st.minted += mint
        st.height, st.tip = b["height"], b["hash"]
        return st

    def apply_block(self, b: dict):
        st = self.execute(b)
        self.check_cert(self.state, b)
        self.last_vals = dict(self.state.validators)
        self.state = st
        self.blocks.append(b)
        if self.bft_time and len(self.blocks) > 1:     # the new block's last_commit certifies the one before
            self.blocks[-2].pop("cert", None)
        applied = {id(t) for t in b["txs"]}
        self.mempool = [t for t in self.mempool if id(t) not in applied and t not in b["txs"]
                        and not (t.get("type") == "work" and t.get("prev") not in st.recent)]

    def produce(self, proposer, time_: int, signers=None) -> dict:
        """Single-process shortcut: build a block and certify it with the given signers' precommits."""
        b = self.make_block(proposer, time_)
        t = max(time_, b["time"] + self.block_time) if self.bft_time else None
        certify(self.chain_id, b, signers or [proposer], t=t, known=self.state.keys)
        self.apply_block(b)
        return b

    # ---------- persistence ----------
    def save(self, path: str):
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"genesis": self.genesis, "blocks": [self.block_with_cert(i) for i in range(len(self.blocks))]}, f)

    @classmethod
    def load(cls, path: str):
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        c = cls(d["genesis"])
        for b in d["blocks"]:
            c.apply_block(b)
        return c

    def block_with_cert(self, i: int) -> dict:
        """Stored block i with its certificate: kept on the tip, otherwise the next block's last_commit."""
        b = self.blocks[i]
        if "cert" in b or i + 1 >= len(self.blocks):
            return b
        return dict(b, cert=self.blocks[i + 1]["last_commit"])

    # a node's block log: the genesis on the first line, then one committed block per line, only ever
    # appended to, so saving a block costs one line instead of rewriting the whole chain
    def append_log(self, path: str, written: int) -> int:
        """Write the blocks after the first `written` (all of them, with the genesis, if 0); returns the count."""
        line = lambda b: json.dumps({k: v for k, v in b.items() if k != "cert"} if self.bft_time else b) + "\n"  # noqa: E731
        if written == 0 or not os.path.exists(path):
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(json.dumps(self.genesis) + "\n")
                for b in self.blocks:
                    f.write(line(b))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        elif written < len(self.blocks):
            with open(path, "a", encoding="utf-8") as f:
                for b in self.blocks[written:]:
                    f.write(line(b))
                f.flush()
                os.fsync(f.fileno())
        if self.bft_time and self.blocks:   # under BFT time a block's certificate is the next block's
            tip = self.blocks[-1]           # last_commit; only the tip's is kept, in a small side file
            tmp = path + ".tip.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"height": tip["height"], "hash": tip["hash"], "cert": tip["cert"]}, f)
            os.replace(tmp, path + ".tip")
        return len(self.blocks)

    @classmethod
    def load_log(cls, path: str):
        """Replay a block log. A last line cut short by a crash is ignored (the block is fetched again)."""
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")
        c = cls(json.loads(lines[0]))
        blocks = []
        for i, line in enumerate(lines[1:], 1):
            if not line:
                continue
            try:
                blocks.append(json.loads(line))
            except ValueError:
                if i >= len(lines) - 2:          # only the final line may be torn
                    c.log_torn = True             # rewrite the log at the next save
                    break
                raise
        tip = None
        if os.path.exists(path + ".tip"):
            with open(path + ".tip", encoding="utf-8") as f:
                tip = json.load(f)
        for i, b in enumerate(blocks):
            if "cert" not in b:
                if i + 1 < len(blocks):
                    b["cert"] = blocks[i + 1]["last_commit"]
                elif tip and tip.get("hash") == b.get("hash"):
                    b["cert"] = tip["cert"]
                else:                             # the tip's certificate was not saved: fetch it again
                    c.log_torn = True
                    break
            c.apply_block(b)
        return c

    # ---------- summary (for the site) ----------
    def snapshot(self, recent: int = 8) -> dict:
        st = self.state
        ladder = []
        for r in self.rungs.values():
            pub = r.public(self.chain_id)
            pub["claimed"] = st.claims.get(r.id)
            ladder.append(pub)
        return {
            "chain_id": self.chain_id, "height": st.height, "tip": st.tip,
            "phase": self.phase(), "ecc_alarm": self.ecc_alarm(),
            "pot": st.pot, "minted": st.minted, "max_supply": MAX_SUPPLY, "coin": COIN,
            "difficulty": st.difficulty, "reward": self.reward(st.height + 1), "mine_bp": self.mine_bp,
            "validators": len(st.validators), "bonded": sum(st.bonds.values()),
            "genesis_power": sum(st.gpow.values()), "total_power": self.total_power(st),
            "accounts": len([a for a, v in st.balances.items() if v > 0]),
            "ladder": ladder,
            "blocks": [{"height": b["height"], "hash": b["hash"], "time": b["time"], "txs": len(b["txs"]),
                        "types": sorted({t["type"] for t in b["txs"]})} for b in self.blocks[-recent:]][::-1],
        }


# ---------- votes ----------
def vote_msg(chain_id: str, kind: str, height: int, rnd: int, block_hash, t: int | None = None) -> bytes:
    """A vote with a time (BFT-time precommits) signs it too, under a separate domain tag."""
    if t is None:
        return b"canary/vote/v1|" + canon([chain_id, kind, height, rnd, block_hash])
    return b"canary/vote/v2|" + canon([chain_id, kind, height, rnd, block_hash, t])


def make_vote(chain_id: str, wallet, kind: str, height: int, rnd: int, block_hash, t: int | None = None,
              with_keys: bool = True) -> dict:
    """block_hash None is a nil vote; t is the voter's clock, carried by precommits under BFT time.
    A validator whose keys the chain has registered may leave them out (with_keys=False)."""
    v = {"kind": kind, "height": height, "round": rnd, "hash": block_hash, "validator": wallet.address,
         "sig": wallet.sign_ml(vote_msg(chain_id, kind, height, rnd, block_hash, t))}
    if with_keys:
        v["keys"] = wallet.keys()
    if t is not None:
        v["time"] = t
    return v


def certify(chain_id: str, b: dict, signers, rnd: int = 0, t: int | None = None, known=()) -> dict:
    """Precommits from `signers`; those whose keys are in `known` (the chain's registry) leave them out."""
    b["cert"] = {"round": rnd, "votes": [make_vote(chain_id, w, "precommit", b["height"], rnd, b["hash"], t,
                                                   with_keys=w.address not in known) for w in signers]}
    return b


def _pubkeys(keys: dict) -> dict:
    """The public-key fields of a verified key set, as stored in the registry."""
    return {k: keys[k] for k in ("ml", "slh", "v") if k in keys}


def validator_entry(wallet, power: int = 1, stake: int = 0) -> dict:
    return {"address": wallet.address, "power": power, "stake": stake}


# ---------- transaction builders ----------
def make_transfer(chain_id: str, wallet, to: str, amount: int, fee: int, nonce: int, mode: str = "ml") -> dict:
    """mode: 'ml' (normal), 'both' (alert), 'hash' (rescue)"""
    tx = {"type": "transfer", "chain": chain_id, "from": wallet.address, "to": to,
          "amount": amount, "fee": fee, "nonce": nonce, "keys": wallet.keys()}
    msg, sig = tx_msg(tx), {}
    if mode in ("ml", "both"):
        sig["ml"] = wallet.sign_ml(msg)
    if mode in ("hash", "both"):
        sig["hash"] = wallet.sign_hash(msg)
    tx["sig"] = sig
    return tx


def make_stake(chain_id: str, wallet, kind: str, amount: int, fee: int, nonce: int, mode: str = "ml") -> dict:
    """kind 'bond' locks `amount` from the balance as stake; 'unbond' starts paying it back."""
    assert kind in ("bond", "unbond")
    tx = {"type": kind, "chain": chain_id, "from": wallet.address, "amount": amount, "fee": fee,
          "nonce": nonce, "keys": wallet.keys()}
    msg, sig = tx_msg(tx), {}
    if mode in ("ml", "both"):
        sig["ml"] = wallet.sign_ml(msg)
    if mode in ("hash", "both"):
        sig["hash"] = wallet.sign_hash(msg)
    tx["sig"] = sig
    return tx


def make_claim(chain_id: str, rung: str, proof, to: str, salt: str) -> tuple[dict, dict]:
    """Two transactions claiming a broken rung: commit first, then reveal in a later block."""
    commit = {"type": "commit", "chain": chain_id, "c": commit_of(rung, proof, to, salt)}
    reveal = {"type": "reveal", "chain": chain_id, "rung": rung, "proof": proof, "to": to, "salt": salt}
    return commit, reveal


def mode_for(phase: str, wallet=None) -> str:
    if phase != "rescue" and getattr(wallet, "hardened", False):
        return "both"
    return {"normal": "ml", "alert": "both", "rescue": "hash"}[phase]
