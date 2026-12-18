"""Networked validator node: Tendermint consensus over TCP gossip.

Each validator runs one node (one OS process, or one asyncio task in tests). Nodes connect to
every peer they know, flood every new message to all connections, and drop messages they have
seen before. Every connection is authenticated and encrypted (canary/p2p.py): an ML-KEM-768
handshake signed with each side's ML-DSA address key, then one encrypted frame per message.
Each link has a rate limit; a peer that floods or sends forged or malformed frames is
disconnected and its address banned for a while. Messages are JSON:

  tx        {"tx"}                                       a signed transaction
  proposal  {"height","round","pol_round","block","validator","keys","sig"}
  vote      {"vote"}                                     a signed prevote or precommit
  commit    {"block"}                                    a block with its commit certificate
  status    {"height","tip","listen"}                    sent on connect; a node behind asks for blocks
  get_peers {}  /  peers {"addrs"}                       peer exchange: up to 32 "host:port" addresses
  get_blocks{"from"}  /  blocks {"blocks"}               catch-up
  query     {}  -> info reply with height, phase and balances   (for clients and scripts)

Consensus follows Buchman, Kwon and Milosevic, "The latest gossip on BFT consensus" (2018):
rounds of propose / prevote / precommit with locking (locked value, locked round) and the
"valid value" carried into later rounds, and three timeouts that grow with the round number.
Proposals are signed by the round proposer over (height, round, block hash, pol_round), so a
block cannot be replayed as somebody else's proposal. Votes and blocks are checked by the
ledger exactly as in a single process. A node that sees two conflicting votes from one
validator keeps them as evidence and puts an evidence transaction in its next proposal.

A node whose knowledge is older than the chain's trust period (a new node, or one restarted
from a chain saved long ago) is "stale": it takes part in nothing until it is given a checkpoint,
then downloads blocks, checks that they link to the checkpoint hash and only then applies them
(canary/checkpoint.py). This blocks long-range attacks by validators whose stake was paid out.

Peer discovery. A node starts from one or more seed addresses and keeps an address book. Every
link reports the port its owner listens on; a node asks its peers for addresses and dials new ones
until it has TARGET_OUT outgoing links. It passes on only addresses it has itself reached and
authenticated, so a peer cannot get unverified addresses relayed through honest nodes, and the book,
each reply and the incoming links from one host are capped. A seed is only a starting point: the
handshake still checks who is at the other end.

Eclipse resistance. An attacker who controls many IP addresses could fill a node's address book and
links so that it only hears the attacker. Addresses are grouped by network (/16 for IPv4, /32 for
IPv6): a node makes at most OUT_PER_GROUP outgoing links into one group, an address it has not
reached can only displace another unreached address of its own group once that group holds
BOOK_PER_GROUP entries, and the two longest-lived outgoing peers are saved as anchors and dialled
first after a restart. Outgoing links are chosen by the node itself, so an attacker would need
addresses in many networks, not just many addresses.

The book has two tables, as in Bitcoin's address manager. "New" holds addresses we were told about:
one source network may fill at most NEW_PER_SOURCE of it, and a new address from a full source only
displaces that source's own. "Tried" holds addresses we reached ourselves, at most TRIED_PER_GROUP per
network group; a newcomer there demotes the group's least recently reached entry back to "new". After
the anchors, each outgoing slot is drawn from tried or new with equal odds, so neither a flood of
rumours nor a few cooperative attacker hosts decide where the node connects. When incoming slots are
full, a new connection evicts an existing one instead of being refused, but never one of the
PROTECT_OLDEST longest-connected peers or the PROTECT_USEFUL that most recently gave us a new block or
transaction; the victim is the youngest link of the network group holding the most incoming links.
"""
import asyncio
import copy
import errno
import functools
import hashlib
import json
import os
import random
import time

from dilithium_py.ml_dsa import ML_DSA_44

from .checkpoint import block_at, links_to
from .launch import TOY_PARAMS as TOY_MINING
from .ledger import COIN, Chain, TxError, canon, make_vote, sha, validator_entry
from .p2p import Bucket, FrameError, HandshakeError, handshake
from .wallet import Wallet, address_of

MAX_LINE = 8 * 1024 * 1024
PROPOSE, PREVOTE, PRECOMMIT = 0, 1, 2
RATE, BURST = 200.0, 400.0         # messages per second per link
BAN_SCORE, BAN_SECONDS = 100, 60.0
KNOWN = {"query", "status", "get_blocks", "blocks", "tx", "commit", "proposal", "vote", "get_peers", "peers"}
TARGET_OUT = 8                     # outgoing links a node tries to keep
HANDSHAKE_LINE = 64 * 1024          # a handshake line is a few KB; the big line limit applies only after it
MAX_PENDING = 32                    # incoming connections still shaking hands, beyond MAX_IN
QUERY_ADDRS = 50                  # most addresses one query may ask about
MAX_IN, MAX_PER_HOST = 64, 16      # incoming links in total, and from one IP address
BOOK_MAX, PEERS_MAX = 1000, 32     # address-book size; addresses in one peers reply
SEED_RETRY, DROP_AFTER = 30.0, 5   # longest wait between tries of a seed; failures before forgetting an address
OUT_PER_GROUP, BOOK_PER_GROUP = 2, 64   # outgoing links into one network group; unreached addresses per group
NEW_PER_SOURCE, TRIED_PER_GROUP = 32, 8  # "new" entries one source network may add; "tried" entries per group
PROTECT_OLDEST, PROTECT_USEFUL = 8, 4   # incoming links never evicted: longest connected, most recently useful
ANCHORS = 2                        # long-lived outgoing peers remembered across restarts
MAX_DRIFT = 15                         # seconds a proposal's timestamp may run ahead of our clock
WORK_RATE, WORK_BURST = 2.0, 16.0       # fresh scrypt checks per second (and burst) per remote IP
BAD_WORK = 25                          # score for a solution that fails even a quarter of the difficulty
SEEN_MAX = 50_000                      # message ids remembered (oldest forgotten first)
FUTURE_VOTES, FUTURE_PROPOSALS = 512, 8   # unverified messages kept for the next height
BAD_MSG = 10                           # score for a vote or proposal that fails verification
ASKED_MAX = 256
REGOSSIP = 3.0                         # seconds without a new height before our proposals and votes are re-sent


class Seen:
    """A set of message ids that forgets the oldest once it is full."""

    def __init__(self, cap=SEEN_MAX):
        self.cap, self.d = cap, {}

    def add(self, x):
        self.d.pop(x, None)
        self.d[x] = None
        if len(self.d) > self.cap:
            del self.d[next(iter(self.d))]

    def discard(self, x):
        self.d.pop(x, None)

    def __contains__(self, x):
        return x in self.d

    def __len__(self):
        return len(self.d)


@functools.lru_cache(maxsize=8192)
def addr_group(a: str) -> str:
    """The network an address belongs to: /16 for IPv4, /32 for IPv6. On one machine (loopback) every
    address is its own group, so a local test network is not limited."""
    import ipaddress
    h, _, _ = a.rpartition(":")
    ip = ipaddress.ip_address(h)
    if ip.is_loopback:
        return a
    if ip.version == 4:
        return "v4:" + ".".join(h.split(".")[:2])
    return "v6:" + ip.exploded[:9]


def _is_local(h) -> bool | None:
    """True for loopback, private, link-local and other non-public addresses; False for public ones; None if not an IP."""
    import ipaddress
    try:
        return not ipaddress.ip_address(h).is_global
    except (ValueError, TypeError):
        return None


def norm_addr(a, host="127.0.0.1") -> str | None:
    """'host:port' for an int port, a 'host:port' string with an IP literal host, else None."""
    import ipaddress
    if isinstance(a, int) and not isinstance(a, bool):
        a = f"{host}:{a}"
    if not isinstance(a, str) or len(a) > 64:
        return None
    h, _, p = a.rpartition(":")
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return None
    if not p.isdigit() or not 0 < int(p) < 65536:
        return None
    return f"{h}:{int(p)}"


def resolve_seed(a: str) -> str | None:
    """An operator-given seed may be a DNS name ('seed1.example.org:26656'): look it up once, at start.
    Addresses learned from peers stay IP-only (norm_addr), so nobody can make us resolve names."""
    import socket
    if not isinstance(a, str):
        return None
    h, _, p = a.rpartition(":")
    if not h or not p.isdigit():
        return None
    try:
        infos = socket.getaddrinfo(h, int(p), type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None
    ips = sorted({i[4][0] for i in infos}, key=lambda ip: (":" in ip, ip))   # prefer IPv4
    return norm_addr(f"{ips[0]}:{p}") if ips else None


def proposal_msg(chain_id, height, rnd, block_hash, pol_round) -> bytes:
    return b"canary/proposal/v1|" + canon([chain_id, height, rnd, block_hash, pol_round])


def msg_id(m: dict) -> str:
    return hashlib.sha256(canon(m)).hexdigest()


# ---------- a local multi-validator network ----------
def devnet_wallet(i: int) -> Wallet:
    """Deterministic validator keys for a local test network. Not for real funds."""
    return Wallet(f"canary-net-validator-{i}".encode().ljust(32, b"\0"), f"v{i}")


def devnet_user(name: str) -> Wallet:
    return Wallet(f"canary-net-user-{name}".encode().ljust(32, b"\0"), name)


def devnet_genesis(n: int = 4, ladder: str = "toy", candidates: int = 2, start: int | None = None,
                   trust_period: int = 20, mining: bool = False) -> dict:
    """n bonded validators, plus `candidates` more validator wallets funded so they can bond later.
    `start` is the genesis time (now by default); every node of one network must use the same value."""
    alloc = {devnet_user("alice").address: 1000 * COIN}
    alloc.update({devnet_wallet(i).address: 300 * COIN for i in range(n + candidates)})
    return {"chain_id": "canary-net-1", "time": int(time.time()) if start is None else start, "ladder": ladder,
            "params": {"trust_period": trust_period, "bft_time": True, **(TOY_MINING if mining else {})}, "pot": 0, "alloc": alloc,
            "validators": [validator_entry(devnet_wallet(i), 1, 100 * COIN) for i in range(n)]}


class Timeouts:
    def __init__(self, propose=3.0, prevote=1.5, precommit=1.5, delta=1.0, commit=0.5):
        self.propose, self.prevote, self.precommit, self.delta, self.commit = propose, prevote, precommit, delta, commit

    def of(self, kind: str, rnd: int) -> float:
        return getattr(self, kind) + rnd * self.delta


def transient_bind_error(e: OSError) -> bool:
    """The random Windows fault (WinError 10014) or a port still being released (10048). asyncio re-raises
    bind failures as OSError(errno, msg), which drops `winerror`, so the errno is checked too."""
    return getattr(e, "winerror", None) in (10014, 10048) or e.errno in (errno.EFAULT, errno.EADDRINUSE, 10014, 10048)


class Node:
    def __init__(self, wallet, genesis: dict, port: int, peers=(), timeouts: Timeouts | None = None,
                 data_dir: str | None = None, fault: str | None = None, log=None, host="127.0.0.1",
                 checkpoint: dict | None = None, max_per_host: int = MAX_PER_HOST,
                 out_per_group: int = OUT_PER_GROUP):
        self.w, self.port, self.host = wallet, port, host
        self.me = f"{host}:{port}"
        self.max_per_host, self.out_per_group = max_per_host, out_per_group
        # address book: "host:port" -> {"node": address seen there or None, "ok": we reached it ourselves,
        #                               "fails", "next": earliest time to try again, "seed"}
        self.book: dict[str, dict] = {}
        for a_in in peers:
            a = norm_addr(a_in, host) or resolve_seed(a_in)
            if a is None:
                print("seed ignored (not HOST:PORT, or the name did not resolve):", repr(a_in), flush=True)
            if a and a != self.me:
                self.book[a] = {"node": None, "ok": False, "fails": 0, "next": 0.0, "seed": True}
        self.dialing: set[str] = set()
        self.unreached: dict[str, set] = {}   # network group -> addresses we have not reached (not seeds)
        self.by_source: dict[str, set] = {}   # source network -> "new" addresses it told us about
        self.inbound: dict[str, int] = {}     # remote IP -> open incoming connections
        self.work_buckets: dict[str, Bucket] = {}   # remote IP -> budget of fresh scrypt checks
        self.t = timeouts or Timeouts()
        self.fault = fault                     # None | "equivocate" (double-votes) | "flood" (spams its links)
        self.data_dir = data_dir
        for a in self._load_anchors():                       # dial the peers we trusted last time first
            self.book.setdefault(a, {"node": None, "ok": False, "fails": 0, "next": 0.0, "seed": True})
            self.book[a]["anchor"] = True
        self.log_fn = log
        p = self._existing_path()
        anchor = os.path.getmtime(p) if p else genesis.get("time", 0)
        self.chain = self._load(genesis)
        self.chain_id = genesis["chain_id"]
        # weak subjectivity: knowledge older than the trust period needs a checkpoint before anything else
        self.stale = time.time() > anchor + self.chain.trust_period
        self.checkpoint, self.fork, self.sync_buf = checkpoint, False, []
        self.sync_src = None                 # the one peer a checkpoint download is taken from
        self.seen = Seen()
        self.conns: set = set()                # open p2p.Link objects
        self.writers: set = set()              # every open socket, handshaking or not (closed by stop)
        self.stopping = False
        self.banned: dict[str, float] = {}     # address -> time the ban ends
        self.refused = 0                       # handshakes that failed
        self.evidence: list[dict] = []
        self.server = None
        self.tasks: list[asyncio.Task] = []
        self.committed = asyncio.Event()
        self.rounds_used: list[int] = []
        self.asked: set[int] = set()        # round in which each height committed (from this node's view)
        self.halted = False
        self._reset_height()
        self._load_signed()
        if checkpoint:
            self._check_checkpoint()

    # ---------- checkpoints ----------
    def _check_checkpoint(self):
        cp, st = self.checkpoint, self.chain.state
        if cp["height"] > st.height:
            return                                           # still ahead of us: reached by syncing
        if (block_at(self.chain, cp["height"]) or {}).get("hash") == cp["hash"]:
            self.stale = False                               # our chain contains a recent trusted block
        else:
            self.fork, self.stale = True, True
            self.log("our chain conflicts with the checkpoint: refusing to run")

    def _sync_blocks(self, blocks, src):
        """A stale node with a checkpoint ahead: collect blocks up to it, check they link, then apply."""
        cp = self.checkpoint
        if not cp or self.fork or not isinstance(blocks, list):
            return
        if self.sync_buf and self.sync_src is not src:
            if self.sync_src in self.conns:
                return                                       # one source per download: others cannot splice blocks in
            self.sync_buf = []                               # that peer left: start over
        for b in blocks:
            if isinstance(b, dict) and b.get("height") == self.chain.state.height + 1 + len(self.sync_buf) \
                    and b["height"] <= cp["height"]:
                self.sync_buf.append(b)
                self.sync_src = src
        if not self.sync_buf or self.sync_buf[-1]["height"] < cp["height"]:
            if blocks:
                self._send(src, {"type": "get_blocks", "from": self.chain.state.height + 1 + len(self.sync_buf)})
            return
        buf, self.sync_buf, self.sync_src = self.sync_buf, [], None
        ok = links_to(buf, self.chain.state.tip, self.chain.state.height, cp)
        if ok:
            try:
                for b in buf:
                    self.chain.apply_block(copy.deepcopy(b))
            except (TxError, KeyError, TypeError, ValueError, AttributeError):
                ok = False
                self.chain = self._load(self.chain.genesis)  # drop the partly applied download
        if not ok:
            self._ban(src, "served a chain that does not reach the checkpoint")
            return
        self.stale = False
        self.log("synced to checkpoint", cp["height"])
        self._send(src, {"type": "get_blocks", "from": self.chain.state.height + 1})
        self._after_commit(buf[-1])

    # ---------- persistence ----------
    def _path(self):
        return os.path.join(self.data_dir, "chain.jsonl") if self.data_dir else None

    def _existing_path(self):
        """The block log, or a chain.json written by an older version (converted at the next save)."""
        if not self.data_dir:
            return None
        for name in ("chain.jsonl", "chain.json"):
            p = os.path.join(self.data_dir, name)
            if os.path.exists(p):
                return p
        return None

    def _load(self, genesis):
        p = self._existing_path()
        self._logged = (None, 0)              # (chain object, blocks already in the log)
        if p and p.endswith(".jsonl"):
            c = Chain.load_log(p)
            self._logged = (c, 0 if getattr(c, "log_torn", False) else len(c.blocks))
            return c
        if p:
            return Chain.load(p)
        return Chain(copy.deepcopy(genesis))

    def _save(self):
        p = self._path()
        if p:
            os.makedirs(self.data_dir, exist_ok=True)
            chain, n = self._logged
            n = self.chain.append_log(p, n if chain is self.chain else 0)
            self._logged = (self.chain, n)
            old = os.path.join(self.data_dir, "chain.json")
            if os.path.exists(old):
                os.remove(old)
            self._save_anchors()

    # A validator must never sign two different votes (or proposals) for the same height and round, even after a
    # crash or restart: that is double-signing, and it can break safety. What we said and what we locked on is
    # written to disk, and synced, before it is sent.
    def _signed_path(self):
        return os.path.join(self.data_dir, "signed.json") if self.data_dir else None

    def _persist_signed(self):
        p = self._signed_path()
        if not p:
            return
        os.makedirs(self.data_dir, exist_ok=True)
        doc = {"h": self.h, "mine": self.mine, "locked": self.locked, "locked_round": self.locked_round,
               "valid": self.valid, "valid_round": self.valid_round}
        tmp = f"{p}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)

    def _load_signed(self):
        p = self._signed_path()
        if not p or not os.path.exists(p):
            return
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            if d["h"] != self.h or not isinstance(d["mine"], list):
                return                                       # from an earlier height: nothing left to protect
            self.mine = [m for m in d["mine"] if isinstance(m, dict)]
            self.locked, self.locked_round = d["locked"], int(d["locked_round"])
            self.valid, self.valid_round = d["valid"], int(d["valid_round"])
        except (OSError, ValueError, KeyError, TypeError):
            self.halted = True                               # an unreadable record: do not risk a second signature
            self.log("signed.json is unreadable: refusing to vote until it is removed by hand")

    def _said(self, kind, rnd):
        """The vote or proposal we already made for this round, if any."""
        for m in self.mine:
            if kind == "proposal" and m.get("type") == "proposal" and m.get("round") == rnd:
                return m
            if kind != "proposal" and m.get("type") == "vote" and m["vote"].get("kind") == kind \
                    and m["vote"].get("round") == rnd:
                return m
        return None

    def _anchor_path(self):
        return os.path.join(self.data_dir, "anchors.json") if self.data_dir else None

    def _load_anchors(self) -> list:
        p = self._anchor_path()
        try:
            with open(p, encoding="utf-8") as f:
                return [a for a in (norm_addr(x) for x in json.load(f)[:ANCHORS]) if a and a != self.me]
        except (TypeError, OSError, ValueError, AttributeError):
            return []

    def _save_anchors(self):
        """The ANCHORS outgoing peers we have been connected to longest."""
        out = sorted((c for c in self.conns if c.initiator and getattr(c, "addr", None)), key=lambda c: c.since)
        if out:
            with open(self._anchor_path(), "w", encoding="utf-8") as f:
                json.dump([c.addr for c in out[:ANCHORS]], f)

    def log(self, *a):
        if self.log_fn:
            self.log_fn(f"[{self.w.name or self.w.address[:10]} h{self.h} r{self.r}]", *a)

    # ---------- per-height state ----------
    def _reset_height(self):
        self.h = self.chain.state.height + 1
        self.r, self.step = 0, PROPOSE
        self.locked, self.locked_round = None, -1
        self.valid, self.valid_round = None, -1
        self.proposals: dict[int, tuple[dict, int]] = {}            # round -> (block, pol_round)
        self.votes: dict[tuple[str, int], dict[str, dict]] = {}      # (kind, round) -> validator -> vote
        self.future: list[dict] = []                                 # messages for later heights
        self.fired: set = set()
        self.valid_cache: dict[str, bool] = {}
        self.started = False
        self.mine: list[dict] = []                                   # our proposals and votes at this height

    # ---------- networking ----------
    async def start(self):
        for attempt in range(100):         # some Windows setups fail listen() at random (WinError 10014), and a
            try:                          # port a restarted node just released can stay busy for a moment (10048)
                self.server = await asyncio.start_server(self._on_conn, self.host, self.port, limit=MAX_LINE)
                break
            except OSError as e:
                if not transient_bind_error(e) or attempt == 99:
                    raise
                await asyncio.sleep(0.1)
        self.tasks.append(asyncio.create_task(self._maintain()))
        self.tasks.append(asyncio.create_task(self._begin()))
        if self.fault == "flood":
            self.tasks.append(asyncio.create_task(self._flood()))
        if self.stale and self.checkpoint:
            self.tasks.append(asyncio.create_task(self._catch_up()))

    async def _catch_up(self):
        """While stale, ask every peer for the blocks we still lack, so a lost reply or a peer that was
        behind at connect time cannot leave us waiting; the replies still have to link to the checkpoint."""
        while self.stale and not self.fork:
            await asyncio.sleep(2.0)
            if self.stale and not self.fork:
                frm = self.chain.state.height + 1 + len(self.sync_buf)
                for link in list(self.conns):
                    self._send(link, {"type": "get_blocks", "from": frm})

    def _slot_wait(self) -> float:
        """Seconds until the next block may be stamped (block_time after the last one), at least t.commit."""
        return max(self.t.commit, self.chain.next_time() - time.time())

    async def _begin(self):
        await asyncio.sleep(self._slot_wait())
        self._start_round(0)

    async def stop(self):
        # Python 3.12's wait_closed() waits for every connection the server accepted. A link whose handshake
        # finishes after we closed the others would wait for its (still running) peer forever, so refuse new
        # links first, then close every socket, handshaking or not, and bound the wait anyway.
        self.stopping = True
        if self.server:
            self.server.close()
        for t in self.tasks:
            t.cancel()
        for link in list(self.conns):
            link.close()
        for w in list(self.writers):
            w.close()
        if self.server:
            try:
                await asyncio.wait_for(self.server.wait_closed(), 10)
            except asyncio.TimeoutError:
                self.log("stop: connections still closing after 10 s")

    # ---------- peer discovery ----------
    def _outgoing(self) -> int:
        return sum(1 for c in self.conns if c.initiator)

    def _connected_nodes(self) -> set:
        return {c.peer for c in self.conns}

    @staticmethod
    def source_of(link) -> str:
        """The network a rumour came from: the peer's /16 (IPv4) or /32 (IPv6). Peers on one machine
        (loopback) each count alone, so a local test network is not limited."""
        import ipaddress
        try:
            ip = ipaddress.ip_address(getattr(link, "ip", None) or "")
        except ValueError:
            return "?"
        if ip.is_loopback:
            return f"lo:{getattr(link, 'peer', '')}"
        return "v4:" + ".".join(str(ip).split(".")[:2]) if ip.version == 4 else "v6:" + ip.exploded[:9]

    def _learn(self, addr, node=None, ok=False, src=None):
        a = norm_addr(addr, self.host)
        if not a or a == self.me:
            return
        e = self.book.get(a)
        if e is None:
            g = addr_group(a)
            if src is not None and len(self.by_source.get(src, ())) >= NEW_PER_SOURCE:
                # one source fills at most NEW_PER_SOURCE "new" slots: a new rumour replaces its own
                self._forget(max(self.by_source[src], key=lambda k: (self.book[k]["fails"], k)))
            mine = self.unreached.get(g, set())
            if len(mine) >= BOOK_PER_GROUP or len(self.book) >= BOOK_MAX:
                # an unreached address displaces only an unreached one of its own group, or, when the book is
                # full, one from the group with the most unreached addresses
                if len(mine) < BOOK_PER_GROUP:
                    mine = max(self.unreached.values(), key=len, default=set())
                if not mine:
                    return
                self._forget(max(mine, key=lambda k: self.book[k]["fails"]))
            e = self.book[a] = {"node": None, "ok": False, "fails": 0, "next": 0.0, "seed": False, "src": src}
            self.unreached.setdefault(g, set()).add(a)
            if src is not None:
                self.by_source.setdefault(src, set()).add(a)
        if node:
            e["node"] = node
        if ok:
            e["ok"], e["fails"], e["next"], e["seen"] = True, 0, 0.0, time.monotonic()
            self._untrack_new(a)
            self._limit_tried(a)

    def _untrack_new(self, a):
        g = addr_group(a)
        if g in self.unreached:
            self.unreached[g].discard(a)
            if not self.unreached[g]:
                del self.unreached[g]
        src = (self.book.get(a) or {}).get("src")
        if src in self.by_source:
            self.by_source[src].discard(a)
            if not self.by_source[src]:
                del self.by_source[src]

    def _limit_tried(self, a):
        """At most TRIED_PER_GROUP reached addresses per network group: the least recently reached one
        that is neither connected nor an anchor nor a seed goes back to "new"."""
        g = addr_group(a)
        tried = [k for k, e in self.book.items() if e["ok"] and addr_group(k) == g]
        if len(tried) <= TRIED_PER_GROUP:
            return
        busy = {c.addr for c in self.conns if getattr(c, "addr", None)} | self.dialing | {a}
        spare = [k for k in tried if k not in busy and not self.book[k].get("anchor") and not self.book[k]["seed"]]
        if not spare:
            return
        old = min(spare, key=lambda k: (self.book[k].get("seen", 0.0), k))
        self.book[old]["ok"], self.book[old]["src"] = False, None
        self.unreached.setdefault(g, set()).add(old)

    def _forget(self, a):
        self._untrack_new(a)
        self.book.pop(a, None)

    def _candidates(self, now):
        have = self._connected_nodes()
        out = []
        for a, e in self.book.items():
            if a in self.dialing or e["next"] > now:
                continue
            if e["node"] and (e["node"] in have or e["node"] == self.w.address or self.is_banned(e["node"])):
                continue
            out.append(a)
        random.shuffle(out)                                  # no attacker-chosen order among equals
        anchors = [a for a in out if self.book[a].get("anchor")]
        tried = sorted((a for a in out if self.book[a]["ok"] and a not in anchors), key=lambda a: self.book[a]["fails"])
        new = sorted((a for a in out if not self.book[a]["ok"] and a not in anchors), key=lambda a: self.book[a]["fails"])
        order = anchors
        while tried or new:                                  # each slot: tried or new with equal odds
            pool = tried if tried and (not new or random.random() < 0.5) else new
            order.append(pool.pop(0))
        return order

    def _pick(self, now, free: int) -> list:
        """Up to `free` addresses to dial, at most out_per_group in any network group (counting open
        outgoing links and dials in progress)."""
        used = {}
        for a in [c.addr for c in self.conns if c.initiator and getattr(c, "addr", None)] + list(self.dialing):
            used[addr_group(a)] = used.get(addr_group(a), 0) + 1
        chosen = []
        for a in self._candidates(now):
            if len(chosen) >= free:
                break
            g = addr_group(a)
            if used.get(g, 0) < self.out_per_group:
                used[g] = used.get(g, 0) + 1
                chosen.append(a)
        return chosen

    async def _maintain(self):
        """Keep TARGET_OUT outgoing links: dial addresses from the book, and ask peers for more."""
        last_ask, last_say, said_at = 0.0, 0.0, None
        while True:
            now = time.monotonic()
            # re-send our proposals and votes while the height is stuck: one sent before a link was up is
            # otherwise lost, and a round only times out once votes from >2/3 have arrived (peers drop repeats)
            if said_at != self.h:
                said_at, last_say = self.h, now
            elif now - last_say > REGOSSIP and self.mine:
                last_say = now
                for m in list(self.mine):
                    for link in list(self.conns):
                        self._send(link, m)
            free = TARGET_OUT - self._outgoing() - len(self.dialing)
            for a in self._pick(now, max(0, free)):
                self.dialing.add(a)
                self.tasks.append(asyncio.create_task(self._dial(a)))
            if self.conns and now - last_ask > 5.0:
                last_ask = now
                for link in list(self.conns):
                    self._send(link, {"type": "get_peers"})
            await asyncio.sleep(0.5)

    async def _dial(self, addr):
        e = self.book.get(addr)
        try:
            h, _, p = addr.rpartition(":")
            r, w = await asyncio.open_connection(h, int(p), limit=MAX_LINE)
            await self._serve(r, w, initiator=True, addr=addr)
        except (ConnectionError, OSError, asyncio.TimeoutError) as err:
            if e is not None and isinstance(err, OSError) and transient_bind_error(err):
                e["next"] = time.monotonic() + 0.5           # a local socket fault, not the peer's
            elif e is not None:
                e["fails"] += 1
                e["next"] = time.monotonic() + min(SEED_RETRY, 0.5 * 2 ** e["fails"])
                if e["fails"] >= DROP_AFTER and not e["seed"]:
                    self._forget(addr)
        finally:
            self.dialing.discard(addr)
            if e is not None and addr in self.book and e["next"] < time.monotonic() + 0.5:
                e["next"] = time.monotonic() + 0.5           # do not redial in a tight loop after a drop

    def _evict_inbound(self):
        """Pick an incoming link to drop for a newcomer, or None. Long-lived links and those that recently
        brought us something new are kept: an attacker cannot displace them by opening fresh connections."""
        cand = [c for c in self.conns if not c.initiator]
        cand.sort(key=lambda c: getattr(c, "since", 0.0))
        cand = cand[PROTECT_OLDEST:]
        useful = sorted((c for c in cand if getattr(c, "useful", 0.0)), key=lambda c: -c.useful)[:PROTECT_USEFUL]
        cand = [c for c in cand if c not in useful]
        if not cand:
            return None
        groups: dict[str, list] = {}
        for c in cand:
            groups.setdefault(self.source_of(c), []).append(c)
        biggest = max(groups.values(), key=lambda cs: (len(cs), max(getattr(c, "since", 0.0) for c in cs)))
        return max(biggest, key=lambda c: getattr(c, "since", 0.0))      # its youngest link

    async def _on_conn(self, r, w):
        ip = (w.get_extra_info("peername") or ("?",))[0]
        if self.inbound.get(ip, 0) >= self.max_per_host:
            w.close()                                        # refused before the costly handshake
            self.refused += 1
            return
        if sum(self.inbound.values()) >= MAX_IN + MAX_PENDING:
            w.close()                                        # nobody is evicted before the newcomer proves who it is
            self.refused += 1
            return
        self.inbound[ip] = self.inbound.get(ip, 0) + 1
        try:
            await self._serve(r, w, initiator=False)
        finally:
            self.inbound[ip] -= 1
            if not self.inbound[ip]:
                del self.inbound[ip]

    def is_banned(self, addr: str) -> bool:
        return self.banned.get(addr, 0) > time.monotonic()

    def _ban(self, link, why):
        self.banned[link.peer] = time.monotonic() + BAN_SECONDS
        self.log("banned", link.peer[:12], why)
        for other in [c for c in self.conns if c.peer == link.peer] + [link]:   # every link to that address
            self.conns.discard(other)
            other.close()

    async def _serve(self, r, w, initiator: bool, addr: str | None = None):
        if self.stopping:
            w.close()
            return None
        self.writers.add(w)
        try:
            return await self._serve_link(r, w, initiator, addr)
        finally:
            self.writers.discard(w)
            w.close()

    async def _serve_link(self, r, w, initiator: bool, addr: str | None):
        try:
            r._limit = HANDSHAKE_LINE                         # asyncio StreamReader: small lines until authenticated
            link = await handshake(r, w, self.w, self.chain_id, initiator)
            r._limit = MAX_LINE
        except HandshakeError as e:
            self.refused += 1
            self.log("handshake refused:", e)
            return None
        if self.stopping:
            return None
        link.ip = (w.get_extra_info("peername") or ("?",))[0]
        link.addr, link.since = addr, time.monotonic()
        if addr:                                              # we reached this address and know who is there
            self._learn(addr, node=link.peer, ok=link.peer != self.w.address)
        if link.peer == self.w.address or self.is_banned(link.peer) \
                or (initiator and any(c.peer == link.peer and c.initiator for c in self.conns)):
            link.close()                                     # ourselves, a banned node, or a duplicate link
            return link.peer
        if not initiator and sum(1 for c in self.conns if not c.initiator) >= MAX_IN:
            victim = self._evict_inbound()                    # only an authenticated newcomer displaces anyone
            if victim is None:
                link.close()
                self.refused += 1
                return link.peer
            self.log("evicted incoming", victim.peer[:12], "for a new connection")
            self.conns.discard(victim)
            victim.close()
        self.conns.add(link)
        bucket, score = Bucket(RATE, BURST, time.monotonic()), 0
        try:
            self._send(link, {"type": "status", "height": self.chain.state.height, "tip": self.chain.state.tip,
                              "listen": self.port})
            if initiator:
                self._send(link, {"type": "get_peers"})
            for m in self.mine:                               # what we said at this height before the link was up
                self._send(link, m)
            while True:
                m = await link.recv()
                if m is None:
                    break
                if not bucket.take(time.monotonic()):
                    score += 1
                elif not isinstance(m, dict) or m.get("type") not in KNOWN:
                    score += 10
                else:
                    score += self._handle(m, link) or 0
                if score >= BAN_SCORE:
                    self._ban(link, "flooding or malformed messages")
                    break
        except FrameError as e:
            self._ban(link, f"forged frame ({e})")
        except (ConnectionError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            self.conns.discard(link)
            link.close()
        return link.peer

    def _work_budget(self, ip: str) -> bool:
        """Each remote IP may make us run scrypt WORK_RATE times a second; past that its work is dropped
        (honest relays repeat it), so a peer cannot pin our CPU with solutions we have not seen."""
        now = time.monotonic()
        b = self.work_buckets.get(ip)
        if b is None:
            if len(self.work_buckets) >= 4 * MAX_IN:
                self.work_buckets = {k: v for k, v in self.work_buckets.items() if v.t > now - 60}
            b = self.work_buckets[ip] = Bucket(WORK_RATE, WORK_BURST, now)
        return b.take(now)

    def _bad_work_score(self, tx) -> int:
        """A solution can fail after a retarget (difficulty moves at most 4x), so only one that misses even a
        quarter of the current difficulty is a lie; four of them get a peer banned."""
        from .launch import meets
        v = self.chain.work_cache.get((tx.get("prev"), tx.get("to"), tx.get("nonce")))
        return BAD_WORK if v is not None and not meets(v, max(1, self.chain.state.difficulty // 4)) else 0

    def _send(self, link, m):
        try:
            link.send(m)
        except (ConnectionError, RuntimeError):
            self.conns.discard(link)

    def broadcast(self, m: dict, skip=None):
        self.seen.add(msg_id(m))
        for link in list(self.conns):
            if link is not skip:
                self._send(link, m)

    async def _flood(self):          # test fault: a peer that spams junk at ~2000 messages a second
        i = 0
        while True:
            for link in list(self.conns):
                for _ in range(100):
                    i += 1
                    self._send(link, {"type": "tx", "tx": {"junk": i}})
            await asyncio.sleep(0.05)

    # ---------- message handling ----------
    def _handle(self, m: dict, src):
        t = m.get("type")
        if t == "query":
            st = self.chain.state
            asked = m.get("addresses")                       # per-address facts only for the addresses asked about
            asked = [a for a in asked[:QUERY_ADDRS] if isinstance(a, str)] if isinstance(asked, list) else []
            unb = [u for u in st.unbonding if u.get("addr") in asked]
            info = {"type": "info", "height": st.height, "tip": st.tip, "phase": self.chain.phase(),
                    "validators": dict(st.validators), "jailed": dict(st.jailed), "pot": st.pot,
                    "balances": {a: st.bal(a) for a in asked}, "nonces": {a: st.nonces.get(a, 0) for a in asked},
                    "bonds": {a: st.bonds[a] for a in asked if a in st.bonds}, "unbonding": unb,
                    "rounds": self.rounds_used, "n_peers": len({c.peer for c in self.conns}), "book": len(self.book),
                    "n_banned": sum(1 for a in self.banned if self.is_banned(a)), "refused": self.refused,
                    "stale": self.stale, "fork": self.fork, "difficulty": st.difficulty,
                    "recent": list(st.recent), "work_n": self.chain.work_n, "mine_bp": self.chain.mine_bp,
                    "claims": dict(st.claims), "ecc_alarm": self.chain.ecc_alarm(), "chain_id": self.chain_id}
            if _is_local(getattr(src, "ip", None)):          # who we are connected to is shown to the operator only
                info["peers"] = sorted({c.peer for c in self.conns})
                info["banned"] = sorted(a for a in self.banned if self.is_banned(a))
            self._send(src, info)
            return
        if t == "get_peers":                                 # only addresses we reached ourselves
            good = [a for a, e in self.book.items() if e["ok"] and e["node"] != src.peer]
            random.shuffle(good)
            self._send(src, {"type": "peers", "addrs": good[:PEERS_MAX]})
            return
        if t == "peers":
            addrs = m.get("addrs")
            src_net = self.source_of(src)
            local = _is_local(getattr(src, "ip", None))      # a local test network may talk about local addresses
            for a in (addrs if isinstance(addrs, list) else [])[:PEERS_MAX]:
                if isinstance(a, str):                        # a bare port would mean "on my own host"
                    n = norm_addr(a)
                    if n and (local or _is_local(n.rpartition(":")[0]) is False):
                        self._learn(a, src=src_net)
            return
        if t == "status" and isinstance(m.get("listen"), int) and getattr(src, "ip", None):
            self._learn(f"{src.ip}:{m['listen']}", src=self.source_of(src))   # a candidate until we reach it
        if self.stale:                                       # trust nothing until a checkpoint is reached
            if t == "status" and self.checkpoint and not self.fork and isinstance(m.get("height"), int) \
                    and m["height"] >= self.checkpoint["height"]:
                self._send(src, {"type": "get_blocks", "from": self.chain.state.height + 1 + len(self.sync_buf)})
            elif t == "blocks":
                self._sync_blocks(m.get("blocks"), src)
            return
        if t == "status":
            if isinstance(m.get("height"), int) and m["height"] > self.chain.state.height:
                self._send(src, {"type": "get_blocks", "from": self.chain.state.height + 1})
            return
        if t == "get_blocks":
            frm = m.get("from")
            if isinstance(frm, int) and 0 <= frm <= self.chain.state.height:
                upto = min(frm + 64, len(self.chain.blocks))
                self._send(src, {"type": "blocks", "blocks": [self.chain.block_with_cert(i) for i in range(frm, upto)]})
            return
        if t == "blocks":
            for b in m.get("blocks") or []:
                if not self._apply_committed(b):
                    break
                src.useful = time.monotonic()               # it brought us a block we did not have
            if (m.get("blocks") or []) and len(m["blocks"]) == 64:
                self._send(src, {"type": "get_blocks", "from": self.chain.state.height + 1})
            return
        mid = msg_id(m)
        if mid in self.seen:
            return
        self.seen.add(mid)
        if t == "tx":
            tx = m.get("tx")
            work = isinstance(tx, dict) and tx.get("type") == "work"
            if work:
                self.chain.work_gate = functools.partial(self._work_budget, getattr(src, "ip", "?"))
            try:
                self.chain.add_tx(tx)
            except TxError as e:
                if work and "does not meet" in str(e):
                    return self._bad_work_score(tx)
                if "budget" in str(e):
                    self.seen.discard(mid)                   # dropped unchecked: accept it from another peer
                return
            except (AttributeError, TypeError, KeyError, ValueError):
                return
            finally:
                self.chain.work_gate = None
            src.useful = time.monotonic()                   # a new valid transaction
            self.broadcast(m, skip=src)
        elif t == "commit":
            b = m.get("block") or {}
            if b.get("height") == self.chain.state.height + 1:
                if self._apply_committed(b):
                    src.useful = time.monotonic()
                    self.broadcast(m, skip=src)
            elif isinstance(b.get("height"), int) and b["height"] > self.chain.state.height + 1:
                self._send(src, {"type": "get_blocks", "from": self.chain.state.height + 1})
        elif t in ("proposal", "vote"):
            h = m.get("height") if t == "proposal" else (m.get("vote") or {}).get("height")
            if not isinstance(h, int) or h < self.h:
                return
            if h > self.h:                              # not checked yet, so not passed on
                kept = sum(1 for x in self.future if x["type"] == t)
                if h == self.h + 1 and kept < (FUTURE_VOTES if t == "vote" else FUTURE_PROPOSALS):
                    self.future.append(m)
                if h not in self.asked:                 # we probably missed a commit: ask for blocks
                    if len(self.asked) >= ASKED_MAX:
                        self.asked.clear()
                    self.asked.add(h)
                    self._send(src, {"type": "get_blocks", "from": self.chain.state.height + 1})
                return
            verdict = self._consensus_msg(m)
            if verdict == "new":                        # only what verified is passed on
                self.broadcast(m, skip=src)
            self._evaluate()
            return BAD_MSG if verdict == "bad" else 0

    def _apply_committed(self, b) -> bool:
        if not isinstance(b, dict) or b.get("height") != self.chain.state.height + 1:
            return False
        try:
            self.chain.apply_block(copy.deepcopy(b))
        except (TxError, KeyError, TypeError, ValueError, AttributeError):
            return False
        self._after_commit(b)
        return True

    # ---------- consensus messages ----------
    def _consensus_msg(self, m) -> str:
        """"new" (verified and not known before), "dup" (nothing to add; nothing was verified) or "bad"."""
        if m["type"] == "proposal":
            return self._on_proposal(m)
        return self._add_vote(m["vote"])

    def _on_proposal(self, m) -> str:
        try:
            rnd, pol, blk = m["round"], m["pol_round"], m["block"]
            if not (isinstance(rnd, int) and isinstance(pol, int) and -1 <= pol < rnd):
                return "bad"
            if rnd in self.proposals:
                return "dup"                                 # the first verified proposal of a round is the one we use
            who = m["validator"]
            if who != self.chain.proposer_for(self.h, rnd):
                return "bad"
            keys = m["keys"]
            ml_pk = bytes.fromhex(keys["ml"])
            if address_of(ml_pk, bytes.fromhex(keys["slh"]), keys.get("v", 1)) != who:
                return "bad"
            if not isinstance(blk, dict) or not self._intact(blk):
                return "bad"                                 # the signature covers the hash: the body must match it
            if not ML_DSA_44.verify(ml_pk, proposal_msg(self.chain_id, self.h, rnd, blk["hash"], pol),
                                    bytes.fromhex(m["sig"])):
                return "bad"
        except (KeyError, TypeError, ValueError, AttributeError):
            return "bad"
        self.proposals[rnd] = (blk, pol)
        return "new"

    @staticmethod
    def _intact(blk) -> bool:
        """The hash in a proposal is what is signed, so the body must really hash to it (a relay cannot swap the
        transactions or the header fields without being noticed; a copy altered in transit is dropped)."""
        try:
            return blk["txs_root"] == sha(canon(blk["txs"])) and blk["hash"] == sha(canon(Chain._header(blk))) \
                and ("lc_root" not in blk or blk["lc_root"] == sha(canon(blk["last_commit"])))
        except (KeyError, TypeError, ValueError):
            return False

    def _add_vote(self, v) -> str:
        try:
            if v["height"] != self.h:
                return "dup"
            claimed, kind, rnd = v.get("validator"), v["kind"], v["round"]
            if not isinstance(claimed, str) or claimed not in self.chain.state.validators \
                    or not isinstance(kind, str) or not isinstance(rnd, int):
                return "bad"                                 # cheap checks first: no signature work for junk
            prev = self.votes.get((kind, rnd), {}).get(claimed)
            if prev is not None and (prev["hash"] == v.get("hash")
                                     or any(e["a"]["validator"] == claimed for e in self.evidence)):
                return "dup"                                 # already counted, or already proven a double-signer
            who = self.chain.check_vote(self.chain.state, v)
        except (TxError, KeyError, TypeError):
            return "bad"
        if who != claimed:
            return "bad"
        box = self.votes.setdefault((kind, rnd), {})
        prev = box.get(who)
        if prev is None:
            box[who] = v
            return "new"
        if prev["hash"] != v["hash"]:
            self._keep_evidence(prev, v)
            return "new"
        return "dup"

    def _keep_evidence(self, a, b):
        who = a["validator"]
        if who == self.w.address or any(e["a"]["validator"] == who for e in self.evidence):
            return
        self.evidence.append({"type": "evidence", "chain": self.chain_id, "a": a, "b": b})
        self.log("evidence of double-signing by", who[:12])

    # ---------- tallies ----------
    def _power(self, kind, rnd, value=...):
        st, box = self.chain.state, self.votes.get((kind, rnd), {})
        return sum(st.validators.get(who, 0) for who, v in box.items() if value is ... or v["hash"] == value)

    def _q(self, p):       # more than 2/3
        return 3 * p > 2 * self.chain.total_power(self.chain.state)

    def _f1(self, p):      # more than 1/3: at least one honest validator
        return 3 * p > self.chain.total_power(self.chain.state)

    def _is_valid(self, blk) -> bool:
        if not isinstance(blk.get("time"), int) or blk["time"] > time.time() + MAX_DRIFT:
            return False                                     # stamped in the future: not before its time
        hsh = sha(canon(blk))                                # the whole block, so an altered copy cannot poison the cache
        if hsh not in self.valid_cache:
            try:
                self.chain.execute(blk)
                self.valid_cache[hsh] = True
            except (TxError, KeyError, TypeError, ValueError, AttributeError):
                self.valid_cache[hsh] = False
        return self.valid_cache[hsh]

    # ---------- the state machine ----------
    def _start_round(self, rnd):
        if self.stale or self.halted:
            return
        self.r, self.step, self.started = rnd, PROPOSE, True
        if self.chain.proposer_for(self.h, rnd) == self.w.address:
            m = self._said("proposal", rnd)                  # after a restart, say the same thing again
            if m is None:
                if self.valid is not None:
                    blk, pol = self.valid, self.valid_round
                else:
                    stamp = max(int(time.time()), self.chain.next_time())   # our clock may trail the slot slightly
                    blk, pol = self.chain.make_block(self.w, stamp, extra=self.evidence), -1
                m = {"type": "proposal", "height": self.h, "round": rnd, "pol_round": pol, "block": blk,
                     "validator": self.w.address, "keys": self.w.keys(),
                     "sig": self.w.sign_ml(proposal_msg(self.chain_id, self.h, rnd, blk["hash"], pol))}
                self.mine.append(m)
                self._persist_signed()
            blk = m["block"]
            self.log("propose", blk["hash"][:8], f"({len(blk['txs'])} txs)")
            self.broadcast(m)
            self._on_proposal(m)
        else:
            self._schedule("propose", rnd, PROPOSE)
        self._evaluate()

    def _vote(self, kind, value):
        if self.w.address not in self.chain.state.validators:     # followers keep the chain but do not vote
            return
        said = self._said(kind, self.r)
        if said is not None:                                 # one vote per kind and round, ever
            self._add_vote(said["vote"])
            self.broadcast(said)
            return
        v = make_vote(self.chain_id, self.w, kind, self.h, self.r, value, self._vote_time(kind, value),
                      with_keys=self.w.address not in self.chain.state.keys)
        self.mine.append({"type": "vote", "vote": v})
        self._persist_signed()                               # on disk before anyone can see it
        self._add_vote(v)
        self.broadcast(self.mine[-1])
        if self.fault == "equivocate" and kind == "prevote":
            other = make_vote(self.chain_id, self.w, kind, self.h, self.r, None if value else "0" * 64)
            self.broadcast({"type": "vote", "vote": other})

    def _vote_time(self, kind, value):
        """Under BFT time a precommit carries our clock, never earlier than the slot after the block it
        votes for: the median of these times becomes the next block's timestamp."""
        if kind != "precommit" or not self.chain.bft_time:
            return None
        now = int(time.time())
        for blk, _ in self.proposals.values():
            if blk.get("hash") == value:
                return max(now, blk["time"] + self.chain.block_time)
        return now

    def _schedule(self, kind, rnd, step):
        h = self.h
        loop = asyncio.get_running_loop()
        loop.call_later(self.t.of(kind, rnd), self._on_timeout, kind, h, rnd, step)

    def _on_timeout(self, kind, h, rnd, step):
        if h != self.h or rnd != self.r:
            return
        if kind == "propose" and self.step == PROPOSE:
            self._vote("prevote", None)
            self.step = PREVOTE
        elif kind == "prevote" and self.step == PREVOTE:
            self._vote("precommit", None)
            self.step = PRECOMMIT
        elif kind == "precommit":
            self._start_round(rnd + 1)
            return
        self._evaluate()

    def _evaluate(self):
        if not self.started:
            return
        changed = True
        while changed:
            changed = False
            h, r = self.h, self.r
            # commit: a proposal with precommits from >2/3 for it, in any round
            for rr, (blk, _) in list(self.proposals.items()):
                if self._q(self._power("precommit", rr, blk["hash"])) and self._is_valid(blk):
                    self._commit(blk, rr)
                    return
            # skip ahead when >1/3 of the power is already in a later round
            later = {rr for (_, rr) in self.votes if rr > r}
            for rr in sorted(later, reverse=True):
                who = set(self.votes.get(("prevote", rr), {})) | set(self.votes.get(("precommit", rr), {}))
                if self._f1(sum(self.chain.state.validators.get(x, 0) for x in who)):
                    self._start_round(rr)
                    return
            prop = self.proposals.get(r)
            if self.step == PROPOSE and prop:
                blk, pol = prop
                ok = self._is_valid(blk)
                if pol == -1:
                    good = ok and (self.locked_round == -1 or self.locked["hash"] == blk["hash"])
                    self._vote("prevote", blk["hash"] if good else None)
                    self.step, changed = PREVOTE, True
                elif 0 <= pol < r and self._q(self._power("prevote", pol, blk["hash"])):
                    good = ok and (self.locked_round <= pol or self.locked["hash"] == blk["hash"])
                    self._vote("prevote", blk["hash"] if good else None)
                    self.step, changed = PREVOTE, True
            if self.step == PREVOTE and self._q(self._power("prevote", r)) and ("tprevote", r) not in self.fired:
                self.fired.add(("tprevote", r))
                self._schedule("prevote", r, PREVOTE)
            if prop and self.step >= PREVOTE and ("polka", r) not in self.fired:
                blk = prop[0]
                if self._q(self._power("prevote", r, blk["hash"])) and self._is_valid(blk):
                    self.fired.add(("polka", r))
                    if self.step == PREVOTE:
                        self.locked, self.locked_round = blk, r
                        self._persist_signed()
                        self._vote("precommit", blk["hash"])
                        self.step, changed = PRECOMMIT, True
                    self.valid, self.valid_round = blk, r
            if self.step == PREVOTE and self._q(self._power("prevote", r, None)):
                self._vote("precommit", None)
                self.step, changed = PRECOMMIT, True
            if self._q(self._power("precommit", r)) and ("tprecommit", r) not in self.fired:
                self.fired.add(("tprecommit", r))
                self._schedule("precommit", r, PRECOMMIT)

    def _commit(self, blk, rnd):
        votes = [v for v in self.votes.get(("precommit", rnd), {}).values() if v["hash"] == blk["hash"]]
        final = dict(blk, cert={"round": rnd, "votes": votes})
        try:
            self.chain.apply_block(copy.deepcopy(final))
        except TxError as e:
            self.log("commit failed:", e)
            return
        self.rounds_used.append(rnd)
        self.log("commit", blk["hash"][:8], "round", rnd, f"| {len(blk['txs'])} txs | validators",
                 len(self.chain.state.validators))
        self.broadcast({"type": "commit", "block": final})
        self._after_commit(final)

    def _after_commit(self, b):
        self._save()
        cp = self.checkpoint
        if cp and self.chain.state.height >= cp["height"] and not self.fork:
            self._check_checkpoint()
        self.evidence = [e for e in self.evidence if e["a"]["validator"] in self.chain.state.validators]
        if len(self.rounds_used) < len(self.chain.blocks):
            self.rounds_used += [b.get("cert", {}).get("round", 0)] * (len(self.chain.blocks) - len(self.rounds_used))
        future = self.future
        self._reset_height()
        self.committed.set()
        self.committed = asyncio.Event()
        try:
            asyncio.get_running_loop().call_later(self._slot_wait(), self._next_height, self.h, future)
        except RuntimeError:
            pass

    def _next_height(self, h, future):
        if h != self.h or self.started:
            return
        self._start_round(0)
        for m in future:
            mh = m.get("height") if m["type"] == "proposal" else m["vote"].get("height")
            if mh == self.h:
                self._consensus_msg(m)
            elif mh > self.h:
                self.future.append(m)
        self._evaluate()


# ---------- clients ----------
_client: Wallet | None = None


def client_wallet() -> Wallet:
    """A throwaway identity for scripts that talk to nodes (every link is authenticated)."""
    global _client
    if _client is None:
        _client = Wallet(os.urandom(32), "client")
    return _client


async def request(port: int, msg: dict, host="127.0.0.1", timeout=10.0, chain_id="canary-net-1",
                  wallet: Wallet | None = None) -> dict | None:
    """Send one message to a node; for a query, return its info reply."""
    r, w = await asyncio.wait_for(asyncio.open_connection(host, port, limit=MAX_LINE), timeout)
    try:
        link = await handshake(r, w, wallet or client_wallet(), chain_id, initiator=True, timeout=timeout)
        await asyncio.wait_for(link.recv(), timeout)                 # the node's greeting status
        link.send(msg)
        await w.drain()
        if msg.get("type") != "query":
            # Close politely: finish writing, then read until the node closes its side. Closing a socket that
            # still holds unread gossip makes the system reset the link, and a reset can discard the message
            # the node has received but not yet read; a busy node then drops our transaction.
            try:
                if w.can_write_eof():
                    w.write_eof()
                while await asyncio.wait_for(link.recv(), min(timeout, 5.0)) is not None:
                    pass
            except (asyncio.TimeoutError, ConnectionError, OSError, ValueError, FrameError):
                pass
            return None
        while True:                                                  # skip gossip until the reply
            m = await asyncio.wait_for(link.recv(), timeout)
            if m is None:
                return None
            if m.get("type") == "info":
                return m
    finally:
        w.close()


def run_node(index: int, n: int, base_port: int, data_dir: str, ladder: str = "toy", fault=None, nodes: int | None = None,
             genesis_time: int = 0, checkpoint: dict | None = None, seeds=None, mining: bool = False):
    """Entry point for `python -m canary node`: run node `index` of a local network whose genesis has n
    validators. Nodes with index >= n start as followers and become validators once they bond."""
    genesis = devnet_genesis(n, ladder, start=genesis_time, mining=mining)
    total = max(nodes or n, index + 1)
    peers = seeds if seeds is not None else [base_port + j for j in range(total) if j != index]
    serve(genesis, devnet_wallet(index), base_port + index, peers, data_dir, checkpoint=checkpoint, fault=fault)


def serve(genesis: dict, wallet: Wallet, port: int, peers, data_dir: str, host: str = "127.0.0.1",
          checkpoint: dict | None = None, fault=None):
    """Run one node until interrupted: a validator if `wallet` is in the validator set, otherwise a follower
    that keeps the chain, relays transactions and answers miners. Used for the devnet and for a launch
    from a published genesis file (`python -m canary node --genesis FILE --wallet FILE`)."""
    async def main():
        node = Node(wallet, genesis, port, peers, data_dir=data_dir, fault=fault, host=host,
                    log=lambda *a: print(*a, flush=True), checkpoint=checkpoint)
        await node.start()
        role = "validator" if wallet.address in node.chain.state.validators else "follower"
        wait = node.chain.next_time() - time.time()
        print(f"{genesis['chain_id']} {role} {wallet.name or wallet.address[:16]} listening on {host}:{port}, "
              f"height {node.chain.state.height}"
              + (f", first block in {wait:.0f} s" if node.chain.state.height < 0 and wait > 0 else "")
              + (" (stale: waiting for a checkpoint)" if node.stale and not node.checkpoint else ""), flush=True)
        await asyncio.Event().wait()

    for attempt in range(10):
        try:
            asyncio.run(main())
            return
        except KeyboardInterrupt:
            return
        except (OSError, AttributeError) as e:     # event-loop creation can hit the same Windows socket fault
            if attempt == 9:
                raise
            print("retrying start:", e, flush=True)
            time.sleep(0.5)
