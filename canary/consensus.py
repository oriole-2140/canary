"""Tendermint-style BFT round protocol, run as a deterministic in-process simulation.

Each height proceeds in rounds. In round r:

1. Propose: the round proposer (Chain.proposer_for) broadcasts a block. If it is locked on a
   block from an earlier round, it re-proposes that block.
2. Prevote: an honest validator prevotes the proposal if the block is valid and it is not
   locked on a different block (or the proposal carries a newer polka); otherwise it prevotes nil.
3. Precommit: on seeing prevotes from more than 2/3 of the power for a block (a "polka"),
   it locks on that block and precommits it; otherwise it precommits nil.
4. Commit: precommits from more than 2/3 of the power for one block form the commit
   certificate; every honest replica applies the block with that certificate.
   Otherwise the next round starts with the next proposer.

Safety needs fewer than 1/3 of the power to be faulty; liveness also needs messages to
arrive (here: a round in which the honest proposer's messages are delivered).

Faults modelled: "offline" (sends nothing), "equivocate" (as proposer sends two different
blocks to the two halves of the network and votes for both), "invalid" (proposes a block with
a broken transaction). Honest validators that see two conflicting votes from one validator in
the same round keep them as evidence; the next honest proposer puts an evidence transaction
in its block, which jails the double-signer and moves its bond into the ladder vault.

Networking, timeouts and gossip are abstracted away: a round either delivers a message to a
node or it does not. That is enough to exercise the safety and liveness rules.
"""
import copy

from .ledger import Chain, TxError, make_vote


class Node:
    def __init__(self, wallet, genesis: dict, fault: str | None = None):
        self.w, self.fault = wallet, fault
        self.chain = Chain(copy.deepcopy(genesis))
        self.evidence: list[dict] = []
        self._reset()

    def _reset(self):
        self.locked, self.locked_round = None, -1      # block we are locked on
        self.polkas: dict[int, str] = {}                # round -> block hash with >2/3 prevotes

    @property
    def addr(self):
        return self.w.address

    def valid(self, b) -> bool:
        try:
            self.chain.execute(b)
            return True
        except TxError:
            return False


class Network:
    def __init__(self, wallets, genesis: dict, faults: dict | None = None):
        faults = faults or {}
        self.nodes = [Node(w, genesis, faults.get(w.address)) for w in wallets]
        self.chain_id = genesis["chain_id"]
        self.log: list[dict] = []          # one entry per round, for reports
        self.drop_precommits: set[tuple[int, int]] = set()   # (height, round) whose precommits are lost

    # ---------- helpers ----------
    def honest(self):
        return [n for n in self.nodes if n.fault is None]

    def online(self):
        return [n for n in self.nodes if n.fault != "offline"]

    def ref(self) -> Chain:
        return self.honest()[0].chain

    def submit(self, tx: dict):
        for n in self.online():
            try:
                n.chain.add_tx(copy.deepcopy(tx))
            except TxError:
                pass

    @staticmethod
    def _tally(chain: Chain, votes, kind, rnd):
        """Power per value, counting each validator's first vote only; also returns conflicting pairs."""
        st, first, power, conflicts = chain.state, {}, {}, []
        for v in votes:
            if v["kind"] != kind or v["round"] != rnd:
                continue
            who = v["validator"]
            if who not in st.validators:
                continue
            if who in first:
                if first[who]["hash"] != v["hash"]:
                    conflicts.append((first[who], v))
                continue
            first[who] = v
            power[v["hash"]] = power.get(v["hash"], 0) + st.validators[who]
        return power, conflicts, first

    @staticmethod
    def _quorum(chain: Chain, p: int) -> bool:
        return 3 * p > 2 * chain.total_power(chain.state)

    # ---------- one height ----------
    def run_height(self, time_: int, max_rounds: int = 8):
        """Run rounds until the height commits. Returns the committed block, or None."""
        ref = self.ref()
        h = ref.state.height + 1
        for n in self.nodes:
            n._reset()
        for rnd in range(max_rounds):
            p_addr = ref.proposer_for(h, rnd)
            prop = next(n for n in self.nodes if n.addr == p_addr)
            entry = {"height": h, "round": rnd, "proposer": prop.w.name or p_addr[:12], "fault": prop.fault}

            # 1. propose: proposals[node] = block seen by that node (or None)
            proposals = {n.addr: None for n in self.nodes}
            if prop.fault == "offline":
                pass
            elif prop.fault == "equivocate":
                a = prop.chain.make_block(prop.w, time_ + rnd)
                b = prop.chain.make_block(prop.w, time_ + rnd + 1000)
                half = len(self.nodes) // 2
                for i, n in enumerate(self.nodes):
                    proposals[n.addr] = a if i < half else b
            elif prop.fault == "invalid":
                bad = prop.chain.make_block(prop.w, time_ + rnd)
                bad["txs_root"] = "0" * 64
                for n in self.nodes:
                    proposals[n.addr] = bad
            else:
                blk = prop.locked or prop.chain.make_block(prop.w, time_ + rnd, extra=prop.evidence)
                for n in self.nodes:
                    proposals[n.addr] = blk

            # 2. prevote
            prevotes = []
            for n in self.online():
                seen = proposals[n.addr]
                if n.fault == "equivocate":
                    values = list(dict.fromkeys(x["hash"] for x in proposals.values() if x))
                    if len(values) < 2:
                        values.append(None)          # double-vote: the block and nil
                    for hh in values:
                        prevotes.append(make_vote(self.chain_id, n.w, "prevote", h, rnd, hh))
                    continue
                if n.fault == "invalid":
                    prevotes.append(make_vote(self.chain_id, n.w, "prevote", h, rnd, seen["hash"] if seen else None))
                    continue
                ok = seen is not None and n.valid(seen)
                if ok and n.locked is not None and n.locked["hash"] != seen["hash"]:
                    # unlock only if a newer polka for the proposal was seen
                    ok = any(r > n.locked_round and hh == seen["hash"] for r, hh in n.polkas.items())
                prevotes.append(make_vote(self.chain_id, n.w, "prevote", h, rnd, seen["hash"] if ok else None))

            # 3. precommit
            precommits = []
            for n in self.online():
                power, conflicts, _ = self._tally(n.chain, prevotes, "prevote", rnd)
                for pair in conflicts:
                    self._keep_evidence(n, pair)
                polka = next((hh for hh, p in power.items() if hh is not None and self._quorum(n.chain, p)), None)
                if n.fault == "equivocate":
                    for hh in {v["hash"] for v in prevotes if v["validator"] == n.addr}:
                        precommits.append(make_vote(self.chain_id, n.w, "precommit", h, rnd, hh))
                    continue
                target = None
                if polka is not None:
                    n.polkas[rnd] = polka
                    blk = proposals[n.addr] if proposals[n.addr] and proposals[n.addr]["hash"] == polka else None
                    blk = blk or next((x for x in proposals.values() if x and x["hash"] == polka), None)
                    if blk is not None and (n.fault is not None or n.valid(blk)):
                        n.locked, n.locked_round, target = blk, rnd, polka
                precommits.append(make_vote(self.chain_id, n.w, "precommit", h, rnd, target))
            if (h, rnd) in self.drop_precommits:
                precommits = []

            # 4. commit
            power, conflicts, first = self._tally(ref, precommits, "precommit", rnd)
            for n in self.online():
                for pair in conflicts:
                    self._keep_evidence(n, pair)
            winner = next((hh for hh, p in power.items() if hh is not None and self._quorum(ref, p)), None)
            entry.update({"prevote": {str(k)[:8]: v for k, v in self._tally(ref, prevotes, "prevote", rnd)[0].items()},
                          "precommit": {str(k)[:8]: v for k, v in power.items()}, "committed": bool(winner)})
            self.log.append(entry)
            if winner is None:
                continue
            blk = next(x for x in proposals.values() if x and x["hash"] == winner)
            cert_votes = [v for v in first.values() if v["hash"] == winner]
            final = dict(blk, cert={"round": rnd, "votes": cert_votes})
            for n in self.nodes:
                if n.fault == "offline":
                    continue
                n.chain.apply_block(copy.deepcopy(final))
                n.evidence = [e for e in n.evidence if e["a"]["validator"] in n.chain.state.validators]
            for n in self.nodes:            # offline nodes catch up from a peer
                if n.fault == "offline" and n.chain.state.height < h:
                    n.chain.apply_block(copy.deepcopy(final))
            return final
        return None

    def _keep_evidence(self, n: Node, pair):
        if n.fault is not None:
            return
        a, b = pair
        if a["validator"] not in n.chain.state.validators:
            return
        if any(e["a"]["validator"] == a["validator"] for e in n.evidence):
            return
        n.evidence.append({"type": "evidence", "chain": self.chain_id, "a": a, "b": b})
