"""Networked consensus: four validator nodes talking over local TCP sockets."""
import asyncio
import json
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary.ledger import COIN, make_stake, make_transfer  # noqa: E402
from canary.net import Node, Timeouts, transient_bind_error, devnet_genesis, devnet_user, devnet_wallet, request  # noqa: E402

T = Timeouts(propose=3, prevote=1.5, precommit=1.5, delta=1, commit=0.3)


USED = set()
LIMIT = 400.0                                        # a whole network test, start to stop
TRUST = 3600                                         # long enough that only the checkpoint test sees a stale node


def free_ports(k):
    """k consecutive free ports in a quiet range (OS-assigned ports misbehave on some Windows setups),
    never reusing a port an earlier test listened on, since Windows can keep it busy for a while."""
    import random
    import time
    for _ in range(200):
        base = random.randrange(30000, 45000)
        if USED & set(range(base, base + k)):
            continue
        try:
            for p in range(base, base + k):
                with socket.socket() as s:
                    s.bind(("127.0.0.1", p))
                    s.listen()
            USED.update(range(base, base + k))
            return list(range(base, base + k))
        except OSError as e:
            if getattr(e, "winerror", None) == 10014:    # the random Windows fault, not a busy port
                time.sleep(0.05)
            continue
    raise RuntimeError("no free ports")


async def start_server(cb, port):
    """asyncio.start_server, retried through the random Windows socket fault (10014)."""
    for attempt in range(30):
        try:
            return await asyncio.start_server(cb, "127.0.0.1", port)
        except OSError as e:
            if not transient_bind_error(e) or attempt == 29:
                raise
            await asyncio.sleep(0.1)


def run(main):
    """asyncio.run, retried when creating the event loop hits the random Windows socket fault (10014)."""
    for attempt in range(10):
        started = []

        async def wrapped():
            started.append(1)
            task = asyncio.ensure_future(main())
            done, _ = await asyncio.wait({task}, timeout=LIMIT)
            if not done:                                 # a hang: show where every task is waiting, then fail
                for t in asyncio.all_tasks():
                    if t is not asyncio.current_task():
                        t.print_stack(file=sys.stderr)
                task.cancel()
                raise TimeoutError(f"test did not finish in {LIMIT} s; task stacks above")
            return task.result()
        try:
            return asyncio.run(wrapped())
        except (OSError, AttributeError):
            if started or attempt == 9:
                raise
            # the half-built loop fails again when it is garbage-collected; collect it now, quietly,
            # so the error does not surface later inside an unrelated test
            import gc
            hook, sys.unraisablehook = sys.unraisablehook, lambda u: None
            try:
                gc.collect()
            finally:
                sys.unraisablehook = hook


async def until(cond, limit=120.0, state=None):
    loop = asyncio.get_running_loop()
    end = loop.time() + limit
    while not cond():
        if loop.time() > end:
            if state is None:
                import gc

                def state():
                    return [(n.port, n.chain.state.height, n.r if hasattr(n, "r") else None, len(n.conns),
                             len(n.book), n.stale) for n in gc.get_objects() if isinstance(n, Node) and n.server]
            raise TimeoutError(f"condition not reached: {state()}")
        await asyncio.sleep(0.1)


def net(ports, faults=None, data=None):
    g = devnet_genesis(4, trust_period=TRUST)
    faults = faults or {}
    return g, [Node(devnet_wallet(i), g, ports[i], [p for j, p in enumerate(ports) if j != i], T,
                    data_dir=(os.path.join(data, f"n{i}") if data else None), fault=faults.get(i)) for i in range(4)]


def test_network_commits_gossips_tx_survives_crash_and_resyncs(tmp_path):
    async def main():
        ports = free_ports(4)
        g, nodes = net(ports, data=str(tmp_path))
        for n in nodes:
            await n.start()
        try:
            await until(lambda: min(n.chain.state.height for n in nodes) >= 1)
            alice, bob = devnet_user("alice"), devnet_user("bob")
            await request(ports[2], {"type": "tx", "tx": make_transfer(g["chain_id"], alice, bob.address, 5 * COIN, 10_000, 0)})
            await until(lambda: all(n.chain.state.bal(bob.address) == 5 * COIN for n in nodes))
            # crash v3; the other three (3 of 4 > 2/3) keep committing
            await nodes[3].stop()
            h = nodes[0].chain.state.height
            await until(lambda: min(n.chain.state.height for n in nodes[:3]) >= h + 3)
            # restart v3 from its saved chain; it catches up from its peers
            nodes[3] = Node(devnet_wallet(3), g, ports[3], ports[:3], T, data_dir=str(tmp_path / "n3"))
            assert nodes[3].chain.state.height >= 1
            await nodes[3].start()
            await until(lambda: nodes[3].chain.state.height >= nodes[0].chain.state.height - 1 >= h + 3)
            st = await request(ports[0], {"type": "query", "addresses": [bob.address]})
            assert st["balances"][bob.address] == 5 * COIN
            await until(lambda: len({n.chain.blocks[h + 2]["hash"] for n in nodes}) == 1)
        finally:
            for n in nodes:
                await n.stop()
    run(main)


def test_network_jails_double_signer():
    async def main():
        ports = free_ports(4)
        g, nodes = net(ports, faults={1: "equivocate"})
        for n in nodes:
            await n.start()
        try:
            v1 = devnet_wallet(1).address
            await until(lambda: all(v1 in n.chain.state.jailed for n in (nodes[0], nodes[2], nodes[3])))
            st = nodes[0].chain.state
            assert v1 not in st.validators and st.pot == 100 * COIN
            h = st.height
            await until(lambda: min(n.chain.state.height for n in (nodes[0], nodes[2], nodes[3])) >= h + 2)
            tips = {n.chain.blocks[h + 1]["hash"] for n in (nodes[0], nodes[2], nodes[3])}
            assert len(tips) == 1
        finally:
            for n in nodes:
                await n.stop()
    run(main)


def test_network_validator_joins_by_bonding_and_another_leaves():
    async def main():
        ports = free_ports(5)
        g = devnet_genesis(4, trust_period=TRUST)
        nodes = [Node(devnet_wallet(i), g, ports[i], [p for j, p in enumerate(ports) if j != i], T) for i in range(5)]
        for n in nodes:
            await n.start()
        v0, v4 = devnet_wallet(0), devnet_wallet(4)
        try:
            await until(lambda: min(n.chain.state.height for n in nodes) >= 1)
            assert v4.address not in nodes[0].chain.state.validators
            await request(ports[4], {"type": "tx", "tx": make_stake(g["chain_id"], v4, "bond", 100 * COIN, 10_000, 0)})
            await until(lambda: all(v4.address in n.chain.state.validators for n in nodes))
            # v4 now votes: wait for a certificate that carries its precommit
            c1 = nodes[1].chain
            await until(lambda: any(v["validator"] == v4.address for i in range(len(c1.blocks))
                                    for v in c1.block_with_cert(i)["cert"]["votes"]))
            bal = nodes[1].chain.state.bal(v0.address)
            await request(ports[2], {"type": "tx", "tx": make_stake(g["chain_id"], v0, "unbond", 100 * COIN, 10_000, 0)})
            await until(lambda: all(v0.address not in n.chain.state.validators for n in nodes))
            h = nodes[1].chain.state.height
            await until(lambda: min(n.chain.state.height for n in nodes) >= h + g.get("unbond_blocks", 3) + 1)
            st = nodes[1].chain.state
            assert st.bal(v0.address) >= bal + 100 * COIN - 10_000 and st.unbonding == []
            assert nodes[1].chain.total_power(st) == 4
            assert len({n.chain.blocks[h + 1]["hash"] for n in nodes}) == 1
        finally:
            for n in nodes:
                await n.stop()
    run(main)


def test_link_cipher_rejects_forged_replayed_and_reordered_frames():
    import pytest
    from canary.p2p import Cipher, FrameError
    key = bytes(range(64))
    a, b = Cipher(key), Cipher(key)
    f1, f2 = a.seal(b"first"), a.seal(b"second")
    assert f1[:-16] != b"first"
    with pytest.raises(FrameError):               # out of order
        Cipher(key).open(f2)
    assert b.open(f1) == b"first"
    with pytest.raises(FrameError):               # replayed
        b.open(f1)
    forged = bytearray(f2)
    forged[0] ^= 1
    with pytest.raises(FrameError):               # one bit flipped
        b.open(bytes(forged))
    assert b.open(f2) == b"second"


def test_handshake_authenticates_both_sides_and_refuses_wrong_chain():
    from canary.p2p import HandshakeError, handshake
    alice, bob = devnet_user("alice"), devnet_user("bob")

    async def main():
        port = free_ports(1)[0]
        got = {}

        async def on_conn(r, w):
            try:
                link = await handshake(r, w, bob, "canary-net-1", initiator=False)
                got["peer"] = link.peer
                got["msg"] = await link.recv()
                link.send({"type": "pong"})
                await w.drain()
            except HandshakeError as e:
                got["error"] = str(e)
            await asyncio.sleep(0.2)
            w.close()
        srv = await start_server(on_conn, port)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            link = await handshake(r, w, alice, "canary-net-1", initiator=True)
            assert link.peer == bob.address
            link.send({"type": "ping"})
            assert (await link.recv()) == {"type": "pong"}
            assert got == {"peer": alice.address, "msg": {"type": "ping"}}
            w.close()
            got.clear()
            r, w = await asyncio.open_connection("127.0.0.1", port)
            try:
                await handshake(r, w, alice, "some-other-chain", initiator=True)
                assert False, "handshake should fail"
            except HandshakeError as e:
                assert "wrong chain" in str(e)
            w.close()
        finally:
            srv.close()
            await srv.wait_closed()
    run(main)


def test_network_bans_a_flooding_peer_and_keeps_committing():
    async def main():
        ports = free_ports(4)
        g, nodes = net(ports, faults={3: "flood"})
        for n in nodes:
            await n.start()
        try:
            v3 = devnet_wallet(3).address
            # the flooder shares this process's CPU with the honest nodes, so allow a slow machine more time
            def state():
                return [(n.chain.state.height, n.is_banned(v3), sorted(c.peer[-4:] for c in n.conns)) for n in nodes]
            await until(lambda: all(n.is_banned(v3) for n in nodes[:3]), limit=240, state=state)
            h = nodes[0].chain.state.height
            await until(lambda: min(n.chain.state.height for n in nodes[:3]) >= h + 2, limit=240, state=state)
            st = await request(ports[0], {"type": "query"})
            assert v3 in st["banned"] and v3 not in st["peers"]
            assert len({n.chain.blocks[h + 1]["hash"] for n in nodes[:3]}) == 1
        finally:
            for n in nodes:
                await n.stop()
    run(main)


def test_late_node_needs_a_checkpoint_and_refuses_a_wrong_one():
    from canary.checkpoint import of

    async def main():
        ports = free_ports(7)
        g = devnet_genesis(4, trust_period=4)
        peers = lambda i: [p for j, p in enumerate(ports[:4]) if j != i]
        nodes = [Node(devnet_wallet(i), g, ports[i], peers(i), T) for i in range(4)]
        for n in nodes:
            await n.start()
        late = []
        try:
            await until(lambda: min(n.chain.state.height for n in nodes) >= 3)
            await asyncio.sleep(max(0, g["time"] + 5 - __import__("time").time()))
            cp = of(nodes[0].chain)
            bad = dict(cp, hash="ab" * 32)
            late = [Node(devnet_wallet(4), g, ports[4], ports[:4], T),                    # no checkpoint
                    Node(devnet_wallet(5), g, ports[5], ports[:4], T, checkpoint=cp),     # a good one
                    Node(devnet_user("eve"), g, ports[6], ports[:4], T, checkpoint=bad)]  # a wrong one
            assert all(n.stale for n in late)
            for n in late:
                await n.start()
            await until(lambda: not late[1].stale and late[1].chain.state.height >= cp["height"] + 1)
            assert late[1].chain.blocks[cp["height"]]["hash"] == cp["hash"]
            await asyncio.sleep(2)
            assert late[0].stale and late[0].chain.state.height == -1
            assert late[2].stale and late[2].chain.state.height == -1
            st = await request(ports[5], {"type": "query"})
            assert st["stale"] is False and st["fork"] is False
        finally:
            for n in nodes + late:
                await n.stop()
    run(main)


def test_nodes_find_each_other_from_one_seed():
    """v0 knows nobody, v1-v3 know only v0, a follower knows only v3: everyone meets everyone."""
    async def main():
        ports = free_ports(5)
        g = devnet_genesis(4, trust_period=TRUST)
        seeds = {0: [], 1: [ports[0]], 2: [ports[0]], 3: [ports[0]], 4: [ports[3]]}
        nodes = [Node(devnet_wallet(i), g, ports[i], seeds[i], T) for i in range(5)]
        for n in nodes:
            await n.start()
        try:
            everyone = {n.w.address for n in nodes}
            await until(lambda: all(everyone - {n.w.address} <= {c.peer for c in n.conns} for n in nodes),
                        state=lambda: [len({c.peer for c in n.conns}) for n in nodes])
            await until(lambda: min(n.chain.state.height for n in nodes) >= 3)
            assert len({n.chain.blocks[3]["hash"] for n in nodes}) == 1
            st = await request(ports[0], {"type": "query"})
            assert st["book"] >= 4 and set(st["peers"]) >= everyone - {nodes[0].w.address}
        finally:
            for n in nodes:
                await n.stop()
    run(main)


def test_peer_exchange_is_bounded_and_relays_only_reached_addresses():
    from canary import net as N
    g = devnet_genesis(4, trust_period=TRUST)
    node = Node(devnet_wallet(0), g, 40000, [40001], T)

    class Fake:
        peer, ip, initiator = devnet_user("mallory").address, "10.0.0.9", False
        sent = []

        def send(self, m):
            self.sent.append(m)
    src = Fake()
    junk = ["evil.example:80", "10.0.0.1:0", "10.0.0.1:70000", "10.0.0.1", 12, None, {"a": 1}, "x" * 100]
    many = [f"10.1.{i // 250}.{i % 250}:26650" for i in range(200)]
    node._handle({"type": "peers", "addrs": junk + many}, src)
    learned = set(node.book) - {"127.0.0.1:40001"}
    assert len(learned) <= N.PEERS_MAX - len(junk) + 1          # one reply adds at most PEERS_MAX entries
    assert all(a.startswith("10.1.") for a in learned)            # hostnames, bad ports and junk are dropped
    node._handle({"type": "status", "height": 0, "tip": "", "listen": 26650}, src)
    assert "10.0.0.9:26650" in node.book                          # learned from the link itself
    node._handle({"type": "get_peers"}, src)
    assert src.sent[-1] == {"type": "peers", "addrs": []}         # nothing reached yet, so nothing relayed
    node._learn("10.1.0.1:26650", node=devnet_wallet(1).address, ok=True)
    node._handle({"type": "get_peers"}, src)
    assert src.sent[-1]["addrs"] == ["10.1.0.1:26650"]
    for i in range(N.BOOK_MAX + 50):
        node._learn(f"10.2.{i // 250}.{i % 250}:1")
    assert len(node.book) <= N.BOOK_MAX and "127.0.0.1:40001" in node.book and "10.1.0.1:26650" in node.book


def test_incoming_links_from_one_host_are_capped():
    async def main():
        port = free_ports(1)[0]
        node = Node(devnet_wallet(0), devnet_genesis(4, trust_period=TRUST), port, [], T, max_per_host=2)
        await node.start()
        try:
            held = [await asyncio.open_connection("127.0.0.1", port) for _ in range(2)]   # pending handshakes
            await asyncio.sleep(0.2)
            r, w = await asyncio.open_connection("127.0.0.1", port)
            assert await asyncio.wait_for(r.read(1), 3) == b""                         # closed at once
            assert node.refused >= 1
            for _, hw in held:
                hw.close()
            w.close()
        finally:
            await node.stop()
    run(main)


def test_many_addresses_in_one_network_cannot_eclipse_a_node():
    """An attacker with thousands of addresses in one /16 can neither push honest addresses out of
    the book nor take more than two of a node's outgoing links."""
    from canary import net as N
    g = devnet_genesis(4, trust_period=TRUST)
    node = Node(devnet_wallet(0), g, 40100, [], T)
    honest = ["10.1.0.1:26650", "172.16.4.2:26650", "192.168.5.3:26650"]
    for a in honest:
        node._learn(a)
    for i in range(3000):                                          # spam from one network: 10.9.0.0/16
        node._learn(f"10.9.{i // 250}.{i % 250}:26650")
    attacker = [a for a in node.book if a.startswith("10.9.")]
    assert len(attacker) <= N.BOOK_PER_GROUP and all(a in node.book for a in honest)
    for i in range(N.BOOK_MAX * 2):                                # and from very many networks
        node._learn(f"11.{i % 200}.{i // 200}.1:26650")
    assert len(node.book) <= N.BOOK_MAX
    # even if every attacker address answers (marked reached), outgoing links are spread over networks
    node = Node(devnet_wallet(0), g, 40100, [], T)
    for i, a in enumerate(honest + [f"10.9.0.{i}:26650" for i in range(20)]):
        node._learn(a, node=f"cnry1node{i:032d}", ok=True)
    for _ in range(20):
        picked = node._pick(0.0, N.TARGET_OUT)
        assert sum(a.startswith("10.9.") for a in picked) <= N.OUT_PER_GROUP
        assert set(honest) <= set(picked)
    assert N.addr_group("127.0.0.1:1") != N.addr_group("127.0.0.1:2")       # one machine: no limit
    assert N.addr_group("10.9.1.1:1") == N.addr_group("10.9.200.7:2") != N.addr_group("10.8.1.1:1")


def test_restarted_node_reconnects_through_its_anchors(tmp_path):
    """v3 is started knowing only v0. After a restart with no seeds at all, it dials the peers it saved
    as anchors and catches up."""
    async def main():
        ports = free_ports(4)
        g = devnet_genesis(4, trust_period=TRUST)
        d3 = str(tmp_path / "n3")
        seeds = {0: [], 1: [ports[0]], 2: [ports[0]], 3: [ports[0]]}
        nodes = [Node(devnet_wallet(i), g, ports[i], seeds[i], T, data_dir=d3 if i == 3 else None) for i in range(4)]
        for n in nodes:
            await n.start()
        try:
            await until(lambda: min(n.chain.state.height for n in nodes) >= 2)
            await until(lambda: len([c for c in nodes[3].conns if c.initiator]) >= 2)
            h = nodes[3].chain.state.height
            await until(lambda: nodes[3].chain.state.height > h)     # one more save writes the anchors
            await nodes[3].stop()
            with open(os.path.join(d3, "anchors.json"), encoding="utf-8") as f:
                anchors = json.load(f)
            assert 1 <= len(anchors) <= 2
            nodes[3] = Node(devnet_wallet(3), g, ports[3], [], T, data_dir=d3)
            assert all(nodes[3].book[a].get("anchor") for a in anchors)
            await nodes[3].start()
            await until(lambda: nodes[3].chain.state.height >= nodes[0].chain.state.height - 1 > h + 2)
        finally:
            for n in nodes:
                await n.stop()
    run(main)


def test_anyone_can_mine_new_coins_on_a_running_network():
    from canary.launch import solve

    async def main():
        ports = free_ports(4)
        g = devnet_genesis(4, trust_period=TRUST, mining=True)
        nodes = [Node(devnet_wallet(i), g, ports[i], [p for j, p in enumerate(ports) if j != i], T) for i in range(4)]
        for n in nodes:
            await n.start()
        try:
            miner = devnet_user("miner").address                 # never registered anywhere: just an address
            info = await request(ports[1], {"type": "query"})
            tx = solve(g["chain_id"], info["recent"][-1], miner, info["difficulty"], info["work_n"])
            await request(ports[1], {"type": "tx", "tx": tx})
            pay = nodes[0].chain.work_pay(0)
            await until(lambda: all(n.chain.state.bal(miner) == pay for n in nodes), 60)
            assert pay == 4 * COIN
        finally:
            for n in nodes:
                await n.stop()
    run(main)


def test_address_book_keeps_tried_and_new_apart_and_inbound_slots_evict_fairly():
    """Rumours from one source fill only part of the book; reached addresses are capped per network;
    dialling mixes both tables; and a flood of fresh incoming links cannot push out old or useful peers."""
    from canary import net as N
    g = devnet_genesis(4, trust_period=TRUST)
    node = Node(devnet_wallet(0), g, 40200, [], T)

    class Peer:
        def __init__(self, ip, peer="cnry1x", since=0.0, useful=0.0, initiator=False):
            self.ip, self.peer, self.since, self.useful, self.initiator = ip, peer, since, useful, initiator
            self.closed = False

        def close(self):
            self.closed = True
    liar = Peer("10.9.0.1")
    src = N.Node.source_of(liar)
    assert src == "v4:10.9" and N.Node.source_of(Peer("10.9.200.3")) == src
    assert N.Node.source_of(Peer("2001:db8::1")).startswith("v6:")
    # one source spread over many networks still gets only NEW_PER_SOURCE "new" entries
    for i in range(500):
        node._learn(f"{20 + i % 200}.{i // 200}.0.1:26650", src=src)
    from_liar = [a for a, e in node.book.items() if e.get("src") == src]
    assert len(from_liar) == N.NEW_PER_SOURCE == len(node.by_source[src])
    honest = "172.16.0.1:26650"
    node._learn(honest, src="v4:172.31")
    assert honest in node.book
    # reaching an address moves it to "tried" and frees its "new" slot
    node._learn(from_liar[0], node="cnry1a", ok=True)
    assert node.book[from_liar[0]]["ok"] and from_liar[0] not in node.by_source[src]
    # at most TRIED_PER_GROUP reached addresses per network: the stalest goes back to "new"
    for i in range(N.TRIED_PER_GROUP + 3):
        node._learn(f"30.30.0.{i}:26650", node=f"cnry1t{i}", ok=True)
    tried = [a for a, e in node.book.items() if e["ok"] and a.startswith("30.30.")]
    assert len(tried) == N.TRIED_PER_GROUP and "30.30.0.0:26650" not in tried
    assert "30.30.0.0:26650" in node.book                          # demoted, not forgotten
    # dialling draws from both tables: over many picks, unreached addresses get a fair share
    seen_new = seen_tried = 0
    for _ in range(50):
        first = node._candidates(0.0)[0]
        seen_tried += node.book[first]["ok"]
        seen_new += not node.book[first]["ok"]
    assert seen_new >= 10 and seen_tried >= 10
    # inbound eviction: the oldest PROTECT_OLDEST and the most recently useful are safe
    old = [Peer(f"40.{i}.0.1", f"cnry1old{i}", since=float(i)) for i in range(N.PROTECT_OLDEST)]
    good = [Peer(f"50.{i}.0.1", f"cnry1good{i}", since=100.0 + i, useful=500.0 + i) for i in range(N.PROTECT_USEFUL)]
    flood = [Peer(f"60.6.0.{i}", f"cnry1flood{i}", since=200.0 + i) for i in range(30)]
    lone = Peer("70.7.0.1", "cnry1lone", since=150.0)
    node.conns = set(old + good + flood + [lone, Peer("80.8.0.1", "cnry1out", initiator=True)])
    victim = node._evict_inbound()
    assert victim in flood and victim.since == max(p.since for p in flood)   # youngest of the biggest group
    node.conns = set(old + good)
    assert node._evict_inbound() is None                          # nothing unprotected: refuse the newcomer


# ---------- hardening: what a validator signs, what it relays, what it buffers ----------
class _FakeLink:
    def __init__(self):
        self.sent = []

    def send(self, m):
        self.sent.append(m)


def test_validator_never_signs_two_votes_for_one_round_even_after_a_restart(tmp_path):
    g = devnet_genesis(4, trust_period=TRUST)
    d = str(tmp_path / "v0")
    a = Node(devnet_wallet(0), g, 1, [], T, data_dir=d)
    a.started = True
    a._vote("prevote", "a" * 64)
    a._vote("prevote", "b" * 64)                       # same round: the first vote stands
    assert [m["vote"]["hash"] for m in a.mine] == ["a" * 64]
    assert os.path.exists(os.path.join(d, "signed.json"))
    b = Node(devnet_wallet(0), g, 1, [], T, data_dir=d)  # the process restarts and wants to say something else
    b._vote("prevote", "b" * 64)
    assert [m["vote"]["hash"] for m in b.mine] == ["a" * 64]
    b._vote("precommit", "b" * 64)                       # a different kind is a different vote
    assert len(b.mine) == 2


def test_unreadable_vote_record_stops_the_validator_instead_of_risking_a_second_signature(tmp_path):
    g = devnet_genesis(4, trust_period=TRUST)
    d = tmp_path / "v0"
    d.mkdir()
    (d / "signed.json").write_text("{not json")
    n = Node(devnet_wallet(0), g, 1, [], T, data_dir=str(d))
    n._start_round(0)
    assert n.halted and not n.started


def test_forged_and_repeated_votes_are_not_relayed_and_forgers_are_scored():
    from canary.ledger import make_vote
    from canary.net import BAD_MSG
    g = devnet_genesis(4, trust_period=TRUST)
    n = Node(devnet_wallet(0), g, 1, [], T)
    link = _FakeLink()
    n.conns.add(link)
    src = type("S", (), {"useful": 0})()
    good = make_vote(g["chain_id"], devnet_wallet(1), "prevote", n.h, 0, "c" * 64)
    assert n._handle({"type": "vote", "vote": good}, src) == 0
    assert len(link.sent) == 1                          # verified, so passed on
    again = dict(good, sig=good["sig"][:-2] + ("00" if good["sig"][-2:] != "00" else "11"))
    assert n._handle({"type": "vote", "vote": again}, src) == 0
    assert len(link.sent) == 1                          # already counted: neither checked nor relayed
    forged = make_vote(g["chain_id"], devnet_wallet(2), "prevote", n.h, 0, "c" * 64)
    forged["sig"] = "00" * (len(forged["sig"]) // 2)
    assert n._handle({"type": "vote", "vote": forged}, src) == BAD_MSG
    stranger = make_vote(g["chain_id"], devnet_user("mallory"), "prevote", n.h, 0, "c" * 64)
    assert n._handle({"type": "vote", "vote": stranger}, src) == BAD_MSG
    assert len(link.sent) == 1                          # nothing unverified went out


def test_future_messages_are_bounded_and_not_relayed():
    from canary.ledger import make_vote
    from canary.net import FUTURE_VOTES
    g = devnet_genesis(4, trust_period=TRUST)
    n = Node(devnet_wallet(0), g, 1, [], T)
    link, src = _FakeLink(), _FakeLink()
    src.useful = 0
    n.conns.add(link)
    for i in range(FUTURE_VOTES + 50):
        v = make_vote(g["chain_id"], devnet_wallet(1), "prevote", n.h + 1, i, "d" * 64)
        n._handle({"type": "vote", "vote": v}, src)
    assert len(n.future) == FUTURE_VOTES
    assert not link.sent
    far = make_vote(g["chain_id"], devnet_wallet(1), "prevote", n.h + 500, 0, "d" * 64)
    n._handle({"type": "vote", "vote": far}, src)
    assert len(n.future) == FUTURE_VOTES                # too far ahead to keep


def test_a_peer_that_does_not_read_is_dropped_and_seen_ids_are_bounded():
    from canary.net import Seen
    from canary.p2p import Link, MAX_WRITE_BUFFER
    import pytest

    class Tr:
        def get_write_buffer_size(self):
            return MAX_WRITE_BUFFER + 1

    class W:
        transport, closed = Tr(), False

        def close(self):
            self.closed = True

        def write(self, b):
            raise AssertionError("must not write")
    w = W()
    link = Link(None, w, "peer", {}, None, None, True)
    with pytest.raises(ConnectionError):
        link.send({"type": "status"})
    assert w.closed
    s = Seen(cap=3)
    for i in range(10):
        s.add(i)
    assert len(s) == 3 and 9 in s and 0 not in s


def test_a_public_peer_cannot_point_us_at_internal_addresses():
    g = devnet_genesis(4, trust_period=TRUST)
    node = Node(devnet_wallet(0), g, 40300, [], T)

    class Fake:
        peer, initiator = devnet_user("mallory").address, False

        def __init__(self, ip):
            self.ip = ip
    mixed = ["127.0.0.1:26650", "10.0.0.5:26650", "192.168.1.9:26650", "169.254.0.1:26650", "[::1]:1", "8.8.8.8:26650"]
    node._handle({"type": "peers", "addrs": mixed}, Fake("8.8.4.4"))
    assert set(node.book) == {"8.8.8.8:26650"}
    local = Node(devnet_wallet(0), g, 40301, [], T)
    local._handle({"type": "peers", "addrs": mixed[:3]}, Fake("127.0.0.1"))      # a local test network may
    assert {"127.0.0.1:26650", "10.0.0.5:26650"} <= set(local.book)


def test_a_huge_line_before_the_handshake_is_refused_and_nobody_is_evicted_by_it():
    async def main():
        port = free_ports(1)[0]
        node = Node(devnet_wallet(0), devnet_genesis(4, trust_period=TRUST), port, [], T)
        await node.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"x" * (200 * 1024))
            try:
                await w.drain()
            except OSError:
                pass
            try:
                assert await asyncio.wait_for(r.read(1), 5) == b""                # dropped, not read to 8 MB
            except OSError:
                pass
            assert node.refused >= 1
            w.close()
        finally:
            await node.stop()
    run(main)


def test_a_refused_stake_transaction_leaves_the_sender_nonce_alone():
    from canary.ledger import TxError
    g = devnet_genesis(4, trust_period=TRUST)
    node = Node(devnet_wallet(0), g, 40302, [], T)
    ch = node.chain
    w = devnet_user("alice")
    ch.state.balances[w.address] = 10_000 * COIN
    big = make_stake(ch.chain_id, w, "bond", 5_000 * COIN, ch.min_fee, 0)        # moves too much power in one block
    st = ch.state
    before = (dict(st.nonces), list(st.moved))
    import copy
    work = copy.deepcopy(st)
    try:
        ch._apply_tx(work, big, st.height + 1)
    except TxError:
        pass
    assert work.nonces.get(w.address, 0) == 0 and work.moved == before[1]


def test_a_proposal_whose_body_was_altered_in_transit_is_dropped_and_the_real_one_still_counts():
    import copy
    from canary.net import proposal_msg
    g = devnet_genesis(4, trust_period=TRUST)
    probe = Node(devnet_wallet(0), g, 40310, [], T)
    who = probe.chain.proposer_for(probe.h, 0)
    w = next(devnet_wallet(i) for i in range(4) if devnet_wallet(i).address == who)
    node = Node(devnet_wallet(1 if w.address != devnet_wallet(1).address else 2), g, 40311, [], T)
    blk = node.chain.make_block(w, int(__import__("time").time()))
    m = {"type": "proposal", "height": node.h, "round": 0, "pol_round": -1, "block": blk, "validator": w.address,
         "keys": w.keys(), "sig": w.sign_ml(proposal_msg(node.chain_id, node.h, 0, blk["hash"], -1))}
    for tamper in (lambda b: b["txs"].append({"type": "commit", "chain": b["chain"], "c": "0" * 64}),
                   lambda b: b.__setitem__("time", b["time"] + 5),
                   lambda b: b.__setitem__("txs_root", "0" * 64)):
        bad = copy.deepcopy(m)
        tamper(bad["block"])
        assert node._on_proposal(bad) == "bad" and 0 not in node.proposals
    assert node._on_proposal(m) == "new" and node.proposals[0][0]["hash"] == blk["hash"]


def test_a_checkpoint_download_comes_from_one_peer_so_others_cannot_splice_blocks_in():
    g = devnet_genesis(4, trust_period=TRUST)
    node = Node(devnet_wallet(0), g, 40320, [], T, checkpoint={"height": 5, "hash": "ab" * 32})
    sent = []
    node._send = lambda link, m: sent.append((link, m))

    class P:
        pass
    a, b = P(), P()
    node.conns = {a, b}
    node._sync_blocks([{"height": 0}, {"height": 1}], a)
    assert [x["height"] for x in node.sync_buf] == [0, 1] and node.sync_src is a
    node._sync_blocks([{"height": 2, "evil": True}], b)                 # another peer's block is ignored
    assert [x["height"] for x in node.sync_buf] == [0, 1]
    node._sync_blocks([{"height": 2}], a)
    assert [x["height"] for x in node.sync_buf] == [0, 1, 2]
    node.conns = {b}                                                    # the source left: start again
    node._sync_blocks([{"height": 0}], b)
    assert [x["height"] for x in node.sync_buf] == [0] and node.sync_src is b


def test_query_answers_only_about_the_addresses_asked_and_hides_peers_from_strangers():
    g = devnet_genesis(4, trust_period=TRUST)
    node = Node(devnet_wallet(0), g, 40201, [], T)
    sent = []

    class Src:
        def __init__(self, ip):
            self.ip, self.peer = ip, "cnry1x"

    node._send = lambda link, m: sent.append(m)
    me, other = devnet_wallet(1).address, devnet_wallet(2).address
    node._handle({"type": "query"}, Src("8.8.4.4"))
    a = sent.pop()
    assert a["balances"] == {} and a["nonces"] == {} and a["bonds"] == {} and a["unbonding"] == []
    assert "peers" not in a and "banned" not in a and "n_peers" in a      # a stranger sees counts only
    node._handle({"type": "query", "addresses": [me, 7, None] + [other] * 100}, Src("8.8.4.4"))
    a = sent.pop()
    assert set(a["balances"]) == {me, other} and a["nonces"][me] == 0      # only what was asked, junk ignored
    node._handle({"type": "query", "addresses": "everything"}, Src("127.0.0.1"))
    a = sent.pop()
    assert a["balances"] == {} and "peers" in a                            # the operator on this machine sees peers
