"""Fair launch: no premine, open memory-hard mining for distribution, halving, difficulty retargeting."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary.cli import main as cli  # noqa: E402
from canary.launch import MAIN_PARAMS, VAULT_SHARE, launch_genesis, reward_at, schedule, solve  # noqa: E402
from canary.ledger import COIN, MAX_SUPPLY, Chain, TxError, canon, make_vote, sha  # noqa: E402
from canary.net import devnet_wallet  # noqa: E402
from canary.wallet import Wallet  # noqa: E402

A, B = (Wallet(bytes([i]) * 32, n).address for i, n in ((1, "a"), (2, "b")))


def toy(**params):
    w = devnet_wallet(0)
    g = launch_genesis("canary-test", [w.address], 0, "btc:00000000000000000001", ladder="toy", params=params)
    return Chain(g), w


def mine(c, to, start=0):
    return solve(c.chain_id, c.state.recent[-1], to, c.state.difficulty, c.work_n, start)


def test_launch_genesis_has_no_premine(tmp_path):
    c, w = toy()
    assert c.state.balances == {} and c.state.bonds == {w.address: 0}
    assert c.state.pot == c.state.minted == VAULT_SHARE == MAX_SUPPLY // 20
    # the CLI writes the same kind of genesis and prints the hash to publish before launch day
    out = tmp_path / "genesis.json"
    cli(["launch-genesis", str(out), "--validators", w.address, "--time", "1900000000", "--anchor", "btc:abc"])
    g = json.loads(out.read_text(encoding="utf-8"))
    assert g["alloc"] == {} and g["anchor"] == "btc:abc" and g["params"]["mine_bp"] == 8000
    assert Chain(g).state.tip == sha(canon(g))


def test_issuance_halves_and_stays_under_the_cap():
    r = MAIN_PARAMS["block_reward"]
    assert reward_at(0, r, 64) == r and reward_at(64, r, 64) == r // 2 and reward_at(64 * 70, r, 64) == 0
    s = schedule(MAIN_PARAMS, years=200)
    assert 0.52 < s[0]["share"] < 0.53                    # 5% vault + half of the mined 95% in four years
    assert 0.9999 < s[-1]["share"] <= 1.0


def test_work_pays_its_miner_once_and_cannot_be_redirected():
    c, w = toy(difficulty=256)
    tx = mine(c, A)
    c.add_tx(tx)
    c.produce(w, 1)
    assert c.state.bal(A) == c.work_pay(0) == 4 * COIN          # 10 CNRY * 80% / target 2
    assert c.state.bal(w.address) == 2 * COIN                   # the proposer keeps the other 20%
    with pytest.raises(TxError, match="already paid"):
        c.add_tx(tx)
    with pytest.raises(TxError, match="difficulty"):            # the hash covers the recipient
        c.add_tx(dict(tx, to=B))
    with pytest.raises(TxError, match="malformed work"):
        c.add_tx(dict(tx, extra=1))
    # a solution must build on one of the last work_window blocks
    old = solve(c.chain_id, c.state.recent[0], B, c.state.difficulty, c.work_n)
    for t in range(c.work_window):
        c.produce(w, 2 + t)
    with pytest.raises(TxError, match="recent block"):
        c.add_tx(old)


def test_a_block_carries_at_most_work_max_solutions():
    c, w = toy(difficulty=64)
    nonce = 0
    for _ in range(c.work_max + 1):
        tx = mine(c, A, nonce)
        nonce = tx["nonce"] + 1
        try:
            c.add_tx(tx)
        except TxError as e:
            assert "maximum" in str(e)
    b = c.produce(w, 1)
    assert sum(t["type"] == "work" for t in b["txs"]) == c.work_max
    assert c.state.bal(A) == c.work_max * c.work_pay(0)


def test_difficulty_follows_the_number_of_solutions():
    c, w = toy(difficulty=16, retarget=2)
    nonce = 0
    for t in range(2):                                        # 2 blocks x 4 solutions, target 2 x 2 = 4
        for _ in range(4):
            tx = mine(c, A, nonce)
            nonce = tx["nonce"] + 1
            c.add_tx(tx)
        c.produce(w, t + 1)
    assert c.state.difficulty == 32
    for t in range(2):                                        # nobody mines: it falls, by at most 4x
        c.produce(w, t + 3)
    assert c.state.difficulty == 8


def test_chain_without_mining_refuses_work():
    w = devnet_wallet(0)
    c = Chain({"chain_id": "x", "time": 0, "ladder": "toy", "validators": [{"address": w.address}]})
    with pytest.raises(TxError, match="no mining"):
        c.add_tx(solve("x", c.state.tip, A, 1, 16))


def test_blocks_respect_the_block_time():
    c, w = toy(block_time=10, bft_time=False)                   # proposer's clock; genesis time 0
    with pytest.raises(TxError, match="too early"):
        c.produce(w, 9)
    c.produce(w, 10)
    with pytest.raises(TxError, match="too early"):
        c.produce(w, 19)
    c.produce(w, 25)
    assert c.next_time() == 35


def _reseal(c, b, w, lc):
    """A proposer rewriting the last commit it carries: new root, recomputed hash, fresh signature."""
    import copy
    b = copy.deepcopy(b)
    b["last_commit"], b["lc_root"] = lc, sha(canon(lc))
    b["time"] = Chain.median_time(lc, c.last_vals) if lc.get("votes") else b["time"]
    b["hash"] = sha(canon(Chain._header(b)))
    b["sig"] = w.sign_ml(bytes.fromhex(b["hash"]))
    return b


def test_block_time_is_the_median_of_the_last_commit():
    import copy
    vs = [devnet_wallet(i) for i in range(4)]
    g = launch_genesis("canary-test", [v.address for v in vs], 0, "btc:00000000000000000001", ladder="toy",
                       params={"block_time": 5})
    c = Chain(g)
    b0 = c.make_block(vs[0], 5)
    # one clock far behind, one far ahead: the weighted median stays between the honest ones
    b0["cert"] = {"round": 0, "votes": [make_vote("canary-test", v, "precommit", 0, 0, b0["hash"], t)
                                        for v, t in zip(vs, (7, 50, 60, 9000))]}
    c.apply_block(b0)
    assert c.next_time() == 60
    b1 = c.make_block(vs[1], 12345)                             # the proposer's own clock is ignored
    assert b1["time"] == 60 and b1["last_commit"] == b0["cert"]
    c.execute(b1)
    lied = copy.deepcopy(b1)
    lied["time"] = 9000
    lied["hash"] = sha(canon(Chain._header(lied)))
    lied["sig"] = vs[1].sign_ml(bytes.fromhex(lied["hash"]))
    with pytest.raises(TxError, match="median"):
        c.execute(lied)
    # dropping the honest votes to pull the median: the certificate falls below two thirds
    with pytest.raises(TxError, match="two thirds"):
        c.execute(_reseal(c, b1, vs[1], {"round": 0, "votes": [b0["cert"]["votes"][i] for i in (0, 3)]}))
    # a precommit's time is signed: editing it breaks the vote
    forged = copy.deepcopy(b0["cert"])
    forged["votes"][2]["time"] = 8000
    with pytest.raises(TxError, match="invalid vote signature"):
        c.execute(_reseal(c, b1, vs[1], forged))
    # the median must still respect the block time
    early = {"round": 0, "votes": [make_vote("canary-test", v, "precommit", 0, 0, b0["hash"], 6) for v in vs]}
    with pytest.raises(TxError, match="too early"):
        c.execute(_reseal(c, b1, vs[1], early))


def test_first_validators_have_enough_power_for_newcomers_to_bond():
    from canary.ledger import make_stake
    from canary.net import devnet_user
    u = devnet_user("newcomer")
    for power, ok in ((1, False), (10, True)):
        w = devnet_wallet(0)
        g = launch_genesis("canary-test", [w.address], 0, "btc:x", ladder="toy", power=power)
        g["alloc"] = {u.address: 200 * COIN}
        c = Chain(g)
        tx = make_stake(c.chain_id, u, "bond", 100 * COIN, 10_000, 0)
        if ok:
            c.add_tx(tx)
            c.produce(w, 1)
            assert c.state.validators[u.address] == 1
        else:
            with pytest.raises(TxError, match="too much voting power"):
                c.add_tx(tx)


def test_genesis_power_fades_only_as_stake_replaces_it():
    from canary.ledger import make_stake
    from canary.net import devnet_user
    w, u = devnet_wallet(0), devnet_user("staker")
    g = launch_genesis("canary-test", [w.address], 0, "btc:x", ladder="toy")     # power 10, fades over 16 blocks
    g["alloc"] = {u.address: 2000 * COIN}
    c, wallets = Chain(g), {w.address: w, u.address: u}

    def step(t):
        vals = c.state.validators
        prop = wallets[max(vals, key=lambda a: (vals[a], a))]
        c.produce(prop, t, signers=[wallets[a] for a in vals])

    for t in range(20):                     # past the fade period, but nobody has bonded: nothing fades
        step(t)
    assert c.state.validators == {w.address: 10}
    powers = []
    for t in range(20, 80):
        if c.state.bonds.get(u.address, 0) < 1000 * COIN:
            try:
                c.add_tx(make_stake(c.chain_id, u, "bond", 100 * COIN, 10_000, c.state.nonces.get(u.address, 0)))
            except TxError as e:
                assert "too much voting power" in str(e)
        step(t)
        powers.append(dict(c.state.validators))
    # the set never held less than the genesis power while stake replaced it, and ends fully staked
    assert all(sum(p.values()) >= 10 for p in powers)
    assert any(0 < p.get(w.address, 0) < 10 for p in powers)
    assert c.state.validators == {u.address: 10} and c.state.gpow == {}
    assert c.snapshot()["genesis_power"] == 0


def test_genesis_power_fades_over_time_once_stake_exceeds_it():
    from canary.ledger import make_stake
    from canary.net import devnet_user
    w, u = devnet_wallet(0), devnet_user("staker")
    g = launch_genesis("canary-test", [w.address], 0, "btc:x", ladder="toy", params={"genesis_fade": 1000})
    g["alloc"] = {u.address: 5000 * COIN}
    c = Chain(g)
    for t in range(40):                     # stake grows to 30 power, well above the genesis 10
        vals = c.state.validators
        if c.state.bonds.get(u.address, 0) < 3000 * COIN:
            try:
                c.add_tx(make_stake(c.chain_id, u, "bond", 100 * COIN, 10_000, c.state.nonces.get(u.address, 0)))
            except TxError:
                pass
        ws = {w.address: w, u.address: u}
        c.produce(ws[max(vals, key=lambda a: (vals[a], a))], t, signers=[ws[a] for a in vals])
    assert c.state.validators[u.address] == 30
    # with stake above it, what is left follows the clock: 10 * (1 - h/1000) at height 39 is 9
    assert c.state.gpow == {w.address: 9} and c.genesis_target(c.state, 500) == 5


def test_scrypt_runs_once_per_solution_and_pending_work_is_capped(monkeypatch):
    import canary.launch as launch
    import canary.ledger as ledger
    from canary.ledger import make_transfer
    from canary.net import devnet_user
    c, w = toy()
    u = devnet_user("payer")
    c.state.balances[u.address] = 10 * COIN
    calls = []
    real = launch.work_hash
    monkeypatch.setattr(launch, "work_hash", lambda *a: calls.append(a) or real(*a))
    sols = [mine(c, devnet_user(f"m{i}").address) for i in range(3)]
    calls.clear()
    for tx in sols:
        c.add_tx(tx)
    assert len(calls) == 3                       # each solution hashed once, not again on later mempool passes
    c.add_tx(make_transfer(c.chain_id, u, w.address, COIN, 10_000, 0))
    c.make_block(w, 1)
    assert len(calls) == 3
    # a gate that refuses fresh checks stops new solutions, but not ones already checked
    c.work_gate = lambda: False
    with pytest.raises(TxError, match="budget"):
        c.add_tx(mine(c, devnet_user("m9").address))
    c.mempool = []
    c.add_tx(sols[0])
    c.work_gate = None
    monkeypatch.setattr(ledger, "MEMPOOL_WORK", 2)
    c.add_tx(sols[1])
    with pytest.raises(TxError, match="enough work"):
        c.add_tx(sols[2])


def test_nodes_ration_scrypt_per_ip_and_score_false_solutions(monkeypatch):
    import canary.net as net
    from canary.launch import meets, work_hash
    from canary.net import Node, devnet_genesis, devnet_user

    g = devnet_genesis(4, mining=True)
    g["params"]["difficulty"] = 64
    n = Node(devnet_wallet(0), g, 0)
    c = n.chain

    class Link:
        ip, peer = "203.0.113.7", "cnry1peer"

    prev, to = c.state.recent[-1], devnet_user("m").address
    bad = next(i for i in range(1000) if not meets(work_hash(c.chain_id, prev, to, i, c.work_n), 16))
    tx = {"type": "work", "chain": c.chain_id, "prev": prev, "to": to, "nonce": bad}
    assert n._handle({"type": "tx", "tx": tx}, Link()) == net.BAD_WORK          # 4 of these ban a peer
    assert 4 * net.BAD_WORK >= net.BAN_SCORE
    good = mine(c, to)
    assert not n._handle({"type": "tx", "tx": good}, Link()) and c.mempool == [good]
    # past the per-IP budget a fresh solution is dropped unchecked, and may still come from another peer
    other = mine(c, devnet_user("m2").address)
    n.work_buckets[Link.ip] = net.Bucket(0.0, 0.0, 0.0)
    m = {"type": "tx", "tx": other}
    assert not n._handle(m, Link()) and other not in c.mempool and net.msg_id(m) not in n.seen

    class Other:
        ip, peer = "198.51.100.9", "cnry1other"

    n._handle(m, Other())
    assert other in c.mempool


def test_nodes_wait_for_the_block_time():
    import asyncio
    import time
    from canary.net import Node, Timeouts
    from test_net import free_ports, run, until

    async def main():
        port = free_ports(1)[0]
        w = devnet_wallet(0)
        g = launch_genesis("canary-test", [w.address], int(time.time()), "btc:x", ladder="toy",
                           params={"block_time": 2})
        node = Node(w, g, port, [], Timeouts(propose=3, prevote=1.5, precommit=1.5, delta=1, commit=0.3))
        await node.start()
        try:
            await until(lambda: node.chain.state.height >= 3, 60)
            times = [g["time"]] + [b["time"] for b in node.chain.blocks]
            assert all(b - a >= 2 for a, b in zip(times, times[1:]))
            await asyncio.sleep(0)
        finally:
            await node.stop()
    run(main)


def test_launch_from_a_genesis_file_with_the_cli(tmp_path):
    """The launch path end to end: wallets and genesis from the CLI, a validator and a follower as separate
    processes, a miner paid on both."""
    import asyncio
    import subprocess
    import time
    from canary.net import request
    from test_net import free_ports, run, until

    py, root = sys.executable, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ, PYTHONUTF8="1")

    def canary(*args, d="op"):
        r = subprocess.run([py, "-m", "canary", "--dir", str(tmp_path / d), *args], cwd=root, env=env,
                           capture_output=True, text=True)
        assert r.returncode == 0, f"canary {args[:2]} failed: {r.stderr[-600:]} {r.stdout[-300:]}"
        return r.stdout

    val = canary("wallet", "val").split()[1]
    canary("wallet", "fol", d="fol")
    miner = canary("wallet", "miner", d="fol").split()[1]
    g = launch_genesis("canary-test", [val], int(time.time()) + 3, "btc:x", ladder="toy", params={"block_time": 1})
    gp = tmp_path / "genesis.json"
    gp.write_text(json.dumps(g), encoding="utf-8")
    p1, p2 = free_ports(2)
    procs = [subprocess.Popen([py, "-m", "canary", "--dir", str(tmp_path / d), "node", "--genesis", str(gp),
                               "--wallet", str(tmp_path / d / "wallets" / f"{name}.json"), "--port", str(port),
                               *(["--seeds", f"127.0.0.1:{p1}"] if d == "fol" else [])],
                              cwd=root, env=env, stdout=open(tmp_path / f"{d}.log", "w"), stderr=subprocess.STDOUT)
             for d, name, port in (("op", "val", p1), ("fol", "fol", p2))]

    async def main():
        async def q(port):
            try:
                return await request(port, {"type": "query", "addresses": [miner]}, chain_id="canary-test", timeout=3)
            except (OSError, asyncio.TimeoutError):
                return None
        info = {}

        async def poll(cond):
            end = time.monotonic() + 120
            while time.monotonic() < end:
                info[1], info[2] = await q(p1), await q(p2)
                if info[1] and info[2] and cond():
                    return
                await asyncio.sleep(0.5)
            raise TimeoutError(f"{info} | {(tmp_path / 'op.log').read_text()[-800:]}")
        await poll(lambda: info[2]["height"] >= 1)
        tx = solve("canary-test", info[2]["recent"][-1], miner, info[2]["difficulty"], info[2]["work_n"])
        await request(p2, {"type": "tx", "tx": tx}, chain_id="canary-test")       # sent to the follower
        await poll(lambda: all(info[k]["balances"].get(miner) == 4 * COIN for k in (1, 2)))
        assert info[1]["validators"] == {val: 10}
    try:
        run(main)
        # the miner pays the validator through the follower, from the command line
        canary("tx", "send", val, "1.5", "--wallet", str(tmp_path / "fol" / "wallets" / "miner.json"),
               "--port", str(p2), "--chain", "canary-test", d="fol")
        out = ""
        for _ in range(60):
            out = canary("status", "--port", str(p1), "--chain", "canary-test", "--address", miner)
            if "nonce 1" in out:
                break
            time.sleep(1)
        assert "validators 1 (power 10)" in out and "balance 2.49990000 CNRY" in out and "nonce 1" in out, out
    finally:
        for p in procs:
            p.kill()
            p.wait()


def test_testnet_genesis_keeps_the_main_rules_on_a_shorter_clock(tmp_path):
    from canary.launch import NETWORKS, TESTNET_PARAMS
    from canary.ledger import Chain
    w = devnet_wallet(0)
    out = tmp_path / "t.json"
    cli(["launch-genesis", str(out), "--network", "testnet", "--validators", w.address, "--time", "0",
         "--anchor", "btc:x"])
    g = json.loads(out.read_text(encoding="utf-8"))
    c = Chain(g)
    assert g["chain_id"] == "canary-testnet-1" and g["ladder"] == "main" and g["alloc"] == {}
    assert c.block_reward == MAIN_PARAMS["block_reward"] and c.bft_time and c.block_time == 60
    for name, (_, p) in NETWORKS.items():                 # checkpoints must outlast trust: trust < unbonding
        ch = Chain(launch_genesis("x", [w.address], 0, "btc:x", network=name))
        assert ch.trust_period < ch.unbond_blocks * ch.block_time, name
    assert TESTNET_PARAMS["genesis_fade"] < MAIN_PARAMS["genesis_fade"]


def test_seeds_may_be_given_by_name_but_learned_addresses_may_not():
    from canary.net import Node, devnet_genesis, norm_addr
    n = Node(devnet_wallet(0), devnet_genesis(4), 0, ["localhost:4567", "no-such-host.invalid:1", "10.1.2.3:26656"])
    assert "127.0.0.1:4567" in n.book and "10.1.2.3:26656" in n.book and len(n.book) == 2
    assert norm_addr("localhost:4567") is None              # a peer's address list is never resolved


def test_nodes_append_blocks_to_a_log_and_survive_a_torn_last_line(tmp_path):
    from canary.net import Node
    c, w = toy()
    n = Node(w, c.genesis, 0, data_dir=str(tmp_path))
    log = tmp_path / "chain.jsonl"
    for t in range(3):
        n.chain.produce(w, t)
        n._save()
    first = log.read_text(encoding="utf-8")
    assert first.count("\n") == 4                          # genesis + 3 blocks
    n.chain.produce(w, 3)
    n._save()
    assert log.read_text(encoding="utf-8").startswith(first)   # appended, not rewritten
    with open(log, "a", encoding="utf-8") as f:
        f.write('{"height": 4, "tor')                       # a crash in the middle of a write
    m = Node(w, c.genesis, 0, data_dir=str(tmp_path))
    assert m.chain.state.height == 3 and m.chain.state.tip == n.chain.state.tip
    m.chain.produce(w, 4)
    m._save()                                             # the torn line is dropped by a full rewrite
    assert Chain.load_log(str(log)).state.height == 4
    # a chain.json from an older version is read, then replaced by the log
    (tmp_path / "old").mkdir()
    c.save(str(tmp_path / "old" / "chain.json"))
    o = Node(w, c.genesis, 0, data_dir=str(tmp_path / "old"))
    assert o.chain.state.height == c.state.height
    o._save()
    assert (tmp_path / "old" / "chain.jsonl").exists() and not (tmp_path / "old" / "chain.json").exists()


def test_registered_keys_and_single_certificates_keep_blocks_small(tmp_path):
    from canary.ledger import certify
    from canary.net import Node
    vs = [devnet_wallet(i) for i in range(3)]
    g = launch_genesis("canary-test", [v.address for v in vs], 0, "btc:x", ladder="toy")
    c = Chain(g)
    c.produce(vs[0], 0, signers=vs)
    assert c.state.keys.keys() == {vs[0].address}              # learned from the first proposer
    c.produce(vs[1], 1, signers=vs)                            # its last_commit carries everyone's keys
    assert c.state.keys.keys() == {v.address for v in vs}
    b = c.make_block(vs[2], 2)
    assert "proposer_keys" not in b
    certify("canary-test", b, vs, t=2, known=c.state.keys)
    assert all("keys" not in v for v in b["cert"]["votes"])
    c.apply_block(b)
    # a vote without keys from a validator the chain does not know is refused
    stranger = devnet_wallet(7)
    d = Chain(launch_genesis("canary-test", [stranger.address], 0, "btc:x", ladder="toy"))
    blk = d.make_block(stranger, 0)
    with pytest.raises(TxError, match="unknown validator keys"):
        d.apply_block(certify("canary-test", blk, [stranger], t=0, known={stranger.address: 1}))
    # only the tip keeps its certificate; the others are rebuilt from the next block's last_commit
    c.produce(vs[0], 3, signers=vs)                             # steady state: every key registered
    assert [("cert" in x) for x in c.blocks] == [False, False, False, True]
    assert c.block_with_cert(1)["cert"] == c.blocks[2]["last_commit"]
    stored = len(json.dumps({k: v for k, v in c.blocks[3].items() if k != "cert"}))
    assert stored < 22_000                                      # was about 55 KB with keys and two certificates
    # the log keeps one copy of each certificate and replays to the same state
    n = Node(vs[0], g, 0, data_dir=str(tmp_path))
    n.chain = c
    n._save()
    again = Chain.load_log(str(tmp_path / "chain.jsonl"))
    assert again.state.tip == c.state.tip and again.state.keys == c.state.keys
    # a stale tip file (crash between the two writes) drops the last block, to be fetched again
    (tmp_path / "chain.jsonl.tip").write_text(json.dumps({"height": 1, "hash": "x", "cert": {}}), encoding="utf-8")
    short = Chain.load_log(str(tmp_path / "chain.jsonl"))
    assert short.state.height == 2 and short.log_torn


def test_new_wallets_are_hardened_unless_plain_is_asked_for(tmp_path):
    import json
    import subprocess
    py, root = sys.executable, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def make(name, *flags):
        r = subprocess.run([py, "-m", "canary", "--dir", str(tmp_path), "wallet", name, *flags], cwd=root,
                           env=dict(os.environ, PYTHONUTF8="1"), capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return json.loads((tmp_path / "wallets" / f"{name}.json").read_text())
    assert make("a")["hardened"] is True
    assert make("b", "--plain")["hardened"] is False
    assert make("c", "--hardened")["hardened"] is True
    assert make("a2")["address"] != make("b2", "--plain")["address"]


def test_an_encrypted_wallet_opens_only_with_its_passphrase_and_stays_encrypted(tmp_path, monkeypatch):
    from canary.wallet import WalletLocked
    p = str(tmp_path / "w.json")
    w = Wallet.create("secret", True)
    w.passphrase = "correct horse"
    w.save(p)
    raw = open(p, encoding="utf-8").read()
    assert w.seed.hex() not in raw and '"seed"' not in raw and w.address in raw
    assert Wallet.load(p, "correct horse").address == w.address
    with pytest.raises(WalletLocked):
        Wallet.load(p, "wrong")
    d = json.loads(raw)
    d["enc"]["ct"] = ("0" if d["enc"]["ct"][0] != "0" else "1") + d["enc"]["ct"][1:]
    with pytest.raises(WalletLocked):
        Wallet.from_json(d, "correct horse")                         # a changed file is refused
    monkeypatch.setenv("CANARY_PASSPHRASE", "correct horse")
    again = Wallet.load(p)                                           # a service reads it from the environment
    again.save(p)                                                    # saving again must not write the seed in the clear
    assert again.seed.hex() not in open(p, encoding="utf-8").read()
    monkeypatch.delenv("CANARY_PASSPHRASE")
    monkeypatch.setattr("sys.stdin", open(os.devnull))
    with pytest.raises(WalletLocked):
        Wallet.load(p)                                               # no passphrase and no terminal: refused, not guessed


def test_cli_encrypts_an_existing_wallet_and_still_shows_its_address(tmp_path, monkeypatch):
    monkeypatch.setenv("CANARY_PASSPHRASE", "pw for tests")
    d = str(tmp_path / "dd")
    assert cli(["--dir", d, "wallet", "plain1", "--encrypt"]) is None
    f = os.path.join(d, "wallets", "plain1.json")
    assert "enc" in json.load(open(f, encoding="utf-8"))
    a = json.load(open(f, encoding="utf-8"))["address"]
    assert cli(["--dir", d, "wallet", "open1"]) is None              # a plain one alongside it
    g = os.path.join(d, "wallets", "open1.json")
    before = Wallet.load(g).address
    cli(["--dir", d, "encrypt", g])
    assert json.load(open(g, encoding="utf-8")).get("seed") is None
    assert Wallet.load(g).address == before
    assert a.startswith("cnry1")


def test_the_miner_survives_a_node_that_does_not_answer_for_a_while(monkeypatch):
    import canary.launch as L
    import canary.net as N
    monkeypatch.setattr("time.sleep", lambda s: None)
    g = launch_genesis("canary-test", [A], 0, "btc:x", network="testnet", params={"difficulty": 1, "work_n": 16})
    c = Chain(g)
    sent, calls = [], {"n": 0}

    async def fake(port, msg, host="x", chain_id="", **kw):
        calls["n"] += 1
        if calls["n"] <= 3:
            raise OSError("busy")                                   # the node is restarting
        if msg["type"] == "query":
            return {"mine_bp": c.mine_bp, "recent": list(c.state.recent), "difficulty": c.state.difficulty, "work_n": c.work_n}
        sent.append(msg)
    monkeypatch.setattr(N, "request", fake)
    logs = []
    L.mine_loop("x", 1, A, "canary-test", count=1, log=logs.append)
    assert len(sent) == 1 and any("retrying" in x for x in logs)
    calls["n"] = -10**9                                             # a node that never answers ends the run with a clear message
    monkeypatch.setattr(N, "request", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    with pytest.raises(SystemExit, match="giving up"):
        L.mine_loop("x", 1, A, "canary-test", count=1, log=lambda *_: None)
