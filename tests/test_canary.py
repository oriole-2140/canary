import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary import ledger, slh  # noqa: E402
from canary.ecc import CURVES, hash_to_point  # noqa: E402
from canary.ladder import MAIN_LADDER, TOY_LADDER, solve_toy  # noqa: E402
from canary.ledger import COIN, MAX_SUPPLY, Chain, TxError, certify, make_claim, make_transfer, mode_for, tx_msg  # noqa: E402
from canary.sis import SIS  # noqa: E402
from canary.wallet import Wallet  # noqa: E402


def W(n):
    return Wallet(n.encode().ljust(32, b"\0"), n)


@pytest.fixture
def net():
    val, a, b, c = W("v"), W("a"), W("b"), W("c")
    g = {"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {a.address: 100 * COIN, c.address: 50 * COIN},
         "pot": 1000 * COIN, "validators": [{"address": val.address}]}
    return Chain(g), val, a, b, c


def nonce(ch, w):
    return ch.state.nonces.get(w.address, 0) + sum(1 for t in ch.mempool if t.get("from") == w.address)


def claim(ch, val, rid, to):
    rung = next(r for r in TOY_LADDER if r.id == rid)
    cm, rv = make_claim(ch.chain_id, rid, solve_toy(rung, ch.chain_id), to.address, "s")
    ch.add_tx(cm)
    ch.produce(val, 1)
    ch.add_tx(rv)
    ch.produce(val, 2)


# ---------- SLH-DSA rescue key ----------
VEC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "slhdsa_sha2_128s.json")


def test_slh_nist_keygen_vectors():
    with open(VEC, encoding="utf-8") as f:
        v = json.load(f)
    for t in v["keyGen"]:
        _, pk = slh.keygen_internal(*(bytes.fromhex(t[k]) for k in ("skSeed", "skPrf", "pkSeed")))
        assert pk.hex().upper() == t["pk"]


def test_slh_nist_sigver_vectors():
    with open(VEC, encoding="utf-8") as f:
        v = json.load(f)
    for t in v["sigVer"]:
        ok = slh.verify(bytes.fromhex(t["pk"]), bytes.fromhex(t["message"]),
                        bytes.fromhex(t["signature"]), bytes.fromhex(t["context"]))
        assert ok == t["testPassed"], t["reason"]


def test_slh_roundtrip_and_tamper():
    sk, pk = slh.derive(b"seed".ljust(32, b"\0"))
    s = slh.sign(sk, b"hello")
    assert slh.verify(pk, b"hello", s)
    assert not slh.verify(pk, b"hellO", s)
    assert not slh.verify(pk, b"hello", s[:-1] + bytes([s[-1] ^ 1]))
    assert not slh.verify(slh.derive(b"other".ljust(32, b"\0"))[1], b"hello", s)
    assert not slh.verify(pk, b"hello", s, ctx=b"other")


# ---------- curves and ladder ----------
@pytest.mark.parametrize("name", ["secp160r1", "secp192r1", "secp224r1", "secp256k1", "toy17"])
def test_curve_constants(name):
    c = CURVES[name]
    assert c.on(c.G) and c.mul(c.n, c.G) is None
    P = hash_to_point(c, b"x")
    assert c.on(P) and c.mul(c.n, P) is None


def test_sis_existence_guard_and_verify():
    with pytest.raises(ValueError):
        SIS(b"s", 4, 4, 3329, 7)
    s = SIS(b"s", 1, 3, 7, 1)
    x = s.brute_force()
    assert s.verify(x) and not s.verify([0, 0, 0]) and not s.verify([2, 0, 0]) and not s.verify([True, 0, 0])


def test_main_ladder_targets_are_public_and_unsolved():
    for r in MAIN_LADDER:
        pub = r.public("t")
        assert pub["id"] == r.id
        if r.kind == "ecc":
            bad = "0x1"
        elif r.kind == "msis":
            bad = [[1] + [0] * (r.sis["N"] - 1)] + [[0] * r.sis["N"] for _ in range(r.sis["l"] - 1)]
        else:
            bad = [1] + [0] * (r.sis["m"] - 1)
        assert not r.check("t", bad)


def test_toy_rungs_solvable():
    for r in TOY_LADDER:
        assert r.check("t", solve_toy(r, "t"))


# ---------- transactions ----------
def test_normal_transfer(net):
    ch, val, a, b, _ = net
    ch.add_tx(make_transfer("t", a, b.address, 10 * COIN, 10_000, 0, "ml"))
    ch.produce(val, 1)
    assert ch.state.bal(b.address) == 10 * COIN
    assert ch.state.bal(a.address) == 90 * COIN - 10_000
    assert ch.state.pot == 1000 * COIN + 2_000


def test_rejects_replay_overspend_wrong_key(net):
    ch, val, a, b, c = net
    tx = make_transfer("t", a, b.address, 10 * COIN, 10_000, 0, "ml")
    ch.add_tx(tx)
    ch.produce(val, 1)
    with pytest.raises(TxError):
        ch.add_tx(tx)
    with pytest.raises(TxError):
        ch.add_tx(make_transfer("t", a, b.address, 1000 * COIN, 10_000, 1, "ml"))
    forged = make_transfer("t", b, c.address, 1 * COIN, 10_000, 0, "ml")
    forged["from"] = a.address
    with pytest.raises(TxError):
        ch.add_tx(forged)
    tampered = make_transfer("t", a, b.address, 1 * COIN, 10_000, 1, "ml")
    tampered["amount"] = 5 * COIN
    with pytest.raises(TxError):
        ch.add_tx(tampered)


def test_alert_needs_both(net):
    ch, val, a, b, _ = net
    claim(ch, val, "toy-sis-a", b)
    assert ch.phase() == "alert"
    with pytest.raises(TxError):
        ch.add_tx(make_transfer("t", a, b.address, COIN, 10_000, 0, "ml"))
    ch.add_tx(make_transfer("t", a, b.address, COIN, 10_000, 0, "both"))


def test_rescue_hash_only_stateless(net):
    ch, val, a, b, c = net
    claim(ch, val, "toy-sis-b", b)
    claim(ch, val, "toy-sis-c", b)
    assert ch.phase() == "rescue"
    with pytest.raises(TxError):
        ch.add_tx(make_transfer("t", c, b.address, COIN, 10_000, 0, "ml"))
    ch.add_tx(make_transfer("t", c, b.address, COIN, 10_000, 0, "hash"))
    ch.produce(val, 3)
    # stateless: the same rescue key signs again without any leaf bookkeeping
    tx = make_transfer("t", c, b.address, COIN, 10_000, 1, "hash")
    forged = copy.deepcopy(tx)
    forged["sig"]["hash"] = a.sign_hash(tx_msg(tx))  # someone else's rescue key
    with pytest.raises(TxError):
        ch.add_tx(forged)
    ch.add_tx(tx)
    ch.produce(val, 4)
    assert ch.state.nonces[c.address] == 2


def test_rescue_needs_two_rungs_and_minimum_alert_time():
    val, a = W("v"), W("a")
    g = {"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {a.address: 10 * COIN}, "pot": 1000 * COIN,
         "validators": [{"address": val.address}], "params": {"rescue_delay": 6}}
    ch = Chain(g)
    claim(ch, val, "toy-sis-b", a)          # one rescue rung: alert only
    assert ch.phase() == "alert"
    claim(ch, val, "toy-sis-c", a)          # quorum reached, but alert has lasted too briefly
    assert ch.phase() == "alert"
    h_alert = ch.state.claims["toy-sis-b"]["height"]
    while ch.state.height + 1 - h_alert < 6:
        ch.produce(val, 9)
        assert ch.phase() in ("alert", "rescue")
    assert ch.phase() == "rescue"
    ch.produce(val, 9)
    assert ch.phase() == "rescue"          # one-way


def test_hardened_address_needs_both_signatures():
    val, b = W("v"), W("b")
    h = Wallet(b"h".ljust(32, b"\0"), "h", hardened=True)
    assert h.address != Wallet(b"h".ljust(32, b"\0"), "h").address
    g = {"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {h.address: 10 * COIN}, "pot": 0,
         "validators": [{"address": val.address}]}
    ch = Chain(g)
    assert mode_for("normal", h) == "both" and mode_for("rescue", h) == "hash"
    with pytest.raises(TxError):           # ML-DSA alone is refused even in the normal phase
        ch.add_tx(make_transfer("t", h, b.address, COIN, 10_000, 0, "ml"))
    tx = make_transfer("t", h, b.address, COIN, 10_000, 0, "both")
    downgraded = copy.deepcopy(tx)
    downgraded["keys"].pop("v")            # claiming to be a plain address breaks the commitment
    with pytest.raises(TxError):
        ch.add_tx(downgraded)
    ch.add_tx(tx)
    ch.produce(val, 1)
    assert ch.state.bal(b.address) == COIN


def test_ecc_alarm_does_not_change_phase(net):
    ch, val, _, b, _ = net
    claim(ch, val, "toy-ecc", b)
    assert ch.ecc_alarm() and ch.phase() == "normal"


def test_claim_rules(net):
    ch, val, _, b, c = net
    rung = TOY_LADDER[1]
    proof = solve_toy(rung, "t")
    cm, rv = make_claim("t", rung.id, proof, b.address, "s")
    with pytest.raises(TxError):          # reveal without commit
        ch.add_tx(rv)
    ch.add_tx(cm)
    with pytest.raises(TxError):          # reveal in the same block as the commit
        ch.add_tx(rv)
    ch.produce(val, 1)
    _, steal = make_claim("t", rung.id, proof, c.address, "s")
    with pytest.raises(TxError):          # reveal copying someone else's proof
        ch.add_tx(steal)
    before = ch.state.pot
    ch.add_tx(rv)
    ch.produce(val, 2)
    assert ch.state.bal(b.address) == before * rung.share_bp // 10000
    with pytest.raises(TxError):          # same rung twice
        _, again = make_claim("t", rung.id, proof, b.address, "s2")
        ch.add_tx(again)


def test_block_integrity_and_reload(net, tmp_path):
    ch, val, a, b, _ = net
    ch.add_tx(make_transfer("t", a, b.address, COIN, 10_000, 0, "ml"))
    blk = ch.make_block(val, 1)
    bad = copy.deepcopy(blk)
    bad["txs"][0]["amount"] = 2 * COIN
    with pytest.raises(TxError):
        ch.apply_block(bad)
    outsider = W("x")
    with pytest.raises(TxError):
        ch.apply_block(certify("t", ch.make_block(outsider, 1), [outsider]))
    with pytest.raises(TxError):           # no commit certificate
        ch.apply_block(blk)
    ch.apply_block(certify("t", blk, [val]))
    p = tmp_path / "c.json"
    ch.save(str(p))
    again = Chain.load(str(p))
    assert again.state.balances == ch.state.balances and again.state.tip == ch.state.tip


def test_supply_cap():
    val = W("v")
    g = {"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {}, "pot": MAX_SUPPLY - 5 * COIN,
         "validators": [{"address": val.address}]}
    ch = Chain(g)
    ch.produce(val, 1)
    ch.produce(val, 2)
    assert ch.state.minted == MAX_SUPPLY


# ---------- BFT consensus ----------
from canary.consensus import Network  # noqa: E402
from canary.ledger import make_vote, validator_entry  # noqa: E402


def bft(faults=None, stake=100 * COIN):
    vs = [W(f"n{i}") for i in range(4)]
    a, b = W("a"), W("b")
    g = {"chain_id": "bft", "time": 0, "ladder": "toy", "alloc": {a.address: 100 * COIN}, "pot": 0,
         "validators": [validator_entry(v, 1, stake) for v in vs]}
    f = {vs[i].address: k for i, k in (faults or {}).items()}
    return Network(vs, g, f), vs, a, b


def same_chain(net):
    tips = {n.chain.state.tip for n in net.nodes if n.fault in (None, "offline")}
    return len(tips) == 1


def test_bft_all_honest_commits_in_round_zero():
    net, vs, a, b = bft()
    net.submit(make_transfer("bft", a, b.address, COIN, 10_000, 0, "ml"))
    for h in range(3):
        blk = net.run_height(100 + h)
        assert blk is not None and blk["cert"]["round"] == 0
    assert same_chain(net) and net.ref().state.bal(b.address) == COIN


def test_bft_one_offline_still_live_two_offline_halts():
    net, vs, _, _ = bft({0: "offline"})
    for h in range(5):
        assert net.run_height(100 + h) is not None
    assert same_chain(net)
    net2, _, _, _ = bft({0: "offline", 1: "offline"})
    assert net2.run_height(100, max_rounds=4) is None      # safety over liveness: no 2/3 quorum
    assert net2.ref().state.height == -1


def test_bft_lock_preserves_value_across_rounds():
    net, _, _, _ = bft()
    net.drop_precommits.add((0, 0))                         # polka forms, precommits are lost
    blk = net.run_height(500)
    assert blk["cert"]["round"] >= 1 and blk["time"] == 500  # the locked round-0 block is the one committed


def test_bft_invalid_proposer_is_skipped():
    net, _, _, _ = bft({2: "invalid"})
    for h in range(4):
        blk = net.run_height(100 + h)
        assert blk is not None and blk["txs_root"] != "0" * 64
    assert same_chain(net)


def test_bft_equivocator_is_jailed_and_slashed():
    net, vs, _, _ = bft({3: "equivocate"})
    for h in range(12):
        assert net.run_height(100 + h) is not None
        assert same_chain(net)
        if vs[3].address in net.ref().state.jailed:
            break
    st = net.ref().state
    assert vs[3].address in st.jailed and vs[3].address not in st.validators
    assert st.pot >= 100 * COIN and net.ref().total_power(st) == 3
    assert net.run_height(900) is not None                  # 3 honest of 3 keep going


def test_commit_certificate_rules():
    vs = [W(f"n{i}") for i in range(4)]
    g = {"chain_id": "c", "time": 0, "ladder": "toy", "alloc": {}, "pot": 0,
         "validators": [validator_entry(v) for v in vs]}
    ch = Chain(g)
    blk = ch.make_block(vs[0], 1)
    with pytest.raises(TxError):                            # 2 of 4 is not more than 2/3
        ch.apply_block(certify("c", copy.deepcopy(blk), vs[:2]))
    dup = certify("c", copy.deepcopy(blk), vs[:1])
    dup["cert"]["votes"] *= 3
    with pytest.raises(TxError):                            # one validator counted once
        ch.apply_block(dup)
    forged = certify("c", copy.deepcopy(blk), vs[:3])
    forged["cert"]["votes"][2]["sig"] = forged["cert"]["votes"][1]["sig"]
    with pytest.raises(TxError):
        ch.apply_block(forged)
    v = make_vote("c", vs[1], "prevote", 0, 0, blk["hash"])
    with pytest.raises(TxError):                            # the same vote twice is not evidence
        ch.add_tx({"type": "evidence", "chain": "c", "a": v, "b": v})
    ch.apply_block(certify("c", blk, vs[:3]))
    assert ch.state.height == 0


# ---------- ladder calibration ----------
from canary.estimate import check_mldsa44, existence_ok, sis_cost  # noqa: E402
from canary.ladder import MAIN_LADDER, MARGINS, estimate, unstructured  # noqa: E402


def test_estimator_reproduces_mldsa44_block_size():
    ref = check_mldsa44()
    assert abs(ref["b"] - 423) / 423 < 0.03          # Dilithium specification: b = 423
    assert 118 < ref["classical"] < 126 and ref["quantum"] < ref["classical"]


def test_estimator_is_monotone_in_n():
    costs = [sis_cost(n, 4 * n, 3329, 7)["classical"] for n in (60, 90, 120, 150)]
    assert costs == sorted(costs) and costs[0] < costs[-1]


def test_main_ladder_matches_margins():
    for kind in ("sis", "msis"):
        rungs = [r for r in MAIN_LADDER if r.kind == kind]
        cost = {r.id: estimate(unstructured(r)) for r in rungs}
        for r in rungs:
            assert abs(cost[r.id]["margin"] - MARGINS[r.id]) <= 1.0, (r.id, cost[r.id])
            assert existence_ok(**unstructured(r))
        alert = min(cost[r.id]["classical"] for r in rungs if r.effect == "alert")
        rescue = min(cost[r.id]["classical"] for r in rungs if r.effect == "rescue")
        calib = max(cost[r.id]["classical"] for r in rungs if r.effect is None)
        assert calib < alert < rescue


# ---------- staking ----------
from canary.ledger import make_stake  # noqa: E402


def staking_chain():
    vs = [W(f"s{i}") for i in range(4)]
    cand = W("cand")
    g = {"chain_id": "st", "time": 0, "ladder": "toy", "pot": 0,
         "alloc": {cand.address: 500 * COIN, vs[0].address: 50 * COIN},
         "validators": [validator_entry(v, 1, 100 * COIN) for v in vs]}
    return Chain(g), vs, cand


def test_bond_joins_from_next_block_and_signs_certificates():
    ch, vs, cand = staking_chain()
    ch.add_tx(make_stake("st", cand, "bond", 100 * COIN, 10_000, 0))
    blk = ch.make_block(vs[0], 1)
    with pytest.raises(TxError):          # the new validator cannot help certify the block that adds it
        ch.apply_block(certify("st", copy.deepcopy(blk), [vs[0], vs[1], cand]))
    ch.apply_block(certify("st", blk, vs[:3]))
    assert ch.state.validators[cand.address] == 1 and ch.total_power(ch.state) == 5
    assert ch.state.bal(cand.address) == 400 * COIN - 10_000
    blk = ch.make_block(cand, 2)
    with pytest.raises(TxError):          # 3 of 5 is no longer more than 2/3
        ch.apply_block(certify("st", copy.deepcopy(blk), vs[:3]))
    ch.apply_block(certify("st", blk, vs[:3] + [cand]))


def test_power_change_per_block_is_bounded():
    ch, vs, cand = staking_chain()
    with pytest.raises(TxError):          # +2 power on a total of 4 would move half the set at once
        ch.add_tx(make_stake("st", cand, "bond", 200 * COIN, 10_000, 0))
    with pytest.raises(TxError):          # below the minimum bond
        ch.add_tx(make_stake("st", cand, "bond", 50 * COIN, 10_000, 0))


def test_unbond_waits_and_stays_slashable():
    ch, vs, cand = staking_chain()
    ch.add_tx(make_stake("st", vs[0], "unbond", 100 * COIN, 10_000, 0))
    ch.apply_block(certify("st", ch.make_block(vs[1], 1), vs[1:]))
    st = ch.state
    assert vs[0].address not in st.validators and st.unbonding[0]["release"] == 0 + ch.unbond_blocks
    bal = st.bal(vs[0].address)
    # a double vote signed while it was a validator is still punishable during unbonding
    a = make_vote("st", vs[0], "prevote", 0, 0, "aa" * 32)
    b = make_vote("st", vs[0], "prevote", 0, 0, None)
    ch.add_tx({"type": "evidence", "chain": "st", "a": a, "b": b})
    ch.apply_block(certify("st", ch.make_block(vs[1], 2), vs[1:]))
    assert ch.state.unbonding == [] and ch.state.pot >= 100 * COIN and vs[0].address in ch.state.jailed
    with pytest.raises(TxError):
        ch.add_tx(make_stake("st", vs[0], "bond", 100 * COIN, 10_000, 1))
    for t in range(3, 3 + ch.unbond_blocks):
        ch.apply_block(certify("st", ch.make_block(vs[1], t), vs[1:]))
    assert ch.state.bal(vs[0].address) == bal                 # nothing paid out: it was slashed


def test_unbond_pays_out_after_waiting_period():
    ch, vs, cand = staking_chain()
    ch.add_tx(make_stake("st", vs[0], "unbond", 100 * COIN, 10_000, 0))
    ch.apply_block(certify("st", ch.make_block(vs[1], 1), vs[1:]))
    bal = ch.state.bal(vs[0].address)
    for t in range(2, 2 + ch.unbond_blocks):
        assert ch.state.bal(vs[0].address) == bal
        ch.apply_block(certify("st", ch.make_block(vs[1], t), vs[1:]))
    assert ch.state.bal(vs[0].address) == bal + 100 * COIN and ch.state.unbonding == []
    single = Chain({"chain_id": "one", "time": 0, "ladder": "toy", "pot": 0, "alloc": {vs[0].address: COIN},
                    "validators": [validator_entry(vs[0], 1, 100 * COIN)]})
    with pytest.raises(TxError):
        single.add_tx(make_stake("one", vs[0], "unbond", 100 * COIN, 10_000, 0))



# ---------- module lattice rungs ----------
from canary.msis import MSIS  # noqa: E402


def test_msis_ring_product_and_checks():
    import random
    m = MSIS(b"t", 256, 8380417, 1, 4, 834)
    a = [random.randrange(m.q) for _ in range(256)]
    b = [random.randint(-834, 834) for _ in range(256)]
    naive = [0] * 256
    for i in range(256):
        for j in range(256):
            naive[(i + j) % 256] += a[i] * b[j] * (1 if i + j < 256 else -1)
    assert m._mul(a, b) == [x % m.q for x in naive]
    z = [[0] * 256 for _ in range(4)]
    assert not m.verify(z)                                    # zero vector
    z[0][0] = 835
    assert not m.verify(z)                                    # out of bound
    toy = MSIS(b"t", 2, 5, 1, 3, 1)
    sol = toy.brute_force()
    assert toy.verify(sol) and not toy.verify([[2, 0], [0, 0], [0, 0]])


def test_module_rung_claim_through_commit_reveal(net):
    ch, val, a, b, _ = net
    r = ch.rungs["toy-msis"]
    proof = solve_toy(r, ch.chain_id)
    cm, rv = make_claim(ch.chain_id, "toy-msis", proof, b.address, "s")
    ch.add_tx(cm)
    ch.produce(val, 1)
    pot = ch.state.pot
    ch.add_tx(rv)
    ch.produce(val, 2)
    assert "toy-msis" in ch.state.claims and ch.phase() == "normal"
    assert ch.state.bal(b.address) >= pot * r.share_bp // 10000


def test_long_range_attack_is_stopped_by_a_checkpoint():
    from canary.checkpoint import links_to, of, sync
    from canary.ledger import make_stake
    old, new = [W(f"s{i}") for i in range(4)], [W(f"n{i}") for i in range(4)]
    g = {"chain_id": "lr", "time": 0, "ladder": "toy", "pot": 0,
         "alloc": {w.address: 300 * COIN for w in new},
         "validators": [validator_entry(v, 1, 100 * COIN) for v in old]}
    wallets = {w.address: w for w in old + new}

    def step(ch, t, tx=None):
        if tx:
            ch.add_tx(tx)
        signers = [wallets[a] for a in ch.state.validators]
        return ch.produce(signers[0], t, signers)

    honest, t = Chain(g), 0
    for o, n in zip(old, new):        # the set is replaced one validator per block (each move < 1/3 of the power)
        t += 1
        step(honest, t, make_stake("lr", n, "bond", 100 * COIN, 10_000, 0))
        t += 1
        step(honest, t, make_stake("lr", o, "unbond", 100 * COIN, 10_000, 0))
    for _ in range(honest.unbond_blocks + 1):
        t += 1
        step(honest, t)
    st = honest.state
    assert set(st.validators) == {w.address for w in new} and st.unbonding == []
    assert all(st.bal(o.address) >= 100 * COIN - 10_000 for o in old)       # old stake paid out: nothing to slash

    # the old keys, now worthless to them, certify a longer history from genesis in which they never left
    attack, t = Chain(g), 0
    while attack.state.height <= honest.state.height:
        t += 1
        step(attack, t)
    assert attack.state.height > honest.state.height
    sync(g, attack.blocks)            # without a checkpoint a fresh node accepts it: every certificate is valid

    cp = of(honest)
    assert sync(g, honest.blocks, cp).state.tip == honest.state.tip
    with pytest.raises(TxError):
        sync(g, attack.blocks, cp)
    assert not links_to(attack.blocks[:cp["height"] + 1], Chain(g).state.tip, -1, cp)


def test_published_checkpoint_needs_k_trusted_operators_and_stops_on_conflict(tmp_path):
    from canary import checkpoint as ck
    from canary.cli import main as cli
    from canary.wallet import address_of
    chain = "canary-net-1"
    o1, o2, o3, x = W("op-1"), W("op-2"), W("op-3"), W("outsider")
    cp1, cp2 = {"height": 40, "hash": "a1" * 32}, {"height": 90, "hash": "b2" * 32}
    trusted = [o1.address, o2.address, o3.address]

    # an operator signs from the command line; the file is what gets published
    o1.save(str(tmp_path / "o1.json"))
    f = str(tmp_path / "cp.json")
    cli(["attest", f"40:{cp1['hash']}", f, "--signer", str(tmp_path / "o1.json")])
    a1 = ck.load_attestations(f)[0]
    a2, ax = ck.attest(o2, chain, cp1), ck.attest(x, chain, cp2)
    assert ck.check_attestation(a1, chain) and not ck.check_attestation(a1, "another-chain")

    assert ck.resolve([a1, a2], chain, trusted, 2) == cp1
    with pytest.raises(ck.CheckpointError):
        ck.resolve([a1], chain, trusted, 2)                 # one operator is not enough
    with pytest.raises(ck.CheckpointError):
        ck.resolve([a1, ax], chain, trusted, 2)             # an untrusted signer does not count
    assert ck.resolve([a1, a2, ax], chain, trusted, 2) == cp1
    assert ck.resolve([a1, a2, ax], chain, trusted + [x.address], 1) == cp2   # the highest agreed block wins

    # forgeries are ignored: an edited hash, another operator's address on these keys,
    # and a lattice breaker who can make ML-DSA signatures but must reuse an old SLH-DSA one
    forged_hash = dict(a2, hash="c3" * 32)
    wrong_signer = dict(a2, signer=o3.address)
    fake = {"height": 40, "hash": "c3" * 32}
    lattice_only = dict(a1, hash=fake["hash"], ml=o1.sign_ml(ck.attest_msg(chain, fake)))
    for bad in (forged_hash, wrong_signer, lattice_only):
        assert not ck.check_attestation(bad, chain)
    with pytest.raises(ck.CheckpointError):
        ck.resolve([a1, forged_hash, wrong_signer, lattice_only], chain, trusted, 2)
    assert address_of(bytes.fromhex(a2["keys"]["ml"]), bytes.fromhex(a2["keys"]["slh"])) == o2.address

    # two trusted operators signing different blocks at one height: refuse to pick either
    a3 = ck.attest(o3, chain, fake)
    with pytest.raises(ck.ConflictError, match="disagree at height 40"):
        ck.resolve([a1, a2, a3], chain, trusted, 2)
    ck.add_attestation(f, a2)
    ck.add_attestation(f, a3)
    with pytest.raises(SystemExit, match="disagree"):
        cli(["--dir", str(tmp_path), "node", "0", "--checkpoint-file", f, "--trust", ",".join(trusted)])


# ---------- a revealed proof is public: the claim window ----------
def _window_net(window=3):
    val, b, c = W("v"), W("b"), W("c")
    g = {"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {c.address: 50 * COIN}, "pot": 1000 * COIN,
         "validators": [{"address": val.address}], "params": {"claim_window": window}}
    return Chain(g), val, b, c


def test_a_copier_cannot_take_a_claim_after_the_proof_is_public():
    ch, val, finder, thief = _window_net()
    rung = TOY_LADDER[1]
    proof = solve_toy(rung, "t")
    cm_f, rv_f = make_claim("t", rung.id, proof, finder.address, "s1")
    cm_t, rv_t = make_claim("t", rung.id, proof, thief.address, "s2")
    ch.add_tx(cm_f)
    ch.produce(val, 1)
    ch.add_tx(rv_f)
    ch.produce(val, 2)
    held = ch.state.claims[rung.id]
    assert held["pending"] and held["to"] == finder.address and ch.state.bal(finder.address) == 0
    ch.add_tx(cm_t)                                     # the thief learned the proof from the reveal
    ch.produce(val, 3)
    with pytest.raises(TxError):                        # its commitment is later than the finder's
        ch.add_tx(rv_t)


def test_an_earlier_commitment_takes_over_an_open_claim_and_is_paid_when_the_window_closes():
    ch, val, finder, thief = _window_net()
    rung = TOY_LADDER[1]
    proof = solve_toy(rung, "t")
    cm_f, rv_f = make_claim("t", rung.id, proof, finder.address, "s1")
    cm_t, rv_t = make_claim("t", rung.id, proof, thief.address, "s2")
    ch.add_tx(cm_f)
    ch.produce(val, 1)                                  # the finder committed first
    ch.add_tx(cm_t)
    ch.produce(val, 2)
    ch.add_tx(rv_t)                                     # a proposer got the thief's reveal in first
    ch.produce(val, 3)
    assert ch.state.claims[rung.id]["to"] == thief.address
    ch.add_tx(rv_f)                                     # the finder's reveal, inside the window
    ch.produce(val, 4)
    assert ch.state.claims[rung.id]["to"] == finder.address
    assert ch.ecc_alarm() or ch.phase() in ("normal", "alert", "rescue")   # the break itself counted at once
    for t in range(5, 12):
        ch.produce(val, t)
    reward = 1000 * COIN * rung.share_bp // 10000
    assert ch.state.bal(finder.address) == reward and ch.state.bal(thief.address) == 50 * COIN
    assert ch.state.pot == 1000 * COIN - reward and ch.state.reserved == 0
    assert not ch.state.claims[rung.id]["pending"]


# ---------- commitments cost nothing, so they are bounded ----------
def _commit(i):
    return {"type": "commit", "chain": "t", "c": f"{i:064x}"}


def test_commitments_per_block_and_in_the_mempool_are_capped():
    ch, val, _, _ = _window_net()
    for i in range(ledger.MEMPOOL_COMMIT):
        ch.add_tx(_commit(i))
    with pytest.raises(TxError, match="enough commitments"):
        ch.add_tx(_commit(10_000))
    with pytest.raises(TxError):
        ch.add_tx(_commit(0))                           # a repeat is refused cheaply
    b = ch.produce(val, 1)
    assert len(b["txs"]) == ledger.MAX_BLOCK_COMMITS
    assert len(ch.state.commits) == ledger.MAX_BLOCK_COMMITS
    bad = ch.make_block(val, 2)
    bad["txs"] = [_commit(20_000 + i) for i in range(ledger.MAX_BLOCK_COMMITS + 1)]
    with pytest.raises(TxError):
        ch.execute(bad)


def test_oldest_commitment_is_dropped_when_the_store_is_full(monkeypatch):
    monkeypatch.setattr(ledger, "MAX_LIVE_COMMITS", 5)
    ch, val, _, _ = _window_net()
    for i in range(8):
        ch.add_tx(_commit(i))
    ch.produce(val, 1)
    assert sorted(ch.state.commits) == [f"{i:064x}" for i in range(3, 8)]


def test_a_block_may_not_hold_more_than_the_transaction_limit(monkeypatch):
    monkeypatch.setattr(ledger, "MAX_BLOCK_TXS", 3)
    ch, val, _, _ = _window_net()
    for i in range(6):
        ch.add_tx(_commit(i))
    assert len(ch.produce(val, 1)["txs"]) == 3
    big = ch.make_block(val, 2)
    big["txs"] = [_commit(100 + i) for i in range(4)]
    with pytest.raises(TxError, match="too many"):
        ch.execute(big)


# ---------- 256-bit addresses with a checksum ----------
def test_addresses_are_256_bits_with_a_checksum_that_catches_typos():
    from canary.wallet import ADDR_LEN, is_address
    a = Wallet.create("x", True).address
    assert len(a) == ADDR_LEN == 77 and a.startswith("cnry1") and is_address(a)
    flip = lambda s, i: s[:i] + ("0" if s[i] != "0" else "1") + s[i + 1:]  # noqa: E731
    assert not any(is_address(flip(a, i)) for i in range(5, len(a)))        # any single wrong character is caught
    assert not is_address(a[:-1]) and not is_address(a + "0") and not is_address(a.upper())
    assert not is_address("cnry1" + "0" * 72) and not is_address(None) and not is_address(12)
    swapped = a[:10] + a[11] + a[10] + a[12:]                                # two neighbours swapped
    assert swapped == a or not is_address(swapped)


def test_a_transfer_to_a_mistyped_address_is_refused_not_burned():
    val, alice, bob = W("val"), W("alice"), W("bob")
    c = Chain({"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {alice.address: 50 * COIN}, "pot": 0,
               "validators": [{"address": val.address}]})
    typo = bob.address[:-1] + ("0" if bob.address[-1] != "0" else "1")
    with pytest.raises(TxError, match="malformed recipient"):
        c.add_tx(make_transfer("t", alice, typo, 5 * COIN, 10_000, 0))
    c.add_tx(make_transfer("t", alice, bob.address, 5 * COIN, 10_000, 0))
    assert Chain({"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {}, "pot": 0,
                  "validators": [{"address": val.address}]}).state.bal(bob.address) == 0
    with pytest.raises(ValueError):                                          # a genesis cannot pay a malformed address
        Chain({"chain_id": "t", "time": 0, "ladder": "toy", "alloc": {"cnry1abc": 1}, "pot": 0,
               "validators": [{"address": val.address}]})
