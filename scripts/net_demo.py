"""Network demo: four validator processes on this machine, talking over TCP.

Starts `python -m canary node 0..3`, sends a transfer to one node, kills validator 3, lets the
other three keep going, restarts validator 3 from its saved chain and waits until it has caught
up. Then a fifth node joins as a follower and bonds stake to become a validator, and validator 0
unbonds and leaves; its stake is paid back after the unbonding period.
Writes site/data/net.json and prints one line per step.
Run: python scripts/net_demo.py
"""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from canary.checkpoint import add_attestation, block_at, load_attestations  # noqa: E402
from canary.ledger import COIN, Chain, make_stake, make_transfer  # noqa: E402
from canary.p2p import HandshakeError  # noqa: E402
from canary.net import devnet_user, devnet_wallet, request  # noqa: E402

N, NODES, DIR = 4, 5, os.path.join(ROOT, "devnet", "net")


def pick_base():
    for base in range(26650, 27650, 10):
        try:
            for p in range(base, base + NODES):
                with socket.socket() as s:
                    s.bind(("127.0.0.1", p))
                    s.listen()
            return base
        except OSError:
            continue
    raise RuntimeError("no free ports")


def spawn(i, base, checkpoint=None, extra=()):
    log = open(os.path.join(DIR, f"node{i}.log"), "a", encoding="utf-8")
    env = dict(os.environ, PYTHONUTF8="1", PYTHONUNBUFFERED="1")
    return subprocess.Popen([sys.executable, "-m", "canary", "--dir", DIR, "node", str(i), "--validators", str(N), "--nodes", str(NODES),
                             "--base-port", str(base), "--genesis-time", str(GENESIS_TIME)]
                            + (["--checkpoint", checkpoint] if checkpoint else []) + list(extra), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=env)


WATCH = [devnet_user(n).address for n in ("alice", "bob")] + [devnet_wallet(i).address for i in range(5)]


async def status(port):
    try:
        return await request(port, {"type": "query", "addresses": WATCH}, timeout=20)
    except (OSError, asyncio.TimeoutError, ValueError):
        return None


async def wait_for(cond, ports, limit=300):
    t0 = time.time()
    while time.time() - t0 < limit:
        sts = [await status(p) for p in ports]
        if all(sts) and cond(sts):
            return sts
        await asyncio.sleep(1)
    raise TimeoutError("network did not reach the expected state")


GENESIS_TIME = int(time.time())


async def main():
    global GENESIS_TIME
    GENESIS_TIME = int(time.time())
    shutil.rmtree(DIR, ignore_errors=True)
    os.makedirs(DIR)
    base = pick_base()
    ports = [base + i for i in range(N)]
    steps, t_start = [], time.time()

    def step(text, sts):
        line = {"t": round(time.time() - t_start, 1), "step": text,
                "heights": [s["height"] for s in sts], "tips_agree": len({s["tip"] for s in sts if s["height"] == sts[0]["height"]}) == 1}
        steps.append(line)
        print(f"{line['t']:>6}s  {text:<58} heights {line['heights']}")

    procs = {i: spawn(i, base) for i in range(N)}
    try:
        sts = await wait_for(lambda s: min(x["height"] for x in s) >= 2, ports)
        step("4 validator processes started; 3 blocks committed", sts)

        others = lambda i: {devnet_wallet(j).address for j in range(N) if j != i}
        sts = await wait_for(lambda s: all(others(i) <= set(x["peers"]) for i, x in enumerate(s)), ports)
        step("every link authenticated by address and encrypted", sts)
        try:
            await request(ports[0], {"type": "query"}, chain_id="canary-other-chain", timeout=20)
            raise SystemExit("a node accepted a peer from another chain")
        except HandshakeError:
            pass
        sts = await wait_for(lambda s: s[0]["refused"] >= 1, ports)
        step("a peer from another chain was refused at the handshake", sts)

        alice, bob = devnet_user("alice"), devnet_user("bob")
        await request(ports[1], {"type": "tx", "tx": make_transfer("canary-net-1", alice, bob.address, 5 * COIN, 10_000, 0)})
        sts = await wait_for(lambda s: all(x["balances"].get(bob.address) == 5 * COIN for x in s), ports)
        step("transfer sent to v1 reached every node's ledger", sts)

        procs[3].kill()
        procs[3].wait()
        h = sts[0]["height"]
        sts = await wait_for(lambda s: min(x["height"] for x in s) >= h + 3, ports[:3])
        step("v3 killed; v0-v2 (3 of 4 > 2/3) committed 3 more blocks", sts)

        procs[3] = spawn(3, base)
        target = sts[0]["height"]
        sts = await wait_for(lambda s: s[3]["height"] >= target, ports)
        step("v3 restarted from disk and caught up from its peers", sts)

        h = min(x["height"] for x in sts)
        sts = await wait_for(lambda s: min(x["height"] for x in s) >= h + 2, ports)
        step("all four committing together again", sts)

        procs[4] = spawn(4, base)
        allp = ports + [base + 4]
        v4, v0 = devnet_wallet(4), devnet_wallet(0)
        await asyncio.sleep(3)
        sts = await wait_for(lambda s: s[4]["stale"] and s[4]["height"] == -1, allp)
        step(f"new node v4, {int(time.time()) - GENESIS_TIME} s after genesis: stale, will not sync without a checkpoint", sts)
        procs[4].kill()
        procs[4].wait()
        # two independent operators publish the checkpoint: one reads it from v0, the other checks the same
        # block in v1's copy of the chain, and each signs it with both keys (ML-DSA and SLH-DSA)
        cp = await status(ports[0])
        cp_text = f"{cp['height']}:{cp['tip']}"
        for _ in range(60):
            c1 = Chain.load_log(os.path.join(DIR, "node1", "chain.jsonl"))
            b1 = block_at(c1, cp["height"])
            if b1:
                break
            await asyncio.sleep(1)
        assert b1["hash"] == cp["tip"], "operators disagree"
        ops = [devnet_user("operator-a"), devnet_user("operator-b"), devnet_user("operator-c")]
        os.makedirs(os.path.join(DIR, "operators"), exist_ok=True)
        signers = []
        for w in ops[:2]:
            wf = os.path.join(DIR, "operators", w.name + ".json")
            w.save(wf)
            signers.append(subprocess.Popen([sys.executable, "-m", "canary", "attest", cp_text,
                                             os.path.join(DIR, "operators", w.name + "-cp.json"), "--signer", wf],
                                            cwd=ROOT, stdout=subprocess.DEVNULL, env=dict(os.environ, PYTHONUTF8="1")))
        while any(p.poll() is None for p in signers):
            await asyncio.sleep(0.5)
        published = os.path.join(DIR, "checkpoint.json")
        for w in ops[:2]:
            for a in load_attestations(os.path.join(DIR, "operators", w.name + "-cp.json")):
                add_attestation(published, a)
        sts = [await status(p) for p in allp[:4]] + [sts[4]]
        step(f"operators a and b each signed block {cp['height']} with both keys and published it", sts)
        procs[4] = spawn(4, base, extra=["--checkpoint-file", published, "--threshold", "2",
                                         "--trust", ",".join(w.address for w in ops), "--seeds", f"127.0.0.1:{base}"])
        sts = await wait_for(lambda s: not s[4]["stale"] and s[4]["height"] >= s[0]["height"] - 1, allp)
        step(f"v4 needed 2 of 3 trusted operators, found them, checked the hash chain and synced", sts)
        others = {devnet_wallet(j).address for j in range(4)}
        sts = await wait_for(lambda s: others <= set(s[4]["peers"]), allp)
        step("v4 was given only v0's address and found v1, v2 and v3 by peer exchange", sts)
        await request(allp[4], {"type": "tx", "tx": make_stake("canary-net-1", v4, "bond", 100 * COIN, 10_000, 0)})
        sts = await wait_for(lambda s: all(v4.address in x["validators"] for x in s), allp)
        step("v4 bonded 100 CNRY and is now a validator (power 5)", sts)
        h = sts[0]["height"]
        sts = await wait_for(lambda s: min(x["height"] for x in s) >= h + 2, allp)
        step("five validators committing", sts)
        paid0 = sts[0]["balances"].get(v0.address, 0)
        await request(allp[1], {"type": "tx", "tx": make_stake("canary-net-1", v0, "unbond", 100 * COIN, 10_000, 0)})
        sts = await wait_for(lambda s: all(v0.address not in x["validators"] for x in s), allp)
        step("v0 unbonded and left the set; its stake is locked while still slashable", sts)
        sts = await wait_for(lambda s: s[1]["balances"].get(v0.address, 0) >= paid0 + 99 * COIN, allp)
        step("unbonding period over: v0's 100 CNRY paid back", sts)
        tips = set()
        for p in allp:
            r = await status(p)
            tips.add(r["tip"] if r["height"] == sts[0]["height"] else None)
        rounds = sts[0]["rounds"]
        dt = (time.time() - t_start) / max(1, sts[0]["height"] + 1)
    finally:
        for p in procs.values():
            p.kill()
    out = {"validators": N, "steps": steps, "height": sts[0]["height"], "rounds": rounds,
           "seconds_per_block": round(dt, 1), "all_agree": all(s["tips_agree"] for s in steps)}
    with open(os.path.join(ROOT, "site", "data", "net.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(f"done: height {out['height']}, about {out['seconds_per_block']} s per block, replicas agree: {out['all_agree']}")
    return out


if __name__ == "__main__":
    asyncio.run(main())
