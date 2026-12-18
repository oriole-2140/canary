"""Testnet dress rehearsal on one machine, through the command line only.

Every step an operator or participant of the public testnet would take, as separate processes:
wallets, a testnet genesis with three first validators, three validator nodes and a follower,
a miner earning coins against the follower, a transfer, a newcomer bonding stake and joining
the validator set, and the follower restarted from disk. Only the clock is shortened (2-second
blocks, an easy work puzzle) so the rehearsal takes a few minutes.

    python scripts/testnet_rehearsal.py [--keep DIR]
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from canary.launch import launch_genesis  # noqa: E402
from canary.ledger import COIN, canon, sha  # noqa: E402

PY, CHAIN = sys.executable, "canary-testnet-rehearsal"
ENV = dict(os.environ, PYTHONUTF8="1")
FAST = {"block_time": 2, "difficulty": 1, "work_n": 1 << 10, "genesis_fade": 200}


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", default=None, help="directory to keep the nodes' data and logs in")
    a = ap.parse_args()
    base = a.keep or tempfile.mkdtemp(prefix="canary-rehearsal-")
    os.makedirs(base, exist_ok=True)
    procs, steps, t0 = {}, [], time.time()

    def canary(*args, d="ops", check=True):
        r = subprocess.run([PY, "-m", "canary", "--dir", os.path.join(base, d), *args], cwd=ROOT, env=ENV,
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        if check and r.returncode:
            raise SystemExit(f"command failed: canary {' '.join(args)}\n{r.stdout}{r.stderr}")
        return r.stdout

    def status(port, addr=None):
        out = canary("status", "--port", str(port), "--chain", CHAIN, "--json", *(["--address", addr] if addr else []), check=False)
        try:
            return json.loads(out)
        except ValueError:
            return None

    def wait(cond, what, limit=240):
        end = time.time() + limit
        while time.time() < end:
            try:
                if cond():
                    return
            except (TypeError, KeyError):
                pass
            time.sleep(1)
        raise SystemExit(f"timed out waiting for: {what} (logs in {base})")

    def step(text, port):
        s = status(port)
        steps.append({"t": round(time.time() - t0, 1), "step": text, "height": s["height"] if s else None})
        print(f"[{steps[-1]['t']:>6.1f}s] height {steps[-1]['height']}: {text}", flush=True)

    def start(name, d, port, seeds):
        log = open(os.path.join(base, f"{name}.log"), "a")
        procs[name] = subprocess.Popen(
            [PY, "-m", "canary", "--dir", os.path.join(base, d), "node", "--genesis", os.path.join(base, "genesis.json"),
             "--wallet", os.path.join(base, d, "wallets", f"{name}.json"), "--port", str(port),
             "--seeds", ",".join(f"127.0.0.1:{p}" for p in seeds)],
            cwd=ROOT, env=ENV, stdout=log, stderr=subprocess.STDOUT)

    try:
        names = ["v0", "v1", "v2"]
        vals = [canary("wallet", n, d=n).split()[1] for n in names]
        fol = canary("wallet", "fol", d="fol").split()[1]
        miner = canary("wallet", "miner", d="miner").split()[1]
        newcomer = canary("wallet", "newcomer", d="miner").split()[1]
        g = launch_genesis(CHAIN, vals, int(time.time()) + 5, "btc:rehearsal", network="testnet", params=FAST)
        with open(os.path.join(base, "genesis.json"), "w", encoding="utf-8") as f:
            json.dump(g, f, indent=1)
        ports = free_ports(4)
        for i, n in enumerate(names):
            start(n, n, ports[i], [p for p in ports[:3] if p != ports[i]])
        start("fol", "fol", ports[3], [ports[0]])
        pv, pf = ports[0], ports[3]
        print(f"genesis {sha(canon(g))[:16]}... | 3 validators + 1 follower | data in {base}", flush=True)

        wait(lambda: min(status(p)["height"] for p in ports) >= 2, "first blocks on every node")
        step("3 validator processes and a follower started from one genesis file; blocks committed", pv)

        canary("mine", miner, "--port", str(pf), "--chain", CHAIN, "--count", "40", d="miner")
        wait(lambda: status(pv, miner)["balances"].get(miner, 0) >= 110 * COIN, "mining rewards on the validators")
        step(f"miner earned {status(pv, miner)['balances'][miner] / COIN:,.2f} CNRY by sending work to the follower", pv)

        mw = os.path.join(base, "miner", "wallets", "miner.json")
        canary("tx", "send", newcomer, "105", "--wallet", mw, "--port", str(pf), "--chain", CHAIN, d="miner")
        wait(lambda: status(pv, newcomer)["balances"].get(newcomer, 0) == 105 * COIN, "transfer to the newcomer")
        step("miner sent 105 CNRY to a newcomer from the command line", pv)

        nw = os.path.join(base, "miner", "wallets", "newcomer.json")
        canary("tx", "bond", "100", "--wallet", nw, "--port", str(pf), "--chain", CHAIN, d="miner")
        wait(lambda: newcomer in status(pv)["validators"], "newcomer in the validator set")
        step(f"newcomer bonded 100 CNRY and joined the validator set: {status(pv)['validators'][newcomer]} power", pv)

        procs["fol"].kill()
        procs["fol"].wait()
        h = status(pv)["height"]
        wait(lambda: status(pv)["height"] >= h + 3, "blocks while the follower is down")
        start("fol", "fol", ports[3], [ports[0]])
        wait(lambda: (status(pf) or {}).get("height", -1) >= status(pv)["height"] - 1, "follower catching up")
        step("follower killed, restarted from disk and caught up", pf)

        snaps = [status(p) for p in ports]
        low = min(x["height"] for x in snaps)
        same = {x["recent"][-1 - (x["height"] - low)] for x in snaps}      # each node's hash at a common height
        if len(same) != 1:
            raise SystemExit(f"nodes disagree at height {low}: {same}")
        s = snaps[0]
        genesis_left = sum(s["validators"].get(v, 0) for v in vals)
        step(f"all 4 nodes agree on block {low}; {len(s['validators'])} validators, genesis power "
             f"{genesis_left} of 30 (fading as stake replaces it)", pv)
        with open(os.path.join(base, "rehearsal.json"), "w", encoding="utf-8") as f:
            json.dump({"chain_id": CHAIN, "steps": steps, "validators": s["validators"]}, f, indent=1)
        print(f"rehearsal passed in {time.time() - t0:.0f} s", flush=True)
    finally:
        for p in procs.values():
            p.kill()
            p.wait()
        if not a.keep:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    main()
