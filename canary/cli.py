"""Canary devnet command-line tool.

  python -m canary init               create a devnet (validator, test wallet, genesis)
  python -m canary wallet NAME        create a wallet
  python -m canary balance            balances of all wallets
  python -m canary send FROM TO AMT   send (AMT in CNRY; signatures chosen for the current phase)
  python -m canary produce            produce one block
  python -m canary node 0             run validator 0 of a 4-validator local network (ports 26650-26653)
  python -m canary ladder             alarm-ladder status
  python -m canary claim RUNG PROOF NAME   claim a broken rung (commit -> block -> reveal -> block)
  python -m canary snapshot OUT.json  export a summary for the site
  python -m canary attest H:HASH FILE --signer W   sign a checkpoint and add it to a published file
  python -m canary mine ADDR --port P mine new coins for ADDR against a running node (fair launch)
  python -m canary launch-genesis OUT --validators A,B --time T --anchor X   a genesis with no premine
  python -m canary launch-genesis OUT --network testnet ...   the same for the public testnet
  python -m canary status --host H --port P --chain C   height, validators and peers of a running node
  python -m canary tx send TO AMT --wallet FILE --port P --chain C   send, bond or unbond on a running network
  python -m canary schedule           the issuance schedule of the main network
"""
import argparse
import json
import os
import re
import secrets
import sys
import time

from .ledger import COIN, Chain, TxError, make_claim, make_transfer, mode_for
from .wallet import Wallet, WalletLocked, ask_passphrase, is_address, is_encrypted


def _paths(d):
    return os.path.join(d, "chain.json"), os.path.join(d, "wallets")


def _wallets(d):
    _, wd = _paths(d)
    out = {}
    if os.path.isdir(wd):
        for f in sorted(os.listdir(wd)):
            if f.endswith(".json") and not is_encrypted(os.path.join(wd, f)):    # encrypted ones are opened by path
                out[f[:-5]] = Wallet.load(os.path.join(wd, f))
    return out


def _save_wallet(d, w, overwrite=True):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", w.name or ""):
        sys.exit("wallet names may only use letters, digits, - and _")
    _, wd = _paths(d)
    os.makedirs(wd, mode=0o700, exist_ok=True)
    try:
        w.save(os.path.join(wd, w.name + ".json"), overwrite=overwrite)
    except FileExistsError:
        sys.exit(f"wallet '{w.name}' already exists and was not touched; pick another name")


def _load(d):
    cp, _ = _paths(d)
    if not os.path.exists(cp):
        sys.exit("No devnet found. Run 'python -m canary init' first.")
    c = Chain.load(cp)
    mp = os.path.join(d, "mempool.json")
    if os.path.exists(mp):
        with open(mp, encoding="utf-8") as f:
            for tx in json.load(f):
                try:
                    c.add_tx(tx)
                except TxError:
                    pass
    return c


def _store(d, c):
    cp, _ = _paths(d)
    c.save(cp)
    with open(os.path.join(d, "mempool.json"), "w", encoding="utf-8") as f:
        json.dump(c.mempool, f)


def _addr(d, who):
    ws = _wallets(d)
    if who in ws:
        return ws[who].address
    f = os.path.join(_paths(d)[1], who + ".json")                        # an encrypted wallet shows its address without a passphrase
    if re.fullmatch(r"[A-Za-z0-9_-]+", who) and os.path.isfile(f):
        with open(f, encoding="utf-8") as fh:
            return _checked(json.load(fh).get("address", ""))
    return _checked(who)


def _checked(a):
    """An address typed by a person: refused with a plain message if a character is wrong, before any coins move."""
    if not is_address(a):
        sys.exit(f"not a valid Canary address (a typo?): {a}\nAn address is 'cnry1' followed by 72 characters; the last 8 are a checksum.")
    return a


def main(argv=None):
    ap = argparse.ArgumentParser(prog="canary", description="Canary devnet tool")
    ap.add_argument("--dir", default="devnet")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--ladder", default="main", choices=["main", "toy"])
    p = sub.add_parser("wallet"); p.add_argument("name")
    p.add_argument("--plain", action="store_true", help="an ordinary address (ML-DSA alone in the normal phase); the default is hardened")
    p.add_argument("--hardened", action="store_true", help="the default; kept for older scripts")
    p.add_argument("--encrypt", action="store_true", help="protect the seed with a passphrase (asked twice, or CANARY_PASSPHRASE)")
    p = sub.add_parser("encrypt", help="protect an existing wallet file's seed with a passphrase; the file is rewritten in place")
    p.add_argument("file")
    sub.add_parser("balance")
    p = sub.add_parser("send"); p.add_argument("frm"); p.add_argument("to"); p.add_argument("amount", type=float); p.add_argument("--fee", type=int, default=10_000)
    sub.add_parser("produce")
    sub.add_parser("ladder")
    p = sub.add_parser("claim"); p.add_argument("rung"); p.add_argument("proof"); p.add_argument("to")
    p = sub.add_parser("snapshot"); p.add_argument("out")
    p = sub.add_parser("node", help="run one validator of a local multi-validator network")
    p.add_argument("index", type=int, nargs="?", default=None, help="devnet validator number (omit with --genesis)")
    p.add_argument("--genesis", default=None, help="published genesis file (from launch-genesis) instead of the devnet")
    p.add_argument("--wallet", default=None, help="this node's wallet file (with --genesis)")
    p.add_argument("--port", type=int, default=26656, help="listening port (with --genesis)")
    p.add_argument("--host", default="127.0.0.1", help="listening address (with --genesis; 0.0.0.0 for a public node)")
    p.add_argument("--validators", type=int, default=4, help="validators in genesis")
    p.add_argument("--nodes", type=int, default=None, help="nodes in the network, followers included")
    p.add_argument("--base-port", type=int, default=26650); p.add_argument("--ladder", default="toy", choices=["main", "toy"])
    p.add_argument("--genesis-time", type=int, default=0, help="genesis time shared by every node (unix seconds)")
    p.add_argument("--checkpoint", default=None, help="HEIGHT:HASH of a recent block from a source you trust")
    p.add_argument("--checkpoint-file", default=None, help="published checkpoint attestations (JSON)")
    p.add_argument("--trust", default="", help="comma-separated addresses of operators whose attestations count")
    p.add_argument("--threshold", type=int, default=2, help="distinct trusted operators that must agree")
    p.add_argument("--seeds", default=None, help="comma-separated HOST:PORT to start from (default: every local node)")
    p.add_argument("--mining", action="store_true", help="devnet genesis with open mining (canary/launch.py)")
    p = sub.add_parser("mine", help="mine new coins for an address against a running node")
    p.add_argument("to", help="address (or wallet name in --dir) that receives the coins")
    p.add_argument("--port", type=int, default=26650); p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--count", type=int, default=0, help="stop after this many solutions (0: run until stopped)")
    p.add_argument("--chain", default="canary-net-1")
    p = sub.add_parser("launch-genesis", help="write a genesis with no premine")
    p.add_argument("out"); p.add_argument("--chain", default=None, help="chain id (default: canary-1, or canary-testnet-1)")
    p.add_argument("--network", default="main", choices=["main", "testnet"])
    p.add_argument("--validators", required=True, help="comma-separated published addresses of the first validators")
    p.add_argument("--time", type=int, required=True, help="announced launch time (unix seconds)")
    p.add_argument("--anchor", required=True, help="public value from launch day, e.g. a Bitcoin block hash")
    p.add_argument("--ladder", default="main", choices=["main", "toy"])
    sub.add_parser("schedule", help="issuance schedule of the main network")
    p = sub.add_parser("tx", help="sign a transfer, bond or unbond and submit it to a running node")
    p.add_argument("kind", choices=["send", "bond", "unbond"])
    p.add_argument("args", nargs="+", help="send: TO AMOUNT; bond/unbond: AMOUNT (in CNRY)")
    p.add_argument("--wallet", required=True, help="wallet file that signs")
    p.add_argument("--port", type=int, default=26656); p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--chain", default="canary-1"); p.add_argument("--fee", type=int, default=10_000)
    p = sub.add_parser("status", help="ask a running node for its height, validators and peers")
    p.add_argument("--port", type=int, default=26656); p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--chain", default="canary-1"); p.add_argument("--json", action="store_true")
    p.add_argument("--address", default=None, help="also show this address's balance, bond and nonce")
    p = sub.add_parser("attest", help="sign a checkpoint with both keys and add it to a published file")
    p.add_argument("checkpoint", help="HEIGHT:HASH"); p.add_argument("file")
    p.add_argument("--signer", required=True, help="wallet file, or the name of a wallet in --dir")
    p.add_argument("--chain", default="canary-net-1")
    a = ap.parse_args(argv)
    d = a.dir

    if a.cmd == "node":
        from .net import run_node, serve
        from . import checkpoint as ck
        genesis = None
        if a.genesis:
            if not a.wallet:
                sys.exit("--genesis needs --wallet (create one with: python -m canary wallet NAME)")
            with open(a.genesis, encoding="utf-8") as f:
                genesis = json.load(f)
        elif a.index is None:
            sys.exit("give a devnet validator number, or --genesis FILE --wallet FILE")
        chain_id = genesis["chain_id"] if genesis else "canary-net-1"
        cp = ck.parse(a.checkpoint) if a.checkpoint else None
        if a.checkpoint_file:
            trusted = [t.strip() for t in a.trust.split(",") if t.strip()]
            try:
                cp = ck.resolve(ck.load_attestations(a.checkpoint_file), chain_id, trusted, a.threshold)
            except ck.CheckpointError as e:
                sys.exit(f"checkpoint refused: {e}")
            print(f"checkpoint {cp['height']}:{cp['hash'][:16]}... signed by {a.threshold}+ trusted operators", flush=True)
        seeds = [x.strip() for x in a.seeds.split(",") if x.strip()] if a.seeds else None
        if genesis:
            from .ledger import canon, sha
            print(f"genesis {sha(canon(genesis))}: compare it with the published hash", flush=True)
            serve(genesis, Wallet.load(a.wallet), a.port, seeds or [], os.path.join(d, chain_id), host=a.host,
                  checkpoint=cp)
            return
        run_node(a.index, a.validators, a.base_port, os.path.join(d, f"node{a.index}"), a.ladder, nodes=a.nodes,
                 genesis_time=a.genesis_time, checkpoint=cp,
                 seeds=[x.strip() for x in a.seeds.split(",") if x.strip()] if a.seeds else None, mining=a.mining)
        return
    if a.cmd == "mine":
        from .launch import mine_loop
        mine_loop(a.host, a.port, _addr(d, a.to), a.chain, a.count)
        return
    if a.cmd == "launch-genesis":
        from .launch import launch_genesis
        from .ledger import canon, sha
        from .launch import NETWORKS
        g = launch_genesis(a.chain or NETWORKS[a.network][0], [v.strip() for v in a.validators.split(",") if v.strip()],
                           a.time, a.anchor, a.ladder, network=a.network)
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(g, f, indent=1)
        print(f"genesis {sha(canon(g))} written to {a.out}: publish this hash before launch day")
        return
    if a.cmd == "tx":
        import asyncio
        from .ledger import make_stake
        from .net import request
        w = Wallet.load(a.wallet)
        if (a.kind == "send") != (len(a.args) == 2) or len(a.args) > 2:
            sys.exit("usage: tx send TO AMOUNT | tx bond AMOUNT | tx unbond AMOUNT")
        amount = int(round(float(a.args[-1]) * COIN))
        q = lambda m: asyncio.run(request(a.port, m, host=a.host, chain_id=a.chain, timeout=10))   # noqa: E731
        try:
            info = q({"type": "query", "addresses": [w.address]})
        except (OSError, asyncio.TimeoutError) as e:
            sys.exit(f"no answer from {a.host}:{a.port} ({e.__class__.__name__})")
        nonce, mode = info["nonces"].get(w.address, 0), mode_for(info["phase"], w)
        if a.kind == "send":
            tx = make_transfer(a.chain, w, _checked(a.args[0]), amount, a.fee, nonce, mode)
        else:
            tx = make_stake(a.chain, w, a.kind, amount, a.fee, nonce, mode)
        w.save(a.wallet)
        q({"type": "tx", "tx": tx})
        print(f"{a.kind} {amount / COIN:,.8f} CNRY submitted (nonce {nonce}, signatures {mode});"
              f" check with: python -m canary status --host {a.host} --port {a.port} --chain {a.chain}")
        return
    if a.cmd == "status":
        import asyncio
        from .net import request
        try:
            info = asyncio.run(request(a.port, {"type": "query", "addresses": [_checked(a.address)] if a.address else []},
                                       host=a.host, chain_id=a.chain, timeout=10))
        except (OSError, asyncio.TimeoutError) as e:
            sys.exit(f"no answer from {a.host}:{a.port} ({e.__class__.__name__}); is the node running on {a.chain}?")
        if a.json:
            print(json.dumps(info, indent=1))
            return
        vals = info.get("validators", {})
        print(f"{a.chain} at {a.host}:{a.port}  height {info['height']}  tip {info['tip'][:16]}...  phase {info['phase']}")
        print(f"validators {len(vals)} (power {sum(vals.values())})  jailed {len(info.get('jailed', {}))}  "
              f"peers {info.get("n_peers", len(info.get("peers", [])))}  address book {info.get('book', 0)}  banned {info.get("n_banned", len(info.get("banned", [])))}")
        print(f"work difficulty {info.get('difficulty')}  ladder vault {info.get('pot', 0) / COIN:,.2f} CNRY"
              + ("  STALE: needs a checkpoint" if info.get("stale") else "") + ("  FORK: checkpoint mismatch" if info.get("fork") else ""))
        for v, p in sorted(vals.items(), key=lambda x: -x[1]):
            print(f"  {v}  power {p}")
        if a.address:
            x = a.address
            unb = sum(u["amount"] for u in info.get("unbonding", []) if u["addr"] == x)
            print(f"{x}  balance {info['balances'].get(x, 0) / COIN:,.8f} CNRY  bonded "
                  f"{info.get('bonds', {}).get(x, 0) / COIN:,.8f}  unbonding {unb / COIN:,.8f}  nonce {info['nonces'].get(x, 0)}")
        return
    if a.cmd == "schedule":
        from .launch import MAIN_PARAMS, schedule
        print(f"block reward {MAIN_PARAMS['block_reward'] / COIN:.8f} CNRY, {MAIN_PARAMS['mine_bp'] / 100:.0f}% to miners")
        for e in schedule(MAIN_PARAMS):
            print(f"year {e['year']:>2}  reward {e['reward']:>12.8f}  supply {e['supply']:>16,.0f}  ({e['share']:.1%})")
        return
    if a.cmd == "attest":
        from . import checkpoint as ck
        w = Wallet.load(a.signer) if os.path.exists(a.signer) else _wallets(d)[a.signer]
        att = ck.attest(w, a.chain, ck.parse(a.checkpoint))
        ck.add_attestation(a.file, att)
        print(f"{w.address} attested {a.checkpoint[:24]}... in {a.file}")
        return
    if a.cmd == "init":
        if os.path.exists(_paths(d)[0]):
            sys.exit("A devnet already exists.")
        os.makedirs(d, exist_ok=True)
        val = Wallet.create("validator")
        fau = Wallet.create("faucet")
        for w in (val, fau):
            _save_wallet(d, w)
        genesis = {"chain_id": "canary-devnet-1", "time": int(time.time()), "ladder": a.ladder,
                   "alloc": {fau.address: 1_000_000 * COIN}, "pot": 5_000_000 * COIN,
                   "validators": [{"address": val.address}]}
        _store(d, Chain(genesis))
        print("Devnet created:", os.path.abspath(d))
        print("validator", val.address)
        print("test wallet (faucet)", fau.address, "1,000,000 CNRY")
        return
    if a.cmd == "wallet":
        w = Wallet.create(a.name, not a.plain)
        if a.encrypt:
            try:
                w.passphrase = ask_passphrase(confirm=True)
            except WalletLocked as e:
                sys.exit(str(e))
        _save_wallet(d, w, overwrite=False)
        print(a.name, w.address)
        if w.hardened:
            print("hardened address: every transaction carries two signatures (ML-DSA and hash-based). "
                  "Use --plain for a smaller, ordinary address.", file=sys.stderr)
        return

    if a.cmd == "encrypt":
        try:
            if is_encrypted(a.file):
                sys.exit("that wallet is already encrypted")
            w = Wallet.load(a.file)
            w.passphrase = ask_passphrase(confirm=True)
            w.save(a.file)
            if Wallet.load(a.file, w.passphrase).address != w.address:      # read it back before trusting it
                sys.exit("the encrypted file did not read back; keep your old copy")
        except (WalletLocked, OSError, ValueError) as e:
            sys.exit(f"not encrypted: {e}")
        print(f"{a.file} is encrypted; the address {w.address} is unchanged.\n"
              "Keep the passphrase: without it the seed cannot be recovered. Delete any old plaintext copy (a USB stick too).",
              file=sys.stderr)
        return

    c, ws = _load(d), _wallets(d)
    if a.cmd == "balance":
        for n, w in ws.items():
            print(f"{n:<12} {w.address}  {c.state.bal(w.address) / COIN:,.8f} CNRY")
        print(f"phase {c.phase()} | height {c.state.height} | ladder vault {c.state.pot / COIN:,.2f} CNRY")
    elif a.cmd == "send":
        w = ws[a.frm]
        pending = sum(1 for t in c.mempool if t.get("from") == w.address)
        tx = make_transfer(c.chain_id, w, _addr(d, a.to), int(round(a.amount * COIN)), a.fee,
                           c.state.nonces.get(w.address, 0) + pending, mode_for(c.phase(), w))
        c.add_tx(tx)
        _save_wallet(d, w)
        _store(d, c)
        print("Added to mempool | signature mode", mode_for(c.phase(), w))
    elif a.cmd == "produce":
        b = c.produce(ws["validator"], int(time.time()))
        _save_wallet(d, ws["validator"])
        _store(d, c)
        print(f"block {b['height']} | {len(b['txs'])} txs | {b['hash'][:16]}...")
    elif a.cmd == "ladder":
        for r in c.snapshot()["ladder"]:
            st = "broken " if r["claimed"] else "holding"
            print(f"{r['id']:<9} {st}  share {r['share_bp'] / 100:.0f}%  effect {r['effect'] or '-':<9} {r['label']}")
    elif a.cmd == "claim":
        proof = json.loads(a.proof) if a.proof.startswith("[") else a.proof
        cm, rv = make_claim(c.chain_id, a.rung, proof, _addr(d, a.to), secrets.token_hex(16))
        c.add_tx(cm)
        c.produce(ws["validator"], int(time.time()))
        c.add_tx(rv)
        c.produce(ws["validator"], int(time.time()))
        _save_wallet(d, ws["validator"])
        _store(d, c)
        print("Claim applied | current phase", c.phase())
    elif a.cmd == "snapshot":
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(c.snapshot(), f, ensure_ascii=False, indent=1)
        print("Exported:", a.out)
