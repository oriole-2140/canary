# Canary public testnet: operator and participant guide

The testnet runs the main-network rules and the main alarm ladder on chain id `canary-testnet-1`,
with a shorter clock so that staking, unbonding and the fade of genesis power can be watched within weeks.
Testnet CNRY has no value and is never converted into main-network coins.

| Parameter | Main network | Testnet |
|---|---|---|
| Block interval | 60 s | 60 s |
| Block reward, halving, miners' share | 22.58 CNRY, every 4 years, 80% | same |
| Work puzzle | scrypt N = 2^14, r = 8 | same |
| Unbonding period | 20,160 blocks (14 days) | 1,440 blocks (1 day) |
| Trust period (checkpoints) | 9 days | 16 hours |
| Genesis power fades over | 525,600 blocks (1 year) | 10,080 blocks (1 week) |
| Rescue delay after alert | 4,320 blocks | 60 blocks |

The prototype is research code in Python. Do not reuse testnet wallets on any future main network.

## 1. Requirements

- Python 3.12, and `pip install -r requirements.txt` (dilithium-py, kyber-py, slh-dsa).
- One open TCP port (26656 by default) for a node that should accept peers.
- Disk for the block log: a block stores one certificate of ML-DSA precommits (2.4 KB signatures;
  validator keys are registered once and then left out), about 20 KB with three validators and 5 KB more
  for each further one: about 30 MB a day, 11 GB a year with three. Blocks are appended to `chain.jsonl`
  in the data directory, with the tip's certificate in `chain.jsonl.tip`. One CPU core is enough.

```sh
git clone <repository> /opt/canary && cd /opt/canary
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q          # optional: the full test suite
```

## 2. Launch (coordinator and first validators)

1. **Choose the first validators.** Three to five operators on different networks. Each creates a wallet on
   their own machine and sends only the address:

   ```sh
   python -m canary --dir ~/canary wallet validator      # prints: validator cnry1...
   ```

   The wallet file (`~/canary/wallets/validator.json`) holds private keys. It never leaves the operator's machine.

2. **Announce the launch.** Publish the launch time (unix seconds, at least a day ahead), the list of first
   validator addresses, and the software commit.

3. **Build the genesis on launch day,** with a public value nobody could know in advance, such as the hash
   of the latest Bitcoin block:

   ```sh
   python -m canary launch-genesis genesis.json --network testnet \
       --validators cnry1...,cnry1...,cnry1... --time 1800000000 --anchor btc:<block hash>
   ```

   It prints the genesis hash. Publish `genesis.json` and that hash. Everyone checks the hash their node prints.

4. **Start the validators** before the launch time; they wait for it. On a fresh Debian or Ubuntu server,
   `sudo bash deploy/install.sh --genesis genesis.json --wallet wallet.json --seeds HOST:PORT [--mine ADDRESS]`

   A public operator who also wants HTTPS, a firewall and the alarm board on the same server can run `sudo bash deploy/server-setup.sh --domain NAME --genesis genesis.json [--mine ADDRESS]` instead; it calls `install.sh` and then sets up Caddy and refreshes `alarm/status.json` every minute.
   installs the code, a systemd service, an optional CPU-limited miner and a `canary-status` command.
   The unit files `deploy/canary-node.service` and `deploy/canary-node.env` do the same by hand. By hand:

   ```sh
   python -m canary --dir ~/canary node --genesis genesis.json --wallet ~/canary/wallets/validator.json \
       --host 0.0.0.0 --port 26656 --seeds seed1.example.org:26656,seed2.example.org:26656
   ```

   Seeds may be given as host names; they are resolved once at start. Addresses learned from peers are
   accepted only as IP addresses.

Each first validator starts with voting power 10 and no stake. That power fades as bonded stake replaces it
(whitepaper, Section 10). Until then, the testnet's safety rests on these operators.

## 3. Join (anyone)

```sh
python -m canary --dir ~/canary wallet me
python -m canary --dir ~/canary node --genesis genesis.json --wallet ~/canary/wallets/me.json \
    --host 0.0.0.0 --port 26656 --seeds seed1.example.org:26656
```

A wallet that is not in the validator set runs a **follower**: it keeps the chain, relays transactions and
answers miners.

**Mine** against your own node (or any node that accepts you):

```sh
python -m canary --dir ~/canary mine me --port 26656 --chain canary-testnet-1
```

**Send, bond and unbond** through a node:

```sh
python -m canary tx send cnry1... 2.5 --wallet ~/canary/wallets/me.json --chain canary-testnet-1
python -m canary tx bond 100 --wallet ~/canary/wallets/me.json --chain canary-testnet-1
python -m canary tx unbond 100 --wallet ~/canary/wallets/me.json --chain canary-testnet-1
```

A bond of 100 CNRY gives voting power 1. A wallet that bonds becomes a validator from the next block, and
its node starts voting without a restart. A block may change less than a third of the total voting power,
so a large bond is refused and has to be split. Unbonded stake is paid back after the unbonding period and
stays slashable until then.

**Check** a node, and an address:

```sh
python -m canary status --port 26656 --chain canary-testnet-1 --address cnry1...
```

## 4. Restarting after a long time

A node that was off for longer than the trust period (16 hours on the testnet) does not trust its old view.
It starts *stale* and needs a recent checkpoint from operators it trusts:

```sh
python -m canary node ... --checkpoint-file checkpoints.json --trust cnry1...,cnry1...,cnry1... --threshold 2
```

Operators publish checkpoints with `python -m canary attest HEIGHT:HASH checkpoints.json --signer WALLET`.

## 5. Rehearsal

`python scripts/testnet_rehearsal.py` runs these steps on one machine, as separate processes and through
the command line only: three validators and a follower start from one genesis file, a miner earns coins, sends
some to a newcomer, the newcomer bonds and joins the validator set, and the follower is restarted from disk.
Only the clock is shortened (2-second blocks and an easy puzzle). It takes about a minute.

## 6. Alarm status

A node answers a `query` with the chain summary (height, phase, validators, claimed rungs of the alarm ladder). Balances, nonces and bonds come back only for the addresses you list in `"addresses"` (at most 50), and the list of connected peers is shown only to a client on the same machine.

A node answers a `query` with the claimed rungs of the alarm ladder. To publish the ladder's state as a JSON file
(for a status page or your own monitoring), run this every minute from cron or a systemd timer:

```sh
python scripts/alarm_status.py --port 26656 --chain canary-testnet-1 --out /var/www/alarm/status.json
```

The file lists every rung with its state (`holding` or `fallen`, and the block where it fell), the phase, the
chain height and the share of the vault still locked. If the node does not answer, the script exits with an
error and leaves the old file, so a page never shows an invented state.

## 7. Known limits

See the whitepaper's limitations section. In short: research-grade Python with a non-constant-time ML-DSA,
a hash-based link cipher rather than a standard AEAD, votes signed with ML-DSA only, and per-IP limits that
an attacker with many addresses can spread out.
