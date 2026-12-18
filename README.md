# Canary

A **devnet prototype** of a ledger that measures progress in quantum and lattice attacks through public bounty vaults inside the ledger (the *alarm ladder*), and switches its signature rules from normal to alert to rescue based on that record. Every address commits to a hash-based rescue key from the start, so owners can recover their coins in any phase without freezes or deadlines.

Author: ORIOLE-2140 — identified only by the signing key `cnry1 bd3c a027 7a56 1f41 0d96 7f88 5c83 9f42 bb3e c26e 8842 80ae 7a82 a152 089d 25ef b2a8 0d91`.

## Status

- **Code and whitepaper:** public, signed by the author key above. More than 70 tests pass in CI.
- **Public testnet** (`canary-testnet-1`): in a trial run on one server, not announced yet. Its coins have no value.
- **Main network:** not launched. When it is, it is a fair launch: no premine, no sale, no airdrop. The author mines
  from one published address like anyone else, and only after the launch time has been announced.
- Research code, not audited. Do not use it to protect real value (see [SECURITY.md](SECURITY.md)).

## Try it

- Run a node, mine and send coins: [docs/TESTNET.md](docs/TESTNET.md).
- Keep your wallet safe: [docs/WALLET.md](docs/WALLET.md).
- Questions and bug reports: open an issue. Security problems: use a private security advisory.

## Layout

| Path | Contents |
|---|---|
| `canary/` | Ledger code: `slh.py` (SLH-DSA rescue key) · `ecc.py` (curves for the ladder) · `sis.py` (lattice problems) · `msis.py` (Module-SIS over the ML-DSA ring) · `ladder.py` (alarm ladder) · `wallet.py` (two-key wallet) · `ledger.py` (transactions, blocks, phases, commit certificates, slashing) · `consensus.py` (BFT round simulation) · `net.py` (networked validator node) · `p2p.py` (authenticated, encrypted links: ML-KEM-768 handshake signed with ML-DSA) · `checkpoint.py` (trust period and checkpoints against long-range attacks) · `estimate.py` (lattice attack-cost estimator) · `cli.py` |
| `tests/` | More than 70 tests, including NIST ACVP vectors for SLH-DSA, BFT fault scenarios, encrypted links, a long-range attack and ladder calibration |
| `scripts/drill.py` | Runs the transition drill and builds the site data |
| `scripts/net_demo.py` | Runs validator processes over TCP: crash, restart, catch-up, a validator joining by bonding and one leaving |
| `scripts/calibrate.py` | Re-derives the lattice rung sizes from the attack-cost estimator |
| `scripts/testnet_rehearsal.py` | Testnet dress rehearsal through the command line: three validators and a follower from one genesis file, mining, a transfer, a newcomer bonding, a follower restart |
| `docs/TESTNET.md` | Public testnet guide: launch, join, mine, send, bond, status, checkpoints |
| `docs/WALLET.md` | Wallet files, backups, mining and the rescue key in plain words |
| `deploy/` | systemd unit and settings for a node |
| `scripts/author.py` | Author key: `id`, `sign`, `verify` |
| `scripts/alarm_status.py` | Writes the alarm-ladder status of a running node (phase, fallen rungs, estimated costs) to a JSON file; the logic is in `canary/alarm.py` |
| `site/` | Homepage `index.html`, whitepaper `whitepaper.html`, `signature.json` |

## Run

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m pytest
.venv\Scripts\python scripts\drill.py
.venv\Scripts\python -m canary init
.venv\Scripts\python -m canary ladder
.venv\Scripts\python -m canary wallet vault --hardened
.venv\Scripts\python scripts\net_demo.py
.venv\Scripts\python scripts\author.py verify
```

## Prototype limitations

- The ML-DSA implementation (dilithium-py) is educational and not constant-time.
- The SLH-DSA rescue key uses the pure-Python `slh-dsa` package (checked against NIST vectors); signing takes seconds and rescue transactions are about 9 KB.
- Consensus (Tendermint-style BFT with slashing) runs over authenticated, encrypted TCP links between validator processes on one machine; validators join and leave with bond / unbond transactions. A node whose knowledge is older than the trust period needs a checkpoint before it syncs: either `--checkpoint HEIGHT:HASH`, or `--checkpoint-file FILE --trust ADDR,... --threshold K`, which accepts the highest block that K trusted operators attested with both keys (`python -m canary attest HEIGHT:HASH FILE --signer WALLET`) and refuses to start if two of them contradict each other. No default operator list exists yet. Nodes find each other from one seed (`--seeds HOST:PORT`) by exchanging addresses they have reached themselves; incoming links are capped at 64, and at 16 per IP address. Against eclipse attacks, outgoing links are spread over network groups (/16, /32 for IPv6; at most two per group), one network cannot push other addresses out of the book, the book keeps addresses it was told about ("new", at most 32 per source network) apart from addresses it reached ("tried", at most 8 per network) and dials both, and the two longest-lived outgoing peers are saved as anchors and dialled first after a restart. When incoming slots are full a newcomer evicts the youngest link of the most crowded network, never one of the 8 oldest or the 4 most recently useful. Coins are distributed by a fair launch (`canary/launch.py`): no premine and no sale; a genesis holds only the ladder vault and the published first validators (`python -m canary launch-genesis`), anyone can mine new coins with a memory-hard scrypt puzzle (`python -m canary mine ADDR --port P` against a node started with `--mining`), the reward halves every four years (`python -m canary schedule`), and BFT validators keep finality. A node runs from such a file with `python -m canary node --genesis FILE --wallet FILE [--host 0.0.0.0 --port 26656 --seeds HOST:PORT]`: a validator if the wallet is in the genesis, otherwise a follower; participants use `python -m canary tx send|bond|unbond` and `python -m canary status` against a running node, and `launch-genesis --network testnet` builds a public-testnet genesis (docs/TESTNET.md); blocks are at least `block_time` (60 s on the main network) apart. Address buckets are not salted as in Bitcoin, and the link cipher is a hash-based prototype rather than a standard AEAD. Votes are ML-DSA only. Signature aggregation (STARK) is not implemented.
- Lattice rungs are calibrated with our own Core-SVP estimator (`scripts/calibrate.py`); it has not yet been cross-checked against the public lattice-estimator. Module-SIS rungs over the ML-DSA ring are rank one; an attack that needs ML-DSA's full rank would not show on the ladder.
- Devnet CNRY is a test unit with no value. This is not investment advice or a token sale.
