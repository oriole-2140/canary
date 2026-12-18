# Wallets and mining: a short safety guide

Canary is research code. Testnet coins have no value, but the habits below are the ones you will want on any
future main network, so practise them now.

## What a wallet is

`python -m canary --dir ~/canary wallet NAME` creates `NAME.json` in `~/canary/wallets/`. The file holds
**two private keys**: an ML-DSA key that signs everyday transactions, and an SLH-DSA rescue key. The address
(`cnry1` followed by 72 characters, the last 8 of which are a checksum) is derived from their public halves and is safe to share. If you mistype an address, the wallet and the ledger refuse it instead of sending coins into the void.

A new wallet is **hardened** by default: its address commits to the rule "every transaction carries both
signatures" (ML-DSA and the hash-based rescue key), in every phase except rescue. If one of the two schemes
is ever broken suddenly, coins at a hardened address are still safe, because an attacker would have to break
both. The price is a larger transaction. `wallet NAME --plain` makes an ordinary address, which needs the
second signature only once the alarm ladder reaches the alert phase. The kind is part of the address, so it
cannot be changed later: to switch, make a new wallet and send the coins to it.

- **Whoever has the file can spend the coins.** There is no password and no recovery service. Do not paste the
  file into chats, issues or screenshots, and do not commit it to a repository.
- **If you lose the file, the coins are gone.** Nobody, including the author, can restore them.
- Keep one offline copy (a USB stick, kept somewhere safe). Check it with
  `python -m canary status --address cnry1...` after you restore it on another machine.

## A wallet per purpose

- Use one wallet for the miner and a different one for coins you want to keep. The miner's wallet file sits on an
  always-on server, so treat it as the most exposed one and sweep it to a safer address from time to time:
  `python -m canary tx send cnry1... AMOUNT --wallet ~/canary/wallets/miner.json --chain canary-testnet-1`.
- Do not reuse testnet wallets on a main network. Create new ones.

## Mining

- `python -m canary --dir ~/canary mine NAME --port 26656 --chain canary-testnet-1` mines to the wallet `NAME` against a node you
  run. The installer (`deploy/install.sh --mine ADDRESS`) runs a miner limited to half a core as a service.
- The puzzle is memory-hard (scrypt), so a plain CPU is competitive and a GPU gains little. Expect small, uneven
  earnings; a block reward is shared by whoever solves the puzzle first.
- Check what you earned: `python -m canary status --port 26656 --chain canary-testnet-1 --address cnry1...`.

## Rescue key in one paragraph

If the alarm ladder shows that a signature scheme is no longer safe, the chain moves through *alert* to *rescue*,
and owners move their coins with the SLH-DSA key, which does not depend on lattices or elliptic curves. You do
not need to do anything now. Keep the wallet file: the rescue key lives in it.

## Not advice

Nothing here is investment advice. Canary is not sold, and testnet CNRY is never converted into main-network coins.

## Protecting the seed with a passphrase

By default a wallet file holds the seed in plain text, readable only by you. For a wallet that holds real value, encrypt it:

```
python -m canary wallet NAME --encrypt      # a new wallet, passphrase asked twice
python -m canary encrypt PATH/TO/wallet.json  # an existing wallet; the address does not change
```

The seed is sealed with a key derived from your passphrase (scrypt, 32 MB) and the file is authenticated, so a wrong passphrase or a changed file is refused. Commands ask for the passphrase when they need to sign. A service that starts by itself can read it from the `CANARY_PASSPHRASE` environment variable. **If you forget the passphrase the seed cannot be recovered**, and an old plaintext copy (a USB stick included) still holds the seed: delete it after encrypting. The sealing uses only the Python standard library and has not been reviewed by an outside cryptographer.
