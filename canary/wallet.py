"""Wallet: derives two keys from one seed.

- Main key: ML-DSA-44 (lattice-based, FIPS 204). Signs in the normal phase.
- Rescue key: SLH-DSA-SHA2-128s (hash-based, FIPS 205). Co-signs in the alert phase
  and signs alone in rescue.

A hardened address (version 2) commits to the policy "always require both signatures"
outside the rescue phase, so a secret lattice breaker cannot move its coins with ML-DSA alone.

The address is a commitment to both keys, so the rescue key is present from the moment
the address is created and the user has nothing extra to do.
"""
import getpass
import hashlib
import hmac
import json
import os
import sys

from dilithium_py.ml_dsa import ML_DSA_44

from . import slh

ADDR_PREFIX = "cnry1"
SCHEME_ML = "ml-dsa-44"
SCHEME_HASH = slh.NAME
V_PLAIN, V_HARDENED = 1, 2
VERSIONS = (V_PLAIN, V_HARDENED)


ADDR_BODY = 64        # hex characters: a 256-bit hash of the keys
ADDR_CHECK = 8        # hex characters of checksum, so a mistyped address is refused instead of burning coins
ADDR_LEN = len(ADDR_PREFIX) + ADDR_BODY + ADDR_CHECK
_HEX = set("0123456789abcdef")


def _check(body: str) -> str:
    return hashlib.sha256(b"canary/addr-check|" + body.encode()).hexdigest()[:ADDR_CHECK]


def address_of(ml_pk: bytes, slh_pk: bytes, version: int = 1) -> str:
    body = hashlib.sha256(b"canary/addr|" + bytes([version]) + hashlib.sha256(ml_pk).digest() + slh_pk).hexdigest()
    return ADDR_PREFIX + body + _check(body)


def is_address(a) -> bool:
    """A well-formed Canary address whose checksum matches: 'cnry1', 64 hex characters, 8 checksum characters."""
    if not isinstance(a, str) or len(a) != ADDR_LEN or not a.startswith(ADDR_PREFIX):
        return False
    body, chk = a[len(ADDR_PREFIX):-ADDR_CHECK], a[-ADDR_CHECK:]
    return set(body + chk) <= _HEX and _check(body) == chk


# ---------- optional passphrase protection of the seed (standard library only) ----------
# scrypt turns the passphrase into two keys; the seed is XORed with an HMAC-SHA256 keystream and the whole
# record is authenticated with HMAC-SHA256 (encrypt-then-MAC), so a wrong passphrase or a changed file is refused.
KDF_N, KDF_R, KDF_P = 1 << 15, 8, 1
PASS_ENV = "CANARY_PASSPHRASE"


class WalletLocked(Exception):
    pass


def _keys(passphrase: str, salt: bytes, n=KDF_N, r=KDF_R, p=KDF_P):
    k = hashlib.scrypt(passphrase.encode(), salt=salt, n=n, r=r, p=p, dklen=64, maxmem=256 * 1024 * 1024)
    return k[:32], k[32:]


def _stream(key: bytes, nonce: bytes, n: int) -> bytes:
    out, i = b"", 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return out[:n]


def seal_seed(seed: bytes, passphrase: str) -> dict:
    salt, nonce = os.urandom(16), os.urandom(16)
    ek, mk = _keys(passphrase, salt)
    ct = bytes(a ^ b for a, b in zip(seed, _stream(ek, nonce, len(seed))))
    tag = hmac.new(mk, b"canary/wallet|" + salt + nonce + ct, hashlib.sha256).digest()
    return {"kdf": "scrypt", "n": KDF_N, "r": KDF_R, "p": KDF_P, "salt": salt.hex(), "nonce": nonce.hex(),
            "ct": ct.hex(), "tag": tag.hex()}


def open_seed(enc: dict, passphrase: str) -> bytes:
    salt, nonce, ct, tag = (bytes.fromhex(enc[k]) for k in ("salt", "nonce", "ct", "tag"))
    n, r, p = int(enc["n"]), int(enc["r"]), int(enc["p"])
    if not (1 << 10 <= n <= 1 << 20 and 1 <= r <= 16 and 1 <= p <= 4):
        raise WalletLocked("unreasonable key-derivation settings in the wallet file")
    ek, mk = _keys(passphrase, salt, n, r, p)
    if not hmac.compare_digest(hmac.new(mk, b"canary/wallet|" + salt + nonce + ct, hashlib.sha256).digest(), tag):
        raise WalletLocked("wrong passphrase, or the wallet file was changed")
    return bytes(a ^ b for a, b in zip(ct, _stream(ek, nonce, len(ct))))


def ask_passphrase(confirm: bool = False) -> str:
    """From CANARY_PASSPHRASE (for a service that starts by itself) or typed at the terminal."""
    if os.environ.get(PASS_ENV):
        return os.environ[PASS_ENV]
    if not sys.stdin.isatty():
        raise WalletLocked(f"this wallet is encrypted: set {PASS_ENV} or run from a terminal")
    try:
        pw = getpass.getpass("Wallet passphrase: ")
        again = getpass.getpass("Again: ") if confirm else pw
    except (EOFError, KeyboardInterrupt):                # no real terminal to type at
        raise WalletLocked(f"this wallet is encrypted: set {PASS_ENV} or run from a terminal") from None
    if again != pw:
        raise WalletLocked("the two passphrases differ")
    if not pw:
        raise WalletLocked("an empty passphrase is not accepted")
    return pw


def is_encrypted(path: str) -> bool:
    with open(path, encoding="utf-8") as f:
        return "enc" in json.load(f)


class Wallet:
    def __init__(self, seed: bytes, name: str = "", hardened: bool = False):
        self.seed, self.name, self.hardened = seed, name, hardened
        self.passphrase = None            # set when the wallet file is encrypted: saves keep it encrypted
        self.version = V_HARDENED if hardened else V_PLAIN
        self.ml_pk, self.ml_sk = ML_DSA_44.key_derive(hashlib.sha256(b"ml|" + seed).digest())
        self.slh_sk, self.slh_pk = slh.derive(seed)
        self.address = address_of(self.ml_pk, self.slh_pk, self.version)

    @classmethod
    def create(cls, name: str = "", hardened: bool = False):
        return cls(os.urandom(32), name, hardened)

    def keys(self) -> dict:
        k = {"ml": self.ml_pk.hex(), "slh": self.slh_pk.hex()}
        if self.hardened:
            k["v"] = V_HARDENED
        return k

    def sign_ml(self, msg: bytes) -> str:
        return ML_DSA_44.sign(self.ml_sk, msg).hex()

    def sign_hash(self, msg: bytes) -> str:
        return slh.sign(self.slh_sk, msg).hex()

    def to_json(self) -> dict:
        """Plaintext seed unless a passphrase was set (wallet.passphrase): then only the sealed seed is written."""
        d = {"name": self.name, "hardened": self.hardened, "address": self.address}
        if self.passphrase:
            d["enc"] = seal_seed(self.seed, self.passphrase)
        else:
            d["seed"] = self.seed.hex()
        return d

    @classmethod
    def from_json(cls, d: dict, passphrase: str | None = None):
        if "enc" in d:
            passphrase = passphrase if passphrase is not None else ask_passphrase()
            w = cls(open_seed(d["enc"], passphrase), d.get("name", ""), bool(d.get("hardened", False)))
            if d.get("address") and d["address"] != w.address:
                raise WalletLocked("the wallet file does not match its address")
            w.passphrase = passphrase
            return w
        return cls(bytes.fromhex(d["seed"]), d.get("name", ""), bool(d.get("hardened", False)))

    def save(self, path: str, overwrite: bool = True):
        """Write the wallet atomically with owner-only permissions: a crash can never leave a half-written
        seed, and with overwrite=False an existing wallet is never replaced."""
        if not overwrite and os.path.exists(path):
            raise FileExistsError(f"{path} already exists; it is not overwritten")
        tmp = f"{path}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.to_json(), f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            if not overwrite and os.path.exists(path):
                raise FileExistsError(f"{path} already exists; it is not overwritten")
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise

    @classmethod
    def load(cls, path: str, passphrase: str | None = None):
        with open(path, encoding="utf-8") as f:
            return cls.from_json(json.load(f), passphrase)
