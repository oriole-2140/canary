"""Wallet: derives two keys from one seed.

- Main key: ML-DSA-44 (lattice-based, FIPS 204). Signs in the normal phase.
- Rescue key: SLH-DSA-SHA2-128s (hash-based, FIPS 205). Co-signs in the alert phase
  and signs alone in rescue.

A hardened address (version 2) commits to the policy "always require both signatures"
outside the rescue phase, so a secret lattice breaker cannot move its coins with ML-DSA alone.

The address is a commitment to both keys, so the rescue key is present from the moment
the address is created and the user has nothing extra to do.
"""
import hashlib
import json
import os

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


class Wallet:
    def __init__(self, seed: bytes, name: str = "", hardened: bool = False):
        self.seed, self.name, self.hardened = seed, name, hardened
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
        # Devnet only: stores the seed in plaintext. A production wallet must encrypt it.
        return {"name": self.name, "seed": self.seed.hex(), "hardened": self.hardened, "address": self.address}

    @classmethod
    def from_json(cls, d: dict):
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
    def load(cls, path: str):
        with open(path, encoding="utf-8") as f:
            return cls.from_json(json.load(f))
