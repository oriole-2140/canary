"""SLH-DSA (FIPS 205) rescue key, parameter set SLH-DSA-SHA2-128s.

Canary's rescue key. Its security rests only on properties of SHA-256, it is stateless
(no leaf counter, no limit on how many times it signs), and it is a NIST standard.

The implementation comes from the `slh-dsa` package; tests/test_canary.py checks it against
NIST ACVP vectors (tests/vectors/slhdsa_sha2_128s.json). Keys are derived deterministically
from the wallet seed, using the FIPS 205 internal key generation with seeds we supply.
"""
import hashlib
from functools import lru_cache

from slhdsa.lowlevel import parameters as _P
from slhdsa.lowlevel import slhdsa as _L
from slhdsa.lowlevel.addresses import Address
from slhdsa.lowlevel.xmss import XMSS

PAR = _P.sha2_128s
NAME = "slh-dsa-sha2-128s"
N = PAR.n                      # 16 bytes
PK_BYTES = 2 * N               # 32
CTX = b"canary/v1"


def keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes):
    """FIPS 205 Algorithm 18 (slh_keygen_internal)."""
    root = XMSS(PAR).node(sk_seed, 0, PAR.h_m, pk_seed, Address(PAR.d - 1, 0))
    return (sk_seed, sk_prf, pk_seed, root), pk_seed + root


@lru_cache(maxsize=256)
def derive(seed: bytes):
    """Deterministic key pair from a 32-byte wallet seed. Returns (secret_key, public_key bytes)."""
    part = lambda tag: hashlib.sha256(b"canary/slh/" + tag + b"|" + seed).digest()[:N]  # noqa: E731
    return keygen_internal(part(b"sk_seed"), part(b"sk_prf"), part(b"pk_seed"))


def _pure(msg: bytes, ctx: bytes) -> bytes:
    # FIPS 205 Algorithm 22: M' = 0x00 || |ctx| || ctx || M
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def sign(sk, msg: bytes, ctx: bytes = CTX) -> bytes:
    """Pure SLH-DSA, deterministic variant (opt_rand = PK.seed)."""
    return _L.sign(_pure(msg, ctx), sk, PAR)


def verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes = CTX) -> bool:
    if not isinstance(pk, bytes) or len(pk) != PK_BYTES or not isinstance(sig, bytes):
        return False
    try:
        return bool(_L.verify(_pure(msg, ctx), sig, (pk[:N], pk[N:]), PAR))
    except Exception:
        return False
