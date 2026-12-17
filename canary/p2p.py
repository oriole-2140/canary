"""Authenticated, encrypted links between nodes (post-quantum).

A link starts with a three-message handshake over plain JSON lines:

  initiator -> responder   hello  {proto, chain, ek, nonce}   ek: a fresh ML-KEM-768 encapsulation key
  responder -> initiator   accept {ct, nonce}                  ct: Encaps(ek), giving a shared secret ss
  both ways (encrypted)    auth   {keys, addr, sig}            sig: ML-DSA-44 over the transcript and role

The transcript hash binds the protocol name, the chain id, both nonces, ek and ct. Each side signs
it with the same ML-DSA key that controls its address, tagged with its role so a signature cannot
be reflected back. The KEM key pair is thrown away after the handshake, so recording traffic today
and breaking a long-term key later does not open old sessions (forward secrecy), and a passive
observer does not learn which addresses are talking.

After the handshake every message is one encrypted frame per line (base64). Each direction has its
own 64-byte key from SHAKE-256 over ss and the transcript: 32 bytes for a SHAKE-256 keystream and
32 for an HMAC-SHA3-256 tag over a 64-bit frame counter and the ciphertext (encrypt-then-MAC). The
counter makes replayed, dropped or reordered frames fail. This is a prototype construction built
only from the hash functions the ledger already uses; a production node would use a standard AEAD
such as ChaCha20-Poly1305 under the same key schedule.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os

from dilithium_py.ml_dsa import ML_DSA_44
from kyber_py.ml_kem import ML_KEM_768

from .ledger import canon
from .wallet import address_of

PROTO = "canary/p2p/v1"
TAG = 16
HANDSHAKE_TIMEOUT = 5.0
MAX_WRITE_BUFFER = 32 * 1024 * 1024      # bytes queued for one peer that is not reading; past this the link is dropped


class HandshakeError(Exception):
    pass


class FrameError(Exception):
    pass


def _kdf(ss: bytes, th: bytes, label: bytes, n: int) -> bytes:
    return hashlib.shake_256(PROTO.encode() + b"|" + label + b"|" + ss + th).digest(n)


def _auth_msg(th: bytes, role: str) -> bytes:
    return b"canary/p2p/auth/v1|" + role.encode() + b"|" + th


class Cipher:
    """One direction of a link."""

    def __init__(self, key: bytes):
        self.ek, self.mk, self.n = key[:32], key[32:], 0

    def _stream(self, ctr: bytes, data: bytes) -> bytes:
        ks = hashlib.shake_256(self.ek + ctr).digest(len(data))
        return (int.from_bytes(data, "big") ^ int.from_bytes(ks, "big")).to_bytes(len(data), "big")

    def seal(self, pt: bytes) -> bytes:
        ctr = self.n.to_bytes(8, "big")
        self.n += 1
        ct = self._stream(ctr, pt)
        return ct + hmac.new(self.mk, ctr + ct, hashlib.sha3_256).digest()[:TAG]

    def open(self, frame: bytes) -> bytes:
        if len(frame) < TAG:
            raise FrameError("short frame")
        ctr = self.n.to_bytes(8, "big")
        ct, tag = frame[:-TAG], frame[-TAG:]
        if not hmac.compare_digest(tag, hmac.new(self.mk, ctr + ct, hashlib.sha3_256).digest()[:TAG]):
            raise FrameError("bad tag")
        self.n += 1
        return self._stream(ctr, ct)


class Link:
    """An open, authenticated link. `peer` is the other side's address."""

    def __init__(self, r, w, peer: str, peer_keys: dict, tx: Cipher, rx: Cipher, initiator: bool):
        self.r, self.w, self.peer, self.peer_keys = r, w, peer, peer_keys
        self.tx, self.rx, self.initiator = tx, rx, initiator

    def send(self, m: dict):
        tr = getattr(self.w, "transport", None)
        if tr is not None and tr.get_write_buffer_size() > MAX_WRITE_BUFFER:
            self.w.close()                                   # a peer that does not read must not fill our memory
            raise ConnectionError("peer is not reading")
        pt = json.dumps(m, separators=(",", ":")).encode()
        self.w.write(base64.b64encode(self.tx.seal(pt)) + b"\n")

    async def recv(self):
        """Next message, or None when the connection closes. Raises FrameError on a forged frame."""
        line = await self.r.readline()
        if not line:
            return None
        try:
            frame = base64.b64decode(line.strip(), validate=True)
        except ValueError:
            raise FrameError("not base64")
        pt = self.rx.open(frame)
        try:
            return json.loads(pt)
        except ValueError:
            raise FrameError("not json")

    def close(self):
        self.w.close()


def _send_plain(w, m):
    w.write(json.dumps(m, separators=(",", ":")).encode() + b"\n")


async def _recv_plain(r):
    line = await r.readline()
    if not line:
        raise HandshakeError("closed")
    try:
        m = json.loads(line)
    except ValueError:
        raise HandshakeError("not json")
    if not isinstance(m, dict):
        raise HandshakeError("not an object")
    return m


def _hex(m, k, n=None):
    try:
        b = bytes.fromhex(m[k])
    except (KeyError, TypeError, ValueError):
        raise HandshakeError(f"bad {k}")
    if n is not None and len(b) != n:
        raise HandshakeError(f"bad {k} length")
    return b


async def _handshake(r, w, wallet, chain_id: str, initiator: bool) -> Link:
    if initiator:
        ek, dk = ML_KEM_768.keygen()
        n_i = os.urandom(16)
        _send_plain(w, {"type": "hello", "proto": PROTO, "chain": chain_id, "ek": ek.hex(), "nonce": n_i.hex()})
        await w.drain()
        m = await _recv_plain(r)
        if m.get("type") != "accept":
            raise HandshakeError(m.get("reason") or "expected accept")
        ct, n_r = _hex(m, "ct", 1088), _hex(m, "nonce", 16)
        try:
            ss = ML_KEM_768.decaps(dk, ct)
        except ValueError:
            raise HandshakeError("bad ciphertext")
    else:
        m = await _recv_plain(r)
        if m.get("type") != "hello" or m.get("proto") != PROTO:
            raise HandshakeError("expected hello")
        if m.get("chain") != chain_id:
            _send_plain(w, {"type": "reject", "reason": "wrong chain"})
            raise HandshakeError("wrong chain")
        ek, n_i = _hex(m, "ek", 1184), _hex(m, "nonce", 16)
        try:
            ss, ct = ML_KEM_768.encaps(ek)
        except ValueError:
            raise HandshakeError("bad encapsulation key")
        n_r = os.urandom(16)
        _send_plain(w, {"type": "accept", "ct": ct.hex(), "nonce": n_r.hex()})
    th = hashlib.sha3_256(canon([PROTO, chain_id, ek.hex(), n_i.hex(), ct.hex(), n_r.hex()])).digest()
    k_ir, k_ri = _kdf(ss, th, b"i2r", 64), _kdf(ss, th, b"r2i", 64)
    me, them = ("I", "R") if initiator else ("R", "I")
    tx, rx = (Cipher(k_ir), Cipher(k_ri)) if initiator else (Cipher(k_ri), Cipher(k_ir))
    link = Link(r, w, "", {}, tx, rx, initiator)
    link.send({"type": "auth", "keys": wallet.keys(), "addr": wallet.address,
               "sig": wallet.sign_ml(_auth_msg(th, me))})
    await w.drain()
    try:
        a = await link.recv()
    except FrameError as e:
        raise HandshakeError(f"auth frame: {e}")
    if not isinstance(a, dict) or a.get("type") != "auth":
        raise HandshakeError("expected auth")
    keys, addr = a.get("keys"), a.get("addr")
    try:
        ml_pk, slh_pk = bytes.fromhex(keys["ml"]), bytes.fromhex(keys["slh"])
        sig = bytes.fromhex(a["sig"])
        ok = address_of(ml_pk, slh_pk, keys.get("v", 1)) == addr and \
            ML_DSA_44.verify(ml_pk, _auth_msg(th, them), sig)
    except (KeyError, TypeError, ValueError, AttributeError):
        ok = False
    if not ok:
        raise HandshakeError("bad peer signature")
    if addr == wallet.address:
        raise HandshakeError("connected to self")
    link.peer, link.peer_keys = addr, keys
    return link


async def handshake(r, w, wallet, chain_id: str, initiator: bool, timeout: float = HANDSHAKE_TIMEOUT) -> Link:
    """Run the handshake on an open stream; returns a Link or raises HandshakeError."""
    try:
        return await asyncio.wait_for(_handshake(r, w, wallet, chain_id, initiator), timeout)
    except asyncio.TimeoutError:
        raise HandshakeError("timeout")
    except (ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError) as e:
        raise HandshakeError(f"connection: {e}")


class Bucket:
    """Token bucket: `rate` messages per second, bursts up to `burst`."""

    def __init__(self, rate: float, burst: float, now: float):
        self.rate, self.burst, self.tokens, self.t = rate, burst, burst, now

    def take(self, now: float) -> bool:
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False
