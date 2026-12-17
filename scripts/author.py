"""Author key: ORIOLE-2140 exists only as a signing key, not as a name.

  python scripts/author.py id          show the author address (fingerprint); create the key if missing
  python scripts/author.py sign        sign the whitepaper in site/ and write site/signature.json
  python scripts/author.py verify      check signature.json (anyone can, no seed needed)

author/author_seed.json is secret. Never publish it or commit it (it is in .gitignore).
If it is lost, nobody can prove to be ORIOLE-2140 again. Keep an offline backup.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dilithium_py.ml_dsa import ML_DSA_44  # noqa: E402

from canary.wallet import Wallet, address_of  # noqa: E402

SEED = os.path.join(ROOT, "author", "author_seed.json")
SIG = os.path.join(ROOT, "site", "signature.json")
PAPERS = ["whitepaper.html"]


def load_or_create() -> Wallet:
    if os.path.exists(SEED):
        return Wallet.load(SEED)
    os.makedirs(os.path.dirname(SEED), exist_ok=True)
    w = Wallet.create("oriole-2140")
    w.save(SEED)
    return w


def fingerprint(addr: str) -> str:
    body = addr[len("cnry1"):]
    return "cnry1 " + " ".join(body[i:i + 4] for i in range(0, len(body), 4))


def msg(name: str, digest: str) -> bytes:
    return f"canary/paper/v1|{name}|{digest}".encode()


def main(cmd, expected=None):
    if cmd == "id":
        w = load_or_create()
        print(w.address)
        print(fingerprint(w.address))
    elif cmd == "sign":
        w = load_or_create()
        out = {"author": "ORIOLE-2140", "address": w.address, "keys": w.keys(), "scheme": "ml-dsa-44", "files": []}
        for p in PAPERS:
            with open(os.path.join(ROOT, "site", p), "rb") as f:
                d = hashlib.sha256(f.read()).hexdigest()
            out["files"].append({"file": p, "sha256": d, "sig": w.sign_ml(msg(p, d))})
        with open(SIG, "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False, indent=1)
        print("Signed:", SIG)
    elif cmd == "verify":
        with open(SIG, encoding="utf-8") as f:
            s = json.load(f)
        pk, slh_pk = bytes.fromhex(s["keys"]["ml"]), bytes.fromhex(s["keys"]["slh"])
        good = address_of(pk, slh_pk) == s["address"]
        print("key matches address:", good)
        if expected is not None:             # the file carries its own key: pin the author address you trust
            same = expected.replace(" ", "") == s["address"]
            print("address is the one you expected:", same)
            good = good and same
        else:
            print("note: the key comes from signature.json itself; pass the author address to pin it:"
                  " python scripts/author.py verify <address>")
        listed = {it["file"] for it in s["files"]}
        if listed != set(PAPERS):
            print("files signed:", sorted(listed), "but expected", sorted(PAPERS))
            good = False
        for it in s["files"]:
            with open(os.path.join(ROOT, "site", it["file"]), "rb") as f:
                d = hashlib.sha256(f.read()).hexdigest()
            ok = d == it["sha256"] and ML_DSA_44.verify(pk, msg(it["file"], d), bytes.fromhex(it["sig"]))
            print(it["file"], "signature OK" if ok else "MISMATCH")
            good = good and ok
        sys.exit(0 if good else 1)
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "", " ".join(sys.argv[2:]) or None)
