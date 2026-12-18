"""Write the alarm status of a running node to a JSON file (for the alarm page or your own monitoring).

Run: python scripts/alarm_status.py --port 26656 --chain canary-testnet-1 --out site/alarm/status.json
Run it every minute from cron or a systemd timer; it exits with an error and leaves the old file if the node
does not answer, so a page never shows an invented state.
"""
import argparse
import asyncio
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canary.alarm import alarm_status  # noqa: E402
from canary.net import request  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=26656)
    p.add_argument("--chain", default="canary-testnet-1")
    p.add_argument("--ladder", default="main", choices=["main", "toy"])
    p.add_argument("--block-seconds", type=int, default=60, help="seconds per block, to show gaps as time")
    p.add_argument("--out", help="file to write (default: print)")
    a = p.parse_args()
    info = asyncio.run(request(a.port, {"type": "query"}, host=a.host, chain_id=a.chain))
    if not info or "claims" not in info:
        sys.exit("the node did not return an alarm-capable reply (is it running, and is it this version?)")
    doc = json.dumps(alarm_status(info, a.ladder, block_seconds=a.block_seconds), indent=1)
    if not a.out:
        print(doc)
        return
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(a.out)))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(doc + "\n")
    os.replace(tmp, a.out)                      # a reader never sees a half-written file


if __name__ == "__main__":
    main()
