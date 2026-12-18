#!/bin/bash
# Install a Canary node on a fresh Debian/Ubuntu server, as root.
#
#   bash install.sh --genesis genesis.json [--seeds HOST:PORT,...] [--wallet wallet.json]
#                   [--port 26656] [--mine ADDRESS] [--cpu 50] [--source DIR] [--name canary]
#
#   --genesis FILE  the published genesis file; compare its hash with the announced one first
#   --seeds LIST    published seed nodes (leave out only on the very first node of a network)
#   --wallet FILE   this node's wallet; a validator if its address is in the genesis.
#                   Without it a new wallet is made and the node is a follower.
#   --mine ADDR     also run a miner that pays ADDR, limited to --cpu percent of one core
#   --source DIR    the Canary code (default: the folder this script sits in, one level up)
#   --name NAME     services NAME-node and NAME-miner, data in /var/lib/NAME (for a second node)
#
# Afterwards:  journalctl -u canary-node -f      canary-status       systemctl stop canary-miner
set -euo pipefail

GENESIS="" SEEDS="" WALLET="" PORT=26656 MINE="" CPU=50 NAME=canary
SOURCE="$(cd "$(dirname "$0")/.." && pwd)"
while [ $# -gt 0 ]; do
  case "$1" in
    --genesis) GENESIS="$2"; shift 2 ;;
    --seeds) SEEDS="$2"; shift 2 ;;
    --wallet) WALLET="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --mine) MINE="$2"; shift 2 ;;
    --cpu) CPU="$2"; shift 2 ;;
    --source) SOURCE="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[[ "$PORT" =~ ^[0-9]+$ && "$CPU" =~ ^[0-9]+$ ]] || { echo "--port and --cpu must be numbers" >&2; exit 2; }
[[ "$NAME" =~ ^[a-z0-9-]+$ ]] || { echo "--name may only use a-z, 0-9 and -" >&2; exit 2; }
[[ -z "$MINE" || "$MINE" =~ ^cnry1[0-9a-f]{72}$ ]] || { echo "--mine must be a Canary address" >&2; exit 2; }
[[ -z "$SEEDS" || "$SEEDS" =~ ^[A-Za-z0-9.:,-]+$ ]] || { echo "--seeds must be HOST:PORT,HOST:PORT" >&2; exit 2; }
[ -f "$GENESIS" ] || { echo "--genesis FILE is required" >&2; exit 1; }
[ -f "$SOURCE/canary/__main__.py" ] || { echo "Canary code not found in $SOURCE (use --source)" >&2; exit 1; }

APP=/opt/canary DATA=/var/lib/$NAME
echo "== packages"
export DEBIAN_FRONTEND=noninteractive
command -v python3 >/dev/null && python3 -c 'import venv' 2>/dev/null || { apt-get update -q; apt-get install -y -q python3 python3-venv; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "Python 3.10 or newer is needed" >&2; exit 1; }
id canary >/dev/null 2>&1 || useradd --system --home "$DATA" --create-home --shell /usr/sbin/nologin canary

echo "== code in $APP"
mkdir -p "$APP"
if [ "$(cd "$SOURCE" && pwd)" != "$APP" ]; then
  rm -rf "$APP/canary"
  cp -r "$SOURCE/canary" "$SOURCE/requirements.txt" "$APP/"
fi
[ -x "$APP/.venv/bin/python" ] || python3 -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install -q -r "$APP/requirements.txt"
PY="$APP/.venv/bin/python"
[ -z "$MINE" ] || (cd "$APP" && "$PY" -c 'import sys; from canary.wallet import is_address; sys.exit(0 if is_address(sys.argv[1]) else 1)' "$MINE") || { echo "--mine: the checksum does not match, check the address for a typo" >&2; exit 2; }

echo "== genesis and wallet in $DATA"
mkdir -p "$DATA/wallets"; chown -R canary:canary "$DATA"
install -o canary -g canary -m 644 "$GENESIS" "$DATA/genesis.json"
CHAIN=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["chain_id"])' "$DATA/genesis.json")
echo "chain $CHAIN, genesis sha256 $(sha256sum "$DATA/genesis.json" | cut -d' ' -f1)"
if [ -n "$WALLET" ]; then
  install -o canary -g canary -m 600 "$WALLET" "$DATA/wallets/node.json"
elif [ ! -f "$DATA/wallets/node.json" ]; then
  (umask 077; cd "$APP" && sudo -u canary env PYTHONUTF8=1 "$PY" -m canary --dir "$DATA" wallet node >/dev/null)
fi
chown -R canary:canary "$DATA"; chmod 700 "$DATA/wallets"; chmod 600 "$DATA"/wallets/*.json
ADDR=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["address"])' "$DATA/wallets/node.json")

SEED_ARG=""
[ -n "$SEEDS" ] && SEED_ARG="--seeds $SEEDS"
cat > /etc/systemd/system/$NAME-node.service <<UNIT
[Unit]
Description=Canary node ($CHAIN)
After=network-online.target
Wants=network-online.target
[Service]
User=canary
WorkingDirectory=$APP
Environment=PYTHONUTF8=1
ExecStart=$PY -m canary --dir $DATA node --genesis $DATA/genesis.json --wallet $DATA/wallets/node.json --host 0.0.0.0 --port $PORT $SEED_ARG
Restart=on-failure
RestartSec=5
MemoryMax=600M
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictNamespaces=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
CapabilityBoundingSet=
UMask=0077
PrivateDevices=true
PrivateTmp=true
ReadWritePaths=$DATA
[Install]
WantedBy=multi-user.target
UNIT

if [ -n "$MINE" ]; then
cat > /etc/systemd/system/$NAME-miner.service <<UNIT
[Unit]
Description=Canary miner paying $MINE (at most $CPU% of one core)
After=$NAME-node.service
Requires=$NAME-node.service
[Service]
User=canary
WorkingDirectory=$APP
Environment=PYTHONUTF8=1
ExecStart=$PY -m canary --dir $DATA mine $MINE --host 127.0.0.1 --port $PORT --chain $CHAIN
Restart=always
RestartSec=10
Nice=19
CPUQuota=$CPU%
MemoryMax=300M
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictNamespaces=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
CapabilityBoundingSet=
UMask=0077
PrivateDevices=true
ReadWritePaths=$DATA
[Install]
WantedBy=multi-user.target
UNIT
fi

cat > /usr/local/bin/$NAME-status <<CMD
#!/bin/sh
cd $APP && exec sudo -u canary env PYTHONUTF8=1 $PY -m canary status --port $PORT --chain $CHAIN "\$@"
CMD
chmod 755 /usr/local/bin/$NAME-status

systemctl daemon-reload
systemctl enable --now "$NAME-node"
[ -n "$MINE" ] && systemctl enable --now "$NAME-miner"
if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow "$PORT/tcp" >/dev/null; fi
echo "== done: node $ADDR on port $PORT${MINE:+, mining to $MINE}"
echo "   status: $NAME-status    logs: journalctl -u $NAME-node -f"
