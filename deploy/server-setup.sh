#!/bin/bash
# Set up a fresh Ubuntu/Debian server as a public Canary node with the website and the alarm board.
# Run as root, from a copy of this repository:
#
#   bash deploy/server-setup.sh --domain canary.example --genesis genesis.json
#        [--seeds HOST:PORT,...] [--wallet wallet.json] [--mine ADDRESS] [--cpu 50] [--port 26656]
#
# It does four things:
#   1. hardens the server: firewall (SSH, web, node port), key-only SSH, automatic security updates
#   2. runs deploy/install.sh (node, optional miner, systemd services)
#   3. serves site/ over HTTPS with Caddy (a certificate is fetched by itself once DNS points here)
#   4. rewrites /var/www/canary/alarm/status.json every minute from the local node
#
# It refuses to turn off SSH passwords if root has no authorized key, so it cannot lock you out.
set -euo pipefail

DOMAIN="" GENESIS="" SEEDS="" WALLET="" MINE="" CPU=50 PORT=26656
HERE="$(cd "$(dirname "$0")/.." && pwd)"
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --genesis) GENESIS="$2"; shift 2 ;;
    --seeds) SEEDS="$2"; shift 2 ;;
    --wallet) WALLET="$2"; shift 2 ;;
    --mine) MINE="$2"; shift 2 ;;
    --cpu) CPU="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[[ "$PORT" =~ ^[0-9]+$ && "$CPU" =~ ^[0-9]+$ ]] || { echo "--port and --cpu must be numbers" >&2; exit 2; }
[[ -z "$MINE" || "$MINE" =~ ^cnry1[0-9a-f]{72}$ ]] || { echo "--mine must be a Canary address" >&2; exit 2; }
[[ -z "$SEEDS" || "$SEEDS" =~ ^[A-Za-z0-9.:,-]+$ ]] || { echo "--seeds must be HOST:PORT,HOST:PORT" >&2; exit 2; }
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "--domain looks wrong" >&2; exit 2; }
[ -n "$DOMAIN" ] || { echo "--domain is required" >&2; exit 1; }
[ -f "$GENESIS" ] || { echo "--genesis FILE is required" >&2; exit 1; }
[ -d "$HERE/site" ] || { echo "site/ not found next to deploy/" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "== 1. hardening"
apt-get update -q
apt-get install -y -q ufw unattended-upgrades curl
if [ -s /root/.ssh/authorized_keys ]; then
  install -d /etc/ssh/sshd_config.d
  printf 'PasswordAuthentication no\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/10-canary.conf
  if sshd -t; then systemctl reload ssh 2>/dev/null || systemctl reload sshd
  else rm -f /etc/ssh/sshd_config.d/10-canary.conf; echo "WARNING: sshd config test failed, SSH left unchanged" >&2; fi
  echo "SSH: passwords off (a key is installed)"
else
  echo "WARNING: /root/.ssh/authorized_keys is empty, SSH passwords stay on" >&2
fi
for p in $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}'); do ufw allow "$p/tcp" >/dev/null; done
ufw allow OpenSSH >/dev/null
ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; ufw allow "$PORT/tcp" >/dev/null
ufw --force enable >/dev/null
echo 'APT::Periodic::Update-Package-Lists "1"; APT::Periodic::Unattended-Upgrade "1";' > /etc/apt/apt.conf.d/20auto-upgrades

echo "== 2. node"
ARGS=(--genesis "$GENESIS" --port "$PORT" --cpu "$CPU")
[ -n "$SEEDS" ] && ARGS+=(--seeds "$SEEDS")
[ -n "$WALLET" ] && ARGS+=(--wallet "$WALLET")
[ -n "$MINE" ] && ARGS+=(--mine "$MINE")
bash "$HERE/deploy/install.sh" "${ARGS[@]}"
CHAIN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["chain_id"])' "$GENESIS")

echo "== 3. website"
apt-get install -y -q caddy
install -d /var/www/canary/alarm
rm -rf /var/www/canary/*.html /var/www/canary/*.css /var/www/canary/*.json 2>/dev/null || true
cp -r "$HERE"/site/. /var/www/canary/
install -d -o canary -g canary /var/www/canary/alarm
cat > /etc/caddy/Caddyfile <<CADDY
$DOMAIN {
	root * /var/www/canary
	encode gzip
	file_server
	@alarm path /alarm/*
	header @alarm Cache-Control "no-store"
}
CADDY
systemctl enable --now caddy
systemctl reload caddy

echo "== 4. alarm board feed"
install -d /opt/canary/scripts
cp "$HERE/scripts/alarm_status.py" /opt/canary/scripts/
cat > /etc/systemd/system/canary-alarm.service <<UNIT
[Unit]
Description=Write the Canary alarm board status file
After=canary-node.service
[Service]
Type=oneshot
User=canary
WorkingDirectory=/opt/canary
Environment=PYTHONUTF8=1
ExecStart=/opt/canary/.venv/bin/python scripts/alarm_status.py --port $PORT --chain $CHAIN --out /var/www/canary/alarm/status.json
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
ReadWritePaths=/var/www/canary/alarm
UNIT
cat > /etc/systemd/system/canary-alarm.timer <<UNIT
[Unit]
Description=Every minute, refresh the Canary alarm board
[Timer]
OnBootSec=30
OnUnitActiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now canary-alarm.timer

echo "== done"
echo "Point the DNS A record of $DOMAIN at this server. Caddy then gets the HTTPS certificate by itself."
echo "Check:  canary-status    systemctl list-timers canary-alarm.timer    curl -s https://$DOMAIN/alarm/status.json"
