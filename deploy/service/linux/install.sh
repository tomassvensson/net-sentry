#!/usr/bin/env bash
# Install or upgrade Net Sentry as a systemd service, separate from any development checkout.
#
#   sudo deploy/service/linux/install.sh [--ref main] [--port 8100] [--host 127.0.0.1] [--run-as-root]
#
# The service runs from a snapshot of the repository (git archive of --ref) in /opt/net-sentry,
# with its own virtual environment, config (/etc/net-sentry/config.yaml) and database
# (/var/lib/net-sentry). Editing, switching branches or running tests in your checkout never
# affects it. Re-run the script to upgrade; config and data are kept.
set -euo pipefail

REF="HEAD"
PORT="8100"
HOST="127.0.0.1"
RUN_AS_ROOT=0
SERVICE="net-sentry"
PREFIX="/opt/net-sentry"
CONFIG_DIR="/etc/net-sentry"
DATA_DIR="/var/lib/net-sentry"

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref) REF="$2"; shift 2 ;;
        --port) PORT="$2"; shift 2 ;;
        --host) HOST="$2"; shift 2 ;;
        --run-as-root) RUN_AS_ROOT=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "Run with sudo: it installs a system service." >&2; exit 1; }
[[ "$PORT" =~ ^[0-9]+$ && "$PORT" -ge 1 && "$PORT" -le 65535 ]] || { echo "Invalid --port" >&2; exit 2; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
UV="${UV:-$(command -v uv || true)}"
if [[ -z "$UV" && -n "${SUDO_USER:-}" ]]; then
    UV="$(getent passwd "$SUDO_USER" | cut -d: -f6)/.local/bin/uv"
fi
[[ -x "$UV" ]] || { echo "uv not found; install it (https://docs.astral.sh/uv/) or pass UV=/path/to/uv." >&2; exit 1; }

if [[ -n "$(ss -ltnH "sport = :$PORT" 2>/dev/null)" ]] && ! systemctl is-active --quiet "$SERVICE"; then
    echo "Port $PORT is already in use by another program; choose another with --port." >&2
    exit 1
fi

COMMIT="$(git -C "$REPO" rev-parse --verify "$REF^{commit}")"
echo "Installing Net Sentry $COMMIT ($REF) to $PREFIX, port $PORT"

if [[ $RUN_AS_ROOT -eq 0 ]] && ! id net-sentry >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin net-sentry
fi
OWNER=$([[ $RUN_AS_ROOT -eq 1 ]] && echo root || echo net-sentry)
install -d -m 0755 "$PREFIX" "$CONFIG_DIR"
install -d -m 0750 -o "$OWNER" -g "$OWNER" "$DATA_DIR" "$DATA_DIR/photos"

# Each version lives in its own release directory (virtual environments cannot be moved);
# "app" is a symlink switched atomically, and the previous release is kept for rollback.
STAGE="$PREFIX/releases/$COMMIT"
rm -rf "$STAGE"
install -d "$STAGE"
git -C "$REPO" archive "$COMMIT" | tar -x -C "$STAGE"
echo "$COMMIT" > "$STAGE/INSTALLED_COMMIT"
export UV_CACHE_DIR="$PREFIX/.uv-cache" UV_PYTHON_INSTALL_DIR="$PREFIX/python"
UV_PROJECT_ENVIRONMENT="$STAGE/.venv" "$UV" sync --frozen --no-dev --no-editable --project "$STAGE" --quiet

if [[ ! -f "$CONFIG_DIR/config.yaml" ]]; then
    install -m 0640 -o root -g "$OWNER" "$STAGE/config.yaml.example" "$CONFIG_DIR/config.yaml"
    echo "Created $CONFIG_DIR/config.yaml from the example; edit it to choose scanners."
fi

UNIT="/etc/systemd/system/$SERVICE.service"
{
    cat <<UNIT_EOF
[Unit]
Description=Net Sentry device visibility tracker (collector + web UI on port $PORT)
Documentation=file://$PREFIX/app/deploy/service/README.md
Wants=network-online.target
After=network-online.target bluetooth.target

[Service]
Type=simple
WorkingDirectory=$DATA_DIR
Environment=NET_SENTRY_CONFIG=$CONFIG_DIR/config.yaml
Environment=DATABASE_URL=sqlite:///$DATA_DIR/net-sentry.db
Environment=NET_SENTRY_API_PORT=$PORT
Environment=NET_SENTRY_API_HOST=$HOST
Environment=NET_SENTRY_PHOTO_DIRECTORY=$DATA_DIR/photos
Environment=PYTHONUNBUFFERED=1
ExecStart=$PREFIX/app/.venv/bin/net-sentry --continuous
Restart=always
RestartSec=10
TimeoutStopSec=30
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$DATA_DIR
UNIT_EOF
    if [[ $RUN_AS_ROOT -eq 0 ]]; then
        cat <<UNIT_EOF
User=net-sentry
Group=net-sentry
# Raw sockets (ping, ARP) and Wi-Fi interface control without full root.
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
UNIT_EOF
        getent group bluetooth >/dev/null && echo "SupplementaryGroups=bluetooth"
    fi
    cat <<UNIT_EOF

[Install]
WantedBy=multi-user.target
UNIT_EOF
} > "$UNIT"

PREVIOUS="$(readlink "$PREFIX/app" 2>/dev/null || true)"
ln -sfn "$STAGE" "$PREFIX/app.tmp" && mv -T "$PREFIX/app.tmp" "$PREFIX/app"
systemctl daemon-reload
systemctl enable "$SERVICE" >/dev/null
systemctl restart "$SERVICE"
# Keep only the current and the previous release.
for release in "$PREFIX"/releases/*; do
    [[ "$release" == "$STAGE" || "$release" == "$PREVIOUS" ]] || rm -rf "$release"
done
[[ -n "$PREVIOUS" && "$PREVIOUS" != "$STAGE" ]] && echo "Previous release kept for rollback: $PREVIOUS"

for _ in $(seq 1 20); do
    if curl -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1; then
        echo "Net Sentry is running: http://localhost:$PORT/  (logs: journalctl -u $SERVICE -f)"
        exit 0
    fi
    sleep 1
done
echo "Service started but did not answer on port $PORT yet; check: journalctl -u $SERVICE -e" >&2
exit 1
