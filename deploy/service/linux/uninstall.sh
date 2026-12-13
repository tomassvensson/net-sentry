#!/usr/bin/env bash
# Remove the Net Sentry systemd service. Config and data are kept unless --purge is given.
#
#   sudo deploy/service/linux/uninstall.sh [--purge]
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
systemctl disable --now net-sentry 2>/dev/null || true
rm -f /etc/systemd/system/net-sentry.service
systemctl daemon-reload
rm -rf /opt/net-sentry
if [[ "${1:-}" == "--purge" ]]; then
    rm -rf /etc/net-sentry /var/lib/net-sentry
    userdel net-sentry 2>/dev/null || true
    echo "Removed service, program, config and data."
else
    echo "Removed service and program. Kept /etc/net-sentry and /var/lib/net-sentry (use --purge to delete)."
fi
