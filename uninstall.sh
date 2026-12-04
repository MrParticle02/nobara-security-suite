#!/usr/bin/env bash
set -euo pipefail

echo "==> Stopping and removing Nobara Security Suite services..."
systemctl --user stop secsuite-hub secsuite-netsniffer secsuite-vaultgen secsuite-netlab secsuite-decoynet secsuite-portrecon secsuite-logpulse 2>/dev/null || true
systemctl --user disable secsuite-hub 2>/dev/null || true
rm -f "$HOME/.config/systemd/user/secsuite-"*.service
systemctl --user daemon-reload

rm -f "$HOME/.local/share/applications/nobara-security-suite.desktop"
rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/nobara-security-suite.svg"
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true

echo "==> Removed systemd services and desktop launcher. Project folder left intact."
