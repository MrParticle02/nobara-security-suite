#!/usr/bin/env bash
set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PY="$SUITE_DIR/venv/bin/python3"
VENV_PIP="$SUITE_DIR/venv/bin/pip"

echo "==> Updating Nobara Security Suite dependencies in $SUITE_DIR/venv..."
"$VENV_PIP" install --upgrade pip -q
"$VENV_PIP" install --upgrade -r "$SUITE_DIR/requirements.txt" -q

for proj in netsniffer vaultgen netlab decoynet; do
    if [ -f "$SUITE_DIR/$proj/manage.py" ]; then
        "$VENV_PY" "$SUITE_DIR/$proj/manage.py" migrate --noinput >/dev/null 2>&1 || true
    fi
done

systemctl --user try-restart secsuite-hub secsuite-netsniffer secsuite-vaultgen secsuite-netlab secsuite-decoynet secsuite-portrecon secsuite-logpulse 2>/dev/null || true
echo "==> Update complete!"
