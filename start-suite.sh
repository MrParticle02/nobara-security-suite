#!/usr/bin/env bash
sudo -v
sudo systemctl start redis 2>/dev/null || sudo systemctl start valkey 2>/dev/null || true
sudo fuser -k 8000/tcp 8001/tcp 2>/dev/null || true
sudo pkill -f sniffer_service.py 2>/dev/null || true

(cd ~/nobara-security-suite/netsniffer && sudo PYTHONPATH=$(python3 -m site --user-site) python3 sniffer_service.py) &
(cd ~/nobara-security-suite/netsniffer && PYTHONPATH=$(python3 -m site --user-site) python3 manage.py runserver 127.0.0.1:8000) &
(cd ~/nobara-security-suite/vaultgen && python3 manage.py runserver 127.0.0.1:8001) &

echo "NetSniffer live at: 127.0.0.1:8000"
echo "VaultGen live at:   127.0.0.1:8001"
wait
