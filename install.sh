#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="$HOME/.config/nobara-security-suite"
UNIT_DIR="$HOME/.config/systemd/user"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"
APP_DIR="$HOME/.local/share/applications"
BIN_DIR="$HOME/.local/bin"

echo "==> Installing Nobara Security Suite from $INSTALL_DIR"

# 1. Install system dependencies across Fedora/Nobara, Debian/Ubuntu, or Arch
if command -v dnf >/dev/null 2>&1; then
    echo "==> Detected DNF (Fedora/Nobara)"
    sudo dnf install -y python3 python3-pip libpcap libnotify valkey || sudo dnf install -y python3 python3-pip libpcap libnotify redis
    sudo systemctl enable --now valkey 2>/dev/null || sudo systemctl enable --now redis 2>/dev/null || true
elif command -v apt-get >/dev/null 2>&1; then
    echo "==> Detected APT (Ubuntu/Debian)"
    sudo apt-get update
    sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev libnotify-bin redis-server libcap2-bin
    sudo systemctl enable --now redis-server 2>/dev/null || true
elif command -v pacman >/dev/null 2>&1; then
    echo "==> Detected Pacman (Arch)"
    sudo pacman -S --noconfirm --needed python python-pip libpcap libnotify redis libcap
    sudo systemctl enable --now redis 2>/dev/null || true
else
    echo "Warning: Unsupported package manager. Ensure python3, pip, redis/valkey, and libpcap are installed."
fi

# Ensure user can read system journal logs for LogPulse (especially on Debian/Ubuntu)
for grp in systemd-journal adm; do
    if getent group "$grp" >/dev/null 2>&1 && ! id -nG "$USER" | grep -qw "$grp"; then
        echo "==> Adding $USER to $grp group for LogPulse journal access..."
        sudo usermod -aG "$grp" "$USER" || true
    fi
done

# 2. Build self-contained virtual environment
echo "==> Setting up isolated Python venv..."
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip -q
"$INSTALL_DIR/venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt" -q

# Grant raw packet capture capability to venv python binary (follow symlink so setcap succeeds)
REAL_PY="$(readlink -f "$INSTALL_DIR/venv/bin/python3")"
sudo setcap cap_net_raw,cap_net_admin=eip "$REAL_PY" || echo "Note: setcap skipped; root/pkexec may be required for packet capture."

# 3. Generate unique cryptographic secrets.env per installation
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
if [ ! -f "$CONFIG_DIR/secrets.env" ]; then
    SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
    cat << ENVEOF > "$CONFIG_DIR/secrets.env"
SECRET_KEY=$SECRET_KEY
DJANGO_SECRET_KEY=$SECRET_KEY
DEBUG=0
ENVEOF
    chmod 600 "$CONFIG_DIR/secrets.env"
    echo "==> Generated unique SECRET_KEY in $CONFIG_DIR/secrets.env"
fi

# 4. Run Django migrations cleanly
for proj in netsniffer vaultgen netlab decoynet; do
    if [ -f "$INSTALL_DIR/$proj/manage.py" ]; then
        set -a; source "$CONFIG_DIR/secrets.env"; set +a
        "$INSTALL_DIR/venv/bin/python3" "$INSTALL_DIR/$proj/manage.py" migrate --noinput >/dev/null 2>&1 || true
    fi
done

# 5. Create portable suite-window launcher if missing
mkdir -p "$BIN_DIR"
cat << 'WINEOF' > "$BIN_DIR/suite-window"
#!/usr/bin/env bash
URL="${1:-http://127.0.0.1:8080}"
for browser in brave brave-browser google-chrome chromium chromium-browser firefox; do
    if command -v "$browser" >/dev/null 2>&1; then
        if [[ "$browser" == "firefox" ]]; then
            exec "$browser" --new-window "$URL" >/dev/null 2>&1 &
        else
            exec "$browser" --app="$URL" >/dev/null 2>&1 &
        fi
        exit 0
    fi
done
xdg-open "$URL" >/dev/null 2>&1 &
WINEOF
chmod +x "$BIN_DIR/suite-window"

# 6. Register portable systemd --user units
mkdir -p "$UNIT_DIR"
VENV_PY="$INSTALL_DIR/venv/bin/python3"
ENV_FILE="-$CONFIG_DIR/secrets.env"

cat << UNITEOF > "$UNIT_DIR/secsuite-hub.service"
[Unit]
Description=Nobara Security Suite - Master Hub (:8080)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/hub
EnvironmentFile=$ENV_FILE
ExecStart=$VENV_PY $INSTALL_DIR/hub/hub.py
Restart=on-failure
RestartSec=2
MemoryMax=200M

[Install]
WantedBy=default.target
UNITEOF

cat << UNITEOF > "$UNIT_DIR/secsuite-netsniffer.service"
[Unit]
Description=Nobara Security Suite - NetSniffer (:8000)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/netsniffer
EnvironmentFile=$ENV_FILE
ExecStart=$VENV_PY manage.py runserver 127.0.0.1:8000 --noreload --insecure
Restart=on-failure
RestartSec=2
MemoryMax=350M
UNITEOF

cat << UNITEOF > "$UNIT_DIR/secsuite-vaultgen.service"
[Unit]
Description=Nobara Security Suite - VaultGen (:8001)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/vaultgen
EnvironmentFile=$ENV_FILE
ExecStart=$VENV_PY manage.py runserver 127.0.0.1:8001 --noreload --insecure
Restart=on-failure
RestartSec=2
MemoryMax=250M
UNITEOF

cat << UNITEOF > "$UNIT_DIR/secsuite-netlab.service"
[Unit]
Description=Nobara Security Suite - NetLab (:8002)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/netlab
EnvironmentFile=$ENV_FILE
ExecStart=$VENV_PY manage.py runserver 127.0.0.1:8002 --noreload --insecure
Restart=on-failure
RestartSec=2
MemoryMax=250M
UNITEOF

cat << UNITEOF > "$UNIT_DIR/secsuite-decoynet.service"
[Unit]
Description=Nobara Security Suite - DecoyNet (:8003)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/decoynet
EnvironmentFile=$ENV_FILE
ExecStart=$VENV_PY manage.py runserver 127.0.0.1:8003 --noreload --insecure
Restart=on-failure
RestartSec=2
MemoryMax=250M
UNITEOF

cat << UNITEOF > "$UNIT_DIR/secsuite-portrecon.service"
[Unit]
Description=Nobara Security Suite - PortRecon (:8004)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/portrecon
ExecStart=$VENV_PY app.py
Restart=on-failure
RestartSec=2
MemoryMax=250M
UNITEOF

cat << UNITEOF > "$UNIT_DIR/secsuite-logpulse.service"
[Unit]
Description=Nobara Security Suite - LogPulse (:8005)
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/logpulse
ExecStart=$VENV_PY app.py
Restart=on-failure
RestartSec=2
MemoryMax=250M
UNITEOF

systemctl --user daemon-reload
systemctl --user enable --now secsuite-hub.service

# 7. Install Purple Shield SVG icon & .desktop menu launcher
mkdir -p "$ICON_DIR" "$APP_DIR"
cat << 'SVGEOF' > "$ICON_DIR/nobara-security-suite.svg"
<svg xmlns="http://w3.org" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#8b5cf6"/>
      <stop offset="100%" stop-color="#4c1d95"/>
    </linearGradient>
  </defs>
  <rect width="128" height="128" rx="28" fill="#0b0914"/>
  <path d="M64 18 L104 34 V64 C104 90 86 108 64 114 C42 108 24 90 24 64 V34 Z" fill="url(#g)" stroke="#c4b5fd" stroke-width="4"/>
  <path d="M54 66 L62 74 L78 54" fill="none" stroke="#f3f0ff" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
SVGEOF

cat << DESKEOF > "$APP_DIR/nobara-security-suite.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=Nobara Security Suite
GenericName=Network & System Security Dashboard
Comment=Central command dashboard for local network telemetry, encryption, protocol labs & active defense
Exec=$BIN_DIR/suite-window http://127.0.0.1:8080 "Security Suite Hub"
Icon=nobara-security-suite
Terminal=false
Categories=System;Security;Network;
StartupNotify=true
DESKEOF

chmod +x "$APP_DIR/nobara-security-suite.desktop"
update-desktop-database "$APP_DIR" 2>/dev/null || true

echo "==> Installation complete! Open 'Nobara Security Suite' from your application menu."
