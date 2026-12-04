import gc, http.server, json, os, secrets, socket, subprocess, threading, time, shutil

HUB_TOKEN = secrets.token_hex(24)
HOME = os.path.expanduser("~")
HOST_OK = {"127.0.0.1:8080", "localhost:8080"}

APPS = [
    {"id": "netsniffer", "name": "NetSniffer", "port": 8000, "unit": "secsuite-netsniffer.service", "desc": "Real-time Scapy & Redis packet sniffer and protocol analyzer."},
    {"id": "vaultgen",   "name": "VaultGen",   "port": 8001, "unit": "secsuite-vaultgen.service",   "desc": "Master-password encrypted password & TOTP 2FA generator."},
    {"id": "netlab",     "name": "NetLab",     "port": 8002, "unit": "secsuite-netlab.service",     "desc": "Interactive DNS, TCP/UDP socket, TLS & router TTL hop lab."},
    {"id": "decoynet",   "name": "DecoyNet",   "port": 8003, "unit": "secsuite-decoynet.service",   "desc": "Multi-port TCP honeypot trapping SSH (:2222), Telnet (:2323) & HTTP (:8088)."},
    {"id": "portrecon",  "name": "PortRecon",  "port": 8004, "unit": "secsuite-portrecon.service",  "desc": "Local LAN & IoT device auditor with ARP mapping and port checks."},
    {"id": "logpulse",   "name": "LogPulse",   "port": 8005, "unit": "secsuite-logpulse.service",   "desc": "Real-time Linux journalctl, sudo & authentication security sentinel."},
]

def port_open(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.25)
        return s.connect_ex(("127.0.0.1", port)) == 0

SUITE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENV_PY = os.path.join(SUITE_DIR, "venv", "bin", "python3")

SUITE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENV_PY = os.path.join(SUITE_DIR, "venv", "bin", "python3")

def start_sniffer_worker():
    sniffer_dir = os.path.join(SUITE_DIR, "netsniffer")
    if os.path.exists(VENV_PY):
        subprocess.run([
            "systemd-run", "--user", "--unit=secsuite-sniffer-worker", "--collect",
            "--property=MemoryMax=450M", f"--working-directory={sniffer_dir}",
            VENV_PY, "sniffer_service.py"
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        cmd = (
            f"systemctl start redis 2>/dev/null || systemctl start valkey 2>/dev/null || true; "
            f"systemctl is-active --quiet netsniffer-worker || "
            f"systemd-run --unit=netsniffer-worker --collect --property=MemoryMax=450M "
            f"--working-directory={sniffer_dir} /usr/bin/python3 sniffer_service.py"
        )
        subprocess.Popen(["pkexec", "bash", "-c", cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

def stop_sniffer_worker():
    subprocess.run(["systemctl", "--user", "stop", "secsuite-sniffer-worker"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not os.path.exists(VENV_PY):
        subprocess.Popen(["pkexec", "systemctl", "stop", "netsniffer-worker"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

def notify_desktop(title, body, urgency="normal"):
    notifier = shutil.which("notify-send")
    if notifier:
        subprocess.Popen([notifier, "-u", urgency, "-a", "Security Suite", title, body], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def monitor_and_guard_loop():
    cli = shutil.which("redis-cli") or shutil.which("valkey-cli")
    last_alert_ts = time.time()
    ticks = 0
    while True:
        time.sleep(3)
        ticks += 1
        if not cli:
            continue
        # 1. Watch for new threats in sniffer:alerts every 3s
        try:
            latest = subprocess.check_output([cli, "--raw", "LINDEX", "sniffer:alerts", "0"], text=True, stderr=subprocess.DEVNULL, timeout=1).strip()
            if latest:
                entry = json.loads(latest)
                ts = float(entry.get("time", 0))
                if ts > last_alert_ts:
                    last_alert_ts = ts
                    sev = str(entry.get("severity", "ALERT")).upper()
                    urg = "critical" if sev in ("HIGH", "CRITICAL") else "normal"
                    notify_desktop(f"[{sev}] {entry.get('title', 'Security Alert')}", entry.get("detail", ""), urg)
        except Exception:
            pass

        # 2. Every ~3 minutes (60 ticks), trim buffers unless threats are active
        if ticks >= 60:
            ticks = 0
            try:
                gc.collect()
                keys_raw = subprocess.check_output([cli, "--raw", "KEYS", "*"], text=True, stderr=subprocess.DEVNULL, timeout=2)
                keys = [k.strip() for k in keys_raw.splitlines() if k.strip()]
                threat_active = False
                for k in keys:
                    if any(w in k.lower() for w in ("alert", "threat", "hit")):
                        ktype = subprocess.check_output([cli, "--raw", "TYPE", k], text=True, stderr=subprocess.DEVNULL, timeout=1).strip()
                        if ktype == "list" and int(subprocess.check_output([cli, "--raw", "LLEN", k], text=True, stderr=subprocess.DEVNULL, timeout=1).strip() or 0) > 0:
                            threat_active = True
                            break
                if not threat_active:
                    for k in keys:
                        ktype = subprocess.check_output([cli, "--raw", "TYPE", k], text=True, stderr=subprocess.DEVNULL, timeout=1).strip()
                        if ktype == "list":
                            subprocess.run([cli, "LTRIM", k, "0", "299"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1)
            except Exception:
                pass

def get_security_assessment(apps_online, traps_open):
    alerts = 0
    cli = shutil.which("redis-cli") or shutil.which("valkey-cli")
    if cli:
        try:
            alerts = int(subprocess.check_output([cli, "--raw", "LLEN", "sniffer:alerts"], text=True, stderr=subprocess.DEVNULL, timeout=1).strip() or 0)
        except Exception:
            pass
    if alerts > 0:
        return {"level": "danger", "label": f"● {alerts} ALERT{'S' if alerts != 1 else ''}"}
    if apps_online >= 4 or any(traps_open.values()):
        return {"level": "ok", "label": "● SECURE"}
    return {"level": "warn", "label": "● STANDBY"}

def get_sys_health():
    ip, iface = "127.0.0.1", "lo"
    try:
        out = subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True, stderr=subprocess.DEVNULL)
        parts = out.split()
        if "dev" in parts: iface = parts[parts.index("dev") + 1]
        if "src" in parts: ip = parts[parts.index("src") + 1]
    except Exception:
        pass
    cpu = "0%"
    try:
        load1 = os.getloadavg()[0]
        cores = os.cpu_count() or 1
        cpu = f"{min(100, int((load1 / cores) * 100))}%"
    except Exception:
        pass
    ram = "N/A"
    try:
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":")
                mem[k] = int(v.split()[0])
        used = (mem["MemTotal"] - mem["MemAvailable"]) / 1048576
        total = mem["MemTotal"] / 1048576
        ram = f"{used:.1f}/{total:.1f} GB"
    except Exception:
        pass
    return {"ip": ip, "iface": iface, "cpu": cpu, "ram": ram}

class HubHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/api/status":
            status = [{**{k: v for k, v in a.items() if k != "unit"}, "online": port_open(a["port"])} for a in APPS]
            traps = {p: port_open(p) for p in (2222, 2323, 8088)}
            online_cnt = sum(1 for s in status if s["online"])
            body = json.dumps({"apps": status, "traps": traps, "health": get_sys_health(), "assessment": get_security_assessment(online_cnt, traps)}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            with open("index.html", "r", encoding="utf-8") as f:
                html = f.read().replace("__HUB_TOKEN__", HUB_TOKEN).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(html)

    def do_POST(self):
        origin = self.headers.get("Origin", "")
        token = self.headers.get("X-Hub-Token", "")
        if not any(origin.endswith(h) for h in HOST_OK) or not secrets.compare_digest(token, HUB_TOKEN):
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"error":"Forbidden"}')
            return

        length = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(length) or b"{}")
        action = data.get("action")
        app_id = data.get("id")

        if action == "start":
            for a in APPS:
                if a["id"] == app_id:
                    subprocess.run(["systemctl", "--user", "start", a["unit"]], stderr=subprocess.DEVNULL)
                    if app_id == "netsniffer":
                        start_sniffer_worker()
        elif action == "start_all":
            units = [a["unit"] for a in APPS]
            subprocess.run(["systemctl", "--user", "start", *units], stderr=subprocess.DEVNULL)
            start_sniffer_worker()
        elif action == "open_win":
            for a in APPS:
                if a["id"] == app_id:
                    url = f"http://127.0.0.1:{a['port']}"
                    subprocess.Popen([f"{HOME}/.local/bin/suite-window", url, a["name"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        elif action == "stop":
            for a in APPS:
                if a["id"] == app_id:
                    subprocess.run(["systemctl", "--user", "stop", a["unit"]], stderr=subprocess.DEVNULL)
                    if app_id == "netsniffer":
                        stop_sniffer_worker()
        elif action == "stop_all":
            units = [a["unit"] for a in APPS]
            subprocess.run(["systemctl", "--user", "stop", *units], stderr=subprocess.DEVNULL)
            stop_sniffer_worker()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    threading.Thread(target=monitor_and_guard_loop, daemon=True).start()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), HubHandler)
    srv.serve_forever()
