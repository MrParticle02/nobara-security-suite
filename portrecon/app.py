import concurrent.futures, http.server, json, socket, subprocess

COMMON_PORTS = {22:"SSH", 23:"Telnet", 53:"DNS", 80:"HTTP", 443:"HTTPS", 445:"SMB", 554:"RTSP", 1883:"MQTT", 8008:"Cast/TV", 8080:"HTTP-Alt", 8443:"HTTPS-Alt", 9100:"Printer"}

def get_subnet():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip, ".".join(ip.split(".")[:3])
    except Exception:
        return "127.0.0.1", "127.0.0"

def get_arp():
    arp = {}
    try:
        for line in subprocess.check_output(["ip", "-4", "neigh", "show"], text=True).splitlines():
            p = line.split()
            if "lladdr" in p:
                arp[p[0]] = p[p.index("lladdr") + 1].upper()
    except Exception:
        pass
    return arp

def probe(ip, port, t=0.18):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(t)
            return port if s.connect_ex((ip, port)) == 0 else None
    except Exception:
        return None

def scan_all():
    local_ip, prefix = get_subnet()
    targets = [f"{prefix}.{i}" for i in range(1, 255)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(lambda ip: probe(ip, 80, 0.12), targets))
    arp = get_arp()
    hosts = []
    def check(ip):
        open_p = [{"port": p, "svc": s} for p, s in COMMON_PORTS.items() if probe(ip, p)]
        mac = arp.get(ip, "—")
        if not open_p and mac == "—" and ip != local_ip:
            return None
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            name = "This PC (Nobara)" if ip == local_ip else "IoT / LAN Device"
        return {"ip": ip, "mac": mac, "name": name, "ports": open_p}
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for r in ex.map(check, targets):
            if r: hosts.append(r)
    hosts.sort(key=lambda x: tuple(int(i) for i in x["ip"].split(".")))
    return {"local_ip": local_ip, "cidr": f"{prefix}.0/24", "hosts": hosts}

HTML = """<!DOCTYPE html><html><head><meta charset="UTF-8"><title>PortRecon</title>
<style>
body{background:#000;color:#fff;font-family:system-ui,sans-serif;margin:0;padding:24px}
.wrap{max-width:980px;margin:0 auto}.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #261a36;padding-bottom:14px;margin-bottom:18px}
h1{margin:0;font-size:22px}h1 span{color:#9333ea}
button{background:#6a0dad;color:#fff;border:1px solid #9333ea;padding:9px 16px;border-radius:8px;font-weight:700;cursor:pointer}
button:hover{background:#9333ea}
table{width:100%;border-collapse:collapse;background:#0c0a10;border:1px solid #261a36;border-radius:10px;overflow:hidden}
th{background:#160f24;padding:11px;text-align:left;border-bottom:2px solid #6a0dad;font-size:12px}
td{padding:11px;border-bottom:1px solid #261a36;font-size:13px}
.badge{background:rgba(106,13,173,.3);border:1px solid #9333ea;color:#e9d5ff;padding:2px 7px;border-radius:5px;font-size:11px;margin-right:4px;font-family:monospace}
</style></head><body><div class="wrap">
<div class="top"><div><h1>PortRecon <span>// LAN & IoT Auditor</span></h1><div id="info" style="color:#b8b0c8;font-size:13px">Scanning...</div></div>
<button id="btn" onclick="run()">Scan Network</button></div>
<table><thead><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Open Ports</th></tr></thead><tbody id="rows"></tbody></table></div>
<script>
async function run(){
  const b=document.getElementById("btn");b.disabled=true;b.textContent="Scanning...";
  const d=await(await fetch("/api/scan")).json();
  document.getElementById("info").textContent=`Subnet: ${d.cidr} | Host: ${d.local_ip} | Found: ${d.hosts.length} devices`;
  document.getElementById("rows").innerHTML=d.hosts.map(h=>`<tr><td style="color:#c084fc;font-family:monospace;font-weight:700">${h.ip}</td><td>${h.name}</td><td style="font-family:monospace;color:#b8b0c8">${h.mac}</td><td>${h.ports.map(p=>`<span class="badge">:${p.port} ${p.svc}</span>`).join("")||"—"}</td></tr>`).join("");
  b.disabled=false;b.textContent="Scan Network";
}
run();
</script></body></html>"""

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200)
        if self.path == "/api/scan":
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(scan_all()).encode())
        else:
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(HTML.encode())

http.server.ThreadingHTTPServer(("127.0.0.1", 8004), H).serve_forever()
