import concurrent.futures, datetime, html, http.server, json, socket, subprocess

COMMON_PORTS = {22:"SSH", 23:"Telnet", 53:"DNS", 80:"HTTP", 443:"HTTPS", 445:"SMB", 554:"RTSP", 1883:"MQTT", 8008:"Cast/TV", 8080:"HTTP-Alt", 8443:"HTTPS-Alt", 9100:"Printer"}
GW_PORTS = {21:"FTP", 22:"SSH", 23:"Telnet", 53:"DNS", 80:"HTTP Admin", 443:"HTTPS Admin", 445:"SMB Share", 7547:"TR-069 Remote Mgmt", 8080:"HTTP-Alt", 8443:"HTTPS-Alt"}
LAST_SCAN = None

def get_subnet():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip, ".".join(ip.split(".")[:3])
    except Exception:
        return "127.0.0.1", "127.0.0"

def get_gateway_ip(prefix):
    try:
        out = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL)
        parts = out.split()
        if "via" in parts:
            return parts[parts.index("via") + 1]
    except Exception:
        pass
    return f"{prefix}.1"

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

def check_upnp(gw_ip):
    msg = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.45)
            s.sendto(msg, (gw_ip, 1900))
            data, _ = s.recvfrom(512)
            return b"200 OK" in data
    except Exception:
        return False

def audit_gateway(prefix, arp):
    gw_ip = get_gateway_ip(prefix)
    open_ports = [{"port": p, "svc": s} for p, s in GW_PORTS.items() if probe(gw_ip, p, 0.25)]
    upnp_active = check_upnp(gw_ip)
    port_nums = {p["port"] for p in open_ports}
    findings = []
    if 23 in port_nums: findings.append({"level": "danger", "text": "Telnet (:23) open on router — unencrypted remote shell risk."})
    if 21 in port_nums: findings.append({"level": "danger", "text": "FTP (:21) exposed on router — plaintext file transfer protocol."})
    if 7547 in port_nums: findings.append({"level": "warn", "text": "TR-069 (:7547) ISP remote management port is listening on LAN."})
    if 445 in port_nums: findings.append({"level": "warn", "text": "SMB (:445) file sharing enabled on gateway."})
    if upnp_active: findings.append({"level": "warn", "text": "UPnP (UDP :1900) active — disable UPnP if automatic port forwarding is not needed."})
    if 80 in port_nums and 443 not in port_nums and 8443 not in port_nums:
        findings.append({"level": "warn", "text": "Router admin panel serves plain HTTP (:80) without HTTPS (:443)."})
    if not findings:
        findings.append({"level": "ok", "text": "Gateway posture looks solid — no risky management ports or UPnP exposures detected."})
    status = "danger" if any(f["level"] == "danger" for f in findings) else ("warn" if any(f["level"] == "warn" for f in findings) else "ok")
    return {"ip": gw_ip, "mac": arp.get(gw_ip, "—"), "ports": open_ports, "upnp": upnp_active, "status": status, "findings": findings}

def scan_all():
    global LAST_SCAN
    local_ip, prefix = get_subnet()
    targets = [f"{prefix}.{i}" for i in range(1, 255)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(lambda ip: probe(ip, 80, 0.12), targets))
    arp = get_arp()
    gateway = audit_gateway(prefix, arp)
    hosts = []
    def check(ip):
        open_p = [{"port": p, "svc": s} for p, s in COMMON_PORTS.items() if probe(ip, p)]
        mac = arp.get(ip, "—")
        if not open_p and mac == "—" and ip != local_ip:
            return None
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            name = "Home Router / Gateway" if ip == gateway["ip"] else ("This PC (Host)" if ip == local_ip else "IoT / LAN Device")
        return {"ip": ip, "mac": mac, "name": name, "ports": open_p}
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for r in ex.map(check, targets):
            if r: hosts.append(r)
    hosts.sort(key=lambda x: tuple(int(i) for i in x["ip"].split(".")))
    LAST_SCAN = {"local_ip": local_ip, "cidr": f"{prefix}.0/24", "gateway": gateway, "hosts": hosts, "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    return LAST_SCAN

def render_report(d):
    gw = d["gateway"]
    gw_ports = ", ".join(f":{p['port']} ({p['svc']})" for p in gw["ports"]) or "None exposed"
    finding_rows = "".join(f"<li>{html.escape(f['text'])}</li>" for f in gw["findings"])
    rows = []
    for h in d["hosts"]:
        plist = ", ".join(f":{p['port']} {html.escape(p['svc'])}" for p in h["ports"]) or "—"
        rows.append(f"<tr><td><code>{html.escape(h['ip'])}</code></td><td>{html.escape(h['name'])}</td><td><code>{html.escape(h['mac'])}</code></td><td>{plist}</td></tr>")
    host_rows = "".join(rows) or "<tr><td colspan='4'>No devices found.</td></tr>"
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>PortRecon Audit</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b0914;color:#f3f0ff;padding:28px;max-width:960px;margin:auto}}h1{{color:#c4b5fd;font-size:20px}}h2{{color:#a855f7;font-size:14px;text-transform:uppercase}}.card{{background:#161126;border:1px solid #2e1d52;border-radius:10px;padding:14px 18px;margin-bottom:18px}}table{{width:100%;border-collapse:collapse;background:#161126;font-size:13px}}th,td{{padding:9px 11px;border-bottom:1px solid #2e1d52;text-align:left}}th{{background:#1f1638}}@media print{{body{{background:#fff;color:#111}}.card,table{{background:#fff}}}}</style>
</head><body><h1>Nobara Security Suite // PortRecon Audit ({html.escape(d['timestamp'])})</h1>
<div class="card"><h2>Gateway Security Check ({html.escape(gw['ip'])})</h2><p>MAC: {html.escape(gw['mac'])} | UPnP: {'Active' if gw['upnp'] else 'Disabled'} | Ports: {html.escape(gw_ports)}</p><ul>{finding_rows}</ul></div>
<h2>LAN &amp; IoT Devices ({len(d['hosts'])})</h2><table><thead><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Open Ports</th></tr></thead><tbody>{host_rows}</tbody></table></body></html>"""

HTML = """<!DOCTYPE html><html><head><meta charset="UTF-8"><title>PortRecon</title>
<style>
body{background:#000;color:#fff;font-family:system-ui,sans-serif;margin:0;padding:24px}
.wrap{max-width:980px;margin:0 auto}.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #261a36;padding-bottom:14px;margin-bottom:18px;gap:12px}
h1{margin:0;font-size:22px}h1 span{color:#9333ea}.actions{display:flex;gap:10px}
button,a.btn{background:#6a0dad;color:#fff;border:1px solid #9333ea;padding:9px 16px;border-radius:8px;font-weight:700;cursor:pointer;text-decoration:none;font-size:13px}
button:hover,a.btn:hover{background:#9333ea}a.btn.sec{background:#160f24}
.gw{background:#0c0a10;border:1px solid #261a36;border-radius:10px;padding:16px 18px;margin-bottom:18px}
.gw-hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}
.pill{padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase}
.pill.ok{background:rgba(16,185,129,.15);border:1px solid #10b981;color:#6ee7b7}
.pill.warn{background:rgba(245,158,11,.15);border:1px solid #f59e0b;color:#fcd34d}
.pill.danger{background:rgba(239,68,68,.15);border:1px solid #ef4444;color:#fca5a5}
table{width:100%;border-collapse:collapse;background:#0c0a10;border:1px solid #261a36;border-radius:10px;overflow:hidden}
th{background:#160f24;padding:11px;text-align:left;border-bottom:2px solid #6a0dad;font-size:12px}
td{padding:11px;border-bottom:1px solid #261a36;font-size:13px}
.badge{background:rgba(106,13,173,.3);border:1px solid #9333ea;color:#e9d5ff;padding:2px 7px;border-radius:5px;font-size:11px;margin-right:4px;font-family:monospace}
</style></head><body><div class="wrap">
<div class="top"><div><h1>PortRecon <span>// LAN &amp; IoT Auditor</span></h1><div id="info" style="color:#b8b0c8;font-size:13px">Scanning...</div></div>
<div class="actions"><a href="/api/export-report" class="btn sec">Export Audit</a><button id="btn" onclick="run()">Scan Network</button></div></div>
<div class="gw"><div class="gw-hdr"><strong style="color:#e9d5ff">Home Gateway / Router Security Check</strong><span id="gw-pill" class="pill ok">Checking...</span></div><div id="gw-meta" style="font-size:12px;color:#b8b0c8">Probing default gateway...</div><ul id="gw-findings" style="margin:8px 0 0;padding-left:18px;font-size:13px"></ul></div>
<table><thead><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Open Ports</th></tr></thead><tbody id="rows"></tbody></table></div>
<script>
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function run(){
  const b=document.getElementById("btn");b.disabled=true;b.textContent="Scanning...";
  const d=await(await fetch("/api/scan")).json();
  document.getElementById("info").textContent=`Subnet: ${d.cidr} | Host: ${d.local_ip} | Found: ${d.hosts.length} devices`;
  const gw=d.gateway,pill=document.getElementById("gw-pill");
  pill.className="pill "+gw.status;
  pill.textContent=gw.status==="danger"?"Action Needed":(gw.status==="warn"?"Review Recommended":"Healthy");
  document.getElementById("gw-meta").innerHTML=`Router IP: <strong style="color:#c084fc">${gw.ip}</strong> | MAC: <code>${gw.mac}</code> | UPnP: <strong>${gw.upnp?"Active":"Disabled"}</strong> | Ports: ${gw.ports.map(p=>`<span class="badge">:${p.port} ${p.svc}</span>`).join("")||"None exposed"}`;
  document.getElementById("gw-findings").innerHTML=gw.findings.map(f=>`<li style="color:${f.level==="danger"?"#fca5a5":(f.level==="warn"?"#fcd34d":"#6ee7b7")}">${f.text}</li>`).join("");
  document.getElementById("rows").innerHTML=d.hosts.map(h=>`<tr><td style="color:#c084fc;font-family:monospace;font-weight:700">${h.ip}</td><td>${esc(h.name)}</td><td style="font-family:monospace;color:#b8b0c8">${h.mac}</td><td>${h.ports.map(p=>`<span class="badge">:${p.port} ${p.svc}</span>`).join("")||"—"}</td></tr>`).join("");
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
        elif self.path == "/api/export-report":
            data = LAST_SCAN or scan_all()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="portrecon_audit_{datetime.date.today()}.html"')
            self.end_headers()
            self.wfile.write(render_report(data).encode("utf-8"))
        else:
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML.encode("utf-8"))

http.server.ThreadingHTTPServer(("127.0.0.1", 8004), H).serve_forever()
