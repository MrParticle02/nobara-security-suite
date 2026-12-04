import http.server, json, subprocess

def get_logs(mode="all"):
    cmd = ["journalctl", "-n", "120", "--no-pager", "-o", "short-iso"]
    if mode == "auth":
        cmd += ["-g", "sudo|sshd|authentication|session|polkit"]
    elif mode == "warn":
        cmd += ["-p", "warning"]
    try:
        raw = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    except Exception as e:
        raw = f"Unable to read journalctl: {e}"

    entries = []
    alerts = 0
    auth_events = 0
    for line in reversed(raw.splitlines()):
        low = line.lower()
        if any(k in low for k in ("failed", "failure", "invalid", "denied", "error", "unauthorized", "drop")):
            sev = "ALERT"
            alerts += 1
        elif any(k in low for k in ("sudo", "sshd", "session opened", "polkit", "authentication")):
            sev = "AUTH"
            auth_events += 1
        else:
            sev = "INFO"
        entries.append({"sev": sev, "line": line})
    return {"entries": entries, "alerts": alerts, "auth": auth_events, "total": len(entries)}

HTML = """<!DOCTYPE html><html><head><meta charset="UTF-8"><title>LogPulse — Host & Auth Sentinel</title>
<style>
*{box-sizing:border-box}
body{background:#000;color:#fff;font-family:system-ui,sans-serif;margin:0;padding:24px}
.wrap{max-width:1040px;margin:0 auto}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border-bottom:1px solid #261a36;padding-bottom:14px;margin-bottom:18px}
h1{margin:0;font-size:22px}h1 span{color:#9333ea}
.controls{display:flex;gap:8px;flex-wrap:wrap}
button,select,input{background:#120e1a;color:#fff;border:1px solid #261a36;padding:8px 14px;border-radius:8px;font-size:13px}
button{background:#6a0dad;border-color:#9333ea;font-weight:700;cursor:pointer}
button:hover{background:#9333ea}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:16px}
.stat{background:#0c0a10;border:1px solid #261a36;border-radius:10px;padding:12px 16px}
.stat span{font-size:11px;color:#b8b0c8;text-transform:uppercase}
.stat div{font-size:20px;font-weight:700;color:#d8b4fe;font-family:monospace;margin-top:4px}
.feed{background:#0c0a10;border:1px solid #261a36;border-radius:10px;max-height:540px;overflow-y:auto;padding:8px}
.row{display:flex;gap:10px;align-items:flex-start;padding:7px 10px;border-bottom:1px solid #1a1226;font-family:monospace;font-size:12px;line-height:1.4}
.row:hover{background:#140e20}
.tag{padding:2px 7px;border-radius:5px;font-size:10px;font-weight:700;min-width:54px;text-align:center}
.ALERT{background:rgba(248,81,73,.2);color:#ff7b72;border:1px solid #f85149}
.AUTH{background:rgba(106,13,173,.35);color:#e9d5ff;border:1px solid #9333ea}
.INFO{background:#1a1625;color:#b8b0c8;border:1px solid #2f2640}
</style></head><body><div class="wrap">
<div class="top">
  <div><h1>LogPulse <span>// Host &amp; Auth Sentinel</span></h1><div style="color:#b8b0c8;font-size:13px">Real-time Nobara systemd, sudo &amp; authentication telemetry</div></div>
  <div class="controls">
    <input id="q" placeholder="Filter keyword or IP..." oninput="render()">
    <select id="mode" onchange="load()">
      <option value="all">All Recent Logs</option>
      <option value="auth">Sudo &amp; Auth Events</option>
      <option value="warn">Warnings &amp; Errors</option>
    </select>
    <button onclick="load()">Refresh</button>
  </div>
</div>
<div class="stats">
  <div class="stat"><span>Events Loaded</span><div id="cTotal">0</div></div>
  <div class="stat"><span>Auth / Sudo Activity</span><div id="cAuth">0</div></div>
  <div class="stat"><span>Warnings / Failures</span><div id="cAlert" style="color:#ff7b72">0</div></div>
</div>
<div class="feed" id="feed"></div>
</div>
<script>
let DATA=[];
async function load(){
  const m=document.getElementById("mode").value;
  const d=await(await fetch("/api/logs?mode="+m)).json();
  DATA=d.entries;
  document.getElementById("cTotal").textContent=d.total;
  document.getElementById("cAuth").textContent=d.auth;
  document.getElementById("cAlert").textContent=d.alerts;
  render();
}
function render(){
  const q=document.getElementById("q").value.toLowerCase();
  const rows=DATA.filter(x=>!q||x.line.toLowerCase().includes(q));
  document.getElementById("feed").innerHTML=rows.map(r=>`<div class="row"><span class="tag ${r.sev}">${r.sev}</span><span>${r.line.replace(/</g,"&lt;")}</span></div>`).join("")||"<div style=padding:20px;color:#b8b0c8>No matching log entries.</div>";
}
load();
setInterval(load, 5000);
</script></body></html>"""

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200)
        if self.path.startswith("/api/logs"):
            mode = self.path.split("mode=")[-1] if "mode=" in self.path else "all"
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(get_logs(mode)).encode())
        else:
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML.encode())

http.server.ThreadingHTTPServer(("127.0.0.1", 8005), H).serve_forever()
