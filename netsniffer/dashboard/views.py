import psutil
import json, tempfile, os, time, urllib.request
from collections import Counter
from rest_framework.views import APIView
from rest_framework.response import Response
from django.shortcuts import render
from django.http import HttpResponse
from scapy.all import IP, TCP, UDP, ICMP, wrpcap
import redis

r = redis.Redis(host="localhost", port=6379, decode_responses=True)
PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}

class DashboardView(APIView):
    def get(self, request):
        return render(request, "dashboard/index.html")

class PacketsView(APIView):
    def get(self, request):
        limit = int(request.query_params.get("limit", 50))
        proto_filter = request.query_params.get("proto", "").upper()
        search = request.query_params.get("q", "").strip().lower()
        packets = []
        for item in r.lrange("sniffer:packets", 0, 399):
            p = json.loads(item)
            p["proto_name"] = PROTO_NAMES.get(p["proto"], str(p["proto"]))
            if proto_filter and proto_filter != "ALL" and p["proto_name"] != proto_filter:
                continue
            if search:
                hay = f"{p.get('src','')} {p.get('dst','')} {p.get('sport','')} {p.get('dport','')} {p.get('info','')} {p.get('proc','')} {p.get('alert','')}".lower()
                if search not in hay: continue
            packets.append(p)
            if len(packets) >= limit: break
        return Response(packets)

class StatsView(APIView):
    def get(self, request):
        raw = r.lrange("sniffer:packets", 0, -1)
        total_bytes, recent_bytes, recent_pkts = 0, 0, 0
        now = time.time()
        protos = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
        ip_counter, proc_counter, domain_counter = Counter(), Counter(), Counter()

        for item in raw:
            d = json.loads(item)
            length = d.get("length", 0)
            total_bytes += length
            if now - d.get("time", 0) <= 5.0:
                recent_bytes += length
                recent_pkts += 1
            name = PROTO_NAMES.get(d["proto"], "OTHER")
            protos[name] = protos.get(name, 0) + 1
            ip_counter[d["src"]] += length
            ip_counter[d["dst"]] += length
            if d.get("proc"): proc_counter[d["proc"]] += length
            if d.get("info"): domain_counter[d["info"].split(": ", 1)[-1]] += 1

        alerts = [json.loads(a) for a in r.lrange("sniffer:alerts", 0, 49)]
        return Response({
            "total": len(raw), "total_bytes": total_bytes,
            "bps": round(recent_bytes / 5.0), "pps": round(recent_pkts / 5.0, 1),
            "protocols": protos,
            "top_procs": [{"proc": p, "bytes": b} for p, b in proc_counter.most_common(5)],
            "top_domains": [{"domain": dom, "count": c} for dom, c in domain_counter.most_common(5)],
            "top_talkers": [{"ip": ip, "bytes": b} for ip, b in ip_counter.most_common(5)],
            "alerts": alerts,
            "alert_total": r.llen("sniffer:alerts"),
            "paused": r.get("sniffer:paused") == "1",
            "iface": r.get("sniffer:iface") or next((i for i in psutil.net_if_addrs() if i != "lo"), "lo"),
            "interfaces": ["any"] + list(psutil.net_if_addrs().keys()),
        })

class ControlView(APIView):
    def post(self, request):
        action = request.data.get("action")
        if action == "toggle_pause":
            r.set("sniffer:paused", "0" if r.get("sniffer:paused") == "1" else "1")
        elif action == "clear":
            r.delete("sniffer:packets")
        elif action == "clear_alerts":
            r.delete("sniffer:alerts")
        elif action == "set_iface":
            iface = request.data.get("iface", "").strip()
            if iface == "any" or iface in psutil.net_if_addrs(): r.set("sniffer:iface", iface)
        return Response({"status": "ok"})

class ExportPcapView(APIView):
    def get(self, request):
        scapy_pkts = []
        for item in reversed(r.lrange("sniffer:packets", 0, -1)):
            d = json.loads(item)
            pkt = IP(src=d["src"], dst=d["dst"])
            if d["proto"] == 6: pkt = pkt / TCP(sport=d.get("sport", 0), dport=d.get("dport", 0))
            elif d["proto"] == 17: pkt = pkt / UDP(sport=d.get("sport", 0), dport=d.get("dport", 0))
            elif d["proto"] == 1: pkt = pkt / ICMP()
            pkt.time = d.get("time", 0)
            scapy_pkts.append(pkt)
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap"); tmp.close()
        wrpcap(tmp.name, scapy_pkts)
        with open(tmp.name, "rb") as f: content = f.read()
        os.unlink(tmp.name)
        resp = HttpResponse(content, content_type="application/vnd.tcpdump.pcap")
        resp["Content-Disposition"] = 'attachment; filename="netsniffer_capture.pcap"'
        return resp

class AiAnalyzeView(APIView):
    def post(self, request):
        raw = r.lrange("sniffer:packets", 0, 299)
        alerts = [json.loads(a) for a in r.lrange("sniffer:alerts", 0, 15)]
        if not raw and not alerts:
            return Response({"analysis": "No packets or alerts captured yet."})
        procs, domains, ips = Counter(), Counter(), Counter()
        for item in raw:
            d = json.loads(item)
            if d.get("proc"): procs[d["proc"]] += 1
            if d.get("info"): domains[d["info"]] += 1
            ips[f"{d['src']}->{d['dst']}:{d.get('dport','')}"] += 1

        prompt = (
            "You are a senior Linux network security analyst. Summarize this live capture in 4-5 concise, accurate bullet points. "
            "IMPORTANT TRIAGE RULES: Treat standard HTTPS (:443) to well-known platforms (github.com, google.com, etc.), local .local mDNS discovery, "
            "and 'system-dns/mdns' or 'ephemeral-socket' labels as normal benign baseline traffic—do NOT label them malicious unless listed in Persistent Security Alerts. "
            "If Persistent Security Alerts is empty, clearly state that network posture looks healthy with no active threats detected.\n"
            f"- Persistent Security Alerts: {alerts if alerts else 'None (0 active alerts)'}\n"
            f"- Top Active Apps: {dict(procs.most_common(6))}\n"
            f"- Top Domains/SNI: {dict(domains.most_common(8))}\n"
            f"- Top Flows: {dict(ips.most_common(8))}"
        )
        try:
            tags_res = urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=3)
            models = json.loads(tags_res.read().decode()).get("models", [])
            if not models:
                return Response({"analysis": "Ollama is running on 11434, but no models are pulled yet."})
            model_name = models[0]["name"]
            req_data = json.dumps({"model": model_name, "prompt": prompt, "stream": False}).encode()
            req = urllib.request.Request("http://127.0.0.1:11434/api/generate", data=req_data, headers={"Content-Type": "application/json"})
            gen_res = urllib.request.urlopen(req, timeout=45)
            reply = json.loads(gen_res.read().decode()).get("response", "No response.")
            return Response({"model": model_name, "analysis": reply})
        except Exception as e:
            return Response({"analysis": f"Could not reach local Ollama on 127.0.0.1:11434 ({e})."})

class ExportReportView(APIView):
    def get(self, request):
        import html as h, datetime, socket
        raw = [json.loads(i) for i in r.lrange("sniffer:packets", 0, 299)]
        alerts = [json.loads(a) for a in r.lrange("sniffer:alerts", 0, 49)]
        procs, domains, flows = Counter(), Counter(), Counter()
        for d in raw:
            if d.get("proc"): procs[d["proc"]] += 1
            if d.get("info"): domains[d["info"]] += 1
            flows[f"{d.get('src','?')} -> {d.get('dst','?')}:{d.get('dport','')}"] += 1

        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        iface = h.escape(r.get("sniffer:iface") or "auto")
        host = h.escape(socket.gethostname())

        alert_rows = "".join(
            f"<tr><td><span class='badge'>{h.escape(str(a.get('severity','HIGH')))}</span></td>"
            f"<td>{h.escape(str(a.get('title','')))}</td>"
            f"<td>{h.escape(str(a.get('detail','')))}</td>"
            f"<td><code>{h.escape(str(a.get('proc','')))}</code></td></tr>"
            for a in alerts
        ) or "<tr><td colspan='4' style='color:#34d399;'>0 active security alerts — posture healthy.</td></tr>"

        proc_rows = "".join(f"<tr><td><code>{h.escape(p)}</code></td><td>{c}</td></tr>" for p, c in procs.most_common(10)) or "<tr><td colspan='2'>No data</td></tr>"
        dom_rows = "".join(f"<tr><td>{h.escape(d)}</td><td>{c}</td></tr>" for d, c in domains.most_common(10)) or "<tr><td colspan='2'>No data</td></tr>"
        flow_rows = "".join(f"<tr><td><code>{h.escape(fl)}</code></td><td>{c}</td></tr>" for fl, c in flows.most_common(10)) or "<tr><td colspan='2'>No data</td></tr>"

        doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NetSniffer Security Audit Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b0914; color: #f3f0ff; padding: 32px; max-width: 960px; margin: auto; }}
  .hdr {{ border-bottom: 2px solid #7c3aed; padding-bottom: 14px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; }}
  h1 {{ margin: 0; font-size: 22px; color: #c4b5fd; }}
  .meta {{ font-size: 13px; color: #a79bc2; text-align: right; }}
  h2 {{ font-size: 15px; color: #a855f7; margin: 24px 0 10px; text-transform: uppercase; letter-spacing: 0.6px; }}
  table {{ width: 100%; border-collapse: collapse; background: #161126; border-radius: 10px; overflow: hidden; font-size: 13px; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #2e1d52; }}
  th {{ background: #1f1638; color: #ddd6fe; }}
  .badge {{ background: rgba(239,68,68,0.2); border: 1px solid #ef4444; color: #fca5a5; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
  @media print {{ body {{ background: #fff; color: #111; }} table {{ background: #fff; }} th {{ background: #f3e8ff; color: #3b0764; }} th, td {{ border-color: #ddd; }} }}
</style></head><body>
<div class="hdr">
  <div><h1>Nobara Security Suite // NetSniffer Audit</h1><div style="font-size:13px;color:#a79bc2;margin-top:4px;">Network Telemetry &amp; Threat Inspection Report</div></div>
  <div class="meta">Host: <strong>{host}</strong> &bull; Interface: <strong>{iface}</strong><br>Generated: {now_str}</div>
</div>
<h2>Security Alerts ({len(alerts)})</h2>
<table><thead><tr><th>Severity</th><th>Alert</th><th>Details</th><th>Process</th></tr></thead><tbody>{alert_rows}</tbody></table>
<div class="grid">
  <div><h2>Top Active Processes</h2><table><thead><tr><th>Process</th><th>Packets</th></tr></thead><tbody>{proc_rows}</tbody></table></div>
  <div><h2>Top Domains &amp; TLS SNI</h2><table><thead><tr><th>Domain / Info</th><th>Hits</th></tr></thead><tbody>{dom_rows}</tbody></table></div>
</div>
<h2>Top Network Flows</h2>
<table><thead><tr><th>Source &rarr; Destination</th><th>Packets</th></tr></thead><tbody>{flow_rows}</tbody></table>
</body></html>"""
        resp = HttpResponse(doc, content_type="text/html; charset=utf-8")
        resp["Content-Disposition"] = f'attachment; filename="netsniffer_audit_{datetime.date.today()}.html"'
        return resp
