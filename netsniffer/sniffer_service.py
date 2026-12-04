from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Raw, conf
from collections import defaultdict
import redis, json, time, psutil

r = redis.Redis(host="localhost", port=6379, decode_responses=True)
if not r.exists("sniffer:paused"): r.set("sniffer:paused", "0")
def detect_default_iface():
    import subprocess
    try:
        out = subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True, stderr=subprocess.DEVNULL)
        parts = out.split()
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    except Exception:
        pass
    return str(conf.iface or "eth0")

if not r.exists("sniffer:iface") or (r.get("sniffer:iface") != "any" and r.get("sniffer:iface") not in psutil.net_if_addrs()):
    r.set("sniffer:iface", detect_default_iface())

port_proc_cache, last_cache_refresh = {}, 0
scan_tracker = defaultdict(dict)
recent_alert_keys = {}

def log_alert(key, severity, title, detail, proc=""):
    now = time.time()
    if now - recent_alert_keys.get(key, 0) < 30:
        return
    recent_alert_keys[key] = now
    entry = {"time": now, "severity": severity, "title": title, "detail": detail, "proc": proc}
    r.lpush("sniffer:alerts", json.dumps(entry))
    r.ltrim("sniffer:alerts", 0, 199)

def get_process_for_ports(sport, dport):
    global port_proc_cache, last_cache_refresh
    now = time.time()
    if now - last_cache_refresh > 5.0:
        mapping = {}
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.laddr and conn.pid:
                    try: mapping[conn.laddr.port] = psutil.Process(conn.pid).name()
                    except Exception: pass
        except Exception: pass
        port_proc_cache, last_cache_refresh = mapping, now
    return port_proc_cache.get(sport) or port_proc_cache.get(dport) or ("system-dns/mdns" if {sport, dport} & {53, 5353, 1900, 123} else "ephemeral-socket")

def extract_tls_sni(payload):
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01: return None
        pos = 43 + 1 + payload[43]
        pos += 2 + int.from_bytes(payload[pos:pos+2], "big")
        pos += 1 + payload[pos]
        ext_end = pos + 2 + int.from_bytes(payload[pos:pos+2], "big")
        pos += 2
        while pos + 4 <= ext_end:
            etype = int.from_bytes(payload[pos:pos+2], "big")
            elen = int.from_bytes(payload[pos+2:pos+4], "big")
            if etype == 0x0000:
                nlen = int.from_bytes(payload[pos+7:pos+9], "big")
                return payload[pos+9:pos+9+nlen].decode("utf-8", errors="ignore")
            pos += 4 + elen
    except Exception: pass
    return None

def packet_callback(packet):
    try:
        if r.get("sniffer:paused") == "1" or not packet.haslayer(IP): return
        src, dst, now = packet[IP].src, packet[IP].dst, float(packet.time)
        data = {
            "src": src, "dst": dst, "ttl": packet[IP].ttl,
            "proto": packet[IP].proto, "length": len(packet),
            "time": now, "info": "", "proc": "", "alert": "", "hex": ""
        }
        if packet.haslayer(TCP):
            sp, dp = packet[TCP].sport, packet[TCP].dport
            proc = get_process_for_ports(sp, dp)
            data["sport"], data["dport"], data["flags"], data["proc"] = sp, dp, str(packet[TCP].flags), proc
            data["seq"], data["ack"], data["win"] = packet[TCP].seq, packet[TCP].ack, packet[TCP].window

            is_lan = src.startswith(("192.168.", "10.", "127.")) and dst.startswith(("192.168.", "10.", "127."))

            # Port scan tracking: only count inbound SYN probes (not normal established ACK replies)
            if str(packet[TCP].flags) == "S" and dp < 32768 and not is_lan:
                scan_tracker[src][dp] = now
            scan_tracker[src] = {p: t for p, t in scan_tracker[src].items() if now - t <= 10}
            if len(scan_tracker[src]) >= 15:
                data["alert"] = "Port Scan"
                log_alert(f"scan:{src}", "HIGH", "Port-Scan Burst", f"{src} probed {len(scan_tracker[src])} ports", proc)

            # High-risk legacy/lateral ports (check destination port only; downgrade local LAN SMB)
            if dp in (21, 23) and (packet[TCP].flags & 0x02):
                data["alert"] = "Insecure Proto"
                log_alert(f"leg:{src}:{dst}:{dp}", "HIGH", "FTP/Telnet Traffic", f"{src}:{sp} -> {dst}:{dp}", proc)
            elif dp in (445, 3389, 6667) and not is_lan:
                data["alert"] = "Risky Port"
                log_alert(f"risk:{dst}:{dp}", "HIGH", f"External Port {dp} Connection", f"{src} -> {dst}:{dp}", proc)

            if packet.haslayer(Raw):
                raw_bytes = bytes(packet[Raw].load)
                data["hex"] = raw_bytes[:256].hex()
                sni = extract_tls_sni(raw_bytes)
                if sni:
                    data["info"] = f"TLS: {sni}"
                elif raw_bytes.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ")):
                    host = ""
                    for line in raw_bytes.split(b"\r\n"):
                        if line.lower().startswith(b"host:"):
                            host = line.split(b":", 1)[1].strip().decode(errors="ignore")
                            data["info"] = f"HTTP: {host}"
                    if raw_bytes.startswith((b"POST ", b"PUT ")) or b"\r\nauthorization:" in raw_bytes.lower():
                        data["alert"] = "Cleartext Auth/POST"
                        log_alert(f"http:{host or dst}", "HIGH", "Cleartext HTTP POST/Auth", f"{src} -> {host or dst}:{dp}", proc)

        elif packet.haslayer(UDP):
            sp, dp = packet[UDP].sport, packet[UDP].dport
            data["sport"], data["dport"] = sp, dp
            data["proc"] = get_process_for_ports(sp, dp)
            if packet.haslayer(Raw): data["hex"] = bytes(packet[Raw].load)[:256].hex()
            if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                qname = packet[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                data["info"] = f"DNS: {qname}"

        pipe = r.pipeline()
        pipe.lpush("sniffer:packets", json.dumps(data))
        pipe.ltrim("sniffer:packets", 0, 399)
        pipe.execute()
    except Exception as e:
        print(f"Packet error: {e}")

def start():
    while True:
        if r.get("sniffer:paused") == "1":
            time.sleep(0.5); continue
        iface = r.get("sniffer:iface") or detect_default_iface()
        try:
            if iface == "any":
                sniff(prn=packet_callback, store=False, timeout=1)
            else:
                conf.iface = iface
                sniff(iface=iface, prn=packet_callback, store=False, timeout=1)
        except Exception: time.sleep(1)

if __name__ == "__main__":
    start()
