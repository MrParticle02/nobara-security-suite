import json, socket, ssl, subprocess, time, re, threading, urllib.request
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_POST

def index(request):
    return render(request, "lab/index.html")

@require_POST
def inspect_target(request):
    try:
        data = json.loads(request.body)
        raw = data.get("target", "").strip()
        host = re.sub(r"^https?://", "", raw).split("/")[0].split(":")[0]
        if not host or not re.match(r"^[a-zA-Z0-9.-]+$", host):
            return JsonResponse({"error": "Enter a valid domain (e.g. github.com) or IP."}, status=400)

        t0 = time.perf_counter()
        addr_info = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        dns_ms = round((time.perf_counter() - t0) * 1000, 2)
        ips = sorted(list({item[4][0] for item in addr_info}))
        primary_ip = ips[0]

        tcp_ms, tls_info, http_info = None, {}, {}
        try:
            t1 = time.perf_counter()
            sock = socket.create_connection((primary_ip, 443), timeout=3.0)
            tcp_ms = round((time.perf_counter() - t1) * 1000, 2)
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                tls_info = {"version": ssock.version(), "cipher": ssock.cipher()[0], "issuer": issuer.get("organizationName", "Unknown CA")}
        except Exception as e:
            tls_info = {"error": f"Port 443 unreachable ({e})"}

        try:
            req = urllib.request.Request(f"https://{host}", method="HEAD", headers={"User-Agent": "NetLab-Educational/1.0"})
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                http_info = {"status": f"{resp.status} {resp.reason}", "headers": dict(list(resp.headers.items())[:8])}
        except Exception as e:
            http_info = {"status": "No HTTPS response", "headers": {"Detail": str(e)}}

        hops = []
        try:
            proc = subprocess.run(["tracepath", "-n", "-m", "15", primary_ip], capture_output=True, text=True, timeout=8)
            for line in proc.stdout.splitlines():
                m = re.match(r"^\s*(\d+):\s+(\S+)\s+([\d.]+ms|no reply)", line)
                if m:
                    ip_val = m.group(2)
                    is_lan = ip_val.startswith(("192.168.", "10.", "172."))
                    role = "Your Home Router (Gateway)" if m.group(1) == "1" and is_lan else ("Local Subnet" if is_lan else ("Destination Server" if ip_val == primary_ip else "ISP / Backbone Router"))
                    hops.append({"hop": int(m.group(1)), "ip": ip_val, "rtt": m.group(3), "is_local": is_lan, "role": role})
        except Exception as e:
            hops.append({"hop": 1, "ip": "Trace unavailable", "rtt": str(e), "is_local": False, "role": "Error"})

        return JsonResponse({"host": host, "primary_ip": primary_ip, "all_ips": ips, "dns_ms": dns_ms, "tcp_ms": tcp_ms, "tls": tls_info, "http": http_info, "hops": hops})
    except socket.gaierror:
        return JsonResponse({"error": f"DNS failed: '{raw}' does not exist or cannot be resolved."}, status=400)
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)

@require_POST
def socket_lab(request):
    try:
        data = json.loads(request.body)
        proto = data.get("proto", "TCP").upper()
        msg = data.get("message", "Hello Network!")[:200]
        raw_bytes = msg.encode("utf-8")
        hex_dump = " ".join(f"{b:02X}" for b in raw_bytes)
        events = []

        if proto == "TCP":
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv_port = srv.getsockname()[1]
            received = {}

            def server_worker():
                conn, addr = srv.accept()
                received["client_port"] = addr[1]
                received["data"] = conn.recv(1024).decode("utf-8", errors="replace")
                conn.sendall(b"ACK: " + received["data"].encode("utf-8"))
                conn.close()
                srv.close()

            t = threading.Thread(target=server_worker, daemon=True)
            t.start()
            t0 = time.perf_counter()
            cli = socket.create_connection(("127.0.0.1", srv_port), timeout=2.0)
            cli_port = cli.getsockname()[1]
            events.append(f"1. [SYN -> SYN-ACK -> ACK] 3-Way Handshake complete: 127.0.0.1:{cli_port} <-> 127.0.0.1:{srv_port}")
            cli.sendall(raw_bytes)
            events.append(f"2. [PSH, ACK] Sent {len(raw_bytes)} bytes payload over reliable stream.")
            reply = cli.recv(1024).decode("utf-8", errors="replace")
            rtt = round((time.perf_counter() - t0) * 1000, 3)
            cli.close()
            t.join(timeout=1.0)
            events.append(f"3. [SERVER REPLY] '{reply}' (Round-trip: {rtt} ms)")
            events.append("4. [FIN -> ACK] Connection gracefully closed.")
        else:
            srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv.bind(("127.0.0.1", 0))
            srv.settimeout(2.0)
            srv_port = srv.getsockname()[1]
            cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cli.sendto(raw_bytes, ("127.0.0.1", srv_port))
            cli_port = cli.getsockname()[1]
            events.append(f"1. [NO HANDSHAKE] Fired single UDP datagram from 127.0.0.1:{cli_port} -> 127.0.0.1:{srv_port}")
            data_rx, _ = srv.recvfrom(1024)
            events.append(f"2. [DATAGRAM RECEIVED] Server read {len(data_rx)} bytes immediately (no ACK sent back).")
            cli.close()
            srv.close()

        return JsonResponse({"proto": proto, "bytes": len(raw_bytes), "hex": hex_dump, "events": events})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)

def lan_scan(request):
    try:
        ip_out = subprocess.check_output(["ip", "-4", "-br", "addr"], text=True)
        local_ip, cidr = "127.0.0.1", "24"
        for line in ip_out.splitlines():
            if "UP" in line and "127.0.0.1" not in line:
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                if m:
                    local_ip, cidr = m.group(1), m.group(2)
                    break

        neigh_out = subprocess.check_output(["ip", "neigh"], text=True)
        devices = [{"ip": local_ip, "mac": "This Machine (Nobara PC)", "state": "SELF"}]
        for line in neigh_out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "." in parts[0]:
                devices.append({"ip": parts[0], "mac": parts[4].upper(), "state": parts[-1]})
        return JsonResponse({"local_ip": local_ip, "cidr": int(cidr), "devices": devices})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)
