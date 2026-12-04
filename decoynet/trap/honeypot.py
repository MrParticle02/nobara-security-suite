import socket, threading, time, urllib.parse, re
from .models import TrapEvent

_STARTED = False

def classify_threat(service, creds, raw):
    text = (creds + " " + raw.decode("utf-8", errors="ignore")).lower()
    if any(k in text for k in ["' or 1=1", "union select", "<script>", "../", "wget ", "curl ", "/bin/sh", "chmod"]):
        return "CRITICAL — Exploit / Injection Payload"
    if ":" in creds and not creds.startswith(("Banner", "GET", "Port", "Incomplete")):
        return "HIGH — Credential Brute-Force Attempt"
    if raw:
        return "MEDIUM — Active Banner / Header Probe"
    return "LOW — TCP Connect / Port Scan"

def log_hit(service, port, addr, creds="", raw=b""):
    tag = classify_threat(service, creds, raw)
    ascii_txt = raw.decode("utf-8", errors="replace")[:500]
    hex_txt = " ".join(f"{b:02X}" for b in raw[:96])
    TrapEvent.objects.create(
        service=service, port=port, source_ip=addr[0], source_port=addr[1],
        credentials=f"[{tag}] {creds}"[:250], payload_ascii=ascii_txt, payload_hex=hex_txt
    )

def handle_ssh(conn, addr):
    try:
        conn.settimeout(3.0)
        conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
        data = conn.recv(512)
        time.sleep(0.8)
        log_hit("Fake SSH", 2222, addr, creds="SSH Client Handshake", raw=data)
    except Exception:
        log_hit("Fake SSH", 2222, addr, creds="Port Scan / Connect Only")
    finally:
        conn.close()

def handle_telnet(conn, addr):
    raw_all = b""
    try:
        conn.settimeout(6.0)
        conn.sendall(b"\r\nRouterOS v7.14 (ttyS0)\r\nlogin: ")
        user = conn.recv(128)
        raw_all += user
        conn.sendall(b"Password: ")
        pw = conn.recv(128)
        raw_all += pw
        time.sleep(0.8)
        conn.sendall(b"\r\nLogin incorrect\r\n")
        u_str = user.decode("utf-8", errors="ignore").strip()
        p_str = pw.decode("utf-8", errors="ignore").strip()
        log_hit("Fake Telnet", 2323, addr, creds=f"{u_str} : {p_str}", raw=raw_all)
    except Exception:
        log_hit("Fake Telnet", 2323, addr, creds="Incomplete Session", raw=raw_all)
    finally:
        conn.close()

def handle_http(conn, addr):
    try:
        conn.settimeout(3.0)
        req = conn.recv(2048)
        text = req.decode("utf-8", errors="replace")
        creds = "GET /admin Recon"
        if "POST " in text and "\r\n\r\n" in text:
            body = text.split("\r\n\r\n", 1)[1]
            parsed = urllib.parse.parse_qs(body)
            u = parsed.get("username", [""])[0]
            p = parsed.get("password", [""])[0]
            creds = f"{u} : {p}"
        log_hit("Fake HTTP Admin", 8088, addr, creds=creds, raw=req)
        html = (
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.58\r\nConnection: close\r\n\r\n"
            "<html><body style='background:#111;color:#eee;font-family:sans-serif;padding:40px'>"
            "<h2>Corporate Gateway Admin Portal</h2><form method='POST'>"
            "<input name='username' placeholder='Username'><br><br>"
            "<input name='password' type='password' placeholder='Password'><br><br>"
            "<button type='submit'>Sign In</button></form></body></html>"
        )
        conn.sendall(html.encode("utf-8"))
    except Exception:
        pass
    finally:
        conn.close()

def _listen(port, handler):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handler, args=(conn, addr), daemon=True).start()

def start_decoys():
    global _STARTED
    if _STARTED:
        return
    _STARTED = True
    for port, fn in [(2222, handle_ssh), (2323, handle_telnet), (8088, handle_http)]:
        threading.Thread(target=_listen, args=(port, fn), daemon=True).start()
