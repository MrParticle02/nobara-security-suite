import json, socket, time
from django.http import JsonResponse, HttpResponse
from django.shortcuts import render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from .models import TrapEvent
from .honeypot import start_decoys

def index(request):
    start_decoys()
    return render(request, "trap/index.html")

def events_api(request):
    start_decoys()
    rows = TrapEvent.objects.order_by("-id")[:40]
    data = [{
        "id": r.id, "time": r.timestamp.strftime("%H:%M:%S"), "service": r.service,
        "port": r.port, "ip": r.source_ip, "sport": r.source_port,
        "creds": r.credentials, "ascii": r.payload_ascii, "hex": r.payload_hex
    } for r in rows]
    return JsonResponse({
        "events": data,
        "total": TrapEvent.objects.count(),
        "critical": TrapEvent.objects.filter(credentials__contains="CRITICAL").count(),
        "high": TrapEvent.objects.filter(credentials__contains="HIGH").count(),
    })

@csrf_exempt
@require_POST
def simulate_probe(request):
    start_decoys()
    time.sleep(0.15)
    try:
        data = json.loads(request.body or b"{}")
        kind = data.get("kind", "ssh")
        if kind == "ssh":
            s = socket.create_connection(("127.0.0.1", 2222), timeout=2)
            s.recv(128)
            s.sendall(b"SSH-2.0-libssh_0.10.6_scanner\r\n")
            s.close()
        elif kind == "telnet":
            s = socket.create_connection(("127.0.0.1", 2323), timeout=2)
            s.recv(128)
            s.sendall(b"root\r\n")
            time.sleep(0.1)
            s.recv(128)
            s.sendall(b"admin1234\r\n")
            s.close()
        elif kind == "http":
            s = socket.create_connection(("127.0.0.1", 8088), timeout=2)
            body = "username=admin%27+OR+1%3D1--&password=pwned"
            req = f"POST /admin HTTP/1.1\r\nHost: 127.0.0.1:8088\r\nUser-Agent: sqlmap/1.8\r\nContent-Length: {len(body)}\r\n\r\n{body}"
            s.sendall(req.encode())
            s.recv(512)
            s.close()
        time.sleep(0.25)
        return JsonResponse({"ok": True})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)

def export_json(request):
    rows = list(TrapEvent.objects.order_by("-id").values())
    for r in rows:
        r["timestamp"] = r["timestamp"].isoformat()
    resp = HttpResponse(json.dumps(rows, indent=2), content_type="application/json")
    resp["Content-Disposition"] = 'attachment; filename="decoynet_incident_report.json"'
    return resp

@csrf_exempt
@require_POST
def clear_events(request):
    TrapEvent.objects.all().delete()
    return JsonResponse({"ok": True})
