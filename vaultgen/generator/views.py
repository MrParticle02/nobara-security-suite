import base64, json, math, os, secrets, string, time
from collections import Counter
import pyotp
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from django.core.cache import cache
from django.db import transaction
from django.shortcuts import render, redirect, get_object_or_404
from django.http import JsonResponse, HttpResponse
from django.utils import timezone
from django.views.decorators.http import require_POST
from .models import VaultConfig, SavedPassword

WORDS = [
    "anchor","arctic","atlas","aurora","badger","beacon","bison","blaze","breeze","canyon",
    "carbon","cedar","cipher","cobalt","comet","copper","cosmos","crimson","crystal","cyclone",
    "delta","dragon","drift","eclipse","ember","emerald","falcon","flint","forest","forge",
    "frost","galaxy","glacier","granite","harbor","horizon","hunter","ignite","indigo","iron",
    "island","jasper","kestrel","kraken","lagoon","lantern","legend","lunar","magnet","mantis",
    "marble","matrix","meteor","mirage","monarch","nebula","nexus","nomad","obsidian","onyx",
    "oracle","orbit","osprey","outpost","panther","paradox","phantom","phoenix","pioneer","plasma",
    "prism","pulsar","quantum","quartz","raven","reactor","relic","ridge","ripple","rocket",
    "saber","sapphire","saturn","scout","sentinel","shadow","shield","sierra","signal","silver",
    "solar","spartan","specter","sphinx","spiral","summit","tempest","thunder","titan","topaz"
]

def derive_fernet_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))

def get_cipher(request):
    key = request.session.get("vault_key")
    return Fernet(key.encode("utf-8")) if key else None

def build_secret(mode, length, use_upper, use_lower, use_digits, use_symbols, exclude_ambiguous, words_count):
    if mode == "passphrase":
        count = max(3, min(12, words_count))
        pwd = "-".join(secrets.choice(WORDS) for _ in range(count)) + str(secrets.randbelow(90) + 10)
        return pwd, round(count * math.log2(len(WORDS)) + 6.5)
    ambiguous = "il1Lo0O"
    pools = []
    if use_upper: pools.append(string.ascii_uppercase)
    if use_lower: pools.append(string.ascii_lowercase)
    if use_digits: pools.append(string.digits)
    if use_symbols: pools.append("!@#$%^&*()-_=+[]{}|;:,.<>?")
    if not pools: pools = [string.ascii_lowercase]
    if exclude_ambiguous:
        pools = ["".join(c for c in p if c not in ambiguous) for p in pools]
        pools = [p for p in pools if p]
    chars = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    chars += [secrets.choice(all_chars) for _ in range(max(0, length - len(chars)))]
    secrets.SystemRandom().shuffle(chars)
    pwd = "".join(chars[:length])
    return pwd, round(len(pwd) * math.log2(max(2, len(set(all_chars)))))
def index(request):
    config = VaultConfig.objects.first()
    cipher = get_cipher(request)
    if not config or not cipher:
        return render(request, "generator/unlock.html", {"is_setup": config is None})
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        mode = request.GET.get("mode", "random")
        length = max(4, min(256, int(request.GET.get("length", 16) or 16)))
        words = max(3, min(12, int(request.GET.get("words", 4) or 4)))
        pwd, entropy = build_secret(mode, length, request.GET.get("upper")=="true", request.GET.get("lower")=="true", request.GET.get("digits")=="true", request.GET.get("symbols")=="true", request.GET.get("ambiguous")=="true", words)
        return JsonResponse({"password": pwd, "entropy": entropy})
    raw_items, pwd_counts, now = [], Counter(), timezone.now()
    for item in SavedPassword.objects.all():
        try: plain = cipher.decrypt(bytes(item.encrypted_password)).decode("utf-8")
        except InvalidToken: plain = "[Decryption Error]"
        pwd_counts[plain] += 1
        totp_code = None
        if item.encrypted_totp:
            try: totp_code = pyotp.TOTP(cipher.decrypt(bytes(item.encrypted_totp)).decode("utf-8")).now()
            except Exception: totp_code = "ERR"
        raw_items.append({"id": item.id, "label": item.label, "username": item.username, "password": plain, "totp": totp_code, "age_days": (now - item.created_at).days})
    weak_cnt = reused_cnt = old_cnt = 0
    for e in raw_items:
        w = []
        if len(e["password"]) < 12: w.append("Weak (<12)"); weak_cnt += 1
        if pwd_counts[e["password"]] > 1: w.append("Reused"); reused_cnt += 1
        if e["age_days"] > 90: w.append(f"{e['age_days']}d old"); old_cnt += 1
        e["warnings"] = w
    dpwd, dent = build_secret("random", 16, True, True, True, True, False, 4)
    return render(request, "generator/index.html", {"password": dpwd, "entropy": dent, "saved": raw_items, "audit": {"weak": weak_cnt, "reused": reused_cnt, "old": old_cnt}})

@require_POST
def unlock_vault(request):
    lock_until = cache.get("vault_lock_until", 0)
    if time.time() < lock_until:
        return render(request, "generator/unlock.html", {"is_setup": False, "error": f"Locked. Try again in {int(lock_until - time.time())}s."})
    master = request.POST.get("master_password", "")
    config = VaultConfig.objects.first()
    if len(master) < 8:
        return render(request, "generator/unlock.html", {"is_setup": config is None, "error": "Min 8 characters required."})
    if config is None:
        salt = os.urandom(16); key = derive_fernet_key(master, salt)
        VaultConfig.objects.create(salt=salt, verifier=Fernet(key).encrypt(b"VAULT_OK"))
        request.session["vault_key"] = key.decode("utf-8"); cache.delete("vault_fails")
        return redirect("index")
    key = derive_fernet_key(master, bytes(config.salt))
    try:
        if Fernet(key).decrypt(bytes(config.verifier)) == b"VAULT_OK":
            request.session["vault_key"] = key.decode("utf-8"); cache.delete("vault_fails")
            return redirect("index")
    except InvalidToken: pass
    fails = cache.get("vault_fails", 0) + 1; cache.set("vault_fails", fails, 300)
    if fails >= 5:
        cache.set("vault_lock_until", time.time() + 30, 60); cache.delete("vault_fails")
        return render(request, "generator/unlock.html", {"is_setup": False, "error": "Locked for 30s."})
    return render(request, "generator/unlock.html", {"is_setup": False, "error": f"Incorrect ({5 - fails} attempts left)."})

@require_POST
def lock_vault(request):
    request.session.flush(); return redirect("index")

@require_POST
def save_password(request):
    cipher = get_cipher(request)
    if not cipher: return JsonResponse({"error": "Locked"}, status=403)
    d = json.loads(request.body)
    label, username, password = d.get("label","").strip(), d.get("username","").strip(), d.get("password","").strip()
    totp = d.get("totp","").strip().replace(" ","").upper()
    if not label or not password: return JsonResponse({"error": "Label and password required"}, status=400)
    enc_totp = None
    if totp:
        try: pyotp.TOTP(totp).now(); enc_totp = cipher.encrypt(totp.encode("utf-8"))
        except Exception: return JsonResponse({"error": "Invalid 2FA Secret Key"}, status=400)
    SavedPassword.objects.create(label=label, username=username, encrypted_password=cipher.encrypt(password.encode("utf-8")), encrypted_totp=enc_totp)
    return JsonResponse({"status": "saved"})

@require_POST
def edit_password(request, pk):
    cipher = get_cipher(request)
    if not cipher: return JsonResponse({"error": "Locked"}, status=403)
    entry = get_object_or_404(SavedPassword, pk=pk)
    d = json.loads(request.body)
    if d.get("password","").strip():
        entry.encrypted_password = cipher.encrypt(d["password"].strip().encode("utf-8"))
        entry.created_at = timezone.now()
    entry.save(); return JsonResponse({"status": "updated"})

@require_POST
def delete_password(request, pk):
    if not get_cipher(request): return JsonResponse({"error": "Locked"}, status=403)
    get_object_or_404(SavedPassword, pk=pk).delete(); return JsonResponse({"status": "deleted"})

def get_totp_codes(request):
    cipher = get_cipher(request)
    if not cipher: return JsonResponse({"error": "Locked"}, status=403)
    codes = {}
    for item in SavedPassword.objects.exclude(encrypted_totp__isnull=True):
        try: codes[str(item.id)] = pyotp.TOTP(cipher.decrypt(bytes(item.encrypted_totp)).decode("utf-8")).now()
        except Exception: pass
    return JsonResponse({"codes": codes, "remaining": 30 - (int(time.time()) % 30)})

def export_backup(request):
    if not get_cipher(request): return JsonResponse({"error": "Locked"}, status=403)
    c = VaultConfig.objects.first()
    payload = {"salt": base64.b64encode(bytes(c.salt)).decode(), "verifier": base64.b64encode(bytes(c.verifier)).decode(), "entries": [{"label": i.label, "username": i.username, "encrypted_password": base64.b64encode(bytes(i.encrypted_password)).decode(), "encrypted_totp": base64.b64encode(bytes(i.encrypted_totp)).decode() if i.encrypted_totp else None} for i in SavedPassword.objects.all()]}
    resp = HttpResponse(json.dumps(payload, indent=2), content_type="application/json")
    resp["Content-Disposition"] = 'attachment; filename="vaultgen_backup.json"'
    return resp

@require_POST
def import_backup(request):
    cipher = get_cipher(request)
    if not cipher: return JsonResponse({"error": "Locked"}, status=403)
    d = json.loads(request.body); added = 0
    for r in d.get("entries", []):
        ep = base64.b64decode(r["encrypted_password"])
        try: cipher.decrypt(ep)
        except InvalidToken: return JsonResponse({"error": "Different Master Password used for backup."}, status=400)
        et = base64.b64decode(r["encrypted_totp"]) if r.get("encrypted_totp") else None
        SavedPassword.objects.create(label=r["label"], username=r.get("username",""), encrypted_password=ep, encrypted_totp=et)
        added += 1
    return JsonResponse({"status": "imported", "added": added})

@require_POST
def change_master(request):
    old_c = get_cipher(request)
    if not old_c: return JsonResponse({"error": "Locked"}, status=403)
    np = json.loads(request.body).get("new_password","")
    if len(np) < 8: return JsonResponse({"error": "Min 8 characters required."}, status=400)
    ns = os.urandom(16); nk = derive_fernet_key(np, ns); nc = Fernet(nk)
    with transaction.atomic():
        for i in SavedPassword.objects.all():
            i.encrypted_password = nc.encrypt(old_c.decrypt(bytes(i.encrypted_password)))
            if i.encrypted_totp: i.encrypted_totp = nc.encrypt(old_c.decrypt(bytes(i.encrypted_totp)))
            i.save()
        cfg = VaultConfig.objects.first(); cfg.salt = ns; cfg.verifier = nc.encrypt(b"VAULT_OK"); cfg.save()
    request.session["vault_key"] = nk.decode()
    return JsonResponse({"status": "rekeyed"})
