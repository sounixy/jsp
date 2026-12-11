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
import http.client
import http.server
import ipaddress
import json
import math
import os
import random
import re
import socket
import socketserver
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


def sdp_signature(sdp):
    """Signature du pair derriere un SDP : empreinte DTLS + ufrag ICE.

    Deux descriptions successives avec des valeurs differentes = deux
    personnes, meme si la page reutilise le meme RTCPeerConnection."""
    if not sdp:
        return None
    fp = re.search(r"a=fingerprint:(\S+) (\S+)", sdp)
    uf = re.search(r"a=ice-ufrag:(\S+)", sdp)
    parts = [fp.group(2) if fp else "", uf.group(1) if uf else ""]
    if not any(parts):
        return None
    return "|".join(parts)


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

AUTH_OAUTH = {
    "facebook": "https://api.ometv.chat/auth/facebook1",
    "google": "https://api.ometv.chat/auth/google1",
    "vk": "https://api.ometv.chat/auth/vkontakte",
}

AUTH_HOSTS = ["https://ome.tv", "https://www.ome.tv", "https://point-of-entry.com"]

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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """On veut voir la redirection OAuth, pas la suivre."""

    def redirect_request(self, *args, **kwargs):
        return None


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


def oauth_entry(provider, timeout=10):
    """Ouvre la porte OAuth du provider et lit ce qu'elle demande.

    Un 302 vers `facebook.com/dialog/oauth` avec un client_id EST la preuve que
    le moyen de connexion existe cote serveur. On extrait client_id, scope et
    redirect_uri — de quoi reconstruire l'URL de connexion a l'identique."""
    url = AUTH_OAUTH.get(provider)
    if not url:
        return {"provider": provider, "supported": False, "error": "provider inconnu"}
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={
        "User-Agent": UA, "Accept": "text/html,*/*",
        "Origin": "https://ome.tv", "Referer": "https://ome.tv/"})
    out = {"provider": provider, "entry": url, "supported": False,
           "status": None, "target": None, "client_id": None,
           "redirect_uri": None, "scope": None, "error": None}
    try:
        with opener.open(req, timeout=timeout) as resp:
            out["status"] = resp.status
            out["target"] = resp.headers.get("Location")
    except urllib.error.HTTPError as exc:
        out["status"] = exc.code
        out["target"] = exc.headers.get("Location")
        if exc.code not in (301, 302, 303, 307, 308):
            out["error"] = "http %d" % exc.code
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:70])
        return out
    target = out.get("target") or ""
    if target:
        out["supported"] = True
        query = urllib.parse.parse_qs(urllib.parse.urlparse(target).query)
        out["client_id"] = (query.get("client_id") or [None])[0]
        out["redirect_uri"] = (query.get("redirect_uri") or [None])[0]
        out["scope"] = (query.get("scope") or [None])[0]
        out["host"] = urllib.parse.urlparse(target).netloc
        out["response_type"] = (query.get("response_type") or [None])[0]
    return out


def auth_surface(userid=None):
    """Carte reelle de ce que leur backend expose comme connexion.

    Trois volets : les portes OAuth effectivement servies par api.ometv.chat,
    l'annuaire public api/v1/users, et le canal ActionCable. `userid` (le notre,
    capture en clair) sert a tester s'il existe une route de profil publique."""
    report = {"ts": now_iso(), "providers": {}, "oauth": [], "endpoints": [],
              "directory": None, "cable": None, "conclusion": None}

    for provider in ("facebook", "google", "vk"):
        entry = oauth_entry(provider)
        report["oauth"].append(entry)
        if entry.get("supported"):
            report["providers"][provider] = {
                "label": PROVIDERS.get(provider, {}).get("label", provider),
                "client_id": entry.get("client_id"),
                "redirect_uri": entry.get("redirect_uri"),
                "host": entry.get("host"),
                "preuve": "302 vers %s" % entry.get("host"),
            }

    for host in AUTH_HOSTS:
        page = _http_probe(host)
        text = (page.get("snippet") or "")
        if page.get("status") == 200:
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
        report["endpoints"].append({"url": host, "status": page.get("status"),
                                    "len": len(text), "providers": found})

    directory = dir_users(limit=1)
    if directory.get("ok"):
        report["directory"] = {"url": OMEDIR_BASE + "/users", "status": 200,
                               "profils_par_page": 200, "profondeur": 2000,
                               "champs": sorted((directory.get("users") or [{}])[0].keys())}
    else:
        report["directory"] = {"url": OMEDIR_BASE + "/users",
                               "status": directory.get("status"),
                               "error": directory.get("error")}

    try:
        cable = _http_probe("https://api.ometv.chat/cable", timeout=8)
        report["cable"] = {"url": "wss://api.ometv.chat/cable",
                           "status": cable.get("status")}
    except Exception as exc:
        report["cable"] = {"url": "wss://api.ometv.chat/cable",
                           "error": type(exc).__name__}

    if userid:
        for tmpl in ("/users/%s", "/users/%s/photos"):
            udir = dir_get(tmpl % urllib.parse.quote(str(userid)))
            report["endpoints"].append({
                "url": udir.get("url"), "status": udir.get("status"),
                "kind": "profil pair", "ok": udir.get("ok"),
                "error": udir.get("error")})

    providers = sorted(report["providers"])
    report["count"] = len(providers)
    report["conclusion"] = (
        "connexion possible : %s | annuaire public : %s | cable : %s"
        % (", ".join(PROVIDERS[p]["label"] for p in providers) or "aucune",
           "vivant" if (report["directory"] or {}).get("status") == 200 else "muet",
           (report["cable"] or {}).get("status") or "inconnu"))
    path = os.path.join(DIRS["reports"], "auth_%s.json" % stamp())
    atomic_json(path, report)
    report["path"] = path
    return report


AUTH_CACHE = {"report": None, "pending": False, "at": None}


def _auth_worker():
    try:
        AUTH_CACHE["report"] = auth_surface(PLAIN.own.get("UserId"))
        AUTH_CACHE["at"] = now_iso()
    except Exception as exc:
        AUTH_CACHE["report"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
    finally:
        AUTH_CACHE["pending"] = False


def auth_report(fresh=False):
    """La carte des connexions, en cache. L'UI ne paie jamais les trois 302."""
    if fresh or (AUTH_CACHE["report"] is None and not AUTH_CACHE["pending"]):
        if not AUTH_CACHE["pending"]:
            AUTH_CACHE["pending"] = True
            threading.Thread(target=_auth_worker, daemon=True).start()
    return AUTH_CACHE["report"] or {"pending": True,
                                    "note": "sonde des portes OAuth en cours"}


# --------------------------------------------------------------------------- #
#  UserId OmeTV — ce que l'identifiant lui-meme raconte
# --------------------------------------------------------------------------- #

def decode_userid(uid):
    """Decode un UserId OmeTV et dit ce qu'il porte.

    Trois formes possibles : base64url 22 caracteres (16 octets, donc un UUID),
    hex 24 (ObjectId Mongo), ou texte libre. Un UUID v1 porte un horodatage et une
    adresse MAC — un v4 ne porte rien. On distingue les deux au lieu de deviner."""
    uid = (uid or "").strip()
    out = {"raw": uid, "len": len(uid), "encoding": None, "bytes": None,
           "kind": "inconnu", "note": None, "created": None, "node": None}
    if not uid:
        out["note"] = "vide"
        return out

    raw = None
    if re.fullmatch(r"[A-Za-z0-9_-]{20,24}", uid):
        pad = "=" * (-len(uid) % 4)
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                cand = decoder(uid + pad)
            except Exception:
                continue
            if len(cand) == 16:
                raw = cand
                out["encoding"] = "base64url" if decoder is base64.urlsafe_b64decode else "base64"
                break
    if raw is None:
        plain = uid.strip("{}").lower()
        if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        plain):
            raw = bytes.fromhex(plain.replace("-", ""))
            out["encoding"] = "uuid-texte"
    if raw is None and re.fullmatch(r"[0-9a-fA-F]{24}", uid):
        raw = bytes.fromhex(uid)
        out["encoding"] = "hex24"
    if raw is None and re.fullmatch(r"[0-9a-fA-F]{32}", uid):
        raw = bytes.fromhex(uid)
        out["encoding"] = "hex32"

    if raw is None:
        out["kind"] = "opaque"
        out["note"] = "aucun octet decodable — identifiant aleatoire ou sale"
        return out

    out["bytes"] = raw.hex()
    if len(raw) == 24:
        # ObjectId : 4 octets de temps unix, 5 de machine, 3 de compteur
        ts = struct.unpack(">I", raw[:4])[0]
        out["kind"] = "objectid"
        out["created"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + "Z"
        out["node"] = raw[4:9].hex()
        out["note"] = "horodatage de creation lisible"
        return out
    if len(raw) == 16:
        version = (raw[6] >> 4) & 0x0F
        variant = (raw[8] >> 6) & 0x03
        if version not in (1, 2, 3, 4, 5):
            out["kind"] = "opaque16"
            out["note"] = "16 octets aleatoires — pas un UUID standard"
            return out
        out["kind"] = "uuid"
        out["version"] = version
        if version == 1:
            # 60 bits d'horodatage depuis le 15/10/1582, 100 ns par tick
            ticks = ((raw[6] & 0x0F) << 56 | raw[7] << 48 | raw[8] << 40 |
                     raw[9] << 32 | raw[10] << 24 | raw[11] << 16 |
                     raw[12] << 8 | raw[13])
            unix = (ticks - 0x01B21DD213814000) / 1e7
            out["created"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(unix)) + "Z"
            node = raw[10:16].hex()
            out["node"] = node
            out["node_multicast"] = bool(raw[10] & 0x01)
            out["note"] = "UUID v1 — horodatage et adresse MAC du poste"
        elif version == 4:
            out["note"] = "UUID v4 — purement aleatoire, ne porte rien"
        elif version == 3 or version == 5:
            out["note"] = "UUID derive d'un hachage (MD5/SHA1) — non reversible"
        else:
            out["note"] = "UUID v%d — variante %d" % (version, variant)
        return out
    out["note"] = "%d octets" % len(raw)
    return out


# --------------------------------------------------------------------------- #
#  Boite mail — MX par DoH, verification RCPT, profil Gravatar
# --------------------------------------------------------------------------- #

DOH_ENDPOINTS = ["https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"]
MX_CACHE = {}


def mx_lookup(domain):
    """MX par DNS-over-HTTPS. stdlib ne sait pas resoudre un MX, DoH si."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or domain in MX_CACHE:
        return MX_CACHE.get(domain, {"domain": domain, "mx": [], "error": "vide"})
    out = {"domain": domain, "mx": [], "error": None, "source": None}
    for base in DOH_ENDPOINTS:
        url = base + "?name=" + urllib.parse.quote(domain) + "&type=MX"
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/dns-json",
                                                       "User-Agent": "OmeTvTracker/%s" % VERSION})
            with urllib.request.urlopen(req, timeout=7) as resp:
                data = json.loads(resp.read(200_000))
            answer = data.get("Answer") or []
            hosts = []
            for rec in answer:
                if rec.get("type") != 15:
                    continue
                parts = (rec.get("data") or "").split()
                if len(parts) >= 2:
                    hosts.append({"priority": int(parts[0]), "host": parts[1].rstrip(".")})
            hosts.sort(key=lambda h: h["priority"])
            out["mx"] = hosts
            out["source"] = base
            if not hosts and data.get("Status") == 3:
                out["error"] = "domaine inexistant (NXDOMAIN)"
            elif not hosts:
                out["error"] = "aucun enregistrement MX"
            break
        except Exception as exc:
            out["error"] = "%s: %s" % (type(exc).__name__, exc)
            continue
    MX_CACHE[domain] = out
    return out


SMTP_CACHE = {}


def smtp_verify(email, sender="verif@ome.tv", timeout=9):
    """Verifie qu'une boite existe par RCPT TO. Ne livre rien, ne stocke rien.

    Beaucoup de MX acceptent le RCPT puis rejettent a la livraison : 'accepte'
    veut dire 'le domaine reconnait ce compte comme plausible', pas 'j'ai livre'.
    Un refus 550 est en revanche une preuve solide que la boite n'existe pas."""
    email = (email or "").strip().lower()
    if email in SMTP_CACHE:
        return SMTP_CACHE[email]
    out = {"email": email, "verdict": "inconnu", "code": None, "server": None,
           "catch_all": None, "note": None}
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", email):
        out["note"] = "adresse invalide"
        SMTP_CACHE[email] = out
        return out
    domain = email.split("@", 1)[1]
    mx = mx_lookup(domain)
    out["mx"] = mx.get("mx") or []
    if not out["mx"]:
        out["verdict"] = "domaine mort"
        out["note"] = mx.get("error") or "pas de MX"
        SMTP_CACHE[email] = out
        return out

    def talk(host, rcpt):
        sock = socket.create_connection((host, 25), timeout=timeout)
        sock.settimeout(timeout)
        stream = sock.makefile("rwb", buffering=0)

        def read_reply():
            line = stream.readline(4096).decode("utf-8", "replace")
            return line

        def cmd(text):
            stream.write((text + "\r\n").encode())
            return read_reply()

        banner = read_reply()
        if not banner.startswith("220"):
            sock.close()
            return None, "banner %r" % banner[:60]
        cmd("EHLO ome.tv")
        cmd("MAIL FROM:<%s>" % sender)
        reply = cmd("RCPT TO:<%s>" % rcpt)
        sock.close()
        return reply, None

    host = out["mx"][0]["host"]
    try:
        reply, err = talk(host, email)
        out["server"] = host
        if reply is None:
            out["verdict"] = "injoignable"
            out["note"] = err or "pas de banniere SMTP"
        else:
            out["code"] = reply[:3]
            if reply.startswith("250") or reply.startswith("251"):
                out["verdict"] = "accepte"
                out["note"] = "le MX reconnait la boite (ou accepte tout)"
            elif reply[:1] == "5":
                out["verdict"] = "refuse"
                out["note"] = "550 : la boite n'existe pas"
            elif reply[:1] == "4":
                out["verdict"] = "temporaire"
                out["note"] = "4xx : greylisting probable, reessayer"
            else:
                out["verdict"] = "inconnu"
                out["note"] = reply[:80]
    except (OSError, socket.timeout) as exc:
        out["verdict"] = "bloque"
        out["note"] = "port 25 filtre ou FAI qui bloque (%s)" % type(exc).__name__
    except Exception as exc:
        out["verdict"] = "erreur"
        out["note"] = type(exc).__name__
    SMTP_CACHE[email] = out
    return out


def gravatar_profile(email):
    """Le profil Gravatar complet : nom affiche, bio, et surtout comptes lies.

    C'est le seul endroit ou une adresse mail rend d'elle-meme des reseaux
    sociaux. Un profil existe ou n'existe pas — pas d'ambiguite."""
    email = (email or "").strip().lower()
    digest = hashlib.md5(email.encode()).hexdigest()
    out = {"email": email, "hash": digest, "exists": False, "name": None,
           "about": None, "location": None, "accounts": [], "profile_url": None,
           "avatar": "https://www.gravatar.com/avatar/%s?d=404" % digest, "error": None}
    try:
        req = urllib.request.Request("https://gravatar.com/%s.json" % digest,
                                     headers={"User-Agent": "OmeTvTracker/%s" % VERSION})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read(400_000))
    except urllib.error.HTTPError as exc:
        out["error"] = "404" if exc.code == 404 else "http %d" % exc.code
        return out
    except Exception as exc:
        out["error"] = type(exc).__name__
        return out
    entry = (data.get("entry") or [{}])[0]
    out["exists"] = True
    out["name"] = (entry.get("displayName") or entry.get("name") or {}).get("formatted") \
        if isinstance(entry.get("name"), dict) else entry.get("displayName")
    if isinstance(entry.get("name"), dict):
        out["name"] = entry["name"].get("formatted")
    out["about"] = entry.get("aboutMe")
    out["location"] = entry.get("currentLocation")
    out["profile_url"] = entry.get("profileUrl")
    for acc in entry.get("accounts") or []:
        out["accounts"].append({
            "service": acc.get("shortname"),
            "url": acc.get("url"),
            "username": acc.get("username"),
            "label": acc.get("display"),
            "verified": bool(acc.get("verified")),
        })
    return out


def email_rep(email):
    """emailrep.io : reputation de l'adresse et profils publics associes."""
    email = (email or "").strip().lower()
    out = {"email": email, "ok": False, "reputation": None, "suspicious": None,
           "references": None, "profiles": [], "details": {}, "error": None}
    try:
        req = urllib.request.Request("https://emailrep.io/" + urllib.parse.quote(email),
                                     headers={"User-Agent": "OmeTvTracker/%s" % VERSION,
                                              "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read(200_000))
        out["ok"] = True
        out["reputation"] = data.get("reputation")
        out["suspicious"] = data.get("suspicious")
        out["references"] = data.get("references")
        out["profiles"] = data.get("profiles") or []
        out["details"] = data.get("details") or {}
    except urllib.error.HTTPError as exc:
        out["error"] = "http %d (quota ou cle requise)" % exc.code
    except Exception as exc:
        out["error"] = type(exc).__name__
    return out


# --------------------------------------------------------------------------- #
#  Moyens de connexion — ce qu'OmeTV accepte, et ou chaque porte mene
# --------------------------------------------------------------------------- #

PROVIDERS = {
    "facebook": {"label": "Facebook", "markers": ("facebook", "fb-login", "fbconnect", "fb_login")},
    "google": {"label": "Google", "markers": ("accounts.google", "google-signin", "gsi/client", "google_id")},
    "apple": {"label": "Apple", "markers": ("appleid", "sign in with apple", "apple_id")},
    "vk": {"label": "VK", "markers": ("vk.com", "vkontakte", "vk_id")},
    "ok": {"label": "OK.ru", "markers": ("ok.ru", "odnoklassniki")},
    "instagram": {"label": "Instagram", "markers": ("instagram.com", "ig_id")},
    "tiktok": {"label": "TikTok", "markers": ("tiktok.com", "tt_id")},
    "telegram": {"label": "Telegram", "markers": ("telegram", "tg_id")},
    "discord": {"label": "Discord", "markers": ("discord.com", "discord_id")},
    "email": {"label": "E-mail", "markers": ("password", "email", "mail")},
    "phone": {"label": "Telephone", "markers": ("phone", "sms", "telephone")},
    "guest": {"label": "Invite (aucun compte)", "markers": ()},
}

PROVIDER_ORDER = ["facebook", "google", "apple", "vk", "ok", "instagram", "tiktok",
                  "telegram", "discord", "email", "phone", "guest"]


def provider_pivots(provider, name=None, email=None, username=None, userid=None):
    """Le moyen de connexion connu, voila les portes qu'il ouvre.

    Un provider seul ne donne pas un compte : il dit ou chercher. Chaque entree
    est une URL qui accepte le nom, le pseudo ou l'email deja en main."""
    provider = (provider or "").lower().strip()
    q_name = urllib.parse.quote((name or "").strip())
    q_user = urllib.parse.quote((username or "").strip())
    q_mail = urllib.parse.quote((email or "").strip())
    has_name, has_user, has_mail = bool(q_name), bool(q_user), bool(q_mail)
    out = []

    def add(label, url, needs=None, note=None):
        if needs and not {"name": has_name, "user": has_user, "mail": has_mail}[needs]:
            return
        out.append({"name": label, "url": url, "note": note})

    if provider == "facebook":
        add("Facebook — recherche par nom", "https://www.facebook.com/search/top?q=%s" % q_name, "name")
        add("Facebook — annuaire public", "https://www.facebook.com/public/%s" % q_name, "name")
        add("Facebook — recouvrement par email", "https://www.facebook.com/login/identify?ctx=recover", "mail",
            "saisir l'email : Facebook répond si un compte y est rattaché")
        add("Facebook — page du pseudo", "https://www.facebook.com/%s" % q_user, "user")
        if userid:
            add("Facebook — avatar par ID", "https://graph.facebook.com/%s/picture?type=large"
                % urllib.parse.quote(str(userid)))
        add("Facebook — bibliothèque de pubs", "https://www.facebook.com/ads/library/?q=%s" % q_name, "name")
    elif provider == "google":
        add("Google — recherche du nom", "https://www.google.com/search?q=%s" % q_name, "name")
        add("Google — recherche de l'email", 'https://www.google.com/search?q="%s"' % q_mail, "mail")
        add("Compte Google — existence", "https://accounts.google.com/signin/v2/identifier?identifier=%s" % q_mail, "mail",
            "la page répond avant le mot de passe : compte existant ou non")
        add("Google — recouvrement", "https://accounts.google.com/signin/recovery", "mail")
        add("Google Maps — avis", "https://www.google.com/maps/contrib/search/%s" % q_name, "name")
    elif provider == "apple":
        add("Apple ID — recouvrement", "https://iforgot.apple.com/password/verify/appleid",
            note="saisir l'email : Apple dit si un Apple ID existe")
    elif provider == "vk":
        add("VK — personnes", "https://vk.com/people?c[name]=%s" % q_name, "name")
        add("VK — recherche globale", "https://vk.com/search?c[q]=%s&c[section]=people" % q_name, "name")
        add("VK — page", "https://vk.com/%s" % q_user, "user")
        add("VK — par telephone", "https://vk.com/search?c[q]=%s" % q_name, "name")
    elif provider == "ok":
        add("OK.ru — recherche", "https://ok.ru/search?st.query=%s" % q_name, "name")
    elif provider == "instagram":
        add("Instagram — profil", "https://www.instagram.com/%s/" % q_user, "user")
        add("Instagram — recherche par nom", "https://www.instagram.com/web/search/topsearch/?query=%s" % q_name, "name")
        add("Instagram — recouvrement", "https://www.instagram.com/accounts/password/reset/", "mail")
    elif provider == "tiktok":
        add("TikTok — profil", "https://www.tiktok.com/@%s" % q_user, "user")
        add("TikTok — recherche", "https://www.tiktok.com/search/user?q=%s" % q_name, "name")
    elif provider == "telegram":
        add("Telegram — pseudo", "https://t.me/%s" % q_user, "user")
        add("Telegram — recherche", "https://t.me/s/%s" % q_user, "user")
    elif provider == "discord":
        if userid:
            add("Discord — profil par ID", "https://discord.com/users/%s" % urllib.parse.quote(str(userid)))
        add("Discord — recherche par pseudo", "https://discord.com/users/@me", "user")
    elif provider == "email":
        if email:
            digest = hashlib.md5(email.strip().lower().encode()).hexdigest()
            add("Gravatar — profil complet", "https://gravatar.com/%s.json" % digest, note="comptes lies")
            add("Gravatar — page", "https://gravatar.com/%s" % digest)
            add("Have I Been Pwned", "https://haveibeenpwned.com/account/" + q_mail)
            add("EmailRep", "https://emailrep.io/%s" % q_mail)
            add("Hunter — verification", "https://hunter.io/verify/%s" % q_mail)
        add("Google — email exact", 'https://www.google.com/search?q="%s"' % q_mail, "mail")
        add("GitHub — code", "https://github.com/search?q=%s&type=code" % q_mail, "mail")
        add("Epieos", "https://epieos.com/?q=%s&t=email" % q_mail, "mail")
    elif provider == "phone":
        add("Truecaller", "https://www.truecaller.com/search/fr/%s" % q_name, "name")
        add("Epieos — telephone", "https://epieos.com/?q=%s&t=phone" % q_name, "name")
    elif provider == "guest":
        out.append({"name": "Aucun compte — rien a pivotter",
                    "url": None,
                    "note": "OmeTV en invite : seul le reseau et le visage restent"})
    if userid and provider not in ("guest",):
        out.append({"name": "OmeTV — profil public par UserId",
                    "url": "https://ome.tv/user/%s" % urllib.parse.quote(str(userid)),
                    "note": "a tester : la route peut ne pas exister"})
    return out


def provider_detect(text, fields=None):
    """Quels moyens de connexion le client ou la frame mentionne vraiment."""
    blob = (text or "").lower()
    hits = {}
    for key in PROVIDER_ORDER:
        for marker in PROVIDERS[key]["markers"]:
            n = blob.count(marker)
            if n:
                hits[key] = hits.get(key, 0) + n
    if fields:
        for key, value in fields.items():
            low = str(key).lower()
            if low in ("provider", "auth", "authtype", "social", "login", "signupwith"):
                for cand, meta in PROVIDERS.items():
                    if str(value).lower() in meta["markers"] or cand == str(value).lower():
                        hits[cand] = hits.get(cand, 0) + 2
    ranked = sorted(hits.items(), key=lambda kv: -kv[1])
    return [{"provider": k, "label": PROVIDERS.get(k, {}).get("label", k), "hits": v}
            for k, v in ranked]


def email_chain(email, verify_mail=True):
    """Une adresse -> tout ce qu'elle rend, dans l'ordre de solidite.

    Gravatar d'abord : s'il existe, il porte souvent les comptes lies. SMTP
    ensuite : il dit si la boite existe vraiment. EmailRep en dernier."""
    email = (email or "").strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", email):
        return {"error": "email invalide", "email": email}
    out = {"email": email, "domain": email.split("@", 1)[1], "steps": [],
           "accounts": [], "verdict": None}
    grav = gravatar_profile(email)
    out["gravatar"] = grav
    if grav.get("exists"):
        out["accounts"] = grav.get("accounts") or []
        out["steps"].append("Gravatar : profil existant (%d compte(s) lie(s))" % len(out["accounts"]))
    else:
        out["steps"].append("Gravatar : aucun profil")
    if verify_mail:
        mail = smtp_verify(email)
        out["smtp"] = mail
        out["steps"].append("SMTP %s : %s" % (email.split("@", 1)[1], mail.get("verdict")))
    out["mx"] = mx_lookup(out["domain"])
    rep = email_rep(email)
    out["emailrep"] = rep
    if rep.get("ok"):
        out["steps"].append("EmailRep : reputation %s, %d profil(s)"
                            % (rep.get("reputation"), len(rep.get("profiles") or [])))
        for prof in rep.get("profiles") or []:
            if prof not in out["accounts"]:
                out["accounts"].append({"service": "emailrep", "url": prof})
    smtp_verdict = (out.get("smtp") or {}).get("verdict")
    if out.get("accounts"):
        out["verdict"] = "comptes lies trouves"
    elif smtp_verdict == "accepte":
        out["verdict"] = "boite existante, pas de compte public lie"
    elif smtp_verdict == "refuse":
        out["verdict"] = "boite inexistante"
    else:
        out["verdict"] = "indetermine"
    out["pivots"] = provider_pivots("email", email=email)
    return out


def login_block(session, plain):
    """Le bloc 'moyen de connexion' de la fiche personne.

    Trois sources, dans cet ordre : ce que le pair a envoye en clair, ce que le
    client OmeTV supporte, et ce que killywilly a saisi a la main."""
    peer = (plain or {}).get("peer") or {}
    provider_counts = (plain or {}).get("provider") or {}
    declared = session.get("provider") or {}
    detected = [{"provider": k, "label": PROVIDERS.get(k, {}).get("label", k), "hits": v}
                for k, v in sorted(provider_counts.items(), key=lambda kv: -kv[1])]
    userid = peer.get("UserId") or session.get("peer_userid")
    block = {
        "peer_userid": userid,
        "userid_analysis": decode_userid(userid) if userid else None,
        "peer_fields": {k: v for k, v in peer.items() if not k.startswith("_")},
        "detected_providers": detected,
        "declared": declared or None,
        "supported": sorted(provider_counts) or [],
        "pivots": [],
        "evidence": None,
    }
    active = (declared.get("provider") if declared else None) or \
             (detected[0]["provider"] if detected else None) or "guest"
    block["active_provider"] = active
    block["active_label"] = PROVIDERS.get(active, {}).get("label", active)
    block["pivots"] = provider_pivots(
        active,
        name=(declared or {}).get("name") or session.get("identity_name"),
        email=(declared or {}).get("email"),
        username=(declared or {}).get("username") or session.get("pseudo"),
        userid=userid)
    if declared:
        block["evidence"] = "declare a la main (%s)" % declared.get("source", "saisie")
    elif detected:
        block["evidence"] = "vu dans les frames en clair du pair"
    elif userid:
        block["evidence"] = "UserId capture, aucun provider annonce"
    else:
        block["evidence"] = "aucun signal de compte — session invite"
    return block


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
#  JPEG sans dependance — decodage des seuls coefficients DC
# --------------------------------------------------------------------------- #

class _BitReader:
    """Lecteur de bits JPEG : bourrage 0xFF00, saut des marqueurs de restart."""

    def __init__(self, data, pos):
        self.data = data
        self.pos = pos
        self.cur = 0
        self.bit = 0
        self.eof = False

    def _next_byte(self):
        data = self.data
        while True:
            if self.pos >= len(data):
                self.eof = True
                return 0
            byte = data[self.pos]
            self.pos += 1
            if byte != 0xFF:
                return byte
            nxt = data[self.pos] if self.pos < len(data) else 0
            if nxt == 0x00:
                self.pos += 1
                return 0xFF
            if 0xD0 <= nxt <= 0xD7:
                self.pos += 1
                self.cur = 0
                self.bit = 0
                continue
            if nxt == 0xFF:
                continue
            if nxt == 0xD9 or nxt == 0xDA:
                # fin de scan ou nouveau scan : le reste du flux n'est plus
                # a nous. Une vignette tronquee reste hachable, on pad a zero.
                self.eof = True
                return 0
            self.pos += 1
            continue

    def read(self, n):
        value = 0
        for _ in range(n):
            if self.bit == 0:
                self.cur = self._next_byte()
                self.bit = 8
            self.bit -= 1
            value = (value << 1) | ((self.cur >> self.bit) & 1)
        return value

    def decode(self, table):
        code = 0
        for length in range(1, 17):
            if self.eof and self.bit == 0:
                return 0
            code = (code << 1) | self.read(1)
            found = table.get((length, code))
            if found is not None:
                return found
        return 0


def _huff_table(counts, values):
    table = {}
    code = 0
    index = 0
    for length in range(1, 17):
        for _ in range(counts[length - 1]):
            table[(length, code)] = values[index]
            index += 1
            code += 1
        code <<= 1
    return table


def _extend(value, bits):
    if bits == 0:
        return 0
    return value - (1 << bits) + 1 if value < (1 << (bits - 1)) else value


def jpeg_dc_grid(blob):
    """Decode un JPEG baseline en gardant uniquement les coefficients DC.

    Le DC d'un bloc 8x8 dequantifie EST la moyenne du bloc. On obtient donc une
    miniature W/8 x H/8 sans jamais faire d'IDCT : assez pour une empreinte,
    cent fois moins de calcul qu'un decodage complet."""
    if not blob.startswith(b"\xff\xd8"):
        raise ValueError("pas un JPEG")
    pos = 2
    quant = {}
    huff_dc = {}
    huff_ac = {}
    frame = None
    restart = 0
    while pos + 4 <= len(blob):
        if blob[pos] != 0xFF:
            pos += 1
            continue
        marker = blob[pos + 1]
        pos += 2
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if marker == 0xD9:
            break
        if pos + 2 > len(blob):
            break
        length = struct.unpack(">H", blob[pos:pos + 2])[0]
        seg = blob[pos + 2:pos + length]
        pos += length
        if marker == 0xDB:
            i = 0
            while i < len(seg):
                pq = seg[i] >> 4
                tq = seg[i] & 0x0F
                i += 1
                size = 128 if pq else 64
                quant[tq] = list(seg[i:i + size])
                i += size
        elif marker == 0xC4:
            i = 0
            while i < len(seg):
                tc = seg[i] >> 4
                th = seg[i] & 0x0F
                i += 1
                counts = list(seg[i:i + 16])
                i += 16
                total = sum(counts)
                values = list(seg[i:i + total])
                i += total
                if tc == 0:
                    huff_dc[th] = _huff_table(counts, values)
                else:
                    huff_ac[th] = _huff_table(counts, values)
        elif marker in (0xC0, 0xC1):
            if len(seg) < 6:
                raise ValueError("SOF tronque")
            precision = seg[0]
            height, width = struct.unpack(">HH", seg[1:5])
            ncomp = seg[5]
            if len(seg) < 6 + ncomp * 3:
                raise ValueError("SOF tronque (%d composantes annoncees)" % ncomp)
            comps = []
            for c in range(ncomp):
                cid = seg[6 + c * 3]
                hv = seg[7 + c * 3]
                tq = seg[8 + c * 3]
                comps.append({"id": cid, "h": hv >> 4, "v": hv & 0x0F, "q": tq})
            frame = {"w": width, "h": height, "comps": comps, "prec": precision}
        elif marker in (0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            raise ValueError("JPEG progressif ou non baseline (SOF %02X)" % marker)
        elif marker == 0xDD:
            restart = struct.unpack(">H", seg[0:2])[0]
        elif marker == 0xDA:
            if frame is None:
                raise ValueError("SOS avant SOF")
            if not seg:
                raise ValueError("SOS tronque")
            nsel = seg[0]
            if len(seg) < 1 + nsel * 2:
                raise ValueError("SOS tronque (%d composantes annoncees)" % nsel)
            picks = []
            for s in range(nsel):
                cs = seg[1 + s * 2]
                td = seg[2 + s * 2] >> 4
                ta = seg[2 + s * 2] & 0x0F
                picks.append((cs, td, ta))
            return _jpeg_scan_dc(blob, pos, frame, quant, huff_dc, huff_ac, picks, restart)
    raise ValueError("aucun scan trouve")


def _jpeg_scan_dc(blob, pos, frame, quant, huff_dc, huff_ac, picks, restart):
    """Parcourt les MCU, garde le DC, saute l'AC.

    L'AC doit etre consomme meme s'il ne sert pas : sans ca le lecteur de bits
    se decale des le premier bloc et tout le reste est du bruit."""
    width, height = frame["w"], frame["h"]
    comps = frame["comps"]
    hmax = max(c["h"] for c in comps) or 1
    vmax = max(c["v"] for c in comps) or 1
    cols = (width + 8 * hmax - 1) // (8 * hmax)
    rows = (height + 8 * vmax - 1) // (8 * vmax)
    by_id = {c["id"]: c for c in comps}
    active = []
    for cid, td, ta in picks:
        comp = by_id[cid]
        if td not in huff_dc:
            raise ValueError("table DC %d absente" % td)
        comp["dc"] = huff_dc[td]
        comp["ac"] = huff_ac.get(ta)
        comp["pred"] = 0
        comp["gw"] = cols * comp["h"]
        comp["gh"] = rows * comp["v"]
        comp["plane"] = [0] * (comp["gw"] * comp["gh"])
        active.append(comp)
    reader = _BitReader(blob, pos)

    def skip_ac(table):
        k = 1
        while k < 64:
            symbol = reader.decode(table)
            run = symbol >> 4
            size = symbol & 0x0F
            if size == 0:
                if run == 15:
                    k += 16
                    continue
                return
            k += run + 1
            if size:
                reader.read(size)

    mcu = 0
    for my in range(rows):
        for mx in range(cols):
            if restart and mcu and mcu % restart == 0:
                for comp in active:
                    comp["pred"] = 0
            mcu += 1
            for comp in active:
                table = quant.get(comp["q"]) or [1]
                scale = table[0] or 1
                for by in range(comp["v"]):
                    for bx in range(comp["h"]):
                        size = reader.decode(comp["dc"])
                        diff = _extend(reader.read(size), size) if size else 0
                        comp["pred"] += diff
                        gx = mx * comp["h"] + bx
                        gy = my * comp["v"] + by
                        if gx < comp["gw"] and gy < comp["gh"]:
                            comp["plane"][gy * comp["gw"] + gx] = comp["pred"] * scale
                        if comp["ac"] is not None:
                            skip_ac(comp["ac"])
    luma = active[0]
    return {"w": width, "h": height, "gw": luma["gw"], "gh": luma["gh"],
            "plane": luma["plane"], "ncomp": len(comps)}


def _grid_resize(src, sw, sh, tw, th):
    """Moyenne de blocs sur une grille, sans passer par une image RGB."""
    out = [0] * (tw * th)
    counts = [0] * (tw * th)
    for y in range(sh):
        dest = min(th - 1, y * th // sh) * tw
        base = y * sw
        for x in range(sw):
            cell = dest + min(tw - 1, x * tw // sw)
            out[cell] += src[base + x]
            counts[cell] += 1
    for i in range(tw * th):
        if counts[i]:
            out[i] //= counts[i]
    return out


def _grid_grow(src, sw, sh, tw, th):
    """Agrandit une grille par replication de blocs.

    Un JPEG de 32x32 ne donne que 4x4 coefficients DC — trop peu pour un dHash
    9x8. Refuser serait perdre une petite vignette ; on etire la grille pour
    que l'empreinte reste calculable et comparable."""
    out = [0] * (tw * th)
    for y in range(th):
        sy = min(sh - 1, y * sh // th)
        for x in range(tw):
            sx = min(sw - 1, x * sw // tw)
            out[y * tw + x] = src[sy * sw + sx]
    return out


def jpeg_signature(blob):
    """Empreinte perceptuelle d'un JPEG, sans PIL : dHash + aHash."""
    grid = jpeg_dc_grid(blob)
    plane = grid["plane"]
    gw, gh = grid["gw"], grid["gh"]
    if gw < 9 or gh < 8:
        plane = _grid_grow(plane, gw, gh, max(9, gw), max(8, gh))
        gw, gh = max(9, gw), max(8, gh)
    low, high = min(plane), max(plane)
    span = (high - low) or 1
    norm = [(v - low) * 255 // span for v in plane]

    small = _grid_resize(norm, gw, gh, 9, 8)
    bits = 0
    for y in range(8):
        row = y * 9
        for x in range(8):
            bits = (bits << 1) | (1 if small[row + x] > small[row + x + 1] else 0)

    awe = _grid_resize(norm, gw, gh, 8, 8)
    avg = sum(awe) / len(awe)
    abits = 0
    for value in awe:
        abits = (abits << 1) | (1 if value > avg else 0)

    return {"width": grid["w"], "height": grid["h"], "grid": [gw, gh],
            "components": grid["ncomp"],
            "dhash": "%016x" % (bits & 0xFFFFFFFFFFFFFFFF),
            "ahash": "%016x" % (abits & 0xFFFFFFFFFFFFFFFF)}


JPEG_CACHE = {}


def avatar_dhash(url, timeout=12):
    """dHash d'un avatar distant, cache par URL. Aucune image ecrite sur disque."""
    if not url:
        return {"url": url, "error": "vide"}
    if url in JPEG_CACHE:
        return JPEG_CACHE[url]
    out = {"url": url, "dhash": None, "error": None, "bytes": 0}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "image/*"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            blob = resp.read(900_000)
        out["bytes"] = len(blob)
        sig = jpeg_signature(blob)
        out.update({"dhash": sig["dhash"], "ahash": sig["ahash"],
                    "size": [sig["width"], sig["height"]]})
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:60])
    if len(JPEG_CACHE) > 5000:
        JPEG_CACHE.clear()
    JPEG_CACHE[url] = out
    return out


# --------------------------------------------------------------------------- #
#  Annuaire OmeTV — api.ometv.chat, la couche profil que le lobby cache
# --------------------------------------------------------------------------- #

OMEDIR_BASE = "https://api.ometv.chat/api/v1"
ANON_DEPTH = 150
CITY_INDEX = {}
# table apprise a la main sur l'annuaire : 79 villes francaises. point de depart,
# pas une verite - elle se complete et se reecrit a chaque lecture de profils.
CITY_SEED = json.loads(r"""{
"Agonac": 264453196, "Albi": 264387002, "Amboise": 264408304, "Amiens": 264379604,
"Angers": 264346770, "Angoul\u00eame": 264398418, "Annecy": 264343283, "Antibes": 264342163,
"Antony": 264396870, "Asfeld": 264453528, "Beaupr\u00e9": 264383172, "Beauvais": 264371457,
"Belfort": 264398961, "Bordeaux": 264342218, "Boulogne-Billancourt": 264398721,
"Caen": 264348408, "Cenon": 264383441, "Cergy": 264395730, "Choisy-le-Roi": 264342099,
"Clermont-Ferrand": 264362548, "Corbeil-Essonnes": 264347633, "Crosne": 264455539,
"Cr\u00e9on": 264455501, "Dijon": 264368375, "Estaires": 264358748,
"Fontenay-sous-Bois": 264362935, "Gagny": 264404081, "Gouvieux": 264414565,
"Hendaye": 264409144, "Istres": 264347824, "L'Aigle": 264415410, "Lauterbourg": 264381992,
"Laventie": 264424628, "Le Blanc-Mesnil": 264374995, "Lens": 264345315,
"Les Aix-d'Angillon": 264457810, "Levallois-Perret": 264345202, "Ligny-en-Barrois": 264458009,
"Lille": 264343048, "Lyon": 264571770, "Magnanville": 264458227, "Mantes-la-Jolie": 264348621,
"Marseille": 264342101, "Maule": 264633611, "Maureillas-las-Illas": 264458471,
"Mulhouse": 264341546, "M\u00e2con": 264341727, "Nanterre": 264355040, "Nantes": 264341410,
"Nice": 264571987, "Nogent-sur-Marne": 264402358, "Oyonnax": 264346746, "Paris": 264341084,
"Paris 1er Arrondissement": 264415350, "Pessac": 264401364, "Quimper": 264345017,
"Reims": 264344886, "Rennes": 264343149, "Rez\u00e9": 264402569,
"Romilly-sur-Seine": 264396668, "Roquebrune-sur-Argens": 264424213, "Rouen": 264344581,
"Saint-Denis": 264593909, "Saint-Genest-Lerpt": 264425479, "Saint-Gratien": 264345675,
"Saint-G\u00e9ly-du-Fesc": 264460600, "Saint-Soulan": 264461533, "Saint-Usage": 264613107,
"Saint-\u00c9tienne": 264368137, "Sauz\u00e9-Vaussais": 264461289, "Serris": 264347458,
"Steenwerck": 264461610, "Strasbourg": 264342332, "Suresnes": 264395694, "Toulouse": 264344161,
"Tours": 264341730, "Vichy": 264386726, "Vienne": 264348107, "Walincourt": 264462481
}""")

CITY_PATH = os.path.join(DIRS["cache"], "cities.json")

# L'avatar d'un profil d'annuaire porte l'identifiant interne de l'utilisateur :
#   cdn.ometv.chat/uploads/users/<uuid>/thumb_<horodatage>.jpg
# Le lobby transmet le meme identifiant en base64url 22 caracteres (16 octets).
# C'est la seule jointure exacte entre une session et un profil — pas le visage,
# pas le pseudo : l'identifiant lui-meme.
UUID_PATH = os.path.join(DIRS["cache"], "uuids.json")
UUID_INDEX = {}
UUID_LOCK = threading.Lock()
UUID_MAX = 60_000
DIR_CACHE = {}
DIR_LOCK = threading.Lock()
DIR_PACE = {"last": 0.0, "gap": 1.2, "blocked_until": 0.0, "city_dirty": False}


def cities_load():
    """Recharge la table ville -> cityId apprise aux lancements precedents."""
    try:
        with open(CITY_PATH, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        raw = {}
    if not CITY_INDEX:
        CITY_INDEX.update(CITY_SEED)
    if isinstance(raw, dict):
        for city, cid in raw.items():
            if city and isinstance(cid, int):
                CITY_INDEX[city] = cid
    return len(CITY_INDEX)


def cities_save(force=False):
    """Ecrit la table seulement si elle a bouge."""
    with DIR_LOCK:
        if not force and not DIR_PACE["city_dirty"]:
            return False
        DIR_PACE["city_dirty"] = False
        snapshot = dict(CITY_INDEX)
    try:
        atomic_json(CITY_PATH, snapshot)
        return True
    except Exception:
        return False


cities_load()


def _dir_wait():
    """Un appel toutes les 1,2 s. Cloudflare renvoie 429 sans cela."""
    with DIR_LOCK:
        now = time.time()
        if now < DIR_PACE["blocked_until"]:
            time.sleep(min(6.0, DIR_PACE["blocked_until"] - now))
            now = time.time()
        delta = now - DIR_PACE["last"]
        if delta < DIR_PACE["gap"]:
            time.sleep(DIR_PACE["gap"] - delta)
        DIR_PACE["last"] = time.time()


def _cdp_new_target(port, url="about:blank", timeout=8):
    """Ouvre un onglet via /json/new — PUT obligatoire depuis Chrome 111."""
    endpoint = "http://127.0.0.1:%d/json/new?%s" % (
        port, urllib.parse.quote(url, safe=""))
    req = urllib.request.Request(endpoint, method="PUT")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(200_000))


def _cdp_close_target(port, target_id, timeout=5):
    try:
        urllib.request.urlopen("http://127.0.0.1:%d/json/close/%s"
                               % (port, urllib.parse.quote(target_id)),
                               timeout=timeout).read()
    except Exception:
        pass


def cdp_fetch_json(url, debug_port=None, timeout=30):
    """Lit une URL JSON avec le Chrome du tracker.

    api.ometv.chat est derriere Cloudflare et bloque la signature TLS de Python
    par un 429. Chrome a la vraie signature, le vrai profil et resout le
    challenge tout seul : on lui emprunte son onglet."""
    port = debug_port or getattr(AUTO, "debug_port", 9222)
    try:
        if not AUTO.debug_ready():
            return {"ok": False, "error": "aucun Chrome en debug sur %d" % port}
    except Exception:
        return {"ok": False, "error": "Chrome debug injoignable"}
    try:
        target = _cdp_new_target(port)
    except Exception as exc:
        return {"ok": False, "error": "onglet refuse: %s" % type(exc).__name__}
    tid = target.get("id")
    ws_url = target.get("webSocketDebuggerUrl")
    if not tid or not ws_url:
        return {"ok": False, "error": "onglet sans websocket"}
    ws = None
    try:
        ws = WSClient(ws_url, timeout=8)
        ws.send({"id": 1, "method": "Runtime.enable"})
        ws.send({"id": 2, "method": "Page.enable"})
        ws.send({"id": 3, "method": "Page.navigate", "params": {"url": url}})
        deadline = time.time() + timeout
        started = time.time()
        reloaded = False
        text = ""
        probe = ("(function(){try{var b=document.body;if(!b)return '';"
                 "var t=b.innerText||b.textContent||'';"
                 "if(t.length>1)return t;"
                 "var p=b.querySelector('pre');"
                 "return p?(p.innerText||''):t}catch(e){return ''}})()")
        challenge = ("just a moment", "vérification de sécurité",
                     "verification de securite", "cf-browser-verification",
                     "challenge-platform", "ray id")
        while time.time() < deadline:
            ws.send({"id": 10, "method": "Runtime.evaluate",
                     "params": {"expression": probe, "returnByValue": True,
                                "awaitPromise": False}})
            for _ in range(60):
                msg = ws.read_json()
                if msg.get("id") == 10:
                    result = (msg.get("result") or {}).get("result") or {}
                    text = result.get("value") or ""
                    break
            stripped = text.strip()
            if stripped.startswith("{"):
                try:
                    return {"ok": True, "data": json.loads(stripped), "via": "chrome"}
                except ValueError:
                    pass
            low = stripped.lower()
            if any(marker in low for marker in challenge):
                # Cloudflare sert un challenge JS avant le JSON. Un rechargement
                # apres le premier passage suffit presque toujours a le lever.
                if not reloaded and time.time() - started > 8:
                    ws.send({"id": 20, "method": "Page.reload",
                             "params": {"ignoreCache": True}})
                    reloaded = True
                time.sleep(2.0)
                continue
            time.sleep(0.6)
        return {"ok": False, "error": "pas de JSON apres %ds" % timeout,
                "body": text[:160]}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, str(exc)[:70])}
    finally:
        if ws is not None:
            ws.close()
        if tid:
            _cdp_close_target(port, tid)


def _dir_token():
    """Jeton de session s'il a ete capture en clair, sinon None.

    Sans jeton l'annuaire s'arrete a 150 profils. Si le pair — ou nous — a
    laisse passer un accessToken dans une frame, la profondeur devient la sienne.
    """
    try:
        with PLAIN.lock:
            for name in ("Token", "Hmac"):
                values = PLAIN.keys.get(name) or []
                for value in values:
                    text = str(value)
                    if len(text) >= 16:
                        return text
    except Exception:
        pass
    return None


def dir_get(path, params=None, timeout=15, retries=1, cache=True, browser=True):
    """GET sur l'annuaire. Le serveur exige un UA navigateur et l'origine ome.tv.

    Passe par un cache et un rythme : l'annuaire est derriere Cloudflare et
    punit les rafales par un 429. Et si Python reste bloque, on emprunte le
    Chrome du tracker qui, lui, passe."""
    url = OMEDIR_BASE + path
    if params:
        clean = {k: v for k, v in params.items() if v not in (None, "", [])}
        token = _dir_token()
        if token and path.startswith("/users"):
            clean["token"] = token
        if clean:
            url += "?" + urllib.parse.urlencode(clean, doseq=True)
    if cache:
        hit = DIR_CACHE.get(url)
        if hit and time.time() - hit["at"] < 300:
            return dict(hit["value"], cached=True)
    last = {"ok": False, "status": None, "url": url, "error": "aucune tentative"}
    for attempt in range(retries + 1):
        _dir_wait()
        req = urllib.request.Request(url, headers={
            "User-Agent": UA, "Accept": "application/json",
            "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8",
            "Origin": "https://ome.tv", "Referer": "https://ome.tv/"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                value = {"ok": True, "status": resp.status, "url": url,
                         "data": json.loads(resp.read(2_000_000)), "via": "python"}
                if cache:
                    DIR_CACHE[url] = {"at": time.time(), "value": value}
                return value
        except urllib.error.HTTPError as exc:
            body = exc.read(400).decode("utf-8", "replace")
            last = {"ok": False, "status": exc.code, "url": url,
                    "error": body[:200]}
            if exc.code in (429, 403, 503):
                DIR_PACE["blocked_until"] = time.time() + 3 * (attempt + 1)
                last["rate_limited"] = True
                break
            return last
        except Exception as exc:
            last = {"ok": False, "status": None, "url": url,
                    "error": "%s: %s" % (type(exc).__name__, str(exc)[:80])}
            if attempt < retries:
                time.sleep(1.0 + attempt)
                continue
            return last
    if browser and last.get("rate_limited"):
        emprunt = cdp_fetch_json(url)
        if emprunt.get("ok"):
            value = {"ok": True, "status": 200, "url": url,
                     "data": emprunt["data"], "via": "chrome"}
            if cache:
                DIR_CACHE[url] = {"at": time.time(), "value": value}
            return value
        last["browser_error"] = emprunt.get("error")
        last["error"] = ("annuaire bloque par Cloudflare (429) et Chrome "
                         "n'a pas rendu le JSON — patienter puis relancer")
    return last


AVATAR_UUID_RE = re.compile(
    r"/uploads/users/([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})",
    re.I)


def uuid_from_avatar(url):
    """Extrait l'identifiant interne d'un avatar d'annuaire, en hex 32."""
    if not url:
        return None
    match = AVATAR_UUID_RE.search(str(url))
    if not match:
        return None
    return "".join(match.groups()).lower()


def uuid_from_userid(userid):
    """Le UserId du lobby : 22 caracteres base64url = 16 octets = le meme id.

    Renvoie (hex32, forme). hex32 est la cle de jointure avec UUID_INDEX.
    """
    uid = str(userid or "").strip().strip("{}").replace("-", "")
    if re.fullmatch(r"[0-9a-fA-F]{32}", uid):
        return uid.lower(), "uuid-texte"
    if re.fullmatch(r"[A-Za-z0-9_-]{22}", str(userid or "").strip()):
        raw = str(userid).strip()
        try:
            blob = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        except Exception:
            return None, None
        if len(blob) == 16:
            return blob.hex(), "base64url"
    return None, None


def uuid_index_users(users, persist=True):
    """Range chaque profil sous son identifiant interne. Rend le nombre ajoute."""
    added = 0
    with UUID_LOCK:
        for user in users:
            key = uuid_from_avatar(user.get("croppedAvatar"))
            if not key:
                continue
            if key in UUID_INDEX:
                continue
            UUID_INDEX[key] = {
                "id": user.get("id"), "first": user.get("firstName"),
                "last": user.get("lastName"), "age": user.get("age"),
                "sex": user.get("sex"), "city": user.get("city"),
                "country": user.get("country"), "premium": user.get("premium"),
                "avatar": user.get("croppedAvatar"),
                "profile": user.get("profile_path"),
            }
            added += 1
        if len(UUID_INDEX) > UUID_MAX:
            for key in list(UUID_INDEX)[:len(UUID_INDEX) - UUID_MAX]:
                UUID_INDEX.pop(key, None)
    if added and persist:
        uuid_save()
    return added


def uuid_load():
    try:
        with open(UUID_PATH, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return 0
    if isinstance(raw, dict):
        with UUID_LOCK:
            for key, value in raw.items():
                if isinstance(value, dict) and re.fullmatch(r"[0-9a-f]{32}", key):
                    UUID_INDEX[key] = value
    return len(UUID_INDEX)


def uuid_save():
    try:
        with UUID_LOCK:
            snapshot = dict(UUID_INDEX)
        atomic_json(UUID_PATH, snapshot)
        return True
    except Exception:
        return False


def peer_account(userid):
    """Cherche le profil exact derriere le UserId du pair.

    Deux issues seulement. Soit l'identifiant est deja dans l'index — on rend
    le profil, c'est une identite. Soit il n'y est pas : absent de l'index, pas
    inexistant dans la base. La difference est ecrite dans `status`.
    """
    key, form = uuid_from_userid(userid)
    out = {"userid": userid or None, "uuid": key, "form": form,
           "status": "sans-identifiant", "profile": None, "indexed": len(UUID_INDEX)}
    if not key:
        return out
    with UUID_LOCK:
        hit = UUID_INDEX.get(key)
    if hit:
        out["status"] = "exact"
        out["profile"] = hit
        out["why"] = "le UserId du lobby est l'identifiant du profil d'annuaire"
    else:
        out["status"] = "absent-index"
        out["why"] = ("identifiant non indexe : balaie sa ville, l'index se remplit "
                      "et la correspondance devient exacte")
    return out


uuid_load()


def dir_users(limit=100, offset=0, city_id=None):
    """Une page de l'annuaire.

    Sans jeton, le serveur plafonne offset+limit a 150 (422 au-dela). C'est la
    vraie profondeur anonyme : le filtre ville est donc ce qui rend un balayage
    utile, pas la pagination."""
    limit = max(1, min(150, int(limit)))
    offset = max(0, int(offset))
    if offset + limit > ANON_DEPTH:
        limit = max(0, ANON_DEPTH - offset)
    if limit <= 0:
        return {"ok": False, "status": 422, "url": OMEDIR_BASE + "/users",
                "error": "profondeur anonyme atteinte (%d)" % ANON_DEPTH,
                "depth_exhausted": True}
    res = dir_get("/users", {"limit": limit, "offset": offset, "city_id": city_id})
    if not res["ok"]:
        return res
    users = (res["data"].get("users") or [])
    indexed = uuid_index_users(users)
    with DIR_LOCK:
        for user in users:
            city, cid = user.get("city"), user.get("cityId")
            if city and cid and CITY_INDEX.get(city) != cid:
                CITY_INDEX[city] = cid
                DIR_PACE["city_dirty"] = True
    res["users"] = users
    res["count"] = len(users)
    res["indexed"] = indexed
    if DIR_PACE["city_dirty"]:
        cities_save()
    return res


def dir_user(uid):
    return dir_get("/users/" + urllib.parse.quote(str(uid)))


def dir_photos(uid):
    return dir_get("/users/%s/photos" % urllib.parse.quote(str(uid)))


def index_cities(pages=3, per=50):
    """Apprend la table ville -> cityId en lisant l'annuaire. Bornée."""
    learned = {}
    for page in range(max(0, pages)):
        res = dir_users(limit=per, offset=page * per)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error"), "pages": page,
                    "cities": dict(CITY_INDEX), "learned": learned}
        for user in res.get("users") or []:
            city, cid = user.get("city"), user.get("cityId")
            if city and cid:
                learned[city] = cid
    return {"ok": True, "pages": pages, "total": len(CITY_INDEX),
            "cities": dict(CITY_INDEX), "learned": learned}


def _norm_city(name):
    return re.sub(r"[^a-z]", "", (name or "").lower())


def city_id_cached(name):
    """Ville -> cityId sans toucher au reseau. Pour l'UI, qui ne doit rien attendre."""
    target = _norm_city(name)
    if not target:
        return None
    for city, cid in CITY_INDEX.items():
        if _norm_city(city) == target:
            return cid
    return None


def resolve_city(name, pages=3, per=50):
    """Nom de ville -> cityId. Index d'abord, annuaire ensuite, borne."""
    target = _norm_city(name)
    if not target:
        return None
    for city, cid in CITY_INDEX.items():
        if _norm_city(city) == target:
            return cid
    for page in range(max(0, pages)):
        res = dir_users(limit=per, offset=page * per)
        if not res.get("ok"):
            break
        for city, cid in CITY_INDEX.items():
            if _norm_city(city) == target:
                return cid
    return None


def dir_collect(city=None, cap=150, per=50):
    """Ramasse jusqu'a `cap` profils, filtres par ville quand elle est connue.

    La profondeur anonyme est de 150 : on prend les pages qui tiennent dedans et
    on accepte de s'arreter avant le cap plutot que de manger un 422."""
    city_id = None
    if city:
        city_id = resolve_city(city)
    cap = max(1, min(int(cap), ANON_DEPTH))
    per = max(1, min(int(per), ANON_DEPTH))
    collected, seen, pages = [], set(), 0
    offset = 0
    while len(collected) < cap and offset < ANON_DEPTH and offset + per <= ANON_DEPTH:
        res = dir_users(limit=per, offset=offset, city_id=city_id)
        if not res.get("ok"):
            if res.get("depth_exhausted"):
                break
            return {"ok": False, "error": res.get("error"), "users": collected,
                    "city": city, "city_id": city_id, "status": res.get("status"),
                    "via": res.get("via")}
        batch = res.get("users") or []
        pages += 1
        if not batch:
            break
        for user in batch:
            uid = user.get("id")
            if uid in seen:
                continue
            seen.add(uid)
            collected.append(user)
            if len(collected) >= cap:
                break
        offset += per
    return {"ok": True, "users": collected[:cap], "city": city, "city_id": city_id,
            "pages": pages, "scanned": len(seen), "depth": ANON_DEPTH}


def directory_search(name=None, city=None, cap=150, per=50, limit=40):
    """Recherche par prenom + ville dans l'annuaire public.

    L'API n'expose pas de filtre texte : on page la ville et on filtre en local.
    Sans cityId valide le filtre est ignore et on balaie l'annuaire general."""
    target = _norm_city(name)
    bundle = dir_collect(city=city, cap=cap, per=per)
    if not bundle.get("ok"):
        return {"ok": False, "error": bundle.get("error"), "matches": [],
                "scanned": 0, "city": city, "city_id": bundle.get("city_id")}
    matches = []
    for user in bundle.get("users") or []:
        if target:
            hay = _norm_city(user.get("firstName", "")) + _norm_city(user.get("lastName", ""))
            if target not in hay:
                continue
        matches.append({
            "id": user.get("id"), "first": user.get("firstName"),
            "last": user.get("lastName"), "sex": user.get("sex"),
            "age": user.get("age"), "city": user.get("city"),
            "country": user.get("country"), "premium": user.get("premium"),
            "photos": user.get("imageCount"), "avatar": user.get("croppedAvatar"),
            "profile_path": user.get("profilePath") or user.get("profile_path"),
            "url": "https://api.ometv.chat/api/v1/users/%s" % user.get("id"),
        })
        if len(matches) >= limit:
            break
    return {"ok": True, "matches": matches, "scanned": bundle.get("scanned"),
            "city": city, "city_id": bundle.get("city_id"), "pages": bundle.get("pages"),
            "name": name}


def face_scan(target_dhash, city=None, cap=150, per=50, threshold=14, workers=6, limit=25):
    """Cherche un visage dans l'annuaire OmeTV par empreinte perceptuelle.

    Le filtre ville vient de l'IP du pair : c'est ce qui rend le balayage
    supportable. Chaque avatar est decode en DC et hache ; on garde les
    distances de Hamming sous le seuil. Un resultat n'est PAS une identite —
    c'est une correspondance visuelle a ouvrir."""
    if not target_dhash:
        return {"ok": False, "error": "aucune empreinte de visage", "matches": []}
    try:
        target_bits = int(target_dhash, 16)
    except (TypeError, ValueError):
        return {"ok": False, "error": "empreinte invalide", "matches": []}

    bundle = dir_collect(city=city, cap=cap, per=per)
    if not bundle.get("ok"):
        return {"ok": False, "error": bundle.get("error"), "matches": [],
                "scanned": 0, "city": city, "city_id": bundle.get("city_id")}

    pool = [u for u in bundle.get("users") or [] if u.get("croppedAvatar")]
    results, checked, errors = [], 0, 0
    queue = list(pool)
    queue_lock = threading.Lock()

    def worker():
        nonlocal checked, errors
        while True:
            with queue_lock:
                if not queue:
                    return
                user = queue.pop()
            sig = avatar_dhash(user.get("croppedAvatar"))
            with queue_lock:
                checked += 1
                if not sig.get("dhash"):
                    errors += 1
                    continue
                try:
                    distance = bin(target_bits ^ int(sig["dhash"], 16)).count("1")
                except (TypeError, ValueError):
                    errors += 1
                    continue
                if distance <= threshold:
                    results.append({
                        "distance": distance,
                        "confidence": ("forte" if distance <= 6 else
                                       "moyenne" if distance <= 10 else "faible"),
                        "id": user.get("id"), "first": user.get("firstName"),
                        "last": user.get("lastName"), "age": user.get("age"),
                        "sex": user.get("sex"), "city": user.get("city"),
                        "country": user.get("country"), "premium": user.get("premium"),
                        "photos": user.get("imageCount"),
                        "avatar": user.get("croppedAvatar"),
                        "profile_path": user.get("profilePath") or user.get("profile_path"),
                        "url": "https://api.ometv.chat/api/v1/users/%s/photos" % user.get("id"),
                        "dhash": sig["dhash"],
                    })

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, workers))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)

    results.sort(key=lambda r: r["distance"])
    return {"ok": True, "matches": results[:limit], "scanned": bundle.get("scanned"),
            "compared": checked, "failed": errors, "city": city,
            "city_id": bundle.get("city_id"), "threshold": threshold,
            "target": target_dhash}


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

    def new_peer(self):
        """Le pair a change : on jette ce qui lui appartenait, on garde le notre.

        Sans ca, le UserId de l'ancien resterait dans le snapshot et la fiche
        du nouveau demarrerait avec l'identite du precedent.
        """
        with self.lock:
            self.frames = []
            self.keys = {}
            self.peer = {}
            self.provider = {}
            self.seen.clear()
            self.own.setdefault("UserId", None)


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


CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_cgnat(ip):
    """100.64/10 : espace partage des operateurs. Signature du 4G/5G."""
    try:
        return ipaddress.ip_address(ip) in CGNAT_NET
    except ValueError:
        return False


ACCESS_KINDS = {
    "lan": "reseau local derriere une box",
    "cellular": "cellulaire",
    "vpn": "VPN / proxy",
    "datacenter": "datacenter / hebergement",
    "direct": "acces direct sans LAN visible",
    "unknown": "inconnu",
}


def access_block(session, connections):
    """Comment son appareil entre sur le reseau - pas avec quel compte.

    Trois couches, trois preuves : les candidats ICE disent s'il y a un LAN
    derriere lui, la geoloc IP dit si c'est un operateur mobile, un hebergeur
    ou un proxy, et la paire selectionnee dit si le chemin est direct ou
    relaye. Ce que ca ne peut pas dire : Wi-Fi contre Ethernet - le pair ne
    transmet jamais le type de son interface.
    """
    peer = session.get("peer") or {}
    remote = peer.get("remote") or {}
    cands = [c for c in (session.get("candidates") or [])
             if isinstance(c, dict) and str(c.get("origin") or "").startswith("remote")]

    counts = {"host": 0, "srflx": 0, "relay": 0, "prflx": 0, "other": 0}
    lan_seen, wan_host, relay_seen = [], [], []
    for c in cands:
        ctype = (c.get("type") or "").lower()
        if ctype in counts:
            counts[ctype] += 1
        elif ctype and ctype != "connection":
            counts["other"] += 1
        scope = c.get("scope")
        if ctype == "host":
            if scope in ("lan", "mdns"):
                lan_seen.append(c.get("address"))
            elif scope == "wan":
                wan_host.append(c.get("address"))
        elif ctype == "relay" and c.get("address"):
            relay_seen.append(c.get("address"))

    conn = (connections or [{}])[0]
    mobile = conn.get("mobile")
    proxy = conn.get("proxy")
    hosting = conn.get("hosting")
    isp = conn.get("isp") or conn.get("org") or ""
    carrier = conn.get("as_holder") or conn.get("as") or isp
    public_ip = conn.get("ip")
    cgnat = bool(public_ip and is_cgnat(public_ip))

    selected_type = (remote.get("candidate_type") or "").lower() or None
    selected = {"type": selected_type, "protocol": remote.get("protocol"),
                "port": remote.get("port"), "relay": remote.get("relay"),
                "relay_protocol": remote.get("relay_protocol")}

    evidence = []
    if lan_seen:
        evidence.append("candidat host LAN annonce par sa machine (%s)"
                        % ", ".join(str(x) for x in lan_seen[:2]))
    elif counts["host"] == 0 and cands:
        evidence.append("aucun candidat host : pas de reseau local expose")
    if counts["srflx"]:
        evidence.append("%d candidat(s) srflx : NAT traverse" % counts["srflx"])
    if wan_host:
        evidence.append("host candidate sur IP publique (%s) : machine directement "
                        "sur Internet ou IPv6" % ", ".join(str(x) for x in wan_host[:2]))
    if cgnat:
        evidence.append("adresse srflx dans 100.64/10 : CGNAT operateur")
    if selected_type == "relay" or relay_seen:
        relay = selected.get("relay") or (relay_seen[0] if relay_seen else None)
        evidence.append("chemin relaye par TURN%s : NAT strict ou reseau mobile"
                        % ((" (%s)" % relay) if relay else ""))
    if mobile is True:
        evidence.append("base geo : adresse mobile (%s)" % (carrier or "operateur non nomme"))
    elif mobile is False:
        evidence.append("base geo : adresse non mobile")
    if proxy is True:
        evidence.append("base geo : proxy / VPN declare")
    if hosting is True:
        evidence.append("base geo : bloc heberge (datacenter, VPS)")
    if carrier:
        evidence.append("reseau de sortie : %s" % carrier)
    if selected_type:
        evidence.append("paire active : %s%s%s" % (
            selected_type,
            " / " + selected["protocol"] if selected.get("protocol") else "",
            " port %s" % selected["port"] if selected.get("port") else ""))

    if hosting:
        kind, conf = "datacenter", "fiable"
    elif proxy:
        kind, conf = "vpn", "fiable"
    elif mobile:
        kind, conf = "cellular", "probable"
    elif lan_seen or wan_host:
        kind, conf = "lan", "probable"
    elif counts["srflx"] or counts["relay"]:
        kind, conf = "direct", "faible"
    else:
        kind, conf = "unknown", "inconnue"

    label = ACCESS_KINDS[kind]
    if kind == "cellular" and lan_seen:
        label += " avec partage de connexion (hotspot ou box 4G)"
    elif kind == "lan":
        label += " - Wi-Fi ou Ethernet"

    return {
        "kind": kind, "label": label, "confidence": conf,
        "selected": selected, "candidates": counts,
        "lan": lan_seen[0] if lan_seen else None,
        "lan_all": lan_seen[:4], "public_ip": public_ip,
        "carrier": carrier or None, "isp": isp or None,
        "cgnat": cgnat, "mobile": mobile, "proxy": proxy, "hosting": hosting,
        "relay_used": bool(selected_type == "relay" or relay_seen),
        "evidence": evidence[:8],
        "note": ("Wi-Fi et Ethernet ne se distinguent pas : le type d'interface "
                 "ne quitte jamais l'appareil du pair."),
    }


BOX_BRANDS = (
    ("livebox", "Livebox (Orange)"),
    ("orange", "Livebox (Orange)"),
    ("freebox", "Freebox (Free)"),
    ("free", "Freebox (Free)"),
    ("numericable", "LaBox (Numericable/SFR)"),
    ("sfr", "Box SFR"),
    ("bouygues", "Bbox (Bouygues)"),
    ("bbox", "Bbox (Bouygues)"),
    ("sky", "Sky Hub"),
    ("virgin", "Virgin Media Hub"),
    ("xfinity", "Xfinity Gateway"),
    ("comcast", "Xfinity Gateway"),
    ("vodafone", "Vodafone Station"),
    ("telekom", "Telekom Speedport"),
    ("movistar", "Movistar Router"),
    ("proximus", "Proximus B-box"),
    ("ziggo", "Ziggo Connect Box"),
    ("kpn", "KPN Box"),
    ("telenet", "Telenet Wi-Free box"),
)


def guess_box(*texts):
    """Marque de box deduite du FAI ou du PTR. Une deduction, pas une lecture."""
    blob = " ".join(str(t or "").lower() for t in texts)
    for needle, brand in BOX_BRANDS:
        if needle in blob:
            return brand
    return None


def device_block(session, connections, account=None):
    """Appareil, box, identite : ce que la connexion porte vraiment.

    Trois niveaux de preuve, jamais melanges :
    - IP LAN de l'appareil : candidate host, ou raddr d'un srflx (sa machine
      vue par son propre STUN) ;
    - IP publique : le srflx, c'est-a-dire la sortie de sa box ;
    - le reste (passerelle, marque de box) : deduit du sous-reseau et du FAI.
    L'email n'est transmis par aucune trame : il est ecrit "non transmis",
    pas devine."""
    peer = session.get("peer") or {}
    remote = peer.get("remote") or {}
    cands = [c for c in (session.get("candidates") or [])
             if isinstance(c, dict) and str(c.get("origin") or "").startswith("remote")]

    lan_ips, v6, ports = [], [], set()
    mdns = None
    for c in cands:
        addr = c.get("address") or ""
        if c.get("type") == "host":
            if c.get("scope") == "lan":
                lan_ips.append(addr)
            elif c.get("scope") == "mdns":
                mdns = mdns or addr
        if ":" in addr and valid_ip(addr.split("%")[0]):
            v6.append(addr)
        if c.get("port"):
            ports.add(int(c["port"]))
    if not lan_ips:
        # le srflx porte parfois l'adresse locale que le STUN du pair a vue
        for c in cands:
            if c.get("type") == "srflx":
                ra = c.get("related_address")
                if ra and valid_ip(ra) and is_private_ip(ra):
                    lan_ips.append(ra)

    device_ip = lan_ips[0] if lan_ips else None
    gateway = None
    if device_ip:
        try:
            net = ipaddress.ip_network(device_ip + "/24", strict=False)
            candidate = str(net.network_address + 1)
            if candidate != device_ip:
                gateway = [candidate]
        except ValueError:
            pass

    conn = (connections or [{}])[0]
    public_ip = conn.get("ip")
    rdns = conn.get("rdns")
    isp = conn.get("isp") or conn.get("org")
    carrier = conn.get("as_holder") or conn.get("as") or isp
    brand = guess_box(isp, conn.get("org"), rdns, carrier)
    residential = None
    if rdns:
        low = str(rdns).lower()
        if any(k in low for k in ("abo.", "dynamic", "pool", "client", "dhcp", "adsl", "ftth")):
            residential = "ligne residentielle probable (PTR dynamique)"

    identity = {}
    if isinstance(account, dict) and account.get("status") == "exact":
        prof = account.get("profile") or {}
        identity = {"first": prof.get("first"), "last": prof.get("last"),
                    "age": prof.get("age"), "gender": prof.get("gender"),
                    "city": prof.get("city"), "country": prof.get("country"),
                    "profile": prof.get("url") or prof.get("profile_path"),
                    "source": "profil d'annuaire joint par UserId"}

    evidence = []
    if device_ip:
        evidence.append("IP LAN de son appareil : %s (candidate host)" % device_ip)
    elif mdns:
        evidence.append("IP LAN masquee par Chrome : %s (mDNS)" % mdns)
    else:
        evidence.append("IP LAN non transmise : aucun host candidate")
    if public_ip:
        evidence.append("IP publique de sa box : %s" % public_ip)
    if rdns:
        evidence.append("PTR de la sortie : %s%s"
                        % (rdns, (" - %s" % residential) if residential else ""))
    if carrier:
        evidence.append("operateur : %s" % carrier)
    if brand:
        evidence.append("box probable : %s (deduit du FAI/PTR)" % brand)
    if gateway:
        evidence.append("passerelle probable : %s (sous-reseau /24 de son IP LAN)" % gateway[0])
    if v6:
        evidence.append("IPv6 annoncee : %s" % ", ".join(v6[:2]))

    summary_bits = [device_ip or mdns or "appareil inconnu", brand or carrier or "box inconnue",
                    public_ip or "IP publique inconnue"]
    return {
        "device_ip": device_ip,
        "device_ip_all": lan_ips[:4],
        "mdns": mdns,
        "ipv6": v6[:4],
        "ports": sorted(ports)[:8],
        "gateway_guess": gateway,
        "public_ip": public_ip,
        "ptr": rdns,
        "residential": residential,
        "isp": isp,
        "carrier": carrier,
        "box_brand": brand,
        "mobile": conn.get("mobile"),
        "identity": identity,
        "email": {"value": None, "status": "non transmis",
                  "note": ("aucune trame OmeTV ne porte l'email ; le profil "
                           "d'annuaire joint donne nom et ville, jamais la boite mail")},
        "summary": " - ".join(summary_bits),
        "evidence": evidence[:8],
        "note": ("SSID Wi-Fi, modele de box et email ne quittent jamais son "
                 "appareil : ils sont ecrits non transmis, pas devines."),
    }


def build_dossier(sid, session, all_sessions):
    """La fiche de la personne en face, et rien d'autre.

    Tout ce qui n'identifie pas la personne est laisse de cote : pas d'endpoint,
    pas de stats de lien, pas de bruit navigateur. Ce qui reste est ce qui la
    decrit, avec pour chaque champ la source et le niveau de certitude."""
    peer = session.get("peer") or {}
    ips = [ip for ip in (peer.get("peer_ips") or session.get("peer_ips") or [])
           if ip and not is_private_ip(ip)]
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

    # comment son appareil entre sur le reseau : LAN, mobile, VPN, datacenter
    dossier["access"] = access_block(session, dossier["connections"])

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
        "email_personnel": "impossible par le reseau - voir chaine visage",
        "compte": "non resolu - pas encore de UserId pair",
        "acces_reseau": "%s - %s" % (dossier["access"]["label"],
                                     dossier["access"]["confidence"]),
    }

    # moyen de connexion : frames en clair, declaration manuelle, annuaire
    plain_snapshot = PLAIN.snapshot()
    if plain_snapshot.get("peer"):
        for label, value in plain_snapshot["peer"].items():
            if label.startswith("_"):
                continue
            if label == "UserId" and not session.get("peer_userid"):
                session["peer_userid"] = value
    session["peer_userid"] = session.get("peer_userid") or plain_snapshot["peer"].get("UserId")
    dossier["login"] = login_block(session, plain_snapshot)
    dossier["email_report"] = session.get("email_report")
    dossier["email"] = session.get("email")

    # le compte, par jointure d'identifiant : UserId du lobby -> profil d'annuaire
    fresh_account = peer_account(session.get("peer_userid"))
    previous = session.get("account") or {}
    if previous.get("status") == "exact" and fresh_account.get("status") != "exact":
        # le profil resolu reste valable meme si l'index a tourne depuis
        fresh_account = previous
    elif previous.get("scan"):
        fresh_account["scan"] = previous["scan"]
    dossier["account"] = fresh_account

    # appareil, box, identite : ce que la connexion porte, preuve par preuve
    dossier["device"] = device_block(session, dossier["connections"], fresh_account)
    dossier["confidence"]["appareil"] = dossier["device"]["summary"]

    # annuaire OmeTV : la couche profil publique, et la chasse au visage
    dossier["directory"] = {
        "base": OMEDIR_BASE,
        "depth": ANON_DEPTH,
        "cities_known": len(CITY_INDEX),
        "uuids_indexed": len(UUID_INDEX),
        "city_id": city_id_cached(dossier["connections"][0].get("city"))
        if dossier["connections"] else None,
        "hunt": session.get("face_hunt"),
        "hunt_pending": bool(session.get("face_hunt_pending")),
        "hunt_error": session.get("face_hunt_error"),
    }

    # ce que la couche compte apporte au niveau de certitude
    login = dossier["login"] or {}
    account = dossier["account"] or {}
    if account.get("status") == "exact":
        prof = account.get("profile") or {}
        dossier["confidence"]["compte"] = "certaine — profil %s (%s %s, %s)" % (
            prof.get("id"), prof.get("first") or "", prof.get("last") or "",
            prof.get("city") or "ville inconnue")
        # Le UserId n'est pas du bruit : c'est la cle du profil. Quand la
        # jointure est faite, l'analyse de forme doit le dire au lieu de
        # conclure "purement aleatoire".
        analysis = login.get("userid_analysis") or {}
        if analysis and analysis.get("note"):
            analysis["note"] = ("cet identifiant est celui du profil d'annuaire "
                                "#%s — la jointure est exacte" % prof.get("id"))
        if not login.get("declared") and not login.get("detected_providers"):
            login["active_provider"] = "account"
            login["active_label"] = "Compte enregistre #%s" % prof.get("id")
            login["evidence"] = ("UserId du lobby = identifiant du profil ; le provider "
                                 "de connexion lui-meme n'est pas transmis")
            if prof.get("profile"):
                # les pivots "invite" ne tiennent plus : le compte est trouve
                login["pivots"] = [{"name": "profil OmeTV",
                                    "url": "https://ome.tv" + prof["profile"],
                                    "note": "fiche publique, jointure exacte"}]
    elif account.get("userid"):
        dossier["confidence"]["compte"] = (
            "identifiant du pair connu (%s) — profil pas encore indexe, "
            "lance la resolution" % account.get("userid"))
    elif login.get("declared"):
        dossier["confidence"]["compte"] = "moyen de connexion declare : %s" % login.get(
            "active_label")
    elif login.get("detected_providers"):
        dossier["confidence"]["compte"] = "provider vu dans les frames en clair"
    if session.get("peer_userid"):
        analysis = login.get("userid_analysis") or {}
        if analysis.get("kind") == "uuid" and analysis.get("version") == 1:
            dossier["confidence"]["compte"] = "UUID v1 — horodatage et MAC lisibles"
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
        # page d'onglet -> session courante. Un skip remplace cette valeur et
        # ferme la precedente : plus de fiche fantome de l'ancien pair.
        self.pages = {}
        # ancien identifiant de PC -> nouvelle session, quand un skip reutilise
        # le meme RTCPeerConnection.
        self.alias = {}
        self.path = os.path.join(DIRS["sessions"], "state.json")
        self._load()

    def _load(self):
        data = load_json(self.path, {})
        self.sessions = data.get("sessions", {})
        self.frames = data.get("frames", [])
        self.audio = data.get("audio", [])
        self.notes = data.get("notes", [])
        self.pages = data.get("pages", {}) or {}
        # au redemarrage, une session "vivante" sans page connue reste vivante :
        # on ne ferme que ce qui a ete ferme explicitement.
        for sid, page in list(self.pages.items()):
            if sid not in self.sessions:
                self.pages.pop(sid, None)

    def save(self):
        with self.lock:
            atomic_json(self.path, {
                "sessions": self.sessions, "frames": self.frames,
                "audio": self.audio, "notes": self.notes,
                "pages": self.pages, "saved": now_iso(),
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

    # -- cycle de vie : un skip ferme l'ancien pair -----------------------
    def current_sid(self, sid):
        """Traduit un identifiant de PC en session courante (alias de skip)."""
        with self.lock:
            seen = 0
            while sid in self.alias and seen < 8:
                sid = self.alias[sid]
                seen += 1
            return sid

    def cancelled(self, sid):
        """Le travail de fond doit-il s'arreter pour cette session ?"""
        with self.lock:
            session = self.sessions.get(sid)
            if not session:
                return True
            return bool(session.get("cancelled") or session.get("closed_at"))

    def close_session(self, sid, reason="skip"):
        with self.lock:
            session = self.sessions.get(sid)
            if not session or session.get("closed_at"):
                return False
            session["closed_at"] = now_iso()
            session["closed_reason"] = reason
            session["cancelled"] = True
            session["closed"] = True
            for page, current in list(self.pages.items()):
                if current == sid:
                    self.pages.pop(page, None)
            return True

    def activate(self, sid, page=None):
        """Fait de `sid` la session courante de l'onglet, ferme la precedente.

        C'est le point unique qui traduit "il a skip" : des qu'une session
        differente arrive pour la meme page, l'ancienne est fermee et son
        travail de fond est annule.
        """
        with self.lock:
            existing = self.sessions.get(sid)
            if existing and existing.get("closed_at"):
                # trame tardive d'un pair deja skippe : on l'archive, on ne
                # remet pas sa fiche au premier plan.
                return existing
            if page:
                previous = self.pages.get(page)
                if previous and previous != sid:
                    if self.close_session(previous, "skip"):
                        PLAIN.new_peer()
                self.pages[page] = sid
            session = self.touch(sid)
            session.pop("closed_at", None)
            session.pop("closed_reason", None)
            session["closed"] = False
            session["cancelled"] = False
            return session

    def _rotate_on_new_peer(self, sid, page, signature):
        """Meme PC, autre pair : nouvelle session, l'ancienne fermee."""
        with self.lock:
            base = sid.split("~")[0][:48]
            count = 1
            for known in self.sessions:
                if known.startswith(base + "~"):
                    tail = known[len(base) + 1:]
                    if tail.isdigit():
                        count = max(count, int(tail))
            count += 1
            new_sid = "%s~%d" % (base, count)
            self.close_session(sid, "skip")
            PLAIN.new_peer()
            if page:
                self.pages[page] = new_sid
            session = self.touch(new_sid)
            session["sig_key"] = signature
            session["replaces"] = sid
            return new_sid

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
            ip = cand.get("ip")
            # Une IP LAN n'est pas une sortie publique : elle vit dans les
            # candidats (bloc appareil), pas dans la liste des IP du pair.
            if ip and ip not in bucket and not (remote and is_private_ip(ip)):
                ours = set(session["local_ips"]) | {GEO.self_ip}
                if remote and ip in ours:
                    return True
                bucket.append(ip)
                if remote:
                    INTEL.ensure(ip)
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
            if self.cancelled(sid):
                return
            session = self.touch(sid)
            session["identity_report"] = report
            session.pop("identity_report_pending", None)
            self.save()

    # -- moyen de connexion ------------------------------------------------
    def set_provider(self, sid, provider=None, name=None, email=None, username=None):
        """Declare le moyen de connexion du pair et ouvre les pivots.

        Rien n'est devine : `provider` vient soit d'une frame en clair, soit de
        la main de killywilly apres reverse image. La fonction ne fait que
        deriver les portes correspondantes."""
        sid = str(sid or "default")[:64]
        provider = (provider or "").strip().lower() or None
        if provider and provider not in PROVIDERS:
            return {"ok": False, "error": "provider inconnu", "connus": sorted(PROVIDERS)}
        declaration = None
        if provider:
            declaration = {"provider": provider,
                           "label": PROVIDERS[provider]["label"],
                           "name": (name or "").strip() or None,
                           "email": (email or "").strip().lower() or None,
                           "username": (username or "").strip().lstrip("@") or None,
                           "source": "saisie",
                           "ts": now_iso()}
        with self.lock:
            session = self.touch(sid)
            if declaration:
                session["provider"] = declaration
            else:
                session.pop("provider", None)
            if declaration and declaration.get("username"):
                session["pseudo"] = declaration["username"]
            self.save()
        blocking = declaration or {}
        pivots = provider_pivots(blocking.get("provider"),
                                 name=blocking.get("name"),
                                 email=blocking.get("email"),
                                 username=blocking.get("username"))
        return {"ok": True, "session": sid, "provider": declaration, "pivots": pivots}

    def set_email(self, sid, email):
        """Lance la chaine mail en fond : Gravatar, SMTP, EmailRep."""
        sid = str(sid or "default")[:64]
        email = (email or "").strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", email):
            return {"ok": False, "error": "email invalide"}
        with self.lock:
            session = self.touch(sid)
            session["email"] = email
            session["email_pending"] = True
            self.save()
        threading.Thread(target=self._resolve_email, args=(sid, email), daemon=True).start()
        return {"ok": True, "session": sid, "email": email, "pending": True}

    def _resolve_email(self, sid, email):
        try:
            chain = email_chain(email)
        except Exception as exc:
            chain = {"error": "%s: %s" % (type(exc).__name__, exc), "email": email}
        with self.lock:
            if self.cancelled(sid):
                return
            session = self.touch(sid)
            session["email_report"] = chain
            session.pop("email_pending", None)
            self.save()

    def find_account(self, sid, city=None, cap=150):
        """Remplit l'index d'identifiants avec sa ville, puis re-resout le compte.

        La jointure est l'identifiant, pas le visage : si le UserId du pair est
        dans l'index apres le balayage, le profil est le sien, sans ambiguite.
        """
        sid = str(sid or "default")[:64]
        with self.lock:
            session = self.touch(sid)
            dossier = build_dossier(sid, session, self.sessions)
            userid = dossier.get("login", {}).get("peer_userid")
        wanted = city
        if not wanted:
            conns = dossier.get("connections") or []
            wanted = conns[0].get("city") if conns else None
        before = len(UUID_INDEX)
        scan = dir_collect(city=wanted, cap=min(int(cap or 150), ANON_DEPTH))
        after = len(UUID_INDEX)
        account = peer_account(userid)
        account["scan"] = {"city": wanted, "ok": scan.get("ok"),
                           "scanned": scan.get("scanned"),
                           "error": scan.get("error"),
                           "indexed_before": before, "indexed_after": after}
        with self.lock:
            if self.cancelled(sid):
                # l'ancien pair a ete skippe pendant le balayage : resultat perime
                return {"ok": False, "error": "session fermee (skip)", "status": "skip"}
            session["account"] = account
            self.save()
        return account

    def start_face_hunt(self, sid, city=None, cap=400, threshold=14):
        """Cherche le visage du pair dans l'annuaire public, en fond."""
        sid = str(sid or "default")[:64]
        with self.lock:
            session = self.touch(sid)
            dossier = build_dossier(sid, session, self.sessions)
            target = dossier.get("dhash")
            if not target:
                session["face_hunt_error"] = ("aucune frame nette a comparer — "
                                              "la capture doit tourner pendant le match")
                self.save()
                return {"ok": False,
                        "error": session["face_hunt_error"]}
            if session.get("face_hunt_pending"):
                return {"ok": False, "error": "recherche deja en cours"}
            session["face_hunt_pending"] = True
            session.pop("face_hunt_error", None)
            self.save()
        threading.Thread(target=self._face_hunt_worker,
                         args=(sid, target, city, cap, threshold), daemon=True).start()
        return {"ok": True, "session": sid, "dhash": target, "city": city,
                "cap": cap, "pending": True}

    def _face_hunt_worker(self, sid, target, city, cap, threshold):
        try:
            result = face_scan(target, city=city, cap=cap, threshold=threshold)
        except Exception as exc:
            result = {"ok": False, "matches": [], "scanned": 0,
                      "error": "%s: %s" % (type(exc).__name__, exc)}
        with self.lock:
            if self.cancelled(sid):
                return
            session = self.touch(sid)
            session["face_hunt"] = result
            session.pop("face_hunt_pending", None)
            if not result.get("ok"):
                session["face_hunt_error"] = result.get("error") or "balayage echoue"
            else:
                session.pop("face_hunt_error", None)
            self.save()

    def add(self, payload):
        ptype = payload.get("type")
        data = payload.get("data") or {}
        page = payload.get("page") or None
        raw_sid = str(data.get("id") or payload.get("id") or "default")[:64]
        with self.lock:
            sid = self.current_sid(raw_sid)
            if page and ptype in ("pc", "sdp"):
                # une nouvelle session pour cet onglet = l'ancien pair a skippe
                self.activate(sid, page)
                sid = self.current_sid(raw_sid)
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
                sdp = data.get("sdp") or ""
                origin = data.get("origin", "remote")
                remote = origin.startswith("remote")
                if remote:
                    sig = sdp_signature(sdp)
                    session = self.touch(sid)
                    if sig and not session.get("sig_key"):
                        session["sig_key"] = sig
                    elif sig and sig != session["sig_key"]:
                        # meme PC, autre empreinte DTLS/ufrag : c'est quelqu'un d'autre
                        sid = self._rotate_on_new_peer(sid, page, sig)
                        self.alias[raw_sid] = sid
                        session = self.touch(sid)
                parsed = parse_sdp(sdp, origin)
                for cand in parsed:
                    self.add_candidate(sid, cand)
                session = self.touch(sid)
                session["sdp"].append({"kind": data.get("kind"), "ts": now_iso(),
                                       "preview": sdp[:4000]})
                if remote:
                    self._peer_signaling(session, sdp)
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
        sid = self.current_sid(str(sid or "default")[:64])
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
            if self.cancelled(sid):
                return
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
        sid = self.current_sid(str(sid or "default")[:64])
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
            "counts": {"sessions": len([s for s in sessions.values()
                                        if not s.get("closed_at")]),
                       "archived": len([s for s in sessions.values()
                                        if s.get("closed_at")]),
                       "frames": len(self.frames),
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
                 "<div class=k>sessions archivees (skip)</div><div>%d</div>" % snap["counts"].get("archived", 0),
                 "<div class=k>frames</div><div>%d</div>" % snap["counts"]["frames"],
                 "</div>"]
        def _has_file(session):
            d = session.get("dossier") or {}
            login = d.get("login") or {}
            ident = d.get("identity") or {}
            account = d.get("account") or {}
            return bool(d.get("connections") or d.get("frames") or login.get("declared")
                        or login.get("detected_providers") or login.get("peer_userid")
                        or ident.get("first") or ident.get("last") or ident.get("pseudo")
                        or account.get("userid")
                        or (d.get("directory") or {}).get("hunt"))

        dossiers = [(sid, s.get("dossier") or {}) for sid, s in snap["sessions"].items()
                    if _has_file(s)]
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
            srow = snap["sessions"].get(sid) or {}
            if srow.get("closed_at"):
                head.append(("statut", "ferme (skip) le %s" % str(srow.get("closed_at"))[11:19]))
            parts.append("<div class=grid>")
            for key, val in head:
                if val not in (None, "", "None"):
                    parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
            parts.append("</div>")

            # appareil, box, identite : ce que la connexion porte
            dev = d.get("device") or {}
            if dev.get("summary"):
                parts.append("<h3>appareil et box</h3><div class=grid>")
                did = dev.get("identity") or {}
                rows = [("IP de l'appareil", dev.get("device_ip")),
                        ("mDNS", dev.get("mdns")),
                        ("IPv6", ", ".join(dev.get("ipv6") or []) or None),
                        ("ports", ", ".join(str(p) for p in (dev.get("ports") or []))),
                        ("IP publique (box)", dev.get("public_ip")),
                        ("passerelle probable", (dev.get("gateway_guess") or [None])[0]),
                        ("box probable", dev.get("box_brand")),
                        ("operateur", dev.get("carrier")),
                        ("PTR", dev.get("ptr")),
                        ("ligne", dev.get("residential")),
                        ("nom (annuaire)", ("%s %s" % (did.get("first") or "",
                                                       did.get("last") or "")).strip()),
                        ("age / ville", ("%s / %s" % (did.get("age") or "?",
                                                      did.get("city") or "?")) if did else None),
                        ("email", "non transmis par OmeTV")]
                for key, val in rows:
                    if val not in (None, "", "None"):
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                parts.append("</div>")
                if dev.get("evidence"):
                    parts.append("<ul>%s</ul>" % "".join(
                        "<li>%s</li>" % html_esc(e) for e in dev["evidence"]))
                if dev.get("note"):
                    parts.append("<div class=k>%s</div>" % html_esc(dev["note"]))

            # acces reseau : le transport de son cote, pas son compte
            acc = d.get("access") or {}
            if acc.get("label"):
                parts.append("<h3>acces reseau du pair</h3><div class=grid>")
                sent = acc.get("selected") or {}
                cands = acc.get("candidates") or {}
                rows = [("type", acc.get("label")),
                        ("confiance", acc.get("confidence")),
                        ("paire active", "%s%s%s" % (
                            sent.get("type") or "n/a",
                            " / " + str(sent.get("protocol")) if sent.get("protocol") else "",
                            " port %s" % sent.get("port") if sent.get("port") else "")),
                        ("candidats", "host %s, srflx %s, relay %s, prflx %s" % (
                            cands.get("host", 0), cands.get("srflx", 0),
                            cands.get("relay", 0), cands.get("prflx", 0))),
                        ("LAN annonce", acc.get("lan") or "aucun"),
                        ("sortie publique", acc.get("public_ip")),
                        ("reseau", acc.get("carrier")),
                        ("mobile", "oui" if acc.get("mobile") is True else
                                   "non" if acc.get("mobile") is False else None),
                        ("CGNAT", "oui" if acc.get("cgnat") else None),
                        ("VPN / datacenter", "oui" if (acc.get("proxy") or acc.get("hosting"))
                         else None),
                        ("relais TURN", "oui" if acc.get("relay_used") else "non")]
                for key, val in rows:
                    if val not in (None, "", "None"):
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                parts.append("</div>")
                if acc.get("evidence"):
                    parts.append("<ul>%s</ul>" % "".join(
                        "<li>%s</li>" % html_esc(e) for e in acc["evidence"]))
                if acc.get("note"):
                    parts.append("<div class=k>%s</div>" % html_esc(acc["note"]))

            # moyen de connexion - la question centrale : comment il entre
            login = d.get("login") or {}
            if login.get("declared") or login.get("detected_providers") or login.get("peer_userid"):
                parts.append("<h3>moyen de connexion</h3><div class=grid>")
                for key, val in (("compte actif", login.get("active_label")),
                                 ("preuve", login.get("evidence")),
                                 ("user id du pair", login.get("peer_userid"))):
                    if val:
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                analysis = login.get("userid_analysis") or {}
                if analysis.get("note"):
                    parts.append("<div class=k>forme du user id</div><div>%s</div>"
                                 % html_esc("%s — %s" % (analysis.get("kind"),
                                                         analysis.get("note"))))
                seen = login.get("detected_providers") or []
                if seen:
                    parts.append("<div class=k>providers vus</div><div>%s</div>" % html_esc(
                        ", ".join("%s x%s" % (p.get("label"), p.get("hits")) for p in seen)))
                fields = login.get("peer_fields") or {}
                if fields:
                    parts.append("<div class=k>champs du compte</div><div>%s</div>" % html_esc(
                        ", ".join("%s=%s" % (k, v) for k, v in sorted(fields.items()))))
                parts.append("</div>")
                piv = login.get("pivots") or []
                if piv:
                    parts.append("<table><tr><th>pivot</th><th>url</th></tr>")
                    for line in piv:
                        if line.get("url"):
                            parts.append('<tr><td>%s</td><td><a href="%s">%s</a></td></tr>' % (
                                html_esc(line.get("name")), html_esc(line.get("url")),
                                html_esc(line.get("url"))))
                        else:
                            parts.append("<tr><td>%s</td><td class=k>%s</td></tr>" % (
                                html_esc(line.get("name")), html_esc(line.get("note"))))
                    parts.append("</table>")

            # compte OmeTV — la jointure exacte, pas une ressemblance
            account = d.get("account") or {}
            if account.get("userid"):
                parts.append("<h3>compte OmeTV — jointure par identifiant</h3><div class=grid>")
                prof = account.get("profile") or {}
                for key, val in (("user id du pair", account.get("userid")),
                                 ("identifiant interne", account.get("uuid")),
                                 ("forme", account.get("form")),
                                 ("statut", account.get("status")),
                                 ("raison", account.get("why"))):
                    if val:
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                if prof:
                    for key, val in (("profil", prof.get("id")),
                                     ("nom", ("%s %s" % (prof.get("first") or "",
                                                         prof.get("last") or "")).strip()),
                                     ("age", prof.get("age")), ("sexe", prof.get("sex")),
                                     ("ville", prof.get("city")),
                                     ("pays", prof.get("country")),
                                     ("premium", "oui" if prof.get("premium") else "non")):
                        if val not in (None, ""):
                            parts.append("<div class=k>%s</div><div>%s</div>" % (
                                key, html_esc(val)))
                    if prof.get("avatar"):
                        parts.append('<div class=k>avatar</div><div><a href="%s">%s</a></div>'
                                     % (html_esc(prof.get("avatar")),
                                        html_esc(prof.get("avatar"))))
                scan = account.get("scan") or {}
                if scan:
                    parts.append("<div class=k>balayage</div><div>%s</div>" % html_esc(
                        "%s profils de %s, index %s -> %s" % (
                            scan.get("scanned"), scan.get("city"),
                            scan.get("indexed_before"), scan.get("indexed_after"))))
                parts.append("</div>")

            chain = d.get("email_report") or {}
            if chain.get("email"):
                parts.append("<h3>chaine email — verification technique</h3><div class=grid>")
                smtp = chain.get("smtp") or {}
                for key, val in (("adresse", chain.get("email")),
                                 ("verdict", chain.get("verdict")),
                                 ("gravatar", (chain.get("gravatar") or {}).get("display")),
                                 ("reputation", (chain.get("rep") or {}).get("reputation")),
                                 ("serveur mail", smtp.get("verdict"))):
                    if val:
                        parts.append("<div class=k>%s</div><div>%s</div>" % (key, html_esc(val)))
                parts.append("</div>")
                accounts = chain.get("accounts") or []
                if accounts:
                    parts.append("<table><tr><th>service</th><th>compte</th></tr>")
                    for acc in accounts:
                        parts.append('<tr><td>%s</td><td><a href="%s">%s</a></td></tr>' % (
                            html_esc(acc.get("service")), html_esc(acc.get("url")),
                            html_esc(acc.get("url"))))
                    parts.append("</table>")

            hunt = (d.get("directory") or {}).get("hunt") or {}
            if hunt.get("matches"):
                parts.append("<h3>visage retrouve dans l'annuaire OmeTV</h3>")
                parts.append("<table><tr><th>distance</th><th>nom</th><th>age</th><th>ville</th><th>profil</th></tr>")
                for cand in hunt["matches"]:
                    parts.append('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><a href="%s">%s</a></td></tr>' % (
                        html_esc(cand.get("distance")),
                        html_esc("%s %s" % (cand.get("first") or "", cand.get("last") or "")),
                        html_esc(cand.get("age")), html_esc(cand.get("city")),
                        html_esc(cand.get("avatar")), html_esc(cand.get("id"))))
                parts.append("</table>")
                parts.append("<div class=k>une distance de 0 a 6 sur 64 bits est une correspondance "
                             "visuelle forte ; au-dela, c'est une piste a ouvrir.</div>")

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
                 "- Sessions: %d" % snap["counts"]["sessions"],
                 "- Sessions archivees (skip): %d" % snap["counts"].get("archived", 0), ""]
        for sid, session in snap["sessions"].items():
            d = session.get("dossier") or {}
            lg = d.get("login") or {}
            ident_d = d.get("identity") or {}
            acc_d = d.get("account") or {}
            if not (d.get("connections") or d.get("frames") or lg.get("declared")
                    or lg.get("detected_providers") or lg.get("peer_userid")
                    or ident_d.get("first") or ident_d.get("pseudo")
                    or acc_d.get("userid")
                    or (d.get("directory") or {}).get("hunt")):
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
            if session.get("closed_at"):
                lines.insert(len(lines) - 1,
                             "- Statut: ferme (skip) le %s" % str(session["closed_at"])[11:19])
            for match in (d.get("people_matches") or []):
                lines.append("- Meme personne: session `%s` du %s — %s (distance %s)" % (
                    match.get("session"), match.get("when"), match.get("verdict"),
                    match.get("distance")))
            if d.get("people_matches"):
                lines.append("")

            dev = d.get("device") or {}
            if dev.get("summary"):
                did = dev.get("identity") or {}
                lines += ["", "### Appareil et box", "",
                          "- IP de l'appareil: %s" % (dev.get("device_ip") or "non transmise"),
                          "- mDNS: %s" % (dev.get("mdns") or "n/a"),
                          "- IP publique (box): %s" % (dev.get("public_ip") or "n/a"),
                          "- Passerelle probable: %s" % ((dev.get("gateway_guess") or ["n/a"])[0]),
                          "- Box probable: %s" % (dev.get("box_brand") or "n/a"),
                          "- Operateur: %s" % (dev.get("carrier") or "n/a"),
                          "- PTR: %s" % (dev.get("ptr") or "n/a"),
                          "- Nom (annuaire): %s" % (("%s %s" % (did.get("first") or "",
                                                               did.get("last") or "")).strip()
                                                    or "n/a"),
                          "- Email: non transmis par OmeTV"]
                for ev in (dev.get("evidence") or []):
                    lines.append("- Preuve: %s" % ev)

            acc = d.get("access") or {}
            if acc.get("label"):
                sent = acc.get("selected") or {}
                cands = acc.get("candidates") or {}
                lines += ["", "### Acces reseau", "",
                          "- Type: %s" % acc.get("label"),
                          "- Confiance: %s" % acc.get("confidence"),
                          "- Paire active: %s / %s port %s" % (
                              sent.get("type") or "n/a",
                              sent.get("protocol") or "n/a",
                              sent.get("port") or "n/a"),
                          "- Candidats: host %s, srflx %s, relay %s, prflx %s" % (
                              cands.get("host", 0), cands.get("srflx", 0),
                              cands.get("relay", 0), cands.get("prflx", 0)),
                          "- LAN annonce: %s" % (acc.get("lan") or "aucun"),
                          "- Sortie publique: %s" % (acc.get("public_ip") or "n/a"),
                          "- Reseau: %s" % (acc.get("carrier") or "n/a"),
                          "- Relais TURN: %s" % ("oui" if acc.get("relay_used") else "non")]
                for ev in (acc.get("evidence") or []):
                    lines.append("- Preuve: %s" % ev)

            if lg.get("declared") or lg.get("detected_providers") or lg.get("peer_userid"):
                lines += ["", "### Moyen de connexion", "",
                          "- Compte actif: %s" % (lg.get("active_label") or "inconnu"),
                          "- Preuve: %s" % (lg.get("evidence") or "n/a"),
                          "- User id du pair: `%s`" % (lg.get("peer_userid") or "n/a")]
                analysis = lg.get("userid_analysis") or {}
                if analysis.get("note"):
                    lines.append("- Forme du user id: %s — %s" % (analysis.get("kind"),
                                                                 analysis.get("note")))
                seen = lg.get("detected_providers") or []
                if seen:
                    lines.append("- Providers vus: %s" % ", ".join(
                        "%s x%s" % (p.get("label"), p.get("hits")) for p in seen))
                fields = lg.get("peer_fields") or {}
                if fields:
                    lines.append("- Champs du compte: %s" % ", ".join(
                        "%s=%s" % (k, v) for k, v in sorted(fields.items())))
                piv = lg.get("pivots") or []
                if piv:
                    lines.append("")
                    for line in piv:
                        if line.get("url"):
                            lines.append("- [%s](%s)" % (line.get("name"), line.get("url")))
                        else:
                            lines.append("- %s — %s" % (line.get("name"), line.get("note")))
                lines.append("")

            account = d.get("account") or {}
            if account.get("userid"):
                prof = account.get("profile") or {}
                lines += ["", "### Compte OmeTV — jointure par identifiant", "",
                          "- User id du pair: `%s`" % account.get("userid"),
                          "- Identifiant interne: `%s` (%s)" % (account.get("uuid"),
                                                                account.get("form")),
                          "- Statut: %s — %s" % (account.get("status"), account.get("why") or "")]
                if prof:
                    lines += ["- Profil: **%s** (`%s`)" % (
                                  ("%s %s" % (prof.get("first") or "",
                                              prof.get("last") or "")).strip(),
                                  prof.get("id")),
                              "- Age / sexe: %s / %s" % (prof.get("age"), prof.get("sex")),
                              "- Ville: %s (%s)" % (prof.get("city"), prof.get("country")),
                              "- Premium: %s" % ("oui" if prof.get("premium") else "non")]
                    if prof.get("avatar"):
                        lines.append("- Avatar: %s" % prof.get("avatar"))
                scan = account.get("scan") or {}
                if scan:
                    lines.append("- Balayage: %s profils de %s, index %s -> %s" % (
                        scan.get("scanned"), scan.get("city"),
                        scan.get("indexed_before"), scan.get("indexed_after")))
                lines.append("")

            chain = d.get("email_report") or {}
            if chain.get("email"):
                smtp = chain.get("smtp") or {}
                lines += ["", "### Chaine email", "",
                          "- Adresse: %s" % chain.get("email"),
                          "- Verdict: %s" % (chain.get("verdict") or "n/a"),
                          "- Serveur mail: %s" % (smtp.get("verdict") or "n/a"),
                          "- Gravatar: %s" % ((chain.get("gravatar") or {}).get("display") or "aucun"),
                          "- Reputation: %s" % ((chain.get("rep") or {}).get("reputation") or "n/a")]
                for acc in (chain.get("accounts") or []):
                    lines.append("- Compte lie: [%s](%s)" % (acc.get("service"), acc.get("url")))
                lines.append("")

            hunt = (d.get("directory") or {}).get("hunt") or {}
            if hunt.get("matches"):
                lines += ["", "### Visage retrouve dans l'annuaire OmeTV", "",
                          "| distance | nom | age | ville | profil |", "|---|---|---|---|---|"]
                for cand in hunt["matches"]:
                    lines.append("| %s | %s | %s | %s | %s |" % (
                        cand.get("distance"),
                        "%s %s" % (cand.get("first") or "", cand.get("last") or ""),
                        cand.get("age"), cand.get("city"), cand.get("avatar") or ""))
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

  function relayed() {
    try {
      return document.documentElement.getAttribute("data-ometv-bridge") === "1";
    } catch (e) { return false; }
  }

  function post(path, body) {
    var msg = JSON.stringify({path: path, body: body});
    if (window.__omeTvTrackerSend) {
      try { window.__omeTvTrackerSend(msg); return; } catch (e) {}
    }
    var bridged = relayed();
    try {
      window.dispatchEvent(new CustomEvent("__ometv_tracker__", {
        detail: msg
      }));
    } catch (e) {}
    // L'extension pose data-ometv-bridge sur <html> : le service worker relaie
    // deja, et un fetch depuis la page serait bloque par LNA de toute facon.
    if (bridged) return;
    try {
      fetch(API + path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body),
        keepalive: true
      }).catch(function () {});
    } catch (e) {}
  }

  function meta() {
    // Un identifiant par onglet : c'est lui qui permet au serveur de savoir
    // qu'une nouvelle session remplace l'ancienne quand le pair change.
    var page = window.__omeTvPage;
    if (!page) {
      page = "pg" + Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
      window.__omeTvPage = page;
    }
    return {ua: navigator.userAgent, href: location.href, ts: Date.now(),
            page: page};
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

  // Le monde isole garde l'origine de la page : un fetch vers 127.0.0.1 y est
  // bloque par Local Network Access. On passe donc par le service worker de
  // l'extension, dont l'origine est chrome-extension:// — hors du champ LNA.
  var pending = 0;
  var MAX_PENDING = 40;

  function relay(path, body) {
    try {
      if (!chrome || !chrome.runtime || !chrome.runtime.id) return;
    } catch (e) { return; }
    if (pending >= MAX_PENDING) return;
    pending++;
    try {
      chrome.runtime.sendMessage({kind: "post", path: path, body: body}, function () {
        pending--;
        void (chrome.runtime.lastError);
      });
    } catch (e) { pending--; }
  }

  window.addEventListener("__ometv_tracker__", function (ev) {
    var msg;
    try { msg = JSON.parse(ev.detail); } catch (e) { return; }
    if (!msg || !msg.path) return;
    relay(msg.path, msg.body || {});
  }, true);

  // Le monde isole et le monde de la page ne partagent pas leurs variables.
  // Ils partagent le DOM : un attribut sur <html> est le seul canal fiable
  // pour dire au hook que le relais est en place.
  try {
    document.documentElement.setAttribute("data-ometv-bridge", "1");
    window.dispatchEvent(new CustomEvent("__ometv_bridge_ready__"));
  } catch (e) {}
})();
"""

SW_JS = r"""(function () {
  "use strict";
  // Le port de l'UI peut changer d'un lancement a l'autre (8765..8777). Les
  // trames du hook ne doivent pas mourir pour autant : le service worker
  // essaie la liste, et se verrouille sur le premier port qui repond.
  var BASE = "__API__";
  var PORTS = [];
  (function () {
    var start = parseInt((BASE.split(":")[2] || "8765"), 10) || 8765;
    for (var p = 8765; p <= 8781; p++) PORTS.push(p);
    var at = PORTS.indexOf(start);
    if (at > 0) { PORTS.splice(at, 1); PORTS.unshift(start); }
  })();
  var portAt = 0;
  var active = null;

  var queue = [];
  var sending = false;

  function url(path) {
    var port = active || PORTS[portAt];
    return "http://127.0.0.1:" + port + path;
  }

  function pump() {
    if (sending || !queue.length) return;
    sending = true;
    var item = queue.shift();
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); }, 8000);
    fetch(url(item.path), {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(item.body),
      signal: ctrl.signal
    }).then(function (resp) {
      clearTimeout(timer);
      sending = false;
      if (resp && resp.ok) {
        // port confirme : on y reste
        active = active || PORTS[portAt];
        pump();
        return;
      }
      next(item);
    }).catch(function () {
      clearTimeout(timer);
      sending = false;
      next(item);
    });
  }

  function next(item) {
    var hops = item.hops || 0;
    if (hops < PORTS.length) {
      // le serveur a peut-etre bouge de port : on oublie le verrou et on rescanne
      active = null;
      portAt = (portAt + 1) % PORTS.length;
      item.hops = hops + 1;
      queue.unshift(item);
      setTimeout(pump, 120);
      return;
    }
    if (!item.dead) {
      item.dead = true;
      // une seconde chance : le serveur peut demarrer apres le navigateur
      item.hops = 0;
      queue.unshift(item);
      setTimeout(pump, 1500);
      return;
    }
    // vraiment perdue : la file repart au prochain signe
    setTimeout(pump, 3000);
  }

  function enqueue(path, body) {
    if (queue.length > 400) queue.splice(0, queue.length - 400);
    queue.push({path: path, body: body, retried: false, hops: 0});
    pump();
  }

  chrome.runtime.onMessage.addListener(function (msg, sender, respond) {
    if (!msg || msg.kind !== "post") return;
    enqueue(msg.path, msg.body || {});
    try { respond({ok: true}); } catch (e) {}
    return true;
  });

  function hello() {
    enqueue("/api/hello", {ext: chrome.runtime.getManifest().version,
                          origin: "extension"});
  }

  chrome.runtime.onStartup.addListener(hello);
  chrome.runtime.onInstalled.addListener(hello);
  chrome.alarms.create("hello", {periodInMinutes: 0.5});
  chrome.alarms.onAlarm.addListener(hello);
  hello();
})();
"""

MANIFEST = {
    "manifest_version": 3,
    "name": "OmeTv Tracker Bridge",
    "version": VERSION,
    "description": "Injection automatique du hook OmeTv Tracker sur ome.tv",
    "background": {"service_worker": "sw.js"},
    "permissions": ["alarms"],
    "incognito": "spanning",
    "content_scripts": [
        {"matches": ["*://ome.tv/*", "*://*.ome.tv/*"],
         "js": ["bridge.js"], "run_at": "document_start", "all_frames": True},
        {"matches": ["*://ome.tv/*", "*://*.ome.tv/*"],
         "js": ["hook.js"], "run_at": "document_start",
         "world": "MAIN", "all_frames": True},
    ],
    "host_permissions": ["http://127.0.0.1/*", "http://localhost/*"],
}

# Dossier livrable : celui qu'on glisse dans chrome://extensions.
# extension/ reste l'exemplaire de travail, reecrit a chaque lancement.
EXT_PACK = os.path.join(ROOT, "ometv-extension")
EXT_README = """ometv-extension - a charger une fois dans Chrome
--------------------------------------------------

1. chrome://extensions
2. active "Mode developpeur" (en haut a droite)
3. "Charger l'extension non empaquetee" -> choisis CE dossier
4. dans la fiche de l'extension : "Autoriser en navigation privee"
   (obligatoire : sans ca, rien n'est injecte dans une fenetre privee)
5. ouvre ome.tv : le hook tourne tout seul

Le fichier sw.js contient l'adresse de l'outil (http://127.0.0.1:PORT).
Si le port de l'outil change, relance l'outil -- il reecrit ce dossier.
L'extension essaie toute seule les ports 8765 a 8781.
"""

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


def write_extension(api_port, target=None):
    ext = target or os.path.join(ROOT, "extension")
    os.makedirs(ext, exist_ok=True)
    api = "http://127.0.0.1:%d" % api_port
    with open(os.path.join(ext, "hook.js"), "w", encoding="utf-8") as fh:
        fh.write(hook_js(api))
    with open(os.path.join(ext, "bridge.js"), "w", encoding="utf-8") as fh:
        fh.write(BRIDGE_JS)
    with open(os.path.join(ext, "sw.js"), "w", encoding="utf-8") as fh:
        fh.write(SW_JS.replace("__API__", api))
    atomic_json(os.path.join(ext, "manifest.json"), MANIFEST)
    return ext


def write_extension_pack(api_port):
    """Deux copies : extension/ (travail) et ometv-extension/ (a charger)."""
    ext = write_extension(api_port)
    pack = write_extension(api_port, EXT_PACK)
    with open(os.path.join(pack, "LIRE-MOI.txt"), "w", encoding="utf-8") as fh:
        fh.write(EXT_README)
    return ext, pack


def extension_id(path):
    """ID d'une extension non empaquetee : SHA-256 du chemin, base a-p.

    Sert de repli quand Chrome n'a pas encore enregistre le dossier : le
    calcul est celui de Chrome (16 premiers octets, un caractere par
    demi-octet, 'a' + valeur).
    """
    full = os.path.abspath(path)
    if os.name == "nt":
        full = full.replace("/", "\\")
    digest = hashlib.sha256(full.encode("utf-8")).digest()[:16]
    out = []
    for byte in digest:
        out.append(chr(ord("a") + (byte >> 4)))
        out.append(chr(ord("a") + (byte & 0x0F)))
    return "".join(out)


def _chrome_roots():
    if os.name != "nt":
        return []
    base = os.path.expandvars(r"%LocalAppData%\Google\Chrome\User Data")
    roots = [base]
    base2 = os.path.expandvars(r"%LocalAppData%\Chromium\User Data")
    roots.append(base2)
    return [r for r in roots if os.path.isdir(r)]


def extension_state(path=EXT_PACK):
    """ID reel + autorisation navigation privee, lus dans le profil Chrome.

    Lecture seule : Preferences et Secure Preferences sont ouverts en
    lecture, jamais reecrits (Chrome signe ce fichier, y toucher le casse).
    """
    wanted = os.path.abspath(path).replace("/", "\\").casefold()
    state = {"path": os.path.abspath(path), "found": False, "id": extension_id(path),
             "incognito": False, "profile": None, "name": None}
    for root in _chrome_roots():
        try:
            entries = os.listdir(root)
        except OSError:
            continue
        for entry in entries:
            if entry != "Default" and not entry.startswith("Profile"):
                continue
            for fname in ("Secure Preferences", "Preferences"):
                file_path = os.path.join(root, entry, fname)
                data = load_json(file_path, None)
                if not isinstance(data, dict):
                    continue
                settings = ((data.get("extensions") or {}).get("settings") or {})
                for ext_id, info in settings.items():
                    if not isinstance(info, dict):
                        continue
                    where = str(info.get("path") or "")
                    if not where or where.replace("/", "\\").casefold() != wanted:
                        continue
                    state.update({"found": True, "id": ext_id,
                                  "incognito": bool(info.get("incognito")),
                                  "profile": entry,
                                  "name": (info.get("manifest") or {}).get("name")})
                    return state
    return state


def extension_link(ext_id):
    return "chrome://extensions/?id=" + ext_id


def install_extension(api_port):
    """Ecrit l'extension, ouvre son dossier et la page chrome://extensions.

    Une seule installation, dans le profil par defaut. Ensuite le Chrome
    habituel suffit : plus de second profil, plus de port de debug, et la
    permission camera deja accordee a ome.tv reste valable.
    """
    ext, pack = write_extension_pack(api_port)
    state = extension_state(pack)
    browser = find_browser()
    opened = {"folder": False, "extensions": False}
    try:
        if os.name == "nt":
            os.startfile(pack)  # noqa: S606 - ouvre l'explorateur, rien d'autre
            opened["folder"] = True
        else:
            opened["folder"] = bool(subprocess.Popen(["xdg-open", pack]))
    except Exception:
        pass
    if browser:
        try:
            subprocess.Popen([browser, extension_link(state["id"])], close_fds=True,
                             creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
            opened["extensions"] = True
        except OSError:
            pass
    steps = [
        "chrome://extensions est ouvert sur la fiche de l'extension"
        if opened["extensions"] else "ouvre chrome://extensions",
        "active le mode developpeur (en haut a droite)",
        "Charger l'extension non empaquetee",
        "choisis le dossier : %s" % pack,
        "fiche de l'extension -> Autoriser en navigation privee",
        "recharge l'onglet ome.tv — l'extension injecte le hook toute seule",
    ]
    if state["found"] and state["incognito"]:
        steps[-2] = "navigation privee : deja autorisee (profil %s)" % state["profile"]
    return {
        "ok": True, "path": pack, "work": ext,
        "api": "http://127.0.0.1:%d" % api_port,
        "id": state["id"], "link": extension_link(state["id"]),
        "incognito": state["incognito"], "profile": state["profile"],
        "opened": opened, "steps": steps,
        "note": "le port change ? rien a faire : le service worker essaie 8765-8781 "
                "et se verrouille sur celui qui repond.",
    }


def find_browser():
    for path in BROWSER_CANDIDATES:
        full = os.path.expandvars(path)
        if os.path.isfile(full):
            return full
    return None


def browser_running(browser=None):
    """Un Chrome tourne-t-il deja ?

    Sert a decider si --load-extension a une chance d'etre lu : sur une
    instance vivante, la ligne de commande n'est pas relue, seule l'URL est
    transmise. Une erreur ici ne doit jamais empecher le lancement.
    """
    name = os.path.basename(browser or "chrome.exe").lower() or "chrome.exe"
    try:
        if os.name == "nt":
            out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq %s" % name,
                                  "/NH"], capture_output=True, timeout=6,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return name.encode() in (out.stdout or b"").lower()
        out = subprocess.run(["pgrep", "-f", name], capture_output=True, timeout=6)
        return out.returncode == 0
    except Exception:
        return True  # dans le doute : ne pas ajouter de drapeau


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


EXT_LINK = {"seen": 0.0, "version": None, "frames": 0}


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
            "launch_attempts": 0, "extension": None, "mode": "own",
            "ext_online": False, "ext_seen": None, "ext_version": None,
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
        seen = EXT_LINK.get("seen") or 0
        data["ext_online"] = bool(seen and (time.time() - seen) < 90)
        data["ext_seen"] = (time.strftime("%H:%M:%S", time.localtime(seen)) if seen else None)
        data["ext_version"] = EXT_LINK.get("version")
        data["ext_frames"] = EXT_LINK.get("frames")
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
    def launch(self, url="https://ome.tv/", mode=None, incognito=True):
        """Ouvre ome.tv dans le Chrome de l'utilisateur, fenetre privee.

        Aucun drapeau de profil : pas de --user-data-dir, pas de port de
        debug. La fenetre privee partage le binaire et l'extension ; seule
        la permission camera y est redemande (le magasin prive est vide au
        depart), et l'extension doit y etre autorisee.
        """
        mode = mode or "own"
        browser = self.chrome_path or find_browser()
        if not browser:
            with self.lock:
                self.status["error"] = "aucun navigateur Chromium trouve"
            return {"ok": False, "error": "aucun navigateur Chromium trouve"}
        extension, pack = write_extension_pack(self.api_port)

        args = browser_args(browser, url, mode=mode, incognito=incognito,
                            extension=extension,
                            debug_port=self.debug_port,
                            running=browser_running(browser))
        if mode == "debug":
            note = "profil dedie + CDP"
        elif incognito:
            note = "fenetre privee, extension reutilisee"
        else:
            note = "Chrome habituel, camera intacte"

        try:
            subprocess.Popen(args, close_fds=True,
                             creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
        except OSError as exc:
            with self.lock:
                self.status["error"] = "lancement: %s" % exc
            return {"ok": False, "error": str(exc)}
        state = extension_state(pack)
        with self.lock:
            self.status["browser"] = browser
            self.status["mode"] = mode
            self.status["incognito"] = bool(incognito)
            self.status["launch_attempts"] += 1
            self.status["last"] = "navigateur lance (%s)" % note
        result = {"ok": True, "browser": browser, "extension": extension,
                  "pack": pack, "mode": mode, "incognito": bool(incognito),
                  "note": note}
        if incognito and not state["incognito"]:
            result["warning"] = ("extension pas encore autorisee en prive : "
                                 + extension_link(state["id"])
                                 + " -> Autoriser en navigation privee")
            result["link"] = extension_link(state["id"])
        return result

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
            # en mode "own" il n'y a pas de port de debug par construction :
            # on ne relance pas un navigateur, on ne crie pas non plus.
            if self.status.get("mode") == "own":
                seen = EXT_LINK.get("seen") or 0
                with self.lock:
                    if seen and time.time() - seen < 90:
                        self.status["ext_online"] = True
                        self.status["error"] = None
                        self.status["last"] = "extension active"
                    elif self.status.get("launch_attempts"):
                        self.status["error"] = "extension absente ou inactive"
                return
            if not getattr(self, "_last_launch", 0) or time.time() - self._last_launch > 40:
                self._last_launch = time.time()
                self.launch(mode="debug")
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
:root{--bg:#0b0d10;--pan:#12161b;--lin:#1e252d;--txt:#d7dee6;--dim:#7d8a99;--acc:#3fd0c9}
*{box-sizing:border-box}
body{margin:0;font:12px/1.35 "Consolas",monospace;background:var(--bg);color:var(--txt)}
header{display:flex;gap:10px;align-items:center;padding:5px 10px;background:var(--pan);border-bottom:1px solid var(--lin);position:sticky;top:0;z-index:9;font-size:11px}
h1{font-size:12px;margin:0;letter-spacing:1.5px}
.tag{color:var(--dim)}
b.acc{color:var(--acc)}
main{display:grid;grid-template-columns:minmax(0,1fr) 292px;gap:8px;padding:8px;align-items:start}
@media(max-width:1040px){main{grid-template-columns:1fr}}
.card{background:var(--pan);border:1px solid var(--lin);border-radius:5px;padding:6px 8px;margin-bottom:7px}
.card h2{font-size:10px;margin:0 0 4px;color:var(--acc);letter-spacing:1px;text-transform:uppercase}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:1px 5px;border-bottom:1px solid #171d24;font-size:11px;vertical-align:top}
th{color:var(--dim);font-weight:400}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
button{background:#192129;color:var(--txt);border:1px solid var(--lin);border-radius:3px;padding:2px 7px;font:inherit;font-size:11px;cursor:pointer}
button:hover{border-color:var(--acc);color:var(--acc)}
input,select,textarea{background:#0d1116;color:var(--txt);border:1px solid var(--lin);border-radius:3px;padding:2px 5px;font:inherit;font-size:11px}
textarea{min-height:54px;resize:vertical}
.mono{font-size:10.5px;color:var(--dim);word-break:break-all}
.frames{display:flex;flex-wrap:wrap;gap:4px}
.frames img{width:112px;display:block;border:1px solid var(--lin);border-radius:3px}
.pill{display:inline-block;padding:0 6px;border-radius:8px;background:#182029;color:var(--dim);font-size:10px;margin-right:3px}
.ok{color:#4fce7a}
.no{color:#e0735e}
.k{color:var(--dim)}
pre{white-space:pre-wrap;font-size:10.5px;color:var(--dim);margin:0}
.row{display:flex;gap:4px;flex-wrap:wrap;align-items:center}
.grid2{display:grid;grid-template-columns:84px minmax(0,1fr);gap:0 6px}
.techonly{display:none!important}
body.tech .techonly{display:block!important}
.cardhead{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin:-6px -8px 6px;padding:4px 8px;border-bottom:1px solid var(--lin);background:#141a20;border-radius:5px 5px 0 0}
.chips{display:flex;gap:4px;flex-wrap:wrap}
.chip{padding:1px 7px;border:1px solid var(--lin);border-radius:10px;cursor:pointer;font-size:11px;color:var(--dim);white-space:nowrap}
.chip:hover{border-color:var(--acc)}
.chip.on{border-color:var(--acc);color:var(--acc);background:#0f1e21}
.dossier{display:grid;grid-template-columns:186px minmax(0,1fr);gap:8px;align-items:start}
@media(max-width:860px){.dossier{grid-template-columns:1fr}}
.dossier img.best{width:186px;display:block;border:1px solid var(--acc);border-radius:4px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-top:7px}
@media(max-width:1240px){.cols{grid-template-columns:1fr}}
.blk{border:1px solid var(--lin);border-radius:4px;padding:5px 7px;background:#0e1318;min-width:0}
.blk>b.t{display:block;color:var(--acc);font-size:10px;letter-spacing:1px;margin-bottom:3px}
.badge{font-size:10px;padding:0 5px;border-radius:7px;background:#182029;color:var(--dim)}
.badge.directe{color:#4fce7a;background:#12251a}
.vital{font-size:13px;color:#e8f1f8}
details{background:var(--pan);border:1px solid var(--lin);border-radius:5px;padding:4px 8px;margin-bottom:7px}
details>summary{cursor:pointer;color:var(--acc);font-size:10px;letter-spacing:1px;text-transform:uppercase;list-style:none;outline:none}
details>summary::-webkit-details-marker{display:none}
details>summary::before{content:"+ ";color:var(--dim)}
details[open]>summary::before{content:"- "}
details>*:not(summary){margin-top:5px}
.emailrow{display:flex;justify-content:space-between;gap:6px;border-bottom:1px solid #171d24;padding:1px 0;font-size:11px}
</style></head><body>
<header>
  <h1>OMETV <span class="acc">TRACKER</span></h1>
  <span class="tag">ip <b class="acc" id="selfip">...</b></span>
  <span class="tag"><b id="ns">0</b> sess</span>
  <span class="tag"><b id="nf">0</b> fr</span>
  <span class="tag" id="natag" style="display:none"><b id="na">0</b> archive</span>
  <span class="tag">auto <b id="auto" class="acc">-</b></span>
  <span style="flex:1"></span>
  <button onclick="launchChrome()">Chrome</button>
  <button onclick="installExt()">extension</button>
  <button onclick="hostToggle()">héberger</button>
  <button onclick="exportHtml()">Dossier</button>
  <label class="tag" style="cursor:pointer"><input type="checkbox" id="tech" onchange="document.body.classList.toggle('tech',this.checked)"> tech</label>
</header>
<main>
  <section>
    <div class="card" style="padding:4px 7px"><div class="chips" id="sessions"><span class="mono">en attente d un match</span></div></div>
    <div id="peer"></div>
    <details><summary>frames</summary><div class="frames" id="frames"></div></details>
  </section>
  <aside>
    <details><summary>injection auto</summary>
      <div class="grid2" id="autostat"><div class="k">etat</div><div>-</div></div>
      <div class="row" style="margin-top:5px">
        <button onclick="launchChrome()">lancer ome.tv</button>
        <button onclick="installExt()">extension</button>
        <button onclick="autoAction('stop')">stop</button>
      </div>
      <pre style="margin-top:5px">l'extension injecte le hook au document-start dans ton Chrome habituel. pas de profil dedie, pas de port de debug, pas de drapeau : la permission camera deja accordee a ome.tv reste valable. une installation, une fois.</pre>
    </details>
    <details><summary>hébergeur local</summary>
      <div id="hoststat" class="mono">arrêté</div>
      <div class="row" style="margin-top:5px">
        <button onclick="hostToggle()">démarrer / arrêter</button>
        <button onclick="copyPac()">copier le PAC</button>
      </div>
      <pre id="hostlog" class="mono" style="margin-top:5px"></pre>
    </details>
    <details class="techonly"><summary>signalisation</summary><div id="signals"><pre class="mono">capture en attente...</pre></div></details>
    <details class="techonly"><summary>hook / sdp</summary>
      <div class="row"><button onclick="copyHook()">copier le JS</button><button onclick="recon()">recon</button><button onclick="exportReport()">rapport md</button></div>
      <textarea id="sdp" placeholder="colle un SDP (chrome://webrtc-internals)"></textarea>
      <div class="row" style="margin-top:4px"><button onclick="analyzeSdp()">analyser</button></div>
      <pre id="sdpout" class="mono"></pre>
    </details>
    <details><summary>pseudo / email</summary>
      <div class="row"><input id="uname" placeholder="pseudo (sans @)" style="flex:1 1 110px" onkeydown="if(event.key==='Enter')enumUser()"><button onclick="enumUser()">scanner</button></div>
      <div class="row" style="margin-top:4px"><input id="eml" placeholder="email@domaine.tld" style="flex:1 1 110px" onkeydown="if(event.key==='Enter')checkEmail()"><button onclick="checkEmail()">verifier</button></div>
      <pre id="osintout" class="mono"></pre>
    </details>
    <details><summary>enrichir une ip</summary>
      <div class="row"><input id="ip" placeholder="1.2.3.4" style="flex:1 1 110px" onkeydown="if(event.key==='Enter')enrich()"><button onclick="enrich()">enrichir</button></div>
      <pre id="ipout" class="mono"></pre>
    </details>
    <details><summary>rapport</summary><pre id="report" class="mono">-</pre></details>
  </aside>
</main>
<script>
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function api(p,b){return fetch(p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b||{})}).then(r=>r.json())}
function copyHook(){fetch("/hook.js").then(r=>r.text()).then(t=>{navigator.clipboard.writeText(t);alert("Hook copie ("+t.length+" octets).")})}
function autoAction(a){api("/api/autoinject",{action:a}).then(function(){tick()})}
function launchChrome(){document.getElementById("auto").textContent="lancement...";api("/api/autoinject",{action:"launch"}).then(function(){tick()})}
function installExt(){
  api("/api/autoinject",{action:"install"}).then(function(r){
    var rp=document.getElementById("report");
    if(rp)rp.textContent=(r.steps||[]).join("\n")+(r.path?("\n\n"+r.path):"");
    tick()});
}
function recon(){api("/api/recon").then(function(r){document.getElementById("report").textContent=JSON.stringify(r,null,1).slice(0,3000)})}
function exportReport(){api("/api/export").then(function(r){document.getElementById("report").textContent=(r.path||r.error)})}
function exportHtml(){api("/api/export/html").then(function(r){document.getElementById("report").textContent=(r.path||r.error);if(r.url)window.open(r.url,"_blank")})}
function analyzeSdp(){api("/api/sdp",{sdp:document.getElementById("sdp").value}).then(function(r){document.getElementById("sdpout").textContent=JSON.stringify(r,null,1).slice(0,4000)})}
function enumUser(){var u=document.getElementById("uname").value.trim();if(!u)return;
 document.getElementById("osintout").textContent="scan...";
 api("/api/osint/username",{username:u}).then(function(r){document.getElementById("osintout").textContent=r.results?r.results.map(function(x){return (x.verdict==="present"?"[+] ":x.verdict==="absent"?"[-] ":"[?] ")+x.site+"  "+x.url}).join("\n"):JSON.stringify(r)})}
function checkEmail(){var e=document.getElementById("eml").value.trim();if(!e)return;
 api("/api/osint/email",{email:e}).then(function(r){document.getElementById("osintout").textContent=JSON.stringify(r,null,1)})}
function enrich(){var ip=document.getElementById("ip").value.trim();if(!ip)return;
 document.getElementById("ipout").textContent="RDAP + BGP + multi-geo + ports ...";
 api("/api/enrich",{ip:ip,deep:true}).then(function(r){document.getElementById("ipout").textContent=JSON.stringify(r,null,1)})}

var HOSTUP=false;
function hostRender(r){
  var box=document.getElementById("hoststat");
  if(!box)return;
  if(!r){box.textContent="-";return}
  HOSTUP=!!r.up;
  var parts=(r.services||[]).map(function(s){return s.name+" "+(s.up?s.port:"-")});
  var cache=r.cache||{};
  box.textContent=(r.up?"actif":"arrêté")+"  "+parts.join("  ")+
    "  cache "+esc(cache.entries||0)+" / "+esc(cache.hits||0)+" hits";
  var lg=document.getElementById("hostlog");
  if(lg)lg.textContent=(r.log||[]).slice(-9).map(function(x){
    return String(x.at||"").slice(11,19)+" "+x.text}).join("\n");
}
function hostTick(){fetch("/api/host").then(function(r){return r.json()}).then(hostRender).catch(function(){})}
function hostToggle(){api("/api/host",{action:HOSTUP?"stop":"start"}).then(hostRender)}
function copyPac(){fetch("/proxy.pac").then(function(r){return r.text()}).then(function(t){
  navigator.clipboard.writeText(t);alert("PAC copié :\n\n"+t)})}

function row(k,v){if(v===null||v===undefined||v===""||v==="None")return "";return '<div class="k">'+esc(k)+'</div><div>'+esc(v)+'</div>'}
function mmss(s){s=String(s||"");return s.length>=19?s.slice(11,19):s}

var SEL=null,_ids=[];
function pick(i){SEL=_ids[i]||null;tick()}

function peerCard(id,d){
  var c0=(d.connections||[])[0]||{};
  var best=d.best_frame
    ?'<a href="/frames/'+esc(d.best_frame)+'" target="_blank"><img class="best" src="/frames/'+esc(d.best_frame)+'"></a>'
    :'<div class="mono" style="width:186px">pas de frame nette</div>';
  var revs=(d.reverse||[]).map(function(r){
    return (r.engines||[]).map(function(e){return e.url?'<a href="'+esc(e.url)+'" target="_blank">'+esc(e.engine)+'</a>':""})
      .filter(Boolean).join(" · ")}).filter(Boolean).join(" · ");
  var matches=(d.people_matches||[]).map(function(m){
    return '<div class="emailrow"><span>'+esc(m.session)+' · '+esc(m.when)+'</span>'
      +'<span class="badge">'+esc(m.verdict)+' '+esc(m.distance)+'</span></div>'}).join("");

  var emails=(d.emails||[]).map(function(e){
    return '<div class="emailrow"><span>'+esc(e.email)+'</span><span><span class="badge '
      +(e.confidence==="directe"?"directe":"")+'">'+esc(e.confidence)+'</span> '+esc(e.kind)+'</span></div>'}).join("");

  var lg=d.login||{},dir=d.directory||{},ua=lg.userid_analysis||{},idn=d.identity||{},idr=d.identity_report||{},er=d.email_report||{};
  var det=(lg.detected_providers||[]).map(function(p){return '<span class="badge">'+esc(p.label)+' x'+esc(p.hits)+'</span>'}).join(" ");
  var decl=lg.declared||{};
  var opts=Object.keys(PROVIDER_LABELS).map(function(k){
    return '<option value="'+esc(k)+'"'+(lg.active_provider===k?' selected':'')+'>'+esc(PROVIDER_LABELS[k])+'</option>'}).join("");
  var piv=(lg.pivots||[]).map(function(l){
    return l.url?'<a href="'+esc(l.url)+'" target="_blank" title="'+esc(l.note||"")+'">'+esc(l.name)+'</a>'
                :'<span class="mono">'+esc(l.note||l.name)+'</span>'}).join(" · ");
  var uid=(lg.peer_fields&&Object.keys(lg.peer_fields).length)
    ?Object.keys(lg.peer_fields).map(function(k){return '<span class="badge">'+esc(k)+'='+esc(String(lg.peer_fields[k]).slice(0,24))+'</span>'}).join(" ")
    :'<span class="mono">aucun champ de compte dans les frames</span>';
  var eracc=(er.accounts||[]).map(function(a){
    return '<a href="'+esc(a.url)+'" target="_blank">'+esc(a.service)+(a.label?' — '+esc(a.label):'')+'</a>'}).join(" · ");
  var nameVal=decl.name||((idn.first||"")+" "+(idn.last||"")).trim();
  var plats=(d.platforms||[]).map(function(p){return '<a href="'+esc(p.url)+'" target="_blank">'+esc(p.site)+'</a>'}).join(" · ");

  var hunt=dir.hunt||{};
  var acc=d.account||{};
  var accProf=acc.profile||{};
  var accStatus=acc.status||"sans-identifiant";
  var accBody;
  if(accStatus==="exact"){
    accBody='<table>'
      +'<tr><td class="k">nom</td><td class="vital">'+esc(accProf.first||"")+' '+esc(accProf.last||"")+'</td></tr>'
      +'<tr><td class="k">age</td><td>'+esc(accProf.age||"?")+' · '+esc(accProf.sex||"?")+'</td></tr>'
      +'<tr><td class="k">ville</td><td>'+esc(accProf.city||"?")+' <span class="k">'+esc(accProf.country||"")+'</span></td></tr>'
      +'<tr><td class="k">profil</td><td><a href="https://ome.tv'+esc(accProf.profile||"")+'" target="_blank">'+esc(accProf.id)+'</a>'
        +(accProf.premium?' <span class="badge">premium</span>':'')+'</td></tr></table>'
      +(accProf.avatar?'<a href="'+esc(accProf.avatar)+'" target="_blank"><img src="'+esc(accProf.avatar)+'" style="width:74px;border:1px solid var(--lin);border-radius:3px;margin-top:4px"></a>':'')
      +'<div class="mono" style="margin-top:3px">jointure par identifiant — pas par visage, pas par pseudo</div>';
  } else {
    var scanWhy=(acc.scan&&acc.scan.error)?acc.scan.error:null;
    accBody='<div class="mono">'+(acc.userid?"UserId "+esc(acc.userid)+" — ":"pas encore de UserId pair")+'</div>'
      +(acc.uuid?'<div class="mono">identifiant interne '+esc(acc.uuid)+'</div>':'')
      +'<div class="mono'+(scanWhy?" no":"")+'">'+esc(scanWhy||acc.why||"")+'</div>'
      +((acc.scan)?'<div class="mono">'+(acc.scan.scanned||0)+' profils de '+esc(acc.scan.city||"?")
        +' · index '+(acc.scan.indexed_before||0)+' -> '+(acc.scan.indexed_after||0)+'</div>':'')
      +'<div class="row" style="margin-top:4px"><button onclick="findAccount(\''+esc(id)+'\')">resoudre le compte</button></div>';
  }
  var huntBody=dir.hunt_error?('<div class="mono no">'+esc(dir.hunt_error)+'</div>')
    :dir.hunt_pending?'<div class="mono">balayage en cours...</div>'
    :(hunt.ok===false&&hunt.error)?('<div class="mono no">'+esc(hunt.error)+'</div>')
    :(hunt.matches&&hunt.matches.length)
      ?'<table><tr><th>d</th><th>nom</th><th>age</th><th>ville</th><th>profil</th></tr>'
        +hunt.matches.map(function(m){
          return '<tr><td class="'+(m.distance<=6?'ok':'')+'">'+esc(m.distance)+'</td>'
            +'<td>'+esc((m.first||"")+" "+(m.last||""))+'</td><td>'+esc(m.age||"")+'</td>'
            +'<td>'+esc(m.city||"")+'</td><td><a href="'+esc(m.url||"#")+'" target="_blank">'+esc(m.id)+'</a>'
            +(m.avatar?' · <a href="'+esc(m.avatar)+'" target="_blank">av</a>':'')+'</td></tr>'}).join("")+'</table>'
      :(hunt.compared?'<div class="mono">'+esc(hunt.compared)+' avatars compares, rien sous le seuil '+esc(hunt.threshold||14)+'</div>':'');

  var acc=d.access||{},accC=acc.candidates||{};
  var dev=d.device||{},devId=dev.identity||{};
  var conf=d.confidence||{};
  var confblock=Object.keys(conf).map(function(k){return '<div class="k">'+esc(k.replace(/_/g," "))+'</div><div>'+esc(conf[k])+'</div>'}).join("");

  var conns=(d.connections||[]).map(function(c){
    var pv=(c.pivots||[]).map(function(l){return '<a href="'+esc(l.url)+'" target="_blank">'+esc(l.name)+'</a>'}).join(" · ");
    return '<div class="blk" style="margin-top:4px"><b class="t">'+esc(c.ip)
      +' <span class="pill">'+(c.candidate_type||"")+'</span></b><div class="grid2">'
      +row("pays",c.country)+row("region",c.region)+row("ville",c.city)+row("cp",c.zip)
      +row("coords",(c.coords&&c.coords[0]!=null)?c.coords[0]+", "+c.coords[1]:"")
      +row("fai",c.isp)+row("org",c.org)+row("as",c["as"])+row("titulaire",c.as_holder)
      +row("bloc",c.netblock)+row("netname",c.netname)+row("fuseau",c.timezone)
      +row("heure",c.local_time?(c.local_time.time||"")+" ("+esc(c.local_time.method)+")":"")
      +row("rdns",c.rdns)+row("mobile",c.mobile===true?"oui":(c.mobile===false?"non":""))
      +row("proxy",c.proxy===true?"oui (vpn)":(c.proxy===false?"non":""))
      +row("hebergeur",c.hosting===true?"datacenter":"")
      +'</div>'+(pv?'<div class="mono">'+pv+'</div>':'')+'</div>'}).join("");

  return '<div class="card">'
    +'<div class="cardhead"><b class="acc">PERSONNE EN FACE</b>'
      +'<span class="pill">'+esc(id)+'</span>'
      +'<span class="pill">'+(d.first_seen?("vu "+esc(d.first_seen.slice(11,19))):"")+'</span>'
      +(c0.city?'<span class="pill">'+esc(c0.city)+'</span>':'')
      +(c0.ip?'<span class="pill">'+esc(c0.ip)+'</span>':'')
      +'<span style="flex:1"></span><span class="tag mono">'+esc(d.last_seen||"")+'</span></div>'
    +'<div class="dossier">'
      +'<div>'+best
        +(d.dhash?'<div class="mono">dhash '+esc(d.dhash)+'</div>':'')
        +(revs?'<div class="mono">reverse : '+revs+'</div>':'')
        +(matches?'<div style="margin-top:5px"><b class="acc" style="font-size:10px">MEME PERSONNE</b>'+matches+'</div>':'')
      +'</div>'
      +'<div><div class="grid2">'
        +row("chemin",d.path_label)+row("client",d.client)
        +row("codecs",(d.codecs||[]).join(", "))
        +row("video",d.video?(d.video.width+"x"+d.video.height+" @ "+(d.video.fps||0)+" fps"):"")
        +row("empreinte",d.fingerprint)
      +'</div>'
      +'<div class="cols">'
        +'<div class="blk"><b class="t">ACCES RESEAU DU PAIR</b>'
          +'<div class="mono"><b>'+esc(acc.label||"inconnu")+'</b> '+esc(acc.confidence||"")+'</div>'
          +(acc.evidence&&acc.evidence.length?'<div class="mono">'+esc(acc.evidence.slice(0,4).join(" - "))+'</div>':'')
          +'<div class="mono">candidats host '+esc(accC.host||0)+' - srflx '+esc(accC.srflx||0)
            +' - relay '+esc(accC.relay||0)+(acc.lan?' - LAN '+esc(acc.lan):'')+'</div>'
        +'</div>'
        +'<div class="blk"><b class="t">APPAREIL &amp; BOX</b>'
          +'<div class="mono"><b>'+esc(dev.summary||"inconnu")+'</b></div>'
          +'<div class="mono">appareil '+esc(dev.device_ip||dev.mdns||"IP LAN non transmise")
            +(dev.gateway_guess&&dev.gateway_guess.length?' - passerelle '+esc(dev.gateway_guess[0]):'')
            +(dev.box_brand?' - '+esc(dev.box_brand):'')+'</div>'
          +'<div class="mono">'+esc((dev.evidence||[]).slice(0,3).join(" | "))+'</div>'
          +(devId.first?'<div class="mono">nom annuaire : '+esc(devId.first||"")+' '+esc(devId.last||"")
            +(devId.age?' - '+esc(devId.age)+' ans':'')+(devId.city?' - '+esc(devId.city):'')+'</div>':'')
          +'<div class="mono no">email : non transmis par OmeTV</div>'
        +'</div>'
        +'<div class="blk"><b class="t">MOYEN DE CONNEXION</b>'
          +'<div class="mono"><b>'+esc(lg.active_label||"inconnu")+'</b> — '+esc(lg.evidence||"")+'</div>'
          +(det?'<div class="mono">frames : '+det+'</div>':'')
          +(ua.kind?'<div class="mono">'+esc(lg.peer_userid||"")+' · '+esc(ua.kind)+' · '+esc(ua.note||"")+'</div>':'')
          +'<div class="mono">'+uid+'</div>'
          +'<div class="row" style="margin-top:4px">'
            +'<select id="pr-'+esc(id)+'">'+opts+'</select>'
            +'<input id="pn-'+esc(id)+'" placeholder="nom" value="'+esc(nameVal)+'" style="width:112px">'
            +'<input id="pe-'+esc(id)+'" placeholder="email" value="'+esc(decl.email||d.email||"")+'" style="width:132px">'
            +'<input id="pu-'+esc(id)+'" placeholder="pseudo" value="'+esc(decl.username||"")+'" style="width:92px">'
            +'<button onclick="setProvider(\''+esc(id)+'\')">declarer</button>'
            +'<button onclick="setEmail(\''+esc(id)+'\')">email</button>'
          +'</div>'
          +(piv?'<div class="mono" style="margin-top:3px">'+piv+'</div>':'')
          +(er.verdict?'<div class="mono">'+esc(er.email||"")+' — '+esc(er.verdict)
             +((er.smtp||{}).verdict?' · SMTP '+esc(er.smtp.verdict):'')+'</div>':'')
          +(eracc?'<div class="mono">comptes : '+eracc+'</div>':'')
        +'</div>'
        +'<div class="blk"><b class="t">COMPTE OmeTV — JOINTURE PAR ID</b>'
          +accBody
        +'</div>'
        +'<div class="blk"><b class="t">IDENTITE — NOM VERS COMPTE</b>'
          +'<div class="row">'
            +'<input id="f-'+esc(id)+'" placeholder="prenom" value="'+esc(idn.first||"")+'" style="width:78px">'
            +'<input id="l-'+esc(id)+'" placeholder="nom" value="'+esc(idn.last||"")+'" style="width:78px">'
            +'<input id="p-'+esc(id)+'" placeholder="pseudo" value="'+esc(idn.pseudo||"")+'" style="width:92px">'
            +'<button onclick="setIdentity(\''+esc(id)+'\')">chercher</button>'
          +'</div>'
          +(idr.summary?'<div class="mono" style="margin-top:3px">plateformes '+(idr.summary.plateformes_presentes||0)
             +' · emails '+(idr.summary.candidats||0)+' · gravatar '+(idr.summary.verifiees_gravatar||0)
             +(idr.pending?' · en cours':'')+'</div>':'')
          +(plats?'<div class="mono">'+plats+'</div>':'')
        +'</div>'
        +'<div class="blk"><b class="t">ANNUAIRE OmeTV</b>'
          +'<div class="mono">ville '+(dir.city_id?(esc(c0.city||"")+" #"+dir.city_id):"inconnue")
            +' · profondeur '+esc(dir.depth||150)+' · villes '+esc(dir.cities_known||0)+'</div>'
          +'<div class="row" style="margin-top:3px">'
            +'<input id="dc-'+esc(id)+'" placeholder="ville" value="'+esc(c0.city||"")+'" style="width:104px">'
            +'<button onclick="findFace(\''+esc(id)+'\')">ce visage</button>'
            +'<button onclick="dirSearch(\''+esc(id)+'\')">par prenom</button>'
          +'</div>'
          +'<div id="dirout-'+esc(id)+'" class="mono"></div>'
          +huntBody
        +'</div>'
        +'<div class="blk"><b class="t">CONTACTS RESEAU</b>'
          +(emails||'<div class="mono">aucun contact encore — WHOIS en fond</div>')
        +'</div>'
      +'</div></div>'
    +'</div>'
    +(conns?'<details style="margin:7px 0 0"><summary>connexion du pair</summary>'+conns+'</details>':'')
    +'<details class="techonly" style="margin:7px 0 0"><summary>certitude</summary><div class="grid2">'+confblock+'</div></details>'
    +'</div>';
}

function render(st){
  document.getElementById("selfip").textContent=st.self_ip||"inconnue";
  document.getElementById("ns").textContent=st.counts.sessions;
  document.getElementById("nf").textContent=st.counts.frames;
  var na=document.getElementById("na"),natag=document.getElementById("natag");
  if(na){na.textContent=st.counts.archived||0;
    if(natag)natag.style.display=(st.counts.archived||0)?"":"none";}
  var a=st.autoinject||{};
  document.getElementById("auto").textContent=(a.ext_online?"ext ON":"ext OFF");
  var ast=document.getElementById("autostat");
  if(ast){ast.innerHTML='<div class="k">extension</div><div class="'+(a.ext_online?"ok":"no")+'">'
      +(a.ext_online?"connectee":"absente")+'</div>'
    +'<div class="k">version</div><div>'+esc(a.ext_version||"-")+'</div>'
    +'<div class="k">dernier signe</div><div>'+esc(a.ext_seen||"-")+'</div>'
    +'<div class="k">trames relayees</div><div>'+esc(a.ext_frames||0)+'</div>'
    +'<div class="k">mode</div><div>'+(a.mode==="debug"?"profil dedie":"Chrome habituel")+'</div>'
    +'<div class="k">navigateur</div><div>'+esc(a.browser||"non detecte")+'</div>'
    +'<div class="k">dernier</div><div>'+esc(a.last||"-")+'</div>'
    +'<div class="k">erreur</div><div class="no">'+esc(a.error||"-")+'</div>';}

  _ids=Object.keys(st.sessions).filter(function(id){
    if(st.sessions[id].closed)return false;
    var d=st.sessions[id].dossier||{},lg=d.login||{},idv=d.identity||{},ac=d.account||{};
    return (d.connections||[]).length>0||(d.frames||[]).length>0
      ||lg.declared||(lg.detected_providers||[]).length>0||lg.peer_userid
      ||idv.first||idv.last||idv.pseudo||(ac.userid)||(d.directory&&d.directory.hunt);
  });
  if(SEL&&_ids.indexOf(SEL)<0)SEL=null;
  if(!SEL&&_ids.length)SEL=_ids[_ids.length-1];

  var host=document.getElementById("sessions");
  host.innerHTML=_ids.length
    ?_ids.slice(-9).reverse().map(function(id,i){
       var d=st.sessions[id].dossier||{},c=(d.connections||[])[0]||{},lg=d.login||{};
       var lab=c.ip||lg.active_label||((d.best_frame)?"frame":"session");
       var idx=_ids.indexOf(id);
       return '<span class="chip'+(id===SEL?" on":"")+'" onclick="pick('+idx+')" title="'+esc(id)+'">'
         +esc(lab)+' <span class="k">'+esc((d.first_seen||"").slice(11,16))+'</span></span>'}).join("")
    :'<span class="mono">en attente d un match</span>';

  document.getElementById("peer").innerHTML=SEL?peerCard(SEL,st.sessions[SEL].dossier||{}):"";
  document.getElementById("frames").innerHTML=(st.frames||[]).slice(-30).reverse().map(function(f){
    return '<a href="/frames/'+esc(f.file)+'" target="_blank"><img src="/frames/'+esc(f.file)+'" title="'+esc(f.ts)+'"></a>'}).join("");
}

function renderSignals(sig){
  var host=document.getElementById("signals");
  if(!host)return;
  var ws=Object.keys(sig.ws||{});
  if(!ws.length&&!Object.keys(sig.keys||{}).length){
    host.innerHTML='<pre class="mono">aucune frame encore. capture CDP Network.</pre>';
    return;
  }
  var out='<div class="grid2">'
    +row("octets in",sig.bytes_in?sig.bytes_in+" o":"")+row("octets out",sig.bytes_out?sig.bytes_out+" o":"")
    +row("requetes",sig.requests||"")+row("frames",sig.total_frames||"")+'</div>';
  if(ws.length){
    out+='<b class="acc" style="font-size:10px">ENDPOINTS</b><table><tr><th>url</th><th>fr</th><th>st</th></tr>'
      +ws.map(function(u){var m=sig.ws[u];var st=((m.response||{}).status||(m.request||{}).status||"-");
        return '<tr><td class="mono">'+esc(u)+'</td><td>'+esc(m.frames||0)+'</td><td class="'+(st==101?"ok":"")+'">'+esc(st)+'</td></tr>'}).join("")
      +'</table>';
  }
  var keys=Object.keys(sig.keys||{});
  if(keys.length){
    out+='<b class="acc" style="font-size:10px">CHAMPS</b><table>'
      +keys.sort().map(function(k){var v=(sig.keys[k]||[]).slice(0,3).join(" | ");
        return '<tr><td class="k">'+esc(k)+'</td><td class="mono">'+esc(v)+'</td></tr>'}).join("")
      +'</table>';
  }
  var hosts=Object.keys(sig.hosts||{});
  if(hosts.length){
    hosts.sort(function(a,b){return sig.hosts[b].count-sig.hosts[a].count});
    out+='<b class="acc" style="font-size:10px">HOTES</b><table>'
      +hosts.slice(0,12).map(function(h){return '<tr><td class="mono">'+esc(h)+'</td><td>'+esc(sig.hosts[h].count)+'</td></tr>'}).join("")
      +'</table>';
  }
  var fr=(sig.frames||[]).slice(-10).reverse();
  if(fr.length){
    out+='<b class="acc" style="font-size:10px">FLUX</b><table><tr><th>sens</th><th>taille</th><th>H</th><th>contenu</th></tr>'
      +fr.map(function(f){return '<tr><td class="'+(f.dir==="in"?"ok":"")+'">'+esc(f.dir)+'</td><td>'+esc(f.size)
        +'</td><td>'+esc(f.entropy||"-")+'</td><td class="mono">'+esc((f.preview||"").slice(0,70))+'</td></tr>'}).join("")
      +'</table>';
  }
  host.innerHTML=out;
}

var _sigBusy=false;
var PROVIDER_LABELS={facebook:"Facebook",google:"Google",apple:"Apple",vk:"VK",ok:"OK.ru",
  instagram:"Instagram",tiktok:"TikTok",telegram:"Telegram",discord:"Discord",
  email:"E-mail",phone:"Telephone",guest:"Invite (aucun compte)"};

function setProvider(id){
  var g=function(p){var e=document.getElementById(p+"-"+id);return e?e.value.trim():""};
  api("/api/provider",{session:id,provider:g("pr"),name:g("pn"),email:g("pe"),username:g("pu")}).then(function(){tick()});
}
function setEmail(id){
  var e=document.getElementById("pe-"+id);var v=e?e.value.trim():"";
  if(!v||v.indexOf("@")<0)return;
  api("/api/email",{session:id,email:v}).then(function(){tick()});
}
function findFace(id){
  var c=document.getElementById("dc-"+id),o=document.getElementById("dirout-"+id);
  if(o)o.textContent="balayage...";
  api("/api/facehunt",{session:id,city:c?c.value.trim():""}).then(function(r){
    if(o)o.textContent=r.ok?("lance — "+r.dhash):(r.error||"echec");
    tick()});
}
function dirSearch(id){
  var c=document.getElementById("dc-"+id),n=document.getElementById("pn-"+id),o=document.getElementById("dirout-"+id);
  if(o)o.textContent="lecture...";
  api("/api/directory",{name:n?n.value.trim():"",city:c?c.value.trim():"",cap:150,limit:25}).then(function(r){
    if(!o)return;
    if(!r.ok){o.textContent=r.error||"echec";return}
    o.textContent=(r.matches||[]).map(function(m){
      return (m.id+"  "+(m.first||"")+" "+(m.last||"")+"  "+(m.age||"")+"  "+(m.city||"")).trim()}).join("\n")
      ||("rien sur "+(r.scanned||0)+" profils")});
}
function findAccount(id){
  var c=document.getElementById("dc-"+id),o=document.getElementById("dirout-"+id);
  if(o)o.textContent="balayage de sa ville...";
  api("/api/account",{session:id,city:c?c.value.trim():"",cap:150}).then(function(r){
    if(o)o.textContent=(r.status==="exact")
      ?("compte exact - "+((r.profile||{}).first||"")+" "+((r.profile||{}).last||"")+" id "+((r.profile||{}).id||""))
      :(r.status+" - "+((r.scan&&r.scan.scanned)||0)+" profils");
    tick()});
}
function setIdentity(id){
  var g=function(p){var e=document.getElementById(p+"-"+id);return e?e.value:""};
  var b={session:id,first:g("f"),last:g("l"),pseudo:g("p")};
  if(!b.first&&!b.last&&!b.pseudo)return;
  fetch("/api/identity",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}).then(function(){tick()});
}
function tickSig(){
  if(_sigBusy)return;_sigBusy=true;
  fetch("/api/signals").then(function(r){return r.json()}).then(function(s){renderSignals(s);_sigBusy=false}).catch(function(){_sigBusy=false});
}
function tick(){fetch("/api/state").then(function(r){return r.json()}).then(render).catch(function(){});tickSig()}
tick();setInterval(tick,2500);hostTick();setInterval(hostTick,5000);
</script></body></html>
"""

# --------------------------------------------------------------------------- #
#  HTTP
# --------------------------------------------------------------------------- #


# --------------------------------------------------------------------------- #
#  HOST - le PC heberge ce dont l'outil a besoin
#
#  proxy HTTP/CONNECT + SOCKS5 : le navigateur ou les pivots passent par la
#  machine, chaque hote touche est journalise, les GET http sont gardes sur
#  disque et resservis quand le reseau tombe. STUN et DNS locaux pour que rien
#  ne depende d'un service tiers : le PC est l'hebergeur.
# --------------------------------------------------------------------------- #

HOST_DEFAULT_PORTS = {"proxy": 8899, "socks": 8898, "stun": 3478, "dns": 5353}
HOST_SERVICE_KIND = {"proxy": "HTTP/CONNECT", "socks": "SOCKS5",
                     "stun": "STUN", "dns": "DNS"}
DNS_LOCAL_NAMES = {"host.local": "127.0.0.1", "tracker.local": "127.0.0.1",
                   "stun.local": "127.0.0.1", "proxy.local": "127.0.0.1"}
PROXY_CACHE_MAX = 4_000_000
PROXY_CACHE_TTL = 900
HOST_SLOTS = 64


class HostLog:
    """Journal borne des services heberges, en memoire seulement."""

    def __init__(self, limit=300):
        self.lock = threading.Lock()
        self.rows = []
        self.limit = limit
        self.counts = {}

    def add(self, kind, text, **extra):
        row = {"at": now_iso(), "kind": kind, "text": text}
        row.update(extra)
        with self.lock:
            self.rows.append(row)
            if len(self.rows) > self.limit:
                self.rows = self.rows[-self.limit:]
            self.counts[kind] = self.counts.get(kind, 0) + 1
        return row

    def tail(self, count=20):
        with self.lock:
            return list(self.rows[-count:])

    def snapshot(self):
        with self.lock:
            return {"counts": dict(self.counts), "rows": list(self.rows[-40:])}


class ProxyCache:
    """Reponses http gardees sur disque : le PC sert quand le reseau tombe."""

    def __init__(self):
        self.dir = os.path.join(DIRS["cache"], "proxy")
        os.makedirs(self.dir, exist_ok=True)
        self.lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.stores = 0

    def _path(self, url):
        digest = hashlib.sha1(url.encode("utf-8")).hexdigest()
        return os.path.join(self.dir, digest + ".json")

    def get(self, url, ttl=PROXY_CACHE_TTL):
        try:
            with open(self._path(url), "r", encoding="utf-8") as fh:
                entry = json.load(fh)
        except (OSError, ValueError):
            return None
        if entry.get("url") != url:
            return None
        if ttl and time.time() - float(entry.get("at") or 0) > ttl:
            return None
        try:
            entry["body"] = base64.b64decode(entry.get("body") or "")
        except (ValueError, TypeError):
            return None
        return entry

    def put(self, url, status, ctype, body):
        if len(body) > PROXY_CACHE_MAX:
            return False
        entry = {"url": url, "at": time.time(), "status": int(status),
                 "ctype": ctype or "", "body": base64.b64encode(body).decode("ascii")}
        try:
            atomic_json(self._path(url), entry)
        except OSError:
            return False
        with self.lock:
            self.stores += 1
        return True

    def stats(self):
        try:
            entries = len([n for n in os.listdir(self.dir) if n.endswith(".json")])
        except OSError:
            entries = 0
        return {"entries": entries, "hits": self.hits, "misses": self.misses,
                "stores": self.stores, "dir": self.dir}


def _tunnel(a, b):
    """Deux sens, deux threads, fermeture propre des deux cotes."""

    def copy(src, dst):
        try:
            while True:
                chunk = src.recv(32768)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    other = threading.Thread(target=copy, args=(b, a), daemon=True)
    other.start()
    copy(a, b)
    other.join(timeout=20)
    for sock in (a, b):
        try:
            sock.close()
        except OSError:
            pass


class _HostTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _HostConnHandler(socketserver.BaseRequestHandler):
    """Base commune : un plafond de connexions, jamais de thread sans fin."""

    def handle(self):
        if not HOST.slots.acquire(blocking=False):
            try:
                self.request.close()
            except OSError:
                pass
            return
        try:
            self.serve()
        except (OSError, ValueError):
            pass
        finally:
            HOST.slots.release()


class _ProxyHandler(_HostConnHandler):
    def serve(self):
        sock = self.request
        sock.settimeout(20)
        head = self._read_head(sock)
        if not head:
            return
        try:
            line, rest = head.split(b"\r\n", 1)
            method, target, _version = line.decode("latin-1").split(" ", 2)
        except ValueError:
            return self._reply(sock, 400, b"requete illisible")
        raw_headers, _, body = rest.partition(b"\r\n\r\n")
        headers = {}
        for raw in raw_headers.split(b"\r\n"):
            if b":" in raw:
                key, _, val = raw.partition(b":")
                headers[key.decode("latin-1").strip().lower()] = val.decode("latin-1").strip()
        try:
            need = int(headers.get("content-length") or 0)
        except ValueError:
            need = 0
        if need > PROXY_CACHE_MAX:
            return self._reply(sock, 413, b"corps trop gros")
        while need and len(body) < need:
            chunk = sock.recv(min(65536, need - len(body)))
            if not chunk:
                break
            body += chunk
        if not need and headers.get("transfer-encoding"):
            return self._reply(sock, 411, b"corps chunked non supporte")
        if method.upper() == "CONNECT":
            return self._connect(sock, target)
        return self._forward(sock, method, target, headers, body)

    @staticmethod
    def _read_head(sock, cap=65536):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                return b""
            data += chunk
            if len(data) > cap:
                return b""
        return data

    @staticmethod
    def _reply(sock, code, body, extra=None):
        head = "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n" % (
            code, http.client.responses.get(code, "OK"), len(body))
        for key, val in (extra or {}).items():
            head += "%s: %s\r\n" % (key, val)
        sock.sendall(head.encode("latin-1") + b"\r\n" + body)

    def _connect(self, sock, target):
        host, _, port = target.rpartition(":")
        if not host or not port.isdigit():
            return self._reply(sock, 400, b"cible illisible")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=15)
        except OSError as exc:
            HOST.log.add("proxy", "CONNECT %s refuse : %s" % (target, exc))
            return self._reply(sock, 502, b"amont refuse")
        sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        HOST.log.add("proxy", "CONNECT %s" % target)
        _tunnel(sock, upstream)

    def _forward(self, sock, method, target, headers, body):
        parts = urlsplit(target)
        if not parts.scheme:
            return self._reply(sock, 400, b"url absolue requise")
        if parts.scheme != "http":
            return self._reply(sock, 400, b"https passe par CONNECT")
        host = parts.hostname
        if not host:
            return self._reply(sock, 400, b"hote absent")
        port = parts.port or 80
        path = (parts.path or "/") + (("?" + parts.query) if parts.query else "")

        if method.upper() in ("GET", "HEAD"):
            hit = HOST.cache.get(target)
            if hit:
                HOST.cache.hits += 1
                HOST.log.add("proxy", "%s %s -> cache local, %d o"
                             % (method.upper(), target, len(hit["body"])))
                extra = {"X-Host-Cache": "hit",
                         "X-Host-Age": str(int(time.time() - float(hit.get("at") or 0)))}
                if hit.get("ctype"):
                    extra["Content-Type"] = hit["ctype"]
                return self._reply(sock, int(hit.get("status") or 200), hit["body"], extra)
            HOST.cache.misses += 1

        drop = ("proxy-connection", "connection", "keep-alive",
                "proxy-authorization", "accept-encoding")
        fwd = {k: v for k, v in headers.items() if k not in drop}
        if body and "content-length" not in fwd:
            fwd["content-length"] = str(len(body))
        conn = http.client.HTTPConnection(host, port, timeout=20)
        try:
            conn.request(method.upper(), path, body=body or None, headers=fwd)
            resp = conn.getresponse()
            data = resp.read(PROXY_CACHE_MAX)
            ctype = resp.getheader("Content-Type") or ""
            status = resp.status
        except (OSError, http.client.HTTPException) as exc:
            HOST.log.add("proxy", "%s %s echec : %s" % (method.upper(), target, exc))
            return self._reply(sock, 502, b"amont echec")
        finally:
            conn.close()

        if (method.upper() == "GET" and status == 200
                and any(kind in ctype for kind in ("json", "text", "javascript"))):
            HOST.cache.put(target, status, ctype, data)
        HOST.log.add("proxy", "%s %s -> %d, %d o"
                     % (method.upper(), target, status, len(data)))
        extra = {"X-Host-Cache": "miss"}
        if ctype:
            extra["Content-Type"] = ctype
        return self._reply(sock, status, data, extra)


class _SocksHandler(_HostConnHandler):
    def serve(self):
        sock = self.request
        sock.settimeout(20)
        head = self._recv(sock, 2)
        if len(head) < 2 or head[0] != 5:
            return
        methods = self._recv(sock, head[1])
        if len(methods) < head[1]:
            return
        sock.sendall(b"\x05\x00")
        req = self._recv(sock, 4)
        if len(req) < 4:
            return
        if req[1] != 1:
            return sock.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
        atyp = req[3]
        host = None
        if atyp == 1:
            host = socket.inet_ntoa(self._recv(sock, 4))
        elif atyp == 3:
            size = self._recv(sock, 1)
            if not size:
                return
            host = self._recv(sock, size[0]).decode("latin-1", "replace")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, self._recv(sock, 16))
        raws = self._recv(sock, 2)
        if not host or len(raws) < 2:
            return
        port = struct.unpack("!H", raws)[0]
        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except OSError as exc:
            HOST.log.add("socks", "CONNECT %s:%d refuse : %s" % (host, port, exc))
            return sock.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)
        local = upstream.getsockname()
        reply = (b"\x05\x00\x00\x01" + socket.inet_aton(local[0])
                 + struct.pack("!H", local[1]))
        sock.sendall(reply)
        HOST.log.add("socks", "CONNECT %s:%d" % (host, port))
        _tunnel(sock, upstream)

    @staticmethod
    def _recv(sock, count):
        data = b""
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                break
            data += chunk
        return data


def stun_binding_response(packet, peer):
    """Reponse STUN a une binding request, XOR-MAPPED-ADDRESS (RFC 5389)."""
    if len(packet) < 20 or struct.unpack("!H", packet[:2])[0] != 0x0001:
        return None
    if packet[4:8] != b"\x21\x12\xa4\x42":
        return None
    try:
        addr = ipaddress.ip_address(peer[0])
    except ValueError:
        return None
    txid = packet[8:20]
    cookie = b"\x21\x12\xa4\x42"
    if addr.version == 4:
        value = struct.pack("!BBH", 0, 1, peer[1] ^ 0x2112)
        value += bytes(a ^ b for a, b in zip(addr.packed, cookie))
        plain = struct.pack("!BBH", 0, 1, peer[1]) + addr.packed
    else:
        mask = cookie + txid
        value = struct.pack("!BBH", 0, 2, peer[1] ^ 0x2112)
        value += bytes(a ^ b for a, b in zip(addr.packed, mask))
        plain = struct.pack("!BBH", 0, 2, peer[1]) + addr.packed
    attrs = struct.pack("!HH", 0x0020, len(value)) + value
    attrs += struct.pack("!HH", 0x0001, len(plain)) + plain
    return struct.pack("!HH", 0x0101, len(attrs)) + cookie + txid + attrs


def dns_question(packet):
    """(qname, qtype, fin de la question) du premier enregistrement."""
    if len(packet) < 12:
        return None
    offset = 12
    labels = []
    while offset < len(packet) and packet[offset] != 0:
        size = packet[offset]
        if size > 63 or offset + 1 + size > len(packet):
            return None
        labels.append(packet[offset + 1:offset + 1 + size].decode("latin-1", "replace"))
        offset += 1 + size
    long_end = offset + 1 + 4
    if long_end > len(packet):
        return None
    qtype = struct.unpack("!H", packet[offset + 1:offset + 3])[0]
    return (".".join(labels).lower(), qtype, long_end)


def dns_local_answer(packet, qname, qtype, qend):
    """Reponse A locale : host.local et compagnie pointent sur 127.0.0.1."""
    ip = DNS_LOCAL_NAMES.get(qname)
    if not ip or qtype != 1:
        return None
    header = (packet[:2] + struct.pack("!H", 0x8180)
              + struct.pack("!HHHH", 1, 1, 0, 0))
    answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
              + socket.inet_aton(ip))
    return header + packet[12:qend] + answer


def dns_error(packet, qend, rcode=2):
    """SERVFAIL quand aucun amont ne repond, sans laisser le client pendu."""
    if not qend:
        return None
    header = (packet[:2] + struct.pack("!H", 0x8180 | (rcode & 0x0F))
              + struct.pack("!HHHH", 1, 0, 0, 0))
    return header + packet[12:qend]


class _StunServer(threading.Thread):
    def __init__(self, bind, port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind, port))
        self.sock.settimeout(1.0)
        self.bind, self.port = self.sock.getsockname()[:2]
        self.stop_event = threading.Event()

    def run(self):
        while not self.stop_event.is_set():
            try:
                packet, peer = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            answer = stun_binding_response(packet, peer)
            if answer:
                try:
                    self.sock.sendto(answer, peer)
                    HOST.log.add("stun", "binding %s:%d" % (peer[0], peer[1]))
                except OSError:
                    pass

    def stop(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass


class _DnsServer(threading.Thread):
    def __init__(self, bind, port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind, port))
        self.sock.settimeout(1.0)
        self.bind, self.port = self.sock.getsockname()[:2]
        self.stop_event = threading.Event()
        self.cache = {}
        self.cache_lock = threading.Lock()

    def run(self):
        while not self.stop_event.is_set():
            try:
                packet, peer = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                answer = self._handle(packet)
            except Exception:
                answer = None
            if answer:
                try:
                    self.sock.sendto(answer, peer)
                except OSError:
                    pass

    def _handle(self, packet):
        parsed = dns_question(packet)
        if not parsed:
            return None
        qname, qtype, qend = parsed
        local = dns_local_answer(packet, qname, qtype, qend)
        if local:
            HOST.log.add("dns", "%s -> 127.0.0.1 (local)" % qname)
            return local
        key = (qname, qtype)
        with self.cache_lock:
            hit = self.cache.get(key)
            if hit and time.time() - hit[0] < 60:
                HOST.log.add("dns", "%s -> cache" % qname)
                return hit[1]
        for upstream in HOST.dns_upstreams():
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.settimeout(1.5)
            try:
                probe.sendto(packet, (upstream, 53))
                data, _peer = probe.recvfrom(4096)
            except OSError:
                continue
            finally:
                probe.close()
            with self.cache_lock:
                self.cache[key] = (time.time(), data)
            HOST.log.add("dns", "%s -> %s" % (qname, upstream))
            return data
        HOST.log.add("dns", "%s -> aucun amont" % qname)
        return dns_error(packet, qend)

    def stop(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass


class HostStack:
    """Le PC heberge : proxy HTTP/CONNECT, SOCKS5, STUN, DNS et cache disque."""

    def __init__(self):
        self.lock = threading.Lock()
        self.log = HostLog()
        self.cache = ProxyCache()
        self.slots = threading.BoundedSemaphore(HOST_SLOTS)
        self.servers = {}
        self.workers = {}
        self.ports = dict(HOST_DEFAULT_PORTS)
        self.bind = "127.0.0.1"
        self.started_at = None

    def running(self):
        with self.lock:
            return bool(self.servers)

    def status(self):
        with self.lock:
            services = []
            for name in ("proxy", "socks", "stun", "dns"):
                entry = self.servers.get(name) or {}
                services.append({
                    "name": name,
                    "kind": HOST_SERVICE_KIND[name],
                    "up": bool(entry),
                    "port": entry.get("port") or self.ports.get(name),
                    "bind": self.bind,
                })
            return {
                "up": bool(self.servers),
                "bind": self.bind,
                "started_at": self.started_at,
                "services": services,
                "cache": self.cache.stats(),
                "counts": self.log.snapshot()["counts"],
                "log": self.log.tail(20),
                "pac": "/proxy.pac",
                "note": ("le contenu est garde pour http GET ; https passe en tunnel, "
                         "rien n'est dechiffre ni stocke"),
            }

    def start(self, ports=None, bind=None):
        if self.running():
            return self.status()
        if ports:
            self.ports.update({k: int(v) for k, v in ports.items()
                               if k in HOST_DEFAULT_PORTS and v is not None})
        if bind:
            self.bind = bind
        self.started_at = now_iso()

        for name, handler in (("proxy", _ProxyHandler), ("socks", _SocksHandler)):
            base = self.ports[name]
            server, last = None, None
            for attempt in range(10):
                want = (base + attempt) if base else 0
                try:
                    server = _HostTCPServer((self.bind, want), handler)
                    break
                except OSError as exc:
                    last = exc
            if server is None:
                self.log.add("host", "%s indisponible sur %s:%s : %s"
                             % (name, self.bind, base, last))
                continue
            self.ports[name] = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            with self.lock:
                self.servers[name] = {"port": server.server_address[1]}
                self.workers[name] = (thread, server)
            self.log.add("host", "%s ecoute sur %s:%d"
                         % (name, self.bind, server.server_address[1]))

        for name, worker in (("stun", _StunServer), ("dns", _DnsServer)):
            base = self.ports[name]
            thread, last = None, None
            for attempt in range(10):
                want = (base + attempt) if base else 0
                try:
                    thread = worker(self.bind, want)
                    break
                except OSError as exc:
                    last = exc
            if thread is None:
                self.log.add("host", "%s indisponible sur %s:%s : %s"
                             % (name, self.bind, base, last))
                continue
            self.ports[name] = thread.port
            thread.start()
            with self.lock:
                self.servers[name] = {"port": thread.port}
                self.workers[name] = (thread, None)
            self.log.add("host", "%s ecoute sur %s:%d" % (name, self.bind, thread.port))

        return self.status()

    def stop(self):
        with self.lock:
            servers, workers = dict(self.servers), dict(self.workers)
            self.servers, self.workers = {}, {}
        for name, (_thread, server) in workers.items():
            if server is not None:
                try:
                    server.shutdown()
                    server.server_close()
                except OSError:
                    pass
        for name in ("stun", "dns"):
            entry = workers.get(name)
            if entry:
                worker = entry[0]
                if hasattr(worker, "stop"):
                    worker.stop()
                worker.join(timeout=3)
        self.log.add("host", "arret")
        return self.status()

    def dns_upstreams(self):
        servers = []
        if os.name == "nt":
            try:
                import winreg
                key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters")
                for value_name in ("NameServer", "DhcpNameServer"):
                    try:
                        value = str(winreg.QueryValueEx(key, value_name)[0])
                    except OSError:
                        continue
                    for part in re.split(r"[,\s]+", value):
                        if valid_ip(part) and part not in servers:
                            servers.append(part)
            except OSError:
                pass
        else:
            try:
                with open("/etc/resolv.conf", "r", encoding="utf-8") as fh:
                    for line in fh:
                        fields = line.split()
                        if len(fields) >= 2 and fields[0] == "nameserver":
                            if valid_ip(fields[1]) and fields[1] not in servers:
                                servers.append(fields[1])
            except OSError:
                pass
        for fallback in ("1.1.1.1", "9.9.9.9"):
            if fallback not in servers:
                servers.append(fallback)
        return servers[:3]

    def proxy_port(self):
        with self.lock:
            entry = self.servers.get("proxy") or {}
            return entry.get("port") or self.ports["proxy"]

    def pac(self):
        port = self.proxy_port()
        return ("function FindProxyForURL(url, host) {\n"
                "  if (isPlainHostName(host) || host == \"127.0.0.1\" || host == \"localhost\")\n"
                "    return \"DIRECT\";\n"
                "  return \"PROXY 127.0.0.1:%d; DIRECT\";\n"
                "}\n" % port)


HOST = HostStack()


def parse_host_ports(spec):
    """'proxy,socks,stun,dns' -> dict ; 0 laisse l'OS choisir."""
    order = ("proxy", "socks", "stun", "dns")
    out = {}
    parts = [p.strip() for p in str(spec or "").split(",") if p.strip()]
    for name, value in zip(order, parts):
        try:
            out[name] = int(value)
        except ValueError:
            continue
    return out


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
        # L'UI est un seul document inline : la moindre copie en cache sert une
        # version morte du script. Jamais de cache.
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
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
        if route == "/api/host":
            return self._send(200, HOST.status())
        if route == "/proxy.pac":
            return self._send(200, HOST.pac(),
                              "application/x-ns-proxy-autoconfig")
        return self._send(404, {"error": "route inconnue"})

    def do_POST(self):
        route = urllib.parse.urlparse(self.path).path
        payload = self._body()

        if route in ("/api/harvest", "/api/frame", "/api/audio", "/api/plain"):
            EXT_LINK["seen"] = time.time()
            EXT_LINK["frames"] = (EXT_LINK.get("frames") or 0) + 1
            return self._send(200, route_hook(route, payload))

        if route == "/api/hello":
            EXT_LINK["seen"] = time.time()
            EXT_LINK["version"] = str(payload.get("ext") or "")[:24] or None
            with AUTO.lock:
                AUTO.status["ext_online"] = True
                AUTO.status["last"] = "extension connectee"
                if AUTO.status.get("error") in ("extension absente", None):
                    AUTO.status["error"] = None
            return self._send(200, {"ok": True, "version": VERSION,
                                    "api": "http://127.0.0.1:%d" % self.server.server_port})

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

        if route == "/api/provider":
            return self._send(200, STORE.set_provider(
                payload.get("session") or "default",
                payload.get("provider"), payload.get("name"),
                payload.get("email"), payload.get("username")))

        if route == "/api/email":
            return self._send(200, STORE.set_email(
                payload.get("session") or "default", payload.get("email")))

        if route == "/api/email/check":
            return self._send(200, email_chain(str(payload.get("email") or ""),
                                               verify_mail=bool(payload.get("smtp", True))))

        if route == "/api/auth":
            return self._send(200, auth_report(fresh=bool(payload.get("fresh"))))

        if route == "/api/directory":
            return self._send(200, directory_search(
                name=payload.get("name"), city=payload.get("city"),
                cap=int(payload.get("cap") or 400),
                limit=int(payload.get("limit") or 40)))

        if route == "/api/account":
            return self._send(200, STORE.find_account(
                payload.get("session") or "default",
                city=payload.get("city"),
                cap=int(payload.get("cap") or ANON_DEPTH)))

        if route == "/api/facehunt":
            return self._send(200, STORE.start_face_hunt(
                payload.get("session") or "default",
                city=payload.get("city"),
                cap=int(payload.get("cap") or 400),
                threshold=int(payload.get("threshold") or 14)))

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
                return self._send(200, AUTO.launch(
                    payload.get("url") or "https://ome.tv/",
                    mode=str(payload.get("mode") or "own")))
            if action == "install":
                return self._send(200, install_extension(self.server.server_port))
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

        if route == "/api/host":
            action = str(payload.get("action") or "status")
            ports = payload.get("ports") or None
            bind = payload.get("bind") or None
            if action == "start":
                return self._send(200, HOST.start(ports, bind))
            if action == "stop":
                return self._send(200, HOST.stop())
            if action == "restart":
                HOST.stop()
                return self._send(200, HOST.start(ports, bind))
            return self._send(200, HOST.status())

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
    ext = write_extension(real)
    print(BANNER % {"url": url, "root": ROOT, "ext": ext,
                    "auto": "ON (extension, Chrome par defaut)" if auto else "OFF",
                    "host": ", ".join("%s:%d" % (s["name"], s["port"])
                                      for s in HOST.status()["services"] if s["up"])
                    or "off (--host)"})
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
  Extension : %(ext)s
  Auto      : %(auto)s
  Hebergeur : %(host)s
  ------------------------------------------------
  ton Chrome, ton profil, ta camera. l'extension fait le reste.
  premier lancement : bouton "Extension" dans l'UI, une fois.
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
    # pas d'assert : --optimize 2 les supprime, un test muet ne teste rien
    if not (len(pkt) == 20 and pkt[:2] == b"\x00\x01"):
        print("[3] entete STUN -> ECHEC (longueur %d)" % len(pkt))
        ok = False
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

    # --- couche compte : forme du UserId, pivots, moyen de connexion -------
    v4 = decode_userid("f47ac10b-58cc-4372-a567-0e02b2c3d479")
    v4b = decode_userid("uSvvyjmj3azLC8tQvV7C_w")
    junk = decode_userid("pas-un-identifiant")
    uid_ok = (v4.get("kind") == "uuid" and v4.get("version") == 4
              and v4b.get("kind") == "opaque16"
              and junk.get("kind") == "opaque")
    print("[18] forme du UserId -> %s (%s v%s / %s / %s)" % (
        "ok" if uid_ok else "ECHEC", v4.get("kind"), v4.get("version"),
        v4b.get("kind"), junk.get("kind")))
    ok &= bool(uid_ok)

    piv = provider_pivots("facebook", name="Jean Dupont", email="jean@x.fr")
    detected = provider_detect("connect with facebook or google")
    piv_ok = (len([p for p in piv if p.get("url")]) >= 4
              and provider_pivots("myspace") == []
              and any(d.get("provider") == "facebook" for d in detected))
    print("[19] pivots par provider -> %s (%d liens)" % (
        "ok" if piv_ok else "ECHEC", len([p for p in piv if p.get("url")])))
    ok &= bool(piv_ok)

    declared = login_block(
        {"provider": {"provider": "google", "label": "Google", "name": "Marie Curie",
                      "email": "marie@x.fr", "username": "mcurie"},
         "peer_userid": "f47ac10b-58cc-4372-a567-0e02b2c3d479"},
        {"own": {"UserId": "aaa"}, "peer": {"UserId": "bbb", "Gender": 1}})
    login_ok = (declared.get("active_provider") == "google"
                and declared.get("evidence", "").startswith("declare")
                and declared.get("peer_fields", {}).get("Gender") == 1
                and len(declared.get("pivots") or []) >= 3)
    print("[20] moyen de connexion -> %s (%s)" % (
        "ok" if login_ok else "ECHEC", declared.get("active_label")))
    ok &= bool(login_ok)

    # decodeur JPEG maison : une vignette construite a la main, hors reseau
    mini = base64.b64decode(
        "/9j/2wBDABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"
        "EBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAALCAAgACABAREA/8QAGwAAAAAIAAAAAAAA"
        "AAAAAAAAAAECAwQFBgf/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oACAEBAAA/AANQag1BqDUGoNQagy5l"
        "zLmXMuZcy7//2Q==")
    msig = jpeg_signature(mini)
    jpeg_ok = (msig["dhash"] == "000000002a2a2a2a" and msig["width"] == 32
               and msig["components"] == 1)
    print("[21] decodeur JPEG DC sans PIL -> %s (%s, %dx%d)" % (
        "ok" if jpeg_ok else "ECHEC", msig["dhash"], msig["width"], msig["height"]))
    ok &= bool(jpeg_ok)

    pl = PlainLog()
    pl.add("in", '{"UserId":"peer-1","Gender":2,"Country":"FR"}')
    pl.add("out", 'L{"FirstLogin":true,"UserId":"moi"}')
    plsnap = pl.snapshot()
    plain_ok = (plsnap["peer"].get("UserId") == "peer-1"
                and plsnap["peer"].get("Gender") == 2
                and plsnap["own"].get("UserId") == "moi")
    print("[22] capture en clair (TextEncoder) -> %s (%s)" % (
        "ok" if plain_ok else "ECHEC", plsnap["peer"].get("Country")))
    ok &= bool(plain_ok)

    saved_cities = dict(CITY_INDEX)
    try:
        CITY_INDEX.clear()
        CITY_INDEX["Paris"] = 264341084
        cities_save(force=True)
        CITY_INDEX.clear()
        villes = cities_load()
        city_ok = villes >= 1 and city_id_cached("Paris") == 264341084
    finally:
        # on remet la vraie table et on reecrit le cache tel qu'il etait
        CITY_INDEX.clear()
        CITY_INDEX.update(saved_cities)
        cities_save(force=True)
    print("[23] table ville -> cityId persistee -> %s" % ("ok" if city_ok else "ECHEC"))
    ok &= bool(city_ok)

    # [24] jointure compte : UserId du lobby -> profil d'annuaire
    avatar_url = ("https://cdn.ometv.chat/uploads/users/"
                  "feffad5b-7940-4bdd-8e4d-9053f6392164/thumb_1795615502.jpg")
    avatar_uuid = uuid_from_avatar(avatar_url)
    uid_peer = "_v-tW3lAS92OTZBT9jkhZA"
    decoded, form = uuid_from_userid(uid_peer)
    saved_uuids = dict(UUID_INDEX)
    try:
        UUID_INDEX.clear()
        uuid_index_users([{"id": 1, "firstName": "Test", "lastName": "Pair",
                           "city": "Agonac", "croppedAvatar": avatar_url,
                           "profile_path": "/id1"}], persist=False)
        joined = peer_account(uid_peer)
        mismatch = peer_account("uSvvyjmj3azLC8tQvV7C_w")
    finally:
        UUID_INDEX.clear()
        UUID_INDEX.update(saved_uuids)
    account_ok = (avatar_uuid == decoded
                  and (joined.get("profile") or {}).get("id") == 1
                  and joined.get("status") == "exact"
                  and mismatch.get("status") == "absent-index")
    print("[24] jointure compte (UserId -> profil) -> %s (%s)" % (
        "ok" if account_ok else "ECHEC", form))
    ok &= bool(account_ok)

    # [25] extension : manifest v3 + relais par service worker
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        ext_dir = write_extension(8765, target=tmp)
        man = load_json(os.path.join(ext_dir, "manifest.json"), {})
        sw = ""
        try:
            with open(os.path.join(ext_dir, "sw.js"), encoding="utf-8") as fh:
                sw = fh.read()
        except OSError:
            pass
        ext_ok = (man.get("manifest_version") == 3
                  and (man.get("background") or {}).get("service_worker") == "sw.js"
                  and "chrome.runtime.onMessage" in sw
                  and "127.0.0.1:8765" in sw
                  and "8781" in sw
                  and os.path.isfile(os.path.join(ext_dir, "bridge.js"))
                  and os.path.isfile(os.path.join(ext_dir, "hook.js")))
    print("[25] extension (service worker + hook) -> %s" % ("ok" if ext_ok else "ECHEC"))
    ok &= bool(ext_ok)

    # [26] skip : nouveau pair = ancienne session fermee, plus de fiche fantome
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        saved = (STORE.path, STORE.sessions, STORE.pages, STORE.alias)
        STORE.path = os.path.join(tmp, "state.json")
        STORE.sessions, STORE.pages, STORE.alias = {}, {}, {}
        try:
            def _sdp(fp, ufrag, ip):
                return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
                        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
                        "a=fingerprint:sha-256 %s\r\na=ice-ufrag:%s\r\n"
                        "a=candidate:1 1 udp 2122260223 %s 5555 typ srflx "
                        "raddr 0.0.0.0 rport 0\r\n" % (fp, ufrag, ip))

            page = "pg-selftest"
            STORE.add({"type": "pc", "page": page,
                       "data": {"id": "pcA", "config": {}}})
            STORE.add({"type": "sdp", "page": page,
                       "data": {"id": "pcA", "origin": "remote",
                                "sdp": _sdp("AA:BB", "uf1", "198.51.100.7")}})
            STORE.add({"type": "pc", "page": page,
                       "data": {"id": "pcB", "config": {}}})
            STORE.add({"type": "sdp", "page": page,
                       "data": {"id": "pcB", "origin": "remote",
                                "sdp": _sdp("CC:DD", "uf2", "198.51.100.8")}})
            skip_ok = (STORE.sessions["pcA"].get("closed_at") is not None
                       and STORE.cancelled("pcA")
                       and not STORE.cancelled("pcB")
                       and STORE.pages.get(page) == "pcB")
            # meme PC reutilise : la nouvelle empreinte DTLS doit tourner la fiche
            STORE.add({"type": "sdp", "page": page,
                       "data": {"id": "pcB", "origin": "remote",
                                "sdp": _sdp("EE:FF", "uf3", "198.51.100.9")}})
            rotated = STORE.alias.get("pcB")
            skip_ok = bool(skip_ok and rotated
                           and STORE.sessions["pcB"].get("closed_at")
                           and STORE.pages.get(page) == rotated
                           and [c["address"] for c in STORE.sessions[rotated]["candidates"]]
                           == ["198.51.100.9"])
        finally:
            STORE.path, STORE.sessions, STORE.pages, STORE.alias = saved
    print("[26] skip -> nouvelle session -> %s" % ("ok" if skip_ok else "ECHEC"))
    ok &= bool(skip_ok)

    # [27] acces reseau : LAN, cellulaire CGNAT, datacenter
    def _cand(addr, ctype, scope):
        return {"address": addr, "type": ctype, "scope": scope, "origin": "remote"}

    lan_session = {"candidates": [_cand("192.168.1.24", "host", "lan"),
                                  _cand("203.0.113.9", "srflx", "wan")],
                   "peer": {"remote": {"candidate_type": "srflx",
                                       "protocol": "udp", "port": 5000}}}
    lan_conn = [{"ip": "203.0.113.9", "mobile": False, "proxy": False,
                 "hosting": False, "isp": "Orange", "as_holder": "Orange SAS"}]
    cell_session = {"candidates": [_cand("100.64.7.9", "srflx", "wan")],
                    "peer": {"remote": {"candidate_type": "relay",
                                        "relay": "turn:relay.example:3478"}}}
    cell_conn = [{"ip": "100.64.7.9", "mobile": True, "proxy": False,
                  "hosting": False, "isp": "Orange", "as_holder": "Orange SAS"}]
    dc_conn = [{"ip": "198.51.100.9", "mobile": False, "proxy": False,
                "hosting": True, "isp": "OVH", "as_holder": "OVH SAS"}]
    a_lan = access_block(lan_session, lan_conn)
    a_cell = access_block(cell_session, cell_conn)
    a_dc = access_block({"candidates": [], "peer": {}}, dc_conn)
    access_ok = (a_lan["kind"] == "lan" and "Wi-Fi" in a_lan["label"]
                 and a_lan["lan"] == "192.168.1.24"
                 and a_cell["kind"] == "cellular" and a_cell["cgnat"]
                 and a_cell["relay_used"]
                 and a_dc["kind"] == "datacenter" and a_dc["confidence"] == "fiable")
    print("[27] acces reseau (LAN/cellulaire/datacenter) -> %s"
          % ("ok" if access_ok else "ECHEC"))
    ok &= bool(access_ok)

    # [28] appareil/box : IP LAN, passerelle deduite, marque, identite, email
    dev_cands = [{"address": "192.168.1.24", "type": "host", "scope": "lan",
                  "origin": "remote", "port": 5000},
                 {"address": "203.0.113.9", "type": "srflx", "scope": "wan",
                  "origin": "remote", "port": 5000}]
    dev_conn = [{"ip": "203.0.113.9", "isp": "Orange", "org": "Orange",
                 "rdns": "1-2-3-4.abo.orange.fr", "as_holder": "Orange SAS",
                 "mobile": False}]
    dev_acct = {"status": "exact",
                "profile": {"first": "Dylan", "last": "M", "age": 29,
                            "city": "Agonac"}}
    dv = device_block({"candidates": dev_cands, "peer": {}}, dev_conn, dev_acct)
    dev_ok = (dv["device_ip"] == "192.168.1.24"
              and dv["gateway_guess"] == ["192.168.1.1"]
              and "Livebox" in (dv["box_brand"] or "")
              and dv["public_ip"] == "203.0.113.9"
              and dv["identity"].get("first") == "Dylan"
              and dv["email"]["value"] is None
              and dv["residential"])
    print("[28] appareil/box (LAN, passerelle, marque, identite) -> %s"
          % ("ok" if dev_ok else "ECHEC"))
    ok &= bool(dev_ok)

    # [29] hebergeur local : proxy + cache disque, SOCKS5, STUN, DNS
    class _Stub(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"ok": true, "upstream": "stub"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            payload = self.rfile.read(size) if size else b""
            body = b'{"posted": %d}' % len(payload)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    upstream_port = upstream.server_address[1]
    target = "http://127.0.0.1:%d/stub.json?t=%d" % (upstream_port, int(time.time()))

    def proxy_get(url):
        sock = socket.create_connection(("127.0.0.1", host_ports["proxy"]), timeout=5)
        sock.sendall(("GET %s HTTP/1.1\r\nHost: stub\r\nConnection: close\r\n\r\n"
                      % url).encode())
        blob = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            blob += chunk
        sock.close()
        head, _, body = blob.partition(b"\r\n\r\n")
        return head.decode("latin-1", "replace"), body

    def proxy_post(url, payload):
        sock = socket.create_connection(("127.0.0.1", host_ports["proxy"]), timeout=5)
        request = ("POST %s HTTP/1.1\r\nHost: stub\r\nContent-Length: %d\r\n"
                   "Connection: close\r\n\r\n" % (url, len(payload)))
        sock.sendall(request.encode() + payload)
        blob = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            blob += chunk
        sock.close()
        head, _, body = blob.partition(b"\r\n\r\n")
        return head.decode("latin-1", "replace"), body

    def socks_get(host, port, path):
        sock = socket.create_connection(("127.0.0.1", host_ports["socks"]), timeout=5)
        sock.sendall(b"\x05\x01\x00")
        greet = sock.recv(2)
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host)
                     + struct.pack("!H", port))
        reply = sock.recv(10)
        sock.sendall(("GET %s HTTP/1.1\r\nHost: stub\r\nConnection: close\r\n\r\n"
                      % path).encode())
        blob = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            blob += chunk
        sock.close()
        return greet, reply, blob

    host_state = HOST.start({"proxy": 0, "socks": 0, "stun": 0, "dns": 0})
    host_ports = {s["name"]: s["port"] for s in host_state["services"]}
    miss_ok = hit_ok = socks_ok = stun_ok = dns_ok = post_ok = False
    try:
        head, body = proxy_get(target)
        miss_ok = ("x-host-cache: miss" in head.lower() and b'"stub"' in body)

        head, body = proxy_post("http://127.0.0.1:%d/post" % upstream_port, b"hello")
        post_ok = (" 200 " in head and b'"posted": 5' in body)

        greet, reply, blob = socks_get("127.0.0.1", upstream_port,
                                       "/stub.json?t=socks")
        socks_ok = greet == b"\x05\x00" and reply[:2] == b"\x05\x00" and b'"stub"' in blob

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(3)
        txid = b"selftest-123"
        udp.sendto(struct.pack("!HH", 0x0001, 0) + b"\x21\x12\xa4\x42" + txid,
                   ("127.0.0.1", host_ports["stun"]))
        resp, _peer = udp.recvfrom(2048)
        udp.close()
        stun_ok = (struct.unpack("!H", resp[:2])[0] == 0x0101
                   and resp[8:20] == txid
                   and b"\x00\x20\x00\x08" in resp[20:])

        query = b"".join(bytes([len(p)]) + p.encode()
                         for p in "host.local".split(".")) + b"\x00"
        query += struct.pack("!HH", 1, 1)
        packet = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + query
        dnss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dnss.settimeout(3)
        dnss.sendto(packet, ("127.0.0.1", host_ports["dns"]))
        answer, _peer = dnss.recvfrom(2048)
        dnss.close()
        dns_ok = (struct.unpack("!H", answer[6:8])[0] == 1
                  and b"\x7f\x00\x00\x01" in answer)

        upstream.shutdown()
        upstream.server_close()
        head, body = proxy_get(target)
        hit_ok = ("x-host-cache: hit" in head.lower() and b'"stub"' in body)
    finally:
        HOST.stop()
        try:
            upstream.server_close()
        except OSError:
            pass

    host_ok = (bool(host_ports.get("proxy")) and bool(host_ports.get("socks"))
               and bool(host_ports.get("stun")) and bool(host_ports.get("dns"))
               and miss_ok and hit_ok and socks_ok and stun_ok and dns_ok
               and post_ok and not HOST.status()["up"])
    print("[29] hebergeur local (proxy/SOCKS/STUN/DNS + cache) -> %s"
          % ("ok" if host_ok else "ECHEC"))
    ok &= bool(host_ok)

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
    parser.add_argument("--host", action="store_true",
                        help="heberge proxy HTTP, SOCKS5, STUN et DNS sur ce PC")
    parser.add_argument("--host-bind", default="127.0.0.1", metavar="ADDR",
                        help="interface des services heberges (0.0.0.0 pour le LAN)")
    parser.add_argument("--host-ports", default="8899,8898,3478,5353", metavar="CSV",
                        help="ports proxy,socks,stun,dns (0 = automatique)")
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
                        help="installe l'extension (dossier + chrome://extensions)")
    parser.add_argument("--profile-debug", action="store_true",
                        help="force l'ancien mode : profil dedie + port de debug")
    parser.add_argument("--launch", action="store_true",
                        help="ouvre ome.tv dans ton Chrome habituel")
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
        print(json.dumps(install_extension(args.port), indent=2, ensure_ascii=False))
        return 0

    if args.launch:
        AUTO.set_port(args.port)
        out = AUTO.launch(mode="debug" if args.profile_debug else "own")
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

    if args.host:
        state = HOST.start(parse_host_ports(args.host_ports), args.host_bind)
        up = [s for s in state["services"] if s["up"]]
        print("[=] hebergeur local : %s"
              % (", ".join("%s:%d" % (s["name"], s["port"]) for s in up) or "aucun service"))
        for row in state["log"]:
            if row.get("kind") == "host":
                print("    " + row["text"])

    return serve(args.port, not args.no_browser, not args.no_auto)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
