#!/usr/bin/env python3
"""جمع‌آوری کانفیگ V2Ray امن اروپا/آمریکا/کانادا و پست در @danhiil.

مثل hesam2026gh: از aggregatorهای عمومی GitHub جمع می‌شود، فیلتر امنیتی
(حذف allowInsecure، متن ساده بدون TLS و رمز ضعیف Shadowsocks) اعمال
می‌شود، با sing-box تست واقعی و پینگ گرفته می‌شود، کشور واقعی آی‌پی
خروجی چک می‌شود و فقط اروپا + آمریکا + کانادا می‌ماند. ده کانفیگ چرخشی
انتخاب و سر دقیقه رند پانزده‌دقیقه‌ای در کانال پست می‌شود.
برای تست بدون پست: DRY_RUN=1
"""
import base64
import html
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/0xradikal/Free-v2ray-Configs/main/all/configs.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/all",
    "https://t.me/s/FreakConfig",
    "https://t.me/s/networknim",
    "https://t.me/s/MsV2ray",
    "https://t.me/s/foxrayiran",
    "https://t.me/s/DailyV2RY",
    "https://t.me/s/EliV2ray",
    "https://t.me/s/ServerNett",
    "https://t.me/s/proxystore11",
    "https://t.me/s/v2rayng_fa2",
    "https://t.me/s/v2rayng_org",
    "https://t.me/s/V2rayNGvpni",
    "https://t.me/s/v2rayNG_VPNN",
    "https://t.me/s/FreeVlessVpn",
    "https://t.me/s/vmess_vless_v2rayng",
    "https://t.me/s/PrivateVPNs",
    "https://t.me/s/vmessiran",
    "https://t.me/s/Outline_Vpn",
    "https://t.me/s/V2rayNG3",
    "https://t.me/s/napsternetv_config",
    "https://t.me/s/V2Ray_FreedomIran",
    "https://t.me/s/v2ray_for_free",
    "https://t.me/s/configV2rayForFree",
    "https://t.me/s/FreeV2rays",
    "https://t.me/s/DigiV2ray",
    "https://t.me/s/freev2rayssr",
    "https://t.me/s/v2rayn_server",
    "https://t.me/s/Shadowlinkserverr",
    "https://t.me/s/V2RAY_NEW",
    "https://t.me/s/v2RayChannel",
    "https://t.me/s/configV2rayNG",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/HEAD/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/Argh94/Proxy-List/HEAD/All_Config.txt",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/HEAD/configtg.txt",
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/HEAD/sublinks/mix.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/HEAD/sub/mix",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/HEAD/server.txt",
    "https://raw.githubusercontent.com/lagzian/SS-Collector/HEAD/subscription-all.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/HEAD/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/V2rayRoot/V2RayConfig/HEAD/Config/vless.txt",
    "https://raw.githubusercontent.com/snakem982/proxypool/HEAD/source/v2ray-2.txt",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/HEAD/sub/subs.txt",
    "https://raw.githubusercontent.com/free18/v2ray/HEAD/v.txt",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/HEAD/sub",
]
POST_COUNT = 10
# Seen is a short memory, not a permanent ban: a config may be reused
# once its last post is older than this window (see select_ten for the
# oldest-first fallback that still fills a post when the pool is small).
SEEN_TTL_SECONDS = 24 * 60 * 60
SEEN_MAX_KEYS = 20000
MAX_PER_COUNTRY = 3
MAX_CANDIDATES = int(os.environ.get("MAX_CANDIDATES", "400"))
WORKERS = int(os.environ.get("WORKERS", "40"))

# ---------------------------------------------------------------- countries
EU = {
    "DE", "FR", "NL", "FI", "SE", "NO", "DK", "PL", "IT", "ES", "CH", "AT",
    "BE", "IE", "PT", "CZ", "SK", "HU", "GR", "HR", "SI", "RO", "BG", "EE",
    "LV", "LT", "LU", "MT", "IS", "GB", "UA", "RS", "AL", "BA", "ME", "MK",
    "MD", "TR",
}
US_CA = {"US", "CA"}
ALLOWED = EU | US_CA

WORDS = {
    "germany": "DE", "france": "FR", "netherlands": "NL", "holland": "NL",
    "finland": "FI", "sweden": "SE", "norway": "NO", "denmark": "DK",
    "poland": "PL", "italy": "IT", "spain": "ES", "switzerland": "CH",
    "austria": "AT", "belgium": "BE", "ireland": "IE", "portugal": "PT",
    "czech": "CZ", "greece": "GR", "croatia": "HR", "romania": "RO",
    "bulgaria": "BG", "estonia": "EE", "latvia": "LV", "lithuania": "LT",
    "kingdom": "GB", "england": "GB", "london": "GB", "ukraine": "UA",
    "turkey": "TR", "turkiye": "TR", "united states": "US", "usa": "US",
    "america": "US", "canada": "CA", "mexico": "MX", "brazil": "BR",
    "argentina": "AR", "chile": "CL", "colombia": "CO", "peru": "PE",
    "venezuela": "VE", "ecuador": "EC", "uruguay": "UY", "paraguay": "PY",
    "bolivia": "BO", "costa rica": "CR", "panama": "PA",
}

IP_SERVICES = [
    "https://api.ipify.org",
    "https://icanhazip.com",
    "https://ifconfig.me/ip",
    "https://ident.me",
]
GEO_BATCH_URL = "http://ip-api.com/batch"


def flag_to_cc(text):
    """Decode flag emojis (regional-indicator pairs) to ISO country codes."""
    ris = [ord(c) - 0x1F1E6 for c in text if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    out = []
    for i in range(0, len(ris) - 1, 2):
        out.append(chr(65 + ris[i]) + chr(65 + ris[i + 1]))
    return out


def hint_countries(name):
    """Countries hinted by the config name (flag emoji / country word /
    standalone ISO token). Only a pre-filter hint, never the verdict."""
    decoded = urllib.parse.unquote(name or "")
    found = set(flag_to_cc(decoded))
    low = decoded.lower()
    for word, cc in WORDS.items():
        if word in low:
            found.add(cc)
    for tok in re.findall(r"[A-Za-z]{2}", decoded):
        if tok.upper() in ALLOWED:
            # only accept a token when it stands alone, not inside a word
            if re.search(r"(?<![A-Za-z])" + re.escape(tok) + r"(?![A-Za-z])",
                         decoded):
                found.add(tok.upper())
    return {c for c in found if c in ALLOWED}


def b64decode(data):
    data = data.strip()
    data += "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data)


def _truthy_insecure(value):
    """True when a config value means 'skip TLS certificate verification'."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _insecure_param(q, get):
    """True when any of the insecure-TLS query params is truthy."""
    return any(_truthy_insecure(get(k)) for k in
               ("allowInsecure", "insecure", "skip-cert-verify"))


# ---------------------------------------------------------------- parsing
def split_link(line):
    """Return (scheme, body, name) for one subscription link."""
    if "#" in line:
        main, name = line.split("#", 1)
        name = urllib.parse.unquote(name)
    else:
        main, name = line, ""
    scheme, _, body = main.partition("://")
    return scheme.lower(), body, name


def parse_vless(body):
    u = urllib.parse.urlparse("vless://" + body)
    q = urllib.parse.parse_qs(u.query)
    get = lambda k, d="": q.get(k, [d])[0]
    return {
        "type": "vless",
        "uuid": urllib.parse.unquote(u.username or ""),
        "server": u.hostname or "",
        "port": u.port or 443,
        "flow": get("flow"),
        "security": get("security", "tls"),
        "sni": get("sni") or get("peer"),
        "host": get("host"),
        "path": get("path", "/"),
        "net": get("type", "tcp"),
        "fp": get("fp"),
        "alpn": get("alpn"),
        "pbk": get("pbk"),
        "sid": get("sid"),
        "allow_insecure": _insecure_param(q, get),
    }


def parse_vmess(body):
    raw = json.loads(b64decode(body).decode("utf-8", "ignore"))
    return {
        "type": "vmess",
        "uuid": raw.get("id", ""),
        "server": raw.get("add", ""),
        "port": int(raw.get("port", 0) or 0),
        "aid": int(raw.get("aid", 0) or 0),
        "cipher": raw.get("scy", "auto") or "auto",
        "net": raw.get("net", "tcp"),
        "tls": raw.get("tls", ""),
        "sni": raw.get("sni", ""),
        "host": raw.get("host", ""),
        "path": raw.get("path", "/"),
        "fp": raw.get("fp", ""),
        "alpn": raw.get("alpn", ""),
        "allow_insecure": any(_truthy_insecure(raw.get(k)) for k in
                              ("insecure", "allowInsecure",
                               "skip-cert-verify")),
    }


def parse_trojan(body):
    u = urllib.parse.urlparse("trojan://" + body)
    q = urllib.parse.parse_qs(u.query)
    get = lambda k, d="": q.get(k, [d])[0]
    return {
        "type": "trojan",
        "password": urllib.parse.unquote(u.username or ""),
        "server": u.hostname or "",
        "port": u.port or 443,
        "sni": get("sni") or get("peer"),
        "host": get("host"),
        "path": get("path", "/"),
        "net": get("type", "tcp"),
        "fp": get("fp"),
        "alpn": get("alpn"),
        "allow_insecure": _insecure_param(q, get),
    }


def _maybe_b64_userinfo(text):
    """If text is base64 of 'method:password', return the decoded form,
    otherwise return text unchanged."""
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", text or ""):
        return text
    try:
        dec = b64decode(text).decode("utf-8", "ignore")
    except Exception:
        return text
    if ":" in dec and re.fullmatch(r"[A-Za-z0-9._-]+", dec.split(":", 1)[0]):
        return dec
    return text


def parse_ss(body):
    # forms: ss://BASE64(method:password@host:port)#name
    #        ss://BASE64(method:password)@host:port#name
    #        ss://method:password@host:port#name
    #        (plugin-based links are skipped)
    # NOTE: the password itself may contain '/', so never split the
    # userinfo part on '/' — only cut a path after host:port.
    if "plugin=" in body:
        return None
    main = body.split("?", 1)[0]
    try:
        if "@" not in main:
            decoded = b64decode(main).decode("utf-8", "ignore")
            if "@" not in decoded:
                return None
            userinfo, _, hostport = decoded.rpartition("@")
        else:
            pre, _, post = main.rpartition("@")
            post = post.split("/", 1)[0]  # path after host:port only
            main = pre + "@" + post
            raw_user, _, hostport = main.rpartition("@")
            userinfo = _maybe_b64_userinfo(raw_user)
        method, _, password = userinfo.partition(":")
        host, _, port = hostport.rpartition(":")
        host = host.strip("[]")
        if not method or not host or not port:
            return None
        return {
            "type": "ss", "method": method, "password": password,
            "server": host, "port": int(port),
        }
    except Exception:
        return None


PARSERS = {"vless": parse_vless, "vmess": parse_vmess,
           "trojan": parse_trojan, "ss": parse_ss}


def parse_link(line):
    try:
        scheme, body, name = split_link(line.strip())
        fn = PARSERS.get(scheme)
        if not fn:
            return None
        node = fn(body)
        if not node or not node.get("server") or not node.get("port"):
            return None
        node["line"] = line.strip()
        node["name"] = name
        node["scheme"] = scheme
        return node
    except Exception:
        return None


# AEAD (authenticated-encryption) Shadowsocks methods only. Older stream
# ciphers (*-cfb, *-ctr) have no authentication, and rc4-md5 is broken.
SS_AEAD_METHODS = {
    "aes-128-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}


def drop_reason(node):
    """Why this node must not go into the subscription, or None when it
    is secure enough to keep. Security rules, applied at collection:
      - TLS that skips certificate verification (allowInsecure) is out:
        clients flag it 'not secure' and any certificate is accepted.
      - VLESS / VMess with no TLS at all is out: VLESS plaintext is
        fully readable, VMess without TLS has no transport layer.
        Reality counts as secure and is kept.
      - Shadowsocks with a non-AEAD cipher (rc4-md5, *-cfb, ...) is out:
        no authentication, and rc4-md5 is broken outright."""
    t = node.get("type")
    if t == "vless":
        if node.get("allow_insecure") and \
                (node.get("security") or "tls") == "tls":
            return "insecure-tls"
        if (node.get("security") or "tls") == "none":
            return "plaintext"
        return None
    if t == "vmess":
        if node.get("allow_insecure") and node.get("tls") == "tls":
            return "insecure-tls"
        if node.get("tls") != "tls":
            return "plaintext"
        return None
    if t == "trojan":
        if node.get("allow_insecure"):
            return "insecure-tls"
        return None
    if t == "ss":
        if (node.get("method") or "").lower() not in SS_AEAD_METHODS:
            return "weak-cipher"
        return None
    return None


def node_identity(node):
    """Identity of a node for dedupe: the same server + credentials,
    even when two sources list it under different names."""
    t = node.get("type")
    if t == "ss":
        return (t, node.get("server"), node.get("port"),
                node.get("method"), node.get("password"))
    if t in ("vless", "vmess"):
        return (t, node.get("server"), node.get("port"),
                node.get("uuid"))
    if t == "trojan":
        return (t, node.get("server"), node.get("port"),
                node.get("password"))
    return (t, node.get("server"), node.get("port"),
            node.get("line"))


# ------------------------------------------------------- sing-box outbound
def tls_block(node, default_sni):
    sec = node.get("security", "tls")
    if node.get("type") == "vmess":
        sec = "tls" if node.get("tls") == "tls" else "none"
    if sec == "none":
        return {"enabled": False}
    tls = {"enabled": True,
           "server_name": node.get("sni") or default_sni or node["server"]}
    if node.get("alpn"):
        tls["alpn"] = [a.strip() for a in node["alpn"].split(",") if a.strip()]
    if node.get("fp"):
        tls["utls"] = {"enabled": True, "fingerprint": node["fp"]}
    if node.get("allow_insecure"):
        tls["insecure"] = True
    if sec == "reality":
        # sing-box refuses a Reality client without uTLS; default to chrome
        # when the link carries no fingerprint.
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
        tls["reality"] = {
            "enabled": True,
            "public_key": node.get("pbk", ""),
            "short_id": node.get("sid", ""),
        }
    return tls


def transport_block(node):
    """sing-box transport. Plain TCP has NO transport key in sing-box
    (it is the default); emitting {"type": "tcp"} is a config error."""
    net = (node.get("net") or "tcp").lower()
    if net == "ws":
        headers = {}
        if node.get("host"):
            headers["Host"] = node["host"]
        return {"type": "ws", "path": node.get("path") or "/",
                "headers": headers}
    if net == "grpc":
        return {"type": "grpc",
                "service_name": (node.get("path") or "").lstrip("/")}
    # xhttp (SplitHTTP): sing-box 1.11/1.12 expose no xhttp outbound
    # transport, so fall through to raw TCP — such nodes simply fail the
    # live test and are dropped, instead of breaking the config.
    if net in ("httpupgrade", "http"):
        return {"type": "httpupgrade",
                "path": node.get("path") or "/",
                "host": node.get("host") or ""}
    return None  # raw TCP: omit the transport key entirely


def outbound_json(node):
    t = node["type"]
    transport = transport_block(node)

    def with_transport(ob):
        if transport is not None:
            ob["transport"] = transport
        return ob

    if t == "vless":
        ob = {"type": "vless", "tag": "node", "server": node["server"],
              "server_port": node["port"], "uuid": node["uuid"],
              "tls": tls_block(node, node.get("sni"))}
        if node.get("flow"):
            ob["flow"] = node["flow"]
        return with_transport(ob)
    if t == "vmess":
        return with_transport(
            {"type": "vmess", "tag": "node", "server": node["server"],
             "server_port": node["port"], "uuid": node["uuid"],
             "security": node.get("cipher") or "auto",
             "alter_id": node.get("aid") or 0,
             "tls": tls_block(node, node.get("sni"))})
    if t == "trojan":
        return with_transport(
            {"type": "trojan", "tag": "node", "server": node["server"],
             "server_port": node["port"], "password": node["password"],
             "tls": tls_block(node, node.get("sni"))})
    if t == "ss":
        return {"type": "shadowsocks", "tag": "node",
                "server": node["server"], "server_port": node["port"],
                "method": node["method"], "password": node["password"]}
    return None


# ---------------------------------------------------------------- testing
class PortPool:
    def __init__(self, base=23000, count=800):
        self._ports = list(range(base, base + count))
        self._lock = threading.Lock()

    def take(self):
        with self._lock:
            return self._ports.pop() if self._ports else None

    def give(self, port):
        with self._lock:
            self._ports.append(port)


def test_node(node, sing_box, port_pool, timeout=8):
    """Run the node through sing-box, fetch a plain-text IP service through
    it and return the REAL egress IP, or None when the node is unusable."""
    ob = outbound_json(node)
    if ob is None:
        return None
    port = port_pool.take()
    if port is None:
        return None
    cfg = {"log": {"level": "error"},
           "inbounds": [{"type": "socks", "tag": "socks-in",
                         "listen": "127.0.0.1", "listen_port": port}],
           "outbounds": [ob, {"type": "direct", "tag": "direct"}],
           "route": {"final": "node"}}
    tmp = None
    proc = None
    try:
        fd, tmp = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen(
            [sing_box, "run", "-c", tmp],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.7)
        if proc.poll() is not None:
            return None  # sing-box refused the config / node
        url = IP_SERVICES[hash(node["line"]) % len(IP_SERVICES)]
        started = time.monotonic()
        out = subprocess.run(
            ["curl", "-s", "--max-time", str(timeout), "--socks5",
             "127.0.0.1:%d" % port, url],
            capture_output=True, text=True, timeout=timeout + 5)
        ip = (out.stdout or "").strip().split("\n")[0].strip()
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip) or ":" in ip:
            return ip, (time.monotonic() - started) * 1000
        return None
    except Exception:
        return None
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        port_pool.give(port)


def geolocate_batch(ips):
    """Map egress IPs to country codes via the free ip-api batch endpoint."""
    result = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        payload = json.dumps(
            [{"query": ip, "fields": "status,countryCode,query"}
             for ip in chunk]).encode()
        req = urllib.request.Request(
            GEO_BATCH_URL, data=payload,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                for row in json.loads(r.read().decode()):
                    if row.get("status") == "success":
                        result[row["query"]] = row.get("countryCode", "")
        except Exception:
            pass
        time.sleep(1)
    return result



def fetch_sources():
    seen, out = set(), []
    for url in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "danhiil-v2ray"})
            body = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "ignore")
        except Exception as e:
            print("source FAILED, skipped:", url, e)
            continue
        lines = [l.strip() for l in body.splitlines() if "://" in l]
        if len(lines) < 10:
            try:
                dec = base64.b64decode(body.strip() + "=" * (-len(body.strip()) % 4)).decode("utf-8", "ignore")
                l2 = [l.strip() for l in dec.splitlines() if "://" in l]
                if len(l2) > len(lines):
                    lines = l2
            except Exception:
                pass
        for l in lines:
            if l not in seen:
                seen.add(l); out.append(l)
        print("source OK:", url, len(lines))
    return out


def rename_line(line, cc, ip):
    main = line.split("#", 1)[0]
    return main + "#" + urllib.parse.quote(f"{cc} | {ip} | https://t.me/danhiil", safe="")


def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper()) if len(cc) == 2 else "🌐"


COUNTRY_FA = {"US": "آمریکا", "CA": "کانادا", "DE": "آلمان", "NL": "هلند",
              "FR": "فرانسه", "GB": "انگلستان", "FI": "فنلاند", "SE": "سوئد",
              "CH": "سوئیس", "PL": "لهستان", "ES": "اسپانیا", "IT": "ایتالیا"}


def reuse_rank(keys, seen, recent):
    """0 = not posted within the seen window, 1 = posted within it
    (oldest first), 2 = in the channel's recent history. Lower is better;
    recent is only ever used when nothing else can fill the post."""
    if recent and keys & recent:
        return (2, 0.0)
    stamps = [seen[k] for k in keys if k in seen]
    return (1, min(stamps)) if stamps else (0, 0.0)


def select_candidates(hinted, unhinted, seen, slot, limit=MAX_CANDIDATES):
    """Candidates to test: mostly fresh configs, but reserve a quarter of
    the slots for the oldest-seen ones. Testing only fresh configs is what
    shrank posts to one config once seen covered the pool; the reserve
    guarantees fallback configs are tested and can fill a post of 10."""
    rng = random.Random(slot)

    def ranked(nodes):
        nodes = list(nodes)
        rng.shuffle(nodes)
        nodes.sort(key=lambda n: reuse_rank(config_seen_keys(n), seen, set()))
        return nodes

    pool = ranked(hinted) + ranked(unhinted)
    ranks = [(reuse_rank(config_seen_keys(n), seen, set()), n) for n in pool]
    fresh = [n for rank, n in ranks if rank[0] == 0]
    stale = [n for rank, n in sorted((r for r in ranks if r[0][0] != 0),
                                     key=lambda r: r[0])]
    reserve = min(len(stale), limit // 4)
    candidates = fresh[:max(0, limit - reserve)] + stale[:reserve]
    chosen = {id(n) for n in candidates}
    for node in fresh + stale:
        if len(candidates) >= limit:
            break
        if id(node) not in chosen:
            candidates.append(node)
            chosen.add(id(node))
    rng.shuffle(candidates)
    return candidates


def select_ten(passed, slot, seen=None, recent=None):
    """Pick 10 distinct configs: fresh first, then oldest-seen,
    channel-recent last, so the post is full whenever 10 distinct configs
    pass and consecutive posts do not repeat when that is avoidable."""
    seen = seen or {}
    recent = recent or set()

    def _rank_keys(node):
        keys = {f"exit:{node.get('ip')}",
                json.dumps(node_identity(node), ensure_ascii=False, default=str)}
        if node.get("uuid"):
            keys.add(f"uuid:{str(node['uuid']).lower()}")
        if node.get("type") == "trojan" and node.get("password"):
            keys.add(f"trojan-pw:{node['password']}")
        if node.get("line"):
            keys |= config_seen_keys(node)
        return keys

    pool = sorted(passed, key=lambda n: n["ping_ms"])
    ordered = sorted(pool, key=lambda n: reuse_rank(_rank_keys(n), seen, recent))
    rng = random.Random(slot)
    top = ordered[:200]
    rng.shuffle(top)
    top.sort(key=lambda n: reuse_rank(_rank_keys(n), seen, recent))
    selected, per_country = [], {}
    used = set()

    def _keys(node):
        keys = {f"exit:{node.get('ip')}", json.dumps(node_identity(node), ensure_ascii=False, default=str)}
        if node.get("uuid"):
            keys.add(f"uuid:{str(node['uuid']).lower()}")
        if node.get("type") == "trojan" and node.get("password"):
            keys.add(f"trojan-pw:{node['password']}")
        return keys

    def _take(node):
        selected.append(node)
        used.update(_keys(node))
        per_country[node["cc"]] = per_country.get(node["cc"], 0) + 1

    for node in top:
        if len(selected) >= POST_COUNT:
            break
        if _keys(node) & used:
            continue
        if per_country.get(node["cc"], 0) >= MAX_PER_COUNTRY:
            continue
        _take(node)
    for node in ordered:
        if len(selected) >= POST_COUNT:
            break
        if node not in selected and not (_keys(node) & used):
            _take(node)
    selected.sort(key=lambda n: n["ping_ms"])
    return selected


def build_message(selected, total_passed):
    tehran = timezone(timedelta(hours=3, minutes=30))
    now = datetime.now(tehran).strftime("%H:%M")
    lines = ["🔐 <b>کانفیگ V2Ray | اروپا، آمریکا و کانادا</b>",
             f"تست‌شده در ساعت {now} به وقت تهران | {total_passed} کانفیگ از آزمون رد شد", ""]
    for i, n in enumerate(selected, 1):
        lines.append(f"{i}. {flag(n['cc'])} {COUNTRY_FA.get(n['cc'], n['cc'])}"
                     f" | {n['scheme'].upper()} | پینگ {n['ping_ms']:.0f}ms")
    lines += ["", "👇 روی کادر زیر بزن تا هر ده کانفیگ با هم کپی شوند:",
              "<code>" + "\n".join(html.escape(n['link']) for n in selected) + "</code>"]
    lines += ["", "نهایت امنیت: TLS امن، تست واقعی، کشور واقعی آی‌پی و پینگ تست‌شده.",
              "کانفیگ عمومی است؛ برای کار حساس از آن استفاده نکنید.", "",
              "#کانفیگ #وی‌پی‌ان #پروکسی #امنیت #اروپا #آمریکا #کانادا", "@danhiil"]
    return "\n".join(lines)


def post_to_channel(message):
    token = os.environ.get("BOT_TOKEN", "")
    if not token:
        raise SystemExit("BOT_TOKEN تنظیم نشده است.")
    data = json.dumps({"chat_id": os.environ.get("CHANNEL", "@danhiil"),
                       "text": message, "parse_mode": "HTML",
                       "disable_web_page_preview": True}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage",
                                 data=data, headers={"Content-Type": "application/json"})
    resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
    if not resp.get("ok"):
        raise SystemExit(f"ارسال ناموفق: {resp.get('description')}")


SEEN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen_configs.json")


def config_seen_keys(node):
    keys = {
        node["line"].split("#")[0],
        json.dumps(node_identity(node), ensure_ascii=False, default=str),
    }
    t = node.get("type")
    if t in ("vless", "vmess") and node.get("uuid"):
        keys.add(f"uuid:{str(node['uuid']).lower()}")
    if t == "trojan" and node.get("password"):
        keys.add(f"trojan-pw:{node['password']}")
    host = node.get("host") or node.get("sni")
    cred = node.get("uuid") or node.get("password")
    if host and cred:
        keys.add(f"host-cred:{t}:{str(host).lower()}:{cred}")
    if node.get("ip"):
        keys.add(f"exit:{node['ip']}")
    return keys


def expand_seen(seen):
    # Old seen entries are full URIs and identity JSON; derive uuid /
    # credential keys from them so reuse on another host is blocked too.
    out = set(seen)
    for item in seen:
        if "://" in item:
            node = parse_link(item)
            if node:
                out |= config_seen_keys(node)
            continue
        try:
            ident = json.loads(item)
        except Exception:
            continue
        if isinstance(ident, list) and len(ident) > 3 and ident[3]:
            if ident[0] in ("vless", "vmess"):
                out.add(f"uuid:{str(ident[3]).lower()}")
            elif ident[0] == "trojan":
                out.add(f"trojan-pw:{ident[3]}")
    return out


def prune_seen(seen, now=None):
    """Drop entries older than SEEN_TTL_SECONDS and cap to the newest
    SEEN_MAX_KEYS keys, so seen can never grow into a permanent ban."""
    now = time.time() if now is None else now
    cutoff = now - SEEN_TTL_SECONDS
    kept = {k: min(float(ts), now) for k, ts in seen.items()
            if isinstance(ts, (int, float)) and float(ts) > cutoff}
    if len(kept) > SEEN_MAX_KEYS:
        kept = dict(sorted(kept.items(), key=lambda kv: kv[1], reverse=True)[:SEEN_MAX_KEYS])
    return dict(sorted(kept.items()))


def load_seen(now=None):
    """Seen as {key: last-posted epoch}. The old format was a plain list
    with no timestamps -- a permanent ban that exhausted the pool -- so
    those entries are treated as already expired; the channel's recent
    history still guards against repeating the latest posts."""
    if not os.path.exists(SEEN_FILE):
        return {}
    with open(SEEN_FILE, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        return {}
    expanded = {}
    for key, ts in data.items():
        if not isinstance(ts, (int, float)):
            continue
        for derived in expand_seen({str(key)}):
            expanded[derived] = max(expanded.get(derived, 0.0), float(ts))
    return prune_seen(expanded, now)


def save_seen(seen, now=None):
    tmp = SEEN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(prune_seen(seen, now), fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, SEEN_FILE)


def main():
    lines = fetch_sources()
    print("collected:", len(lines))
    hinted, unhinted, seen, dropped = [], [], set(), {}
    seen_at = load_seen()
    print(f"{len(seen_at)} seen keys within the last {SEEN_TTL_SECONDS // 3600}h")
    run_keys = set()
    for line in lines:
        node = parse_link(line)
        if node is None:
            continue
        reason = drop_reason(node)
        if reason:
            dropped[reason] = dropped.get(reason, 0) + 1
            continue
        ident = node_identity(node)
        # Only intra-run duplicates are dropped here. Seen configs stay in
        # the pool as fallback (ranked oldest-first), otherwise a seen list
        # covering the pool shrinks the post to a single config.
        if ident in seen or config_seen_keys(node) & run_keys:
            continue
        seen.add(ident)
        run_keys |= config_seen_keys(node)
        (hinted if hint_countries(node["name"]) else unhinted).append(node)
    print("secure candidates:", len(hinted) + len(unhinted), "dropped:", dropped)
    slot = int(time.time() // 900)
    candidates = select_candidates(hinted, unhinted, seen_at, slot)
    print("testing:", len(candidates))
    pool = PortPool(base=24000)
    sing_box = os.environ.get("SING_BOX", "sing-box")
    results = {}
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for node, res in ex.map(lambda n: (n, test_node(n, sing_box, pool, 6)), candidates):
            if res:
                results[id(node)] = res
    print("answering:", len(results))
    geo = geolocate_batch(sorted({ip for ip, _ in results.values()}))
    passed = []
    for node in candidates:
        res = results.get(id(node))
        if not res:
            continue
        ip, ping = res
        cc = geo.get(ip, "")
        if cc in ALLOWED:
            node.update(cc=cc, ip=ip, ping_ms=ping, link=rename_line(node["line"], cc, ip))
            passed.append(node)
    print("passed EU/US/CA:", len(passed))
    if not passed:
        print("nothing passed; no post")
        return 0
    # Seen and channel history rank configs, they do not filter them out:
    # filtering is what shrank posts to a single config. History is not
    # persisted into seen either, or it becomes a permanent ban again; it
    # is only the last-resort tier in select_ten, which keeps consecutive
    # posts from repeating whenever anything else can fill the post.
    recent_keys = set()
    try:
        import urllib.request, html as _html
        hist = urllib.request.urlopen("https://t.me/s/danhiil", timeout=15).read().decode("utf-8", "ignore")
        hist = _html.unescape(_html.unescape(_html.unescape(hist)))  # channel HTML double-escapes & as &amp;amp;
        posted_links = re.findall(r'(?:vless|vmess|trojan|ss)://[^< ]+', hist)
        recent_keys |= {l.split("#")[0] for l in posted_links}
        for _l in posted_links:
            _node = parse_link(_l)
            if _node:
                recent_keys |= config_seen_keys(_node)
            if "#" in _l:
                _frag = urllib.parse.unquote(_l.split("#", 1)[1])
                _m = re.search(r"\|\s*([0-9a-fA-F:.]+)\s*\|", _frag)
                if _m:
                    recent_keys.add(f"exit:{_m.group(1)}")
        print(f"{len(recent_keys)} keys in channel recent history; {len(passed)} passed")
    except Exception as exc:
        print("history dedupe skipped:", exc)
    selected = select_ten(passed, slot, seen_at, recent_keys)
    if len(selected) < POST_COUNT:
        print(f"warning: only {len(selected)} distinct configs passed, "
              f"cannot fill a post of {POST_COUNT}")
    if not selected:
        print("no configs passed; nothing posted")
        return 0
    if os.environ.get("DRY_RUN") == "1":
        print(re.sub(r"<[^>]+>", "", build_message(selected, len(passed))))
        return 0
    wait = 900 - (int(time.time()) % 900)
    if wait <= 120:  # missed boundary: post now instead of waiting a full cycle
        print(f"waiting {wait}s for round quarter")
        time.sleep(wait)
    post_to_channel(build_message(selected, len(passed)))
    posted_at = time.time()
    for node in selected:
        for key in config_seen_keys(node):
            seen_at[key] = posted_at
    save_seen(seen_at, posted_at)
    print(f"posted {len(selected)} configs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
