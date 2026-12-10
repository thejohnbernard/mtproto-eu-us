#!/usr/bin/env python3
"""جمع‌آوری، تست امنیتی و انتشار پروکسی‌های MTProto اروپا و آمریکا.

هر اجرا:
1. پروکسی‌ها از منبع‌های عمومی گیت‌هاب و کانال‌های عمومی تلگرام جمع می‌شوند.
2. فیلتر امنیتی: فقط سکرت dd و ee، حذف آی‌پی خصوصی/رزرو، حذف تکراری.
3. آی‌پی واقعی سرور پیدا و کشورش بررسی می‌شود؛ فقط اروپا و آمریکا می‌ماند.
4. هندشیک واقعی MTProto با اندازه‌گیری پینگ انجام می‌شود.
5. ده پروکسی قبول‌شده به‌صورت چرخشی در کانال تلگرام پست می‌شود.

توکن ربات فقط از متغیر محیطی BOT_TOKEN خوانده می‌شود و داخل کد نیست.
برای تست بدون پست: DRY_RUN=1
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import ipaddress
import json
import os
import random
import re
import socket
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote, unquote, urlparse

import httpx
from Crypto.Cipher import AES
from Crypto.Util import Counter

SOURCES = [
    "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
    "https://zakky8.github.io/mtproto-proxy-pro/all_proxies.txt",
    "https://iwizard7.github.io/MTProxy_list/working.txt",
    "https://iwizard7.github.io/MTProxy_list/stable.txt",
    "https://raw.githubusercontent.com/suryadev-sm/free-mtproto-proxy-list/main/proxies.txt",
    "https://t.me/s/TGProxyMax",
    "https://t.me/s/iporoto",
    "https://t.me/s/HiProxy",
    "https://t.me/s/iproxy",
    "https://t.me/s/iRoProxy",
    "https://t.me/s/proxyforopeta",
    "https://t.me/s/IRN_Proxy",
    "https://t.me/s/MProxy_ir",
    "https://t.me/s/ProxyHagh",
    "https://t.me/s/PyroProxy",
    "https://t.me/s/ProxyMTProto",
    "https://t.me/s/MTPro_XYZ",
    "https://t.me/s/vpns",
    "https://t.me/s/mtmvpn",
    "https://t.me/s/asr_proxy",
    "https://t.me/s/proxyskyy",
    "https://t.me/s/MTP_roto",
    "https://t.me/s/PowerfulProxy",
    "https://t.me/s/ProxysHUB",
    "https://t.me/s/TelMTProto",
    "https://t.me/s/fastnettools",
    "https://t.me/s/goololgoo",
    "https://t.me/s/kanfing_proxyy",
    "https://t.me/s/socksproxy",
    "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/HEAD/proxies.txt",
    "https://raw.githubusercontent.com/MisterOrangeGreen/proxy-list/HEAD/all_proxies.txt",
    "https://raw.githubusercontent.com/tgmtproxy/telegram-mtproto-proxy-list/HEAD/proxies.txt",
    "https://raw.githubusercontent.com/tgproxypink/telegram-proxy-list/HEAD/mtproto.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/HEAD/mtproto.txt",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGProto/HEAD/proxies.txt",
    "https://raw.githubusercontent.com/Argh94/Proxy-List/HEAD/MTProto.txt",
    "https://raw.githubusercontent.com/dubblebyte/free-mtproto-proxies/HEAD/all_proxies.txt",
    "https://raw.githubusercontent.com/MahsaNetConfigTopic/proxy/main/proxies.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/ProxyCollector/main/proxy.txt",
    "https://raw.githubusercontent.com/darkvibez456/mtproto-proxy-auto/main/proxies.txt",
    "https://raw.githubusercontent.com/ferhatacer90/mtproxy-list/HEAD/proxies.txt",
    "https://raw.githubusercontent.com/V2rayRoot/V2RayConfig/HEAD/Config/proxies.txt",
]

ALLOWED_CONTINENTS = {"EU", "NA", "SA"}  # اروپا و آمریکا (شمالی و جنوبی)
MAX_PING_MS = 1500
POST_COUNT = 10
# Seen is a short memory, not a permanent ban: a proxy may be reused
# once its last post is older than this window (see select_ten for the
# oldest-first fallback that still fills a post when the pool is small).
SEEN_TTL_SECONDS = 24 * 60 * 60
SEEN_MAX_KEYS = 20000
MAX_PER_COUNTRY = 3
MAX_PER_ASN = 2
CONCURRENCY = 60
HANDSHAKE_TIMEOUT = 6.0

LINK_RE = re.compile(r"(?:tg://proxy|https://t\.me/proxy)\?[^\s\"'<>]+")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)


@dataclass
class Proxy:
    server: str
    port: int
    secret: str
    kind: str = ""  # ee یا dd
    secret_key: bytes = b""
    domain: str = ""
    ip: str = ""
    country: str = ""
    country_code: str = ""
    continent: str = ""
    asn: str = ""
    ping_ms: float | None = None
    sources: set = field(default_factory=set)

    @property
    def link(self) -> str:
        return (
            f"https://t.me/proxy?server={quote(self.server)}"
            f"&port={self.port}&secret={self.secret}"
        )

    @property
    def tier(self) -> int:
        """رده امنیتی: FakeTLS روی ۴۴۳ بهترین است."""
        if self.kind == "ee" and self.port == 443:
            return 0
        if self.kind == "ee":
            return 1
        return 2


def parse_secret(secret: str) -> tuple[str, bytes, str] | None:
    """سکرت را تجزیه می‌کند؛ فقط dd و ee پذیرفته می‌شوند (نهایت امنیت)."""
    secret = secret.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", secret) or len(secret) % 2:
        return None
    raw = bytes.fromhex(secret)
    if raw[0] == 0xDD and len(raw) == 17:
        return "dd", raw[1:], ""
    if raw[0] == 0xEE and len(raw) > 17:
        try:
            domain = raw[17:].decode("ascii")
        except UnicodeDecodeError:
            return None
        if not HOSTNAME_RE.match(domain):
            return None
        return "ee", raw[1:17], domain
    return None  # سکرت ساده و قالب‌های ناشناخته حذف می‌شوند


def parse_links(text: str, source: str) -> list[Proxy]:
    proxies = []
    for match in LINK_RE.findall(text):
        query = parse_qs(urlparse(html.unescape(match)).query)
        server = (query.get("server") or [""])[0].strip().rstrip(".")
        secret = (query.get("secret") or [""])[0].strip()
        try:
            port = int((query.get("port") or [""])[0])
        except ValueError:
            continue
        if not server or not (1 <= port <= 65535):
            continue
        parsed = parse_secret(secret)
        if parsed is None:
            continue
        kind, key, domain = parsed
        proxies.append(
            Proxy(
                server=server,
                port=port,
                secret=secret.lower(),
                kind=kind,
                secret_key=key,
                domain=domain,
                sources={source},
            )
        )
    return proxies


async def fetch_sources(client: httpx.AsyncClient) -> list[Proxy]:
    async def fetch(url: str) -> list[Proxy]:
        try:
            resp = await client.get(url, timeout=30)
            resp.raise_for_status()
            return parse_links(resp.text, url)
        except Exception as exc:
            print(f"source failed {url}: {exc}")
            return []

    results = await asyncio.gather(*(fetch(url) for url in SOURCES))
    merged: dict[tuple[str, int, str], Proxy] = {}
    for proxy in (p for group in results for p in group):
        key = (proxy.server.lower(), proxy.port, proxy.secret)
        if key in merged:
            merged[key].sources |= proxy.sources
        else:
            merged[key] = proxy
    return list(merged.values())


async def resolve_and_filter(proxies: list[Proxy]) -> list[Proxy]:
    """DNS و حذف آی‌پی خصوصی/رزرو؛ آی‌پی واقعی سرور ثبت می‌شود."""
    loop = asyncio.get_running_loop()
    semaphore = asyncio.Semaphore(100)

    async def resolve(proxy: Proxy) -> Proxy | None:
        async with semaphore:
            try:
                infos = await loop.getaddrinfo(
                    proxy.server, proxy.port, proto=socket.IPPROTO_TCP
                )
            except (socket.gaierror, UnicodeError):
                return None
            for info in infos:
                ip = info[4][0]
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if (
                    addr.is_private
                    or addr.is_reserved
                    or addr.is_loopback
                    or addr.is_multicast
                    or addr.is_unspecified
                    or addr.is_link_local
                ):
                    continue
                proxy.ip = ip
                return proxy
            return None

    resolved = await asyncio.gather(*(resolve(p) for p in proxies))
    # حذف تکراری بر اساس آی‌پی و پورت و سکرت
    seen: dict[tuple[str, int, str], Proxy] = {}
    for proxy in resolved:
        if proxy is not None:
            seen.setdefault((proxy.ip, proxy.port, proxy.secret), proxy)
    return list(seen.values())


async def geolocate(client: httpx.AsyncClient, proxies: list[Proxy]) -> list[Proxy]:
    """کشور و قاره آی‌پی واقعی؛ فقط اروپا و آمریکا می‌ماند."""
    ips = sorted({p.ip for p in proxies})
    geo: dict[str, dict] = {}
    for start in range(0, len(ips), 100):
        batch = ips[start : start + 100]
        try:
            resp = await client.post(
                "http://ip-api.com/batch",
                json=[
                    {"query": ip, "fields": "status,country,countryCode,continentCode,as,query"}
                    for ip in batch
                ],
                timeout=30,
            )
            resp.raise_for_status()
            for entry in resp.json():
                if entry.get("status") == "success":
                    geo[entry["query"]] = entry
        except Exception as exc:
            print(f"geo batch failed: {exc}")
    kept = []
    for proxy in proxies:
        entry = geo.get(proxy.ip)
        if not entry or entry.get("continentCode") not in ALLOWED_CONTINENTS:
            continue
        proxy.country = entry.get("country", "")
        proxy.country_code = entry.get("countryCode", "")
        proxy.continent = entry.get("continentCode", "")
        proxy.asn = (entry.get("as") or "").split(" ")[0]
        kept.append(proxy)
    return kept


# ---------- هندشیک واقعی MTProto ----------


def _aes_ctr(key: bytes, iv: bytes):
    counter = Counter.new(128, initial_value=int.from_bytes(iv, "big"))
    return AES.new(key, AES.MODE_CTR, counter=counter)


def _obfuscated_init(secret_key: bytes, tag: bytes, dc_id: int = 2):
    """هدر ۶۴ بایتی obfuscated2 و رمزهای جریان رفت و برگشت."""
    while True:
        init = bytearray(os.urandom(64))
        if init[0] == 0xEF:
            continue
        if bytes(init[:4]) in (b"\xdd\xdd\xdd\xdd", b"\xee\xee\xee\xee",
                               b"POST", b"GET ", b"HEAD", b"\x16\x03\x01\x02"):
            continue
        if init[4:8] == b"\x00\x00\x00\x00":
            continue
        break
    init[56:60] = tag
    struct.pack_into("<h", init, 60, dc_id)
    enc_key = hashlib.sha256(bytes(init[8:40]) + secret_key).digest()
    enc = _aes_ctr(enc_key, bytes(init[40:56]))
    encrypted = enc.encrypt(bytes(init))
    wire_init = bytes(init[:56]) + encrypted[56:64]
    reversed_init = bytes(init[::-1])
    dec_key = hashlib.sha256(reversed_init[8:40] + secret_key).digest()
    dec = _aes_ctr(dec_key, reversed_init[40:56])
    return wire_init, enc, dec


def _req_pq_frame(nonce: bytes) -> bytes:
    body = struct.pack("<I", 0xBE7E8EF1) + nonce
    msg_id = int(time.time()) << 32
    message = struct.pack("<qqi", 0, msg_id, len(body)) + body
    padding = os.urandom(random.randint(0, 15))
    return struct.pack("<i", len(message) + len(padding)) + message + padding


def _check_res_pq(frame: bytes, nonce: bytes) -> bool:
    if len(frame) < 4:
        return False
    length = struct.unpack("<i", frame[:4])[0] & 0x7FFFFFFF
    if length < 0 or len(frame) < 4 + 20:
        return False
    payload = frame[4:]
    # auth_key_id(8) + msg_id(8) + msg_len(4) + constructor(4) + nonce(16)
    if len(payload) < 40:
        return False
    constructor = struct.unpack("<I", payload[20:24])[0]
    return constructor == 0x05162463 and payload[24:40] == nonce


async def _read_exact(reader: asyncio.StreamReader, count: int) -> bytes:
    return await asyncio.wait_for(reader.readexactly(count), HANDSHAKE_TIMEOUT)


async def _handshake_dd(proxy: Proxy) -> float:
    started = time.monotonic()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy.ip, proxy.port), HANDSHAKE_TIMEOUT
    )
    try:
        nonce = os.urandom(16)
        wire_init, enc, dec = _obfuscated_init(proxy.secret_key, b"\xdd\xdd\xdd\xdd")
        writer.write(wire_init + enc.encrypt(_req_pq_frame(nonce)))
        await writer.drain()
        header = dec.decrypt(await _read_exact(reader, 4))
        length = struct.unpack("<i", header)[0] & 0x7FFFFFFF
        if length <= 0 or length > 65536:
            raise ConnectionError("bad frame length")
        payload = dec.decrypt(await _read_exact(reader, length))
        if not _check_res_pq(header + payload, nonce):
            raise ConnectionError("resPQ mismatch")
        return (time.monotonic() - started) * 1000
    finally:
        writer.close()


def _client_hello(domain: str, secret_key: bytes) -> tuple[bytes, bytes]:
    """ClientHello فیک‌TLS شبیه tdlib با HMAC سکرت در فیلد random."""
    session_id = os.urandom(32)
    key_share = os.urandom(32)
    sni = domain.encode()
    grease = random.choice([0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A,
                            0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
                            0xCACA, 0xDADA, 0xEAEA, 0xFAFA])

    def ext(kind: int, body: bytes) -> bytes:
        return struct.pack(">HH", kind, len(body)) + body

    extensions = b""
    sni_body = struct.pack(">H", len(sni) + 3) + b"\x00" + struct.pack(">H", len(sni)) + sni
    extensions += ext(0x0000, sni_body)
    extensions += ext(0x0017, b"")  # extended_master_secret
    extensions += ext(0xFF01, b"\x00")  # renegotiation_info
    groups = struct.pack(">HHHH", grease, 0x001D, 0x0017, 0x0018)
    extensions += ext(0x000A, struct.pack(">H", len(groups)) + groups)
    extensions += ext(0x000B, b"\x03\x00\x01\x02")  # ec_point_formats
    extensions += ext(0x0023, b"")  # session_ticket
    alpn = b"\x02h2\x08http/1.1"
    extensions += ext(0x0010, struct.pack(">H", len(alpn)) + alpn)
    extensions += ext(0x0005, b"\x01\x00\x00\x00\x00")  # status_request
    sig = struct.pack(">HHHHHHHH", 0x0403, 0x0804, 0x0401, 0x0503,
                      0x0805, 0x0501, 0x0806, 0x0601)
    extensions += ext(0x000D, struct.pack(">H", len(sig)) + sig)
    extensions += ext(0x0012, b"")  # signed_certificate_timestamp
    share = struct.pack(">HH", grease, 1) + b"\x00"
    share += struct.pack(">HH", 0x001D, 32) + key_share
    extensions += ext(0x0033, struct.pack(">H", len(share)) + share)
    extensions += ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes
    versions = struct.pack(">HHH", grease, 0x0304, 0x0303)
    extensions += ext(0x002B, bytes([len(versions)]) + versions)
    extensions += ext(0x001B, b"\x02\x00\x02")  # compress_certificate

    ciphers = struct.pack(
        ">HHHHHHHHHHHHH", grease, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F,
        0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F,
    )

    def build(ext_bytes: bytes) -> bytes:
        body = (
            b"\x03\x03"
            + b"\x00" * 32  # random؛ بعد با HMAC پر می‌شود
            + bytes([len(session_id)])
            + session_id
            + struct.pack(">H", len(ciphers))
            + ciphers
            + b"\x01\x00"
            + struct.pack(">H", len(ext_bytes))
            + ext_bytes
        )
        handshake = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake

    record = build(extensions)
    # پدینگ تا طول رکورد مثل tdlib شود
    target = 517
    if len(record) < target:
        pad_len = target - len(record) - 4
        if pad_len >= 0:
            record = build(extensions + ext(0x0015, b"\x00" * pad_len))

    digest = hmac.new(secret_key, record, hashlib.sha256).digest()
    timestamp = struct.pack("<i", int(time.time()))
    client_random = digest[:28] + bytes(
        a ^ b for a, b in zip(digest[28:32], timestamp)
    )
    record = record[:11] + client_random + record[43:]
    return record, client_random


async def _read_tls_record(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    header = await _read_exact(reader, 5)
    length = struct.unpack(">H", header[3:5])[0]
    if length > 65536:
        raise ConnectionError("bad tls record")
    return header[0], header + await _read_exact(reader, length)


async def _handshake_ee(proxy: Proxy) -> float:
    started = time.monotonic()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy.ip, proxy.port), HANDSHAKE_TIMEOUT
    )
    try:
        hello, client_random = _client_hello(proxy.domain, proxy.secret_key)
        writer.write(hello)
        await writer.drain()

        # ServerHello و بررسی HMAC سرور؛ اثبات داشتن سکرت
        # HMAC سرور روی client_random و هر سه رکورد پاسخ با random صفر است
        kind, server_hello = await _read_tls_record(reader)
        if kind != 0x16 or len(server_hello) < 43:
            raise ConnectionError("no server hello")
        flight = b""
        for _ in range(10):
            kind, record = await _read_tls_record(reader)
            flight += record
            if kind == 0x17:
                break
        server_random = server_hello[11:43]
        zeroed = server_hello[:11] + b"\x00" * 32 + server_hello[43:]
        expected = hmac.new(
            proxy.secret_key, client_random + zeroed + flight, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(server_random, expected):
            raise ConnectionError("server hmac mismatch")
        # CCS + ApplicationData حاوی obfuscated2 و req_pq
        nonce = os.urandom(16)
        wire_init, enc, dec = _obfuscated_init(proxy.secret_key, b"\xdd\xdd\xdd\xdd")
        payload = wire_init + enc.encrypt(_req_pq_frame(nonce))
        writer.write(b"\x14\x03\x03\x00\x01\x01")
        writer.write(b"\x17\x03\x03" + struct.pack(">H", len(payload)) + payload)
        await writer.drain()

        # پاسخ resPQ داخل ApplicationData
        buffer = b""
        deadline = time.monotonic() + HANDSHAKE_TIMEOUT
        while len(buffer) < 4 and time.monotonic() < deadline:
            kind, record = await _read_tls_record(reader)
            if kind == 0x17:
                buffer += record[5:]
        if len(buffer) < 4:
            raise ConnectionError("no app data")
        header = dec.decrypt(buffer[:4])
        length = struct.unpack("<i", header)[0] & 0x7FFFFFFF
        if length <= 0 or length > 65536:
            raise ConnectionError("bad frame length")
        while len(buffer) < 4 + length and time.monotonic() < deadline:
            kind, record = await _read_tls_record(reader)
            if kind == 0x17:
                buffer += record[5:]
        payload = dec.decrypt(buffer[4 : 4 + length])
        if not _check_res_pq(header + payload, nonce):
            raise ConnectionError("resPQ mismatch")
        return (time.monotonic() - started) * 1000
    finally:
        writer.close()


async def test_proxies(proxies: list[Proxy]) -> list[Proxy]:
    semaphore = asyncio.Semaphore(CONCURRENCY)
    failures: dict[str, int] = {}

    async def test(proxy: Proxy) -> Proxy | None:
        async with semaphore:
            try:
                if proxy.kind == "ee":
                    proxy.ping_ms = await _handshake_ee(proxy)
                else:
                    proxy.ping_ms = await _handshake_dd(proxy)
            except Exception as exc:
                reason = f"{proxy.kind}:{type(exc).__name__}:{exc}"
                failures[reason] = failures.get(reason, 0) + 1
                return None
            if proxy.ping_ms > MAX_PING_MS:
                return None
            return proxy

    results = await asyncio.gather(*(test(p) for p in proxies))
    for reason, count in sorted(failures.items(), key=lambda item: -item[1])[:10]:
        print(f"fail {reason} x{count}")
    passed = [p for p in results if p is not None]
    passed.sort(key=lambda p: (p.tier, p.ping_ms or 9e9))
    return passed


def reuse_rank(keys: set[str], seen: dict[str, float], recent: set[str]) -> tuple[int, float]:
    """0 = not posted within the seen window, 1 = posted within it
    (oldest first), 2 = in the channel's recent history. Lower is better;
    recent is only ever used when nothing else can fill the post."""
    if recent and keys & recent:
        return (2, 0.0)
    stamps = [seen[k] for k in keys if k in seen]
    return (1, min(stamps)) if stamps else (0, 0.0)


def select_ten(passed: list[Proxy], slot: int, seen: dict[str, float] | None = None,
               recent: set[str] | None = None) -> list[Proxy]:
    """Pick 10 distinct proxies: fresh (not seen within the window) first,
    then oldest-seen, channel-recent last, so the post is full whenever 10
    distinct proxies pass and consecutive posts do not repeat when that is
    avoidable. Country/ASN diversity and tier rotation as before."""
    seen = seen or {}
    recent = recent or set()
    ordered = sorted(passed, key=lambda p: reuse_rank(proxy_seen_keys(p), seen, recent))
    pool = ordered[:200]
    rng = random.Random(slot)
    shuffled = pool[:]
    rng.shuffle(shuffled)
    shuffled.sort(key=lambda p: (*reuse_rank(proxy_seen_keys(p), seen, recent), p.tier))
    selected: list[Proxy] = []
    per_country: dict[str, int] = {}
    per_asn: dict[str, int] = {}
    used_ips: set[str] = set()
    used_servers: set[str] = set()
    used_secrets: set[str] = set()

    def _dup(proxy: Proxy) -> bool:
        return (
            (proxy.ip or "").lower() in used_ips
            or proxy.server.strip().rstrip(".").lower() in used_servers
            or (proxy.secret or "").lower()[:34] in used_secrets
        )

    def _take(proxy: Proxy) -> None:
        selected.append(proxy)
        used_ips.add((proxy.ip or "").lower())
        used_servers.add(proxy.server.strip().rstrip(".").lower())
        used_secrets.add((proxy.secret or "").lower()[:34])
        per_country[proxy.country_code] = per_country.get(proxy.country_code, 0) + 1
        if proxy.asn:
            per_asn[proxy.asn] = per_asn.get(proxy.asn, 0) + 1

    for proxy in shuffled:
        if len(selected) >= POST_COUNT:
            break
        if _dup(proxy):
            continue
        if per_country.get(proxy.country_code, 0) >= MAX_PER_COUNTRY:
            continue
        if proxy.asn and per_asn.get(proxy.asn, 0) >= MAX_PER_ASN:
            continue
        _take(proxy)
    if len(selected) < POST_COUNT:
        for proxy in ordered:
            if len(selected) >= POST_COUNT:
                break
            if proxy not in selected and not _dup(proxy):
                _take(proxy)
    selected.sort(key=lambda p: p.ping_ms or 9e9)
    return selected


def flag(country_code: str) -> str:
    if len(country_code) != 2:
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in country_code.upper())


def build_message(selected: list[Proxy], total_passed: int) -> str:
    tehran = timezone(timedelta(hours=3, minutes=30))
    now = datetime.now(tehran).strftime("%H:%M")
    lines = [
        "🔐 <b>پروکسی تلگرام | اروپا و آمریکا</b>",
        f"تست‌شده در ساعت {now} به وقت تهران | {total_passed} پروکسی از آزمون رد شد",
        "",
    ]
    for index, proxy in enumerate(selected, 1):
        lines.append(
            f"{index}. {flag(proxy.country_code)} {html.escape(proxy.country)}"
            f" | پینگ {proxy.ping_ms:.0f}ms | <code>{proxy.ip}</code>"
        )
        lines.append(f'👉 <a href="{html.escape(proxy.link, quote=True)}">اتصال به پروکسی</a>')
    lines += [
        "",
        "نهایت امنیت: هندشیک واقعی، سکرت امن، کشور واقعی آی‌پی و پینگ تست‌شده.",
        "پروکسی عمومی است؛ برای کار حساس از آن استفاده نکنید.",
        "",
        "#پروکسی #پروکسی_تلگرام #پروکسی_امن #پروکسی_رایگان #امنیت #اروپا #آمریکا",
        "@danhiil",
    ]
    return "\n".join(lines)


async def post_to_channel(client: httpx.AsyncClient, message: str) -> None:
    token = os.environ.get("BOT_TOKEN", "")
    channel = os.environ.get("CHANNEL", "@danhiil")
    if not token:
        raise SystemExit("BOT_TOKEN تنظیم نشده است.")
    resp = await client.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={
            "chat_id": channel,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        },
        timeout=30,
    )
    data = resp.json()
    if not data.get("ok"):
        raise SystemExit(f"ارسال به کانال ناموفق بود: {data.get('description')}")


def save_output(passed: list[Proxy], selected: list[Proxy]) -> None:
    os.makedirs("output", exist_ok=True)
    with open("output/latest.txt", "w", encoding="utf-8") as fh:
        for proxy in selected:
            fh.write(proxy.link + "\n")
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "passed": len(passed),
        "selected": [
            {
                "server": p.server,
                "port": p.port,
                "ip": p.ip,
                "country": p.country,
                "country_code": p.country_code,
                "ping_ms": round(p.ping_ms or 0),
                "kind": p.kind,
                "link": p.link,
            }
            for p in selected
        ],
    }
    with open("output/latest.json", "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)


SEEN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen_proxies.json")


def proxy_seen_keys(proxy: Proxy) -> set[str]:
    server = proxy.server.strip().rstrip(".").lower()
    ip = (proxy.ip or "").strip().lower()
    keys = {
        f"{server}:{proxy.port}",
        f"{ip}:{proxy.port}",
        f"server:{server}",
        f"ip:{ip}",
    }
    secret = (proxy.secret or "").strip().lower()
    if secret:
        keys.add(f"secret:{secret[:34]}")
    return keys


def expand_seen(seen: set[str]) -> set[str]:
    # Seen entries may be host:port; derive host-only keys so the same
    # exit IP or server on a different port is also avoided within the window.
    out = set(seen)
    for item in seen:
        if item.startswith(("server:", "ip:", "secret:")):
            continue
        host, sep, port = item.rpartition(":")
        if sep and port.isdigit() and host:
            out.add(f"server:{host.lower()}")
            out.add(f"ip:{host.lower()}")
    return out


def prune_seen(seen: dict[str, float], now: float | None = None) -> dict[str, float]:
    """Drop entries older than SEEN_TTL_SECONDS and cap to the newest
    SEEN_MAX_KEYS keys, so seen can never grow into a permanent ban."""
    now = time.time() if now is None else now
    cutoff = now - SEEN_TTL_SECONDS
    kept = {k: min(float(ts), now) for k, ts in seen.items()
            if isinstance(ts, (int, float)) and float(ts) > cutoff}
    if len(kept) > SEEN_MAX_KEYS:
        kept = dict(sorted(kept.items(), key=lambda kv: kv[1], reverse=True)[:SEEN_MAX_KEYS])
    return dict(sorted(kept.items()))


def load_seen(now: float | None = None) -> dict[str, float]:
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
    expanded: dict[str, float] = {}
    for key, ts in data.items():
        if not isinstance(ts, (int, float)):
            continue
        for derived in expand_seen({str(key)}):
            expanded[derived] = max(expanded.get(derived, 0.0), float(ts))
    return prune_seen(expanded, now)


def save_seen(seen: dict[str, float], now: float | None = None) -> None:
    tmp = SEEN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(prune_seen(seen, now), fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, SEEN_FILE)


async def main() -> None:
    async with httpx.AsyncClient(
        follow_redirects=True,
        headers={"User-Agent": "mtproto-eu-us/1.0"},
    ) as client:
        collected = await fetch_sources(client)
        print(f"collected: {len(collected)}")
        resolved = await resolve_and_filter(collected)
        print(f"resolved public ip: {len(resolved)}")
        located = await geolocate(client, resolved)
        print(f"europe/americas: {len(located)}")
        seen_at = load_seen()
        # Seen proxies are not filtered out before testing: that is what
        # shrank posts to a single proxy once the permanent seen list
        # covered the pool. Test the whole located pool and let select_ten
        # rank fresh first, then oldest-seen, so 10 can still be filled.
        print(f"{len(seen_at)} seen keys within the last {SEEN_TTL_SECONDS // 3600}h")
        passed = await test_proxies(located)
        print(f"handshake passed: {len(passed)}")
        for kind in ("ee", "dd"):
            print(f"passed {kind}: {sum(1 for p in passed if p.kind == kind)}")
        for proxy in passed[:15]:
            print(
                f"  {proxy.country_code} {proxy.ip}:{proxy.port} "
                f"{proxy.kind} ping={proxy.ping_ms:.0f}ms"
            )
        if not passed:
            print("no proxy passed; nothing posted")
            return
        # Seen and channel history rank proxies, they do not filter them
        # out: filtering is what shrank posts to a single proxy. History is
        # not persisted into seen either, or it becomes a permanent ban
        # again; it is only the last-resort tier in select_ten, which keeps
        # consecutive posts from repeating whenever anything else can fill
        # the post.
        recent_keys: set[str] = set()
        try:
            # Channel links are tg://proxy?server=IP&port=PORT&secret=... with & HTML-escaped as &amp;,
            # and server may be a hostname, not just an IP. Unescape first, match any
            # server value.
            hist = await client.get("https://t.me/s/danhiil", timeout=15)
            hist_text = html.unescape(html.unescape(html.unescape(hist.text)))
            posted = {(unquote(server).strip().rstrip(".").lower(), port) for server, port in
            re.findall(r"server=([^&\s\"'<>]+)&(?:amp;)*port=(\d+)", hist_text)}
            recent_keys |= {f"{server}:{port}" for server, port in posted}
            recent_keys |= {f"server:{server}" for server, port in posted}
            recent_keys |= {f"ip:{server}" for server, port in posted}
            recent_keys |= {f"secret:{s.lower()[:34]}" for s in re.findall(r"secret=([0-9a-fA-F]+)", hist_text)}
            recent_keys |= {f"ip:{ip}" for ip in re.findall(r"<code>(\d{1,3}(?:\.\d{1,3}){3})</code>", hist_text)}
            print(f"{len(recent_keys)} keys in channel recent history (posted pairs: {len(posted)})")
        except Exception as exc:
            print("history dedupe skipped:", exc)
        slot = int(time.time()) // 300  # چرخش هر پنج دقیقه
        selected = select_ten(passed, slot, seen_at, recent_keys)
        if len(selected) < POST_COUNT:
            print(f"warning: only {len(selected)} distinct proxies passed, "
                  f"cannot fill a post of {POST_COUNT}")
        if not selected:
            print("no proxies passed; nothing posted")
            return
        save_output(passed, selected)
        if os.environ.get("DRY_RUN") == "1":
            message = build_message(selected, len(passed))
            print("--- DRY RUN message ---")
            print(re.sub(r"<[^>]+>", "", message))
            return
        # صبر تا دقیقه رند بعدی تا پست سر ساعت رند بیاید
        wait = 300 - (int(time.time()) % 300)
        if wait <= 90:  # missed boundary: post now instead of waiting a full cycle
            print(f"waiting {wait}s for round minute")
            await asyncio.sleep(wait)
        message = build_message(selected, len(passed))
        await post_to_channel(client, message)
        posted_at = time.time()
        for proxy in selected:
            for key in proxy_seen_keys(proxy):
                seen_at[key] = posted_at
        save_seen(seen_at, posted_at)
        print(f"posted {len(selected)} proxies to channel")


if __name__ == "__main__":
    asyncio.run(main())
