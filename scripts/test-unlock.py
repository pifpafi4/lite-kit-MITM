#!/usr/bin/env python3
"""Проверка unlock-слоя: пакеты/парсеры MITM, поведение Mitm на FakeL2,
DNS-ответы как у стенда и события log/events.log от equasar_server.

Запуск: python3 scripts/test-unlock.py   (без root и без сети; FakeL2 вместо BPF)
"""
import http.client
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mitm
import netinfo
import equasar_server as es

FAILS = []


def ok(name, cond, extra=""):
    print(f"{'ok  ' if cond else 'FAIL'} {name:56}{(' -> ' + str(extra)) if extra else ''}")
    if not cond:
        FAILS.append(name)


# --- константы сценария ---
VMAC = mitm.mac_bytes("b8:87:6e:fd:03:88")     # «колонка»
VIP = "192.168.1.50"
OMAC = mitm.mac_bytes("b0:be:83:39:96:22")     # «наша машина»
OIP = "192.168.1.3"
GMAC = mitm.mac_bytes("d4:b7:09:f2:cb:e6")     # «шлюз»
GIP = "192.168.1.1"


class FakeL2:
    """Бэкенд-двойник: то, что «пришло из эфира», кладём в inbox, отправленное — в sent."""

    def __init__(self):
        self.sent = []
        self.inbox = []
        self.closed = False

    def send(self, frame):
        self.sent.append(frame)

    def recv(self, timeout):
        return self.inbox.pop(0) if self.inbox else None

    def close(self):
        self.closed = True


def from_victim(vip=VIP, dst=GMAC, ethertype=mitm.ETH_P_IP, payload=b""):
    return mitm.eth(dst, VMAC, ethertype, payload)


def dns_query(name, qtype=1):
    q = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


def udp_frame(vip, server_ip, sport, payload, proto=mitm.IPPROTO_UDP, dport=53):
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + 8 + len(payload), 0, 0, 64, proto, 0) \
        + mitm.ip_bytes(vip) + mitm.ip_bytes(server_ip)
    ip = ip[:10] + struct.pack("!H", mitm.checksum(ip)) + ip[12:]
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return mitm.eth(GMAC, VMAC, mitm.ETH_P_IP, ip + udp)


def last_udp_reply(frame):
    """(сервер-IP, порт-источник, DNS-payload) из отправленного кадра или None."""
    p = mitm.parse_eth(frame)
    if not p or p[2] != mitm.ETH_P_IP:
        return None
    ip = mitm.parse_ipv4(p[3])
    udp = mitm.parse_udp(ip["payload"])
    return ip_str(ip["src"]), udp[0], udp[2]


ip_str = mitm.ip_str
SILENT = lambda msg: None


# --- 1. пакеты ---
def test_packets():
    a = mitm.arp(mitm.ARP_REPLY, OMAC, mitm.ip_bytes(GIP), VMAC, mitm.ip_bytes(VIP))
    parsed = mitm.parse_arp(a)
    ok("ARP-ответ собирается и парсится", parsed == {
        "op": 2, "sha": OMAC, "spa": mitm.ip_bytes(GIP), "tha": VMAC, "tpa": mitm.ip_bytes(VIP)})

    u = mitm.udp4(mitm.ip_bytes(GIP), mitm.ip_bytes(VIP), 53, 5353, b"\x00" * 12)
    ok("IPv4-контрольная сумма udp4 верна", mitm.checksum(u[:20]) == 0)
    udp = u[20:]
    pseudo = u[12:20] + struct.pack("!BBH", 0, mitm.IPPROTO_UDP, len(udp)) + udp
    ok("UDP-контрольная сумма udp4 верна", mitm.checksum(pseudo) == 0)

    f = mitm.eth(VMAC, OMAC, mitm.ETH_P_IP, u)
    d, s, et, pl = mitm.parse_eth(f)
    ok("eth roundtrip", (d, s, et) == (VMAC, OMAC, mitm.ETH_P_IP) and pl == u)
    ok("парсер IPv4 обрезает по Total Length", mitm.parse_ipv4(u + b"\xde\xad")["payload"] == u[20:])
    ok("парсер отсекает мусор", mitm.parse_ipv4(b"\x00" * 8) is None
       and mitm.parse_arp(b"\x00" * 4) is None and mitm.parse_eth(b"\x00" * 8) is None)

    odd = "d4:b7:9:f2:cb:e6"          # macOS печатает без ведущих нулей
    ok("MAC без ведущих нулей", mitm.mac_bytes(odd) == GMAC
       and netinfo.mac_bytes(odd) == GMAC)
    for bad in ("aa:bb:cc", "zz:bb:cc:dd:ee:ff"):
        try:
            mitm.mac_bytes(bad)
            ok(f"MAC «{bad}» отвергается", False)
        except ValueError:
            ok(f"MAC «{bad}» отвергается", True)


# --- 2. Mitm на FakeL2 ---
def make_mitm(l2):
    return mitm.Mitm(l2, VMAC, OMAC, OIP, GIP, GMAC, stand_dns, victim_ip=VIP, log=SILENT)


def stand_dns(query, client_ip=None):
    """DNS-логика как в unlock.make_dns_answer, но форвард подменён (без сети).

    example.com  -> b"FORWARDED"   (upstream «ответил» — mitm отдаёт его колонке)
    other.org    -> None           (upstream недоступен — кадр уйдёт шлюзу как есть)
    quasar.*     -> ответ стенда
    """
    qname, qtype = es._dns_qname(query)
    if qname in (b"quasar.yandex.net",):
        ips = [OIP] if qtype == 1 else []
        return _reply(query, ips) if ips else _reply(query)
    if qname == b"example.com":
        return b"FORWARDED"
    return None


def _reply(query, ips=None):
    """Мини-копия es._dns_reply (у es свои DNS_NAMES — для теста хватит этого)."""
    i = 12
    while i < len(query) and query[i]:
        i += 1 + query[i]
    question = query[12:min(len(query), i + 5)]
    flags = b"\x81\x80"
    if ips:
        header = query[:2] + flags + b"\x00\x01" + len(ips).to_bytes(2, "big") + b"\x00\x00\x00\x00"
        ans = b"".join(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + mitm.ip_bytes(ip) for ip in ips)
        return header + question + ans
    return query[:2] + flags + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question


def test_mitm():
    l2 = FakeL2()
    m = make_mitm(l2)

    # наше имя, A: ответ от имени того DNS, которого спросили, с IP нашей машины
    m.handle(udp_frame(VIP, "8.8.8.8", 5353, dns_query("quasar.yandex.net")))
    r = last_udp_reply(l2.sent[-1])
    ok("DNS A quasar.* -> ответ с нашим IP", r and r[0] == "8.8.8.8" and r[1] == 53
       and mitm.ip_bytes(OIP) in r[2], f"{r[0]}:{r[1]}" if r else "нет ответа")
    ok("этот кадр не улетел на шлюз", mitm.parse_eth(l2.sent[-1])[0] == VMAC)
    ok("статистика dns", m.stats["dns"] == 1)

    # наше имя, AAAA -> NODATA
    m.handle(udp_frame(VIP, "8.8.8.8", 5354, dns_query("quasar.yandex.net", qtype=28)))
    r = last_udp_reply(l2.sent[-1])
    ok("DNS AAAA quasar.* -> NODATA (ANCOUNT=0)",
       r and r[1] == 53 and r[2][6:8] == b"\x00\x00", r[2][6:8] if r else "нет ответа")

    # чужое имя с готовым upstream-ответом -> mitm отдаёт его колонке (прокси на уровне приложения)
    m.handle(udp_frame(VIP, "8.8.8.8", 5355, dns_query("example.com")))
    r = last_udp_reply(l2.sent[-1])
    ok("чужой DNS проксируется от имени апстрима",
       r and r[0] == "8.8.8.8" and r[1] == 53 and r[2].endswith(b"FORWARDED"))
    ok("проксированный DNS попал в статистику", m.stats["dns"] == 3, m.stats["dns"])

    # чужое имя без upstream-ответа -> сырой кадр шлюзу, НЕ ответ колонке
    n_sent = len(l2.sent)
    m.handle(udp_frame(VIP, "8.8.8.8", 5356, dns_query("other.org")))
    f = l2.sent[-1]
    p = mitm.parse_eth(f)
    fwd_ip = mitm.parse_ipv4(p[3])
    ok("DNS без ответа форвардится шлюзу",
       len(l2.sent) == n_sent + 1 and p[0] == GMAC and p[1] == OMAC
       and ip_str(fwd_ip["dst"]) == "8.8.8.8" and mitm.parse_udp(fwd_ip["payload"])[2] == dns_query("other.org"))

    # TCP (синк к настоящему Яндексу) -> форвард
    ip6 = struct.pack("!BBHHHBBH", 0x45, 0, 40, 0, 0, 64, 6, 0) \
        + mitm.ip_bytes(VIP) + mitm.ip_bytes("77.88.8.1") + b"\x00" * 20
    m.handle(mitm.eth(GMAC, VMAC, mitm.ETH_P_IP, ip6))
    ok("TCP форвардится шлюзу (src=наш MAC)", mitm.parse_eth(l2.sent[-1])[0] == GMAC
       and mitm.parse_eth(l2.sent[-1])[1] == OMAC)
    ok("статистика fwd", m.stats["fwd"] == 2)

    # трафик к стенду: не трогаем (ядро ответит), но считаем «видим колонку»
    n_sent = len(l2.sent)
    ip_our = struct.pack("!BBHHHBBH", 0x45, 0, 40, 0, 0, 64, 6, 0) \
        + mitm.ip_bytes(VIP) + mitm.ip_bytes(OIP) + b"\x00" * 20
    m.handle(mitm.eth(GMAC, VMAC, mitm.ETH_P_IP, ip_our))
    ok("кадр к нашему IP не форвардится", len(l2.sent) == n_sent)
    ok("«колонка видна» зафиксирована", m.first_seen is not None)

    # чужой источник и broadcast — игнор
    n_sent = len(l2.sent)
    m.handle(mitm.eth(VMAC, GMAC, mitm.ETH_P_IP, ip6))     # src != MAC колонки
    ok("кадр НЕ от колонки игнорируется", len(l2.sent) == n_sent)
    m.handle(mitm.eth(b"\xff" * 6, VMAC, mitm.ETH_P_IP, ip6))
    ok("broadcast игнорируется", len(l2.sent) == n_sent)

    # ARP-запрос колонки «кто шлюз?» -> мгновенный poison-ответ
    m.handle(from_victim(dst=b"\xff" * 6, ethertype=mitm.ETH_P_ARP,
                         payload=mitm.arp(mitm.ARP_REQUEST, VMAC, mitm.ip_bytes(VIP),
                                          b"\x00" * 6, mitm.ip_bytes(GIP))))
    pr = mitm.parse_arp(mitm.parse_eth(l2.sent[-1])[3])
    ok("ARP-запрос колонки -> poison сразу",
       pr["op"] == 2 and pr["sha"] == OMAC and pr["spa"] == mitm.ip_bytes(GIP)
       and pr["tpa"] == mitm.ip_bytes(VIP))
    ok("статистика arp", m.stats["arp"] == 1)

    # poison/restore кадры
    pf = mitm.parse_arp(mitm.parse_eth(m.poison_frame())[3])
    rf = mitm.parse_arp(mitm.parse_eth(m.restore_frame())[3])
    ok("poison: шлюз = наш MAC", pf["sha"] == OMAC and pf["spa"] == mitm.ip_bytes(GIP))
    ok("restore: шлюз = настоящий MAC", rf["sha"] == GMAC and rf["spa"] == mitm.ip_bytes(GIP))

    # переучивание IP: колонка после factory reset получила новый адрес
    n_sent = len(l2.sent)
    m.handle(udp_frame("192.168.1.77", "8.8.8.8", 5353, dns_query("quasar.yandex.net")))
    ok("новый IP колонки подхвачен", ip_str(m.victim_ip) == "192.168.1.77" and m.stats["learned"] == 1)
    r = last_udp_reply(l2.sent[-1])
    ok("ответ на новом IP адресован колонке",
       mitm.parse_eth(l2.sent[-1])[0] == VMAC and ip_str(mitm.parse_ipv4(mitm.parse_eth(l2.sent[-1])[3])["dst"]) == "192.168.1.77")

    # restore(): 5 честных ARP
    m.victim_ip = mitm.ip_bytes(VIP)
    n_sent = len(l2.sent)
    m.restore(repeat=5)
    restores = [f for f in l2.sent[n_sent:]
                if mitm.parse_arp(mitm.parse_eth(f)[3])["sha"] == GMAC]
    ok("restore шлёт 5 честных ARP", len(restores) == 5)

    # start/stop: poison уходит сразу, потоков нет после stop
    l2b = FakeL2()
    m2 = make_mitm(l2b)
    m2.start()
    ok("start() шлёт poison", any(
        mitm.parse_arp(mitm.parse_eth(f)[3])["sha"] == OMAC for f in l2b.sent))
    m2.stop(restore=False)
    ok("stop() останавливает потоки", not m2._threads)
    l2b.close()

    # DNS-ответ unlock.make_dns_answer: наши имена -> наш IP, чужие -> None (кадр уйдёт шлюзу),
    # и никаких блокирующих upstream-запросов внутри горячего цикла
    import unlock
    real_fwd = es._dns_forward

    def _no_forward(q):
        raise AssertionError("dns_answer не должен звать _dns_forward — это блокирует перехватчик")
    es._dns_forward = _no_forward
    try:
        es.LOG_DIR = tempfile.mkdtemp(prefix="unlock-dns-")
        cb = unlock.make_dns_answer(OIP)
        a1 = cb(dns_query("quasar.yandex.ru"), VIP)
        ok("unlock DNS: quasar.yandex.ru -> наш IP", a1 and mitm.ip_bytes(OIP) in a1)
        a2 = cb(dns_query("quasar.yandex.net", qtype=28), VIP)
        ok("unlock DNS: AAAA -> NODATA", a2 and a2[6:8] == b"\x00\x00")
        ok("unlock DNS: чужое -> None (L2-форвард)", cb(dns_query("ya.ru"), VIP) is None)
        ok("unlock DNS: мусор -> None", cb(b"\x00\x03", VIP) is None)
    finally:
        es._dns_forward = real_fwd
        shutil.rmtree(es.LOG_DIR, ignore_errors=True)


# --- 2b. разбор записей BPF (синтетика: живой BPF без root не открыть) ---
def test_bpf_records():
    def rec(frame):
        caplen = len(frame)
        body = struct.pack("=IIIIHH", 1, 2, caplen, caplen, 20, 0) + frame   # timeval32, caplen, datalen, hdrlen=20
        return body + b"\x00" * (-len(body) % 4)        # выравнивание 4 (BPF_ALIGNMENT)

    f1, f2 = bytes(range(42)), bytes(range(60))         # 20+42=62 -> с паддингом до 64
    buf = rec(f1) + rec(f2)
    frame, rest = mitm.bpf_first_record(buf)
    ok("BPF: первый кадр и остаток (выравнивание 4)",
       frame == f1 and len(rest) == 20 + 60, (len(frame) if frame else None, len(rest)))
    frame2, rest2 = mitm.bpf_first_record(rest)
    ok("BPF: второй кадр", frame2 == f2 and rest2 == b"")
    ok("BPF: обрезанный заголовок -> None", mitm.bpf_first_record(b"\x00" * 17) is None)
    ok("BPF: hdrlen меньше минимума -> None",
       mitm.bpf_first_record(struct.pack("=IIIIHH", 0, 0, 0, 0, 4, 0)) is None)
    ok("BPF: caplen больше буфера -> None",
       mitm.bpf_first_record(struct.pack("=IIIIHH", 0, 0, 500, 500, 20, 0) + b"\x00" * 10) is None)


# --- 3. события стенда (equasar_server -> log/events.log) ---
def test_events():
    tmp = tempfile.mkdtemp(prefix="unlock-test-")
    es.LOG_DIR = os.path.join(tmp, "log")
    es.EVENT_LOG = os.path.join(es.LOG_DIR, "events.log")
    es.CACHE_DIR = os.path.join(tmp, "cache")
    es.SYNC_DUMP = os.path.join(es.LOG_DIR, "sync_real.json")
    es.PinnedHTTPS = _FakeConn
    es.real_ip = lambda host="quasar.yandex.net": "127.0.0.1"
    es.no_downgrade = lambda: False
    es.RETRY_ATTEMPTS = 1
    es.RETRY_DELAY = 0

    # firmware/<plat>: манифест + фейковый zip для OTA-событий (две платформы)
    fwroot = os.path.join(tmp, "fwroot")
    es.BASE_DIR = fwroot
    for plat, ver in (("yandexmicro", "0.1-test"), ("yandexmini", "1.2-test")):
        d = os.path.join(fwroot, "firmware", plat)
        os.makedirs(d)
        with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump({"platform": plat, "version": ver, "filename": f"{ver}.zip", "crc32": 0}, f)
        open(os.path.join(d, f"{ver}.zip"), "wb").write(os.urandom(4096))
    es.OTA_FILE, es.OTA_VERSION, es.OTA_PLATFORM, es.OTA_PREFIX = \
        os.path.join(fwroot, "firmware", "yandexmicro", "0.1-test.zip"), "0.1-test", "yandexmicro", "/yandexmicro/ota/"
    es._OTA_CRC["v"] = None
    es._ota_crc()
    es._OTA_PROGRESS.clear()
    # чтобы mirror_platform не ходил в сеть за каталогами
    es.CATALOG_URL = es.CATALOG_EXTRA_URL = es.MIRROR_URL = ""

    srv = es.ReusableServer(("127.0.0.1", 0), es.EquasarHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def call(method, path, **kw):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request(method, path, headers={"Host": "quasar.yandex.net", "User-Agent": "yandexmicro/1"})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def wait_event(kind, want=None, timeout=3):
        """Событие пишется после отправки ответа — ждём его появление в логе."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            evs = [e for e in _events(kind) if want is None or want(e)]
            if evs:
                return evs[-1]
            time.sleep(0.05)
        return None

    events = []
    try:
        # sync через настоящий (фейковый) Яндекс -> событие sync source=yandex
        UPSTREAM["mode"] = "200"
        st, _ = call("GET", "/get_sync_info?device_id=t&platform=yandexmicro")
        ev = wait_event("sync", lambda e: e["source"] == "yandex")
        events.append(ev)
        ok("sync-ответ 200", st == 200)
        ok("событие sync (источник: Яндекс)", ev is not None, ev)

        # sync при 429 -> событие с source=template
        UPSTREAM["mode"] = "429"
        st, _ = call("GET", "/get_sync_info?device_id=t&platform=yandexmicro")
        ev = wait_event("sync", lambda e: e["source"] == "template")
        ok("событие sync (fallback-шаблон)", ev is not None, ev)
        ok("sync при 429 всё равно 200", st == 200)

        # OTA: колонка на другой версии -> манифест
        UPSTREAM["mode"] = "429"
        st, data = call("GET", "/check_updates?device_id=t&platform=yandexmicro&version=1.9.9-old")
        ev = wait_event("ota_manifest")
        ok("событие ota_manifest", ev and ev["version"] == "0.1-test" and ev["current"] == "1.9.9-old", ev)
        ok("манифест отдаётся", st == 200 and json.loads(data)["hasUpdate"] is True)

        # OTA: файл скачан одним куском -> ota_file
        st, _ = call("GET", "/yandexmicro/ota/0.1-test.zip")
        ev = wait_event("ota_file")
        ok("событие ota_file (полное скачивание)", ev and ev["size"] == 4096, ev)
        n_file = len(_events("ota_file"))

        # OTA: то же кусками (как качает колонка) -> ровно одно событие в конце
        es._OTA_PROGRESS.clear()
        for rng in ("0-999", "1000-1999", "2000-4095"):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request("GET", "/yandexmicro/ota/0.1-test.zip",
                      headers={"Host": "quasar.yandex.net", "Range": f"bytes={rng}"})
            c.getresponse().read()
            c.close()
        deadline, n = time.time() + 3, len(_events("ota_file"))
        while time.time() < deadline and len(_events("ota_file")) == n:
            time.sleep(0.05)
        ok("ota_file при Range-скачивании ровно один раз",
           len(_events("ota_file")) == n_file + 1, len(_events("ota_file")) - n_file)

        # версии совпала/нет прошивки -> hasUpdate:false + событие
        st, data = call("GET", "/check_updates?device_id=t&platform=yandexmicro&version=0.1-test")
        ev = wait_event("ota_none")
        ok("событие ota_none (версия совпала)", ev and ev.get("up_to_date") is True, ev)
        ok("hasUpdate:false", json.loads(data)["hasUpdate"] is False)
        # прошивки для платформы нет вовсе: up_to_date не должно врать, mismatch — только если подготовлена другая
        st, data = call("GET", "/check_updates?device_id=t&platform=cucumber&version=9.9.9")
        ev = wait_event("ota_none", lambda e: e.get("platform") == "cucumber")
        ok("ota_none без прошивки: up_to_date=False", ev and ev.get("up_to_date") is False, ev)
        ok("hasUpdate:false без прошивки", json.loads(data)["hasUpdate"] is False)

        # чужая платформа (подготовлена другая модель) -> ota_mismatch
        st, _ = call("GET", "/check_updates?device_id=t&platform=yandexstation_2&version=1.0.0")
        ev = wait_event("ota_mismatch")
        ok("событие ota_mismatch", ev and ev.get("speaker") == "yandexstation_2"
           and ev.get("firmware") in ("yandexmicro", "yandexmini"), ev)

        # factory-образ из recovery (Лайт 1 на 0.380+): старое имя платформы, версия 2023 г.
        # -> та же прошивка, а не hasUpdate:false, иначе factory так и ждёт обновление
        st, data = call("GET", "/check_updates?device_id=t&platform=micro"
                              "&version=0.5.1.20.1624028365.20230208.factory-4")
        ev = wait_event("ota_manifest", lambda e: (e.get("current") or "").startswith("0.5.1.20"))
        ok("factory-образ (platform=micro) получает манифест .46",
           ev and ev.get("platform") == "yandexmicro" and json.loads(data)["hasUpdate"] is True, ev)
        st, data = call("GET", "/get_sync_info?device_id=t&platform=micro")
        ok("sync для platform=micro — 200", st == 200, (st, data[:80]))
    finally:
        srv.shutdown()                 # иначе поток serve_forever на Windows падает по закрытому сокету
        srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


UPSTREAM = {"mode": "200", "body": b'{"status":"ok","config":{"system_config":{}}}'}


class FakeResp:
    def __init__(self, status, body):
        self.status, self._body = status, body

    def read(self):
        return self._body

    def getheader(self, name, default=None):
        return "application/json" if name.lower() == "content-type" else default

    def getheaders(self):
        return [("Content-Type", "application/json")]


class _FakeConn:
    def __init__(self, host, ip, **kw):
        pass

    def request(self, method, path, body=None, headers=None):
        pass

    def getresponse(self):
        m = UPSTREAM["mode"]
        if m == "boom":
            raise OSError("reset")
        if m == "429":
            return FakeResp(429, b'{"limited":true}')
        if m == "404":
            return FakeResp(404, b"{}")
        return FakeResp(200, UPSTREAM["body"])


def _events(kind):
    out = []
    try:
        for line in open(es.EVENT_LOG, encoding="utf-8"):
            try:
                ev = json.loads(line)
                if ev.get("event") == kind:
                    out.append({k: v for k, v in ev.items() if k != "time"})
            except ValueError:
                pass
    except OSError:
        pass
    return out


def _last_event(kind):
    evs = _events(kind)
    return evs[-1] if evs else None


# --- 4. мелочи netinfo без сети ---
def test_netinfo():
    host = "0.0.0.0"                 # сокет и проба — на одном адресе: Windows видит конфликт только при точном совпадении
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((host, 0))
    port = s.getsockname()[1]
    busy_tcp, _ = netinfo.busy_ports([port], host=host)
    ok("busy_ports видит занятый TCP", busy_tcp == [port], busy_tcp)
    s.close()
    busy_tcp, _ = netinfo.busy_ports([port], host=host)
    ok("busy_ports: свободный порт не занят", busy_tcp == [])


# --- 4b. Windows: arp -a, инвентарь адаптеров, имена Npcap, _alive, Npcap ---
RU_ARP = """
Интерфейс: 192.168.1.2 --- 0xf
  Интернет-адрес      Физический адрес      Тип
  192.168.1.1          d4-b7-09-f2-cb-e6     динамический
  192.168.1.8          b8-87-6e-fd-03-88     динамический
  192.168.1.255        ff-ff-ff-ff-ff-ff     статический
  224.0.0.251          01-00-5e-00-00-fb     статический

Интерфейс: 192.168.56.1 --- 0xb
  192.168.56.5         0a-00-27-00-00-0c     динамический
"""
FAKE_ADAPTERS = [
    {"alias": "vEthernet (Default Switch)", "status": "Up", "mac": "00-15-5D-0B-B1-74", "virtual": True,
     "guid": "{12BA2B96-3418-4EAA-AD8A-ACFFBFFC174B}", "index": 9, "desc": "Hyper-V",
     "ip4": "172.22.176.1", "dhcp": False, "gw": "172.22.176.254"},     # есть default-маршрут -> кандидат (после физического)
    {"alias": "Ethernet 3", "status": "Up", "mac": "2C-F0-5D-74-36-11", "virtual": False,
     "guid": "{84026CDD-D17A-44A6-8659-CD4DF075FF72}", "index": 15, "desc": "Realtek",
     "ip4": "192.168.1.2", "dhcp": True, "gw": "192.168.1.1"},
    {"alias": "ZeroTier One [6ab565387a]", "status": "Not Present", "mac": "86-9D-DC-1C-C0-99", "virtual": True,
     "guid": "{5905F9D2-4EF5-4525-B7B9-D35630DEAA3E}", "index": 10, "desc": "ZeroTier", "ip4": None,
     "dhcp": False, "gw": None},
]
NPF_REALTEK = "\\Device\\NPF_{84026CDD-D17A-44A6-8659-CD4DF075FF72}"


def test_windows():
    """Только на Windows. Данные — синтетика (русская локаль arp, инвентарь адаптеров), сеть не трогаем;
    Npcap — если установлен (открытие адаптера без прав администратора может не удаться — тогда skip)."""
    rows = netinfo._arp_table(RU_ARP)
    ok("arp -a (русская локаль): соседи без broadcast/multicast, индекс интерфейса из заголовка",
       rows == [("192.168.1.1", GMAC, 15), ("192.168.1.8", VMAC, 15),
                ("192.168.56.5", mitm.mac_bytes("0a:00:27:00:00:0c"), 11)], rows)

    saved = dict(netinfo._INV)
    netinfo._INV.update(at=time.time(), rows=[dict(a) for a in FAKE_ADAPTERS])
    try:
        ok("адаптер ищется по имени (без учёта регистра), GUID и имени Npcap",
           netinfo._find_adapter("ethernet 3") is netinfo._find_adapter("84026CDD-D17A-44A6-8659-CD4DF075FF72")
           is netinfo._find_adapter(NPF_REALTEK) and netinfo._find_adapter("nope") is None)
        ok("npcap_device -> \\Device\\NPF_{GUID}", netinfo.npcap_device("Ethernet 3") == NPF_REALTEK)
        ok("iface_info: IPv4 и MAC адаптера", netinfo.iface_info("Ethernet 3") == ("192.168.1.2", mitm.mac_bytes("2c:f0:5d:74:36:11")))
        ok("ipv4_interfaces: физический раньше виртуального, выключенные — мимо",
           netinfo.ipv4_interfaces() == [("Ethernet 3", "192.168.1.2"), ("vEthernet (Default Switch)", "172.22.176.1")],
           netinfo.ipv4_interfaces())
        ok("lan_interface: DHCP-адаптер с шлюзом", netinfo.lan_interface() == ("Ethernet 3", "192.168.1.2", "192.168.1.1"),
           netinfo.lan_interface())
        ok("lan_interface(--interface): шлюз из маршрута", netinfo.lan_interface("vEthernet (Default Switch)")
           == ("vEthernet (Default Switch)", "172.22.176.1", "172.22.176.254"))
        try:
            netinfo.lan_interface("Wi-Fi")
            ok("lan_interface(--interface) без адреса -> NetworkError", False)
        except netinfo.NetworkError:
            ok("lan_interface(--interface) без адреса -> NetworkError", True)
    finally:
        netinfo._INV.update(saved)

    # Windows: слушатель на 0.0.0.0 не мешает биндить конкретный адрес (его и слушает стенд) —
    # а на POSIX конфликтовал бы; проба busy_ports обязана об этом молчать
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))
    s.listen(1)
    port = s.getsockname()[1]
    ok("busy_ports: слушатель 0.0.0.0 не считается занятым для конкретного адреса",
       netinfo.busy_ports([port], host="127.0.0.1") == ([], []))
    ok("busy_ports: тот же адрес — занят", netinfo.busy_ports([port], host="0.0.0.0")[0] == [port])
    s.close()

    import subprocess
    import unlock
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()                      # pid не переиспользуется, пока открыт хендл Popen
    ok("_alive: текущий процесс жив", unlock._alive(os.getpid()))
    ok("_alive: завершившийся процесс мёртв (os.kill(pid, 0) на Windows его бы убил)", not unlock._alive(child.pid))
    ok("подсказки: .ps1 вместо .sh", unlock.sh("stop.sh") == ".\\stop.ps1"
       and unlock.install_cmd("cucumber") == ".\\install-firmware.ps1 -Platform cucumber")

    try:
        devs = mitm.pcap_devices()
    except OSError as e:
        devs = None
        print(f"skip Npcap: {str(e)[:90]}")
    if devs:
        ok("Npcap: wpcap.dll загружается, адаптеры перечислены", all(d[0].startswith("\\Device\\NPF_") for d in devs),
           [d[0] for d in devs][:3])
        try:
            ifname, _, _ = netinfo.lan_interface()
            mitm.PcapBackend(ifname).close()
            ok("Npcap: PcapBackend открывается на LAN-адаптере", True, ifname)
        except OSError as e:
            print(f"skip Npcap open: {str(e)[:90]}")


# --- 3. IPv6: NDP-подмена + перехват DNS (колонка уходит по IPv6 мимо IPv4-MITM) ---
def _udp6(sport, payload):
    return struct.pack("!HHHH", sport, 53, 8 + len(payload), 0) + payload


def _icmp_of(frame):
    return frame[54:]            # Ethernet 14 + IPv6 40


def test_mitm_v6():
    RLL = mitm.ip6_bytes("fe80::1")                             # link-local маршрутизатора
    VLL = mitm.eui64_linklocal(VMAC)                            # link-local колонки (EUI-64)
    V6G = mitm.ip6_bytes("2a00:1370:81ac:2c2d:1234:5678:9abc:def0")   # глобальный адрес колонки
    Y6 = mitm.ip6_bytes("2a02:6b8::1d3")                        # настоящий AAAA quasar.yandex.net
    ok("EUI-64 link-local из MAC", mitm.ip6_str(VLL) == "fe80::ba87:6eff:fefd:388")

    pkt = mitm.na(RLL, VLL, RLL, OMAC)
    icmp = pkt[40:]
    ok("NA: hop limit 255 (иначе Linux отбросит)", pkt[7] == 255)
    ok("NA: контрольная сумма ICMPv6 по псевдозаголовку верна",
       mitm.checksum(RLL + VLL + struct.pack("!IBBBB", len(icmp), 0, 0, 0, 58) + icmp) == 0)
    ok("NA: тип 136, O=1 S=0, target fe80::1, TLLA = наш MAC",
       icmp[0] == 136 and icmp[4:8] == b"\x20\x00\x00\x00" and icmp[8:24] == RLL
       and icmp[24:26] == b"\x02\x01" and icmp[26:32] == OMAC)
    solicited = mitm.na(RLL, VLL, RLL, OMAC, solicited=True)[40:]
    ok("NA solicited: S=1", solicited[4:8] == b"\x60\x00\x00\x00")

    u6 = mitm.udp6(RLL, V6G, 53, 5353, b"\x00" * 12)
    udp = u6[40:]
    ok("udp6: UDP-сумма по псевдозаголовку верна (в IPv6 обязательна)",
       mitm.checksum(RLL + V6G + struct.pack("!IBBBB", len(udp), 0, 0, 0, 17) + udp) == 0)
    ok("parse_ipv6", mitm.parse_ipv6(u6)["next"] == 17 and mitm.parse_ipv6(u6)["src"] == RLL
       and mitm.parse_ipv6(b"\x00" * 40) is None and mitm.parse_ipv6(b"\x45" * 40) is None)

    l2 = FakeL2()
    m = mitm.Mitm(l2, VMAC, OMAC, OIP, GIP, GMAC, stand_dns, victim_ip=VIP,
                  router_ll="fe80::1", router_mac6=GMAC)
    ok("v6 включён, link-local колонки из MAC", m.v6_on and m.victim_ll == VLL)

    # DNS колонки к fe80::1 (RDNSS из RA) за наше имя -> ответ от имени fe80::1 с нашим IPv4
    m.handle(mitm.eth(OMAC, VMAC, mitm.ETH_P_IPV6, mitm.ipv6(V6G, RLL, _udp6(5353, dns_query("quasar.yandex.net")), 17, 64)))
    p = mitm.parse_eth(l2.sent[-1])
    ip6 = mitm.parse_ipv6(p[3])
    udp = mitm.parse_udp(ip6["payload"])
    ok("v6 DNS quasar -> ответ от fe80::1 с нашим IPv4",
       p[0] == VMAC and p[1] == OMAC and ip6["src"] == RLL and ip6["dst"] == V6G
       and udp[0] == 53 and udp[1] == 5353 and mitm.ip_bytes(OIP) in udp[2])
    ok("v6 DNS посчитан", m.stats["dns"] == 1)

    # TCP к настоящему IPv6 Яндекса -> форвард MAC'у маршрутизатора, кадр как есть
    t6 = mitm.ipv6(V6G, Y6, b"\x00" * 20, 6, 64)
    n = len(l2.sent)
    m.handle(mitm.eth(OMAC, VMAC, mitm.ETH_P_IPV6, t6))
    ok("v6 TCP форвардится маршрутизатору (src=наш MAC)",
       len(l2.sent) == n + 1 and mitm.parse_eth(l2.sent[-1])[0] == GMAC
       and mitm.parse_eth(l2.sent[-1])[1] == OMAC and l2.sent[-1][14:] == t6)

    # unicast NS «кто fe80::1?» (Linux переспрашивает кэш) -> solicited NA с нашим MAC
    ns = mitm.ipv6(VLL, RLL, struct.pack("!BBH", 135, 0, 0) + RLL, 58, 255)
    m.handle(mitm.eth(OMAC, VMAC, mitm.ETH_P_IPV6, ns))
    icmp = _icmp_of(l2.sent[-1])
    ok("v6 NS -> solicited NA (S=1, наш MAC)", icmp[0] == 136 and icmp[4:8] == b"\x60\x00\x00\x00"
       and icmp[26:32] == OMAC and m.stats["ndp"] == 1)

    # multicast NS — не наш случай (на него отвечает настоящий маршрутизатор)
    n = len(l2.sent)
    m.handle(mitm.eth(b"\x33\x33\xff\x00\x00\x01", VMAC, mitm.ETH_P_IPV6, ns))
    ok("v6 multicast игнорируется", len(l2.sent) == n)

    ok("poison6: fe80::1 -> наш MAC, кадр колонке",
       _icmp_of(m.poison6_frame())[26:32] == OMAC and mitm.parse_eth(m.poison6_frame())[0] == VMAC)
    ok("restore6: fe80::1 -> MAC маршрутизатора", _icmp_of(m.restore6_frame())[26:32] == GMAC)
    n = len(l2.sent)
    m.restore(repeat=3)
    ok("restore шлёт честные NA ×3 и ARP ×3",
       sum(1 for f in l2.sent[n:] if f[12:14] == b"\x86\xdd" and f[80:86] == GMAC) == 3
       and sum(1 for f in l2.sent[n:] if f[12:14] == b"\x08\x06") == 3)
    ok("сводка «куда» различает v6 и стенд", any(k.startswith("[v6]") for k in m.stats_dst))

    ok("без IPv6-маршрутизатора v6 выключен", not make_mitm(FakeL2()).v6_on)


# --- 3b. обход DNS: NTP и рвание соединений в обход стенда ---
def tcp_frame(vip, dst_ip, sport, dport, flags, seq=1000, ack=0, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, mitm.IPPROTO_TCP, 0) \
        + mitm.ip_bytes(vip) + mitm.ip_bytes(dst_ip)
    ip = ip[:10] + struct.pack("!H", mitm.checksum(ip)) + ip[12:]
    return mitm.eth(GMAC, VMAC, mitm.ETH_P_IP, ip + tcp)


def client_hello(sni):
    name = sni.encode()
    ext = struct.pack("!HHH", 0, len(name) + 5, len(name) + 3)   # type, длина, длина списка
    ext += struct.pack("!BH", 0, len(name)) + name               # type name = host
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack("!H", len(ext)) + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def ntp_request():
    return bytes([0x23, 0, 6]) + b"\xfa" + b"\x00" * 12 + b"\x7f\x7f\x01\x00" + b"\x00" * 16 \
        + b"\xde\xad\xbe\xef\x01\x23\x45\x67" + b"\x00" * 8


def test_bypass():
    import unlock
    # tcp4: суммы верны, parse_tcp читает
    t = mitm.tcp4(mitm.ip_bytes(GIP), mitm.ip_bytes(VIP), 443, 40000, 0, 1001, mitm.TCP_RST | mitm.TCP_ACK)
    ok("IPv4-контрольная сумма tcp4 верна", mitm.checksum(t[:20]) == 0)
    pseudo = t[12:20] + struct.pack("!BBH", 0, mitm.IPPROTO_TCP, len(t) - 20) + t[20:]
    ok("TCP-контрольная сумма tcp4 верна", mitm.checksum(pseudo) == 0)
    p = mitm.parse_tcp(t[20:])
    ok("parse_tcp", p and p["sport"] == 443 and p["dport"] == 40000 and p["flags"] == 0x14 and p["payload"] == b"", p)
    ok("наш клиентский ClientHello разбирается (для tls_kill)",
       es.parse_client_hello(client_hello("quasar.yandex.net")).get("sni") == "quasar.yandex.net")

    # NTP: ответ от имени того сервера, которого спросили; originate = transmit клиента; запрос не форвардим
    l2 = FakeL2()
    m = make_mitm(l2)
    req = ntp_request()
    m.handle(udp_frame(VIP, "77.88.8.8", 40001, req, dport=mitm.NTP_PORT))
    r = last_udp_reply(l2.sent[-1]) if l2.sent else None
    ok("NTP: ответ от имени 77.88.8.8:123", r and r[0] == "77.88.8.8" and r[1] == mitm.NTP_PORT
       and len(r[2]) == 48, r[:2] if r else "нет ответа")
    ok("NTP: mode 4 (server), stratum 2, originate = transmit клиента",
       bool(r) and r[2][0] & 7 == 4 and r[2][1] == 2 and r[2][24:32] == req[40:48])
    xmit = int.from_bytes(r[2][40:44], "big") if r else 0
    ok("NTP: передано текущее время (эпоха NTP)", abs((xmit - mitm.NTP_UNIX_OFFSET) - time.time()) < 5, xmit)
    ok("NTP: запрос не ушёл на шлюз", len(l2.sent) == 1 and mitm.parse_eth(l2.sent[0])[0] == VMAC)
    ok("NTP-статистика", m.stats["ntp"] == 1)
    ok("не клиентский NTP-пакет игнорируется", mitm.ntp_reply(b"\x1c" + b"\x00" * 47) is None)
    ok("ntp_reply детерминирован на фиксированном времени",
       mitm.ntp_reply(req, now=0)[32:36] == struct.pack("!I", mitm.NTP_UNIX_OFFSET))

    # резервный IP: SYN -> RST+ACK с ack = seq+1, кадр не форвардится
    fb = "213.180.193.230"
    l2 = FakeL2()
    m = mitm.Mitm(l2, VMAC, OMAC, OIP, GIP, GMAC, stand_dns, victim_ip=VIP, log=SILENT, block_ips=(fb,))
    n = len(l2.sent)
    m.handle(tcp_frame(VIP, fb, 40002, 443, mitm.TCP_SYN, seq=777))
    rs = mitm.parse_eth(l2.sent[-1])
    rip = mitm.parse_ipv4(rs[3])
    rt = mitm.parse_tcp(rip["payload"])
    ok("резервный IP: RST+ACK колонке от имени fallback:443",
       len(l2.sent) == n + 1 and rs[0] == VMAC and ip_str(rip["src"]) == fb and ip_str(rip["dst"]) == VIP
       and rt["sport"] == 443 and rt["dport"] == 40002 and rt["flags"] == mitm.TCP_RST | mitm.TCP_ACK
       and rt["ack"] == 778, (rt or {}).get("flags"))
    ok("резервный IP: SYN не форвардирован", not any(mitm.parse_eth(f)[0] == GMAC for f in l2.sent[n:]))
    m.handle(tcp_frame(VIP, fb, 40002, 443, mitm.TCP_ACK, seq=778, ack=5))
    rt = mitm.parse_tcp(mitm.parse_ipv4(mitm.parse_eth(l2.sent[-1])[3])["payload"])
    ok("резервный IP: установленному соединению RST с seq = ack колонки", rt["seq"] == 5 and rt["flags"] == mitm.TCP_RST)
    ok("rst-статистика", m.stats["rst"] == 2)

    # TLS за наше имя не к стенду -> RST; чужое имя -> шлюзу как есть
    kill = unlock.make_tls_kill()
    l2 = FakeL2()
    m = mitm.Mitm(l2, VMAC, OMAC, OIP, GIP, GMAC, stand_dns, victim_ip=VIP, log=SILENT, tls_kill=kill)
    m.handle(tcp_frame(VIP, "77.88.8.8", 40003, 443, mitm.TCP_ACK | 0x18, seq=1, ack=1,
                       payload=client_hello("QUASAR.yandex.net")))
    rt = mitm.parse_tcp(mitm.parse_ipv4(mitm.parse_eth(l2.sent[-1])[3])["payload"])
    ok("SNI quasar.yandex.net не к стенду: RST", rt["sport"] == 443 and rt["flags"] == mitm.TCP_RST
       and mitm.parse_eth(l2.sent[-1])[0] == VMAC)
    n = len(l2.sent)
    m.handle(tcp_frame(VIP, "77.88.8.8", 40004, 443, mitm.TCP_ACK | 0x18, seq=1, ack=1,
                       payload=client_hello("yandex.ru")))
    ok("чужой SNI уходит шлюзу", len(l2.sent) == n + 1 and mitm.parse_eth(l2.sent[-1])[0] == GMAC)
    m.handle(tcp_frame(VIP, "77.88.8.8", 40005, 80, mitm.TCP_SYN, seq=3, payload=b"GET / HTTP/1.0\r\n\r\n"))
    ok("не-TLS трафик к другим IP не трогается", mitm.parse_eth(l2.sent[-1])[0] == GMAC)

    # по умолчанию (без block_ips/tls_kill) ничего не рвётся; ntp=False — запрос времени форвардируется
    l2 = FakeL2()
    m = make_mitm(l2)
    m.handle(tcp_frame(VIP, fb, 40006, 443, mitm.TCP_SYN, payload=client_hello("quasar.yandex.net")))
    ok("без block_ips/tls_kill кадр уходит шлюзу", mitm.parse_eth(l2.sent[-1])[0] == GMAC)
    m.ntp = False
    m.handle(udp_frame(VIP, "77.88.8.8", 40007, req, dport=mitm.NTP_PORT))
    ok("ntp=False: запрос времени уходит шлюзу", mitm.parse_eth(l2.sent[-1])[0] == GMAC and m.stats["ntp"] == 0)


# --- 4. оркестратор: разбор событий и подготовленная платформа ---
def test_unlock_events():
    import unlock
    tmp = tempfile.mkdtemp(prefix="unlock-ev-")
    saved_log, saved_base = unlock.EVENT_LOG, unlock.BASE
    unlock.EVENT_LOG = os.path.join(tmp, "events.log")
    unlock.BASE = tmp                                   # firmware/ там пустая
    try:
        real_fw = unlock.firmware_ready("yandexmicro")
        ok("firmware_ready: без каталога -> None", real_fw is None, real_fw)
        os.makedirs(os.path.join(tmp, "firmware", "yandexmini"))
        open(os.path.join(tmp, "firmware", "yandexmini", "1.2.zip"), "wb").close()
        ok("firmware_ready: находит zip", unlock.firmware_ready("yandexmini") == "yandexmini/1.2.zip")

        with open(unlock.EVENT_LOG, "w", encoding="utf-8") as f:
            f.write(json.dumps({"event": "sync", "platform": "yandexmini", "source": "yandex"}) + "\n")
        state = {"events_pos": os.path.getsize(unlock.EVENT_LOG), "platform": "yandexmicro"}
        ok("старые события не проигрываются", unlock.watch_events(state) == state["events_pos"]
           and "mismatch" not in state)
        with open(unlock.EVENT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"event": "sync", "platform": "cucumber", "source": "yandex"}) + "\n")
            f.write("не json\n")
            f.write(json.dumps({"event": "ota_file", "size": 10}) + "\n")
            f.write(json.dumps({"event": "sync", "platform": "cucumber"}) + "\n")
        pos = unlock.watch_events(state)
        state["events_pos"] = pos                         # как делает настоящий цикл watch()
        ok("sync с чужой платформой без прошивки -> mismatch", state.get("mismatch") == "cucumber", state.get("mismatch"))
        ok("ota_file отмечен", state.get("ota_recent"))
        ok("позиция лога сдвинулась", pos == os.path.getsize(unlock.EVENT_LOG))
        ok("повторно ничего нового", unlock.watch_events(state) == pos)
        # прошивка для платформы уже есть — mismatch не ставится
        with open(unlock.EVENT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"event": "sync", "platform": "yandexmini"}) + "\n")
        state.pop("mismatch", None)
        unlock.watch_events(state)
        ok("sync платформы с готовой прошивкой -> без mismatch", "mismatch" not in state)
        ok("verified_version из каталога", unlock.verified_version("yandexmicro")
           == "0.369.1.46.4778262442.20261013.297", unlock.verified_version("yandexmicro"))
    finally:
        unlock.EVENT_LOG, unlock.BASE = saved_log, saved_base
        shutil.rmtree(tmp, ignore_errors=True)


# --- 5. разбор ClientHello (диагностика «unknown ca»: умеет ли колонка ECDSA) ---
def test_client_hello():
    import ssl
    import subprocess
    import threading

    def capture(connect):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        t = threading.Thread(target=connect, args=(port,), daemon=True)
        t.start()
        srv.settimeout(5)
        try:
            conn, _ = srv.accept()
            conn.settimeout(3)
            data = conn.recv(8192)
            conn.close()
        except OSError:
            data = b""
        srv.close()
        t.join(3)
        return data

    def curl(p):
        subprocess.run(["curl", "-sk", "-m", "2", "--resolve", f"quasar.yandex.net:{p}:127.0.0.1",
                        f"https://quasar.yandex.net:{p}/"], capture_output=True)

    data = capture(curl)
    h = es.parse_client_hello(data)
    ok("ClientHello curl: sni и шифры", h.get("sni") == "quasar.yandex.net" and bool(h.get("ciphers")),
       {k: h.get(k) for k in ("sni", "version", "ciphers")})
    ok("ClientHello curl: группы и подписи разобраны", bool(h.get("groups")) and bool(h.get("sigalgs")),
       f"группы={len(h.get('groups') or [])} подписи={len(h.get('sigalgs') or [])}")

    def py(p):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            with socket.create_connection(("127.0.0.1", p), timeout=2) as s:
                with ctx.wrap_socket(s, server_hostname="quasar.yandex.net"):
                    pass
        except Exception:
            pass

    h = es.parse_client_hello(capture(py))
    ok("ClientHello python: sni, alpn, TLS1.3", h.get("sni") == "quasar.yandex.net"
       and h.get("alpn") == ["http/1.1"] and "TLS1.3" in (h.get("versions") or []), h)
    ok("ClientHello: не TLS -> {}", es.parse_client_hello(b"GET / HTTP/1.1\r\n") == {}
       and es.parse_client_hello(b"") == {} and es.parse_client_hello(b"\x16\x03\x01\x00") == {})
    d = es.describe_client_hello(data)
    ok("describe_client_hello", d.startswith("hello: sni=quasar.yandex.net") and "подписи=" in d
       and es.describe_client_hello(b"") == "hello: не прочитан")
    print("     пример профиля:", d[:200])


def main():
    test_packets()
    test_bpf_records()
    test_mitm()
    test_mitm_v6()
    test_bypass()
    test_events()
    test_unlock_events()
    test_client_hello()
    test_netinfo()
    if sys.platform == "win32":
        test_windows()
    print("\nИТОГО:", "ВСЁ ЗЕЛЁНОЕ" if not FAILS else "ПАДЕНИЯ: " + ", ".join(FAILS))
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
