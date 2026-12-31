#!/usr/bin/env python3
"""
mitm.py — подмена DNS для колонки без правки роутера (Windows / macOS / Linux).

Односторонняя ARP-подмена: колонке говорят «шлюз = MAC этой машины», и весь её
исходящий трафик идёт через нас. DNS-запросы за имена стенда (quasar.yandex.net, …)
отвечаются здесь же, с IP машины; остальное перекладывается на настоящий MAC шлюза.
Кэш шлюза не трогается, ответы из интернета идут колонке напрямую — без ip_forwarding,
NAT и изменений в системе. После остановки кэш колонки восстанавливается сам.

    sudo python3 scripts/mitm.py --selftest [--interface en0]      # macOS/Linux: проверить L2, никого не подменяя
    python scripts\\mitm.py --selftest [--interface "Ethernet"]    # Windows: нужен Npcap (обычно — от администратора)

L2-бэкенды: macOS — /dev/bpfN, Linux — AF_PACKET, Windows — Npcap (wpcap.dll через ctypes,
сторонних Python-пакетов не нужно). Класс Mitm импортирует scripts/unlock.py; side-effects только у --selftest.
"""

try:
    import fcntl
except ImportError:        # Windows: BPF нет, но unlock.py должен импортироваться
    fcntl = None
import os
import select
import socket
import struct
import sys
import threading
import time
if sys.platform == "win32":
    import ctypes

ETH_P_IP, ETH_P_ARP, ETH_P_IPV6 = 0x0800, 0x0806, 0x86DD
ARP_REQUEST, ARP_REPLY = 1, 2
IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP6 = 6, 17, 58
TCP_SYN, TCP_RST, TCP_ACK = 0x02, 0x04, 0x10
ND_NS, ND_NA = 135, 136                 # Neighbor Solicitation / Advertisement
NTP_PORT = 123
NTP_UNIX_OFFSET = 2208988800            # секунды между 1900 (эпоха NTP) и 1970
BROADCAST = b"\xff" * 6
UNLOCK_CMD = ".\\unlock.ps1" if sys.platform == "win32" else "sudo ./unlock.sh"


# --- MAC / IP ---
def mac_bytes(mac):
    """'aa:bb:cc:dd:ee:ff' или 6 байт -> 6 байт."""
    if isinstance(mac, (bytes, bytearray)):
        if len(mac) != 6:
            raise ValueError("MAC должен быть 6 байт")
        return bytes(mac)
    b = bytes(int(x, 16) for x in mac.replace("-", ":").split(":"))
    if len(b) != 6:
        raise ValueError(f"«{mac}» не похож на MAC")
    return b


def mac_str(b):
    return ":".join("%02x" % x for x in b)


def ip_bytes(ip):
    return socket.inet_aton(ip)


def ip_str(b):
    return socket.inet_ntoa(b)


# --- кадры ---
def checksum(data):
    if len(data) & 1:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def eth(dst, src, etype, payload):
    return mac_bytes(dst) + mac_bytes(src) + struct.pack("!H", etype) + payload


def parse_eth(frame):
    """(dst, src, ethertype, payload) или None."""
    if len(frame) < 14:
        return None
    return frame[0:6], frame[6:12], int.from_bytes(frame[12:14], "big"), frame[14:]


def arp(op, sha, spa, tha, tpa):
    return struct.pack("!HHBBH", 1, ETH_P_IP, 6, 4, op) + sha + spa + tha + tpa


def parse_arp(data):
    if len(data) < 28 or data[:4] != b"\x00\x01\x08\x00":
        return None
    op = int.from_bytes(data[6:8], "big")
    return {"op": op, "sha": data[8:14], "spa": data[14:18], "tha": data[18:24], "tpa": data[24:28]}


def parse_ipv4(data):
    """{src, dst, proto, payload} или None; payload обрезан по Total Length (без padding Ethernet)."""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    total = int.from_bytes(data[2:4], "big")
    if ihl < 20 or len(data) < ihl:
        return None
    end = min(total, len(data)) if total >= ihl else len(data)
    return {"src": data[12:16], "dst": data[16:20], "proto": data[9], "payload": data[ihl:end]}


def parse_udp(data):
    """(sport, dport, payload) или None."""
    if len(data) < 8:
        return None
    sport, dport, length = struct.unpack("!HHH", data[:6])
    end = min(length, len(data)) if length >= 8 else len(data)
    return sport, dport, data[8:end]


def udp4(src, dst, sport, dport, payload):
    """IPv4 + UDP с контрольными суммами (TTL 64, без опций)."""
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = checksum(src + dst + struct.pack("!BBH", 0, IPPROTO_UDP, len(udp)) + udp)
    udp = udp[:6] + struct.pack("!H", c or 0xFFFF) + udp[8:]   # 0 = «суммы нет», так нельзя
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), int.from_bytes(os.urandom(2), "big"), 0,
                      64, IPPROTO_UDP, 0) + src + dst
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    return hdr + udp


def parse_tcp(data):
    """{sport, dport, seq, ack, flags, payload} или None; payload — после заголовка (по Data Offset)."""
    if len(data) < 20:
        return None
    sport, dport, seq, ack = struct.unpack("!HHII", data[:12])
    off = (data[12] >> 4) * 4
    if off < 20 or len(data) < off:
        return None
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": data[13],
            "payload": data[off:]}


def tcp4(src, dst, sport, dport, seq, ack, flags):
    """IPv4 + TCP без опций и без payload (для RST). TTL 64, DF."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 0, 0, 0)
    c = checksum(src + dst + struct.pack("!BBH", 0, IPPROTO_TCP, len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack("!H", c or 0xFFFF) + tcp[18:]
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), int.from_bytes(os.urandom(2), "big"),
                      0x4000, 64, IPPROTO_TCP, 0) + src + dst
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    return hdr + tcp


def rst_for(ip, tcp):
    """RST от имени сервера на сегмент колонки: seq — то, что колонка ждёт услышать от сервера."""
    if tcp["flags"] & TCP_ACK:                      # соединение установлено: её ack = наш следующий seq
        return tcp4(ip["dst"], ip["src"], tcp["dport"], tcp["sport"], tcp["ack"], 0, TCP_RST)
    return tcp4(ip["dst"], ip["src"], tcp["dport"], tcp["sport"], 0,
                (tcp["seq"] + 1) & 0xFFFFFFFF, TCP_RST | TCP_ACK)   # чистый SYN: «port unreachable»


def ntp_reply(request, now=None):
    """Ответ SNTP-сервера (mode 4) на запрос колонки — время этой машины.
    Сбитые часы — частая причина «сертификат ещё не действует» у только что сброшенной колонки."""
    if len(request) < 48 or request[0] & 7 != 3:    # mode client
        return None
    t = (time.time() if now is None else now) + NTP_UNIX_OFFSET
    ts = struct.pack("!II", int(t) & 0xFFFFFFFF, int((t % 1) * 4294967296))
    return (struct.pack("!BBBb", (request[0] & 0x38) | 0x04, 2, request[2], -6)   # LI=0, mode 4, stratum 2, poll, precision
            + struct.pack("!III", 0, 0, 0x7F7F0100)       # root delay/dispersion, ref id = local clock
            + ts + request[40:48] + ts + ts)              # ref ts, originate = transmit клиента, recv/xmit = сейчас


# --- IPv6 / NDP ---
def ip6_bytes(addr):
    return socket.inet_pton(socket.AF_INET6, addr.split("%")[0])


def ip6_str(b):
    return socket.inet_ntop(socket.AF_INET6, b)


def eui64_linklocal(mac):
    """fe80:: из MAC (бит U/L инвертируется, в середину вставляется ff:fe).
    У колонки адрес именно такой — проверено ping6 на живой Лайт."""
    return b"\xfe\x80" + b"\x00" * 6 + bytes([mac[0] ^ 0x02]) + mac[1:3] + b"\xff\xfe" + mac[3:6]


def ipv6(src, dst, payload, next_header, hop_limit):
    return struct.pack("!IHBB", 0x60000000, len(payload), next_header, hop_limit) + src + dst + payload


def parse_ipv6(data):
    """{src, dst, next, payload} или None. Только базовый заголовок (расширения не разбираем — форвардим)."""
    if len(data) < 40 or data[0] >> 4 != 6:
        return None
    plen = int.from_bytes(data[4:6], "big")
    end = min(40 + plen, len(data)) if plen else len(data)
    return {"src": data[8:24], "dst": data[24:40], "next": data[6], "hop": data[7], "payload": data[40:end]}


def icmp6(src, dst, msg_type, body):
    """ICMPv6 с суммой по псевдозаголовку IPv6 (обязательна)."""
    msg = struct.pack("!BBH", msg_type, 0, 0) + body
    c = checksum(src + dst + struct.pack("!IBBBB", len(msg), 0, 0, 0, IPPROTO_ICMP6) + msg)
    return msg[:2] + struct.pack("!H", c or 0xFFFF) + msg[4:]


def na(router_ll, to_ll, target, mac, solicited=False, override=True):
    """Neighbor Advertisement: «target находится по MAC». Hop limit 255 — иначе Linux отбросит."""
    flags = (0x40000000 if solicited else 0) | (0x20000000 if override else 0)    # S = бит 30, O = бит 29
    body = struct.pack("!I", flags) + target + struct.pack("!BB", 2, 1) + mac      # опция TLLA: тип 2, длина 1
    return ipv6(router_ll, to_ll, icmp6(router_ll, to_ll, ND_NA, body), IPPROTO_ICMP6, 255)


def udp6(src, dst, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = checksum(src + dst + struct.pack("!IBBBB", len(udp), 0, 0, 0, IPPROTO_UDP) + udp)
    udp = udp[:6] + struct.pack("!H", c or 0xFFFF) + udp[8:]     # в IPv6 нулевая сумма запрещена
    return ipv6(src, dst, udp, IPPROTO_UDP, 64)


def ns_target(payload):
    """Адрес-цель из Neighbor Solicitation (тип 135) или None."""
    if len(payload) < 20 or payload[0] != ND_NS:
        return None
    return payload[4:20]


# --- L2-бэкенды: send(frame) / recv(timeout) -> frame|None / close() ---
# macOS: константы из <net/bpf.h> SDK (сверены компилятором), struct ifreq = 32 байта
BIOCSETIF = 0x8020426C
BIOCSBLEN = 0xC0044266
BIOCGBLEN = 0x40044266
BIOCGDLT = 0x4004426A
BIOCFLUSH = 0x20004268
BIOCSSEESENT = 0x80044277
BIOCIMMEDIATE = 0x80044270
DLT_EN10MB = 1
# Linux: <linux/if_packet.h>
SOL_PACKET, PACKET_IGNORE_OUTGOING = 263, 23


def bpf_first_record(data):
    """(кадр, остаток) из буфера BPF: bpf_hdr {timeval32, caplen, datalen, hdrlen} + кадр.

    Следующая запись выровнена по 4 (BPF_ALIGNMENT = int32). Чистая функция — чтобы
    проверять на синтетике: живой BPF без root не открыть.
    """
    if len(data) < 18:
        return None
    caplen, _, hdrlen = struct.unpack("=IIH", data[8:18])
    if hdrlen < 18 or hdrlen + caplen > len(data):
        return None
    return data[hdrlen:hdrlen + caplen], data[(hdrlen + caplen + 3) & ~3:]


class BpfBackend:
    """macOS: /dev/bpfN на интерфейсе. Wi-Fi здесь выглядит как Ethernet (DLT_EN10MB)."""

    def __init__(self, ifname, see_sent=False):
        self.ifname = ifname
        self.bufsize = 1 << 16
        self._rest = b""
        last = None
        for path in ["/dev/bpf"] + ["/dev/bpf%d" % i for i in range(16)]:
            try:
                fd = os.open(path, os.O_RDWR)
            except OSError as e:
                last = e
                continue
            try:
                # буфер — ДО привязки (после BIOCSETIF ядро может ответить EINVAL); не вышло — не страшно
                fcntl.ioctl(fd, BIOCSBLEN, struct.pack("I", self.bufsize))
            except OSError:
                pass
            try:
                fcntl.ioctl(fd, BIOCSETIF, struct.pack("16s16x", ifname.encode()))
                break
            except OSError as e:
                os.close(fd)
                last = e
        else:
            raise OSError(f"не смог открыть BPF на {ifname}: {last}")
        try:
            dlt = struct.unpack("I", fcntl.ioctl(fd, BIOCGDLT, struct.pack("I", 0)))[0]
            if dlt != DLT_EN10MB:
                raise OSError(f"{ifname}: DLT {dlt}, ожидался Ethernet (DLT 1)")
            try:
                self.bufsize = struct.unpack("I", fcntl.ioctl(fd, BIOCGBLEN, struct.pack("I", 0)))[0]
            except OSError:
                pass
            for req, val in ((BIOCIMMEDIATE, 1),      # кадр сразу, не ждать заполнения буфера
                             (BIOCSSEESENT, 1 if see_sent else 0)):   # свои исходящие не читать
                try:
                    fcntl.ioctl(fd, req, struct.pack("I", val))
                except OSError:
                    pass
            try:
                fcntl.ioctl(fd, BIOCFLUSH)
            except OSError:
                pass
        except Exception:
            os.close(fd)
            raise
        self.fd = fd

    def recv(self, timeout):
        """Кадр Ethernet или None по таймауту."""
        if not self._rest:
            try:
                r, _, _ = select.select([self.fd], [], [], timeout)
            except InterruptedError:
                return None
            if not r:
                return None
            try:
                self._rest = os.read(self.fd, self.bufsize)
            except InterruptedError:
                return None
        rec = bpf_first_record(self._rest)
        if rec is None:
            self._rest = b""
            return None
        frame, self._rest = rec
        return frame

    def send(self, frame):
        os.write(self.fd, frame)

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


class AfPacketBackend:
    """Linux: AF_PACKET SOCK_RAW на интерфейсе."""

    def __init__(self, ifname, see_sent=False):
        self.ifname = ifname
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        if not see_sent:
            try:
                s.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
            except OSError:
                pass
        s.bind((ifname, 0))
        s.setblocking(False)
        self.s = s

    def recv(self, timeout):
        r, _, _ = select.select([self.s], [], [], timeout)
        if not r:
            return None
        try:
            return self.s.recv(65535)[0]
        except (BlockingIOError, InterruptedError):
            return None

    def send(self, frame):
        while frame:
            try:
                n = self.s.send(frame)
            except BlockingIOError:
                select.select([], [self.s], [], 1.0)
                continue
            frame = frame[n:]

    def close(self):
        self.s.close()


# --- Windows: Npcap (wpcap.dll) через ctypes. Раскладки — <pcap/pcap.h> в ABI WinPcap:
# pcap_pkthdr = timeval{long, long} + caplen + len, где long 32-битный и на x64 (итого 16 байт) ---
if sys.platform == "win32":
    class _Sockaddr(ctypes.Structure):
        # data объявлена как байты, а не c_char: ctypes отдаёт c_char-массив обрезанным по первому NUL
        _fields_ = [("family", ctypes.c_ushort), ("data", ctypes.c_ubyte * 14)]

    class _PcapAddr(ctypes.Structure):
        pass
    _PcapAddr._fields_ = [("next", ctypes.POINTER(_PcapAddr))] + \
        [(n, ctypes.POINTER(_Sockaddr)) for n in ("addr", "netmask", "broadaddr", "dstaddr")]

    class _PcapIf(ctypes.Structure):
        pass
    _PcapIf._fields_ = [("next", ctypes.POINTER(_PcapIf)), ("name", ctypes.c_char_p),
                        ("description", ctypes.c_char_p), ("addresses", ctypes.POINTER(_PcapAddr)),
                        ("flags", ctypes.c_uint)]

    class _PcapPkthdr(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long),
                    ("caplen", ctypes.c_uint), ("len", ctypes.c_uint)]

    _PCAP = None

    def pcap_lib():
        """wpcap.dll: Npcap (в System32\\Npcap — при установке с «WinPcap API-compatible Mode» папка в PATH)
        или старый WinPcap. OSError с подсказкой, если библиотеки нет."""
        global _PCAP
        if _PCAP is not None:
            return _PCAP
        tried = []
        for path in ("wpcap.dll", os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap", "wpcap.dll")):
            try:
                _PCAP = ctypes.WinDLL(path)
                break
            except OSError as e:
                tried.append(f"{path}: {e}")
        if _PCAP is None:
            hint = " (Npcap нужен той же разрядности, что и Python)" if any("193" in t for t in tried) else ""
            raise OSError("не нашёл wpcap.dll — поставь Npcap (https://npcap.com/), при установке оставь "
                          "«WinPcap API-compatible Mode»" + hint + ". " + "; ".join(tried))
        P, S, I = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
        for name, (args, res) in {
            "pcap_lib_version": ([], S), "pcap_geterr": ([P], S),
            "pcap_findalldevs": ([ctypes.POINTER(ctypes.POINTER(_PcapIf)), S], I),
            "pcap_freealldevs": ([ctypes.POINTER(_PcapIf)], None),
            "pcap_create": ([S, S], P), "pcap_set_snaplen": ([P, I], I), "pcap_set_promisc": ([P, I], I),
            "pcap_set_timeout": ([P, I], I), "pcap_set_immediate_mode": ([P, I], I), "pcap_activate": ([P], I),
            "pcap_open_live": ([S, I, I, I, S], P), "pcap_setmintocopy": ([P, I], I),
            "pcap_close": ([P], None), "pcap_datalink": ([P], I),
            "pcap_next_ex": ([P, ctypes.POINTER(ctypes.POINTER(_PcapPkthdr)), ctypes.POINTER(P)], I),
            "pcap_sendpacket": ([P, S, I], I),
        }.items():
            if hasattr(_PCAP, name):             # в старом WinPcap нет pcap_create — останется open_live
                fn = getattr(_PCAP, name)
                fn.argtypes, fn.restype = args, res
        return _PCAP

    def pcap_devices():
        """[(имя, описание)] адаптеров, как их видит Npcap, — для подсказок в ошибках."""
        lib = pcap_lib()
        head, err, out = ctypes.POINTER(_PcapIf)(), ctypes.create_string_buffer(256), []
        if hasattr(lib, "pcap_findalldevs") and lib.pcap_findalldevs(ctypes.byref(head), err) == 0:
            cur = head
            while cur:
                d = cur.contents
                out.append(((d.name or b"").decode("utf-8", "replace"),
                            (d.description or b"").decode("utf-8", "replace")))
                cur = d.next
            lib.pcap_freealldevs(head)
        return out

    def _pcap_open(lib, dev):
        """Дескриптор pcap на адаптере в immediate mode: кадр доставляется сразу, а не пачкой по таймауту
        (без этого pcap_open_live держит кадры ~30 мс). Путь libpcap — pcap_create + set_immediate_mode;
        для старого WinPcap без него — open_live + setmintocopy."""
        err = ctypes.create_string_buffer(256)
        name = dev.encode()
        if hasattr(lib, "pcap_create"):
            p = lib.pcap_create(name, err)
            if not p:
                raise OSError(err.value.decode("utf-8", "replace") or "pcap_create")
            lib.pcap_set_snaplen(p, 65535)
            lib.pcap_set_promisc(p, 0)
            lib.pcap_set_timeout(p, 50)
            lib.pcap_set_immediate_mode(p, 1)
            if lib.pcap_activate(p) < 0:         # 0 = ок, >0 = предупреждение, <0 = ошибка
                why = lib.pcap_geterr(p)
                lib.pcap_close(p)
                raise OSError(why.decode("utf-8", "replace") or "pcap_activate")
            return p
        p = lib.pcap_open_live(name, 65535, 0, 50, err)
        if not p:
            raise OSError(err.value.decode("utf-8", "replace") or "pcap_open_live")
        if hasattr(lib, "pcap_setmintocopy"):
            lib.pcap_setmintocopy(p, 1)
        return p

    class PcapBackend:
        """Windows: Npcap на адаптере. Wi-Fi здесь тоже выглядит как Ethernet (DLT_EN10MB).

        see_sent игнорируется: Npcap всегда видит и наши исходящие кадры — Mitm отсеивает их по MAC отправителя.
        Все вызовы pcap под одним локом: send идёт из двух потоков (подмена и перекладка), а close не должен
        застать pcap_next_ex посреди чтения.
        """

        def __init__(self, ifname, see_sent=False):
            import netinfo
            self.ifname = ifname
            dev = ifname if ifname.lower().startswith("\\device\\npf_") else netinfo.npcap_device(ifname)
            self.lib = pcap_lib()
            self.p = _pcap_open(self.lib, dev)
            try:
                dlt = self.lib.pcap_datalink(self.p)
                if dlt != DLT_EN10MB:
                    raise OSError(f"{ifname}: DLT {dlt}, ожидался Ethernet (DLT 1)")
            except Exception:
                self.lib.pcap_close(self.p)
                self.p = None
                raise
            self._lock = threading.Lock()

        def recv(self, timeout):
            """Кадр Ethernet или None по таймауту. pcap_next_ex ждёт не дольше 50 мс — крутим до дедлайна."""
            deadline = time.monotonic() + timeout
            while True:
                with self._lock:
                    if not self.p:
                        return None
                    hdr, data = ctypes.POINTER(_PcapPkthdr)(), ctypes.c_void_p()
                    rc = self.lib.pcap_next_ex(self.p, ctypes.byref(hdr), ctypes.byref(data))
                    if rc == 1:                                   # 0 = таймаут, <0 = ошибка (или EOF для файла)
                        return ctypes.string_at(data, hdr.contents.caplen)
                    if rc < 0:
                        raise OSError(self.lib.pcap_geterr(self.p).decode("utf-8", "replace") or f"pcap_next_ex {rc}")
                if time.monotonic() >= deadline:
                    return None

        def send(self, frame):
            with self._lock:
                if not self.p:
                    raise OSError("L2 закрыт")
                if self.lib.pcap_sendpacket(self.p, frame, len(frame)) != 0:
                    raise OSError(self.lib.pcap_geterr(self.p).decode("utf-8", "replace") or "pcap_sendpacket")

        def close(self):
            with self._lock:
                if self.p:
                    self.lib.pcap_close(self.p)
                    self.p = None


def open_backend(ifname, see_sent=False):
    if sys.platform == "darwin":
        return BpfBackend(ifname, see_sent)
    if sys.platform.startswith("linux"):
        return AfPacketBackend(ifname, see_sent)
    if sys.platform == "win32":
        import netinfo
        try:
            return PcapBackend(ifname, see_sent)
        except OSError as e:
            hint = "" if netinfo.is_admin() else " (без прав администратора Npcap обычно не открывает адаптер — запусти " \
                                                  f"{UNLOCK_CMD})"
            raise OSError(f"не смог открыть L2 ({ifname}): {e}{hint}")
    raise OSError("авто-MITM — только Windows (Npcap), macOS и Linux")


class Mitm:
    """ARP/NDP-подмена одной жертвы + перекладка её трафика + перехват DNS (IPv4 и IPv6).

    backend      — BpfBackend / AfPacketBackend (или любой объект с send/recv/close)
    victim_mac   — MAC колонки (6 байт или строка); по нему жертва и узнаётся после factory reset
    victim_ip    — начальный IP (может отсутствовать: подхватится из ARP/IP-трафика жертвы)
    dns_answer(query, client_ip) -> bytes | None — ответ DNS за наши имена; None = форвардить
    router_ll / router_mac6 — link-local IPv6 маршрутизатора (fe80::1) и его MAC.
        Если заданы — колонка подменяется и по IPv6 (NDP), иначе работает только IPv4.
        IPv6 у колонки: link-local по EUI-64 из её MAC, глобальный — SLAAC; DNS она шлёт
        на fe80::1 (RDNSS из RA роутера), поэтому без NDP-подмены уходит к Яндексу мимо стенда.
    ntp          — отвечать на UDP/123 колонки временем этой машины (запрос не форвардится).
    block_ips    — IP, с которыми колонке рвём TCP (резервные IP Яндекса из DnsFallbackMap:
                   колонка ходит на них в обход DNS, когда стенд ей не понравился).
    tls_kill(tcp_payload) -> bool — рвать TLS-соединения не к стенду, если SNI за наше имя.
    """

    def __init__(self, backend, victim_mac, our_mac, our_ip, gw_ip, gw_mac, dns_answer,
                 victim_ip=None, interval=2.0, log=None, router_ll=None, router_mac6=None,
                 ntp=True, block_ips=(), tls_kill=None):
        self.backend = backend
        self.victim_mac = mac_bytes(victim_mac)
        self.our_mac = mac_bytes(our_mac)
        self.our_ip = ip_bytes(our_ip)
        self.gw_ip = ip_bytes(gw_ip)
        self.gw_mac = mac_bytes(gw_mac)
        self.dns_answer = dns_answer
        self.victim_ip = ip_bytes(victim_ip) if victim_ip else None
        self.interval = interval
        self.log = log or (lambda msg: None)
        self.v6_on = bool(router_ll and router_mac6)
        self.router_ll = ip6_bytes(router_ll) if router_ll else None
        self.router_mac6 = mac_bytes(router_mac6) if router_mac6 else None
        self.victim_ll = eui64_linklocal(self.victim_mac)
        self.ntp = bool(ntp)
        self.block_ips = set(block_ips)
        self.tls_kill = tls_kill
        self._killed = set()         # (ip, port), про которые уже сказали
        self.stats = {"dns": 0, "fwd": 0, "arp": 0, "ndp": 0, "learned": 0, "ntp": 0, "rst": 0}
        self.stats_dst = {}            # «куда шлёт колонка»: (IP:port) -> число пакетов
        self.first_seen = None          # когда трафик жертвы впервые пошёл через нас
        self.last_seen = None
        self._stop = threading.Event()
        self._threads = []

    def top_dst(self, n=8):
        """Куда колонка шлёт больше всего — по (IP:port), с пометкой обращений к стенду."""
        items = sorted(self.stats_dst.items(), key=lambda kv: -kv[1])[:n]
        return ", ".join(f"{k} ×{v}" for k, v in items) or "пока ничего"

    def start(self):
        self._stop.clear()
        for target in (self._poison_loop, self._forward_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)
        self.poison()

    def stop(self, restore=True):
        self._stop.set()
        for t in self._threads:
            t.join(2.0)
        self._threads = []
        if restore:
            self.restore()

    # --- что отправляем ---
    def poison_frame(self):
        """ARP-reply колонке: «шлюз находится по нашему MAC»."""
        return eth(self.victim_mac, self.our_mac, ETH_P_ARP,
                   arp(ARP_REPLY, self.our_mac, self.gw_ip, self.victim_mac, self.victim_ip))

    def restore_frame(self):
        """Честный ARP-reply: «шлюз находится по настоящему MAC шлюза»."""
        return eth(self.victim_mac, self.our_mac, ETH_P_ARP,
                   arp(ARP_REPLY, self.gw_mac, self.gw_ip, self.victim_mac, self.victim_ip))

    def poison6_frame(self):
        """NA колонке: «IPv6-маршрутизатор (fe80::1) находится по нашему MAC»."""
        return eth(self.victim_mac, self.our_mac, ETH_P_IPV6,
                   na(self.router_ll, self.victim_ll, self.router_ll, self.our_mac))

    def restore6_frame(self):
        """Честный NA: «маршрутизатор находится по настоящему MAC»."""
        return eth(self.victim_mac, self.our_mac, ETH_P_IPV6,
                   na(self.router_ll, self.victim_ll, self.router_ll, self.router_mac6))

    def poison(self):
        if self._stop.is_set():
            return
        if self.victim_ip:
            self.backend.send(self.poison_frame())
        if self.v6_on:
            self.backend.send(self.poison6_frame())

    def restore(self, repeat=5):
        for _ in range(repeat):
            if self.victim_ip:
                self.backend.send(self.restore_frame())
            if self.v6_on:
                self.backend.send(self.restore6_frame())
            time.sleep(0.2)
        if self.victim_ip:
            self.log(f"ARP-кэш колонки возвращён шлюзу ({ip_str(self.victim_ip)} -> {mac_str(self.gw_mac)})")
        if self.v6_on:
            self.log(f"NDP-кэш колонки возвращён маршрутизатору ({ip6_str(self.router_ll)} -> "
                     f"{mac_str(self.router_mac6)})")

    # --- потоки ---
    def _poison_loop(self):
        while not self._stop.wait(self.interval):
            try:
                self.poison()
            except OSError as e:
                self.log(f"[!] подмена ARP/NDP: {e!r} — останавливаюсь")
                self._stop.set()
                return

    def _forward_loop(self):
        while not self._stop.is_set():
            try:
                frame = self.backend.recv(0.5)
            except OSError as e:
                self.log(f"[!] чтение L2: {e!r} — останавливаюсь")
                self._stop.set()
                return
            if frame is not None:
                try:
                    self.handle(frame)
                except OSError as e:
                    self.log(f"[!] отправка L2: {e!r} — останавливаюсь")
                    self._stop.set()
                    return

    # --- один кадр ---
    def _learn(self, ip):
        if not ip or ip == b"\0\0\0\0":
            return
        if ip != self.victim_ip:
            was = ip_str(self.victim_ip) if self.victim_ip else "?"
            self.victim_ip = ip
            self.stats["learned"] += 1
            self.log(f"колонка: {mac_str(self.victim_mac)} -> {ip_str(ip)}"
                     + ("" if was == "?" else f" (было {was})"))

    def _mark_seen(self):
        now = time.time()
        self.last_seen = now
        if self.first_seen is None:
            self.first_seen = now
            self.log("трафик колонки пошёл через нас — подмена работает")

    def _note(self, dst, proto, payload, to_stand):
        """Куда колонка шлёт трафик: счётчик по (IP:port). По нему видно, дошла ли она до стенда
        или уходит к настоящему Яндексу мимо нас (например, получив настоящий A-ответ)."""
        port = int.from_bytes(payload[2:4], "big") if proto in (6, 17) and len(payload) >= 4 else 0
        key = f"{ip_str(dst)}:{port}" + (" [стенд]" if to_stand else "")
        self.stats_dst[key] = self.stats_dst.get(key, 0) + 1

    def _note6(self, dst, port):
        self.stats_dst[f"[v6]{ip6_str(dst)}:{port}"] = self.stats_dst.get(
            f"[v6]{ip6_str(dst)}:{port}", 0) + 1

    def handle(self, frame):
        p = parse_eth(frame)
        if not p:
            return
        dst, src, etype, payload = p
        if src != self.victim_mac:                    # чужое не трогаем
            return
        if etype == ETH_P_ARP:
            a = parse_arp(payload)
            if not a:
                return
            self._learn(a["spa"])
            # ARP-запросы — broadcast, но это единственный способ поймать «кто шлюз?»
            if a["op"] == ARP_REQUEST and a["tpa"] == self.gw_ip and self.victim_ip:
                self.backend.send(self.poison_frame())
                self.stats["arp"] += 1
            return
        if dst[0] & 1:                                # остальные broadcast/multicast не наши
            return
        if etype == ETH_P_IPV6:
            self._handle_v6(payload, src)
            return
        if etype != ETH_P_IP:
            return
        ip = parse_ipv4(payload)
        if not ip:
            return
        self._learn(ip["src"])
        if ip["dst"] == self.our_ip:                   # к стенду — ядро доставит само
            self._note(ip["dst"], ip["proto"], ip["payload"], True)
            self._mark_seen()
            return
        self._mark_seen()
        self._note(ip["dst"], ip["proto"], ip["payload"], False)
        if ip["proto"] == IPPROTO_UDP:
            udp = parse_udp(ip["payload"])
            if udp and udp[1] == 53:
                answer = self.dns_answer(udp[2], ip_str(ip["src"]))
                if answer is not None:
                    # отвечаем от имени того DNS-сервера, которого спросила колонка
                    self.backend.send(eth(src, self.our_mac, ETH_P_IP,
                                          udp4(ip["dst"], ip["src"], 53, udp[0], answer)))
                    self.stats["dns"] += 1
                    return
            if udp and udp[1] == NTP_PORT and self.ntp:
                reply = ntp_reply(udp[2])
                if reply:
                    # время — от имени того NTP-сервера, которого спросила колонка; запрос не форвардим
                    self.backend.send(eth(src, self.our_mac, ETH_P_IP,
                                          udp4(ip["dst"], ip["src"], NTP_PORT, udp[0], reply)))
                    self.stats["ntp"] += 1
                    return
        elif ip["proto"] == IPPROTO_TCP:
            tcp = parse_tcp(ip["payload"])
            if tcp and self._must_kill(ip, tcp):
                self.backend.send(eth(src, self.our_mac, ETH_P_IP, rst_for(ip, tcp)))
                self.stats["rst"] += 1
                return
        # всё остальное — шлюзу, от нашего MAC (иначе BPF покажет кадр нам же и зациклит)
        self.backend.send(eth(self.gw_mac, self.our_mac, etype, payload))
        self.stats["fwd"] += 1

    def _must_kill(self, ip, tcp):
        """Соединение колонки в обход стенда: резервный IP Яндекса или TLS за наше имя не к нам.
        Иначе после отказа на DNS-пути колонка уходит к настоящему серверу и обновляется сама."""
        key = (ip_str(ip["dst"]), tcp["dport"])
        if key[0] in self.block_ips:
            reason = "резервный IP (обход DNS)"
        elif self.tls_kill and tcp["payload"][:1] == b"\x16" and self.tls_kill(tcp["payload"]):
            reason = "наше имя, но не стенд"
        else:
            return False
        if key not in self._killed:
            self._killed.add(key)
            self.log(f"[!] режу соединение колонки с {key[0]}:{key[1]} — {reason}")
        return True

    def _handle_v6(self, data, src_mac):
        """IPv6 от колонки к нашему MAC: NS маршрутизатору — отвечаем NA, DNS — перехватываем,
        остальное перекладываем маршрутизатору. Вызывается только после NDP-подмены."""
        ip6 = parse_ipv6(data)
        if not ip6:
            return
        nxt, pl = ip6["next"], ip6["payload"]
        if self.v6_on and nxt == IPPROTO_ICMP6:
            target = ns_target(pl)
            if target is not None and target == self.router_ll:
                # unicast-NS «кто fe80::1?» пришёл нам (Linux переспрашивает кэш) — подтверждаем
                self.backend.send(eth(src_mac, self.our_mac, ETH_P_IPV6,
                                      na(self.router_ll, ip6["src"], self.router_ll,
                                         self.our_mac, solicited=True)))
                self.stats["ndp"] += 1
                return
        self._mark_seen()
        if nxt == IPPROTO_UDP:
            udp = parse_udp(pl)
            if udp and udp[1] == 53:
                answer = self.dns_answer(udp[2], ip6_str(ip6["src"]))
                if answer is not None:
                    self.backend.send(eth(src_mac, self.our_mac, ETH_P_IPV6,
                                          udp6(ip6["dst"], ip6["src"], 53, udp[0], answer)))
                    self.stats["dns"] += 1
                    self._note6(ip6["dst"], 53)
                    return
            if udp and udp[1] == NTP_PORT and self.ntp:
                reply = ntp_reply(udp[2])
                if reply:
                    self.backend.send(eth(src_mac, self.our_mac, ETH_P_IPV6,
                                          udp6(ip6["dst"], ip6["src"], NTP_PORT, udp[0], reply)))
                    self.stats["ntp"] += 1
                    self._note6(ip6["dst"], NTP_PORT)
                    return
            self._note6(ip6["dst"], udp[0] if udp else 0)
        else:
            self._note6(ip6["dst"], 0)
        if self.router_mac6:
            self.backend.send(eth(self.router_mac6, self.our_mac, ETH_P_IPV6, data))
            self.stats["fwd"] += 1


# --- selftest ---
def selftest(ifname):
    """Проверка L2 без подмены: открыть BPF/AF_PACKET/Npcap, прочитать кадры, отправить
    gratuitous ARP о себе (безвреден — все и так знают наш MAC) и увидеть его на проводе."""
    import netinfo
    if not netinfo.is_admin():
        if sys.platform != "win32":
            print("[!] нужен root: sudo python3 scripts/mitm.py --selftest")
            return 1
        print("[*] без прав администратора: Npcap по умолчанию пускает на L2 только админов — если не откроется, запусти от админа")
    ip, mac = netinfo.iface_info(ifname)
    if not ip or not mac:
        print(f"[!] у {ifname} нет IPv4/MAC — интерфейс выключен?")
        return 1
    try:
        backend = open_backend(ifname, see_sent=True)
    except (OSError, netinfo.NetworkError) as e:
        print(f"[!] {e}")
        return 1
    print(f"[*] {ifname}: {ip} / {mac_str(mac)} — {type(backend).__name__} открыт (чтение+запись)")
    frame = eth(BROADCAST, mac, ETH_P_ARP, arp(ARP_REQUEST, mac, ip_bytes(ip), b"\0" * 6, ip_bytes(ip)))
    try:
        backend.send(frame)
        print("[*] gratuitous ARP о себе отправлен, 5 с слушаю эфир…")
        deadline = time.time() + 5
        seen = seen_own = 0
        kinds = {}
        while time.time() < deadline:
            f = backend.recv(0.5)
            if f is None:
                continue
            seen += 1
            p = parse_eth(f)
            if not p:
                continue
            kinds[p[2]] = kinds.get(p[2], 0) + 1
            if p[1] == mac and f[14:] == frame[14:]:
                seen_own += 1
                break
    except OSError as e:
        print(f"[!] ошибка L2: {e!r}")
        return 1
    finally:
        backend.close()
    names = {ETH_P_IP: "IP", ETH_P_ARP: "ARP", 0x86DD: "IPv6"}
    print(f"[*] прочитано кадров: {seen}" + "".join(f", {names.get(k, hex(k))}: {v}" for k, v in sorted(kinds.items())))
    if seen_own:
        print(f"[OK] L2 работает: свой кадр виден на проводе (чтение и запись). Можно: {UNLOCK_CMD}")
        return 0
    if seen:
        print("[OK] чтение работает, запись прошла без ошибки (свой кадр эфир не вернул — так бывает).")
        print(f"     Можно: {UNLOCK_CMD}")
        return 0
    print("[!] за 5 с не прочитано ни одного кадра — интерфейс не активен или L2 недоступен")
    return 1


def main():
    if "--selftest" not in sys.argv:
        print(__doc__)
        return 0
    import netinfo
    try:
        if "--interface" in sys.argv:
            ifname, _, _ = netinfo.lan_interface(sys.argv[sys.argv.index("--interface") + 1])
        else:
            ifname, _, _ = netinfo.lan_interface()
    except netinfo.NetworkError as e:
        print(f"[!] {e}")
        return 1
    return selftest(ifname)


if __name__ == "__main__":
    sys.exit(main())
