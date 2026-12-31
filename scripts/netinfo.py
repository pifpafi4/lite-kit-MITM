#!/usr/bin/env python3
"""
netinfo.py — сеть для стенда: LAN-интерфейс в обход VPN, шлюз, соседи по ARP, свободные порты.

macOS: при включённом VPN маршрут по умолчанию ведёт в utun, поэтому локалку ищем
по шлюзу из DHCP (ipconfig getoption <if> router), а не по default route.
Linux: маршрут по умолчанию не через tun*/wg*.

Импортируется scripts/unlock.py и scripts/mitm.py; side-effects нет.
"""

import concurrent.futures
import errno
import os
import re
import socket
import subprocess
import sys
import time

DARWIN = sys.platform == "darwin"
YANDEX_MAC = b"\xb8\x87\x6e"        # OUI Intertech — Яндекс Станции (как в check.sh)
_MAC_RE = re.compile(r"((?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})", re.I)
_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
# виртуальные интерфейсы, за которыми локалки с колонкой не бывает
_SKIP = ("lo", "utun", "tun", "tap", "wg", "bridge", "br-", "veth", "feth", "awdl", "llw",
         "ap", "docker", "virbr", "zt", "ppp", "gif", "stf", "bond", "dummy")


class NetworkError(Exception):
    pass


def mac_bytes(mac):
    """'d4:b7:9:f2:cb:e6' (macOS печатает без ведущих нулей) или 6 байт -> 6 байт."""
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


def _run(cmd, timeout=6):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def _virtual(ifname):
    low = ifname.lower()
    return low == "lo" or any(low.startswith(p) for p in _SKIP)


# --- интерфейсы ---
def iface_info(ifname):
    """(IPv4, MAC) интерфейса или (None, None)."""
    darwin = DARWIN
    try:
        cmd = ["ifconfig", ifname] if darwin else ["ip", "addr", "show", "dev", ifname]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None, None
    ip = mac = None
    for line in out.splitlines():
        s = line.strip()
        if ip is None and s.startswith("inet "):
            ip = s.split()[1].split("/")[0]
        if mac is None and ((darwin and s.startswith("ether ")) or (not darwin and "link/ether" in s)):
            try:
                mac = mac_bytes(s.split()[1])
            except (ValueError, IndexError):
                pass
    return ip, mac


def ipv4_interfaces():
    """[(интерфейс, IPv4)] — только физические/активные, без VPN, loopback и мостов."""
    out, rows = "", []
    if DARWIN:
        # en0: flags=… / ether … / inet 192.168.1.3 … / status: active  — статус идёт ПОСЛЕ inet
        cur, active, inet = None, False, []
        for line in _run(["ifconfig", "-a"]).splitlines():
            if line and not line[0].isspace():
                if cur and active and inet and not _virtual(cur):
                    rows.append((cur, inet[0]))
                cur, active, inet = line.split(":")[0], False, []
                continue
            s = line.strip()
            if s == "status: active":
                active = True
            elif s.startswith("inet "):
                inet.append(s.split()[1])
        if cur and active and inet and not _virtual(cur):
            rows.append((cur, inet[0]))
    else:
        out = _run(["ip", "-o", "-4", "addr", "show"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] == "inet" and not _virtual(parts[1]):
                rows.append((parts[1], parts[3].split("/")[0]))
    return rows


def _dhcp_router(ifname):
    if not DARWIN:
        return None
    gw = _run(["ipconfig", "getoption", ifname, "router"], timeout=3).strip()
    return gw if gw and _IP_RE.fullmatch(gw) else None


def _route_gateway(ifname):
    """Шлюз из таблицы маршрутов для интерфейса; None, если default идёт мимо него (VPN)."""
    if DARWIN:
        # default            192.168.1.1        UGScIg                en0
        # default            link#21            UCSg                utun4      <- не IP
        for line in _run(["netstat", "-rn", "-f", "inet"]).splitlines():
            p = line.split()
            if len(p) >= 4 and p[0] == "default" and p[-1] == ifname and _IP_RE.fullmatch(p[1]):
                return p[1]
        return None
    # default via 192.168.1.1 dev wlan0 proto dhcp ...  |  default dev wlan0 scope link
    for line in _run(["ip", "-4", "route", "show", "default"]).splitlines():
        p = line.split()
        if "dev" in p and p[p.index("dev") + 1] == ifname:
            return p[p.index("via") + 1] if "via" in p else None
    return None


def lan_interface(explicit=None):
    """(интерфейс, наш IPv4, шлюз IPv4) — локалка в обход VPN.

    explicit: взять этот интерфейс (шлюз — из DHCP/маршрута, иначе caller пусть даст --gateway).
    """
    if explicit:
        ip, _ = iface_info(explicit)
        if not ip:
            raise NetworkError(f"у {explicit} нет IPv4 — интерфейс выключен?")
        return explicit, ip, _dhcp_router(explicit) or _route_gateway(explicit)
    cands = ipv4_interfaces()
    if DARWIN:
        # сначала тот, у кого DHCP выдал шлюз: это и есть настоящая локалка при VPN
        for ifname, ip in cands:
            gw = _dhcp_router(ifname)
            if gw:
                return ifname, ip, gw
    for ifname, ip in cands:
        gw = _route_gateway(ifname)
        if gw:
            return ifname, ip, gw
    raise NetworkError("не нашёл локальную сеть (возможно, VPN) — укажи --interface <имя> [--gateway <ip>]; "
                       "список: " + ("ifconfig -a" if DARWIN else "ip -4 addr"))


# --- соседи ---
def _arp_lookup(ip, ifname=None):
    """MAC соседа из ARP-таблицы или None; (incomplete)/FAILED — не MAC."""
    if DARWIN:
        # ? (192.168.1.1) at d4:b7:9:f2:cb:e6 on en0 ifscope [ethernet]
        out = _run(["arp", "-n", ip], timeout=3)
        m, line = _MAC_RE.search(out), out
        if m and " on " in line:
            on = line.split(" on ", 1)[1].split()[0]
            if ifname and on != ifname:
                return None
            return mac_bytes(m.group(1))
        return None
    # 192.168.1.1 dev wlan0 lladdr d4:b7:9:f2:cb:e6 REACHABLE
    out = _run(["ip", "neigh", "show", ip], timeout=3)
    m = _MAC_RE.search(out)
    if not m:
        # ? (192.168.1.1) at d4:b7:9:f2:cb:e6 [ether] on wlan0
        out = _run(["arp", "-n", ip], timeout=3)
        m = _MAC_RE.search(out)
    if m and (not ifname or ("dev " + ifname) in out or (" on " + ifname) in out):
        return mac_bytes(m.group(1))
    return None


def _ping(ip):
    cmd = ["ping", "-c", "1", "-W", "300" if DARWIN else "1", "-t", "2" if DARWIN else "1", ip]
    try:
        subprocess.run(cmd, capture_output=True, timeout=3)
    except Exception:
        pass


def resolve_mac(ip, ifname=None):
    """MAC соседа; если записи в ARP нет — пингуем и ждём (DHCP-кэш прогревается)."""
    _ping(ip)
    for _ in range(6):
        mac = _arp_lookup(ip, ifname)
        if mac:
            return mac
        time.sleep(0.4)
    return None


def neighbors(prefix=YANDEX_MAC, ifname=None):
    """[(ip, mac)] из ARP-таблицы с нужным префиксом MAC (по умолчанию — Яндекс)."""
    rows = []
    if DARWIN:
        # ? (192.168.1.50) at b8:87:6e:12:34:56 on en0 ifscope [ethernet]
        for line in _run(["arp", "-an"], timeout=4).splitlines():
            mip, mm = _IP_RE.search(line), _MAC_RE.search(line)
            if not (mip and mm) or " on " not in line:
                continue
            on = line.split(" on ", 1)[1].split()[0]
            if ifname and on != ifname:
                continue
            rows.append((mip.group(1), mac_bytes(mm.group(1))))
    else:
        # 192.168.1.50 dev wlan0 lladdr b8:87:6e:12:34:56 REACHABLE|STALE|DELAY|PERMANENT
        for line in _run(["ip", "neigh", "show"], timeout=4).splitlines():
            p = line.split()
            if len(p) < 5 or p[3] != "lladdr":
                continue
            if ifname and (len(p) < 3 or p[2] != ifname):
                continue
            try:
                rows.append((p[0], mac_bytes(p[4])))
            except ValueError:
                pass
    return sorted({(ip, m) for ip, m in rows if m.startswith(prefix)})


def ping_sweep(ip, workers=128):
    """Прогреваем ARP: пингуем все адреса своей /24 (как check.sh)."""
    net = ip.rsplit(".", 1)[0]
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_ping, (f"{net}.{i}" for i in range(1, 255))))


def has_global_ipv6(ifname):
    """Есть ли у интерфейса глобальный IPv6 (не fe80::) — по нему колонка может обойти стенд."""
    if DARWIN:
        return any("inet6" in l and "fe80::" not in l for l in _run(["ifconfig", ifname, "inet6"]).splitlines())
    return bool(_run(["ip", "-6", "addr", "show", "dev", ifname, "scope", "global"]).strip())


def ipv6_dns_servers():
    """IPv6-DNS, которые роутер раздал в этой сети (RDNSS/DHCPv6). По ним колонка тоже может уйти мимо стенда."""
    out = _run(["scutil", "--dns"]) if DARWIN else ""
    servers = re.findall(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F:]+%?\S*)", out)
    if not DARWIN:
        try:
            with open("/etc/resolv.conf", encoding="utf-8") as f:
                servers = [l.split()[1] for l in f if l.startswith("nameserver")]
        except OSError:
            servers = []
    return sorted({s for s in servers if ":" in s})


def ipv6_router(ifname):
    """Link-local IPv6-адрес маршрутизатора этой сети (обычно fe80::1) или None, если IPv6 нет."""
    if DARWIN:
        # fe80::1%en0 if=en0, flags=OT, pref=medium, expire=28m58s
        for line in _run(["ndp", "-rn"]).splitlines():
            m = re.match(r"([0-9A-Fa-f:]+)%(\S+)\s+if=(\S+?)[,\s]", line)
            if m and m.group(3) == ifname and m.group(1) != "fe80::":
                return m.group(1)
        return None
    # default via fe80::1 dev wlan0 proto ra metric 1024
    for line in _run(["ip", "-6", "route", "show", "default"]).splitlines():
        p = line.split()
        if "via" in p and "dev" in p and p[p.index("dev") + 1] == ifname:
            return p[p.index("via") + 1].split("%")[0]
    return None


def _ndp_lookup(addr6, ifname):
    if DARWIN:
        # fe80::1%en0   d4:b7:9:f2:cb:e6   en0 13s   R  R      (incomplete) — не MAC
        for line in _run(["ndp", "-an"]).splitlines():
            p = line.split()
            if len(p) >= 3 and p[0].split("%")[0] == addr6 and p[2] == ifname and "(incomplete)" not in line:
                try:
                    return mac_bytes(p[1])
                except (ValueError, IndexError):
                    pass
        return None
    # fe80::1 dev wlan0 lladdr d4:b7:9:f2:cb:e6 router REACHABLE
    m = _MAC_RE.search(_run(["ip", "-6", "neigh", "show", addr6]))
    return mac_bytes(m.group(1)) if m else None


def ndp_mac(addr6, ifname):
    """MAC IPv6-маршрутизатора; если записи в NDP нет — пингуем его и ждём."""
    cmd = ["ping6", "-c", "1", "-i", "1", f"{addr6}%{ifname}"] if DARWIN \
        else ["ping", "-6", "-c", "1", "-W", "1", addr6]
    try:
        subprocess.run(cmd, capture_output=True, timeout=3)
    except Exception:
        pass
    for _ in range(6):
        mac = _ndp_lookup(addr6, ifname)
        if mac:
            return mac
        time.sleep(0.4)
    return None


def port_open(ip, port, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def busy_ports(ports, udp=(53,), host="0.0.0.0"):
    """([занятые TCP], [занятые UDP]) на адресе host; порт, который нельзя занять без root, не считается занятым."""
    def probe(port, socktype):
        s = socket.socket(socket.AF_INET, socktype)
        try:
            s.bind((host, port))
            return False
        except OSError as e:
            return e.errno not in (errno.EACCES, errno.EPERM)
        finally:
            s.close()
    tcp = [p for p in ports if probe(p, socket.SOCK_STREAM)]
    udpl = [p for p in udp if probe(p, socket.SOCK_DGRAM)]
    return tcp, udpl
